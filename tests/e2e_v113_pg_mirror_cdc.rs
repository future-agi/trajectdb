//! End-to-End Integration, Live PostgreSQL 17 & Fault-Injection Chaos Tests for
//! TrajectDB Native Pure-Rust PostgreSQL Logical Replication (`pgoutput`) CDC Mirror.
//!
//! Covers:
//! 1. **Real Live PostgreSQL (`initdb` + `postgres -c wal_level=logical` + SCRAM-SHA-256):**
//!    - Transactional zero-gap initial snapshot (`EXPORT_SNAPSHOT` + `SET TRANSACTION SNAPSHOT` + `COPY TO STDOUT`)
//!    - Remote gzip-compressed ClickHouse HTTP sink (`RemoteHttpTrajectDbSink` + Bearer auth + Idempotency-Key)
//!    - Live WAL streaming: `INSERT`, `UPDATE`, `DELETE` tombstones, rolled-back transactions (0 leaks)
//!    - 32 KiB unchanged TOAST preservation (`'u'` hydration — never clobbered to NULL!)
//!    - Primary-key-changing `UPDATE` (tombstone old PK + upsert new PK)
//!    - Live schema evolution (`ALTER TABLE ADD COLUMN` online auto-propagation)
//!    - Simulated crash & restart from KMS-encrypted `PGCD01` checkpoint while PG receives writes offline
//!    - `TRUNCATE TABLE` + post-truncate inserts
//!    - `verify_parity()` exact row-count verification & Prometheus `/metrics` + `/readyz` endpoints
//! 2. **In-Process Adversarial PG Wire Chaos Server (runs everywhere regardless of local postgres):**
//!    - Two-Phase Flush-Before-ACK invariant (failing TrajectDB sink MUST NOT advance PG `flush_lsn`!)
//!    - Mid-stream disconnect & failover reconnect with zero duplicates and zero lost rows
//!    - KMS-encrypted `PGCD01` checkpoint recovery from Object Store after local disk wipe
//!    - Security boundaries: SSRF rejection, SQL identifier injection rejection, `max_tx_buffer_ops` cap,
//!      oversized wire frame rejection, and `SecretString` Debug redaction.

use super::postgres_fixture;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::streaming::pg_cdc::{
    spawn_pg_mirror_metrics_server, LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink,
    PgMirrorCheckpoint, PgMirrorConfig, PgMirrorRunner, PgTlsMode, RemoteHttpTrajectDbSink,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_pg_cdc_{label}_{}_{}_{}",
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
        thread::sleep(Duration::from_millis(30));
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

// ============================================================================
// Helper: Isolated Live PostgreSQL 15/16/17 Server (`wal_level = logical`)
// ============================================================================

struct LivePostgresGuard {
    pg_ctl: PathBuf,
    pgdata: PathBuf,
    port: u16,
    user: String,
    password: String,
    psql_bin: PathBuf,
    child: Option<Child>,
}

impl LivePostgresGuard {
    fn try_spawn(root: &Path) -> Option<Self> {
        let initdb = find_pg_bin("initdb")?;
        let postgres = find_pg_bin("postgres")?;
        let psql = find_pg_bin("psql")?;

        let pgdata = root.join("pgdata");
        let pwfile = root.join("pgpass.txt");
        let password = "pg_scram_secret_pw_42".to_string();
        let user = "pgmirror_user".to_string();
        fs::write(&pwfile, format!("{password}\n")).ok()?;

        let init_out = Command::new(&initdb)
            .args([
                "-D",
                pgdata.to_str()?,
                "-U",
                &user,
                "--pwfile",
                pwfile.to_str()?,
                "--auth=scram-sha-256",
                "--encoding=UTF8",
                "--locale=C",
            ])
            .output()
            .ok()?;
        assert!(
            init_out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let port = free_tcp_port();
        let log_path = root.join("postgres.log");
        let log_file = fs::File::create(&log_path).ok()?;
        let log_err = log_file.try_clone().ok()?;

        let child = Command::new(&postgres)
            .args([
                "-D",
                pgdata.to_str()?,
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
            .ok()?;

        let guard = Self {
            pgdata,
            port,
            user,
            password,
            psql_bin: psql,
            pg_ctl: postgres.with_file_name("pg_ctl"),
            child: Some(child),
        };

        // Wait until PostgreSQL accepts TCP connections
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
            postgres_fixture::stop(&mut child, &self.pg_ctl, &self.pgdata);
        }
        let _ = fs::remove_dir_all(&self.pgdata);
    }
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(format!("/opt/homebrew/bin/{name}")),
        PathBuf::from(format!("/opt/homebrew/opt/postgresql@17/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/17/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/16/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/15/bin/{name}")),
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

// ============================================================================
// Test 1: REAL LIVE POSTGRESQL 17 END-TO-END STABILITY & CHAOS SUITE
// ============================================================================

#[test]
fn test_01_live_postgres17_snapshot_wal_toast_pk_change_schema_evo_crash_resume_and_parity() {
    let dir = temp_dir("live_pg17");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            let _ = fs::remove_dir_all(&dir);
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_01_live_postgres17: local postgres/initdb binary unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    // 1. Seed real Future AGI-style OLTP tables in PostgreSQL BEFORE pg-mirror starts!
    pg.exec_sql(
        r#"
        CREATE TABLE model_hub_dataset (
            id BIGINT PRIMARY KEY,
            name TEXT NOT NULL,
            active BOOLEAN NOT NULL DEFAULT true,
            score DOUBLE PRECISION,
            meta TEXT
        );
        CREATE TABLE model_hub_cell (
            id BIGINT PRIMARY KEY,
            dataset_id BIGINT NOT NULL,
            status TEXT NOT NULL,
            payload TEXT NOT NULL
        );
        ALTER TABLE model_hub_cell ALTER COLUMN payload SET STORAGE EXTERNAL;
        INSERT INTO model_hub_dataset (id, name, active, score, meta) VALUES
            (1, 'eval-golden-v1', true, 0.945, E'line1\nline2\t\\slash'),
            (2, 'eval-redteam-v2', false, NULL, '{"env":"prod"}'),
            (3, 'eval-voice-v3', true, 0.8125, 'initial');
        INSERT INTO model_hub_cell (id, dataset_id, status, payload) VALUES
            (10, 1, 'pending', repeat('TOAST_PAYLOAD_BLOCK_', 1800));
        "#,
    );

    // 2. Spawn a REAL TrajectDB HTTP server with Bearer API key auth!
    let mut db_cfg = DbConfig::new(dir.join("tdb_data"));
    db_cfg.api_keys = vec!["sk-pg-mirror-live-test".into()];
    db_cfg.auth_required = true;
    let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
    let http_srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let target_url = format!("http://{}", http_srv.addr);

    // 3. Configure PgMirrorRunner with KMS-encrypted PGCD01 checkpoint + RemoteHttpTrajectDbSink!
    let keyring = Arc::new(KeyRing::new(1, [0x5Au8; 32]));
    let ck_path = dir.join("mirror_slot.pgcd");
    let obj_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.join("gcs_mirror")).unwrap());

    let make_cfg = || {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "tdb_fagi_slot_1",
            "tdb_fagi_pub_1",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec![
            "public.model_hub_dataset".into(),
            "public.model_hub_cell".into(),
        ];
        cfg.auto_create_publication = true;
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.flush_interval = Duration::from_millis(60);
        cfg.status_interval = Duration::from_millis(500);
        cfg.key_ring = Some(Arc::clone(&keyring));
        cfg.checkpoint_object_store = Some((Arc::clone(&obj_store), "pg_mirror/slot1.pgcd".into()));
        cfg
    };

    let sink = Arc::new(
        RemoteHttpTrajectDbSink::from_url(
            &target_url,
            Some("sk-pg-mirror-live-test".into()),
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap(),
    );
    let runner = Arc::new(PgMirrorRunner::new(make_cfg(), sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));

    let (metrics_addr, metrics_handle) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "tdb_fagi_slot_1".into(),
        "tdb_fagi_pub_1".into(),
        Arc::clone(&metrics),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let r_bg = Arc::clone(&runner);
    let sh_bg = Arc::clone(&shutdown);
    let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));

    // Wait for initial snapshot + readyz == 200!
    wait_until(Duration::from_secs(10), "pg-mirror readyz == 200", || {
        http_get(&metrics_addr, "/readyz").0 == 200
            && metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // Verify initial transactional snapshot rows & special-char COPY unescaping!
    let snap_ds = db
        .query("SELECT id, name, active, score, meta, _peerdb_is_deleted FROM model_hub_dataset FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
        .unwrap();
    assert_eq!(snap_ds.rows.len(), 3, "expected 3 snapshot rows in model_hub_dataset");
    assert_eq!(snap_ds.rows[0][1], JsonValue::String("eval-golden-v1".into()));
    assert_eq!(snap_ds.rows[0][2], JsonValue::Bool(true));
    assert_eq!(
        snap_ds.rows[0][4],
        JsonValue::String("line1\nline2\t\\slash".into()),
        "COPY text escape decoding must preserve newlines, tabs, and backslashes"
    );
    assert_eq!(snap_ds.rows[1][3], JsonValue::Null);

    let snap_cell = db
        .query("SELECT id, status, payload FROM model_hub_cell FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(snap_cell.rows.len(), 1);
    let expected_toast = "TOAST_PAYLOAD_BLOCK_".repeat(1800);
    assert_eq!(
        snap_cell.rows[0][2],
        JsonValue::String(expected_toast.clone()),
        "36 KiB TOAST snapshot payload must match byte-for-byte"
    );

    // 4. Execute LIVE WAL DML in PostgreSQL:
    //    (a) INSERT
    //    (b) Rolled-back transaction (MUST NOT leak!)
    //    (c) UPDATE of non-TOAST column on 36 KiB TOAST row (must preserve 36 KiB payload via `'u'` hydration!)
    //    (d) Primary-key-changing UPDATE (id 2 -> 200: old PK tombstoned, new PK live!)
    //    (e) DELETE (id 3 tombstoned!)
    pg.exec_sql(
        "INSERT INTO model_hub_dataset (id, name, active, score, meta) VALUES (4, 'live-wal-row', true, 0.99, 'streamed');",
    );
    pg.exec_sql(
        "BEGIN; INSERT INTO model_hub_dataset (id, name, active, score, meta) VALUES (9999, 'aborted-tx-must-never-appear', false, 0.0, 'rollback'); ROLLBACK;",
    );
    pg.exec_sql(
        r#"
        UPDATE model_hub_cell SET status = 'completed' WHERE id = 10;
        UPDATE model_hub_dataset SET id = 200, name = 'pk-migrated-v2' WHERE id = 2;
        DELETE FROM model_hub_dataset WHERE id = 3;
        "#,
    );

    let start_w = Instant::now();
    let mut replicated = false;
    while start_w.elapsed() < Duration::from_secs(8) {
        let ok_ds = db
            .query("SELECT id FROM model_hub_dataset FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
            .map(|r| {
                let ids: Vec<i64> = r.rows.iter().filter_map(|row| row[0].as_i64()).collect();
                ids == vec![1, 4, 200]
            })
            .unwrap_or(false);
        let ok_cell = db
            .query("SELECT status FROM model_hub_cell FINAL WHERE id = 10 AND _peerdb_is_deleted = 0")
            .map(|r| r.rows.first().and_then(|x| x[0].as_str()) == Some("completed"))
            .unwrap_or(false);
        if ok_ds && ok_cell {
            replicated = true;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    if !replicated {
        let ds_all = db.query("SELECT * FROM model_hub_dataset").ok();
        let cell_all = db.query("SELECT id, status, _peerdb_version, _peerdb_is_deleted FROM model_hub_cell").ok();
        panic!(
            "WAL DML did not replicate!\nstatus={}\nds_all={ds_all:?}\ncell_all={cell_all:?}",
            metrics.to_status_json("tdb_fagi_slot_1", "tdb_fagi_pub_1")
        );
    }

    // Assert unchanged 36 KiB TOAST column survived UPDATE intact!
    let after_toast = db
        .query("SELECT status, payload FROM model_hub_cell FINAL WHERE id = 10 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(after_toast.rows.len(), 1);
    assert_eq!(after_toast.rows[0][0], JsonValue::String("completed".into()));
    assert_eq!(
        after_toast.rows[0][1],
        JsonValue::String(expected_toast.clone()),
        "unchanged 36 KiB TOAST payload MUST NOT be overwritten with NULL on UPDATE"
    );
    assert!(
        metrics.toast_hydrations_total.load(Ordering::Relaxed) >= 1,
        "expected toast_hydrations_total >= 1"
    );
    assert!(
        metrics.pk_changes_total.load(Ordering::Relaxed) >= 1,
        "expected pk_changes_total >= 1"
    );

    // Assert aborted transaction row NEVER leaked!
    let aborted = db
        .query("SELECT id FROM model_hub_dataset WHERE id = 9999")
        .unwrap();
    assert!(aborted.rows.is_empty(), "rolled-back PG transaction must never appear in TrajectDB");

    // 5. LIVE SCHEMA EVOLUTION (`ALTER TABLE ADD COLUMN` online with ZERO restart!)
    pg.exec_sql(
        r#"
        ALTER TABLE model_hub_dataset ADD COLUMN region TEXT;
        INSERT INTO model_hub_dataset (id, name, active, score, meta, region)
            VALUES (5, 'schema-evolved-row', true, 1.0, 'after-alter', 'us-central1');
        "#,
    );
    wait_until(
        Duration::from_secs(8),
        "live ALTER TABLE ADD COLUMN evolved and row 5 ingested",
        || {
            db.query("SELECT region FROM model_hub_dataset FINAL WHERE id = 5 AND _peerdb_is_deleted = 0")
                .map(|r| r.rows.first().and_then(|x| x[0].as_str()) == Some("us-central1"))
                .unwrap_or(false)
        },
    );
    assert!(
        metrics.schema_evolutions_total.load(Ordering::Relaxed) >= 1,
        "expected schema_evolutions_total >= 1"
    );

    // Verify Prometheus metrics output has real non-zero counters!
    let (mcode, mbody) = http_get(&metrics_addr, "/metrics");
    assert_eq!(mcode, 200);
    assert!(mbody.contains("trajectdb_pg_mirror_ready{slot=\"tdb_fagi_slot_1\"} 1"));
    assert!(mbody.contains("trajectdb_pg_mirror_confirmed_flush_lsn{slot=\"tdb_fagi_slot_1\"}"));

    // 6. SIMULATED CRASH & RESTART FROM KMS-ENCRYPTED CHECKPOINT (even after deleting local file
    //    to prove ObjectStore checkpoint recovery too!)
    shutdown.store(true, Ordering::Release);
    worker.join().unwrap().unwrap();
    metrics_handle.join().unwrap();

    // Verify local checkpoint is genuinely encrypted (plaintext slot name NOT leaked on disk!)
    let raw_ck_bytes = fs::read(&ck_path).unwrap();
    assert!(
        !raw_ck_bytes.windows(15).any(|w| w == b"tdb_fagi_slot_1"),
        "KMS-encrypted PGCD01 checkpoint must not leak plaintext metadata on disk"
    );
    // Delete local checkpoint to verify GCS/ObjectStore fallback recovery!
    fs::remove_file(&ck_path).unwrap();

    // Write offline transactions into PostgreSQL while pg-mirror is completely stopped!
    pg.exec_sql(
        r#"
        INSERT INTO model_hub_dataset (id, name, active, score, meta, region)
            VALUES (6, 'offline-while-crashed', true, 0.77, 'queued-in-pg-wal', 'eu-west1');
        UPDATE model_hub_dataset SET score = 0.88 WHERE id = 1;
        "#,
    );

    // Restart a brand-new PgMirrorRunner -> recovers from ObjectStore KMS checkpoint & resumes WAL!
    let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(), sink.clone()).unwrap());
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2_bg = Arc::clone(&runner2);
    let sh2_bg = Arc::clone(&shutdown2);
    let worker2 = thread::spawn(move || r2_bg.run_until_shutdown(sh2_bg));

    wait_until(
        Duration::from_secs(10),
        "resumed pg-mirror caught up offline PG writes with 0 loss & 0 dups",
        || {
            db.query("SELECT id, score FROM model_hub_dataset FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
                .map(|r| {
                    let ids: Vec<i64> = r.rows.iter().filter_map(|row| row[0].as_i64()).collect();
                    let row1_score = r.rows.first().and_then(|row| row[1].as_f64());
                    ids == vec![1, 4, 5, 6, 200] && row1_score == Some(0.88)
                })
                .unwrap_or(false)
        },
    );

    // 7. Live `TRUNCATE TABLE` + post-truncate fresh insert!
    pg.exec_sql(
        r#"
        TRUNCATE TABLE model_hub_cell;
        INSERT INTO model_hub_cell (id, dataset_id, status, payload)
            VALUES (99, 1, 'post-truncate', 'fresh-after-truncate');
        "#,
    );
    wait_until(
        Duration::from_secs(8),
        "TRUNCATE + post-truncate insert replicated",
        || {
            db.query("SELECT id, status FROM model_hub_cell FINAL WHERE _peerdb_is_deleted = 0")
                .map(|r| {
                    r.rows.len() == 1
                        && r.rows[0][0] == JsonValue::Int(99)
                        && r.rows[0][1] == JsonValue::String("post-truncate".into())
                })
                .unwrap_or(false)
        },
    );

    // 8. Run `verify_parity()` across ALL mirrored tables!
    let parity = runner2.verify_parity().unwrap();
    assert_eq!(parity.len(), 2);
    for p in &parity {
        assert!(
            p.matched,
            "parity mismatch on {}.{}: pg={} vs trajectdb={}",
            p.schema, p.pg_table, p.pg_row_count, p.trajectdb_row_count
        );
    }

    shutdown2.store(true, Ordering::Release);
    worker2.join().unwrap().unwrap();
    http_srv.stop();
    drop(db);
    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 2: ADVERSARIAL MOCK PG WIRE CHAOS (Runs on EVERY OS/CI without postgres)
//   - Two-Phase Flush-Before-ACK invariant (failing sink NEVER advances flush_lsn!)
//   - Mid-stream TCP drop + exponential-backoff reconnect with 0 loss & 0 dups
//   - Security boundaries (SSRF block, SQL injection block, oversized wire frame,
//     max_tx_buffer_ops cap, SecretString redaction)
// ============================================================================

struct FlakySinkWrapper {
    inner: LocalTrajectDbSink,
    fail_next_inserts: AtomicUsize,
}

impl PgCdcSink for FlakySinkWrapper {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        let rem = self.fail_next_inserts.load(Ordering::Acquire);
        if rem > 0
            && self
                .fail_next_inserts
                .compare_exchange(rem, rem - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Err(DbError::Http("injected transient sink outage".into()));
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

fn write_pg_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = (payload.len() + 4) as u32;
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(tag);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    s.write_all(&frame)?;
    s.flush()
}

fn read_pg_startup(s: &mut TcpStream) -> std::io::Result<String> {
    let mut len_buf = [0u8; 4];
    s.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    s.read_exact(&mut body)?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn read_pg_frontend_msg(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body)?;
    }
    Ok((hdr[0], body))
}

fn send_simple_rows(
    s: &mut TcpStream,
    cols: &[&str],
    rows: &[Vec<Option<&str>>],
    tag: &str,
) -> std::io::Result<()> {
    let mut rd = Vec::new();
    rd.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for c in cols {
        rd.extend_from_slice(c.as_bytes());
        rd.push(0);
        rd.extend_from_slice(&[0u8; 18]);
    }
    write_pg_msg(s, b'T', &rd)?;
    for row in rows {
        let mut dr = Vec::new();
        dr.extend_from_slice(&(row.len() as u16).to_be_bytes());
        for val in row {
            match val {
                None => dr.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(t) => {
                    dr.extend_from_slice(&(t.len() as i32).to_be_bytes());
                    dr.extend_from_slice(t.as_bytes());
                }
            }
        }
        write_pg_msg(s, b'D', &dr)?;
    }
    let mut cc = tag.as_bytes().to_vec();
    cc.push(0);
    write_pg_msg(s, b'C', &cc)?;
    write_pg_msg(s, b'Z', b"I")
}

fn build_xlog_data(wal_start: u64, wal_end: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(25 + payload.len());
    out.push(b'w');
    out.extend_from_slice(&wal_start.to_be_bytes());
    out.extend_from_slice(&wal_end.to_be_bytes());
    out.extend_from_slice(&0i64.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_pgoutput_relation(rel_id: u32) -> Vec<u8> {
    let mut r = vec![b'R'];
    r.extend_from_slice(&rel_id.to_be_bytes());
    r.extend_from_slice(b"public\0events\0");
    r.push(b'd');
    r.extend_from_slice(&2u16.to_be_bytes());
    r.push(1);
    r.extend_from_slice(b"id\0");
    r.extend_from_slice(&20u32.to_be_bytes());
    r.extend_from_slice(&(-1i32).to_be_bytes());
    r.push(0);
    r.extend_from_slice(b"label\0");
    r.extend_from_slice(&25u32.to_be_bytes());
    r.extend_from_slice(&(-1i32).to_be_bytes());
    r
}

fn build_pgoutput_tx(rel_id: u32, id: &str, label: &str, end_lsn: u64) -> Vec<Vec<u8>> {
    let mut b = vec![b'B'];
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&1_000_000i64.to_be_bytes());
    b.extend_from_slice(&10u32.to_be_bytes());

    let mut i = vec![b'I'];
    i.extend_from_slice(&rel_id.to_be_bytes());
    i.push(b'N');
    i.extend_from_slice(&2u16.to_be_bytes());
    i.push(b't');
    i.extend_from_slice(&(id.len() as i32).to_be_bytes());
    i.extend_from_slice(id.as_bytes());
    i.push(b't');
    i.extend_from_slice(&(label.len() as i32).to_be_bytes());
    i.extend_from_slice(label.as_bytes());

    let mut c = vec![b'C', 0];
    c.extend_from_slice(&end_lsn.to_be_bytes());
    c.extend_from_slice(&end_lsn.to_be_bytes());
    c.extend_from_slice(&1_000_000i64.to_be_bytes());

    vec![b, i, c]
}

#[test]
fn test_02_mock_pg_two_phase_flush_before_ack_failover_reconnect_and_security_guards() {
    let dir = temp_dir("mock_chaos");

    // --- Part A: Security Guards (SSRF, SQL Injection, SecretString Redaction) ---
    {
        let mut cfg_ssrf = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "top_secret_pg_pw_999",
            "valid_slot",
            "valid_pub",
            dir.join("ssrf.pgcd"),
        );
        cfg_ssrf.pg_tls_mode = PgTlsMode::Disable;
        // Debug formatting MUST NEVER leak pg_password!
        let dbg = format!("{cfg_ssrf:?}");
        assert!(!dbg.contains("top_secret_pg_pw_999"), "SecretString leaked in Debug!");
        assert!(dbg.contains("[REDACTED]"));

        // Default NetworkEndpointPolicy blocks loopback/private SSRF!
        let db_tmp = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_ssrf"))).unwrap());
        let runner = PgMirrorRunner::new(cfg_ssrf, Arc::new(LocalTrajectDbSink::new(db_tmp))).unwrap();
        let err = runner.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "expected SSRF PermissionDenied on 127.0.0.1 by default, got {err:?}"
        );

        // SQL injection in slot_name / publication_name / table name MUST fail validation!
        let mut bad_slot = PgMirrorConfig::new(
            "127.0.0.1",
            5432,
            "postgres",
            "u",
            "p",
            "bad; DROP TABLE x",
            "pub1",
            dir.join("bad.pgcd"),
        );
        assert!(bad_slot.validate().is_err());
        bad_slot.slot_name = "good_slot".into();
        bad_slot.publication_name = "bad\"pub".into();
        assert!(bad_slot.validate().is_err());
        bad_slot.publication_name = "good_pub".into();
        bad_slot.tables = vec!["public.ok; --".into()];
        assert!(bad_slot.validate().is_err());
    }

    // --- Part B: Two-Phase Flush-Before-ACK + Failover Reconnect Chaos ---
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let pg_port = listener.local_addr().unwrap().port();
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);
    let slot_created = Arc::new(AtomicBool::new(false));
    let slot_created_bg = Arc::clone(&slot_created);
    let repl_sessions = Arc::new(AtomicUsize::new(0));
    let repl_sessions_bg = Arc::clone(&repl_sessions);
    let acked_lsns: Arc<Mutex<Vec<(usize, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let acked_lsns_bg = Arc::clone(&acked_lsns);

    let srv_thread = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    let slot_c = Arc::clone(&slot_created_bg);
                    let repl_s = Arc::clone(&repl_sessions_bg);
                    let acks = Arc::clone(&acked_lsns_bg);
                    let stop_c = Arc::clone(&stop_srv_bg);
                    thread::spawn(move || {
                        let Ok(_startup) = read_pg_startup(&mut s) else {
                            return;
                        };
                        // AuthenticationOk + ReadyForQuery
                        if write_pg_msg(&mut s, b'R', &0i32.to_be_bytes()).is_err()
                            || write_pg_msg(&mut s, b'Z', b"I").is_err()
                        {
                            return;
                        }
                        while !stop_c.load(Ordering::Acquire) {
                            let Ok((tag, payload)) = read_pg_frontend_msg(&mut s) else {
                                break;
                            };
                            if tag == b'X' {
                                break;
                            }
                            if tag != b'Q' {
                                continue;
                            }
                            let sql = String::from_utf8_lossy(&payload)
                                .trim_end_matches('\0')
                                .to_string();
                            if sql == "SHOW wal_level" {
                                let _ = send_simple_rows(&mut s, &["wal_level"], &[vec![Some("logical")]], "SHOW");
                            } else if sql.contains("FROM pg_publication WHERE") {
                                let _ = send_simple_rows(&mut s, &["pubname"], &[vec![Some("chaos_pub")]], "SELECT 1");
                            } else if sql.contains("FROM pg_replication_slots") {
                                if slot_c.load(Ordering::Acquire) {
                                    let _ = send_simple_rows(&mut s, &["slot_name"], &[vec![Some("chaos_slot")]], "SELECT 1");
                                } else {
                                    let _ = send_simple_rows(&mut s, &["slot_name"], &[], "SELECT 0");
                                }
                            } else if sql.contains("pg_current_wal_lsn") {
                                let _ = send_simple_rows(
                                    &mut s,
                                    &["pg_current_wal_lsn"],
                                    &[vec![Some("0/100")]],
                                    "SELECT 1",
                                );
                            } else if sql == "IDENTIFY_SYSTEM" {
                                let _ = send_simple_rows(
                                    &mut s,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("sys-999"), Some("1"), Some("0/100"), Some("postgres")]],
                                    "IDENTIFY_SYSTEM",
                                );
                            } else if sql.starts_with("CREATE_REPLICATION_SLOT") {
                                slot_c.store(true, Ordering::Release);
                                let _ = send_simple_rows(
                                    &mut s,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![Some("chaos_slot"), Some("0/100"), Some("snap-01"), Some("pgoutput")]],
                                    "CREATE_REPLICATION_SLOT",
                                );
                            } else if sql.starts_with("BEGIN TRANSACTION")
                                || sql.starts_with("SET TRANSACTION SNAPSHOT")
                                || sql.starts_with("SET ")
                                || sql == "COMMIT"
                            {
                                let _ = write_pg_msg(&mut s, b'C', b"OK\0");
                                let _ = write_pg_msg(&mut s, b'Z', b"I");
                            } else if sql.contains("FROM pg_attribute") {
                                let _ = send_simple_rows(
                                    &mut s,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("label"), Some("25"), Some("t")],
                                    ],
                                    "SELECT 2",
                                );
                            } else if sql.contains("FROM pg_index") {
                                let _ = send_simple_rows(&mut s, &["attname"], &[vec![Some("id")]], "SELECT 1");
                            } else if sql.starts_with("COPY ") {
                                let _ = write_pg_msg(&mut s, b'H', &[0, 0, 2, 0, 0, 0, 0]);
                                let _ = write_pg_msg(&mut s, b'd', b"1\tsnapshot-row\n");
                                let _ = write_pg_msg(&mut s, b'c', &[]);
                                let _ = write_pg_msg(&mut s, b'C', b"COPY 1\0");
                                let _ = write_pg_msg(&mut s, b'Z', b"I");
                            } else if sql.starts_with("START_REPLICATION") {
                                let attempt = repl_s.fetch_add(1, Ordering::AcqRel) + 1;
                                // CopyBothResponse ('W')
                                let _ = write_pg_msg(&mut s, b'W', &[0, 0, 0]);
                                // Send Relation + TX @ LSN 0x200
                                let rel = build_pgoutput_relation(16384);
                                let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x110, 0x200, &rel));
                                for msg in build_pgoutput_tx(16384, "2", "tx-at-0x200", 0x200) {
                                    let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x120, 0x200, &msg));
                                }
                                if attempt == 1 {
                                    // Send keepalive requesting reply AFTER the failing sink attempt;
                                    // the runner MUST error before sending StandbyStatusUpdate(0x200)!
                                    let mut ka = vec![b'k'];
                                    ka.extend_from_slice(&0x200u64.to_be_bytes());
                                    ka.extend_from_slice(&0i64.to_be_bytes());
                                    ka.push(1);
                                    let _ = write_pg_msg(&mut s, b'd', &ka);
                                    // Wait briefly to capture any erroneous ACK on attempt 1 (must NOT receive ANY ACK!)
                                    let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                                    if let Ok((b'd', body)) = read_pg_frontend_msg(&mut s)
                                        && body.len() >= 17
                                        && body[0] == b'r'
                                    {
                                        let flush = u64::from_be_bytes(body[9..17].try_into().unwrap());
                                        acks.lock().unwrap().push((attempt, flush));
                                    }
                                    break;
                                } else {
                                    // Attempt 2 (after reconnect!): replay TX @ 0x200 + new TX @ 0x300!
                                    for msg in build_pgoutput_tx(16384, "3", "tx-at-0x300", 0x300) {
                                        let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x220, 0x300, &msg));
                                    }
                                    // Read StandbyStatusUpdate ACKs until we observe 0x300
                                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                                    while !stop_c.load(Ordering::Acquire) {
                                        match read_pg_frontend_msg(&mut s) {
                                            Ok((b'd', body)) if body.len() >= 17 && body[0] == b'r' => {
                                                let flush = u64::from_be_bytes(body[9..17].try_into().unwrap());
                                                acks.lock().unwrap().push((attempt, flush));
                                                if flush >= 0x300 {
                                                    break;
                                                }
                                            }
                                            _ => break,
                                        }
                                    }
                                    let _ = write_pg_msg(&mut s, b'c', &[]);
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb_chaos"))).unwrap());
    // Fail the FIRST WAL insert (the snapshot insert runs first and succeeds; fail_next_inserts is
    // armed right after snapshot? Even simpler: let snapshot succeed by failing 1 insert only when
    // table already has 1 row, OR set fail_next_inserts=1 -> attempt 1 fails snapshot? No, let's
    // fail the 2nd insert (i.e. the WAL tx @ 0x200) cleanly!)
    let sink = Arc::new(FlakySinkWrapper {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        fail_next_inserts: AtomicUsize::new(0),
    });

    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg_port,
        "postgres",
        "pg",
        "pw",
        "chaos_slot",
        "chaos_pub",
        dir.join("chaos.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.events".into()];
    cfg.flush_interval = Duration::from_millis(30);
    cfg.reconnect_base_delay = Duration::from_millis(80);
    cfg.reconnect_max_delay = Duration::from_millis(200);

    // Pre-seed checkpoint with snapshot_complete=true at 0x100 so attempt 1 goes straight into WAL
    // streaming AND hits the injected sink outage on TX @ 0x200!
    db.query("CREATE TABLE IF NOT EXISTS `events` (`id` Int64, `label` Nullable(String), `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)").unwrap();
    slot_created.store(true, Ordering::Release);
    let init_ck = PgMirrorCheckpoint {
        slot_name: "chaos_slot".into(),
        publication_name: "chaos_pub".into(),
        system_id: "sys-999".into(),
        timeline_id: 1,
        snapshot_complete: true,
        snapshot_consistent_lsn: 0x100,
        confirmed_flush_lsn: 0x100,
        tables: {
            let mut m = BTreeMap::new();
            m.insert(
                "public.events".into(),
                trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
                    schema: "public".into(),
                    pg_table: "events".into(),
                    target_table: "events".into(),
                    pk_columns: vec!["id".into()],
                    columns: vec![("id".into(), 20, false), ("label".into(), 25, true)],
                    snapshot_completed: true,
                    snapshot_rows: 0,
                },
            );
            m
        },
        ..PgMirrorCheckpoint::default()
    };
    init_ck.save(&cfg.checkpoint_path, None, None).unwrap();

    // Inject transient sink failure on the FIRST WAL commit (`0x200`)!
    sink.fail_next_inserts.store(1, Ordering::Release);

    let runner = Arc::new(PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let sh_bg = Arc::clone(&shutdown);
    let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));

    // Wait for reconnect + replay of 0x200 + commit of 0x300!
    wait_until(Duration::from_secs(8), "reconnect and commit 0x200 & 0x300", || {
        metrics.confirmed_flush_lsn.load(Ordering::Acquire) >= 0x300
    });

    shutdown.store(true, Ordering::Release);
    stop_srv.store(true, Ordering::Release);
    worker.join().unwrap().unwrap();
    srv_thread.join().unwrap();

    // Verify reconnect happened AND Two-Phase Flush-Before-ACK held!
    assert!(
        repl_sessions.load(Ordering::Acquire) >= 2,
        "expected >= 2 replication sessions (initial fail + auto-reconnect)"
    );
    assert!(
        metrics.reconnects_total.load(Ordering::Relaxed) >= 1,
        "expected reconnects_total >= 1"
    );
    let acks = acked_lsns.lock().unwrap().clone();
    assert!(
        !acks.iter().any(|&(att, lsn)| att == 1 && lsn >= 0x200),
        "Two-Phase Flush-Before-ACK VIOLATED: attempt 1 sent StandbyStatusUpdate(>=0x200) despite failed sink! acks={acks:?}"
    );
    assert!(
        acks.iter().any(|&(att, lsn)| att >= 2 && lsn == 0x300),
        "expected PG server to receive StandbyStatusUpdate(0x300) after durable flush on reconnect, got {acks:?}"
    );
    let res = db
        .query("SELECT id, label FROM events FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
        .unwrap();
    assert_eq!(res.rows.len(), 2, "expected exactly 2 deduplicated rows (id=2, id=3)");
    assert_eq!(res.rows[0][0], JsonValue::Int(2));
    assert_eq!(res.rows[0][1], JsonValue::String("tx-at-0x200".into()));
    assert_eq!(res.rows[1][0], JsonValue::Int(3));
    assert_eq!(res.rows[1][1], JsonValue::String("tx-at-0x300".into()));

    // Verify durable checkpoint advanced monotonically to 0x300
    let final_ck = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
        .unwrap()
        .unwrap();
    assert_eq!(final_ck.confirmed_flush_lsn, 0x300);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_03_live_pg17_redteam_regressions_toast_pk_change_same_tx_numeric_generated_and_mid_snapshot_reset()
{
    let dir = temp_dir("live_pg17_rt");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            let _ = fs::remove_dir_all(&dir);
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_03_live_pg17_redteam_regressions: local `postgres`/`initdb` not found");
        return;
    };

    // Setup tables testing:
    //  - NUMERIC(38, 12) lossless precision
    //  - GENERATED ALWAYS AS (...) STORED rejected when unpublished and excluded cleanly via a PG 15+ publication column list
    //  - SET STORAGE EXTERNAL 36 KiB TOAST for same-TX INSERT+UPDATE 'u' & PK-change + 'u' TOAST
    //  - Two-table mid-snapshot crash recovery (t_alpha + t_beta)
    //  - Keyless table & cross-schema collision fail-closed guards
    pg.exec_sql(
        r#"
        CREATE TABLE rt_ledger (
            id BIGINT PRIMARY KEY,
            amount NUMERIC(38, 12) NOT NULL,
            status TEXT NOT NULL,
            computed_tag TEXT GENERATED ALWAYS AS (status || '_gen') STORED,
            big_blob TEXT
        );
        ALTER TABLE rt_ledger ALTER COLUMN big_blob SET STORAGE EXTERNAL;

        CREATE TABLE rt_alpha (id BIGINT PRIMARY KEY, val TEXT);
        CREATE TABLE rt_beta  (id BIGINT PRIMARY KEY, val TEXT);
        INSERT INTO rt_alpha VALUES (1, 'a1'), (2, 'a2');
        INSERT INTO rt_beta  VALUES (1, 'b1'), (2, 'b2');

        CREATE TABLE rt_keyless (x TEXT);
        CREATE SCHEMA s1;
        CREATE SCHEMA s2;
        CREATE TABLE s1.dup_tbl (id BIGINT PRIMARY KEY, v TEXT);
        CREATE TABLE s2.dup_tbl (id BIGINT PRIMARY KEY, v TEXT);

        CREATE PUBLICATION rt_pub_gencol_unlisted FOR TABLE rt_ledger;
        CREATE PUBLICATION rt_pub FOR TABLE rt_ledger (id, amount, status, big_blob), rt_alpha, rt_beta;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb_rt"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let make_cfg = |slot: &str, pub_name: &str, tables: Vec<String>, ck: PathBuf| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            slot,
            pub_name,
            ck,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = tables;
        cfg.flush_interval = Duration::from_millis(50);
        cfg
    };

    // --- Guard 1 (P0-6): Keyless table without REPLICA IDENTITY index MUST fail closed! ---
    {
        let mut cfg = make_cfg(
            "rt_slot_keyless",
            "rt_pub_keyless",
            vec!["public.rt_keyless".into()],
            dir.join("keyless.pgcd"),
        );
        cfg.auto_create_publication = true;
        let r = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();
        let err = r.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(_)) && err.to_string().contains("no PRIMARY KEY"),
            "expected keyless table fail-closed InvalidArgument, got {err:?}"
        );
    }

    // --- Guard 1b: Unpublished STORED generated column without column list MUST fail closed! ---
    {
        let cfg = make_cfg(
            "rt_slot_gencol",
            "rt_pub_gencol_unlisted",
            vec![],
            dir.join("gencol.pgcd"),
        );
        let r = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();
        let err = r.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(_))
                && err.to_string().contains("rt_ledger")
                && err.to_string().contains("computed_tag"),
            "expected unpublished generated column fail-closed InvalidArgument, got {err:?}"
        );
    }

    // --- Guard 2 (P0-6): Cross-schema destination table collision MUST fail closed! ---
    {
        let mut cfg = make_cfg(
            "rt_slot_coll",
            "rt_pub_coll",
            vec!["s1.dup_tbl".into(), "s2.dup_tbl".into()],
            dir.join("coll.pgcd"),
        );
        cfg.auto_create_publication = true;
        let r = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();
        let err = r.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(_)) && err.to_string().contains("collision"),
            "expected cross-schema collision InvalidArgument, got {err:?}"
        );
    }

    // --- Guard 3 (P0-1): Mid-snapshot crash idempotent reset (stale slot + partial Table 1 + concurrent writes) ---
    {
        // Simulate a crashed prior mirror:
        //  1) Slot already exists in PG
        //  2) `rt_alpha` was partially populated with stale/extra zombie row (id=999)
        //  3) Checkpoint has `snapshot_complete = false` with `rt_alpha` marked completed
        //  4) Concurrent PG writes mutate `rt_alpha` and delete a row in `rt_beta` before restart!
        pg.exec_sql("SELECT pg_create_logical_replication_slot('rt_slot_main', 'pgoutput');");
        db.query("CREATE TABLE IF NOT EXISTS `rt_alpha` (`id` Int64, `val` Nullable(String), `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)").unwrap();
        db.query("INSERT INTO `rt_alpha` (`id`, `val`, `_peerdb_version`, `_peerdb_is_deleted`, `_peerdb_synced_at`) VALUES (999, 'zombie-before-crash', 1, 0, '')").unwrap();

        let partial_ck = PgMirrorCheckpoint {
            slot_name: "rt_slot_main".into(),
            publication_name: "rt_pub".into(),
            snapshot_complete: false,
            snapshot_consistent_lsn: 0x100,
            confirmed_flush_lsn: 0x100,
            tables: {
                let mut m = std::collections::BTreeMap::new();
                m.insert(
                    "public.rt_alpha".into(),
                    trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
                        schema: "public".into(),
                        pg_table: "rt_alpha".into(),
                        target_table: "rt_alpha".into(),
                        pk_columns: vec!["id".into()],
                        columns: vec![("id".into(), 20, false), ("val".into(), 25, true)],
                        snapshot_completed: true,
                        snapshot_rows: 1,
                    },
                );
                m
            },
            ..PgMirrorCheckpoint::default()
        };
        let ck_path = dir.join("rt_main.pgcd");
        partial_ck.save(&ck_path, None, None).unwrap();

        // Mutate both tables in PG before restart!
        pg.exec_sql("UPDATE rt_alpha SET val = 'a1-mutated' WHERE id = 1;");
        pg.exec_sql("DELETE FROM rt_beta WHERE id = 2;");

        let cfg = make_cfg("rt_slot_main", "rt_pub", vec![], ck_path.clone());
        let runner = Arc::new(PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap());
        let metrics = runner.metrics();
        let shutdown = Arc::new(AtomicBool::new(false));
        let r_bg = Arc::clone(&runner);
        let sh_bg = Arc::clone(&shutdown);
        let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));

        wait_until(Duration::from_secs(10), "mid-snapshot reset completed", || {
            metrics.ready.load(Ordering::Acquire) && metrics.snapshot_complete.load(Ordering::Acquire)
        });

        // Verify zombie row id=999 is GONE and both tables match PG!
        let alpha = db
            .query("SELECT id, val FROM rt_alpha FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
            .unwrap();
        assert_eq!(alpha.rows.len(), 2, "zombie row must be wiped by the idempotent mid-snapshot reset: {:?}", alpha.rows);
        assert_eq!(alpha.rows[0][1], JsonValue::String("a1-mutated".into()));
        let beta = db
            .query("SELECT id, val FROM rt_beta FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
            .unwrap();
        assert_eq!(beta.rows.len(), 1);
        assert_eq!(beta.rows[0][0], JsonValue::Int(1));

        // --- Guard 4 (P0-3 + P0-2 + P1-3): Same-TX INSERT + UPDATE with unchanged `'u'` TOAST,
        //     PK-changing UPDATE with unchanged `'u'` TOAST, lossless NUMERIC(38,12), and generated col! ---
        let exact_decimal = "12345678901234567890.123456789012";
        let toast_36k = "T".repeat(36 * 1024);
        // Single PG transaction: INSERT 36 KiB TOAST row + UPDATE non-TOAST column in the SAME TX!
        pg.exec_sql(&format!(
            "BEGIN; \
             INSERT INTO rt_ledger (id, amount, status, big_blob) VALUES (10, {exact_decimal}, 'init', '{toast_36k}'); \
             UPDATE rt_ledger SET status = 'same_tx_updated' WHERE id = 10; \
             COMMIT;"
        ));
        wait_until(Duration::from_secs(10), "same-TX INSERT+UPDATE TOAST hydrated", || {
            db.query("SELECT status FROM rt_ledger FINAL WHERE id = 10 AND _peerdb_is_deleted = 0")
                .map(|r| r.rows.first().and_then(|x| x[0].as_str()) == Some("same_tx_updated"))
                .unwrap_or(false)
        });
        let r10 = db
            .query("SELECT amount, status, big_blob FROM rt_ledger FINAL WHERE id = 10 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(r10.rows.len(), 1);
        assert_eq!(
            r10.rows[0][0],
            JsonValue::String(exact_decimal.into()),
            "NUMERIC(38,12) MUST be preserved losslessly without float64 rounding!"
        );
        assert_eq!(
            r10.rows[0][2].as_str().map(str::len),
            Some(36 * 1024),
            "Same-TX INSERT -> UPDATE unchanged TOAST MUST NOT be clobbered to NULL!"
        );

        // Now perform a PK-CHANGING UPDATE while leaving the 36 KiB TOAST column UNCHANGED (`'u'`)!
        pg.exec_sql("UPDATE rt_ledger SET id = 100, status = 'pk_moved_with_toast' WHERE id = 10;");
        wait_until(Duration::from_secs(10), "PK-change + unchanged TOAST hydrated from old PK", || {
            db.query("SELECT status FROM rt_ledger FINAL WHERE id = 100 AND _peerdb_is_deleted = 0")
                .map(|r| r.rows.first().and_then(|x| x[0].as_str()) == Some("pk_moved_with_toast"))
                .unwrap_or(false)
        });
        let r_old = db
            .query("SELECT id FROM rt_ledger FINAL WHERE id = 10 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(r_old.rows.len(), 0, "old PK 10 must be tombstoned on PK-changing UPDATE");
        let r100 = db
            .query("SELECT amount, status, big_blob FROM rt_ledger FINAL WHERE id = 100 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(r100.rows.len(), 1);
        assert_eq!(r100.rows[0][0], JsonValue::String(exact_decimal.into()));
        assert_eq!(
            r100.rows[0][2].as_str().map(str::len),
            Some(36 * 1024),
            "PK-changing UPDATE with unchanged TOAST MUST hydrate 36 KiB blob from OLD PK!"
        );

        let reports = runner.verify_parity().unwrap();
        assert!(reports.iter().all(|r| r.matched), "parity reports: {reports:?}");

        shutdown.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
    }

    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_04_mock_pg_redteam_scram_bypass_cleartext_keepalive_truncate_replay_copydone_and_chunked_http()
{
    let dir = temp_dir("mock_rt");

    // --- Part A (P0-7): SCRAM-SHA-256 skipping SASLFinal MUST fail closed! ---
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = read_pg_startup(&mut s);
                // Offer SCRAM-SHA-256 (code 10)
                let mut auth10 = 10i32.to_be_bytes().to_vec();
                auth10.extend_from_slice(b"SCRAM-SHA-256\0\0");
                let _ = write_pg_msg(&mut s, b'R', &auth10);
                // Read client-first SASLInitialResponse
                let _ = read_pg_frontend_msg(&mut s);
                // Bypass SASLContinue + SASLFinal and forge AuthenticationOk (0) + ReadyForQuery!
                let _ = write_pg_msg(&mut s, b'R', &0i32.to_be_bytes());
                let _ = write_pg_msg(&mut s, b'Z', b"I");
            }
        });
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            port,
            "postgres",
            "u",
            "pw",
            "s1",
            "p1",
            dir.join("scram.pgcd"),
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let err = trajectdb::streaming::pg_cdc::PgWireClient::connect(&cfg, false)
            .err()
            .expect("missing SASLFinal MUST fail closed");
        assert!(
            matches!(err, DbError::PermissionDenied(_)) && err.to_string().contains("SASLFinal"),
            "expected PermissionDenied mentioning SASLFinal, got {err:?}"
        );
        t.join().unwrap();
    }

    // --- Part B (P0-7): Cleartext password over plaintext TCP with PgTlsMode::Prefer MUST fail closed! ---
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                // Read 8-byte SSLRequest and reply 'N' (plaintext fallback)
                let mut ssl_req = [0u8; 8];
                let _ = s.read_exact(&mut ssl_req);
                let _ = s.write_all(b"N");
                let _ = s.flush();
                let _ = read_pg_startup(&mut s);
                // Demand AuthenticationCleartextPassword (3) over plaintext!
                let _ = write_pg_msg(&mut s, b'R', &3i32.to_be_bytes());
            }
        });
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            port,
            "postgres",
            "u",
            "pw",
            "s1",
            "p1",
            dir.join("cleartext.pgcd"),
        );
        cfg.pg_tls_mode = PgTlsMode::Prefer;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let err = trajectdb::streaming::pg_cdc::PgWireClient::connect(&cfg, false)
            .err()
            .expect("cleartext password on plaintext Prefer MUST fail closed");
        assert!(
            matches!(err, DbError::PermissionDenied(_)) && err.to_string().contains("cleartext"),
            "expected cleartext PermissionDenied, got {err:?}"
        );
        t.join().unwrap();
    }

    // --- Part C (P0-3): RemoteHttpTrajectDbSink handles 100 Continue + Transfer-Encoding: chunked
    //     returning a 40 KiB TOAST row cleanly! ---
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let big_toast = "Z".repeat(40 * 1024);
        let big_toast_srv = big_toast.clone();
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                // Read full HTTP request headers + Content-Length body before responding so Linux
                // never sends TCP RST on close due to unread bytes in the kernel recv buffer!
                let mut req_bytes = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                while expected_total.is_none_or(|want| req_bytes.len() < want) {
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_bytes.extend_from_slice(&tmp[..n]);
                            if expected_total.is_none()
                                && let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let head = String::from_utf8_lossy(&req_bytes[..pos]);
                                let cl: usize = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.trim()
                                            .eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                expected_total = Some(pos + 4 + cl);
                            }
                        }
                    }
                }
                let json_line = format!("{{\"id\":7,\"blob\":\"{big_toast_srv}\"}}\n");
                let mid = json_line.len() / 2;
                let c1 = &json_line.as_bytes()[..mid];
                let c2 = &json_line.as_bytes()[mid..];
                let mut resp = Vec::new();
                resp.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                resp.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n",
                );
                resp.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
                resp.extend_from_slice(c1);
                resp.extend_from_slice(b"\r\n");
                resp.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
                resp.extend_from_slice(c2);
                resp.extend_from_slice(b"\r\n0\r\n\r\n");
                let _ = s.write_all(&resp);
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 256];
                while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
            }
        });
        let sink = RemoteHttpTrajectDbSink::from_url(
            &format!("http://127.0.0.1:{port}"),
            Some("valid_key".into()),
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap();
        // Also verify CRLF header injection is rejected!
        assert!(RemoteHttpTrajectDbSink::from_url(
            &format!("http://127.0.0.1:{port}"),
            Some("bad\r\nX-Injected: 1".into()),
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .is_err());

        let row = sink
            .fetch_latest_row_by_pk("events", &[("id".into(), JsonValue::Int(7))])
            .unwrap()
            .expect("expected hydrated row from chunked HTTP response");
        assert_eq!(row.get("blob").and_then(|v| v.as_str()), Some(big_toast.as_str()));
        t.join().unwrap();
    }

    // --- Part D (P0-5 + P1-1 + P1-3): Keepalive NEVER advances confirmed_flush_lsn, confirmed
    //     TRUNCATE replay is skipped, and CopyDone triggers auto-reconnect! ---
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_srv);
        let repl_attempt = Arc::new(AtomicUsize::new(0));
        let repl_bg = Arc::clone(&repl_attempt);
        let acks: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let acks_bg = Arc::clone(&acks);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                        let repl_c = Arc::clone(&repl_bg);
                        let acks_c = Arc::clone(&acks_bg);
                        let stop_c = Arc::clone(&stop_bg);
                        thread::spawn(move || {
                            if read_pg_startup(&mut s).is_err() {
                                return;
                            }
                            if write_pg_msg(&mut s, b'R', &0i32.to_be_bytes()).is_err()
                                || write_pg_msg(&mut s, b'Z', b"I").is_err()
                            {
                                return;
                            }
                            while !stop_c.load(Ordering::Acquire) {
                                let Ok((tag, payload)) = read_pg_frontend_msg(&mut s) else {
                                    break;
                                };
                                if tag == b'X' {
                                    break;
                                }
                                if tag != b'Q' {
                                    continue;
                                }
                                let sql = String::from_utf8_lossy(&payload)
                                    .trim_end_matches('\0')
                                    .to_string();
                                if sql.starts_with("SET ") {
                                    let _ = write_pg_msg(&mut s, b'C', b"SET\0");
                                    let _ = write_pg_msg(&mut s, b'Z', b"I");
                                } else if sql == "SHOW wal_level" {
                                    let _ = send_simple_rows(&mut s, &["wal_level"], &[vec![Some("logical")]], "SHOW");
                                } else if sql.contains("FROM pg_publication WHERE") {
                                    let _ = send_simple_rows(&mut s, &["pubname"], &[vec![Some("rt_pub")]], "SELECT 1");
                                } else if sql.contains("FROM pg_replication_slots") {
                                    let _ = send_simple_rows(&mut s, &["slot_name"], &[vec![Some("rt_slot")]], "SELECT 1");
                                } else if sql.contains("pg_current_wal_lsn") {
                                    let _ = send_simple_rows(
                                        &mut s,
                                        &["pg_current_wal_lsn"],
                                        &[vec![Some("0/100")]],
                                        "SELECT 1",
                                    );
                                } else if sql == "IDENTIFY_SYSTEM" {
                                    let _ = send_simple_rows(
                                        &mut s,
                                        &["systemid", "timeline", "xlogpos", "dbname"],
                                        &[vec![Some("sys-rt"), Some("1"), Some("0/100"), Some("postgres")]],
                                        "IDENTIFY_SYSTEM",
                                    );
                                } else if sql.contains("FROM pg_attribute") {
                                    let _ = send_simple_rows(
                                        &mut s,
                                        &["attname", "atttypid", "nullable"],
                                        &[
                                            vec![Some("id"), Some("20"), Some("f")],
                                            vec![Some("label"), Some("25"), Some("t")],
                                        ],
                                        "SELECT 2",
                                    );
                                } else if sql.contains("FROM pg_index") {
                                    let _ = send_simple_rows(&mut s, &["attname"], &[vec![Some("id")]], "SELECT 1");
                                } else if sql.starts_with("START_REPLICATION") {
                                    let attempt = repl_c.fetch_add(1, Ordering::AcqRel) + 1;
                                    let _ = write_pg_msg(&mut s, b'W', &[0, 0, 0]);
                                    let rel = build_pgoutput_relation(16384);
                                    let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x100, 0x100, &rel));
                                    if attempt == 1 {
                                        // 1) Replay an already-confirmed TRUNCATE TX at end_lsn = 0x100 (<= confirmed 0x100)!
                                        let mut b = vec![b'B'];
                                        b.extend_from_slice(&0x100u64.to_be_bytes());
                                        b.extend_from_slice(&0i64.to_be_bytes());
                                        b.extend_from_slice(&1u32.to_be_bytes());
                                        let mut tr = vec![b'T'];
                                        tr.extend_from_slice(&1u32.to_be_bytes());
                                        tr.push(0);
                                        tr.extend_from_slice(&16384u32.to_be_bytes());
                                        let mut c = vec![b'C', 0];
                                        c.extend_from_slice(&0x100u64.to_be_bytes());
                                        c.extend_from_slice(&0x100u64.to_be_bytes());
                                        c.extend_from_slice(&0i64.to_be_bytes());
                                        for m in [b, tr, c] {
                                            let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x90, 0x100, &m));
                                        }
                                        // 2) Open an uncommitted TX (Begin xid=99) and send Keepalive with
                                        //    wal_end=0x9000, reply_requested=true! While a TX is in flight,
                                        //    mirror MUST NOT advance confirmed_flush_lsn to 0x9000!
                                        let mut b2 = vec![b'B'];
                                        b2.extend_from_slice(&0x200u64.to_be_bytes());
                                        b2.extend_from_slice(&0i64.to_be_bytes());
                                        b2.extend_from_slice(&99u32.to_be_bytes());
                                        let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x180, 0x200, &b2));
                                        let mut ka = vec![b'k'];
                                        ka.extend_from_slice(&0x9000u64.to_be_bytes());
                                        ka.extend_from_slice(&0i64.to_be_bytes());
                                        ka.push(1);
                                        let _ = write_pg_msg(&mut s, b'd', &ka);
                                        if let Ok((b'd', body)) = read_pg_frontend_msg(&mut s)
                                            && body.len() >= 17
                                            && body[0] == b'r'
                                        {
                                            let flush = u64::from_be_bytes(body[9..17].try_into().unwrap());
                                            acks_c.lock().unwrap().push(flush);
                                        }
                                        // 3) Send CopyDone ('c') to simulate PG switchover -> mirror MUST reconnect!
                                        let _ = write_pg_msg(&mut s, b'c', &[]);
                                        break;
                                    } else {
                                        // Session 2 (reconnected after CopyDone!): deliver TX @ 0x400!
                                        for m in build_pgoutput_tx(16384, "40", "after-copydone-reconnect", 0x400) {
                                            let _ = write_pg_msg(&mut s, b'd', &build_xlog_data(0x350, 0x400, &m));
                                        }
                                        while !stop_c.load(Ordering::Acquire) {
                                            match read_pg_frontend_msg(&mut s) {
                                                Ok((b'd', body)) if body.len() >= 17 && body[0] == b'r' => {
                                                    let flush = u64::from_be_bytes(body[9..17].try_into().unwrap());
                                                    acks_c.lock().unwrap().push(flush);
                                                    if flush >= 0x400 {
                                                        break;
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                        break;
                                    }
                                }
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb_rt_mock"))).unwrap());
        db.query("CREATE TABLE IF NOT EXISTS `events` (`id` Int64, `label` Nullable(String), `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)").unwrap();
        db.query("INSERT INTO `events` (`id`, `label`, `_peerdb_version`, `_peerdb_is_deleted`, `_peerdb_synced_at`) VALUES (1, 'preserved-row', 100, 0, '')").unwrap();

        let ck_path = dir.join("rt_mock.pgcd");
        let init_ck = PgMirrorCheckpoint {
            slot_name: "rt_slot".into(),
            publication_name: "rt_pub".into(),
            system_id: "sys-rt".into(),
            timeline_id: 1,
            snapshot_complete: true,
            snapshot_consistent_lsn: 0x100,
            confirmed_flush_lsn: 0x100,
            tables: {
                let mut m = BTreeMap::new();
                m.insert(
                    "public.events".into(),
                    trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
                        schema: "public".into(),
                        pg_table: "events".into(),
                        target_table: "events".into(),
                        pk_columns: vec!["id".into()],
                        columns: vec![("id".into(), 20, false), ("label".into(), 25, true)],
                        snapshot_completed: true,
                        snapshot_rows: 1,
                    },
                );
                m
            },
            ..PgMirrorCheckpoint::default()
        };
        init_ck.save(&ck_path, None, None).unwrap();

        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            port,
            "postgres",
            "pg",
            "pw",
            "rt_slot",
            "rt_pub",
            ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec!["public.events".into()];
        cfg.flush_interval = Duration::from_millis(30);
        cfg.reconnect_base_delay = Duration::from_millis(50);
        cfg.reconnect_max_delay = Duration::from_millis(150);

        let runner = Arc::new(PgMirrorRunner::new(cfg, Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)))).unwrap());
        let metrics = runner.metrics();
        let shutdown = Arc::new(AtomicBool::new(false));
        let r_bg = Arc::clone(&runner);
        let sh_bg = Arc::clone(&shutdown);
        let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));

        wait_until(Duration::from_secs(8), "reconnected after CopyDone and committed 0x400", || {
            metrics.confirmed_flush_lsn.load(Ordering::Acquire) >= 0x400
        });
        shutdown.store(true, Ordering::Release);
        stop_srv.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        srv.join().unwrap();

        let got_acks = acks.lock().unwrap().clone();
        assert!(
            !got_acks.contains(&0x9000),
            "Keepalive MUST NOT advance confirmed_flush_lsn to 0x9000! acks={got_acks:?}"
        );
        assert!(
            got_acks.contains(&0x100) && got_acks.contains(&0x400),
            "expected keepalive reply 0x100 and durable commit ACK 0x400, got {got_acks:?}"
        );
        assert!(repl_attempt.load(Ordering::Acquire) >= 2, "CopyDone MUST trigger reconnect");

        // Confirmed TRUNCATE replay at 0x100 MUST NOT have wiped id=1!
        let rows = db
            .query("SELECT id, label FROM events FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
            .unwrap();
        assert_eq!(rows.rows.len(), 2, "expected id=1 preserved + id=40 added: {:?}", rows.rows);
        assert_eq!(rows.rows[0][0], JsonValue::Int(1));
        assert_eq!(rows.rows[1][0], JsonValue::Int(40));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_05_live_pg17_replica_identity_full_mixed_case_http_utc_options_and_readonly_parity() {
    let dir = temp_dir("live_pg17_truth_audit");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            let _ = fs::remove_dir_all(&dir);
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!(
            "SKIPPING test_05_live_pg17_replica_identity_full_mixed_case_http_utc_options_and_readonly_parity: local postgres/initdb unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    // Pin NON-UTC / NON-ISO / NON-HEX database defaults to prove BOTH sql_conn AND repl_conn
    // (`options = "-c TimeZone=UTC -c DateStyle=ISO,MDY -c bytea_output=hex"`) deterministically
    // override server/database defaults during live WAL streaming!
    pg.exec_sql(
        r#"
        ALTER DATABASE postgres SET TimeZone = 'America/New_York';
        ALTER DATABASE postgres SET DateStyle = 'German, DMY';
        ALTER DATABASE postgres SET bytea_output = 'escape';

        CREATE TABLE ri_full_items (
            id BIGINT PRIMARY KEY,
            name TEXT NOT NULL,
            note TEXT,
            ts TIMESTAMPTZ NOT NULL,
            raw_bin BYTEA NOT NULL,
            big_blob TEXT
        );
        ALTER TABLE ri_full_items ALTER COLUMN big_blob SET STORAGE EXTERNAL;
        ALTER TABLE ri_full_items REPLICA IDENTITY FULL;

        CREATE TABLE "UserEvents" (
            id BIGINT PRIMARY KEY,
            "EventType" TEXT NOT NULL,
            note TEXT
        );

        INSERT INTO ri_full_items (id, name, note, ts, raw_bin, big_blob) VALUES
            (1, 'alpha-init', NULL, '2026-06-15 12:00:00+00', E'\\xdeadbeef', repeat('FULL_TOAST_', 3300)),
            (2, 'beta-init', 'has-note', '2026-06-15 13:00:00+00', E'\\x010203', 'small'),
            (3, 'gamma-del', NULL, '2026-06-15 14:00:00+00', E'\\x0a0b', 'to-delete');

        INSERT INTO "UserEvents" (id, "EventType", note) VALUES
            (1, 'Signup', 'snap-1'),
            (2, 'Login', NULL);
        "#,
    );

    // Real TrajectDB HTTP server with API key auth
    let mut db_cfg = DbConfig::new(dir.join("tdb_data"));
    db_cfg.api_keys = vec!["sk-truth-audit-live".into()];
    db_cfg.auth_required = true;
    let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
    let http_srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let target_url = format!("http://{}", http_srv.addr);

    let sink = Arc::new(
        RemoteHttpTrajectDbSink::from_url(
            &target_url,
            Some("sk-truth-audit-live".into()),
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap(),
    );

    // --- Regression Bug 5d: `verify_parity` MUST NEVER execute `CREATE PUBLICATION` even when
    //     `auto_create_publication = true`! ---
    {
        let mut ro_cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "ta_ro_slot",
            "ta_must_not_be_created_pub",
            dir.join("ro_parity.pgcd"),
        );
        ro_cfg.pg_tls_mode = PgTlsMode::Disable;
        ro_cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        ro_cfg.tables = vec!["public.ri_full_items".into()];
        ro_cfg.auto_create_publication = true;
        let ro_runner = PgMirrorRunner::new(ro_cfg, sink.clone()).unwrap();
        let err = ro_runner.verify_parity().unwrap_err();
        assert!(
            matches!(err, DbError::NotFound(_)),
            "expected NotFound when verify_parity runs against missing publication, got {err:?}"
        );
        let pub_cnt = pg.exec_sql(
            "SELECT COUNT(*) FROM pg_publication WHERE pubname = 'ta_must_not_be_created_pub';",
        );
        assert_eq!(
            pub_cnt.trim(),
            "0",
            "verify_parity MUST NOT create publications even with auto_create_publication=true!"
        );
    }

    // --- Regression Bug 5a: Mid-snapshot crash recovery executes `TRUNCATE TABLE IF EXISTS`
    //     over `RemoteHttpTrajectDbSink` without crashing when a table doesn't exist yet! ---
    let ck_path = dir.join("ta_main.pgcd");
    pg.exec_sql("SELECT pg_create_logical_replication_slot('ta_slot_1', 'pgoutput');");
    let crashed_ck = PgMirrorCheckpoint {
        slot_name: "ta_slot_1".into(),
        publication_name: "ta_pub_1".into(),
        snapshot_complete: false,
        snapshot_consistent_lsn: 0x100,
        confirmed_flush_lsn: 0x100,
        tables: {
            let mut m = BTreeMap::new();
            m.insert(
                "public.ghost_missing_table".into(),
                trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
                    schema: "public".into(),
                    pg_table: "ghost_missing_table".into(),
                    target_table: "ghost_missing_table".into(),
                    pk_columns: vec!["id".into()],
                    columns: vec![("id".into(), 20, false)],
                    snapshot_completed: false,
                    snapshot_rows: 0,
                },
            );
            m
        },
        ..PgMirrorCheckpoint::default()
    };
    crashed_ck.save(&ck_path, None, None).unwrap();

    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "ta_slot_1",
        "ta_pub_1",
        &ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec![
        "public.ri_full_items".into(),
        "public.UserEvents".into(),
    ];
    cfg.auto_create_publication = true;
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(300);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let (metrics_addr, metrics_handle) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "ta_slot_1".into(),
        "ta_pub_1".into(),
        Arc::clone(&metrics),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let r_bg = Arc::clone(&runner);
    let sh_bg = Arc::clone(&shutdown);
    let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));

    wait_until(Duration::from_secs(12), "mid-snapshot reset + snapshot readyz == 200", || {
        http_get(&metrics_addr, "/readyz?probe=k8s").0 == 200
            && metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // Verify snapshot rows for BOTH `ri_full_items` AND mixed-case `"UserEvents"`!
    let snap_full = db
        .query("SELECT id, name, note, ts, raw_bin FROM ri_full_items FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
        .unwrap();
    assert_eq!(snap_full.rows.len(), 3);
    assert_eq!(snap_full.rows[0][2], JsonValue::Null);
    assert_eq!(
        snap_full.rows[0][3],
        JsonValue::String("2026-06-15 12:00:00+00".into()),
        "snapshot TIMESTAMPTZ must be pinned to UTC ISO despite America/New_York & German DMY defaults"
    );
    assert_eq!(
        snap_full.rows[0][4],
        JsonValue::String("\\xdeadbeef".into()),
        "snapshot BYTEA must be pinned to hex despite bytea_output=escape default"
    );

    let snap_ue = db
        .query("SELECT id, `EventType`, note FROM `UserEvents` FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
        .unwrap();
    assert_eq!(snap_ue.rows.len(), 2, "mixed-case UserEvents snapshot over HTTP sink failed");
    assert_eq!(snap_ue.rows[0][1], JsonValue::String("Signup".into()));

    // --- Regression Bug 1 (CATASTROPHIC REPLICA IDENTITY FULL bug) + Bug 7 (repl_conn UTC/ISO/hex)
    //     + Bug 4 (mixed-case "UserEvents" live WAL over RemoteHttpTrajectDbSink)! ---
    // Update non-PK column on `ri_full_items` where `note IS NULL` AND 36 KiB TOAST is unchanged!
    // Before Bug 1 fix: `ensure_relation_schema` overwrote `pk_columns` with ALL columns, causing
    // EITHER a crash on `note IS NULL` OR silent row deletion via false PK-change tombstone!
    pg.exec_sql(
        r#"
        UPDATE ri_full_items
            SET name = 'alpha-updated-live',
                ts = '2026-06-16 15:30:00+00',
                raw_bin = E'\\xcafebabe'
            WHERE id = 1;
        UPDATE ri_full_items SET id = 20, name = 'beta-pk-moved' WHERE id = 2;
        DELETE FROM ri_full_items WHERE id = 3;
        INSERT INTO ri_full_items (id, name, note, ts, raw_bin, big_blob)
            VALUES (4, 'delta-wal', NULL, '2026-06-17 09:00:00+00', E'\\xfeedface', 'wal-blob');

        INSERT INTO "UserEvents" (id, "EventType", note) VALUES (3, 'Purchase', 'wal-mixed-case');
        UPDATE "UserEvents" SET "EventType" = 'SignupVerified', note = 'updated' WHERE id = 1;
        DELETE FROM "UserEvents" WHERE id = 2;
        "#,
    );

    wait_until(
        Duration::from_secs(10),
        "REPLICA IDENTITY FULL updates + mixed-case UserEvents WAL replicated",
        || {
            let ok_ri = db
                .query("SELECT id, name FROM ri_full_items FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
                .map(|r| {
                    let pairs: Vec<(i64, String)> = r
                        .rows
                        .iter()
                        .filter_map(|row| Some((row[0].as_i64()?, row[1].as_str()?.to_string())))
                        .collect();
                    pairs
                        == vec![
                            (1, "alpha-updated-live".into()),
                            (4, "delta-wal".into()),
                            (20, "beta-pk-moved".into()),
                        ]
                })
                .unwrap_or(false);
            let ok_ue = db
                .query("SELECT id, `EventType` FROM `UserEvents` FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
                .map(|r| {
                    let pairs: Vec<(i64, String)> = r
                        .rows
                        .iter()
                        .filter_map(|row| Some((row[0].as_i64()?, row[1].as_str()?.to_string())))
                        .collect();
                    pairs
                        == vec![
                            (1, "SignupVerified".into()),
                            (3, "Purchase".into()),
                        ]
                })
                .unwrap_or(false);
            ok_ri && ok_ue
        },
    );

    // Assert row 1 on REPLICA IDENTITY FULL table was UPDATED (NOT deleted!), kept note=NULL,
    // preserved its 36 KiB TOAST blob, AND received UTC/ISO/hex from repl_conn!
    let r1 = db
        .query("SELECT name, note, ts, raw_bin, big_blob FROM ri_full_items FINAL WHERE id = 1 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(r1.rows.len(), 1, "REPLICA IDENTITY FULL row id=1 MUST remain live after UPDATE!");
    assert_eq!(r1.rows[0][0], JsonValue::String("alpha-updated-live".into()));
    assert_eq!(r1.rows[0][1], JsonValue::Null);
    assert_eq!(
        r1.rows[0][2],
        JsonValue::String("2026-06-16 15:30:00+00".into()),
        "repl_conn WAL TIMESTAMPTZ must be UTC ISO despite non-UTC DB default"
    );
    assert_eq!(
        r1.rows[0][3],
        JsonValue::String("\\xcafebabe".into()),
        "repl_conn WAL BYTEA must be hex despite bytea_output=escape DB default"
    );
    assert_eq!(
        r1.rows[0][4],
        JsonValue::String("FULL_TOAST_".repeat(3300)),
        "REPLICA IDENTITY FULL unchanged 36 KiB TOAST payload must remain intact"
    );
    // Verify checkpoint pk_columns was NOT corrupted to all 6 columns!
    let ck_now = runner.checkpoint_snapshot().unwrap();
    assert_eq!(
        ck_now.tables["public.ri_full_items"].pk_columns,
        vec!["id"],
        "REPLICA IDENTITY FULL must NEVER overwrite pk_columns with all columns!"
    );

    // Also test case-insensitive HTTP INSERT INTO lowercase `userevents` resolves mixed-case `UserEvents`!
    let mut extra_row: CustomRow = BTreeMap::new();
    extra_row.insert("id".into(), JsonValue::Int(99));
    extra_row.insert("EventType".into(), JsonValue::String("LowercaseLookup".into()));
    extra_row.insert("note".into(), JsonValue::String("ci-ok".into()));
    extra_row.insert("_peerdb_version".into(), JsonValue::Int(1));
    extra_row.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
    extra_row.insert("_peerdb_synced_at".into(), JsonValue::String(String::new()));
    sink.insert_rows("userevents", vec![extra_row], "ci-mixed-case-test-1")
        .expect("case-insensitive HTTP INSERT into mixed-case UserEvents must succeed");

    // Verify Bug 8: `/metrics?query=1` & `/status?v=1` strip query strings & include all counters!
    let (mc, mb) = http_get(&metrics_addr, "/metrics?scrape=1");
    assert_eq!(mc, 200);
    assert!(mb.contains("trajectdb_pg_mirror_pk_changes_total{slot=\"ta_slot_1\"}"));
    let (sc, sb) = http_get(&metrics_addr, "/status?pretty=1");
    assert_eq!(sc, 200);
    let st_json = json::parse(&sb).unwrap();
    assert!(st_json.get("truncates_total").is_some());
    assert!(st_json.get("toast_hydrations_total").is_some());
    assert!(st_json.get("pk_changes_total").and_then(|v| v.as_i64()).unwrap_or(0) >= 1);
    assert!(st_json.get("keepalives_sent_total").is_some());

    // Exact parity across BOTH `ri_full_items` AND mixed-case `"UserEvents"`!
    let parity = runner.verify_parity().unwrap();
    assert_eq!(parity.len(), 2);
    for p in &parity {
        assert!(
            p.matched,
            "parity mismatch on {}.{}: pg={} vs trajectdb={}",
            p.schema, p.pg_table, p.pg_row_count, p.trajectdb_row_count
        );
    }

    shutdown.store(true, Ordering::Release);
    worker.join().unwrap().unwrap();
    metrics_handle.join().unwrap();
    http_srv.stop();
    drop(db);
    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_06_coordinator_tombstone_broadcast_x_ch_db_forwarding_and_remote_sink_409_writer_pref_strict_count()
{
    let dir = temp_dir("coord_and_sink_audit");

    // --- Part A: Real 2-Shard Coordinator (Bug 2 tombstone broadcast + X-ClickHouse-Database +
    //     Bug 4 mixed-case table over Coordinator) ---
    {
        let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
        let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();
        let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
        let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
        let ring =
            parse_shard_spec(&format!("0=http://{},1=http://{}", s0_srv.addr, s1_srv.addr))
                .unwrap();
        let coord =
            spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
        let coord_url = format!("http://{}", coord.addr);

        let sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            None,
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap();

        // 1. Create custom tables with non-PK `trace_id`:
        //    - `cdc_traced_events` (PeerDB `_peerdb_is_deleted`, integer PK)
        //    - `model_hub_cell` (Native `is_deleted`, UUID string PK + nullable `trace_id`)
        //    - Mixed-case `UserEvents`
        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `cdc_traced_events` (`id` Int64, `trace_id` Nullable(String), `status` String, `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)",
        )
        .unwrap();
        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `model_hub_cell` (`id` String, `trace_id` Nullable(String), `status` String, `_version` Int64 DEFAULT 0, `is_deleted` Int64 DEFAULT 0, `_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_version`, `is_deleted`) ORDER BY (`id`)",
        )
        .unwrap();
        sink.execute_ddl(
            "CREATE TABLE IF NOT EXISTS `UserEvents` (`id` Int64, `label` String, `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)",
        )
        .unwrap();

        // Insert 20 rows with distinct `trace_id`s so BOTH shard 0 AND shard 1 hold live rows!
        let mut peerdb_rows = Vec::new();
        let mut cell_rows = Vec::new();
        for i in 1..=20i64 {
            let mut r: CustomRow = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("trace_id".into(), JsonValue::String(format!("trace-key-{i:04}")));
            r.insert("status".into(), JsonValue::String("live".into()));
            r.insert("_peerdb_version".into(), JsonValue::Int(100));
            r.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
            r.insert("_peerdb_synced_at".into(), JsonValue::String(String::new()));
            peerdb_rows.push(r);

            let mut c: CustomRow = BTreeMap::new();
            c.insert("id".into(), JsonValue::String(format!("cell-uuid-{i:04}")));
            c.insert("trace_id".into(), JsonValue::String(format!("trace-key-{i:04}")));
            c.insert("status".into(), JsonValue::String("live".into()));
            c.insert("_version".into(), JsonValue::Int(100));
            c.insert("is_deleted".into(), JsonValue::Int(0));
            c.insert("_synced_at".into(), JsonValue::String(String::new()));
            cell_rows.push(c);
        }
        sink.insert_rows("cdc_traced_events", peerdb_rows, "coord-ins-1")
            .unwrap();
        sink.insert_rows("model_hub_cell", cell_rows, "coord-ins-2")
            .unwrap();

        let s0_before = s0_db
            .query("SELECT COUNT(*) FROM `cdc_traced_events` FINAL WHERE `_peerdb_is_deleted` = 0")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        let s1_before = s1_db
            .query("SELECT COUNT(*) FROM `cdc_traced_events` FINAL WHERE `_peerdb_is_deleted` = 0")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert!(
            s0_before > 0 && s1_before > 0,
            "expected rows distributed across BOTH shards (s0={s0_before}, s1={s1_before})"
        );
        assert_eq!(
            sink.count_live_rows("cdc_traced_events", "_peerdb_is_deleted")
                .unwrap(),
            20
        );
        assert_eq!(
            sink.count_live_rows("model_hub_cell", "is_deleted").unwrap(),
            20
        );

        // Now send CDC DELETE tombstones with `trace_id = NULL` (as PostgreSQL REPLICA IDENTITY
        // DEFAULT emits on DELETE!):
        //  - `_peerdb_is_deleted = 1` on `cdc_traced_events`
        //  - `is_deleted = 1` (for i=1..=10) AND `is_deleted = true` (for i=11..=20) on `model_hub_cell`
        let mut peerdb_tombstones = Vec::new();
        let mut cell_tombstones = Vec::new();
        for i in 1..=20i64 {
            let mut r: CustomRow = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("trace_id".into(), JsonValue::Null);
            r.insert("status".into(), JsonValue::String(String::new()));
            r.insert("_peerdb_version".into(), JsonValue::Int(200));
            r.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
            r.insert("_peerdb_synced_at".into(), JsonValue::String(String::new()));
            peerdb_tombstones.push(r);

            let mut c: CustomRow = BTreeMap::new();
            c.insert("id".into(), JsonValue::String(format!("cell-uuid-{i:04}")));
            c.insert("trace_id".into(), JsonValue::Null);
            c.insert("status".into(), JsonValue::String(String::new()));
            c.insert("_version".into(), JsonValue::Int(200));
            c.insert(
                "is_deleted".into(),
                if i <= 10 {
                    JsonValue::Int(1)
                } else {
                    JsonValue::Bool(true)
                },
            );
            c.insert("_synced_at".into(), JsonValue::String(String::new()));
            cell_tombstones.push(c);
        }
        sink.insert_rows("cdc_traced_events", peerdb_tombstones, "coord-del-1")
            .unwrap();
        sink.insert_rows("model_hub_cell", cell_tombstones, "coord-del-2")
            .unwrap();

        // ZERO zombie rows must remain on EITHER shard!
        assert_eq!(
            sink.count_live_rows("cdc_traced_events", "_peerdb_is_deleted")
                .unwrap(),
            0,
            "CDC DELETE tombstones with NULL trace_id must broadcast to ALL shards (no zombies!)"
        );
        assert_eq!(
            sink.count_live_rows("model_hub_cell", "is_deleted").unwrap(),
            0,
            "model_hub_cell DELETE tombstones with NULL trace_id must broadcast to ALL shards!"
        );

        // Mixed-case `"UserEvents"` over Coordinator!
        let mut ue_row: CustomRow = BTreeMap::new();
        ue_row.insert("id".into(), JsonValue::Int(7));
        ue_row.insert("label".into(), JsonValue::String("via-coord".into()));
        ue_row.insert("_peerdb_version".into(), JsonValue::Int(10));
        ue_row.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
        ue_row.insert("_peerdb_synced_at".into(), JsonValue::String(String::new()));
        sink.insert_rows("UserEvents", vec![ue_row.clone()], "coord-ue-1")
            .unwrap();
        assert_eq!(
            sink.count_live_rows("UserEvents", "_peerdb_is_deleted")
                .unwrap(),
            1
        );

        // `X-ClickHouse-Database` forwarding through Coordinator:
        //  - Nonexistent database returns 404 (proving header was forwarded to shards!)
        //  - A created database must resolve its own tables, not default.UserEvents.
        let bad_db_sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            None,
            Some("no_such_db_xyz".into()),
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap();
        let bad_err = bad_db_sink
            .count_live_rows("UserEvents", "_peerdb_is_deleted")
            .unwrap_err()
            .to_string();
        assert!(
            bad_err.contains("404") || bad_err.contains("does not exist"),
            "expected X-ClickHouse-Database to be forwarded through Coordinator and fail 404 for nonexistent DB, got: {bad_err}"
        );
        sink.execute_ddl("CREATE DATABASE IF NOT EXISTS analytics_db")
            .unwrap();
        let good_db_sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            None,
            Some("analytics_db".into()),
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap();
        assert!(good_db_sink.count_live_rows("UserEvents", "_peerdb_is_deleted").is_err());
        good_db_sink.execute_ddl(
            "CREATE TABLE `AnalyticsEvents` (`id` Int64, `label` String, `_peerdb_version` Int64, `_peerdb_is_deleted` Int64, `_peerdb_synced_at` String) ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)",
        )
        .expect("create in header database");
        good_db_sink.insert_rows("AnalyticsEvents", vec![ue_row], "coord-ue-2")
            .expect("insert in header database");
        assert_eq!(
            good_db_sink.count_live_rows("AnalyticsEvents", "_peerdb_is_deleted").unwrap(),
            1
        );
        assert!(sink.count_live_rows("AnalyticsEvents", "_peerdb_is_deleted").is_err());
        sink.execute_ddl("DROP TABLE IF EXISTS analytics_db.UserEvents").unwrap();
        assert_eq!(sink.count_live_rows("UserEvents", "_peerdb_is_deleted").unwrap(), 1);

        // Both spellings must read the physical table, not virtual conversations.
        sink.execute_ddl("CREATE TABLE trace_sessions (id Int64, label String) ENGINE = MergeTree ORDER BY id")
            .expect("physical sessions");
        let session = BTreeMap::from([
            ("id".into(), JsonValue::Int(9)),
            ("label".into(), JsonValue::String("physical-session".into())),
        ]);
        sink.insert_rows("trace_sessions", vec![session], "coord-physical").expect("session");
        for source in ["trace_sessions", "default.trace_sessions"] {
            let path = format!("/?query=SELECT%20label%20FROM%20{source}%20FORMAT%20JSONEachRow");
            let (status, body) = http_get(&coord.addr, &path);
            assert_eq!(status, 200, "{source}: {body}");
            assert!(body.contains("physical-session"), "{source}: {body}");
        }

        coord.stop();
        s0_srv.stop();
        s1_srv.stop();
    }

    // --- Part B: RemoteHttpTrajectDbSink mock HTTP verification for Bug 3 (`X-TrajectDB-Read-Preference: writer`),
    //     Bug 5b (HTTP `409` retry), and Bug 5c (strict `count_live_rows` error instead of silent Ok(0)) ---
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_headers: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen_headers);
        let req_seq = Arc::new(AtomicUsize::new(0));
        let seq_bg = Arc::clone(&req_seq);

        // Expect 5 requests:
        //  1) insert_rows -> returns 409 Conflict (triggers retry!)
        //  2) insert_rows retry -> returns 200 OK 1 (no writer pref header)
        //  3) fetch_latest_row_by_pk -> MUST have X-TrajectDB-Read-Preference: writer, returns row
        //  4) count_live_rows (valid) -> MUST have X-TrajectDB-Read-Preference: writer, returns {"cnt":42}
        //  5) count_live_rows (malformed/empty body) -> returns 200 OK with empty body -> MUST Err!
        let srv = thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut total_want: Option<usize> = None;
                while total_want.is_none_or(|w| raw.len() < w) {
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&tmp[..n]);
                            if total_want.is_none()
                                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let head = String::from_utf8_lossy(&raw[..pos]);
                                let cl: usize = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.trim()
                                            .eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                total_want = Some(pos + 4 + cl);
                            }
                        }
                    }
                }
                let head_str = String::from_utf8_lossy(&raw).into_owned();
                let has_writer_pref = head_str
                    .to_ascii_lowercase()
                    .contains("x-trajectdb-read-preference: writer");
                let first_line = head_str.lines().next().unwrap_or("").to_string();
                let idx = seq_bg.fetch_add(1, Ordering::AcqRel);
                seen_bg.lock().unwrap().push((first_line, has_writer_pref));

                let resp = match idx {
                    0 => "HTTP/1.1 409 Conflict\r\nContent-Length: 9\r\nConnection: close\r\n\r\nin-flight",
                    1 => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nOK 1\n",
                    2 => "HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"id\":1,\"v\":\"ok\"}\n",
                    3 => "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"cnt\":42}\n",
                    _ => "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"other\":123}\n",
                };
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 64];
                while matches!(s.read(&mut drain), Ok(n) if n > 0) {}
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

        // 1+2: HTTP 409 retry succeeds!
        let mut r: CustomRow = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(1));
        assert_eq!(sink.insert_rows("tbl", vec![r], "ik-409").unwrap(), 1);

        // 3: fetch_latest_row_by_pk sends writer preference
        let fetched = sink
            .fetch_latest_row_by_pk("tbl", &[("id".into(), JsonValue::Int(1))])
            .unwrap()
            .unwrap();
        assert_eq!(fetched.get("v").and_then(|v| v.as_str()), Some("ok"));

        // 4: count_live_rows sends writer preference & parses cnt
        assert_eq!(sink.count_live_rows("tbl", "_peerdb_is_deleted").unwrap(), 42);

        // 5: count_live_rows without parseable "cnt" MUST return Err (NOT silent Ok(0)!)
        let err = sink
            .count_live_rows("tbl", "_peerdb_is_deleted")
            .unwrap_err();
        assert!(
            matches!(err, DbError::Http(_)) && err.to_string().contains("cnt"),
            "expected DbError::Http mentioning 'cnt' for unparseable count_live_rows, got {err:?}"
        );

        srv.join().unwrap();
        let hdrs = seen_headers.lock().unwrap().clone();
        assert_eq!(hdrs.len(), 5);
        assert!(!hdrs[0].1, "insert_rows should not force writer read header");
        assert!(!hdrs[1].1, "insert_rows retry should not force writer read header");
        assert!(
            hdrs[2].1,
            "fetch_latest_row_by_pk MUST send X-TrajectDB-Read-Preference: writer!"
        );
        assert!(
            hdrs[3].1,
            "count_live_rows MUST send X-TrajectDB-Read-Preference: writer!"
        );
        assert!(
            hdrs[4].1,
            "count_live_rows MUST send X-TrajectDB-Read-Preference: writer!"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_07_tra31_missing_checkpoint_fail_closed_and_rebootstrap() {
    let dir = temp_dir("tra31_missing_ck");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            let _ = fs::remove_dir_all(&dir);
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_07_tra31_missing_checkpoint: local postgres/initdb not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    // Create 3 published tables with 10 rows each.
    pg.exec_sql(
        "CREATE TABLE public.t1 (id BIGINT PRIMARY KEY, v TEXT); \
         CREATE TABLE public.t2 (id BIGINT PRIMARY KEY, v TEXT); \
         CREATE TABLE public.t3 (id BIGINT PRIMARY KEY, v TEXT); \
         INSERT INTO public.t1 SELECT g, 'a' || g FROM generate_series(1, 10) g; \
         INSERT INTO public.t2 SELECT g, 'b' || g FROM generate_series(1, 10) g; \
         INSERT INTO public.t3 SELECT g, 'c' || g FROM generate_series(1, 10) g; \
         CREATE PUBLICATION pub_tra31 FOR TABLE public.t1, public.t2, public.t3;",
    );

    let tdb_dir = dir.join("tdb_data");
    let ck_a = dir.join("ck_a.pgcd");
    let make_cfg = |slot: &str, ck: PathBuf| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            slot,
            "pub_tra31",
            ck,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.flush_interval = Duration::from_millis(30);
        cfg.status_interval = Duration::from_millis(80);
        cfg.socket_timeout = Duration::from_secs(5);
        cfg
    };

    // 1. Initial mirror with checkpoint A until all 3 tables have 10 rows, then stop.
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let runner =
            Arc::new(PgMirrorRunner::new(make_cfg("slot_tra31", ck_a.clone()), sink).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let r_bg = Arc::clone(&runner);
        let s_bg = Arc::clone(&shutdown);
        let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));
        wait_until(Duration::from_secs(15), "initial mirror ready", || {
            runner.metrics().ready.load(Ordering::Acquire)
        });
        shutdown.store(true, Ordering::Release);
        let _ = h.join();
        for tbl in ["t1", "t2", "t3"] {
            let r = db
                .query(&format!(
                    "SELECT count() FROM {tbl} FINAL WHERE _peerdb_is_deleted = 0"
                ))
                .unwrap();
            assert_eq!(r.rows[0][0], JsonValue::Int(10));
        }
    }

    let orig_restart_lsn = pg.exec_sql(
        "SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = 'slot_tra31';",
    );
    assert!(!orig_restart_lsn.is_empty());

    // 2. Delete rows 1..=3 in each PG table while mirror is stopped.
    pg.exec_sql(
        "DELETE FROM public.t1 WHERE id <= 3; \
         DELETE FROM public.t2 WHERE id <= 3; \
         DELETE FROM public.t3 WHERE id <= 3;",
    );

    // 3. Restart WITHOUT re-bootstrap flag pointing at a missing checkpoint file:
    //    MUST fail closed, preserve original slot (same restart_lsn), and leave mirror unchanged.
    let missing_ck = dir.join("does_not_exist.pgcd");
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let runner =
            PgMirrorRunner::new(make_cfg("slot_tra31", missing_ck.clone()), sink).unwrap();
        let sh = Arc::new(AtomicBool::new(false));
        let sh_bg = Arc::clone(&sh);
        let timer = thread::spawn(move || {
            thread::sleep(Duration::from_secs(3));
            sh_bg.store(true, Ordering::Release);
        });
        let res = runner.run_single_session(&sh);
        sh.store(true, Ordering::Release);
        let _ = timer.join();
        assert!(
            res.is_err(),
            "TRA-31: missing checkpoint with existing slot MUST fail closed (got Ok)"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("slot_tra31") && err_msg.contains("does_not_exist.pgcd"),
            "TRA-31: error must name both slot and checkpoint path; got: {err_msg}"
        );
        let cur_restart_lsn = pg.exec_sql(
            "SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = 'slot_tra31';",
        );
        assert_eq!(
            cur_restart_lsn, orig_restart_lsn,
            "TRA-31: original slot restart_lsn must remain untouched!"
        );
        for tbl in ["t1", "t2", "t3"] {
            let r = db
                .query(&format!(
                    "SELECT count() FROM {tbl} FINAL WHERE _peerdb_is_deleted = 0"
                ))
                .unwrap();
            assert_eq!(
                r.rows[0][0],
                JsonValue::Int(10),
                "mirror must remain unchanged"
            );
        }

        // 4. External slot created outside TrajectDB with no checkpoint MUST also be left in place!
        pg.exec_sql("SELECT pg_create_logical_replication_slot('ext_slot_tra31', 'pgoutput');");
        let ext_lsn = pg.exec_sql(
            "SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = 'ext_slot_tra31';",
        );
        let ext_runner = PgMirrorRunner::new(
            make_cfg("ext_slot_tra31", dir.join("ext_missing.pgcd")),
            Arc::new(LocalTrajectDbSink::new(Arc::clone(&db))),
        )
        .unwrap();
        let ext_res = ext_runner.run_single_session(&AtomicBool::new(false));
        assert!(
            ext_res.is_err(),
            "TRA-31: external slot without checkpoint must fail closed"
        );
        let ext_lsn_after = pg.exec_sql(
            "SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = 'ext_slot_tra31';",
        );
        assert_eq!(
            ext_lsn_after, ext_lsn,
            "TRA-31: external slot must not be dropped!"
        );
    }

    // A checkpoint for the correct slot but another publication is equally invalid. The mirror
    // must reject it before creating a publication or touching the slot.
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap());
        let mut cfg = make_cfg("slot_tra31", ck_a.clone());
        cfg.publication_name = "other_publication".into();
        cfg.auto_create_publication = true;
        let runner = PgMirrorRunner::new(cfg, Arc::new(LocalTrajectDbSink::new(db))).unwrap();
        let err = runner
            .run_single_session(&AtomicBool::new(true))
            .unwrap_err();
        assert!(matches!(err, DbError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("other_publication"), "{err}");
        assert_eq!(
            pg.exec_sql("SELECT count(*) FROM pg_publication WHERE pubname = 'other_publication';")
                .trim(),
            "0",
            "TRA-31: a mismatched checkpoint must be rejected before any publication is created"
        );
        assert_eq!(
            pg.exec_sql(
                "SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = 'slot_tra31';"
            ),
            orig_restart_lsn,
            "TRA-31: original slot restart_lsn must remain untouched!"
        );
    }

    // 5. With explicit `--allow-rebootstrap-on-missing-checkpoint` on the shipped `pg-mirror` binary:
    //    MUST drop slot, truncate ALL 3 target tables, re-snapshot, and match PG (7 rows each, ids 1..=3 absent).
    let metrics_port = free_tcp_port();
    let metrics_addr = format!("127.0.0.1:{metrics_port}");
    let dsn = format!(
        "postgres://{}:{}@127.0.0.1:{}/postgres?sslmode=disable",
        pg.user, pg.password, pg.port
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "pg-mirror",
            "--pg-dsn",
            &dsn,
            "--slot",
            "slot_tra31",
            "--publication",
            "pub_tra31",
            "--data",
            tdb_dir.to_str().unwrap(),
            "--checkpoint",
            missing_ck.to_str().unwrap(),
            "--metrics-bind",
            &metrics_addr,
            "--allow-private-endpoints",
            "--allow-rebootstrap-on-missing-checkpoint",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn trajectdb pg-mirror");

    wait_until(
        Duration::from_secs(15),
        "re-bootstrapped pg-mirror ready",
        || {
            if let Ok(Some(st)) = child.try_wait() {
                panic!("pg-mirror exited prematurely with {st}");
            }
            TcpStream::connect(&metrics_addr)
                .ok()
                .map(|_| http_get(&metrics_addr, "/readyz").0 == 200)
                .unwrap_or(false)
        },
    );
    let _ = child.kill();
    let _ = child.wait();

    // Verify exact parity (7 rows each, deleted ids 1..=3 absent) across ALL 3 tables!
    let db = TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap();
    for tbl in ["t1", "t2", "t3"] {
        let cnt = db
            .query(&format!(
                "SELECT count() FROM {tbl} FINAL WHERE _peerdb_is_deleted = 0"
            ))
            .unwrap();
        assert_eq!(
            cnt.rows[0][0],
            JsonValue::Int(7),
            "TRA-31: table {tbl} must have 7 live rows after re-bootstrap"
        );
        let del = db
            .query(&format!(
                "SELECT count() FROM {tbl} FINAL WHERE id <= 3 AND _peerdb_is_deleted = 0"
            ))
            .unwrap();
        assert_eq!(
            del.rows[0][0],
            JsonValue::Int(0),
            "TRA-31: deleted ids 1..=3 must be absent from {tbl} after re-bootstrap"
        );
    }

    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_08_tra93_mid_snapshot_reset_interrupted_at_every_step() {
    struct TruncateFaultSink {
        inner: Arc<LocalTrajectDbSink>,
        fail_on_truncate_call: usize,
        truncate_calls: AtomicUsize,
        failed_once: AtomicBool,
    }

    impl PgCdcSink for TruncateFaultSink {
        fn execute_ddl(&self, sql: &str) -> Result<()> {
            if sql.trim_start().to_ascii_uppercase().starts_with("TRUNCATE") {
                let n = self.truncate_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if n == self.fail_on_truncate_call && !self.failed_once.swap(true, Ordering::SeqCst) {
                    return Err(DbError::Http(format!(
                        "injected TRUNCATE failure on call #{n}: {sql}"
                    )));
                }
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

    let dir = temp_dir("tra93_reset");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_08_tra93_mid_snapshot_reset_interrupted_at_every_step: local postgres/initdb not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        "CREATE TABLE public.rt_alpha (id BIGINT PRIMARY KEY, val TEXT); \
         CREATE TABLE public.rt_beta (id BIGINT PRIMARY KEY, val TEXT); \
         INSERT INTO public.rt_alpha VALUES (1, 'a1'), (2, 'a2'); \
         INSERT INTO public.rt_beta VALUES (10, 'b10'), (20, 'b20'); \
         CREATE PUBLICATION tra93_pub FOR TABLE public.rt_alpha, public.rt_beta;",
    );

    let seed_partial_state = |tdb: &TrajectDb, ck_path: &Path, slot: &str, include_beta: bool| {
        for tbl in ["rt_alpha", "rt_beta"] {
            tdb.query(&format!("DROP TABLE IF EXISTS `{tbl}`")).unwrap();
            tdb.query(&format!(
                "CREATE TABLE `{tbl}` (id Int64, val Nullable(String), _peerdb_version Int64, _peerdb_is_deleted Int64, _peerdb_synced_at String) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY id"
            ))
            .unwrap();
            tdb.query(&format!(
                "INSERT INTO `{tbl}` (id, val, _peerdb_version, _peerdb_is_deleted, _peerdb_synced_at) VALUES (999, 'zombie', 50, 0, '2026-01-01T00:00:00Z')"
            ))
            .unwrap();
        }
        let mut tables = BTreeMap::new();
        tables.insert(
            "public.rt_alpha".into(),
            trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "rt_alpha".into(),
                target_table: "rt_alpha".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 20, false), ("val".into(), 25, true)],
                snapshot_completed: true,
                snapshot_rows: 1,
            },
        );
        if include_beta {
            tables.insert(
                "public.rt_beta".into(),
                trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
                    schema: "public".into(),
                    pg_table: "rt_beta".into(),
                    target_table: "rt_beta".into(),
                    pk_columns: vec!["id".into()],
                    columns: vec![("id".into(), 20, false), ("val".into(), 25, true)],
                    snapshot_completed: false,
                    snapshot_rows: 0,
                },
            );
        }
        let partial_ck = PgMirrorCheckpoint {
            slot_name: slot.into(),
            publication_name: "tra93_pub".into(),
            snapshot_complete: false,
            snapshot_consistent_lsn: 0x100,
            confirmed_flush_lsn: 0x100,
            tables,
            ..PgMirrorCheckpoint::default()
        };
        partial_ck.save(ck_path, None, None).unwrap();
    };

    let make_cfg = |slot: &str, ck_path: &Path| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            slot,
            "tra93_pub",
            ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.reconnect_base_delay = Duration::from_millis(50);
        cfg.reconnect_max_delay = Duration::from_millis(100);
        cfg.status_interval = Duration::from_millis(150);
        cfg
    };

    let assert_clean_parity = |db: &TrajectDb, runner: &PgMirrorRunner, label: &str| {
        for tbl in ["rt_alpha", "rt_beta"] {
            let z = db
                .query(&format!(
                    "SELECT count() FROM `{tbl}` FINAL WHERE _peerdb_is_deleted = 0 AND id = 999"
                ))
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap();
            assert_eq!(z, 0, "{label}: zombie row id=999 must be absent in {tbl}");
        }
        let reports = runner.verify_parity_deep().unwrap();
        assert_eq!(reports.len(), 2, "{label}: expected 2 deep parity reports");
        for rep in &reports {
            assert!(
                rep.matched,
                "{label}: deep parity mismatch on {}.{}: {rep:?}",
                rep.schema, rep.pg_table
            );
        }
    };

    // 1. Repro A: slot DOES NOT exist (simulates crash after DROP_REPLICATION_SLOT / before TRUNCATE or save).
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb_a"))).unwrap());
        let ck_path = dir.join("tra93_a.pgcd");
        seed_partial_state(&db, &ck_path, "tra93_slot_a", true);
        let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let runner =
            Arc::new(PgMirrorRunner::new(make_cfg("tra93_slot_a", &ck_path), sink).unwrap());
        let metrics = runner.metrics();
        let sd = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner);
        let s2 = Arc::clone(&sd);
        let h = thread::spawn(move || r2.run_until_shutdown(s2));
        wait_until(Duration::from_secs(20), "tra93 snapshot_complete", || {
            metrics.snapshot_complete.load(Ordering::Acquire)
        });
        sd.store(true, Ordering::Release);
        h.join().unwrap().unwrap();
        assert_clean_parity(&db, &runner, "repro_a_slot_absent");
    }

    // 2. Repro B: slot EXISTS, first TRUNCATE fails once with DbError::Http -> retry must truncate both & recover.
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb_b"))).unwrap());
        let ck_path = dir.join("tra93_b.pgcd");
        pg.exec_sql("SELECT pg_create_logical_replication_slot('tra93_slot_b', 'pgoutput');");
        seed_partial_state(&db, &ck_path, "tra93_slot_b", true);
        let fault_sink = Arc::new(TruncateFaultSink {
            inner: Arc::new(LocalTrajectDbSink::new(Arc::clone(&db))),
            fail_on_truncate_call: 1,
            truncate_calls: AtomicUsize::new(0),
            failed_once: AtomicBool::new(false),
        });
        let runner = Arc::new(
            PgMirrorRunner::new(make_cfg("tra93_slot_b", &ck_path), fault_sink.clone()).unwrap(),
        );
        let metrics = runner.metrics();
        let sd = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner);
        let s2 = Arc::clone(&sd);
        let h = thread::spawn(move || r2.run_until_shutdown(s2));
        wait_until(Duration::from_secs(20), "tra93 snapshot_complete", || {
            metrics.snapshot_complete.load(Ordering::Acquire)
        });
        sd.store(true, Ordering::Release);
        h.join().unwrap().unwrap();
        assert!(
            fault_sink.failed_once.load(Ordering::SeqCst),
            "Repro B must inject TRUNCATE #1 error"
        );
        assert_clean_parity(&db, &runner, "repro_b_truncate1_fail");
    }

    // 3. Injected failure on SECOND TRUNCATE (after table 1 truncated, before table 2 & before DROP/save).
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb_c"))).unwrap());
        let ck_path = dir.join("tra93_c.pgcd");
        pg.exec_sql("SELECT pg_create_logical_replication_slot('tra93_slot_c', 'pgoutput');");
        seed_partial_state(&db, &ck_path, "tra93_slot_c", true);
        let fault_sink = Arc::new(TruncateFaultSink {
            inner: Arc::new(LocalTrajectDbSink::new(Arc::clone(&db))),
            fail_on_truncate_call: 2,
            truncate_calls: AtomicUsize::new(0),
            failed_once: AtomicBool::new(false),
        });
        let runner = Arc::new(
            PgMirrorRunner::new(make_cfg("tra93_slot_c", &ck_path), fault_sink.clone()).unwrap(),
        );
        let metrics = runner.metrics();
        let sd = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner);
        let s2 = Arc::clone(&sd);
        let h = thread::spawn(move || r2.run_until_shutdown(s2));
        wait_until(Duration::from_secs(20), "tra93 snapshot_complete", || {
            metrics.snapshot_complete.load(Ordering::Acquire)
        });
        sd.store(true, Ordering::Release);
        h.join().unwrap().unwrap();
        assert!(
            fault_sink.failed_once.load(Ordering::SeqCst),
            "Check 3 must inject TRUNCATE #2 error"
        );
        assert_clean_parity(&db, &runner, "check3_truncate2_fail");
    }

    // 4 + 5. Injected stop through the src reset seam (TRA-93 acceptance item 3):
    //   4. slot EXISTS, stop right AFTER `DROP_REPLICATION_SLOT` (targets truncated, slot gone,
    //      `ck.tables` still non-empty on disk);
    //   5. slot ABSENT (Repro A state), stop right BEFORE the cleared checkpoint is saved.
    // The retry must truncate BOTH targets again (4 TRUNCATEs in total: 2 targets x 2 attempts),
    // which proves the reset is re-run from the persisted checkpoint and not from slot existence.
    for (label, slot, tdb_dir, ck_name, create_slot, point) in [
        (
            "check4_stop_after_slot_drop",
            "tra93_slot_d",
            "tdb_d",
            "tra93_d.pgcd",
            true,
            trajectdb::streaming::pg_cdc::PgResetFaultPoint::AfterSlotDrop,
        ),
        (
            "check5_stop_before_checkpoint_save",
            "tra93_slot_e",
            "tdb_e",
            "tra93_e.pgcd",
            false,
            trajectdb::streaming::pg_cdc::PgResetFaultPoint::BeforeCheckpointSave,
        ),
    ] {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(tdb_dir))).unwrap());
        let ck_path = dir.join(ck_name);
        if create_slot {
            pg.exec_sql(&format!(
                "SELECT pg_create_logical_replication_slot('{slot}', 'pgoutput');"
            ));
        }
        seed_partial_state(&db, &ck_path, slot, true);
        let counting_sink = Arc::new(TruncateFaultSink {
            inner: Arc::new(LocalTrajectDbSink::new(Arc::clone(&db))),
            // Call #0 never happens: this sink only counts TRUNCATEs.
            fail_on_truncate_call: 0,
            truncate_calls: AtomicUsize::new(0),
            failed_once: AtomicBool::new(false),
        });
        let runner = Arc::new(
            PgMirrorRunner::new(make_cfg(slot, &ck_path), counting_sink.clone()).unwrap(),
        );
        runner.arm_reset_fault_for_test(point);
        assert!(runner.reset_fault_pending_for_test());
        let metrics = runner.metrics();
        let sd = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner);
        let s2 = Arc::clone(&sd);
        let h = thread::spawn(move || r2.run_until_shutdown(s2));
        wait_until(Duration::from_secs(20), "tra93 snapshot_complete", || {
            metrics.snapshot_complete.load(Ordering::Acquire)
        });
        sd.store(true, Ordering::Release);
        h.join().unwrap().unwrap();
        assert!(
            !runner.reset_fault_pending_for_test(),
            "{label}: the injected stop at {point:?} must have fired"
        );
        assert!(
            metrics.reconnects_total.load(Ordering::Relaxed) >= 1,
            "{label}: the injected stop must force a reconnect + retry"
        );
        assert!(
            !counting_sink.failed_once.load(Ordering::SeqCst),
            "{label}: the counting sink must never inject a TRUNCATE failure"
        );
        assert_eq!(
            counting_sink.truncate_calls.load(Ordering::SeqCst),
            4,
            "{label}: the retry after the injected stop must re-truncate both targets (2 targets x 2 attempts)"
        );
        assert_eq!(
            pg.exec_sql(&format!(
                "SELECT count(*) FROM pg_replication_slots WHERE slot_name = '{slot}'"
            ))
            .trim(),
            "1",
            "{label}: the retry must recreate the replication slot"
        );
        assert_clean_parity(&db, &runner, label);
    }

    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_08_tra31_rebootstrap_over_http_sink_within_idempotency_ttl() {
    let dir = temp_dir("tra31_http_rebootstrap");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            let _ = fs::remove_dir_all(&dir);
            panic!(
                "TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable for test_08_tra31_rebootstrap_over_http_sink_within_idempotency_ttl"
            );
        }
        eprintln!("SKIPPING test_08_tra31_http_rebootstrap: local postgres/initdb not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        "CREATE TABLE public.t_http (id BIGINT PRIMARY KEY, v TEXT); \
         INSERT INTO public.t_http SELECT g, 'h' || g FROM generate_series(1, 10) g; \
         CREATE PUBLICATION pub_tra31_http FOR TABLE public.t_http;",
    );

    // One TrajectDB HTTP server for both runs, so its Idempotency-Key cache (600 s TTL) still
    // holds the first snapshot's keys when the re-bootstrap copies the table again.
    let mut db_cfg = DbConfig::new(dir.join("tdb_data"));
    db_cfg.api_keys = vec!["sk-tra31-http".into()];
    db_cfg.auth_required = true;
    let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
    let http_srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let target_url = format!("http://{}", http_srv.addr);
    let sink = Arc::new(
        RemoteHttpTrajectDbSink::from_url(
            &target_url,
            Some("sk-tra31-http".into()),
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap(),
    );

    let make_cfg = |ck: PathBuf| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_tra31_http",
            "pub_tra31_http",
            ck,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.flush_interval = Duration::from_millis(30);
        cfg.status_interval = Duration::from_millis(80);
        cfg.socket_timeout = Duration::from_secs(5);
        cfg
    };
    let run_until_ready = |cfg: PgMirrorConfig, desc: &str| {
        let runner = Arc::new(PgMirrorRunner::new(cfg, sink.clone()).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let r_bg = Arc::clone(&runner);
        let s_bg = Arc::clone(&shutdown);
        let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));
        wait_until(Duration::from_secs(15), desc, || {
            runner.metrics().ready.load(Ordering::Acquire)
        });
        shutdown.store(true, Ordering::Release);
        let _ = h.join();
    };
    let live_rows = |extra: &str| {
        let r = db
            .query(&format!(
                "SELECT count() FROM t_http FINAL WHERE _peerdb_is_deleted = 0{extra}"
            ))
            .unwrap();
        r.rows[0][0].clone()
    };

    // 1. Initial snapshot over the HTTP sink with checkpoint A.
    run_until_ready(make_cfg(dir.join("ck_a.pgcd")), "initial HTTP-sink mirror ready");
    assert_eq!(live_rows(""), JsonValue::Int(10));

    // 2. Delete ids 1..=3 while stopped, then re-bootstrap the SAME slot with a missing checkpoint
    //    and the explicit flag against the SAME server, well within the Idempotency-Key TTL.
    pg.exec_sql("DELETE FROM public.t_http WHERE id <= 3;");
    let mut cfg_b = make_cfg(dir.join("ck_b_missing.pgcd"));
    cfg_b.allow_rebootstrap_on_missing_checkpoint = true;
    run_until_ready(cfg_b, "re-bootstrapped HTTP-sink mirror ready");

    // 3. The re-copy after TRUNCATE must be applied, not replayed from the cache as a no-op.
    assert_eq!(
        live_rows(""),
        JsonValue::Int(7),
        "TRA-31: re-bootstrap over the HTTP sink must re-copy every live PG row"
    );
    assert_eq!(
        live_rows(" AND id <= 3"),
        JsonValue::Int(0),
        "TRA-31: deleted ids 1..=3 must be absent after re-bootstrap over the HTTP sink"
    );

    http_srv.stop();
    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_pg_missing_checkpoint_preserves_slots_and_rebootstrap_clears_all_targets() {
    let dir = temp_dir("missing_checkpoint");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            let _ = fs::remove_dir_all(&dir);
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING live_pg_missing_checkpoint: local postgres/initdb not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        "CREATE TABLE boot_a (id BIGINT PRIMARY KEY); \
         CREATE TABLE boot_b (id BIGINT PRIMARY KEY); \
         CREATE TABLE boot_c (id BIGINT PRIMARY KEY); \
         INSERT INTO boot_a VALUES (1), (2), (3); \
         INSERT INTO boot_b SELECT * FROM boot_a; \
         INSERT INTO boot_c SELECT * FROM boot_a; \
         CREATE PUBLICATION boot_pub FOR TABLE boot_a, boot_b, boot_c;",
    );
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("data"))).expect("open mirror"));
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let run_session = |slot: &str, path: &Path, replacement: bool| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            slot,
            "boot_pub",
            path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.target_table_prefix = Some("dst_".into());
        cfg.flush_interval = Duration::from_millis(30);
        cfg.status_interval = Duration::from_millis(80);
        cfg.socket_timeout = Duration::from_secs(5);
        cfg.rebootstrap = replacement;
        let runner = PgMirrorRunner::new(cfg, sink.clone()).expect("construct runner");
        let metrics = runner.metrics();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        // Fatal checkpoint/slot errors return `Err` at once; a graceful stop returns `Ok`.
        let worker = thread::spawn(move || runner.run_until_shutdown(stop_bg));
        // A session that wrongly accepts a missing or foreign checkpoint reaches streaming
        // (ready) instead of returning an error.
        wait_until(Duration::from_secs(15), "session ready or failed", || {
            worker.is_finished() || metrics.ready.load(Ordering::Acquire)
        });
        stop.store(true, Ordering::Release);
        worker.join().expect("join session")
    };
    let slot_state = |slot: &str| {
        let state = pg.exec_sql(&format!(
            "SELECT restart_lsn, confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = '{slot}'"
        ));
        assert!(!state.trim().is_empty(), "slot {slot} disappeared");
        state
    };
    let tables = ["boot_a", "boot_b", "boot_c"];
    let mirror_ids = |table: &str| {
        db.query(&format!(
            "SELECT id FROM dst_{table} FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id"
        ))
        .expect("read mirror")
        .rows
    };

    // Positive control: a truly fresh slot and path must still bootstrap normally.
    let original = dir.join("a.pgcd");
    run_session("boot_slot", &original, false).expect("initial snapshot");
    let initial = tables.map(mirror_ids);
    for rows in &initial {
        assert_eq!(rows.len(), 3);
    }
    pg.exec_sql(
        "DELETE FROM boot_a WHERE id <= 1; DELETE FROM boot_b WHERE id <= 2; DELETE FROM boot_c;",
    );
    pg.exec_sql("SELECT pg_create_logical_replication_slot('external_slot', 'pgoutput')");
    let old_state = slot_state("boot_slot");
    let missing = dir.join("b.pgcd");
    // The last case is `--rebootstrap` onto a slot that already exists: it is not unused, so
    // it must fail closed too, without truncating any destination.
    for (slot, replacement) in [
        ("boot_slot", false),
        ("external_slot", false),
        ("external_slot", true),
    ] {
        let before = slot_state(slot);
        let err =
            run_session(slot, &missing, replacement).expect_err("no checkpoint must fail closed");
        assert!(matches!(err, DbError::InvalidArgument(_)), "{err}");
        let message = err.to_string();
        assert!(
            message.contains(slot) && message.contains(&missing.display().to_string()),
            "{message}"
        );
        assert_eq!(
            message.contains("--rebootstrap needs an unused replication slot"),
            replacement,
            "{message}"
        );
        assert_eq!(slot_state(slot), before);
        assert!(!missing.exists());
        assert_eq!(tables.map(mirror_ids), initial);
    }

    let external_state = slot_state("external_slot");
    run_session("external_slot", &original, false)
        .expect_err("checkpoint A belongs to another slot");
    assert_eq!(slot_state("external_slot"), external_state);

    // Re-bootstrap through the shipped `--rebootstrap NEW_SLOT` flag and the HTTP sink.
    let server = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 2).expect("HTTP sink");
    let addr = format!("127.0.0.1:{}", free_tcp_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .env_clear()
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--publication",
            "boot_pub",
            "--slot",
            "boot_slot",
            "--rebootstrap",
            "replacement_slot",
            "--target-prefix",
            "dst_",
            "--target-url",
            &format!("http://{}", server.addr),
            "--metrics-bind",
            &addr,
            "--checkpoint",
        ])
        .arg(&missing)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start re-bootstrap");
    let start = Instant::now();
    let mut ready = false;
    while start.elapsed() < Duration::from_secs(15)
        && child.try_wait().expect("poll mirror").is_none()
    {
        if TcpStream::connect(&addr).is_ok() && http_get(&addr, "/readyz").0 == 200 {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let output = child.wait_with_output().expect("reap mirror");
    server.stop();
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        ready && log.contains("WARN") && log.contains("replacement_slot"),
        "{log}"
    );
    // The original slot is left in place, still pinned at its pre-rebootstrap position.
    assert_eq!(slot_state("boot_slot"), old_state);
    let ck = PgMirrorCheckpoint::load(&missing, None, None)
        .expect("load B")
        .expect("checkpoint B");
    assert!(ck.snapshot_complete);
    assert_eq!(ck.slot_name, "replacement_slot");
    for (table, first_id) in tables.into_iter().zip([2, 3, 4]) {
        let count = pg.exec_sql(&format!("SELECT count(*) FROM {table}"));
        let live = sink
            .count_live_rows(&format!("dst_{table}"), "_peerdb_is_deleted")
            .expect("live count");
        assert_eq!(live.to_string(), count.trim(), "{table}");
        let expected: Vec<_> = (first_id..=3).map(|id| vec![JsonValue::Int(id)]).collect();
        assert_eq!(mirror_ids(table), expected, "deleted IDs still live in {table}");
    }
    drop(pg);
    drop(sink);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra31_rebootstrap_rejects_the_current_slot_before_connecting() {
    let dir = temp_dir("tra31_rebootstrap_same_slot");
    let data = dir.join("data");
    let checkpoint = dir.join("ck.pgcd");
    let output = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .env_clear()
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &free_tcp_port().to_string(),
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--publication",
            "boot_pub",
            "--slot",
            "boot_slot",
            "--rebootstrap",
            "boot_slot",
            "--data",
        ])
        .arg(&data)
        .arg("--checkpoint")
        .arg(&checkpoint)
        .output()
        .expect("run pg-mirror");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("--rebootstrap requires a different, unused slot"),
        "{stderr}"
    );
    assert!(!data.exists(), "the sink must not be opened: {stderr}");
    assert!(!checkpoint.exists(), "no checkpoint may be written: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra33_remote_sink_rejects_single_row_over_http_body_cap() {
    let port = free_tcp_port();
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
    let mut row: CustomRow = BTreeMap::new();
    row.insert("id".into(), JsonValue::Int(1));
    row.insert("p".into(), JsonValue::String("x".repeat(65 * 1024 * 1024)));
    let err = sink.insert_rows("w", vec![row], "tra33-oversize").unwrap_err();
    assert!(
        matches!(err, DbError::PayloadTooLarge(_)) && err.to_string().contains("64 MiB"),
        "a single row over the 64 MiB HTTP body cap must be a fatal PayloadTooLarge, got {err:?}"
    );
}

