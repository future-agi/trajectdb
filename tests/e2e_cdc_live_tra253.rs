//! Regression tests for TRA-253:
//! Stopping/cancelling PostgreSQL COPY OUT immediately on shutdown, sink error, 64 MiB row cap,
//! backfill error, and parallel worker abort instead of draining the remaining table via COMMIT/ROLLBACK.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink, PgMirrorCheckpoint, PgMirrorConfig,
    PgMirrorRunner, PgMirroredTableMeta, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra253_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn pg_msg(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 4) as u32;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn send_result_set(stream: &mut TcpStream, cols: &[&str], rows: &[Vec<Option<String>>]) -> bool {
    let mut td = Vec::new();
    td.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for c in cols {
        td.extend_from_slice(c.as_bytes());
        td.push(0);
        td.extend_from_slice(&[0u8; 18]);
    }
    if stream.write_all(&pg_msg(b'T', &td)).is_err() {
        return false;
    }
    for row in rows {
        let mut dr = Vec::new();
        dr.extend_from_slice(&(row.len() as i16).to_be_bytes());
        for cell in row {
            match cell {
                None => dr.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(s) => {
                    dr.extend_from_slice(&(s.len() as i32).to_be_bytes());
                    dr.extend_from_slice(s.as_bytes());
                }
            }
        }
        if stream.write_all(&pg_msg(b'D', &dr)).is_err() {
            return false;
        }
    }
    let tag = format!("SELECT {}\0", rows.len());
    if stream.write_all(&pg_msg(b'C', tag.as_bytes())).is_err() {
        return false;
    }
    if stream.write_all(&pg_msg(b'Z', b"I")).is_err() {
        return false;
    }
    stream.flush().is_ok()
}

#[derive(Default)]
struct CopyMockStats {
    rows_written: AtomicU64,
    q_during_copy_out: AtomicUsize,
    cancel_requests_received: AtomicUsize,
    commit_after_copy_z: AtomicUsize,
    /// Number of `COPY ...` statements received (on any connection).
    copy_statements: AtomicUsize,
    /// Number of `CREATE_REPLICATION_SLOT` commands received.
    create_slot_received: AtomicUsize,
    /// Number of `ROLLBACK` queries received (on any connection, at any time).
    rollback_received: AtomicUsize,
    /// Rows written by each `COPY ...` statement, one entry per COPY connection, pushed when that
    /// COPY stops streaming (budget reached, write error after a close/cancel, or `stop`).
    rows_per_copy: Mutex<Vec<u64>>,
}

fn spawn_copy_budget_mock(
    budget_rows: u64,
    oversized_first_row: bool,
    ctid_pages: Option<u64>,
    stats: Arc<CopyMockStats>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    spawn_copy_budget_mock_ext(budget_rows, oversized_first_row, ctid_pages, false, stats, stop)
}

/// `slot_exists = true` makes `pg_replication_slots` report `big_slot`, so a checkpoint with
/// `snapshot_complete = true` passes the warm-restart slot validation and reaches
/// `backfill_table_consistent` instead of failing with "slot no longer exists".
fn spawn_copy_budget_mock_ext(
    budget_rows: u64,
    oversized_first_row: bool,
    ctid_pages: Option<u64>,
    slot_exists: bool,
    stats: Arc<CopyMockStats>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        let next_pid = Arc::new(AtomicUsize::new(1000));
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    let stats_c = Arc::clone(&stats);
                    let stop_c = Arc::clone(&stop);
                    let pid = next_pid.fetch_add(1, Ordering::Relaxed) as i32;
                    workers.push(thread::spawn(move || {
                        let mut len_buf = [0u8; 4];
                        if s.read_exact(&mut len_buf).is_err() {
                            return;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if !(8..=1024 * 1024).contains(&len) {
                            return;
                        }
                        let mut body = vec![0u8; len - 4];
                        if s.read_exact(&mut body).is_err() {
                            return;
                        }
                        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        if code == 80877102 {
                            // PostgreSQL CancelRequest!
                            stats_c.cancel_requests_received.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        // AuthOk + BackendKeyData + ReadyForQuery
                        if s.write_all(&pg_msg(b'R', &0i32.to_be_bytes())).is_err() {
                            return;
                        }
                        let mut bk = [0u8; 8];
                        bk[0..4].copy_from_slice(&pid.to_be_bytes());
                        bk[4..8].copy_from_slice(&0x1234_5678i32.to_be_bytes());
                        if s.write_all(&pg_msg(b'K', &bk)).is_err()
                            || s.write_all(&pg_msg(b'Z', b"I")).is_err()
                            || s.flush().is_err()
                        {
                            return;
                        }

                        let mut copy_z_sent = false;
                        while !stop_c.load(Ordering::Acquire) {
                            let mut hdr = [0u8; 5];
                            if s.read_exact(&mut hdr).is_err() {
                                break;
                            }
                            let tag = hdr[0];
                            let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                            let mut payload = vec![0u8; mlen.saturating_sub(4)];
                            if !payload.is_empty() && s.read_exact(&mut payload).is_err() {
                                break;
                            }
                            if tag == b'X' {
                                break;
                            }
                            if tag != b'Q' {
                                continue;
                            }
                            let sql = String::from_utf8_lossy(&payload)
                                .trim_end_matches('\0')
                                .to_string();
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut s, &["wal_level"], &[vec![Some("logical".into())]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut s,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![
                                        Some("77777777".into()),
                                        Some("1".into()),
                                        Some("0/1000".into()),
                                        Some("postgres".into()),
                                    ]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut s, &["pubname"], &[vec![Some("big_pub".into())]]);
                            } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                send_result_set(
                                    &mut s,
                                    &["schemaname", "tablename"],
                                    &[vec![Some("public".into()), Some("big".into())]],
                                );
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                if slot_exists {
                                    send_result_set(
                                        &mut s,
                                        &["slot_name"],
                                        &[vec![Some("big_slot".into())]],
                                    );
                                } else {
                                    send_result_set(&mut s, &["slot_name"], &[]);
                                }
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                stats_c.create_slot_received.fetch_add(1, Ordering::Relaxed);
                                send_result_set(
                                    &mut s,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("big_slot".into()),
                                        Some("0/1000".into()),
                                        Some("00000003-00000001-1".into()),
                                        Some("pgoutput".into()),
                                    ]],
                                );
                            } else if up.contains("PG_RELATION_SIZE") {
                                let pages = ctid_pages.unwrap_or(1);
                                send_result_set(
                                    &mut s,
                                    &["relkind", "pg_relation_size", "block_size"],
                                    &[vec![
                                        Some("r".into()),
                                        Some((pages * 8192).to_string()),
                                        Some("8192".into()),
                                    ]],
                                );
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut s,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id".into()), Some("20".into()), Some("f".into())],
                                        vec![Some("pad".into()), Some("25".into()), Some("t".into())],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut s, &["attname"], &[vec![Some("id".into())]]);
                            } else if up.contains("TXID_CURRENT_SNAPSHOT") {
                                send_result_set(
                                    &mut s,
                                    &["snap", "lsn"],
                                    &[vec![Some("100:100:".into()), Some("0/1000".into())]],
                                );
                            } else if up.starts_with("COPY ") {
                                stats_c.copy_statements.fetch_add(1, Ordering::Relaxed);
                                // CopyOutResponse: format=0 (text), 2 columns
                                let copy_hdr = [0u8, 0, 2, 0, 0, 0, 0];
                                if s.write_all(&pg_msg(b'H', &copy_hdr)).is_err() {
                                    break;
                                }
                                let pad = "x".repeat(200);
                                let mut broken = false;
                                if oversized_first_row {
                                    // Send a single CopyData row > 64 MiB in 1 MiB chunks
                                    let chunk = vec![b'a'; 1024 * 1024];
                                    for _ in 0..66 {
                                        if s.write_all(&pg_msg(b'd', &chunk)).is_err() {
                                            broken = true;
                                            break;
                                        }
                                    }
                                    if !broken && s.write_all(&pg_msg(b'd', b"\n")).is_err() {
                                        broken = true;
                                    }
                                }
                                // Check non-blocking for any premature frontend 'Q' while in COPY OUT!
                                let mut peek_buf = [0u8; 1];
                                let mut copy_rows = 0u64;
                                for i in 1..=budget_rows {
                                    if broken || stop_c.load(Ordering::Acquire) {
                                        broken = true;
                                        break;
                                    }
                                    if i % 500 == 0 {
                                        let _ = s.set_nonblocking(true);
                                        if let Ok(n) = s.peek(&mut peek_buf)
                                            && n > 0
                                            && peek_buf[0] == b'Q'
                                        {
                                            stats_c.q_during_copy_out.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let _ = s.set_nonblocking(false);
                                    }
                                    let line = format!("{i}\t{pad}\n");
                                    if s.write_all(&pg_msg(b'd', line.as_bytes())).is_err() {
                                        broken = true;
                                        break;
                                    }
                                    stats_c.rows_written.fetch_add(1, Ordering::Relaxed);
                                    copy_rows += 1;
                                }
                                if let Ok(mut per_copy) = stats_c.rows_per_copy.lock() {
                                    per_copy.push(copy_rows);
                                }
                                if !broken {
                                    let _ = s.write_all(&pg_msg(b'c', &[]));
                                    let _ = s.write_all(&pg_msg(b'C', b"COPY\0"));
                                    let _ = s.write_all(&pg_msg(b'Z', b"T"));
                                    let _ = s.flush();
                                    copy_z_sent = true;
                                } else {
                                    break;
                                }
                            } else if up.starts_with("START_REPLICATION") {
                                let copy_both = [0u8, 0, 0];
                                let _ = s.write_all(&pg_msg(b'W', &copy_both));
                                let _ = s.write_all(&pg_msg(b'c', &[]));
                                let _ = s.flush();
                                break;
                            } else {
                                if up == "COMMIT" && copy_z_sent {
                                    stats_c.commit_after_copy_z.fetch_add(1, Ordering::Relaxed);
                                }
                                if up == "ROLLBACK" {
                                    stats_c.rollback_received.fetch_add(1, Ordering::Relaxed);
                                }
                                let _ = s.write_all(&pg_msg(b'C', b"OK\0"));
                                let _ = s.write_all(&pg_msg(b'Z', b"I"));
                                let _ = s.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (port, handle)
}

struct FailOnBatchSink {
    inner: LocalTrajectDbSink,
    calls: AtomicUsize,
    fail_on_call: usize,
}

impl PgCdcSink for FailOnBatchSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
        if n == self.fail_on_call {
            return Err(DbError::Http("simulated sink outage".into()));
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

fn make_cfg(port: u16, dir: &Path, parallelism: usize) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "postgres",
        "u",
        "p",
        "big_slot",
        "big_pub",
        dir.join("big.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.big".into()];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.snapshot_batch_rows = 500;
    cfg.snapshot_parallelism = parallelism;
    cfg
}

#[test]
fn test_tra253_shutdown_during_serial_snapshot_aborts_copy_immediately() {
    let dir = temp_dir("shutdown_serial");
    let budget = 200_000u64;
    let stats = Arc::new(CopyMockStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_copy_budget_mock(budget, false, None, Arc::clone(&stats), Arc::clone(&stop));

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(db));
    let runner = Arc::new(PgMirrorRunner::new(make_cfg(port, &dir, 1), sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    let start = Instant::now();
    while metrics.snapshot_rows_total.load(Ordering::Acquire) < 1000
        && start.elapsed() < Duration::from_secs(10)
    {
        thread::sleep(Duration::from_millis(5));
    }
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    // Wait for the CancelRequest before `stop`: the mock accept loop exits on `stop`
    // and would otherwise race the new cancel connection.
    let waited = Instant::now();
    while stats.cancel_requests_received.load(Ordering::Acquire) == 0
        && waited.elapsed() < Duration::from_secs(5)
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        stats.cancel_requests_received.load(Ordering::Acquire) >= 1,
        "shutdown mid-COPY MUST send a CancelRequest on a new connection"
    );
    stop.store(true, Ordering::Release);
    srv.join().unwrap();

    let written = stats.rows_written.load(Ordering::Acquire);
    assert!(
        written < budget,
        "shutdown mid-snapshot MUST abort COPY early instead of draining all {budget} rows (wrote {written})"
    );
    assert_eq!(
        stats.q_during_copy_out.load(Ordering::Acquire),
        0,
        "mock MUST NOT receive frontend Q (COMMIT) while in COPY OUT"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra253_sink_error_serial_and_backfill_and_64mib_cap_and_parallel_abort() {
    // 1. Sink error during serial snapshot
    {
        let dir = temp_dir("sink_err_serial");
        let budget = 200_000u64;
        let stats = Arc::new(CopyMockStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_copy_budget_mock(budget, false, None, Arc::clone(&stats), Arc::clone(&stop));
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
        let sink = Arc::new(FailOnBatchSink {
            inner: LocalTrajectDbSink::new(db),
            calls: AtomicUsize::new(0),
            fail_on_call: 2,
        });
        let runner = PgMirrorRunner::new(make_cfg(port, &dir, 1), sink).unwrap();
        let err = runner.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(matches!(err, DbError::Http(_)));
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        let written = stats.rows_written.load(Ordering::Acquire);
        assert!(written < budget, "serial sink error drained all {budget} rows ({written})");
        assert_eq!(stats.q_during_copy_out.load(Ordering::Acquire), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Backfill sink error (warm restart with newly added table `public.big`). The mock reports
    //    the slot as existing so the warm restart passes slot validation and actually reaches
    //    `backfill_table_consistent` (acceptance check 3).
    {
        let dir = temp_dir("sink_err_backfill");
        let budget = 200_000u64;
        let stats = Arc::new(CopyMockStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_copy_budget_mock_ext(
            budget,
            false,
            None,
            true,
            Arc::clone(&stats),
            Arc::clone(&stop),
        );
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
        let sink = Arc::new(FailOnBatchSink {
            inner: LocalTrajectDbSink::new(db),
            calls: AtomicUsize::new(0),
            fail_on_call: 2,
        });
        let cfg = make_cfg(port, &dir, 1);
        // Pre-seed checkpoint with snapshot_complete=true and a DIFFERENT table so `public.big` enters backfill!
        let mut ck = PgMirrorCheckpoint {
            slot_name: "big_slot".into(),
            publication_name: "big_pub".into(),
            system_id: "77777777".into(),
            timeline_id: 1,
            snapshot_complete: true,
            snapshot_consistent_lsn: 0x1000,
            confirmed_flush_lsn: 0x1000,
            ..PgMirrorCheckpoint::default()
        };
        ck.tables.insert(
            "public.existing".into(),
            PgMirroredTableMeta {
                schema: "public".into(),
                pg_table: "existing".into(),
                target_table: "existing".into(),
                pk_columns: vec!["id".into()],
                columns: vec![("id".into(), 20, false)],
                snapshot_completed: true,
                snapshot_rows: 0,
            },
        );
        ck.save(&cfg.checkpoint_path, None, None).unwrap();
        let ck_path = cfg.checkpoint_path.clone();

        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let err = runner
            .run_single_session(&AtomicBool::new(false))
            .expect_err("backfill sink error must fail the warm-restart session");
        assert!(
            matches!(err, DbError::Http(ref m) if m.contains("simulated sink outage")),
            "warm restart must fail with the backfill sink error (not a slot/validation error before backfill), got {err:?}"
        );
        // Wait for the CancelRequest before `stop`: the mock accept loop exits on `stop`
        // and would otherwise race the new cancel connection.
        let waited = Instant::now();
        while stats.cancel_requests_received.load(Ordering::Acquire) == 0
            && waited.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        let written = stats.rows_written.load(Ordering::Acquire);
        assert!(
            written > 0,
            "warm restart must reach backfill_table_consistent and start the backfill COPY (wrote {written})"
        );
        assert!(written < budget, "backfill sink error drained all {budget} rows ({written})");
        assert_eq!(
            stats.copy_statements.load(Ordering::Acquire),
            1,
            "exactly one COPY (the backfill of public.big) expected, no re-snapshot"
        );
        assert_eq!(
            stats.create_slot_received.load(Ordering::Acquire),
            0,
            "warm restart must not re-create the replication slot"
        );
        assert_eq!(stats.q_during_copy_out.load(Ordering::Acquire), 0);
        assert_eq!(
            stats.rollback_received.load(Ordering::Acquire),
            0,
            "backfill abort must cancel/close the COPY connection, never send ROLLBACK on it"
        );
        assert!(
            stats.cancel_requests_received.load(Ordering::Acquire) >= 1,
            "backfill abort mid-COPY MUST send a CancelRequest on a new connection"
        );
        // The checkpoint proves this was the warm-restart backfill path: the bootstrap snapshot
        // stays complete, the stale table was pruned, and `public.big` was recorded with
        // `snapshot_completed = false` before its interrupted copy.
        let ck_after = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .expect("checkpoint exists after the failed backfill");
        assert!(ck_after.snapshot_complete);
        assert!(!ck_after.tables.contains_key("public.existing"));
        let big = ck_after
            .tables
            .get("public.big")
            .expect("backfill records public.big in the checkpoint before copying");
        assert!(!big.snapshot_completed);
        let _ = fs::remove_dir_all(&dir);
    }

    // 3. 64 MiB row cap overflow
    {
        let dir = temp_dir("cap_64mib");
        let budget = 200_000u64;
        let stats = Arc::new(CopyMockStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_copy_budget_mock(budget, true, None, Arc::clone(&stats), Arc::clone(&stop));
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
        let sink = Arc::new(LocalTrajectDbSink::new(db));
        let runner = PgMirrorRunner::new(make_cfg(port, &dir, 1), sink).unwrap();
        let err = runner.run_single_session(&AtomicBool::new(false)).unwrap_err();
        assert!(matches!(err, DbError::PayloadTooLarge(_)));
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        let written = stats.rows_written.load(Ordering::Acquire);
        assert!(
            written < budget,
            "64 MiB cap overflow drained all {budget} rows ({written})"
        );
        assert_eq!(stats.q_during_copy_out.load(Ordering::Acquire), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    // 4. Parallel path (`snapshot_parallelism = 4`, acceptance check 5). The sink fails exactly
    //    once (its 2nd call), so only one worker hits the sink error; the other three are stopped
    //    only by the shared abort flag. Every worker must then cancel/close its OWN COPY before its
    //    range is fully written, and the session must report the sink error, not a worker's
    //    generic "shutdown requested" error.
    {
        let dir = temp_dir("parallel_abort");
        // 200k rows (~41 MiB) per COPY connection: far more than loopback socket buffers hold, so a
        // connection the mirror stops reading can never reach its budget.
        let budget = 200_000u64;
        let stats = Arc::new(CopyMockStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_copy_budget_mock(budget, false, Some(200), Arc::clone(&stats), Arc::clone(&stop));
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
        let sink = Arc::new(FailOnBatchSink {
            inner: LocalTrajectDbSink::new(db),
            calls: AtomicUsize::new(0),
            fail_on_call: 2,
        });
        let runner = PgMirrorRunner::new(make_cfg(port, &dir, 4), sink).unwrap();
        let err = runner
            .run_single_session(&AtomicBool::new(false))
            .expect_err("a parallel worker's sink error must fail the snapshot session");
        // Wait for all four CancelRequests before `stop`: the mock accept loop exits on `stop`
        // and would otherwise race the new cancel connections.
        let waited = Instant::now();
        while stats.cancel_requests_received.load(Ordering::Acquire) < 4
            && waited.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        assert!(
            matches!(err, DbError::Http(ref m) if m.contains("simulated sink outage")),
            "parallel snapshot must fail with the worker's sink error (the root cause), got {err:?}"
        );
        assert_eq!(
            stats.copy_statements.load(Ordering::Acquire),
            4,
            "snapshot_parallelism = 4 over 200 pages must run 4 ctid-range COPYs, with no serial fallback"
        );
        let per_copy = stats.rows_per_copy.lock().unwrap().clone();
        assert_eq!(
            per_copy.len(),
            4,
            "expected one row count per COPY connection, got {per_copy:?}"
        );
        for (i, rows) in per_copy.iter().enumerate() {
            assert!(
                *rows < budget,
                "parallel abort: COPY connection {i} streamed its whole range ({rows} of {budget} rows) instead of being cancelled/closed; rows per COPY: {per_copy:?}"
            );
        }
        let written = stats.rows_written.load(Ordering::Acquire);
        assert!(
            written < 300_000,
            "parallel abort: other workers drained their ranges ({written} >= 300000)"
        );
        assert!(
            stats.cancel_requests_received.load(Ordering::Acquire) >= 4,
            "every parallel worker must send a CancelRequest for its own COPY, got {}",
            stats.cancel_requests_received.load(Ordering::Acquire)
        );
        assert_eq!(stats.q_during_copy_out.load(Ordering::Acquire), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    // 5. Positive control: healthy 10,000-row run sends COMMIT only after COPY's Z
    {
        let dir = temp_dir("healthy_10k");
        let stats = Arc::new(CopyMockStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_copy_budget_mock(10_000, false, None, Arc::clone(&stats), Arc::clone(&stop));
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
        let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let runner = PgMirrorRunner::new(make_cfg(port, &dir, 1), sink).unwrap();
        let _ = runner.run_single_session(&AtomicBool::new(false));
        stop.store(true, Ordering::Release);
        srv.join().unwrap();

        assert_eq!(stats.rows_written.load(Ordering::Acquire), 10_000);
        assert_eq!(stats.q_during_copy_out.load(Ordering::Acquire), 0);
        assert!(stats.commit_after_copy_z.load(Ordering::Acquire) >= 1);
        assert!(runner.metrics().snapshot_complete.load(Ordering::Acquire));
        let cnt = db
            .query("SELECT COUNT(*) FROM `big` FINAL")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 10_000);
        let _ = fs::remove_dir_all(&dir);
    }
}
