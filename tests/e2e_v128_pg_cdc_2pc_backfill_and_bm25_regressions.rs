//! Regression Acceptance Suite:
//! - 2PC prepared transactions held at/below `prepare_lsn` across every flush/ACK path
//!   without `flush_lsn` regression, fail-closed `COMMIT PREPARED` on unknown gid & missing
//!   `STREAM PREPARE`/`STREAM COMMIT` buffers, live PostgreSQL 15+ (proto v3/v4) 3-gid × 2-table
//!   2PC test across graceful restart & TCP network cut, AND real OS `SIGKILL` (`kill -9`) child
//!   process + `StreamPrepare` (`logical_decoding_work_mem=64kB`) + interleaved commit test!
//! - Consistent snapshot backfill on BOTH dynamic `ALTER PUBLICATION ADD TABLE` and
//!   warm-restart `--tables` paths (1,000+ rows with external 5,000B TOAST columns, `kill -9`
//!   mid-backfill resume, `--verify-parity` exit 0, `reconnects_total == 0`, and non-retryable
//!   deterministic row errors)!
//! - Exact full-corpus Okapi BM25 top-K (`k=10` & `k=1000`) and unbounded `WHERE MATCHES`
//!   differential verification over 275,000 flushed spans (cap 250k + 10%), terms > 2 KiB inside
//!   `output_text` & `tool_result`, non-last `input_messages`, and > 50,000 matching spans!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::error::DbError;
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};
use trajectdb::storage::fulltext::tokenize;
use trajectdb::streaming::pg_cdc::{
    parse_pg_lsn, LocalTrajectDbSink, PgCdcSink, PgMirrorCheckpoint, PgMirrorConfig,
    PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        // Tests in this module run concurrently and two of them can read the
        // same clock value. A per-process counter keeps every name distinct,
        // and `create_dir` fails instead of silently sharing a directory if a
        // stale one with the same name is still present.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "tdb_cdc_2pc_{tag}_{}_{}_{}",
            std::process::id(),
            nanos,
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// ============================================================================
// Minimal PostgreSQL v3 Wire Protocol + `pgoutput` Encoders for Mock Tests
// ============================================================================

fn pg_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&((4 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn pg_ready() -> Vec<u8> {
    pg_frame(b'Z', b"I")
}

fn pg_command_complete(tag_str: &str) -> Vec<u8> {
    let mut b = tag_str.as_bytes().to_vec();
    b.push(0);
    pg_frame(b'C', &b)
}

fn pg_row_desc(cols: &[&str]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for c in cols {
        b.extend_from_slice(c.as_bytes());
        b.push(0);
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes());
        b.extend_from_slice(&25u32.to_be_bytes());
        b.extend_from_slice(&(-1i16).to_be_bytes());
        b.extend_from_slice(&(-1i32).to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes());
    }
    pg_frame(b'T', &b)
}

fn pg_data_row(vals: &[Option<&str>]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(vals.len() as u16).to_be_bytes());
    for v in vals {
        match v {
            Some(s) => {
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            None => b.extend_from_slice(&(-1i32).to_be_bytes()),
        }
    }
    pg_frame(b'D', &b)
}

fn send_result_set(stream: &mut TcpStream, cols: &[&str], rows: &[Vec<Option<&str>>]) {
    let _ = stream.write_all(&pg_row_desc(cols));
    for r in rows {
        let _ = stream.write_all(&pg_data_row(r));
    }
    let _ = stream.write_all(&pg_command_complete(&format!("SELECT {}", rows.len())));
    let _ = stream.write_all(&pg_ready());
    let _ = stream.flush();
}

fn pg_copy_both_resp() -> Vec<u8> {
    pg_frame(b'W', &[0u8, 0, 0])
}

fn pg_xlog_data(wal_start: u64, wal_end: u64, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(25 + payload.len());
    b.push(b'w');
    b.extend_from_slice(&wal_start.to_be_bytes());
    b.extend_from_slice(&wal_end.to_be_bytes());
    b.extend_from_slice(&0i64.to_be_bytes());
    b.extend_from_slice(payload);
    pg_frame(b'd', &b)
}

fn pg_keepalive(wal_end: u64, reply_req: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(18);
    b.push(b'k');
    b.extend_from_slice(&wal_end.to_be_bytes());
    b.extend_from_slice(&0i64.to_be_bytes());
    b.push(u8::from(reply_req));
    pg_frame(b'd', &b)
}

fn enc_relation(rel_id: u32, ns: &str, name: &str, cols: &[(bool, &str, u32)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'R');
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.extend_from_slice(ns.as_bytes());
    b.push(0);
    b.extend_from_slice(name.as_bytes());
    b.push(0);
    b.push(b'd');
    b.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for (is_key, cname, oid) in cols {
        b.push(u8::from(*is_key));
        b.extend_from_slice(cname.as_bytes());
        b.push(0);
        b.extend_from_slice(&oid.to_be_bytes());
        b.extend_from_slice(&(-1i32).to_be_bytes());
    }
    b
}

fn enc_tuple(vals: &[Option<&str>], toast_indices: &[usize]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(vals.len() as u16).to_be_bytes());
    for (idx, v) in vals.iter().enumerate() {
        if toast_indices.contains(&idx) {
            b.push(b'u');
        } else {
            match v {
                Some(s) => {
                    b.push(b't');
                    b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                    b.extend_from_slice(s.as_bytes());
                }
                None => b.push(b'n'),
            }
        }
    }
    b
}

fn enc_begin(final_lsn: u64, ts: i64, xid: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'B');
    b.extend_from_slice(&final_lsn.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b
}

fn enc_commit(commit_lsn: u64, end_lsn: u64, ts: i64) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'C');
    b.push(0);
    b.extend_from_slice(&commit_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b
}

fn enc_insert(rel_id: u32, vals: &[Option<&str>]) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'I');
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'N');
    b.extend_from_slice(&enc_tuple(vals, &[]));
    b
}

fn enc_update_toast(rel_id: u32, new_vals: &[Option<&str>], toast_cols: &[usize]) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'U');
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'N');
    b.extend_from_slice(&enc_tuple(new_vals, toast_cols));
    b
}

fn enc_begin_prepare(prepare_lsn: u64, end_lsn: u64, ts: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'b');
    b.extend_from_slice(&prepare_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_prepare(prepare_lsn: u64, end_lsn: u64, ts: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'P');
    b.push(0);
    b.extend_from_slice(&prepare_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_commit_prepared(commit_lsn: u64, end_lsn: u64, ts: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(b'K');
    b.push(0);
    b.extend_from_slice(&commit_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn read_startup(stream: &mut TcpStream) -> bool {
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return false;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(8..=65536).contains(&len) {
        return false;
    }
    let mut body = vec![0u8; len - 4];
    if stream.read_exact(&mut body).is_err() {
        return false;
    }
    let _ = stream.write_all(&pg_frame(b'R', &0u32.to_be_bytes()));
    let _ = stream.write_all(&pg_ready());
    let _ = stream.flush();
    true
}

fn read_frontend_query(stream: &mut TcpStream) -> Option<String> {
    loop {
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).is_err() {
            return None;
        }
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if !(4..=1_000_000).contains(&len) {
            return None;
        }
        let mut body = vec![0u8; len - 4];
        if stream.read_exact(&mut body).is_err() {
            return None;
        }
        match tag {
            b'Q' => {
                if body.last() == Some(&0) {
                    body.pop();
                }
                return Some(String::from_utf8_lossy(&body).into_owned());
            }
            b'X' => return None,
            _ => continue,
        }
    }
}

fn read_standby_acks(stream: &mut TcpStream, timeout: Duration) -> Vec<u64> {
    let _ = stream.set_read_timeout(Some(timeout));
    let mut acks = Vec::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut hdr = [0u8; 5];
        match stream.read_exact(&mut hdr) {
            Ok(()) => {
                let tag = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if !(4..=65536).contains(&len) {
                    break;
                }
                let mut body = vec![0u8; len - 4];
                if stream.read_exact(&mut body).is_err() {
                    break;
                }
                if tag == b'd' && body.len() >= 25 && body[0] == b'r' {
                    let flush_lsn = u64::from_be_bytes(body[9..17].try_into().unwrap());
                    acks.push(flush_lsn);
                } else if tag == b'X' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    acks
}

/// Like `read_standby_acks`, but ends on a condition: it reads for at least `min_window`, then
/// stops once an ack at or above `final_ack` has arrived. It gives up at `max_wait` or on the
/// first read error, so a slow runner still records the final acks.
fn read_standby_acks_until(
    stream: &mut TcpStream,
    final_ack: u64,
    min_window: Duration,
    max_wait: Duration,
) -> Vec<u64> {
    let started = Instant::now();
    let mut acks = Vec::new();
    let mut reached = false;
    loop {
        let end = started + if reached { min_window } else { max_wait };
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(left));
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).is_err() {
            break;
        }
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if !(4..=65536).contains(&len) {
            break;
        }
        let mut body = vec![0u8; len - 4];
        if stream.read_exact(&mut body).is_err() {
            break;
        }
        if tag == b'd' && body.len() >= 25 && body[0] == b'r' {
            let flush_lsn = u64::from_be_bytes(body[9..17].try_into().unwrap());
            reached |= flush_lsn >= final_ack;
            acks.push(flush_lsn);
        } else if tag == b'X' {
            break;
        }
    }
    acks
}

fn parse_start_repl_lsn(sql: &str) -> u64 {
    let parts: Vec<&str> = sql.split_whitespace().collect();
    for i in 0..parts.len() {
        if parts[i].eq_ignore_ascii_case("LOGICAL")
            && let Some(lsn_tok) = parts.get(i + 1)
            && let Ok(lsn) = parse_pg_lsn(lsn_tok)
        {
            return lsn;
        }
    }
    0
}

fn make_mock_cfg(port: u16, slot: &str, ck_path: PathBuf) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "postgres",
        "postgres",
        "",
        slot,
        "p_test",
        ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.pgoutput_two_phase = true;
    cfg.flush_max_rows = 1;
    cfg.flush_interval = Duration::from_millis(20);
    cfg.status_interval = Duration::from_millis(50);
    cfg.reconnect_base_delay = Duration::from_millis(25);
    cfg.reconnect_max_delay = Duration::from_millis(50);
    cfg
}

// ============================================================================
// CHECK 1 & 2: Two-Session 2PC Replay + Unknown-GID Fail-Closed
// ============================================================================

#[test]
fn test_two_session_2pc_checkpoint_and_unknown_gid_fail_closed() {
    let tmp = TempDir::new("tdb_mock");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_2pc.pgcd");

    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];
    let prepare_lsn = 0x2000u64;
    let prepare_end = 0x2040u64;
    let ord_commit_end = 0x2100u64;
    let commit_prep_end = 0x2200u64;

    let session_num = Arc::new(AtomicUsize::new(0));
    let observed_acks = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
    let observed_start_lsns = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let sn_c = Arc::clone(&session_num);
    let acks_c = Arc::clone(&observed_acks);
    let starts_c = Arc::clone(&observed_start_lsns);
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let sn = Arc::clone(&sn_c);
                    let acks = Arc::clone(&acks_c);
                    let starts = Arc::clone(&starts_c);
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("5555555"), Some("1"), Some("0/1000"), Some("postgres")]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                            } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                send_result_set(
                                    &mut stream,
                                    &["schemaname", "tablename"],
                                    &[vec![Some("public"), Some("t")]],
                                );
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                let exists = sn.load(Ordering::Acquire) > 0;
                                if exists {
                                    send_result_set(&mut stream, &["slot_name"], &[vec![Some("slot_2pc")]]);
                                } else {
                                    send_result_set(&mut stream, &["slot_name"], &[]);
                                }
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                send_result_set(
                                    &mut stream,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("slot_2pc"),
                                        Some("0/1000"),
                                        Some("00000001-00000001-1"),
                                        Some("pgoutput"),
                                    ]],
                                );
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut stream,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("val"), Some("25"), Some("t")],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                            } else if up.starts_with("COPY ") {
                                let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 2, 0, 0, 0, 0]));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("SET ")
                                || up.starts_with("BEGIN")
                                || up.starts_with("COMMIT")
                                || up.starts_with("ROLLBACK")
                            {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("START_REPLICATION") {
                                let sess = sn.fetch_add(1, Ordering::AcqRel) + 1;
                                let start_lsn = parse_start_repl_lsn(&sql);
                                starts.lock().unwrap().push((sess, start_lsn));
                                let _ = stream.write_all(&pg_copy_both_resp());

                                if sess == 1 {
                                    // Session 1: BeginPrepare/Insert/Prepare('g1'), then ordinary
                                    // Begin/Insert/Commit(id=2,'x'), then keepalive forcing flush/ACK!
                                    let frames = vec![
                                        pg_xlog_data(0x1F00, 0x1F10, &enc_relation(16385, "public", "t", &rel_cols)),
                                        pg_xlog_data(prepare_lsn, prepare_end, &enc_begin_prepare(prepare_lsn, prepare_end, 1000, 101, "g1")),
                                        pg_xlog_data(prepare_lsn, prepare_end, &enc_insert(16385, &[Some("1"), Some("p")])),
                                        pg_xlog_data(prepare_lsn, prepare_end, &enc_prepare(prepare_lsn, prepare_end, 1000, 101, "g1")),
                                        pg_xlog_data(0x2080, ord_commit_end, &enc_begin(ord_commit_end, 2000, 102)),
                                        pg_xlog_data(0x2080, ord_commit_end, &enc_insert(16385, &[Some("2"), Some("x")])),
                                        pg_xlog_data(0x2080, ord_commit_end, &enc_commit(0x20E0, ord_commit_end, 2000)),
                                        pg_keepalive(ord_commit_end, true),
                                    ];
                                    for f in frames {
                                        let _ = stream.write_all(&f);
                                    }
                                    let _ = stream.flush();
                                    for a in read_standby_acks(&mut stream, Duration::from_millis(350)) {
                                        acks.lock().unwrap().push((sess, a));
                                    }
                                    let _ = stream.write_all(&pg_frame(b'c', &[]));
                                    let _ = stream.flush();
                                    return;
                                } else if sess == 2 {
                                    // Session 2: Simulate real PostgreSQL replay semantics!
                                    // Resends Prepare('g1') ONLY IF start_lsn <= prepare_lsn;
                                    // otherwise sends ONLY CommitPrepared('g1')!
                                    let mut frames = vec![pg_xlog_data(
                                        0x1F00,
                                        0x1F10,
                                        &enc_relation(16385, "public", "t", &rel_cols),
                                    )];
                                    if start_lsn <= prepare_lsn {
                                        frames.push(pg_xlog_data(
                                            prepare_lsn,
                                            prepare_end,
                                            &enc_begin_prepare(prepare_lsn, prepare_end, 1000, 101, "g1"),
                                        ));
                                        frames.push(pg_xlog_data(
                                            prepare_lsn,
                                            prepare_end,
                                            &enc_insert(16385, &[Some("1"), Some("p")]),
                                        ));
                                        frames.push(pg_xlog_data(
                                            prepare_lsn,
                                            prepare_end,
                                            &enc_prepare(prepare_lsn, prepare_end, 1000, 101, "g1"),
                                        ));
                                        frames.push(pg_xlog_data(
                                            0x2080,
                                            ord_commit_end,
                                            &enc_begin(ord_commit_end, 2000, 102),
                                        ));
                                        frames.push(pg_xlog_data(
                                            0x2080,
                                            ord_commit_end,
                                            &enc_insert(16385, &[Some("2"), Some("x")]),
                                        ));
                                        frames.push(pg_xlog_data(
                                            0x2080,
                                            ord_commit_end,
                                            &enc_commit(0x20E0, ord_commit_end, 2000),
                                        ));
                                    }
                                    frames.push(pg_xlog_data(
                                        0x2180,
                                        commit_prep_end,
                                        &enc_commit_prepared(0x21E0, commit_prep_end, 3000, 101, "g1"),
                                    ));
                                    frames.push(pg_keepalive(commit_prep_end, true));
                                    for f in frames {
                                        let _ = stream.write_all(&f);
                                    }
                                    let _ = stream.flush();
                                    for a in read_standby_acks(&mut stream, Duration::from_millis(350)) {
                                        acks.lock().unwrap().push((sess, a));
                                    }
                                    let _ = stream.write_all(&pg_frame(b'c', &[]));
                                    let _ = stream.flush();
                                    return;
                                } else {
                                    // Session 3 (Check 2): CommitPrepared for UNKNOWN gid!
                                    let frames = vec![pg_xlog_data(
                                        0x2300,
                                        0x2350,
                                        &enc_commit_prepared(0x2340, 0x2350, 4000, 999, "ghost_gid"),
                                    )];
                                    for f in frames {
                                        let _ = stream.write_all(&f);
                                    }
                                    let _ = stream.flush();
                                    let _ = read_standby_acks(&mut stream, Duration::from_millis(250));
                                    return;
                                }
                            } else {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Session 1: Prepare('g1') + ordinary commit(id=2,'x') + flush
    let runner1 = PgMirrorRunner::new(make_mock_cfg(port, "slot_2pc", ck_path.clone()), Arc::clone(&sink)).unwrap();
    let _ = runner1.run_single_session(&AtomicBool::new(false));

    // Verify checkpoint AND every StandbyStatusUpdate ACK in Session 1 stayed strictly < prepare_lsn!
    let ck_after_s1 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert!(
        ck_after_s1.confirmed_flush_lsn < prepare_lsn,
        "confirmed_flush_lsn ({:#x}) MUST stay strictly below pending PREPARE ({:#x})",
        ck_after_s1.confirmed_flush_lsn,
        prepare_lsn
    );
    let s1_acks: Vec<u64> = observed_acks
        .lock()
        .unwrap()
        .iter()
        .filter(|(s, _)| *s == 1)
        .map(|(_, a)| *a)
        .collect();
    assert!(!s1_acks.is_empty(), "expected at least one StandbyStatusUpdate in session 1");
    for a in &s1_acks {
        assert!(
            *a < prepare_lsn,
            "StandbyStatusUpdate ack {a:#x} MUST stay strictly below prepare_lsn {prepare_lsn:#x}"
        );
    }

    // Ordinary commit (id=2) was applied immediately even while g1 was pending!
    let r_mid = db
        .query("SELECT id, val FROM t FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(r_mid.rows, vec![vec![JsonValue::Int(2), JsonValue::String("x".into())]]);

    // Session 2: Brand-new runner sharing the same checkpoint path!
    let runner2 = PgMirrorRunner::new(make_mock_cfg(port, "slot_2pc", ck_path.clone()), Arc::clone(&sink)).unwrap();
    let _ = runner2.run_single_session(&AtomicBool::new(false));

    let r_final = db
        .query("SELECT id, val FROM t FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        r_final.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("p".into())],
            vec![JsonValue::Int(2), JsonValue::String("x".into())],
        ],
        "g1's prepared row (id=1,'p') MUST survive restart and commit cleanly!"
    );
    assert_eq!(runner2.metrics().two_phase_committed_total.load(Ordering::Relaxed), 1);
    let ck_after_s2 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(ck_after_s2.confirmed_flush_lsn, commit_prep_end);

    // Session 3 (Acceptance Check 2): CommitPrepared for UNKNOWN gid MUST fail closed!
    let runner3 = PgMirrorRunner::new(make_mock_cfg(port, "slot_2pc", ck_path.clone()), Arc::clone(&sink)).unwrap();
    let err = runner3
        .run_until_shutdown(Arc::new(AtomicBool::new(false)))
        .expect_err("COMMIT PREPARED for unknown gid must return Err");
    assert!(
        matches!(err, DbError::Corruption(_)) && err.to_string().contains("ghost_gid"),
        "expected DbError::Corruption naming ghost_gid, got {err:?}"
    );
    assert_eq!(
        runner3.metrics().two_phase_committed_total.load(Ordering::Relaxed),
        0,
        "unknown gid must NOT increment two_phase_committed_total"
    );
    assert_eq!(
        runner3.metrics().reconnects_total.load(Ordering::Relaxed),
        0,
        "unknown gid must fail fast without infinite reconnect loop"
    );
    let ck_after_s3 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(
        ck_after_s3.confirmed_flush_lsn, commit_prep_end,
        "unknown gid must leave confirmed_flush_lsn unchanged"
    );

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// CHECK (Mock): Deterministic TOAST row error fails fast (0 reconnects!)
// ============================================================================

#[test]
fn test_deterministic_toast_row_error_does_not_loop_forever() {
    let tmp = TempDir::new("tdb_det_err");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_toast.pgcd");

    let rel_cols = [(true, "id", 20u32), (false, "n", 20u32), (false, "v", 25u32)];
    let stop = Arc::new(AtomicBool::new(false));
    let repl_sessions = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop_c = Arc::clone(&stop);
    let rs_c = Arc::clone(&repl_sessions);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let rs = Arc::clone(&rs_c);
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("6666666"), Some("1"), Some("0/1000"), Some("postgres")]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                            } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                send_result_set(
                                    &mut stream,
                                    &["schemaname", "tablename"],
                                    &[vec![Some("public"), Some("b")]],
                                );
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                send_result_set(&mut stream, &["slot_name"], &[]);
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                send_result_set(
                                    &mut stream,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("slot_toast"),
                                        Some("0/1000"),
                                        Some("00000001-00000001-1"),
                                        Some("pgoutput"),
                                    ]],
                                );
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut stream,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("n"), Some("20"), Some("t")],
                                        vec![Some("v"), Some("25"), Some("t")],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                            } else if up.starts_with("COPY ") {
                                let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 3, 0, 0, 0, 0, 0, 0]));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("START_REPLICATION") {
                                rs.fetch_add(1, Ordering::AcqRel);
                                let _ = stream.write_all(&pg_copy_both_resp());
                                let frames = vec![
                                    pg_xlog_data(0x1100, 0x1110, &enc_relation(16386, "public", "b", &rel_cols)),
                                    pg_xlog_data(0x1200, 0x1240, &enc_begin(0x1240, 1000, 201)),
                                    pg_xlog_data(
                                        0x1200,
                                        0x1240,
                                        &enc_update_toast(16386, &[Some("7"), Some("1"), None], &[2]),
                                    ),
                                    pg_xlog_data(0x1200, 0x1240, &enc_commit(0x1230, 0x1240, 1000)),
                                ];
                                for f in frames {
                                    let _ = stream.write_all(&f);
                                }
                                let _ = stream.flush();
                                let _ = read_standby_acks(&mut stream, Duration::from_millis(200));
                                return;
                            } else {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut cfg = make_mock_cfg(port, "slot_toast", ck_path);
    cfg.pgoutput_two_phase = false;
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let err = runner
        .run_until_shutdown(Arc::new(AtomicBool::new(false)))
        .expect_err("deterministic TOAST hydration failure under FailClosed must return Err immediately");
    assert!(
        matches!(err, DbError::Corruption(_))
            && err.to_string().contains("cannot hydrate unchanged TOAST"),
        "expected Corruption TOAST error, got {err:?}"
    );
    assert_eq!(
        runner.metrics().reconnects_total.load(Ordering::Relaxed),
        0,
        "deterministic row error MUST NOT trigger reconnect loop"
    );
    assert_eq!(repl_sessions.load(Ordering::Acquire), 1);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// (Mock): Replay inside a 2PC hold window skips EVERY already-applied commit kind
// ============================================================================

fn tdb_enc_truncate(rel_ids: &[u32]) -> Vec<u8> {
    let mut b = vec![b'T'];
    b.extend_from_slice(&(rel_ids.len() as u32).to_be_bytes());
    b.push(0); // options
    for &rid in rel_ids {
        b.extend_from_slice(&rid.to_be_bytes());
    }
    b
}

fn tdb_enc_stream_start(xid: u32, first: bool) -> Vec<u8> {
    let mut b = vec![b'S'];
    b.extend_from_slice(&xid.to_be_bytes());
    b.push(u8::from(first));
    b
}

fn tdb_enc_stream_stop() -> Vec<u8> {
    vec![b'E']
}

fn tdb_enc_stream_insert(xid: u32, rel_id: u32, vals: &[Option<&str>]) -> Vec<u8> {
    let mut b = vec![b'I'];
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'N');
    b.extend_from_slice(&enc_tuple(vals, &[]));
    b
}

fn tdb_enc_stream_commit(xid: u32, commit_lsn: u64, end_lsn: u64, ts: i64) -> Vec<u8> {
    let mut b = vec![b'c'];
    b.extend_from_slice(&xid.to_be_bytes());
    b.push(0);
    b.extend_from_slice(&commit_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b
}

/// WAL shared by both sessions. `g_hold` (into `u`) stays prepared the whole time and pins
/// `confirmed_flush_lsn` below 0x2000, while these commits on `t` are applied in session 1:
/// COMMIT PREPARED `g_a` (insert 1) -> TRUNCATE -> STREAM COMMIT (insert 9) -> TRUNCATE ->
/// COMMIT PREPARED `g_b` (TRUNCATE) -> insert 7. PostgreSQL ends with `t` = {7}. Lock order is
/// realistic: `g_hold` never touches `t`, and `g_b`'s TRUNCATE commits before the insert of 7.
fn tdb_replay_frames(rel_cols: &[(bool, &str, u32)]) -> Vec<Vec<u8>> {
    vec![
        pg_xlog_data(0x1F00, 0x1F10, &enc_relation(16385, "public", "t", rel_cols)),
        pg_xlog_data(0x1F10, 0x1F20, &enc_relation(16386, "public", "u", rel_cols)),
        // g_hold: prepared, unresolved through session 1.
        pg_xlog_data(0x2000, 0x2040, &enc_begin_prepare(0x2000, 0x2040, 1000, 101, "g_hold")),
        pg_xlog_data(0x2000, 0x2040, &enc_insert(16386, &[Some("50"), Some("hold")])),
        pg_xlog_data(0x2000, 0x2040, &enc_prepare(0x2000, 0x2040, 1000, 101, "g_hold")),
        // g_a: prepared then committed (insert t.1).
        pg_xlog_data(0x2100, 0x2140, &enc_begin_prepare(0x2100, 0x2140, 1100, 102, "g_a")),
        pg_xlog_data(0x2100, 0x2140, &enc_insert(16385, &[Some("1"), Some("a")])),
        pg_xlog_data(0x2100, 0x2140, &enc_prepare(0x2100, 0x2140, 1100, 102, "g_a")),
        pg_xlog_data(0x21E0, 0x2200, &enc_commit_prepared(0x21E0, 0x2200, 1200, 102, "g_a")),
        // Ordinary TRUNCATE t.
        pg_xlog_data(0x2280, 0x2300, &enc_begin(0x22E0, 1300, 103)),
        pg_xlog_data(0x2280, 0x2300, &tdb_enc_truncate(&[16385])),
        pg_xlog_data(0x2280, 0x2300, &enc_commit(0x22E0, 0x2300, 1300)),
        // Streamed transaction 104 (insert t.9) + STREAM COMMIT.
        pg_xlog_data(0x2310, 0x2320, &tdb_enc_stream_start(104, true)),
        pg_xlog_data(0x2320, 0x2330, &tdb_enc_stream_insert(104, 16385, &[Some("9"), Some("s")])),
        pg_xlog_data(0x2330, 0x2340, &tdb_enc_stream_stop()),
        pg_xlog_data(0x23E0, 0x2400, &tdb_enc_stream_commit(104, 0x23E0, 0x2400, 1400)),
        // Ordinary TRUNCATE t.
        pg_xlog_data(0x2480, 0x2500, &enc_begin(0x24E0, 1500, 105)),
        pg_xlog_data(0x2480, 0x2500, &tdb_enc_truncate(&[16385])),
        pg_xlog_data(0x2480, 0x2500, &enc_commit(0x24E0, 0x2500, 1500)),
        // g_b: prepared TRUNCATE t, then committed.
        pg_xlog_data(0x2540, 0x2560, &enc_begin_prepare(0x2540, 0x2560, 1550, 106, "g_b")),
        pg_xlog_data(0x2540, 0x2560, &tdb_enc_truncate(&[16385])),
        pg_xlog_data(0x2540, 0x2560, &enc_prepare(0x2540, 0x2560, 1550, 106, "g_b")),
        pg_xlog_data(0x25E0, 0x2600, &enc_commit_prepared(0x25E0, 0x2600, 1600, 106, "g_b")),
        // Ordinary insert t.7 after g_b's TRUNCATE.
        pg_xlog_data(0x2680, 0x2700, &enc_begin(0x26E0, 1700, 107)),
        pg_xlog_data(0x2680, 0x2700, &enc_insert(16385, &[Some("7"), Some("keep")])),
        pg_xlog_data(0x2680, 0x2700, &enc_commit(0x26E0, 0x2700, 1700)),
    ]
}

#[test]
fn test_hold_window_replay_skips_applied_stream_and_2pc_commits_around_truncate() {
    let tmp = TempDir::new("tdb_replay_trunc");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_2pc_trunc.pgcd");

    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];
    let hold_prepare_lsn = 0x2000u64;
    let last_applied_end = 0x2700u64;
    let hold_commit_end = 0x2800u64;
    let shared_frames = Arc::new(tdb_replay_frames(&rel_cols));

    let session_num = Arc::new(AtomicUsize::new(0));
    let observed_start_lsns = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let sn_c = Arc::clone(&session_num);
    let starts_c = Arc::clone(&observed_start_lsns);
    let stop_c = Arc::clone(&stop);
    let frames_c = Arc::clone(&shared_frames);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let sn = Arc::clone(&sn_c);
                    let starts = Arc::clone(&starts_c);
                    let frames = Arc::clone(&frames_c);
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("5555556"), Some("1"), Some("0/1000"), Some("postgres")]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                            } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                send_result_set(
                                    &mut stream,
                                    &["schemaname", "tablename"],
                                    &[vec![Some("public"), Some("t")], vec![Some("public"), Some("u")]],
                                );
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                if sn.load(Ordering::Acquire) > 0 {
                                    send_result_set(&mut stream, &["slot_name"], &[vec![Some("slot_2pc_trunc")]]);
                                } else {
                                    send_result_set(&mut stream, &["slot_name"], &[]);
                                }
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                send_result_set(
                                    &mut stream,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("slot_2pc_trunc"),
                                        Some("0/1000"),
                                        Some("00000001-00000001-1"),
                                        Some("pgoutput"),
                                    ]],
                                );
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut stream,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("val"), Some("25"), Some("t")],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                            } else if up.starts_with("COPY ") {
                                let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 2, 0, 0, 0, 0]));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("START_REPLICATION") {
                                let sess = sn.fetch_add(1, Ordering::AcqRel) + 1;
                                let start_lsn = parse_start_repl_lsn(&sql);
                                starts.lock().unwrap().push((sess, start_lsn));
                                let _ = stream.write_all(&pg_copy_both_resp());
                                let mut out: Vec<Vec<u8>> = Vec::new();
                                if sess == 1 {
                                    out.extend(frames.iter().cloned());
                                    out.push(pg_keepalive(last_applied_end, true));
                                } else {
                                    // Real PostgreSQL replays everything after the restart point,
                                    // then the post-restart COMMIT PREPARED of g_hold.
                                    if start_lsn <= hold_prepare_lsn {
                                        out.extend(frames.iter().cloned());
                                    } else {
                                        out.extend(frames.iter().take(2).cloned());
                                    }
                                    out.push(pg_xlog_data(
                                        0x27E0,
                                        hold_commit_end,
                                        &enc_commit_prepared(0x27E0, hold_commit_end, 1800, 101, "g_hold"),
                                    ));
                                    out.push(pg_keepalive(hold_commit_end, true));
                                }
                                for f in out {
                                    let _ = stream.write_all(&f);
                                }
                                let _ = stream.flush();
                                let _ = read_standby_acks(&mut stream, Duration::from_millis(400));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.flush();
                                return;
                            } else {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let live_rows = |table: &str| {
        db.query(&format!(
            "SELECT id, val FROM {table} FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC"
        ))
        .unwrap()
        .rows
    };
    let mk_cfg = || {
        let mut cfg = make_mock_cfg(port, "slot_2pc_trunc", ck_path.clone());
        cfg.pgoutput_streaming = true;
        cfg
    };

    // Session 1: every commit on `t` is applied while g_hold pins the checkpoint.
    let runner1 = PgMirrorRunner::new(mk_cfg(), Arc::clone(&sink)).unwrap();
    let _ = runner1.run_single_session(&AtomicBool::new(false));
    let ck1 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert!(
        ck1.confirmed_flush_lsn < hold_prepare_lsn,
        "g_hold must pin confirmed_flush_lsn ({:#x}) below its PREPARE ({hold_prepare_lsn:#x})",
        ck1.confirmed_flush_lsn
    );
    assert_eq!(
        ck1.applied_end_lsn, last_applied_end,
        "session 1 must have applied every commit through {last_applied_end:#x}"
    );
    assert_eq!(
        live_rows("t"),
        vec![vec![JsonValue::Int(7), JsonValue::String("keep".into())]],
        "session 1 must mirror PostgreSQL's t = {{7}}"
    );
    assert!(live_rows("u").is_empty(), "g_hold is still prepared after session 1");

    // Session 2: restart replays from below g_hold's PREPARE. Every commit already applied
    // (COMMIT PREPARED g_a, STREAM COMMIT 104, COMMIT PREPARED g_b and the ordinary ones) must be
    // skipped, so no row comes back after a skipped TRUNCATE and no replayed TRUNCATE wipes the
    // skipped insert of 7.
    let runner2 = PgMirrorRunner::new(mk_cfg(), Arc::clone(&sink)).unwrap();
    let _ = runner2.run_single_session(&AtomicBool::new(false));
    let s2_start = observed_start_lsns
        .lock()
        .unwrap()
        .iter()
        .find(|(s, _)| *s == 2)
        .map(|(_, l)| *l)
        .expect("session 2 START_REPLICATION observed");
    assert!(
        s2_start <= hold_prepare_lsn,
        "session 2 must restart at or below g_hold's PREPARE, got {s2_start:#x}"
    );
    assert_eq!(
        live_rows("t"),
        vec![vec![JsonValue::Int(7), JsonValue::String("keep".into())]],
        "replayed STREAM COMMIT / COMMIT PREPARED must not re-apply across an already-applied TRUNCATE"
    );
    assert_eq!(
        live_rows("u"),
        vec![vec![JsonValue::Int(50), JsonValue::String("hold".into())]],
        "g_hold's prepared row must commit after restart"
    );
    let ck2 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(ck2.confirmed_flush_lsn, hold_commit_end);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// (Mock): The OLDER prepared tx resolves first; its hold carries to the younger one
// ============================================================================

/// WAL for the hold-carry test. An ordinary commit ends (0x2100) between PREPARE `g1` (0x2000)
/// and PREPARE `g2` (0x2200), and `g1`, the older one, commits first while `g2` stays prepared.
/// `take_prepared` must carry `g1`'s hold onto `g2`. Without the carry the hold becomes `g2`'s
/// own PREPARE, the flush advances the checkpoint to the ordinary commit's end (past `g1`'s
/// PREPARE), and a restart there receives COMMIT PREPARED `g1` without its PREPARE and halts on
/// the unknown gid.
fn tdb_carry_frames(rel_cols: &[(bool, &str, u32)]) -> Vec<Vec<u8>> {
    vec![
        pg_xlog_data(0x1F00, 0x1F10, &enc_relation(16385, "public", "t", rel_cols)),
        // g1: prepared first (insert t.1).
        pg_xlog_data(0x2000, 0x2040, &enc_begin_prepare(0x2000, 0x2040, 1000, 201, "g1")),
        pg_xlog_data(0x2000, 0x2040, &enc_insert(16385, &[Some("1"), Some("g1")])),
        pg_xlog_data(0x2000, 0x2040, &enc_prepare(0x2000, 0x2040, 1000, 201, "g1")),
        // Ordinary commit (insert t.2) ending between the two PREPAREs.
        pg_xlog_data(0x2080, 0x2100, &enc_begin(0x20E0, 1100, 202)),
        pg_xlog_data(0x2080, 0x2100, &enc_insert(16385, &[Some("2"), Some("ord")])),
        pg_xlog_data(0x2080, 0x2100, &enc_commit(0x20E0, 0x2100, 1100)),
        // g2: prepared second (insert t.3), still prepared at the end of session 1.
        pg_xlog_data(0x2200, 0x2240, &enc_begin_prepare(0x2200, 0x2240, 1200, 203, "g2")),
        pg_xlog_data(0x2200, 0x2240, &enc_insert(16385, &[Some("3"), Some("g2")])),
        pg_xlog_data(0x2200, 0x2240, &enc_prepare(0x2200, 0x2240, 1200, 203, "g2")),
        // COMMIT PREPARED g1: the older prepared tx resolves first.
        pg_xlog_data(0x22E0, 0x2300, &enc_commit_prepared(0x22E0, 0x2300, 1300, 201, "g1")),
    ]
}

#[test]
fn test_hold_carry_keeps_checkpoint_below_older_prepare_resolved_first() {
    let tmp = TempDir::new("tdb_hold_carry");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_2pc_carry.pgcd");

    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];
    let g1_prepare_lsn = 0x2000u64;
    let g1_commit_end = 0x2300u64;
    let g2_commit_end = 0x2400u64;
    let shared_frames = Arc::new(tdb_carry_frames(&rel_cols));

    let session_num = Arc::new(AtomicUsize::new(0));
    let observed_acks = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
    let observed_start_lsns = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let sn_c = Arc::clone(&session_num);
    let acks_c = Arc::clone(&observed_acks);
    let starts_c = Arc::clone(&observed_start_lsns);
    let stop_c = Arc::clone(&stop);
    let frames_c = Arc::clone(&shared_frames);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let sn = Arc::clone(&sn_c);
                    let acks = Arc::clone(&acks_c);
                    let starts = Arc::clone(&starts_c);
                    let frames = Arc::clone(&frames_c);
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("5555557"), Some("1"), Some("0/1000"), Some("postgres")]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                            } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                send_result_set(
                                    &mut stream,
                                    &["schemaname", "tablename"],
                                    &[vec![Some("public"), Some("t")]],
                                );
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                if sn.load(Ordering::Acquire) > 0 {
                                    send_result_set(&mut stream, &["slot_name"], &[vec![Some("slot_2pc_carry")]]);
                                } else {
                                    send_result_set(&mut stream, &["slot_name"], &[]);
                                }
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                send_result_set(
                                    &mut stream,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("slot_2pc_carry"),
                                        Some("0/1000"),
                                        Some("00000001-00000001-1"),
                                        Some("pgoutput"),
                                    ]],
                                );
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut stream,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("val"), Some("25"), Some("t")],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                            } else if up.starts_with("COPY ") {
                                let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 2, 0, 0, 0, 0]));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("START_REPLICATION") {
                                let sess = sn.fetch_add(1, Ordering::AcqRel) + 1;
                                let start_lsn = parse_start_repl_lsn(&sql);
                                starts.lock().unwrap().push((sess, start_lsn));
                                let _ = stream.write_all(&pg_copy_both_resp());
                                let mut out: Vec<Vec<u8>> = Vec::new();
                                if sess == 1 {
                                    out.extend(frames.iter().cloned());
                                    out.push(pg_keepalive(g1_commit_end, true));
                                } else {
                                    // Like PostgreSQL: a restart at or below g1's PREPARE replays
                                    // everything. A restart past it (the checkpoint the missing
                                    // carry would leave, 0x2100) gets neither g1's PREPARE nor the
                                    // ordinary commit, only PREPARE g2 and COMMIT PREPARED g1.
                                    if start_lsn <= g1_prepare_lsn {
                                        out.extend(frames.iter().cloned());
                                    } else {
                                        out.extend(frames.iter().take(1).cloned());
                                        out.extend(frames.iter().skip(7).cloned());
                                    }
                                    out.push(pg_xlog_data(
                                        0x23E0,
                                        g2_commit_end,
                                        &enc_commit_prepared(0x23E0, g2_commit_end, 1400, 203, "g2"),
                                    ));
                                    out.push(pg_keepalive(g2_commit_end, true));
                                }
                                for f in out {
                                    let _ = stream.write_all(&f);
                                }
                                let _ = stream.flush();
                                for a in read_standby_acks(&mut stream, Duration::from_millis(400)) {
                                    acks.lock().unwrap().push((sess, a));
                                }
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.flush();
                                return;
                            } else {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let live_rows = || {
        db.query("SELECT id, val FROM t FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
            .unwrap()
            .rows
    };
    let mk_cfg = || {
        let mut cfg = make_mock_cfg(port, "slot_2pc_carry", ck_path.clone());
        // No flush until the keepalive, so the ordinary commit and COMMIT PREPARED g1 land in the
        // same flush. With `flush_max_rows = 1` the ordinary commit would flush on its own while
        // g1 still pins the hold, and the checkpoint would stay below 0x2000 even without the
        // carry.
        cfg.flush_max_rows = 1_000;
        cfg.flush_interval = Duration::from_secs(60);
        cfg
    };

    // Session 1: g1 commits first while g2 is still prepared.
    let runner1 = PgMirrorRunner::new(mk_cfg(), Arc::clone(&sink)).unwrap();
    let _ = runner1.run_single_session(&AtomicBool::new(false));
    let ck1 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(
        ck1.applied_end_lsn, g1_commit_end,
        "session 1 must apply the ordinary commit and COMMIT PREPARED g1"
    );
    assert_eq!(
        live_rows(),
        vec![
            vec![JsonValue::Int(1), JsonValue::String("g1".into())],
            vec![JsonValue::Int(2), JsonValue::String("ord".into())],
        ],
        "session 1 must mirror g1's row and the ordinary commit's row, not g2's"
    );
    assert!(
        ck1.confirmed_flush_lsn < g1_prepare_lsn,
        "hold carry: with g2 still prepared, confirmed_flush_lsn ({:#x}) must stay below g1's PREPARE ({g1_prepare_lsn:#x}) after g1 resolves, not advance to the ordinary commit's end (0x2100)",
        ck1.confirmed_flush_lsn
    );
    {
        let acks = observed_acks.lock().unwrap();
        let s1_acks: Vec<u64> = acks.iter().filter(|(s, _)| *s == 1).map(|(_, a)| *a).collect();
        assert!(!s1_acks.is_empty(), "session 1 must send at least one standby status update");
        for a in &s1_acks {
            assert!(
                *a < g1_prepare_lsn,
                "hold carry: session 1 ACK {a:#x} must stay below g1's PREPARE ({g1_prepare_lsn:#x})"
            );
        }
    }

    // Session 2: the restart point is below g1's PREPARE, so the replay carries PREPARE g1 again,
    // COMMIT PREPARED g1 finds its gid and is skipped as already applied, and g2 commits.
    let runner2 = PgMirrorRunner::new(mk_cfg(), Arc::clone(&sink)).unwrap();
    let _ = runner2.run_single_session(&AtomicBool::new(false));
    let s2_start = observed_start_lsns
        .lock()
        .unwrap()
        .iter()
        .find(|(s, _)| *s == 2)
        .map(|(_, l)| *l)
        .expect("session 2 START_REPLICATION observed");
    assert!(
        s2_start <= g1_prepare_lsn,
        "session 2 must restart at or below g1's PREPARE, got {s2_start:#x}"
    );
    assert_eq!(
        live_rows(),
        vec![
            vec![JsonValue::Int(1), JsonValue::String("g1".into())],
            vec![JsonValue::Int(2), JsonValue::String("ord".into())],
            vec![JsonValue::Int(3), JsonValue::String("g2".into())],
        ],
        "after restart, g1 and the ordinary commit must not be applied twice and g2 must commit"
    );
    let ck2 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(ck2.confirmed_flush_lsn, g2_commit_end);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// (Mock): scripted multi-session replication server for the tests below
// ============================================================================

/// Frames one replication session streams, given its 1-based session number and the LSN the
/// mirror asked to start from.
type TwoPhaseScript = dyn Fn(usize, u64) -> Vec<Vec<u8>> + Send + Sync;

/// How long a mock session reads standby status updates after its last frame, at least.
const TWO_PHASE_ACK_MIN_WINDOW: Duration = Duration::from_millis(400);
/// Upper bound on waiting for the expected final ack, for a slow runner.
const TWO_PHASE_ACK_MAX_WAIT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct TwoPhaseMockState {
    slot: &'static str,
    system_id: &'static str,
    tables: &'static [&'static str],
    session_num: Arc<AtomicUsize>,
    acks: Arc<Mutex<Vec<(usize, u64)>>>,
    starts: Arc<Mutex<Vec<(usize, u64)>>>,
    script: Arc<TwoPhaseScript>,
    final_ack: Option<u64>,
}

/// Mock PostgreSQL server: it answers the setup queries for the published `tables` (columns
/// `id bigint` primary key and `val text`), streams the `script` frames on every
/// START_REPLICATION, records every standby status update the mirror sends in that session,
/// then ends the session with CopyDone. With `final_ack` set, each session keeps collecting
/// acks until one at or above it arrives (up to `TWO_PHASE_ACK_MAX_WAIT`) instead of for a fixed
/// window, so a test that asserts the final ack does not depend on runner speed.
struct TwoPhaseScriptedMock {
    port: u16,
    stop: Arc<AtomicBool>,
    state: TwoPhaseMockState,
    srv: Option<thread::JoinHandle<()>>,
}

impl TwoPhaseScriptedMock {
    fn spawn(
        slot: &'static str,
        system_id: &'static str,
        tables: &'static [&'static str],
        final_ack: Option<u64>,
        script: Arc<TwoPhaseScript>,
    ) -> Self {
        let state = TwoPhaseMockState {
            slot,
            system_id,
            tables,
            session_num: Arc::new(AtomicUsize::new(0)),
            acks: Arc::new(Mutex::new(Vec::new())),
            starts: Arc::new(Mutex::new(Vec::new())),
            script,
            final_ack,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop_c = Arc::clone(&stop);
        let state_c = state.clone();
        let srv = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let st = state_c.clone();
                        workers.push(thread::spawn(move || two_phase_mock_serve(stream, st)));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            port,
            stop,
            state,
            srv: Some(srv),
        }
    }

    /// Flush LSNs of the standby status updates received in `session`, in the order sent.
    fn acks_of(&self, session: usize) -> Vec<u64> {
        self.state
            .acks
            .lock()
            .unwrap()
            .iter()
            .filter(|(s, _)| *s == session)
            .map(|(_, a)| *a)
            .collect()
    }

    fn start_of(&self, session: usize) -> Option<u64> {
        self.state
            .starts
            .lock()
            .unwrap()
            .iter()
            .find(|(s, _)| *s == session)
            .map(|(_, l)| *l)
    }
}

impl Drop for TwoPhaseScriptedMock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(srv) = self.srv.take() {
            let _ = srv.join();
        }
    }
}

fn two_phase_mock_serve(mut stream: TcpStream, st: TwoPhaseMockState) {
    if !read_startup(&mut stream) {
        return;
    }
    while let Some(sql) = read_frontend_query(&mut stream) {
        let up = sql.trim().to_ascii_uppercase();
        if up == "SHOW WAL_LEVEL" {
            send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
        } else if up == "IDENTIFY_SYSTEM" {
            send_result_set(
                &mut stream,
                &["systemid", "timeline", "xlogpos", "dbname"],
                &[vec![Some(st.system_id), Some("1"), Some("0/1000"), Some("postgres")]],
            );
        } else if up.contains("FROM PG_PUBLICATION WHERE") {
            send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
        } else if up.contains("FROM PG_PUBLICATION_TABLES") {
            let rows: Vec<Vec<Option<&str>>> =
                st.tables.iter().map(|t| vec![Some("public"), Some(*t)]).collect();
            send_result_set(&mut stream, &["schemaname", "tablename"], &rows);
        } else if up.contains("FROM PG_REPLICATION_SLOTS") {
            if st.session_num.load(Ordering::Acquire) > 0 {
                send_result_set(&mut stream, &["slot_name"], &[vec![Some(st.slot)]]);
            } else {
                send_result_set(&mut stream, &["slot_name"], &[]);
            }
        } else if up.starts_with("CREATE_REPLICATION_SLOT") {
            send_result_set(
                &mut stream,
                &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                &[vec![
                    Some(st.slot),
                    Some("0/1000"),
                    Some("00000001-00000001-1"),
                    Some("pgoutput"),
                ]],
            );
        } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
            send_result_set(
                &mut stream,
                &["attname", "atttypid", "nullable"],
                &[
                    vec![Some("id"), Some("20"), Some("f")],
                    vec![Some("val"), Some("25"), Some("t")],
                ],
            );
        } else if up.contains("FROM PG_INDEX") {
            send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
        } else if up.starts_with("COPY ") {
            let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 2, 0, 0, 0, 0]));
            let _ = stream.write_all(&pg_frame(b'c', &[]));
            let _ = stream.write_all(&pg_command_complete("COPY 0"));
            let _ = stream.write_all(&pg_ready());
            let _ = stream.flush();
        } else if up.starts_with("START_REPLICATION") {
            let sess = st.session_num.fetch_add(1, Ordering::AcqRel) + 1;
            let start_lsn = parse_start_repl_lsn(&sql);
            st.starts.lock().unwrap().push((sess, start_lsn));
            let _ = stream.write_all(&pg_copy_both_resp());
            let script: &TwoPhaseScript = st.script.as_ref();
            for f in script(sess, start_lsn) {
                let _ = stream.write_all(&f);
            }
            let _ = stream.flush();
            let (min, max) = (TWO_PHASE_ACK_MIN_WINDOW, TWO_PHASE_ACK_MAX_WAIT);
            let acks = match st.final_ack {
                Some(lsn) => read_standby_acks_until(&mut stream, lsn, min, max),
                None => read_standby_acks(&mut stream, min),
            };
            for a in acks {
                st.acks.lock().unwrap().push((sess, a));
            }
            let _ = stream.write_all(&pg_frame(b'c', &[]));
            let _ = stream.flush();
            return;
        } else {
            let _ = stream.write_all(&pg_command_complete("OK"));
            let _ = stream.write_all(&pg_ready());
            let _ = stream.flush();
        }
    }
}

// ============================================================================
// (Mock): standby status updates never decrease across commit-then-PREPARE adjacency
// ============================================================================

/// An ordinary commit is acknowledged at E, then a PREPARE starts exactly at E. While it is
/// pending, the keepalive reply (`safe_ack_lsn`), the in-memory flush (`flush_committed_batches`)
/// and the spilled flush (`flush_spilled_tx`) each keep the ack from passing the PREPARE. Each
/// must repeat the already-sent E: without the `last_acked_lsn` floor, each sends E - 1 after E.
#[test]
fn test_acks_never_decrease_across_commit_then_prepare_adjacency() {
    let tmp = TempDir::new("tdb_ack_mono");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_2pc_ackmono.pgcd");

    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];
    // E: the end of the first ordinary commit and the LSN of the adjacent PREPARE.
    let adj = 0x2100u64;
    let commit_prepared_end = 0x2400u64;
    let big = "x".repeat(8192);
    let frames: Vec<Vec<u8>> = vec![
        pg_xlog_data(0x1F00, 0x1F10, &enc_relation(16385, "public", "t", &rel_cols)),
        // Ordinary commit ending at E, acknowledged at E while nothing is prepared.
        pg_xlog_data(0x2080, adj, &enc_begin(0x20E0, 1000, 301)),
        pg_xlog_data(0x2080, adj, &enc_insert(16385, &[Some("1"), Some("a")])),
        pg_xlog_data(0x2080, adj, &enc_commit(0x20E0, adj, 1000)),
        // PREPARE g_adj starting exactly at E.
        pg_xlog_data(adj, 0x2140, &enc_begin_prepare(adj, 0x2140, 1100, 302, "g_adj")),
        pg_xlog_data(adj, 0x2140, &enc_insert(16385, &[Some("2"), Some("p")])),
        pg_xlog_data(adj, 0x2140, &enc_prepare(adj, 0x2140, 1100, 302, "g_adj")),
        // Keepalive reply while g_adj is pending.
        pg_keepalive(0x2140, true),
        // Small ordinary commit: flushed in memory while g_adj is pending.
        pg_xlog_data(0x2180, 0x2200, &enc_begin(0x21E0, 1200, 303)),
        pg_xlog_data(0x2180, 0x2200, &enc_insert(16385, &[Some("3"), Some("b")])),
        pg_xlog_data(0x2180, 0x2200, &enc_commit(0x21E0, 0x2200, 1200)),
        pg_keepalive(0x2200, true),
        // Ordinary commit above the spill threshold: flushed from its spill file while pending.
        pg_xlog_data(0x2280, 0x2300, &enc_begin(0x22E0, 1300, 304)),
        pg_xlog_data(0x2280, 0x2300, &enc_insert(16385, &[Some("4"), Some(big.as_str())])),
        pg_xlog_data(0x2280, 0x2300, &enc_commit(0x22E0, 0x2300, 1300)),
        pg_keepalive(0x2300, true),
        // COMMIT PREPARED g_adj releases the hold.
        pg_xlog_data(
            0x23E0,
            commit_prepared_end,
            &enc_commit_prepared(0x23E0, commit_prepared_end, 1400, 302, "g_adj"),
        ),
        pg_keepalive(commit_prepared_end, true),
    ];
    // The asserts below need the final ack at COMMIT PREPARED's end, so wait for it.
    let mock = TwoPhaseScriptedMock::spawn(
        "slot_2pc_ackmono",
        "5555558",
        &["t"],
        Some(commit_prepared_end),
        Arc::new(move |_sess: usize, _start: u64| frames.clone()),
    );

    let mut cfg = make_mock_cfg(mock.port, "slot_2pc_ackmono", ck_path.clone());
    // Only the 8 KiB row passes this threshold, so commits 301 and 303 stay in memory.
    cfg.tx_spill_threshold_bytes = Some(4096);
    let runner = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));

    assert!(
        runner.metrics().tx_spills_total.load(Ordering::Relaxed) >= 1,
        "the large ordinary commit must take the spilled flush path"
    );
    let acks = mock.acks_of(1);
    assert!(
        acks.contains(&adj),
        "the first ordinary commit must be acknowledged at E ({adj:#x}); acks: {acks:#x?}"
    );
    for w in acks.windows(2) {
        assert!(
            w[1] >= w[0],
            "standby status update {:#x} sent after {:#x}; acks must never decrease \
             across commit-then-PREPARE adjacency: {acks:#x?}",
            w[1],
            w[0]
        );
    }
    for a in &acks {
        assert!(
            *a <= adj || *a >= commit_prepared_end,
            "ack {a:#x} passed the PREPARE at {adj:#x} before COMMIT PREPARED: {acks:#x?}"
        );
    }
    assert_eq!(
        acks.iter().max().copied(),
        Some(commit_prepared_end),
        "the ack must reach COMMIT PREPARED's end once the hold is released: {acks:#x?}"
    );
    let ck = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(ck.confirmed_flush_lsn, commit_prepared_end);
    let ids = db
        .query("SELECT id FROM t FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap()
        .rows;
    assert_eq!(
        ids,
        (1..=4).map(|i| vec![JsonValue::Int(i)]).collect::<Vec<_>>(),
        "every commit and the prepared row must be mirrored"
    );
}

// ============================================================================
// (Mock): a replayed ordinary TRUNCATE must not wipe an applied two-phase insert
// ============================================================================

/// `g_hold` (on `u`) pins the restart point below its PREPARE. Behind it, an ordinary TRUNCATE
/// of `t` commits, then `g_x` prepares and commits an insert into `t`. After a restart
/// PostgreSQL replays both. Session 1 already applied them, so both must be skipped. Applying
/// the replayed TRUNCATE again would wipe `g_x`'s row, and `g_x`'s skipped COMMIT PREPARED would
/// not restore it. The last write to `t` is the two-phase commit, so replaying the ordinary
/// commits in order does not hide a missing skip, as it does when an ordinary insert comes last.
#[test]
fn test_replay_skips_applied_ordinary_truncate_before_two_phase_insert() {
    let tmp = TempDir::new("tdb_trunc_2pc");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_2pc_trunc2.pgcd");

    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];
    let hold_prepare_lsn = 0x2000u64;
    let gx_commit_end = 0x2200u64;
    let hold_commit_end = 0x2300u64;
    let frames: Vec<Vec<u8>> = vec![
        pg_xlog_data(0x1F00, 0x1F10, &enc_relation(16385, "public", "t", &rel_cols)),
        pg_xlog_data(0x1F10, 0x1F20, &enc_relation(16386, "public", "u", &rel_cols)),
        // g_hold: prepared on u, unresolved through session 1.
        pg_xlog_data(0x2000, 0x2040, &enc_begin_prepare(0x2000, 0x2040, 1000, 401, "g_hold")),
        pg_xlog_data(0x2000, 0x2040, &enc_insert(16386, &[Some("50"), Some("hold")])),
        pg_xlog_data(0x2000, 0x2040, &enc_prepare(0x2000, 0x2040, 1000, 401, "g_hold")),
        // Ordinary TRUNCATE t.
        pg_xlog_data(0x2080, 0x2100, &enc_begin(0x20E0, 1100, 402)),
        pg_xlog_data(0x2080, 0x2100, &tdb_enc_truncate(&[16385])),
        pg_xlog_data(0x2080, 0x2100, &enc_commit(0x20E0, 0x2100, 1100)),
        // g_x: prepared insert t.5, committed after the TRUNCATE.
        pg_xlog_data(0x2140, 0x2180, &enc_begin_prepare(0x2140, 0x2180, 1200, 403, "g_x")),
        pg_xlog_data(0x2140, 0x2180, &enc_insert(16385, &[Some("5"), Some("twopc")])),
        pg_xlog_data(0x2140, 0x2180, &enc_prepare(0x2140, 0x2180, 1200, 403, "g_x")),
        pg_xlog_data(
            0x21E0,
            gx_commit_end,
            &enc_commit_prepared(0x21E0, gx_commit_end, 1300, 403, "g_x"),
        ),
    ];
    let mock = TwoPhaseScriptedMock::spawn(
        "slot_2pc_trunc2",
        "5555559",
        &["t", "u"],
        None,
        Arc::new(move |sess: usize, start_lsn: u64| {
            let mut out: Vec<Vec<u8>> = Vec::new();
            if sess == 1 {
                out.extend(frames.iter().cloned());
                out.push(pg_keepalive(gx_commit_end, true));
                return out;
            }
            // Like PostgreSQL: a restart at or below g_hold's PREPARE replays everything after
            // it, then the post-restart COMMIT PREPARED of g_hold.
            if start_lsn <= hold_prepare_lsn {
                out.extend(frames.iter().cloned());
            } else {
                out.extend(frames.iter().take(2).cloned());
            }
            out.push(pg_xlog_data(
                0x22E0,
                hold_commit_end,
                &enc_commit_prepared(0x22E0, hold_commit_end, 1400, 401, "g_hold"),
            ));
            out.push(pg_keepalive(hold_commit_end, true));
            out
        }),
    );

    let live_rows = |table: &str| {
        db.query(&format!(
            "SELECT id, val FROM {table} FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC"
        ))
        .unwrap()
        .rows
    };
    let only_gx_row = vec![vec![JsonValue::Int(5), JsonValue::String("twopc".into())]];

    // Session 1: the TRUNCATE and g_x's insert are applied while g_hold pins the checkpoint.
    let runner1 = PgMirrorRunner::new(
        make_mock_cfg(mock.port, "slot_2pc_trunc2", ck_path.clone()),
        Arc::clone(&sink),
    )
    .unwrap();
    let _ = runner1.run_single_session(&AtomicBool::new(false));
    let ck1 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert!(
        ck1.confirmed_flush_lsn < hold_prepare_lsn,
        "g_hold must pin confirmed_flush_lsn ({:#x}) below its PREPARE ({hold_prepare_lsn:#x})",
        ck1.confirmed_flush_lsn
    );
    assert_eq!(
        ck1.applied_end_lsn, gx_commit_end,
        "session 1 must apply the TRUNCATE and COMMIT PREPARED g_x"
    );
    assert_eq!(live_rows("t"), only_gx_row, "session 1 must mirror PostgreSQL's t = {{5}}");
    assert!(live_rows("u").is_empty(), "g_hold is still prepared after session 1");

    // Session 2: the replay from below g_hold's PREPARE carries the TRUNCATE and g_x again.
    let runner2 = PgMirrorRunner::new(
        make_mock_cfg(mock.port, "slot_2pc_trunc2", ck_path.clone()),
        Arc::clone(&sink),
    )
    .unwrap();
    let _ = runner2.run_single_session(&AtomicBool::new(false));
    let s2_start = mock.start_of(2).expect("session 2 START_REPLICATION observed");
    assert!(
        s2_start <= hold_prepare_lsn,
        "session 2 must restart at or below g_hold's PREPARE, got {s2_start:#x}"
    );
    assert_eq!(
        live_rows("t"),
        only_gx_row,
        "the replayed ordinary TRUNCATE was already applied and must be skipped; \
         applying it again wipes g_x's row, and g_x's skipped COMMIT PREPARED does not restore it"
    );
    assert_eq!(
        live_rows("u"),
        vec![vec![JsonValue::Int(50), JsonValue::String("hold".into())]],
        "g_hold's prepared row must commit after restart"
    );
    let ck2 = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert_eq!(ck2.confirmed_flush_lsn, hold_commit_end);
}

// ============================================================================
// (Mock): Retrying an interrupted backfill into a SHARED destination fails closed
// ============================================================================

#[test]
fn test_shared_destination_interrupted_backfill_retry_fails_closed() {
    let tmp = TempDir::new("tdb_shared");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_shared.pgcd");

    // `events` holds ev_p1's mirrored row and a row ev_p2's interrupted backfill wrote.
    db.query("CREATE TABLE IF NOT EXISTS `events` (`id` Int64, `val` Nullable(String), `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)").unwrap();
    let seed = |id: i64, val: &str| -> BTreeMap<String, JsonValue> {
        let mut r = BTreeMap::new();
        r.insert("id".to_string(), JsonValue::Int(id));
        r.insert("val".to_string(), JsonValue::String(val.to_string()));
        r.insert("_peerdb_version".to_string(), JsonValue::Int(0x0FFF));
        r.insert("_peerdb_is_deleted".to_string(), JsonValue::Int(0));
        r.insert("_peerdb_synced_at".to_string(), JsonValue::String(String::new()));
        r
    };
    sink.insert_rows("events", vec![seed(1, "p1"), seed(2, "p2_partial")], "tdb-shared-seed")
        .unwrap();

    let meta = |tbl: &str, done: bool| trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
        schema: "public".into(),
        pg_table: tbl.into(),
        target_table: "events".into(),
        pk_columns: vec!["id".into()],
        columns: vec![("id".into(), 20, false), ("val".into(), 25, true)],
        snapshot_completed: done,
        snapshot_rows: 0,
    };
    let mut tables = BTreeMap::new();
    tables.insert("public.ev_p1".to_string(), meta("ev_p1", true));
    tables.insert("public.ev_p2".to_string(), meta("ev_p2", false));
    let init_ck = PgMirrorCheckpoint {
        slot_name: "slot_shared".into(),
        publication_name: "p_test".into(),
        snapshot_complete: true,
        snapshot_consistent_lsn: 0x1000,
        confirmed_flush_lsn: 0x1000,
        tables,
        ..PgMirrorCheckpoint::default()
    };
    init_ck.save(&ck_path, None, None).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("7777777"), Some("1"), Some("0/1000"), Some("postgres")]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                send_result_set(&mut stream, &["slot_name"], &[vec![Some("slot_shared")]]);
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut stream,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("val"), Some("25"), Some("t")],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                            } else if up.starts_with("COPY ") {
                                let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 2, 0, 0, 0, 0]));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("START_REPLICATION") {
                                // Reached only when the retry did NOT fail closed.
                                let _ = stream.write_all(&pg_copy_both_resp());
                                let _ = stream.flush();
                                let _ = read_standby_acks(&mut stream, Duration::from_millis(300));
                                return;
                            } else {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut cfg = make_mock_cfg(port, "slot_shared", ck_path.clone());
    cfg.pgoutput_two_phase = false;
    cfg.tables = vec!["public.ev_p1".into(), "public.ev_p2".into()];
    cfg.table_route_overrides
        .insert("public.ev_p1".into(), "events".into());
    cfg.table_route_overrides
        .insert("public.ev_p2".into(), "events".into());
    let runner = Arc::new(PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let sh_bg = Arc::clone(&shutdown);
    let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !worker.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let finished_in_time = worker.is_finished();
    shutdown.store(true, Ordering::Release);
    let res = worker.join().unwrap();
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(
        finished_in_time,
        "retrying an interrupted shared-destination backfill must fail fast instead of retrying or streaming"
    );
    let err = res.expect_err("shared-destination backfill retry must return Err");
    let msg = err.to_string();
    assert!(
        matches!(err, DbError::InvalidArgument(_))
            && msg.contains("public.ev_p2")
            && msg.contains("public.ev_p1")
            && msg.contains("events"),
        "expected a non-retryable InvalidArgument naming the source, sibling and destination, got {err:?}"
    );
    assert_eq!(
        runner.metrics().reconnects_total.load(Ordering::Relaxed),
        0,
        "the refusal must not loop behind reconnects"
    );
    // The sibling's rows were not truncated away, and nothing was copied over them.
    let rows = db
        .query("SELECT id, val FROM events FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap()
        .rows;
    assert_eq!(
        rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("p1".into())],
            vec![JsonValue::Int(2), JsonValue::String("p2_partial".into())],
        ]
    );
    // The checkpoint still records ev_p2's backfill as incomplete (the refusal ran before any write).
    let ck_after = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert!(!ck_after.tables["public.ev_p2"].snapshot_completed);
    assert!(ck_after.tables["public.ev_p1"].snapshot_completed);
}

/// Scripted PostgreSQL for the shared-destination tests: two route-overridden sources
/// `public.ev_p1` / `public.ev_p2` with columns `(id int8 PK, val text)`, an empty `COPY`, and a
/// `START_REPLICATION` that closes the stream after 300 ms.
fn spawn_backfill_shared_destination_mock(stop: Arc<AtomicBool>) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![Some("7777777"), Some("1"), Some("0/1000"), Some("postgres")]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                send_result_set(&mut stream, &["slot_name"], &[vec![Some("slot_shared")]]);
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                send_result_set(
                                    &mut stream,
                                    &["attname", "atttypid", "nullable"],
                                    &[
                                        vec![Some("id"), Some("20"), Some("f")],
                                        vec![Some("val"), Some("25"), Some("t")],
                                    ],
                                );
                            } else if up.contains("FROM PG_INDEX") {
                                send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                            } else if up.starts_with("COPY ") {
                                let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 2, 0, 0, 0, 0]));
                                let _ = stream.write_all(&pg_frame(b'c', &[]));
                                let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.starts_with("START_REPLICATION") {
                                let _ = stream.write_all(&pg_copy_both_resp());
                                let _ = stream.flush();
                                let _ = read_standby_acks(&mut stream, Duration::from_millis(300));
                                return;
                            } else {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (port, srv)
}

// ============================================================================
// (Mock): A shared-destination source pruned on one warm restart and re-added on a later
//               one fails closed instead of being re-copied without a truncate
// ============================================================================

#[test]
fn test_shared_destination_source_pruned_then_readded_fails_closed() {
    let tmp = TempDir::new("tdb_shared_readd");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("slot_shared.pgcd");

    // `events` holds one mirrored row per source. ev_p2's row 2 is deleted in PostgreSQL while
    // ev_p2 is out of the mirror (the mock's ev_p2 COPY is empty), so a re-copy that skips the
    // truncate would leave it live.
    db.query("CREATE TABLE IF NOT EXISTS `events` (`id` Int64, `val` Nullable(String), `_peerdb_version` Int64 DEFAULT 0, `_peerdb_is_deleted` Int64 DEFAULT 0, `_peerdb_synced_at` String DEFAULT '') ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)").unwrap();
    let seed = |id: i64, val: &str| -> BTreeMap<String, JsonValue> {
        let mut r = BTreeMap::new();
        r.insert("id".to_string(), JsonValue::Int(id));
        r.insert("val".to_string(), JsonValue::String(val.to_string()));
        r.insert("_peerdb_version".to_string(), JsonValue::Int(0x0FFF));
        r.insert("_peerdb_is_deleted".to_string(), JsonValue::Int(0));
        r.insert("_peerdb_synced_at".to_string(), JsonValue::String(String::new()));
        r
    };
    sink.insert_rows("events", vec![seed(1, "p1"), seed(2, "p2_deleted_in_pg")], "tdb-readd-seed")
        .unwrap();

    let meta = |tbl: &str| trajectdb::streaming::pg_cdc::PgMirroredTableMeta {
        schema: "public".into(),
        pg_table: tbl.into(),
        target_table: "events".into(),
        pk_columns: vec!["id".into()],
        columns: vec![("id".into(), 20, false), ("val".into(), 25, true)],
        snapshot_completed: true,
        snapshot_rows: 0,
    };
    let mut tables = BTreeMap::new();
    tables.insert("public.ev_p1".to_string(), meta("ev_p1"));
    tables.insert("public.ev_p2".to_string(), meta("ev_p2"));
    let init_ck = PgMirrorCheckpoint {
        slot_name: "slot_shared".into(),
        publication_name: "p_test".into(),
        snapshot_complete: true,
        snapshot_consistent_lsn: 0x1000,
        confirmed_flush_lsn: 0x1000,
        tables,
        ..PgMirrorCheckpoint::default()
    };
    init_ck.save(&ck_path, None, None).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_backfill_shared_destination_mock(Arc::clone(&stop));
    let make_cfg = |tables: &[&str]| -> PgMirrorConfig {
        let mut cfg = make_mock_cfg(port, "slot_shared", ck_path.clone());
        cfg.pgoutput_two_phase = false;
        cfg.tables = tables.iter().map(|t| (*t).to_string()).collect();
        cfg.table_route_overrides
            .insert("public.ev_p1".into(), "events".into());
        cfg.table_route_overrides
            .insert("public.ev_p2".into(), "events".into());
        cfg
    };

    // Restart 1: ev_p2 is left out of --tables, so the warm restart prunes its checkpoint entry
    // and keeps a token naming the shared destination it wrote to.
    let runner1 = PgMirrorRunner::new(make_cfg(&["public.ev_p1"]), Arc::clone(&sink)).unwrap();
    let res1 = runner1.run_single_session(&AtomicBool::new(false));
    assert!(
        !matches!(res1, Err(DbError::InvalidArgument(_))),
        "the restart that drops ev_p2 must keep mirroring ev_p1, got {res1:?}"
    );
    let ck_mid = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert!(ck_mid.tables.contains_key("public.ev_p1"));
    assert!(
        !ck_mid.tables.contains_key("public.ev_p2"),
        "the warm restart must prune the source left out of --tables"
    );
    assert_eq!(
        ck_mid.pub_membership_ids.get("public.ev_p2").map(String::as_str),
        Some("__pruned_shared__:events"),
        "a pruned source of a shared destination must keep a token naming that destination"
    );

    // Restart 2: ev_p2 is back in --tables. Its re-copy cannot truncate `events` (ev_p1 shares it)
    // and must not skip the truncate either, so the mirror stops with a non-retryable error.
    let runner2 = Arc::new(
        PgMirrorRunner::new(
            make_cfg(&["public.ev_p1", "public.ev_p2"]),
            Arc::clone(&sink),
        )
        .unwrap(),
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner2);
    let sh_bg = Arc::clone(&shutdown);
    let worker = thread::spawn(move || r_bg.run_until_shutdown(sh_bg));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !worker.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let finished_in_time = worker.is_finished();
    shutdown.store(true, Ordering::Release);
    let res2 = worker.join().unwrap();
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(
        finished_in_time,
        "re-adding a pruned shared-destination source must fail fast instead of re-copying and streaming"
    );
    let err = res2.expect_err("re-adding a pruned shared-destination source must return Err");
    let msg = err.to_string();
    assert!(
        matches!(err, DbError::InvalidArgument(_))
            && msg.contains("public.ev_p2")
            && msg.contains("public.ev_p1")
            && msg.contains("events"),
        "expected a non-retryable InvalidArgument naming the source, sibling and destination, got {err:?}"
    );
    assert_eq!(
        runner2.metrics().reconnects_total.load(Ordering::Relaxed),
        0,
        "the refusal must not loop behind reconnects"
    );
    // Nothing was truncated or copied: the refusal ran before the sink was touched.
    let rows = db
        .query("SELECT id, val FROM events FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap()
        .rows;
    assert_eq!(
        rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("p1".into())],
            vec![JsonValue::Int(2), JsonValue::String("p2_deleted_in_pg".into())],
        ]
    );
    // The token survives the refusal, so every later restart refuses again.
    let ck_after = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
    assert!(!ck_after.tables.contains_key("public.ev_p2"));
    assert_eq!(
        ck_after.pub_membership_ids.get("public.ev_p2").map(String::as_str),
        Some("__pruned_shared__:events")
    );
}

// ============================================================================
// Live PostgreSQL 15/16/17 Harness Check 3 & Acceptance Checks
// ============================================================================

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(format!("/opt/homebrew/bin/{name}")),
        PathBuf::from(format!("/opt/homebrew/opt/postgresql@17/bin/{name}")),
        PathBuf::from(format!("/opt/homebrew/opt/postgresql@16/bin/{name}")),
        PathBuf::from(format!("/opt/homebrew/opt/postgresql@15/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/17/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/16/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/15/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/14/bin/{name}")),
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

struct LivePgInstance {
    _dir: TempDir,
    data_dir: PathBuf,
    port: u16,
    pg_ctl_bin: PathBuf,
    psql_bin: PathBuf,
    major_version: u32,
}

impl LivePgInstance {
    fn start(tag: &str) -> Self {
        let initdb = find_pg_bin("initdb").unwrap_or_else(|| {
            panic!("live PG test '{tag}' requires initdb (not found in PATH or standard PG dirs)")
        });
        let pg_ctl = find_pg_bin("pg_ctl").unwrap_or_else(|| {
            panic!("live PG test '{tag}' requires pg_ctl (not found in PATH or standard PG dirs)")
        });
        let psql = find_pg_bin("psql").unwrap_or_else(|| {
            panic!("live PG test '{tag}' requires psql (not found in PATH or standard PG dirs)")
        });
        let dir = TempDir::new(tag);
        let data_dir = dir.0.join("pgdata");
        let port = free_port();
        let init = Command::new(&initdb)
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-U",
                "postgres",
                "--auth=trust",
                "--locale=C",
                "--encoding=UTF8",
                "--no-sync",
            ])
            .output()
            .expect("run initdb");
        assert!(
            init.status.success(),
            "initdb failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );
        let conf = format!(
            "\nwal_level = logical\n\
             max_prepared_transactions = 16\n\
             max_replication_slots = 16\n\
             max_wal_senders = 16\n\
             logical_decoding_work_mem = '64kB'\n\
             listen_addresses = '127.0.0.1'\n\
             port = {port}\n\
             unix_socket_directories = '/tmp'\n\
             fsync = off\n"
        );
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(data_dir.join("postgresql.conf"))
            .unwrap();
        f.write_all(conf.as_bytes()).unwrap();
        drop(f);

        let log_path = dir.0.join("pg.log");
        let start = Command::new(&pg_ctl)
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-l",
                log_path.to_str().unwrap(),
                "start",
                "-w",
            ])
            .output()
            .expect("run pg_ctl start");
        assert!(
            start.status.success(),
            "pg_ctl start failed: {} / log={}",
            String::from_utf8_lossy(&start.stderr),
            fs::read_to_string(&log_path).unwrap_or_default()
        );
        let mut inst = Self {
            _dir: dir,
            data_dir,
            port,
            pg_ctl_bin: pg_ctl,
            psql_bin: psql,
            major_version: 17,
        };
        let ver_num_str = inst.psql("SHOW server_version_num;");
        if let Ok(vn) = ver_num_str.trim().parse::<u32>() {
            inst.major_version = vn / 10_000;
        }
        let ver_banner = inst.psql("SELECT version();");
        eprintln!("[{tag}] live PostgreSQL major={} banner={ver_banner}", inst.major_version);
        inst
    }

    fn dsn(&self) -> String {
        format!(
            "postgres://postgres@127.0.0.1:{}/postgres?sslmode=disable",
            self.port
        )
    }

    fn psql(&self, sql: &str) -> String {
        let out = Command::new(&self.psql_bin)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                "postgres",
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
            "psql failed for SQL `{sql}`: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

impl Drop for LivePgInstance {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl_bin)
            .args(["-D", self.data_dir.to_str().unwrap(), "stop", "-m", "fast", "-w"])
            .output();
    }
}

fn assert_status_clean(metrics_addr: &str, label: &str) {
    let (code, body) = http_get_body(metrics_addr, "/status")
        .unwrap_or_else(|| panic!("{label}: GET /status failed on {metrics_addr}"));
    assert_eq!(code, 200, "{label}: /status HTTP {code}: {body}");
    let v = trajectdb::codec::json::parse(&body)
        .unwrap_or_else(|e| panic!("{label}: invalid /status JSON ({e}): {body}"));
    let errors_total = v.get("errors_total").and_then(|x| x.as_i64()).unwrap_or(-1);
    let reconnects_total = v
        .get("reconnects_total")
        .and_then(|x| x.as_i64())
        .unwrap_or(-1);
    let has_error = v.get("has_error").and_then(|x| x.as_bool()).unwrap_or(true);
    assert_eq!(
        errors_total, 0,
        "{label}: /status errors_total must be 0; body={body}"
    );
    assert_eq!(
        reconnects_total, 0,
        "{label}: /status reconnects_total must be 0; body={body}"
    );
    assert!(
        !has_error,
        "{label}: /status has_error must be false; body={body}"
    );
}

fn http_get_body(addr: &str, path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr.parse().ok()?, Duration::from_millis(200)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    let status = buf
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let body = buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Some((status, body))
}

fn wait_for_readyz(metrics_addr: &str, child: &mut std::process::Child, tag: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some((200, _)) = http_get_body(metrics_addr, "/readyz") {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            let mut out = String::new();
            let mut err = String::new();
            if let Some(mut s) = child.stdout.take() {
                let _ = s.read_to_string(&mut out);
            }
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            panic!("child exited early ({status}) during {tag}: stdout={out}\nstderr={err}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    let last_ready = http_get_body(metrics_addr, "/readyz");
    let last_metrics = http_get_body(metrics_addr, "/metrics");
    let _ = child.kill();
    let _ = child.wait();
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    panic!(
        "timed out waiting for /readyz ({tag}) on {metrics_addr}; ready={last_ready:?} metrics={last_metrics:?}\nstdout={out}\nstderr={err}"
    );
}

fn parse_prom_metric_line(line: &str, metric_name: &str) -> Option<u64> {
    let rest = line.strip_prefix(metric_name)?;
    if !(rest.starts_with(' ') || rest.starts_with('{')) {
        return None;
    }
    line.split_whitespace().last()?.parse::<u64>().ok()
}

fn wait_for_metric_at_least(metrics_addr: &str, metric_name: &str, min_val: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some((200, body)) = http_get_body(metrics_addr, "/metrics") {
            for line in body.lines() {
                if let Some(v) = parse_prom_metric_line(line, metric_name)
                    && v >= min_val
                {
                    return;
                }
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    let last = http_get_body(metrics_addr, "/metrics")
        .map(|(_, b)| b)
        .unwrap_or_default();
    panic!("timed out waiting for {metric_name} >= {min_val}; last metrics:\n{last}");
}

fn stop_child_graceful(child: &mut std::process::Child) -> (String, String) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    (out, err)
}

/// Simple cuttable TCP proxy to test real mid-stream network drops against live PostgreSQL!
struct CuttableProxy {
    port: u16,
    cut_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl CuttableProxy {
    fn start(target_port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let cut_flag = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let cf = Arc::clone(&cut_flag);
        let sf = Arc::clone(&stop_flag);
        let handle = thread::spawn(move || {
            let mut conns = Vec::new();
            while !sf.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let Ok(server) = TcpStream::connect(("127.0.0.1", target_port)) else {
                            continue;
                        };
                        let _ = client.set_nonblocking(true);
                        let _ = server.set_nonblocking(true);
                        let cf1 = Arc::clone(&cf);
                        let sf1 = Arc::clone(&sf);
                        conns.push(thread::spawn(move || {
                            let mut c = client;
                            let mut s = server;
                            let mut buf = [0u8; 8192];
                            let mut last_cut = cf1.load(Ordering::Acquire);
                            while !sf1.load(Ordering::Acquire) {
                                let cur_cut = cf1.load(Ordering::Acquire);
                                if cur_cut && !last_cut {
                                    // Abruptly sever the TCP socket!
                                    let _ = c.shutdown(std::net::Shutdown::Both);
                                    let _ = s.shutdown(std::net::Shutdown::Both);
                                    return;
                                }
                                last_cut = cur_cut;
                                let mut progressed = false;
                                match c.read(&mut buf) {
                                    Ok(0) => return,
                                    Ok(n) => {
                                        if s.write_all(&buf[..n]).is_err() {
                                            return;
                                        }
                                        progressed = true;
                                    }
                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                    Err(_) => return,
                                }
                                match s.read(&mut buf) {
                                    Ok(0) => return,
                                    Ok(n) => {
                                        if c.write_all(&buf[..n]).is_err() {
                                            return;
                                        }
                                        progressed = true;
                                    }
                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                    Err(_) => return,
                                }
                                if !progressed {
                                    thread::sleep(Duration::from_millis(5));
                                }
                            }
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for h in conns {
                let _ = h.join();
            }
        });
        Self {
            port,
            cut_flag,
            stop_flag,
            handle: Some(handle),
        }
    }

    fn trigger_network_cut(&self) {
        self.cut_flag.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(120));
        self.cut_flag.store(false, Ordering::Release);
    }
}

impl Drop for CuttableProxy {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ============================================================================
// CHECK 3: Live PostgreSQL 17 2PC — 3 GIDs × 2 Tables Across Graceful,
// Network Cut, and Hard Restart with Ordinary Commits Advancing WAL In Between
// ============================================================================

#[test]
fn test_live_postgres_2pc_three_gids_two_tables_all_restarts() {
    let pg = LivePgInstance::start("tdb_live_pg");
    pg.psql(
        "CREATE TABLE t1 (id int primary key, tag text); \
         CREATE TABLE t2 (id int primary key, tag text); \
         CREATE PUBLICATION p_2pc FOR TABLE t1, t2;",
    );

    let tmp = TempDir::new("tdb_live_tdb");
    let db_dir = tmp.0.join("db");
    let ck_path = tmp.0.join("slot_live_2pc.pgcd");
    let proxy = CuttableProxy::start(pg.port);

    let make_cfg = |port: u16| -> PgMirrorConfig {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            port,
            "postgres",
            "postgres",
            "",
            "slot_live_2pc",
            "p_2pc",
            ck_path.clone(),
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.pgoutput_two_phase = true;
        // PG 15 supports pgoutput proto v3 (two_phase); PG 16+ supports proto v4!
        cfg.pgoutput_proto_version = if pg.major_version >= 16 { 4 } else { 3 };
        cfg.flush_max_rows = 1;
        cfg.flush_interval = Duration::from_millis(30);
        cfg.status_interval = Duration::from_millis(60);
        cfg.reconnect_base_delay = Duration::from_millis(50);
        cfg.reconnect_max_delay = Duration::from_millis(100);
        cfg
    };

    // Phase 1: Start mirror through cuttable proxy, prepare g1/g2/g3 across t1 & t2,
    // advance WAL with ordinary commit, then do GRACEFUL RESTART!
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
    let runner1 = Arc::new(
        PgMirrorRunner::new(
            make_cfg(proxy.port),
            Arc::new(LocalTrajectDbSink::new(Arc::clone(&db1))),
        )
        .unwrap(),
    );
    let shut1 = Arc::new(AtomicBool::new(false));
    let r1_bg = Arc::clone(&runner1);
    let s1_bg = Arc::clone(&shut1);
    let t1 = thread::spawn(move || r1_bg.run_until_shutdown(s1_bg));

    // Wait for ready
    let dl = Instant::now() + Duration::from_secs(10);
    while !runner1.metrics().ready.load(Ordering::Acquire) {
        assert!(Instant::now() < dl, "runner1 did not become ready");
        thread::sleep(Duration::from_millis(25));
    }

    // Prepare 3 gids, each writing to BOTH t1 and t2!
    pg.psql("BEGIN; INSERT INTO t1 VALUES (101, 'g1_t1'); INSERT INTO t2 VALUES (201, 'g1_t2'); PREPARE TRANSACTION 'g1';");
    pg.psql("BEGIN; INSERT INTO t1 VALUES (102, 'g2_t1'); INSERT INTO t2 VALUES (202, 'g2_t2'); PREPARE TRANSACTION 'g2';");
    pg.psql("BEGIN; INSERT INTO t1 VALUES (103, 'g3_t1'); INSERT INTO t2 VALUES (203, 'g3_t2'); PREPARE TRANSACTION 'g3';");
    // Advance WAL with ordinary commit!
    pg.psql("INSERT INTO t1 VALUES (1, 'ord_1'); INSERT INTO t2 VALUES (1, 'ord_1');");

    let dl = Instant::now() + Duration::from_secs(10);
    while runner1.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 3
        || runner1.metrics().rows_inserted_total.load(Ordering::Relaxed) < 2
    {
        assert!(Instant::now() < dl, "timed out waiting for 3 prepares + ord_1");
        thread::sleep(Duration::from_millis(25));
    }

    // 1. Graceful restart between PREPARE and COMMIT PREPARED!
    shut1.store(true, Ordering::Release);
    t1.join().unwrap().unwrap();
    drop(runner1);
    db1.flush().unwrap();
    drop(db1);

    // Phase 2: Reopen DB & restart mirror through cuttable proxy, advance WAL again,
    // then trigger TCP NETWORK CUT and let auto-reconnect recover!
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
    let runner2 = Arc::new(
        PgMirrorRunner::new(
            make_cfg(proxy.port),
            Arc::new(LocalTrajectDbSink::new(Arc::clone(&db2))),
        )
        .unwrap(),
    );
    let shut2 = Arc::new(AtomicBool::new(false));
    let r2_bg = Arc::clone(&runner2);
    let s2_bg = Arc::clone(&shut2);
    let t2 = thread::spawn(move || r2_bg.run_until_shutdown(s2_bg));

    let dl = Instant::now() + Duration::from_secs(10);
    while !runner2.metrics().ready.load(Ordering::Acquire)
        || runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 3
    {
        assert!(Instant::now() < dl, "runner2 did not replay 3 prepares");
        thread::sleep(Duration::from_millis(25));
    }
    pg.psql("INSERT INTO t1 VALUES (2, 'ord_2');");
    thread::sleep(Duration::from_millis(200));

    // 2. Network cut! Verify reconnect AND that all 3 PREPAREs actually replay after the cut!
    proxy.trigger_network_cut();
    let dl = Instant::now() + Duration::from_secs(10);
    while runner2.metrics().reconnects_total.load(Ordering::Relaxed) < 1
        || !runner2.metrics().ready.load(Ordering::Acquire)
        || runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 6
    {
        assert!(
            Instant::now() < dl,
            "runner2 did not auto-reconnect and replay all 3 prepares after network cut (reconn={}, preps={})",
            runner2.metrics().reconnects_total.load(Ordering::Relaxed),
            runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed)
        );
        thread::sleep(Duration::from_millis(30));
    }
    pg.psql("INSERT INTO t2 VALUES (2, 'ord_2');");
    let dl = Instant::now() + Duration::from_secs(10);
    while runner2.metrics().rows_inserted_total.load(Ordering::Relaxed) < 2 {
        assert!(Instant::now() < dl, "runner2 did not apply ord_2");
        thread::sleep(Duration::from_millis(25));
    }
    shut2.store(true, Ordering::Release);
    t2.join().unwrap().unwrap();
    drop(runner2);
    db2.flush().unwrap();
    drop(db2);

    // 3. REAL OS SIGKILL (`kill -9`) of a spawned worker process holding all 3 prepared gids across 2 tables!
    let ready_file_3 = tmp.0.join("worker_3gid_ready.txt");
    let exe = std::env::current_exe().expect("current_exe");
    let proto: u8 = if pg.major_version >= 16 { 4 } else { 3 };
    let exact3 = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::test_two_phase_sigkill_worker_helper"),
        None => "test_two_phase_sigkill_worker_helper".to_string(),
    };
    let mut child3 = Command::new(&exe)
        .args(["--exact", &exact3, "--nocapture"])
        .env("TWO_PHASE_WORKER_PG_PORT", pg.port.to_string())
        .env("TWO_PHASE_WORKER_DB_DIR", db_dir.to_str().unwrap())
        .env("TWO_PHASE_WORKER_CK_PATH", ck_path.to_str().unwrap())
        .env("TWO_PHASE_WORKER_SLOT", "slot_live_2pc")
        .env("TWO_PHASE_WORKER_PUB", "p_2pc")
        .env("TWO_PHASE_WORKER_PROTO", proto.to_string())
        .env("TWO_PHASE_WORKER_STREAMING", "0")
        .env("TWO_PHASE_WORKER_READY_FILE", ready_file_3.to_str().unwrap())
        .env("TWO_PHASE_WORKER_MIN_PREPARED", "3")
        .env("TWO_PHASE_WORKER_MIN_INSERTED", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn real SIGKILL child for 3-gid 2-table test");
    // Advance WAL with another ordinary commit while the child process holds all 3 prepared gids!
    pg.psql("INSERT INTO t1 VALUES (3, 'ord_3');");
    let dl = Instant::now() + Duration::from_secs(20);
    while !ready_file_3.exists() {
        assert!(Instant::now() < dl, "SIGKILL child did not replay 3 prepares + ord_3");
        thread::sleep(Duration::from_millis(30));
    }
    thread::sleep(Duration::from_millis(120));
    child3.kill().expect("send OS SIGKILL to 3-gid 2-table worker");
    let kill_st = child3.wait().expect("wait SIGKILLed child");
    assert!(!kill_st.success(), "child must terminate by SIGKILL, got {kill_st}");
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&kill_st),
        Some(9),
        "3-gid worker must die by SIGKILL (signal 9), got {kill_st}"
    );

    // Phase 3: Fresh restart directly to PG, then COMMIT PREPARED g1 & g2 and ROLLBACK PREPARED g3!
    let db3 = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
    let runner3 = Arc::new(
        PgMirrorRunner::new(
            make_cfg(pg.port),
            Arc::new(LocalTrajectDbSink::new(Arc::clone(&db3))),
        )
        .unwrap(),
    );
    let shut3 = Arc::new(AtomicBool::new(false));
    let r3_bg = Arc::clone(&runner3);
    let s3_bg = Arc::clone(&shut3);
    let t3 = thread::spawn(move || r3_bg.run_until_shutdown(s3_bg));

    let dl = Instant::now() + Duration::from_secs(10);
    while !runner3.metrics().ready.load(Ordering::Acquire)
        || runner3.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 3
    {
        assert!(Instant::now() < dl, "runner3 did not replay 3 prepares after hard restart");
        thread::sleep(Duration::from_millis(25));
    }

    pg.psql("COMMIT PREPARED 'g1';");
    pg.psql("COMMIT PREPARED 'g2';");
    pg.psql("ROLLBACK PREPARED 'g3';");

    let dl = Instant::now() + Duration::from_secs(10);
    while runner3.metrics().two_phase_committed_total.load(Ordering::Relaxed) < 2
        || runner3.metrics().two_phase_rolled_back_total.load(Ordering::Relaxed) < 1
    {
        assert!(Instant::now() < dl, "runner3 did not process 2 commits + 1 rollback");
        thread::sleep(Duration::from_millis(25));
    }
    thread::sleep(Duration::from_millis(250));
    shut3.store(true, Ordering::Release);
    t3.join().unwrap().unwrap();

    // Assert exact rows across BOTH t1 and t2: g1 + g2 + ordinary commits, ZERO rows of g3!
    let q1 = db3
        .query("SELECT id, tag FROM t1 FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        q1.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("ord_1".into())],
            vec![JsonValue::Int(2), JsonValue::String("ord_2".into())],
            vec![JsonValue::Int(3), JsonValue::String("ord_3".into())],
            vec![JsonValue::Int(101), JsonValue::String("g1_t1".into())],
            vec![JsonValue::Int(102), JsonValue::String("g2_t1".into())],
        ],
        "t1 must contain exactly ord_1, ord_2, ord_3, g1_t1, g2_t1 (and NOT g3_t1)"
    );
    let q2 = db3
        .query("SELECT id, tag FROM t2 FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        q2.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("ord_1".into())],
            vec![JsonValue::Int(2), JsonValue::String("ord_2".into())],
            vec![JsonValue::Int(201), JsonValue::String("g1_t2".into())],
            vec![JsonValue::Int(202), JsonValue::String("g2_t2".into())],
        ],
        "t2 must contain exactly ord_1, ord_2, g1_t2, g2_t2 (and NOT g3_t2)"
    );

    let parity = runner3.verify_parity().unwrap();
    assert_eq!(parity.len(), 2);
    assert!(parity.iter().all(|p| p.matched), "parity mismatch: {parity:?}");
}

/// Child-process worker entrypoint for the real OS `kill -9` (`SIGKILL`) test.
/// No-op when `TWO_PHASE_WORKER_PG_PORT` is unset so normal test runs return immediately.
#[test]
fn test_two_phase_sigkill_worker_helper() {
    let Ok(port_str) = std::env::var("TWO_PHASE_WORKER_PG_PORT") else {
        return;
    };
    let port: u16 = port_str.parse().expect("valid TWO_PHASE_WORKER_PG_PORT");
    let db_dir = PathBuf::from(std::env::var("TWO_PHASE_WORKER_DB_DIR").expect("TWO_PHASE_WORKER_DB_DIR"));
    let ck_path = PathBuf::from(std::env::var("TWO_PHASE_WORKER_CK_PATH").expect("TWO_PHASE_WORKER_CK_PATH"));
    let slot = std::env::var("TWO_PHASE_WORKER_SLOT").expect("TWO_PHASE_WORKER_SLOT");
    let pub_name = std::env::var("TWO_PHASE_WORKER_PUB").expect("TWO_PHASE_WORKER_PUB");
    let proto: u8 = std::env::var("TWO_PHASE_WORKER_PROTO")
        .unwrap_or_else(|_| "4".into())
        .parse()
        .unwrap();
    let streaming = std::env::var("TWO_PHASE_WORKER_STREAMING").as_deref() == Ok("1");
    let ready_file =
        PathBuf::from(std::env::var("TWO_PHASE_WORKER_READY_FILE").expect("TWO_PHASE_WORKER_READY_FILE"));
    let min_prepared: u64 = std::env::var("TWO_PHASE_WORKER_MIN_PREPARED")
        .unwrap_or_else(|_| "1".into())
        .parse()
        .unwrap();
    let min_inserted: u64 = std::env::var("TWO_PHASE_WORKER_MIN_INSERTED")
        .unwrap_or_else(|_| "0".into())
        .parse()
        .unwrap();
    let min_committed_2pc: u64 = std::env::var("TWO_PHASE_WORKER_MIN_COMMITTED_2PC")
        .unwrap_or_else(|_| "0".into())
        .parse()
        .unwrap();
    let min_truncates: u64 = std::env::var("TWO_PHASE_WORKER_MIN_TRUNCATES")
        .unwrap_or_else(|_| "0".into())
        .parse()
        .unwrap();
    // Prepares that must arrive as pgoutput StreamPrepare, not as an ordinary Prepare.
    let min_stream_prepared: u64 = std::env::var("TWO_PHASE_WORKER_MIN_STREAM_PREPARED")
        .unwrap_or_else(|_| "0".into())
        .parse()
        .unwrap();

    let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "postgres",
        "postgres",
        "",
        &slot,
        &pub_name,
        ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.pgoutput_two_phase = true;
    cfg.pgoutput_streaming = streaming;
    cfg.pgoutput_proto_version = proto;
    cfg.flush_max_rows = 1;
    cfg.flush_interval = Duration::from_millis(30);
    cfg.status_interval = Duration::from_millis(50);
    cfg.reconnect_base_delay = Duration::from_millis(50);
    cfg.reconnect_max_delay = Duration::from_millis(100);

    let runner = Arc::new(
        PgMirrorRunner::new(cfg, Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)))).unwrap(),
    );
    let shut = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shut);
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    let dl = Instant::now() + Duration::from_secs(30);
    while Instant::now() < dl {
        let ready = runner.metrics().ready.load(Ordering::Acquire);
        let preps = runner.metrics().two_phase_prepared_total.load(Ordering::Relaxed);
        let ins = runner.metrics().rows_inserted_total.load(Ordering::Relaxed);
        let c2pc = runner.metrics().two_phase_committed_total.load(Ordering::Relaxed);
        let truncs = runner.metrics().truncates_total.load(Ordering::Relaxed);
        let streamed = runner.metrics().stream_prepared_total.load(Ordering::Relaxed);
        if ready
            && preps >= min_prepared
            && ins >= min_inserted
            && c2pc >= min_committed_2pc
            && truncs >= min_truncates
            && streamed >= min_stream_prepared
        {
            let _ = fs::write(
                &ready_file,
                format!(
                    "ready preps={preps} streamed={streamed} ins={ins} c2pc={c2pc} truncs={truncs}\n"
                ),
            );
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    // Park until parent sends OS `SIGKILL` (`kill -9`)!
    let _ = handle.join();
}

#[test]
fn test_live_postgres_real_sigkill_streamprepare_and_monotonic_flush_lsn() {
    let pg = LivePgInstance::start("tdb_sigkill_stream");
    pg.psql(
        "CREATE TABLE s_t (id int primary key, tag text, pad text); \
         CREATE PUBLICATION p_sp FOR TABLE s_t;",
    );

    let tmp = TempDir::new("tdb_sigkill_tdb");
    let db_dir = tmp.0.join("db");
    let ck_path = tmp.0.join("slot_sp.pgcd");
    let ready_file = tmp.0.join("worker_ready.txt");
    let proto: u8 = if pg.major_version >= 16 { 4 } else { 3 };
    let exe = std::env::current_exe().expect("current_exe");

    // Spawn a REAL child OS process running `run_until_shutdown` with 2PC + streaming ON!
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::test_two_phase_sigkill_worker_helper"),
        None => "test_two_phase_sigkill_worker_helper".to_string(),
    };
    let mut child = Command::new(&exe)
        .args(["--exact", &exact, "--nocapture"])
        .env("TWO_PHASE_WORKER_PG_PORT", pg.port.to_string())
        .env("TWO_PHASE_WORKER_DB_DIR", db_dir.to_str().unwrap())
        .env("TWO_PHASE_WORKER_CK_PATH", ck_path.to_str().unwrap())
        .env("TWO_PHASE_WORKER_SLOT", "slot_sp")
        .env("TWO_PHASE_WORKER_PUB", "p_sp")
        .env("TWO_PHASE_WORKER_PROTO", proto.to_string())
        .env("TWO_PHASE_WORKER_STREAMING", "1")
        .env("TWO_PHASE_WORKER_READY_FILE", ready_file.to_str().unwrap())
        .env("TWO_PHASE_WORKER_MIN_PREPARED", "2")
        .env("TWO_PHASE_WORKER_MIN_STREAM_PREPARED", "1")
        .env("TWO_PHASE_WORKER_MIN_INSERTED", "2")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn real child process");

    // Wait until slot is created with two_phase = t!
    let slot_dl = Instant::now() + Duration::from_secs(15);
    loop {
        let tp = pg.psql(
            "SELECT two_phase FROM pg_replication_slots WHERE slot_name = 'slot_sp';",
        );
        if tp == "t" {
            break;
        }
        assert!(Instant::now() < slot_dl, "slot_sp did not appear with two_phase=t");
        thread::sleep(Duration::from_millis(30));
    }

    // Track confirmed_flush_lsn monotonicity throughout!
    let mut lsn_samples: Vec<u64> = Vec::new();
    let sample_slot_lsn = |samples: &mut Vec<u64>| -> u64 {
        let s = pg.psql(
            "SELECT COALESCE(confirmed_flush_lsn::text, '0/0') FROM pg_replication_slots WHERE slot_name = 'slot_sp';",
        );
        let lsn = parse_pg_lsn(&s).unwrap_or(0);
        if let Some(&prev) = samples.last() {
            assert!(
                lsn >= prev,
                "pg_replication_slots.confirmed_flush_lsn REGRESSED from {prev:#x} to {lsn:#x}!"
            );
        }
        samples.push(lsn);
        lsn
    };
    sample_slot_lsn(&mut lsn_samples);

    // 1. True commit-then-PREPARE adjacency: Session A starts a TX and inserts BEFORE Session B
    //    commits an autocommit INSERT; once B's commit flushes and advances confirmed_flush_lsn,
    //    Session A runs PREPARE TRANSACTION immediately adjacent to B's commit!
    let psql_bin = find_pg_bin("psql").expect("psql binary required");
    let mut sess_a = Command::new(&psql_bin)
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &pg.port.to_string(),
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn session A psql");
    {
        let stdin_a = sess_a.stdin.as_mut().unwrap();
        writeln!(
            stdin_a,
            "BEGIN;\nINSERT INTO s_t VALUES (10, 'normal_2pc', 'b');\nSELECT 'A_OPEN';"
        )
        .unwrap();
        stdin_a.flush().unwrap();
    }
    thread::sleep(Duration::from_millis(120));

    // Session B commits while Session A is open; capture B's commit WAL LSN and wait until
    // the mirror actually acks B's commit BEFORE Session A runs PREPARE (proving commit-then-PREPARE
    // adjacency so ack_floor == B's commit end == PREPARE's start!).
    pg.psql("INSERT INTO s_t VALUES (1, 'ord_before', 'a');");
    let b_commit_lsn = parse_pg_lsn(&pg.psql("SELECT pg_current_wal_lsn()::text;")).unwrap();
    let ack_b_dl = Instant::now() + Duration::from_secs(15);
    let mut lsn_after_b = sample_slot_lsn(&mut lsn_samples);
    while lsn_after_b < b_commit_lsn {
        assert!(
            Instant::now() < ack_b_dl,
            "mirror did not ack Session B's commit ({b_commit_lsn:#x}), stuck at {lsn_after_b:#x}"
        );
        thread::sleep(Duration::from_millis(25));
        lsn_after_b = sample_slot_lsn(&mut lsn_samples);
    }
    assert_eq!(
        lsn_after_b, b_commit_lsn,
        "confirmed_flush_lsn ({lsn_after_b:#x}) must equal Session B's commit end ({b_commit_lsn:#x}) right before adjacent PREPARE"
    );

    // Now Session A issues PREPARE TRANSACTION immediately adjacent to B's commit! It first reads
    // the WAL insert position, which is where the PREPARE record starts (its `prepare_lsn`).
    {
        let stdin_a = sess_a.stdin.as_mut().unwrap();
        writeln!(
            stdin_a,
            "SELECT 'A_PRE_PREPARE=' || pg_current_wal_insert_lsn()::text;\nPREPARE TRANSACTION 'gid_norm';"
        )
        .unwrap();
        stdin_a.flush().unwrap();
    }
    drop(sess_a.stdin.take());
    let sess_a_out = sess_a.wait_with_output().expect("wait session A");
    assert!(
        sess_a_out.status.success(),
        "session A PREPARE failed: {}",
        String::from_utf8_lossy(&sess_a_out.stderr)
    );
    let prepare_norm_lsn = parse_pg_lsn(&pg.psql("SELECT pg_current_wal_lsn()::text;")).unwrap();
    assert!(
        prepare_norm_lsn > b_commit_lsn,
        "PREPARE WAL LSN ({prepare_norm_lsn:#x}) must advance immediately after B's commit ({b_commit_lsn:#x})"
    );
    // Adjacency precondition: no WAL record was written between B's commit end and the PREPARE,
    // so gid_norm's `prepare_lsn` equals B's commit end. When B's commit ends exactly on an
    // 8 KiB WAL page boundary, the next record starts after the page header (24 bytes, or 40 at
    // a segment start).
    let sess_a_stdout = String::from_utf8_lossy(&sess_a_out.stdout);
    let prepare_start_lsn = sess_a_stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("A_PRE_PREPARE="))
        .and_then(|s| parse_pg_lsn(s.trim()).ok())
        .unwrap_or_else(|| panic!("session A did not print its pre-PREPARE WAL insert LSN: {sess_a_stdout}"));
    let prepare_adjacent = prepare_start_lsn == b_commit_lsn
        || (b_commit_lsn.is_multiple_of(8192)
            && (prepare_start_lsn == b_commit_lsn + 24 || prepare_start_lsn == b_commit_lsn + 40));
    assert!(
        prepare_adjacent,
        "adjacency not established: gid_norm's PREPARE starts at {prepare_start_lsn:#x}, not at Session B's commit end ({b_commit_lsn:#x}); another WAL record landed in between"
    );

    // 2. Large incompressible StreamPrepare transaction (> 64kB logical_decoding_work_mem:
    //    200 rows x 2048 bytes of incompressible md5 hex = ~409 KiB >> 64 KiB)!
    pg.psql(
        "BEGIN; \
         INSERT INTO s_t SELECT g, 'stream_2pc', \
           (SELECT string_agg(md5((g * 100 + k)::text), '') FROM generate_series(1, 64) k) \
           FROM generate_series(1000, 1199) g; \
         PREPARE TRANSACTION 'gid_stream';",
    );
    // Ordinary commit AFTER both PREPAREs to push WAL forward while PREPAREs are pending!
    pg.psql("INSERT INTO s_t VALUES (2, 'ord_after', 'c');");

    let wait_dl = Instant::now() + Duration::from_secs(25);
    while !ready_file.exists() {
        if Instant::now() >= wait_dl || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let result = child.wait_with_output().unwrap();
            panic!(
                "child worker did not observe 2 prepares (1 via StreamPrepare) + 2 ordinary inserts: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        sample_slot_lsn(&mut lsn_samples);
        thread::sleep(Duration::from_millis(40));
    }
    thread::sleep(Duration::from_millis(150));
    let lsn_before_kill = sample_slot_lsn(&mut lsn_samples);
    assert!(
        lsn_before_kill >= b_commit_lsn && lsn_before_kill <= prepare_norm_lsn,
        "confirmed_flush_lsn ({lsn_before_kill:#x}) must stay monotonic >= B's commit ({b_commit_lsn:#x}) and <= pending PREPARE ({prepare_norm_lsn:#x})"
    );
    // Exact: the ack floor holds the slot at B's commit end, which is also gid_norm's PREPARE start
    // (checked above). The hold alone would cap it at prepare_lsn - 1; the floor keeps it from
    // regressing below the earlier ack. The ordinary commit after both PREPAREs must not move it.
    assert_eq!(
        lsn_before_kill, b_commit_lsn,
        "confirmed_flush_lsn ({lsn_before_kill:#x}) must stay exactly at Session B's commit end ({b_commit_lsn:#x}) while gid_norm (PREPARE at {prepare_start_lsn:#x}) is pending"
    );
    // Prove PostgreSQL actually streamed gid_stream via pgoutput StreamStart/StreamPrepare!
    let stream_txns: i64 = pg
        .psql("SELECT stream_txns FROM pg_stat_replication_slots WHERE slot_name = 'slot_sp';")
        .trim()
        .parse()
        .unwrap_or(0);
    assert!(
        stream_txns >= 1,
        "StreamPrepare must trigger actual PostgreSQL streaming (pg_stat_replication_slots.stream_txns >= 1, got {stream_txns})"
    );

    // 3. REAL OS SIGKILL (`kill -9`) between PREPARE / STREAM PREPARE and COMMIT PREPARED!
    child.kill().expect("send SIGKILL to worker child");
    let status = child.wait().expect("wait for SIGKILLed child");
    assert!(
        !status.success(),
        "child process must have terminated via SIGKILL, got {status}"
    );

    // 4. Restart a fresh runner directly against PG, replay both PREPAREs, then COMMIT PREPARED!
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
    let mut cfg2 = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        "postgres",
        "",
        "slot_sp",
        "p_sp",
        ck_path.clone(),
    );
    cfg2.pg_tls_mode = PgTlsMode::Disable;
    cfg2.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg2.pgoutput_two_phase = true;
    cfg2.pgoutput_streaming = true;
    cfg2.pgoutput_proto_version = proto;
    cfg2.flush_max_rows = 1;
    cfg2.flush_interval = Duration::from_millis(30);
    cfg2.status_interval = Duration::from_millis(50);

    let runner2 = Arc::new(
        PgMirrorRunner::new(cfg2, Arc::new(LocalTrajectDbSink::new(Arc::clone(&db2)))).unwrap(),
    );
    let shut2 = Arc::new(AtomicBool::new(false));
    let r2_bg = Arc::clone(&runner2);
    let s2_bg = Arc::clone(&shut2);
    let t2 = thread::spawn(move || r2_bg.run_until_shutdown(s2_bg));

    // The replay must carry gid_stream as a StreamPrepare, not just ordinary Prepares.
    let rep_dl = Instant::now() + Duration::from_secs(15);
    while runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 2
        || runner2.metrics().stream_prepared_total.load(Ordering::Relaxed) < 1
    {
        assert!(
            Instant::now() < rep_dl,
            "post-SIGKILL runner did not replay both gid_norm and gid_stream with gid_stream via StreamPrepare (preps={}, stream_preps={})",
            runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed),
            runner2.metrics().stream_prepared_total.load(Ordering::Relaxed)
        );
        sample_slot_lsn(&mut lsn_samples);
        thread::sleep(Duration::from_millis(25));
    }

    pg.psql("COMMIT PREPARED 'gid_norm';");
    pg.psql("COMMIT PREPARED 'gid_stream';");

    let cmt_dl = Instant::now() + Duration::from_secs(15);
    while runner2.metrics().two_phase_committed_total.load(Ordering::Relaxed) < 2 {
        assert!(
            Instant::now() < cmt_dl,
            "post-SIGKILL runner did not commit both gid_norm and gid_stream"
        );
        sample_slot_lsn(&mut lsn_samples);
        thread::sleep(Duration::from_millis(25));
    }
    thread::sleep(Duration::from_millis(200));
    sample_slot_lsn(&mut lsn_samples);
    shut2.store(true, Ordering::Release);
    t2.join().unwrap().unwrap();

    // Verify ALL rows survived SIGKILL: 2 ordinary + 1 normal 2PC + 200 StreamPrepare 2PC = 203!
    let total_cnt = db2
        .query("SELECT count() FROM s_t FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        total_cnt, 203,
        "real SIGKILL + StreamPrepare: expected 203 rows (2 ord + 1 normal 2PC + 200 stream 2PC)"
    );
    let norm_row = db2
        .query("SELECT tag FROM s_t FINAL WHERE id = 10")
        .unwrap();
    assert_eq!(norm_row.rows, vec![vec![JsonValue::String("normal_2pc".into())]]);
    let sp_cnt = db2
        .query("SELECT count() FROM s_t FINAL WHERE tag = 'stream_2pc' AND _peerdb_is_deleted = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(sp_cnt, 200, "all 200 rows from StreamPrepare must survive real SIGKILL");
    let parity = runner2.verify_parity().unwrap();
    assert_eq!(parity.len(), 1);
    assert!(parity[0].matched, "parity mismatch: {parity:?}");
    eprintln!(
        "[2pc] real SIGKILL + StreamPrepare (stream_txns={stream_txns}) + commit-PREPARE adjacency verified: {} monotonic flush_lsn samples, 203/203 rows",
        lsn_samples.len()
    );

    // 5. Verify the documented unknown-GID recovery runbook ACTUALLY unblocks cleanly:
    //    Delete the checkpoint file and restart with `allow_rebootstrap_on_missing_checkpoint = true`
    //    -> drops the stale slot, truncates target, re-snapshots 203/203 rows cleanly!
    fs::remove_file(&ck_path).expect("remove stale checkpoint per runbook");
    let mut cfg_rec = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        "postgres",
        "",
        "slot_sp",
        "p_sp",
        ck_path.clone(),
    );
    cfg_rec.pg_tls_mode = PgTlsMode::Disable;
    cfg_rec.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg_rec.pgoutput_two_phase = true;
    cfg_rec.pgoutput_streaming = true;
    cfg_rec.pgoutput_proto_version = proto;
    cfg_rec.allow_rebootstrap_on_missing_checkpoint = true;
    let runner_rec = Arc::new(
        PgMirrorRunner::new(cfg_rec, Arc::new(LocalTrajectDbSink::new(Arc::clone(&db2)))).unwrap(),
    );
    let shut_rec = Arc::new(AtomicBool::new(false));
    let rr_bg = Arc::clone(&runner_rec);
    let sr_bg = Arc::clone(&shut_rec);
    let tr = thread::spawn(move || rr_bg.run_until_shutdown(sr_bg));
    let rec_dl = Instant::now() + Duration::from_secs(15);
    while !runner_rec.metrics().ready.load(Ordering::Acquire) {
        assert!(Instant::now() < rec_dl, "re-bootstrap recovery runner did not become ready");
        thread::sleep(Duration::from_millis(25));
    }
    pg.psql("INSERT INTO s_t VALUES (9999, 'post_rebootstrap', 'ok');");
    let rec_dl2 = Instant::now() + Duration::from_secs(10);
    while runner_rec.metrics().rows_inserted_total.load(Ordering::Relaxed) < 1 {
        assert!(Instant::now() < rec_dl2, "post-rebootstrap insert not mirrored");
        thread::sleep(Duration::from_millis(25));
    }
    shut_rec.store(true, Ordering::Release);
    tr.join().unwrap().unwrap();
    let rec_parity = runner_rec.verify_parity().unwrap();
    assert!(
        rec_parity.len() == 1 && rec_parity[0].matched && rec_parity[0].trajectdb_row_count == 204,
        "unknown-GID re-bootstrap runbook must recover to exact 204/204 parity, got {rec_parity:?}"
    );
}

#[test]
fn test_2pc_replay_consistency_with_truncate_and_hold_carry() {
    let pg = LivePgInstance::start("tdb_replay_consistency");
    pg.psql(
        "CREATE TABLE t_rep (id int primary key, tag text); \
         CREATE TABLE t_aux (id int primary key, v text); \
         CREATE PUBLICATION p_rep FOR TABLE t_rep, t_aux;",
    );
    let proto: u8 = if pg.major_version >= 16 { 4 } else { 3 };
    let exe = std::env::current_exe().expect("current_exe");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::test_two_phase_sigkill_worker_helper"),
        None => "test_two_phase_sigkill_worker_helper".to_string(),
    };

    // =========================================================================
    // Probe 1a: PREPARE g1 (INSERT), PREPARE g2 (INSERT),
    // COMMIT PREPARED g1, TRUNCATE t_rep (ordinary TX), SIGKILL with g2 pending!
    // On restart + COMMIT PREPARED g2: g1's rows MUST NOT come back!
    // No commit ends between the two PREPAREs here, so this probe passes with or without the
    // `take_prepared` hold carry; the carry is covered by the mock
    // `test_hold_carry_keeps_checkpoint_below_older_prepare_resolved_first`.
    // =========================================================================
    {
        let tmp = TempDir::new("tdb_probe1a");
        let db_dir = tmp.0.join("db");
        let ck_path = tmp.0.join("slot_p1a.pgcd");
        let ready_file = tmp.0.join("ready_p1a.txt");

        let mut child = Command::new(&exe)
            .args(["--exact", &exact, "--nocapture"])
            .env("TWO_PHASE_WORKER_PG_PORT", pg.port.to_string())
            .env("TWO_PHASE_WORKER_DB_DIR", db_dir.to_str().unwrap())
            .env("TWO_PHASE_WORKER_CK_PATH", ck_path.to_str().unwrap())
            .env("TWO_PHASE_WORKER_SLOT", "slot_p1a")
            .env("TWO_PHASE_WORKER_PUB", "p_rep")
            .env("TWO_PHASE_WORKER_PROTO", proto.to_string())
            .env("TWO_PHASE_WORKER_STREAMING", "1")
            .env("TWO_PHASE_WORKER_READY_FILE", ready_file.to_str().unwrap())
            .env("TWO_PHASE_WORKER_MIN_PREPARED", "2")
            .env("TWO_PHASE_WORKER_MIN_COMMITTED_2PC", "1")
            .env("TWO_PHASE_WORKER_MIN_TRUNCATES", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn probe 1a worker");

        // The slot is active once the initial copy has ended. A table that is truncated before that
        // is copied after its TRUNCATE, which the stream then does not apply.
        let slot_dl = Instant::now() + Duration::from_secs(15);
        while pg.psql("SELECT two_phase AND active FROM pg_replication_slots WHERE slot_name = 'slot_p1a';")
            != "t"
        {
            assert!(Instant::now() < slot_dl, "slot_p1a did not appear");
            thread::sleep(Duration::from_millis(30));
        }

        pg.psql("BEGIN; INSERT INTO t_rep VALUES (101, 'from_g1'), (102, 'from_g1'); PREPARE TRANSACTION 'p1a_g1';");
        // Use `t_aux` for g2 so g2 holds the replication slot open without blocking `TRUNCATE TABLE t_rep`!
        pg.psql("BEGIN; INSERT INTO t_aux VALUES (201, 'from_g2'); PREPARE TRANSACTION 'p1a_g2';");
        pg.psql("COMMIT PREPARED 'p1a_g1';");
        pg.psql("TRUNCATE TABLE t_rep;");

        let dl = Instant::now() + Duration::from_secs(20);
        while !ready_file.exists() {
            assert!(Instant::now() < dl, "probe 1a worker did not apply g1 + TRUNCATE");
            thread::sleep(Duration::from_millis(30));
        }
        // Give checkpoint fsync a moment to settle after TRUNCATE, then SIGKILL while g2 is pending!
        thread::sleep(Duration::from_millis(120));
        child.kill().expect("SIGKILL probe 1a worker");
        let _ = child.wait();

        // Verify applied_end_lsn > confirmed_flush_lsn in checkpoint: the pending PREPARE pins ck
        // below the applied commits (g2's own PREPARE is already below them, so this holds with or
        // without the hold carry).
        let ck_saved = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .expect("probe 1a checkpoint exists");
        assert!(
            ck_saved.applied_end_lsn > ck_saved.confirmed_flush_lsn,
            "the pending g2 PREPARE must pin confirmed_flush_lsn ({:#x}) below applied_end_lsn ({:#x})",
            ck_saved.confirmed_flush_lsn,
            ck_saved.applied_end_lsn
        );

        let db2 = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
        let mut cfg2 = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            "postgres",
            "",
            "slot_p1a",
            "p_rep",
            &ck_path,
        );
        cfg2.pg_tls_mode = PgTlsMode::Disable;
        cfg2.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg2.pgoutput_two_phase = true;
        cfg2.pgoutput_streaming = true;
        cfg2.pgoutput_proto_version = proto;
        cfg2.flush_max_rows = 1;
        cfg2.flush_interval = Duration::from_millis(30);
        cfg2.status_interval = Duration::from_millis(50);

        let runner2 = Arc::new(
            PgMirrorRunner::new(cfg2, Arc::new(LocalTrajectDbSink::new(Arc::clone(&db2)))).unwrap(),
        );
        let shut2 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner2);
        let s2 = Arc::clone(&shut2);
        let h2 = thread::spawn(move || r2.run_until_shutdown(s2));

        let rdl = Instant::now() + Duration::from_secs(15);
        while runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 2 {
            assert!(Instant::now() < rdl, "probe 1a restart did not replay both PREPAREs");
            thread::sleep(Duration::from_millis(25));
        }
        pg.psql("COMMIT PREPARED 'p1a_g2';");
        let cdl = Instant::now() + Duration::from_secs(15);
        while runner2.metrics().two_phase_committed_total.load(Ordering::Relaxed) < 1 {
            assert!(Instant::now() < cdl, "probe 1a g2 commit not applied");
            thread::sleep(Duration::from_millis(25));
        }
        thread::sleep(Duration::from_millis(150));
        shut2.store(true, Ordering::Release);
        h2.join().unwrap().unwrap();

        let parity = runner2.verify_parity_deep().unwrap();
        let rep_p = parity.iter().find(|p| p.target_table == "t_rep");
        let aux_p = parity.iter().find(|p| p.target_table == "t_aux");
        assert!(
            rep_p.is_some_and(|p| p.matched && p.trajectdb_row_count == 0)
                && aux_p.is_some_and(|p| p.matched && p.trajectdb_row_count == 1),
            "probe 1a: g1's rows must NOT reappear in t_rep after TRUNCATE + SIGKILL replay and g2 must commit in t_aux, got {parity:?}"
        );
    }

    // =========================================================================
    // Probe 1b: PREPARE g1 (TRUNCATE t_rep), PREPARE g2 (INSERT t_aux),
    // COMMIT PREPARED g1, ordinary INSERT INTO t_rep, SIGKILL with g2 pending!
    // On restart + COMMIT PREPARED g2: replayed g1 MUST NOT re-truncate the insert!
    // (Two tables let g1's AccessExclusiveLock and g2 overlap cleanly in PG.)
    // =========================================================================
    {
        pg.psql("TRUNCATE TABLE t_rep, t_aux; INSERT INTO t_rep VALUES (1, 'seed');");
        let tmp = TempDir::new("tdb_probe1b_two_tbl");
        let db_dir = tmp.0.join("db");
        let ck_path = tmp.0.join("slot_p1b2.pgcd");
        let ready_file = tmp.0.join("ready_p1b2.txt");

        let mut child = Command::new(&exe)
            .args(["--exact", &exact, "--nocapture"])
            .env("TWO_PHASE_WORKER_PG_PORT", pg.port.to_string())
            .env("TWO_PHASE_WORKER_DB_DIR", db_dir.to_str().unwrap())
            .env("TWO_PHASE_WORKER_CK_PATH", ck_path.to_str().unwrap())
            .env("TWO_PHASE_WORKER_SLOT", "slot_p1b2")
            .env("TWO_PHASE_WORKER_PUB", "p_rep")
            .env("TWO_PHASE_WORKER_PROTO", proto.to_string())
            .env("TWO_PHASE_WORKER_STREAMING", "1")
            .env("TWO_PHASE_WORKER_READY_FILE", ready_file.to_str().unwrap())
            .env("TWO_PHASE_WORKER_MIN_PREPARED", "2")
            .env("TWO_PHASE_WORKER_MIN_COMMITTED_2PC", "1")
            .env("TWO_PHASE_WORKER_MIN_TRUNCATES", "1")
            .env("TWO_PHASE_WORKER_MIN_INSERTED", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn probe 1b2 worker");

        let slot_dl = Instant::now() + Duration::from_secs(15);
        while pg.psql("SELECT two_phase AND active FROM pg_replication_slots WHERE slot_name = 'slot_p1b2';")
            != "t"
        {
            assert!(Instant::now() < slot_dl, "slot_p1b2 did not appear");
            thread::sleep(Duration::from_millis(30));
        }

        pg.psql("BEGIN; TRUNCATE TABLE t_rep; PREPARE TRANSACTION 'p1b2_g1';");
        pg.psql("BEGIN; INSERT INTO t_aux VALUES (501, 'aux_g2'); PREPARE TRANSACTION 'p1b2_g2';");
        pg.psql("COMMIT PREPARED 'p1b2_g1';");
        pg.psql("INSERT INTO t_rep VALUES (301, 'survives_replay');");

        let dl = Instant::now() + Duration::from_secs(20);
        while !ready_file.exists() {
            assert!(Instant::now() < dl, "probe 1b2 worker did not apply g1 TRUNCATE + INSERT");
            thread::sleep(Duration::from_millis(30));
        }
        thread::sleep(Duration::from_millis(120));
        child.kill().expect("SIGKILL probe 1b2 worker");
        let _ = child.wait();

        let db2 = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
        let mut cfg2 = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            "postgres",
            "",
            "slot_p1b2",
            "p_rep",
            &ck_path,
        );
        cfg2.pg_tls_mode = PgTlsMode::Disable;
        cfg2.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg2.pgoutput_two_phase = true;
        cfg2.pgoutput_streaming = true;
        cfg2.pgoutput_proto_version = proto;
        cfg2.flush_max_rows = 1;
        cfg2.flush_interval = Duration::from_millis(30);
        cfg2.status_interval = Duration::from_millis(50);

        let runner2 = Arc::new(
            PgMirrorRunner::new(cfg2, Arc::new(LocalTrajectDbSink::new(Arc::clone(&db2)))).unwrap(),
        );
        let shut2 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner2);
        let s2 = Arc::clone(&shut2);
        let h2 = thread::spawn(move || r2.run_until_shutdown(s2));

        let rdl = Instant::now() + Duration::from_secs(15);
        while runner2.metrics().two_phase_prepared_total.load(Ordering::Relaxed) < 2 {
            assert!(Instant::now() < rdl, "probe 1b2 restart did not replay both PREPAREs");
            thread::sleep(Duration::from_millis(25));
        }
        pg.psql("COMMIT PREPARED 'p1b2_g2';");
        let cdl = Instant::now() + Duration::from_secs(15);
        while runner2.metrics().two_phase_committed_total.load(Ordering::Relaxed) < 1 {
            assert!(Instant::now() < cdl, "probe 1b2 g2 commit not applied");
            thread::sleep(Duration::from_millis(25));
        }
        thread::sleep(Duration::from_millis(150));
        shut2.store(true, Ordering::Release);
        h2.join().unwrap().unwrap();

        let parity = runner2.verify_parity_deep().unwrap();
        assert_eq!(parity.len(), 2);
        for rep in &parity {
            assert!(
                rep.matched && rep.trajectdb_row_count == 1,
                "probe 1b2: replayed g1 TRUNCATE must NOT wipe post-truncate insert; got {rep:?}"
            );
        }
    }
}

#[test]
fn test_stream_prepare_and_stream_commit_missing_buffer_fail_closed() {
    let enc_stream_prepare = |prepare_lsn: u64, end_lsn: u64, xid: u32, gid: &str| -> Vec<u8> {
        let mut out = vec![b'p', 0];
        out.extend_from_slice(&prepare_lsn.to_be_bytes());
        out.extend_from_slice(&end_lsn.to_be_bytes());
        out.extend_from_slice(&1000i64.to_be_bytes());
        out.extend_from_slice(&xid.to_be_bytes());
        out.extend_from_slice(gid.as_bytes());
        out.push(0);
        out
    };
    let enc_stream_commit = |xid: u32, commit_lsn: u64, end_lsn: u64| -> Vec<u8> {
        let mut out = vec![b'c'];
        out.extend_from_slice(&xid.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&commit_lsn.to_be_bytes());
        out.extend_from_slice(&end_lsn.to_be_bytes());
        out.extend_from_slice(&1000i64.to_be_bytes());
        out
    };

    for (label, frame, expect_substr) in [
        (
            "stream_prepare_missing",
            enc_stream_prepare(0x2000, 0x2040, 777, "orphan_sp_gid"),
            "STREAM PREPARE for unknown streaming xid 777",
        ),
        (
            "stream_commit_missing",
            enc_stream_commit(888, 0x2000, 0x2040),
            "STREAM COMMIT for unknown streaming xid 888",
        ),
    ] {
        let tmp = TempDir::new(label);
        let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let ck_path = tmp.0.join("ck.pgcd");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let frame_bg = frame.clone();
        let srv = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let f = frame_bg.clone();
                        workers.push(thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                            if !read_startup(&mut stream) {
                                return;
                            }
                            while let Some(sql) = read_frontend_query(&mut stream) {
                                let up = sql.trim().to_ascii_uppercase();
                                if up == "SHOW WAL_LEVEL" {
                                    send_result_set(&mut stream, &["wal_level"], &[vec![Some("logical")]]);
                                } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                    send_result_set(&mut stream, &["pubname"], &[vec![Some("p_test")]]);
                                } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                    send_result_set(
                                        &mut stream,
                                        &["schemaname", "tablename"],
                                        &[vec![Some("public"), Some("t")]],
                                    );
                                } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                    send_result_set(&mut stream, &["slot_name"], &[]);
                                } else if up == "IDENTIFY_SYSTEM" {
                                    send_result_set(
                                        &mut stream,
                                        &["systemid", "timeline", "xlogpos", "dbname"],
                                        &[vec![Some("99999"), Some("1"), Some("0/1000"), Some("postgres")]],
                                    );
                                } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                    send_result_set(
                                        &mut stream,
                                        &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                        &[vec![Some("slot_m"), Some("0/1000"), Some("snap-m"), Some("pgoutput")]],
                                    );
                                } else if up.contains("FROM PG_ATTRIBUTE") {
                                    send_result_set(
                                        &mut stream,
                                        &["attname", "atttypid", "nullable"],
                                        &[vec![Some("id"), Some("20"), Some("f")]],
                                    );
                                } else if up.contains("FROM PG_INDEX") {
                                    send_result_set(&mut stream, &["attname"], &[vec![Some("id")]]);
                                } else if up.starts_with("COPY ") {
                                    let _ = stream.write_all(&pg_frame(b'H', &[0, 0, 1, 0, 0, 0, 0]));
                                    let _ = stream.write_all(&pg_frame(b'c', &[]));
                                    let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                    let _ = stream.write_all(&pg_ready());
                                    let _ = stream.flush();
                                } else if up.starts_with("START_REPLICATION") {
                                    let _ = stream.write_all(&pg_copy_both_resp());
                                    let _ = stream.write_all(&pg_xlog_data(0x2000, 0x2040, &f));
                                    let _ = stream.flush();
                                    let _ = read_standby_acks(&mut stream, Duration::from_millis(200));
                                    return;
                                } else {
                                    let _ = stream.write_all(&pg_command_complete("OK"));
                                    let _ = stream.write_all(&pg_ready());
                                    let _ = stream.flush();
                                }
                            }
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let mut cfg = make_mock_cfg(port, "slot_m", ck_path.clone());
        cfg.pgoutput_streaming = true;
        cfg.pgoutput_two_phase = true;
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let err = runner
            .run_until_shutdown(Arc::new(AtomicBool::new(false)))
            .expect_err("missing streaming buffer MUST fail closed");
        assert!(
            matches!(err, DbError::Corruption(_)) && err.to_string().contains(expect_substr),
            "{label}: expected Corruption containing '{expect_substr}', got {err:?}"
        );
        assert_eq!(
            runner.metrics().reconnects_total.load(Ordering::Relaxed),
            0,
            "{label}: missing streaming buffer must fail fast without reconnect loop"
        );
        assert_eq!(
            runner.metrics().two_phase_prepared_total.load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            runner.metrics().streamed_tx_committed_total.load(Ordering::Relaxed),
            0
        );
        let ck = PgMirrorCheckpoint::load(&ck_path, None, None).unwrap().unwrap();
        assert_eq!(ck.confirmed_flush_lsn, 0x1000);
        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }
}

// ============================================================================
// LIVE POSTGRESQL 17 REPRO (Shipped `trajectdb pg-mirror` Binary):
// Dynamic `ALTER PUBLICATION ADD TABLE` + Warm-Restart `--tables` + `kill -9`
// Mid-Backfill Resume + External TOAST Hydration + `--verify-parity`
// ============================================================================

#[test]
fn test_live_postgres_added_tables_backfill_toast_and_kill9_recovery() {
    let pg = LivePgInstance::start("tdb_live_pg");
    let d_rows: i64 = 6000;
    pg.psql("CREATE TABLE a(id int primary key, n int, v text);");
    pg.psql("CREATE TABLE b(id int primary key, n int, v text);");
    pg.psql("CREATE TABLE c(id int primary key, n int, v text);");
    pg.psql("CREATE TABLE d(id int primary key, n int, v text);");
    pg.psql("ALTER TABLE b ALTER COLUMN v SET STORAGE EXTERNAL;");
    pg.psql("ALTER TABLE c ALTER COLUMN v SET STORAGE EXTERNAL;");
    pg.psql("ALTER TABLE d ALTER COLUMN v SET STORAGE EXTERNAL;");
    pg.psql("INSERT INTO a VALUES (1, 0, 'alpha');");
    pg.psql("INSERT INTO b SELECT g, 0, repeat('x', 5000) FROM generate_series(1, 1000) g;");
    pg.psql("INSERT INTO c SELECT g, 0, repeat('y', 5000) FROM generate_series(1, 1000) g;");
    pg.psql(&format!(
        "INSERT INTO d SELECT g, 0, repeat('z', 5000) FROM generate_series(1, {d_rows}) g;"
    ));
    pg.psql("CREATE PUBLICATION p_dyn FOR TABLE a;");
    pg.psql("CREATE PUBLICATION p_rst FOR TABLE a, c, d;");

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dsn = pg.dsn();

    // --- Path 1: Dynamic `ALTER PUBLICATION p_dyn ADD TABLE b` + separate-TX INSERT & TOAST UPDATE ---
    {
        let tmp = TempDir::new("tdb_dyn");
        let data_dir = tmp.0.join("data");
        let ck_dyn = tmp.0.join("s_dyn.pgcd");
        let mport = free_port();
        let maddr = format!("127.0.0.1:{mport}");

        let mut child = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_dyn",
                "--publication",
                "p_dyn",
                "--checkpoint",
                ck_dyn.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb pg-mirror (dynamic)");

        wait_for_readyz(&maddr, &mut child, "path1_dynamic", Duration::from_secs(15));
        assert_status_clean(&maddr, "path1_dynamic_ready");

        // Strictly separate transactions (separate `psql` invocations)!
        pg.psql("ALTER PUBLICATION p_dyn ADD TABLE b;");
        pg.psql("INSERT INTO b VALUES (5000, 0, 'new');");
        // Wait until dynamic backfill of `b` finishes (`snapshot_rows_total >= 1000`), then run
        // the unchanged-TOAST UPDATE as its own transaction so WAL hydration is directly exercised!
        wait_for_metric_at_least(
            &maddr,
            "trajectdb_pg_mirror_snapshot_rows_total",
            1000,
            Duration::from_secs(20),
        );
        pg.psql("UPDATE b SET n = 1 WHERE id = 7;");
        wait_for_metric_at_least(
            &maddr,
            "trajectdb_pg_mirror_rows_updated_total",
            1,
            Duration::from_secs(15),
        );
        thread::sleep(Duration::from_millis(300));
        assert_status_clean(&maddr, "path1_dynamic_after_toast_update");

        let (stdout, stderr) = stop_child_graceful(&mut child);
        assert!(
            !stderr.contains("cannot hydrate unchanged TOAST")
                && !stdout.contains("cannot hydrate unchanged TOAST"),
            "unexpected TOAST error in logs: stdout={stdout} stderr={stderr}"
        );

        let verify = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_dyn",
                "--publication",
                "p_dyn",
                "--checkpoint",
                ck_dyn.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("run --verify-parity (dynamic)");
        let vout = String::from_utf8_lossy(&verify.stdout);
        let verr = String::from_utf8_lossy(&verify.stderr);
        assert!(
            verify.status.success(),
            "dynamic --verify-parity must exit 0; stdout={vout} stderr={verr}"
        );

        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        let row7 = db
            .query("SELECT n, length(v) FROM b FINAL WHERE id = 7")
            .unwrap();
        assert_eq!(
            row7.rows,
            vec![vec![JsonValue::Int(1), JsonValue::Int(5000)]],
            "dynamic path: id=7 must have n=1 and full 5000B TOAST column v"
        );
        let cnt_b = db
            .query("SELECT count() FROM b FINAL WHERE _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(cnt_b.rows, vec![vec![JsonValue::Int(1001)]]);
    }

    // --- Path 2: Warm-restart adding `public.c` via `--tables`, including pre-copy TOAST
    //     UPDATE + DELETE alignment check (verdict check #5) + genuine mid-copy `kill -9` on `d` ---
    {
        let tmp = TempDir::new("tdb_rst");
        let data_dir = tmp.0.join("data");
        let ck_path = tmp.0.join("s_rst.pgcd");
        let mport1 = free_port();
        let maddr1 = format!("127.0.0.1:{mport1}");

        // Initial bootstrap mirroring ONLY public.a
        let mut child1 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_rst",
                "--publication",
                "p_rst",
                "--tables",
                "public.a",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr1,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb pg-mirror (initial --tables public.a)");
        wait_for_readyz(&maddr1, &mut child1, "path2_initial_a", Duration::from_secs(15));
        assert_status_clean(&maddr1, "path2_initial_a");
        let _ = stop_child_graceful(&mut child1);

        // Verdict Check #5 (pre-copy UPDATE unchanged-TOAST then DELETE before warm-restart backfill):
        // Previously this caused a permanent `Corruption` loop on every restart because WAL before
        // the COPY replayed over the post-DELETE COPY without finding prior row id=9!
        pg.psql("UPDATE c SET n = 1 WHERE id = 9;");
        pg.psql("DELETE FROM c WHERE id = 9;");

        // Warm restart adding `public.c` to `--tables`!
        let mport2 = free_port();
        let maddr2 = format!("127.0.0.1:{mport2}");
        let mut child2 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_rst",
                "--publication",
                "p_rst",
                "--tables",
                "public.a,public.c",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr2,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb pg-mirror (warm restart adding public.c)");
        wait_for_readyz(&maddr2, &mut child2, "path2_warm_add_c", Duration::from_secs(15));

        // Now run a live post-copy unchanged-TOAST UPDATE on id=7 as its own transaction!
        pg.psql("UPDATE c SET n = 1 WHERE id = 7;");
        wait_for_metric_at_least(
            &maddr2,
            "trajectdb_pg_mirror_rows_updated_total",
            1,
            Duration::from_secs(15),
        );
        thread::sleep(Duration::from_millis(300));
        assert_status_clean(&maddr2, "path2_warm_add_c_after_update");
        let (stdout2, stderr2) = stop_child_graceful(&mut child2);
        assert!(
            !stderr2.contains("cannot hydrate unchanged TOAST")
                && !stdout2.contains("cannot hydrate unchanged TOAST"),
            "unexpected TOAST error on warm restart: stdout={stdout2} stderr={stderr2}"
        );

        let verify2 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_rst",
                "--publication",
                "p_rst",
                "--tables",
                "public.a,public.c",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("run --verify-parity (warm restart)");
        assert!(
            verify2.status.success(),
            "warm-restart --verify-parity must exit 0: {}",
            String::from_utf8_lossy(&verify2.stderr)
        );
        {
            let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
            let row7 = db
                .query("SELECT n, length(v) FROM c FINAL WHERE id = 7")
                .unwrap();
            assert_eq!(
                row7.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(5000)]],
                "warm-restart path: c id=7 must have n=1 and length(v)=5000"
            );
            let row9 = db
                .query("SELECT id FROM c FINAL WHERE id = 9 AND _peerdb_is_deleted = 0")
                .unwrap();
            assert!(
                row9.rows.is_empty(),
                "alignment check #5: pre-copy deleted id=9 must remain absent"
            );
            let cnt_c = db
                .query("SELECT count() FROM c FINAL WHERE _peerdb_is_deleted = 0")
                .unwrap();
            assert_eq!(cnt_c.rows, vec![vec![JsonValue::Int(999)]]);
        }

        // --- Path 3: GENUINE mid-copy `kill -9` on `public.d` (6,000 EXTERNAL TOAST rows) ---
        // Wait until `d` has started writing partial batches (`snapshot_rows_total > 0` while
        // `ck.tables["public.d"].snapshot_completed == false`), then SIGKILL immediately without
        // forging checkpoint state or truncating!
        let mport3 = free_port();
        let maddr3 = format!("127.0.0.1:{mport3}");
        let mut child3 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_rst",
                "--publication",
                "p_rst",
                "--tables",
                "public.a,public.c,public.d",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr3,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb pg-mirror (mid-backfill kill -9)");

        let kill_dl = Instant::now() + Duration::from_secs(20);
        let mut saw_partial_batch = false;
        while Instant::now() < kill_dl {
            if let Some((200, body)) = http_get_body(&maddr3, "/metrics") {
                for line in body.lines() {
                    if let Some(snap_rows) =
                        parse_prom_metric_line(line, "trajectdb_pg_mirror_snapshot_rows_total")
                        && snap_rows > 0
                    {
                        saw_partial_batch = true;
                        break;
                    }
                }
            }
            if saw_partial_batch {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let _ = child3.kill();
        let _ = child3.wait();

        let mid_ck = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .expect("checkpoint must exist after mid-copy kill -9");
        let dm = mid_ck
            .tables
            .get("public.d")
            .expect("checkpoint must contain public.d entry after mid-copy kill -9");
        assert!(
            !dm.snapshot_completed,
            "genuine mid-copy kill -9: expected public.d snapshot_completed=false (no forging!), saw_partial_batch={saw_partial_batch}"
        );
        {
            let db_mid = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
            let raw_cnt = db_mid
                .query("SELECT count() FROM d")
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap();
            assert!(
                raw_cnt > 0 && raw_cnt < d_rows,
                "genuine mid-copy kill -9: expected 0 < non-FINAL count(d) < {d_rows}, got {raw_cnt}"
            );
            eprintln!("[backfill] genuine mid-copy kill -9 verified: snapshot_completed=false, partial non-FINAL count(d)={raw_cnt}/{d_rows}");
        }

        // Between kill -9 and restart, DELETE one already-copied row (id=1) and re-key another
        // already-copied row (id=2 -> 100001). Restart MUST truncate the partial target table
        // before re-copying so neither deleted id=1 nor old PK id=2 remains live under FINAL!
        pg.psql("DELETE FROM d WHERE id = 1;");
        pg.psql("UPDATE d SET id = 100001 WHERE id = 2;");

        // Restart after genuine `kill -9` mid-backfill -> MUST truncate partial target & re-copy cleanly!
        let mport4 = free_port();
        let maddr4 = format!("127.0.0.1:{mport4}");
        let mut child4 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_rst",
                "--publication",
                "p_rst",
                "--tables",
                "public.a,public.c,public.d",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr4,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb pg-mirror (post-kill9 resume)");
        wait_for_readyz(&maddr4, &mut child4, "path3_post_kill9_d", Duration::from_secs(30));
        pg.psql("UPDATE d SET n = 9 WHERE id = 7;");
        wait_for_metric_at_least(
            &maddr4,
            "trajectdb_pg_mirror_rows_updated_total",
            1,
            Duration::from_secs(15),
        );
        thread::sleep(Duration::from_millis(300));
        assert_status_clean(&maddr4, "path3_post_kill9_d");
        let _ = stop_child_graceful(&mut child4);

        let verify4 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_rst",
                "--publication",
                "p_rst",
                "--tables",
                "public.a,public.c,public.d",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("run --verify-parity (post-kill9)");
        assert!(
            verify4.status.success(),
            "post-kill9 --verify-parity must exit 0: stdout={} stderr={}",
            String::from_utf8_lossy(&verify4.stdout),
            String::from_utf8_lossy(&verify4.stderr)
        );
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        let row7 = db
            .query("SELECT n, length(v) FROM d FINAL WHERE id = 7")
            .unwrap();
        assert_eq!(row7.rows, vec![vec![JsonValue::Int(9), JsonValue::Int(5000)]]);
        let cnt_d = db
            .query("SELECT count() FROM d FINAL WHERE _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(cnt_d.rows, vec![vec![JsonValue::Int(d_rows - 1)]]);
        let gone1 = db
            .query("SELECT id FROM d FINAL WHERE id = 1 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert!(gone1.rows.is_empty(), "deleted id=1 between kill-9 and restart must not stay live");
        let gone2 = db
            .query("SELECT id FROM d FINAL WHERE id = 2 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert!(gone2.rows.is_empty(), "re-keyed old PK id=2 between kill-9 and restart must not stay live");
        let moved = db
            .query("SELECT id, length(v) FROM d FINAL WHERE id = 100001 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(
            moved.rows,
            vec![vec![JsonValue::Int(100001), JsonValue::Int(5000)]],
            "re-keyed PK id=100001 must be present with intact TOAST payload"
        );
    }

    // --- Path 4: Table added to publication, written, then DROPped before mirror decodes it ---
    // MUST fail fast with a non-zero exit naming `public.e` (never loop forever on NotFound)!
    {
        pg.psql(
            "CREATE TABLE a4 (id int primary key, n int); \
             INSERT INTO a4 VALUES (1, 0); \
             CREATE PUBLICATION p_drop FOR TABLE a4;",
        );
        let tmp4 = TempDir::new("tdb_drop_before_decode");
        let data_dir4 = tmp4.0.join("data");
        let ck_path4 = tmp4.0.join("s_drop.pgcd");
        let mport = free_port();
        let maddr = format!("127.0.0.1:{mport}");

        let mut c1 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_drop",
                "--publication",
                "p_drop",
                "--checkpoint",
                ck_path4.to_str().unwrap(),
                "--data",
                data_dir4.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pg-mirror for drop-before-decode bootstrap");
        wait_for_readyz(&maddr, &mut c1, "path4_boot", Duration::from_secs(15));
        let _ = stop_child_graceful(&mut c1);

        // Separate statements while mirror is stopped: create e, add to pub, insert, then DROP e!
        pg.psql("CREATE TABLE e (id int primary key, v text);");
        pg.psql("ALTER PUBLICATION p_drop ADD TABLE e;");
        pg.psql("INSERT INTO e VALUES (1, 'ephemeral');");
        pg.psql("DROP TABLE e;");

        // Restart with no --tables: Relation('e') arrives for a dropped table -> must exit fatally!
        let mport2 = free_port();
        let maddr2 = format!("127.0.0.1:{mport2}");
        let mut c2 = Command::new(bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_drop",
                "--publication",
                "p_drop",
                "--checkpoint",
                ck_path4.to_str().unwrap(),
                "--data",
                data_dir4.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr2,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pg-mirror for drop-before-decode restart");

        let dl = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(st) = c2.try_wait().expect("try_wait") {
                break Some(st);
            }
            if Instant::now() >= dl {
                let _ = c2.kill();
                break None;
            }
            thread::sleep(Duration::from_millis(50));
        };
        let out = c2.wait_with_output().expect("wait_with_output");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let st = status.unwrap_or_else(|| {
            panic!("drop-before-decode MUST exit fatally instead of looping! stdout={stdout} stderr={stderr}")
        });
        assert!(
            !st.success(),
            "drop-before-decode must exit non-zero, got {st}; stderr={stderr}"
        );
        assert!(
            stderr.contains("public.e") || stdout.contains("public.e"),
            "fatal error must name public.e; stdout={stdout} stderr={stderr}"
        );
    }
}

// ============================================================================
// Acceptance CHECK: 275,000-Span Differential Okapi BM25 Top-K & MATCHES
// ============================================================================

#[test]
fn test_exact_bm25_and_matches_275k_cap_truncation_multimsg_and_50k_hits() {
    let tmp = TempDir::new("tdb_275k");
    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    const N_TOTAL: usize = 275_000;
    const N_TERMS: usize = 50;

    // 50 deterministic terms:
    // - terms 0..20: spread across all 275k spans
    // - terms 20..35: present ONLY in spans 250,000..275,000 (past MAX_INMEM_FULLTEXT_DOCS!)
    // - terms 35..40: present ONLY after 2 KiB in `output_text`
    // - terms 40..45: present ONLY after 2 KiB in `tool_result`
    // - terms 45..49: present ONLY in a non-last `input_messages` entry (messages[0] while messages[1] is last)
    // - term 49 ("megahitword"): present in > 50,000 spans (60,000 spans!)
    let terms: Vec<String> = (0..N_TERMS)
        .map(|i| {
            if i == 49 {
                "megahitword".to_string()
            } else {
                format!("qterm{:02}xyz", i)
            }
        })
        .collect();

    // Exact brute-force Okapi BM25 ground truth computed in parallel with ingest!
    // For each span we record: (trace_id, span_id, dl, term_tfs for each matching term).
    let mut doc_ids: Vec<(TraceId, SpanId, String)> = Vec::with_capacity(N_TOTAL);
    let mut doc_lengths: Vec<u32> = Vec::with_capacity(N_TOTAL);
    let mut term_postings: Vec<Vec<(usize, u32)>> = vec![Vec::new(); N_TERMS];
    let mut total_corpus_tokens: u64 = 0;

    let pad_3kb = "lorem ".repeat(500); // 3,000 bytes > 2,048 bytes (MAX_SECONDARY_FIELD_BYTES)
    let mut rng = Rng64::from_seed(0x7A11_2750_0001);

    // Pre-pick exact indices for the >2 KiB and multi-message spans so corpus stays lean (~200MB RAM)
    // while covering every term thoroughly!
    let mut special_output_2kb: HashMap<usize, Vec<(usize, u32)>> = HashMap::new();
    let mut special_toolres_2kb: HashMap<usize, Vec<(usize, u32)>> = HashMap::new();
    let mut special_nonlast_msg: HashMap<usize, Vec<(usize, u32)>> = HashMap::new();
    for t in 35..40 {
        for rep in 0..25 {
            let idx = 1_000 + (t - 35) * 400 + rep * 11;
            let tf = ((rep % 4) + 1) as u32;
            special_output_2kb.entry(idx).or_default().push((t, tf));
        }
        // Also place several >2 KiB hits past the 250k cap!
        for rep in 0..10 {
            let idx = 252_000 + (t - 35) * 200 + rep * 7;
            let tf = ((rep % 3) + 1) as u32;
            special_output_2kb.entry(idx).or_default().push((t, tf));
        }
    }
    for t in 40..45 {
        for rep in 0..25 {
            let idx = 5_000 + (t - 40) * 400 + rep * 13;
            let tf = ((rep % 4) + 1) as u32;
            special_toolres_2kb.entry(idx).or_default().push((t, tf));
        }
    }
    for t in 45..49 {
        for rep in 0..25 {
            let idx = 9_000 + (t - 45) * 400 + rep * 17;
            let tf = ((rep % 3) + 1) as u32;
            special_nonlast_msg.entry(idx).or_default().push((t, tf));
        }
    }

    let batch_size = 5_000usize;
    let mut batch: Vec<Span> = Vec::with_capacity(batch_size);
    let base_ns = 1_700_000_000_000_000_000u64;

    for i in 0..N_TOTAL {
        let mut tid_bytes = [0u8; 16];
        tid_bytes[0..8].copy_from_slice(&((i / 4) as u64 + 1).to_be_bytes());
        tid_bytes[8..16].copy_from_slice(&0xCAFE_BABEu64.to_be_bytes());
        let mut sid_bytes = [0u8; 8];
        sid_bytes.copy_from_slice(&((i as u64) + 1).to_be_bytes());
        let tid = TraceId(tid_bytes);
        let sid = SpanId(sid_bytes);
        let sid_hex = sid.to_hex();

        let mut sp = Span {
            trace_id: tid,
            span_id: sid,
            name: "s".to_string(),
            kind: SpanKind::Llm,
            start_ns: base_ns + (i as u64),
            end_ns: base_ns + (i as u64) + 100,
            ..Span::default()
        };

        // Build exact text fields + vary doc length slightly for rich BM25 differentiation!
        let mut out_parts: Vec<String> = Vec::new();
        let filler_n = (rng.next_u64() % 4) as usize;
        for f in 0..filler_n {
            out_parts.push(format!("bgw{}", f));
        }

        // Term 49 ("megahitword"): match 60,000 spans (indices 0..60_000, including some with tf=2!)
        if i < 60_000 {
            out_parts.push(terms[49].clone());
            if i % 100 == 0 {
                out_parts.push(terms[49].clone());
            }
        }

        // Terms 0..20: spread across full 275k corpus (some with >1000 matches so k=1000 is rich!)
        if i % 120 == 0 {
            let t = (i / 120) % 20;
            let tf = ((rng.next_u64() % 3) + 1) as usize;
            for _ in 0..tf {
                out_parts.push(terms[t].clone());
            }
        }
        // Make term 0 match ~1,500 spans across the entire 0..275k range so LIMIT 1000 is saturated!
        if i % 180 == 7 {
            let tf = if i % 900 == 7 { 3 } else { 1 };
            for _ in 0..tf {
                out_parts.push(terms[0].clone());
            }
        }

        // Terms 20..35: ONLY in spans 250,000..275,000 (strictly beyond MAX_INMEM_FULLTEXT_DOCS!)
        if i >= 250_000 {
            let local = i - 250_000;
            if local % 15 == 0 {
                let t = 20 + ((local / 15) % 15);
                let tf = (local % 4) + 1;
                for _ in 0..tf {
                    out_parts.push(terms[t].clone());
                }
            }
        }

        // Terms 35..40: ONLY after 2 KiB of `output_text`!
        if let Some(list) = special_output_2kb.get(&i) {
            let mut s = pad_3kb.clone();
            for &(t, tf) in list {
                for _ in 0..tf {
                    s.push(' ');
                    s.push_str(&terms[t]);
                }
            }
            if !out_parts.is_empty() {
                s.push(' ');
                s.push_str(&out_parts.join(" "));
            }
            sp.output_text = s;
        } else {
            sp.output_text = out_parts.join(" ");
        }

        // Terms 40..45: ONLY after 2 KiB of `tool_result`!
        if let Some(list) = special_toolres_2kb.get(&i) {
            let mut s = pad_3kb.clone();
            for &(t, tf) in list {
                for _ in 0..tf {
                    s.push(' ');
                    s.push_str(&terms[t]);
                }
            }
            sp.tool_result = s;
        }

        // Terms 45..49: ONLY in non-last `input_messages` entry (`messages[0]`, while `messages[1]` is last)!
        if let Some(list) = special_nonlast_msg.get(&i) {
            let mut first_msg = String::from("earlier context");
            for &(t, tf) in list {
                for _ in 0..tf {
                    first_msg.push(' ');
                    first_msg.push_str(&terms[t]);
                }
            }
            sp.input_messages = vec![
                ChatMessage::new("user", first_msg),
                ChatMessage::new("assistant", "final message without target"),
            ];
        }

        // Compute exact brute-force tokens & per-term tf for this span (matching FullTextIndex tokenizer!)
        let mut dl = 0u32;
        let mut tf_local: BTreeMap<usize, u32> = BTreeMap::new();
        let mut count_chunk = |txt: &str| {
            if txt.is_empty() {
                return;
            }
            for tok in tokenize(txt) {
                dl += 1;
                if tok == "megahitword" {
                    *tf_local.entry(49).or_insert(0) += 1;
                } else if let Some(rest) = tok.strip_prefix("qterm")
                    && let Some(num_s) = rest.strip_suffix("xyz")
                    && let Ok(tidx) = num_s.parse::<usize>()
                    && tidx < N_TERMS
                {
                    *tf_local.entry(tidx).or_insert(0) += 1;
                }
            }
        };
        count_chunk(&sp.name);
        count_chunk(&sp.output_text);
        count_chunk(&sp.tool_result);
        for m in &sp.input_messages {
            count_chunk(&m.content);
        }
        let dl_eff = dl.max(1);
        total_corpus_tokens += dl_eff as u64;
        doc_ids.push((tid, sid, sid_hex));
        doc_lengths.push(dl_eff);
        for (tidx, tf) in tf_local {
            term_postings[tidx].push((i, tf));
        }

        batch.push(sp);
        if batch.len() >= batch_size {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }
    db.flush().unwrap();

    // Sanity: confirm > 50,000 hits on term 49 and hits beyond 250k!
    assert_eq!(term_postings[49].len(), 60_000);
    assert!(!term_postings[20].is_empty());
    assert!(!term_postings[35].is_empty());
    assert!(!term_postings[40].is_empty());
    assert!(!term_postings[45].is_empty());

    let n_f = N_TOTAL as f64;
    let avgdl = (total_corpus_tokens as f64 / n_f).max(1.0);
    let k1 = 1.2f64;
    let b = 0.75f64;

    // Differential check across ALL 50 terms!
    for (tidx, term) in terms.iter().enumerate() {
        let postings = &term_postings[tidx];
        let df = postings.len() as f64;
        let idf = if df > 0.0 {
            (((n_f - df + 0.5) / (df + 0.5)) + 1.0)
                .max(1e-12)
                .ln()
                .max(0.0)
        } else {
            0.0
        };
        let mut expected_ranked: Vec<(TraceId, SpanId, String, f64)> = postings
            .iter()
            .map(|&(doc_idx, tf)| {
                let dl = doc_lengths[doc_idx] as f64;
                let tf_f = tf as f64;
                let score = idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                let (tid, sid, ref sid_hex) = doc_ids[doc_idx];
                (tid, sid, sid_hex.clone(), score)
            })
            .collect();
        expected_ranked.sort_by(|a, b| {
            b.3.total_cmp(&a.3)
                .then_with(|| a.0.0.cmp(&b.0.0))
                .then_with(|| a.1.0.cmp(&b.1.0))
        });

        // 1. Check `ORDER BY BM25_SCORE('t') DESC LIMIT 10` AND `LIMIT 1000`
        for &k in &[10usize, 1000usize] {
            let sql = format!(
                "SELECT span_id, BM25_SCORE('{term}') AS s FROM spans ORDER BY s DESC LIMIT {k}"
            );
            let res = db.query(&sql).unwrap();
            let got_ids: Vec<String> = res
                .rows
                .iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            let exp_ids: Vec<String> = expected_ranked
                .iter()
                .take(k)
                .map(|x| x.2.clone())
                .collect();
            assert_eq!(
                got_ids, exp_ids,
                "BM25 top-{k} mismatch for term '{term}' (tidx={tidx}): got {} rows, exp {} rows",
                got_ids.len(),
                exp_ids.len()
            );
            // Also verify projected score matches brute-force Okapi BM25 within float eps!
            for (row, exp) in res.rows.iter().zip(expected_ranked.iter().take(k)) {
                let got_score = row[1].as_f64().unwrap();
                assert!(
                    (got_score - exp.3).abs() < 1e-9,
                    "BM25 score mismatch for '{term}': got {got_score}, exp {}",
                    exp.3
                );
            }
        }

        // 2. Check `WHERE MATCHES 't'` equals exact full-scan matching row set!
        let exp_set: HashSet<String> = postings
            .iter()
            .map(|&(doc_idx, _)| doc_ids[doc_idx].2.clone())
            .collect();
        let m_sql = format!("SELECT span_id FROM spans WHERE MATCHES '{term}'");
        let m_res = db.query(&m_sql).unwrap();
        let got_set: HashSet<String> = m_res
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_set.len(),
            exp_set.len(),
            "WHERE MATCHES count mismatch for '{term}' (tidx={tidx}): got {}, exp {}",
            got_set.len(),
            exp_set.len()
        );
        assert_eq!(
            got_set, exp_set,
            "WHERE MATCHES set mismatch for '{term}' (tidx={tidx})"
        );
    }

    // Also run the exact ticket Repro check explicitly: output_text = "lorem "*500 + "zebracorn"
    let z_tid = TraceId::new_random();
    let z_sid = SpanId::new_random();
    let mut z_sp = Span {
        trace_id: z_tid,
        span_id: z_sid,
        name: "zebra".to_string(),
        kind: SpanKind::Llm,
        start_ns: base_ns + 999_999,
        end_ns: base_ns + 1_000_099,
        ..Span::default()
    };
    z_sp.output_text = format!("{}zebracorn", "lorem ".repeat(500));
    db.ingest_span(z_sp).unwrap();
    db.flush().unwrap();

    let z_like = db
        .query("SELECT count() FROM spans WHERE output_text LIKE '%zebracorn%'")
        .unwrap();
    assert_eq!(z_like.rows, vec![vec![JsonValue::Int(1)]]);
    let z_bm25 = db
        .query("SELECT span_id, BM25_SCORE('zebracorn') AS s FROM spans ORDER BY s DESC LIMIT 10")
        .unwrap();
    assert_eq!(z_bm25.rows.len(), 1);
    assert_eq!(z_bm25.rows[0][0].as_str().unwrap(), z_sid.to_hex());
    let z_matches = db
        .query("SELECT count() FROM spans WHERE MATCHES 'zebracorn'")
        .unwrap();
    assert_eq!(z_matches.rows, vec![vec![JsonValue::Int(1)]]);
}
