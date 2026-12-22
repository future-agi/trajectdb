//! End-to-end regression tests for collision-free `pg-mirror` CDC metadata column handling.
//!
//! Covers:
//! 1. Initial snapshot + live WAL INSERT/UPDATE/DELETE + checkpoint warm restart + parity checks
//!    when a mirrored source table defines columns matching PeerDB (`_peerdb_version`,
//!    `_peerdb_is_deleted`, `_peerdb_synced_at`) or Native (`_version`, `is_deleted`, `_synced_at`)
//!    metadata column names, alongside a normal control table in the same mirror.
//! 2. Mid-stream `ALTER TABLE ... ADD COLUMN` introducing a source column colliding with active
//!    CDC metadata columns, verifying online in-place relocation before adding the source column.
//! 3. Live PostgreSQL logical-replication end-to-end verification (snapshot, WAL DML, PK changes,
//!    iterative fallback when `__trajectdb_cdc_version` also exists, deep parity, drift healing,
//!    warm restart, Native mode, and mid-stream DDL) whenever local PostgreSQL binaries are installed.

use super::postgres_fixture;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorApiKeyPolicy, CoordinatorConfig,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink, PgMirrorCheckpoint, PgMirrorConfig,
    PgMirrorRunner, PgTlsMode, RemoteHttpTrajectDbSink,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_pg_meta_collision_{label}_{}_{}_{}",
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
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

// ============================================================================
// PostgreSQL Wire v3 & `pgoutput` Frame Helpers for Deterministic Mock Tests
// ============================================================================

fn pg_msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_auth_ok() -> Vec<u8> {
    pg_msg(b'R', &0u32.to_be_bytes())
}

fn pg_ready() -> Vec<u8> {
    pg_msg(b'Z', b"I")
}

fn pg_command_complete(tag: &str) -> Vec<u8> {
    let mut b = tag.as_bytes().to_vec();
    b.push(0);
    pg_msg(b'C', &b)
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
    pg_msg(b'T', &b)
}

fn pg_data_row(vals: &[Option<&str>]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(vals.len() as u16).to_be_bytes());
    for v in vals {
        match v {
            None => b.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(s) => {
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
        }
    }
    pg_msg(b'D', &b)
}

fn pg_copy_out_response(num_cols: u16) -> Vec<u8> {
    let mut b = vec![0u8];
    b.extend_from_slice(&num_cols.to_be_bytes());
    for _ in 0..num_cols {
        b.extend_from_slice(&0u16.to_be_bytes());
    }
    pg_msg(b'H', &b)
}

fn pg_copy_both_response() -> Vec<u8> {
    pg_msg(b'W', &[0u8, 0u8, 0u8])
}

fn pg_copy_data(payload: &[u8]) -> Vec<u8> {
    pg_msg(b'd', payload)
}

fn pg_copy_done() -> Vec<u8> {
    pg_msg(b'c', &[])
}

fn pg_xlog_data(wal_start: u64, wal_end: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(25 + payload.len());
    body.push(b'w');
    body.extend_from_slice(&wal_start.to_be_bytes());
    body.extend_from_slice(&wal_end.to_be_bytes());
    body.extend_from_slice(&0i64.to_be_bytes());
    body.extend_from_slice(payload);
    pg_copy_data(&body)
}

fn pgoutput_begin(final_lsn: u64, ts_us: i64, xid: u32) -> Vec<u8> {
    let mut out = vec![b'B'];
    out.extend_from_slice(&final_lsn.to_be_bytes());
    out.extend_from_slice(&ts_us.to_be_bytes());
    out.extend_from_slice(&xid.to_be_bytes());
    out
}

fn pgoutput_commit(commit_lsn: u64, end_lsn: u64, ts_us: i64) -> Vec<u8> {
    let mut out = vec![b'C', 0u8];
    out.extend_from_slice(&commit_lsn.to_be_bytes());
    out.extend_from_slice(&end_lsn.to_be_bytes());
    out.extend_from_slice(&ts_us.to_be_bytes());
    out
}

fn pgoutput_relation(
    rel_id: u32,
    namespace: &str,
    name: &str,
    cols: &[(bool, &str, u32)],
) -> Vec<u8> {
    let mut out = vec![b'R'];
    out.extend_from_slice(&rel_id.to_be_bytes());
    out.extend_from_slice(namespace.as_bytes());
    out.push(0);
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.push(b'd');
    out.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for &(is_key, col_name, type_oid) in cols {
        out.push(u8::from(is_key));
        out.extend_from_slice(col_name.as_bytes());
        out.push(0);
        out.extend_from_slice(&type_oid.to_be_bytes());
        out.extend_from_slice(&(-1i32).to_be_bytes());
    }
    out
}

fn push_tuple(out: &mut Vec<u8>, vals: &[Option<&str>]) {
    out.extend_from_slice(&(vals.len() as u16).to_be_bytes());
    for v in vals {
        match v {
            None => out.push(b'n'),
            Some(s) => {
                out.push(b't');
                out.extend_from_slice(&(s.len() as i32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
}

fn pgoutput_insert(rel_id: u32, vals: &[Option<&str>]) -> Vec<u8> {
    let mut out = vec![b'I'];
    out.extend_from_slice(&rel_id.to_be_bytes());
    out.push(b'N');
    push_tuple(&mut out, vals);
    out
}

fn pgoutput_update(rel_id: u32, vals: &[Option<&str>]) -> Vec<u8> {
    let mut out = vec![b'U'];
    out.extend_from_slice(&rel_id.to_be_bytes());
    out.push(b'N');
    push_tuple(&mut out, vals);
    out
}

fn pgoutput_delete(rel_id: u32, key_vals: &[Option<&str>]) -> Vec<u8> {
    let mut out = vec![b'D'];
    out.extend_from_slice(&rel_id.to_be_bytes());
    out.push(b'K');
    push_tuple(&mut out, key_vals);
    out
}

fn read_pg_startup(stream: &mut TcpStream) -> Option<bool> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).ok()?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(4..=65536).contains(&len) {
        return None;
    }
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).ok()?;
    let text = String::from_utf8_lossy(&body);
    Some(text.contains("replication"))
}

fn read_pg_query(stream: &mut TcpStream) -> Option<String> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).ok()?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=1024 * 1024).contains(&len) {
        return None;
    }
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).ok()?;
    }
    if tag == b'X' {
        return None;
    }
    if tag != b'Q' {
        return Some(String::new());
    }
    while body.last() == Some(&0) {
        body.pop();
    }
    Some(String::from_utf8_lossy(&body).to_string())
}

fn write_query_result(stream: &mut TcpStream, cols: &[&str], rows: &[Vec<Option<&str>>]) {
    let _ = stream.write_all(&pg_row_desc(cols));
    for r in rows {
        let _ = stream.write_all(&pg_data_row(r));
    }
    let _ = stream.write_all(&pg_command_complete("SELECT"));
    let _ = stream.write_all(&pg_ready());
    let _ = stream.flush();
}

#[derive(Clone)]
struct MockTableSpec {
    name: String,
    pk_col: String,
    /// `(name, oid_str, nullable_str, attnum_str)`
    cols: Vec<(String, String, String, String)>,
    /// Current live COPY rows (TSV lines without trailing `\n`) for snapshot + parity queries.
    copy_rows: Vec<String>,
}

struct MockPgState {
    tables: BTreeMap<String, MockTableSpec>,
    wal_queue: VecDeque<Vec<Vec<u8>>>,
    slot_created: AtomicBool,
    pub_lsn: String,
}

fn spawn_mock_pg(
    state: Arc<Mutex<MockPgState>>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let st = Arc::clone(&state);
                    let stop_c = Arc::clone(&stop);
                    workers.push(thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        if read_pg_startup(&mut stream).is_none() {
                            return;
                        }
                        let _ = stream.write_all(&pg_auth_ok());
                        let _ = stream.write_all(&pg_ready());
                        let _ = stream.flush();

                        while !stop_c.load(Ordering::Acquire) {
                            let q = match read_pg_query(&mut stream) {
                                Some(q) if q.is_empty() => continue,
                                Some(q) => q,
                                None => break,
                            };
                            if q.starts_with("SHOW wal_level") {
                                write_query_result(
                                    &mut stream,
                                    &["wal_level"],
                                    &[vec![Some("logical")]],
                                );
                            } else if q.starts_with("IDENTIFY_SYSTEM") {
                                let lsn = st.lock().unwrap().pub_lsn.clone();
                                write_query_result(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![
                                        Some("999000111"),
                                        Some("1"),
                                        Some(lsn.as_str()),
                                        Some("postgres"),
                                    ]],
                                );
                            } else if q.starts_with("CREATE_REPLICATION_SLOT") {
                                st.lock().unwrap().slot_created.store(true, Ordering::Release);
                                write_query_result(
                                    &mut stream,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("s"),
                                        Some("0/100"),
                                        Some("00000001-00000001-1"),
                                        Some("pgoutput"),
                                    ]],
                                );
                            } else if q.starts_with("START_REPLICATION") {
                                let _ = stream.write_all(&pg_copy_both_response());
                                let _ = stream.flush();
                                let frames: Vec<Vec<u8>> = {
                                    let mut g = st.lock().unwrap();
                                    g.wal_queue.pop_front().unwrap_or_default()
                                };
                                for f in frames {
                                    if stream.write_all(&f).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
                                }
                                // Keep socket alive until test signals shutdown so the runner can
                                // flush batches and send StandbyStatusUpdate cleanly.
                                let mut drain = [0u8; 512];
                                while !stop_c.load(Ordering::Acquire) {
                                    match stream.read(&mut drain) {
                                        Ok(0) => break,
                                        Ok(_) => {}
                                        Err(ref e)
                                            if e.kind() == std::io::ErrorKind::WouldBlock
                                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                                        Err(_) => break,
                                    }
                                }
                                let _ = stream.write_all(&pg_copy_done());
                                let _ = stream.flush();
                                break;
                            } else if q.contains("FROM pg_replication_slots") {
                                let created =
                                    st.lock().unwrap().slot_created.load(Ordering::Acquire);
                                if created {
                                    write_query_result(
                                        &mut stream,
                                        &["slot_name"],
                                        &[vec![Some("s")]],
                                    );
                                } else {
                                    write_query_result(&mut stream, &["slot_name"], &[]);
                                }
                            } else if q.contains("FROM pg_publication WHERE") {
                                write_query_result(
                                    &mut stream,
                                    &["pubname", "oid"],
                                    &[vec![Some("p"), Some("16384")]],
                                );
                            } else if q.contains("FROM pg_publication_tables") {
                                let g = st.lock().unwrap();
                                let rows: Vec<Vec<Option<String>>> = g
                                    .tables
                                    .keys()
                                    .map(|t| {
                                        vec![
                                            Some("public".to_string()),
                                            Some(t.clone()),
                                            None,
                                            None,
                                        ]
                                    })
                                    .collect();
                                let _ = stream.write_all(&pg_row_desc(&[
                                    "schemaname",
                                    "tablename",
                                    "attnames",
                                    "rowfilter",
                                ]));
                                for r in &rows {
                                    let refs: Vec<Option<&str>> =
                                        r.iter().map(|o| o.as_deref()).collect();
                                    let _ = stream.write_all(&pg_data_row(&refs));
                                }
                                let _ = stream.write_all(&pg_command_complete("SELECT"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if q.contains("FROM pg_publication_rel") {
                                let g = st.lock().unwrap();
                                if q.contains("AND c.relname = '") {
                                    let matched = g
                                        .tables
                                        .keys()
                                        .enumerate()
                                        .find(|(_, t)| q.contains(&format!("c.relname = '{t}'")));
                                    if let Some((idx, _)) = matched {
                                        let tok = format!("16384:{}:r:{}", 20000 + idx, 30000 + idx);
                                        write_query_result(
                                            &mut stream,
                                            &["token"],
                                            &[vec![Some(tok.as_str())]],
                                        );
                                    } else {
                                        write_query_result(&mut stream, &["token"], &[]);
                                    }
                                } else {
                                    let _ = stream.write_all(&pg_row_desc(&[
                                        "oid",
                                        "schemaname",
                                        "tablename",
                                        "token",
                                    ]));
                                    for (idx, t) in g.tables.keys().enumerate() {
                                        let tok = format!("16384:{}:r:{}", 20000 + idx, 30000 + idx);
                                        let _ = stream.write_all(&pg_data_row(&[
                                            Some("16384"),
                                            Some("public"),
                                            Some(t.as_str()),
                                            Some(tok.as_str()),
                                        ]));
                                    }
                                    let _ = stream.write_all(&pg_command_complete("SELECT"));
                                    let _ = stream.write_all(&pg_ready());
                                    let _ = stream.flush();
                                }
                            } else if q.contains("FROM pg_attribute") {
                                let g = st.lock().unwrap();
                                let matched = g
                                    .tables
                                    .values()
                                    .find(|t| q.contains(&format!("c.relname = '{}'", t.name)));
                                if let Some(spec) = matched {
                                    if q.contains("a.attgenerated") && q.contains("a.atttypid") {
                                        let _ = stream.write_all(&pg_row_desc(&[
                                            "attname",
                                            "atttypid",
                                            "nullable",
                                            "atttypmod",
                                            "attnum",
                                            "attgenerated",
                                        ]));
                                        for (cname, oid, null_s, attnum) in &spec.cols {
                                            let _ = stream.write_all(&pg_data_row(&[
                                                Some(cname.as_str()),
                                                Some(oid.as_str()),
                                                Some(null_s.as_str()),
                                                Some("-1"),
                                                Some(attnum.as_str()),
                                                Some(""),
                                            ]));
                                        }
                                        let _ = stream.write_all(&pg_command_complete("SELECT"));
                                        let _ = stream.write_all(&pg_ready());
                                        let _ = stream.flush();
                                    } else if q.contains("a.attnum::bigint") {
                                        let _ = stream
                                            .write_all(&pg_row_desc(&["attname", "attnum"]));
                                        for (cname, _, _, attnum) in &spec.cols {
                                            let _ = stream.write_all(&pg_data_row(&[
                                                Some(cname.as_str()),
                                                Some(attnum.as_str()),
                                            ]));
                                        }
                                        let _ = stream.write_all(&pg_command_complete("SELECT"));
                                        let _ = stream.write_all(&pg_ready());
                                        let _ = stream.flush();
                                    } else {
                                        let _ = stream.write_all(&pg_row_desc(&["attname"]));
                                        for (cname, _, _, _) in &spec.cols {
                                            let _ = stream.write_all(&pg_data_row(&[Some(
                                                cname.as_str(),
                                            )]));
                                        }
                                        let _ = stream.write_all(&pg_command_complete("SELECT"));
                                        let _ = stream.write_all(&pg_ready());
                                        let _ = stream.flush();
                                    }
                                } else {
                                    write_query_result(&mut stream, &["attname"], &[]);
                                }
                            } else if q.contains("c.relreplident::text") {
                                write_query_result(
                                    &mut stream,
                                    &["relreplident"],
                                    &[vec![Some("d")]],
                                );
                            } else if q.contains("FROM pg_index") {
                                let g = st.lock().unwrap();
                                let matched = g
                                    .tables
                                    .values()
                                    .find(|t| q.contains(&format!("c.relname = '{}'", t.name)));
                                if let Some(spec) = matched {
                                    if q.contains("i.indisprimary") {
                                        write_query_result(
                                            &mut stream,
                                            &["attname"],
                                            &[vec![Some(spec.pk_col.as_str())]],
                                        );
                                    } else {
                                        write_query_result(&mut stream, &["attname"], &[]);
                                    }
                                } else {
                                    write_query_result(&mut stream, &["attname"], &[]);
                                }
                            } else if q.contains("SELECT COUNT(*)") {
                                let g = st.lock().unwrap();
                                let matched = g
                                    .tables
                                    .values()
                                    .find(|t| q.contains(&format!("\"{}\"", t.name)));
                                let cnt_s = matched
                                    .map(|m| m.copy_rows.len().to_string())
                                    .unwrap_or_else(|| "0".to_string());
                                write_query_result(
                                    &mut stream,
                                    &["count"],
                                    &[vec![Some(cnt_s.as_str())]],
                                );
                            } else if q.contains("pg_current_wal_lsn()") {
                                let lsn = st.lock().unwrap().pub_lsn.clone();
                                write_query_result(
                                    &mut stream,
                                    &["lsn"],
                                    &[vec![Some(lsn.as_str())]],
                                );
                            } else if q.starts_with("COPY ") {
                                let g = st.lock().unwrap();
                                let matched = g
                                    .tables
                                    .values()
                                    .find(|t| q.contains(&format!("\"public\".\"{}\"", t.name)));
                                if let Some(spec) = matched {
                                    let ncols = spec.cols.len() as u16;
                                    let _ = stream.write_all(&pg_copy_out_response(ncols));
                                    for line in &spec.copy_rows {
                                        let mut bytes = line.as_bytes().to_vec();
                                        bytes.push(b'\n');
                                        let _ = stream.write_all(&pg_copy_data(&bytes));
                                    }
                                    let _ = stream.write_all(&pg_copy_done());
                                    let _ = stream.write_all(&pg_command_complete("COPY"));
                                    let _ = stream.write_all(&pg_ready());
                                    let _ = stream.flush();
                                } else {
                                    let _ = stream.write_all(&pg_copy_out_response(1));
                                    let _ = stream.write_all(&pg_copy_done());
                                    let _ = stream.write_all(&pg_command_complete("COPY 0"));
                                    let _ = stream.write_all(&pg_ready());
                                    let _ = stream.flush();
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
    (port, handle)
}

fn make_mock_cfg(
    port: u16,
    ck_path: PathBuf,
    tables: Vec<String>,
    compat: PgCdcCompatColumns,
) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "postgres",
        "postgres",
        "pw",
        "s",
        "p",
        ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = tables;
    cfg.compat_columns = compat;
    cfg.flush_max_rows = 1;
    cfg.flush_interval = Duration::from_millis(20);
    cfg.socket_timeout = Duration::from_secs(5);
    cfg.reconnect_base_delay = Duration::from_millis(50);
    cfg.reconnect_max_delay = Duration::from_millis(100);
    cfg
}

/// Verifies snapshot, live WAL INSERT/UPDATE/DELETE, warm checkpoint restart, control table
/// isolation, and count + deep parity in BOTH PeerDB and Native compatibility modes when a
/// published source table defines columns matching the mode's default metadata names.
#[test]
fn test_pg_mirror_metadata_collision_snapshot_wal_resume_and_control_table_peerdb_and_native() {
    let cases = [
        (
            "peerdb",
            PgCdcCompatColumns::PeerDb,
            "_peerdb_version",
            "_peerdb_is_deleted",
            "_peerdb_synced_at",
            101i64,
            102i64,
            103i64,
            104i64,
        ),
        (
            "native",
            PgCdcCompatColumns::Native,
            "_version",
            "is_deleted",
            "_synced_at",
            201i64,
            202i64,
            203i64,
            204i64,
        ),
    ];

    for (mode_label, compat, ver_src, del_src, sync_src, k1, k2, k3, k4) in cases {
        let dir = temp_dir(mode_label);
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let ck_path = dir.join("mirror.pgcd");

        let k1_s = k1.to_string();
        let k2_s = k2.to_string();
        let k3_s = k3.to_string();
        let k4_s = k4.to_string();

        // Session 1 WAL:
        // - INSERT k3 into public.t with source del_src = 1 (must stay live under FINAL!)
        // - UPDATE k2 in public.t (flipping source del_src 1 -> 0 and updating payload)
        // - DELETE k1 from public.t (must tombstone k1 under FINAL!)
        // - UPDATE id=1 in public.control ('control-ok' -> 'control-v2')
        let rel_t = pgoutput_relation(
            101,
            "public",
            "t",
            &[
                (true, ver_src, 20),
                (false, del_src, 20),
                (false, sync_src, 25),
                (false, "payload", 25),
            ],
        );
        let rel_ctrl = pgoutput_relation(
            102,
            "public",
            "control",
            &[(true, "id", 23), (false, "payload", 25)],
        );
        let wal_session1 = vec![
            pg_xlog_data(0x110, 0x200, &pgoutput_begin(0x200, 1_000_000, 50)),
            pg_xlog_data(0x120, 0x200, &rel_t),
            pg_xlog_data(0x130, 0x200, &rel_ctrl),
            pg_xlog_data(
                0x140,
                0x200,
                &pgoutput_insert(
                    101,
                    &[
                        Some(k3_s.as_str()),
                        Some("1"),
                        Some("source-time-3"),
                        Some("payload-3"),
                    ],
                ),
            ),
            pg_xlog_data(
                0x150,
                0x200,
                &pgoutput_update(
                    101,
                    &[
                        Some(k2_s.as_str()),
                        Some("0"),
                        Some("source-time-2-upd"),
                        Some("payload-2-updated"),
                    ],
                ),
            ),
            pg_xlog_data(
                0x160,
                0x200,
                &pgoutput_delete(101, &[Some(k1_s.as_str()), None, None, None]),
            ),
            pg_xlog_data(
                0x170,
                0x200,
                &pgoutput_update(102, &[Some("1"), Some("control-v2")]),
            ),
            pg_xlog_data(0x200, 0x200, &pgoutput_commit(0x200, 0x200, 1_000_000)),
        ];

        // Session 2 WAL (after warm restart from PGCD01 checkpoint):
        // - INSERT k4 into public.t with source del_src = 1
        let wal_session2 = vec![
            pg_xlog_data(0x210, 0x300, &pgoutput_begin(0x300, 2_000_000, 51)),
            pg_xlog_data(0x220, 0x300, &rel_t),
            pg_xlog_data(
                0x240,
                0x300,
                &pgoutput_insert(
                    101,
                    &[
                        Some(k4_s.as_str()),
                        Some("1"),
                        Some("source-time-4"),
                        Some("payload-4"),
                    ],
                ),
            ),
            pg_xlog_data(0x300, 0x300, &pgoutput_commit(0x300, 0x300, 2_000_000)),
        ];

        let mut tables = BTreeMap::new();
        tables.insert(
            "t".to_string(),
            MockTableSpec {
                name: "t".to_string(),
                pk_col: ver_src.to_string(),
                cols: vec![
                    (ver_src.into(), "20".into(), "f".into(), "1".into()),
                    (del_src.into(), "20".into(), "t".into(), "2".into()),
                    (sync_src.into(), "25".into(), "t".into(), "3".into()),
                    ("payload".into(), "25".into(), "t".into(), "4".into()),
                ],
                copy_rows: vec![
                    format!("{k1}\t0\tsource-time-1\tpayload-1"),
                    format!("{k2}\t1\tsource-time-2\tpayload-2"),
                ],
            },
        );
        tables.insert(
            "control".to_string(),
            MockTableSpec {
                name: "control".to_string(),
                pk_col: "id".to_string(),
                cols: vec![
                    ("id".into(), "23".into(), "f".into(), "1".into()),
                    ("payload".into(), "25".into(), "t".into(), "2".into()),
                ],
                copy_rows: vec!["1\tcontrol-ok".to_string()],
            },
        );

        let pg_state = Arc::new(Mutex::new(MockPgState {
            tables,
            wal_queue: VecDeque::new(),
            slot_created: AtomicBool::new(false),
            pub_lsn: "0/100".to_string(),
        }));
        let pg_stop = Arc::new(AtomicBool::new(false));
        let (port, pg_srv) = spawn_mock_pg(Arc::clone(&pg_state), Arc::clone(&pg_stop));

        // Phase 1: Initial snapshot ONLY (session 0 sends no WAL frames).
        let cfg = make_mock_cfg(
            port,
            ck_path.clone(),
            vec!["public.t".into(), "public.control".into()],
            compat,
        );
        let runner = Arc::new(PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let r_clone = Arc::clone(&runner);
        let s_clone = Arc::clone(&shutdown);
        let t1 = thread::spawn(move || r_clone.run_until_shutdown(s_clone));

        wait_until(Duration::from_secs(10), "initial snapshot complete", || {
            runner.metrics().snapshot_complete.load(Ordering::Acquire)
        });
        shutdown.store(true, Ordering::Release);
        t1.join().unwrap().unwrap();

        // AC2: BOTH source rows k1 and k2 (including source del_src = 1) must be present intact!
        let q_t = format!(
            "SELECT `{ver_src}`, `{del_src}`, `{sync_src}`, `payload` FROM `t` FINAL ORDER BY `{ver_src}`"
        );
        let res_t = db.query(&q_t).unwrap();
        assert_eq!(
            res_t.rows,
            vec![
                vec![
                    JsonValue::Int(k1),
                    JsonValue::Int(0),
                    JsonValue::String("source-time-1".into()),
                    JsonValue::String("payload-1".into()),
                ],
                vec![
                    JsonValue::Int(k2),
                    JsonValue::Int(1),
                    JsonValue::String("source-time-2".into()),
                    JsonValue::String("payload-2".into()),
                ],
            ],
            "{mode_label}: initial snapshot must preserve both colliding source rows intact"
        );

        // AC3: Control table in the same mirror returns `1|control-ok` under FINAL.
        let res_ctrl = db
            .query("SELECT `id`, `payload` FROM `control` FINAL ORDER BY `id`")
            .unwrap();
        assert_eq!(
            res_ctrl.rows,
            vec![vec![
                JsonValue::Int(1),
                JsonValue::String("control-ok".into()),
            ]],
            "{mode_label}: control table must mirror cleanly alongside colliding table"
        );

        // Verify checkpoint recorded per-table internal metadata cols for public.t only.
        let ck = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .expect("checkpoint saved");
        assert!(ck.table_metadata_cols.contains_key("public.t"));
        assert!(!ck.table_metadata_cols.contains_key("public.control"));
        assert_eq!(
            ck.metadata_cols_for("public.t", compat).is_deleted_col,
            "__trajectdb_cdc_is_deleted"
        );
        assert_eq!(
            ck.metadata_cols_for("public.control", compat).is_deleted_col,
            compat.is_deleted_col()
        );

        // Verify parity checks pass right after initial snapshot (even with source del_src = 1!).
        let count_reports = runner.verify_parity().unwrap();
        assert_eq!(count_reports.len(), 2);
        for rep in &count_reports {
            assert!(rep.matched, "{mode_label}: count parity mismatch: {rep:?}");
        }
        let deep_reports = runner.verify_parity_deep().unwrap();
        assert_eq!(deep_reports.len(), 2);
        for rep in &deep_reports {
            assert!(rep.matched, "{mode_label}: deep parity mismatch: {rep:?}");
        }

        // Phase 2: Warm restart + streaming WAL INSERT / UPDATE / DELETE on t + UPDATE on control.
        pg_state.lock().unwrap().wal_queue.push_back(wal_session1);
        let runner2 = Arc::new(PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap());
        let shutdown2 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner2);
        let s2 = Arc::clone(&shutdown2);
        let t2 = thread::spawn(move || r2.run_until_shutdown(s2));

        wait_until(Duration::from_secs(10), "WAL session 1 committed", || {
            runner2
                .metrics()
                .confirmed_flush_lsn
                .load(Ordering::Acquire)
                >= 0x200
        });
        shutdown2.store(true, Ordering::Release);
        t2.join().unwrap().unwrap();

        let res_t_wal = db.query(&q_t).unwrap();
        assert_eq!(
            res_t_wal.rows,
            vec![
                vec![
                    JsonValue::Int(k2),
                    JsonValue::Int(0),
                    JsonValue::String("source-time-2-upd".into()),
                    JsonValue::String("payload-2-updated".into()),
                ],
                vec![
                    JsonValue::Int(k3),
                    JsonValue::Int(1),
                    JsonValue::String("source-time-3".into()),
                    JsonValue::String("payload-3".into()),
                ],
            ],
            "{mode_label}: WAL INSERT/UPDATE/DELETE must work cleanly without touching source cols"
        );
        let res_ctrl_wal = db
            .query("SELECT `id`, `payload` FROM `control` FINAL ORDER BY `id`")
            .unwrap();
        assert_eq!(
            res_ctrl_wal.rows,
            vec![vec![
                JsonValue::Int(1),
                JsonValue::String("control-v2".into()),
            ]]
        );

        // Phase 3: Second warm restart from saved checkpoint + further WAL INSERT (k4).
        pg_state.lock().unwrap().wal_queue.push_back(wal_session2);
        let runner3 = Arc::new(PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap());
        let shutdown3 = Arc::new(AtomicBool::new(false));
        let r3 = Arc::clone(&runner3);
        let s3 = Arc::clone(&shutdown3);
        let t3 = thread::spawn(move || r3.run_until_shutdown(s3));

        wait_until(Duration::from_secs(10), "WAL session 2 committed", || {
            runner3
                .metrics()
                .confirmed_flush_lsn
                .load(Ordering::Acquire)
                >= 0x300
        });
        shutdown3.store(true, Ordering::Release);
        t3.join().unwrap().unwrap();

        // Update mock PG live rows to match post-WAL state and re-verify deep parity!
        {
            let mut g = pg_state.lock().unwrap();
            g.pub_lsn = "0/300".to_string();
            g.tables.get_mut("t").unwrap().copy_rows = vec![
                format!("{k2}\t0\tsource-time-2-upd\tpayload-2-updated"),
                format!("{k3}\t1\tsource-time-3\tpayload-3"),
                format!("{k4}\t1\tsource-time-4\tpayload-4"),
            ];
            g.tables.get_mut("control").unwrap().copy_rows = vec!["1\tcontrol-v2".to_string()];
        }
        let deep_post_restart = runner3.verify_parity_deep().unwrap();
        for rep in &deep_post_restart {
            assert!(
                rep.matched,
                "{mode_label}: post-restart deep parity mismatch: {rep:?}"
            );
        }

        pg_stop.store(true, Ordering::Release);
        pg_srv.join().unwrap();
        drop(runner);
        drop(runner2);
        drop(runner3);
        drop(sink);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Verifies that adding a source column whose name collides with the active CDC metadata columns
/// mid-stream relocates the destination table's metadata columns in place, preserves prior rows
/// (`NULL` for the newly added column), and stores subsequent source values and deletes cleanly.
#[test]
fn test_pg_mirror_midstream_add_colliding_metadata_column_relocates_in_place() {
    let dir = temp_dir("midstream_add");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("mirror.pgcd");

    let rel_after_add = pgoutput_relation(
        201,
        "public",
        "s",
        &[
            (true, "id", 20),
            (false, "payload", 25),
            (false, "_peerdb_version", 20),
        ],
    );
    let wal_frames = vec![
        pg_xlog_data(0x110, 0x200, &pgoutput_begin(0x200, 1_000_000, 60)),
        pg_xlog_data(0x120, 0x200, &rel_after_add),
        pg_xlog_data(
            0x130,
            0x200,
            &pgoutput_insert(201, &[Some("3"), Some("s-3"), Some("777")]),
        ),
        pg_xlog_data(
            0x140,
            0x200,
            &pgoutput_update(201, &[Some("2"), Some("s-2-upd"), Some("888")]),
        ),
        pg_xlog_data(0x200, 0x200, &pgoutput_commit(0x200, 0x200, 1_000_000)),
        // Follow-up tx deleting row 1 to prove ReplacingMergeTree delete tracking still works.
        pg_xlog_data(0x210, 0x260, &pgoutput_begin(0x260, 2_000_000, 61)),
        pg_xlog_data(
            0x220,
            0x260,
            &pgoutput_delete(201, &[Some("1"), None, None]),
        ),
        pg_xlog_data(0x260, 0x260, &pgoutput_commit(0x260, 0x260, 2_000_000)),
    ];

    let mut tables = BTreeMap::new();
    tables.insert(
        "s".to_string(),
        MockTableSpec {
            name: "s".to_string(),
            pk_col: "id".to_string(),
            cols: vec![
                ("id".into(), "20".into(), "f".into(), "1".into()),
                ("payload".into(), "25".into(), "t".into(), "2".into()),
            ],
            copy_rows: vec!["1\ts-1".to_string(), "2\ts-2".to_string()],
        },
    );

    let pg_state = Arc::new(Mutex::new(MockPgState {
        tables,
        wal_queue: VecDeque::from([wal_frames]),
        slot_created: AtomicBool::new(false),
        pub_lsn: "0/260".to_string(),
    }));
    let pg_stop = Arc::new(AtomicBool::new(false));
    let (port, pg_srv) = spawn_mock_pg(Arc::clone(&pg_state), Arc::clone(&pg_stop));

    let cfg = make_mock_cfg(
        port,
        ck_path.clone(),
        vec!["public.s".into()],
        PgCdcCompatColumns::PeerDb,
    );
    let runner = Arc::new(PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&runner);
    let s = Arc::clone(&shutdown);
    let t = thread::spawn(move || r.run_until_shutdown(s));

    wait_until(Duration::from_secs(10), "midstream add + delete applied", || {
        runner.metrics().confirmed_flush_lsn.load(Ordering::Acquire) >= 0x260
    });
    shutdown.store(true, Ordering::Release);
    t.join().unwrap().unwrap();

    let res = db
        .query("SELECT `id`, `payload`, `_peerdb_version` FROM `s` FINAL ORDER BY `id`")
        .unwrap();
    assert_eq!(
        res.rows,
        vec![
            vec![
                JsonValue::Int(2),
                JsonValue::String("s-2-upd".into()),
                JsonValue::Int(888),
            ],
            vec![
                JsonValue::Int(3),
                JsonValue::String("s-3".into()),
                JsonValue::Int(777),
            ],
        ],
        "mid-stream colliding column must relocate metadata and preserve exact source values & deletes"
    );

    let ck = PgMirrorCheckpoint::load(&ck_path, None, None)
        .unwrap()
        .expect("checkpoint saved");
    assert_eq!(
        ck.metadata_cols_for("public.s", PgCdcCompatColumns::PeerDb)
            .version_col,
        "__trajectdb_cdc_version"
    );

    pg_stop.store(true, Ordering::Release);
    pg_srv.join().unwrap();
    drop(runner);
    drop(sink);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Live PostgreSQL End-to-End Test (Runs Automatically When PG Is Installed)
// ============================================================================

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
    pg_ctl_bin: PathBuf,
    child: Option<Child>,
}

impl LivePostgresGuard {
    fn try_spawn(root: &Path) -> Option<Self> {
        let initdb = find_pg_bin("initdb");
        let postgres = find_pg_bin("postgres");
        let psql = find_pg_bin("psql");
        let pg_ctl = find_pg_bin("pg_ctl");
        let (Some(initdb), Some(postgres), Some(psql), Some(pg_ctl)) =
            (initdb, postgres, psql, pg_ctl)
        else {
            if require_live_pg() {
                panic!("TDB_REQUIRE_LIVE_PG=1 is set but PostgreSQL binaries were not found");
            }
            return None;
        };

        let pgdata = root.join("pgdata");
        let pwfile = root.join("pgpass.txt");
        let password = "pg_meta_collision_pw".to_string();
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
                "-A",
                "scram-sha-256",
                "--no-locale",
                "-E",
                "UTF8",
            ])
            .output()
            .expect("run initdb");
        assert!(
            init_out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let port = free_tcp_port();
        let sock_dir = root.join("pgsock");
        fs::create_dir_all(&sock_dir).unwrap();
        let child = Command::new(&postgres)
            .args([
                "-D",
                pgdata.to_str().unwrap(),
                "-h",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "-k",
                sock_dir.to_str().unwrap(),
                "-c",
                "wal_level=logical",
                "-c",
                "max_replication_slots=10",
                "-c",
                "max_wal_senders=10",
                "-c",
                "listen_addresses=127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn postgres");

        let guard = Self {
            pgdata,
            port,
            user,
            password,
            psql_bin: psql,
            pg_ctl_bin: pg_ctl,
            child: Some(child),
        };
        wait_until(Duration::from_secs(15), "postgres accepting connections", || {
            guard.exec_sql("SELECT 1").is_ok()
        });
        Some(guard)
    }

    fn exec_sql(&self, sql: &str) -> Result<String, String> {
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
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-t",
                "-A",
                "-c",
                sql,
            ])
            .output()
            .map_err(|e| format!("psql spawn failed: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).to_string())
        }
    }
}

impl Drop for LivePostgresGuard {
    fn drop(&mut self) {
        if let Some(ref mut ch) = self.child {
            postgres_fixture::stop(ch, &self.pg_ctl_bin, &self.pgdata);
        }
    }
}

#[test]
fn test_live_pg_mirror_metadata_column_collision_snapshot_wal_parity_heal_and_midstream_ddl() {
    let root = temp_dir("live_pg");
    let Some(pg) = LivePostgresGuard::try_spawn(&root) else {
        eprintln!("skipping live PostgreSQL metadata collision test: PostgreSQL binaries not installed");
        let _ = fs::remove_dir_all(&root);
        return;
    };

    // 1. PeerDB mode: colliding table `public.t`, control table `public.control`, double-colliding
    //    table `public.double_collide` (contains both `_peerdb_version` and `__trajectdb_cdc_version`),
    //    and non-colliding table `public.s` that later adds `_peerdb_version` mid-stream!
    pg.exec_sql(
        "CREATE TABLE public.t(\
            _peerdb_version bigint PRIMARY KEY, \
            _peerdb_is_deleted bigint, \
            _peerdb_synced_at text, \
            payload text\
         ); \
         INSERT INTO public.t VALUES \
            (101, 0, 'source-time-1', 'payload-1'), \
            (102, 1, 'source-time-2', 'payload-2'); \
         CREATE TABLE public.control(id integer PRIMARY KEY, payload text); \
         INSERT INTO public.control VALUES (1, 'control-ok'); \
         CREATE TABLE public.double_collide(\
            _peerdb_version bigint PRIMARY KEY, \
            __trajectdb_cdc_version text, \
            payload text\
         ); \
         INSERT INTO public.double_collide VALUES (1, 'user-internal', 'dc-1'); \
         CREATE TABLE public.s(id bigint PRIMARY KEY, payload text); \
         INSERT INTO public.s VALUES (1, 's-1'), (2, 's-2'); \
         CREATE PUBLICATION p_peerdb FOR TABLE public.t, public.control, public.double_collide, public.s;",
    )
    .unwrap();

    let db = Arc::new(TrajectDb::open(DbConfig::new(root.join("db_peerdb"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = root.join("peerdb.pgcd");
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_peerdb",
        "p_peerdb",
        ck_path.clone(),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec![
        "public.t".into(),
        "public.control".into(),
        "public.double_collide".into(),
        "public.s".into(),
    ];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_max_rows = 1;
    cfg.flush_interval = Duration::from_millis(25);

    let runner = Arc::new(PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&runner);
    let s = Arc::clone(&shutdown);
    let handle = thread::spawn(move || r.run_until_shutdown(s));

    wait_until(Duration::from_secs(20), "live snapshot complete", || {
        runner.metrics().snapshot_complete.load(Ordering::Acquire)
    });

    // Verify initial snapshot for public.t, public.control, and public.double_collide!
    let snap_t = db
        .query("SELECT `_peerdb_version`, `_peerdb_is_deleted`, `_peerdb_synced_at`, `payload` FROM `t` FINAL ORDER BY `_peerdb_version`")
        .unwrap();
    assert_eq!(
        snap_t.rows,
        vec![
            vec![
                JsonValue::Int(101),
                JsonValue::Int(0),
                JsonValue::String("source-time-1".into()),
                JsonValue::String("payload-1".into()),
            ],
            vec![
                JsonValue::Int(102),
                JsonValue::Int(1),
                JsonValue::String("source-time-2".into()),
                JsonValue::String("payload-2".into()),
            ],
        ]
    );
    let snap_ctrl = db
        .query("SELECT `id`, `payload` FROM `control` FINAL ORDER BY `id`")
        .unwrap();
    assert_eq!(
        snap_ctrl.rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::String("control-ok".into()),
        ]]
    );
    let snap_dc = db
        .query("SELECT `_peerdb_version`, `__trajectdb_cdc_version`, `payload` FROM `double_collide` FINAL ORDER BY `_peerdb_version`")
        .unwrap();
    assert_eq!(
        snap_dc.rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::String("user-internal".into()),
            JsonValue::String("dc-1".into()),
        ]]
    );

    // Live WAL DML: UPDATE + INSERT + DELETE + PK-change on public.t, UPDATE on control,
    // and mid-stream ALTER TABLE public.s ADD COLUMN _peerdb_version + INSERT!
    pg.exec_sql(
        "UPDATE public.t SET _peerdb_is_deleted = 0, payload = 'payload-2-upd' WHERE _peerdb_version = 102; \
         INSERT INTO public.t VALUES (103, 1, 'source-time-3', 'payload-3'); \
         DELETE FROM public.t WHERE _peerdb_version = 101; \
         UPDATE public.control SET payload = 'control-wal' WHERE id = 1; \
         ALTER TABLE public.s ADD COLUMN _peerdb_version bigint; \
         INSERT INTO public.s VALUES (3, 's-3', 777);",
    )
    .unwrap();

    wait_until(Duration::from_secs(20), "live WAL + midstream DDL applied", || {
        db.query("SELECT `id`, `_peerdb_version` FROM `s` FINAL WHERE `id` = 3")
            .ok()
            .is_some_and(|r| r.rows.len() == 1 && r.rows[0][1] == JsonValue::Int(777))
    });

    let wal_t = db
        .query("SELECT `_peerdb_version`, `_peerdb_is_deleted`, `_peerdb_synced_at`, `payload` FROM `t` FINAL ORDER BY `_peerdb_version`")
        .unwrap();
    assert_eq!(
        wal_t.rows,
        vec![
            vec![
                JsonValue::Int(102),
                JsonValue::Int(0),
                JsonValue::String("source-time-2".into()),
                JsonValue::String("payload-2-upd".into()),
            ],
            vec![
                JsonValue::Int(103),
                JsonValue::Int(1),
                JsonValue::String("source-time-3".into()),
                JsonValue::String("payload-3".into()),
            ],
        ]
    );
    let wal_s = db
        .query("SELECT `id`, `payload`, `_peerdb_version` FROM `s` FINAL ORDER BY `id`")
        .unwrap();
    assert_eq!(
        wal_s.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("s-1".into()), JsonValue::Null],
            vec![JsonValue::Int(2), JsonValue::String("s-2".into()), JsonValue::Null],
            vec![JsonValue::Int(3), JsonValue::String("s-3".into()), JsonValue::Int(777)],
        ]
    );

    // Stop mirror, verify parity & deep parity, test heal_table_drift on colliding table, then warm restart!
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();

    for rep in runner.verify_parity().unwrap() {
        assert!(rep.matched, "live count parity mismatch: {rep:?}");
    }
    for rep in runner.verify_parity_deep().unwrap() {
        assert!(rep.matched, "live deep parity mismatch: {rep:?}");
    }

    // Inject synthetic drift on `t` (corrupt payload of 103 via direct insert at checkpoint version)
    // and verify deep parity catches it AND heal_table_drift repairs it without corrupting source cols!
    let ck_now = PgMirrorCheckpoint::load(&ck_path, None, None)
        .unwrap()
        .unwrap();
    let t_meta_cols = ck_now.metadata_cols_for("public.t", PgCdcCompatColumns::PeerDb);
    let mut drift_row: BTreeMap<String, JsonValue> = BTreeMap::new();
    drift_row.insert("_peerdb_version".into(), JsonValue::Int(103));
    drift_row.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
    drift_row.insert(
        "_peerdb_synced_at".into(),
        JsonValue::String("source-time-3".into()),
    );
    drift_row.insert("payload".into(), JsonValue::String("corrupted".into()));
    drift_row.insert(
        t_meta_cols.version_col.clone(),
        JsonValue::Int(ck_now.confirmed_flush_lsn as i64),
    );
    drift_row.insert(t_meta_cols.is_deleted_col.clone(), JsonValue::Int(0));
    drift_row.insert(
        t_meta_cols.synced_at_col.clone(),
        JsonValue::String("2026-01-01 00:00:00.000".into()),
    );
    sink.insert_rows("t", vec![drift_row], "inject-drift-103")
        .unwrap();

    let drifted_reports = runner.verify_parity_deep().unwrap();
    let t_rep = drifted_reports
        .iter()
        .find(|r| r.pg_table == "t")
        .expect("t report");
    assert!(!t_rep.matched, "deep parity must detect synthetic drift on t");
    let healed = runner.heal_table_drift(t_rep).unwrap();
    assert_eq!(healed, 1);
    for rep in runner.verify_parity_deep().unwrap() {
        assert!(rep.matched, "post-heal deep parity mismatch: {rep:?}");
    }

    // Warm restart from saved checkpoint + further WAL update on `public.t` and `public.s`!
    let runner2 = Arc::new(PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap());
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let s2 = Arc::clone(&shutdown2);
    let handle2 = thread::spawn(move || r2.run_until_shutdown(s2));

    pg.exec_sql(
        "UPDATE public.t SET _peerdb_version = 202, payload = 'pk-changed' WHERE _peerdb_version = 102; \
         INSERT INTO public.s VALUES (4, 's-4', 999);",
    )
    .unwrap();
    wait_until(Duration::from_secs(20), "warm-restart WAL applied", || {
        db.query("SELECT `id`, `_peerdb_version` FROM `s` FINAL WHERE `id` = 4")
            .ok()
            .is_some_and(|r| r.rows.len() == 1 && r.rows[0][1] == JsonValue::Int(999))
    });
    shutdown2.store(true, Ordering::Release);
    handle2.join().unwrap().unwrap();

    let after_pk_change = db
        .query("SELECT `_peerdb_version`, `_peerdb_is_deleted`, `payload` FROM `t` FINAL ORDER BY `_peerdb_version`")
        .unwrap();
    assert_eq!(
        after_pk_change.rows,
        vec![
            vec![
                JsonValue::Int(103),
                JsonValue::Int(1),
                JsonValue::String("payload-3".into()),
            ],
            vec![
                JsonValue::Int(202),
                JsonValue::Int(0),
                JsonValue::String("pk-changed".into()),
            ],
        ]
    );

    // 2. Native mode live verification (`_version`, `is_deleted`, `_synced_at` source columns).
    pg.exec_sql(
        "CREATE TABLE public.n(\
            _version bigint PRIMARY KEY, \
            is_deleted bigint, \
            _synced_at text, \
            payload text\
         ); \
         INSERT INTO public.n VALUES \
            (1, 0, 'nt-1', 'np-1'), \
            (2, 1, 'nt-2', 'np-2'); \
         CREATE PUBLICATION p_native FOR TABLE public.n, public.control;",
    )
    .unwrap();

    let db_native = Arc::new(TrajectDb::open(DbConfig::new(root.join("db_native"))).unwrap());
    let sink_native: Arc<dyn PgCdcSink> =
        Arc::new(LocalTrajectDbSink::new(Arc::clone(&db_native)));
    let mut cfg_native = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_native",
        "p_native",
        root.join("native.pgcd"),
    );
    cfg_native.pg_tls_mode = PgTlsMode::Disable;
    cfg_native.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg_native.tables = vec!["public.n".into(), "public.control".into()];
    cfg_native.compat_columns = PgCdcCompatColumns::Native;
    cfg_native.flush_max_rows = 1;
    cfg_native.flush_interval = Duration::from_millis(25);

    let runner_native =
        Arc::new(PgMirrorRunner::new(cfg_native, Arc::clone(&sink_native)).unwrap());
    let shutdown_native = Arc::new(AtomicBool::new(false));
    let rn = Arc::clone(&runner_native);
    let sn = Arc::clone(&shutdown_native);
    let handle_native = thread::spawn(move || rn.run_until_shutdown(sn));

    wait_until(Duration::from_secs(20), "native snapshot complete", || {
        runner_native
            .metrics()
            .snapshot_complete
            .load(Ordering::Acquire)
    });
    shutdown_native.store(true, Ordering::Release);
    handle_native.join().unwrap().unwrap();

    let native_rows = db_native
        .query("SELECT `_version`, `is_deleted`, `_synced_at`, `payload` FROM `n` FINAL ORDER BY `_version`")
        .unwrap();
    assert_eq!(
        native_rows.rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::Int(0),
                JsonValue::String("nt-1".into()),
                JsonValue::String("np-1".into()),
            ],
            vec![
                JsonValue::Int(2),
                JsonValue::Int(1),
                JsonValue::String("nt-2".into()),
                JsonValue::String("np-2".into()),
            ],
        ]
    );
    for rep in runner_native.verify_parity_deep().unwrap() {
        assert!(rep.matched, "native live deep parity mismatch: {rep:?}");
    }

    drop(runner);
    drop(runner2);
    drop(runner_native);
    drop(sink);
    drop(sink_native);
    drop(db);
    drop(db_native);
    drop(pg);
    let _ = fs::remove_dir_all(&root);
}

/// Verifies multi-shard remote coordinator `INSERT INTO <table> FORMAT JSONEachRow` routing for
/// collision-relocated CDC tables (`ReplacingMergeTree(__trajectdb_cdc_version, __trajectdb_cdc_is_deleted)`):
/// 1. Live rows whose user source columns carry `is_deleted = 1` / `_peerdb_is_deleted = 1` (with
///    `__trajectdb_cdc_is_deleted = 0`) are NOT falsely detected as tombstones or broadcast to
///    every shard — even when `trace_id` is `NULL` or absent.
/// 2. Real CDC delete tombstones (`__trajectdb_cdc_is_deleted = 1`, `trace_id = NULL` under
///    `REPLICA IDENTITY DEFAULT`) ARE detected from the table's declared `ReplacingMergeTree`
///    delete column and broadcast to EVERY shard so zero zombie rows remain on shard K.
/// 3. Immediately after an online `ALTER TABLE ... RENAME COLUMN _peerdb_is_deleted TO
///    __trajectdb_cdc_is_deleted`, subsequent deletes using the new delete column broadcast cleanly
///    to all shards with zero stale schema cache.
#[test]
fn test_multishard_coordinator_relocated_cdc_tombstone_broadcast_and_live_flag_isolation() {
    let dir = temp_dir("coord_relocated_tombstone");
    let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();
    let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
    let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
    let ring =
        parse_shard_spec(&format!("0=http://{},1=http://{}", s0_srv.addr, s1_srv.addr)).unwrap();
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

    // Part A: Relocated table with source columns `is_deleted` AND `_peerdb_is_deleted` plus
    // non-key `trace_id` and internal `ReplacingMergeTree(__trajectdb_cdc_version, __trajectdb_cdc_is_deleted)`.
    sink.execute_ddl(
        "CREATE TABLE IF NOT EXISTS `relocated_events` (\
            `id` Int64, \
            `trace_id` Nullable(String), \
            `is_deleted` Nullable(Int64), \
            `_peerdb_is_deleted` Nullable(Int64), \
            `payload` Nullable(String), \
            `__trajectdb_cdc_version` Int64 DEFAULT 0, \
            `__trajectdb_cdc_is_deleted` Int64 DEFAULT 0, \
            `__trajectdb_cdc_synced_at` String DEFAULT ''\
         ) ENGINE = ReplacingMergeTree(`__trajectdb_cdc_version`, `__trajectdb_cdc_is_deleted`) ORDER BY (`id`)",
    )
    .unwrap();

    // 1. Insert 20 keyed live rows whose source `is_deleted = 1` and `_peerdb_is_deleted = 1`,
    //    distributed across BOTH shard 0 and shard 1 by `trace_id`.
    let mut keyed_rows = Vec::new();
    for i in 1..=20i64 {
        let mut r: CustomRow = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("trace_id".into(), JsonValue::String(format!("trace-reloc-{i:04}")));
        r.insert("is_deleted".into(), JsonValue::Int(1));
        r.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
        r.insert("payload".into(), JsonValue::String(format!("live-{i}")));
        r.insert("__trajectdb_cdc_version".into(), JsonValue::Int(100));
        r.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(0));
        r.insert(
            "__trajectdb_cdc_synced_at".into(),
            JsonValue::String("2026-01-01 00:00:00.000".into()),
        );
        keyed_rows.push(r);
    }
    sink.insert_rows("relocated_events", keyed_rows, "reloc-keyed-1")
        .unwrap();

    let s0_after_keyed = s0_db
        .query("SELECT COUNT(*) FROM `relocated_events` FINAL WHERE `__trajectdb_cdc_is_deleted` = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let s1_after_keyed = s1_db
        .query("SELECT COUNT(*) FROM `relocated_events` FINAL WHERE `__trajectdb_cdc_is_deleted` = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert!(s0_after_keyed > 0, "expected rows on shard 0, got {s0_after_keyed}");
    assert!(s1_after_keyed > 0, "expected rows on shard 1, got {s1_after_keyed}");
    assert_eq!(s0_after_keyed + s1_after_keyed, 20);

    // 2. Insert 2 live rows with `trace_id = NULL` (and one with absent `trace_id`), BOTH carrying
    //    source `is_deleted = 1` and `_peerdb_is_deleted = 1` while `__trajectdb_cdc_is_deleted = 0`.
    //    The coordinator must NOT mistake these live rows for tombstones and must route them ONLY
    //    to shard 0 (shard 1 count must stay unchanged!).
    let mut null_trace_live = Vec::new();
    for (id, include_null_trace) in [(101i64, true), (102i64, false)] {
        let mut r: CustomRow = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        if include_null_trace {
            r.insert("trace_id".into(), JsonValue::Null);
        }
        r.insert("is_deleted".into(), JsonValue::Int(1));
        r.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
        r.insert("payload".into(), JsonValue::String(format!("live-null-{id}")));
        r.insert("__trajectdb_cdc_version".into(), JsonValue::Int(100));
        r.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(0));
        r.insert(
            "__trajectdb_cdc_synced_at".into(),
            JsonValue::String("2026-01-01 00:00:00.000".into()),
        );
        null_trace_live.push(r);
    }
    sink.insert_rows("relocated_events", null_trace_live, "reloc-null-live")
        .unwrap();

    let s0_after_null_live = s0_db
        .query("SELECT COUNT(*) FROM `relocated_events` FINAL WHERE `__trajectdb_cdc_is_deleted` = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let s1_after_null_live = s1_db
        .query("SELECT COUNT(*) FROM `relocated_events` FINAL WHERE `__trajectdb_cdc_is_deleted` = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        s0_after_null_live,
        s0_after_keyed + 2,
        "live rows without trace_id must land on shard 0 only"
    );
    assert_eq!(
        s1_after_null_live, s1_after_keyed,
        "live rows with source is_deleted=1 must NOT be broadcast to shard 1"
    );
    assert_eq!(
        sink.count_live_rows("relocated_events", "__trajectdb_cdc_is_deleted")
            .unwrap(),
        22
    );

    // 3. Delete all 20 keyed rows using REPLICA IDENTITY DEFAULT tombstones (`trace_id = NULL`,
    //    `__trajectdb_cdc_is_deleted = 1`). Every shard (including shard 1!) must receive the
    //    tombstones so zero zombie rows remain on shard 1!
    let mut tombstones = Vec::new();
    for i in 1..=20i64 {
        let mut t: CustomRow = BTreeMap::new();
        t.insert("id".into(), JsonValue::Int(i));
        t.insert("trace_id".into(), JsonValue::Null);
        t.insert("__trajectdb_cdc_version".into(), JsonValue::Int(200));
        t.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(1));
        t.insert(
            "__trajectdb_cdc_synced_at".into(),
            JsonValue::String("2026-01-01 00:01:00.000".into()),
        );
        tombstones.push(t);
    }
    sink.insert_rows("relocated_events", tombstones, "reloc-tombstones")
        .unwrap();

    let s1_after_del = s1_db
        .query("SELECT COUNT(*) FROM `relocated_events` FINAL WHERE `__trajectdb_cdc_is_deleted` = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        s1_after_del, 0,
        "relocated CDC delete tombstones must broadcast to shard 1 and leave zero zombie rows"
    );
    assert_eq!(
        sink.count_live_rows("relocated_events", "__trajectdb_cdc_is_deleted")
            .unwrap(),
        2,
        "only the 2 un-deleted live rows (101, 102) must remain visible across the cluster"
    );

    // Part B: Online mid-stream metadata relocation (`ALTER TABLE ... RENAME COLUMN`) on a 2-shard
    // coordinator: deletes immediately after renaming `_peerdb_is_deleted` -> `__trajectdb_cdc_is_deleted`
    // must broadcast to shard 1 with zero stale schema cache.
    sink.execute_ddl(
        "CREATE TABLE IF NOT EXISTS `reloc_midstream` (\
            `id` Int64, \
            `trace_id` Nullable(String), \
            `payload` Nullable(String), \
            `_peerdb_version` Int64 DEFAULT 0, \
            `_peerdb_is_deleted` Int64 DEFAULT 0, \
            `_peerdb_synced_at` String DEFAULT ''\
         ) ENGINE = ReplacingMergeTree(`_peerdb_version`, `_peerdb_is_deleted`) ORDER BY (`id`)",
    )
    .unwrap();
    let mut mid_rows = Vec::new();
    for i in 1..=12i64 {
        let mut r: CustomRow = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("trace_id".into(), JsonValue::String(format!("mid-trace-{i:04}")));
        r.insert("payload".into(), JsonValue::String(format!("m-{i}")));
        r.insert("_peerdb_version".into(), JsonValue::Int(10));
        r.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
        r.insert("_peerdb_synced_at".into(), JsonValue::String(String::new()));
        mid_rows.push(r);
    }
    sink.insert_rows("reloc_midstream", mid_rows, "mid-seed")
        .unwrap();
    assert!(
        s1_db
            .query("SELECT COUNT(*) FROM `reloc_midstream` FINAL WHERE `_peerdb_is_deleted` = 0")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap()
            > 0
    );

    // Relocate metadata columns online and add colliding source column `_peerdb_is_deleted`.
    sink.execute_ddl(
        "ALTER TABLE `reloc_midstream` RENAME COLUMN IF EXISTS `_peerdb_version` TO `__trajectdb_cdc_version`",
    )
    .unwrap();
    sink.execute_ddl(
        "ALTER TABLE `reloc_midstream` RENAME COLUMN IF EXISTS `_peerdb_is_deleted` TO `__trajectdb_cdc_is_deleted`",
    )
    .unwrap();
    sink.execute_ddl(
        "ALTER TABLE `reloc_midstream` RENAME COLUMN IF EXISTS `_peerdb_synced_at` TO `__trajectdb_cdc_synced_at`",
    )
    .unwrap();
    sink.execute_ddl(
        "ALTER TABLE `reloc_midstream` ADD COLUMN IF NOT EXISTS `_peerdb_is_deleted` Nullable(Int64)",
    )
    .unwrap();

    // Immediately delete all 12 rows using the relocated delete column (`trace_id = NULL`).
    let mut mid_del = Vec::new();
    for i in 1..=12i64 {
        let mut t: CustomRow = BTreeMap::new();
        t.insert("id".into(), JsonValue::Int(i));
        t.insert("trace_id".into(), JsonValue::Null);
        t.insert("__trajectdb_cdc_version".into(), JsonValue::Int(20));
        t.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(1));
        t.insert("__trajectdb_cdc_synced_at".into(), JsonValue::String(String::new()));
        mid_del.push(t);
    }
    sink.insert_rows("reloc_midstream", mid_del, "mid-del")
        .unwrap();
    let s1_mid_after = s1_db
        .query("SELECT COUNT(*) FROM `reloc_midstream` FINAL WHERE `__trajectdb_cdc_is_deleted` = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(s1_mid_after, 0, "post-rename deletes must broadcast to shard 1");
    assert_eq!(
        sink.count_live_rows("reloc_midstream", "__trajectdb_cdc_is_deleted")
            .unwrap(),
        0
    );

    drop(coord);
    drop(s0_srv);
    drop(s1_srv);
    drop(s0_db);
    drop(s1_db);
    let _ = fs::remove_dir_all(&dir);
}

/// Verifies that multi-shard `JSONEachRow` custom-table inserts succeed when the table's
/// `SHOW CREATE TABLE` response exceeds 64 KiB (wide table with 1,400 columns and no `trace_id`),
/// and that `custom_table_replacing_delete_col` fails closed on HTTP 429 rate-limit or unparsable
/// `SHOW CREATE TABLE` responses instead of silently falling back to the legacy tombstone heuristic.
#[test]
fn test_multishard_coordinator_wide_table_show_create_and_fail_closed_schema_errors() {
    // Part A: Wide table (> 64 KiB SHOW CREATE TABLE DDL, 1,400 columns, keyless / no trace_id)
    // on a real 2-shard coordinator must succeed without 502 PayloadTooLarge.
    {
        let dir = temp_dir("coord_wide_table");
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

        let mut col_defs = vec!["`id` Int64".to_string()];
        for i in 0..1400usize {
            col_defs.push(format!("`wide_metric_payload_column_{i:04}` Nullable(String)"));
        }
        col_defs.push("`__trajectdb_cdc_version` Int64 DEFAULT 0".to_string());
        col_defs.push("`__trajectdb_cdc_is_deleted` Int64 DEFAULT 0".to_string());
        col_defs.push("`__trajectdb_cdc_synced_at` String DEFAULT ''".to_string());
        let create_sql = format!(
            "CREATE TABLE IF NOT EXISTS `wide_relocated` ({}) ENGINE = ReplacingMergeTree(`__trajectdb_cdc_version`, `__trajectdb_cdc_is_deleted`) ORDER BY (`id`)",
            col_defs.join(", ")
        );
        sink.execute_ddl(&create_sql).unwrap();

        // Confirm SHOW CREATE TABLE actually exceeds the old 64 KiB limit.
        let show_ddl = s0_db
            .query("SHOW CREATE TABLE `wide_relocated`")
            .unwrap()
            .rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            show_ddl.len() > 64 * 1024,
            "expected SHOW CREATE TABLE > 64 KiB, got {} bytes",
            show_ddl.len()
        );

        let mut row: CustomRow = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(42));
        row.insert(
            "wide_metric_payload_column_0000".into(),
            JsonValue::String("ok".into()),
        );
        row.insert("__trajectdb_cdc_version".into(), JsonValue::Int(10));
        row.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(0));
        row.insert(
            "__trajectdb_cdc_synced_at".into(),
            JsonValue::String("2026-01-01 00:00:00.000".into()),
        );
        sink.insert_rows("wide_relocated", vec![row], "wide-ins-1")
            .unwrap();
        assert_eq!(
            sink.count_live_rows("wide_relocated", "__trajectdb_cdc_is_deleted")
                .unwrap(),
            1
        );

        drop(coord);
        drop(s0_srv);
        drop(s1_srv);
        drop(s0_db);
        drop(s1_db);
        let _ = fs::remove_dir_all(&dir);
    }

    // Part B: Stub shard 0 returning HTTP 429 (rate-limit) or unparsable 200 JSON on
    // `POST /api/v1/query` (`SHOW CREATE TABLE`): the 2-shard coordinator must fail closed
    // (returning an error, NEVER forwarding the delete row to shards under the legacy heuristic!).
    for (case_label, status_line, resp_body) in [
        (
            "429_rate_limit",
            "HTTP/1.1 429 Too Many Requests",
            r#"{"error":"rate limit exceeded"}"#,
        ),
        (
            "200_corrupt_json",
            "HTTP/1.1 200 OK",
            "not-valid-json{{{",
        ),
        (
            "200_unparsable_ddl",
            "HTTP/1.1 200 OK",
            r#"{"columns":["statement"],"rows":[["NOT VALID SQL AT ALL"]]}"#,
        ),
    ] {
        let s0_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s0_addr = s0_listener.local_addr().unwrap();
        s0_listener.set_nonblocking(true).unwrap();

        let s1_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s1_addr = s1_listener.local_addr().unwrap();
        s1_listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let s0_insert_hits = Arc::new(AtomicU64::new(0));
        let s1_insert_hits = Arc::new(AtomicU64::new(0));

        let stop0 = Arc::clone(&stop);
        let hits0 = Arc::clone(&s0_insert_hits);
        let status_owned = status_line.to_string();
        let body_owned = resp_body.to_string();
        let h0 = thread::spawn(move || {
            while !stop0.load(Ordering::Acquire) {
                if let Ok((mut stream, _)) = s0_listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/api/v1/query") {
                        let resp = format!(
                            "{status_owned}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_owned}",
                            body_owned.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if req.starts_with("POST ") {
                        hits0.fetch_add(1, Ordering::Relaxed);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nOK 1";
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    let _ = stream.flush();
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let stop1 = Arc::clone(&stop);
        let hits1 = Arc::clone(&s1_insert_hits);
        let h1 = thread::spawn(move || {
            while !stop1.load(Ordering::Acquire) {
                if let Ok((mut stream, _)) = s1_listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("POST ") {
                        hits1.fetch_add(1, Ordering::Relaxed);
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nOK 1";
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let ring = parse_shard_spec(&format!("0=http://{s0_addr},1=http://{s1_addr}")).unwrap();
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

        let mut tomb: CustomRow = BTreeMap::new();
        tomb.insert("id".into(), JsonValue::Int(1));
        tomb.insert("trace_id".into(), JsonValue::Null);
        tomb.insert("__trajectdb_cdc_version".into(), JsonValue::Int(99));
        tomb.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(1));
        let err = sink
            .insert_rows("relocated_events", vec![tomb], &format!("fail-closed-{case_label}"))
            .expect_err("schema read error must fail closed instead of falling back");
        assert!(
            err.to_string().contains("tombstone routing")
                || err.to_string().contains("429")
                || err.to_string().contains("502"),
            "{case_label}: unexpected error: {err}"
        );
        assert_eq!(
            s0_insert_hits.load(Ordering::Relaxed),
            0,
            "{case_label}: coordinator must not forward insert to shard 0 after failed schema read"
        );
        assert_eq!(
            s1_insert_hits.load(Ordering::Relaxed),
            0,
            "{case_label}: coordinator must not forward insert to shard 1 after failed schema read"
        );

        stop.store(true, Ordering::Release);
        drop(coord);
        h0.join().unwrap();
        h1.join().unwrap();
    }
}

fn ch_http_post_raw(addr: &str, api_key: Option<&str>, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect coordinator");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let auth_hdr = api_key
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write HTTP req");
    stream.flush().expect("flush HTTP req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP resp");
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

/// Verifies that keyless multi-shard `JSONEachRow` inserts (and relocated `ReplacingMergeTree`
/// deletes) succeed on custom tables whose names contain `-`, `--`, or start with a digit,
/// including tables with hyphenated `ReplacingMergeTree` / `ORDER BY` column names.
#[test]
fn test_multishard_coordinator_hyphenated_and_digit_table_names() {
    let dir = temp_dir("coord_hyphenated_tables");
    let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();
    let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
    let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
    let spec = format!("0=http://{},1=http://{}", s0_srv.addr, s1_srv.addr);
    let ring = parse_shard_spec(&spec).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();
    let coord_url = format!("http://{coord_addr}");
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

    // 1. Plain MergeTree table with `-` in its name (`events-2024`), keyless insert via ClickHouse HTTP.
    sink.execute_ddl(
        "CREATE TABLE IF NOT EXISTS `events-2024` (`id` Int64, `payload` String) \
         ENGINE = MergeTree() ORDER BY (`id`)",
    )
    .unwrap();
    let (st, resp) = ch_http_post_raw(
        &coord_addr,
        None,
        "INSERT INTO `events-2024` FORMAT JSONEachRow\n{\"id\":1,\"payload\":\"hyphen-ok\"}\n",
    );
    assert_eq!(st, 200, "events-2024 keyless insert must succeed: {resp}");
    let mt_res = s0_db
        .query("SELECT id, payload FROM `events-2024` ORDER BY id")
        .unwrap();
    assert_eq!(mt_res.rows.len(), 1);
    assert_eq!(mt_res.rows[0][0].as_i64(), Some(1));
    assert_eq!(mt_res.rows[0][1].as_str(), Some("hyphen-ok"));

    // 2. Relocated ReplacingMergeTree table with `--` in its name (`orders--archive`):
    //    live row with source `is_deleted = 1` routes only to its trace_id shard (not broadcast),
    //    and relocated tombstone with `trace_id = null` broadcasts to all shards.
    sink.execute_ddl(
        "CREATE TABLE IF NOT EXISTS `orders--archive` (\
         `id` Int64, \
         `trace_id` Nullable(String), \
         `is_deleted` Int64, \
         `__trajectdb_cdc_version` Int64 DEFAULT 0, \
         `__trajectdb_cdc_is_deleted` Int64 DEFAULT 0\
         ) ENGINE = ReplacingMergeTree(`__trajectdb_cdc_version`, `__trajectdb_cdc_is_deleted`) \
         ORDER BY (`id`)",
    )
    .unwrap();

    // Find a valid 32-hex trace_id that routes to shard 1 so we prove tombstone broadcast reaches shard 1!
    let ring_check = parse_shard_spec(&spec).unwrap();
    let shard1_tid = (1..=10_000u64)
        .map(|i| format!("{i:032x}"))
        .find(|t| ring_check.route(t).is_some_and(|sg| sg.shard_id == 1))
        .expect("find shard 1 trace_id");

    let live_body = format!(
        "INSERT INTO `orders--archive` FORMAT JSONEachRow\n\
         {{\"id\":10,\"trace_id\":\"{shard1_tid}\",\"is_deleted\":1,\"__trajectdb_cdc_version\":1,\"__trajectdb_cdc_is_deleted\":0}}\n"
    );
    let (st, resp) = ch_http_post_raw(&coord_addr, None, &live_body);
    assert_eq!(st, 200, "orders--archive live insert must succeed: {resp}");
    assert_eq!(
        s0_db
            .query("SELECT id FROM `orders--archive` FINAL")
            .unwrap()
            .rows
            .len(),
        0,
        "live row with source is_deleted=1 must not be broadcast to shard 0"
    );
    assert_eq!(
        s1_db
            .query("SELECT id FROM `orders--archive` FINAL")
            .unwrap()
            .rows
            .len(),
        1,
        "live row must land on shard 1"
    );

    let del_body = "INSERT INTO `orders--archive` FORMAT JSONEachRow\n\
        {\"id\":10,\"trace_id\":null,\"is_deleted\":0,\"__trajectdb_cdc_version\":2,\"__trajectdb_cdc_is_deleted\":1}\n";
    let (st, resp) = ch_http_post_raw(&coord_addr, None, del_body);
    assert_eq!(st, 200, "orders--archive delete insert must succeed: {resp}");
    assert_eq!(
        s1_db
            .query("SELECT id FROM `orders--archive` FINAL")
            .unwrap()
            .rows
            .len(),
        0,
        "relocated delete tombstone with NULL trace_id must broadcast to shard 1 and remove row 10"
    );

    // 3. Digit-leading table name (`2024_events`) with hyphenated engine & ORDER BY column names.
    sink.execute_ddl(
        "CREATE TABLE IF NOT EXISTS `2024_events` (\
         `row-id` Int64, \
         `ver-col` Int64 DEFAULT 0, \
         `del-col` Int64 DEFAULT 0\
         ) ENGINE = ReplacingMergeTree(`ver-col`, `del-col`) ORDER BY (`row-id`)",
    )
    .unwrap();
    let (st, resp) = ch_http_post_raw(
        &coord_addr,
        None,
        "INSERT INTO `2024_events` FORMAT JSONEachRow\n{\"row-id\":7,\"ver-col\":1,\"del-col\":0}\n",
    );
    assert_eq!(st, 200, "2024_events keyless insert must succeed: {resp}");
    assert_eq!(
        s0_db
            .query("SELECT `row-id` FROM `2024_events` FINAL")
            .unwrap()
            .rows
            .len(),
        1
    );

    drop(coord);
    drop(s0_srv);
    drop(s1_srv);
    drop(s0_db);
    drop(s1_db);
    let _ = fs::remove_dir_all(&dir);
}

/// Verifies that a non-admin writer role inserting keyless rows (and relocated CDC tombstones)
/// into an unowned admin-created custom table on a 2-shard coordinator succeeds under both
/// `with_api_key_policies` (no coordinator admin key) and `with_api_keys_file` (coordinator admin
/// key present), while unauthorized roles still receive HTTP 403 with zero rows written.
#[test]
fn test_multishard_coordinator_non_admin_writer_on_unowned_table() {
    for use_keys_file in [false, true] {
        let label = if use_keys_file {
            "keys_file"
        } else {
            "key_policies"
        };
        let dir = temp_dir(&format!("coord_non_admin_writer_{label}"));
        let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
        let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();

        let admin_key = "sk-adm-unowned-9001";
        let writer_key = "sk-wri-unowned-9002";
        let restricted_key = "sk-res-unowned-9003";
        let ro_key = "sk-ro-unowned-9004";

        for db in [&s0_db, &s1_db] {
            db.query(&format!(
                "CREATE ROLE admin SUPERUSER WRITE API_KEY '{admin_key}'"
            ))
            .unwrap();
            db.query(&format!("CREATE ROLE writer WRITE API_KEY '{writer_key}'"))
                .unwrap();
            db.query("GRANT SELECT ON shared_mt TO writer").unwrap();
            db.query("GRANT SELECT ON shared_rmt TO writer").unwrap();
            db.query(&format!(
                "CREATE ROLE restricted_writer WRITE API_KEY '{restricted_key}'"
            ))
            .unwrap();
            db.query("GRANT SELECT ON unrelated_table TO restricted_writer")
                .unwrap();
            db.query(&format!("CREATE ROLE reader_only API_KEY '{ro_key}'"))
                .unwrap();
            db.query("GRANT SELECT ON shared_mt TO reader_only")
                .unwrap();
        }

        let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
        let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
        let spec = format!("0=http://{},1=http://{}", s0_srv.addr, s1_srv.addr);
        let ring = parse_shard_spec(&spec).unwrap();

        let coord_cfg = if use_keys_file {
            let keys_file = dir.join("api_keys.txt");
            fs::write(
                &keys_file,
                format!(
                    "admin:{admin_key}\n\
                     writer:{writer_key}\n\
                     restricted_writer:{restricted_key}\n\
                     reader_only:{ro_key}:readonly=true\n"
                ),
            )
            .unwrap();
            CoordinatorConfig::new("127.0.0.1:0")
                .with_api_keys_file(&keys_file)
                .unwrap()
        } else {
            CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(vec![
                CoordinatorApiKeyPolicy::new("admin", admin_key, true, true, BTreeMap::new()),
                CoordinatorApiKeyPolicy::new("writer", writer_key, false, true, BTreeMap::new()),
                CoordinatorApiKeyPolicy::new(
                    "restricted_writer",
                    restricted_key,
                    false,
                    true,
                    BTreeMap::new(),
                ),
                CoordinatorApiKeyPolicy::new("reader_only", ro_key, false, false, BTreeMap::new()),
            ])
        };

        let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();
        let coord_url = format!("http://{}", coord.addr);
        let policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        let admin_sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            Some(admin_key.to_string()),
            None,
            None,
            policy,
        )
        .unwrap();
        let writer_sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            Some(writer_key.to_string()),
            None,
            None,
            policy,
        )
        .unwrap();
        let restricted_sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            Some(restricted_key.to_string()),
            None,
            None,
            policy,
        )
        .unwrap();
        let ro_sink = RemoteHttpTrajectDbSink::from_url(
            &coord_url,
            Some(ro_key.to_string()),
            None,
            None,
            policy,
        )
        .unwrap();

        // Admin creates two UNOWNED custom tables (plain MergeTree + relocated ReplacingMergeTree).
        admin_sink
            .execute_ddl(
                "CREATE TABLE IF NOT EXISTS `shared_mt` (`id` Int64, `val` String) \
                 ENGINE = MergeTree() ORDER BY (`id`)",
            )
            .unwrap();
        admin_sink
            .execute_ddl(
                "CREATE TABLE IF NOT EXISTS `shared_rmt` (\
                 `id` Int64, \
                 `trace_id` Nullable(String), \
                 `is_deleted` Int64, \
                 `__trajectdb_cdc_version` Int64 DEFAULT 0, \
                 `__trajectdb_cdc_is_deleted` Int64 DEFAULT 0\
                 ) ENGINE = ReplacingMergeTree(`__trajectdb_cdc_version`, `__trajectdb_cdc_is_deleted`) \
                 ORDER BY (`id`)",
            )
            .unwrap();

        // 1. Non-admin writer inserts a keyless row into unowned MergeTree -> MUST succeed (200 OK).
        let mut mt_row: CustomRow = BTreeMap::new();
        mt_row.insert("id".into(), JsonValue::Int(1));
        mt_row.insert("val".into(), JsonValue::String("writer-ok".into()));
        writer_sink
            .insert_rows("shared_mt", vec![mt_row], &format!("wri-mt-{label}"))
            .unwrap();
        let mt_rows = s0_db.query("SELECT id, val FROM `shared_mt`").unwrap().rows;
        assert_eq!(mt_rows.len(), 1, "{label}: expected 1 row in shared_mt");
        assert_eq!(mt_rows[0][1].as_str(), Some("writer-ok"));

        // 2. Non-admin writer inserts a live row routed to shard 1 + a keyless relocated tombstone
        //    into unowned ReplacingMergeTree -> MUST succeed and remove the row from shard 1!
        let ring_check = parse_shard_spec(&spec).unwrap();
        let shard1_tid = (1..=10_000u64)
            .map(|i| format!("{i:032x}"))
            .find(|t| ring_check.route(t).is_some_and(|sg| sg.shard_id == 1))
            .expect("find shard 1 trace_id");

        let mut live: CustomRow = BTreeMap::new();
        live.insert("id".into(), JsonValue::Int(100));
        live.insert("trace_id".into(), JsonValue::String(shard1_tid));
        live.insert("is_deleted".into(), JsonValue::Int(1));
        live.insert("__trajectdb_cdc_version".into(), JsonValue::Int(1));
        live.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(0));
        writer_sink
            .insert_rows("shared_rmt", vec![live], &format!("wri-rmt-live-{label}"))
            .unwrap();
        assert_eq!(
            s1_db
                .query("SELECT id FROM `shared_rmt` FINAL")
                .unwrap()
                .rows
                .len(),
            1,
            "{label}: live row must land on shard 1"
        );

        let mut tomb: CustomRow = BTreeMap::new();
        tomb.insert("id".into(), JsonValue::Int(100));
        tomb.insert("trace_id".into(), JsonValue::Null);
        tomb.insert("is_deleted".into(), JsonValue::Int(0));
        tomb.insert("__trajectdb_cdc_version".into(), JsonValue::Int(2));
        tomb.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(1));
        writer_sink
            .insert_rows("shared_rmt", vec![tomb], &format!("wri-rmt-del-{label}"))
            .unwrap();
        assert_eq!(
            s1_db
                .query("SELECT id FROM `shared_rmt` FINAL")
                .unwrap()
                .rows
                .len(),
            0,
            "{label}: relocated delete tombstone by non-admin writer must remove row on shard 1"
        );

        // 3. Restricted non-admin role (without table grant) and read-only role MUST still be
        //    refused with 403 and write zero rows.
        let mut bad_row: CustomRow = BTreeMap::new();
        bad_row.insert("id".into(), JsonValue::Int(999));
        bad_row.insert("val".into(), JsonValue::String("denied".into()));
        let err_res = restricted_sink
            .insert_rows(
                "shared_mt",
                vec![bad_row.clone()],
                &format!("res-denied-{label}"),
            )
            .expect_err("restricted role without grant must be denied");
        assert!(
            err_res.to_string().contains("403")
                || err_res
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("permission denied"),
            "{label}: unexpected restricted error: {err_res}"
        );
        let err_ro = ro_sink
            .insert_rows("shared_mt", vec![bad_row], &format!("ro-denied-{label}"))
            .expect_err("read-only role must be denied");
        assert!(
            err_ro.to_string().contains("403")
                || err_ro
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("write"),
            "{label}: unexpected read-only error: {err_ro}"
        );
        assert_eq!(
            s0_db.query("SELECT id FROM `shared_mt`").unwrap().rows.len(),
            1,
            "{label}: denied inserts must leave row count unchanged"
        );

        drop(coord);
        drop(s0_srv);
        drop(s1_srv);
        drop(s0_db);
        drop(s1_db);
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Verifies that the coordinator's internal `SHOW CREATE TABLE` tombstone-routing probe always
/// authenticates with the inserting caller's own credentials and ignores stale/expired cached
/// `roll_forward_hdrs` (such as an expired OIDC admin JWT or rotated admin key from a prior
/// rebalance), so keyless inserts by a valid writer continue returning HTTP 200.
#[test]
fn test_multishard_coordinator_keyless_insert_ignores_stale_roll_forward_hdrs() {
    let dir = temp_dir("coord_stale_roll_forward");
    let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();

    let admin_key = "sk-adm-stale-rf-9101";
    let writer_key = "sk-wri-stale-rf-9102";

    for db in [&s0_db, &s1_db] {
        db.query(&format!(
            "CREATE ROLE admin SUPERUSER WRITE API_KEY '{admin_key}'"
        ))
        .unwrap();
        db.query(&format!("CREATE ROLE writer WRITE API_KEY '{writer_key}'"))
            .unwrap();
        db.query("GRANT SELECT ON stale_rf_events TO writer")
            .unwrap();
    }

    let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
    let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
    let spec = format!("0=http://{},1=http://{}", s0_srv.addr, s1_srv.addr);
    let ring = parse_shard_spec(&spec).unwrap();

    // Seed `roll_forward_hdrs` with an invalid/expired credential (simulating an expired OIDC
    // admin JWT or rotated key cached from an earlier rebalance trigger).
    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(vec![
        CoordinatorApiKeyPolicy::new("admin", admin_key, true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("writer", writer_key, false, true, BTreeMap::new()),
    ]);
    coord_cfg.default_admin_api_key = Some("sk-expired-rebalance-token-invalid".to_string());

    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();
    let coord_url = format!("http://{}", coord.addr);
    let policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    let admin_sink = RemoteHttpTrajectDbSink::from_url(
        &coord_url,
        Some(admin_key.to_string()),
        None,
        None,
        policy,
    )
    .unwrap();
    let writer_sink = RemoteHttpTrajectDbSink::from_url(
        &coord_url,
        Some(writer_key.to_string()),
        None,
        None,
        policy,
    )
    .unwrap();

    admin_sink
        .execute_ddl(
            "CREATE TABLE IF NOT EXISTS `stale_rf_events` (\
             `id` Int64, \
             `trace_id` Nullable(String), \
             `is_deleted` Int64, \
             `__trajectdb_cdc_version` Int64 DEFAULT 0, \
             `__trajectdb_cdc_is_deleted` Int64 DEFAULT 0\
             ) ENGINE = ReplacingMergeTree(`__trajectdb_cdc_version`, `__trajectdb_cdc_is_deleted`) \
             ORDER BY (`id`)",
        )
        .unwrap();

    let ring_check = parse_shard_spec(&spec).unwrap();
    let shard1_tid = (1..=10_000u64)
        .map(|i| format!("{i:032x}"))
        .find(|t| ring_check.route(t).is_some_and(|sg| sg.shard_id == 1))
        .expect("find shard 1 trace_id");

    // Insert live row onto shard 1, then keyless relocated delete tombstone (NULL trace_id):
    // must succeed with HTTP 200 using writer's own valid credentials (NOT 401 from stale cache).
    let mut live: CustomRow = BTreeMap::new();
    live.insert("id".into(), JsonValue::Int(55));
    live.insert("trace_id".into(), JsonValue::String(shard1_tid));
    live.insert("is_deleted".into(), JsonValue::Int(1));
    live.insert("__trajectdb_cdc_version".into(), JsonValue::Int(1));
    live.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(0));
    writer_sink
        .insert_rows("stale_rf_events", vec![live], "stale-rf-live")
        .unwrap();
    assert_eq!(
        s1_db
            .query("SELECT id FROM `stale_rf_events` FINAL")
            .unwrap()
            .rows
            .len(),
        1
    );

    let mut tomb: CustomRow = BTreeMap::new();
    tomb.insert("id".into(), JsonValue::Int(55));
    tomb.insert("trace_id".into(), JsonValue::Null);
    tomb.insert("is_deleted".into(), JsonValue::Int(0));
    tomb.insert("__trajectdb_cdc_version".into(), JsonValue::Int(2));
    tomb.insert("__trajectdb_cdc_is_deleted".into(), JsonValue::Int(1));
    writer_sink
        .insert_rows("stale_rf_events", vec![tomb], "stale-rf-del")
        .unwrap();
    assert_eq!(
        s1_db
            .query("SELECT id FROM `stale_rf_events` FINAL")
            .unwrap()
            .rows
            .len(),
        0,
        "relocated delete tombstone must succeed and clear shard 1 despite stale roll_forward_hdrs"
    );

    drop(coord);
    drop(s0_srv);
    drop(s1_srv);
    drop(s0_db);
    drop(s1_db);
    let _ = fs::remove_dir_all(&dir);
}

/// Verifies that non-admin writes to an unowned (admin-created) dictionary — as well as admin
/// writes and non-admin owner writes — succeed with HTTP 200 through a 2-shard coordinator while
/// preserving the shard's uniform `NotFound` guard on `SHOW CREATE TABLE <dict>` for non-admins
/// (no dictionary DDL disclosure or existence oracle) and still rejecting unauthorized writers
/// with HTTP 403.
#[test]
fn test_multishard_coordinator_non_admin_writer_on_unowned_dictionary() {
    let dir = temp_dir("coord_non_admin_unowned_dict");
    let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();

    let admin_key = "sk-adm-dict-9201";
    let writer_key = "sk-wri-dict-9202";
    let restricted_key = "sk-res-dict-9203";
    let ro_key = "sk-ro-dict-9204";

    for db in [&s0_db, &s1_db] {
        db.query(&format!(
            "CREATE ROLE admin SUPERUSER WRITE API_KEY '{admin_key}'"
        ))
        .unwrap();
        db.query(&format!("CREATE ROLE writer WRITE API_KEY '{writer_key}'"))
            .unwrap();
        db.query("GRANT SELECT ON shared_dict TO writer").unwrap();
        db.query("GRANT SELECT ON writer_dict TO writer").unwrap();
        db.query(&format!(
            "CREATE ROLE restricted_writer WRITE API_KEY '{restricted_key}'"
        ))
        .unwrap();
        db.query("GRANT SELECT ON unrelated_table TO restricted_writer")
            .unwrap();
        db.query(&format!("CREATE ROLE reader_only API_KEY '{ro_key}'"))
            .unwrap();
        db.query("GRANT SELECT ON shared_dict TO reader_only")
            .unwrap();
    }

    let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
    let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
    let spec = format!("0=http://{},1=http://{}", s0_srv.addr, s1_srv.addr);
    let ring = parse_shard_spec(&spec).unwrap();

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(vec![
        CoordinatorApiKeyPolicy::new("admin", admin_key, true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("writer", writer_key, false, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new(
            "restricted_writer",
            restricted_key,
            false,
            true,
            BTreeMap::new(),
        ),
        CoordinatorApiKeyPolicy::new("reader_only", ro_key, false, false, BTreeMap::new()),
    ]);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();
    let coord_addr = coord.addr.to_string();
    let coord_url = format!("http://{coord_addr}");
    let policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    let admin_sink = RemoteHttpTrajectDbSink::from_url(
        &coord_url,
        Some(admin_key.to_string()),
        None,
        None,
        policy,
    )
    .unwrap();
    let writer_sink = RemoteHttpTrajectDbSink::from_url(
        &coord_url,
        Some(writer_key.to_string()),
        None,
        None,
        policy,
    )
    .unwrap();

    // Admin creates an UNOWNED inline dictionary across all shards.
    admin_sink
        .execute_ddl(
            "CREATE DICTIONARY shared_dict (id String, label String DEFAULT '') \
             PRIMARY KEY id SOURCE(INLINE()) LAYOUT(HASHED()) LIFETIME(0)",
        )
        .unwrap();

    // Verify `SHOW CREATE TABLE shared_dict` for non-admin `writer` still returns uniform NotFound
    // (preserving dictionary DDL non-disclosure), which the coordinator probe maps to Ok(None).
    assert!(
        matches!(
            s0_db.query_as_role("SHOW CREATE TABLE shared_dict", Some("writer")),
            Err(trajectdb::DbError::NotFound(_))
        ),
        "non-admin SHOW CREATE TABLE on unowned dictionary must still return uniform NotFound"
    );

    // 1. Non-admin writer inserts keyless JSONEachRow into the UNOWNED dictionary -> MUST succeed (200 OK).
    let (st, resp) = ch_http_post_raw(
        &coord_addr,
        Some(writer_key),
        "INSERT INTO `shared_dict` FORMAT JSONEachRow\n{\"id\":\"k1\",\"label\":\"writer-dict-ok\"}\n",
    );
    assert_eq!(
        st, 200,
        "non-admin writer insert into unowned dictionary must return 200: {resp}"
    );
    let lookup = s0_db
        .query("SELECT dictGet('shared_dict', 'label', 'k1')")
        .unwrap();
    assert_eq!(lookup.rows[0][0].as_str(), Some("writer-dict-ok"));

    // 2. Admin inserts keyless JSONEachRow into `shared_dict` (exercises `ShowCreateKind::Dictionary`
    //    -> `CreateDictionary` DDL round-trip through `parse_replacing_delete_col_from_show_create_ddl`).
    let (st_adm, resp_adm) = ch_http_post_raw(
        &coord_addr,
        Some(admin_key),
        "INSERT INTO `shared_dict` FORMAT JSONEachRow\n{\"id\":\"k2\",\"label\":\"admin-dict-ok\"}\n",
    );
    assert_eq!(
        st_adm, 200,
        "admin insert into unowned dictionary must return 200: {resp_adm}"
    );
    assert_eq!(
        s0_db
            .query("SELECT dictGet('shared_dict', 'label', 'k2')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("admin-dict-ok")
    );

    // 3. Non-admin owner creates its OWN dictionary and inserts keyless JSONEachRow -> MUST succeed.
    writer_sink
        .execute_ddl(
            "CREATE DICTIONARY writer_dict (id String, label String DEFAULT '') \
             PRIMARY KEY id SOURCE(INLINE()) LAYOUT(HASHED()) LIFETIME(0)",
        )
        .unwrap();
    let (st_own, resp_own) = ch_http_post_raw(
        &coord_addr,
        Some(writer_key),
        "INSERT INTO `writer_dict` FORMAT JSONEachRow\n{\"id\":\"w1\",\"label\":\"owner-dict-ok\"}\n",
    );
    assert_eq!(
        st_own, 200,
        "non-admin owner insert into owned dictionary must return 200: {resp_own}"
    );
    assert_eq!(
        s0_db
            .query("SELECT dictGet('writer_dict', 'label', 'w1')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("owner-dict-ok")
    );

    // 4. Unauthorized roles (restricted_writer without grant, reader_only) MUST still receive 403.
    let (st_res, resp_res) = ch_http_post_raw(
        &coord_addr,
        Some(restricted_key),
        "INSERT INTO `shared_dict` FORMAT JSONEachRow\n{\"id\":\"k3\",\"label\":\"denied\"}\n",
    );
    assert_eq!(
        st_res, 403,
        "restricted_writer without grant on shared_dict must receive 403: {resp_res}"
    );
    let (st_ro, resp_ro) = ch_http_post_raw(
        &coord_addr,
        Some(ro_key),
        "INSERT INTO `shared_dict` FORMAT JSONEachRow\n{\"id\":\"k3\",\"label\":\"denied\"}\n",
    );
    assert_eq!(
        st_ro, 403,
        "reader_only writing to shared_dict must receive 403: {resp_ro}"
    );
    assert_eq!(
        s0_db
            .query("SELECT dictGet('shared_dict', 'label', 'k3')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some(""),
        "denied inserts must not write k3 into shared_dict"
    );

    drop(coord);
    drop(s0_srv);
    drop(s1_srv);
    drop(s0_db);
    drop(s1_db);
    let _ = fs::remove_dir_all(&dir);
}
