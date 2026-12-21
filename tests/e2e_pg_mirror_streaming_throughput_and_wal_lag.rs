//! End-to-end regression tests for PostgreSQL CDC (`pg-mirror`) streaming throughput
//! (interleaved multi-table batching, HTTP/1.1 keep-alive connection reuse, and TOAST cache
//! resilience) and live streaming WAL lag metrics (`trajectdb_pg_mirror_wal_lag_bytes` and
//! `trajectdb_pg_mirror_lag_alert_active`).
//!
//! All tests use only public APIs so they compile cleanly against the pre-fix base commit,
//! fail before the fix, and pass after the fix.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    format_pg_lsn, spawn_pg_mirror_metrics_server, LocalTrajectDbSink, PgCdcCompatColumns,
    PgCdcSink, PgMirrorConfig, PgMirrorRunner, PgTlsMode, PgTupleCol, RemoteHttpTrajectDbSink,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
const MIB: u64 = 1024 * 1024;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "tdb_pgmirror_perf_lag_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// Minimal PostgreSQL v3 + pgoutput Mock Server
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

fn send_result_set(stream: &mut TcpStream, cols: &[&str], rows: &[Vec<Option<String>>]) {
    let _ = stream.write_all(&pg_row_desc(cols));
    for r in rows {
        let refs: Vec<Option<&str>> = r.iter().map(|o| o.as_deref()).collect();
        let _ = stream.write_all(&pg_data_row(&refs));
    }
    let _ = stream.write_all(&pg_command_complete(&format!("SELECT {}", rows.len())));
    let _ = stream.write_all(&pg_ready());
    let _ = stream.flush();
}

fn send_copy_out(stream: &mut TcpStream, ncols: u16, lines: &[String]) {
    let mut hdr = vec![0u8];
    hdr.extend_from_slice(&ncols.to_be_bytes());
    for _ in 0..ncols {
        hdr.extend_from_slice(&0u16.to_be_bytes());
    }
    let _ = stream.write_all(&pg_msg(b'H', &hdr));
    for l in lines {
        let mut raw = l.as_bytes().to_vec();
        if !raw.ends_with(b"\n") {
            raw.push(b'\n');
        }
        let _ = stream.write_all(&pg_msg(b'd', &raw));
    }
    let _ = stream.write_all(&pg_msg(b'c', &[]));
    let _ = stream.write_all(&pg_command_complete(&format!("COPY {}", lines.len())));
    let _ = stream.write_all(&pg_ready());
    let _ = stream.flush();
}

fn pg_copy_both_response() -> Vec<u8> {
    let mut b = vec![0u8];
    b.extend_from_slice(&0u16.to_be_bytes());
    pg_msg(b'W', &b)
}

fn pg_xlog_data(wal_start: u64, wal_end: u64, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(25 + payload.len());
    b.push(b'w');
    b.extend_from_slice(&wal_start.to_be_bytes());
    b.extend_from_slice(&wal_end.to_be_bytes());
    b.extend_from_slice(&0i64.to_be_bytes());
    b.extend_from_slice(payload);
    pg_msg(b'd', &b)
}

fn pg_keepalive(wal_end: u64, reply_req: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(18);
    b.push(b'k');
    b.extend_from_slice(&wal_end.to_be_bytes());
    b.extend_from_slice(&0i64.to_be_bytes());
    b.push(u8::from(reply_req));
    pg_msg(b'd', &b)
}

fn enc_tuple(cols: &[&PgTupleCol]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for c in cols {
        match c {
            PgTupleCol::Null => b.push(b'n'),
            PgTupleCol::UnchangedToast => b.push(b'u'),
            PgTupleCol::Text(s) => {
                b.push(b't');
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
        }
    }
    b
}

fn enc_begin(final_lsn: u64, ts_us: i64, xid: u32) -> Vec<u8> {
    let mut b = vec![b'B'];
    b.extend_from_slice(&final_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b
}

fn enc_commit(commit_lsn: u64, end_lsn: u64, ts_us: i64) -> Vec<u8> {
    let mut b = vec![b'C', 0u8];
    b.extend_from_slice(&commit_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b
}

fn enc_relation(rel_id: u32, ns: &str, name: &str, cols: &[(bool, &str, u32)]) -> Vec<u8> {
    let mut b = vec![b'R'];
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

fn enc_insert(rel_id: u32, cols: &[PgTupleCol]) -> Vec<u8> {
    let mut b = vec![b'I'];
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'N');
    let refs: Vec<&PgTupleCol> = cols.iter().collect();
    b.extend_from_slice(&enc_tuple(&refs));
    b
}

fn enc_update(rel_id: u32, new_cols: &[PgTupleCol]) -> Vec<u8> {
    let mut b = vec![b'U'];
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'N');
    let refs: Vec<&PgTupleCol> = new_cols.iter().collect();
    b.extend_from_slice(&enc_tuple(&refs));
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
    let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if code == 80_877_103 {
        if stream.write_all(b"N").is_err() {
            return false;
        }
        return read_startup(stream);
    }
    let _ = stream.write_all(&pg_auth_ok());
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
        if len < 4 {
            return None;
        }
        let mut payload = vec![0u8; len - 4];
        if len > 4 && stream.read_exact(&mut payload).is_err() {
            return None;
        }
        match tag {
            b'Q' => {
                if payload.last() == Some(&0) {
                    payload.pop();
                }
                return Some(String::from_utf8_lossy(&payload).into_owned());
            }
            b'X' => return None,
            b'd' => continue,
            _ => continue,
        }
    }
}

#[derive(Clone)]
struct MockTable {
    schema: String,
    table: String,
    cols: Vec<(String, u32, bool)>,
    pks: Vec<String>,
    snapshot_rows: Vec<String>,
}

enum StreamAction {
    Frame(Vec<u8>),
    WaitGate(Arc<AtomicBool>),
}

fn spawn_mock_pg(
    tables: Vec<MockTable>,
    actions: Vec<StreamAction>,
    current_wal_lsn: Option<Arc<AtomicU64>>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);

    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        let tables_shared = Arc::new(tables);
        let actions_shared = Arc::new(actions);
        let slot_created = Arc::new(AtomicBool::new(false));
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let tables_c = Arc::clone(&tables_shared);
                    let actions_c = Arc::clone(&actions_shared);
                    let slot_c = Arc::clone(&slot_created);
                    let wal_lsn_c = current_wal_lsn.clone();
                    let stop_c = Arc::clone(&stop);
                    workers.push(thread::spawn(move || {
                        if !read_startup(&mut stream) {
                            return;
                        }
                        while let Some(sql) = read_frontend_query(&mut stream) {
                            let up = sql.trim().to_ascii_uppercase();
                            if up == "SHOW WAL_LEVEL" {
                                send_result_set(
                                    &mut stream,
                                    &["wal_level"],
                                    &[vec![Some("logical".into())]],
                                );
                            } else if up.contains("PG_CURRENT_WAL_LSN") {
                                if let Some(ref cell) = wal_lsn_c {
                                    let lsn_str = format_pg_lsn(cell.load(Ordering::Acquire));
                                    send_result_set(
                                        &mut stream,
                                        &["pg_current_wal_lsn"],
                                        &[vec![Some(lsn_str)]],
                                    );
                                } else {
                                    let _ = stream.write_all(&pg_command_complete("SELECT 0"));
                                    let _ = stream.write_all(&pg_ready());
                                    let _ = stream.flush();
                                }
                            } else if up == "IDENTIFY_SYSTEM" {
                                send_result_set(
                                    &mut stream,
                                    &["systemid", "timeline", "xlogpos", "dbname"],
                                    &[vec![
                                        Some("7777777777777777777".into()),
                                        Some("1".into()),
                                        Some("0/1000".into()),
                                        Some("testdb".into()),
                                    ]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION WHERE") {
                                send_result_set(
                                    &mut stream,
                                    &["pubname"],
                                    &[vec![Some("tdb_pub".into())]],
                                );
                            } else if up.contains("FROM PG_PUBLICATION_TABLES") {
                                let rows: Vec<Vec<Option<String>>> = tables_c
                                    .iter()
                                    .map(|t| vec![Some(t.schema.clone()), Some(t.table.clone())])
                                    .collect();
                                send_result_set(&mut stream, &["schemaname", "tablename"], &rows);
                            } else if up.contains("FROM PG_REPLICATION_SLOTS") {
                                if slot_c.load(Ordering::Acquire) {
                                    send_result_set(
                                        &mut stream,
                                        &["slot_name", "wal_status"],
                                        &[vec![Some("slot_test".into()), Some("reserved".into())]],
                                    );
                                } else {
                                    send_result_set(&mut stream, &["slot_name"], &[]);
                                }
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                slot_c.store(true, Ordering::Release);
                                send_result_set(
                                    &mut stream,
                                    &[
                                        "slot_name",
                                        "consistent_point",
                                        "snapshot_name",
                                        "output_plugin",
                                    ],
                                    &[vec![
                                        Some("slot_test".into()),
                                        Some("0/1000".into()),
                                        Some("00000003-00000001-1".into()),
                                        Some("pgoutput".into()),
                                    ]],
                                );
                            } else if up.starts_with("BEGIN")
                                || up.starts_with("SET TRANSACTION SNAPSHOT")
                                || up.starts_with("COMMIT")
                                || up.starts_with("ROLLBACK")
                                || up.starts_with("SET ")
                            {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.contains("PG_RELATION_SIZE") {
                                send_result_set(
                                    &mut stream,
                                    &["relkind", "pg_relation_size", "block_size"],
                                    &[vec![
                                        Some("r".into()),
                                        Some("8192".into()),
                                        Some("8192".into()),
                                    ]],
                                );
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("'{}'", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                if up.contains("A.ATTTYPID") {
                                    let rows: Vec<Vec<Option<String>>> = matched
                                        .cols
                                        .iter()
                                        .enumerate()
                                        .map(|(i, (c, oid, nullable))| {
                                            vec![
                                                Some(c.clone()),
                                                Some(oid.to_string()),
                                                Some(if *nullable { "t" } else { "f" }.into()),
                                                Some("-1".into()),
                                                Some((i + 1).to_string()),
                                                Some(String::new()),
                                            ]
                                        })
                                        .collect();
                                    send_result_set(
                                        &mut stream,
                                        &[
                                            "attname",
                                            "atttypid",
                                            "nullable",
                                            "atttypmod",
                                            "attnum",
                                            "attgenerated",
                                        ],
                                        &rows,
                                    );
                                } else if up.contains("A.ATTNUM") {
                                    let rows: Vec<Vec<Option<String>>> = matched
                                        .cols
                                        .iter()
                                        .enumerate()
                                        .map(|(i, (c, _, _))| {
                                            vec![Some(c.clone()), Some((i + 1).to_string())]
                                        })
                                        .collect();
                                    send_result_set(&mut stream, &["attname", "attnum"], &rows);
                                } else {
                                    let rows: Vec<Vec<Option<String>>> = matched
                                        .cols
                                        .iter()
                                        .map(|(c, _, _)| vec![Some(c.clone())])
                                        .collect();
                                    send_result_set(&mut stream, &["attname"], &rows);
                                }
                            } else if up.contains("FROM PG_INDEX") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("'{}'", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                let rows: Vec<Vec<Option<String>>> = matched
                                    .pks
                                    .iter()
                                    .map(|p| vec![Some(p.clone())])
                                    .collect();
                                send_result_set(&mut stream, &["attname"], &rows);
                            } else if up.starts_with("COPY ") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("\"{}\"", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                send_copy_out(
                                    &mut stream,
                                    matched.cols.len() as u16,
                                    &matched.snapshot_rows,
                                );
                            } else if up.starts_with("START_REPLICATION") {
                                let _ = stream.write_all(&pg_copy_both_response());
                                let _ = stream.flush();
                                for action in actions_c.iter() {
                                    if stop_c.load(Ordering::Acquire) {
                                        break;
                                    }
                                    match action {
                                        StreamAction::Frame(f) => {
                                            if stream.write_all(f).is_err()
                                                || stream.flush().is_err()
                                            {
                                                break;
                                            }
                                        }
                                        StreamAction::WaitGate(gate) => {
                                            let deadline = Instant::now() + Duration::from_secs(15);
                                            while !gate.load(Ordering::Acquire)
                                                && !stop_c.load(Ordering::Acquire)
                                                && Instant::now() < deadline
                                            {
                                                thread::sleep(Duration::from_millis(15));
                                            }
                                        }
                                    }
                                }
                                let _ = stream.write_all(&pg_msg(b'c', &[]));
                                let _ = stream.flush();
                                // Keep the socket open until the client finishes reading CopyDone
                                // (or `stop` is signaled) so StandbyStatusUpdate writes never hit
                                // an eager mock TCP reset / BrokenPipe on slower flushes.
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
                                let mut drain = [0u8; 4096];
                                let linger_deadline = Instant::now() + Duration::from_secs(10);
                                while !stop_c.load(Ordering::Acquire)
                                    && Instant::now() < linger_deadline
                                {
                                    match stream.read(&mut drain) {
                                        Ok(0) => break,
                                        Ok(_) => continue,
                                        Err(ref e)
                                            if matches!(
                                                e.kind(),
                                                std::io::ErrorKind::WouldBlock
                                                    | std::io::ErrorKind::TimedOut
                                            ) =>
                                        {
                                            continue;
                                        }
                                        Err(_) => break,
                                    }
                                }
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

fn make_mock_cfg(port: u16, slot: &str, dir: &Path) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "testdb",
        "postgres",
        "pw",
        slot,
        "tdb_pub",
        dir.join(format!("{slot}.pgcd")),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.socket_timeout = Duration::from_secs(5);
    cfg
}

struct CountingSink {
    inner: LocalTrajectDbSink,
    insert_calls: AtomicUsize,
    rows_inserted: AtomicUsize,
    pk_fetches: AtomicUsize,
    pause_inserts: Option<Arc<AtomicBool>>,
}

impl CountingSink {
    fn new(db: Arc<TrajectDb>) -> Self {
        Self {
            inner: LocalTrajectDbSink::new(db),
            insert_calls: AtomicUsize::new(0),
            rows_inserted: AtomicUsize::new(0),
            pk_fetches: AtomicUsize::new(0),
            pause_inserts: None,
        }
    }

    fn with_pause_gate(db: Arc<TrajectDb>, pause_inserts: Arc<AtomicBool>) -> Self {
        Self {
            inner: LocalTrajectDbSink::new(db),
            insert_calls: AtomicUsize::new(0),
            rows_inserted: AtomicUsize::new(0),
            pk_fetches: AtomicUsize::new(0),
            pause_inserts: Some(pause_inserts),
        }
    }
}

impl PgCdcSink for CountingSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        if let Some(ref pause) = self.pause_inserts {
            let deadline = Instant::now() + Duration::from_secs(30);
            while pause.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
        }
        self.insert_calls.fetch_add(1, Ordering::Relaxed);
        let n = self.inner.insert_rows(target_table, rows, idempotency_key)?;
        self.rows_inserted.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> Result<Option<CustomRow>> {
        self.pk_fetches.fetch_add(1, Ordering::Relaxed);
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

    fn max_stored_version_in_range(
        &self,
        target_table: &str,
        version_col: &str,
        above: i64,
        at_most: i64,
    ) -> Result<Option<i64>> {
        self.inner
            .max_stored_version_in_range(target_table, version_col, above, at_most)
    }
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

fn parse_prom_metric(body: &str, prefix: &str) -> Option<u64> {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(prefix) {
            return trimmed
                .split_whitespace()
                .last()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct LagMetrics {
    ready: u64,
    snapshot_complete: u64,
    wal_lag: u64,
    alert: u64,
    wal_end: u64,
    flush_lsn: u64,
    tx_committed: u64,
}

fn scrape_metrics(addr: &str) -> LagMetrics {
    let (code, body) = http_get(addr, "/metrics");
    assert_eq!(code, 200, "/metrics returned HTTP {code}: {body}");
    let get = |name: &str| {
        parse_prom_metric(&body, name).unwrap_or_else(|| panic!("/metrics missing {name}:\n{body}"))
    };
    LagMetrics {
        ready: get("trajectdb_pg_mirror_ready"),
        snapshot_complete: get("trajectdb_pg_mirror_snapshot_complete"),
        wal_lag: get("trajectdb_pg_mirror_wal_lag_bytes"),
        alert: get("trajectdb_pg_mirror_lag_alert_active"),
        wal_end: get("trajectdb_pg_mirror_server_wal_end_lsn"),
        flush_lsn: get("trajectdb_pg_mirror_confirmed_flush_lsn"),
        tx_committed: get("trajectdb_pg_mirror_tx_committed_total"),
    }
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
// Test 1: Interleaved multi-table streaming batching
// ============================================================================

#[test]
fn test_interleaved_multi_table_streaming_batches_per_table() {
    let tmp = TempDir::new("interleaved_batch");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.path().join("db"))).unwrap());
    let csink = Arc::new(CountingSink::new(Arc::clone(&db)));
    let sink: Arc<dyn PgCdcSink> = csink.clone();

    let tables: Vec<MockTable> = (0..4)
        .map(|i| MockTable {
            schema: "public".into(),
            table: format!("t{i}"),
            cols: vec![("id".into(), 20, false), ("val".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
        })
        .collect();

    let mut actions = Vec::new();
    let mut lsn = 0x2000u64;
    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];

    // Declare all 4 relations in tx 1 before the interleaved churn burst.
    actions.push(StreamAction::Frame(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_begin(lsn + 128, 1000, 1),
    )));
    lsn += 16;
    for i in 0..4u32 {
        let tname = format!("t{i}");
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_relation(16400 + i, "public", &tname, &rel_cols),
        )));
        lsn += 16;
    }
    actions.push(StreamAction::Frame(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_commit(lsn, lsn + 16, 1000),
    )));
    lsn += 16;

    // Stream 400 interleaved single-row transactions across t0, t1, t2, t3 (100 rows each).
    for step in 0..400u32 {
        let t_idx = step % 4;
        let row_id = (step / 4) as i64 + 1;
        let xid = step + 2;
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_begin(lsn + 48, 2000 + step as i64, xid),
        )));
        lsn += 16;
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_insert(
                16400 + t_idx,
                &[
                    PgTupleCol::Text(row_id.to_string()),
                    PgTupleCol::Text(format!("row_{t_idx}_{row_id}")),
                ],
            ),
        )));
        lsn += 16;
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_commit(lsn, lsn + 16, 2000 + step as i64),
        )));
        lsn += 16;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg(tables, actions, None, Arc::clone(&stop));

    let mut cfg = make_mock_cfg(port, "slot_interleaved", tmp.path());
    cfg.flush_max_rows = 4096;
    cfg.flush_interval = Duration::from_secs(10);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    let calls = csink.insert_calls.load(Ordering::Relaxed);
    assert_eq!(
        csink.rows_inserted.load(Ordering::Relaxed),
        400,
        "all 400 interleaved rows must be applied"
    );
    assert!(
        calls <= 8,
        "400 interleaved rows across 4 tables must coalesce per table into <= 8 insert_rows calls, got {calls}"
    );
    for i in 0..4 {
        let q = format!("SELECT COUNT(*) FROM `t{i}` FINAL WHERE `_peerdb_is_deleted` = 0");
        let res = db.query(&q).unwrap();
        assert_eq!(
            res.rows[0][0],
            JsonValue::Int(100),
            "table t{i} must contain all 100 rows"
        );
    }
}

// ============================================================================
// Test 2: Streaming WAL lag gauge & alert follow server WAL end (not decode LSN)
// ============================================================================

#[test]
fn test_streaming_wal_lag_gauge_and_alert_follow_server_wal_end() {
    let tmp = TempDir::new("stream_wal_lag");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.path().join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let tables = vec![MockTable {
        schema: "public".into(),
        table: "events".into(),
        cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
        pks: vec!["id".into()],
        snapshot_rows: vec![],
    }];

    let gate_tx2 = Arc::new(AtomicBool::new(false));
    let gate_catchup = Arc::new(AtomicBool::new(false));
    let gate_done = Arc::new(AtomicBool::new(false));
    let wal_lsn = Arc::new(AtomicU64::new(0x1000));

    let rel_cols = [(true, "id", 20u32), (false, "v", 25u32)];
    let caught_up_lsn = 0x1000 + 100 * MIB;

    let actions = vec![
        // TX 1 at low logical walsender decode LSN (0x2000..0x2040).
        StreamAction::Frame(pg_xlog_data(0x2000, 0x2010, &enc_begin(0x2040, 1000, 1))),
        StreamAction::Frame(pg_xlog_data(
            0x2010,
            0x2020,
            &enc_relation(16500, "public", "events", &rel_cols),
        )),
        StreamAction::Frame(pg_xlog_data(
            0x2020,
            0x2030,
            &enc_insert(
                16500,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("a".into())],
            ),
        )),
        StreamAction::Frame(pg_xlog_data(
            0x2030,
            0x2040,
            &enc_commit(0x2030, 0x2040, 1000),
        )),
        StreamAction::WaitGate(Arc::clone(&gate_tx2)),
        // TX 2 still at low decode-position wal_end (0x2080) while server WAL end is 100 MiB ahead!
        StreamAction::Frame(pg_xlog_data(0x2050, 0x2060, &enc_begin(0x2080, 2000, 2))),
        StreamAction::Frame(pg_xlog_data(
            0x2060,
            0x2070,
            &enc_insert(
                16500,
                &[PgTupleCol::Text("2".into()), PgTupleCol::Text("b".into())],
            ),
        )),
        StreamAction::Frame(pg_xlog_data(
            0x2070,
            0x2080,
            &enc_commit(0x2070, 0x2080, 2000),
        )),
        StreamAction::WaitGate(Arc::clone(&gate_catchup)),
        // Final idle keepalive at server WAL end -> mirror catches up and alert clears.
        StreamAction::Frame(pg_keepalive(caught_up_lsn, true)),
        StreamAction::WaitGate(Arc::clone(&gate_done)),
    ];

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg(tables, actions, Some(Arc::clone(&wal_lsn)), Arc::clone(&stop));

    let mut cfg = make_mock_cfg(port, "slot_lag_stream", tmp.path());
    cfg.flush_max_rows = 1;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(120);
    cfg.max_slot_lag_bytes = Some(64 * MIB);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let (metrics_addr, metrics_handle) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "slot_lag_stream".into(),
        "tdb_pub".into(),
        runner.metrics(),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let runner_t = Arc::clone(&runner);
    let shutdown_t = Arc::clone(&shutdown);
    let mirror_handle = thread::spawn(move || runner_t.run_single_session(&shutdown_t));

    // Wait for initial snapshot + TX 1 to finish streaming.
    wait_until(Duration::from_secs(10), "ready and TX 1 applied", || {
        let s = scrape_metrics(&metrics_addr);
        s.snapshot_complete == 1 && s.ready == 1 && s.tx_committed >= 1
    });

    // Simulate a burst on PostgreSQL advancing pg_current_wal_lsn() 100 MiB ahead while the
    // mirror is streaming far behind.
    wal_lsn.store(caught_up_lsn, Ordering::Release);

    wait_until(
        Duration::from_secs(5),
        "streaming WAL lag gauge > 64 MiB and lag alert active",
        || {
            let s = scrape_metrics(&metrics_addr);
            s.wal_lag > 64 * MIB && s.alert == 1 && s.wal_end >= caught_up_lsn
        },
    );

    // Apply TX 2 with low decode-position wal_end (0x2080): lag gauge must NOT reset to 0!
    gate_tx2.store(true, Ordering::Release);
    wait_until(Duration::from_secs(5), "TX 2 applied", || {
        scrape_metrics(&metrics_addr).tx_committed >= 2
    });
    let after_tx2 = scrape_metrics(&metrics_addr);
    assert!(
        after_tx2.wal_lag > 64 * MIB,
        "applying a commit with low logical walsender wal_end must not reset wal_lag_bytes to 0: {after_tx2:?}"
    );
    assert_eq!(
        after_tx2.alert, 1,
        "lag alert must remain active while 100 MiB behind: {after_tx2:?}"
    );

    // Catch up to server WAL end: lag drops to 0 and alert clears.
    gate_catchup.store(true, Ordering::Release);
    wait_until(
        Duration::from_secs(5),
        "WAL lag drops to 0 and alert clears after catch-up",
        || {
            let s = scrape_metrics(&metrics_addr);
            s.flush_lsn >= caught_up_lsn && s.wal_lag == 0 && s.alert == 0
        },
    );

    shutdown.store(true, Ordering::Release);
    gate_done.store(true, Ordering::Release);
    stop.store(true, Ordering::Release);
    let _ = mirror_handle.join();
    let _ = metrics_handle.join();
    let _ = srv.join();
}

// ============================================================================
// Test 3: Hard slot-lag circuit breaker trips during streaming WAL surge
// ============================================================================

#[test]
fn test_streaming_hard_slot_lag_circuit_breaker_trips_on_server_wal_surge() {
    let tmp = TempDir::new("stream_hard_abort");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.path().join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let tables = vec![MockTable {
        schema: "public".into(),
        table: "events".into(),
        cols: vec![("id".into(), 20, false)],
        pks: vec!["id".into()],
        snapshot_rows: vec![],
    }];

    let wal_lsn = Arc::new(AtomicU64::new(0x1000));
    let gate_done = Arc::new(AtomicBool::new(false));
    let actions = vec![
        StreamAction::Frame(pg_xlog_data(0x2000, 0x2010, &enc_begin(0x2020, 1000, 1))),
        StreamAction::Frame(pg_xlog_data(
            0x2010,
            0x2020,
            &enc_commit(0x2010, 0x2020, 1000),
        )),
        StreamAction::WaitGate(Arc::clone(&gate_done)),
    ];

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg(tables, actions, Some(Arc::clone(&wal_lsn)), Arc::clone(&stop));

    let mut cfg = make_mock_cfg(port, "slot_hard_abort", tmp.path());
    cfg.flush_max_rows = 1;
    cfg.status_interval = Duration::from_millis(120);
    cfg.max_slot_lag_bytes = Some(16 * MIB);
    cfg.max_slot_lag_hard_abort_bytes = Some(32 * MIB);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let runner_t = Arc::clone(&runner);
    let shutdown_t = Arc::clone(&shutdown);
    let handle = thread::spawn(move || runner_t.run_single_session(&shutdown_t));

    wait_until(Duration::from_secs(10), "mirror enters streaming", || {
        runner.metrics().ready.load(Ordering::Acquire)
    });

    // Surge server WAL end 64 MiB past confirmed_flush_lsn (> 32 MiB hard abort ceiling).
    wal_lsn.store(0x1000 + 64 * MIB, Ordering::Release);

    let res = handle.join().expect("mirror thread must not panic");
    gate_done.store(true, Ordering::Release);
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    let err = res.expect_err("streaming hard slot-lag breaker must abort when server WAL surges");
    assert!(
        err.to_string().contains("hard circuit-breaker limit"),
        "expected hard circuit-breaker error, got: {err}"
    );
    assert!(
        runner.metrics().lag_alert_active.load(Ordering::Acquire),
        "lag_alert_active must be set when hard circuit breaker trips"
    );
}

// ============================================================================
// Test 4: RemoteHttpTrajectDbSink reuses persistent HTTP/1.1 keep-alive socket
// ============================================================================

#[test]
fn test_remote_http_sink_reuses_keepalive_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let accept_count = Arc::new(AtomicUsize::new(0));
    let req_count = Arc::new(AtomicUsize::new(0));
    let accept_c = Arc::clone(&accept_count);
    let req_c = Arc::clone(&req_count);

    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let mut stream = match listener.accept() {
                Ok((s, _)) => {
                    accept_c.fetch_add(1, Ordering::Relaxed);
                    s
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => break,
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

            let mut buf = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                // Read one complete HTTP/1.1 request from the persistent connection.
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos);
                    }
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let Some(header_end) = header_end else {
                    break;
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let cl: usize = head
                    .lines()
                    .skip(1)
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let client_close = head.lines().skip(1).any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("connection")
                            && v.to_ascii_lowercase().contains("close")
                    })
                });
                let total = header_end + 4 + cl;
                while buf.len() < total {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                if buf.len() < total {
                    break;
                }
                buf.drain(..total);
                req_c.fetch_add(1, Ordering::Relaxed);

                let conn_hdr = if client_close { "close" } else { "keep-alive" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: {conn_hdr}\r\n\r\nOK"
                );
                if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
                if client_close {
                    break;
                }
            }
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

    for i in 0..20i64 {
        let mut row: CustomRow = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(i));
        row.insert("v".into(), JsonValue::String(format!("val-{i}")));
        sink.insert_rows("events", vec![row], &format!("ka-ik-{i}"))
            .unwrap();
    }

    drop(sink);
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert_eq!(req_count.load(Ordering::Relaxed), 20);
    assert_eq!(
        accept_count.load(Ordering::Relaxed),
        1,
        "RemoteHttpTrajectDbSink must reuse a single persistent HTTP/1.1 keep-alive connection across 20 inserts"
    );
}

// ============================================================================
// Test 5: TOAST cache survives non-TOAST table churn & repeated hot-key updates
// ============================================================================

#[test]
fn test_unchanged_toast_cache_survives_non_toast_table_churn_and_hot_updates() {
    let tmp = TempDir::new("toast_cache_churn");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.path().join("db"))).unwrap());
    let csink = Arc::new(CountingSink::new(Arc::clone(&db)));
    let sink: Arc<dyn PgCdcSink> = csink.clone();

    let tables = vec![
        MockTable {
            schema: "public".into(),
            table: "t_toast".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("cnt".into(), 23, true),
                ("body".into(), 25, true),
            ],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
        },
        MockTable {
            schema: "public".into(),
            table: "t_scalar".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 23, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
        },
    ];

    let rel_toast = [(true, "id", 20u32), (false, "cnt", 23u32), (false, "body", 25u32)];
    let rel_scalar = [(true, "id", 20u32), (false, "v", 23u32)];
    let toast_payload = "X".repeat(4096);

    let mut actions = Vec::new();
    let mut lsn = 0x2000u64;
    let mut xid = 1u32;

    // Seed 4 rows in t_toast and declare both relations.
    actions.push(StreamAction::Frame(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_begin(lsn + 256, 1000, xid),
    )));
    lsn += 16;
    actions.push(StreamAction::Frame(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_relation(16600, "public", "t_toast", &rel_toast),
    )));
    lsn += 16;
    actions.push(StreamAction::Frame(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_relation(16601, "public", "t_scalar", &rel_scalar),
    )));
    lsn += 16;
    for id in 1..=4i64 {
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_insert(
                16600,
                &[
                    PgTupleCol::Text(id.to_string()),
                    PgTupleCol::Text("0".into()),
                    PgTupleCol::Text(format!("{id}:{toast_payload}")),
                ],
            ),
        )));
        lsn += 16;
    }
    actions.push(StreamAction::Frame(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_commit(lsn, lsn + 16, 1000),
    )));
    lsn += 16;
    xid += 1;

    // Interleave 50 unchanged-TOAST updates on the 4 hot t_toast rows with 200 inserts into
    // t_scalar (far larger than toast_cache_max_entries = 16).
    for step in 1..=50i64 {
        for j in 0..4i64 {
            let sid = step * 10 + j;
            actions.push(StreamAction::Frame(pg_xlog_data(
                lsn,
                lsn + 16,
                &enc_begin(lsn + 48, 2000 + sid, xid),
            )));
            lsn += 16;
            actions.push(StreamAction::Frame(pg_xlog_data(
                lsn,
                lsn + 16,
                &enc_insert(
                    16601,
                    &[
                        PgTupleCol::Text(sid.to_string()),
                        PgTupleCol::Text((sid % 100).to_string()),
                    ],
                ),
            )));
            lsn += 16;
            actions.push(StreamAction::Frame(pg_xlog_data(
                lsn,
                lsn + 16,
                &enc_commit(lsn, lsn + 16, 2000 + sid),
            )));
            lsn += 16;
            xid += 1;
        }

        let tid = ((step - 1) % 4) + 1;
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_begin(lsn + 48, 5000 + step, xid),
        )));
        lsn += 16;
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_update(
                16600,
                &[
                    PgTupleCol::Text(tid.to_string()),
                    PgTupleCol::Text(step.to_string()),
                    PgTupleCol::UnchangedToast,
                ],
            ),
        )));
        lsn += 16;
        actions.push(StreamAction::Frame(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_commit(lsn, lsn + 16, 5000 + step),
        )));
        lsn += 16;
        xid += 1;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg(tables, actions, None, Arc::clone(&stop));

    let mut cfg = make_mock_cfg(port, "slot_toast_churn", tmp.path());
    cfg.flush_max_rows = 1;
    cfg.toast_cache_max_entries = 16;
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert_eq!(
        csink.pk_fetches.load(Ordering::Relaxed),
        0,
        "non-TOAST table churn and repeated hot-key updates must not evict hot TOAST rows from ToastRowCache"
    );
    assert_eq!(
        runner
            .metrics()
            .toast_cache_hits_total
            .load(Ordering::Relaxed),
        50,
        "all 50 unchanged-TOAST updates must hit ToastRowCache"
    );
    let res = db
        .query("SELECT id, body FROM `t_toast` FINAL WHERE `_peerdb_is_deleted` = 0 ORDER BY id")
        .unwrap();
    assert_eq!(res.rows.len(), 4);
    for (idx, row) in res.rows.iter().enumerate() {
        let id = (idx + 1) as i64;
        assert_eq!(row[0], JsonValue::Int(id));
        assert_eq!(row[1], JsonValue::String(format!("{id}:{toast_payload}")));
    }
}

// ============================================================================
// Test 6: Live PostgreSQL streaming WAL lag gauge + multi-table throughput
// ============================================================================

fn require_live_pg() -> bool {
    crate::require::strict_var(crate::require::Capability::LivePg).is_some()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("PG_BIN_DIR") {
        let p = PathBuf::from(dir).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    for cand in [
        format!("/usr/lib/postgresql/17/bin/{name}"),
        format!("/usr/lib/postgresql/16/bin/{name}"),
        format!("/usr/lib/postgresql/15/bin/{name}"),
        format!("/opt/homebrew/opt/postgresql@17/bin/{name}"),
        format!("/opt/homebrew/bin/{name}"),
        format!("/usr/bin/{name}"),
    ] {
        let p = PathBuf::from(cand);
        if p.exists() {
            return Some(p);
        }
    }
    Command::new("which")
        .arg(name)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .filter(|p| p.exists())
}

fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

struct LivePgInstance {
    port: u16,
    data_dir: PathBuf,
    pg_ctl: PathBuf,
    psql: PathBuf,
    child: Child,
}

impl LivePgInstance {
    fn start(root: &Path) -> Option<Self> {
        let initdb = find_pg_bin("initdb")?;
        let postgres = find_pg_bin("postgres")?;
        let pg_ctl = find_pg_bin("pg_ctl")?;
        let psql = find_pg_bin("psql")?;

        let data_dir = root.join("pgdata");
        fs::create_dir_all(&data_dir).unwrap();

        let status = Command::new(&initdb)
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-U",
                "postgres",
                "-A",
                "trust",
                "--encoding=UTF8",
                "--locale=C",
                "--no-sync",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }

        let port = free_tcp_port();
        let child = Command::new(&postgres)
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-h",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "-c",
                "unix_socket_directories=",
                "-c",
                "listen_addresses=127.0.0.1",
                "-c",
                "wal_level=logical",
                "-c",
                "max_wal_senders=10",
                "-c",
                "max_replication_slots=10",
                "-c",
                "ssl=off",
                "-c",
                "fsync=off",
                "-c",
                "synchronous_commit=off",
                "-c",
                "autovacuum=off",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        let inst = Self {
            port,
            data_dir,
            pg_ctl,
            psql,
            child,
        };
        wait_until(Duration::from_secs(20), "live PostgreSQL ready", || {
            Command::new(&inst.psql)
                .args([
                    "-h",
                    "127.0.0.1",
                    "-p",
                    &inst.port.to_string(),
                    "-U",
                    "postgres",
                    "-d",
                    "postgres",
                    "-tAc",
                    "SELECT 1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        Some(inst)
    }

    fn exec(&self, sql: &str) {
        let out = Command::new(&self.psql)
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
                "-c",
                sql,
            ])
            .output()
            .expect("run psql");
        assert!(
            out.status.success(),
            "psql failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn exec_script(&self, script: &str) {
        let mut child = Command::new(&self.psql)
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
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn psql script");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "psql script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for LivePgInstance {
    fn drop(&mut self) {
        crate::postgres_fixture::stop(&mut self.child, &self.pg_ctl, &self.data_dir);
    }
}

#[test]
fn test_live_pg_streaming_wal_lag_gauge_and_multi_table_throughput() {
    let tmp = TempDir::new("live_pg_streaming");
    let Some(pg) = LivePgInstance::start(tmp.path()) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG is set, but local PostgreSQL binaries were not found");
        }
        eprintln!("skipping live PostgreSQL streaming test: postgres binaries not available");
        return;
    };

    pg.exec(
        "CREATE TABLE t_a (id BIGINT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE t_b (id BIGINT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE t_c (id BIGINT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE t_toast (id BIGINT PRIMARY KEY, cnt INT NOT NULL, payload TEXT NOT NULL);
         CREATE TABLE unpub_ballast (id SERIAL PRIMARY KEY, pad TEXT NOT NULL);
         ALTER TABLE t_toast ALTER COLUMN payload SET STORAGE EXTERNAL;
         CREATE PUBLICATION pub_live FOR TABLE t_a, t_b, t_c, t_toast;
         INSERT INTO t_toast SELECT g, 0, repeat(md5(g::text), 128) FROM generate_series(1, 200) g;",
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.path().join("tdb"))).unwrap());
    let pause_sink = Arc::new(AtomicBool::new(false));
    let csink = Arc::new(CountingSink::with_pause_gate(
        Arc::clone(&db),
        Arc::clone(&pause_sink),
    ));
    let sink: Arc<dyn PgCdcSink> = csink.clone();

    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        "postgres",
        "",
        "slot_live_stream",
        "pub_live",
        tmp.path().join("slot_live_stream.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.status_interval = Duration::from_millis(250);
    cfg.max_slot_lag_bytes = Some(8 * MIB);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let (metrics_addr, metrics_handle) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "slot_live_stream".into(),
        "pub_live".into(),
        runner.metrics(),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let runner_t = Arc::clone(&runner);
    let shutdown_t = Arc::clone(&shutdown);
    let mirror_handle = thread::spawn(move || runner_t.run_until_shutdown(shutdown_t));

    wait_until(Duration::from_secs(30), "initial snapshot complete", || {
        let s = scrape_metrics(&metrics_addr);
        s.snapshot_complete == 1 && s.ready == 1
    });

    // Part A: Pause sink apply briefly while writing > 12 MiB of WAL during active streaming so
    // the slot falls > 8 MiB behind pg_current_wal_lsn(). Verify /metrics reports the live lag
    // and fires lag_alert_active = 1, then clears once unpaused and caught up.
    pause_sink.store(true, Ordering::Release);
    pg.exec("INSERT INTO t_a VALUES (1, 'hold');");
    pg.exec(
        "INSERT INTO unpub_ballast(pad)
         SELECT repeat(md5(g::text), 30) FROM generate_series(1, 16000) g;",
    );

    wait_until(
        Duration::from_secs(10),
        "live streaming wal_lag_bytes > 8 MiB and lag_alert_active == 1",
        || {
            let s = scrape_metrics(&metrics_addr);
            s.wal_lag > 8 * MIB && s.alert == 1
        },
    );

    pause_sink.store(false, Ordering::Release);
    pg.exec("INSERT INTO t_a VALUES (2, 'after_ballast');");
    wait_until(
        Duration::from_secs(20),
        "live streaming wal_lag_bytes drains and lag alert clears",
        || {
            let s = scrape_metrics(&metrics_addr);
            s.alert == 0 && s.wal_lag < 8 * MIB
        },
    );

    // Part B: Burst 2,000 interleaved transactions across all 4 tables (including unchanged-TOAST
    // updates on t_toast) and verify steady high catch-up rate and exact deep parity.
    let mut script = String::with_capacity(200_000);
    for i in 1..=500i64 {
        script.push_str(&format!(
            "INSERT INTO t_a VALUES ({}, 'a_{i}');\n",
            i + 10
        ));
        script.push_str(&format!("INSERT INTO t_b VALUES ({i}, 'b_{i}');\n"));
        script.push_str(&format!("INSERT INTO t_c VALUES ({i}, 'c_{i}');\n"));
        let tid = ((i - 1) % 200) + 1;
        script.push_str(&format!(
            "UPDATE t_toast SET cnt = {i} WHERE id = {tid};\n"
        ));
    }
    let tx_before = scrape_metrics(&metrics_addr).tx_committed;
    let insert_calls_before = csink.insert_calls.load(Ordering::Relaxed);
    let burst_start = Instant::now();
    pg.exec_script(&script);

    wait_until(
        Duration::from_secs(30),
        "all 2,000 interleaved live PG transactions applied",
        || scrape_metrics(&metrics_addr).tx_committed >= tx_before + 2_000,
    );
    let elapsed = burst_start.elapsed();
    let streaming_calls = csink
        .insert_calls
        .load(Ordering::Relaxed)
        .saturating_sub(insert_calls_before);
    assert!(
        streaming_calls < 400,
        "2,000 interleaved 4-table transactions must batch per table (< 400 insert_rows calls), got {streaming_calls} in {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(15),
        "2,000 interleaved live PG transactions should apply well within 15s (got {elapsed:?})"
    );

    let reports = runner.verify_parity_deep().unwrap();
    assert_eq!(reports.len(), 4);
    for rep in &reports {
        assert!(
            rep.matched,
            "deep parity mismatch on {}.{}: {rep:?}",
            rep.schema, rep.pg_table
        );
    }

    shutdown.store(true, Ordering::Release);
    let _ = mirror_handle.join();
    let _ = metrics_handle.join();
}
