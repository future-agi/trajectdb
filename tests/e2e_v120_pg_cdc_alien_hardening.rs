//! End-to-End Alien-Tech PostgreSQL CDC V2 Hardening & Wire Chaos Suite (`e2e_v120`).
//!
//! Exercises every production-critical logical replication corner case over real TCP sockets and
//! real embedded `TrajectDb` storage (zero external crates, zero mocked storage):
//! 1. Spec-complete `pgoutput` v1/v2/v3/v4 binary decoding (`S`/`E`/`c`/`A` PG14-15 & PG16+,
//!    `b`/`P`/`K`/`r`/`p` 2PC, `in_stream` `subxid` prefixing, adversarial truncation fuzzing).
//! 2. Interleaved concurrent streaming XIDs + savepoint `subxid` partial rollback + full abort +
//!    2PC `BeginPrepare`/`Prepare`/`CommitPrepared`/`RollbackPrepared` & `StreamPrepare`.
//! 3. Streaming-chunk KMS-AEAD-encrypted + CRC32C-verified spill-to-disk transaction buffer (commit
//!    replay, savepoint filtering, abort cleanup, zero leaked temp files).
//! 4. Parallel multi-worker `CTID`-partitioned `EXPORT_SNAPSHOT` copy (`snapshot_parallelism = 4`)
//!    sharing one MVCC snapshot + zero-gap WAL handoff.
//! 5. Bounded O(1) `ToastRowCache` hits + `DELETE` invalidation, online `DROP COLUMN` & safe type
//!    widening (`int4 -> int8`), fail-closed incompatible type change, and partition-to-root routing.
//! 6. Safe `pg_logical_emit_message` idle-slot heartbeat LSN advancement, hard WAL slot-lag
//!    circuit breaker, and `PgCdcErrorPolicy::DeadLetter` poison-pill isolation.
//! 7. 256-bit cryptographic order-independent deep parity (`verify_parity_deep`) catching 1-bit
//!    silent column corruption + swapped missing/extra rows (same `COUNT(*)`) and surgical auto-heal!

use super::postgres_fixture;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    compute_ctid_ranges, decode_pgoutput, decode_pgoutput_in_stream, format_pg_lsn,
    LocalTrajectDbSink, PgCdcErrorPolicy, PgCdcSink, PgDeepParityReport, PgMirrorCheckpoint,
    PgMirrorConfig, PgMirrorRunner, PgOutputMessage, PgRowSetDigest, PgTlsMode, PgTupleCol,
    DEFAULT_PG_CDC_DLQ_TABLE, PG_CDC_HEARTBEAT_PREFIX,
};
use trajectdb::streaming::NetworkEndpointPolicy;
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_e2e_v120_pgcdc_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// PostgreSQL Wire v3 & `pgoutput` v1–v4 Frame Builders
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
        b.extend_from_slice(&0u32.to_be_bytes()); // table oid
        b.extend_from_slice(&0u16.to_be_bytes()); // attr num
        b.extend_from_slice(&25u32.to_be_bytes()); // text oid
        b.extend_from_slice(&(-1i16).to_be_bytes()); // typelen
        b.extend_from_slice(&(-1i32).to_be_bytes()); // typemod
        b.extend_from_slice(&0u16.to_be_bytes()); // text format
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
    let mut hdr = vec![0u8]; // text format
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
    b.extend_from_slice(&0i64.to_be_bytes()); // server ts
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
        // SSLRequest -> reply 'N' and read real StartupMessage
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
            b'd' => continue, // StandbyStatusUpdate during streaming
            _ => continue,
        }
    }
}

// `pgoutput` message encoders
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

fn enc_stream_start(xid: u32, first: bool) -> Vec<u8> {
    let mut b = vec![b'S'];
    b.extend_from_slice(&xid.to_be_bytes());
    b.push(u8::from(first));
    b
}

fn enc_stream_stop() -> Vec<u8> {
    vec![b'E']
}

fn enc_stream_commit(xid: u32, commit_lsn: u64, end_lsn: u64, ts_us: i64) -> Vec<u8> {
    let mut b = vec![b'c'];
    b.extend_from_slice(&xid.to_be_bytes());
    b.push(0u8);
    b.extend_from_slice(&commit_lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b
}

fn enc_stream_abort(xid: u32, subxid: u32, ext_pg16: Option<(u64, i64)>) -> Vec<u8> {
    let mut b = vec![b'A'];
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(&subxid.to_be_bytes());
    if let Some((lsn, ts)) = ext_pg16 {
        b.extend_from_slice(&lsn.to_be_bytes());
        b.extend_from_slice(&ts.to_be_bytes());
    }
    b
}

fn enc_begin_prepare(lsn: u64, end_lsn: u64, ts_us: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = vec![b'b'];
    b.extend_from_slice(&lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_prepare(lsn: u64, end_lsn: u64, ts_us: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = vec![b'P', 0u8];
    b.extend_from_slice(&lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_stream_prepare(lsn: u64, end_lsn: u64, ts_us: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = vec![b'p', 0u8];
    b.extend_from_slice(&lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_commit_prepared(lsn: u64, end_lsn: u64, ts_us: i64, xid: u32, gid: &str) -> Vec<u8> {
    let mut b = vec![b'K', 0u8];
    b.extend_from_slice(&lsn.to_be_bytes());
    b.extend_from_slice(&end_lsn.to_be_bytes());
    b.extend_from_slice(&ts_us.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_rollback_prepared(
    prep_lsn: u64,
    rb_lsn: u64,
    prep_ts: i64,
    rb_ts: i64,
    xid: u32,
    gid: &str,
) -> Vec<u8> {
    let mut b = vec![b'r', 0u8];
    b.extend_from_slice(&prep_lsn.to_be_bytes());
    b.extend_from_slice(&rb_lsn.to_be_bytes());
    b.extend_from_slice(&prep_ts.to_be_bytes());
    b.extend_from_slice(&rb_ts.to_be_bytes());
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(gid.as_bytes());
    b.push(0);
    b
}

fn enc_relation(
    stream_subxid: Option<u32>,
    rel_id: u32,
    ns: &str,
    name: &str,
    cols: &[(bool, &str, u32)],
) -> Vec<u8> {
    let mut b = vec![b'R'];
    if let Some(sx) = stream_subxid {
        b.extend_from_slice(&sx.to_be_bytes());
    }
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

fn enc_insert(stream_subxid: Option<u32>, rel_id: u32, cols: &[PgTupleCol]) -> Vec<u8> {
    let mut b = vec![b'I'];
    if let Some(sx) = stream_subxid {
        b.extend_from_slice(&sx.to_be_bytes());
    }
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'N');
    let refs: Vec<&PgTupleCol> = cols.iter().collect();
    b.extend_from_slice(&enc_tuple(&refs));
    b
}

fn enc_update(
    stream_subxid: Option<u32>,
    rel_id: u32,
    old_cols: Option<(u8, &[PgTupleCol])>,
    new_cols: &[PgTupleCol],
) -> Vec<u8> {
    let mut b = vec![b'U'];
    if let Some(sx) = stream_subxid {
        b.extend_from_slice(&sx.to_be_bytes());
    }
    b.extend_from_slice(&rel_id.to_be_bytes());
    if let Some((marker, oc)) = old_cols {
        b.push(marker);
        let refs: Vec<&PgTupleCol> = oc.iter().collect();
        b.extend_from_slice(&enc_tuple(&refs));
    }
    b.push(b'N');
    let refs: Vec<&PgTupleCol> = new_cols.iter().collect();
    b.extend_from_slice(&enc_tuple(&refs));
    b
}

fn enc_delete(stream_subxid: Option<u32>, rel_id: u32, old_cols: &[PgTupleCol]) -> Vec<u8> {
    let mut b = vec![b'D'];
    if let Some(sx) = stream_subxid {
        b.extend_from_slice(&sx.to_be_bytes());
    }
    b.extend_from_slice(&rel_id.to_be_bytes());
    b.push(b'K');
    let refs: Vec<&PgTupleCol> = old_cols.iter().collect();
    b.extend_from_slice(&enc_tuple(&refs));
    b
}

fn enc_message(stream_subxid: Option<u32>, flags: u8, lsn: u64, prefix: &str, body: &[u8]) -> Vec<u8> {
    let mut b = vec![b'M'];
    if let Some(sx) = stream_subxid {
        b.extend_from_slice(&sx.to_be_bytes());
    }
    b.push(flags);
    b.extend_from_slice(&lsn.to_be_bytes());
    b.extend_from_slice(prefix.as_bytes());
    b.push(0);
    b.extend_from_slice(&(body.len() as u32).to_be_bytes());
    b.extend_from_slice(body);
    b
}

fn loopback_policy() -> NetworkEndpointPolicy {
    NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    }
}

fn make_base_cfg(port: u16, slot: &str, pub_name: &str, tmp: &TempDir) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "testdb",
        "postgres",
        "secret",
        slot,
        pub_name,
        tmp.0.join(format!("{slot}.ck")),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = loopback_policy();
    cfg.flush_max_rows = 1;
    cfg.flush_interval = Duration::from_millis(20);
    cfg.status_interval = Duration::from_millis(50);
    cfg.socket_timeout = Duration::from_secs(5);
    cfg
}

// ============================================================================
// TEST 1: Spec-Complete `pgoutput` v1–v4 Binary Decoder + Adversarial Fuzzing
// ============================================================================

#[test]
fn test_01_pgoutput_v2_v3_v4_binary_decoder_and_fuzz_bounds() {
    // StreamStart / StreamStop / StreamCommit
    assert_eq!(
        decode_pgoutput(&enc_stream_start(77, true)).unwrap(),
        PgOutputMessage::StreamStart {
            xid: 77,
            first_segment: true
        }
    );
    assert_eq!(
        decode_pgoutput(&enc_stream_stop()).unwrap(),
        PgOutputMessage::StreamStop
    );
    assert_eq!(
        decode_pgoutput(&enc_stream_commit(77, 0x100, 0x200, 999)).unwrap(),
        PgOutputMessage::StreamCommit {
            xid: 77,
            flags: 0,
            commit_lsn: 0x100,
            end_lsn: 0x200,
            commit_ts_pg_us: 999
        }
    );
    // StreamAbort PG14-15 (9 bytes) vs PG16+ (25 bytes)
    assert_eq!(
        decode_pgoutput(&enc_stream_abort(77, 701, None)).unwrap(),
        PgOutputMessage::StreamAbort {
            xid: 77,
            subxid: 701,
            abort_lsn: None,
            abort_ts_pg_us: None
        }
    );
    assert_eq!(
        decode_pgoutput(&enc_stream_abort(77, 701, Some((0x333, 444)))).unwrap(),
        PgOutputMessage::StreamAbort {
            xid: 77,
            subxid: 701,
            abort_lsn: Some(0x333),
            abort_ts_pg_us: Some(444)
        }
    );
    // 2PC v3 messages
    assert_eq!(
        decode_pgoutput(&enc_begin_prepare(0x10, 0x20, 123, 55, "tx_alpha")).unwrap(),
        PgOutputMessage::BeginPrepare {
            prepare_lsn: 0x10,
            end_lsn: 0x20,
            prepare_ts_pg_us: 123,
            xid: 55,
            gid: "tx_alpha".into()
        }
    );
    assert_eq!(
        decode_pgoutput(&enc_prepare(0x10, 0x20, 123, 55, "tx_alpha")).unwrap(),
        PgOutputMessage::Prepare {
            flags: 0,
            prepare_lsn: 0x10,
            end_lsn: 0x20,
            prepare_ts_pg_us: 123,
            xid: 55,
            gid: "tx_alpha".into()
        }
    );
    assert_eq!(
        decode_pgoutput(&enc_commit_prepared(0x30, 0x40, 456, 55, "tx_alpha")).unwrap(),
        PgOutputMessage::CommitPrepared {
            flags: 0,
            commit_lsn: 0x30,
            end_lsn: 0x40,
            commit_ts_pg_us: 456,
            xid: 55,
            gid: "tx_alpha".into()
        }
    );
    assert_eq!(
        decode_pgoutput(&enc_rollback_prepared(0x20, 0x50, 123, 789, 55, "tx_alpha")).unwrap(),
        PgOutputMessage::RollbackPrepared {
            flags: 0,
            prepare_end_lsn: 0x20,
            rollback_end_lsn: 0x50,
            prepare_ts_pg_us: 123,
            rollback_ts_pg_us: 789,
            xid: 55,
            gid: "tx_alpha".into()
        }
    );
    assert_eq!(
        decode_pgoutput(&enc_stream_prepare(0x10, 0x25, 111, 88, "tx_stream_2pc")).unwrap(),
        PgOutputMessage::StreamPrepare {
            flags: 0,
            prepare_lsn: 0x10,
            end_lsn: 0x25,
            prepare_ts_pg_us: 111,
            xid: 88,
            gid: "tx_stream_2pc".into()
        }
    );

    // `in_stream == true` subxid prefix on Insert / Relation / Message
    let ins_stream = enc_insert(
        Some(9001),
        42,
        &[PgTupleCol::Text("1".into()), PgTupleCol::Text("ok".into())],
    );
    let (sx, msg) = decode_pgoutput_in_stream(&ins_stream, true).unwrap();
    assert_eq!(sx, Some(9001));
    assert!(matches!(msg, PgOutputMessage::Insert { rel_id: 42, .. }));

    let msg_stream = enc_message(Some(9002), 1, 0x999, PG_CDC_HEARTBEAT_PREFIX, b"hb");
    let (sx2, m2) = decode_pgoutput_in_stream(&msg_stream, true).unwrap();
    assert_eq!(sx2, Some(9002));
    assert!(matches!(m2, PgOutputMessage::Message { lsn: 0x999, .. }));

    // Truncated / malformed fuzzing across all new tags must never panic!
    for tag in *b"ScAbPKrpIUDMZ" {
        for cut in 0..8usize {
            let mut raw = vec![tag];
            raw.extend(std::iter::repeat_n(0xFFu8, cut));
            let _ = decode_pgoutput_in_stream(&raw, false);
            let _ = decode_pgoutput_in_stream(&raw, true);
        }
    }
}

// ============================================================================
// Helper: Spawn Programmable Mock PG Wire v3 Server
// ============================================================================

#[derive(Clone)]
struct MockTableSpec {
    schema: String,
    table: String,
    cols: Vec<(String, u32, bool)>,
    pks: Vec<String>,
    snapshot_rows: Vec<String>,
    /// Optional `(relkind, relation_bytes, block_size)` to enable parallel CTID snapshot chunks.
    ctid_pages: Option<(u64, u64)>,
}

fn spawn_mock_pg_server(
    tables: Vec<MockTableSpec>,
    wal_frames: Vec<Vec<u8>>,
    captured_start_repl: Arc<Mutex<Vec<String>>>,
    parallel_copy_queries: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    spawn_mock_pg_server_with_lsn(
        tables,
        wal_frames,
        captured_start_repl,
        parallel_copy_queries,
        stop,
        None,
    )
}

fn spawn_mock_pg_server_with_lsn(
    tables: Vec<MockTableSpec>,
    wal_frames: Vec<Vec<u8>>,
    captured_start_repl: Arc<Mutex<Vec<String>>>,
    parallel_copy_queries: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    current_wal_lsn: Option<Arc<AtomicU64>>,
) -> (u16, thread::JoinHandle<()>) {
    spawn_mock_pg_server_full(
        tables,
        wal_frames,
        captured_start_repl,
        parallel_copy_queries,
        stop,
        current_wal_lsn,
        None,
    )
}

/// Same mock as [`spawn_mock_pg_server_with_lsn`], optionally recording the `flush_lsn` of every
/// `StandbyStatusUpdate` (`'r'`) the client sends on the replication connection, in wire order.
fn spawn_mock_pg_server_full(
    tables: Vec<MockTableSpec>,
    wal_frames: Vec<Vec<u8>>,
    captured_start_repl: Arc<Mutex<Vec<String>>>,
    parallel_copy_queries: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    current_wal_lsn: Option<Arc<AtomicU64>>,
    captured_acks: Option<Arc<Mutex<Vec<u64>>>>,
) -> (u16, thread::JoinHandle<()>) {
    spawn_mock_pg_server_gated(
        tables,
        wal_frames,
        captured_start_repl,
        parallel_copy_queries,
        stop,
        current_wal_lsn,
        captured_acks,
        None,
    )
}

/// Same mock as [`spawn_mock_pg_server_full`]. With `wal_gate`, a replication session started
/// while the gate is `false` gets no WAL frames (only `CopyBoth`, then `CopyDone`), so a test can
/// take the snapshot, keep the checkpoint where it is, and deliver the scripted frames later.
#[allow(clippy::too_many_arguments)]
fn spawn_mock_pg_server_gated(
    tables: Vec<MockTableSpec>,
    wal_frames: Vec<Vec<u8>>,
    captured_start_repl: Arc<Mutex<Vec<String>>>,
    parallel_copy_queries: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    current_wal_lsn: Option<Arc<AtomicU64>>,
    captured_acks: Option<Arc<Mutex<Vec<u64>>>>,
    wal_gate: Option<Arc<AtomicBool>>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);

    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        let wal_shared = Arc::new(wal_frames);
        let tables_shared = Arc::new(tables);
        let slot_created = Arc::new(AtomicBool::new(false));
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let tables_c = Arc::clone(&tables_shared);
                    let wal_c = Arc::clone(&wal_shared);
                    let cap_c = Arc::clone(&captured_start_repl);
                    let par_c = Arc::clone(&parallel_copy_queries);
                    let slot_c = Arc::clone(&slot_created);
                    let wal_lsn_c = current_wal_lsn.clone();
                    let acks_c = captured_acks.clone();
                    let gate_c = wal_gate.clone();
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
                                if let Some(ref lsn_cell) = wal_lsn_c {
                                    let lsn_str = format_pg_lsn(lsn_cell.load(Ordering::Acquire));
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
                                        &[vec![Some("slot_a".into()), Some("reserved".into())]],
                                    );
                                } else {
                                    send_result_set(&mut stream, &["slot_name"], &[]);
                                }
                            } else if up.starts_with("CREATE_REPLICATION_SLOT") {
                                slot_c.store(true, Ordering::Release);
                                send_result_set(
                                    &mut stream,
                                    &["slot_name", "consistent_point", "snapshot_name", "output_plugin"],
                                    &[vec![
                                        Some("slot_a".into()),
                                        Some("0/1000".into()),
                                        Some("00000003-00000001-1".into()),
                                        Some("pgoutput".into()),
                                    ]],
                                );
                            } else if up.starts_with("BEGIN")
                                || up.starts_with("SET TRANSACTION SNAPSHOT")
                                || up.starts_with("COMMIT")
                                || up.starts_with("ROLLBACK")
                                || up.starts_with("CREATE PUBLICATION")
                            {
                                let _ = stream.write_all(&pg_command_complete("OK"));
                                let _ = stream.write_all(&pg_ready());
                                let _ = stream.flush();
                            } else if up.contains("PG_LOGICAL_EMIT_MESSAGE") {
                                send_result_set(
                                    &mut stream,
                                    &["pg_logical_emit_message"],
                                    &[vec![Some("0/9000".into())]],
                                );
                            } else if up.contains("TXID_CURRENT_SNAPSHOT") {
                                send_result_set(
                                    &mut stream,
                                    &["snap", "lsn"],
                                    &[vec![Some("1:1:".into()), Some("0/100".into())]],
                                );
                            } else if up.contains("PG_RELATION_SIZE") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("'{}'", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                if let Some((pages, blk)) = matched.ctid_pages {
                                    send_result_set(
                                        &mut stream,
                                        &["relkind", "pg_relation_size", "block_size"],
                                        &[vec![
                                            Some("r".into()),
                                            Some((pages * blk).to_string()),
                                            Some(blk.to_string()),
                                        ]],
                                    );
                                } else {
                                    send_result_set(
                                        &mut stream,
                                        &["relkind", "pg_relation_size", "block_size"],
                                        &[vec![Some("r".into()), Some("8192".into()), Some("8192".into())]],
                                    );
                                }
                            } else if up.contains("FROM PG_ATTRIBUTE") && !up.contains("PG_INDEX") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("'{}'", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                if up.contains("A.ATTNUM::BIGINT") && !up.contains("ATTTYPID") {
                                    // `fetch_live_pg_column_attnums` expects `(attname, attnum)`.
                                    // For `test_05` (`events_2026_01`) after streaming starts,
                                    // reflect the post-DROP/ADD live catalog (`legacy_col` dropped,
                                    // `extra` added as attnum 5) just like real PostgreSQL.
                                    let streaming = !cap_c.lock().unwrap().is_empty();
                                    let rows: Vec<Vec<Option<String>>> = if streaming
                                        && matched.table == "events_2026_01"
                                    {
                                        vec![
                                            vec![Some("id".into()), Some("1".into())],
                                            vec![Some("counter".into()), Some("2".into())],
                                            vec![Some("big_toast".into()), Some("4".into())],
                                            vec![Some("extra".into()), Some("5".into())],
                                        ]
                                    } else {
                                        matched
                                            .cols
                                            .iter()
                                            .enumerate()
                                            .map(|(i, (c, _, _))| {
                                                vec![Some(c.clone()), Some((i + 1).to_string())]
                                            })
                                            .collect()
                                    };
                                    send_result_set(&mut stream, &["attname", "attnum"], &rows);
                                } else {
                                    let streaming = !cap_c.lock().unwrap().is_empty();
                                    let rows: Vec<Vec<Option<String>>> = if streaming
                                        && matched.table == "events_2026_01"
                                    {
                                        // Post-DDL live catalog during TX 6 re-snapshot (`id` & `counter`
                                        // widened to int8, `legacy_col` dropped, `extra` added).
                                        vec![
                                            vec![Some("id".into()), Some("20".into()), Some("f".into()), Some("-1".into()), Some("1".into())],
                                            vec![Some("counter".into()), Some("20".into()), Some("t".into()), Some("-1".into()), Some("2".into())],
                                            vec![Some("big_toast".into()), Some("25".into()), Some("t".into()), Some("-1".into()), Some("4".into())],
                                            vec![Some("extra".into()), Some("25".into()), Some("t".into()), Some("-1".into()), Some("5".into())],
                                        ]
                                    } else {
                                        matched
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
                                                ]
                                            })
                                            .collect()
                                    };
                                    send_result_set(
                                        &mut stream,
                                        &["attname", "atttypid", "nullable", "atttypmod", "attnum"],
                                        &rows,
                                    );
                                }
                            } else if up.contains("FROM PG_INDEX") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("'{}'", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                let rows: Vec<Vec<Option<String>>> =
                                    matched.pks.iter().map(|p| vec![Some(p.clone())]).collect();
                                send_result_set(&mut stream, &["attname"], &rows);
                            } else if up.starts_with("COPY ") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("\"{}\"", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                if sql.contains("ctid >=") {
                                    par_c.lock().unwrap().push(sql.clone());
                                    // Parse `ctid >= '(S,0)'::tid` and optional `ctid < '(E,0)'::tid`
                                    let parse_page = |needle: &str| -> Option<usize> {
                                        let pos = sql.find(needle)?;
                                        let after = &sql[pos + needle.len()..];
                                        let comma = after.find(',')?;
                                        after[..comma].parse::<usize>().ok()
                                    };
                                    let s_pg = parse_page("ctid >= '(").unwrap_or(0);
                                    let e_pg = parse_page("ctid < '(");
                                    let total_pages =
                                        matched.ctid_pages.map(|(p, _)| p as usize).unwrap_or(1).max(1);
                                    let n = matched.snapshot_rows.len();
                                    let slice: Vec<String> = matched
                                        .snapshot_rows
                                        .iter()
                                        .enumerate()
                                        .filter(|(idx, _)| {
                                            let pg = (*idx * total_pages) / n.max(1);
                                            pg >= s_pg && e_pg.is_none_or(|e| pg < e)
                                        })
                                        .map(|(_, line)| line.clone())
                                        .collect();
                                    send_copy_out(&mut stream, matched.cols.len() as u16, &slice);
                                } else {
                                    let streaming = !cap_c.lock().unwrap().is_empty();
                                    if streaming && matched.table == "events_2026_01" {
                                        // Re-snapshot after non-coercible int4->int8 widening returns row 7
                                        // under the post-DDL 4-column schema (`id, counter, big_toast, extra`).
                                        let toast_val = "T".repeat(8192);
                                        let resnap_rows =
                                            vec![format!("7\t5\t{toast_val}\t\\N")];
                                        send_copy_out(&mut stream, 4, &resnap_rows);
                                    } else {
                                        send_copy_out(
                                            &mut stream,
                                            matched.cols.len() as u16,
                                            &matched.snapshot_rows,
                                        );
                                    }
                                }
                            } else if up.starts_with("SELECT COUNT(*)") {
                                let matched = tables_c
                                    .iter()
                                    .find(|t| sql.contains(&format!("\"{}\"", t.table)))
                                    .unwrap_or(&tables_c[0]);
                                send_result_set(
                                    &mut stream,
                                    &["count"],
                                    &[vec![Some(matched.snapshot_rows.len().to_string())]],
                                );
                            } else if up.starts_with("START_REPLICATION") {
                                cap_c.lock().unwrap().push(sql.clone());
                                let _ = stream.write_all(&pg_copy_both_response());
                                if gate_c.as_ref().is_none_or(|g| g.load(Ordering::Acquire)) {
                                    for f in wal_c.iter() {
                                        let _ = stream.write_all(f);
                                    }
                                }
                                // End stream cleanly with CopyDone after delivering frames, then drain
                                // client StandbyStatusUpdates until client closes/terminates (no TCP RST!).
                                let _ = stream.write_all(&pg_msg(b'c', &[]));
                                let _ = stream.flush();
                                if let Some(ref acks) = acks_c {
                                    // Parse frontend frames and record each StandbyStatusUpdate
                                    // flush_lsn (`'d'` + `'r'` + write(8) + flush(8) + apply(8) ..).
                                    loop {
                                        let mut hdr = [0u8; 5];
                                        if stream.read_exact(&mut hdr).is_err() {
                                            break;
                                        }
                                        let len =
                                            u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                                        if len < 4 {
                                            break;
                                        }
                                        let mut payload = vec![0u8; len - 4];
                                        if len > 4 && stream.read_exact(&mut payload).is_err() {
                                            break;
                                        }
                                        if hdr[0] == b'X' {
                                            break;
                                        }
                                        if hdr[0] == b'd' && payload.len() >= 17 && payload[0] == b'r' {
                                            let mut flush = [0u8; 8];
                                            flush.copy_from_slice(&payload[9..17]);
                                            acks.lock().unwrap().push(u64::from_be_bytes(flush));
                                        }
                                    }
                                } else {
                                    let mut drain = [0u8; 256];
                                    while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
                                }
                                break;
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

// ============================================================================
// TEST 2: Interleaved Streaming XIDs, Savepoint Subxid Rollback & 2PC Lifecycle
// ============================================================================

#[test]
fn test_02_streaming_interleaved_xids_savepoint_subxid_abort_and_2pc_lifecycle() {
    let tmp = TempDir::new("stream_2pc");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let rel_cols = [(true, "id", 20u32), (false, "val", 25u32)];
    let mut frames = Vec::new();
    let mut lsn = 0x2000u64;

    // 1. Interleaved streaming XIDs 101 (with aborted savepoint 1001!) and 102 (fully aborted)
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_start(101, true)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_relation(Some(101), 16384, "public", "items", &rel_cols),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            Some(101),
            16384,
            &[PgTupleCol::Text("1".into()), PgTupleCol::Text("keep_101_a".into())],
        ),
    ));
    lsn += 16;
    // Savepoint subxid=1001 inserts id=99 (will be rolled back!)
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            Some(1001),
            16384,
            &[PgTupleCol::Text("99".into()), PgTupleCol::Text("aborted_savepoint".into())],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_stop()));
    lsn += 16;

    // Interleaved XID 102 streams row id=200 then ABORTS completely!
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_start(102, true)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            Some(102),
            16384,
            &[PgTupleCol::Text("200".into()), PgTupleCol::Text("aborted_full_xid".into())],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_stop()));
    lsn += 16;

    // Partial savepoint abort on XID 101 (`subxid=1001 != xid=101`), full abort on XID 102
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_stream_abort(101, 1001, Some((lsn + 16, 1000))),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_stream_abort(102, 102, Some((lsn + 16, 1001))),
    ));
    lsn += 16;

    // XID 101 second segment + StreamCommit
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_start(101, false)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            Some(101),
            16384,
            &[PgTupleCol::Text("2".into()), PgTupleCol::Text("keep_101_b".into())],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_stop()));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 32,
        &enc_stream_commit(101, lsn, lsn + 32, 2000),
    ));
    lsn += 32;

    // 2. Streaming + 2PC (`StreamStart(103) .. StreamPrepare("gid_s2pc") .. CommitPrepared`)
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_start(103, true)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            Some(103),
            16384,
            &[PgTupleCol::Text("3".into()), PgTupleCol::Text("stream_2pc_ok".into())],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_stop()));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_stream_prepare(lsn, lsn + 16, 3000, 103, "gid_s2pc"),
    ));
    lsn += 16;

    // 3. Classic 2PC rollback (`gid_rb`) must NEVER leak!
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_begin_prepare(lsn, lsn + 16, 3100, 104, "gid_rb"),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            None,
            16384,
            &[PgTupleCol::Text("404".into()), PgTupleCol::Text("rolled_back_2pc".into())],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_prepare(lsn, lsn + 16, 3100, 104, "gid_rb"),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_rollback_prepared(lsn, lsn + 16, 3100, 3200, 104, "gid_rb"),
    ));
    lsn += 16;

    // Commit `gid_s2pc`
    frames.push(pg_xlog_data(
        lsn,
        lsn + 32,
        &enc_commit_prepared(lsn, lsn + 32, 3300, 103, "gid_s2pc"),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let cap_start = Arc::new(Mutex::new(Vec::new()));
    let par_q = Arc::new(Mutex::new(Vec::new()));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "items".into(),
            cols: vec![("id".into(), 20, false), ("val".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::clone(&cap_start),
        par_q,
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_v2_2pc", "tdb_pub", &tmp);
    cfg.pgoutput_proto_version = 4;
    cfg.pgoutput_streaming = true;
    cfg.pgoutput_two_phase = true;
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let _ = runner.run_single_session(&shutdown);

    stop.store(true, Ordering::Release);
    let _ = srv.join();

    // Verify START_REPLICATION negotiated proto_version '4', streaming 'on', two_phase 'true'!
    let start_cmd = cap_start.lock().unwrap()[0].clone();
    assert!(start_cmd.contains("proto_version '4'"), "got: {start_cmd}");
    assert!(start_cmd.contains("streaming 'on'"), "got: {start_cmd}");
    assert!(start_cmd.contains("two_phase 'true'"), "got: {start_cmd}");

    // Verify ONLY committed non-aborted rows (1, 2, 3) exist in TrajectDB!
    let res = db
        .query("SELECT id, val FROM items FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        res.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("keep_101_a".into())],
            vec![JsonValue::Int(2), JsonValue::String("keep_101_b".into())],
            vec![JsonValue::Int(3), JsonValue::String("stream_2pc_ok".into())],
        ]
    );
    let m = runner.metrics();
    assert_eq!(m.streamed_tx_committed_total.load(Ordering::Relaxed), 1);
    assert_eq!(m.streamed_tx_aborted_total.load(Ordering::Relaxed), 2);
    assert_eq!(m.two_phase_prepared_total.load(Ordering::Relaxed), 2);
    // Only `gid_s2pc` arrived as StreamPrepare; `gid_rb` was an ordinary Prepare.
    assert_eq!(m.stream_prepared_total.load(Ordering::Relaxed), 1);
    assert_eq!(m.two_phase_committed_total.load(Ordering::Relaxed), 1);
    assert_eq!(m.two_phase_rolled_back_total.load(Ordering::Relaxed), 1);
}

// ============================================================================
// TEST 3: Streaming-Chunk KMS-Encrypted CRC32C Spill-to-Disk Transaction Buffer
// ============================================================================

#[test]
fn test_03_kms_encrypted_crc32c_tx_spill_to_disk_commit_and_abort() {
    let tmp = TempDir::new("spill_kms");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let kr = Arc::new(KeyRing::new(1, derive_key_from_secret("alien-cdc-spill-master-key")));

    let rel_cols = [(true, "id", 20u32), (false, "payload", 25u32)];
    let mut frames = Vec::new();
    let mut lsn = 0x2000u64;

    // Giant TX xid=501 (120 rows * 256B = ~30 KiB >> 1024B spill threshold) with aborted savepoint 5001!
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_start(501, true)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_relation(Some(501), 16385, "public", "big_tx", &rel_cols),
    ));
    lsn += 16;
    let blob = "X".repeat(200);
    for i in 1..=100i64 {
        frames.push(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_insert(
                Some(501),
                16385,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text(format!("row_{i}_{blob}")),
                ],
            ),
        ));
        lsn += 16;
    }
    for i in 1001..=1020i64 {
        frames.push(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_insert(
                Some(5001),
                16385,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text(format!("aborted_{i}_{blob}")),
                ],
            ),
        ));
        lsn += 16;
    }
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_stop()));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_abort(501, 5001, None)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 32,
        &enc_stream_commit(501, lsn, lsn + 32, 5000),
    ));
    lsn += 32;

    // Second spilled TX xid=502 that aborts completely -> spill file must be deleted cleanly!
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_start(502, true)));
    lsn += 16;
    for i in 2001..=2030i64 {
        frames.push(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_insert(
                Some(502),
                16385,
                &[PgTupleCol::Text(i.to_string()), PgTupleCol::Text(blob.clone())],
            ),
        ));
        lsn += 16;
    }
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_stop()));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_stream_abort(502, 502, None)));

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "big_tx".into(),
            cols: vec![("id".into(), 20, false), ("payload".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_spill", "tdb_pub", &tmp);
    cfg.pgoutput_streaming = true;
    cfg.tx_spill_threshold_bytes = Some(1024);
    cfg.key_ring = Some(kr);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    let m = runner.metrics();
    assert!(
        m.tx_spills_total.load(Ordering::Relaxed) >= 2,
        "expected >= 2 spilled TXs, got {}",
        m.tx_spills_total.load(Ordering::Relaxed)
    );
    assert!(m.tx_spill_bytes_total.load(Ordering::Relaxed) > 10_000);

    let cnt = db
        .query("SELECT COUNT(*), MIN(id), MAX(id) FROM big_tx FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(100));
    assert_eq!(cnt.rows[0][1], JsonValue::Int(1));
    assert_eq!(cnt.rows[0][2], JsonValue::Int(100));

    // Verify ZERO leaked `.spill.*.tmp` files remain on disk!
    let leaked: Vec<_> = std::fs::read_dir(&tmp.0)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".spill."))
        .collect();
    assert!(leaked.is_empty(), "leaked spill files found: {leaked:?}");
}

// ============================================================================
// TEST 4: Parallel Multi-Worker CTID `EXPORT_SNAPSHOT` + Zero-Gap WAL Handoff
// ============================================================================

#[test]
fn test_04_parallel_ctid_partitioned_export_snapshot_and_zero_gap_handoff() {
    // Exhaustive `compute_ctid_ranges` mathematical partition invariants
    for total in [0u64, 1, 3, 15, 16, 17, 100, 10_000] {
        for w in 1..=8usize {
            let ranges = compute_ctid_ranges(total, w);
            assert!(!ranges.is_empty());
            assert_eq!(ranges[0].0, 0);
            assert_eq!(ranges.last().unwrap().1, None);
            for win in ranges.windows(2) {
                assert_eq!(win[0].1, Some(win[1].0));
                assert!(win[0].0 < win[1].0);
            }
        }
    }

    let tmp = TempDir::new("par_snap");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let snap_rows: Vec<String> = (1..=400).map(|i| format!("{i}\tsnap_v_{i}")).collect();
    let rel_cols = [(true, "id", 20u32), (false, "name", 25u32)];
    let wal_frames = vec![
        pg_xlog_data(0x2000, 0x2010, &enc_begin(0x2050, 6000, 10)),
        pg_xlog_data(
            0x2010,
            0x2020,
            &enc_relation(None, 16386, "public", "users_par", &rel_cols),
        ),
        pg_xlog_data(
            0x2020,
            0x2030,
            &enc_update(
                None,
                16386,
                None,
                &[
                    PgTupleCol::Text("1".into()),
                    PgTupleCol::Text("updated_post_snap".into()),
                ],
            ),
        ),
        pg_xlog_data(
            0x2030,
            0x2040,
            &enc_delete(None, 16386, &[PgTupleCol::Text("400".into()), PgTupleCol::Null]),
        ),
        pg_xlog_data(0x2040, 0x2050, &enc_commit(0x2040, 0x2050, 6000)),
    ];

    let stop = Arc::new(AtomicBool::new(false));
    let par_queries = Arc::new(Mutex::new(Vec::new()));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "users_par".into(),
            cols: vec![("id".into(), 20, false), ("name".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: Some((80, 8192)), // 80 pages -> 4 parallel chunks of 20 pages each!
        }],
        wal_frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&par_queries),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_par", "tdb_pub", &tmp);
    cfg.snapshot_parallelism = 4;
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert_eq!(par_queries.lock().unwrap().len(), 4);
    assert_eq!(
        runner
            .metrics()
            .snapshot_parallel_chunks_total
            .load(Ordering::Relaxed),
        4
    );
    assert_eq!(runner.metrics().snapshot_rows_total.load(Ordering::Relaxed), 400);

    let cnt = db
        .query("SELECT COUNT(*) FROM users_par FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(399)); // 400 snap - 1 deleted
    let r1 = db
        .query("SELECT name FROM users_par FINAL WHERE id = 1")
        .unwrap();
    assert_eq!(r1.rows[0][0], JsonValue::String("updated_post_snap".into()));
}

// ============================================================================
// TEST 5: ToastRowCache O(1) Hits, Online DROP COLUMN / Type Widening & Partition Routing
// ============================================================================

struct CountingSink {
    inner: LocalTrajectDbSink,
    pk_fetches: AtomicUsize,
}

impl PgCdcSink for CountingSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }
    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }
    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.pk_fetches.fetch_add(1, Ordering::Relaxed);
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }
    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }
}

#[test]
fn test_05_toast_row_cache_hits_drop_column_type_widening_and_partition_routing() {
    let tmp = TempDir::new("toast_evo_route");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let csink = Arc::new(CountingSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        pk_fetches: AtomicUsize::new(0),
    });
    let sink: Arc<dyn PgCdcSink> = csink.clone();

    let rel_v1 = [
        (true, "id", 23u32), // int4
        (false, "counter", 23u32),
        (false, "legacy_col", 25u32),
        (false, "big_toast", 25u32),
    ];
    // Schema evolution v2: `id`/`counter` widened int4(23)->int8(20), `legacy_col` DROPPED, `extra` ADDED!
    let rel_v2 = [
        (true, "id", 20u32),
        (false, "counter", 20u32),
        (false, "big_toast", 25u32),
        (false, "extra", 25u32),
    ];
    let toast_val = "T".repeat(8192);
    let mut frames = Vec::new();
    let mut lsn = 0x2000u64;

    // TX 1: Insert row id=7 with 8 KiB TOAST payload into child partition `events_2026_01`
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_begin(lsn + 64, 1000, 1)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_relation(None, 16390, "public", "events_2026_01", &rel_v1),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_insert(
            None,
            16390,
            &[
                PgTupleCol::Text("7".into()),
                PgTupleCol::Text("1".into()),
                PgTupleCol::Text("old_leg".into()),
                PgTupleCol::Text(toast_val.clone()),
            ],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_commit(lsn, lsn + 16, 1000)));
    lsn += 16;

    // TX 2..5: 4 separate committed UPDATEs with `'u'` UnchangedToast -> ALL must hit ToastRowCache (0 sink SQL fetches!)
    for step in 2..=5 {
        frames.push(pg_xlog_data(lsn, lsn + 16, &enc_begin(lsn + 48, 2000 + step, step as u32)));
        lsn += 16;
        frames.push(pg_xlog_data(
            lsn,
            lsn + 16,
            &enc_update(
                None,
                16390,
                None,
                &[
                    PgTupleCol::Text("7".into()),
                    PgTupleCol::Text(step.to_string()),
                    PgTupleCol::Text("old_leg".into()),
                    PgTupleCol::UnchangedToast,
                ],
            ),
        ));
        lsn += 16;
        frames.push(pg_xlog_data(lsn, lsn + 16, &enc_commit(lsn, lsn + 16, 2000 + step)));
        lsn += 16;
    }

    // TX 6: Online DROP COLUMN + ADD COLUMN + int4->int8 widening + `'u'` TOAST update!
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_begin(lsn + 64, 3000, 6)));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_relation(None, 16390, "public", "events_2026_01", &rel_v2),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(
        lsn,
        lsn + 16,
        &enc_update(
            None,
            16390,
            None,
            &[
                PgTupleCol::Text("7".into()),
                PgTupleCol::Text("9000000000".into()), // > i32::MAX (widened to int8!)
                PgTupleCol::UnchangedToast,
                PgTupleCol::Text("brand_new_col".into()),
            ],
        ),
    ));
    lsn += 16;
    frames.push(pg_xlog_data(lsn, lsn + 16, &enc_commit(lsn, lsn + 16, 3000)));

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "events_2026_01".into(),
            cols: vec![
                ("id".into(), 23, false),
                ("counter".into(), 23, true),
                ("legacy_col".into(), 25, true),
                ("big_toast".into(), 25, true),
            ],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_toast_evo", "tdb_pub", &tmp);
    // Partition-to-root routing: `public.events_2026_01` -> unified `events` table!
    cfg.table_route_overrides
        .insert("public.events_2026_01".into(), "events".into());
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    // TX 2..5 (4 pre-retype unchanged TOAST updates) hit ToastRowCache with 0 sink fetches;
    // TX 6's non-coercible int4->int8 retype triggers TRUNCATE + re-snapshot and unconditionally
    // invalidates ToastRowCache so TX 6 hydrates cleanly via 1 sink fetch from the re-snapshotted row.
    assert_eq!(csink.pk_fetches.load(Ordering::Relaxed), 1);
    assert_eq!(runner.metrics().toast_cache_hits_total.load(Ordering::Relaxed), 4);
    assert!(runner.metrics().schema_evolutions_total.load(Ordering::Relaxed) >= 4);

    let res = db
        .query("SELECT id, counter, big_toast, extra FROM events FINAL WHERE id = 7")
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], JsonValue::Int(7));
    assert_eq!(res.rows[0][1], JsonValue::Int(9_000_000_000));
    assert_eq!(res.rows[0][2], JsonValue::String(toast_val));
    assert_eq!(res.rows[0][3], JsonValue::String("brand_new_col".into()));
}

// ============================================================================
// TEST 6: Idle-Slot Heartbeat, Hard Lag Circuit Breaker & Poison-Pill DLQ
// ============================================================================

#[test]
fn test_06_idle_slot_heartbeat_slot_lag_circuit_breaker_and_dlq_poison_pill() {
    // Part A: Idle heartbeat advances LSN + DLQ isolates poison-pill NULL PK row without losing healthy rows!
    let tmp = TempDir::new("hb_dlq");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let rel_cols = [(true, "id", 20u32), (false, "v", 25u32)];

    let frames = vec![
        // Non-transactional heartbeat message on idle stream advances LSN from 0x1000 -> 0x4000!
        pg_xlog_data(
            0x4000,
            0x4000,
            &enc_message(None, 0, 0x4000, PG_CDC_HEARTBEAT_PREFIX, b"slot_hb_dlq"),
        ),
        // TX with 1 poison-pill row (NULL PK!) + 1 valid row (id=42)
        pg_xlog_data(0x5000, 0x5010, &enc_begin(0x5060, 1000, 1)),
        pg_xlog_data(
            0x5010,
            0x5020,
            &enc_relation(None, 16391, "public", "dlq_src", &rel_cols),
        ),
        pg_xlog_data(
            0x5020,
            0x5030,
            &enc_insert(
                None,
                16391,
                &[PgTupleCol::Null, PgTupleCol::Text("poison_null_pk".into())],
            ),
        ),
        pg_xlog_data(
            0x5030,
            0x5040,
            &enc_insert(
                None,
                16391,
                &[PgTupleCol::Text("42".into()), PgTupleCol::Text("healthy_row".into())],
            ),
        ),
        pg_xlog_data(0x5050, 0x5060, &enc_commit(0x5050, 0x5060, 1000)),
    ];

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "dlq_src".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_hb_dlq", "tdb_pub", &tmp);
    cfg.pgoutput_messages = true;
    cfg.error_policy = PgCdcErrorPolicy::DeadLetter {
        table_name: DEFAULT_PG_CDC_DLQ_TABLE.into(),
    };
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert_eq!(runner.metrics().heartbeats_received_total.load(Ordering::Relaxed), 1);
    assert_eq!(runner.metrics().dlq_rows_total.load(Ordering::Relaxed), 1);
    assert_eq!(runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn, 0x5060);

    // Healthy row landed in target table; poison-pill landed in queryable DLQ table!
    let ok_rows = db
        .query("SELECT id, v FROM dlq_src FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(
        ok_rows.rows,
        vec![vec![JsonValue::Int(42), JsonValue::String("healthy_row".into())]]
    );
    let dlq_rows = db
        .query(&format!("SELECT source_table, op, error FROM {DEFAULT_PG_CDC_DLQ_TABLE}"))
        .unwrap();
    assert_eq!(dlq_rows.rows.len(), 1);
    assert_eq!(dlq_rows.rows[0][0], JsonValue::String("public.dlq_src".into()));
    assert_eq!(dlq_rows.rows[0][1], JsonValue::String("INSERT".into()));

    // Part B: Hard WAL slot-lag circuit breaker trips cleanly when server WAL surges past cap!
    let tmp2 = TempDir::new("lag_breaker");
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(tmp2.0.join("db"))).unwrap());
    let sink2: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db2)));
    let stop2 = Arc::new(AtomicBool::new(false));
    let (port2, srv2) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "dlq_src".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        vec![pg_keepalive(0x1000 + 50_000_000, true)],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop2),
    );
    let mut cfg2 = make_base_cfg(port2, "slot_lag", "tdb_pub", &tmp2);
    cfg2.max_slot_lag_hard_abort_bytes = Some(10_000_000); // 10 MB hard ceiling < 50 MB lag!
    let runner2 = PgMirrorRunner::new(cfg2, sink2).unwrap();
    let res2 = runner2.run_single_session(&AtomicBool::new(false));
    stop2.store(true, Ordering::Release);
    let _ = srv2.join();
    let err2 = res2
        .expect_err("expected hard slot-lag circuit breaker error")
        .to_string();
    assert!(
        err2.contains("slot still retains WAL") && !err2.contains("protect primary pg_wal"),
        "breaker error must say the slot keeps WAL, got: {err2}"
    );
    assert!(runner2.metrics().lag_alert_active.load(Ordering::Acquire));
}

// ============================================================================
// TEST 7: 256-bit Cryptographic Deep Parity Drift Detection & Surgical Auto-Heal
// ============================================================================

#[test]
fn test_07_cryptographic_256bit_deep_parity_drift_detection_and_surgical_auto_heal() {
    // Verify order-independence of `PgRowSetDigest`
    let mut d1 = PgRowSetDigest::default();
    let mut d2 = PgRowSetDigest::default();
    for (pk, v) in [("[1]", "a"), ("[2]", "b"), ("[3]", "c")] {
        d1.add_row(pk, v);
    }
    for (pk, v) in [("[3]", "c"), ("[1]", "a"), ("[2]", "b")] {
        d2.add_row(pk, v);
    }
    assert_eq!(d1, d2);
    assert_eq!(d1.to_hex(), d2.to_hex());

    let tmp = TempDir::new("deep_parity_heal");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let snap_rows: Vec<String> = (1..=50)
        .map(|i| format!("{i}\tamount_{i}\t{}", i * 100))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let cfg = make_base_cfg(port, "slot_parity", "tdb_pub", &tmp);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));

    // 1. Clean post-snapshot state -> 100% cryptographic parity!
    let clean = runner.verify_parity_deep().unwrap();
    assert_eq!(clean.len(), 1);
    assert!(clean[0].matched);
    assert_eq!(clean[0].pg_row_count, 50);
    assert_eq!(clean[0].pg_digest_hex, clean[0].trajectdb_digest_hex);

    // 2. Inject 3 stealth corruptions into TrajectDB while keeping COUNT(*) == 50!
    //    - Corrupt column `cents` on PK=10 (1000 -> 1001, 1-bit silent value drift!)
    //    - Tombstone PK=20 (missing in TrajectDB)
    //    - Insert phantom PK=999 (extra in TrajectDB -> total live count stays 50 == 50!)
    let corrupt_ver = 0x1000i64; // > snapshot version (0x0FFF)
    let mut r10: CustomRow = BTreeMap::new();
    r10.insert("id".into(), JsonValue::Int(10));
    r10.insert("memo".into(), JsonValue::String("amount_10".into()));
    r10.insert("cents".into(), JsonValue::Int(1001));
    r10.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    r10.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    r10.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));

    let mut r20_del: CustomRow = BTreeMap::new();
    r20_del.insert("id".into(), JsonValue::Int(20));
    r20_del.insert("memo".into(), JsonValue::Null);
    r20_del.insert("cents".into(), JsonValue::Int(0));
    r20_del.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    r20_del.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
    r20_del.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));

    let mut r999: CustomRow = BTreeMap::new();
    r999.insert("id".into(), JsonValue::Int(999));
    r999.insert("memo".into(), JsonValue::String("phantom".into()));
    r999.insert("cents".into(), JsonValue::Int(99999));
    r999.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    r999.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    r999.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));

    db.insert_custom_rows("ledger", vec![r10, r20_del, r999]).unwrap();

    // Naive COUNT(*) parity is completely blind (`50 == 50`)!
    let naive = runner.verify_parity().unwrap();
    assert!(naive[0].matched, "COUNT(*) stays 50 == 50 despite 3 stealth corruptions");

    // Cryptographic 256-bit deep parity pinpoints ALL THREE exact diverging PKs!
    let drifted = runner.verify_parity_deep().unwrap();
    assert!(!drifted[0].matched);
    assert_ne!(drifted[0].pg_digest_hex, drifted[0].trajectdb_digest_hex);
    assert_eq!(drifted[0].mismatched_pks, vec!["[10]".to_string()]);
    assert_eq!(drifted[0].missing_in_trajectdb, vec!["[20]".to_string()]);
    assert_eq!(drifted[0].extra_in_trajectdb, vec!["[999]".to_string()]);

    // 3. Surgical auto-heal repairs ONLY those 3 PKs -> 100% cryptographic parity restored!
    let healed = runner.heal_table_drift(&drifted[0]).unwrap();
    assert_eq!(healed, 3);

    let after_heal = runner.verify_parity_deep().unwrap();
    assert!(after_heal[0].matched, "got: {:?}", after_heal[0]);
    assert_eq!(after_heal[0].pg_digest_hex, after_heal[0].trajectdb_digest_hex);
    assert!(after_heal[0].missing_in_trajectdb.is_empty());
    assert!(after_heal[0].extra_in_trajectdb.is_empty());
    assert!(after_heal[0].mismatched_pks.is_empty());

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// TEST 8 (TRA-29): `heal_table_drift` MUST NOT tombstone live PG rows listed
//                  as `extra_in_trajectdb` in a stale/racy report
// ============================================================================

#[test]
fn test_08_tra29_heal_never_tombstones_live_extra_pk() {
    let tmp = TempDir::new("tra29_stale_extra");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let snap_rows: Vec<String> = (1..=50)
        .map(|i| format!("{i}\tamount_{i}\t{}", i * 100))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let cfg = make_base_cfg(port, "slot_tra29_stale", "tdb_pub", &tmp);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));

    let clean = runner.verify_parity_deep().unwrap();
    assert_eq!(clean.len(), 1);
    assert!(clean[0].matched);
    let ck_now = runner.checkpoint_snapshot().unwrap();
    assert!(ck_now.confirmed_flush_lsn > 1);
    assert_eq!(clean[0].confirmed_flush_lsn, ck_now.confirmed_flush_lsn);
    assert!(clean[0].caught_up);

    // 1. Construct a report claiming live PK 7 is `extra_in_trajectdb` (pg_read_lsn == 0 mock).
    let stale = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        ..clean[0].clone()
    };
    let healed = runner
        .heal_table_drift(&stale)
        .expect("TRA-29: heal_table_drift must succeed and re-verify live PK against PG");
    assert_eq!(healed, 1, "expected 1 re-verified upsert for live PK 7");

    // 2. Forward-progress heal (`ck.confirmed_flush_lsn > report.pg_read_lsn >= report.confirmed_flush_lsn`
    //    with `caught_up == true`) MUST SUCCEED (normal WAL advancement must not block healing!).
    let forward_progress = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        pg_read_lsn: ck_now.confirmed_flush_lsn - 1,
        confirmed_flush_lsn: ck_now.confirmed_flush_lsn - 1,
        caught_up: true,
        ..clean[0].clone()
    };
    let healed_fwd = runner
        .heal_table_drift(&forward_progress)
        .expect("TRA-29: forward-progress caught-up report must be allowed to heal");
    assert_eq!(healed_fwd, 1);

    // 3a. One-shot lagging checkpoint (`pg_read_lsn > ck`, `!caught_up`, checkpoint has NOT moved
    //     ahead of `pg_read_lsn`) MUST SUCCEED and re-verify live PK 7 against PostgreSQL!
    let lagging_one_shot = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        pg_read_lsn: ck_now.confirmed_flush_lsn + 100,
        confirmed_flush_lsn: ck_now.confirmed_flush_lsn,
        caught_up: false,
        ..clean[0].clone()
    };
    let healed_lagging = runner
        .heal_table_drift(&lagging_one_shot)
        .expect("one-shot lagging report must heal safely via live PG re-verification");
    assert_eq!(healed_lagging, 1);

    // 3b. Stale uncaught-up report whose checkpoint has NOW moved ahead of `report.pg_read_lsn`
    //     (`ck > pg_read_lsn` with `!caught_up`) MUST be rejected with InvalidArgument!
    let stale_uncaught_up = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        pg_read_lsn: ck_now.confirmed_flush_lsn - 10,
        confirmed_flush_lsn: ck_now.confirmed_flush_lsn - 50,
        caught_up: false,
        ..clean[0].clone()
    };
    let uncaught_err = runner
        .heal_table_drift(&stale_uncaught_up)
        .expect_err("stale uncaught-up report superseded by checkpoint must be rejected");
    assert!(
        matches!(uncaught_err, trajectdb::error::DbError::InvalidArgument(_))
            && uncaught_err.to_string().contains("stale"),
        "expected InvalidArgument stale error, got: {uncaught_err:?}"
    );

    // 4. Checkpoint rollback (`ck.confirmed_flush_lsn < report.confirmed_flush_lsn`) MUST be
    //    rejected with InvalidArgument!
    let rolled_back = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        pg_read_lsn: ck_now.confirmed_flush_lsn,
        confirmed_flush_lsn: ck_now.confirmed_flush_lsn + 64,
        caught_up: true,
        ..clean[0].clone()
    };
    let rollback_err = runner
        .heal_table_drift(&rolled_back)
        .expect_err("TRA-29: heal_table_drift must reject checkpoint rollback");
    assert!(
        matches!(rollback_err, trajectdb::error::DbError::InvalidArgument(_))
            && rollback_err.to_string().contains("rolled back"),
        "expected InvalidArgument rollback error, got: {rollback_err:?}"
    );

    // PK 7 MUST remain live in TrajectDB with exact PG values ("amount_7", 700).
    let res = db
        .query("SELECT id, memo, cents FROM ledger FINAL WHERE id = 7 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(
        res.rows.len(),
        1,
        "TRA-29: heal_table_drift must NOT tombstone live PG row id=7 (got {:?})",
        res.rows
    );
    assert_eq!(res.rows[0][1], JsonValue::String("amount_7".into()));
    assert_eq!(res.rows[0][2], JsonValue::Int(700));

    let after = runner.verify_parity_deep().unwrap();
    assert!(
        after[0].matched,
        "TRA-29: post-heal verify_parity_deep must match (got {:?})",
        after[0]
    );

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// TESTS 8b-8c: repeated drift repairs while the checkpoint stays at one position
//              each use a higher version, up to the repair window, then refuse
// ============================================================================

/// The 50-row `public.ledger` mock table shared by tests 8b and 8c.
fn heal_window_ledger_mock(stop: &Arc<AtomicBool>) -> (u16, thread::JoinHandle<()>) {
    let snap_rows: Vec<String> = (1..=50)
        .map(|i| format!("{i}\tamount_{i}\t{}", i * 100))
        .collect();
    spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(stop),
    )
}

/// A stored `ledger` row for `id` at `version`, deleted or live.
fn heal_window_ledger_row(id: i64, version: i64, deleted: bool) -> CustomRow {
    let mut row: CustomRow = BTreeMap::new();
    row.insert("id".into(), JsonValue::Int(id));
    row.insert("memo".into(), JsonValue::Null);
    row.insert("cents".into(), JsonValue::Int(0));
    row.insert("_peerdb_version".into(), JsonValue::Int(version));
    row.insert("_peerdb_is_deleted".into(), JsonValue::Int(i64::from(deleted)));
    row.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));
    row
}

/// Version of the live `ledger` row for `id`, if it is live.
fn heal_window_live_version(db: &TrajectDb, id: i64) -> Option<JsonValue> {
    let res = db
        .query(&format!(
            "SELECT _peerdb_version FROM ledger FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
        ))
        .unwrap();
    res.rows.first().and_then(|r| r.first()).cloned()
}

/// Local sink without stored-version reads (`max_stored_version_in_range` keeps its default),
/// like the HTTP sink: repairs then rely on the local repair record beside the checkpoint.
struct NoStoredVersionSink {
    inner: LocalTrajectDbSink,
}

impl PgCdcSink for NoStoredVersionSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }
}

#[test]
fn test_08b_repeated_heal_at_frozen_checkpoint_outranks_earlier_heal_tombstone() {
    let tmp = TempDir::new("heal_window_tombstone");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = heal_window_ledger_mock(&stop);

    let cfg = make_base_cfg(port, "slot_heal_window_tomb", "tdb_pub", &tmp);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    let clean = runner.verify_parity_deep().unwrap();
    assert_eq!(clean.len(), 1);
    assert!(clean[0].matched, "got {:?}", clean[0]);
    let cfl = runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn as i64;
    assert!(cfl > 1);

    // An earlier repair at this checkpoint position tombstoned PK 7 at cfl + 1, when PostgreSQL
    // had no such row. PostgreSQL has the row again and the checkpoint has not moved.
    db.insert_custom_rows("ledger", vec![heal_window_ledger_row(7, cfl + 1, true)])
        .unwrap();
    let drifted = runner.verify_parity_deep().unwrap();
    assert_eq!(drifted[0].missing_in_trajectdb, vec!["[7]".to_string()]);

    // The new repair must outrank that tombstone. At the same version the tombstone would win.
    let healed = runner.heal_table_drift(&drifted[0]).unwrap();
    assert_eq!(healed, 1);
    let res = db
        .query("SELECT memo, cents, _peerdb_version FROM ledger FINAL WHERE id = 7 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(res.rows.len(), 1, "repaired PK 7 must be live (got {:?})", res.rows);
    assert_eq!(res.rows[0][0], JsonValue::String("amount_7".into()));
    assert_eq!(res.rows[0][1], JsonValue::Int(700));
    assert_eq!(res.rows[0][2], JsonValue::Int(cfl + 2));
    let after = runner.verify_parity_deep().unwrap();
    assert!(after[0].matched, "got {:?}", after[0]);

    // A stored row at the top of the repair window (cfl + 16) leaves no version for another
    // repair at this position: the repair is refused and writes nothing.
    db.insert_custom_rows("ledger", vec![heal_window_ledger_row(4242, cfl + 16, true)])
        .unwrap();
    let report = PgDeepParityReport {
        matched: false,
        mismatched_pks: vec!["[7]".into()],
        ..clean[0].clone()
    };
    let err = runner
        .heal_table_drift(&report)
        .expect_err("a repair past the version window must be refused");
    assert!(
        matches!(err, trajectdb::error::DbError::InvalidArgument(_))
            && err.to_string().contains("resume the mirror"),
        "expected the repair window refusal, got: {err:?}"
    );
    assert_eq!(heal_window_live_version(&db, 7), Some(JsonValue::Int(cfl + 2)));

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

#[test]
fn test_08c_repair_record_orders_repeated_heals_without_stored_version_reads() {
    let tmp = TempDir::new("heal_window_record");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(NoStoredVersionSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = heal_window_ledger_mock(&stop);

    let cfg = make_base_cfg(port, "slot_heal_window_rec", "tdb_pub", &tmp);
    let record_path = tmp.0.join("slot_heal_window_rec.ck.heal");
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    let clean = runner.verify_parity_deep().unwrap();
    assert!(clean[0].matched, "got {:?}", clean[0]);
    let cfl = runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn as i64;
    assert!(!record_path.exists(), "no repair record before the first repair");

    // Sixteen repairs of PK 7 at one checkpoint position take cfl + 1 ..= cfl + 16 in order.
    let report = PgDeepParityReport {
        matched: false,
        mismatched_pks: vec!["[7]".into()],
        ..clean[0].clone()
    };
    for k in 1..=16i64 {
        let healed = runner
            .heal_table_drift(&report)
            .unwrap_or_else(|e| panic!("repair {k} at one checkpoint position failed: {e}"));
        assert_eq!(healed, 1);
        assert_eq!(
            heal_window_live_version(&db, 7),
            Some(JsonValue::Int(cfl + k)),
            "repair {k} must use version cfl + {k}"
        );
    }
    assert!(record_path.is_file(), "repairs must keep a record beside the checkpoint");

    // The 17th repair at the same position is refused and changes nothing.
    let err = runner
        .heal_table_drift(&report)
        .expect_err("the 17th repair at one checkpoint position must be refused");
    assert!(
        matches!(err, trajectdb::error::DbError::InvalidArgument(_))
            && err.to_string().contains("resume the mirror"),
        "expected the repair window refusal, got: {err:?}"
    );
    assert_eq!(heal_window_live_version(&db, 7), Some(JsonValue::Int(cfl + 16)));

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

/// Twenty destination tables repaired at one checkpoint position each get their own version
/// window: every table's first repair takes `cfl + 1` and its second `cfl + 2`. With one window
/// shared by every table, the 17th repair would be refused and the rest of the run would stop.
#[test]
fn test_08d_each_destination_table_has_its_own_repair_window() {
    let tmp = TempDir::new("heal_window_per_table");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(NoStoredVersionSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
    });
    let tables: Vec<MockTableSpec> = (0..20)
        .map(|t| MockTableSpec {
            schema: "public".into(),
            table: format!("heal_t{t:02}"),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: (1..=3)
                .map(|i| format!("{i}\tmemo_{t}_{i}\t{}", i * 10))
                .collect(),
            ctid_pages: None,
        })
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        tables,
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let cfg = make_base_cfg(port, "slot_heal_window_tables", "tdb_pub", &tmp);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    let clean = runner.verify_parity_deep().unwrap();
    assert_eq!(clean.len(), 20);
    assert!(clean.iter().all(|r| r.matched), "got {clean:?}");
    let cfl = runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn as i64;

    let live_version = |table: &str| -> Option<JsonValue> {
        db.query(&format!(
            "SELECT _peerdb_version FROM {table} FINAL WHERE id = 1 AND _peerdb_is_deleted = 0"
        ))
        .unwrap()
        .rows
        .first()
        .and_then(|r| r.first())
        .cloned()
    };
    for pass in 1..=2i64 {
        for rep in &clean {
            let report = PgDeepParityReport {
                matched: false,
                mismatched_pks: vec!["[1]".into()],
                ..rep.clone()
            };
            let healed = runner.heal_table_drift(&report).unwrap_or_else(|e| {
                panic!(
                    "repair {pass} of {} at one checkpoint position failed: {e}",
                    rep.target_table
                )
            });
            assert_eq!(healed, 1);
            assert_eq!(
                live_version(rep.target_table.as_str()),
                Some(JsonValue::Int(cfl + pass)),
                "repair {pass} of {} must use version cfl + {pass}",
                rep.target_table
            );
        }
    }

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

/// Two runners with different local checkpoint directories share one object store, as one-shot
/// `--target-url` runs on two hosts do. The sink cannot read stored versions, so only the repair
/// records order the repairs: the second host reads the record object the first host wrote and
/// uses the next version.
#[test]
fn test_08e_repair_record_object_orders_repairs_across_checkpoint_directories() {
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

    let tmp = TempDir::new("heal_window_object_store");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink = || -> Arc<dyn PgCdcSink> {
        Arc::new(NoStoredVersionSink {
            inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        })
    };
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = heal_window_ledger_mock(&stop);

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let remote = (
        Arc::clone(&store),
        "pg_mirror/slot_heal_window_obj.pgcd".to_string(),
    );
    let mut cfg_a = make_base_cfg(port, "slot_heal_window_obj", "tdb_pub", &tmp);
    cfg_a.checkpoint_object_store = Some(remote.clone());
    let runner_a = PgMirrorRunner::new(cfg_a.clone(), sink()).unwrap();
    let _ = runner_a.run_single_session(&AtomicBool::new(false));
    let clean = runner_a.verify_parity_deep().unwrap();
    assert!(clean[0].matched, "got {:?}", clean[0]);
    let cfl = runner_a.checkpoint_snapshot().unwrap().confirmed_flush_lsn as i64;
    // Host A's checkpoint is in the object store, so host B starts from the same position.
    store
        .put(&remote.1, &std::fs::read(&cfg_a.checkpoint_path).unwrap())
        .unwrap();

    let report = PgDeepParityReport {
        matched: false,
        mismatched_pks: vec!["[7]".into()],
        ..clean[0].clone()
    };
    assert_eq!(runner_a.heal_table_drift(&report).unwrap(), 1);
    assert_eq!(heal_window_live_version(&db, 7), Some(JsonValue::Int(cfl + 1)));
    let record_key = format!("{}.heal", remote.1);
    assert!(
        store.get(&record_key).is_ok(),
        "the repair must write the record object beside the checkpoint object"
    );

    // Host B: its own checkpoint directory, hydrated from the object store, no local record.
    let host_b = tmp.0.join("host_b");
    std::fs::create_dir_all(&host_b).unwrap();
    let mut cfg_b = cfg_a.clone();
    cfg_b.checkpoint_path = host_b.join("slot_heal_window_obj.ck");
    let local_b_record = host_b.join("slot_heal_window_obj.ck.heal");
    let runner_b = PgMirrorRunner::new(cfg_b, sink()).unwrap();
    assert_eq!(
        runner_b.checkpoint_snapshot().unwrap().confirmed_flush_lsn as i64,
        cfl
    );
    assert!(!local_b_record.exists());

    assert_eq!(runner_b.heal_table_drift(&report).unwrap(), 1);
    assert_eq!(
        heal_window_live_version(&db, 7),
        Some(JsonValue::Int(cfl + 2)),
        "the second host must read the record object and use cfl + 2"
    );
    assert!(local_b_record.is_file());

    // A record object that cannot be read refuses the repair instead of restarting the window.
    store.put(&record_key, b"not a repair record").unwrap();
    let err = runner_b
        .heal_table_drift(&report)
        .expect_err("an unreadable record object must refuse the repair");
    assert!(
        matches!(err, trajectdb::error::DbError::Corruption(_))
            && err.to_string().contains("unreadable"),
        "got: {err:?}"
    );
    assert_eq!(heal_window_live_version(&db, 7), Some(JsonValue::Int(cfl + 2)));

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

/// Local sink whose repair writes are slow. It records whether a repair read stored versions
/// (the start of its version claim) while another repair's write was still running.
struct OverlapCheckSink {
    inner: LocalTrajectDbSink,
    armed: AtomicBool,
    repair_in_flight: AtomicBool,
    overlapped: AtomicBool,
}

impl PgCdcSink for OverlapCheckSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        let res = self.inner.insert_rows(target_table, rows, idempotency_key);
        if self.armed.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(300));
            self.repair_in_flight.store(false, Ordering::Release);
        }
        res
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }

    fn max_stored_version_in_range(
        &self,
        target_table: &str,
        version_col: &str,
        above: i64,
        at_most: i64,
    ) -> trajectdb::error::Result<Option<i64>> {
        if self.armed.load(Ordering::Acquire)
            && self.repair_in_flight.swap(true, Ordering::AcqRel)
        {
            self.overlapped.store(true, Ordering::Release);
        }
        self.inner
            .max_stored_version_in_range(target_table, version_col, above, at_most)
    }
}

/// Two repairs of one slot started together run one after the other: the second claims its
/// version only after the first has written its rows. A repair therefore never takes a lower
/// version than a repair that read PostgreSQL before it.
#[test]
fn test_08f_repairs_of_one_slot_run_one_at_a_time() {
    let tmp = TempDir::new("heal_window_serial");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let check = Arc::new(OverlapCheckSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        armed: AtomicBool::new(false),
        repair_in_flight: AtomicBool::new(false),
        overlapped: AtomicBool::new(false),
    });
    let sink: Arc<dyn PgCdcSink> = check.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = heal_window_ledger_mock(&stop);

    let cfg = make_base_cfg(port, "slot_heal_window_serial", "tdb_pub", &tmp);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    let clean = runner.verify_parity_deep().unwrap();
    assert!(clean[0].matched, "got {:?}", clean[0]);
    let cfl = runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn as i64;

    let report = PgDeepParityReport {
        matched: false,
        mismatched_pks: vec!["[7]".into()],
        ..clean[0].clone()
    };
    check.armed.store(true, Ordering::Release);
    let results: Vec<trajectdb::error::Result<usize>> = thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| s.spawn(|| runner.heal_table_drift(&report)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    check.armed.store(false, Ordering::Release);
    for res in &results {
        assert!(matches!(res, Ok(1)), "both repairs must apply, got {results:?}");
    }
    assert!(
        !check.overlapped.load(Ordering::Acquire),
        "a repair claimed its version while another repair of the slot was still writing"
    );
    assert_eq!(heal_window_live_version(&db, 7), Some(JsonValue::Int(cfl + 2)));

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

/// After 16 repairs at one checkpoint position, the next PostgreSQL commit ends at least one WAL
/// record header (24 bytes) after that position. When the mirror resumes, that commit outranks
/// every repair version, including a repair tombstone of the same key. A repair record that
/// cannot be read refuses repairs until the resumed mirror advances the checkpoint, which deletes
/// the record.
#[test]
fn test_08g_commit_after_resume_outranks_every_repair_version() {
    let tmp = TempDir::new("heal_window_resume");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let stop = Arc::new(AtomicBool::new(false));
    let wal_gate = Arc::new(AtomicBool::new(false));

    // The snapshot leaves the checkpoint at the slot's consistent point (0/1000). The commit
    // delivered on resume starts there and ends 24 bytes later, the smallest WAL record.
    let cfl: u64 = 0x1000;
    let commit_end = cfl + 24;
    let rel_cols = [(true, "id", 20u32), (false, "memo", 25u32), (false, "cents", 20u32)];
    let cdc_row = |id: &str, memo: &str, cents: &str| {
        enc_insert(
            None,
            16500,
            &[
                PgTupleCol::Text(id.into()),
                PgTupleCol::Text(memo.into()),
                PgTupleCol::Text(cents.into()),
            ],
        )
    };
    let frames = vec![
        pg_xlog_data(cfl, cfl, &enc_begin(cfl, 1000, 900)),
        pg_xlog_data(cfl, cfl, &enc_relation(None, 16500, "public", "ledger", &rel_cols)),
        pg_xlog_data(cfl, cfl, &cdc_row("7", "from_cdc", "7777")),
        pg_xlog_data(cfl, cfl, &cdc_row("77", "cdc_77", "7700")),
        pg_xlog_data(cfl, commit_end, &enc_commit(cfl, commit_end, 1000)),
    ];
    let snap_rows: Vec<String> = (1..=50)
        .map(|i| format!("{i}\tamount_{i}\t{}", i * 100))
        .collect();
    let (port, srv) = spawn_mock_pg_server_gated(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
        None,
        None,
        Some(Arc::clone(&wal_gate)),
    );

    let cfg = make_base_cfg(port, "slot_heal_window_resume", "tdb_pub", &tmp);
    let record_path = tmp.0.join("slot_heal_window_resume.ck.heal");
    let runner = PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    assert_eq!(runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn, cfl);
    let clean = runner.verify_parity_deep().unwrap();
    assert!(clean[0].matched, "got {:?}", clean[0]);

    // Sixteen repairs at the frozen position. Each upserts PK 7 (live in PostgreSQL) and
    // tombstones PK 77 (absent from PostgreSQL) at cfl + k.
    let report = PgDeepParityReport {
        matched: false,
        mismatched_pks: vec!["[7]".into()],
        extra_in_trajectdb: vec!["[77]".into()],
        ..clean[0].clone()
    };
    for k in 1..=16i64 {
        let healed = runner
            .heal_table_drift(&report)
            .unwrap_or_else(|e| panic!("repair {k} at one checkpoint position failed: {e}"));
        assert_eq!(healed, 2);
        assert_eq!(
            heal_window_live_version(&db, 7),
            Some(JsonValue::Int(cfl as i64 + k))
        );
    }
    assert_eq!(heal_window_live_version(&db, 77), None);
    let err = runner
        .heal_table_drift(&report)
        .expect_err("the 17th repair at one checkpoint position must be refused");
    assert!(err.to_string().contains("resume the mirror"), "got: {err}");

    // A repair record the mirror cannot read refuses the repair.
    std::fs::write(&record_path, b"not a repair record").unwrap();
    let err = runner
        .heal_table_drift(&report)
        .expect_err("an unreadable repair record must refuse the repair");
    assert!(
        matches!(err, trajectdb::error::DbError::Corruption(_))
            && err.to_string().contains("resume the mirror"),
        "got: {err:?}"
    );

    // Resume: the commit ending at cfl + 24 is applied over every repair.
    wal_gate.store(true, Ordering::Release);
    let resumed = PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap();
    let _ = resumed.run_single_session(&AtomicBool::new(false));
    assert_eq!(
        resumed.checkpoint_snapshot().unwrap().confirmed_flush_lsn,
        commit_end
    );
    let live_row = |id: i64| {
        db.query(&format!(
            "SELECT memo, cents, _peerdb_version FROM ledger FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
        ))
        .unwrap()
        .rows
    };
    assert_eq!(
        live_row(7),
        vec![vec![
            JsonValue::String("from_cdc".into()),
            JsonValue::Int(7777),
            JsonValue::Int(commit_end as i64),
        ]],
        "the commit must outrank all 16 repairs of PK 7"
    );
    assert_eq!(
        live_row(77),
        vec![vec![
            JsonValue::String("cdc_77".into()),
            JsonValue::Int(7700),
            JsonValue::Int(commit_end as i64),
        ]],
        "the commit must outrank the repair tombstone of PK 77 at cfl + 16"
    );

    // Advancing the checkpoint deleted the unreadable record, so repairs run again in the
    // window above the new position.
    assert!(
        !record_path.exists(),
        "the mirror must delete an unreadable repair record when its checkpoint advances"
    );
    let report_after = PgDeepParityReport {
        matched: false,
        mismatched_pks: vec!["[8]".into()],
        ..clean[0].clone()
    };
    assert_eq!(resumed.heal_table_drift(&report_after).unwrap(), 1);
    assert_eq!(
        heal_window_live_version(&db, 8),
        Some(JsonValue::Int(commit_end as i64 + 1))
    );

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// TEST 9 (TRA-29 Live PG): Repro 2 (5 PKs) + 50 rounds concurrent verify+heal
// ============================================================================

fn find_live_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PG_BIN_DIR") {
        let cand = PathBuf::from(p).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    for dir in [
        "/opt/homebrew/bin",
        "/opt/homebrew/opt/postgresql@17/bin",
        "/opt/homebrew/opt/postgresql@16/bin",
        "/opt/homebrew/opt/postgresql@15/bin",
        "/usr/local/bin",
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
        "/usr/lib/postgresql/15/bin",
        "/usr/bin",
    ] {
        let cand = PathBuf::from(dir).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

struct LivePgHelper {
    pg_ctl: PathBuf,
    pgdata: PathBuf,
    port: u16,
    user: String,
    password: String,
    psql_bin: PathBuf,
    child: Option<std::process::Child>,
}

impl LivePgHelper {
    fn try_spawn(root: &std::path::Path) -> Option<Self> {
        let initdb = find_live_pg_bin("initdb")?;
        let postgres = find_live_pg_bin("postgres")?;
        let psql = find_live_pg_bin("psql")?;

        let pgdata = root.join("pgdata");
        let pwfile = root.join("pgpass.txt");
        let password = "pg_scram_tra29_pw".to_string();
        let user = "postgres".to_string();
        std::fs::write(&pwfile, format!("{password}\n")).expect("write temporary password file");

        let st = std::process::Command::new(&initdb)
            .args([
                "-D",
                pgdata.to_str().unwrap(),
                "-U",
                &user,
                "--auth=scram-sha-256",
                "--pwfile",
                pwfile.to_str().unwrap(),
                "--encoding=UTF8",
                "--no-locale",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("start initdb");
        assert!(
            st.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("reserve PostgreSQL test port");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let log_path = root.join("postgres.log");
        let log_file = std::fs::File::create(&log_path).expect("create PostgreSQL test log");
        let log_err = log_file.try_clone().expect("clone PostgreSQL log handle");
        let child = std::process::Command::new(&postgres)
            .args([
                "-D",
                pgdata.to_str().unwrap(),
                "-p",
                &port.to_string(),
                "-h",
                "127.0.0.1",
                "-c",
                "unix_socket_directories=",
                "-c",
                "listen_addresses=127.0.0.1",
                "-c",
                "ssl=off",
                "-c",
                "wal_level=logical",
                "-c",
                "max_replication_slots=8",
                "-c",
                "max_wal_senders=8",
                "-c",
                "fsync=off",
            ])
            .stdout(std::process::Stdio::from(log_file))
            .stderr(std::process::Stdio::from(log_err))
            .spawn()
            .expect("spawn temporary PostgreSQL");

        let g = Self {
            port,
            user,
            password,
            psql_bin: psql,
            pgdata,
            pg_ctl: postgres.with_file_name("pg_ctl"),
            child: Some(child),
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            if g.try_exec("SELECT 1").is_ok() {
                return Some(g);
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!(
            "isolated PostgreSQL failed to become ready: {}",
            std::fs::read_to_string(&log_path).unwrap_or_default()
        );
    }

    fn try_exec(&self, sql: &str) -> std::result::Result<String, String> {
        let out = std::process::Command::new(&self.psql_bin)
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
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    fn exec(&self, sql: &str) -> String {
        self.try_exec(sql)
            .unwrap_or_else(|e| panic!("psql failed for `{sql}`: {e}"))
    }
}

impl Drop for LivePgHelper {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            postgres_fixture::stop(&mut c, &self.pg_ctl, &self.pgdata);
        }
    }
}

#[test]
fn test_09_tra29_live_pg_repro2_and_concurrent_verify_heal() {
    let tmp = TempDir::new("tra29_live_pg");
    let Some(pg) = LivePgHelper::try_spawn(&tmp.0) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_09_tra29_live_pg: local postgres/initdb not found");
        return;
    };

    pg.exec("CREATE TABLE public.t (id BIGINT PRIMARY KEY, val TEXT NOT NULL);");
    pg.exec("INSERT INTO public.t SELECT g, 'v0_' || g FROM generate_series(1, 50) g;");
    pg.exec("CREATE PUBLICATION pub_tra29 FOR TABLE public.t;");

    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let make_cfg = || {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_tra29_live",
            "pub_tra29",
            tmp.0.join("tra29.pgcd"),
        );
        cfg.network_policy = loopback_policy();
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.flush_interval = Duration::from_millis(20);
        cfg.status_interval = Duration::from_millis(50);
        cfg.socket_timeout = Duration::from_secs(5);
        cfg
    };

    // 1. Initial mirror + catch-up, then stop runner.
    let runner = Arc::new(PgMirrorRunner::new(make_cfg(), Arc::clone(&sink)).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if let Ok(r) = db.query("SELECT count() FROM t FINAL WHERE _peerdb_is_deleted = 0")
            && r.rows.first().and_then(|row| row.first()) == Some(&JsonValue::Int(50))
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    shutdown.store(true, Ordering::Release);
    let _ = h.join();

    // 2. Repro 2 for 5 PKs (ids 41..=45):
    //    - Delete all 5 while runner is stopped -> verify_parity_deep lists all 5 as extra.
    //    - Then re-insert 41, 42, 43 (and update 43), leave 44, 45 deleted.
    pg.exec("DELETE FROM public.t WHERE id IN (41, 42, 43, 44, 45);");
    let stale_reports = runner.verify_parity_deep().unwrap();
    assert_eq!(stale_reports.len(), 1);
    for pk in ["[41]", "[42]", "[43]", "[44]", "[45]"] {
        assert!(
            stale_reports[0].extra_in_trajectdb.iter().any(|p| p == pk),
            "expected {pk} in extra_in_trajectdb, got {:?}",
            stale_reports[0].extra_in_trajectdb
        );
    }

    // Re-insert 41, 42, 43 and update 43 in PG.
    pg.exec(
        "INSERT INTO public.t VALUES (41, 'reinserted_41'), (42, 'reinserted_42'), (43, 'reinserted_43'); \
         UPDATE public.t SET val = 'updated_43' WHERE id = 43;",
    );

    // 2a. Heal with the worker still stopped, from a fresh one-shot runner (the
    //     `pg-mirror --verify-parity-deep --heal-drift` flow). The report has not caught up and
    //     the checkpoint has not moved since, so heal must run: it re-reads 41..45 from PG,
    //     upserts 41-43 with PG's current values and tombstones only 44 and 45.
    assert!(
        !stale_reports[0].caught_up,
        "worker is stopped, so the report cannot have caught up to the DELETE: {:?}",
        stale_reports[0]
    );
    let one_shot = PgMirrorRunner::new(make_cfg(), Arc::clone(&sink)).unwrap();
    let stopped_heal = one_shot.heal_table_drift(&stale_reports[0]);
    eprintln!("test_09 stopped-worker heal of 41..45: {stopped_heal:?}");
    match stopped_heal {
        Ok(n) => assert!(
            n >= 5,
            "TRA-29: stopped-worker heal must write one repair row per extra PK 41..45, wrote {n}"
        ),
        Err(e) => panic!("TRA-29: heal with the worker stopped must apply, got: {e}"),
    }
    for (id, expected) in [
        (41, "reinserted_41"),
        (42, "reinserted_42"),
        (43, "updated_43"),
    ] {
        let r = db
            .query(&format!(
                "SELECT val FROM t FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
            ))
            .unwrap();
        assert_eq!(
            r.rows.len(),
            1,
            "TRA-29 stopped-worker heal: id={id} is live in PG but not live in the mirror"
        );
        assert_eq!(
            r.rows[0][0],
            JsonValue::String(expected.into()),
            "TRA-29 stopped-worker heal: id={id} must carry PG's current value"
        );
    }
    for id in [44, 45] {
        let r = db
            .query(&format!(
                "SELECT count() FROM t FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
            ))
            .unwrap();
        assert_eq!(
            r.rows[0][0],
            JsonValue::Int(0),
            "TRA-29 stopped-worker heal: id={id} was deleted in PG and must be tombstoned"
        );
    }
    let after_stopped_heal = one_shot.verify_parity_deep().unwrap();
    assert_eq!(after_stopped_heal.len(), 1);
    assert!(
        after_stopped_heal[0].matched,
        "TRA-29: deep parity must match right after the stopped-worker heal, got {:?}",
        after_stopped_heal[0]
    );
    drop(one_shot);

    // Restart runner until confirmed_flush_lsn passes the re-insert + update.
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r_bg2 = Arc::clone(&runner);
    let s_bg2 = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r_bg2.run_until_shutdown(s_bg2));
    assert!(
        stale_reports[0].pg_read_lsn > 0,
        "TRA-29: live PG verify_parity_deep must capture non-zero pg_read_lsn"
    );
    let deadline2 = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline2 {
        let flushed = runner
            .checkpoint_snapshot()
            .map(|c| c.confirmed_flush_lsn > stale_reports[0].pg_read_lsn)
            .unwrap_or(false);
        if flushed
            && let Ok(r) =
                db.query("SELECT val FROM t FINAL WHERE id = 43 AND _peerdb_is_deleted = 0")
            && r.rows.first().and_then(|row| row.first())
                == Some(&JsonValue::String("updated_43".into()))
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    // Call heal_table_drift with the stale report — MUST fail closed!
    let stale_err = runner
        .heal_table_drift(&stale_reports[0])
        .expect_err("TRA-29 Repro 2: stale report must be rejected after confirmed_flush_lsn advances");
    assert!(
        stale_err.to_string().contains("stale"),
        "expected stale deep parity error, got: {stale_err}"
    );

    // 41, 42, 43 MUST remain live with their exact values; 44, 45 MUST remain deleted.
    for (id, expected) in [
        (41, "reinserted_41"),
        (42, "reinserted_42"),
        (43, "updated_43"),
    ] {
        let r = db
            .query(&format!(
                "SELECT val FROM t FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
            ))
            .unwrap();
        assert_eq!(
            r.rows.len(),
            1,
            "TRA-29 Repro 2: live PG row id={id} was tombstoned by stale heal_table_drift!"
        );
        assert_eq!(r.rows[0][0], JsonValue::String(expected.into()));
    }
    for id in [44, 45] {
        let r = db
            .query(&format!(
                "SELECT count() FROM t FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
            ))
            .unwrap();
        assert_eq!(r.rows[0][0], JsonValue::Int(0));
    }

    // 3. 50 rounds of verify_parity_deep + heal_table_drift under concurrent INSERT/UPDATE/DELETE!
    let load_stop = Arc::new(AtomicBool::new(false));
    let load_stop_bg = Arc::clone(&load_stop);
    let port = pg.port;
    let user = pg.user.clone();
    let password = pg.password.clone();
    let psql_bin = pg.psql_bin.clone();
    let load_h = thread::spawn(move || {
        let mut iter = 0u64;
        while !load_stop_bg.load(Ordering::Acquire) {
            iter += 1;
            let id = 100 + (iter % 20);
            let sql = match iter % 3 {
                0 => format!(
                    "INSERT INTO public.t VALUES ({id}, 'conc_{iter}') ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val;"
                ),
                1 => format!("UPDATE public.t SET val = 'upd_{iter}' WHERE id = {id};"),
                _ => format!("DELETE FROM public.t WHERE id = {id};"),
            };
            let _ = std::process::Command::new(&psql_bin)
                .env("PGPASSWORD", &password)
                .args([
                    "-h",
                    "127.0.0.1",
                    "-p",
                    &port.to_string(),
                    "-U",
                    &user,
                    "-d",
                    "postgres",
                    "-c",
                    &sql,
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    });

    // A phantom row that exists only in TrajectDB (never in PG: the load uses ids 100..=119), so
    // at least one round has drift that heal must repair however the load interleaves with each
    // verify. Its low version loses to the heal's tombstone at confirmed_flush_lsn + 1.
    let mut phantom: CustomRow = BTreeMap::new();
    phantom.insert("id".into(), JsonValue::Int(999));
    phantom.insert("val".into(), JsonValue::String("phantom_999".into()));
    phantom.insert("_peerdb_version".into(), JsonValue::Int(1));
    phantom.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    phantom.insert(
        "_peerdb_synced_at".into(),
        JsonValue::String("2026-01-01T00:00:00Z".into()),
    );
    db.insert_custom_rows("t", vec![phantom]).unwrap();

    // Every verify and heal result is logged. Heal may refuse only a stale report; any other
    // heal error fails the test, and at least one round must apply a heal. Both are asserted
    // at the end, after the worker thread has been stopped.
    let mut applied_heals = 0usize;
    let mut stale_rejections = 0usize;
    let mut verify_errors = 0usize;
    let mut unexpected_heal_errors: Vec<String> = Vec::new();
    for round in 0..50 {
        let reps = match runner.verify_parity_deep() {
            Ok(reps) => reps,
            Err(e) => {
                verify_errors += 1;
                eprintln!("test_09 round {round}: verify_parity_deep failed: {e}");
                continue;
            }
        };
        for rep in &reps {
            eprintln!(
                "test_09 round {round}: {}.{} matched={} caught_up={} pg_read_lsn={} confirmed_flush_lsn={} missing={:?} extra={:?} mismatched={:?}",
                rep.schema,
                rep.pg_table,
                rep.matched,
                rep.caught_up,
                format_pg_lsn(rep.pg_read_lsn),
                format_pg_lsn(rep.confirmed_flush_lsn),
                rep.missing_in_trajectdb,
                rep.extra_in_trajectdb,
                rep.mismatched_pks
            );
            if rep.matched {
                continue;
            }
            let heal_res = runner.heal_table_drift(rep);
            eprintln!("test_09 round {round}: heal_table_drift -> {heal_res:?}");
            match heal_res {
                Ok(n) if n > 0 => applied_heals += 1,
                Ok(_) => {}
                Err(e) if e.to_string().contains("stale deep parity report") => {
                    stale_rejections += 1;
                }
                Err(e) => unexpected_heal_errors.push(format!("round {round}: {e}")),
            }
        }
    }

    load_stop.store(true, Ordering::Release);
    let _ = load_h.join();

    eprintln!(
        "test_09 rounds done: applied_heals={applied_heals} stale_rejections={stale_rejections} verify_errors={verify_errors} unexpected_heal_errors={}",
        unexpected_heal_errors.len()
    );

    // Wait for CDC catch-up after concurrent load stops, then verify exact row-level parity!
    let catchup_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut final_matched = false;
    let mut last_report = None;
    while std::time::Instant::now() < catchup_deadline {
        let reps = runner.verify_parity_deep().unwrap();
        if reps.len() == 1 && reps[0].matched {
            final_matched = true;
            break;
        }
        last_report = reps.into_iter().next();
        thread::sleep(Duration::from_millis(100));
    }
    shutdown2.store(true, Ordering::Release);
    let _ = h2.join();

    assert!(
        unexpected_heal_errors.is_empty(),
        "TRA-29: heal may only refuse a stale report, got: {unexpected_heal_errors:?}"
    );
    assert!(
        applied_heals >= 1,
        "TRA-29: 50 verify+heal rounds under load must apply at least one heal \
         (applied={applied_heals}, stale rejections={stale_rejections}, verify errors={verify_errors})"
    );
    assert!(
        final_matched,
        "TRA-29: post-concurrent-load parity failed (last report: {:?})",
        last_report
    );
}

// ============================================================================
// TEST 10 (TRA-30): Idle publication keepalives advance confirmed_flush_lsn
//                   under default config, while in-flight TXs hold LSN back
// ============================================================================

/// One mirror session against the shared mock (table `public.quiet`), recording every
/// `StandbyStatusUpdate` flush LSN the client sends on the replication connection.
/// `_tmp` is declared last so the data directory outlives `db` and `runner` on drop.
struct Tra30AckSession {
    db: Arc<TrajectDb>,
    runner: PgMirrorRunner,
    result: trajectdb::error::Result<()>,
    acks: Vec<u64>,
    _tmp: TempDir,
}

fn run_tra30_ack_session(
    tag: &str,
    slot: &str,
    frames: Vec<Vec<u8>>,
    configure: impl FnOnce(&mut PgMirrorConfig),
) -> Tra30AckSession {
    let tmp = TempDir::new(tag);
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let acks_cell: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server_full(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "quiet".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
        None,
        Some(Arc::clone(&acks_cell)),
    );
    let mut cfg = make_base_cfg(port, slot, "tdb_pub", &tmp);
    configure(&mut cfg);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let result = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let acks: Vec<u64> = acks_cell.lock().unwrap().clone();
    Tra30AckSession {
        db,
        runner,
        result,
        acks,
        _tmp: tmp,
    }
}

/// The mock ends every replication stream with `CopyDone`; any other session result means the
/// frames were not decoded/applied as scripted (e.g. a fatal decode or 2PC bookkeeping error).
fn assert_tra30_session_ended_at_copydone(result: &trajectdb::error::Result<()>, case: &str) {
    match result {
        Err(trajectdb::error::DbError::Http(msg)) if msg.contains("CopyDone") => {}
        other => panic!(
            "TRA-30 {case}: session must run every scripted frame and end only at the mock's CopyDone, got {other:?}"
        ),
    }
}

#[test]
fn test_10_tra30_idle_keepalive_advances_confirmed_flush_lsn() {
    // Default config (heartbeat_interval = None, pgoutput_messages = false):
    // 1. Keepalive at 0x5000 while idle -> confirmed_flush_lsn advances to 0x5000.
    // 2. Begin(xid=77) + Keepalive at 0x9000 while TX 77 is in-flight -> MUST NOT advance past 0x5000!
    let frames = vec![
        pg_keepalive(0x5000, true),
        pg_xlog_data(0x5100, 0x5200, &enc_begin(0x5200, 1000, 77)),
        pg_keepalive(0x9000, true),
    ];
    let s = run_tra30_ack_session("tra30_idle_ka", "slot_tra30_idle", frames, |cfg| {
        assert!(cfg.heartbeat_interval.is_none());
    });
    assert_tra30_session_ended_at_copydone(&s.result, "open Begin");

    let ck = s.runner.checkpoint_snapshot().unwrap();
    assert_eq!(
        ck.confirmed_flush_lsn, 0x5000,
        "TRA-30: idle keepalive must advance confirmed_flush_lsn to 0x5000 (not stuck at 0x1000 and not past in-flight TX to 0x9000); got {:#x}",
        ck.confirmed_flush_lsn
    );
    // The ack on the wire, not just the checkpoint: the idle keepalive is acked at 0x5000, the
    // keepalive during the open Begin is answered with the held 0x5000, and nothing passes it.
    assert!(
        s.acks.iter().filter(|&&a| a == 0x5000).count() >= 2,
        "TRA-30: idle keepalive and the keepalive during open Begin must both be acked at 0x5000; acks={:x?}",
        s.acks
    );
    assert!(
        s.acks.iter().all(|&a| a <= 0x5000),
        "TRA-30: no StandbyStatusUpdate may ack past the open Begin (0x5000 hold); acks={:x?}",
        s.acks
    );
}

#[test]
fn test_10b_tra30_keepalive_never_acks_past_open_streamed_tx() {
    // pgoutput v2 streamed transaction 88 is open (StreamStart..StreamStop, no StreamCommit yet)
    // when the keepalive at 0x9000 arrives: neither the checkpoint nor the wire ack may move past
    // the last idle ack (0x5000) until StreamCommit (end 0x9900) is applied.
    let rel_cols = [(true, "id", 20u32), (false, "v", 25u32)];
    let frames = vec![
        pg_keepalive(0x5000, true),
        pg_xlog_data(0x5100, 0x5110, &enc_stream_start(88, true)),
        pg_xlog_data(
            0x5110,
            0x5120,
            &enc_relation(Some(88), 16384, "public", "quiet", &rel_cols),
        ),
        pg_xlog_data(
            0x5120,
            0x5130,
            &enc_insert(
                Some(88),
                16384,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("streamed".into())],
            ),
        ),
        pg_xlog_data(0x5130, 0x5140, &enc_stream_stop()),
        pg_keepalive(0x9000, true),
        pg_xlog_data(0x9800, 0x9900, &enc_stream_commit(88, 0x9800, 0x9900, 2000)),
        pg_keepalive(0xA000, true),
    ];
    let s = run_tra30_ack_session("tra30_stream_hold", "slot_tra30_stream", frames, |cfg| {
        assert!(cfg.heartbeat_interval.is_none());
        cfg.pgoutput_proto_version = 2;
        cfg.pgoutput_streaming = true;
    });
    assert_tra30_session_ended_at_copydone(&s.result, "open streamed tx");

    assert!(
        s.acks.iter().filter(|&&a| a == 0x5000).count() >= 2,
        "TRA-30: the keepalive during the open streamed tx must be answered with the held 0x5000; acks={:x?}",
        s.acks
    );
    assert!(
        s.acks.iter().all(|&a| a <= 0x5000 || a >= 0x9900),
        "TRA-30: no ack may pass the open streamed tx before its StreamCommit (end 0x9900); acks={:x?}",
        s.acks
    );
    assert!(
        s.acks.windows(2).all(|w| w[0] <= w[1]),
        "acks must never regress; acks={:x?}",
        s.acks
    );
    assert!(s.acks.contains(&0x9900), "StreamCommit must be acked; acks={:x?}", s.acks);
    assert_eq!(s.acks.iter().copied().max(), Some(0xA000), "acks={:x?}", s.acks);
    let ck = s.runner.checkpoint_snapshot().unwrap();
    assert_eq!(
        ck.confirmed_flush_lsn, 0xA000,
        "post-commit idle keepalive must advance the checkpoint; got {:#x}",
        ck.confirmed_flush_lsn
    );
    assert_eq!(
        s.runner
            .metrics()
            .streamed_tx_committed_total
            .load(Ordering::Relaxed),
        1
    );
    let res = s
        .db
        .query("SELECT id, v FROM quiet FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        res.rows,
        vec![vec![JsonValue::Int(1), JsonValue::String("streamed".into())]]
    );
}

#[test]
fn test_10c_tra30_keepalive_never_acks_past_pending_2pc_prepare() {
    // A two-phase transaction is PREPAREd at 0x5800 but not yet COMMIT PREPARED when the keepalive
    // at 0x9000 arrives: the mirror is not idle, so neither the checkpoint nor the wire ack may
    // move past the last idle ack (0x5000) until COMMIT PREPARED (end 0x9900) is applied.
    let rel_cols = [(true, "id", 20u32), (false, "v", 25u32)];
    let frames = vec![
        pg_keepalive(0x5000, true),
        pg_xlog_data(
            0x5800,
            0x5800,
            &enc_begin_prepare(0x5800, 0x5900, 3000, 99, "gid_tra30"),
        ),
        pg_xlog_data(
            0x5800,
            0x5800,
            &enc_relation(None, 16384, "public", "quiet", &rel_cols),
        ),
        pg_xlog_data(
            0x5800,
            0x5800,
            &enc_insert(
                None,
                16384,
                &[PgTupleCol::Text("2".into()), PgTupleCol::Text("prepared".into())],
            ),
        ),
        pg_xlog_data(0x5800, 0x5900, &enc_prepare(0x5800, 0x5900, 3000, 99, "gid_tra30")),
        pg_keepalive(0x9000, true),
        pg_xlog_data(
            0x9800,
            0x9900,
            &enc_commit_prepared(0x9800, 0x9900, 3100, 99, "gid_tra30"),
        ),
        pg_keepalive(0xA000, true),
    ];
    let s = run_tra30_ack_session("tra30_2pc_hold", "slot_tra30_2pc", frames, |cfg| {
        assert!(cfg.heartbeat_interval.is_none());
        cfg.pgoutput_proto_version = 3;
        cfg.pgoutput_two_phase = true;
    });
    assert_tra30_session_ended_at_copydone(&s.result, "pending 2PC PREPARE");

    assert!(
        s.acks.iter().filter(|&&a| a == 0x5000).count() >= 2,
        "TRA-30: the keepalive during the pending PREPARE must be answered with the held 0x5000; acks={:x?}",
        s.acks
    );
    assert!(
        s.acks.iter().all(|&a| a <= 0x5000 || a >= 0x9900),
        "TRA-30: a keepalive while a PREPARE is pending must not move the ack before COMMIT PREPARED (end 0x9900); acks={:x?}",
        s.acks
    );
    assert!(
        s.acks.windows(2).all(|w| w[0] <= w[1]),
        "acks must never regress; acks={:x?}",
        s.acks
    );
    assert!(s.acks.contains(&0x9900), "COMMIT PREPARED must be acked; acks={:x?}", s.acks);
    assert_eq!(s.acks.iter().copied().max(), Some(0xA000), "acks={:x?}", s.acks);
    let ck = s.runner.checkpoint_snapshot().unwrap();
    assert_eq!(
        ck.confirmed_flush_lsn, 0xA000,
        "post-commit idle keepalive must advance the checkpoint; got {:#x}",
        ck.confirmed_flush_lsn
    );
    let m = s.runner.metrics();
    assert_eq!(m.two_phase_prepared_total.load(Ordering::Relaxed), 1);
    assert_eq!(m.two_phase_committed_total.load(Ordering::Relaxed), 1);
    let res = s
        .db
        .query("SELECT id, v FROM quiet FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        res.rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("prepared".into())]]
    );
}

// ============================================================================
// TEST 11 (TRA-30 Live PG): Idle publication advances slot under unpublished
//                           WAL load AND preserves open uncommitted TX on quiet
// ============================================================================

#[test]
fn test_11_tra30_live_pg_idle_publication_advances_slot_and_preserves_open_tx() {
    let tmp = TempDir::new("tra30_live_pg");
    let Some(pg) = LivePgHelper::try_spawn(&tmp.0) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_11_tra30_live_pg: local postgres/initdb not found");
        return;
    };

    pg.exec("CREATE TABLE public.quiet (id INT PRIMARY KEY, v TEXT);");
    pg.exec("CREATE TABLE public.busy (id SERIAL PRIMARY KEY, v TEXT);");
    pg.exec("CREATE PUBLICATION pub_tra30 FOR TABLE public.quiet;");

    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let make_cfg = || {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_tra30_live",
            "pub_tra30",
            tmp.0.join("tra30.pgcd"),
        );
        cfg.network_policy = loopback_policy();
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.flush_interval = Duration::from_millis(50);
        cfg.status_interval = Duration::from_millis(100);
        cfg.socket_timeout = Duration::from_secs(5);
        cfg
    };

    let runner = Arc::new(PgMirrorRunner::new(make_cfg(), Arc::clone(&sink)).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    // Wait for runner to become ready and record initial slot confirmed_flush_lsn.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if runner.metrics().ready.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(runner.metrics().ready.load(Ordering::Acquire));

    let init_lsn = pg.exec(
        "SELECT confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name = 'slot_tra30_live';",
    );

    // Hold an open uncommitted transaction on `quiet` while generating WAL on unpublished `busy`.
    let mut open_tx = std::process::Command::new(&pg.psql_bin)
        .env("PGPASSWORD", &pg.password)
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &pg.port.to_string(),
            "-U",
            &pg.user,
            "-d",
            "postgres",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn open tx psql");
    {
        let stdin = open_tx.stdin.as_mut().unwrap();
        stdin
            .write_all(b"BEGIN;\nINSERT INTO public.quiet VALUES (1, 'from_open_tx');\n")
            .unwrap();
        stdin.flush().unwrap();
    }
    thread::sleep(Duration::from_millis(200));

    // Generate WAL on unpublished `busy` table so PG wal_end advances while `quiet` has no commits.
    for _ in 0..8 {
        pg.exec(
            "INSERT INTO public.busy (v) SELECT repeat('x', 1000) FROM generate_series(1, 200);",
        );
    }

    // Wait up to 10s for confirmed_flush_lsn in pg_replication_slots to advance past init_lsn!
    let adv_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut advanced = false;
    let mut cur_lsn = init_lsn.clone();
    while std::time::Instant::now() < adv_deadline {
        cur_lsn = pg.exec(
            "SELECT confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name = 'slot_tra30_live';",
        );
        if cur_lsn != init_lsn {
            let diff: i64 = pg
                .exec(&format!(
                    "SELECT (pg_wal_lsn_diff('{cur_lsn}'::pg_lsn, '{init_lsn}'::pg_lsn))::bigint;"
                ))
                .parse()
                .unwrap_or(0);
            if diff > 0 {
                advanced = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        advanced,
        "TRA-30: confirmed_flush_lsn remained pinned at {init_lsn} while unpublished table generated WAL (cur={cur_lsn})"
    );

    // Now commit the open TX on `quiet`, restart mirror, and verify row id=1 is present!
    {
        let stdin = open_tx.stdin.as_mut().unwrap();
        stdin.write_all(b"COMMIT;\n\\q\n").unwrap();
        stdin.flush().unwrap();
    }
    let _ = open_tx.wait();

    // Stop and restart runner to verify restart from advanced checkpoint never drops the open TX!
    shutdown.store(true, Ordering::Release);
    let _ = h.join();

    let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(), Arc::clone(&sink)).unwrap());
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2_bg = Arc::clone(&runner2);
    let s2_bg = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r2_bg.run_until_shutdown(s2_bg));

    let row_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut found = false;
    while std::time::Instant::now() < row_deadline {
        if let Ok(r) = db.query("SELECT v FROM quiet FINAL WHERE id = 1 AND _peerdb_is_deleted = 0")
            && r.rows.first().and_then(|row| row.first())
                == Some(&JsonValue::String("from_open_tx".into()))
        {
            found = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    shutdown2.store(true, Ordering::Release);
    let _ = h2.join();

    assert!(
        found,
        "TRA-30: row from open uncommitted TX on quiet was lost after idle keepalive advance + restart!"
    );
}

// ============================================================================
// TEST 12 (TRA-32): Oversize TX exits fatally with 0 reconnects when spill is
//                   off (mock PG, INSERT only). The default-spill path of
//                   `trajectdb pg-mirror` is not covered by this test.
// ============================================================================

#[test]
fn test_12_tra32_oversize_tx_fatal_no_reconnect_loop() {
    // Part A: Library runner with spill off and max_tx_buffer_ops=5 must exit fatally
    // on a 10-op TX with 0 reconnects (must NOT loop reconnecting forever!).
    let tmp = TempDir::new("tra32_oversize");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let mut frames = vec![
        pg_xlog_data(
            0x1100,
            0x1100,
            &enc_relation(
                None,
                100,
                "public",
                "big",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x1110, 0x1110, &enc_begin(0x1500, 1000, 501)),
    ];
    for i in 1..=10 {
        frames.push(pg_xlog_data(
            0x1110 + i * 10,
            0x1110 + i * 10,
            &enc_insert(
                None,
                100,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text("x".into()),
                ],
            ),
        ));
    }
    frames.push(pg_xlog_data(
        0x1500,
        0x1500,
        &enc_commit(0x1500, 0x1500, 1000),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "big".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_tra32", "tdb_pub", &tmp);
    cfg.max_tx_buffer_ops = 5;
    cfg.tx_spill_threshold_bytes = None;
    cfg.reconnect_base_delay = Duration::from_millis(20);
    cfg.reconnect_max_delay = Duration::from_millis(50);

    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let metrics = runner.metrics();
    let sh = Arc::new(AtomicBool::new(false));
    let sh_bg = Arc::clone(&sh);
    let watchdog = thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        sh_bg.store(true, Ordering::Release);
    });
    let res = runner.run_until_shutdown(Arc::clone(&sh));
    sh.store(true, Ordering::Release);
    let _ = watchdog.join();
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    let err = res.expect_err(
        "TRA-32: oversize TX exceeding max_tx_buffer_ops must exit fatally, not reconnect-loop until shutdown",
    );
    assert!(
        err.to_string().contains("max_tx_buffer_ops"),
        "expected error naming max_tx_buffer_ops, got: {err}"
    );
    assert_eq!(
        metrics.reconnects_total.load(Ordering::Acquire),
        0,
        "TRA-32: oversize TX must NOT increment reconnects_total"
    );
}

/// A destination whose writes fail because its volume is full (`ENOSPC`).
struct StorageFullSink {
    inner: LocalTrajectDbSink,
}

impl PgCdcSink for StorageFullSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        if rows.is_empty() {
            return self.inner.insert_rows(target_table, rows, idempotency_key);
        }
        Err(trajectdb::error::DbError::Io(std::io::Error::from(
            std::io::ErrorKind::StorageFull,
        )))
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }
}

/// A full destination volume stops the runner instead of reconnecting: the same write would
/// fail again on every retry. The transaction is spilled first, and its spill file is removed.
///
/// Scope: this runner-level test covers ENOSPC from the destination write only. The spill write
/// itself never fails here, so the error does not name a spill path. ENOSPC on the spill write
/// (a fatal `StorageFull` error naming the spill file, with the partial file removed) is covered
/// at the `push_op` level by the Linux `/dev/full` unit test in `src/streaming/pg_cdc.rs`
/// (`test_spill_write_on_full_device_is_fatal_and_removes_spill_file`). No runner-level test
/// fails a spill write yet.
#[test]
fn test_12b_storage_full_write_is_fatal_no_reconnect_loop_and_spill_removed() {
    let tmp = TempDir::new("tra32_storage_full");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(StorageFullSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
    });

    let mut frames = vec![
        pg_xlog_data(
            0x2100,
            0x2100,
            &enc_relation(
                None,
                100,
                "public",
                "big",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x2110, 0x2110, &enc_begin(0x2500, 1000, 601)),
    ];
    for i in 1..=10 {
        frames.push(pg_xlog_data(
            0x2110 + i * 10,
            0x2110 + i * 10,
            &enc_insert(
                None,
                100,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text("x".into()),
                ],
            ),
        ));
    }
    frames.push(pg_xlog_data(
        0x2500,
        0x2500,
        &enc_commit(0x2500, 0x2500, 1000),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "big".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_tra32_full", "tdb_pub", &tmp);
    // Spill every operation so a spill file exists when the destination write fails.
    cfg.tx_spill_threshold_bytes = Some(1);
    cfg.reconnect_base_delay = Duration::from_millis(20);
    cfg.reconnect_max_delay = Duration::from_millis(50);

    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let metrics = runner.metrics();
    let sh = Arc::new(AtomicBool::new(false));
    let sh_bg = Arc::clone(&sh);
    let watchdog = thread::spawn(move || {
        thread::sleep(Duration::from_secs(5));
        sh_bg.store(true, Ordering::Release);
    });
    let res = runner.run_until_shutdown(Arc::clone(&sh));
    sh.store(true, Ordering::Release);
    let _ = watchdog.join();
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    drop(runner);

    let err = res.expect_err(
        "a full destination volume must stop the runner, not reconnect until shutdown",
    );
    assert!(
        matches!(&err, trajectdb::error::DbError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull)
            || matches!(&err, trajectdb::error::DbError::StorageFull(_)),
        "expected a storage-full error, got: {err:?}"
    );
    assert_eq!(
        metrics.reconnects_total.load(Ordering::Acquire),
        0,
        "a full volume must not increment reconnects_total"
    );
    let leftover: Vec<String> = std::fs::read_dir(&tmp.0)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| n.contains(".spill.") && n.ends_with(".tmp"))
        .collect();
    assert!(leftover.is_empty(), "spill files left behind: {leftover:?}");
}

// ============================================================================
// TEST 13 (TRA-33): Spilled TX streams from disk in bounded chunks (never one
//                   unchunked insert_rows) and preserves cross-chunk DELETE->Upsert
// ============================================================================

struct ChunkRecordingSink {
    inner: LocalTrajectDbSink,
    call_row_counts: Arc<Mutex<Vec<usize>>>,
    call_keys: Arc<Mutex<Vec<String>>>,
}

impl PgCdcSink for ChunkRecordingSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        self.call_row_counts.lock().unwrap().push(rows.len());
        self.call_keys
            .lock()
            .unwrap()
            .push(idempotency_key.to_string());
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }
}

#[test]
fn test_13_tra33_spilled_tx_streams_in_bounded_chunks_and_preserves_cross_chunk_delete_upsert() {
    let tmp = TempDir::new("tra33_chunked_spill");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let call_row_counts = Arc::new(Mutex::new(Vec::new()));
    let call_keys = Arc::new(Mutex::new(Vec::new()));
    let sink: Arc<dyn PgCdcSink> = Arc::new(ChunkRecordingSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        call_row_counts: Arc::clone(&call_row_counts),
        call_keys: Arc::clone(&call_keys),
    });

    // Build a spilled TX with 120 ops across chunks:
    // - INSERT id=1, v="v1"
    // - 40 filler inserts (ids 2..=41)
    // - DELETE id=1 (in an earlier chunk!)
    // - 40 filler inserts (ids 42..=81)
    // - INSERT id=1, v="resurrected_final" (in a later chunk at the SAME commit end_lsn!)
    // - 38 filler inserts (ids 82..=119)
    let mut frames = vec![
        pg_xlog_data(
            0x2000,
            0x2000,
            &enc_relation(
                None,
                200,
                "public",
                "wide",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x2010, 0x2010, &enc_begin(0x9000, 1000, 601)),
        pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                None,
                200,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("v1".into())],
            ),
        ),
    ];
    for i in 2..=41 {
        frames.push(pg_xlog_data(
            0x2020 + i * 4,
            0x2020 + i * 4,
            &enc_insert(
                None,
                200,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text(format!("pad_{i:04}_xxxxxxxxxxxxxxxxxxxxxxxxxxxx")),
                ],
            ),
        ));
    }
    frames.push(pg_xlog_data(
        0x3000,
        0x3000,
        &enc_delete(
            None,
            200,
            &[PgTupleCol::Text("1".into()), PgTupleCol::Null],
        ),
    ));
    for i in 42..=81 {
        frames.push(pg_xlog_data(
            0x3020 + i * 4,
            0x3020 + i * 4,
            &enc_insert(
                None,
                200,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text(format!("pad_{i:04}_yyyyyyyyyyyyyyyyyyyyyyyyyyyy")),
                ],
            ),
        ));
    }
    frames.push(pg_xlog_data(
        0x4000,
        0x4000,
        &enc_insert(
            None,
            200,
            &[
                PgTupleCol::Text("1".into()),
                PgTupleCol::Text("resurrected_final".into()),
            ],
        ),
    ));
    for i in 82..=119 {
        frames.push(pg_xlog_data(
            0x4020 + i * 4,
            0x4020 + i * 4,
            &enc_insert(
                None,
                200,
                &[
                    PgTupleCol::Text(i.to_string()),
                    PgTupleCol::Text(format!("pad_{i:04}_zzzzzzzzzzzzzzzzzzzzzzzzzzzz")),
                ],
            ),
        ));
    }
    frames.push(pg_xlog_data(
        0x9000,
        0x9000,
        &enc_commit(0x9000, 0x9000, 1000),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "wide".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_tra33", "tdb_pub", &tmp);
    cfg.tx_spill_threshold_bytes = Some(1024);
    cfg.snapshot_batch_rows = 20;
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));

    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(
        runner.metrics().tx_spills_total.load(Ordering::Acquire) >= 1,
        "expected TX to spill to disk"
    );

    let counts = call_row_counts.lock().unwrap().clone();
    let max_call = counts.iter().copied().max().unwrap_or(0);
    assert!(
        counts.len() >= 5 && max_call <= 20,
        "TRA-33: spilled TX MUST flush in bounded chunks (<= 20 rows/call, >= 5 calls); got calls={counts:?}"
    );

    // All idempotency keys must be unique across chunks.
    let keys = call_keys.lock().unwrap().clone();
    let unique_keys: std::collections::HashSet<&String> = keys.iter().collect();
    assert_eq!(unique_keys.len(), keys.len(), "chunk idempotency keys must be unique");

    // Cross-chunk DELETE -> Upsert on id=1 MUST end live with "resurrected_final"!
    let r1 = db
        .query("SELECT v FROM wide FINAL WHERE id = 1 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(
        r1.rows,
        vec![vec![JsonValue::String("resurrected_final".into())]],
        "TRA-33: cross-chunk DELETE -> Upsert on id=1 must end live with final value"
    );
    let total = db
        .query("SELECT count() FROM wide FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(total.rows[0][0], JsonValue::Int(119));
    assert!(runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn >= 0x9000);
}

// ============================================================================
// TEST 14 (TRA-34): Spilled TX unchanged-TOAST ('u') hydration sees earlier
//                   spilled writes (cases a & b, streaming on/off, PK-change,
//                   aborted savepoint subxid, and spill=None control)
// ============================================================================

#[test]
fn test_14_tra34_spilled_tx_toast_hydration_cases_a_b_pk_change_and_aborted_savepoint() {
    for (spill_thresh, streaming) in [
        (Some(1024usize), false),
        (Some(1024usize), true),
        (None, false),
        (None, true),
    ] {
        let tag = format!("tra34_s{}_st{}", spill_thresh.unwrap_or(0), streaming);
        let tmp = TempDir::new(&tag);
        let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

        // Pre-seed id=2 with body="OLD_BODY" and id=3 with body="PK3_BODY" in snapshot.
        let snap_rows = vec![
            "2\tOLD_BODY\t0".to_string(),
            "3\tPK3_BODY\t0".to_string(),
        ];

        let mut frames = Vec::new();
        let rel_frame = enc_relation(
            if streaming { Some(700) } else { None },
            300,
            "public",
            "docs",
            &[(true, "id", 20), (false, "body", 25), (false, "st", 20)],
        );
        if streaming {
            frames.push(pg_xlog_data(0x2000, 0x2000, &enc_stream_start(700, true)));
            frames.push(pg_xlog_data(0x2010, 0x2010, &rel_frame));
        } else {
            frames.push(pg_xlog_data(0x2000, 0x2000, &rel_frame));
            frames.push(pg_xlog_data(0x2010, 0x2010, &enc_begin(0x8000, 1000, 700)));
        }
        let sx_main = if streaming { Some(700) } else { None };
        let sx_aborted = if streaming { Some(701) } else { None };

        // Case (b): INSERT id=1 with body="NEW_INSERT_BODY"
        frames.push(pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                sx_main,
                300,
                &[
                    PgTupleCol::Text("1".into()),
                    PgTupleCol::Text("NEW_INSERT_BODY".into()),
                    PgTupleCol::Text("1".into()),
                ],
            ),
        ));
        // Case (a): UPDATE id=2 body="UPDATED_BODY"
        frames.push(pg_xlog_data(
            0x2030,
            0x2030,
            &enc_update(
                sx_main,
                300,
                None,
                &[
                    PgTupleCol::Text("2".into()),
                    PgTupleCol::Text("UPDATED_BODY".into()),
                    PgTupleCol::Text("1".into()),
                ],
            ),
        ));
        // PK-changing UPDATE id=3 -> id=30 with body="PK30_BODY"
        frames.push(pg_xlog_data(
            0x2040,
            0x2040,
            &enc_update(
                sx_main,
                300,
                Some((
                    b'K',
                    &[
                        PgTupleCol::Text("3".into()),
                        PgTupleCol::Null,
                        PgTupleCol::Null,
                    ],
                )),
                &[
                    PgTupleCol::Text("30".into()),
                    PgTupleCol::Text("PK30_BODY".into()),
                    PgTupleCol::Text("1".into()),
                ],
            ),
        ));
        // Aborted savepoint (streaming only): writes body="ABORTED_SP_BODY" to id=2, then aborts!
        if streaming {
            frames.push(pg_xlog_data(
                0x2050,
                0x2050,
                &enc_update(
                    sx_aborted,
                    300,
                    None,
                    &[
                        PgTupleCol::Text("2".into()),
                        PgTupleCol::Text("ABORTED_SP_BODY".into()),
                        PgTupleCol::Text("99".into()),
                    ],
                ),
            ));
        }

        // Filler rows > 2 KiB to force spill past 1 KiB threshold!
        for i in 100..=140 {
            frames.push(pg_xlog_data(
                0x2100 + i * 4,
                0x2100 + i * 4,
                &enc_insert(
                    sx_main,
                    300,
                    &[
                        PgTupleCol::Text(i.to_string()),
                        PgTupleCol::Text(format!("filler_{i:04}_aaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
                        PgTupleCol::Text("0".into()),
                    ],
                ),
            ));
        }

        if streaming {
            frames.push(pg_xlog_data(0x3000, 0x3000, &enc_stream_stop()));
            frames.push(pg_xlog_data(
                0x3010,
                0x3010,
                &enc_stream_abort(700, 701, None),
            ));
            frames.push(pg_xlog_data(0x3020, 0x3020, &enc_stream_start(700, false)));
        }

        // Now perform unchanged-TOAST ('u') UPDATEs AFTER the spill!
        // Case (b): UPDATE id=1 (1, UnchangedToast, st=2) -> must hydrate "NEW_INSERT_BODY"
        frames.push(pg_xlog_data(
            0x4000,
            0x4000,
            &enc_update(
                sx_main,
                300,
                None,
                &[
                    PgTupleCol::Text("1".into()),
                    PgTupleCol::UnchangedToast,
                    PgTupleCol::Text("2".into()),
                ],
            ),
        ));
        // Case (a): UPDATE id=2 (2, UnchangedToast, st=2) -> must hydrate "UPDATED_BODY" (NOT "OLD_BODY" and NOT "ABORTED_SP_BODY")
        frames.push(pg_xlog_data(
            0x4010,
            0x4010,
            &enc_update(
                sx_main,
                300,
                None,
                &[
                    PgTupleCol::Text("2".into()),
                    PgTupleCol::UnchangedToast,
                    PgTupleCol::Text("2".into()),
                ],
            ),
        ));
        // PK-change follow-up: UPDATE id=30 (30, UnchangedToast, st=9) -> must hydrate "PK30_BODY"
        frames.push(pg_xlog_data(
            0x4020,
            0x4020,
            &enc_update(
                sx_main,
                300,
                None,
                &[
                    PgTupleCol::Text("30".into()),
                    PgTupleCol::UnchangedToast,
                    PgTupleCol::Text("9".into()),
                ],
            ),
        ));

        if streaming {
            frames.push(pg_xlog_data(0x7900, 0x7900, &enc_stream_stop()));
            frames.push(pg_xlog_data(
                0x8000,
                0x8000,
                &enc_stream_commit(700, 0x8000, 0x8000, 1000),
            ));
        } else {
            frames.push(pg_xlog_data(
                0x8000,
                0x8000,
                &enc_commit(0x8000, 0x8000, 1000),
            ));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_mock_pg_server(
            vec![MockTableSpec {
                schema: "public".into(),
                table: "docs".into(),
                cols: vec![
                    ("id".into(), 20, false),
                    ("body".into(), 25, true),
                    ("st".into(), 20, false),
                ],
                pks: vec!["id".into()],
                snapshot_rows: snap_rows,
                ctid_pages: None,
            }],
            frames,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&stop),
        );

        let mut cfg = make_base_cfg(port, &format!("slot_{tag}"), "tdb_pub", &tmp);
        cfg.tx_spill_threshold_bytes = spill_thresh;
        if streaming {
            cfg.pgoutput_proto_version = 2;
            cfg.pgoutput_streaming = true;
        }
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let res = runner.run_single_session(&AtomicBool::new(false));
        stop.store(true, Ordering::Release);
        let _ = srv.join();

        // Session ends cleanly with CopyDone EOF (never a TOAST hydration Corruption error!).
        if let Err(ref e) = res {
            assert!(
                e.to_string().contains("CopyDone"),
                "TRA-34 ({tag}): unexpected session error: {e}"
            );
        }
        if spill_thresh.is_some() {
            assert!(
                runner.metrics().tx_spills_total.load(Ordering::Acquire) >= 1,
                "TRA-34 ({tag}): expected tx_spills_total >= 1"
            );
        }
        assert!(
            runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn >= 0x8000,
            "TRA-34 ({tag}): confirmed_flush_lsn must advance past 0x8000"
        );

        for (id, expected_body, expected_st) in [
            (1, "NEW_INSERT_BODY", 2),
            (2, "UPDATED_BODY", 2),
            (30, "PK30_BODY", 9),
        ] {
            let r = db
                .query(&format!(
                    "SELECT body, st FROM docs FINAL WHERE id = {id} AND _peerdb_is_deleted = 0"
                ))
                .unwrap();
            assert_eq!(
                r.rows,
                vec![vec![
                    JsonValue::String(expected_body.into()),
                    JsonValue::Int(expected_st),
                ]],
                "TRA-34 ({tag}): wrong hydrated row for id={id}"
            );
        }
    }
}

// ============================================================================
// TEST 15 (TRA-34 Live PG): Incompressible >20 KiB TOAST in spilled TX, run with
//                           spill thresholds of 1 KiB, 64 KiB and unset
// ============================================================================

#[test]
fn test_15_tra34_live_pg_spilled_tx_toast_hydration() {
    run_tra34_live_pg_toast_hydration("1kib", Some(1024));
}

#[test]
fn test_15b_tra34_live_pg_spilled_tx_toast_hydration_64kib_threshold() {
    run_tra34_live_pg_toast_hydration("64kib", Some(64 * 1024));
}

#[test]
fn test_15c_tra34_live_pg_toast_hydration_spill_unset() {
    run_tra34_live_pg_toast_hydration("unset", None);
}

/// One fresh PostgreSQL instance, checkpoint and TrajectDB per threshold. Before its two
/// unchanged-TOAST UPDATEs the transaction buffers two 25,600-byte TOAST bodies plus 391 rows of
/// 200-byte filler, well over 64 KiB, so with a 1 KiB or 64 KiB threshold it has spilled before
/// both hydrations; with spill unset it stays in RAM.
fn run_tra34_live_pg_toast_hydration(tag: &str, spill_threshold: Option<usize>) {
    let tmp = TempDir::new(&format!("tra34_live_pg_{tag}"));
    let Some(pg) = LivePgHelper::try_spawn(&tmp.0) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_15_tra34_live_pg ({tag}): local postgres/initdb not found");
        return;
    };

    pg.exec("CREATE TABLE public.tdocs (id INT PRIMARY KEY, body TEXT, st INT);");
    // Generate incompressible 24 KiB text via md5 hashes so PG stores it out-of-line in TOAST!
    pg.exec(
        "INSERT INTO public.tdocs VALUES (2, (SELECT string_agg(md5('old_' || g::text), '') FROM generate_series(1, 800) g), 0);",
    );
    pg.exec("CREATE PUBLICATION pub_tra34 FOR TABLE public.tdocs;");

    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_tra34_live",
        "pub_tra34",
        tmp.0.join("tra34.pgcd"),
    );
    cfg.network_policy = loopback_policy();
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.tx_spill_threshold_bytes = spill_threshold;
    cfg.flush_interval = Duration::from_millis(30);
    cfg.status_interval = Duration::from_millis(80);
    cfg.socket_timeout = Duration::from_secs(5);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if runner.metrics().ready.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(runner.metrics().ready.load(Ordering::Acquire));

    // Single PG transaction with BOTH (b) INSERT + TOAST-unchanged UPDATE and (a) UPDATE TOAST + TOAST-unchanged UPDATE!
    pg.exec(
        "BEGIN; \
         INSERT INTO public.tdocs VALUES (1, (SELECT string_agg(md5('ins_' || g::text), '') FROM generate_series(1, 800) g), 1); \
         UPDATE public.tdocs SET body = (SELECT string_agg(md5('upd_' || g::text), '') FROM generate_series(1, 800) g), st = 1 WHERE id = 2; \
         INSERT INTO public.tdocs SELECT g, repeat('z', 200), 0 FROM generate_series(10, 400) g; \
         UPDATE public.tdocs SET st = 2 WHERE id = 1; \
         UPDATE public.tdocs SET st = 2 WHERE id = 2; \
         COMMIT;",
    );

    let wait_dl = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < wait_dl {
        if let Ok(r) =
            db.query("SELECT count() FROM tdocs FINAL WHERE id IN (1, 2) AND st = 2 AND _peerdb_is_deleted = 0")
            && r.rows.first().and_then(|row| row.first()) == Some(&JsonValue::Int(2))
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    shutdown.store(true, Ordering::Release);
    let _ = h.join();

    let spills = runner.metrics().tx_spills_total.load(Ordering::Acquire);
    if spill_threshold.is_some() {
        assert!(spills >= 1, "TRA-34 Live PG ({tag}): expected the TX to spill");
    } else {
        assert_eq!(spills, 0, "TRA-34 Live PG ({tag}): spill is unset, nothing may spill");
    }
    assert!(
        runner.metrics().toast_hydrations_total.load(Ordering::Acquire) >= 2,
        "TRA-34 Live PG ({tag}): expected unchanged-TOAST updates to increment toast_hydrations_total"
    );
    let reports = runner.verify_parity_deep().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(
        reports[0].matched,
        "TRA-34 Live PG ({tag}): deep parity mismatch on TOAST hydration: {:?}",
        reports[0]
    );
}

// ============================================================================
// TEST 16 (TRA-35): `RemoteHttpTrajectDbSink` deep parity + `trajectdb pg-mirror`
//                   CLI V2 flags (`--verify-parity-deep`, `--snapshot-parallelism`,
//                   `--tx-spill-threshold-mb`, `--heartbeat-interval-secs`,
//                   `--pgoutput-streaming`, `--error-policy dead-letter`)
// ============================================================================

#[test]
fn test_16_tra35_cli_v2_flags_and_remote_http_deep_parity() {
    let tmp = TempDir::new("tra35_cli_v2");
    let Some(pg) = LivePgHelper::try_spawn(&tmp.0) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_16_tra35: local postgres/initdb not found");
        return;
    };

    pg.exec("CREATE TABLE public.orders (id BIGINT PRIMARY KEY, total BIGINT NOT NULL);");
    pg.exec("INSERT INTO public.orders SELECT g, g * 10 FROM generate_series(1, 30) g;");
    pg.exec("CREATE PUBLICATION pub_tra35 FOR TABLE public.orders;");

    // 1. Start a real TrajectDB HTTP server and test `RemoteHttpTrajectDbSink` deep parity!
    let http_db_dir = tmp.0.join("http_db");
    let srv_handle = trajectdb::spawn_server(
        TrajectDb::open(DbConfig::new(&http_db_dir)).unwrap(),
        "127.0.0.1:0",
        2,
    )
    .expect("spawn TrajectDB HTTP server");
    let target_url = format!("http://{}", srv_handle.addr);

    let remote_sink: Arc<dyn PgCdcSink> = Arc::new(
        trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
            &target_url,
            None,
            None,
            None,
            loopback_policy(),
        )
        .unwrap(),
    );
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_tra35_http",
        "pub_tra35",
        tmp.0.join("tra35_http.pgcd"),
    );
    cfg.network_policy = loopback_policy();
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.flush_interval = Duration::from_millis(30);
    cfg.status_interval = Duration::from_millis(80);
    cfg.socket_timeout = Duration::from_secs(5);

    let runner = Arc::new(PgMirrorRunner::new(cfg, remote_sink).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    let dl = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < dl {
        if runner.metrics().ready.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(runner.metrics().ready.load(Ordering::Acquire));

    let remote_reports = runner.verify_parity_deep().expect(
        "TRA-35: RemoteHttpTrajectDbSink must support verify_parity_deep()",
    );
    assert_eq!(remote_reports.len(), 1);
    assert!(
        remote_reports[0].matched && remote_reports[0].pg_row_count == 30,
        "TRA-35: remote HTTP deep parity mismatch: {:?}",
        remote_reports[0]
    );
    shutdown.store(true, Ordering::Release);
    let _ = h.join();

    // 2. Invoke shipped `trajectdb pg-mirror` binary with V2 flags + `--verify-parity-deep`
    //    against `--target-url`!
    let dsn = format!(
        "postgres://{}:{}@127.0.0.1:{}/postgres?sslmode=disable",
        pg.user, pg.password, pg.port
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "pg-mirror",
            "--pg-dsn",
            &dsn,
            "--slot",
            "slot_tra35_http",
            "--publication",
            "pub_tra35",
            "--target-url",
            &target_url,
            "--checkpoint",
            tmp.0.join("tra35_http.pgcd").to_str().unwrap(),
            "--allow-private-endpoints",
            "--pgoutput-proto-version",
            "2",
            "--pgoutput-streaming",
            "--snapshot-parallelism",
            "2",
            "--tx-spill-threshold-mb",
            "1",
            "--heartbeat-interval-secs",
            "5",
            "--error-policy",
            "dead-letter",
            "--verify-parity-deep",
        ])
        .output()
        .expect("run trajectdb pg-mirror --verify-parity-deep");
    assert!(
        out.status.success(),
        "TRA-35: pg-mirror V2 flags + --verify-parity-deep failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"matched\":true") && stdout.contains("\"pg_row_count\":30"),
        "TRA-35: expected deep parity JSON with matched=true, got: {stdout}"
    );
    drop(srv_handle);
}

fn enc_truncate(stream_subxid: Option<u32>, rel_ids: &[u32]) -> Vec<u8> {
    let mut b = vec![b'T'];
    if let Some(sx) = stream_subxid {
        b.extend_from_slice(&sx.to_be_bytes());
    }
    b.extend_from_slice(&(rel_ids.len() as u32).to_be_bytes());
    b.push(0); // options
    for &rid in rel_ids {
        b.extend_from_slice(&rid.to_be_bytes());
    }
    b
}

// ============================================================================
// TEST 17 (TRA-34): Spilled encrypted TX with 5,000+ unchanged-TOAST UPDATEs,
//                   PK-changing UPDATE, aborted subxid, DELETE/TRUNCATE barriers,
//                   AND tampered spill frame under DeadLetter MUST fail closed!
// ============================================================================

struct TamperSpillOnLookupSink {
    inner: LocalTrajectDbSink,
    spill_dir: PathBuf,
    tampered: AtomicBool,
}

impl PgCdcSink for TamperSpillOnLookupSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        if !self.tampered.swap(true, Ordering::AcqRel) {
            for entry in std::fs::read_dir(&self.spill_dir).unwrap().flatten() {
                let p = entry.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".spill.") && n.ends_with(".tmp"))
                {
                    let mut bytes = std::fs::read(&p).unwrap();
                    assert!(
                        bytes.len() > 24,
                        "expected flushed spill frame 0 on disk before tamper (len={})",
                        bytes.len()
                    );
                    bytes[22] ^= 0xFF;
                    std::fs::write(&p, &bytes).unwrap();
                    break;
                }
            }
        }
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }
}

#[test]
fn test_17_tra34_spilled_toast_o1_5000_updates_encrypted_and_tamper_never_dlqs() {
    // Part A: 5,050 unchanged-TOAST UPDATEs + PK-change + aborted subxid + DELETE + TRUNCATE
    //         in a single KMS-encrypted spilled streaming transaction.
    let tmp = TempDir::new("tra34_o1_5k");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let kr = Arc::new(KeyRing::new(1, [0x4Du8; 32]));

    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(5_200);
    let mut lsn = 0x2000u64;
    let mut next_lsn = || -> u64 {
        lsn += 16;
        lsn
    };
    let rel_bytes = enc_relation(
        None,
        301,
        "public",
        "docs",
        &[
            (true, "id", 20),
            (false, "tag", 25),
            (false, "big", 25),
        ],
    );
    let l = next_lsn();
    frames.push(pg_xlog_data(l, l, &rel_bytes));

    // Streamed TX xid=700
    let l = next_lsn();
    frames.push(pg_xlog_data(l, l, &enc_stream_start(700, true)));

    // 1. Insert id=1 with big TOAST, then TRUNCATE, then re-insert id=1 with post-TRUNCATE TOAST.
    let l = next_lsn();
    frames.push(pg_xlog_data(
        l,
        l,
        &enc_insert(
            Some(700),
            301,
            &[
                PgTupleCol::Text("1".into()),
                PgTupleCol::Text("pre_trunc".into()),
                PgTupleCol::Text("OLD_PRE_TRUNC_TOAST".into()),
            ],
        ),
    ));
    let l = next_lsn();
    frames.push(pg_xlog_data(l, l, &enc_truncate(Some(700), &[301])));
    let l = next_lsn();
    frames.push(pg_xlog_data(
        l,
        l,
        &enc_insert(
            Some(700),
            301,
            &[
                PgTupleCol::Text("1".into()),
                PgTupleCol::Text("v0".into()),
                PgTupleCol::Text("EXACT_POST_TRUNC_TOAST_1".into()),
            ],
        ),
    ));

    // 2. Savepoint subxid=701 overwrites id=1 TOAST + deletes id=1, then ABORTS!
    let l = next_lsn();
    frames.push(pg_xlog_data(
        l,
        l,
        &enc_update(
            Some(701),
            301,
            None,
            &[
                PgTupleCol::Text("1".into()),
                PgTupleCol::Text("aborted".into()),
                PgTupleCol::Text("BAD_ABORTED_TOAST".into()),
            ],
        ),
    ));
    let l = next_lsn();
    frames.push(pg_xlog_data(
        l,
        l,
        &enc_delete(
            Some(701),
            301,
            &[PgTupleCol::Text("1".into()), PgTupleCol::Null, PgTupleCol::Null],
        ),
    ));
    let l = next_lsn();
    frames.push(pg_xlog_data(l, l, &enc_stream_abort(700, 701, None)));

    // 3. 5,050 unchanged-TOAST UPDATEs on id=1 (with O(N^2) this would do ~12.7M JSON+AEAD decodes!)
    for step in 1..=5_050u32 {
        let l = next_lsn();
        frames.push(pg_xlog_data(
            l,
            l,
            &enc_update(
                Some(700),
                301,
                None,
                &[
                    PgTupleCol::Text("1".into()),
                    PgTupleCol::Text(format!("step_{step}")),
                    PgTupleCol::UnchangedToast,
                ],
            ),
        ));
    }

    // 4. PK-changing UPDATE (id=1 -> id=2) carrying unchanged TOAST `'u'`!
    let l = next_lsn();
    frames.push(pg_xlog_data(
        l,
        l,
        &enc_update(
            Some(700),
            301,
            Some((
                b'K',
                &[PgTupleCol::Text("1".into()), PgTupleCol::Null, PgTupleCol::Null],
            )),
            &[
                PgTupleCol::Text("2".into()),
                PgTupleCol::Text("moved_pk".into()),
                PgTupleCol::UnchangedToast,
            ],
        ),
    ));

    let l = next_lsn();
    frames.push(pg_xlog_data(l, l, &enc_stream_stop()));
    let commit_lsn = next_lsn();
    frames.push(pg_xlog_data(
        commit_lsn,
        commit_lsn,
        &enc_stream_commit(700, commit_lsn, commit_lsn, 1000),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "docs".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("tag".into(), 25, true),
                ("big".into(), 25, true),
            ],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );

    let mut cfg = make_base_cfg(port, "slot_tra34_5k", "tdb_pub", &tmp);
    cfg.tx_spill_threshold_bytes = Some(1);
    cfg.pgoutput_proto_version = 2;
    cfg.pgoutput_streaming = true;
    cfg.key_ring = Some(Arc::clone(&kr));
    cfg.socket_timeout = Duration::from_secs(10);
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let t0 = std::time::Instant::now();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    let elapsed = t0.elapsed();
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(
        runner.metrics().tx_spills_total.load(Ordering::Acquire) >= 1,
        "expected TX to spill to disk"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "TRA-34: 5,050 spilled encrypted TOAST UPDATEs took too long ({elapsed:?}); O(N^2) regression?"
    );
    let rows = db
        .query("SELECT id, tag, big FROM docs FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
        .unwrap();
    assert_eq!(
        rows.rows,
        vec![vec![
            JsonValue::Int(2),
            JsonValue::String("moved_pk".into()),
            JsonValue::String("EXACT_POST_TRUNC_TOAST_1".into()),
        ]],
        "TRA-34: PK-changing unchanged-TOAST UPDATE after 5,050 spilled updates + aborted subxid + TRUNCATE must preserve exact TOAST"
    );

    // Part B: Tampered spill frame during `'u'` TOAST hydration under `DeadLetter` policy MUST
    //         return Err and MUST NOT route to DLQ or commit!
    let tmp_b = TempDir::new("tra34_tamper_dlq");
    let db_b = Arc::new(TrajectDb::open(DbConfig::new(tmp_b.0.join("db"))).unwrap());
    let tamper_sink = Arc::new(TamperSpillOnLookupSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db_b)),
        spill_dir: tmp_b.0.clone(),
        tampered: AtomicBool::new(false),
    });
    let sink_b: Arc<dyn PgCdcSink> = tamper_sink.clone();

    // Seed id=999 in snapshot so UPDATE id=999 with 'u' hits `fetch_latest_row_by_pk` (which
    // deterministically tampers frame 0 on disk!), followed immediately by UPDATE id=1 with 'u'!
    let mut frames_b = vec![
        pg_xlog_data(
            0x2000,
            0x2000,
            &enc_relation(
                None,
                302,
                "public",
                "docs",
                &[
                    (true, "id", 20),
                    (false, "tag", 25),
                    (false, "big", 25),
                ],
            ),
        ),
        pg_xlog_data(0x2010, 0x2010, &enc_begin(0x9000, 1000, 801)),
        pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                None,
                302,
                &[
                    PgTupleCol::Text("1".into()),
                    PgTupleCol::Text("init".into()),
                    // > 72 KiB so BufWriter (64 KiB) flushes frame 0 header+payload to disk immediately!
                    PgTupleCol::Text("A".repeat(72 * 1024)),
                ],
            ),
        ),
        // Untouched key id=999 -> O(1) miss in spill index -> calls sink.fetch_latest_row_by_pk -> tampers frame 0!
        pg_xlog_data(
            0x3000,
            0x3000,
            &enc_update(
                None,
                302,
                None,
                &[
                    PgTupleCol::Text("999".into()),
                    PgTupleCol::Text("trigger_tamper".into()),
                    PgTupleCol::UnchangedToast,
                ],
            ),
        ),
        // Now hydrate id=1 from the tampered spill frame 0!
        pg_xlog_data(
            0x4000,
            0x4000,
            &enc_update(
                None,
                302,
                None,
                &[
                    PgTupleCol::Text("1".into()),
                    PgTupleCol::Text("must_fail_closed".into()),
                    PgTupleCol::UnchangedToast,
                ],
            ),
        ),
        pg_xlog_data(0x9000, 0x9000, &enc_commit(0x9000, 0x9000, 1000)),
    ];
    let _ = &mut frames_b;

    let stop_b = Arc::new(AtomicBool::new(false));
    let (port_b, srv_b) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "docs".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("tag".into(), 25, true),
                ("big".into(), 25, true),
            ],
            pks: vec!["id".into()],
            snapshot_rows: vec!["999\tseed\tseed_toast_999".into()],
            ctid_pages: None,
        }],
        frames_b,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_b),
    );

    let mut cfg_b = make_base_cfg(port_b, "slot_tra34_tamper", "tdb_pub", &tmp_b);
    cfg_b.tx_spill_threshold_bytes = Some(1);
    cfg_b.error_policy = PgCdcErrorPolicy::DeadLetter {
        table_name: DEFAULT_PG_CDC_DLQ_TABLE.into(),
    };
    let runner_b = PgMirrorRunner::new(cfg_b, sink_b).unwrap();
    let res_b = runner_b.run_single_session(&AtomicBool::new(false));
    stop_b.store(true, Ordering::Release);
    let _ = srv_b.join();

    assert!(
        tamper_sink.tampered.load(Ordering::Acquire),
        "test setup must have tampered spill frame 0"
    );
    let err_b = res_b.expect_err("TRA-34: tampered spill frame must return Err even under DeadLetter policy");
    assert!(
        err_b.to_string().contains("PG CDC spill"),
        "expected spill corruption error, got: {err_b}"
    );
    assert_eq!(
        runner_b.metrics().dlq_rows_total.load(Ordering::Acquire),
        0,
        "TRA-34: spill corruption MUST NEVER be routed to DLQ"
    );
    assert_eq!(
        runner_b.checkpoint_snapshot().unwrap().confirmed_flush_lsn,
        0x1000,
        "TRA-34: corrupted spilled TX MUST NOT advance confirmed_flush_lsn or commit"
    );
}

// ============================================================================
// TEST 18 (TRA-33): Content-bound BLAKE3 Idempotency-Keys prevent silent drops
//                   on partial-flush replay (different batching) & post-TRUNCATE
//                   replay against a real TrajectDB HTTP server!
// ============================================================================

struct FailOnNthInsertSink {
    inner: trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink,
    calls: AtomicUsize,
    fail_on_call: usize, // 0 = disabled
    recorded_keys: Arc<Mutex<Vec<String>>>,
}

impl PgCdcSink for FailOnNthInsertSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        self.recorded_keys
            .lock()
            .unwrap()
            .push(idempotency_key.to_string());
        let call_num = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
        if self.fail_on_call > 0 && call_num == self.fail_on_call {
            return Err(trajectdb::error::DbError::Http(format!(
                "simulated transient drop on insert call #{call_num}"
            )));
        }
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }
}

#[test]
fn test_18_tra33_content_bound_idempotency_keys_partial_flush_and_post_truncate_replay() {
    let tmp = TempDir::new("tra33_http_replay");
    let http_db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("http_db"))).unwrap());
    let srv_handle = trajectdb::spawn_server(
        TrajectDb::open(DbConfig::new(tmp.0.join("http_db_srv"))).unwrap(),
        "127.0.0.1:0",
        2,
    )
    .expect("spawn TrajectDB HTTP server");
    let target_url = format!("http://{}", srv_handle.addr);
    drop(http_db);

    let make_remote = |fail_on_call: usize, keys: Arc<Mutex<Vec<String>>>| -> Arc<dyn PgCdcSink> {
        Arc::new(FailOnNthInsertSink {
            inner: trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
                &target_url,
                None,
                None,
                None,
                loopback_policy(),
            )
            .unwrap(),
            calls: AtomicUsize::new(0),
            fail_on_call,
            recorded_keys: keys,
        })
    };

    // Part A: Partial-flush replay with different batch grouping (Run 1: 1 row/chunk, fails on
    //         chunk 2; Run 2: 10 rows/chunk so [id=1, id=2] grouped together).
    let frames_a = vec![
        pg_xlog_data(
            0x2000,
            0x2000,
            &enc_relation(
                None,
                401,
                "public",
                "items",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x2010, 0x2010, &enc_begin(0x2030, 1000, 901)),
        pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                None,
                401,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("a".into())],
            ),
        ),
        pg_xlog_data(0x2030, 0x2030, &enc_commit(0x2030, 0x2030, 1000)),
        pg_xlog_data(0x3010, 0x3010, &enc_begin(0x3030, 2000, 902)),
        pg_xlog_data(
            0x3020,
            0x3020,
            &enc_insert(
                None,
                401,
                &[PgTupleCol::Text("2".into()), PgTupleCol::Text("b".into())],
            ),
        ),
        pg_xlog_data(0x3030, 0x3030, &enc_commit(0x3030, 0x3030, 2000)),
    ];

    let stop_a = Arc::new(AtomicBool::new(false));
    let (port_a, srv_a) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "items".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames_a,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_a),
    );

    let keys_a1 = Arc::new(Mutex::new(Vec::new()));
    let mut cfg_a1 = make_base_cfg(port_a, "slot_tra33_a", "tdb_pub", &tmp);
    cfg_a1.snapshot_batch_rows = 1;
    cfg_a1.flush_max_rows = 100;
    cfg_a1.flush_interval = Duration::from_secs(60);
    let runner_a1 = PgMirrorRunner::new(cfg_a1, make_remote(2, Arc::clone(&keys_a1))).unwrap();
    let err_a1 = runner_a1.run_single_session(&AtomicBool::new(false));
    // A clean mock session also returns Err (CopyDone), so check that it is the injected failure.
    assert!(
        matches!(&err_a1, Err(e) if e.to_string().contains("simulated transient drop")),
        "Run 1 must fail on the injected 2nd insert chunk, got {err_a1:?}"
    );

    // Run 2 replays with larger batch grouping (10 rows/chunk -> [id=1, id=2] in one request!)
    let keys_a2 = Arc::new(Mutex::new(Vec::new()));
    let mut cfg_a2 = make_base_cfg(port_a, "slot_tra33_a", "tdb_pub", &tmp);
    cfg_a2.snapshot_batch_rows = 10;
    cfg_a2.flush_max_rows = 100;
    cfg_a2.flush_interval = Duration::from_secs(60);
    let runner_a2 = PgMirrorRunner::new(cfg_a2, make_remote(0, Arc::clone(&keys_a2))).unwrap();
    let res_a2 = runner_a2.run_single_session(&AtomicBool::new(false));
    stop_a.store(true, Ordering::Release);
    let _ = srv_a.join();
    tra33_assert_stream_end(&res_a2, "test_18 Part A replay");

    let k1 = keys_a1.lock().unwrap().clone();
    let k2 = keys_a2.lock().unwrap().clone();
    assert!(!k1.is_empty() && !k2.is_empty());
    assert_ne!(
        k1[0], k2[0],
        "TRA-33: different batch grouping on replay must produce distinct content-bound key"
    );
    let remote_check = trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
        &target_url,
        None,
        None,
        None,
        loopback_policy(),
    )
    .unwrap();
    assert_eq!(
        remote_check.count_live_rows("items", "_peerdb_is_deleted").unwrap(),
        2,
        "TRA-33: both rows must be delivered on partial-flush replay with different grouping"
    );

    // Part B: Post-TRUNCATE replay against the same live HTTP server!
    //         TX1 INSERT id=10 -> TX2 TRUNCATE -> TX3 INSERT id=20 (succeeds & cached 600s!)
    //         -> TX4 INSERT id=30 (fails before checkpoint!).
    //         Replay MUST re-insert id=20 after the replayed TRUNCATE (fresh truncate epoch)!
    let tmp_b = TempDir::new("tra33_http_trunc");
    let frames_b = vec![
        pg_xlog_data(
            0x2000,
            0x2000,
            &enc_relation(
                None,
                402,
                "public",
                "trunc_items",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x2010, 0x2010, &enc_begin(0x2030, 1000, 911)),
        pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                None,
                402,
                &[PgTupleCol::Text("10".into()), PgTupleCol::Text("pre".into())],
            ),
        ),
        pg_xlog_data(0x2030, 0x2030, &enc_commit(0x2030, 0x2030, 1000)),
        pg_xlog_data(0x3010, 0x3010, &enc_begin(0x3030, 2000, 912)),
        pg_xlog_data(0x3020, 0x3020, &enc_truncate(None, &[402])),
        pg_xlog_data(0x3030, 0x3030, &enc_commit(0x3030, 0x3030, 2000)),
        pg_xlog_data(0x4010, 0x4010, &enc_begin(0x4030, 3000, 913)),
        pg_xlog_data(
            0x4020,
            0x4020,
            &enc_insert(
                None,
                402,
                &[PgTupleCol::Text("20".into()), PgTupleCol::Text("post_trunc_must_survive".into())],
            ),
        ),
        pg_xlog_data(0x4030, 0x4030, &enc_commit(0x4030, 0x4030, 3000)),
        pg_xlog_data(0x5010, 0x5010, &enc_begin(0x5030, 4000, 914)),
        pg_xlog_data(
            0x5020,
            0x5020,
            &enc_insert(
                None,
                402,
                &[PgTupleCol::Text("30".into()), PgTupleCol::Text("final_row".into())],
            ),
        ),
        pg_xlog_data(0x5030, 0x5030, &enc_commit(0x5030, 0x5030, 4000)),
    ];

    let stop_b = Arc::new(AtomicBool::new(false));
    let (port_b, srv_b) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "trunc_items".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames_b,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_b),
    );

    let keys_b1 = Arc::new(Mutex::new(Vec::new()));
    let mut cfg_b1 = make_base_cfg(port_b, "slot_tra33_b", "tdb_pub", &tmp_b);
    cfg_b1.snapshot_batch_rows = 1;
    cfg_b1.flush_max_rows = 100;
    cfg_b1.flush_interval = Duration::from_secs(60);
    // Call 1 = TX1 (id=10), then TRUNCATE, Call 2 = TX3 (id=20) succeeds & caches 2xx, Call 3 = TX4 (id=30) FAILS!
    let runner_b1 = PgMirrorRunner::new(cfg_b1, make_remote(3, Arc::clone(&keys_b1))).unwrap();
    let res_b1 = runner_b1.run_single_session(&AtomicBool::new(false));
    assert!(
        matches!(&res_b1, Err(e) if e.to_string().contains("simulated transient drop")),
        "Run 1 must fail on the injected 3rd insert chunk, got {res_b1:?}"
    );

    let keys_b2 = Arc::new(Mutex::new(Vec::new()));
    let mut cfg_b2 = make_base_cfg(port_b, "slot_tra33_b", "tdb_pub", &tmp_b);
    cfg_b2.snapshot_batch_rows = 1;
    cfg_b2.flush_max_rows = 100;
    cfg_b2.flush_interval = Duration::from_secs(60);
    let runner_b2 = PgMirrorRunner::new(cfg_b2, make_remote(0, Arc::clone(&keys_b2))).unwrap();
    let res_b2 = runner_b2.run_single_session(&AtomicBool::new(false));
    stop_b.store(true, Ordering::Release);
    let _ = srv_b.join();
    tra33_assert_stream_end(&res_b2, "test_18 Part B replay");

    let kb1 = keys_b1.lock().unwrap().clone();
    let kb2 = keys_b2.lock().unwrap().clone();
    assert!(kb1.len() >= 2 && kb2.len() >= 3);
    assert_ne!(
        kb1[1], kb2[1],
        "TRA-33: post-TRUNCATE replay must produce a distinct content-bound key (not cached pre-replay key)"
    );
    assert_eq!(
        remote_check
            .count_live_rows("trunc_items", "_peerdb_is_deleted")
            .unwrap(),
        2,
        "TRA-33: post-TRUNCATE replay must deliver BOTH id=20 and id=30 (no 600s cache drop!)"
    );
    let row20 = remote_check
        .fetch_latest_row_by_pk("trunc_items", &[("id".into(), JsonValue::Int(20))])
        .unwrap()
        .expect("id=20 must survive post-TRUNCATE replay");
    assert_eq!(
        row20.get("v"),
        Some(&JsonValue::String("post_trunc_must_survive".into()))
    );
    drop(srv_handle);
}

// ============================================================================
// TEST 19 (TRA-35): CLI `--heal-drift` rejected without `--verify-parity-deep`
//                   and `--dlq-table` help advertises `_trajectdb_cdc_dlq`.
// ============================================================================

#[test]
fn test_19_tra35_cli_heal_drift_requires_verify_parity_deep_and_dlq_help() {
    // 1. `--heal-drift` without `--verify-parity-deep` MUST exit non-zero with clear error.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--slot",
            "slot_cli_guard",
            "--publication",
            "pub_cli_guard",
            "--data",
            "/tmp/nonexistent_tdb_tra35_guard",
            "--heal-drift",
        ])
        .output()
        .expect("run trajectdb pg-mirror --heal-drift");
    assert!(
        !out.status.success(),
        "TRA-35: --heal-drift without --verify-parity-deep must fail with non-zero exit code"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--heal-drift requires --verify-parity-deep"),
        "TRA-35: expected clear --verify-parity-deep requirement error, got stderr={stderr}"
    );

    // 2. `pg-mirror --help` MUST advertise `_trajectdb_cdc_dlq` (not stale `pg_cdc_dlq`).
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["pg-mirror", "--help"])
        .output()
        .expect("run trajectdb pg-mirror --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("default: _trajectdb_cdc_dlq"),
        "TRA-35: --dlq-table help must advertise default: _trajectdb_cdc_dlq, got:\n{help_out}"
    );
    assert!(
        !help_out.contains("default: pg_cdc_dlq"),
        "TRA-35: stale default: pg_cdc_dlq must not appear in --help"
    );
}

#[test]
fn test_17_tra35_pg_mirror_help_dlq_default() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["pg-mirror", "--help"])
        .output()
        .expect("run trajectdb pg-mirror --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("default: {DEFAULT_PG_CDC_DLQ_TABLE}")),
        "TRA-35: pg-mirror --help must document the real DLQ default, got: {stdout}"
    );
}

#[test]
fn test_18_tra35_heal_drift_requires_deep() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["pg-mirror", "--heal-drift"])
        .output()
        .expect("run trajectdb pg-mirror --heal-drift");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("--heal-drift requires --verify-parity-deep"),
        "TRA-35: --heal-drift without --verify-parity-deep must fail, got: {stderr}"
    );
}

#[test]
fn test_20_one_shot_verify_and_heal_with_lagging_and_reloaded_checkpoint() {
    let tmp = TempDir::new("one_shot_lagging_heal");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let snap_rows: Vec<String> = (1..=20)
        .map(|i| format!("{i}\trow_{i}\t{}", i * 100))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let pg_wal_lsn = Arc::new(AtomicU64::new(0x5000));
    let (port, srv) = spawn_mock_pg_server_with_lsn(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
        Some(Arc::clone(&pg_wal_lsn)),
    );

    // 1. Seed initial mirrored state (saves on-disk checkpoint with confirmed_flush_lsn = 0x1000).
    let cfg = make_base_cfg(port, "slot_one_shot_heal", "tdb_pub", &tmp);
    let initial_runner = PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap();
    let _ = initial_runner.run_single_session(&AtomicBool::new(false));
    let frozen_ck = initial_runner.checkpoint_snapshot().unwrap();
    assert_eq!(frozen_ck.confirmed_flush_lsn, 0x1000);
    drop(initial_runner);

    // 2. Introduce all 3 drift classes while the worker is stopped and PG WAL has advanced to 0x5000.
    let corrupt_ver = 0x1000i64;
    let mut r5: CustomRow = BTreeMap::new();
    r5.insert("id".into(), JsonValue::Int(5));
    r5.insert("memo".into(), JsonValue::String("corrupted_5".into()));
    r5.insert("cents".into(), JsonValue::Int(999999));
    r5.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    r5.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    r5.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));

    let mut r10_del: CustomRow = BTreeMap::new();
    r10_del.insert("id".into(), JsonValue::Int(10));
    r10_del.insert("memo".into(), JsonValue::Null);
    r10_del.insert("cents".into(), JsonValue::Int(0));
    r10_del.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    r10_del.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));
    r10_del.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));

    let mut r999: CustomRow = BTreeMap::new();
    r999.insert("id".into(), JsonValue::Int(999));
    r999.insert("memo".into(), JsonValue::String("phantom".into()));
    r999.insert("cents".into(), JsonValue::Int(42));
    r999.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    r999.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    r999.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));

    db.insert_custom_rows("ledger", vec![r5, r10_del, r999]).unwrap();

    // 3. Construct a non-streaming one-shot runner (mirrors `pg-mirror --verify-parity-deep --heal-drift`).
    let one_shot = PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap();
    let drifted = one_shot.verify_parity_deep().unwrap();
    assert_eq!(drifted.len(), 1);
    assert_eq!(drifted[0].pg_read_lsn, 0x5000);
    assert_eq!(drifted[0].confirmed_flush_lsn, 0x1000);
    assert!(!drifted[0].caught_up);
    assert!(!drifted[0].matched);
    assert_eq!(drifted[0].mismatched_pks, vec!["[5]".to_string()]);
    assert_eq!(drifted[0].missing_in_trajectdb, vec!["[10]".to_string()]);
    assert_eq!(drifted[0].extra_in_trajectdb, vec!["[999]".to_string()]);

    let healed = one_shot
        .heal_table_drift(&drifted[0])
        .expect("one-shot heal must succeed when pg_current_wal_lsn > frozen_checkpoint");
    assert_eq!(healed, 3);

    let after = one_shot.verify_parity_deep().unwrap();
    assert!(after[0].matched, "expected full parity after one-shot heal, got {:?}", after[0]);

    // 4. Verify the catch-up wait loop reloads the checkpoint from disk while another worker advances it.
    pg_wal_lsn.store(0x7000, Ordering::Release);
    let ck_path = cfg.checkpoint_path.clone();
    let writer_h = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        let mut ck = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .expect("checkpoint exists on disk");
        ck.confirmed_flush_lsn = 0x7000;
        ck.save(&ck_path, None, None).unwrap();
    });
    let reloaded = one_shot.verify_parity_deep().unwrap();
    writer_h.join().unwrap();
    assert_eq!(reloaded[0].pg_read_lsn, 0x7000);
    assert_eq!(reloaded[0].confirmed_flush_lsn, 0x7000);
    assert!(reloaded[0].caught_up, "expected wait loop to reload advanced disk checkpoint");
    assert!(reloaded[0].matched);

    // 5. Verify an uncaught-up report is rejected once the on-disk checkpoint advances ahead of pg_read_lsn.
    let stale_uncaught = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        pg_read_lsn: 0x8000,
        confirmed_flush_lsn: 0x7000,
        caught_up: false,
        ..reloaded[0].clone()
    };
    let mut ck_adv = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
        .unwrap()
        .unwrap();
    ck_adv.confirmed_flush_lsn = 0x9000;
    ck_adv.save(&cfg.checkpoint_path, None, None).unwrap();
    let stale_err = one_shot
        .heal_table_drift(&stale_uncaught)
        .expect_err("stale uncaught-up report must be rejected once disk checkpoint advances past pg_read_lsn");
    assert!(
        stale_err.to_string().contains("stale"),
        "expected stale report error, got: {stale_err}"
    );

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// TEST 20b (TRA-29 cdc-3): a one-shot runner reads the Object Store checkpoint copy
//                          that a worker on another host saved, and never writes it
// ============================================================================

#[test]
fn test_20b_tra29_one_shot_verify_and_heal_read_object_store_checkpoint() {
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

    let tmp = TempDir::new("one_shot_remote_ck");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));

    let snap_rows: Vec<String> = (1..=20)
        .map(|i| format!("{i}\trow_{i}\t{}", i * 100))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let pg_wal_lsn = Arc::new(AtomicU64::new(0x5000));
    let (port, srv) = spawn_mock_pg_server_with_lsn(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
        Some(Arc::clone(&pg_wal_lsn)),
    );

    // 1. Seed the mirror on this host: the local checkpoint file ends at 0x1000.
    let cfg = make_base_cfg(port, "slot_remote_ck", "tdb_pub", &tmp);
    let initial_runner = PgMirrorRunner::new(cfg.clone(), Arc::clone(&sink)).unwrap();
    let _ = initial_runner.run_single_session(&AtomicBool::new(false));
    assert_eq!(
        initial_runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn,
        0x1000
    );
    drop(initial_runner);

    // 2. A one-shot runner on this host with the object store configured. A worker on another
    //    host then advances to 0x5000 and saves only through the object store (its local file
    //    lives on that host).
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let remote = (Arc::clone(&store), "pg_mirror/slot_remote_ck.pgcd".to_string());
    let mut one_shot_cfg = cfg.clone();
    one_shot_cfg.checkpoint_object_store = Some(remote.clone());
    let one_shot = PgMirrorRunner::new(one_shot_cfg, Arc::clone(&sink)).unwrap();
    assert_eq!(one_shot.checkpoint_snapshot().unwrap().confirmed_flush_lsn, 0x1000);

    let other_host_ck_path = tmp.0.join("other_host_slot_remote_ck.ck");
    let mut other_host_ck = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
        .unwrap()
        .expect("seeded checkpoint exists on disk");
    other_host_ck.confirmed_flush_lsn = 0x5000;
    other_host_ck
        .save(&other_host_ck_path, None, Some(&remote))
        .unwrap();

    let reports = one_shot.verify_parity_deep().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].pg_read_lsn, 0x5000);
    assert_eq!(
        reports[0].confirmed_flush_lsn, 0x5000,
        "verify_parity_deep must read the checkpoint the other host saved through the object store"
    );
    assert!(reports[0].caught_up, "got {:?}", reports[0]);
    assert!(reports[0].matched, "got {:?}", reports[0]);

    // 3. A phantom row whose version (0x3000) is above this host's local checkpoint but below the
    //    object store copy. Heal stamps confirmed_flush_lsn + 1 from the object store copy, so
    //    its tombstone outranks the phantom; stamped from the local file (0x1001) it would lose.
    let mut r999: CustomRow = BTreeMap::new();
    r999.insert("id".into(), JsonValue::Int(999));
    r999.insert("memo".into(), JsonValue::String("phantom".into()));
    r999.insert("cents".into(), JsonValue::Int(42));
    r999.insert("_peerdb_version".into(), JsonValue::Int(0x3000));
    r999.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    r999.insert("_peerdb_synced_at".into(), JsonValue::String("2026-01-01T00:00:00Z".into()));
    db.insert_custom_rows("ledger", vec![r999]).unwrap();

    let drifted = one_shot.verify_parity_deep().unwrap();
    assert!(drifted[0].caught_up, "got {:?}", drifted[0]);
    assert_eq!(drifted[0].extra_in_trajectdb, vec!["[999]".to_string()]);
    let healed = one_shot
        .heal_table_drift(&drifted[0])
        .expect("caught-up report must heal");
    assert_eq!(healed, 1);
    let live_999 = db
        .query("SELECT count() FROM ledger FINAL WHERE id = 999 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(
        live_999.rows[0][0],
        JsonValue::Int(0),
        "heal tombstone must be versioned from the object store checkpoint and outrank the phantom"
    );
    let after = one_shot.verify_parity_deep().unwrap();
    assert!(after[0].matched, "got {:?}", after[0]);

    // 4. The other host advances to 0x9000 through the object store. An uncaught-up report taken
    //    at checkpoint 0x1000 with pg_read_lsn 0x6000 is now superseded and must be refused.
    other_host_ck.confirmed_flush_lsn = 0x9000;
    other_host_ck
        .save(&other_host_ck_path, None, Some(&remote))
        .unwrap();
    let superseded = PgDeepParityReport {
        matched: false,
        extra_in_trajectdb: vec!["[7]".into()],
        pg_read_lsn: 0x6000,
        confirmed_flush_lsn: 0x1000,
        caught_up: false,
        ..after[0].clone()
    };
    let err = one_shot
        .heal_table_drift(&superseded)
        .expect_err("heal must see the object store checkpoint moved past pg_read_lsn");
    assert!(
        err.to_string().contains("moved ahead of uncaught-up report"),
        "expected superseded-report rejection, got: {err}"
    );
    let live_7 = db
        .query("SELECT memo FROM ledger FINAL WHERE id = 7 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(live_7.rows.len(), 1);
    assert_eq!(live_7.rows[0][0], JsonValue::String("row_7".into()));

    // 5. Reading the object store copy never rewrites this host's local checkpoint file.
    let local_after = PgMirrorCheckpoint::load(&cfg.checkpoint_path, None, None)
        .unwrap()
        .expect("local checkpoint still exists");
    assert_eq!(local_after.confirmed_flush_lsn, 0x1000);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// TESTS 25-26 (TRA-35): the shipped `trajectdb pg-mirror` binary enforces
//                       `--max-slot-lag-hard-abort-mb` (flag and env var) and heals
//                       injected drift with `--verify-parity-deep --heal-drift` on both
//                       `--target-url` and `--data`. Each run gets its own mock server:
//                       the mock reports any slot as existing once one was created, and a
//                       second slot without a checkpoint is refused by design.
// ============================================================================

/// `trajectdb pg-mirror` against the mock PostgreSQL server on `port`, with the connection
/// settings of [`make_base_cfg`]: database `testdb`, user `postgres`, TLS off, loopback endpoints
/// allowed, publication `tdb_pub`, checkpoint at `checkpoint`. Inherited environment overrides
/// that would change the source, the target or the lag cap are removed, so only the test decides.
fn tra35_pg_mirror_cmd(
    port: u16,
    slot: &str,
    checkpoint: &std::path::Path,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    cmd.env("TRAJECTDB_PG_PASSWORD", "secret");
    for var in [
        "TRAJECTDB_PG_DSN",
        "TRAJECTDB_PG_TARGET_URL",
        "TRAJECTDB_PG_TABLES",
        "TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB",
    ] {
        cmd.env_remove(var);
    }
    cmd.args([
        "pg-mirror",
        "--pg-host",
        "127.0.0.1",
        "--pg-port",
        &port.to_string(),
        "--pg-db",
        "testdb",
        "--pg-user",
        "postgres",
        "--pg-tls-mode",
        "disable",
        "--allow-private-endpoints",
        "--slot",
        slot,
        "--publication",
        "tdb_pub",
        "--checkpoint",
        checkpoint.to_str().unwrap(),
    ]);
    cmd
}

/// Run `cmd` to completion with captured output. Fails the test if the process is still running
/// after `timeout`: a lag breaker that never trips would otherwise reconnect against the mock
/// forever.
fn tra35_run_to_exit(
    mut cmd: std::process::Command,
    timeout: Duration,
    what: &str,
) -> std::process::Output {
    let mut child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn trajectdb pg-mirror");
    let deadline = std::time::Instant::now() + timeout;
    while child.try_wait().expect("poll trajectdb pg-mirror").is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let out = child
                .wait_with_output()
                .expect("collect killed trajectdb pg-mirror output");
            panic!(
                "{what}: trajectdb pg-mirror still running after {timeout:?}; stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
    child
        .wait_with_output()
        .expect("collect trajectdb pg-mirror output")
}

/// Mock whose consistent point is 0/1000 and whose only replication frame is a keepalive at
/// `wal_end` (the same server as `test_06` Part B).
fn tra35_lag_mock(wal_end: u64) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "lag_src".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        vec![pg_keepalive(wal_end, true)],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );
    (port, stop, srv)
}

/// TRA-35: the shipped binary stops on a WAL surge past `--max-slot-lag-hard-abort-mb`, set by
/// flag or by `TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB`: it exits non-zero with the breaker error
/// and never acknowledges the surge, so the slot keeps its WAL. Control: the same mirror without
/// the cap processes the same keepalive and acknowledges it (the TRA-30 idle advance). The
/// library-only coverage of the breaker is `test_06` Part B.
#[test]
fn test_25_tra35_binary_max_slot_lag_hard_abort_flag_and_env_var() {
    let tmp = TempDir::new("tra35_bin_hard_abort");
    // ~47.7 MiB of WAL past the consistent point 0/1000, far above the 1 MiB cap.
    let surge_wal_end = 0x1000 + 50_000_000u64;

    // 1. `--max-slot-lag-hard-abort-mb 1`; 2. `TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB=1`.
    for (case, via_env) in [("flag", false), ("env", true)] {
        let (port, stop, srv) = tra35_lag_mock(surge_wal_end);
        let slot = format!("slot_hard_abort_{case}");
        let ck = tmp.0.join(format!("{slot}.ck"));
        let data_dir = tmp.0.join(format!("db_{case}"));
        let mut cmd = tra35_pg_mirror_cmd(port, &slot, &ck);
        cmd.args(["--data", data_dir.to_str().unwrap()]);
        if via_env {
            cmd.env("TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB", "1");
        } else {
            cmd.args(["--max-slot-lag-hard-abort-mb", "1"]);
        }
        let out = tra35_run_to_exit(cmd, Duration::from_secs(60), &slot);
        stop.store(true, Ordering::Release);
        let _ = srv.join();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "TRA-35 ({case}): pg-mirror must exit non-zero once slot lag passes the hard cap; stderr: {stderr}"
        );
        assert!(
            stderr.contains("exceeded hard circuit-breaker limit (1048576 bytes)")
                && stderr.contains("slot still retains WAL"),
            "TRA-35 ({case}): expected the hard slot-lag breaker error for a 1 MiB cap, got stderr: {stderr}"
        );
        let saved = PgMirrorCheckpoint::load(&ck, None, None)
            .unwrap()
            .expect("the snapshot must save a checkpoint before streaming starts");
        assert!(
            saved.snapshot_complete,
            "TRA-35 ({case}): the breaker must trip while streaming, after the snapshot"
        );
        assert_eq!(
            saved.confirmed_flush_lsn, 0x1000,
            "TRA-35 ({case}): the breaker must stop before the surge is acknowledged"
        );
    }

    // 3. Control: no cap. The same keepalive is acknowledged and checkpointed instead.
    let (port, stop, srv) = tra35_lag_mock(surge_wal_end);
    let slot = "slot_hard_abort_none";
    let ck = tmp.0.join(format!("{slot}.ck"));
    let mut cmd = tra35_pg_mirror_cmd(port, slot, &ck);
    cmd.args(["--data", tmp.0.join("db_none").to_str().unwrap()]);
    let mut child = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn uncapped trajectdb pg-mirror");
    let checkpointed_surge = || {
        PgMirrorCheckpoint::load(&ck, None, None)
            .ok()
            .flatten()
            .is_some_and(|c| c.confirmed_flush_lsn == surge_wal_end)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut acked_surge = false;
    let mut early_exit = None;
    while std::time::Instant::now() < deadline {
        acked_surge = checkpointed_surge();
        if acked_surge {
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            // Re-read once: the checkpoint may have landed just before the process exited.
            acked_surge = checkpointed_surge();
            if !acked_surge {
                early_exit = Some(status);
            }
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    assert!(
        early_exit.is_none(),
        "control: uncapped pg-mirror exited ({early_exit:?}) before acknowledging the keepalive"
    );
    assert!(
        acked_surge,
        "control: without --max-slot-lag-hard-abort-mb the mirror must checkpoint the keepalive at {}",
        format_pg_lsn(surge_wal_end)
    );
}

/// Mock serving `public.ledger` (30 rows: `id`, `memo`, `cents`) with no replication frames.
fn tra35_ledger_mock() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let snap_rows: Vec<String> = (1..=30)
        .map(|i| format!("{i}\tmemo_{i}\t{}", i * 100))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ledger".into(),
            cols: vec![
                ("id".into(), 20, false),
                ("memo".into(), 25, true),
                ("cents".into(), 20, false),
            ],
            pks: vec!["id".into()],
            snapshot_rows: snap_rows,
            ctid_pages: None,
        }],
        vec![],
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );
    (port, stop, srv)
}

/// Seed `public.ledger` from the mock on `port` into `db` with an in-process runner using
/// [`make_base_cfg`] (checkpoint `<tmp>/<slot>.ck`), confirm deep parity, then inject one stealth
/// drift of each class at version 0x1000, which is above the snapshot rows (0x0FFF) and below
/// the heal's repair version (`confirmed_flush_lsn + 1` = 0x1001):
/// - id 5: `cents` 500 -> 501 (mismatched);
/// - id 10: tombstoned (missing);
/// - id 999: phantom live row (extra).
fn tra35_seed_and_inject_drift(db: &TrajectDb, port: u16, slot: &str, tmp: &TempDir) {
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::new(db.clone())));
    let runner = PgMirrorRunner::new(make_base_cfg(port, slot, "tdb_pub", tmp), sink).unwrap();
    let _ = runner.run_single_session(&AtomicBool::new(false));
    let clean = runner.verify_parity_deep().unwrap();
    assert!(
        clean.len() == 1 && clean[0].matched && clean[0].pg_row_count == 30,
        "the seeded mirror must start in deep parity: {clean:?}"
    );
    assert_eq!(runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn, 0x1000);
    drop(runner);

    let drift_row = |id: i64, memo: JsonValue, cents: i64, deleted: i64| -> CustomRow {
        let mut r: CustomRow = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("memo".into(), memo);
        r.insert("cents".into(), JsonValue::Int(cents));
        r.insert("_peerdb_version".into(), JsonValue::Int(0x1000));
        r.insert("_peerdb_is_deleted".into(), JsonValue::Int(deleted));
        r.insert(
            "_peerdb_synced_at".into(),
            JsonValue::String("2026-01-01T00:00:00Z".into()),
        );
        r
    };
    db.insert_custom_rows(
        "ledger",
        vec![
            drift_row(5, JsonValue::String("memo_5".into()), 501, 0),
            drift_row(10, JsonValue::Null, 0, 1),
            drift_row(999, JsonValue::String("phantom".into()), 42, 0),
        ],
    )
    .unwrap();
}

/// The single table report in the JSON array `pg-mirror --verify-parity-deep` prints on stdout.
fn tra35_parity_report(stdout: &[u8]) -> JsonValue {
    let text = String::from_utf8_lossy(stdout);
    // The report array is printed last; `[{` skips any earlier `[tag]`-style log line.
    let line = text
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with("[{"))
        .unwrap_or_else(|| panic!("no deep parity JSON array on stdout: {text}"));
    let parsed = trajectdb::codec::json::parse(line.trim())
        .unwrap_or_else(|e| panic!("invalid deep parity JSON ({e}): {line}"));
    let reports = parsed
        .as_array()
        .unwrap_or_else(|| panic!("deep parity output must be a JSON array: {line}"));
    assert_eq!(reports.len(), 1, "expected exactly one table report: {line}");
    reports[0].clone()
}

/// The primary keys a deep parity report lists under `field`.
fn tra35_report_keys(report: &JsonValue, field: &str) -> Vec<String> {
    report
        .get(field)
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing '{field}' array in deep parity report {report:?}"))
        .iter()
        .map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("non-string key in '{field}': {v:?}"))
                .to_string()
        })
        .collect()
}

/// Run the shipped binary three times against the mock on `port` and the given sink:
/// 1. `--verify-parity-deep` exits non-zero ("found drift") and names exactly ids 5, 10 and 999;
/// 2. `--verify-parity-deep --heal-drift` heals exactly those 3 rows, re-verifies and exits 0;
/// 3. `--verify-parity-deep` again exits 0, so the repair is durable in the sink.
fn tra35_binary_detects_and_heals(port: u16, slot: &str, tmp: &TempDir, sink_args: &[&str]) {
    let ck = tmp.0.join(format!("{slot}.ck"));
    let run = |heal: bool| {
        let mut cmd = tra35_pg_mirror_cmd(port, slot, &ck);
        cmd.args(sink_args).arg("--verify-parity-deep");
        if heal {
            cmd.arg("--heal-drift");
        }
        tra35_run_to_exit(cmd, Duration::from_secs(60), slot)
    };

    let detect = run(false);
    let detect_err = String::from_utf8_lossy(&detect.stderr);
    assert!(
        !detect.status.success() && detect_err.contains("found drift"),
        "TRA-35 ({slot}): --verify-parity-deep alone must exit non-zero on drift; stderr: {detect_err}"
    );
    let drifted = tra35_parity_report(&detect.stdout);
    assert_eq!(drifted.get("matched").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(tra35_report_keys(&drifted, "mismatched_pks"), vec!["[5]".to_string()]);
    assert_eq!(
        tra35_report_keys(&drifted, "missing_in_trajectdb"),
        vec!["[10]".to_string()]
    );
    assert_eq!(
        tra35_report_keys(&drifted, "extra_in_trajectdb"),
        vec!["[999]".to_string()]
    );

    let heal = run(true);
    let heal_err = String::from_utf8_lossy(&heal.stderr);
    assert!(
        heal.status.success(),
        "TRA-35 ({slot}): --verify-parity-deep --heal-drift must heal and exit 0; stderr: {heal_err}"
    );
    assert!(
        heal_err.contains("healed 3 drifted row(s) on public.ledger -> ledger"),
        "TRA-35 ({slot}): expected exactly 3 healed rows, got stderr: {heal_err}"
    );
    let healed = tra35_parity_report(&heal.stdout);
    assert_eq!(
        healed.get("matched").and_then(JsonValue::as_bool),
        Some(true),
        "TRA-35 ({slot}): the re-verify after heal must match: {healed:?}"
    );

    let recheck = run(false);
    assert!(
        recheck.status.success(),
        "TRA-35 ({slot}): plain deep parity after the heal must exit 0; stderr: {}",
        String::from_utf8_lossy(&recheck.stderr)
    );
    assert_eq!(
        tra35_parity_report(&recheck.stdout)
            .get("matched")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
}

/// After the binary's heal, ids 5 and 10 carry PostgreSQL's values again, id 999 is gone and the
/// live row count is back to PostgreSQL's 30.
fn tra35_assert_healed_ledger(db: &TrajectDb) {
    let rows = db
        .query(
            "SELECT id, memo, cents FROM ledger FINAL \
             WHERE _peerdb_is_deleted = 0 AND id IN (5, 10, 999) ORDER BY id",
        )
        .unwrap();
    assert_eq!(
        rows.rows,
        vec![
            vec![
                JsonValue::Int(5),
                JsonValue::String("memo_5".into()),
                JsonValue::Int(500)
            ],
            vec![
                JsonValue::Int(10),
                JsonValue::String("memo_10".into()),
                JsonValue::Int(1000)
            ],
        ],
        "TRA-35: healed rows must carry PostgreSQL's values and the phantom row must be gone"
    );
    let live = db
        .query("SELECT count() FROM ledger FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(live.rows[0][0], JsonValue::Int(30));
}

/// TRA-35: `trajectdb pg-mirror --verify-parity-deep --heal-drift` repairs injected drift
/// through the shipped binary on both sinks (`--target-url` and `--data`). On each sink, deep
/// parity alone fails and names the three drifted keys, `--heal-drift` heals exactly those rows
/// and exits 0, and a later plain deep parity run passes. The library-only coverage of heal is
/// `test_07` and `test_20`.
#[test]
fn test_26_tra35_binary_verify_parity_deep_heal_drift_on_target_url_and_data() {
    let tmp = TempDir::new("tra35_bin_heal");

    // 1. `--target-url`: the server's database stays in-process for seeding, drift and checks.
    let (port, stop, srv) = tra35_ledger_mock();
    let http_db = TrajectDb::open(DbConfig::new(tmp.0.join("http_db"))).unwrap();
    let srv_handle = trajectdb::spawn_server(http_db.clone(), "127.0.0.1:0", 2)
        .expect("spawn TrajectDB HTTP server");
    let target_url = format!("http://{}", srv_handle.addr);
    tra35_seed_and_inject_drift(&http_db, port, "slot_heal_http", &tmp);
    tra35_binary_detects_and_heals(
        port,
        "slot_heal_http",
        &tmp,
        &["--target-url", target_url.as_str()],
    );
    tra35_assert_healed_ledger(&http_db);
    drop(srv_handle);
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    // 2. `--data`: every in-process handle on the directory is dropped before the binary opens it.
    let (port, stop, srv) = tra35_ledger_mock();
    let data_dir = tmp.0.join("local_db");
    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        tra35_seed_and_inject_drift(&db, port, "slot_heal_data", &tmp);
    }
    tra35_binary_detects_and_heals(
        port,
        "slot_heal_data",
        &tmp,
        &["--data", data_dir.to_str().unwrap()],
    );
    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        tra35_assert_healed_ledger(&db);
    }
    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

// ============================================================================
// TESTS 21-24 (TRA-33): byte-bounded flush chunks, spilled COMMIT PREPARED,
//                       remote 16 MiB `-c{N}` sub-chunk keys, spill-prefix replay
// ============================================================================

/// One `insert_rows` call seen by [`Tra33RecordingSink`].
#[derive(Debug, Clone)]
struct Tra33SinkCall {
    table: String,
    rows: usize,
    /// Size of the NDJSON body these rows form on the remote sink (one line per row).
    ndjson_bytes: usize,
    key: String,
}

/// Local sink that records the table, row count, NDJSON size and key of every `insert_rows` call.
struct Tra33RecordingSink {
    inner: LocalTrajectDbSink,
    calls: Arc<Mutex<Vec<Tra33SinkCall>>>,
}

impl PgCdcSink for Tra33RecordingSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        let ndjson_bytes = rows
            .iter()
            .map(|r| JsonValue::Object(r.clone()).to_canonical_string().len() + 1)
            .sum();
        self.calls.lock().unwrap().push(Tra33SinkCall {
            table: target_table.to_string(),
            rows: rows.len(),
            ndjson_bytes,
            key: idempotency_key.to_string(),
        });
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }
}

/// A mock session that consumed every frame ends at the mock's `CopyDone`. Anything else is a real
/// failure that `let _ = runner.run_single_session(..)` would hide.
fn tra33_assert_stream_end(res: &trajectdb::error::Result<()>, ctx: &str) {
    match res {
        Err(e) if e.to_string().contains("CopyDone") => {}
        other => panic!("{ctx}: session must consume every mock frame and stop at CopyDone, got {other:?}"),
    }
}

/// Append one `XLogData` frame at `*lsn` (payload built from that LSN) and advance `*lsn` by 16.
fn tra33_emit(frames: &mut Vec<Vec<u8>>, lsn: &mut u64, payload: impl FnOnce(u64) -> Vec<u8>) {
    let at = *lsn;
    frames.push(pg_xlog_data(at, at + 16, &payload(at)));
    *lsn += 16;
}

/// Names of `.spill.` temp files left in `dir` (spill files sit beside the checkpoint).
fn tra33_spill_files(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".spill."))
        .collect()
}

/// `public.<table> (id int8 PRIMARY KEY, v text)` with no snapshot rows.
fn tra33_text_table(table: &str) -> MockTableSpec {
    MockTableSpec {
        schema: "public".into(),
        table: table.into(),
        cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
        pks: vec!["id".into()],
        snapshot_rows: vec![],
        ctid_pages: None,
    }
}

/// TRA-33: `snapshot_batch_bytes` bounds every flush chunk by bytes, on the spilled path and on the
/// in-RAM WAL path. 40 rows of ~10 KB with a 64 KiB bound (the clamp floor) and the default
/// 4096-row cap: only the byte bound can split them, so one 40-row call means it is ignored.
#[test]
fn test_21_tra33_snapshot_batch_bytes_bounds_spilled_and_wal_flush_chunks() {
    const BYTE_BOUND: usize = 64 * 1024;
    for (label, spill) in [("spill", Some(1024usize)), ("wal", None)] {
        let tmp = TempDir::new(&format!("tra33_byte_bound_{label}"));
        let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sink: Arc<dyn PgCdcSink> = Arc::new(Tra33RecordingSink {
            inner: LocalTrajectDbSink::new(Arc::clone(&db)),
            calls: Arc::clone(&calls),
        });

        let mut frames = Vec::new();
        let mut lsn = 0x2000u64;
        tra33_emit(&mut frames, &mut lsn, |_| {
            enc_relation(
                None,
                210,
                "public",
                "bytes_tbl",
                &[(true, "id", 20), (false, "v", 25)],
            )
        });
        tra33_emit(&mut frames, &mut lsn, |_| enc_begin(0x9000, 1000, 611));
        for i in 1..=40i64 {
            tra33_emit(&mut frames, &mut lsn, |_| {
                enc_insert(
                    None,
                    210,
                    &[
                        PgTupleCol::Text(i.to_string()),
                        PgTupleCol::Text(format!("{i:05}_{}", "b".repeat(10_000))),
                    ],
                )
            });
        }
        frames.push(pg_xlog_data(0x9000, 0x9000, &enc_commit(0x9000, 0x9000, 1000)));

        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_mock_pg_server(
            vec![tra33_text_table("bytes_tbl")],
            frames,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&stop),
        );
        let mut cfg = make_base_cfg(port, &format!("slot_tra33_bytes_{label}"), "tdb_pub", &tmp);
        cfg.tx_spill_threshold_bytes = spill;
        cfg.snapshot_batch_bytes = BYTE_BOUND;
        assert_eq!(
            cfg.snapshot_batch_rows, 4096,
            "the row cap stays at its default so only the byte bound can split the 40 rows"
        );
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let res = runner.run_single_session(&AtomicBool::new(false));
        stop.store(true, Ordering::Release);
        let _ = srv.join();
        tra33_assert_stream_end(&res, &format!("byte-bound {label}"));

        let calls: Vec<Tra33SinkCall> = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.table == "bytes_tbl")
            .cloned()
            .collect();
        let total: usize = calls.iter().map(|c| c.rows).sum();
        let max_rows = calls.iter().map(|c| c.rows).max().unwrap_or(0);
        assert_eq!(total, 40, "{label}: every row must reach the sink exactly once: {calls:?}");
        assert!(
            calls.len() >= 7,
            "{label}: 40 rows of ~10 KB under a 64 KiB bound need >= 7 insert calls: {calls:?}"
        );
        assert!(
            max_rows <= 6,
            "{label}: 7 rows of >= 10,000 bytes exceed 64 KiB, so no call may carry more than 6: {calls:?}"
        );
        assert!(
            max_rows >= 2,
            "{label}: the byte bound must still batch rows, not send one row per call: {calls:?}"
        );
        let key_prefix = if spill.is_some() { "pgcdc-spill-" } else { "pgcdc-wal-" };
        for c in &calls {
            assert!(
                c.ndjson_bytes <= BYTE_BOUND,
                "{label}: a call of {} rows formed {} NDJSON bytes, above the {BYTE_BOUND}-byte bound",
                c.rows,
                c.ndjson_bytes
            );
            assert!(
                c.key.starts_with(key_prefix),
                "{label}: key {} must come from the {key_prefix} flush path",
                c.key
            );
        }
        let spills = runner.metrics().tx_spills_total.load(Ordering::Acquire);
        if spill.is_some() {
            assert!(spills >= 1, "{label}: the 400 KB TX must spill above a 1 KiB threshold");
        } else {
            assert_eq!(spills, 0, "{label}: spill is off, nothing may spill");
        }
        let live = db
            .query("SELECT count() FROM bytes_tbl FINAL WHERE _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(live.rows[0][0], JsonValue::Int(40), "{label}: live rows");
        assert!(
            runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn >= 0x9000,
            "{label}: checkpoint must pass the commit after the last chunk"
        );
        assert!(tra33_spill_files(&tmp.0).is_empty(), "{label}: leaked spill file");
    }
}

/// TRA-33: spilled transactions committed through two-phase commit stream from disk in bounded
/// chunks on COMMIT PREPARED, for classic `BEGIN PREPARE`/`PREPARE` and for streamed
/// `STREAM PREPARE`. A spilled prepared transaction that is rolled back sends nothing and leaves
/// no spill file.
#[test]
fn test_22_tra33_spilled_commit_prepared_and_rollback_prepared_stream_in_bounded_chunks() {
    let tmp = TempDir::new("tra33_spill_2pc");
    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let sink: Arc<dyn PgCdcSink> = Arc::new(Tra33RecordingSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        calls: Arc::clone(&calls),
    });

    let rel = 220u32;
    let rel_cols = [(true, "id", 20u32), (false, "v", 25u32)];
    let pad = "p".repeat(200);
    let row = |i: i64, tag: &str| -> [PgTupleCol; 2] {
        [
            PgTupleCol::Text(i.to_string()),
            PgTupleCol::Text(format!("{tag}_{i}_{pad}")),
        ]
    };

    let mut frames = Vec::new();
    let mut lsn = 0x2000u64;
    tra33_emit(&mut frames, &mut lsn, |_| {
        enc_relation(None, rel, "public", "prep_items", &rel_cols)
    });

    // (1) Classic 2PC, spilled, then ROLLBACK PREPARED: nothing may reach the sink.
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_begin_prepare(at, at + 16, 3000, 801, "gid_spill_rb")
    });
    for i in 1001..=1020i64 {
        tra33_emit(&mut frames, &mut lsn, |_| enc_insert(None, rel, &row(i, "rb")));
    }
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_prepare(at, at + 16, 3000, 801, "gid_spill_rb")
    });
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_rollback_prepared(at, at + 16, 3000, 3050, 801, "gid_spill_rb")
    });

    // (2) Classic 2PC, spilled, then COMMIT PREPARED: 30 inserts and a DELETE of id 7.
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_begin_prepare(at, at + 16, 3100, 802, "gid_spill_commit")
    });
    for i in 1..=30i64 {
        tra33_emit(&mut frames, &mut lsn, |_| enc_insert(None, rel, &row(i, "c")));
    }
    tra33_emit(&mut frames, &mut lsn, |_| {
        enc_delete(None, rel, &[PgTupleCol::Text("7".into()), PgTupleCol::Null])
    });
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_prepare(at, at + 16, 3100, 802, "gid_spill_commit")
    });
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_commit_prepared(at, at + 16, 3200, 802, "gid_spill_commit")
    });

    // (3) Streamed 2PC (STREAM PREPARE), spilled, then COMMIT PREPARED.
    tra33_emit(&mut frames, &mut lsn, |_| enc_stream_start(803, true));
    for i in 101..=130i64 {
        tra33_emit(&mut frames, &mut lsn, |_| enc_insert(Some(803), rel, &row(i, "s")));
    }
    tra33_emit(&mut frames, &mut lsn, |_| enc_stream_stop());
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_stream_prepare(at, at + 16, 3300, 803, "gid_spill_stream")
    });
    let last_commit_end = lsn + 16;
    tra33_emit(&mut frames, &mut lsn, |at| {
        enc_commit_prepared(at, at + 16, 3400, 803, "gid_spill_stream")
    });

    let stop = Arc::new(AtomicBool::new(false));
    let (port, srv) = spawn_mock_pg_server(
        vec![tra33_text_table("prep_items")],
        frames,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop),
    );
    let mut cfg = make_base_cfg(port, "slot_tra33_2pc", "tdb_pub", &tmp);
    cfg.pgoutput_proto_version = 4;
    cfg.pgoutput_streaming = true;
    cfg.pgoutput_two_phase = true;
    cfg.tx_spill_threshold_bytes = Some(1024);
    cfg.snapshot_batch_rows = 8;
    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let res = runner.run_single_session(&AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    tra33_assert_stream_end(&res, "spilled 2PC");

    let m = runner.metrics();
    assert_eq!(m.two_phase_prepared_total.load(Ordering::Relaxed), 3);
    assert_eq!(m.two_phase_committed_total.load(Ordering::Relaxed), 2);
    assert_eq!(m.two_phase_rolled_back_total.load(Ordering::Relaxed), 1);
    assert!(
        m.tx_spills_total.load(Ordering::Relaxed) >= 3,
        "all three prepared TXs must spill above a 1 KiB threshold"
    );

    let calls: Vec<Tra33SinkCall> = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.table == "prep_items")
        .cloned()
        .collect();
    let total: usize = calls.iter().map(|c| c.rows).sum();
    assert!(
        (60..=61).contains(&total),
        "only the two committed TXs (30 inserts + DELETE, 30 inserts) may reach the sink: {calls:?}"
    );
    assert!(
        calls.len() >= 8,
        "two ~30-op committed TXs at 8 rows per chunk need >= 8 insert calls: {calls:?}"
    );
    assert!(
        calls.iter().all(|c| c.rows <= 8),
        "no COMMIT PREPARED chunk may exceed snapshot_batch_rows = 8: {calls:?}"
    );
    assert!(
        calls.iter().all(|c| c.key.starts_with("pgcdc-spill-")),
        "COMMIT PREPARED of a spilled TX must flush through the spill path: {calls:?}"
    );

    let live = db
        .query("SELECT count() FROM prep_items FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(live.rows[0][0], JsonValue::Int(59), "29 classic + 30 streamed live rows");
    let rolled_back = db
        .query("SELECT count() FROM prep_items FINAL WHERE id >= 1001")
        .unwrap();
    assert_eq!(
        rolled_back.rows[0][0],
        JsonValue::Int(0),
        "ROLLBACK PREPARED rows must never reach the mirror"
    );
    let id7 = db
        .query("SELECT count() FROM prep_items FINAL WHERE id = 7 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(id7.rows[0][0], JsonValue::Int(0), "the DELETE of id 7 must win");
    let streamed = db
        .query(
            "SELECT count() FROM prep_items FINAL WHERE _peerdb_is_deleted = 0 AND id >= 101 AND id <= 130",
        )
        .unwrap();
    assert_eq!(streamed.rows[0][0], JsonValue::Int(30), "streamed 2PC rows");
    assert!(
        runner.checkpoint_snapshot().unwrap().confirmed_flush_lsn >= last_commit_end,
        "checkpoint must pass the last COMMIT PREPARED"
    );
    assert!(tra33_spill_files(&tmp.0).is_empty(), "leaked spill file after 2PC");
}

/// One request captured by [`tra33_spawn_recording_http`]: its `Idempotency-Key` and gunzipped body.
struct Tra33HttpPost {
    idempotency_key: Option<String>,
    body: Vec<u8>,
}

/// Minimal HTTP/1.1 endpoint for `RemoteHttpTrajectDbSink`: records every request and answers
/// `200 OK`, or `400` for the 1-based request numbers in `fail_requests`. It closes the socket
/// after each reply because the sink reads every response to EOF.
fn tra33_spawn_recording_http(
    fail_requests: Vec<usize>,
    recorded: Arc<Mutex<Vec<Tra33HttpPost>>>,
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind recording http");
    let port = listener.local_addr().unwrap().port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking recording listener");
    let handle = thread::spawn(move || {
        let mut served = 0usize;
        while !stop.load(Ordering::Acquire) {
            let mut stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(_) => break,
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = vec![0u8; 64 * 1024];
            let mut header_end = None;
            while header_end.is_none() {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                    }
                }
            }
            let Some(header_end) = header_end else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut content_length = 0usize;
            let mut gzip = false;
            let mut idempotency_key = None;
            for line in head.lines().skip(1) {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                let value = value.trim();
                match name.trim().to_ascii_lowercase().as_str() {
                    "content-length" => content_length = value.parse().unwrap_or(0),
                    "content-encoding" => gzip = value.eq_ignore_ascii_case("gzip"),
                    "idempotency-key" => idempotency_key = Some(value.to_string()),
                    _ => {}
                }
            }
            let body_start = header_end + 4;
            while buf.len() < body_start + content_length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let raw = &buf[body_start..buf.len().min(body_start + content_length)];
            let body = if gzip {
                let mut out = Vec::new();
                flate2::read::GzDecoder::new(raw)
                    .read_to_end(&mut out)
                    .expect("gunzip sink request body");
                out
            } else {
                raw.to_vec()
            };
            served += 1;
            recorded.lock().unwrap().push(Tra33HttpPost {
                idempotency_key,
                body,
            });
            let reply: &[u8] = if fail_requests.contains(&served) {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 8\r\nConnection: close\r\n\r\ninjected"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = stream.write_all(reply);
            let _ = stream.flush();
        }
    });
    (port, handle)
}

/// TRA-33: `RemoteHttpTrajectDbSink::insert_rows` splits a batch above 16 MiB of NDJSON into
/// sub-chunks keyed `{key}`, `{key}-c1`, `{key}-c2`, ..., each at most 16 MiB. The split depends
/// only on the rows, so a replay after a failed sub-chunk re-sends the same keys with
/// byte-identical bodies: a server that cached `{key}` already holds exactly those rows, and the
/// remaining sub-chunks are sent again.
#[test]
fn test_23_tra33_remote_sink_16mib_sub_chunk_keys_are_bounded_and_replay_identically() {
    const SUB_CHUNK_CAP: usize = 16 * 1024 * 1024;
    const ROWS: i64 = 34;
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    // Request #2 (sub-chunk `-c1` of the first attempt) fails, as if the worker died mid-batch.
    let (port, srv) =
        tra33_spawn_recording_http(vec![2], Arc::clone(&recorded), Arc::clone(&stop));
    let sink = trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
        &format!("http://127.0.0.1:{port}"),
        None,
        None,
        None,
        loopback_policy(),
    )
    .unwrap();

    // ~1 MiB per row, ~34 MiB in all: more than two 16 MiB sub-chunks.
    let blob = "r".repeat(1024 * 1024);
    let make_rows = || -> Vec<CustomRow> {
        (1..=ROWS)
            .map(|i| {
                let mut r: CustomRow = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(i));
                r.insert("v".into(), JsonValue::String(format!("{i:04}_{blob}")));
                r.insert("_peerdb_version".into(), JsonValue::Int(0x9000));
                r.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
                r
            })
            .collect()
    };
    let ik = "pgcdc-spill-t0-0123456789abcdef";

    let first = sink.insert_rows("sub_chunk_tbl", make_rows(), ik);
    assert!(
        matches!(&first, Err(trajectdb::error::DbError::Http(m)) if m.contains("400")),
        "the first attempt must stop at the injected 400 on sub-chunk 1, got {first:?}"
    );
    assert_eq!(
        recorded.lock().unwrap().len(),
        2,
        "the first attempt must post `{{key}}`, then `{{key}}-c1`, then stop"
    );

    let delivered = sink
        .insert_rows("sub_chunk_tbl", make_rows(), ik)
        .expect("the replay must deliver every sub-chunk");
    assert_eq!(delivered, ROWS as usize);
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    let posts = recorded.lock().unwrap();
    let (attempt, replay) = posts.split_at(2);
    assert!(
        replay.len() >= 3,
        "~34 MiB must split into at least 3 sub-chunks, got {}",
        replay.len()
    );
    for (i, post) in replay.iter().enumerate() {
        let want = if i == 0 {
            ik.to_string()
        } else {
            format!("{ik}-c{i}")
        };
        assert_eq!(
            post.idempotency_key.as_deref(),
            Some(want.as_str()),
            "sub-chunk {i} key"
        );
        assert!(
            !post.body.is_empty() && post.body.len() <= SUB_CHUNK_CAP,
            "sub-chunk {i} body is {} bytes; it must be non-empty and at most {SUB_CHUNK_CAP}",
            post.body.len()
        );
    }
    for (i, post) in attempt.iter().enumerate() {
        assert_eq!(
            post.idempotency_key, replay[i].idempotency_key,
            "replayed sub-chunk {i} must reuse its key"
        );
        assert!(
            post.body == replay[i].body,
            "replayed sub-chunk {i} must carry byte-identical rows under the same key"
        );
    }
    let mut ids = Vec::new();
    for post in replay {
        for line in std::str::from_utf8(&post.body).expect("UTF-8 NDJSON").lines() {
            match trajectdb::codec::json::parse(line).expect("NDJSON row") {
                JsonValue::Object(row) => match row.get("id") {
                    Some(JsonValue::Int(id)) => ids.push(*id),
                    other => panic!("NDJSON row without an integer id: {other:?}"),
                },
                other => panic!("NDJSON line is not an object: {other:?}"),
            }
        }
    }
    assert_eq!(
        ids,
        (1..=ROWS).collect::<Vec<i64>>(),
        "every row exactly once, in order, across the replay's sub-chunks"
    );
}

/// TRA-33: replay of a partly flushed spilled transaction against a real TrajectDB HTTP server, on
/// the spill path (`pgcdc-spill-` keys).
/// - Part A: run 1 flushes 2-row chunks and fails on chunk 2. Run 2 regroups into 4-row chunks, so
///   a key bound to chunk position instead of content would be answered from the server's
///   idempotency cache and drop rows 3 and 4.
/// - Part B: a TRUNCATE inside a spilled TX, a post-TRUNCATE chunk accepted, then a failure. The
///   replayed TRUNCATE must be followed by a fresh insert of that chunk.
#[test]
fn test_24_tra33_spill_prefix_partial_flush_and_truncate_replay_over_http() {
    let tmp = TempDir::new("tra33_spill_replay_srv");
    let srv_handle = trajectdb::spawn_server(
        TrajectDb::open(DbConfig::new(tmp.0.join("http_db_srv"))).unwrap(),
        "127.0.0.1:0",
        2,
    )
    .expect("spawn TrajectDB HTTP server");
    let target_url = format!("http://{}", srv_handle.addr);
    let remote = || {
        trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
            &target_url,
            None,
            None,
            None,
            loopback_policy(),
        )
        .unwrap()
    };
    let make_sink = |fail_on_call: usize, keys: Arc<Mutex<Vec<String>>>| -> Arc<dyn PgCdcSink> {
        Arc::new(FailOnNthInsertSink {
            inner: remote(),
            calls: AtomicUsize::new(0),
            fail_on_call,
            recorded_keys: keys,
        })
    };
    let spill_cfg = |port: u16, slot: &str, dir: &TempDir, chunk_rows: usize| -> PgMirrorConfig {
        let mut cfg = make_base_cfg(port, slot, "tdb_pub", dir);
        cfg.tx_spill_threshold_bytes = Some(1);
        cfg.snapshot_batch_rows = chunk_rows;
        cfg
    };
    let is_injected = |res: &trajectdb::error::Result<()>| {
        matches!(res, Err(e) if e.to_string().contains("simulated transient drop"))
    };

    // Part A: one spilled TX of 6 rows, committed at 0x2090.
    let tmp_a = TempDir::new("tra33_spill_replay_a");
    let mut frames_a = Vec::new();
    let mut lsn_a = 0x2000u64;
    tra33_emit(&mut frames_a, &mut lsn_a, |_| {
        enc_relation(
            None,
            451,
            "public",
            "spill_items",
            &[(true, "id", 20), (false, "v", 25)],
        )
    });
    tra33_emit(&mut frames_a, &mut lsn_a, |_| enc_begin(0x2090, 1000, 951));
    for i in 1..=6i64 {
        tra33_emit(&mut frames_a, &mut lsn_a, |_| {
            enc_insert(
                None,
                451,
                &[PgTupleCol::Text(i.to_string()), PgTupleCol::Text(format!("row_{i}"))],
            )
        });
    }
    frames_a.push(pg_xlog_data(0x2090, 0x2090, &enc_commit(0x2090, 0x2090, 1000)));
    let stop_a = Arc::new(AtomicBool::new(false));
    let (port_a, srv_a) = spawn_mock_pg_server(
        vec![tra33_text_table("spill_items")],
        frames_a,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_a),
    );

    let keys_a1 = Arc::new(Mutex::new(Vec::new()));
    let runner_a1 = PgMirrorRunner::new(
        spill_cfg(port_a, "slot_tra33_spill_a", &tmp_a, 2),
        make_sink(2, Arc::clone(&keys_a1)),
    )
    .unwrap();
    let res_a1 = runner_a1.run_single_session(&AtomicBool::new(false));
    assert!(
        is_injected(&res_a1),
        "Part A run 1 must stop at the injected failure on spilled chunk 2, got {res_a1:?}"
    );
    assert!(
        runner_a1.metrics().tx_spills_total.load(Ordering::Acquire) >= 1,
        "Part A TX must spill"
    );
    assert!(
        runner_a1.checkpoint_snapshot().unwrap().confirmed_flush_lsn < 0x2090,
        "a partly flushed spilled TX must not advance the checkpoint"
    );
    assert!(
        tra33_spill_files(&tmp_a.0).is_empty(),
        "the spill file must be removed after the failed flush"
    );
    drop(runner_a1);

    let keys_a2 = Arc::new(Mutex::new(Vec::new()));
    let runner_a2 = PgMirrorRunner::new(
        spill_cfg(port_a, "slot_tra33_spill_a", &tmp_a, 4),
        make_sink(0, Arc::clone(&keys_a2)),
    )
    .unwrap();
    let res_a2 = runner_a2.run_single_session(&AtomicBool::new(false));
    stop_a.store(true, Ordering::Release);
    let _ = srv_a.join();
    tra33_assert_stream_end(&res_a2, "Part A replay");

    let k1 = keys_a1.lock().unwrap().clone();
    let k2 = keys_a2.lock().unwrap().clone();
    assert_eq!(k1.len(), 2, "run 1: chunk 1 accepted, chunk 2 failed: {k1:?}");
    assert!(!k2.is_empty(), "run 2 must flush the replayed TX");
    assert!(
        k1.iter().chain(k2.iter()).all(|k| k.starts_with("pgcdc-spill-")),
        "Part A must exercise the spill flush path: {k1:?} {k2:?}"
    );
    assert!(
        !k2.contains(&k1[0]),
        "the regrouped replay must not reuse run 1's chunk-1 key: {k1:?} {k2:?}"
    );
    assert_eq!(
        remote()
            .count_live_rows("spill_items", "_peerdb_is_deleted")
            .unwrap(),
        6,
        "every row must arrive after the regrouped spilled replay"
    );
    assert!(runner_a2.checkpoint_snapshot().unwrap().confirmed_flush_lsn >= 0x2090);
    assert!(tra33_spill_files(&tmp_a.0).is_empty(), "Part A leaked spill file");

    // Part B: TX1 inserts id=10 (0x2030); spilled TX2 runs TRUNCATE, then ids 20 and 21 (0x3090).
    let tmp_b = TempDir::new("tra33_spill_replay_b");
    let frames_b = vec![
        pg_xlog_data(
            0x2000,
            0x2000,
            &enc_relation(
                None,
                452,
                "public",
                "spill_trunc",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x2010, 0x2010, &enc_begin(0x2030, 1000, 961)),
        pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                None,
                452,
                &[PgTupleCol::Text("10".into()), PgTupleCol::Text("pre".into())],
            ),
        ),
        pg_xlog_data(0x2030, 0x2030, &enc_commit(0x2030, 0x2030, 1000)),
        pg_xlog_data(0x3010, 0x3010, &enc_begin(0x3090, 2000, 962)),
        pg_xlog_data(0x3020, 0x3020, &enc_truncate(None, &[452])),
        pg_xlog_data(
            0x3030,
            0x3030,
            &enc_insert(
                None,
                452,
                &[
                    PgTupleCol::Text("20".into()),
                    PgTupleCol::Text("post_trunc_must_survive".into()),
                ],
            ),
        ),
        pg_xlog_data(
            0x3040,
            0x3040,
            &enc_insert(
                None,
                452,
                &[PgTupleCol::Text("21".into()), PgTupleCol::Text("final_row".into())],
            ),
        ),
        pg_xlog_data(0x3090, 0x3090, &enc_commit(0x3090, 0x3090, 2000)),
    ];
    let stop_b = Arc::new(AtomicBool::new(false));
    let (port_b, srv_b) = spawn_mock_pg_server(
        vec![tra33_text_table("spill_trunc")],
        frames_b,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_b),
    );

    // Run 1, 1 row per chunk: call 1 = TX1 (id=10), then TRUNCATE, call 2 = id=20 accepted and
    // cached by the server, call 3 = id=21 fails.
    let keys_b1 = Arc::new(Mutex::new(Vec::new()));
    let runner_b1 = PgMirrorRunner::new(
        spill_cfg(port_b, "slot_tra33_spill_b", &tmp_b, 1),
        make_sink(3, Arc::clone(&keys_b1)),
    )
    .unwrap();
    let res_b1 = runner_b1.run_single_session(&AtomicBool::new(false));
    assert!(
        is_injected(&res_b1),
        "Part B run 1 must stop at the injected failure on the id=21 chunk, got {res_b1:?}"
    );
    let ck_b1 = runner_b1.checkpoint_snapshot().unwrap().confirmed_flush_lsn;
    assert!(
        (0x2030..0x3090).contains(&ck_b1),
        "run 1 must checkpoint TX1 only, got {ck_b1:#x}"
    );
    assert!(tra33_spill_files(&tmp_b.0).is_empty(), "Part B run 1 leaked spill file");
    drop(runner_b1);

    let keys_b2 = Arc::new(Mutex::new(Vec::new()));
    let runner_b2 = PgMirrorRunner::new(
        spill_cfg(port_b, "slot_tra33_spill_b", &tmp_b, 1),
        make_sink(0, Arc::clone(&keys_b2)),
    )
    .unwrap();
    let res_b2 = runner_b2.run_single_session(&AtomicBool::new(false));
    stop_b.store(true, Ordering::Release);
    let _ = srv_b.join();
    tra33_assert_stream_end(&res_b2, "Part B replay");

    let kb1 = keys_b1.lock().unwrap().clone();
    let kb2 = keys_b2.lock().unwrap().clone();
    assert_eq!(kb1.len(), 3, "run 1: TX1 chunk, id=20 chunk, failed id=21 chunk: {kb1:?}");
    assert!(kb2.len() >= 2, "run 2 must re-send ids 20 and 21: {kb2:?}");
    assert!(
        kb1.iter().chain(kb2.iter()).all(|k| k.starts_with("pgcdc-spill-")),
        "Part B must exercise the spill flush path: {kb1:?} {kb2:?}"
    );
    assert!(
        !kb2.contains(&kb1[1]),
        "the replayed TRUNCATE must give the post-TRUNCATE chunk a fresh key: {kb1:?} {kb2:?}"
    );
    let check = remote();
    assert_eq!(
        check
            .count_live_rows("spill_trunc", "_peerdb_is_deleted")
            .unwrap(),
        2,
        "after the replayed TRUNCATE both id=20 and id=21 must be live"
    );
    let row20 = check
        .fetch_latest_row_by_pk("spill_trunc", &[("id".into(), JsonValue::Int(20))])
        .unwrap()
        .expect("id=20 must survive the replayed TRUNCATE");
    assert_eq!(
        row20.get("v"),
        Some(&JsonValue::String("post_trunc_must_survive".into()))
    );
    assert!(runner_b2.checkpoint_snapshot().unwrap().confirmed_flush_lsn >= 0x3090);
    assert!(tra33_spill_files(&tmp_b.0).is_empty(), "Part B leaked spill file");
    drop(srv_handle);
}

#[test]
fn test_21_shared_destination_deep_parity_and_heal_preserves_siblings() {
    let tmp = TempDir::new("shared_dest_heal");
    let Some(pg) = LivePgHelper::try_spawn(&tmp.0) else {
        if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
            panic!("TDB_REQUIRE_LIVE_PG=1 set but local postgres/initdb binaries not found");
        }
        eprintln!("SKIPPING test_21_shared_dest_heal: local postgres/initdb not found");
        return;
    };

    pg.exec(
        "CREATE TABLE public.ev_p1 (id INT PRIMARY KEY, v TEXT); \
         CREATE TABLE public.ev_p2 (id INT PRIMARY KEY, v TEXT); \
         INSERT INTO public.ev_p1 SELECT g, 'p1_' || g FROM generate_series(1, 10) g; \
         INSERT INTO public.ev_p2 SELECT g, 'p2_' || g FROM generate_series(11, 20) g; \
         CREATE PUBLICATION pub_shared_heal FOR TABLE public.ev_p1, public.ev_p2;",
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
    let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = tmp.0.join("shared_heal.pgcd");
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_shared_heal",
        "pub_shared_heal",
        &ck_path,
    );
    cfg.network_policy = loopback_policy();
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.table_route_overrides
        .insert("public.ev_p1".into(), "events".into());
    cfg.table_route_overrides
        .insert("public.ev_p2".into(), "events".into());
    cfg.flush_interval = Duration::from_millis(30);
    cfg.status_interval = Duration::from_millis(80);

    let runner = Arc::new(PgMirrorRunner::new(cfg, Arc::clone(&sink)).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let h = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    let dl = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < dl {
        if runner.metrics().ready.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(runner.metrics().ready.load(Ordering::Acquire));
    shutdown.store(true, Ordering::Release);
    h.join().unwrap().unwrap();

    // 1. Healthy shared destination: deep parity reports matched=true for BOTH partitions with 0 extras!
    let clean_reports = runner.verify_parity_deep().unwrap();
    assert_eq!(clean_reports.len(), 2);
    for rep in &clean_reports {
        assert!(
            rep.matched && rep.extra_in_trajectdb.is_empty(),
            "healthy shared-destination report must match with 0 extras, got: {rep:?}"
        );
    }

    // 2. Inject real drift into shared table `events` at confirmed_flush_lsn (outranks snapshot
    //    rows at confirmed_flush_lsn - 1, outranked by heal at confirmed_flush_lsn + 1).
    let ck = PgMirrorCheckpoint::load(&ck_path, None, None)
        .unwrap()
        .expect("checkpoint exists");
    let drift_ver = ck.confirmed_flush_lsn as i64;
    let mut drift_rows: Vec<CustomRow> = Vec::new();
    let mut bad_3 = BTreeMap::new();
    bad_3.insert("id".into(), JsonValue::Int(3));
    bad_3.insert("v".into(), JsonValue::String("corrupted_3".into()));
    bad_3.insert("_peerdb_version".into(), JsonValue::Int(drift_ver));
    bad_3.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    bad_3.insert(
        "_peerdb_synced_at".into(),
        JsonValue::String("2026-01-01T00:00:00.000Z".into()),
    );
    drift_rows.push(bad_3);
    let mut orphan_999 = BTreeMap::new();
    orphan_999.insert("id".into(), JsonValue::Int(999));
    orphan_999.insert("v".into(), JsonValue::String("orphan".into()));
    orphan_999.insert("_peerdb_version".into(), JsonValue::Int(drift_ver));
    orphan_999.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    orphan_999.insert(
        "_peerdb_synced_at".into(),
        JsonValue::String("2026-01-01T00:00:00.000Z".into()),
    );
    drift_rows.push(orphan_999);
    sink.insert_rows("events", drift_rows, "inject-shared-drift")
        .unwrap();

    let drifted = runner.verify_parity_deep().unwrap();
    let p1_rep = drifted
        .iter()
        .find(|r| r.pg_table == "ev_p1")
        .expect("ev_p1 report");
    assert!(!p1_rep.matched);
    assert_eq!(p1_rep.extra_in_trajectdb, vec!["[999]".to_string()]);
    assert_eq!(p1_rep.mismatched_pks, vec!["[3]".to_string()]);

    // 3. Even if a synthetic report mistakenly includes sibling PK [15] (owned by ev_p2) in
    //    extra_in_trajectdb, heal_table_drift MUST re-verify ev_p2 and NEVER tombstone [15]!
    let mut adversarial_rep = p1_rep.clone();
    adversarial_rep.extra_in_trajectdb.push("[15]".into());
    let healed = runner.heal_table_drift(&adversarial_rep).unwrap();
    assert!(healed >= 2);

    let after = runner.verify_parity_deep().unwrap();
    for rep in &after {
        assert!(
            rep.matched,
            "shared-destination heal must restore id=3, tombstone orphan 999, and preserve all sibling rows: {rep:?}"
        );
    }
    let cnt = db
        .query("SELECT count() FROM events FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(20));
}

#[test]
fn test_22_spill_remote_flip_flop_byte_chunk_commit_prepared_and_replay() {
    let tmp = TempDir::new("spill_hardening");
    let srv_handle = trajectdb::spawn_server(
        TrajectDb::open(DbConfig::new(tmp.0.join("http_srv_db"))).unwrap(),
        "127.0.0.1:0",
        2,
    )
    .expect("spawn TrajectDB HTTP server");
    let target_url = format!("http://{}", srv_handle.addr);

    let make_remote = |fail_on_call: usize, keys: Arc<Mutex<Vec<String>>>| -> Arc<dyn PgCdcSink> {
        Arc::new(FailOnNthInsertSink {
            inner: trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
                &target_url,
                None,
                None,
                None,
                loopback_policy(),
            )
            .unwrap(),
            calls: AtomicUsize::new(0),
            fail_on_call,
            recorded_keys: keys,
        })
    };

    // Part A: Spilled TX flip-flop (id=1: A -> B -> A across chunk boundaries at identical end_lsn)
    //         over remote HTTP sink! Must end at 'A' (never dropped by HTTP 2xx cache!).
    let frames_ff = vec![
        pg_xlog_data(
            0x2000,
            0x2000,
            &enc_relation(
                None,
                501,
                "public",
                "ff_tbl",
                &[(true, "id", 20), (false, "v", 25)],
            ),
        ),
        pg_xlog_data(0x2010, 0x2010, &enc_begin(0x2090, 1000, 1001)),
        pg_xlog_data(
            0x2020,
            0x2020,
            &enc_insert(
                None,
                501,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("A".into())],
            ),
        ),
        pg_xlog_data(
            0x2030,
            0x2030,
            &enc_update(
                None,
                501,
                None,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("B".into())],
            ),
        ),
        pg_xlog_data(
            0x2040,
            0x2040,
            &enc_update(
                None,
                501,
                None,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text("A".into())],
            ),
        ),
        pg_xlog_data(0x2090, 0x2090, &enc_commit(0x2090, 0x2090, 1000)),
    ];

    let stop_ff = Arc::new(AtomicBool::new(false));
    let (port_ff, srv_ff) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "ff_tbl".into(),
            cols: vec![("id".into(), 20, false), ("v".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames_ff,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_ff),
    );

    let keys_ff = Arc::new(Mutex::new(Vec::new()));
    let mut cfg_ff = make_base_cfg(port_ff, "slot_spill_ff", "tdb_pub", &tmp);
    cfg_ff.tx_spill_threshold_bytes = Some(1);
    cfg_ff.snapshot_batch_rows = 1;
    let runner_ff = PgMirrorRunner::new(cfg_ff, make_remote(0, Arc::clone(&keys_ff))).unwrap();
    let _ = runner_ff.run_single_session(&AtomicBool::new(false));
    stop_ff.store(true, Ordering::Release);
    let _ = srv_ff.join();

    assert!(
        runner_ff.metrics().tx_spills_total.load(Ordering::Acquire) >= 1,
        "flip-flop tx must spill"
    );
    let ff_k = keys_ff.lock().unwrap().clone();
    assert_eq!(ff_k.len(), 3, "expected 3 spill chunks, got {ff_k:?}");
    assert_ne!(
        ff_k[0], ff_k[2],
        "chunk 0 (A) and chunk 2 (A) must have distinct scoped spill Idempotency-Keys"
    );
    let remote_check = trajectdb::streaming::pg_cdc::RemoteHttpTrajectDbSink::from_url(
        &target_url,
        None,
        None,
        None,
        loopback_policy(),
    )
    .unwrap();
    let row1 = remote_check
        .fetch_latest_row_by_pk("ff_tbl", &[("id".into(), JsonValue::Int(1))])
        .unwrap()
        .expect("id=1 must exist");
    assert_eq!(
        row1.get("v"),
        Some(&JsonValue::String("A".into())),
        "remote sink must finish at 'A' after A -> B -> A spill flip-flop"
    );

    // Part B: Spilled CommitPrepared + byte-bound chunking + fault-injected spill-prefix replay!
    let big_pad = "Z".repeat(40 * 1024);
    let frames_cp = vec![
        pg_xlog_data(
            0x3000,
            0x3000,
            &enc_relation(
                None,
                502,
                "public",
                "cp_tbl",
                &[(true, "id", 20), (false, "pad", 25)],
            ),
        ),
        pg_xlog_data(
            0x3010,
            0x3010,
            &enc_begin_prepare(0x3050, 0x3060, 2000, 2001, "gid_sp_cp"),
        ),
        pg_xlog_data(
            0x3020,
            0x3020,
            &enc_insert(
                None,
                502,
                &[PgTupleCol::Text("1".into()), PgTupleCol::Text(big_pad.clone())],
            ),
        ),
        pg_xlog_data(
            0x3030,
            0x3030,
            &enc_insert(
                None,
                502,
                &[PgTupleCol::Text("2".into()), PgTupleCol::Text(big_pad.clone())],
            ),
        ),
        pg_xlog_data(
            0x3040,
            0x3040,
            &enc_insert(
                None,
                502,
                &[PgTupleCol::Text("3".into()), PgTupleCol::Text(big_pad)],
            ),
        ),
        pg_xlog_data(
            0x3050,
            0x3050,
            &enc_prepare(0x3050, 0x3060, 2000, 2001, "gid_sp_cp"),
        ),
        pg_xlog_data(
            0x3080,
            0x3080,
            &enc_commit_prepared(0x3080, 0x3090, 2001, 2001, "gid_sp_cp"),
        ),
    ];

    let stop_cp = Arc::new(AtomicBool::new(false));
    let (port_cp, srv_cp) = spawn_mock_pg_server(
        vec![MockTableSpec {
            schema: "public".into(),
            table: "cp_tbl".into(),
            cols: vec![("id".into(), 20, false), ("pad".into(), 25, true)],
            pks: vec!["id".into()],
            snapshot_rows: vec![],
            ctid_pages: None,
        }],
        frames_cp,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&stop_cp),
    );

    let keys_cp1 = Arc::new(Mutex::new(Vec::new()));
    let mut cfg_cp1 = make_base_cfg(port_cp, "slot_spill_cp", "tdb_pub", &tmp);
    cfg_cp1.pgoutput_two_phase = true;
    cfg_cp1.tx_spill_threshold_bytes = Some(1);
    cfg_cp1.snapshot_batch_rows = 1000;
    cfg_cp1.snapshot_batch_bytes = 64 * 1024;
    let runner_cp1 =
        PgMirrorRunner::new(cfg_cp1.clone(), make_remote(2, Arc::clone(&keys_cp1))).unwrap();
    let err_cp1 = runner_cp1.run_single_session(&AtomicBool::new(false));
    assert!(err_cp1.is_err(), "Run 1 must fail on 2nd byte-bound spill chunk");
    let ck_after_fail = PgMirrorCheckpoint::load(&cfg_cp1.checkpoint_path, None, None)
        .unwrap()
        .expect("checkpoint exists");
    assert!(
        ck_after_fail.confirmed_flush_lsn < 0x3090,
        "checkpoint must NOT advance past failed spilled CommitPrepared"
    );

    let keys_cp2 = Arc::new(Mutex::new(Vec::new()));
    let runner_cp2 = PgMirrorRunner::new(cfg_cp1, make_remote(0, Arc::clone(&keys_cp2))).unwrap();
    let _ = runner_cp2.run_single_session(&AtomicBool::new(false));
    stop_cp.store(true, Ordering::Release);
    let _ = srv_cp.join();

    let cp2_keys = keys_cp2.lock().unwrap().clone();
    assert!(
        cp2_keys.len() >= 2,
        "byte-bound spill chunking must split 3x40KiB rows into multiple chunks, got {}",
        cp2_keys.len()
    );
    assert_eq!(
        remote_check.count_live_rows("cp_tbl", "_peerdb_is_deleted").unwrap(),
        3,
        "spilled CommitPrepared replay must deliver all 3 rows cleanly"
    );

    // Part C: Remote HTTP sub-chunking (`-c{N}`) splits a multi-row batch exceeding HTTP chunk
    //         thresholds into deterministic sub-requests!
    remote_check
        .execute_ddl(
            "CREATE TABLE IF NOT EXISTS `subchunk_tbl` (\
             `id` Int64, `payload` String, `_peerdb_version` Int64, `_peerdb_is_deleted` UInt8\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (`id`)",
        )
        .unwrap();
    let sub_pad = "S".repeat(7 * 1024 * 1024); // 3 x 7 MiB = 21 MiB > 16 MiB remote sub-chunk cap!
    let sub_rows: Vec<CustomRow> = (1..=3i64)
        .map(|id| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("payload".into(), JsonValue::String(sub_pad.clone()));
            r.insert("_peerdb_version".into(), JsonValue::Int(10));
            r.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
            r
        })
        .collect();
    remote_check
        .insert_rows("subchunk_tbl", sub_rows, "pgcdc-subchunk-test")
        .unwrap();
    assert_eq!(
        remote_check
            .count_live_rows("subchunk_tbl", "_peerdb_is_deleted")
            .unwrap(),
        3,
        "remote HTTP sub-chunking must deliver all 3 x 7 MiB rows"
    );
    drop(srv_handle);
}

/// Drive the full `PgMirrorRunner` replication loop against a mock PostgreSQL server to verify
/// every reserved metadata column guard end-to-end:
/// 1. Startup preflight refuses a source table using reserved PeerDB or native metadata names
///    before any destination table or row is created, while excluding the table via `--tables`
///    mirrors the control table cleanly.
/// 2. A mid-stream uncovered `Relation` adding a reserved column stops the replication loop
///    before subsequent rows reach the sink, leaving earlier committed rows intact.
/// 3. A backfill-covered `Relation` carrying a reserved column is marked and stops the
///    replication loop on the first uncovered `Insert`, `Update`, or `Delete` using that layout.
#[test]
fn test_pg_cdc_replication_loop_rejects_reserved_metadata_columns() {
    use trajectdb::streaming::pg_cdc::{PgBackfillSnapshot, PgCdcCompatColumns};

    // Part A: Startup preflight refuses reserved metadata columns (PeerDB and native modes),
    // and excluding the colliding table via `--tables` lets the control table mirror cleanly.
    for (label, compat, bad_col) in [
        ("peerdb", PgCdcCompatColumns::PeerDb, "_peerdb_version"),
        ("native", PgCdcCompatColumns::Native, "is_deleted"),
    ] {
        let tmp = TempDir::new(&format!("reserved_preflight_{label}"));
        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_mock_pg_server(
            vec![
                MockTableSpec {
                    schema: "public".into(),
                    table: "t".into(),
                    cols: vec![
                        (bad_col.into(), 20, false),
                        ("payload".into(), 25, true),
                    ],
                    pks: vec![bad_col.into()],
                    snapshot_rows: vec![
                        "101\tpayload-1".into(),
                        "102\tpayload-2".into(),
                    ],
                    ctid_pages: None,
                },
                MockTableSpec {
                    schema: "public".into(),
                    table: "control".into(),
                    cols: vec![("id".into(), 23, false), ("payload".into(), 25, true)],
                    pks: vec!["id".into()],
                    snapshot_rows: vec!["1\tcontrol-ok".into()],
                    ctid_pages: None,
                },
            ],
            Vec::new(),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&stop),
        );

        let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db_fail"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let mut cfg = make_base_cfg(port, "slot_a", "tdb_pub", &tmp);
        cfg.compat_columns = compat;
        cfg.tables = vec!["public.t".into(), "public.control".into()];
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let err = runner
            .run_single_session(&AtomicBool::new(false))
            .expect_err("startup preflight must reject reserved source column");
        assert!(
            err.to_string().contains("public.t") && err.to_string().contains(bad_col),
            "{label}: unexpected preflight error: {err}"
        );
        assert!(
            db.query("SELECT * FROM t").is_err(),
            "{label}: colliding table must not be created"
        );
        assert!(
            db.query("SELECT * FROM control").is_err(),
            "{label}: preflight must stop before copying any table"
        );

        stop.store(true, Ordering::Release);
        let _ = srv.join();

        // Excluding the colliding table via `--tables` mirrors `public.control` cleanly.
        let stop_ok = Arc::new(AtomicBool::new(false));
        let (port_ok, srv_ok) = spawn_mock_pg_server(
            vec![
                MockTableSpec {
                    schema: "public".into(),
                    table: "t".into(),
                    cols: vec![
                        (bad_col.into(), 20, false),
                        ("payload".into(), 25, true),
                    ],
                    pks: vec![bad_col.into()],
                    snapshot_rows: vec![
                        "101\tpayload-1".into(),
                        "102\tpayload-2".into(),
                    ],
                    ctid_pages: None,
                },
                MockTableSpec {
                    schema: "public".into(),
                    table: "control".into(),
                    cols: vec![("id".into(), 23, false), ("payload".into(), 25, true)],
                    pks: vec!["id".into()],
                    snapshot_rows: vec!["1\tcontrol-ok".into()],
                    ctid_pages: None,
                },
            ],
            Vec::new(),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&stop_ok),
        );
        let tmp_ok = TempDir::new(&format!("reserved_control_{label}"));
        let db_ok = Arc::new(TrajectDb::open(DbConfig::new(tmp_ok.0.join("db_ok"))).unwrap());
        let sink_ok: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db_ok)));
        let mut cfg_ok = make_base_cfg(port_ok, "slot_a", "tdb_pub", &tmp_ok);
        cfg_ok.compat_columns = compat;
        cfg_ok.tables = vec!["public.control".into()];
        let runner_ok = PgMirrorRunner::new(cfg_ok, sink_ok).unwrap();
        let _ = runner_ok.run_single_session(&AtomicBool::new(false));
        let qr = db_ok
            .query("SELECT id, payload FROM control FINAL")
            .expect("query control table");
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0], JsonValue::Int(1));
        assert_eq!(qr.rows[0][1], JsonValue::String("control-ok".into()));

        stop_ok.store(true, Ordering::Release);
        let _ = srv_ok.join();
    }

    // Part B: Mid-stream uncovered `Relation` adding `_peerdb_version` stops the replication loop
    // before the row using the reserved column reaches the sink; earlier rows remain intact.
    {
        let tmp = TempDir::new("reserved_midstream_rel");
        let frames = vec![
            // Tx 1 (clean schema): rows 1 and 2 commit cleanly.
            pg_xlog_data(0x1100, 0x1100, &enc_begin(0x1140, 1_000, 100)),
            pg_xlog_data(
                0x1110,
                0x1110,
                &enc_relation(None, 701, "public", "s", &[(true, "id", 20), (false, "payload", 25)]),
            ),
            pg_xlog_data(
                0x1120,
                0x1120,
                &enc_insert(
                    None,
                    701,
                    &[PgTupleCol::Text("1".into()), PgTupleCol::Text("s-1".into())],
                ),
            ),
            pg_xlog_data(
                0x1130,
                0x1130,
                &enc_insert(
                    None,
                    701,
                    &[PgTupleCol::Text("2".into()), PgTupleCol::Text("s-2".into())],
                ),
            ),
            pg_xlog_data(0x1140, 0x1140, &enc_commit(0x1140, 0x1150, 1_000)),
            // Tx 2 (ALTER TABLE ADD COLUMN _peerdb_version): must stop before row 3 is applied.
            pg_xlog_data(0x1200, 0x1200, &enc_begin(0x1240, 2_000, 101)),
            pg_xlog_data(
                0x1210,
                0x1210,
                &enc_relation(
                    None,
                    701,
                    "public",
                    "s",
                    &[
                        (true, "id", 20),
                        (false, "payload", 25),
                        (false, "_peerdb_version", 20),
                    ],
                ),
            ),
            pg_xlog_data(
                0x1220,
                0x1220,
                &enc_insert(
                    None,
                    701,
                    &[
                        PgTupleCol::Text("3".into()),
                        PgTupleCol::Text("s-3".into()),
                        PgTupleCol::Text("777".into()),
                    ],
                ),
            ),
            pg_xlog_data(0x1240, 0x1240, &enc_commit(0x1240, 0x1250, 2_000)),
        ];

        let stop = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_mock_pg_server(
            vec![MockTableSpec {
                schema: "public".into(),
                table: "s".into(),
                cols: vec![("id".into(), 20, false), ("payload".into(), 25, true)],
                pks: vec!["id".into()],
                snapshot_rows: vec![],
                ctid_pages: None,
            }],
            frames,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&stop),
        );

        let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let cfg = make_base_cfg(port, "slot_a", "tdb_pub", &tmp);
        let runner = PgMirrorRunner::new(cfg, sink).unwrap();
        let err = runner
            .run_single_session(&AtomicBool::new(false))
            .expect_err("mid-stream Relation adding _peerdb_version must stop replication");
        assert!(
            err.to_string().contains("public.s") && err.to_string().contains("_peerdb_version"),
            "unexpected mid-stream error: {err}"
        );
        let qr = db
            .query("SELECT id, payload FROM s FINAL ORDER BY id")
            .expect("query earlier rows");
        assert_eq!(qr.rows.len(), 2, "only pre-ALTER rows 1 and 2 must be committed");
        assert_eq!(qr.rows[0][0], JsonValue::Int(1));
        assert_eq!(qr.rows[1][0], JsonValue::Int(2));

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    // Part C: Backfill-covered `Relation` containing `_peerdb_version` is cached as reserved,
    // and each uncovered DML operation (Insert, Update, Delete) reusing that cached layout stops
    // the replication loop before touching the sink.
    for (op_name, dml_frame) in [
        (
            "insert",
            pg_xlog_data(
                0x2220,
                0x2220,
                &enc_insert(
                    None,
                    702,
                    &[
                        PgTupleCol::Text("2".into()),
                        PgTupleCol::Text("bad".into()),
                        PgTupleCol::Text("888".into()),
                    ],
                ),
            ),
        ),
        (
            "update",
            pg_xlog_data(
                0x2220,
                0x2220,
                &enc_update(
                    None,
                    702,
                    None,
                    &[
                        PgTupleCol::Text("1".into()),
                        PgTupleCol::Text("bad-upd".into()),
                        PgTupleCol::Text("888".into()),
                    ],
                ),
            ),
        ),
        (
            "delete",
            pg_xlog_data(
                0x2220,
                0x2220,
                &enc_delete(None, 702, &[PgTupleCol::Text("1".into())]),
            ),
        ),
    ] {
        let tmp = TempDir::new(&format!("reserved_covered_{op_name}"));
        let db = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap());
        let sink: Arc<dyn PgCdcSink> = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
        let cfg = make_base_cfg(1, "slot_a", "tdb_pub", &tmp);

        // Seed checkpoint after snapshot + backfill snapshot covering xid < 200 (wal_lsn 0x2000).
        let frames = vec![
            // Tx 150 (covered by backfill_snapshot): emits Relation with `_peerdb_version`, skipped at decode.
            pg_xlog_data(0x1800, 0x1800, &enc_begin(0x1840, 1_000, 150)),
            pg_xlog_data(
                0x1810,
                0x1810,
                &enc_relation(
                    None,
                    702,
                    "public",
                    "cov",
                    &[
                        (true, "id", 20),
                        (false, "payload", 25),
                        (false, "_peerdb_version", 20),
                    ],
                ),
            ),
            pg_xlog_data(
                0x1820,
                0x1820,
                &enc_insert(
                    None,
                    702,
                    &[
                        PgTupleCol::Text("1".into()),
                        PgTupleCol::Text("covered".into()),
                        PgTupleCol::Text("999".into()),
                    ],
                ),
            ),
            pg_xlog_data(0x1840, 0x1840, &enc_commit(0x1840, 0x1850, 1_000)),
            // Tx 250 (NOT covered): reuses cached rel_id 702 without a new Relation message!
            pg_xlog_data(0x2200, 0x2200, &enc_begin(0x2240, 2_000, 250)),
            dml_frame,
            pg_xlog_data(0x2240, 0x2240, &enc_commit(0x2240, 0x2250, 2_000)),
        ];

        let stop = Arc::new(AtomicBool::new(false));
        let wal_gate = Arc::new(AtomicBool::new(false));
        let (port, srv) = spawn_mock_pg_server_gated(
            vec![MockTableSpec {
                schema: "public".into(),
                table: "cov".into(),
                cols: vec![("id".into(), 20, false), ("payload".into(), 25, true)],
                pks: vec!["id".into()],
                snapshot_rows: vec!["1\torig".into()],
                ctid_pages: None,
            }],
            frames,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&stop),
            None,
            None,
            Some(Arc::clone(&wal_gate)),
        );

        let mut cfg_live = cfg.clone();
        cfg_live.pg_port = port;
        // Phase 1: take initial clean snapshot (wal_gate = false, no WAL delivered yet).
        let runner1 = PgMirrorRunner::new(cfg_live.clone(), Arc::clone(&sink)).unwrap();
        let _ = runner1.run_single_session(&AtomicBool::new(false));

        // Record a backfill snapshot covering xid < 200 in the checkpoint so Tx 150 is covered
        // and Tx 250 is uncovered.
        let mut ck = PgMirrorCheckpoint::load(&cfg_live.checkpoint_path, None, None)
            .unwrap()
            .expect("checkpoint saved");
        ck.backfill_snapshots.insert(
            "public.cov".into(),
            PgBackfillSnapshot {
                xmin: 200,
                xmax: 200,
                xip: Vec::new(),
                wal_lsn: 0x2000,
            },
        );
        ck.save(&cfg_live.checkpoint_path, None, None).unwrap();

        // Phase 2: open WAL gate and drive replication loop through covered Relation + uncovered DML.
        wal_gate.store(true, Ordering::Release);
        let runner2 = PgMirrorRunner::new(cfg_live, Arc::clone(&sink)).unwrap();
        let err = runner2
            .run_single_session(&AtomicBool::new(false))
            .expect_err("uncovered DML reusing covered reserved Relation must stop replication");
        assert!(
            err.to_string().contains("public.cov") && err.to_string().contains("_peerdb_version"),
            "{op_name}: unexpected error: {err}"
        );
        let qr = db
            .query("SELECT id, payload FROM cov FINAL ORDER BY id")
            .expect("query original snapshot row");
        assert_eq!(qr.rows.len(), 1, "{op_name}: original row must remain untouched");
        assert_eq!(qr.rows[0][0], JsonValue::Int(1));
        assert_eq!(qr.rows[0][1], JsonValue::String("orig".into()));

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }
}
