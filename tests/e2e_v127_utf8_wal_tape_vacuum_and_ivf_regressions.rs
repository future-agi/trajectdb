//! Regression E2E Verification Suite.
//!
//! Directly tests every acceptance check against the shipped HTTP server, ClickHouse Native TCP
//! server (`:9000`), `trajectdb serve` binary, LocalFs object store, Stateless-S3 VACUUM path,
//! WORM `.ttape` archive/restore, and `.tivf` IVF-RaBitQ vector index maintenance.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use trajectdb::codec::json;
use trajectdb::crypto::blake3;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result as DbResult;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    StatelessDurability, StatelessS3Config, StatelessS3ServerEngine,
};
use trajectdb::storage::vector::DistanceMetric;

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v127_{prefix}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let raw = String::from_utf8_lossy(&resp).to_string();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_str)
}

fn ch_tcp_connect(addr: &str) -> (TcpStream, u64) {
    let mut s = TcpStream::connect(addr).expect("connect ch tcp");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 0).unwrap(); // Client::Hello
    write_ch_string(&mut pkt, "v127-test").unwrap();
    write_varint(&mut pkt, 24).unwrap();
    write_varint(&mut pkt, 8).unwrap();
    write_varint(&mut pkt, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    let stype = read_varint(&mut s).unwrap();
    assert_eq!(stype, 0, "expected Server::Hello");
    let _sname = read_ch_string(&mut s, 4096).unwrap();
    let _maj = read_varint(&mut s).unwrap();
    let _min = read_varint(&mut s).unwrap();
    let rev = read_varint(&mut s).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(&mut s, 4096).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(&mut s, 4096).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut s).unwrap();
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        s.write_all(&add).unwrap();
        s.flush().unwrap();
    }
    (s, rev)
}

fn write_empty_block(out: &mut Vec<u8>) {
    write_varint(out, 1).unwrap();
    out.push(0);
    write_varint(out, 2).unwrap();
    out.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(out, 0).unwrap();
    write_varint(out, 0).unwrap();
    write_varint(out, 0).unwrap();
}

fn skip_block_info(s: &mut TcpStream) {
    loop {
        match read_varint(s).unwrap() {
            0 => break,
            1 => {
                let mut b = [0u8; 1];
                s.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                s.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected BlockInfo field {other}"),
        }
    }
}

/// Skip a Server::ProfileEvents payload: an uncompressed 0-row block that carries the
/// ClickHouse sample column header (name, type and, from rev 54454, a custom-serialization byte).
fn skip_profile_events_block(s: &mut TcpStream, rev: u64) {
    let _tbl = read_ch_string(s, 256).unwrap();
    skip_block_info(s);
    let ncols = read_varint(s).unwrap();
    let _nrows = read_varint(s).unwrap();
    for _ in 0..ncols {
        let _name = read_ch_string(s, 4096).unwrap();
        let _ty = read_ch_string(s, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            s.read_exact(&mut cs).unwrap();
        }
    }
}

fn ch_tcp_insert_raw_single_col(
    addr: &str,
    table: &str,
    col_name: &str,
    col_type: &str,
    nrows: usize,
    raw_col_data: &[u8],
) -> Result<(), String> {
    let (mut s, rev) = ch_tcp_connect(addr);
    let sql = format!("INSERT INTO {table} ({col_name}) VALUES");
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut pkt, "q-raw").unwrap();
    pkt.push(0);
    write_ch_string(&mut pkt, "").unwrap();
    if rev >= 54441 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_varint(&mut pkt, 0).unwrap(); // uncompressed
    write_ch_string(&mut pkt, &sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    write_empty_block(&mut pkt);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    // Read sample Server::Data block
    let pt = read_varint(&mut s).map_err(|e| format!("sample read: {e}"))?;
    assert_eq!(pt, 1, "expected sample Server::Data");
    let _tbl = read_ch_string(&mut s, 256).unwrap();
    skip_block_info(&mut s);
    let sncols = read_varint(&mut s).unwrap() as usize;
    let _snrows = read_varint(&mut s).unwrap();
    for _ in 0..sncols {
        let _cn = read_ch_string(&mut s, 4096).unwrap();
        let _ct = read_ch_string(&mut s, 4096).unwrap();
        if rev >= 54454 {
            let mut b = [0u8; 1];
            s.read_exact(&mut b).unwrap();
        }
    }

    // Send data block + empty terminal block
    let mut dpkt = Vec::new();
    write_varint(&mut dpkt, 2).unwrap();
    write_ch_string(&mut dpkt, "").unwrap();
    write_varint(&mut dpkt, 1).unwrap();
    dpkt.push(0);
    write_varint(&mut dpkt, 2).unwrap();
    dpkt.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut dpkt, 0).unwrap();
    write_varint(&mut dpkt, 1).unwrap(); // 1 col
    write_varint(&mut dpkt, nrows as u64).unwrap();
    write_ch_string(&mut dpkt, col_name).unwrap();
    write_ch_string(&mut dpkt, col_type).unwrap();
    if rev >= 54454 {
        dpkt.push(0);
    }
    dpkt.extend_from_slice(raw_col_data);

    write_varint(&mut dpkt, 2).unwrap();
    write_ch_string(&mut dpkt, "").unwrap();
    write_empty_block(&mut dpkt);
    s.write_all(&dpkt).unwrap();
    s.flush().unwrap();

    loop {
        let pt = read_varint(&mut s).map_err(|e| format!("resp ptype: {e}"))?;
        match pt {
            5 => return Ok(()),
            2 => {
                let mut code = [0u8; 4];
                s.read_exact(&mut code).unwrap();
                let name = read_ch_string(&mut s, 4096).unwrap();
                let msg = read_ch_string(&mut s, 16384).unwrap();
                let _stack = read_ch_string(&mut s, 16384).unwrap();
                let mut nested = [0u8; 1];
                s.read_exact(&mut nested).unwrap();
                return Err(format!("{name}: {msg}"));
            }
            3 => {
                for _ in 0..3 {
                    let _ = read_varint(&mut s).unwrap();
                }
                if rev >= 54420 {
                    let _ = read_varint(&mut s).unwrap();
                    let _ = read_varint(&mut s).unwrap();
                }
                if rev >= 54460 {
                    let _ = read_varint(&mut s).unwrap();
                }
            }
            14 => skip_profile_events_block(&mut s, rev),
            other => return Err(format!("unexpected packet {other}")),
        }
    }
}

fn build_http_native_block(col_name: &str, col_type: &str, nrows: usize, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_varint(&mut out, 1).unwrap(); // ncols
    write_varint(&mut out, nrows as u64).unwrap();
    write_ch_string(&mut out, col_name).unwrap();
    write_ch_string(&mut out, col_type).unwrap();
    out.extend_from_slice(data);
    out
}

// ============================================================================
// ClickHouse Native TCP & HTTP fail-closed on non-UTF-8 FixedString / String
// ============================================================================

#[test]
fn clickhouse_native_rejects_non_utf8_fixedstring_and_string_tcp_and_http() {
    let g = DirGuard(temp_dir("tra07"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE h4 (k FixedString(4)) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE h16 (k FixedString(16)) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE s_tbl (v String) ENGINE = MergeTree ORDER BY v")
        .unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

    // 1. Exact repro FixedString(4) payload `\xff\xfeA\x00` over HTTP FORMAT Native AND Native TCP
    let fs4_bad = b"\xff\xfeA\x00";
    let http_fs4 = build_http_native_block("k", "FixedString(4)", 1, fs4_bad);
    let (st_h4, body_h4) = send_http(
        &http.addr,
        "POST",
        "/?query=INSERT%20INTO%20h4%20FORMAT%20Native",
        &[],
        &http_fs4,
    );
    assert!(
        st_h4 >= 400 && body_h4.contains("invalid UTF-8 in FixedString(4)"),
        "TRA-7 HTTP Native non-UTF-8 FixedString(4) MUST fail closed with invalid UTF-8 in FixedString(4), got {st_h4}: {body_h4}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM h4").unwrap().rows[0][0].as_i64(),
        Some(0),
        "TRA-7 HTTP Native rejected FixedString(4) must store 0 rows"
    );

    let tcp_h4 = ch_tcp_insert_raw_single_col(&ch_tcp.addr_string(), "h4", "k", "FixedString(4)", 1, fs4_bad);
    let tcp_h4_err = tcp_h4.expect_err("TRA-7 TCP Native non-UTF-8 FixedString(4) MUST return Exception");
    assert!(
        tcp_h4_err.contains("invalid UTF-8 in FixedString(4)"),
        "TRA-7 TCP Native FixedString(4) unexpected error: {tcp_h4_err}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM h4").unwrap().rows[0][0].as_i64(),
        Some(0),
        "TRA-7 TCP Native rejected FixedString(4) must store 0 rows"
    );

    // 2. 16-row FixedString(16) covering all 256 byte values (0x00..=0xFF) + trailing 0x00 + all 0x00
    let mut fs16_all_bytes = Vec::with_capacity(18 * 16);
    for b in 0u16..=255u16 {
        fs16_all_bytes.push(b as u8);
    }
    fs16_all_bytes.extend_from_slice(b"abcdefghijklmno\x00");
    fs16_all_bytes.extend_from_slice(&[0u8; 16]);

    let http_fs16 = build_http_native_block("k", "FixedString(16)", 18, &fs16_all_bytes);
    let (st_h16, body_h16) = send_http(
        &http.addr,
        "POST",
        "/?query=INSERT%20INTO%20h16%20FORMAT%20Native",
        &[],
        &http_fs16,
    );
    assert!(
        st_h16 >= 400 && body_h16.contains("invalid UTF-8 in FixedString(16)"),
        "TRA-7 HTTP Native 256-byte FixedString(16) MUST fail closed with invalid UTF-8 in FixedString(16), got {st_h16}: {body_h16}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM h16").unwrap().rows[0][0].as_i64(),
        Some(0),
        "TRA-7 HTTP Native rejected FixedString(16) must store 0 rows"
    );

    let tcp_h16 = ch_tcp_insert_raw_single_col(
        &ch_tcp.addr_string(),
        "h16",
        "k",
        "FixedString(16)",
        18,
        &fs16_all_bytes,
    );
    let tcp_h16_err = tcp_h16.expect_err("TRA-7 TCP Native 256-byte FixedString(16) MUST fail closed");
    assert!(
        tcp_h16_err.contains("invalid UTF-8 in FixedString(16)"),
        "TRA-7 TCP Native FixedString(16) unexpected error: {tcp_h16_err}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM h16").unwrap().rows[0][0].as_i64(),
        Some(0),
        "TRA-7 TCP Native rejected FixedString(16) must store 0 rows"
    );

    // 3. Non-UTF-8 String (`\xff\xfe` and all 256 byte values) over HTTP and TCP
    let mut str_bad = Vec::new();
    write_varint(&mut str_bad, 2).unwrap();
    str_bad.extend_from_slice(&[0xff, 0xfe]);
    write_varint(&mut str_bad, 256).unwrap();
    for b in 0u16..=255u16 {
        str_bad.push(b as u8);
    }

    let http_str = build_http_native_block("v", "String", 2, &str_bad);
    let (st_s, body_s) = send_http(
        &http.addr,
        "POST",
        "/?query=INSERT%20INTO%20s_tbl%20FORMAT%20Native",
        &[],
        &http_str,
    );
    assert!(
        st_s >= 400 && body_s.contains("invalid UTF-8"),
        "TRA-7 HTTP Native non-UTF-8 String MUST fail closed with invalid UTF-8, got {st_s}: {body_s}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM s_tbl").unwrap().rows[0][0].as_i64(),
        Some(0)
    );

    let tcp_s = ch_tcp_insert_raw_single_col(&ch_tcp.addr_string(), "s_tbl", "v", "String", 2, &str_bad);
    let tcp_s_err = tcp_s.expect_err("TRA-7 TCP Native non-UTF-8 String MUST fail closed");
    assert!(
        tcp_s_err.contains("invalid UTF-8"),
        "TRA-7 TCP Native String unexpected error: {tcp_s_err}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM s_tbl").unwrap().rows[0][0].as_i64(),
        Some(0)
    );

    // 4. Positive controls on BOTH TCP and HTTP for valid UTF-8 FixedString(4) (trailing NUL padding stripped on decode).
    let fs4_ok = b"ok\x00\x00";
    let tcp_ok = ch_tcp_insert_raw_single_col(&ch_tcp.addr_string(), "h4", "k", "FixedString(4)", 1, fs4_ok);
    assert!(tcp_ok.is_ok(), "TCP valid UTF-8 FixedString(4) failed: {tcp_ok:?}");
    assert_eq!(db.query("SELECT COUNT(*) FROM h4").unwrap().rows[0][0].as_i64(), Some(1));
    assert_eq!(db.query("SELECT k FROM h4").unwrap().rows[0][0].as_str(), Some("ok"));

    let http_ok = build_http_native_block("k", "FixedString(4)", 1, b"hi\x00\x00");
    let (st_ok, body_ok) = send_http(
        &http.addr,
        "POST",
        "/?query=INSERT%20INTO%20h4%20FORMAT%20Native",
        &[],
        &http_ok,
    );
    assert_eq!(st_ok, 200, "HTTP valid UTF-8 FixedString(4) failed: {body_ok}");
    assert_eq!(db.query("SELECT COUNT(*) FROM h4").unwrap().rows[0][0].as_i64(), Some(2));
    let q_vals = db.query("SELECT k FROM h4 ORDER BY k ASC").unwrap();
    let vals: Vec<&str> = q_vals
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(vals, vec!["hi", "ok"], "HTTP valid UTF-8 FixedString(4) must store exact 'hi'");

    ch_tcp.stop();
    http.stop();
}

// ============================================================================
// Shard WAL fast-forwards past local/remote flushed_lsn after data-dir loss
// ============================================================================

#[test]
fn wal_lsn_fast_forward_after_data_dir_loss_scenarios_a_and_b_and_binary() {
    let g = DirGuard(temp_dir("tra17"));

    // --- Scenario A (in-process engine, 100,000 + 100 = 100,100) ---
    let data_a = g.0.join("data_a");
    let obj_a = g.0.join("obj_a");
    fs::create_dir_all(&obj_a).unwrap();
    let store_a: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_a).unwrap());
    let mk_cfg_a = || {
        let mut cfg = DbConfig::new(&data_a);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-a".into();
        cfg.cold_store = Some(Arc::clone(&store_a));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    {
        let db = TrajectDb::open(mk_cfg_a()).unwrap();
        assert!(db.wal_last_lsn() + 1 > db.flushed_lsn());
        // Ingest 100,000 spans in chunks so `flushed_lsn >= 100_000`
        let tid = TraceId::new_random();
        for chunk in 0..10 {
            let mut batch = Vec::with_capacity(10_000);
            for i in 0..10_000u64 {
                batch.push(Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    name: format!("s_{chunk}_{i}"),
                    start_ns: 1_700_000_000_000_000_000 + chunk * 10_000 + i,
                    end_ns: 1_700_000_000_000_000_001 + chunk * 10_000 + i,
                    ..Span::default()
                });
            }
            db.ingest_spans(batch).unwrap();
        }
        db.flush().unwrap();
        assert!(db.flushed_lsn() >= 100_000);
    }

    // Wipe local data dir completely (simulating lost local-NVMe PV / fresh PVC)
    fs::remove_dir_all(&data_a).unwrap();

    // Reopen with same node_id="n1", ingest 100 spans WITHOUT flush, drop (simulating crash)
    {
        let db = TrajectDb::open(mk_cfg_a()).unwrap();
        assert!(
            db.wal_last_lsn() + 1 > db.flushed_lsn(),
            "TRA-17 Scenario A open invariant: wal.last_lsn()={} flushed_lsn={}",
            db.wal_last_lsn(),
            db.flushed_lsn()
        );
        let tid = TraceId::new_random();
        let batch: Vec<Span> = (0..100u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("post_loss_{i}"),
                start_ns: 1_700_000_100_000_000_000 + i,
                end_ns: 1_700_000_100_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        // Drop WITHOUT calling flush()!
    }

    // Reopen after crash: ALL 100,100 spans MUST survive!
    {
        let db = TrajectDb::open(mk_cfg_a()).unwrap();
        assert!(db.wal_last_lsn() + 1 > db.flushed_lsn());
        let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(
            cnt, 100_100,
            "TRA-17 Scenario A MUST recover all 100,100 spans after data-dir loss + crash, got {cnt}"
        );
    }

    // --- Scenario B (foreign compactor wrote the latest manifest after data-dir loss) ---
    let data_b = g.0.join("data_b");
    let obj_b = g.0.join("obj_b");
    fs::create_dir_all(&obj_b).unwrap();
    let store_b: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_b).unwrap());
    let mk_cfg_b = || {
        let mut cfg = DbConfig::new(&data_b);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-b".into();
        cfg.cold_store = Some(Arc::clone(&store_b));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    // Write 2 segments (2000 spans total) so compactor has >= 2 segments to merge into a foreign manifest
    {
        let db = TrajectDb::open(mk_cfg_b()).unwrap();
        assert!(db.wal_last_lsn() >= db.flushed_lsn());
        for seg_idx in 0..2u64 {
            let tid = TraceId::new_random();
            let batch: Vec<Span> = (0..1000u64)
                .map(|i| Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    name: format!("b_{seg_idx}_{i}"),
                    start_ns: 1_700_000_000_000_000_000 + seg_idx * 1000 + i,
                    end_ns: 1_700_000_000_000_000_001 + seg_idx * 1000 + i,
                    ..Span::default()
                })
                .collect();
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
    }
    fs::remove_dir_all(&data_b).unwrap();

    // Foreign writer (compactor) commits a new manifest on the same prefix!
    let comp_scratch = g.0.join("comp_b");
    fs::create_dir_all(&comp_scratch).unwrap();
    let compactor = StatelessCompactor::new(
        "compactor-foreign",
        Arc::clone(&store_b),
        "shard-b",
        &comp_scratch,
        None,
    )
    .unwrap();
    let comp_res = compactor.compact_once(16, 100_000).unwrap();
    assert!(
        comp_res.committed && comp_res.input_segments >= 2,
        "compactor must commit foreign manifest"
    );
    let cat_b = ManifestCatalog::new(Arc::clone(&store_b), "shard-b");
    let latest_b = cat_b.load_latest().unwrap().unwrap();
    assert_eq!(latest_b.writer_id, "compactor-foreign");

    // Reopen shard n1, ingest 50 spans + flush, ingest 100 more spans WITHOUT flush, drop (crash!)
    {
        let db = TrajectDb::open(mk_cfg_b()).unwrap();
        assert!(
            db.wal_last_lsn() + 1 > db.flushed_lsn(),
            "TRA-17 Scenario B open invariant failed"
        );
        assert!(
            db.wal_last_lsn() >= latest_b.flushed_lsn,
            "TRA-17 Scenario B WAL must fast-forward past foreign manifest flushed_lsn ({} < {})",
            db.wal_last_lsn(),
            latest_b.flushed_lsn
        );
        let tid1 = TraceId::new_random();
        let b50: Vec<Span> = (0..50u64)
            .map(|i| Span {
                trace_id: tid1,
                span_id: SpanId::new_random(),
                name: format!("b_post_flush_{i}"),
                start_ns: 1_700_000_200_000_000_000 + i,
                end_ns: 1_700_000_200_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(b50).unwrap();
        db.flush().unwrap();

        let tid2 = TraceId::new_random();
        let b100: Vec<Span> = (0..100u64)
            .map(|i| Span {
                trace_id: tid2,
                span_id: SpanId::new_random(),
                name: format!("b_post_unflushed_{i}"),
                start_ns: 1_700_000_300_000_000_000 + i,
                end_ns: 1_700_000_300_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(b100).unwrap();
        // Drop WITHOUT flush!
    }

    // Reopen after crash: ALL 2,000 + 50 + 100 = 2,150 spans MUST survive!
    {
        let db = TrajectDb::open(mk_cfg_b()).unwrap();
        assert!(db.wal_last_lsn() + 1 > db.flushed_lsn());
        let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(
            cnt, 2_150,
            "TRA-17 Scenario B MUST recover all 2,150 spans (all 150 post-loss spans), got {cnt}"
        );
        let b_post = db
            .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'b_post_%'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(
            b_post, 150,
            "TRA-17 Scenario B MUST recover all 150 b_post_* spans by name, got {b_post}"
        );
    }

    // --- Shipped `trajectdb serve` binary repro for Scenario A with real SIGKILL ---
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let data_bin = g.0.join("data_bin");
    let obj_bin = g.0.join("obj_bin");
    fs::create_dir_all(&obj_bin).unwrap();

    let spawn_srv = |port: u16| {
        let mut child = Command::new(bin)
            .args([
                "serve",
                "--data",
                data_bin.to_str().unwrap(),
                "--node-id",
                "n1",
                "--object-store-dir",
                obj_bin.to_str().unwrap(),
                "--object-store-primary",
                "--bind",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve");
        let addr = format!("127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(&addr) {
                let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                if String::from_utf8_lossy(&buf).contains("200") {
                    return (child, addr);
                }
            }
            if let Ok(Some(st)) = child.try_wait() {
                panic!("trajectdb serve exited early with {st}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("trajectdb serve did not become healthy");
    };

    let post_batch = |addr: &str, count: usize, prefix: &str| {
        let tid = TraceId::new_random().to_hex();
        let mut items = Vec::with_capacity(count);
        for i in 0..count {
            items.push(format!(
                r#"{{"trace_id":"{tid}","span_id":"{}","name":"{prefix}_{i}"}}"#,
                SpanId::new_random().to_hex()
            ));
        }
        let body = format!("[{}]", items.join(","));
        let (st, resp) = send_http(
            addr,
            "POST",
            "/api/v1/spans",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        );
        assert!(st == 200 || st == 201, "ingest failed ({st}): {resp}");
    };

    let scrape_wal_lsn = |addr: &str| -> u64 {
        let (st, body) = send_http(addr, "GET", "/metrics", &[], b"");
        assert_eq!(st, 200, "GET /metrics failed ({st}): {body}");
        body.lines()
            .find_map(|l| l.trim().strip_prefix("trajectdb_wal_last_lsn"))
            .and_then(|rest| rest.trim().parse::<u64>().ok())
            .expect("trajectdb_wal_last_lsn missing from /metrics")
    };

    // 1. Start server, ingest 1000 spans, flush, stop, wipe data dir
    let p1 = free_port();
    let (mut c1, addr1) = spawn_srv(p1);
    assert_eq!(scrape_wal_lsn(&addr1), 0);
    post_batch(&addr1, 1000, "bin_init");
    let (st_f, rf) = send_http(&addr1, "POST", "/api/v1/admin/flush", &[], b"");
    assert_eq!(st_f, 200, "flush failed: {rf}");
    let _ = c1.kill();
    let _ = c1.wait();
    fs::remove_dir_all(&data_bin).unwrap();

    // 2. Restart with same flags, ingest 100 spans WITHOUT flushing, SIGKILL!
    let p2 = free_port();
    let (mut c2, addr2) = spawn_srv(p2);
    assert!(
        scrape_wal_lsn(&addr2) >= 1_000,
        "binary start #2 must fast-forward WAL LSN past 1000"
    );
    post_batch(&addr2, 100, "bin_post");
    let _ = c2.kill(); // SIGKILL!
    let _ = c2.wait();

    // 3. Restart and assert count == 1100!
    let p3 = free_port();
    let (mut c3, addr3) = spawn_srv(p3);
    assert!(
        scrape_wal_lsn(&addr3) >= 1_100,
        "binary start #3 must preserve WAL LSN >= 1100"
    );
    let (st_q, rq) = send_http(
        &addr3,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        br#"{"sql":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    let _ = c3.kill();
    let _ = c3.wait();
    assert_eq!(st_q, 200, "query failed: {rq}");
    let jv = json::parse(&rq).unwrap();
    let cnt = jv
        .get("rows")
        .and_then(|v| v.as_array())
        .and_then(|r| r.first())
        .and_then(|r| r.get("cnt").or_else(|| r.as_array().and_then(|a| a.first())))
        .and_then(|v| v.as_i64());
    assert_eq!(
        cnt,
        Some(1100),
        "TRA-17 binary repro must recover all 1100 spans after data-dir loss + SIGKILL, got {rq}"
    );
}

// ============================================================================
// RESTORE FROM TAPE never shrinks or overwrites live Merkle packs/DAG logs
// ============================================================================

#[test]
fn restore_from_tape_preserves_live_merkle_packs_and_dag_logs() {
    let g = DirGuard(temp_dir("tra19"));
    let data_dir = g.0.join("data");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("t1.ttape");

    let bravo_out = format!("bravo-payload-{}", "X".repeat(4096));
    let bravo_msg_content = format!("bravo-input-msg-{}", "Y".repeat(1024));
    let span_b_trace = TraceId::new_random();
    let span_b_id = SpanId::new_random();
    let span_b_hex = span_b_id.to_hex();

    let snapshot_chunks = |dir: &Path| -> HashMap<String, (u64, [u8; 32])> {
        let mut map = HashMap::new();
        for e in fs::read_dir(dir.join("chunks")).unwrap() {
            let p = e.unwrap().path();
            if p.is_file() {
                let bytes = fs::read(&p).unwrap();
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                map.insert(name, (bytes.len() as u64, blake3::hash(&bytes)));
            }
        }
        map
    };

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).unwrap();

        // 1. Ingest span A with large output_text -> FLUSH (active pack stays well under 64 MiB)
        let sp_a = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "span-a".into(),
            output_text: format!("alpha-payload-{}", "A".repeat(4096)),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp_a]).unwrap();
        db.query("FLUSH").unwrap();

        // 2. ARCHIVE TO TAPE (no OFFLOAD) while active pack is < 64 MiB
        db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
            .unwrap();

        // 3. Ingest span B with large output_text + non-empty input_messages -> FLUSH (lands in SAME pack!)
        let sp_b = Span {
            trace_id: span_b_trace,
            span_id: span_b_id,
            name: "span-b".into(),
            output_text: bravo_out.clone(),
            input_messages: vec![ChatMessage {
                role: "user".into(),
                content: bravo_msg_content.clone(),
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }],
            start_ns: 1_700_000_001_000_000_000,
            end_ns: 1_700_000_001_010_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp_b]).unwrap();
        db.query("FLUSH").unwrap();

        let before = snapshot_chunks(&data_dir);
        assert!(
            before.keys().any(|k| k.starts_with("pack_") && k.ends_with(".pak")),
            "expected pack file in chunks/"
        );
        assert!(before.contains_key("dag_nodes.log"));

        // 4. RESTORE FROM TAPE via SQL (executor.rs) over live DB with post-archive writes
        db.query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
            .unwrap();

        // (a) No file in chunks/ shrank, and every pre-restore prefix BLAKE3 is identical!
        for (fname, (pre_len, pre_hash)) in &before {
            let p = data_dir.join("chunks").join(fname);
            let after_bytes = fs::read(&p).unwrap();
            assert!(
                after_bytes.len() as u64 >= *pre_len,
                "TRA-19 chunk file '{fname}' shrank from {pre_len} to {} bytes!",
                after_bytes.len()
            );
            let prefix_hash = blake3::hash(&after_bytes[..*pre_len as usize]);
            assert_eq!(
                prefix_hash, *pre_hash,
                "TRA-19 chunk file '{fname}' mutated bytes in its pre-restore prefix!"
            );
        }

        // (b) Span B's output_text and input_messages round-trip EXACTLY before restart!
        let q = format!(
            "SELECT output_text, input_text FROM spans WHERE span_id = '{span_b_hex}'"
        );
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some(bravo_out.as_str()));
        let im_str = res.rows[0][1].as_str().unwrap_or("");
        assert!(
            im_str.contains(&bravo_msg_content),
            "TRA-19 span B input_text missing before restart: {im_str}"
        );
        let tree = db.get_trace(&span_b_trace.to_hex()).unwrap();
        assert_eq!(tree.roots.len(), 1);
        assert!(
            tree.roots[0].span.output_blob_ref.is_some(),
            "span B output_text must be interned in Merkle pack"
        );
        let dag_head = tree.roots[0]
            .span
            .context_dag_head
            .expect("span B input_messages must be stored in Merkle DAG log");
        let msgs = db.reconstruct_messages(dag_head).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].content, bravo_msg_content);
    }

    // (b) Reopen after restart: span B STILL round-trips EXACTLY!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).unwrap();
        let q = format!(
            "SELECT output_text, input_text FROM spans WHERE span_id = '{span_b_hex}'"
        );
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(
            res.rows[0][0].as_str(),
            Some(bravo_out.as_str()),
            "TRA-19 span B output_text lost after restart!"
        );
        let im_str = res.rows[0][1].as_str().unwrap_or("");
        assert!(
            im_str.contains(&bravo_msg_content),
            "TRA-19 span B input_text lost after restart: {im_str}"
        );
        let tree = db.get_trace(&span_b_trace.to_hex()).unwrap();
        assert_eq!(tree.roots.len(), 1);
        assert!(
            tree.roots[0].span.output_blob_ref.is_some(),
            "span B output_text must be interned in Merkle pack"
        );
        let dag_head = tree.roots[0]
            .span
            .context_dag_head
            .expect("span B input_messages must be stored in Merkle DAG log");
        let msgs = db.reconstruct_messages(dag_head).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].content, bravo_msg_content);
    }
}

// ============================================================================
// Stateless-S3 VACUUM never deletes in-flight uploaded segment before CAS commit
// ============================================================================

struct BlockingCasStore {
    inner: Arc<InMemoryObjectStore>,
    arm_block: AtomicBool,
    reached_cas: Arc<Barrier>,
    release_cas: Arc<Barrier>,
}

impl ObjectStore for BlockingCasStore {
    fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
        if key.contains("stateless_manifests/v")
            && self
                .arm_block
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.reached_cas.wait();
            self.release_cas.wait();
        }
        self.inner.put_if_none_match(key, data)
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> DbResult<bool> {
        self.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> DbResult<Vec<u8>> {
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn delete(&self, key: &str) -> DbResult<()> {
        self.inner.delete(key)
    }
    fn exists(&self, key: &str) -> DbResult<bool> {
        self.inner.exists(key)
    }
    fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
        self.inner.list(prefix)
    }
    fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
        self.inner.head_size(key)
    }
}

#[test]
fn stateless_s3_vacuum_never_deletes_in_flight_uploaded_segment() {
    let g = DirGuard(temp_dir("tra20"));
    let prefix = "tra20/prod";
    let mem = Arc::new(InMemoryObjectStore::new());
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let store: Arc<dyn ObjectStore> = Arc::new(BlockingCasStore {
        inner: Arc::clone(&mem),
        arm_block: AtomicBool::new(true),
        reached_cas: Arc::clone(&reached),
        release_cas: Arc::clone(&release),
    });

    let writer_cfg = StatelessS3Config::new(prefix, g.0.join("cache_w"))
        .with_durability(StatelessDurability::Sync);
    let writer = Arc::new(
        StatelessS3ServerEngine::new(Arc::clone(&store), writer_cfg, None).unwrap(),
    );

    // Second engine wired into a real TrajectDb so we execute the SHIPPED SQL `VACUUM;` & `VACUUM spans;` path!
    let vac_cfg = StatelessS3Config::new(prefix, g.0.join("cache_v"))
        .with_durability(StatelessDurability::Sync);
    let mut db_cfg = DbConfig::new(g.0.join("vac_db"));
    db_cfg.stateless_s3 = Some((Arc::clone(&store), vac_cfg));
    let vac_db = TrajectDb::open(db_cfg).unwrap();

    let target_sid = SpanId::new_random();
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: target_sid,
        name: "in-flight-span".into(),
        output_text: "must-not-be-deleted-by-vacuum".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_010_000_000,
        ..Span::default()
    };

    let w_clone = Arc::clone(&writer);
    let t1 = std::thread::spawn(move || w_clone.ingest_sync(vec![sp]));

    // Wait until writer uploaded .tseg/.tidx and is paused RIGHT BEFORE manifest CAS!
    reached.wait();

    // Run BOTH shipped SQL VACUUM paths while the upload is in flight!
    vac_db.query("VACUUM").unwrap();
    vac_db.query("VACUUM spans").unwrap();

    // Release CAS barrier and verify ingest_sync + manifest objects + fresh reader!
    release.wait();
    let receipt = t1.join().unwrap().expect("ingest_sync must succeed");
    let seg_key = receipt.segment_key.expect("receipt segment_key");
    assert!(
        store.exists(&seg_key).unwrap(),
        "TRA-20: VACUUM deleted in-flight uploaded segment '{seg_key}'!"
    );
    if let Some(tk) = receipt.tidx_key.as_deref() {
        assert!(
            store.exists(tk).unwrap(),
            "TRA-20: VACUUM deleted in-flight uploaded tidx '{tk}'!"
        );
    }

    // Verify every object_key and tidx_object_key in the latest manifest exists!
    let active_segs = writer.list_active_segments().unwrap();
    assert!(!active_segs.is_empty());
    for seg in &active_segs {
        assert!(store.exists(&seg.object_key).unwrap());
        if let Some(tk) = seg.tidx_object_key.as_deref() {
            assert!(store.exists(tk).unwrap());
        }
    }

    // Fresh reader MUST return the acked span!
    let reader_cfg = StatelessS3Config::new(prefix, g.0.join("cache_r"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let fresh_reader = StatelessS3ServerEngine::new(Arc::clone(&store), reader_cfg, None).unwrap();
    let all = fresh_reader.read_all_spans(None, None).unwrap();
    assert!(
        all.iter().any(|s| s.span_id == target_sid),
        "TRA-20: fresh reader missing acked span!"
    );

    // Short concurrent soak: 2 writer threads + continuous SQL VACUUM -> zero 404s, 100% acked spans present!
    let stop = Arc::new(AtomicBool::new(false));
    let acked: Arc<Mutex<HashSet<SpanId>>> = Arc::new(Mutex::new(HashSet::new()));
    let mut handles = Vec::new();
    for wi in 0..2 {
        let w = Arc::clone(&writer);
        let st = Arc::clone(&stop);
        let ak = Arc::clone(&acked);
        handles.push(std::thread::spawn(move || {
            for seq in 0..20u64 {
                if st.load(Ordering::Relaxed) {
                    break;
                }
                let sid = SpanId::new_random();
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: sid,
                    name: format!("soak_{wi}_{seq}"),
                    start_ns: 1_700_000_000_000_000_000 + seq,
                    end_ns: 1_700_000_000_000_000_001 + seq,
                    ..Span::default()
                };
                w.ingest_sync(vec![sp])
                    .expect("TRA-20 soak ingest_sync must not fail under concurrent VACUUM");
                ak.lock().unwrap().insert(sid);
            }
        }));
    }
    let st_v = Arc::clone(&stop);
    let vac_handle = std::thread::spawn(move || {
        for _ in 0..15 {
            if st_v.load(Ordering::Relaxed) {
                break;
            }
            let _ = vac_db.query("VACUUM");
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    for h in handles {
        h.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    vac_handle.join().unwrap();

    // Force fresh manifest poll so fast CI runs (< 250ms default poll TTL) see all soak commits!
    fresh_reader.refresh_manifest().unwrap();
    for seg in fresh_reader.list_active_segments().unwrap() {
        assert!(
            store.exists(&seg.object_key).unwrap(),
            "soak 404 on {}",
            seg.object_key
        );
        if let Some(tk) = seg.tidx_object_key.as_deref() {
            assert!(store.exists(tk).unwrap(), "soak 404 on {tk}");
        }
    }
    let final_ids: HashSet<SpanId> = fresh_reader
        .read_all_spans(None, None)
        .unwrap()
        .into_iter()
        .map(|s| s.span_id)
        .collect();
    for sid in acked.lock().unwrap().iter() {
        assert!(
            final_ids.contains(sid),
            "TRA-20 soak lost acked span {sid:?}"
        );
    }
}

// ============================================================================
// Maintenance compacts.tivf by ID only — preserves admin vectors & scales > 50k
// ============================================================================

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let ty = e.file_type().unwrap();
        let to = dst.join(e.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&e.path(), &to);
        } else {
            fs::copy(e.path(), to).unwrap();
        }
    }
}

#[test]
fn ivf_maintenance_preserves_admin_vectors_and_scales_above_50k() {
    let g = DirGuard(temp_dir("tra22"));

    // --- Acceptance Check (a): 1,000 admin vectors (tenant "a") + 20 span vectors owned by "u1" ---
    let base_dir = g.0.join("base_a");
    let u1_trace = TraceId::new_random();
    let mut u1_span_ids: HashSet<SpanId> = HashSet::new();
    let mut admin_items: Vec<IvfVectorItem> = Vec::with_capacity(1_000);
    let mut all_items: Vec<IvfVectorItem> = Vec::with_capacity(1_020);
    let mut u1_spans: Vec<Span> = Vec::with_capacity(20);

    for i in 0..1_000usize {
        let mut v = vec![0.0f32; 8];
        v[i % 8] = 1.0 + (i as f32) * 0.001;
        v[(i + 3) % 8] = 0.5;
        let item = IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: "a".into(),
            vector: v,
        };
        admin_items.push(item.clone());
        all_items.push(item);
    }
    for i in 0..20usize {
        let tid = if i < 5 { u1_trace } else { TraceId::new_random() };
        let sid = SpanId::new_random();
        u1_span_ids.insert(sid);
        let emb = vec![10.0 + i as f32, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7];
        u1_spans.push(Span {
            trace_id: tid,
            span_id: sid,
            user_id: "u1".into(),
            name: format!("u1_span_{i}"),
            embedding: Some(emb.clone()),
            start_ns: 1_700_000_000_000_000_000 + i as u64,
            end_ns: 1_700_000_000_000_000_001 + i as u64,
            ..Span::default()
        });
        all_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "u1-tenant".into(),
            vector: emb,
        });
    }

    {
        let mut cfg = DbConfig::new(&base_dir);
        cfg.vector_dim = 8;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(u1_spans.clone()).unwrap();
        db.flush().unwrap();
        let mut ivf_cfg = IvfBuildConfig {
            dim: 8,
            metric: DistanceMetric::L2,
            ..IvfBuildConfig::default()
        };
        ivf_cfg.nlist = 8;
        let sum = db.build_ivf_vector_index(&all_items, &ivf_cfg).unwrap();
        assert_eq!(sum.total_vectors, 1_020);
    }

    let sample_admin = &admin_items[42];
    let ops = [
        "vacuum",
        "delete_user_nobody",
        "delete_user_u1",
        "purge_u1_trace",
        "rebuild_secondary_indexes",
        "sql_delete_u1",
    ];
    for op in ops {
        let copy_dir = g.0.join(format!("copy_{op}"));
        copy_dir_recursive(&base_dir, &copy_dir);
        let mut cfg = DbConfig::new(&copy_dir);
        cfg.vector_dim = 8;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        let (expected_total, deleted_u1_all, deleted_trace_only) = match op {
            "vacuum" => {
                db.vacuum().unwrap();
                (1_020u64, false, false)
            }
            "delete_user_nobody" => {
                db.delete_user_data("nobody").unwrap();
                (1_020u64, false, false)
            }
            "delete_user_u1" => {
                db.delete_user_data("u1").unwrap();
                (1_000u64, true, false)
            }
            "purge_u1_trace" => {
                db.purge_trace_spans_batch(&[u1_trace]).unwrap();
                (1_015u64, false, true)
            }
            "rebuild_secondary_indexes" => {
                db.rebuild_secondary_indexes().unwrap();
                (1_020u64, false, false)
            }
            "sql_delete_u1" => {
                db.query("DELETE FROM spans WHERE user_id = 'u1'").unwrap();
                (1_000u64, true, false)
            }
            _ => unreachable!(),
        };

        let sum = db
            .ivf_vector_summary()
            .unwrap()
            .unwrap_or_else(|| panic!("TRA-22 ({op}): ivf_vector_summary() became None!"));
        assert!(
            copy_dir.join("indexes").join("vectors.tivf").exists(),
            "TRA-22 ({op}): vectors.tivf was deleted!"
        );
        assert_eq!(
            sum.total_vectors, expected_total,
            "TRA-22 ({op}): expected {expected_total} vectors, got {}",
            sum.total_vectors
        );

        let (hits, _) = db
            .search_vector_ivf(&sample_admin.vector, 1, 0, Some("a"))
            .unwrap();
        assert_eq!(
            hits.first().map(|h| (h.trace_id, h.span_id)),
            Some((sample_admin.trace_id, sample_admin.span_id)),
            "TRA-22 ({op}): admin vector missing from search_vector_ivf!"
        );

        if deleted_u1_all {
            let (u1_hits, _) = db
                .search_vector_ivf(u1_spans[0].embedding.as_ref().unwrap(), 20, 0, None)
                .unwrap();
            assert!(
                u1_hits.iter().all(|h| !u1_span_ids.contains(&h.span_id)),
                "TRA-22 ({op}): deleted u1 vector leaked back!"
            );
        } else if deleted_trace_only {
            let (u1_hits, _) = db
                .search_vector_ivf(u1_spans[0].embedding.as_ref().unwrap(), 20, 0, None)
                .unwrap();
            assert!(
                u1_hits.iter().all(|h| h.trace_id != u1_trace),
                "TRA-22 ({op}): purged u1_trace vector leaked back!"
            );
        }
    }

    // --- Acceptance Check (b): 60,000 spans (above old 50k cap!), 10 owned by "u2" ---
    // Verify BOTH live `delete_user_data("u2")` AND reopen without flush (`gdpr_replayed` path)!
    let dir_60k = g.0.join("scale_60k");
    let pre_delete_tivf_60k = g.0.join("scale_60k_pre_delete.tivf");
    let mut u2_ids: HashSet<SpanId> = HashSet::new();
    let u2_probe_vec = vec![99.0f32, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0];
    {
        let mut cfg = DbConfig::new(&dir_60k);
        cfg.vector_dim = 8;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        let mut items = Vec::with_capacity(60_000);
        let shared_tid = TraceId::new_random();
        for chunk in 0..6 {
            let mut batch = Vec::with_capacity(10_000);
            for j in 0..10_000usize {
                let idx = chunk * 10_000 + j;
                let is_u2 = idx < 10;
                let sid = SpanId::new_random();
                if is_u2 {
                    u2_ids.insert(sid);
                }
                let emb = if is_u2 {
                    u2_probe_vec.clone()
                } else {
                    vec![
                        (idx % 97) as f32 * 0.01,
                        ((idx / 97) % 89) as f32 * 0.01,
                        0.1,
                        0.2,
                        0.3,
                        0.4,
                        0.5,
                        0.6,
                    ]
                };
                batch.push(Span {
                    trace_id: shared_tid,
                    span_id: sid,
                    user_id: if is_u2 { "u2".into() } else { "other".into() },
                    name: format!("sp_{idx}"),
                    embedding: Some(emb.clone()),
                    start_ns: 1_700_000_000_000_000_000 + idx as u64,
                    end_ns: 1_700_000_000_000_000_001 + idx as u64,
                    ..Span::default()
                });
                items.push(IvfVectorItem {
                    trace_id: shared_tid,
                    span_id: sid,
                    tenant_id: if is_u2 { "t2".into() } else { "t1".into() },
                    vector: emb,
                });
            }
            db.ingest_spans(batch).unwrap();
        }
        db.flush().unwrap();

        let mut ivf_cfg = IvfBuildConfig {
            dim: 8,
            metric: DistanceMetric::L2,
            ..IvfBuildConfig::default()
        };
        ivf_cfg.nlist = 16;
        ivf_cfg.kmeans_iters = 4;
        let built = db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();
        assert_eq!(built.total_vectors, 60_000);
        // Keep the pre-delete index for the restored-`.tivf` reopen leg below.
        fs::copy(
            dir_60k.join("indexes").join("vectors.tivf"),
            &pre_delete_tivf_60k,
        )
        .unwrap();

        // Live delete_user_data("u2") -> MUST keep 59,990 vectors (NEVER drop .tivf above 50k!)
        db.delete_user_data("u2").unwrap();
        let after_del = db
            .ivf_vector_summary()
            .unwrap()
            .expect("TRA-22 (60k live): vectors.tivf MUST NOT be deleted above 50k!");
        assert_eq!(after_del.total_vectors, 59_990);
        let (hits, _) = db.search_vector_ivf(&u2_probe_vec, 10, 0, None).unwrap();
        assert!(hits.iter().all(|h| !u2_ids.contains(&h.span_id)));
        // Drop WITHOUT flush so reopen executes the `gdpr_replayed` path!
    }

    // (b) with the pre-delete `vectors.tivf` restored before the reopen, on a copy of the
    // dropped data dir (the legs below keep using `dir_60k` unchanged). The live delete already
    // compacted the u2 vectors out of `dir_60k`, so only the restored file can tell whether the
    // reopen itself removes them. Above the old 50,000 cap it must neither delete the index nor
    // serve a u2 vector.
    {
        let restored_dir = g.0.join("scale_60k_restored_tivf");
        copy_dir_recursive(&dir_60k, &restored_dir);
        fs::copy(
            &pre_delete_tivf_60k,
            restored_dir.join("indexes").join("vectors.tivf"),
        )
        .unwrap();
        let mut cfg = DbConfig::new(&restored_dir);
        cfg.vector_dim = 8;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let after_restore = db
            .ivf_vector_summary()
            .unwrap()
            .expect("TRA-22 (60k restored .tivf reopen): vectors.tivf MUST NOT be deleted!");
        assert_eq!(
            after_restore.total_vectors, 59_990,
            "TRA-22 (60k restored .tivf reopen): the reopen must compact the u2 vectors out"
        );
        let (hits, _) = db.search_vector_ivf(&u2_probe_vec, 10, 0, None).unwrap();
        assert!(
            hits.iter().all(|h| !u2_ids.contains(&h.span_id)),
            "TRA-22 (60k restored .tivf reopen): deleted u2 vector served from the restored index"
        );
    }

    {
        let mut cfg = DbConfig::new(&dir_60k);
        cfg.vector_dim = 8;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let after_reopen = db
            .ivf_vector_summary()
            .unwrap()
            .expect("TRA-22 (60k gdpr_replayed reopen): vectors.tivf MUST NOT be deleted!");
        assert_eq!(after_reopen.total_vectors, 59_990);
        let (hits, _) = db.search_vector_ivf(&u2_probe_vec, 10, 0, None).unwrap();
        assert!(hits.iter().all(|h| !u2_ids.contains(&h.span_id)));
    }

    // a DIRECT rebuild_secondary_indexes call above the old 50,000 cutoff MUST keep
    // vectors.tivf and every surviving vector (the old engine deleted the index past 50k live
    // vectors). Runs after every check above, so it cannot change what they exercise.
    {
        let mut cfg = DbConfig::new(&dir_60k);
        cfg.vector_dim = 8;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.rebuild_secondary_indexes().unwrap();
        let after_rebuild = db
            .ivf_vector_summary()
            .unwrap()
            .expect("TRA-144 (60k direct rebuild): vectors.tivf MUST NOT be deleted above 50k!");
        assert!(
            dir_60k.join("indexes").join("vectors.tivf").exists(),
            "TRA-144 (60k direct rebuild): vectors.tivf file was deleted!"
        );
        assert!(after_rebuild.total_vectors > 50_000);
        assert_eq!(after_rebuild.total_vectors, 59_990);
        let (hits, _) = db.search_vector_ivf(&u2_probe_vec, 10, 0, None).unwrap();
        assert!(hits.iter().all(|h| !u2_ids.contains(&h.span_id)));
    }
}
