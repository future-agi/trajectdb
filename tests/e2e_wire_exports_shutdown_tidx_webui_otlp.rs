//! End-to-end regression tests for wire-protocol exports, graceful shutdown cancellation,
//! `.tidx` sidecar size capping, Web UI 64-bit integer rendering, OTLP GenAI output message
//! projection, SQL `UInt64` max literals, score provenance labels, and PostgreSQL catalog
//! introspection (`getPrimaryKeys`, `psql \d`/`\d+`, schema-qualified casts).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::storage::fst_index::{override_max_tidx_file_bytes_for_test, tidx_path_for_segment};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_prh_{tag}_{pid}_{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    addr
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };
    (status, body_out)
}

fn decode_chunked(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((len_hex, rest)) = s.split_once("\r\n") {
        let Ok(len) = usize::from_str_radix(len_hex.trim(), 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if rest.len() < len {
            out.push_str(rest);
            break;
        }
        out.push_str(&rest[..len]);
        s = rest[len..].strip_prefix("\r\n").unwrap_or(&rest[len..]);
    }
    out
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    s.write_all(&buf).unwrap();
    s.flush().unwrap();
}

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    s.read_exact(&mut body).unwrap();
    (tag, body)
}

fn pg_parse_error(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0usize;
    while i < body.len() && body[i] != 0 {
        let field = body[i];
        i += 1;
        let start = i;
        while i < body.len() && body[i] != 0 {
            i += 1;
        }
        let val = String::from_utf8_lossy(&body[start..i]).to_string();
        i += 1;
        match field {
            b'C' => code = val,
            b'M' => msg = val,
            _ => {}
        }
    }
    (code, msg)
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    for (k, v) in [("user", "admin"), ("database", "trajectdb")] {
        startup.extend_from_slice(k.as_bytes());
        startup.push(0);
        startup.extend_from_slice(v.as_bytes());
        startup.push(0);
    }
    startup.push(0);
    let mut pkt = Vec::with_capacity(4 + startup.len());
    pkt.extend_from_slice(&((4 + startup.len()) as u32).to_be_bytes());
    pkt.extend_from_slice(&startup);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'Z' => return s,
            b'E' => panic!("PGwire startup error: {:?}", pg_parse_error(&body)),
            _ => {}
        }
    }
}

fn pg_query(s: &mut TcpStream, sql: &str) -> Result<Vec<Vec<Option<String>>>, (String, String)> {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    pg_write_msg(s, b'Q', &payload);
    let mut rows = Vec::new();
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(None);
                    } else {
                        let ulen = vlen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).to_string(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => err = Some(pg_parse_error(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

fn ch_hello(stream: &mut TcpStream) -> u64 {
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 0).unwrap();
    write_ch_string(&mut pkt, "test-ch-client").unwrap();
    write_varint(&mut pkt, 24).unwrap();
    write_varint(&mut pkt, 8).unwrap();
    write_varint(&mut pkt, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    stream.write_all(&pkt).unwrap();
    stream.flush().unwrap();

    assert_eq!(read_varint(stream).unwrap(), 0, "expected Server::Hello");
    let _sname = read_ch_string(stream, 4096).unwrap();
    let _maj = read_varint(stream).unwrap();
    let _min = read_varint(stream).unwrap();
    let rev = read_varint(stream).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(stream, 4096).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(stream, 4096).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(stream).unwrap();
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        stream.write_all(&add).unwrap();
        stream.flush().unwrap();
    }
    rev
}

fn ch_send_query(stream: &mut TcpStream, rev: u64, qid: &str, sql: &str) {
    let mut buf = Vec::new();
    write_varint(&mut buf, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut buf, qid).unwrap();
    // ClientInfo
    buf.push(1); // initial_query
    write_ch_string(&mut buf, "default").unwrap();
    write_ch_string(&mut buf, qid).unwrap();
    write_ch_string(&mut buf, "127.0.0.1:0").unwrap();
    if rev >= 54449 {
        buf.extend_from_slice(&0i64.to_le_bytes()); // initial_query_start_time_microseconds
    }
    buf.push(1); // interface = TCP
    write_ch_string(&mut buf, "tester").unwrap();
    write_ch_string(&mut buf, "localhost").unwrap();
    write_ch_string(&mut buf, "test-ch-client").unwrap();
    write_varint(&mut buf, 24).unwrap();
    write_varint(&mut buf, 8).unwrap();
    write_varint(&mut buf, rev).unwrap();
    if rev >= 54406 {
        write_ch_string(&mut buf, "").unwrap(); // quota_key
    }
    if rev >= 54448 {
        write_varint(&mut buf, 0).unwrap(); // distributed_depth
    }
    if rev >= 54401 {
        write_varint(&mut buf, 0).unwrap(); // client_version_patch
    }
    if rev >= 54442 {
        buf.push(0); // OpenTelemetry trace flag = 0
    }
    if rev >= 54453 {
        write_varint(&mut buf, 0).unwrap(); // collaborate_with_initiator
        write_varint(&mut buf, 0).unwrap(); // count_participating_replicas
        write_varint(&mut buf, 0).unwrap(); // number_of_current_replica
    }
    // Empty settings terminator
    write_ch_string(&mut buf, "").unwrap();
    if rev >= 54452 {
        write_ch_string(&mut buf, "").unwrap(); // interserver_secret
    }
    write_varint(&mut buf, 2).unwrap(); // stage = Complete
    write_varint(&mut buf, 0).unwrap(); // compression = off
    write_ch_string(&mut buf, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut buf, "").unwrap(); // empty query parameters
    }
    // Empty external tables Client::Data block
    write_varint(&mut buf, 2).unwrap(); // CLIENT_DATA
    write_ch_string(&mut buf, "").unwrap(); // temp table name
    // BlockInfo
    write_varint(&mut buf, 1).unwrap();
    buf.push(0);
    write_varint(&mut buf, 2).unwrap();
    buf.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut buf, 0).unwrap();
    // 0 cols, 0 rows
    write_varint(&mut buf, 0).unwrap();
    write_varint(&mut buf, 0).unwrap();

    stream.write_all(&buf).unwrap();
    stream.flush().unwrap();
}

fn deterministic_high_entropy_text(seed: u64, words: usize) -> String {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(words * 13);
    for w in 0..words {
        if w > 0 {
            out.push(' ');
        }
        for _ in 0..12 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push(alphabet[(x as usize) % alphabet.len()] as char);
        }
    }
    out
}

#[test]
fn tidx_cap_bounds_hot_merge_and_vacuum_merkle_reclaim() {
    let dir = temp_dir("tidx_cap");
    let cap: u64 = 1024 * 1024;
    let _cap_guard = override_max_tidx_file_bytes_for_test(cap);

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    // Write 4 flushed hot segments whose individual `.tidx` files fit under 1 MiB, while a
    // single merged `.tidx` over all spans would exceed 1 MiB.
    let mut total = 0usize;
    for batch in 0..4u64 {
        let mut spans = Vec::new();
        for i in 0..24u64 {
            let idx = batch * 100 + i;
            let user = if batch == 0 && i < 4 { "u1" } else { "u2" };
            let mut sp = Span::default();
            sp.trace_id = TraceId((10_000 + idx as u128).to_be_bytes());
            sp.span_id = SpanId((20_000 + idx).to_be_bytes());
            sp.user_id = user.to_string();
            sp.name = format!("llm_{idx}");
            sp.kind = SpanKind::Llm;
            sp.status = SpanStatus::Ok;
            sp.start_ns = 1_700_000_000_000_000_000 + idx * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            sp.input_messages = vec![ChatMessage::new(
                "user",
                deterministic_high_entropy_text(idx * 3 + 1, 90),
            )];
            sp.output_text = deterministic_high_entropy_text(idx * 3 + 2, 90);
            spans.push(sp);
            total += 1;
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    // Confirm the flushed segments collectively exceed the `.tidx` cap so an unbounded merge
    // would necessarily fail.
    let seg_dir = dir.join("segments");
    let mut pre_tidx_total: u64 = 0;
    let mut pre_seg_count: usize = 0;
    for entry in std::fs::read_dir(&seg_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            pre_seg_count += 1;
            let tidx = tidx_path_for_segment(&p);
            if let Ok(meta) = std::fs::metadata(&tidx) {
                assert!(
                    meta.len() <= cap,
                    "pre-merge .tidx {:?} ({} bytes) exceeded cap {cap}",
                    tidx,
                    meta.len()
                );
                pre_tidx_total += meta.len();
            }
        }
    }
    assert!(pre_seg_count >= 4, "expected >= 4 flushed segments, got {pre_seg_count}");
    assert!(
        pre_tidx_total > cap,
        "pre-merge .tidx bytes ({pre_tidx_total}) must exceed cap ({cap}) to exercise bounded compaction"
    );

    // OPTIMIZE TABLE spans FINAL, routine OPTIMIZE TABLE spans, and VACUUM must all succeed.
    db.query("OPTIMIZE TABLE spans FINAL")
        .expect("OPTIMIZE FINAL must respect the .tidx cap");
    db.query("OPTIMIZE TABLE spans")
        .expect("routine OPTIMIZE must respect the .tidx cap");
    db.query("VACUUM")
        .expect("VACUUM must succeed when merged .tidx would exceed the cap");

    let cnt = db.query("SELECT count(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0].as_u64(), Some(total as u64));

    // Verify every `.tidx` on disk respects the shared reader/writer cap.
    for entry in std::fs::read_dir(&seg_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            let tidx = tidx_path_for_segment(&p);
            if let Ok(meta) = std::fs::metadata(&tidx) {
                assert!(
                    meta.len() <= cap,
                    "compacted .tidx {:?} ({} bytes) exceeded cap {cap}",
                    tidx,
                    meta.len()
                );
            }
        }
    }

    // Reopen across restart and verify every merged segment opens cleanly, then DELETE USER + VACUUM.
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let cnt2 = db2.query("SELECT count(*) FROM spans").unwrap();
    assert_eq!(cnt2.rows[0][0].as_u64(), Some(total as u64));

    db2.query("DELETE USER 'u1'").unwrap();
    let vac = db2
        .query("VACUUM")
        .expect("VACUUM after DELETE USER must succeed and run Merkle reclaim");
    let vac_json = vac.to_json().to_canonical_string();
    assert!(
        vac_json.contains("reclaimed_local") || vac_json.contains("merkle_reclaim"),
        "VACUUM must reach Merkle reclaim step: {vac_json}"
    );
    let after_del = db2.query("SELECT count(*) FROM spans").unwrap();
    assert_eq!(after_del.rows[0][0].as_u64(), Some((total - 4) as u64));

    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_cancels_inflight_copy_and_optimize_atomically() {
    let dir = temp_dir("shutdown_copy");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Pre-commit an acknowledged span + relational row before triggering shutdown.
    let mut sp = Span::default();
    sp.trace_id = TraceId(42u128.to_be_bytes());
    sp.span_id = SpanId(42u64.to_be_bytes());
    sp.name = "acked".into();
    sp.start_ns = 1_700_000_000_000_000_000;
    sp.end_ns = sp.start_ns + 1000;
    db.ingest_spans(vec![sp]).unwrap();
    db.query("CREATE TABLE rel (id TEXT PRIMARY KEY, n INT, payload TEXT)")
        .unwrap();

    let exports = dir.join("exports");
    std::fs::create_dir_all(&exports).unwrap();
    let mut f = std::fs::File::create(exports.join("big.jsonl")).unwrap();
    for i in 0..8_000usize {
        writeln!(
            f,
            "{{\"id\":\"cp-{i}\",\"n\":{i},\"payload\":\"{}\"}}",
            "z".repeat(48)
        )
        .unwrap();
    }
    f.sync_all().unwrap();

    // Start PGwire and HTTP servers on the same DB.
    let pg_addr = free_addr();
    let pg_handle = spawn_pgwire_server(db.clone(), &pg_addr).unwrap();
    let http_addr = free_addr();
    let http_handle = spawn_server(db.clone(), &http_addr, 4).unwrap();

    // Launch a PGwire COPY FROM on a background thread and signal `db.begin_shutdown()` shortly after.
    let pg_addr_clone = pg_addr.clone();
    let copy_thread = std::thread::spawn(move || {
        let mut s = pg_connect(&pg_addr_clone);
        pg_query(&mut s, "COPY rel FROM 'big.jsonl' FORMAT JSONL")
    });

    // Give the COPY thread a moment to enter file parsing / row insertion, then trigger shutdown.
    std::thread::sleep(Duration::from_millis(25));
    let t0 = Instant::now();
    db.begin_shutdown();

    let copy_res = copy_thread.join().unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown cancellation must finish promptly, took {elapsed:?}"
    );

    // Stop servers and flush — must not hang.
    pg_handle.stop();
    http_handle.stop();
    db.flush().unwrap();

    // Also verify HTTP/direct OPTIMIZE TABLE FINAL aborts immediately once shutdown is active.
    let opt_err = db
        .query("OPTIMIZE TABLE spans FINAL")
        .expect_err("OPTIMIZE during shutdown must abort with server_shutdown");
    assert!(
        matches!(
            opt_err,
            DbError::Unavailable {
                reason: "server_shutdown",
                ambiguous: false,
                ..
            }
        ),
        "unexpected OPTIMIZE error: {opt_err:?}"
    );

    // Reopen and verify atomicity: acknowledged span is present, and if COPY errored then 0 rows
    // were committed (or if COPY finished before shutdown fired, all 8000 rows are committed).
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let span_cnt = db2.query("SELECT count(*) FROM spans").unwrap();
    assert_eq!(span_cnt.rows[0][0].as_u64(), Some(1));
    let rel_cnt = db2
        .query("SELECT count(*) FROM rel")
        .unwrap()
        .rows[0][0]
        .as_u64()
        .unwrap();
    match copy_res {
        Err((code, _msg)) => {
            assert_eq!(code, "57P01", "cancelled COPY must return SQLSTATE 57P01");
            assert_eq!(rel_cnt, 0, "cancelled COPY must roll back atomically");
        }
        Ok(_) => {
            assert_eq!(rel_cnt, 8_000, "completed COPY must commit all rows");
        }
    }

    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clickhouse_native_insert_missing_table_returns_code_60() {
    let dir = temp_dir("ch_native_missing_tbl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE t (id UInt64, seq UInt64, w String, ck UInt64, x Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("RENAME TABLE t TO t2").unwrap();

    let ch_addr = free_addr();
    let ch_handle = spawn_clickhouse_tcp_server(&ch_addr, db.clone()).unwrap();

    for (qid, sql) in [
        ("q_renamed", "INSERT INTO t (id,seq,w,ck,x) VALUES"),
        ("q_nosuch", "INSERT INTO nosuch (id,seq,w,ck,x) VALUES"),
    ] {
        let mut s = TcpStream::connect(&ch_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let rev = ch_hello(&mut s);
        ch_send_query(&mut s, rev, qid, sql);
        let pkt_type = read_varint(&mut s).unwrap();
        assert_eq!(
            pkt_type, 2,
            "{sql}: expected SERVER_EXCEPTION (2) before any Data header block, got packet {pkt_type}"
        );
        let mut code_buf = [0u8; 4];
        s.read_exact(&mut code_buf).unwrap();
        let code = i32::from_le_bytes(code_buf);
        assert_eq!(code, 60, "{sql}: expected ClickHouse UNKNOWN_TABLE code 60");
    }

    // Control: existing renamed table `t2` still returns the SERVER_DATA (1) header block.
    let mut s = TcpStream::connect(&ch_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let rev = ch_hello(&mut s);
    ch_send_query(&mut s, rev, "q_ok", "INSERT INTO t2 (id,seq,w,ck,x) VALUES");
    let pkt_type = read_varint(&mut s).unwrap();
    assert_eq!(pkt_type, 1, "existing table must still send SERVER_DATA header block");

    ch_handle.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clickhouse_http_text_formats_render_array_and_map_in_clickhouse_syntax() {
    let dir = temp_dir("ch_text_syntax");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE comp (id Int64, arr Array(String), mp Map(String, String), nums Array(Int64)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let mut row = BTreeMap::new();
    row.insert("id".into(), JsonValue::Int(1));
    row.insert(
        "arr".into(),
        JsonValue::Array(vec![
            JsonValue::String("a".into()),
            JsonValue::String("b'c".into()),
            JsonValue::String("d\\e".into()),
        ]),
    );
    let mut mp = BTreeMap::new();
    mp.insert("k1".into(), JsonValue::String("v1".into()));
    mp.insert("k'2".into(), JsonValue::String("v,2".into()));
    row.insert("mp".into(), JsonValue::Object(mp));
    row.insert(
        "nums".into(),
        JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]),
    );
    db.insert_custom_rows("comp", vec![row]).unwrap();

    let addr = free_addr();
    let srv = spawn_server(db.clone(), &addr, 2).unwrap();

    let q_base = "SELECT arr, mp, nums FROM comp ORDER BY id";

    // 1. TabSeparated
    let (st, tsv) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT TabSeparated").as_bytes(),
    );
    assert_eq!(st, 200, "TSV failed: {tsv}");
    assert_eq!(
        tsv,
        "['a','b\\'c','d\\\\e']\t{'k\\'2':'v,2','k1':'v1'}\t[10,20]\n"
    );

    // 2. TabSeparatedWithNamesAndTypes
    let (st, tsv_nt) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT TabSeparatedWithNamesAndTypes").as_bytes(),
    );
    assert_eq!(st, 200);
    let lines: Vec<&str> = tsv_nt.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0], "arr\tmp\tnums");
    assert_eq!(
        lines[2],
        "['a','b\\'c','d\\\\e']\t{'k\\'2':'v,2','k1':'v1'}\t[10,20]"
    );

    // 3. CSV and CSVWithNames
    let (st, csv) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT CSV").as_bytes(),
    );
    assert_eq!(st, 200, "CSV failed: {csv}");
    assert_eq!(
        csv,
        "\"['a','b\\'c','d\\\\e']\",\"{'k\\'2':'v,2','k1':'v1'}\",\"[10,20]\"\n"
    );
    let (st, csv_n) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT CSVWithNames").as_bytes(),
    );
    assert_eq!(st, 200);
    assert!(csv_n.starts_with("arr,mp,nums\n\"['a','b\\'c','d\\\\e']\""));

    // 4. JSONStringsEachRow
    let (st, jstr) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT JSONStringsEachRow").as_bytes(),
    );
    assert_eq!(st, 200, "JSONStringsEachRow failed: {jstr}");
    let parsed = json::parse(jstr.trim()).unwrap();
    assert_eq!(
        parsed.get("arr").and_then(JsonValue::as_str),
        Some("['a','b\\'c','d\\\\e']")
    );
    assert_eq!(
        parsed.get("mp").and_then(JsonValue::as_str),
        Some("{'k\\'2':'v,2','k1':'v1'}")
    );
    assert_eq!(
        parsed.get("nums").and_then(JsonValue::as_str),
        Some("[10,20]")
    );

    // 5. Control: JSONEachRow keeps JSON syntax.
    let (st, jer) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT JSONEachRow").as_bytes(),
    );
    assert_eq!(st, 200);
    let parsed_jer = json::parse(jer.trim()).unwrap();
    assert!(parsed_jer.get("arr").and_then(JsonValue::as_array).is_some());
    assert!(parsed_jer.get("mp").and_then(JsonValue::as_object).is_some());

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn web_ui_console_preserves_64bit_integers_and_nanosecond_timestamps() {
    let dir = temp_dir("web_ui_bigint");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE ids64 (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO ids64 VALUES (9007199254740993, 1797682068779970158)")
        .unwrap();
    db.query("INSERT INTO ids64 VALUES (1234567890123456789, 1797682068779970158)")
        .unwrap();

    let addr = free_addr();
    let srv = spawn_server(db.clone(), &addr, 2).unwrap();

    let (st, html) = http_request(&addr, "GET", "/ui", "text/html", b"");
    assert_eq!(st, 200);
    assert!(html.contains("parseJsonLossless"));
    assert!(html.contains("class ExactInt"));

    let (st_q, raw_json) = http_request(
        &addr,
        "POST",
        "/api/v1/query",
        "application/json",
        br#"{"query":"SELECT id, ts FROM ids64 ORDER BY id"}"#,
    );
    assert_eq!(st_q, 200);
    assert!(raw_json.contains("9007199254740993"));
    assert!(raw_json.contains("1234567890123456789"));
    assert!(raw_json.contains("1797682068779970158"));

    // If Node.js is available in the test environment, run the extracted `/ui` lossless JSON
    // parser and table renderer directly against the live `/api/v1/query` response body.
    if let Ok(out) = Command::new("node").arg("--version").output()
        && out.status.success()
    {
        let script_start = html.find("<script>").unwrap() + "<script>".len();
        let script_end = html[script_start..].find("</script>").unwrap() + script_start;
        let script = &html[script_start..script_end];
        let defs_start = script.find("class ExactInt").unwrap();
        let defs_end = script.find("async function loadStats").unwrap();
        let js = format!(
            "{}\nfunction escapeHtml(s) {{ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;'); }}\nconst d = parseJsonLossless({});\nconst html = renderQueryResultHtml(d);\nfor (const want of ['9007199254740993','1234567890123456789','1797682068779970158']) {{ if (!html.includes('>' + want + '<')) {{ console.error('MISSING', want, html); process.exit(1); }} }}\nfor (const bad of ['9007199254740992','1234567890123456800','1797682068779970000']) {{ if (html.includes(bad)) {{ console.error('ROUNDED', bad, html); process.exit(1); }} }}\n",
            &script[defs_start..defs_end],
            JsonValue::String(raw_json).to_canonical_string(),
        );
        let run = Command::new("node").arg("-e").arg(&js).output().unwrap();
        assert!(
            run.status.success(),
            "Web UI renderer check failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );
    }

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_pgjdbc_get_primary_keys_returns_exact_pk_rows() {
    let dir = temp_dir("pgjdbc_pk");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE bi_rel (id INT PRIMARY KEY, label TEXT)")
        .unwrap();
    db.query("INSERT INTO bi_rel VALUES (1, 'alpha')").unwrap();
    db.query(
        "CREATE TABLE bi_comp (a Int64, b String, v Int64) ENGINE = MergeTree PRIMARY KEY (a, b) ORDER BY (a, b)",
    )
    .unwrap();
    db.query("CREATE TABLE bi_nopk (x TEXT)").unwrap();

    let pg_addr = free_addr();
    let pg = spawn_pgwire_server(db.clone(), &pg_addr).unwrap();
    let mut s = pg_connect(&pg_addr);

    let pk_sql = |tbl: &str| {
        format!(
            "SELECT result.TABLE_CAT,result.TABLE_SCHEM,result.TABLE_NAME,result.COLUMN_NAME,result.KEY_SEQ,result.PK_NAME \
             FROM (SELECT NULL AS TABLE_CAT,n.nspname AS TABLE_SCHEM,ct.relname AS TABLE_NAME,a.attname AS COLUMN_NAME,\
             (information_schema._pg_expandarray(i.indkey)).n AS KEY_SEQ,ci.relname AS PK_NAME,\
             information_schema._pg_expandarray(i.indkey) AS KEYS,a.attnum AS A_ATTNUM \
             FROM pg_catalog.pg_class ct JOIN pg_catalog.pg_attribute a ON (ct.oid=a.attrelid) \
             JOIN pg_catalog.pg_namespace n ON (ct.relnamespace=n.oid) \
             JOIN pg_catalog.pg_index i ON (a.attrelid=i.indrelid) \
             JOIN pg_catalog.pg_class ci ON (ci.oid=i.indexrelid) \
             WHERE n.nspname='public' AND ct.relname='{tbl}' AND i.indisprimary) result \
             WHERE result.A_ATTNUM=(result.KEYS).x ORDER BY result.table_name,result.pk_name,result.key_seq"
        )
    };

    // 1. Single-column primary key relational table.
    let rows = pg_query(&mut s, &pk_sql("bi_rel")).unwrap();
    assert_eq!(rows.len(), 1, "expected 1 PK row for bi_rel, got {rows:?}");
    assert_eq!(
        rows[0],
        vec![
            None,
            Some("public".into()),
            Some("bi_rel".into()),
            Some("id".into()),
            Some("1".into()),
            Some("bi_rel_pkey".into()),
        ]
    );

    // 2. Composite primary key custom table.
    let comp_rows = pg_query(&mut s, &pk_sql("bi_comp")).unwrap();
    assert_eq!(comp_rows.len(), 2, "expected 2 PK rows for bi_comp, got {comp_rows:?}");
    assert_eq!(comp_rows[0][3].as_deref(), Some("a"));
    assert_eq!(comp_rows[0][4].as_deref(), Some("1"));
    assert_eq!(comp_rows[1][3].as_deref(), Some("b"));
    assert_eq!(comp_rows[1][4].as_deref(), Some("2"));

    // 3. Table with no primary key returns 0 rows (never fabricated NULL rows).
    let nopk_rows = pg_query(&mut s, &pk_sql("bi_nopk")).unwrap();
    assert!(nopk_rows.is_empty(), "expected 0 PK rows for bi_nopk, got {nopk_rows:?}");

    // 4. Control: regular SELECT still works on the same connection.
    let data = pg_query(&mut s, "SELECT id, label FROM bi_rel").unwrap();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0][0].as_deref(), Some("1"));
    assert_eq!(data[0][1].as_deref(), Some("alpha"));

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn otlp_genai_output_messages_projects_array_and_parts_envelope() {
    let dir = temp_dir("otlp_output_msgs");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let addr = free_addr();
    let srv = spawn_server(db.clone(), &addr, 2).unwrap();

    let payload = r#"{
      "resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "otlp-test"}}]},
        "scopeSpans": [{
          "spans": [
            {
              "traceId": "11111111111111111111111111111111",
              "spanId": "1111111111111111",
              "name": "s1_array",
              "startTimeUnixNano": "1700000000000000000",
              "endTimeUnixNano": "1700000000500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.request.model", "value": {"stringValue": "array-model"}},
                {"key": "gen_ai.input.messages", "value": {"arrayValue": {"values": [{"kvlistValue": {"values": [{"key": "role", "value": {"stringValue": "user"}}, {"key": "content", "value": {"stringValue": "array prompt"}}]}}]}}},
                {"key": "gen_ai.output.messages", "value": {"arrayValue": {"values": [{"kvlistValue": {"values": [{"key": "role", "value": {"stringValue": "assistant"}}, {"key": "content", "value": {"stringValue": "array completion"}}]}}]}}},
                {"key": "gen_ai.response.finish_reasons", "value": {"arrayValue": {"values": [{"stringValue": "stop"}]}}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "5"}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "2"}}
              ]
            },
            {
              "traceId": "22222222222222222222222222222222",
              "spanId": "2222222222222222",
              "name": "s2_parts_array",
              "startTimeUnixNano": "1700000001000000000",
              "endTimeUnixNano": "1700000001500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.output.messages", "value": {"arrayValue": {"values": [{"kvlistValue": {"values": [
                  {"key": "role", "value": {"stringValue": "assistant"}},
                  {"key": "parts", "value": {"arrayValue": {"values": [
                    {"kvlistValue": {"values": [{"key": "type", "value": {"stringValue": "text"}}, {"key": "content", "value": {"stringValue": "hello "}}]}},
                    {"kvlistValue": {"values": [{"key": "type", "value": {"stringValue": "text"}}, {"key": "content", "value": {"stringValue": "parts"}}]}}
                  ]}}}
                ]}}]}}}
              ]
            },
            {
              "traceId": "33333333333333333333333333333333",
              "spanId": "3333333333333333",
              "name": "s3_json_envelope",
              "startTimeUnixNano": "1700000002000000000",
              "endTimeUnixNano": "1700000002500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.output.messages", "value": {"stringValue": "[{\"role\":\"assistant\",\"parts\":[{\"content\":\"traceloop answer\",\"type\":\"text\"}],\"finish_reason\":\"stop\"}]"}}
              ]
            },
            {
              "traceId": "44444444444444444444444444444444",
              "spanId": "4444444444444444",
              "name": "s4_py_envelope",
              "startTimeUnixNano": "1700000003000000000",
              "endTimeUnixNano": "1700000003500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.output.messages", "value": {"stringValue": "[{'role':'assistant','parts':[{'content':'py envelope answer','type':'text'}],'finish_reason':'stop'}]"}}
              ]
            },
            {
              "traceId": "55555555555555555555555555555555",
              "spanId": "5555555555555555",
              "name": "s5_control",
              "startTimeUnixNano": "1700000004000000000",
              "endTimeUnixNano": "1700000004500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.completion.0.content", "value": {"stringValue": "indexed completion"}},
                {"key": "output.value", "value": {"stringValue": "control output"}}
              ]
            }
          ]
        }]
      }]
    }"#;

    let (st, resp) = http_request(
        &addr,
        "POST",
        "/v1/traces",
        "application/json",
        payload.as_bytes(),
    );
    assert_eq!(st, 200, "OTLP ingest failed: {resp}");

    let res = db
        .query("SELECT name, input_text, output_text, finish_reason, input_tokens, output_tokens FROM spans ORDER BY name")
        .unwrap();
    assert_eq!(res.rows.len(), 5);
    assert_eq!(res.rows[0][0].as_str(), Some("s1_array"));
    assert_eq!(res.rows[0][1].as_str(), Some("array prompt"));
    assert_eq!(res.rows[0][2].as_str(), Some("array completion"));
    assert_eq!(res.rows[0][3].as_str(), Some("stop"));
    assert_eq!(res.rows[0][4].as_u64(), Some(5));
    assert_eq!(res.rows[0][5].as_u64(), Some(2));

    assert_eq!(res.rows[1][0].as_str(), Some("s2_parts_array"));
    assert_eq!(res.rows[1][2].as_str(), Some("hello parts"));

    assert_eq!(res.rows[2][0].as_str(), Some("s3_json_envelope"));
    assert_eq!(res.rows[2][2].as_str(), Some("traceloop answer"));

    assert_eq!(res.rows[3][0].as_str(), Some("s4_py_envelope"));
    assert_eq!(res.rows[3][2].as_str(), Some("py envelope answer"));

    assert_eq!(res.rows[4][0].as_str(), Some("s5_control"));
    assert_eq!(res.rows[4][2].as_str(), Some("control output"));

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_uint64_max_numeric_literal_roundtrips_and_orders_numerically() {
    let dir = temp_dir("sql_u64_max");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE u64_boundary (id UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    db.query("INSERT INTO u64_boundary VALUES (18446744073709551615)")
        .expect("u64::MAX literal must be accepted");
    db.query("INSERT INTO u64_boundary VALUES (9223372036854775808)")
        .expect("i64::MAX + 1 literal must be accepted");
    db.query("INSERT INTO u64_boundary VALUES (9223372036854775807)")
        .expect("i64::MAX control literal must be accepted");
    db.query("INSERT INTO u64_boundary VALUES (42)").unwrap();

    // Overflow past u64::MAX is still rejected cleanly.
    assert!(
        db.query("INSERT INTO u64_boundary VALUES (18446744073709551616)")
            .is_err()
    );

    let check = |db_ref: &TrajectDb| {
        let res = db_ref
            .query("SELECT id FROM u64_boundary ORDER BY id")
            .unwrap();
        assert_eq!(
            res.rows,
            vec![
                vec![JsonValue::Int(42)],
                vec![JsonValue::Int(9_223_372_036_854_775_807)],
                vec![JsonValue::UInt(9_223_372_036_854_775_808)],
                vec![JsonValue::UInt(18_446_744_073_709_551_615)],
            ]
        );
        // JSON serialization keeps exact unquoted decimal numbers.
        let serialized = res.to_json().to_canonical_string();
        assert!(
            serialized.contains(":18446744073709551615}")
                && !serialized.contains("\"18446744073709551615\""),
            "expected numeric JSON output, got {serialized}"
        );
        let gt = db_ref
            .query("SELECT id FROM u64_boundary WHERE id > 9223372036854775807 ORDER BY id")
            .unwrap();
        assert_eq!(gt.rows.len(), 2);
        assert_eq!(gt.rows[0][0], JsonValue::UInt(9_223_372_036_854_775_808));
        assert_eq!(gt.rows[1][0], JsonValue::UInt(18_446_744_073_709_551_615));

        let eq = db_ref
            .query("SELECT id FROM u64_boundary WHERE id = 18446744073709551615")
            .unwrap();
        assert_eq!(eq.rows.len(), 1);
        assert_eq!(eq.rows[0][0], JsonValue::UInt(18_446_744_073_709_551_615));
    };

    check(&db);
    db.flush().unwrap();
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    check(&db2);

    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn score_sources_roundtrip_and_strict_ingress() {
    let dir = temp_dir("score_sources");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let addr = free_addr();
    let srv = spawn_server(db.clone(), &addr, 2).unwrap();

    let tid = "a".repeat(32);
    for src in [
        "HUMAN",
        "LLM_JUDGE",
        "HEURISTIC",
        "UNIT_TEST",
        "GUARDRAIL",
        "PROGRAMMATIC",
        "RLVR",
        "API",
    ] {
        let body = format!(
            "{{\"trace_id\":\"{tid}\",\"name\":\"src_{src}\",\"value_num\":0.75,\"source\":\"{src}\"}}"
        );
        let (st, resp) = http_request(
            &addr,
            "POST",
            "/api/v1/scores",
            "application/json",
            body.as_bytes(),
        );
        assert!(
            st == 200 || st == 201,
            "score write for source {src} failed with HTTP {st}: {resp}"
        );
    }

    // Unsupported score source must be rejected explicitly rather than silently rewritten.
    let bad_body = format!(
        "{{\"trace_id\":\"{tid}\",\"name\":\"src_bad\",\"value_num\":0.5,\"source\":\"BOGUS_SOURCE\"}}"
    );
    let (st_bad, resp_bad) = http_request(
        &addr,
        "POST",
        "/api/v1/scores",
        "application/json",
        bad_body.as_bytes(),
    );
    assert_eq!(
        st_bad, 400,
        "unknown score source must be refused with 400, got {st_bad}: {resp_bad}"
    );

    let verify = |db_ref: &TrajectDb| {
        let res = db_ref
            .query(&format!(
                "SELECT name, source FROM scores WHERE trace_id = '{tid}' ORDER BY name"
            ))
            .unwrap();
        let got: BTreeMap<String, String> = res
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_string(),
                    r[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        for src in [
            "HUMAN",
            "LLM_JUDGE",
            "HEURISTIC",
            "UNIT_TEST",
            "GUARDRAIL",
            "PROGRAMMATIC",
            "RLVR",
            "API",
        ] {
            assert_eq!(
                got.get(&format!("src_{src}")).map(String::as_str),
                Some(src),
                "source {src} was not preserved: {got:?}"
            );
        }
        // Predicate pushdown on new score sources works identically.
        for src in ["PROGRAMMATIC", "RLVR", "API"] {
            let filt = db_ref
                .query(&format!(
                    "SELECT name FROM scores WHERE source = '{src}'"
                ))
                .unwrap();
            assert_eq!(filt.rows.len(), 1, "WHERE source = '{src}' returned {:?}", filt.rows);
            assert_eq!(filt.rows[0][0].as_str(), Some(format!("src_{src}").as_str()));
        }
    };

    verify(&db);
    db.flush().unwrap();
    srv.stop();
    drop(db);

    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    verify(&db2);
    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_psql_describe_queries_and_schema_qualified_casts() {
    let dir = temp_dir("psql_describe");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE desc_tbl (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO desc_tbl VALUES (7, 'ok')").unwrap();

    // Direct SQL parser + evaluator checks for CAST(... AS pg_catalog.<type>) and chained casts.
    let c1 = db.query("SELECT CAST('7' AS pg_catalog.int4)").unwrap();
    assert_eq!(c1.rows[0][0], JsonValue::Int(7));
    let c2 = db
        .query("SELECT id::pg_catalog.regnamespace::pg_catalog.text FROM desc_tbl")
        .unwrap();
    assert_eq!(c2.rows[0][0], JsonValue::String("7".into()));
    let c3 = db
        .query("SELECT '42'::pg_catalog.int4::pg_catalog.text")
        .unwrap();
    assert_eq!(c3.rows[0][0], JsonValue::String("42".into()));

    let pg_addr = free_addr();
    let pg = spawn_pgwire_server(db.clone(), &pg_addr).unwrap();
    let mut s = pg_connect(&pg_addr);

    // PGwire check for CAST('7' AS pg_catalog.int4).
    let pg_cast = pg_query(&mut s, "SELECT CAST('7' AS pg_catalog.int4)").unwrap();
    assert_eq!(pg_cast[0][0].as_deref(), Some("7"));

    // Exact psql 15, 16, and 17 `\d` and `\d+` describe queries against `spans` and `desc_tbl`.
    for tbl in ["spans", "desc_tbl"] {
        let lookup = format!(
            "SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c \
             LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
             WHERE c.relname = '{tbl}' ORDER BY 2, 3"
        );
        let rel_rows = pg_query(&mut s, &lookup).unwrap();
        assert!(!rel_rows.is_empty(), "pg_class lookup must find {tbl}");
        let oid = rel_rows[0][0].as_deref().unwrap();

        let describe_queries = [
            // Table details (psql 15/16/17 \d & \d+)
            format!(
                "SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers, \
                 c.relrowsecurity, c.relforcerowsecurity, false AS relhasoids, c.relispartition, \
                 '', c.reltablespace, \
                 CASE WHEN c.reloftype = 0 THEN '' ELSE c.reloftype::pg_catalog.regtype::pg_catalog.text END, \
                 c.relpersistence, c.relreplident, am.amname \
                 FROM pg_catalog.pg_class c \
                 LEFT JOIN pg_catalog.pg_class tc ON (c.reltoastrelid = tc.oid) \
                 LEFT JOIN pg_catalog.pg_am am ON (c.relam = am.oid) \
                 WHERE c.oid = '{oid}'"
            ),
            // Columns (psql 15/16/17)
            format!(
                "SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull \
                 FROM pg_catalog.pg_attribute a \
                 WHERE a.attrelid = '{oid}' AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum"
            ),
            // Indexes
            format!(
                "SELECT c2.relname, i.indisprimary, i.indisunique, i.indisclustered, i.indisvalid \
                 FROM pg_catalog.pg_class c, pg_catalog.pg_class c2, pg_catalog.pg_index i \
                 WHERE c.oid = '{oid}' AND c.oid = i.indrelid AND i.indexrelid = c2.oid"
            ),
            // Constraints
            format!(
                "SELECT conname, contype FROM pg_catalog.pg_constraint WHERE conrelid = '{oid}'"
            ),
            // Row-level security policies
            format!(
                "SELECT pol.polname, pol.polpermissive, pol.polcmd FROM pg_catalog.pg_policy pol \
                 WHERE pol.polrelid = '{oid}' ORDER BY 1"
            ),
            // Extended statistics (psql 15/16/17 exact query with chained schema-qualified casts!)
            format!(
                "SELECT oid, stxrelid::pg_catalog.regclass, \
                 stxnamespace::pg_catalog.regnamespace::pg_catalog.text AS nsp, stxname, \
                 pg_catalog.pg_get_statisticsobjdef_columns(oid) AS columns, \
                 'd' = any(stxkind) AS ndist_enabled, \
                 'f' = any(stxkind) AS deps_enabled, \
                 'm' = any(stxkind) AS mcv_enabled, \
                 stxstattarget \
                 FROM pg_catalog.pg_statistic_ext \
                 WHERE stxrelid = '{oid}' ORDER BY nsp, stxname"
            ),
            // Publications (psql 15/16/17)
            format!(
                "SELECT pubname FROM pg_catalog.pg_publication p \
                 JOIN pg_catalog.pg_publication_rel pr ON p.oid = pr.prpubid \
                 WHERE pr.prrelid = '{oid}' ORDER BY 1"
            ),
            // Inherits (\d+)
            format!(
                "SELECT c.oid::pg_catalog.regclass FROM pg_catalog.pg_class c, pg_catalog.pg_inherits i \
                 WHERE c.oid=i.inhrelid AND i.inhparent = '{oid}' AND c.relispartition = false \
                 ORDER BY c.oid::pg_catalog.regclass::pg_catalog.text"
            ),
            // Triggers
            format!(
                "SELECT t.tgname FROM pg_catalog.pg_trigger t WHERE t.tgrelid = '{oid}' ORDER BY 1"
            ),
        ];

        for q in &describe_queries {
            pg_query(&mut s, q).unwrap_or_else(|e| {
                panic!("psql describe query for `{tbl}` failed: {e:?}\nSQL: {q}")
            });
        }
    }

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
