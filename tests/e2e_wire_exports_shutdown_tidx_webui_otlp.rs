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

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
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
        for i in 0..12u64 {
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
                deterministic_high_entropy_text(idx * 3 + 1, 400),
            )];
            sp.output_text = deterministic_high_entropy_text(idx * 3 + 2, 120);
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
    let vac_json = vac.to_json();
    let merkle_reclaim = vac
        .extra_json
        .as_ref()
        .and_then(|e| e.get("merkle_reclaim"))
        .or_else(|| vac_json.get("merkle_reclaim"))
        .and_then(JsonValue::as_str);
    assert_eq!(
        merkle_reclaim,
        Some("reclaimed_local"),
        "VACUUM must reclaim erased Merkle chunks locally: {}",
        vac_json.to_canonical_string()
    );
    let after_del = db2.query("SELECT count(*) FROM spans").unwrap();
    assert_eq!(after_del.rows[0][0].as_u64(), Some((total - 4) as u64));

    // Also exercise the LWW full-reconcile path (`compact_tenant_partitioned_with_report` ->
    // `write_bounded_segments`) under a very tight cap so recursive splitting & no-FST fallback
    // are driven directly and every emitted `.tidx` stays within the cap.
    let mut dup = Span::default();
    dup.trace_id = TraceId(10_010u128.to_be_bytes());
    dup.span_id = SpanId(20_010u64.to_be_bytes());
    dup.user_id = "u2".into();
    dup.name = "llm_10_updated".into();
    dup.kind = SpanKind::Llm;
    dup.status = SpanStatus::Ok;
    dup.start_ns = 1_700_000_000_010_000_000;
    dup.end_ns = dup.start_ns + 500_000;
    dup.attributes.insert("_version".into(), JsonValue::Int(2));
    dup.input_messages = vec![ChatMessage::new(
        "user",
        deterministic_high_entropy_text(999_001, 400),
    )];
    dup.output_text = deterministic_high_entropy_text(999_002, 120);
    db2.ingest_spans(vec![dup]).unwrap();
    db2.flush().unwrap();
    let tight_cap: u64 = 128 * 1024;
    let _tight_guard = override_max_tidx_file_bytes_for_test(tight_cap);
    db2.query("OPTIMIZE TABLE spans FINAL")
        .expect("LWW OPTIMIZE TABLE spans FINAL must split/fallback within tight .tidx cap");
    for entry in std::fs::read_dir(&seg_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            let tidx = tidx_path_for_segment(&p);
            if let Ok(meta) = std::fs::metadata(&tidx) {
                assert!(
                    meta.len() <= tight_cap,
                    "LWW compacted .tidx {:?} ({} bytes) exceeded tight cap {tight_cap}",
                    tidx,
                    meta.len()
                );
            }
        }
    }

    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_cancels_inflight_copy_and_optimize_atomically() {
    // 1. Verify COPY FROM is NOT cut off by `max_query_ms` (mutations are exempt from query timeout).
    {
        let dir = temp_dir("copy_no_max_query_ms");
        {
            let db_init = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db_init
                .query("CREATE TABLE rel_timeout (id TEXT PRIMARY KEY, n INT, payload TEXT)")
                .unwrap();
        }
        let exports = dir.join("exports");
        std::fs::create_dir_all(&exports).unwrap();
        let mut f = std::fs::File::create(exports.join("med.jsonl")).unwrap();
        for i in 0..3_000usize {
            writeln!(
                f,
                "{{\"id\":\"t-{i}\",\"n\":{i},\"payload\":\"{}\"}}",
                "x".repeat(48)
            )
            .unwrap();
        }
        f.sync_all().unwrap();
        let mut cfg = DbConfig::new(&dir);
        cfg.max_query_ms = Some(50); // 50 ms — well below the duration of a 3,000-row COPY
        let db = TrajectDb::open(cfg).unwrap();
        let start = Instant::now();
        db.query("COPY rel_timeout FROM 'med.jsonl' FORMAT JSONL")
            .expect("COPY FROM must NOT be aborted by max_query_ms");
        let elapsed = start.elapsed();
        drop(db);
        let db_check = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let cnt = db_check
            .query("SELECT count(*) FROM rel_timeout")
            .unwrap()
            .rows[0][0]
            .as_u64()
            .unwrap();
        assert_eq!(cnt, 3_000, "all 3,000 rows must commit despite short max_query_ms ({elapsed:?})");
        drop(db_check);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2. Non-vacuous PGwire COPY FROM of 60,000 rows cancelled mid-flight by `begin_shutdown()`.
    {
        let dir = temp_dir("shutdown_copy_pgwire");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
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
        let mut f = std::fs::File::create(exports.join("big60k.jsonl")).unwrap();
        for i in 0..180_000usize {
            writeln!(
                f,
                "{{\"id\":\"cp-{i}\",\"n\":{i},\"payload\":\"{}\"}}",
                "z".repeat(48)
            )
            .unwrap();
        }
        f.sync_all().unwrap();

        let pg_addr = free_addr();
        let pg_handle = spawn_pgwire_server(db.clone(), &pg_addr).unwrap();
        let pg_addr_clone = pg_addr.clone();
        let (tx_ready, rx_ready) = std::sync::mpsc::channel();
        let copy_thread = std::thread::spawn(move || {
            let mut s = pg_connect(&pg_addr_clone);
            let _ = tx_ready.send(());
            pg_query(&mut s, "COPY rel FROM 'big60k.jsonl' FORMAT JSONL")
        });

        // Wait until the PGwire client has connected and sent COPY, then trigger shutdown mid-flight.
        rx_ready.recv_timeout(Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        let t0 = Instant::now();
        db.begin_shutdown();

        let copy_res = copy_thread.join().unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "PGwire 60k-row COPY shutdown cancellation must finish promptly, took {elapsed:?}"
        );
        let (code, msg) = copy_res.expect_err("60k-row PGwire COPY must be cancelled by shutdown, not commit");
        assert_eq!(code, "57P01", "cancelled COPY must return SQLSTATE 57P01 (msg={msg})");

        pg_handle.stop();
        db.flush().unwrap();
        drop(db);

        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_eq!(db2.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_u64(), Some(1));
        assert_eq!(
            db2.query("SELECT count(*) FROM rel").unwrap().rows[0][0].as_u64(),
            Some(0),
            "cancelled PGwire COPY must roll back atomically"
        );
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 3. Non-vacuous HTTP `/api/v1/query` in-flight COPY FROM (60,000 rows) + OPTIMIZE TABLE FINAL
    //    (both spans full reconcile and custom table) cancelled mid-flight by `begin_shutdown()`.
    {
        let dir = temp_dir("shutdown_http_copy");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE rel_http (id TEXT PRIMARY KEY, n INT, payload TEXT)")
            .unwrap();
        let exports = dir.join("exports");
        std::fs::create_dir_all(&exports).unwrap();
        let mut f = std::fs::File::create(exports.join("big60k.jsonl")).unwrap();
        for i in 0..180_000usize {
            writeln!(
                f,
                "{{\"id\":\"hc-{i}\",\"n\":{i},\"payload\":\"{}\"}}",
                "y".repeat(48)
            )
            .unwrap();
        }
        f.sync_all().unwrap();

        let http_addr = free_addr();
        let http_handle = spawn_server(db.clone(), &http_addr, 4).unwrap();
        let addr_clone = http_addr.clone();
        let http_copy_thread = std::thread::spawn(move || {
            http_request(
                &addr_clone,
                "POST",
                "/api/v1/query",
                "application/json",
                br#"{"query":"COPY rel_http FROM 'big60k.jsonl' FORMAT JSONL"}"#,
            )
        });
        std::thread::sleep(Duration::from_millis(25));
        let t0 = Instant::now();
        db.begin_shutdown();
        let (st, body) = http_copy_thread.join().unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "HTTP 60k-row COPY shutdown cancellation must finish promptly, took {elapsed:?}"
        );
        assert_eq!(st, 503, "cancelled HTTP COPY must return 503, got {st}: {body}");
        assert!(
            body.contains("server_shutdown") || body.contains("shutting down"),
            "cancelled HTTP COPY must report server_shutdown: {body}"
        );
        http_handle.stop();
        db.flush().unwrap();
        drop(db);

        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_eq!(
            db2.query("SELECT count(*) FROM rel_http").unwrap().rows[0][0].as_u64(),
            Some(0),
            "cancelled HTTP COPY must leave 0 uncommitted rows"
        );
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 4. In-flight HTTP `/api/v1/query` OPTIMIZE TABLE ... FINAL on custom tables and spans LWW.
    {
        let dir = temp_dir("shutdown_http_opt");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE opt_ct (id Int64, payload String) ENGINE = ReplacingMergeTree ORDER BY id")
            .unwrap();
        for b in 0..8usize {
            let mut rows = Vec::with_capacity(2_000);
            for i in 0..2_000usize {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int((b * 1_000 + i) as i64));
                r.insert("payload".into(), JsonValue::String("p".repeat(64)));
                rows.push(r);
            }
            db.insert_custom_rows("opt_ct", rows).unwrap();
        }
        // Also populate multi-segment LWW spans so `reconcile_lww_full` is active.
        for b in 0..4u64 {
            let mut spans = Vec::with_capacity(400);
            for i in 0..400u64 {
                let mut sp = Span::default();
                sp.trace_id = TraceId((1000 + i as u128).to_be_bytes());
                sp.span_id = SpanId((2000 + i).to_be_bytes());
                sp.name = format!("s_{b}_{i}");
                sp.start_ns = 1_700_000_000_000_000_000 + i;
                sp.end_ns = sp.start_ns + 100;
                sp.attributes.insert("_version".into(), JsonValue::Int((b + 1) as i64));
                spans.push(sp);
            }
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }

        let http_addr = free_addr();
        let http_handle = spawn_server(db.clone(), &http_addr, 4).unwrap();
        let addr_clone = http_addr.clone();
        let opt_thread = std::thread::spawn(move || {
            http_request(
                &addr_clone,
                "POST",
                "/api/v1/query",
                "application/json",
                br#"{"query":"OPTIMIZE TABLE opt_ct FINAL"}"#,
            )
        });
        std::thread::sleep(Duration::from_millis(5));
        db.begin_shutdown();
        let (st_ct, body_ct) = opt_thread.join().unwrap();
        // Either cancelled mid-flight with 503 server_shutdown or completed before flag flipped;
        // verify spans LWW `reconcile_lww_full` and custom `compact_table_with_cancel` BOTH abort
        // cleanly with `server_shutdown` when shutdown is active.
        assert!(
            st_ct == 503 || st_ct == 200,
            "unexpected custom OPTIMIZE HTTP status {st_ct}: {body_ct}"
        );
        let (st_sp, body_sp) = http_request(
            &http_addr,
            "POST",
            "/api/v1/query",
            "application/json",
            br#"{"query":"OPTIMIZE TABLE spans FINAL"}"#,
        );
        assert_eq!(st_sp, 503, "spans OPTIMIZE FINAL during shutdown must return 503: {body_sp}");
        assert!(body_sp.contains("server_shutdown") || body_sp.contains("shutting down"), "{body_sp}");

        // Direct call to `reconcile_lww_full`, `compact()`, and `OPTIMIZE TABLE scores FINAL`
        // (via `merge_eval_ssts` -> `build_cancellable`) also return `server_shutdown`.
        assert!(matches!(
            db.reconcile_lww_full(),
            Err(DbError::Unavailable { reason: "server_shutdown", .. })
        ));
        assert!(matches!(
            db.compact(),
            Err(DbError::Unavailable { reason: "server_shutdown", .. })
        ));
        let (st_sc, body_sc) = http_request(
            &http_addr,
            "POST",
            "/api/v1/query",
            "application/json",
            br#"{"query":"OPTIMIZE TABLE scores FINAL"}"#,
        );
        assert_eq!(
            st_sc, 503,
            "scores OPTIMIZE FINAL during shutdown must return 503: {body_sc}"
        );
        assert!(
            body_sc.contains("server_shutdown") || body_sc.contains("shutting down"),
            "{body_sc}"
        );
        // Long SELECT scan over SQL/HTTP also cancels cooperatively on shutdown.
        let (st_sel, body_sel) = http_request(
            &http_addr,
            "POST",
            "/api/v1/query",
            "application/json",
            br#"{"query":"SELECT count() FROM opt_ct"}"#,
        );
        assert_eq!(
            st_sel, 503,
            "SELECT scan during shutdown must return 503 server_shutdown: {body_sel}"
        );
        assert!(
            body_sel.contains("server_shutdown") || body_sel.contains("shutting down"),
            "{body_sel}"
        );
        assert!(matches!(
            db.query("SELECT count() FROM opt_ct"),
            Err(DbError::Unavailable { reason: "server_shutdown", .. })
        ));

        // 5. Verify shutdown cancellation across plain MergeTree (multi-segment columnar compaction
        //    `try_compact_mergetree_columnar_locked`), SummingMergeTree, CollapsingMergeTree, and
        //    AggregatingMergeTree, preserving all pre-compaction rows intact after reopen.
        http_handle.stop();
        db.flush().unwrap();
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    {
        let dir = temp_dir("shutdown_opt_all_engines");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE mt_plain (id Int64, k String, v Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE TABLE mt_sum (id Int64, total Int64) ENGINE = SummingMergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE TABLE mt_col (id Int64, s Int8) ENGINE = CollapsingMergeTree(s) ORDER BY id")
            .unwrap();
        db.query("CREATE TABLE mt_agg (id Int64, payload String) ENGINE = AggregatingMergeTree ORDER BY id")
            .unwrap();

        // Populate multiple flushed segments on each engine so `OPTIMIZE TABLE ... FINAL` enters
        // the columnar MergeTree path AND Summing/Collapsing/Aggregating collapse paths.
        for b in 0..3usize {
            let mut plain_rows = Vec::with_capacity(4_500);
            let mut sum_rows = Vec::with_capacity(4_500);
            let mut col_rows = Vec::with_capacity(4_500);
            let mut agg_rows = Vec::with_capacity(4_500);
            for i in 0..4_500usize {
                let id = ((2 - b) * 4_500 + (4_499 - i)) as i64;
                plain_rows.push(BTreeMap::from([
                    ("id".into(), JsonValue::Int(id)),
                    ("k".into(), JsonValue::String(format!("k-{id}"))),
                    ("v".into(), JsonValue::Int(i as i64)),
                ]));
                sum_rows.push(BTreeMap::from([
                    ("id".into(), JsonValue::Int((i % 2_000) as i64)),
                    ("total".into(), JsonValue::Int(1)),
                ]));
                col_rows.push(BTreeMap::from([
                    ("id".into(), JsonValue::Int((i % 2_000) as i64)),
                    ("s".into(), JsonValue::Int(1)),
                ]));
                agg_rows.push(BTreeMap::from([
                    ("id".into(), JsonValue::Int(id)),
                    ("payload".into(), JsonValue::String("agg".into())),
                ]));
            }
            db.insert_custom_rows("mt_plain", plain_rows).unwrap();
            db.insert_custom_rows("mt_sum", sum_rows).unwrap();
            db.insert_custom_rows("mt_col", col_rows).unwrap();
            db.insert_custom_rows("mt_agg", agg_rows).unwrap();
            db.flush().unwrap();
        }

        // Trigger shutdown mid-flight while `OPTIMIZE TABLE mt_plain FINAL` (columnar MergeTree
        // path `try_compact_mergetree_columnar_locked`) runs, then verify SummingMergeTree,
        // CollapsingMergeTree, and AggregatingMergeTree also cancel with `server_shutdown`.
        let db_bg = db.clone();
        let mt_handle = std::thread::spawn(move || db_bg.query("OPTIMIZE TABLE mt_plain FINAL"));
        std::thread::sleep(Duration::from_millis(2));
        db.begin_shutdown();
        let mt_res = mt_handle.join().unwrap();
        assert!(
            mt_res.is_ok()
                || matches!(
                    mt_res,
                    Err(DbError::Unavailable { reason: "server_shutdown", .. })
                ),
            "mt_plain OPTIMIZE FINAL must either complete before shutdown or cancel with server_shutdown, got {mt_res:?}"
        );
        for tbl in ["mt_plain", "mt_sum", "mt_col", "mt_agg"] {
            let err = db
                .query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
                .expect_err(&format!("{tbl} OPTIMIZE FINAL must cancel when shutdown flag is set"));
            assert!(
                matches!(err, DbError::Unavailable { reason: "server_shutdown", .. }),
                "{tbl} expected server_shutdown cancellation, got {err:?}"
            );
        }
        db.flush().unwrap();
        drop(db);

        // Reopen fresh and assert pre-compaction data stays 100% intact across all 4 engines.
        let db_check = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_eq!(
            db_check
                .query("SELECT count() FROM mt_plain")
                .unwrap()
                .rows[0][0]
                .as_u64(),
            Some(13_500)
        );
        assert_eq!(
            db_check
                .query("SELECT count() FROM mt_sum")
                .unwrap()
                .rows[0][0]
                .as_u64(),
            Some(13_500)
        );
        assert_eq!(
            db_check
                .query("SELECT count() FROM mt_col")
                .unwrap()
                .rows[0][0]
                .as_u64(),
            Some(13_500)
        );
        assert_eq!(
            db_check
                .query("SELECT count() FROM mt_agg")
                .unwrap()
                .rows[0][0]
                .as_u64(),
            Some(13_500)
        );
        drop(db_check);
        let _ = std::fs::remove_dir_all(&dir);
    }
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

    // Control 1: existing renamed table `t2` still returns the SERVER_DATA (1) header block.
    let mut s = TcpStream::connect(&ch_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let rev = ch_hello(&mut s);
    ch_send_query(&mut s, rev, "q_ok", "INSERT INTO t2 (id,seq,w,ck,x) VALUES");
    let pkt_type = read_varint(&mut s).unwrap();
    assert_eq!(pkt_type, 1, "existing table must still send SERVER_DATA header block");

    // Control 2: legacy relational table with NUMERIC/DECIMAL/FLOAT8/DOUBLE PRECISION preserves
    // Float64 column types in the Native INSERT header block (never degraded to String).
    db.query("CREATE TABLE legacy_num (id INT PRIMARY KEY, amt NUMERIC, score FLOAT8, dp DOUBLE PRECISION)")
        .unwrap();
    let mut s2 = TcpStream::connect(&ch_addr).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let rev2 = ch_hello(&mut s2);
    ch_send_query(
        &mut s2,
        rev2,
        "q_legacy_num",
        "INSERT INTO legacy_num (id,amt,score,dp) VALUES",
    );
    let pkt2 = read_varint(&mut s2).unwrap();
    assert_eq!(pkt2, 1, "legacy relational table must send SERVER_DATA header block");
    let _tmp_tbl = read_ch_string(&mut s2, 4096).unwrap();
    // Skip BlockInfo fields until field 0
    loop {
        let fid = read_varint(&mut s2).unwrap();
        if fid == 0 {
            break;
        }
        match fid {
            1 => {
                let mut b = [0u8; 1];
                s2.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                s2.read_exact(&mut b).unwrap();
            }
            _ => break,
        }
    }
    let ncols = read_varint(&mut s2).unwrap();
    let nrows = read_varint(&mut s2).unwrap();
    assert_eq!(ncols, 4);
    assert_eq!(nrows, 0);
    let mut hdr_cols = Vec::new();
    for _ in 0..ncols {
        let cname = read_ch_string(&mut s2, 4096).unwrap();
        let ctype = read_ch_string(&mut s2, 4096).unwrap();
        if rev2 >= 54454 {
            let mut has_custom = [0u8; 1];
            s2.read_exact(&mut has_custom).unwrap();
        }
        hdr_cols.push((cname, ctype));
    }
    assert_eq!(
        hdr_cols,
        vec![
            ("id".to_string(), "Int64".to_string()),
            ("amt".to_string(), "Float64".to_string()),
            ("score".to_string(), "Float64".to_string()),
            ("dp".to_string(), "Float64".to_string()),
        ],
        "legacy relational NUMERIC/FLOAT8/DOUBLE PRECISION columns must keep Float64 in header"
    );

    // Control 3: DESCRIBE succeeds on EVERY built-in table listed by SHOW TABLES, every
    // parser-accepted table alias, and all 15 `system.*` introspection tables, fails cleanly with
    // NotFound on missing tables, and enforces owner/tenant access on dictionaries.
    let show_tbls = db.query("SHOW TABLES").unwrap();
    for row in &show_tbls.rows {
        let tname = row[0].as_str().unwrap();
        let desc = db
            .query(&format!("DESCRIBE {tname}"))
            .unwrap_or_else(|e| panic!("DESCRIBE {tname} failed for listed table: {e}"));
        assert!(
            !desc.rows.is_empty(),
            "DESCRIBE {tname} must return non-empty schema"
        );
    }
    for alias in [
        "observations",
        "tracer_observation_span",
        "tracer_observation_span_v2",
        "tracer_trace",
        "sessions",
        "trace_sessions",
        "end_users",
        "eval_results",
        "annotations",
        "tracer_eval_logger",
        "tracer_eval_logger_v2",
        "model_hub_score",
        "dataset",
        "dataset_runs",
        "experiment",
        "observed_attribute_keys",
        "property_definition_catalog",
        "media",
        "calls",
        "streams",
        "tiers",
        "computer_use",
        "pg_stats",
        "rollout_forest",
    ] {
        let desc = db
            .query(&format!("DESCRIBE {alias}"))
            .unwrap_or_else(|e| panic!("DESCRIBE {alias} failed for parser alias: {e}"));
        assert!(
            !desc.rows.is_empty(),
            "DESCRIBE {alias} must return non-empty schema"
        );
    }
    for sys_tbl in [
        "system.tables",
        "system.columns",
        "system.parts",
        "system.metrics",
        "system.settings",
        "system.processes",
        "system.query_log",
        "system.dictionaries",
        "system.mutations",
        "system.replicas",
        "system.migrations",
        "system.databases",
        "system.functions",
        "system.clusters",
        "system.one",
    ] {
        let desc = db
            .query(&format!("DESCRIBE {sys_tbl}"))
            .unwrap_or_else(|e| panic!("DESCRIBE {sys_tbl} failed: {e}"));
        assert!(
            !desc.rows.is_empty(),
            "DESCRIBE {sys_tbl} must return non-empty schema"
        );
    }
    assert!(matches!(
        db.query("DESCRIBE system.no_such_virtual_table"),
        Err(DbError::NotFound(_))
    ));
    assert!(matches!(
        db.query("DESCRIBE definitely_missing_table_xyz"),
        Err(DbError::NotFound(_))
    ));
    db.query("CREATE ROLE dict_owner_a WRITE").unwrap();
    db.query("GRANT SELECT ON * TO dict_owner_a").unwrap();
    db.query("CREATE ROLE dict_other_b").unwrap();
    db.query("GRANT SELECT ON * TO dict_other_b").unwrap();
    db.query_as_role(
        "CREATE DICTIONARY owner_a_dict (id UInt64, val String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 't2')) LIFETIME(0) LAYOUT(HASHED())",
        Some("dict_owner_a"),
    )
    .unwrap();
    assert!(
        db.query_as_role("DESCRIBE owner_a_dict", Some("dict_owner_a")).is_ok(),
        "dictionary owner must be able to DESCRIBE own dictionary"
    );
    assert!(
        db.query_as_role("DESCRIBE owner_a_dict", Some("dict_other_b")).is_err(),
        "non-owner role with wildcard table grant must be refused on DESCRIBE of another role's dictionary"
    );

    ch_handle.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clickhouse_http_text_formats_render_array_and_map_in_clickhouse_syntax() {
    let dir = temp_dir("ch_text_syntax");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE comp (\
         id Int64, \
         arr Array(String), \
         mp Map(String, String), \
         nums Array(Int64), \
         arr2 Array(Array(String)), \
         mp_arr Map(String, Array(String)), \
         arr_mp Array(Map(String, String)), \
         tup Tuple(String, Int64), \
         meta JSON\
         ) ENGINE = MergeTree ORDER BY id",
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
    row.insert(
        "arr2".into(),
        JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("x".into()),
                JsonValue::String("y'z".into()),
            ]),
            JsonValue::Array(vec![JsonValue::String("w".into())]),
        ]),
    );
    let mut mp_arr = BTreeMap::new();
    mp_arr.insert(
        "g1".into(),
        JsonValue::Array(vec![
            JsonValue::String("p".into()),
            JsonValue::String("q".into()),
        ]),
    );
    row.insert("mp_arr".into(), JsonValue::Object(mp_arr));
    let mut inner_m = BTreeMap::new();
    inner_m.insert("mk".into(), JsonValue::String("mv".into()));
    row.insert(
        "arr_mp".into(),
        JsonValue::Array(vec![JsonValue::Object(inner_m)]),
    );
    row.insert(
        "tup".into(),
        JsonValue::Array(vec![JsonValue::String("a'b".into()), JsonValue::Int(42)]),
    );
    let mut meta_obj = BTreeMap::new();
    meta_obj.insert("a".into(), JsonValue::Int(1));
    meta_obj.insert("b".into(), JsonValue::String("x".into()));
    row.insert("meta".into(), JsonValue::Object(meta_obj));
    db.insert_custom_rows("comp", vec![row]).unwrap();

    let addr = free_addr();
    let srv = spawn_server(db.clone(), &addr, 2).unwrap();

    let q_base = "SELECT arr, mp, nums, arr2, mp_arr, arr_mp, tup, meta FROM comp ORDER BY id";

    // 1. TabSeparated — Array/Map/Tuple (including nested) use ClickHouse syntax; JSON stays JSON.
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
        "['a','b\\'c','d\\\\e']\t{'k\\'2':'v,2','k1':'v1'}\t[10,20]\t[['x','y\\'z'],['w']]\t{'g1':['p','q']}\t[{'mk':'mv'}]\t('a\\'b',42)\t{\"a\":1,\"b\":\"x\"}\n"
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
    assert_eq!(lines[0], "arr\tmp\tnums\tarr2\tmp_arr\tarr_mp\ttup\tmeta");
    assert_eq!(
        lines[2],
        "['a','b\\'c','d\\\\e']\t{'k\\'2':'v,2','k1':'v1'}\t[10,20]\t[['x','y\\'z'],['w']]\t{'g1':['p','q']}\t[{'mk':'mv'}]\t('a\\'b',42)\t{\"a\":1,\"b\":\"x\"}"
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
        "\"['a','b\\'c','d\\\\e']\",\"{'k\\'2':'v,2','k1':'v1'}\",\"[10,20]\",\"[['x','y\\'z'],['w']]\",\"{'g1':['p','q']}\",[{'mk':'mv'}],\"('a\\'b',42)\",\"{\"\"a\"\":1,\"\"b\"\":\"\"x\"\"}\"\n"
    );
    let (st, csv_n) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        format!("{q_base} FORMAT CSVWithNames").as_bytes(),
    );
    assert_eq!(st, 200);
    assert!(csv_n.starts_with("arr,mp,nums,arr2,mp_arr,arr_mp,tup,meta\n\"['a','b\\'c','d\\\\e']\""));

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
    assert_eq!(
        parsed.get("arr2").and_then(JsonValue::as_str),
        Some("[['x','y\\'z'],['w']]")
    );
    assert_eq!(
        parsed.get("mp_arr").and_then(JsonValue::as_str),
        Some("{'g1':['p','q']}")
    );
    assert_eq!(
        parsed.get("arr_mp").and_then(JsonValue::as_str),
        Some("[{'mk':'mv'}]")
    );
    assert_eq!(
        parsed.get("tup").and_then(JsonValue::as_str),
        Some("('a\\'b',42)")
    );
    assert_eq!(
        parsed.get("meta").and_then(JsonValue::as_str),
        Some("{\"a\":1,\"b\":\"x\"}")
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
    assert!(parsed_jer.get("meta").and_then(JsonValue::as_object).is_some());

    // 5b. Real `spans.attributes` (`Map(String, Nullable(String))`) and `spans.events`
    //     (`Array(String)`) quote integer/bool/object elements inside String-typed containers so
    //     ClickHouse loads them cleanly, while a non-composite `String` column holding a mixed
    //     object cell keeps JSON syntax.
    let mut sp_a = Span::default();
    sp_a.trace_id = TraceId(0x9001u128.to_be_bytes());
    sp_a.span_id = SpanId(0x9001u64.to_be_bytes());
    sp_a.name = "sp_a".into();
    sp_a.start_ns = 1_700_000_000_000_000_000;
    sp_a.end_ns = sp_a.start_ns + 10;
    sp_a.attributes
        .insert("status".into(), JsonValue::Int(200));
    sp_a.attributes
        .insert("tag".into(), JsonValue::String("a'b".into()));
    let mut nested_attr = BTreeMap::new();
    nested_attr.insert("x".into(), JsonValue::Int(1));
    sp_a.attributes
        .insert("mixed".into(), JsonValue::Object(nested_attr));
    sp_a.events.push(trajectdb::model::span::SpanEvent {
        name: "ev'1".into(),
        timestamp_ns: sp_a.start_ns,
        attributes: BTreeMap::from([("code".into(), JsonValue::Int(42))]),
    });
    let mut sp_b = Span::default();
    sp_b.trace_id = TraceId(0x9002u128.to_be_bytes());
    sp_b.span_id = SpanId(0x9002u64.to_be_bytes());
    sp_b.name = "sp_b".into();
    sp_b.start_ns = 1_700_000_000_000_000_100;
    sp_b.end_ns = sp_b.start_ns + 10;
    sp_b.attributes
        .insert("mixed".into(), JsonValue::String("plain".into()));
    db.ingest_spans(vec![sp_a, sp_b]).unwrap();

    let (st_sp, tsv_sp) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        b"SELECT attributes, events FROM spans WHERE name = 'sp_a' FORMAT TabSeparated",
    );
    assert_eq!(st_sp, 200, "spans TSV failed: {tsv_sp}");
    assert!(
        tsv_sp.contains("'status':'200'")
            && tsv_sp.contains("'tag':'a\\'b'")
            && tsv_sp.contains("'mixed':'{\"x\":1}'")
            && tsv_sp.contains("['{"),
        "spans.attributes and spans.events must quote non-string elements in String containers: {tsv_sp}"
    );
    let (st_mix, tsv_mix) = http_request(
        &addr,
        "POST",
        "/",
        "text/plain",
        b"SELECT name, attributes['mixed'] AS m FROM spans WHERE name IN ('sp_a', 'sp_b') ORDER BY name FORMAT TabSeparatedWithNamesAndTypes",
    );
    assert_eq!(st_mix, 200, "mixed String col TSV failed: {tsv_mix}");
    let mix_lines: Vec<&str> = tsv_mix.lines().collect();
    assert_eq!(mix_lines[1], "String\tString");
    assert_eq!(
        mix_lines[2], "sp_a\t{\"x\":1}",
        "object cell under declared String column must stay JSON text, got {:?}",
        mix_lines
    );
    assert_eq!(mix_lines[3], "sp_b\tplain");

    // 6. If `clickhouse-local` (or `clickhouse local`) is installed, load each exported text
    //    format (including real `spans.attributes` and `spans.events`) directly into ClickHouse
    //    and compare loaded rows directly against the inserted source values!
    let ch_bin = if Command::new("clickhouse-local")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        Some(("clickhouse-local", vec![]))
    } else if Command::new("clickhouse")
        .args(["local", "--version"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        Some(("clickhouse", vec!["local"]))
    } else {
        None
    };
    if std::env::var("TRAJECTDB_REQUIRE_CLICKHOUSE_LOCAL")
        .ok()
        .as_deref()
        == Some("1")
    {
        assert!(
            ch_bin.is_some(),
            "TRAJECTDB_REQUIRE_CLICKHOUSE_LOCAL=1 set but neither clickhouse-local nor `clickhouse local` was found on PATH"
        );
    }
    if let Some((bin, prefix_args)) = ch_bin {
        let q_nested = "SELECT arr, mp, nums, arr2, mp_arr, arr_mp, tup FROM comp ORDER BY id";
        let structure = "arr Array(String), mp Map(String, String), nums Array(Int64), arr2 Array(Array(String)), mp_arr Map(String, Array(String)), arr_mp Array(Map(String, String)), tup Tuple(String, Int64)";
        let expected_comp = json::parse(
            r#"{"arr":["a","b'c","d\\e"],"mp":{"k'2":"v,2","k1":"v1"},"nums":[10,20],"arr2":[["x","y'z"],["w"]],"mp_arr":{"g1":["p","q"]},"arr_mp":[{"mk":"mv"}],"tup":["a'b",42]}"#,
        )
        .unwrap();
        for fmt in [
            "TabSeparated",
            "TabSeparatedWithNamesAndTypes",
            "CSV",
            "CSVWithNames",
            "JSONStringsEachRow",
        ] {
            let (st_e, payload) = http_request(
                &addr,
                "POST",
                "/",
                "text/plain",
                format!("{q_nested} FORMAT {fmt}").as_bytes(),
            );
            assert_eq!(st_e, 200, "export {fmt} failed: {payload}");
            let mut cmd = Command::new(bin);
            for a in &prefix_args {
                cmd.arg(a);
            }
            if fmt != "TabSeparatedWithNamesAndTypes" {
                cmd.args(["--structure", structure]);
            }
            // ClickHouse's CSV reader flattens top-level Tuple columns into separate CSV columns
            // by default (`input_format_csv_deserialize_separate_columns_into_tuple=1`), whereas
            // TrajectDB emits one RFC 4180 CSV cell per SQL column (`('a\'b',42)`). We test both:
            // all 7 columns including top-level `tup` (with `...=0` for CSV), plus the 6 Array/Map
            // columns + real `spans.attributes`/`spans.events` below with zero extra CSV flags.
            if matches!(fmt, "CSV" | "CSVWithNames") {
                cmd.arg("--input_format_csv_deserialize_separate_columns_into_tuple=0");
            }
            cmd.args([
                "--input-format",
                fmt,
                "--output_format_json_quote_64bit_integers=0",
                "--query",
                "SELECT arr, mp, nums, arr2, mp_arr, arr_mp, tup FROM table FORMAT JSONEachRow",
            ]);
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(payload.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "clickhouse-local failed to load {fmt}: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let loaded = json::parse(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
            assert_eq!(
                loaded, expected_comp,
                "clickhouse-local {fmt} loaded row did not equal inserted source row"
            );

            if matches!(fmt, "CSV" | "CSVWithNames") {
                let (st_c6, c6_payload) = http_request(
                    &addr,
                    "POST",
                    "/",
                    "text/plain",
                    format!(
                        "SELECT arr, mp, nums, arr2, mp_arr, arr_mp FROM comp ORDER BY id FORMAT {fmt}"
                    )
                    .as_bytes(),
                );
                assert_eq!(st_c6, 200, "comp 6-col {fmt} failed: {c6_payload}");
                let mut c6 = Command::new(bin);
                for a in &prefix_args {
                    c6.arg(a);
                }
                c6.args([
                    "--structure",
                    "arr Array(String), mp Map(String, String), nums Array(Int64), arr2 Array(Array(String)), mp_arr Map(String, Array(String)), arr_mp Array(Map(String, String))",
                    "--input-format",
                    fmt,
                    "--output_format_json_quote_64bit_integers=0",
                    "--query",
                    "SELECT arr, mp, nums, arr2, mp_arr, arr_mp FROM table FORMAT JSONEachRow",
                ]);
                c6.stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let mut c6_child = c6.spawn().unwrap();
                c6_child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(c6_payload.as_bytes())
                    .unwrap();
                let c6_out = c6_child.wait_with_output().unwrap();
                assert!(
                    c6_out.status.success(),
                    "clickhouse-local default-flag {fmt} failed: stderr={}",
                    String::from_utf8_lossy(&c6_out.stderr)
                );
                let c6_loaded =
                    json::parse(String::from_utf8_lossy(&c6_out.stdout).trim()).unwrap();
                let mut expected_c6 = expected_comp.clone();
                if let JsonValue::Object(ref mut m) = expected_c6 {
                    m.remove("tup");
                }
                assert_eq!(
                    c6_loaded, expected_c6,
                    "clickhouse-local default-flag {fmt} loaded row mismatch"
                );
            }

            // Also verify real `spans.attributes` + `spans.events` load equal in ClickHouse.
            let (st_s, sp_payload) = http_request(
                &addr,
                "POST",
                "/",
                "text/plain",
                format!("SELECT attributes, events FROM spans WHERE name = 'sp_a' FORMAT {fmt}")
                    .as_bytes(),
            );
            assert_eq!(st_s, 200, "spans export {fmt} failed: {sp_payload}");
            let mut scmd = Command::new(bin);
            for a in &prefix_args {
                scmd.arg(a);
            }
            if fmt != "TabSeparatedWithNamesAndTypes" {
                scmd.args([
                    "--structure",
                    "attributes Map(String, Nullable(String)), events Array(String)",
                ]);
            }
            scmd.args([
                "--input-format",
                fmt,
                "--query",
                "SELECT attributes, events FROM table FORMAT JSONEachRow",
            ]);
            scmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut schild = scmd.spawn().unwrap();
            schild
                .stdin
                .as_mut()
                .unwrap()
                .write_all(sp_payload.as_bytes())
                .unwrap();
            let sout = schild.wait_with_output().unwrap();
            assert!(
                sout.status.success(),
                "clickhouse-local failed to load spans {fmt}: stderr={}",
                String::from_utf8_lossy(&sout.stderr)
            );
            let sp_loaded = json::parse(String::from_utf8_lossy(&sout.stdout).trim()).unwrap();
            let attrs = sp_loaded.get("attributes").and_then(JsonValue::as_object).unwrap();
            assert_eq!(attrs.get("status").and_then(JsonValue::as_str), Some("200"));
            assert_eq!(attrs.get("tag").and_then(JsonValue::as_str), Some("a'b"));
            assert_eq!(attrs.get("mixed").and_then(JsonValue::as_str), Some("{\"x\":1}"));
            let evs = sp_loaded.get("events").and_then(JsonValue::as_array).unwrap();
            assert_eq!(evs.len(), 1);
            assert!(evs[0].as_str().unwrap().contains("ev'1"));
        }
    }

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
        let tree_start = script.find("const TRACE_TREE_JSON_MAX_DEPTH").unwrap();
        let tree_end = script.find("async function createReplay").unwrap();
        let js = format!(
            "{}\n{}\nfunction escapeHtml(s) {{ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;'); }}\n\
             const d = parseJsonLossless({});\n\
             const html = renderQueryResultHtml(d);\n\
             for (const want of ['9007199254740993','1234567890123456789','1797682068779970158']) {{ if (!html.includes('>' + want + '<')) {{ console.error('MISSING', want, html); process.exit(1); }} }}\n\
             for (const bad of ['9007199254740992','1234567890123456800','1797682068779970000']) {{ if (html.includes(bad)) {{ console.error('ROUNDED', bad, html); process.exit(1); }} }}\n\
             // Verify 50,000-deep nested trace tree parses and renders iteratively without RangeError.\n\
             const depth = 50000;\n\
             const parts = ['{{\"trace_id\":\"deep\",\"max_depth\":50000,\"roots\":['];\n\
             for (let i = 0; i < depth; i++) parts.push('{{\"depth\":' + i + ',\"span\":{{\"span_id\":\"s' + i + '\",\"start_ns\":1797682068779970158}},\"children\":[');\n\
             parts.push('{{\"depth\":' + depth + ',\"span\":{{\"span_id\":\"leaf\",\"start_ns\":9007199254740993}},\"children\":[]}}');\n\
             for (let i = 0; i < depth; i++) parts.push(']}}');\n\
             parts.push(']}}');\n\
             const deep = parseJsonLossless(parts.join(''));\n\
             const rendered = traceTreeText(deep);\n\
             if (!rendered.includes('9007199254740993') || !rendered.includes('1797682068779970158')) {{ console.error('DEEP TREE MISSING EXACT INT'); process.exit(1); }}\n",
            &script[defs_start..defs_end],
            &script[tree_start..tree_end],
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

    // 5. `psql \d <table>` Indexes query must filter by `c.oid = '<oid>'` so `bi_rel` only
    //    lists `bi_rel_pkey` and NOT `bi_comp_pkey`.
    let rel_oid_rows = pg_query(
        &mut s,
        "SELECT c.oid FROM pg_catalog.pg_class c WHERE c.relname = 'bi_rel'",
    )
    .unwrap();
    let bi_rel_oid = rel_oid_rows[0][0].as_deref().unwrap();
    let idx_rows = pg_query(
        &mut s,
        &format!(
            "SELECT c2.relname, i.indisprimary, i.indisunique, i.indisclustered, i.indisvalid \
             FROM pg_catalog.pg_class c, pg_catalog.pg_class c2, pg_catalog.pg_index i \
             WHERE c.oid = '{bi_rel_oid}' AND c.oid = i.indrelid AND i.indexrelid = c2.oid"
        ),
    )
    .unwrap();
    assert_eq!(
        idx_rows.len(),
        1,
        "pg_index must filter to only bi_rel's PK index, got {idx_rows:?}"
    );
    assert_eq!(idx_rows[0][0].as_deref(), Some("bi_rel_pkey"));

    // 6. `pgjdbc getIndexInfo` derived-subquery shape returns real filtered index metadata
    //    (never fabricated all-NULL rows).
    let idx_info_sql = |tbl: &str| {
        format!(
            "SELECT tmp.TABLE_CAT, tmp.TABLE_SCHEM, tmp.TABLE_NAME, tmp.NON_UNIQUE, \
             tmp.INDEX_QUALIFIER, tmp.INDEX_NAME, tmp.TYPE, tmp.ORDINAL_POSITION, \
             tmp.COLUMN_NAME, tmp.ASC_OR_DESC, tmp.CARDINALITY, tmp.PAGES, tmp.FILTER_CONDITION \
             FROM (SELECT NULL AS TABLE_CAT, n.nspname AS TABLE_SCHEM, ct.relname AS TABLE_NAME, \
             NOT i.indisunique AS NON_UNIQUE, NULL AS INDEX_QUALIFIER, ci.relname AS INDEX_NAME, \
             3 AS TYPE, 1 AS ORDINAL_POSITION, a.attname AS COLUMN_NAME, 'A' AS ASC_OR_DESC, \
             0 AS CARDINALITY, 0 AS PAGES, NULL AS FILTER_CONDITION \
             FROM pg_catalog.pg_class ct \
             JOIN pg_catalog.pg_namespace n ON (ct.relnamespace = n.oid) \
             JOIN pg_catalog.pg_index i ON (ct.oid = i.indrelid) \
             JOIN pg_catalog.pg_class ci ON (ci.oid = i.indexrelid) \
             JOIN pg_catalog.pg_am am ON (ci.relam = am.oid) \
             WHERE true AND n.nspname = 'public' AND ct.relname = '{tbl}') AS tmp \
             ORDER BY tmp.NON_UNIQUE, tmp.TYPE, tmp.INDEX_NAME, tmp.ORDINAL_POSITION"
        )
    };
    let ii_rel = pg_query(&mut s, &idx_info_sql("bi_rel")).unwrap();
    assert_eq!(ii_rel.len(), 1, "expected 1 getIndexInfo row for bi_rel, got {ii_rel:?}");
    assert_eq!(ii_rel[0][2].as_deref(), Some("bi_rel"));
    assert_eq!(ii_rel[0][5].as_deref(), Some("bi_rel_pkey"));
    assert_eq!(ii_rel[0][8].as_deref(), Some("id"));
    let ii_nopk = pg_query(&mut s, &idx_info_sql("bi_nopk")).unwrap();
    assert!(ii_nopk.is_empty(), "bi_nopk must have 0 getIndexInfo rows, got {ii_nopk:?}");

    // 7. `pgjdbc getBestRowIdentifier` must NOT be hijacked by section 13b's 6-column PK handler.
    let bri_rows = pg_query(
        &mut s,
        "SELECT a.attname, a.atttypid, a.atttypmod \
         FROM pg_catalog.pg_class ct \
         JOIN pg_catalog.pg_attribute a ON (ct.oid = a.attrelid) \
         JOIN (SELECT i.indrelid, information_schema._pg_expandarray(i.indkey) AS keys \
               FROM pg_catalog.pg_index i WHERE i.indisprimary) i ON (ct.oid = i.indrelid) \
         WHERE ct.relname = 'bi_rel' AND a.attnum > 0",
    )
    .unwrap();
    for r in &bri_rows {
        assert_eq!(
            r.len(),
            3,
            "getBestRowIdentifier must keep its 3-column projection, not getPrimaryKeys's 6 columns: {bri_rows:?}"
        );
    }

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
            },
            {
              "traceId": "66666666666666666666666666666666",
              "spanId": "6666666666666666",
              "name": "s6_json_obj_literal",
              "startTimeUnixNano": "1700000005000000000",
              "endTimeUnixNano": "1700000005500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.output.messages", "value": {"stringValue": "{\"answer\":42}"}}
              ]
            },
            {
              "traceId": "77777777777777777777777777777777",
              "spanId": "7777777777777777",
              "name": "s7_json_num_arr_literal",
              "startTimeUnixNano": "1700000006000000000",
              "endTimeUnixNano": "1700000006500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.output.messages", "value": {"stringValue": "[1,2,3]"}}
              ]
            },
            {
              "traceId": "88888888888888888888888888888888",
              "spanId": "8888888888888888",
              "name": "s8_json_str_arr_literal",
              "startTimeUnixNano": "1700000007000000000",
              "endTimeUnixNano": "1700000007500000000",
              "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.output.messages", "value": {"stringValue": "[\"a\",\"b\"]"}}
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
    assert_eq!(res.rows.len(), 8);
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

    // Plain JSON-mode strings without GenAI message objects are preserved verbatim (never blanked).
    assert_eq!(res.rows[5][0].as_str(), Some("s6_json_obj_literal"));
    assert_eq!(res.rows[5][2].as_str(), Some("{\"answer\":42}"));
    assert_eq!(res.rows[6][0].as_str(), Some("s7_json_num_arr_literal"));
    assert_eq!(res.rows[6][2].as_str(), Some("[1,2,3]"));
    assert_eq!(res.rows[7][0].as_str(), Some("s8_json_str_arr_literal"));
    assert_eq!(res.rows[7][2].as_str(), Some("[\"a\",\"b\"]"));

    // Apply-level-1 parity: inside level-1 replicated apply, `arrayValue` gen_ai.output.messages
    // preserves pre-change get_attr_str behavior (does not project arrayValue).
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        let l1_json = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"99999999999999999999999999999999","spanId":"9999999999999999","name":"s9_lvl1","startTimeUnixNano":"1700000008000000000","endTimeUnixNano":"1700000008500000000","attributes":[{"key":"gen_ai.output.messages","value":{"arrayValue":{"values":[{"kvlistValue":{"values":[{"key":"role","value":{"stringValue":"assistant"}},{"key":"content","value":{"stringValue":"should not project at l1"}}]}}]}}}]}]}]}]}"#;
        let spans_l1 = trajectdb::ingest::otlp::parse_otlp_json(l1_json).unwrap();
        assert_eq!(spans_l1.len(), 1);
        assert_eq!(
            spans_l1[0].output_text, "",
            "level-1 apply must preserve pre-change OTLP output_text projection"
        );
    }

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

        // Top-K ORDER BY ... LIMIT k must order UInt64 numerically (NEVER lexicographically).
        let top_asc = db_ref
            .query("SELECT id FROM u64_boundary ORDER BY id ASC LIMIT 2")
            .unwrap();
        assert_eq!(
            top_asc.rows,
            vec![
                vec![JsonValue::Int(42)],
                vec![JsonValue::Int(9_223_372_036_854_775_807)],
            ],
            "ORDER BY id ASC LIMIT 2 must sort numerically"
        );
        let top_desc = db_ref
            .query("SELECT id FROM u64_boundary ORDER BY id DESC LIMIT 2")
            .unwrap();
        assert_eq!(
            top_desc.rows,
            vec![
                vec![JsonValue::UInt(18_446_744_073_709_551_615)],
                vec![JsonValue::UInt(9_223_372_036_854_775_808)],
            ],
            "ORDER BY id DESC LIMIT 2 must put u64::MAX before i64::MAX+1"
        );
    };

    check(&db);
    db.flush().unwrap();
    db.query("OPTIMIZE TABLE u64_boundary FINAL").unwrap();
    check(&db);

    // Verify spilled GROUP BY preserves numeric `JsonValue::UInt` (never degrades to String).
    {
        use trajectdb::query::spill::{ExternalHashAggregator, SpillAcc, SpillGroupKey};
        let spill_dir = dir.join("spill_u64_direct");
        std::fs::create_dir_all(&spill_dir).unwrap();
        let mut agg = ExternalHashAggregator::new(&spill_dir, 4 * 1024);
        for k in 0..200u64 {
            let v = (i64::MAX as u64) + 1 + k;
            agg.merge_group(vec![SpillGroupKey::UInt(v)], vec![SpillAcc::Count(1)])
                .unwrap();
        }
        agg.merge_group(
            vec![SpillGroupKey::UInt(u64::MAX)],
            vec![SpillAcc::Count(1)],
        )
        .unwrap();
        agg.merge_group(
            vec![SpillGroupKey::UInt(u64::MAX)],
            vec![SpillAcc::Count(1)],
        )
        .unwrap();
        assert!(
            agg.spill_flushes() > 0,
            "ExternalHashAggregator must actually spill to disk to verify UInt round-trip"
        );
        let mut found_max = false;
        agg.finalize_each(|k, accs| {
            if k == vec![SpillGroupKey::UInt(u64::MAX)] {
                assert!(matches!(accs.first(), Some(SpillAcc::Count(2))));
                found_max = true;
            }
            Ok(())
        })
        .unwrap();
        assert!(found_max, "spilled ExternalHashAggregator must preserve SpillGroupKey::UInt(u64::MAX)");
    }
    let mut spill_cfg = DbConfig::new(&dir);
    spill_cfg.max_query_memory_bytes = 512 * 1024;
    drop(db);
    let db2 = TrajectDb::open(spill_cfg).unwrap();
    check(&db2);
    // Insert 2,500 distinct UInt64 keys in one batch so SQL GROUP BY exercises spill under 512 KiB budget.
    let extra_rows: Vec<BTreeMap<String, JsonValue>> = (0..2_500u64)
        .map(|k| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::from_u64((i64::MAX as u64) + 1 + k));
            m
        })
        .collect();
    db2.insert_custom_rows("u64_boundary", extra_rows).unwrap();
    let gb = db2
        .query("SELECT id, count() FROM u64_boundary GROUP BY id HAVING id = 18446744073709551615")
        .unwrap();
    assert_eq!(gb.rows.len(), 1, "spilled GROUP BY must keep u64::MAX row: {:?}", gb.rows);
    assert_eq!(
        gb.rows[0][0],
        JsonValue::UInt(18_446_744_073_709_551_615),
        "spilled GROUP BY must return numeric UInt, not String"
    );

    // Verify JsonValue::UInt coerces properly into non-UInt64 numeric columns (UInt8/Int64/Float64/Bool).
    db2.query(
        "CREATE TABLE u64_coerce (u8 UInt8, i64 Int64, f64 Float64, b Bool, s String) ENGINE = MergeTree ORDER BY u8",
    )
    .unwrap();
    let parsed_row = json::parse(
        r#"{"u8":18446744073709551615,"i64":18446744073709551615,"f64":18446744073709551615,"b":18446744073709551615,"s":18446744073709551615}"#,
    )
    .unwrap();
    let obj = parsed_row.as_object().unwrap().clone();
    db2.insert_custom_rows("u64_coerce", vec![obj]).unwrap();
    let coerced = db2
        .query("SELECT u8, i64, f64, b, s FROM u64_coerce")
        .unwrap();
    assert_eq!(coerced.rows.len(), 1);
    assert_eq!(coerced.rows[0][0], JsonValue::Int(255), "UInt8 must clamp u64::MAX to 255");
    assert_eq!(coerced.rows[0][1], JsonValue::Int(i64::MAX), "Int64 must saturate u64::MAX to i64::MAX");
    assert!(matches!(coerced.rows[0][2], JsonValue::Float(_)), "Float64 must coerce u64::MAX to Float");
    assert_eq!(coerced.rows[0][3], JsonValue::Bool(true), "Bool must coerce non-zero u64 to true");
    assert_eq!(coerced.rows[0][4], JsonValue::String("18446744073709551615".into()));

    // Verify ReplacingMergeTree(v UInt64) orders UInt64 versions numerically (NOT lexicographically).
    db2.query("CREATE TABLE u64_rmt (k UInt8, v UInt64, x String) ENGINE = ReplacingMergeTree(v) ORDER BY k")
        .unwrap();
    db2.query("INSERT INTO u64_rmt VALUES (1, 18446744073709551615, 'new')")
        .unwrap();
    db2.query("INSERT INTO u64_rmt VALUES (1, 9223372036854775808, 'old')")
        .unwrap();
    let rmt_final = db2.query("SELECT v, x FROM u64_rmt FINAL").unwrap();
    assert_eq!(
        rmt_final.rows,
        vec![vec![
            JsonValue::UInt(18_446_744_073_709_551_615),
            JsonValue::String("new".into()),
        ]],
        "ReplacingMergeTree(v UInt64) FINAL must pick u64::MAX over i64::MAX+1"
    );
    db2.query("OPTIMIZE TABLE u64_rmt FINAL").unwrap();
    let rmt_after = db2.query("SELECT v, x FROM u64_rmt").unwrap();
    assert_eq!(rmt_after.rows, rmt_final.rows);

    // Verify SummingMergeTree(c UInt64) sums UInt64 values above i64::MAX with exact integer
    // arithmetic (ZERO f64 rounding), including u64::MAX + 0 / u64::MAX + 1 saturation.
    db2.query("CREATE TABLE u64_sum (k UInt8, c UInt64) ENGINE = SummingMergeTree(c) ORDER BY k")
        .unwrap();
    db2.query("INSERT INTO u64_sum VALUES (1, 9223372036854775809)")
        .unwrap();
    db2.query("INSERT INTO u64_sum VALUES (1, 1)").unwrap();
    db2.query("INSERT INTO u64_sum VALUES (2, 18446744073709551615)")
        .unwrap();
    db2.query("INSERT INTO u64_sum VALUES (2, 0)").unwrap();
    let sum_final = db2.query("SELECT k, c FROM u64_sum FINAL ORDER BY k").unwrap();
    assert_eq!(
        sum_final.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::UInt(9_223_372_036_854_775_810)],
            vec![JsonValue::Int(2), JsonValue::UInt(18_446_744_073_709_551_615)],
        ],
        "SummingMergeTree(c UInt64) FINAL must preserve exact u64 arithmetic above i64::MAX"
    );
    db2.query("OPTIMIZE TABLE u64_sum FINAL").unwrap();
    let sum_after = db2.query("SELECT k, c FROM u64_sum ORDER BY k").unwrap();
    assert_eq!(sum_after.rows, sum_final.rows);

    // Verify legacy v1.12.0 rows (`String("18446744073709551615") + Int(1)` in SummingMergeTree)
    // produce the exact same `dev`-compatible value across level-1 FINAL reads, level-2 FINAL
    // reads, node-local replica compaction, and post-compaction reads (zero compaction-timing
    // divergence across level-2 adoption).
    db2.query("CREATE TABLE u64_l1_sum (k UInt8, c UInt64) ENGINE = SummingMergeTree(c) ORDER BY k")
        .unwrap();
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        db2.query("INSERT INTO u64_l1_sum VALUES (1, '18446744073709551615')")
            .unwrap();
        db2.query("INSERT INTO u64_l1_sum VALUES (1, 1)").unwrap();
    }
    let l1_final_before = {
        let _lvl1 = ApplyLevelScope::enter(1);
        db2.query("SELECT c FROM u64_l1_sum FINAL").unwrap()
    };
    let l2_final_before = db2.query("SELECT c FROM u64_l1_sum FINAL").unwrap();
    assert_eq!(
        l1_final_before.rows,
        vec![vec![JsonValue::Int(i64::MAX)]],
        "level-1 FINAL read on legacy string+int SummingMergeTree rows must match dev"
    );
    assert_eq!(
        l2_final_before.rows, l1_final_before.rows,
        "level-2 FINAL read before compaction must match level-1 FINAL read identically"
    );
    db2.query("CREATE TABLE u64_l1_sum_l1 (k UInt8, c UInt64) ENGINE = SummingMergeTree(c) ORDER BY k")
        .unwrap();
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        db2.query("INSERT INTO u64_l1_sum_l1 VALUES (1, '18446744073709551615')")
            .unwrap();
        db2.query("INSERT INTO u64_l1_sum_l1 VALUES (1, 1)").unwrap();
    }
    db2.custom_tables().set_multi_raft_member(true);
    let local_rep = db2
        .custom_tables()
        .compact_table_with(
            "u64_l1_sum",
            trajectdb::storage::custom_tables::CompactionOptions::layout_only(),
        )
        .unwrap();
    assert!(local_rep.merge_left_to_log);
    let local_rep_l1 = db2
        .custom_tables()
        .compact_table_with(
            "u64_l1_sum_l1",
            trajectdb::storage::custom_tables::CompactionOptions::layout_only(),
        )
        .unwrap();
    assert!(local_rep_l1.merge_left_to_log);
    let raw_after_layout_only = db2.query("SELECT c FROM u64_l1_sum").unwrap();
    assert_eq!(
        raw_after_layout_only.rows.len(),
        2,
        "node-local compaction on a Multi-Raft replica must leave SummingMergeTree untouched"
    );
    let l2_final_after_layout_only = db2.query("SELECT c FROM u64_l1_sum FINAL").unwrap();
    assert_eq!(
        l2_final_after_layout_only.rows, l1_final_before.rows,
        "FINAL read after node-local compaction must still match pre-compaction FINAL identically"
    );
    db2.custom_tables().set_multi_raft_member(false);
    db2.query("OPTIMIZE TABLE u64_l1_sum FINAL").unwrap();
    let l2_after_compact = db2.query("SELECT c FROM u64_l1_sum").unwrap();
    assert_eq!(
        l2_after_compact.rows, l1_final_before.rows,
        "post-compaction rows at level 2 must match pre-compaction FINAL reads identically"
    );
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        db2.query("OPTIMIZE TABLE u64_l1_sum_l1 FINAL").unwrap();
    }
    let l1_after_compact = db2.query("SELECT c FROM u64_l1_sum_l1").unwrap();
    assert_eq!(
        l1_after_compact.rows, l1_final_before.rows,
        "post-compaction rows at level 1 must match pre-compaction FINAL reads identically"
    );

    // Verify apply-level-1 parity: inside level-1 replicated apply, JSON > i64::MAX parses as Float
    // and SQL literal > i64::MAX is rejected.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        let jv = json::parse("18446744073709551615").unwrap();
        assert!(
            matches!(jv, JsonValue::Float(_)),
            "level-1 apply must parse >i64::MAX JSON integers as Float, got {jv:?}"
        );
        assert!(
            db2.query("SELECT 18446744073709551615").is_err(),
            "level-1 apply must reject >i64::MAX SQL integer literals"
        );
    }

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

    // Unsupported score source must be rejected explicitly on external ingress.
    for bad in ["BOGUS_SOURCE", "auto"] {
        let bad_body = format!(
            "{{\"trace_id\":\"{tid}\",\"name\":\"src_bad\",\"value_num\":0.5,\"source\":\"{bad}\"}}"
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
            "unknown score source '{bad}' must be refused with 400, got {st_bad}: {resp_bad}"
        );
    }

    // Backwards-compat: direct `EvalScore::from_json` keeps loose parsing (e.g. `"source":"auto"`),
    // and level-1 apply maps extended sources to HEURISTIC for mixed-version parity.
    let direct = EvalScore::from_json(
        &json::parse(&format!(
            r#"{{"score_id":"auto_1","trace_id":"{tid}","name":"acc","value_num":0.9,"source":"auto"}}"#
        ))
        .unwrap(),
    )
    .expect("direct EvalScore::from_json must preserve loose backwards-compat parsing");
    assert_eq!(direct.source, ScoreSource::Heuristic);
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        assert_eq!(ScoreSource::from_str_loose("PROGRAMMATIC"), ScoreSource::Heuristic);
        assert_eq!(ScoreSource::from_str_loose("RLVR"), ScoreSource::Heuristic);
        assert_eq!(ScoreSource::from_str_loose("API"), ScoreSource::Heuristic);
    }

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

    // Non-ASCII CAST target must return a clean error and NEVER panic on UTF-8 slicing.
    assert!(
        db.query("SELECT CAST(1, 'AAAAAAAAAAé')").is_err(),
        "non-ASCII CAST target must fail cleanly without panicking"
    );

    // Apply-level-1 parity: widened cast targets are rejected during level-1 replicated apply.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        assert!(
            db.query("SELECT CAST('7' AS pg_catalog.int4)").is_err(),
            "level-1 apply must preserve baseline parser rejection of schema-qualified CAST"
        );
        assert!(
            db.query("SELECT '7'::regclass").is_err(),
            "level-1 apply must preserve baseline rejection of regclass cast target"
        );
    }

    let pg_addr = free_addr();
    let pg = spawn_pgwire_server(db.clone(), &pg_addr).unwrap();
    let mut s = pg_connect(&pg_addr);

    // PGwire check for CAST('7' AS pg_catalog.int4).
    let pg_cast = pg_query(&mut s, "SELECT CAST('7' AS pg_catalog.int4)").unwrap();
    assert_eq!(pg_cast[0][0].as_deref(), Some("7"));

    // Handlers 14b-14e must NOT shadow `pg_class LEFT JOIN pg_partitioned_table` (or pg_trigger/pg_policy/pg_statistic_ext).
    let left_join_rows = pg_query(
        &mut s,
        "SELECT c.relname FROM pg_catalog.pg_class c \
         LEFT JOIN pg_catalog.pg_partitioned_table p ON p.partrelid = c.oid \
         WHERE c.relkind IN ('r','p')",
    )
    .unwrap();
    assert!(
        left_join_rows
            .iter()
            .any(|r| r.first().and_then(|v| v.as_deref()) == Some("spans"))
            && left_join_rows
                .iter()
                .any(|r| r.first().and_then(|v| v.as_deref()) == Some("desc_tbl")),
        "pg_class LEFT JOIN pg_partitioned_table must return actual tables, got {left_join_rows:?}"
    );

    // Verbatim `psql` 15, 16, and 17 `\d` and `\d+` queries from PostgreSQL
    // `src/bin/psql/describe.c` (`describeOneTableDetails`, against `server_version_num = 150000`,
    // which `REL_15_STABLE`, `REL_16_STABLE`, and `REL_17_STABLE` emit identically for a regular
    // table `RELKIND_RELATION`).
    for tbl in ["spans", "desc_tbl"] {
        // 1. Relation lookup (`processSQLNamePattern`)
        let lookup = format!(
            "SELECT c.oid,\n  n.nspname,\n  c.relname\n\
             FROM pg_catalog.pg_class c\n\
                  LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace\n\
             WHERE c.relname OPERATOR(pg_catalog.~) '^({tbl})$' COLLATE pg_catalog.default\n\
               AND pg_catalog.pg_table_is_visible(c.oid)\n\
             ORDER BY 2, 3;"
        );
        let rel_rows = pg_query(&mut s, &lookup).unwrap();
        assert_eq!(
            rel_rows.len(),
            1,
            "psql OPERATOR(pg_catalog.~) lookup must find exactly `{tbl}`, got {rel_rows:?}"
        );
        assert_eq!(rel_rows[0][2].as_deref(), Some(tbl));
        let oid = rel_rows[0][0].as_deref().unwrap().to_string();

        let describe_queries: Vec<(&str, String)> = vec![
            // Table metadata (`\d`, non-verbose)
            (
                "psql15-17 \\d table meta",
                format!(
                    "SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers, \
                     c.relrowsecurity, c.relforcerowsecurity, false AS relhasoids, c.relispartition, \
                     '', c.reltablespace, \
                     CASE WHEN c.reloftype = 0 THEN '' ELSE c.reloftype::pg_catalog.regtype::pg_catalog.text END, \
                     c.relpersistence, c.relreplident, am.amname\n\
                     FROM pg_catalog.pg_class c\n \
                     LEFT JOIN pg_catalog.pg_class tc ON (c.reltoastrelid = tc.oid)\n\
                     LEFT JOIN pg_catalog.pg_am am ON (c.relam = am.oid)\n\
                     WHERE c.oid = '{oid}';"
                ),
            ),
            // Table metadata (`\d+`, verbose)
            (
                "psql15-17 \\d+ table meta verbose",
                format!(
                    "SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers, \
                     c.relrowsecurity, c.relforcerowsecurity, false AS relhasoids, c.relispartition, \
                     pg_catalog.array_to_string(c.reloptions || array(select 'toast.' || x from pg_catalog.unnest(tc.reloptions) x), ', ')\n\
                     , c.reltablespace, \
                     CASE WHEN c.reloftype = 0 THEN '' ELSE c.reloftype::pg_catalog.regtype::pg_catalog.text END, \
                     c.relpersistence, c.relreplident, am.amname\n\
                     FROM pg_catalog.pg_class c\n \
                     LEFT JOIN pg_catalog.pg_class tc ON (c.reltoastrelid = tc.oid)\n\
                     LEFT JOIN pg_catalog.pg_am am ON (c.relam = am.oid)\n\
                     WHERE c.oid = '{oid}';"
                ),
            ),
            // Columns (`\d`, non-verbose)
            (
                "psql15-17 \\d columns",
                format!(
                    "SELECT a.attname,\n  \
                     pg_catalog.format_type(a.atttypid, a.atttypmod),\n  \
                     (SELECT pg_catalog.pg_get_expr(d.adbin, d.adrelid, true)\n   \
                      FROM pg_catalog.pg_attrdef d\n   \
                      WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum AND a.atthasdef),\n  \
                     a.attnotnull,\n  \
                     (SELECT c.collname FROM pg_catalog.pg_collation c, pg_catalog.pg_type t\n   \
                      WHERE c.oid = a.attcollation AND t.oid = a.atttypid AND a.attcollation <> t.typcollation) AS attcollation,\n  \
                     a.attidentity,\n  \
                     a.attgenerated\n\
                     FROM pg_catalog.pg_attribute a\n\
                     WHERE a.attrelid = '{oid}' AND a.attnum > 0 AND NOT a.attisdropped\n\
                     ORDER BY a.attnum;"
                ),
            ),
            // Columns (`\d+`, verbose)
            (
                "psql15-17 \\d+ columns",
                format!(
                    "SELECT a.attname,\n  \
                     pg_catalog.format_type(a.atttypid, a.atttypmod),\n  \
                     (SELECT pg_catalog.pg_get_expr(d.adbin, d.adrelid, true)\n   \
                      FROM pg_catalog.pg_attrdef d\n   \
                      WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum AND a.atthasdef),\n  \
                     a.attnotnull,\n  \
                     (SELECT c.collname FROM pg_catalog.pg_collation c, pg_catalog.pg_type t\n   \
                      WHERE c.oid = a.attcollation AND t.oid = a.atttypid AND a.attcollation <> t.typcollation) AS attcollation,\n  \
                     a.attidentity,\n  \
                     a.attgenerated,\n  \
                     a.attstorage,\n  \
                     a.attcompression AS attcompression,\n  \
                     CASE WHEN a.attstattarget=-1 THEN NULL ELSE a.attstattarget END AS attstattarget,\n  \
                     pg_catalog.col_description(a.attrelid, a.attnum)\n\
                     FROM pg_catalog.pg_attribute a\n\
                     WHERE a.attrelid = '{oid}' AND a.attnum > 0 AND NOT a.attisdropped\n\
                     ORDER BY a.attnum;"
                ),
            ),
            // Indexes (`\d` & `\d+`)
            (
                "psql15-17 indexes",
                format!(
                    "SELECT c2.relname, i.indisprimary, i.indisunique, i.indisclustered, i.indisvalid, \
                     pg_catalog.pg_get_indexdef(i.indexrelid, 0, true),\n  \
                     pg_catalog.pg_get_constraintdef(con.oid, true), contype, condeferrable, condeferred, \
                     i.indisreplident, c2.reltablespace\n\
                     FROM pg_catalog.pg_class c, pg_catalog.pg_class c2, pg_catalog.pg_index i\n  \
                     LEFT JOIN pg_catalog.pg_constraint con ON (conrelid = i.indrelid AND conindid = i.indexrelid AND contype IN ('p','u','x'))\n\
                     WHERE c.oid = '{oid}' AND c.oid = i.indrelid AND i.indexrelid = c2.oid\n\
                     ORDER BY i.indisprimary DESC, c2.relname;"
                ),
            ),
            // Check constraints (`\d` & `\d+`)
            (
                "psql15-17 check constraints",
                format!(
                    "SELECT r.conname, pg_catalog.pg_get_constraintdef(r.oid, true)\n\
                     FROM pg_catalog.pg_constraint r\n\
                     WHERE r.conrelid = '{oid}' AND r.contype = 'c'\n\
                     ORDER BY 1;"
                ),
            ),
            // Foreign-key constraints (`\d` & `\d+`)
            (
                "psql15-17 foreign keys",
                format!(
                    "SELECT true as sametable, conname,\n  \
                     pg_catalog.pg_get_constraintdef(r.oid, true) as condef,\n  \
                     conrelid::pg_catalog.regclass AS ontable\n\
                     FROM pg_catalog.pg_constraint r\n\
                     WHERE r.conrelid = '{oid}' AND r.contype = 'f'\n     \
                     AND conparentid = 0\n\
                     ORDER BY conname"
                ),
            ),
            // Referenced-by constraints (`\d` & `\d+`, PG 12+ / 15-17 verbatim)
            (
                "psql15-17 referenced by",
                format!(
                    "SELECT conname, conrelid::pg_catalog.regclass AS ontable,\n       \
                     pg_catalog.pg_get_constraintdef(oid, true) AS condef\n  \
                     FROM pg_catalog.pg_constraint c\n \
                     WHERE confrelid IN (SELECT pg_catalog.pg_partition_ancestors('{oid}')\n                     \
                     UNION ALL VALUES ('{oid}'::pg_catalog.regclass))\n       \
                     AND contype = 'f' AND conparentid = 0\n\
                     ORDER BY conname;"
                ),
            ),
            // Policies (`\d` & `\d+`)
            (
                "psql15-17 policies",
                format!(
                    "SELECT pol.polname, pol.polpermissive,\n  \
                     CASE WHEN pol.polroles = '{{0}}' THEN NULL ELSE pg_catalog.array_to_string(array(select rolname from pg_catalog.pg_roles where oid = any (pol.polroles) order by 1),',') END,\n  \
                     pg_catalog.pg_get_expr(pol.polqual, pol.polrelid),\n  \
                     pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid),\n  \
                     CASE pol.polcmd\n    \
                     WHEN 'r' THEN 'SELECT'\n    \
                     WHEN 'a' THEN 'INSERT'\n    \
                     WHEN 'w' THEN 'UPDATE'\n    \
                     WHEN 'd' THEN 'DELETE'\n    \
                     END AS cmd\n\
                     FROM pg_catalog.pg_policy pol\n\
                     WHERE pol.polrelid = '{oid}' ORDER BY 1;"
                ),
            ),
            // Extended statistics (`\d` & `\d+`)
            (
                "psql15-17 pg_statistic_ext",
                format!(
                    "SELECT oid, stxrelid::pg_catalog.regclass, \
                     stxnamespace::pg_catalog.regnamespace::pg_catalog.text AS nsp, stxname,\n\
                     pg_catalog.pg_get_statisticsobjdef_columns(oid) AS columns,\n  \
                     'd' = any(stxkind) AS ndist_enabled,\n  \
                     'f' = any(stxkind) AS deps_enabled,\n  \
                     'm' = any(stxkind) AS mcv_enabled,\n\
                     stxstattarget\n\
                     FROM pg_catalog.pg_statistic_ext\n\
                     WHERE stxrelid = '{oid}'\n\
                     ORDER BY nsp, stxname;"
                ),
            ),
            // Publications (`\d` & `\d+`, PG 15+ UNION branch order)
            (
                "psql15-17 publications",
                format!(
                    "SELECT pubname\n     , NULL\n     , NULL\n\
                     FROM pg_catalog.pg_publication p\n     \
                     JOIN pg_catalog.pg_publication_namespace pn ON p.oid = pn.pnpubid\n     \
                     JOIN pg_catalog.pg_class pc ON pc.relnamespace = pn.pnnspid\n\
                     WHERE pc.oid ='{oid}' and pg_catalog.pg_relation_is_publishable('{oid}')\n\
                     UNION\n\
                     SELECT pubname\n     , pg_get_expr(pr.prqual, c.oid)\n     , \
                     (CASE WHEN pr.prattrs IS NOT NULL THEN\n         \
                     (SELECT string_agg(attname, ', ')\n           \
                     FROM pg_catalog.generate_series(0, pg_catalog.array_upper(pr.prattrs::pg_catalog.int2[], 1)) s,\n                \
                     pg_catalog.pg_attribute\n          \
                     WHERE attrelid = pr.prrelid AND attnum = prattrs[s])\n        \
                     ELSE NULL END) FROM pg_catalog.pg_publication p\n     \
                     JOIN pg_catalog.pg_publication_rel pr ON p.oid = pr.prpubid\n     \
                     JOIN pg_catalog.pg_class c ON c.oid = pr.prrelid\n\
                     WHERE pr.prrelid = '{oid}'\n\
                     UNION\n\
                     SELECT pubname\n     , NULL\n     , NULL\n\
                     FROM pg_catalog.pg_publication p\n\
                     WHERE p.puballtables AND pg_catalog.pg_relation_is_publishable('{oid}')\n\
                     ORDER BY 1;"
                ),
            ),
            // Triggers (`\d` & `\d+`, with tgparentid parent subquery)
            (
                "psql15-17 triggers",
                format!(
                    "SELECT t.tgname, pg_catalog.pg_get_triggerdef(t.oid, true), t.tgenabled, t.tgisinternal,\n  \
                     CASE WHEN t.tgparentid != 0 THEN\n    \
                     (SELECT u.tgrelid::pg_catalog.regclass\n     \
                     FROM pg_catalog.pg_trigger AS u,\n          \
                     pg_catalog.pg_partition_ancestors(t.tgrelid) WITH ORDINALITY AS a(relid, depth)\n     \
                     WHERE u.tgname = t.tgname AND u.tgrelid = a.relid\n           \
                     AND u.tgparentid = 0\n     \
                     ORDER BY a.depth LIMIT 1)\n  \
                     END AS parent\n\
                     FROM pg_catalog.pg_trigger t\n\
                     WHERE t.tgrelid = '{oid}' AND (NOT t.tgisinternal OR (t.tgisinternal AND t.tgenabled = 'D'))\n\
                     ORDER BY 1;"
                ),
            ),
            // Parent tables (`Inherits`, `\d` & `\d+`)
            (
                "psql15-17 inherits parents",
                format!(
                    "SELECT c.oid::pg_catalog.regclass\n\
                     FROM pg_catalog.pg_class c, pg_catalog.pg_inherits i\n\
                     WHERE c.oid = i.inhparent AND i.inhrelid = '{oid}'\n  \
                     AND c.relkind != 'p' AND c.relkind != 'I'\n\
                     ORDER BY inhseqno;"
                ),
            ),
            // Child tables (`\d` & `\d+`)
            (
                "psql15-17 child tables",
                format!(
                    "SELECT c.oid::pg_catalog.regclass, c.relkind, inhdetachpending, \
                     pg_catalog.pg_get_expr(c.relpartbound, c.oid)\n\
                     FROM pg_catalog.pg_class c, pg_catalog.pg_inherits i\n\
                     WHERE c.oid = i.inhrelid AND i.inhparent = '{oid}'\n\
                     ORDER BY pg_catalog.pg_get_expr(c.relpartbound, c.oid) = 'DEFAULT', \
                     c.oid::pg_catalog.regclass::pg_catalog.text;"
                ),
            ),
        ];

        for (label, q) in &describe_queries {
            pg_query(&mut s, q).unwrap_or_else(|e| {
                panic!("{label} query for `{tbl}` failed: {e:?}\nSQL: {q}")
            });
        }
    }

    // If the real `psql` binary is installed on the host, also execute live `\d` and `\d+`
    // against both `spans` and `desc_tbl` over PGwire and verify exit status 0.
    if Command::new("psql")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let (host, port) = pg_addr.rsplit_once(':').unwrap();
        for cmd_str in ["\\d spans", "\\d+ spans", "\\d desc_tbl", "\\d+ desc_tbl"] {
            let out = Command::new("psql")
                .env("PGSSLMODE", "disable")
                .args([
                    "-h", host, "-p", port, "-U", "postgres", "-d", "default",
                    "-v", "ON_ERROR_STOP=1", "-c", cmd_str,
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "live `psql -c \"{cmd_str}\"` failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
