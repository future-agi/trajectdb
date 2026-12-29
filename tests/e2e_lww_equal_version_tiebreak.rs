//! End-to-end verification of equal-`_version` span LWW tie-breaking across all ingest paths
//! and incremental Materialized View maintenance / transparent rewrite soundness:
//!
//! 1. ClickHouse HTTP `INSERT INTO spans FORMAT JSONEachRow` (two separate requests, `_version=7`)
//! 2. REST `POST /api/v1/spans/batch?dedup_span_id=1` (two separate requests, `_version=7`)
//! 3. ClickHouse Native TCP `INSERT INTO spans ... VALUES` (two separate inserts, `_version=7`)
//! 4. Control: both rows in ONE ClickHouse HTTP request
//! 5. Control: OTLP `POST /v1/traces`, two separate requests
//! 6. Control: `_version=7` then `_version=8` in a later request
//! 7. Equal-`_version` tombstone vs live row (`is_deleted=1` beats `is_deleted=0` in both orders)
//! 8. Incremental MV + transparent rewrite parity against a no-MV control across FLUSH,
//!    `OPTIMIZE TABLE spans`, `OPTIMIZE TABLE spans FINAL`, and restart (equal-`_version`
//!    and higher-`_version` updates across ClickHouse HTTP and OTLP)
//! 9. Clean ClickHouse HTTP LWW path keeping `coverage_valid = true` and exact grouped + global MV
//! 10. Coverage invalidation for unpopulated spans MV on non-empty `spans` and replicated WAL spans
//! 11. Identical equal-`_version` retries stay strict no-ops for HLL (`UNIQ`) rollups,
//!     non-retractable `quantile`/`min`/`max`/`uniq` MVs, and rebalance/backfill imports

use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tdb_lww_eqver_{prefix}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn http_post(addr: &str, path: &str, content_type: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write http request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read http response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

fn assert_http_ok(status: u16, resp: &str, label: &str) {
    assert!(
        status == 200 || status == 201,
        "{label}: expected HTTP 200/201, got {status}: {resp}"
    );
}

fn query_span_names(db: &TrajectDb, tid: &TraceId) -> Vec<String> {
    let tid_hex = tid.to_hex();
    let qr = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{tid_hex}' ORDER BY name"
        ))
        .expect("query spans");
    let sql_names: Vec<String> = qr
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap_or_default().to_string())
        .collect();
    let mut api_names: Vec<String> = db
        .get_trace_spans(tid)
        .expect("get_trace_spans")
        .into_iter()
        .map(|s| s.name)
        .collect();
    api_names.sort();
    assert_eq!(
        sql_names, api_names,
        "SQL SELECT and get_trace_spans must agree"
    );
    sql_names
}

fn assert_across_storage_stages(db: &TrajectDb, tid: &TraceId, expected: &[&str], label: &str) {
    let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();

    assert_eq!(
        query_span_names(db, tid),
        want,
        "{label}: mismatch in memtable"
    );

    db.query("FLUSH").expect("FLUSH");
    assert_eq!(
        query_span_names(db, tid),
        want,
        "{label}: mismatch after FLUSH"
    );

    db.query("OPTIMIZE TABLE spans FINAL")
        .expect("OPTIMIZE TABLE spans FINAL");
    assert_eq!(
        query_span_names(db, tid),
        want,
        "{label}: mismatch after OPTIMIZE TABLE spans FINAL"
    );
}

struct NativeTcpClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    rev: u64,
}

impl NativeTcpClient {
    fn connect(addr: SocketAddr) -> Self {
        let client_rev: u64 = 54405;
        let stream = TcpStream::connect(addr).expect("connect clickhouse native tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("set read timeout");
        let stream_w = stream.try_clone().expect("clone tcp stream");
        let mut reader = BufReader::new(stream);
        let mut writer = BufWriter::new(stream_w);

        write_varint(&mut writer, 0).unwrap();
        write_ch_string(&mut writer, "tdb-lww-eqver-client").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, client_rev).unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "").unwrap();
        writer.flush().unwrap();

        let pkt = read_varint(&mut reader).expect("read Server::Hello");
        assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
        let _server_name = read_ch_string(&mut reader, 4096).unwrap();
        let _major = read_varint(&mut reader).unwrap();
        let _minor = read_varint(&mut reader).unwrap();
        let server_rev = read_varint(&mut reader).unwrap();
        let rev = client_rev.min(server_rev);
        if rev >= 54058 {
            let _tz = read_ch_string(&mut reader, 4096).unwrap();
        }
        if rev >= 54372 {
            let _disp = read_ch_string(&mut reader, 4096).unwrap();
        }
        if rev >= 54401 {
            let _patch = read_varint(&mut reader).unwrap();
        }
        Self {
            reader,
            writer,
            rev,
        }
    }

    fn send_empty_block(&mut self) {
        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 1).unwrap();
        self.writer.write_all(&[0u8]).unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        self.writer.write_all(&(-1i32).to_le_bytes()).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        self.writer.flush().unwrap();
    }

    fn insert_span_row(
        &mut self,
        tid_hex: &str,
        sid_hex: &str,
        name: &str,
        version: u64,
        is_deleted: bool,
    ) {
        let sql = "INSERT INTO spans (trace_id, span_id, name, _version, is_deleted) VALUES";
        write_varint(&mut self.writer, 1).unwrap();
        write_ch_string(&mut self.writer, "q-eqver").unwrap();
        // ClientInfo (rev 54405)
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "tester").unwrap();
        write_ch_string(&mut self.writer, "q-eqver").unwrap();
        write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "os_user").unwrap();
        write_ch_string(&mut self.writer, "localhost").unwrap();
        write_ch_string(&mut self.writer, "rust-test").unwrap();
        write_varint(&mut self.writer, 24).unwrap();
        write_varint(&mut self.writer, 8).unwrap();
        write_varint(&mut self.writer, self.rev).unwrap();
        write_ch_string(&mut self.writer, "quota-1").unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        // Empty settings
        write_ch_string(&mut self.writer, "").unwrap();
        // Complete stage, compression = 0, SQL
        write_varint(&mut self.writer, 2).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_ch_string(&mut self.writer, sql).unwrap();
        // Empty external tables block
        self.send_empty_block();

        // Read sample Server::Data block
        let pkt = read_varint(&mut self.reader).expect("read sample packet");
        assert_eq!(pkt, 1, "expected sample Server::Data (1), got {pkt}");
        let _tbl = read_ch_string(&mut self.reader, 4096).unwrap();
        loop {
            match read_varint(&mut self.reader).unwrap() {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    self.reader.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    self.reader.read_exact(&mut b).unwrap();
                }
                other => panic!("unexpected block info field {other}"),
            }
        }
        let n_cols = read_varint(&mut self.reader).unwrap() as usize;
        let n_rows = read_varint(&mut self.reader).unwrap() as usize;
        assert_eq!(n_rows, 0, "sample block must have 0 rows");
        for _ in 0..n_cols {
            let _col_name = read_ch_string(&mut self.reader, 4096).unwrap();
            let _col_ty = read_ch_string(&mut self.reader, 4096).unwrap();
        }

        // Send 1-row data block
        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 1).unwrap();
        self.writer.write_all(&[0u8]).unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        self.writer.write_all(&(-1i32).to_le_bytes()).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 5).unwrap();
        write_varint(&mut self.writer, 1).unwrap();

        write_ch_string(&mut self.writer, "trace_id").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, tid_hex).unwrap();

        write_ch_string(&mut self.writer, "span_id").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, sid_hex).unwrap();

        write_ch_string(&mut self.writer, "name").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, name).unwrap();

        write_ch_string(&mut self.writer, "_version").unwrap();
        write_ch_string(&mut self.writer, "UInt64").unwrap();
        self.writer.write_all(&version.to_le_bytes()).unwrap();

        write_ch_string(&mut self.writer, "is_deleted").unwrap();
        write_ch_string(&mut self.writer, "UInt8").unwrap();
        self.writer.write_all(&[u8::from(is_deleted)]).unwrap();
        self.writer.flush().unwrap();

        // Terminal empty block
        self.send_empty_block();

        // Wait for Server::EndOfStream (5)
        loop {
            match read_varint(&mut self.reader).expect("read insert ack") {
                3 => {
                    let _rows = read_varint(&mut self.reader).unwrap();
                    let _bytes = read_varint(&mut self.reader).unwrap();
                    let _total = read_varint(&mut self.reader).unwrap();
                }
                5 => break,
                2 => {
                    let mut cbuf = [0u8; 4];
                    self.reader.read_exact(&mut cbuf).unwrap();
                    let code = i32::from_le_bytes(cbuf);
                    let exc_name = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    let exc_msg = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    panic!("native insert failed with code {code} ({exc_name}): {exc_msg}");
                }
                other => panic!("unexpected native tcp packet {other}"),
            }
        }
    }
    fn insert_span_row_with_input(
        &mut self,
        tid_hex: &str,
        sid_hex: &str,
        name: &str,
        input_json: &str,
    ) {
        let sql = "INSERT INTO spans (trace_id, span_id, name, input) VALUES";
        write_varint(&mut self.writer, 1).unwrap();
        write_ch_string(&mut self.writer, "q-mixed-input").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "tester").unwrap();
        write_ch_string(&mut self.writer, "q-mixed-input").unwrap();
        write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "os_user").unwrap();
        write_ch_string(&mut self.writer, "localhost").unwrap();
        write_ch_string(&mut self.writer, "rust-test").unwrap();
        write_varint(&mut self.writer, 24).unwrap();
        write_varint(&mut self.writer, 8).unwrap();
        write_varint(&mut self.writer, self.rev).unwrap();
        write_ch_string(&mut self.writer, "quota-1").unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_ch_string(&mut self.writer, sql).unwrap();
        self.send_empty_block();

        let pkt = read_varint(&mut self.reader).expect("read sample packet");
        assert_eq!(pkt, 1, "expected sample Server::Data (1), got {pkt}");
        let _tbl = read_ch_string(&mut self.reader, 4096).unwrap();
        loop {
            match read_varint(&mut self.reader).unwrap() {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    self.reader.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    self.reader.read_exact(&mut b).unwrap();
                }
                other => panic!("unexpected block info field {other}"),
            }
        }
        let n_cols = read_varint(&mut self.reader).unwrap() as usize;
        let n_rows = read_varint(&mut self.reader).unwrap() as usize;
        assert_eq!(n_rows, 0);
        for _ in 0..n_cols {
            let _col_name = read_ch_string(&mut self.reader, 4096).unwrap();
            let _col_ty = read_ch_string(&mut self.reader, 4096).unwrap();
        }

        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 1).unwrap();
        self.writer.write_all(&[0u8]).unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        self.writer.write_all(&(-1i32).to_le_bytes()).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 4).unwrap();
        write_varint(&mut self.writer, 1).unwrap();

        write_ch_string(&mut self.writer, "trace_id").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, tid_hex).unwrap();

        write_ch_string(&mut self.writer, "span_id").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, sid_hex).unwrap();

        write_ch_string(&mut self.writer, "name").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, name).unwrap();

        write_ch_string(&mut self.writer, "input").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, input_json).unwrap();
        self.writer.flush().unwrap();

        self.send_empty_block();
        loop {
            match read_varint(&mut self.reader).expect("read insert ack") {
                3 => {
                    let _rows = read_varint(&mut self.reader).unwrap();
                    let _bytes = read_varint(&mut self.reader).unwrap();
                    let _total = read_varint(&mut self.reader).unwrap();
                }
                5 => break,
                2 => {
                    let mut cbuf = [0u8; 4];
                    self.reader.read_exact(&mut cbuf).unwrap();
                    let code = i32::from_le_bytes(cbuf);
                    let exc_name = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    let exc_msg = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    panic!("native insert failed with code {code} ({exc_name}): {exc_msg}");
                }
                other => panic!("unexpected native tcp packet {other}"),
            }
        }
    }
}

fn ch_json_row(tid_hex: &str, sid_hex: &str, name: &str, version: u64, is_deleted: u8) -> String {
    format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"{name}","_version":{version},"is_deleted":{is_deleted}}}"#
    )
}

#[test]
fn clickhouse_http_equal_version_two_requests_later_write_wins() {
    let dir = TempDirGuard::new("ch_http");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();
    let path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

    let (s1, r1) = http_post(
        &srv.addr,
        path,
        "text/plain",
        &format!("{}\n", ch_json_row(&tid_hex, &sid_hex, "ch_first", 7, 0)),
    );
    assert_http_ok(s1, &r1, "ch_http req 1");

    let (s2, r2) = http_post(
        &srv.addr,
        path,
        "text/plain",
        &format!("{}\n", ch_json_row(&tid_hex, &sid_hex, "ch_second", 7, 0)),
    );
    assert_http_ok(s2, &r2, "ch_http req 2");

    assert_across_storage_stages(&db, &tid, &["ch_second"], "clickhouse http equal version");

    // Also verify equal-version rewrite targeting an already-flushed segment row.
    let (s3, r3) = http_post(
        &srv.addr,
        path,
        "text/plain",
        &format!("{}\n", ch_json_row(&tid_hex, &sid_hex, "ch_third_after_flush", 7, 0)),
    );
    assert_http_ok(s3, &r3, "ch_http req 3 after flush");
    assert_across_storage_stages(
        &db,
        &tid,
        &["ch_third_after_flush"],
        "clickhouse http equal version after flush",
    );

    srv.stop();
    drop(db);

    let reopened = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    assert_eq!(
        query_span_names(&reopened, &tid),
        vec!["ch_third_after_flush".to_string()],
        "clickhouse http equal version must survive reopen"
    );
}

#[test]
fn rest_dedup_equal_version_two_requests_later_write_wins() {
    let dir = TempDirGuard::new("rest_dedup");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();
    let path = "/api/v1/spans/batch?dedup_span_id=1";

    let body1 = format!(
        r#"[{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"rest_first","_version":7,"is_deleted":0}}]"#
    );
    let (s1, r1) = http_post(&srv.addr, path, "application/json", &body1);
    assert_http_ok(s1, &r1, "rest dedup req 1");

    let body2 = format!(
        r#"[{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"rest_second","_version":7,"is_deleted":0}}]"#
    );
    let (s2, r2) = http_post(&srv.addr, path, "application/json", &body2);
    assert_http_ok(s2, &r2, "rest dedup req 2");

    assert_across_storage_stages(&db, &tid, &["rest_second"], "rest dedup equal version");
    srv.stop();
}

#[test]
fn clickhouse_native_tcp_equal_version_two_inserts_later_write_wins() {
    let dir = TempDirGuard::new("ch_native");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn tcp");
    let mut cli = NativeTcpClient::connect(handle.addr());

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();

    cli.insert_span_row(&tid_hex, &sid_hex, "nat_first", 7, false);
    cli.insert_span_row(&tid_hex, &sid_hex, "nat_second", 7, false);

    assert_across_storage_stages(
        &db,
        &tid,
        &["nat_second"],
        "clickhouse native tcp equal version",
    );
    handle.stop();
}

#[test]
fn clickhouse_http_same_batch_equal_version_control() {
    let dir = TempDirGuard::new("ch_same_batch");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();
    let path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

    let body = format!(
        "{}\n{}\n",
        ch_json_row(&tid_hex, &sid_hex, "first", 7, 0),
        ch_json_row(&tid_hex, &sid_hex, "second", 7, 0),
    );
    let (status, resp) = http_post(&srv.addr, path, "text/plain", &body);
    assert_http_ok(status, &resp, "ch_http same batch");

    assert_across_storage_stages(
        &db,
        &tid,
        &["second"],
        "clickhouse http same batch control",
    );
    srv.stop();
}

#[test]
fn otlp_two_requests_equal_version_control() {
    let dir = TempDirGuard::new("otlp_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();

    let otlp_body = |name: &str| {
        format!(
            r#"{{
              "resourceSpans": [{{
                "scopeSpans": [{{
                  "spans": [{{
                    "traceId": "{tid_hex}",
                    "spanId": "{sid_hex}",
                    "name": "{name}",
                    "startTimeUnixNano": "1770000000000000000",
                    "endTimeUnixNano": "1770000000001000000",
                    "attributes": [
                      {{"key": "_version", "value": {{"intValue": 7}}}},
                      {{"key": "is_deleted", "value": {{"intValue": 0}}}}
                    ]
                  }}]
                }}]
              }}]
            }}"#
        )
    };

    let (s1, r1) = http_post(&srv.addr, "/v1/traces", "application/json", &otlp_body("first"));
    assert_http_ok(s1, &r1, "otlp req 1");

    let (s2, r2) = http_post(&srv.addr, "/v1/traces", "application/json", &otlp_body("second"));
    assert_http_ok(s2, &r2, "otlp req 2");

    assert_across_storage_stages(&db, &tid, &["second"], "otlp two requests control");
    srv.stop();
}

#[test]
fn higher_version_v8_beats_v7_control() {
    let dir = TempDirGuard::new("v7_v8_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();
    let path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

    let (s1, r1) = http_post(
        &srv.addr,
        path,
        "text/plain",
        &format!("{}\n", ch_json_row(&tid_hex, &sid_hex, "v7", 7, 0)),
    );
    assert_http_ok(s1, &r1, "v7 req");

    let (s2, r2) = http_post(
        &srv.addr,
        path,
        "text/plain",
        &format!("{}\n", ch_json_row(&tid_hex, &sid_hex, "v8", 8, 0)),
    );
    assert_http_ok(s2, &r2, "v8 req");

    assert_across_storage_stages(&db, &tid, &["v8"], "v7 then v8 control");
    srv.stop();
}

#[test]
fn equal_version_tombstone_beats_live_in_both_orders_all_paths() {
    // 1. ClickHouse HTTP: live-then-tombstone AND tombstone-then-live at _version=7
    {
        let dir = TempDirGuard::new("tomb_ch_http");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
        let path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

        // Live then tombstone
        let tid_lt = TraceId::new_random();
        let sid_lt = SpanId::new_random();
        let (s1, r1) = http_post(
            &srv.addr,
            path,
            "text/plain",
            &format!("{}\n", ch_json_row(&tid_lt.to_hex(), &sid_lt.to_hex(), "live", 7, 0)),
        );
        assert_http_ok(s1, &r1, "ch_http live");
        let (s2, r2) = http_post(
            &srv.addr,
            path,
            "text/plain",
            &format!("{}\n", ch_json_row(&tid_lt.to_hex(), &sid_lt.to_hex(), "tomb", 7, 1)),
        );
        assert_http_ok(s2, &r2, "ch_http tomb after live");
        assert_across_storage_stages(&db, &tid_lt, &[], "ch_http live then tombstone");

        // Tombstone then live
        let tid_tl = TraceId::new_random();
        let sid_tl = SpanId::new_random();
        let (s3, r3) = http_post(
            &srv.addr,
            path,
            "text/plain",
            &format!("{}\n", ch_json_row(&tid_tl.to_hex(), &sid_tl.to_hex(), "tomb", 7, 1)),
        );
        assert_http_ok(s3, &r3, "ch_http tomb");
        let (s4, r4) = http_post(
            &srv.addr,
            path,
            "text/plain",
            &format!("{}\n", ch_json_row(&tid_tl.to_hex(), &sid_tl.to_hex(), "live", 7, 0)),
        );
        assert_http_ok(s4, &r4, "ch_http live after tomb");
        assert_across_storage_stages(&db, &tid_tl, &[], "ch_http tombstone then live");

        srv.stop();
    }

    // 2. REST ?dedup_span_id=1: live-then-tombstone AND tombstone-then-live at _version=7
    {
        let dir = TempDirGuard::new("tomb_rest");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
        let path = "/api/v1/spans/batch?dedup_span_id=1";

        let tid_lt = TraceId::new_random();
        let sid_lt = SpanId::new_random();
        let (s1, r1) = http_post(
            &srv.addr,
            path,
            "application/json",
            &format!("[{}]", ch_json_row(&tid_lt.to_hex(), &sid_lt.to_hex(), "live", 7, 0)),
        );
        assert_http_ok(s1, &r1, "rest live");
        let (s2, r2) = http_post(
            &srv.addr,
            path,
            "application/json",
            &format!("[{}]", ch_json_row(&tid_lt.to_hex(), &sid_lt.to_hex(), "tomb", 7, 1)),
        );
        assert_http_ok(s2, &r2, "rest tomb after live");
        assert_across_storage_stages(&db, &tid_lt, &[], "rest live then tombstone");

        let tid_tl = TraceId::new_random();
        let sid_tl = SpanId::new_random();
        let (s3, r3) = http_post(
            &srv.addr,
            path,
            "application/json",
            &format!("[{}]", ch_json_row(&tid_tl.to_hex(), &sid_tl.to_hex(), "tomb", 7, 1)),
        );
        assert_http_ok(s3, &r3, "rest tomb");
        let (s4, r4) = http_post(
            &srv.addr,
            path,
            "application/json",
            &format!("[{}]", ch_json_row(&tid_tl.to_hex(), &sid_tl.to_hex(), "live", 7, 0)),
        );
        assert_http_ok(s4, &r4, "rest live after tomb");
        assert_across_storage_stages(&db, &tid_tl, &[], "rest tombstone then live");

        srv.stop();
    }

    // 3. ClickHouse Native TCP: live-then-tombstone AND tombstone-then-live at _version=7
    {
        let dir = TempDirGuard::new("tomb_ch_native");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn tcp");
        let mut cli = NativeTcpClient::connect(handle.addr());

        let tid_lt = TraceId::new_random();
        let sid_lt = SpanId::new_random();
        cli.insert_span_row(&tid_lt.to_hex(), &sid_lt.to_hex(), "live", 7, false);
        cli.insert_span_row(&tid_lt.to_hex(), &sid_lt.to_hex(), "tomb", 7, true);
        assert_across_storage_stages(&db, &tid_lt, &[], "native tcp live then tombstone");

        let tid_tl = TraceId::new_random();
        let sid_tl = SpanId::new_random();
        cli.insert_span_row(&tid_tl.to_hex(), &sid_tl.to_hex(), "tomb", 7, true);
        cli.insert_span_row(&tid_tl.to_hex(), &sid_tl.to_hex(), "live", 7, false);
        assert_across_storage_stages(&db, &tid_tl, &[], "native tcp tombstone then live");

        handle.stop();
    }
}

fn ch_json_row_with_cost(
    tid_hex: &str,
    sid_hex: &str,
    name: &str,
    cost_usd: f64,
    version: u64,
    is_deleted: u8,
) -> String {
    format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"{name}","cost_usd":{cost_usd},"_version":{version},"is_deleted":{is_deleted}}}"#
    )
}

fn otlp_single_span_with_cost(
    tid_hex: &str,
    sid_hex: &str,
    name: &str,
    cost_usd: f64,
    version: u64,
    is_deleted: u8,
) -> String {
    format!(
        r#"{{
          "resourceSpans": [{{
            "scopeSpans": [{{
              "spans": [{{
                "traceId": "{tid_hex}",
                "spanId": "{sid_hex}",
                "name": "{name}",
                "startTimeUnixNano": "1770000000000000000",
                "endTimeUnixNano": "1770000000001000000",
                "attributes": [
                  {{"key": "gen_ai.usage.cost_usd", "value": {{"doubleValue": {cost_usd}}}}},
                  {{"key": "_version", "value": {{"intValue": {version}}}}},
                  {{"key": "is_deleted", "value": {{"intValue": {is_deleted}}}}}
                ]
              }}]
            }}]
          }}]
        }}"#
    )
}

fn query_grouped_name_cost(db: &TrajectDb, sql: &str) -> Vec<(String, u64, i64)> {
    let qr = db.query(sql).unwrap_or_else(|e| panic!("query failed ({sql}): {e}"));
    qr.rows
        .iter()
        .map(|r| {
            let name = r[0].as_str().unwrap_or_default().to_string();
            let cnt = r[1].as_u64().unwrap_or(0);
            let sum_cents = (r[2].as_f64().unwrap_or(0.0) * 100.0).round() as i64;
            (name, cnt, sum_cents)
        })
        .collect()
}

fn query_total_count_cost(db: &TrajectDb, sql: &str) -> (u64, i64) {
    let qr = db.query(sql).unwrap_or_else(|e| panic!("query failed ({sql}): {e}"));
    assert_eq!(qr.rows.len(), 1, "expected 1 total row for {sql}");
    let cnt = qr.rows[0][0].as_u64().unwrap_or(0);
    let sum_cents = (qr.rows[0][1].as_f64().unwrap_or(0.0) * 100.0).round() as i64;
    (cnt, sum_cents)
}

#[test]
fn mv_equal_version_and_higher_version_matches_no_mv_control_across_flush_optimize_restart() {
    let mv_dir = TempDirGuard::new("mv_parity_with_mv");
    let ctrl_dir = TempDirGuard::new("mv_parity_no_mv");

    let mv_db = TrajectDb::open(DbConfig::new(&mv_dir.0)).expect("open mv db");
    let ctrl_db = TrajectDb::open(DbConfig::new(&ctrl_dir.0)).expect("open ctrl db");

    mv_db
        .query(
            "CREATE MATERIALIZED VIEW mv_by_name ENGINE = AggregatingMergeTree() ORDER BY name \
             AS SELECT name, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY name",
        )
        .expect("create mv_by_name");

    let mv_srv = spawn_server(mv_db.clone(), "127.0.0.1:0", 2).expect("spawn mv http");
    let ctrl_srv = spawn_server(ctrl_db.clone(), "127.0.0.1:0", 2).expect("spawn ctrl http");

    let ch_path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";
    let send_both = |path: &str, ct: &str, body: &str, label: &str| {
        let (s1, r1) = http_post(&mv_srv.addr, path, ct, body);
        assert_http_ok(s1, &r1, &format!("mv {label}"));
        let (s2, r2) = http_post(&ctrl_srv.addr, path, ct, body);
        assert_http_ok(s2, &r2, &format!("ctrl {label}"));
    };

    // 1. ClickHouse HTTP equal-version rewrite (c_first 10.0 -> c_second 20.0 at _version=7).
    let tid_c = TraceId::new_random().to_hex();
    let sid_c = SpanId::new_random().to_hex();
    send_both(
        ch_path,
        "text/plain",
        &format!("{}\n", ch_json_row_with_cost(&tid_c, &sid_c, "c_first", 10.0, 7, 0)),
        "ch c_first",
    );
    send_both(
        ch_path,
        "text/plain",
        &format!("{}\n", ch_json_row_with_cost(&tid_c, &sid_c, "c_second", 20.0, 7, 0)),
        "ch c_second",
    );

    // 2. OTLP equal-version rewrite (j1 10.0 -> j2 20.0 at _version=7).
    let tid_j = TraceId::new_random().to_hex();
    let sid_j = SpanId::new_random().to_hex();
    send_both(
        "/v1/traces",
        "application/json",
        &otlp_single_span_with_cost(&tid_j, &sid_j, "j1", 10.0, 7, 0),
        "otlp j1",
    );
    send_both(
        "/v1/traces",
        "application/json",
        &otlp_single_span_with_cost(&tid_j, &sid_j, "j2", 20.0, 7, 0),
        "otlp j2",
    );

    // 3. Strictly higher version update (e_v1 10.0 at _version=1 -> e_v2 20.0 at _version=2).
    let tid_e = TraceId::new_random().to_hex();
    let sid_e = SpanId::new_random().to_hex();
    send_both(
        ch_path,
        "text/plain",
        &format!("{}\n", ch_json_row_with_cost(&tid_e, &sid_e, "e_v1", 10.0, 1, 0)),
        "ch e_v1",
    );
    send_both(
        ch_path,
        "text/plain",
        &format!("{}\n", ch_json_row_with_cost(&tid_e, &sid_e, "e_v2", 20.0, 2, 0)),
        "ch e_v2",
    );

    let expected_groups = vec![
        ("c_second".to_string(), 1u64, 2000i64),
        ("e_v2".to_string(), 1u64, 2000i64),
        ("j2".to_string(), 1u64, 2000i64),
    ];
    let expected_total = (3u64, 6000i64);

    let assert_stage = |mv_db: &TrajectDb, ctrl_db: &TrajectDb, stage: &str| {
        let grouped_sql = "SELECT name, count(), sum(cost_usd) FROM spans GROUP BY name ORDER BY name";
        let total_sql = "SELECT count(), sum(cost_usd) FROM spans";
        let mv_sql = "SELECT name, countMerge(c), sumMerge(s) FROM mv_by_name GROUP BY name ORDER BY name";

        let ctrl_groups = query_grouped_name_cost(ctrl_db, grouped_sql);
        let mv_ordinary_groups = query_grouped_name_cost(mv_db, grouped_sql);
        let mv_direct_groups = query_grouped_name_cost(mv_db, mv_sql);

        assert_eq!(ctrl_groups, expected_groups, "{stage}: no-MV control GROUP BY mismatch");
        assert_eq!(
            mv_ordinary_groups, ctrl_groups,
            "{stage}: ordinary GROUP BY with MV diverged from no-MV control"
        );
        assert_eq!(
            mv_direct_groups, expected_groups,
            "{stage}: direct mv_by_name contents diverged from winning rows"
        );

        let ctrl_total = query_total_count_cost(ctrl_db, total_sql);
        let mv_ordinary_total = query_total_count_cost(mv_db, total_sql);
        assert_eq!(ctrl_total, expected_total, "{stage}: no-MV control total mismatch");
        assert_eq!(
            mv_ordinary_total, ctrl_total,
            "{stage}: ordinary total with MV diverged from no-MV control"
        );
    };

    assert_stage(&mv_db, &ctrl_db, "memtable");

    mv_db.query("FLUSH").expect("mv FLUSH");
    ctrl_db.query("FLUSH").expect("ctrl FLUSH");
    assert_stage(&mv_db, &ctrl_db, "after FLUSH");

    mv_db.query("OPTIMIZE TABLE spans").expect("mv OPTIMIZE");
    ctrl_db.query("OPTIMIZE TABLE spans").expect("ctrl OPTIMIZE");
    assert_stage(&mv_db, &ctrl_db, "after OPTIMIZE TABLE spans");

    mv_db
        .query("OPTIMIZE TABLE spans FINAL")
        .expect("mv OPTIMIZE FINAL");
    ctrl_db
        .query("OPTIMIZE TABLE spans FINAL")
        .expect("ctrl OPTIMIZE FINAL");
    assert_stage(&mv_db, &ctrl_db, "after OPTIMIZE TABLE spans FINAL");

    mv_srv.stop();
    ctrl_srv.stop();
    drop(mv_db);
    drop(ctrl_db);

    let mv_reopened = TrajectDb::open(DbConfig::new(&mv_dir.0)).expect("reopen mv db");
    let ctrl_reopened = TrajectDb::open(DbConfig::new(&ctrl_dir.0)).expect("reopen ctrl db");
    assert_stage(&mv_reopened, &ctrl_reopened, "after restart");
}

#[test]
fn mv_transparent_rewrite_stays_valid_and_exact_on_equal_version_clickhouse_http() {
    let dir = TempDirGuard::new("mv_ch_http_rewrite");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE MATERIALIZED VIEW mv_by_name ENGINE = AggregatingMergeTree() ORDER BY name \
         AS SELECT name, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY name",
    )
    .expect("create mv_by_name");
    db.query(
        "CREATE MATERIALIZED VIEW mv_global ENGINE = AggregatingMergeTree() ORDER BY tuple() \
         AS SELECT countState() AS c, sumState(cost_usd) AS s FROM spans",
    )
    .expect("create mv_global");

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

    let tid_c = TraceId::new_random().to_hex();
    let sid_c = SpanId::new_random().to_hex();
    let tid_e = TraceId::new_random().to_hex();
    let sid_e = SpanId::new_random().to_hex();

    for (label, row) in [
        ("c_first", ch_json_row_with_cost(&tid_c, &sid_c, "c_first", 10.0, 7, 0)),
        ("c_second", ch_json_row_with_cost(&tid_c, &sid_c, "c_second", 25.0, 7, 0)),
        ("e_v1", ch_json_row_with_cost(&tid_e, &sid_e, "e_v1", 5.0, 1, 0)),
        ("e_v2", ch_json_row_with_cost(&tid_e, &sid_e, "e_v2", 15.0, 2, 0)),
    ] {
        let (st, resp) = http_post(&srv.addr, path, "text/plain", &format!("{row}\n"));
        assert_http_ok(st, &resp, label);
    }

    let check = |db: &TrajectDb, want_groups: &[(String, u64, i64)], want_total: (u64, i64), stage: &str| {
        assert!(
            db.mv_catalog().is_span_coverage_valid(),
            "{stage}: clean ClickHouse HTTP LWW path should preserve valid MV coverage"
        );
        let grouped_qr = db
            .query("SELECT name, count(), sum(cost_usd) FROM spans GROUP BY name ORDER BY name")
            .expect("ordinary GROUP BY");
        assert_eq!(
            grouped_qr
                .extra_json
                .as_ref()
                .and_then(|e| e.get("mv_rewrite"))
                .and_then(JsonValue::as_str),
            Some("mv_by_name"),
            "{stage}: transparent MV rewrite must actually engage (not fall back to base scan)"
        );
        assert_eq!(
            grouped_qr.segments_scanned, 0,
            "{stage}: transparent MV rewrite must scan 0 base segments"
        );
        let grouped_rows: Vec<(String, u64, i64)> = grouped_qr
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap_or_default().to_string(),
                    r[1].as_u64().unwrap_or(0),
                    (r[2].as_f64().unwrap_or(0.0) * 100.0).round() as i64,
                )
            })
            .collect();
        assert_eq!(
            grouped_rows,
            want_groups,
            "{stage}: ordinary GROUP BY mismatch"
        );
        assert_eq!(
            query_grouped_name_cost(
                db,
                "SELECT name, countMerge(c), sumMerge(s) FROM mv_by_name GROUP BY name ORDER BY name",
            ),
            want_groups,
            "{stage}: direct mv_by_name mismatch"
        );
        let total_qr = db
            .query("SELECT count(), sum(cost_usd) FROM spans")
            .expect("ordinary total");
        assert!(
            total_qr
                .extra_json
                .as_ref()
                .and_then(|e| e.get("mv_rewrite"))
                .and_then(JsonValue::as_str)
                .is_some(),
            "{stage}: transparent MV rewrite must engage for ordinary total query"
        );
        assert_eq!(total_qr.rows.len(), 1);
        assert_eq!(
            (
                total_qr.rows[0][0].as_u64().unwrap_or(0),
                (total_qr.rows[0][1].as_f64().unwrap_or(0.0) * 100.0).round() as i64,
            ),
            want_total,
            "{stage}: ordinary total mismatch"
        );
        assert_eq!(
            query_total_count_cost(db, "SELECT countMerge(c), sumMerge(s) FROM mv_global"),
            want_total,
            "{stage}: direct mv_global mismatch"
        );
    };

    let want_two = vec![
        ("c_second".to_string(), 1u64, 2500i64),
        ("e_v2".to_string(), 1u64, 1500i64),
    ];
    check(&db, &want_two, (2, 4000), "memtable");

    db.query("FLUSH").expect("FLUSH");
    check(&db, &want_two, (2, 4000), "after FLUSH");

    db.query("OPTIMIZE TABLE spans").expect("OPTIMIZE");
    check(&db, &want_two, (2, 4000), "after OPTIMIZE");

    // Equal-version tombstone must also retract cleanly from both grouped and global MVs.
    let (st, resp) = http_post(
        &srv.addr,
        path,
        "text/plain",
        &format!("{}\n", ch_json_row_with_cost(&tid_c, &sid_c, "c_tomb", 0.0, 7, 1)),
    );
    assert_http_ok(st, &resp, "c_tomb");
    let want_one = vec![("e_v2".to_string(), 1u64, 1500i64)];
    check(&db, &want_one, (1, 1500), "after equal-version tombstone");

    db.query("FLUSH").expect("FLUSH after tombstone");
    db.query("OPTIMIZE TABLE spans FINAL")
        .expect("OPTIMIZE FINAL after tombstone");
    srv.stop();
    drop(db);

    let reopened = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    check(&reopened, &want_one, (1, 1500), "after restart");
}

#[test]
fn mv_coverage_invalidated_for_unpopulated_nonempty_and_replicated_wal_spans() {
    // (a) Unpopulated MV created over non-empty `spans` must start with `coverage_valid = false`
    // so transparent rewrite can never trust a count-only match against missed history.
    {
        let dir = TempDirGuard::new("mv_unpopulated_nonempty");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
        let path = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let (st, resp) = http_post(
            &srv.addr,
            path,
            "text/plain",
            &format!("{}\n", ch_json_row_with_cost(&tid, &sid, "pre_existing", 12.0, 1, 0)),
        );
        assert_http_ok(st, &resp, "pre-existing span");

        db.query(
            "CREATE MATERIALIZED VIEW mv_late ENGINE = AggregatingMergeTree() ORDER BY name \
             AS SELECT name, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY name",
        )
        .expect("create unpopulated mv on non-empty spans");

        assert!(
            !db.mv_catalog().is_span_coverage_valid(),
            "unpopulated spans MV created over non-empty spans must not claim valid coverage"
        );
        assert_eq!(
            query_grouped_name_cost(
                &db,
                "SELECT name, count(), sum(cost_usd) FROM spans GROUP BY name ORDER BY name",
            ),
            vec![("pre_existing".to_string(), 1, 1200)],
        );
        srv.stop();
    }

    // (b) Replicated WAL span apply circumvention `on_spans_ingested`: follower must invalidate span MV
    // coverage so ordinary aggregates after OPTIMIZE never read an unobserved/stale MV.
    {
        let leader_dir = TempDirGuard::new("mv_wal_leader");
        let follower_dir = TempDirGuard::new("mv_wal_follower");
        let leader = TrajectDb::open(DbConfig::new(&leader_dir.0)).expect("open leader");
        let follower = TrajectDb::open(DbConfig::new(&follower_dir.0)).expect("open follower");

        follower
            .query(
                "CREATE MATERIALIZED VIEW mv_by_name ENGINE = AggregatingMergeTree() ORDER BY name \
                 AS SELECT name, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY name",
            )
            .expect("create follower mv");
        assert!(
            follower.mv_catalog().is_span_coverage_valid(),
            "empty follower MV starts with valid coverage"
        );

        let leader_srv = spawn_server(leader.clone(), "127.0.0.1:0", 2).expect("spawn leader http");
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let (s1, r1) = http_post(
            &leader_srv.addr,
            "/v1/traces",
            "application/json",
            &otlp_single_span_with_cost(&tid, &sid, "wal_first", 10.0, 7, 0),
        );
        assert_http_ok(s1, &r1, "leader wal_first");
        let (s2, r2) = http_post(
            &leader_srv.addr,
            "/v1/traces",
            "application/json",
            &otlp_single_span_with_cost(&tid, &sid, "wal_second", 30.0, 7, 0),
        );
        assert_http_ok(s2, &r2, "leader wal_second");

        let entries = leader.wal_entries_since(0, 1000).expect("read leader WAL");
        let applied = follower
            .apply_replicated_wal_entries(entries)
            .expect("apply replicated WAL");
        assert!(applied >= 2, "expected at least 2 replicated WAL entries, got {applied}");
        assert!(
            !follower.mv_catalog().is_span_coverage_valid(),
            "replicated WAL span apply must invalidate span MV coverage"
        );

        follower.query("FLUSH").expect("follower FLUSH");
        follower
            .query("OPTIMIZE TABLE spans")
            .expect("follower OPTIMIZE");
        let follower_qr = follower
            .query("SELECT name, count(), sum(cost_usd) FROM spans GROUP BY name ORDER BY name")
            .expect("follower ordinary GROUP BY");
        assert!(
            follower_qr
                .extra_json
                .as_ref()
                .and_then(|e| e.get("mv_rewrite"))
                .is_none(),
            "transparent MV rewrite must NOT engage after WAL replication invalidated coverage"
        );
        assert_eq!(
            query_grouped_name_cost(
                &follower,
                "SELECT name, count(), sum(cost_usd) FROM spans GROUP BY name ORDER BY name",
            ),
            vec![("wal_second".to_string(), 1, 3000)],
            "follower ordinary GROUP BY after WAL replication + OPTIMIZE must return winning row"
        );
        assert_eq!(
            query_total_count_cost(&follower, "SELECT count(), sum(cost_usd) FROM spans"),
            (1, 3000),
        );
        leader_srv.stop();
    }
}

#[test]
fn identical_equal_version_retry_is_noop_for_hll_rollups_non_retractable_mvs_and_backfill() {
    let dir = TempDirGuard::new("identical_retry_noop");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // Create BOTH an incremental MV with non-retractable aggregates (quantile/min/max/uniq)
    // AND a streaming rollup view with HLL (`UNIQ(user_id)`), MIN, MAX, COUNT, SUM.
    db.query(
        "CREATE MATERIALIZED VIEW mv_nonretract ENGINE = AggregatingMergeTree() ORDER BY model \
         AS SELECT model, countState() AS c, sumState(cost_usd) AS s, \
                   minState(cost_usd) AS mn, maxState(cost_usd) AS mx, \
                   uniqState(user_id) AS u, quantileState(0.5)(cost_usd) AS p50 \
         FROM spans GROUP BY model",
    )
    .expect("create mv_nonretract");
    db.query(
        "CREATE ROLLUP VIEW rv_hll BUCKET 60s GROUP BY model \
         METRICS COUNT, SUM(cost_usd), UNIQ(user_id), MIN(cost_usd), MAX(cost_usd)",
    )
    .expect("create rv_hll");

    let tid = TraceId::new_random();
    let s1_id = SpanId::new_random();
    let s2_id = SpanId::new_random();
    let s3_id = SpanId::new_random();
    let make_span = |sid: SpanId, name: &str, user: &str, cost: f64, out: &str, ver: i64| {
        let mut sp = Span {
            trace_id: tid,
            span_id: sid,
            model: "gpt-4o".into(),
            name: name.into(),
            user_id: user.into(),
            cost_usd: cost,
            output_text: out.into(),
            start_ns: 1_770_000_000_000_000_000,
            end_ns: 1_770_000_000_001_000_000,
            ..Span::default()
        };
        sp.attributes.insert("_version".into(), JsonValue::Int(ver));
        sp.attributes.insert("is_deleted".into(), JsonValue::Int(0));
        sp
    };

    let sp1 = make_span(s1_id, "low", "alice", 10.0, "payload-one", 7);
    let sp2 = make_span(s2_id, "mid", "bob", 100.0, "payload-two", 7);
    let sp3 = make_span(s3_id, "high", "carol", 200.0, "payload-three", 7);

    // Initial ingest via LWW path.
    assert_eq!(
        db.ingest_spans_lww(vec![sp1.clone(), sp2, sp3])
            .expect("initial lww ingest"),
        3
    );

    // Identical retries via rebalance/backfill (`ingest_spans_dedup`) AND `ingest_spans_lww`
    // in memtable AND after FLUSH (where stored row has interned `output_blob_ref`) MUST be
    // strict no-ops (0 applied mutations).
    assert!(
        db.ingest_spans_dedup(vec![sp1.clone()])
            .expect("memtable backfill retry")
            .is_empty(),
        "identical memtable retry via ingest_spans_dedup must be a no-op"
    );
    assert_eq!(
        db.ingest_spans_lww(vec![sp1.clone()])
            .expect("memtable lww retry"),
        0,
        "identical memtable retry via ingest_spans_lww must be a no-op"
    );

    db.query("FLUSH").expect("FLUSH");
    assert!(
        db.ingest_spans_dedup(vec![sp1.clone()])
            .expect("segment backfill retry")
            .is_empty(),
        "identical segment retry (with interned output_blob_ref) must be a no-op"
    );
    assert_eq!(
        db.ingest_spans_lww(vec![sp1.clone()])
            .expect("segment lww retry"),
        0,
        "identical segment retry via ingest_spans_lww must be a no-op"
    );

    // Direct `ingest_spans` / OTLP-style identical retries feed `mv_catalog` and `rollup_manager`
    // directly: 5 identical retries of `sp1` MUST stay strict no-ops on BOTH the HLL rollup
    // (stays readable & exact) AND the non-retractable MV (no DDSketch double-counting!).
    for _ in 0..5 {
        db.ingest_spans(vec![sp1.clone()])
            .expect("direct identical retry");
    }

    let rollup_qr = db
        .query("SELECT model, count, sum_cost_usd, uniq_user_id, min_cost_usd, max_cost_usd FROM rollup('rv_hll')")
        .expect("HLL rollup must stay readable after identical equal-version retries");
    assert_eq!(rollup_qr.rows.len(), 1);
    assert_eq!(rollup_qr.rows[0][0].as_str(), Some("gpt-4o"));
    assert_eq!(rollup_qr.rows[0][1].as_u64(), Some(3));
    assert!((rollup_qr.rows[0][2].as_f64().unwrap() - 310.0).abs() < 1e-9);
    assert_eq!(rollup_qr.rows[0][3].as_u64(), Some(3));
    assert!((rollup_qr.rows[0][4].as_f64().unwrap() - 10.0).abs() < 1e-9);
    assert!((rollup_qr.rows[0][5].as_f64().unwrap() - 200.0).abs() < 1e-9);

    let mv_qr = db
        .query(
            "SELECT model, countMerge(c), sumMerge(s), minMerge(mn), maxMerge(mx), \
                    uniqMerge(u), quantileMerge(0.5)(p50) \
             FROM mv_nonretract GROUP BY model",
        )
        .expect("query mv_nonretract");
    assert_eq!(mv_qr.rows.len(), 1);
    assert_eq!(mv_qr.rows[0][0].as_str(), Some("gpt-4o"));
    assert_eq!(mv_qr.rows[0][1].as_u64(), Some(3));
    assert!((mv_qr.rows[0][2].as_f64().unwrap() - 310.0).abs() < 1e-9);
    assert!((mv_qr.rows[0][3].as_f64().unwrap() - 10.0).abs() < 1e-9);
    assert!((mv_qr.rows[0][4].as_f64().unwrap() - 200.0).abs() < 1e-9);
    assert_eq!(mv_qr.rows[0][5].as_u64(), Some(3));
    let p50 = mv_qr.rows[0][6].as_f64().unwrap();
    assert!(
        p50 > 80.0 && p50 < 120.0,
        "identical retries must not double-count quantile sketch (got p50={p50})"
    );

    // A genuinely changed equal-version write (only `output_text` changed on a flushed row)
    // MUST NOT be treated as a no-op: it replaces the stored span.
    let sp1_changed = make_span(s1_id, "low", "alice", 10.0, "payload-one-updated", 7);
    assert_eq!(
        db.ingest_spans_lww(vec![sp1_changed])
            .expect("changed equal-version payload rewrite"),
        1
    );
    let spans = db
        .get_trace_spans_hydrated(&tid)
        .expect("get_trace_spans_hydrated");
    let updated = spans.iter().find(|s| s.span_id == s1_id).expect("s1 present");
    assert_eq!(updated.output_text, "payload-one-updated");
    let sql_out = db
        .query(&format!(
            "SELECT output_text FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
            tid.to_hex(),
            s1_id.to_hex()
        ))
        .expect("query updated output_text");
    assert_eq!(sql_out.rows.len(), 1);
    assert_eq!(sql_out.rows[0][0].as_str(), Some("payload-one-updated"));
}

#[test]
fn sql_insert_and_native_tcp_preserve_large_mixed_input_and_openai_tool_calls() {
    let dir = TempDirGuard::new("sql_tcp_mixed_input");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let tcp_srv =
        spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn native tcp");

    let pad_2100 = "m".repeat(2100);
    let mixed_input = format!(
        r#"[{{"role":"user","content":"{pad_2100}"}},{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_1","type":"function","function":{{"name":"get_weather","arguments":"{{\"city\":\"Paris\"}}"}}}}]}},{{"type":"function_call","call_id":"c1","name":"get_weather","arguments":"{{}}"}},{{"type":"function_call_output","call_id":"c1","output":"18C"}}]"#
    );
    assert!(mixed_input.len() >= 2048);

    // 1. SQL INSERT INTO spans
    let tid_sql = TraceId::new_random();
    let sid_sql = SpanId::new_random();
    let sql_escaped = mixed_input.replace('\'', "''");
    db.query(&format!(
        "INSERT INTO spans (trace_id, span_id, name, input_text) VALUES ('{}', '{}', 'sql_mixed', '{sql_escaped}')",
        tid_sql.to_hex(),
        sid_sql.to_hex()
    ))
    .expect("SQL INSERT INTO spans");

    // 2. ClickHouse Native TCP INSERT INTO spans
    let tid_tcp = TraceId::new_random();
    let sid_tcp = SpanId::new_random();
    let tcp_addr: SocketAddr = tcp_srv.addr;
    let mut client = NativeTcpClient::connect(tcp_addr);
    client.insert_span_row_with_input(
        &tid_tcp.to_hex(),
        &sid_tcp.to_hex(),
        "tcp_mixed",
        &mixed_input,
    );

    for (label, tid) in [("sql_insert", &tid_sql), ("native_tcp", &tid_tcp)] {
        let spans = db
            .get_trace_spans_hydrated(tid)
            .unwrap_or_else(|e| panic!("{label}: get_trace_spans_hydrated failed: {e}"));
        assert_eq!(spans.len(), 1, "{label}: expected 1 span");
        let sp = &spans[0];
        let raw_attr = sp
            .attributes
            .get("input")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("{label}: attributes.input missing on large mixed input"));
        assert!(
            raw_attr.contains("get_weather") && raw_attr.contains("18C"),
            "{label}: attributes.input lost mixed items: {raw_attr}"
        );
        assert_eq!(sp.input_messages.len(), 2, "{label}: expected 2 parsed messages");
        assert_eq!(
            sp.input_messages[1].tool_calls.len(),
            1,
            "{label}: nested OpenAI tool_calls lost"
        );
        assert_eq!(sp.input_messages[1].tool_calls[0].id, "call_1", "{label}");
        assert_eq!(
            sp.input_messages[1].tool_calls[0].name, "get_weather",
            "{label}"
        );
        assert_eq!(
            sp.input_messages[1].tool_calls[0].arguments,
            r#"{"city":"Paris"}"#,
            "{label}"
        );
        let qr = db
            .query(&format!(
                "SELECT input_text FROM spans WHERE trace_id = '{}'",
                tid.to_hex()
            ))
            .expect("query input_text");
        let txt = qr.rows[0][0].as_str().unwrap_or("");
        assert!(
            txt.contains("get_weather") && txt.contains("18C"),
            "{label}: SQL input_text lost mixed items"
        );
    }

    tcp_srv.stop();
}
