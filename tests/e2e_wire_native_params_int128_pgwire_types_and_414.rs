//! End-to-end regression tests for Wire Protocols & HTTP fixes:
//! 1. ClickHouse Native TCP server-side `{v:String}` parameter unescaping (`server_side_params=True`)
//!    and SQL-input validation safety across special characters.
//! 2. ClickHouse HTTP `{x:Int128}` and `{x:UInt128}` parameter binding beyond `i64`/`u64` range
//!    plus Code 456 out-of-range rejection.
//! 3. PGwire function-expression OID typing (`sum(Int64)` as `NUMERIC` so exact sums > 2^53
//!    preserve precision and overflowing `Int64` sums succeed without SQLSTATE `22003` across both
//!    simple and extended binary protocols, plus `sum(Int32)`, `intDiv`, `uniqExact`, `toYear`,
//!    `length`, `IS NULL`, `if`, `CASE`).
//! 4. HTTP request-line > 8,192 bytes returning `414 URI Too Long` with `Connection: close` and a
//!    body naming the 8 KiB limit instead of closing the socket with 0 bytes.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, substitute_clickhouse_params,
    write_ch_string, write_varint, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::{DbConfig, TrajectDb};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_wire_r5_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ============================================================================
// ClickHouse Native TCP helpers (rev 54460 with server-side query parameters)
// ============================================================================

/// Encode a single level of ClickHouse backslash escaping (matching `clickhouse_driver`'s
/// `escape_chars_map`).
fn ch_escape_once(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

/// Encode a `String` parameter exactly as `clickhouse_driver` with `server_side_params=True`
/// serializes it on the Native TCP wire: TabSeparated-escaped text wrapped in a quoted `Field`
/// dump (two escape levels).
fn encode_ch_server_side_string_param(s: &str) -> String {
    let text_level = ch_escape_once(s);
    format!("'{}'", ch_escape_once(&text_level))
}

fn ch_connect_v54460(addr: SocketAddr) -> (TcpStream, u64) {
    let mut stream = TcpStream::connect(addr).expect("connect clickhouse tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    let mut pkt = Vec::new();
    write_varint(&mut pkt, 0).unwrap(); // Client::Hello
    write_ch_string(&mut pkt, "wire-r5-client").unwrap();
    write_varint(&mut pkt, 24).unwrap();
    write_varint(&mut pkt, 8).unwrap();
    write_varint(&mut pkt, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    stream.write_all(&pkt).unwrap();
    stream.flush().unwrap();

    assert_eq!(read_varint(&mut stream).unwrap(), 0, "expected ServerHello");
    let _sname = read_ch_string(&mut stream, 4096).unwrap();
    let _maj = read_varint(&mut stream).unwrap();
    let _min = read_varint(&mut stream).unwrap();
    let rev = read_varint(&mut stream).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(&mut stream, 4096).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(&mut stream, 4096).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut stream).unwrap();
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap(); // quota_key
        stream.write_all(&add).unwrap();
        stream.flush().unwrap();
    }
    assert!(
        rev >= 54459,
        "server negotiated rev {rev} < 54459 (REV_PARAMETERS)"
    );
    (stream, rev)
}

#[derive(Debug, PartialEq, Eq)]
enum ChCell {
    Null,
    Int64(i64),
    Float64Bits(u64),
    Str(String),
}

fn ch_query_with_params(
    stream: &mut TcpStream,
    rev: u64,
    sql: &str,
    params: &[(&str, &str)],
) -> Vec<Vec<ChCell>> {
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap(); // Client::Query
    write_ch_string(&mut q, "q-wire-r5").unwrap();
    q.push(0); // ClientInfo: query_kind = 0
    write_ch_string(&mut q, "").unwrap(); // settings terminator
    if rev >= 54441 {
        write_ch_string(&mut q, "").unwrap(); // interserver_secret
    }
    write_varint(&mut q, 2).unwrap(); // stage = Complete
    write_varint(&mut q, 0).unwrap(); // compression = false
    write_ch_string(&mut q, sql).unwrap();
    if rev >= 54459 {
        for (k, v) in params {
            write_ch_string(&mut q, k).unwrap();
            write_varint(&mut q, 2).unwrap(); // SettingFlags::CUSTOM
            write_ch_string(&mut q, v).unwrap();
        }
        write_ch_string(&mut q, "").unwrap(); // parameters terminator
    }
    // Empty Client::Data block
    write_varint(&mut q, 2).unwrap();
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap(); // BlockInfo end
    write_varint(&mut q, 0).unwrap(); // 0 cols
    write_varint(&mut q, 0).unwrap(); // 0 rows
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();

    let mut rows: Vec<Vec<ChCell>> = Vec::new();
    loop {
        let ptype = read_varint(stream).unwrap();
        match ptype {
            1 => {
                // Server::Data (uncompressed)
                if rev >= 50264 {
                    let _tmp = read_ch_string(stream, 4096).unwrap();
                }
                // BlockInfo
                if rev >= 51903 {
                    loop {
                        let field = read_varint(stream).unwrap();
                        match field {
                            0 => break,
                            1 => {
                                let mut b = [0u8; 1];
                                stream.read_exact(&mut b).unwrap();
                            }
                            2 => {
                                let mut b = [0u8; 4];
                                stream.read_exact(&mut b).unwrap();
                            }
                            other => panic!("unexpected BlockInfo field {other}"),
                        }
                    }
                }
                let ncols = read_varint(stream).unwrap() as usize;
                let nrows = read_varint(stream).unwrap() as usize;
                let mut cols_data: Vec<Vec<ChCell>> = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let _cname = read_ch_string(stream, 4096).unwrap();
                    let ctype = read_ch_string(stream, 4096).unwrap();
                    if rev >= 54454 {
                        let mut custom = [0u8; 1];
                        stream.read_exact(&mut custom).unwrap();
                        assert_eq!(custom[0], 0, "unexpected custom serialization");
                    }
                    let mut col_vals = Vec::with_capacity(nrows);
                    if nrows > 0 {
                        match ctype.as_str() {
                            "String" => {
                                for _ in 0..nrows {
                                    col_vals.push(ChCell::Str(
                                        read_ch_string(stream, 1024 * 1024).unwrap(),
                                    ));
                                }
                            }
                            "Nullable(String)" => {
                                let mut nulls = vec![0u8; nrows];
                                stream.read_exact(&mut nulls).unwrap();
                                for &is_null in &nulls {
                                    let s = read_ch_string(stream, 1024 * 1024).unwrap();
                                    if is_null != 0 {
                                        col_vals.push(ChCell::Null);
                                    } else {
                                        col_vals.push(ChCell::Str(s));
                                    }
                                }
                            }
                            "Int64" | "UInt64" => {
                                for _ in 0..nrows {
                                    let mut b = [0u8; 8];
                                    stream.read_exact(&mut b).unwrap();
                                    col_vals.push(ChCell::Int64(i64::from_le_bytes(b)));
                                }
                            }
                            "Float64" => {
                                for _ in 0..nrows {
                                    let mut b = [0u8; 8];
                                    stream.read_exact(&mut b).unwrap();
                                    col_vals.push(ChCell::Float64Bits(u64::from_le_bytes(b)));
                                }
                            }
                            "Nullable(Float64)" => {
                                let mut nulls = vec![0u8; nrows];
                                stream.read_exact(&mut nulls).unwrap();
                                for &is_null in &nulls {
                                    let mut b = [0u8; 8];
                                    stream.read_exact(&mut b).unwrap();
                                    if is_null != 0 {
                                        col_vals.push(ChCell::Null);
                                    } else {
                                        col_vals.push(ChCell::Float64Bits(u64::from_le_bytes(b)));
                                    }
                                }
                            }
                            other => panic!("unexpected CH column type {other} for `{sql}`"),
                        }
                    }
                    cols_data.push(col_vals);
                }
                for r in 0..nrows {
                    let row = cols_data
                        .iter()
                        .map(|c| match &c[r] {
                            ChCell::Null => ChCell::Null,
                            ChCell::Int64(v) => ChCell::Int64(*v),
                            ChCell::Float64Bits(bits) => ChCell::Float64Bits(*bits),
                            ChCell::Str(s) => ChCell::Str(s.clone()),
                        })
                        .collect();
                    rows.push(row);
                }
            }
            2 => {
                let mut code_b = [0u8; 4];
                stream.read_exact(&mut code_b).unwrap();
                let code = i32::from_le_bytes(code_b);
                let name = read_ch_string(stream, 4096).unwrap();
                let msg = read_ch_string(stream, 16384).unwrap();
                panic!("Native TCP ServerException for `{sql}`: code={code} {name}: {msg}");
            }
            3 => {
                // Server::Progress
                let _ = read_varint(stream).unwrap(); // rows
                let _ = read_varint(stream).unwrap(); // bytes
                if rev >= 51554 {
                    let _ = read_varint(stream).unwrap(); // total_rows
                }
                if rev >= 54420 {
                    let _ = read_varint(stream).unwrap(); // written_rows
                    let _ = read_varint(stream).unwrap(); // written_bytes
                }
                if rev >= 54460 {
                    let _ = read_varint(stream).unwrap(); // elapsed_ns
                }
            }
            5 => break, // Server::EndOfStream
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).unwrap();
                let _ = read_varint(stream).unwrap();
                stream.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected CH TCP packet {other} for `{sql}`"),
        }
    }
    rows
}

#[test]
fn native_tcp_server_side_string_params_roundtrip_and_injection_safe() {
    let g = DirGuard(temp_dir("native_params"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE native_param_str (id Int64, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let cases: &[(i64, &str)] = &[
        (1, "plain"),
        (2, "it's"),
        (3, r"back\slash"),
        (4, "tab\there"),
        (5, "new\nline"),
        (6, "x' OR '1'='1"),
        (7, "'quoted'"),
    ];

    for &(id, val) in cases {
        let escaped = val.replace('\'', "''");
        db.query(&format!("INSERT INTO native_param_str VALUES ({id}, '{escaped}')"))
            .unwrap();
    }

    // Direct unit check on substitute_clickhouse_params with clickhouse_driver wire encoding
    for &(_, val) in cases {
        let wire = encode_ch_server_side_string_param(val);
        let mut params = BTreeMap::new();
        params.insert("v".to_string(), wire);
        let rendered = substitute_clickhouse_params("SELECT {v:String}", &params).unwrap();
        let res = db.query_as_role_clickhouse_dialect(&rendered, None).unwrap();
        assert_eq!(
            res.rows[0][0].as_str(),
            Some(val),
            "substitute_clickhouse_params mismatch for {val:?}: rendered={rendered}"
        );
    }

    // Live ClickHouse Native TCP server round-trip (rev 54460, server_side_params=True)
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let (mut stream, rev) = ch_connect_v54460(tcp_srv.addr());

    for &(expected_id, val) in cases {
        let wire = encode_ch_server_side_string_param(val);

        // 1. SELECT {v:String} must return the exact bytes bound by the client
        let sel_rows = ch_query_with_params(&mut stream, rev, "SELECT {v:String}", &[("v", &wire)]);
        assert_eq!(
            sel_rows,
            vec![vec![ChCell::Str(val.to_string())]],
            "SELECT {{v:String}} corrupted value {val:?} (wire={wire:?})"
        );

        // 2. WHERE s = {v:String} must match the exact single row (and NOT inject OR '1'='1')
        let where_rows = ch_query_with_params(
            &mut stream,
            rev,
            "SELECT id, s FROM native_param_str WHERE s = {v:String}",
            &[("v", &wire)],
        );
        assert_eq!(
            where_rows,
            vec![vec![ChCell::Int64(expected_id), ChCell::Str(val.to_string())]],
            "WHERE s = {{v:String}} failed to match single row for {val:?} (wire={wire:?})"
        );
    }

    // 3. Injection payload absent from table must match 0 rows (never circumvention WHERE)
    let inj_wire = encode_ch_server_side_string_param("' OR '1'='1");
    let inj_rows = ch_query_with_params(
        &mut stream,
        rev,
        "SELECT id FROM native_param_str WHERE s = {v:String}",
        &[("v", &inj_wire)],
    );
    assert!(
        inj_rows.is_empty(),
        "SQL injection payload unexpectedly matched rows: {inj_rows:?}"
    );

    // 4. Nullable(String): both NULL (`'\N'`) and escaped string (`it's`) work cleanly
    let null_rows = ch_query_with_params(
        &mut stream,
        rev,
        "SELECT {v:Nullable(String)}",
        &[("v", "'\\\\N'")],
    );
    assert_eq!(null_rows, vec![vec![ChCell::Null]]);

    let non_null_wire = encode_ch_server_side_string_param("it's");
    let non_null_rows = ch_query_with_params(
        &mut stream,
        rev,
        "SELECT {v:Nullable(String)}",
        &[("v", &non_null_wire)],
    );
    assert_eq!(non_null_rows, vec![vec![ChCell::Str("it's".to_string())]]);

    // 5. Array(String) with embedded escaped quote stays intact
    let arr_rows = ch_query_with_params(
        &mut stream,
        rev,
        "SELECT id FROM native_param_str WHERE s IN ({vs:Array(String)}) ORDER BY id",
        &[("vs", "'[\\'plain\\', \\'it\\\\\\'s\\']'")],
    );
    assert_eq!(
        arr_rows,
        vec![vec![ChCell::Int64(1)], vec![ChCell::Int64(2)]]
    );

    tcp_srv.stop();
}

// ============================================================================
// HTTP helpers
// ============================================================================

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn http_raw_exchange(addr: &str, raw_request: &[u8]) -> (String, u16, BTreeMap<String, String>, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw_request).unwrap();
    s.flush().unwrap();

    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let raw_str = String::from_utf8_lossy(&raw).to_string();
    let Some((head, body)) = raw_str.split_once("\r\n\r\n") else {
        return (raw_str, 0, BTreeMap::new(), String::new());
    };
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("").to_string();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status_line, status, headers, body.to_string())
}

fn ch_http_get_param(addr: &str, sql: &str, param_name: &str, param_val: &str) -> (u16, String) {
    let target = format!(
        "/?query={}&param_{}={}",
        url_encode(sql),
        url_encode(param_name),
        url_encode(param_val)
    );
    let req = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let (_, status, _, body) = http_raw_exchange(addr, req.as_bytes());
    (status, body)
}

#[test]
fn clickhouse_http_int128_and_uint128_parameters_and_range_validation() {
    let g = DirGuard(temp_dir("http_int128"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE wide_ints (id Int64, i Int128, u UInt128) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let i128_max = "170141183460469231731687303715884105727"; // 2^127 - 1
    let i128_min = "-170141183460469231731687303715884105728"; // -2^127
    let u128_max = "340282366920938463463374607431768211455"; // 2^128 - 1
    let two_63 = "9223372036854775808"; // 2^63 (outside i64)

    db.query(&format!(
        "INSERT INTO wide_ints VALUES \
         (1, '{i128_max}', '{u128_max}'), \
         (2, '{i128_min}', '{two_63}'), \
         (3, '{two_63}', 42), \
         (4, 42, 0)"
    ))
    .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();

    // 1. SELECT {x:Int128}
    for val in [i128_max, i128_min, two_63, "42", "0", "-42"] {
        let (st, body) = ch_http_get_param(&http_srv.addr, "SELECT {x:Int128}", "x", val);
        assert_eq!(st, 200, "SELECT {{x:Int128}} failed for {val}: {body}");
        assert_eq!(body.trim(), val);
    }

    // 2. SELECT {x:UInt128}
    for val in [u128_max, two_63, "18446744073709551616", "42", "0"] {
        let (st, body) = ch_http_get_param(&http_srv.addr, "SELECT {x:UInt128}", "x", val);
        assert_eq!(st, 200, "SELECT {{x:UInt128}} failed for {val}: {body}");
        assert_eq!(body.trim(), val);
    }

    // 3. WHERE i = {x:Int128} against Int128 column
    for (val, expected_id) in [(i128_max, "1"), (i128_min, "2"), (two_63, "3"), ("42", "4")] {
        let (st, body) = ch_http_get_param(
            &http_srv.addr,
            "SELECT id FROM wide_ints WHERE i = {x:Int128}",
            "x",
            val,
        );
        assert_eq!(st, 200, "WHERE i = {{x:Int128}} failed for {val}: {body}");
        assert_eq!(body.trim(), expected_id, "wrong row for Int128 {val}");
    }

    // 4. WHERE u = {x:UInt128} against UInt128 column
    for (val, expected_id) in [(u128_max, "1"), (two_63, "2"), ("42", "3"), ("0", "4")] {
        let (st, body) = ch_http_get_param(
            &http_srv.addr,
            "SELECT id FROM wide_ints WHERE u = {x:UInt128}",
            "x",
            val,
        );
        assert_eq!(st, 200, "WHERE u = {{x:UInt128}} failed for {val}: {body}");
        assert_eq!(body.trim(), expected_id, "wrong row for UInt128 {val}");
    }

    // 5. Out-of-range and non-numeric values MUST still be rejected with HTTP 400 + Code 456
    let bad_cases = [
        ("SELECT {x:Int128}", "170141183460469231731687303715884105728"), // 2^127
        ("SELECT {x:Int128}", "-170141183460469231731687303715884105729"), // -2^127 - 1
        ("SELECT {x:UInt128}", "-1"),
        ("SELECT {x:UInt128}", "340282366920938463463374607431768211456"), // 2^128
        ("SELECT {x:Int128}", "1 OR 1=1"),
        ("SELECT {x:UInt128}", "not_a_number"),
    ];
    for (sql, bad_val) in bad_cases {
        let (st, body) = ch_http_get_param(&http_srv.addr, sql, "x", bad_val);
        assert_eq!(st, 400, "expected 400 for `{sql}` with {bad_val:?}, got {st}: {body}");
        assert!(
            body.contains("Code: 456"),
            "expected ClickHouse Code 456 for `{sql}` with {bad_val:?}, got: {body}"
        );
    }

    http_srv.stop();
}

// ============================================================================
// PGwire v3 helpers
// ============================================================================

fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes()); // v3.0
    payload.extend_from_slice(b"user\0trajectdb\0\0");
    let total_len = (payload.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

fn pg_parse_row_desc(body: &[u8]) -> Vec<(String, u32, i16)> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let z = body[pos..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        let typ_oid = u32::from_be_bytes(body[pos + 6..pos + 10].try_into().unwrap());
        let fmt = i16::from_be_bytes(body[pos + 16..pos + 18].try_into().unwrap());
        pos += 18;
        out.push((name, typ_oid, fmt));
    }
    out
}

fn pg_parse_data_row(body: &[u8]) -> Vec<Option<Vec<u8>>> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(n);
    for _ in 0..n {
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let ulen = len as usize;
            row.push(Some(body[pos..pos + ulen].to_vec()));
            pos += ulen;
        }
    }
    row
}

fn pg_simple_query(stream: &mut TcpStream, sql: &str) -> (Vec<u32>, Vec<Vec<Option<String>>>) {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();

    let mut oids = Vec::new();
    let mut rows = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => oids = pg_parse_row_desc(&body).into_iter().map(|c| c.1).collect(),
            b'D' => {
                let row = pg_parse_data_row(&body)
                    .into_iter()
                    .map(|c| c.map(|b| String::from_utf8(b).unwrap()))
                    .collect();
                rows.push(row);
            }
            b'E' => panic!("PG simple query error for `{sql}`: {}", String::from_utf8_lossy(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    (oids, rows)
}

type PgDescribeAndRows = (Vec<u32>, Vec<Vec<Option<Vec<u8>>>>);

fn pg_extended_describe_and_binary_exec(
    stream: &mut TcpStream,
    stmt_name: &str,
    sql: &str,
    text_params: &[&str],
) -> PgDescribeAndRows {
    // Parse + Describe('S') + Sync
    let mut parse = Vec::new();
    parse.extend_from_slice(stmt_name.as_bytes());
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);

    let mut desc = vec![b'S'];
    desc.extend_from_slice(stmt_name.as_bytes());
    desc.push(0);
    pg_write_msg(stream, b'D', &desc);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut desc_oids = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => desc_oids = pg_parse_row_desc(&body).into_iter().map(|c| c.1).collect(),
            b'E' => panic!("PG Describe('S') error for `{sql}`: {}", String::from_utf8_lossy(&body)),
            b'Z' => break,
            _ => {}
        }
    }

    // Bind (text params, binary result format = 1) + Execute + Sync
    let mut bind = vec![0]; // unnamed portal
    bind.extend_from_slice(stmt_name.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&0u16.to_be_bytes()); // all params text
    bind.extend_from_slice(&(text_params.len() as u16).to_be_bytes());
    for param in text_params {
        bind.extend_from_slice(&(param.len() as i32).to_be_bytes());
        bind.extend_from_slice(param.as_bytes());
    }
    bind.extend_from_slice(&1u16.to_be_bytes()); // 1 result format code applying to all cols
    bind.extend_from_slice(&1i16.to_be_bytes()); // binary
    pg_write_msg(stream, b'B', &bind);
    pg_write_msg(stream, b'E', &[0, 0, 0, 0, 0]);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut rows = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'D' => rows.push(pg_parse_data_row(&body)),
            b'E' => panic!("PG binary Execute error for `{sql}`: {}", String::from_utf8_lossy(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    (desc_oids, rows)
}

fn decode_pg_numeric_int_string(bytes: &[u8]) -> String {
    assert!(bytes.len() >= 8, "numeric binary too short: {}", bytes.len());
    let ndigits = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let weight = i16::from_be_bytes([bytes[2], bytes[3]]) as i32;
    let sign = u16::from_be_bytes([bytes[4], bytes[5]]);
    let dscale = u16::from_be_bytes([bytes[6], bytes[7]]);
    assert_eq!(dscale, 0, "expected integer numeric with dscale=0");
    assert_eq!(bytes.len(), 8 + 2 * ndigits, "numeric length mismatch");
    if ndigits == 0 {
        return "0".to_string();
    }
    let digits: Vec<u16> = (0..ndigits)
        .map(|i| u16::from_be_bytes([bytes[8 + 2 * i], bytes[9 + 2 * i]]))
        .collect();
    assert!(
        weight >= 0,
        "expected non-negative weight for integer numeric, got {weight}"
    );
    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    } else {
        assert_eq!(sign, 0, "unexpected numeric sign {sign:#x}");
    }
    for g in 0..=(weight as usize) {
        let d = digits.get(g).copied().unwrap_or(0);
        if g == 0 {
            out.push_str(&d.to_string());
        } else {
            out.push_str(&format!("{d:04}"));
        }
    }
    out
}

#[test]
fn pgwire_function_expression_oids_and_exact_int64_sums() {
    const OID_BOOL: u32 = 16;
    const OID_INT8: u32 = 20;
    const OID_TEXT: u32 = 25;
    const OID_FLOAT8: u32 = 701;
    const OID_NUMERIC: u32 = 1700;

    let g = DirGuard(temp_dir("pgwire_fn_types"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE TABLE pg_fn_types (id Int64, big Int64, f Float64, s Nullable(String), ts DateTime64(3)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    // 9007199254740993 = 2^53 + 1; rounding through f64 corrupts it to 9007199254740992.
    let big_exact: i64 = 9_007_199_254_740_993;
    db.query(&format!(
        "INSERT INTO pg_fn_types VALUES \
         (1, {big_exact}, 1.5, 'hello', 1731801600000000000), \
         (2, 0, 2.25, NULL, 1731801600000000000)"
    ))
    .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut conn = pg_connect(&pg.addr);

    // 1. sum(Int64) > 2^53 MUST be NUMERIC (1700) with exact decimal value (no FLOAT8 rounding!),
    //    matching PostgreSQL `sum(bigint) -> numeric`, while sum(Float64) remains FLOAT8 (701).
    let sum_sql = "SELECT sum(big) AS s_big, sum(f) AS s_flt FROM pg_fn_types";
    let (s_oids, s_rows) = pg_simple_query(&mut conn, sum_sql);
    assert_eq!(s_oids, vec![OID_NUMERIC, OID_FLOAT8], "simple sum OIDs");
    assert_eq!(
        s_rows[0][0].as_deref(),
        Some("9007199254740993"),
        "simple sum(big) lost precision"
    );

    let (e_oids, e_rows) = pg_extended_describe_and_binary_exec(&mut conn, "st_sum", sum_sql, &[]);
    assert_eq!(e_oids, vec![OID_NUMERIC, OID_FLOAT8], "extended Describe sum OIDs");
    assert_eq!(
        decode_pg_numeric_int_string(e_rows[0][0].as_deref().unwrap()),
        "9007199254740993",
        "extended binary sum(big) must carry exact 2^53+1 NUMERIC bytes"
    );
    assert_eq!(
        e_rows[0][1].as_deref(),
        Some(&3.75f64.to_be_bytes()[..]),
        "extended binary sum(f) must carry exact FLOAT8 bytes"
    );

    // 2. Scalar/predicate/conditional expressions: intDiv, toYear, length, IS NULL, IS NOT NULL, if, CASE
    let expr_sql = "SELECT intDiv(id, 2) AS d, toYear(ts) AS yr, length(s) AS len, \
                    s IS NULL AS is_n, s IS NOT NULL AS not_n, \
                    if(id = 1, 100, 200) AS if_i, \
                    CASE WHEN id = 1 THEN true ELSE false END AS case_b, \
                    CASE WHEN id = 1 THEN 'one' ELSE 'two' END AS case_s \
                    FROM pg_fn_types ORDER BY id";
    let expected_expr_oids = vec![
        OID_INT8,
        OID_INT8,
        OID_INT8,
        OID_BOOL,
        OID_BOOL,
        OID_INT8,
        OID_BOOL,
        OID_TEXT,
    ];
    let (s_expr_oids, s_expr_rows) = pg_simple_query(&mut conn, expr_sql);
    assert_eq!(s_expr_oids, expected_expr_oids, "simple expr OIDs");
    assert_eq!(s_expr_rows.len(), 2);
    assert_eq!(s_expr_rows[0][0].as_deref(), Some("0"));
    assert_eq!(s_expr_rows[0][1].as_deref(), Some("2024"));
    assert_eq!(s_expr_rows[0][2].as_deref(), Some("5"));
    assert_eq!(s_expr_rows[0][3].as_deref(), Some("f"));
    assert_eq!(s_expr_rows[0][4].as_deref(), Some("t"));
    assert_eq!(s_expr_rows[0][5].as_deref(), Some("100"));
    assert_eq!(s_expr_rows[0][6].as_deref(), Some("t"));
    assert_eq!(s_expr_rows[0][7].as_deref(), Some("one"));
    assert_eq!(s_expr_rows[1][2], None);
    assert_eq!(s_expr_rows[1][3].as_deref(), Some("t"));

    let (e_expr_oids, e_expr_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_expr", expr_sql, &[]);
    assert_eq!(e_expr_oids, expected_expr_oids, "extended Describe expr OIDs");
    assert_eq!(e_expr_rows.len(), 2);
    assert_eq!(e_expr_rows[0][0].as_deref(), Some(&0i64.to_be_bytes()[..]));
    assert_eq!(e_expr_rows[0][1].as_deref(), Some(&2024i64.to_be_bytes()[..]));
    assert_eq!(e_expr_rows[0][2].as_deref(), Some(&5i64.to_be_bytes()[..]));
    assert_eq!(e_expr_rows[0][3].as_deref(), Some(&[0u8][..]));
    assert_eq!(e_expr_rows[0][4].as_deref(), Some(&[1u8][..]));
    assert_eq!(e_expr_rows[0][5].as_deref(), Some(&100i64.to_be_bytes()[..]));
    assert_eq!(e_expr_rows[0][6].as_deref(), Some(&[1u8][..]));
    assert_eq!(e_expr_rows[0][7].as_deref(), Some(&b"one"[..]));
    assert_eq!(e_expr_rows[1][0].as_deref(), Some(&1i64.to_be_bytes()[..]));
    assert_eq!(e_expr_rows[1][2], None);
    assert_eq!(e_expr_rows[1][3].as_deref(), Some(&[1u8][..]));
    assert_eq!(e_expr_rows[1][4].as_deref(), Some(&[0u8][..]));
    assert_eq!(e_expr_rows[1][5].as_deref(), Some(&200i64.to_be_bytes()[..]));
    assert_eq!(e_expr_rows[1][6].as_deref(), Some(&[0u8][..]));
    assert_eq!(e_expr_rows[1][7].as_deref(), Some(&b"two"[..]));

    // 3. uniqExact, count, toInt64
    let agg_sql = "SELECT uniqExact(id) AS uq, count(*) AS cnt, toInt64('9007199254740993') AS pbig FROM pg_fn_types";
    let (s_agg_oids, _) = pg_simple_query(&mut conn, agg_sql);
    assert_eq!(s_agg_oids, vec![OID_INT8, OID_INT8, OID_INT8], "simple uniqExact/count/toInt64 OIDs");
    let (e_agg_oids, e_agg_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_agg", agg_sql, &[]);
    assert_eq!(e_agg_oids, vec![OID_INT8, OID_INT8, OID_INT8], "extended uniqExact/count/toInt64 OIDs");
    assert_eq!(e_agg_rows[0][0].as_deref(), Some(&2i64.to_be_bytes()[..]));
    assert_eq!(e_agg_rows[0][1].as_deref(), Some(&2i64.to_be_bytes()[..]));
    assert_eq!(e_agg_rows[0][2].as_deref(), Some(&big_exact.to_be_bytes()[..]));

    // 4. Parameterized extended query (`$1`) still resolves expression OIDs in Describe('S')
    let param_sql =
        "SELECT sum(big) AS s_big, intDiv(id, 2) AS d, s IS NULL AS is_n \
         FROM pg_fn_types WHERE id >= $1 GROUP BY id, s ORDER BY id";
    let (p_oids, p_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_param", param_sql, &["1"]);
    assert_eq!(
        p_oids,
        vec![OID_NUMERIC, OID_INT8, OID_BOOL],
        "parameterized Describe OIDs"
    );
    assert_eq!(p_rows.len(), 2);
    assert_eq!(
        decode_pg_numeric_int_string(p_rows[0][0].as_deref().unwrap()),
        "9007199254740993"
    );
    assert_eq!(p_rows[0][1].as_deref(), Some(&0i64.to_be_bytes()[..]));
    assert_eq!(p_rows[0][2].as_deref(), Some(&[0u8][..]));

    // 5. Overflowing sum(Int64) (both positive and negative) MUST succeed over BOTH simple and
    //    extended binary protocols with matching NUMERIC (1700) OID (never SQLSTATE 22003), while
    //    sum(Int32) is announced as INT8 (20) (changed from FLOAT8).
    db.query(
        "CREATE TABLE pg_sum_ov (id Int64, big Int64, i4 Int32) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO pg_sum_ov VALUES (1, {}, 10), (2, {}, 20)",
        i64::MAX,
        i64::MAX
    ))
    .unwrap();
    let ov_sql = "SELECT sum(big) AS s_big, sum(i4) AS s_i4 FROM pg_sum_ov";
    let expected_pos_ov = ((i64::MAX as i128) * 2) as f64;
    let expected_pos_str = expected_pos_ov.to_string();
    let (s_ov_oids, s_ov_rows) = pg_simple_query(&mut conn, ov_sql);
    assert_eq!(
        s_ov_oids,
        vec![OID_NUMERIC, OID_INT8],
        "simple overflowing sum OIDs"
    );
    assert_eq!(s_ov_rows[0][0].as_deref(), Some(expected_pos_str.as_str()));
    assert_eq!(s_ov_rows[0][1].as_deref(), Some("30"));

    let (e_ov_oids, e_ov_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_sum_ov", ov_sql, &[]);
    assert_eq!(
        e_ov_oids,
        vec![OID_NUMERIC, OID_INT8],
        "extended Describe overflowing sum OIDs must match simple protocol"
    );
    assert_eq!(
        decode_pg_numeric_int_string(e_ov_rows[0][0].as_deref().unwrap()),
        expected_pos_str,
        "extended binary overflowing sum(big) must match simple value"
    );
    assert_eq!(e_ov_rows[0][1].as_deref(), Some(&30i64.to_be_bytes()[..]));

    // Negative overflow (2 * i64::MIN)
    db.query(
        "CREATE TABLE pg_sum_ov_neg (id Int64, big Int64) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO pg_sum_ov_neg VALUES (1, {}), (2, {})",
        i64::MIN,
        i64::MIN
    ))
    .unwrap();
    let neg_sql = "SELECT sum(big) AS s_big FROM pg_sum_ov_neg";
    let expected_neg_ov = ((i64::MIN as i128) * 2) as f64;
    let expected_neg_str = expected_neg_ov.to_string();
    let (s_neg_oids, s_neg_rows) = pg_simple_query(&mut conn, neg_sql);
    assert_eq!(s_neg_oids, vec![OID_NUMERIC]);
    assert_eq!(s_neg_rows[0][0].as_deref(), Some(expected_neg_str.as_str()));

    let (e_neg_oids, e_neg_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_sum_ov_neg", neg_sql, &[]);
    assert_eq!(e_neg_oids, vec![OID_NUMERIC]);
    assert_eq!(
        decode_pg_numeric_int_string(e_neg_rows[0][0].as_deref().unwrap()),
        expected_neg_str
    );

    // 6. Expressions combining sum(Int64) (OID_NUMERIC) with integer branches/operands MUST stay
    //    NUMERIC (1700) and keep exact digits above 2^53 over BOTH simple and extended binary
    //    protocols (never widening to FLOAT8).
    let cond_sql = "SELECT if(id > 0, sum(big), 0) AS if_sum, \
                    multiIf(id = 1, sum(big), id = 2, 1, 0) AS m_sum \
                    FROM pg_fn_types GROUP BY id ORDER BY id";
    let (s_cond_oids, s_cond_rows) = pg_simple_query(&mut conn, cond_sql);
    assert_eq!(
        s_cond_oids,
        vec![OID_NUMERIC, OID_NUMERIC],
        "simple if/multiIf over sum(Int64) OIDs"
    );
    assert_eq!(s_cond_rows.len(), 2);
    assert_eq!(s_cond_rows[0][0].as_deref(), Some("9007199254740993"));
    assert_eq!(s_cond_rows[0][1].as_deref(), Some("9007199254740993"));
    assert_eq!(s_cond_rows[1][0].as_deref(), Some("0"));
    assert_eq!(s_cond_rows[1][1].as_deref(), Some("1"));

    let (e_cond_oids, e_cond_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_cond_sum", cond_sql, &[]);
    assert_eq!(
        e_cond_oids,
        vec![OID_NUMERIC, OID_NUMERIC],
        "extended Describe if/multiIf over sum(Int64) OIDs"
    );
    assert_eq!(e_cond_rows.len(), 2);
    assert_eq!(
        decode_pg_numeric_int_string(e_cond_rows[0][0].as_deref().unwrap()),
        "9007199254740993"
    );
    assert_eq!(
        decode_pg_numeric_int_string(e_cond_rows[0][1].as_deref().unwrap()),
        "9007199254740993"
    );
    assert_eq!(
        decode_pg_numeric_int_string(e_cond_rows[1][0].as_deref().unwrap()),
        "0"
    );
    assert_eq!(
        decode_pg_numeric_int_string(e_cond_rows[1][1].as_deref().unwrap()),
        "1"
    );

    let arith_sql = "SELECT CASE WHEN count() > 0 THEN sum(big) ELSE 0 END AS case_sum, \
                     1 + sum(big) AS one_plus, \
                     2 + sum(big) AS two_plus, \
                     sum(big) + 2 AS sum_plus_two, \
                     sum(big) + sum(id) AS sum_plus_sum \
                     FROM pg_fn_types";
    let expected_arith_oids = vec![OID_NUMERIC; 5];
    let expected_arith_vals = [
        "9007199254740993",
        "9007199254740994",
        "9007199254740995",
        "9007199254740995",
        "9007199254740996",
    ];
    let (s_arith_oids, s_arith_rows) = pg_simple_query(&mut conn, arith_sql);
    assert_eq!(
        s_arith_oids, expected_arith_oids,
        "simple CASE/arithmetic over sum(Int64) OIDs"
    );
    for (i, expected) in expected_arith_vals.iter().enumerate() {
        assert_eq!(
            s_arith_rows[0][i].as_deref(),
            Some(*expected),
            "simple CASE/arithmetic col {i} lost precision"
        );
    }

    let (e_arith_oids, e_arith_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_arith_sum", arith_sql, &[]);
    assert_eq!(
        e_arith_oids, expected_arith_oids,
        "extended Describe CASE/arithmetic over sum(Int64) OIDs"
    );
    for (i, expected) in expected_arith_vals.iter().enumerate() {
        assert_eq!(
            decode_pg_numeric_int_string(e_arith_rows[0][i].as_deref().unwrap()),
            *expected,
            "extended binary CASE/arithmetic col {i} lost precision"
        );
    }

    // Mixing NUMERIC with a FLOAT8 operand/branch still widens to FLOAT8 (701) across BOTH the
    // taken sum(big) branch and the taken 1.5 branch.
    let mix_flt_sql = "SELECT if(id = 1, sum(big), 1.5) AS if_flt, 1.5 + sum(big) AS add_flt \
                       FROM pg_fn_types GROUP BY id ORDER BY id";
    let (s_mix_oids, s_mix_rows) = pg_simple_query(&mut conn, mix_flt_sql);
    assert_eq!(s_mix_oids, vec![OID_FLOAT8, OID_FLOAT8]);
    assert_eq!(s_mix_rows.len(), 2);
    assert_eq!(s_mix_rows[1][0].as_deref(), Some("1.5"));
    let (e_mix_oids, e_mix_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_mix_flt", mix_flt_sql, &[]);
    assert_eq!(e_mix_oids, vec![OID_FLOAT8, OID_FLOAT8]);
    assert_eq!(e_mix_rows.len(), 2);
    assert_eq!(
        e_mix_rows[0][0].as_deref(),
        Some(&(big_exact as f64).to_be_bytes()[..])
    );
    assert_eq!(
        e_mix_rows[1][0].as_deref(),
        Some(&1.5f64.to_be_bytes()[..])
    );

    // 7. Narrower integer/bool sum() (and window SUM()) announce INT8 (20), bigint-mapped window
    //    SUM() announces NUMERIC (1700), sum(Decimal) stays FLOAT8 (701), and Decimal mixed with
    //    integers in arithmetic/if/CASE announces NUMERIC (1700) over both protocols.
    db.query(
        "CREATE TABLE pg_sum_narrow_dec (\
            id Int64, i1 Int8, i2 Int16, i4 Int32, u1 UInt8, u2 UInt16, b Bool, \
            big Int64, dec Decimal(10, 2)\
         ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO pg_sum_narrow_dec VALUES \
         (1, 2, 3, 4, 5, 6, true, 9007199254740993, 12.50), \
         (2, 1, 2, 3, 4, 5, false, 0, 2.50)",
    )
    .unwrap();

    let narrow_sql = "SELECT sum(i1) AS s_i1, sum(i2) AS s_i2, sum(i4) AS s_i4, \
                             sum(u1) AS s_u1, sum(u2) AS s_u2, sum(b) AS s_b, \
                             sum(dec) AS s_dec \
                      FROM pg_sum_narrow_dec";
    let expected_narrow_oids = vec![
        OID_INT8, OID_INT8, OID_INT8, OID_INT8, OID_INT8, OID_INT8, OID_FLOAT8,
    ];
    let (s_n_oids, s_n_rows) = pg_simple_query(&mut conn, narrow_sql);
    assert_eq!(s_n_oids, expected_narrow_oids, "simple narrower/bool/decimal sum OIDs");
    assert_eq!(s_n_rows[0][0].as_deref(), Some("3"));
    assert_eq!(s_n_rows[0][1].as_deref(), Some("5"));
    assert_eq!(s_n_rows[0][2].as_deref(), Some("7"));
    assert_eq!(s_n_rows[0][3].as_deref(), Some("9"));
    assert_eq!(s_n_rows[0][4].as_deref(), Some("11"));
    assert_eq!(s_n_rows[0][5].as_deref(), Some("1"));
    let (e_n_oids, e_n_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_narrow_sum", narrow_sql, &[]);
    assert_eq!(e_n_oids, expected_narrow_oids, "extended narrower/bool/decimal sum OIDs");
    assert_eq!(e_n_rows[0][0].as_deref(), Some(&3i64.to_be_bytes()[..]));
    assert_eq!(e_n_rows[0][1].as_deref(), Some(&5i64.to_be_bytes()[..]));
    assert_eq!(e_n_rows[0][2].as_deref(), Some(&7i64.to_be_bytes()[..]));
    assert_eq!(e_n_rows[0][3].as_deref(), Some(&9i64.to_be_bytes()[..]));
    assert_eq!(e_n_rows[0][4].as_deref(), Some(&11i64.to_be_bytes()[..]));
    assert_eq!(e_n_rows[0][5].as_deref(), Some(&1i64.to_be_bytes()[..]));
    assert_eq!(e_n_rows[0][6].as_deref(), Some(&15.0f64.to_be_bytes()[..]));

    // Relational table exercises row-path ExactSumAcc over BOOL -> non-null INT8 (20) value 1.
    db.query("CREATE TABLE pg_sum_bool_rel (id BIGINT, b BOOL)")
        .unwrap();
    db.query("INSERT INTO pg_sum_bool_rel VALUES (1, true), (2, false)")
        .unwrap();
    let rel_bool_sql = "SELECT sum(b) AS s_b FROM pg_sum_bool_rel";
    let (s_rb_oids, s_rb_rows) = pg_simple_query(&mut conn, rel_bool_sql);
    assert_eq!(s_rb_oids, vec![OID_INT8], "simple relational sum(BOOL) OID");
    assert_eq!(s_rb_rows[0][0].as_deref(), Some("1"));
    let (e_rb_oids, e_rb_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_rel_bool_sum", rel_bool_sql, &[]);
    assert_eq!(e_rb_oids, vec![OID_INT8], "extended relational sum(BOOL) OID");
    assert_eq!(e_rb_rows[0][0].as_deref(), Some(&1i64.to_be_bytes()[..]));

    let win_sql = "SELECT id, SUM(i4) OVER () AS w_i4, SUM(b) OVER () AS w_b, SUM(big) OVER () AS w_big \
                   FROM pg_sum_narrow_dec ORDER BY id";
    let (s_w_oids, s_w_rows) = pg_simple_query(&mut conn, win_sql);
    assert_eq!(
        s_w_oids,
        vec![OID_INT8, OID_INT8, OID_INT8, OID_NUMERIC],
        "simple window SUM OIDs"
    );
    assert_eq!(s_w_rows[0][1].as_deref(), Some("7"));
    assert_eq!(s_w_rows[0][2].as_deref(), Some("1"));
    assert_eq!(s_w_rows[0][3].as_deref(), Some("9007199254740993"));
    let (e_w_oids, e_w_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_win_sum", win_sql, &[]);
    assert_eq!(
        e_w_oids,
        vec![OID_INT8, OID_INT8, OID_INT8, OID_NUMERIC],
        "extended window SUM OIDs"
    );
    assert_eq!(e_w_rows[0][1].as_deref(), Some(&7i64.to_be_bytes()[..]));
    assert_eq!(e_w_rows[0][2].as_deref(), Some(&1i64.to_be_bytes()[..]));
    assert_eq!(
        decode_pg_numeric_int_string(e_w_rows[0][3].as_deref().unwrap()),
        "9007199254740993"
    );

    let dec_mix_sql = "SELECT dec + 1 AS d_plus, \
                              if(id = 1, dec, 0) AS d_if, \
                              CASE WHEN id = 1 THEN dec ELSE 0 END AS d_case \
                       FROM pg_sum_narrow_dec ORDER BY id";
    let (s_dm_oids, s_dm_rows) = pg_simple_query(&mut conn, dec_mix_sql);
    assert_eq!(
        s_dm_oids,
        vec![OID_NUMERIC, OID_NUMERIC, OID_NUMERIC],
        "simple Decimal+int expression OIDs"
    );
    assert_eq!(s_dm_rows.len(), 2);
    assert_eq!(s_dm_rows[0][0].as_deref(), Some("13.5"));
    assert_eq!(s_dm_rows[1][1].as_deref(), Some("0"));
    assert_eq!(s_dm_rows[1][2].as_deref(), Some("0"));
    let (e_dm_oids, e_dm_rows) =
        pg_extended_describe_and_binary_exec(&mut conn, "st_dec_mix", dec_mix_sql, &[]);
    assert_eq!(
        e_dm_oids,
        vec![OID_NUMERIC, OID_NUMERIC, OID_NUMERIC],
        "extended Decimal+int expression OIDs"
    );
    assert_eq!(e_dm_rows.len(), 2);
    let numeric_bytes = |fields: &[i16]| -> Vec<u8> {
        fields.iter().flat_map(|n| n.to_be_bytes()).collect()
    };
    assert_eq!(
        e_dm_rows[0][0].as_deref(),
        Some(numeric_bytes(&[2, 0, 0, 1, 13, 5000]).as_slice())
    );
    assert_eq!(
        decode_pg_numeric_int_string(e_dm_rows[1][1].as_deref().unwrap()),
        "0"
    );
    assert_eq!(
        decode_pg_numeric_int_string(e_dm_rows[1][2].as_deref().unwrap()),
        "0"
    );

    // 8. Documentation guard: PGwire upgrade notes must accurately state that narrower integer/bool
    //    sum() changed from FLOAT8 to INT8 (never claiming they "stay INT8"), bigint-mapped sum()
    //    changed to NUMERIC, float/decimal sum() stays FLOAT8, and NUMERIC+integer expressions
    //    announce NUMERIC.
    let agg_doc_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/sql/functions-aggregate.md");
    let agg_doc = std::fs::read_to_string(&agg_doc_path).expect("read functions-aggregate.md");
    assert!(
        !agg_doc.contains("stay `INT8`") && !agg_doc.contains("stays `INT8`"),
        "docs/sql/functions-aggregate.md must not claim narrower integer/bool sum() types stay INT8"
    );
    assert!(
        agg_doc.contains("previously announced `FLOAT8` (OID 701)")
            && agg_doc.contains("now announce `INT8` (OID 20) instead of `FLOAT8`")
            && agg_doc.contains("now announce `NUMERIC` (OID 1700)")
            && agg_doc.contains("`Decimal`/`NUMERIC` columns"),
        "docs/sql/functions-aggregate.md must document the PGwire sum() and Decimal+integer OID changes accurately"
    );
    let pg_doc_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/interfaces/pgwire-and-flight-sql.md");
    let pg_doc = std::fs::read_to_string(&pg_doc_path).expect("read pgwire-and-flight-sql.md");
    assert!(
        pg_doc.contains("replacing the earlier unconditional `FLOAT8` announcement")
            && pg_doc.contains("`Decimal`/`NUMERIC` columns"),
        "docs/interfaces/pgwire-and-flight-sql.md must document the PGwire sum() and Decimal+integer OID changes"
    );

    pg.stop();
}

// ============================================================================
// HTTP 414 URI Too Long for request lines > 8,192 bytes
// ============================================================================

#[test]
fn http_oversized_request_line_returns_414_not_empty_reply() {
    let g = DirGuard(temp_dir("http_414"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();

    // 1. Raw-socket 9,000-byte request target MUST return a non-empty 414 URI Too Long response
    //    with Connection: close and body naming the 8 KiB / 8192-byte limit (never 0 bytes!).
    let pad = "a".repeat(8_980);
    let oversized_target = format!("/?query=SELECT+'{pad}'");
    assert!(oversized_target.len() > 8_192);
    let raw_req = format!(
        "GET {oversized_target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status_line, status, headers, body) = http_raw_exchange(&http_srv.addr, raw_req.as_bytes());
    assert!(
        !status_line.is_empty(),
        "oversized request line got empty reply (0 bytes) instead of 414"
    );
    assert_eq!(status, 414, "expected 414 URI Too Long, got `{status_line}` body={body}");
    assert!(
        status_line.contains("414 URI Too Long"),
        "expected status phrase `414 URI Too Long`, got `{status_line}`"
    );
    assert_eq!(
        headers.get("connection").map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("close"),
        "expected Connection: close header, got {headers:?}"
    );
    assert!(
        body.contains("8192") || body.contains("8 KiB"),
        "expected 414 body to name the 8 KiB / 8192-byte limit, got: {body}"
    );

    // 2. Control: a normal GET request and a > 9,000-byte SQL query sent via POST body both return 200 OK
    let ok_get = b"GET /?query=SELECT+1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (_, st_get, _, body_get) = http_raw_exchange(&http_srv.addr, ok_get);
    assert_eq!(st_get, 200, "control GET failed: {body_get}");
    assert_eq!(body_get.trim(), "1");

    let large_sql = format!("SELECT '{}'", "b".repeat(9_500));
    let ok_post = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{large_sql}",
        large_sql.len()
    );
    let (_, st_post, _, body_post) = http_raw_exchange(&http_srv.addr, ok_post.as_bytes());
    assert_eq!(st_post, 200, "large POST body SQL failed: {body_post}");
    assert_eq!(body_post.trim().len(), 9_500);

    // 3. Documentation guard: docs/interfaces/http-rest-api.md documents the 8 KiB limit and 414 status
    let doc_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/interfaces/http-rest-api.md");
    let doc = std::fs::read_to_string(&doc_path).expect("read http-rest-api.md");
    assert!(
        doc.contains("414 URI Too Long") && doc.contains("8 KiB") && doc.contains("8,192"),
        "docs/interfaces/http-rest-api.md must document the 8 KiB (8,192-byte) request-line limit and 414 URI Too Long"
    );

    http_srv.stop();
}

#[test]
fn flushed_uint64_max_above_int64_max_to_float64_across_http_pg_binary_and_native_tcp() {
    let g = DirGuard(temp_dir("u64_over_i64_wire"));
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE t_u64_wire (id Int64, d UInt64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let mut vals: Vec<String> = (1..=199i64)
        .map(|id| format!("({id}, {})", 1000 + 20 * id))
        .collect();
    vals.push("(200, 18446744073709551615)".to_string());
    db.query(&format!(
        "INSERT INTO t_u64_wire VALUES {}",
        vals.join(", ")
    ))
    .unwrap();
    db.custom_tables().flush_table("t_u64_wire").unwrap();

    let expected: f64 = 1.8446744073709552e19;
    assert_eq!(expected.to_bits(), (u64::MAX as f64).to_bits());
    let sql = "SELECT toFloat64(max(d)) FROM t_u64_wire";

    // 1. HTTP (ClickHouse HTTP interface)
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let req = format!(
        "GET /?query={} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        url_encode(sql)
    );
    let (_, status, _, body) = http_raw_exchange(&http_srv.addr, req.as_bytes());
    assert_eq!(status, 200, "HTTP toFloat64(max(d)) body={body:?}");
    let http_val: f64 = body
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("HTTP body {body:?} not f64: {e}"));
    assert_eq!(
        http_val.to_bits(),
        expected.to_bits(),
        "HTTP toFloat64(max(d)) mismatch: got {http_val:e} ({body:?})"
    );
    http_srv.stop();

    // 2. PostgreSQL wire (extended query with binary result format)
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0"))
        .unwrap();
    let mut pg_conn = pg_connect(&pg_srv.addr);
    let (oids, rows) =
        pg_extended_describe_and_binary_exec(&mut pg_conn, "st_u64_to_f64", sql, &[]);
    assert_eq!(oids, vec![701], "PG OID must be FLOAT8 (701)");
    assert_eq!(rows.len(), 1, "PG binary rows={rows:?}");
    let pg_bytes = rows[0][0]
        .as_ref()
        .expect("PG binary toFloat64(max(d)) must not be NULL");
    assert_eq!(pg_bytes.len(), 8, "PG binary float8 must be 8 bytes");
    let pg_val = f64::from_be_bytes(pg_bytes.as_slice().try_into().unwrap());
    assert_eq!(
        pg_val.to_bits(),
        expected.to_bits(),
        "PG binary toFloat64(max(d)) mismatch: got {pg_val:e}"
    );
    // Also verify min(d) (<= i64::MAX) over PG binary returns exact 1020.
    let (min_oids, min_rows) = pg_extended_describe_and_binary_exec(
        &mut pg_conn,
        "st_u64_min",
        "SELECT min(d) FROM t_u64_wire",
        &[],
    );
    assert_eq!(min_oids, vec![20], "PG OID for min(UInt64) is INT8 (20)");
    assert_eq!(min_rows.len(), 1);
    let min_bytes = min_rows[0][0].as_ref().expect("min(d) must not be NULL");
    assert_eq!(
        i64::from_be_bytes(min_bytes.as_slice().try_into().unwrap()),
        1020
    );
    pg_srv.stop();

    // 3. ClickHouse native TCP
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let (mut tcp_conn, rev) = ch_connect_v54460(tcp_srv.addr());
    let tcp_rows = ch_query_with_params(&mut tcp_conn, rev, sql, &[]);
    assert_eq!(
        tcp_rows,
        vec![vec![ChCell::Float64Bits(expected.to_bits())]],
        "ClickHouse native TCP toFloat64(max(d)) mismatch"
    );
    tcp_srv.stop();
}
