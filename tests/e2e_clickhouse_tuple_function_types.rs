//! End-to-end ClickHouse Native TCP and HTTP `FORMAT JSONCompact` verification for
//! tuple-returning functions (`tupleConcat`, `arrayZip`, `JSONExtractKeysAndValues`,
//! `JSONExtractKeysAndValuesRaw`), structural hint merge safety (`if`, `coalesce`,
//! `ifNull`, `UNION`), and ClickHouse `arrayZip` size-mismatch errors.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::server::http::spawn_server;

/// ClickHouse `SIZES_OF_ARRAYS_DONT_MATCH` exception code (defined locally so the
/// regression test compiles cleanly against pre-fix commits as well as after the fix).
const CH_ERR_SIZES_OF_ARRAYS_DONT_MATCH: i32 = 190;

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
    let dir = std::env::temp_dir().join(format!("trajectdb_ch_tuple_types_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Debug, Clone, PartialEq)]
enum NativeVal {
    Null,
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Arr(Vec<NativeVal>),
    Tuple(Vec<NativeVal>),
}

#[derive(Debug)]
struct NativeQueryResult {
    columns: Vec<(String, String)>,
    rows: Vec<Vec<NativeVal>>,
}

fn read_u8<R: Read>(r: &mut R) -> u8 {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).unwrap();
    b[0]
}

fn read_u16_le<R: Read>(r: &mut R) -> u16 {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).unwrap();
    u16::from_le_bytes(b)
}

fn read_i16_le<R: Read>(r: &mut R) -> i16 {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).unwrap();
    i16::from_le_bytes(b)
}

fn read_i32_le<R: Read>(r: &mut R) -> i32 {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).unwrap();
    i32::from_le_bytes(b)
}

fn read_u32_le<R: Read>(r: &mut R) -> u32 {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).unwrap();
    u32::from_le_bytes(b)
}

fn read_u64_le<R: Read>(r: &mut R) -> u64 {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).unwrap();
    u64::from_le_bytes(b)
}

fn read_i64_le<R: Read>(r: &mut R) -> i64 {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).unwrap();
    i64::from_le_bytes(b)
}

fn read_f64_le<R: Read>(r: &mut R) -> f64 {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).unwrap();
    f64::from_le_bytes(b)
}

fn split_top_level(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn read_native_state_prefix<R: Read>(r: &mut R, ty: &str) {
    let t = ty.trim();
    if t.starts_with("LowCardinality(") && t.ends_with(')') {
        let _ver = read_u64_le(r);
        return;
    }
    if let Some(inner) = t
        .strip_prefix("Nullable(")
        .or_else(|| t.strip_prefix("Array("))
        .and_then(|s| s.strip_suffix(')'))
    {
        read_native_state_prefix(r, inner);
        return;
    }
    if let Some(inner) = t.strip_prefix("Tuple(").and_then(|s| s.strip_suffix(')')) {
        for et in split_top_level(inner) {
            read_native_state_prefix(r, et);
        }
    }
}

/// Independent ClickHouse Native columnar decoder verifying the exact wire layout
/// (including `Nothing` = ASCII `'0'` byte per row, columnar `Tuple`, cumulative
/// 64-bit `Array` offsets, `LowCardinality`, and `Nullable` null-map prefix).
fn decode_native_col<R: Read>(r: &mut R, ty: &str, n_rows: usize) -> Vec<NativeVal> {
    if n_rows == 0 {
        return Vec::new();
    }
    let t = ty.trim();
    if let Some(inner) = t
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let ser_type = read_u64_le(r);
        let key_type = ser_type & 0x0f;
        let (dict_inner, is_nullable) = match inner
            .strip_prefix("Nullable(")
            .and_then(|s| s.strip_suffix(')'))
        {
            Some(u) => (u, true),
            None => (inner, false),
        };
        let dict_len = read_u64_le(r) as usize;
        let mut dict = decode_native_col(r, dict_inner, dict_len);
        if is_nullable && !dict.is_empty() {
            dict[0] = NativeVal::Null;
        }
        let num_keys = read_u64_le(r) as usize;
        assert_eq!(num_keys, n_rows, "LowCardinality key count mismatch");
        let mut out = Vec::with_capacity(n_rows);
        for _ in 0..n_rows {
            let idx = match key_type {
                0 => usize::from(read_u8(r)),
                1 => usize::from(read_u16_le(r)),
                2 => read_u32_le(r) as usize,
                _ => read_u64_le(r) as usize,
            };
            out.push(dict[idx].clone());
        }
        return out;
    }
    if let Some(inner) = t.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')) {
        let mut flags = vec![0u8; n_rows];
        r.read_exact(&mut flags).unwrap();
        let mut vals = decode_native_col(r, inner, n_rows);
        for (v, f) in vals.iter_mut().zip(flags) {
            if f != 0 {
                *v = NativeVal::Null;
            }
        }
        return vals;
    }
    if let Some(inner) = t.strip_prefix("Array(").and_then(|s| s.strip_suffix(')')) {
        let mut offsets = Vec::with_capacity(n_rows);
        for _ in 0..n_rows {
            offsets.push(read_u64_le(r) as usize);
        }
        let total = offsets.last().copied().unwrap_or(0);
        let flat = if total > 0 {
            decode_native_col(r, inner, total)
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(n_rows);
        let mut prev = 0usize;
        for end in offsets {
            out.push(NativeVal::Arr(flat[prev..end].to_vec()));
            prev = end;
        }
        return out;
    }
    if let Some(inner) = t.strip_prefix("Tuple(").and_then(|s| s.strip_suffix(')')) {
        let elem_types = split_top_level(inner);
        let cols: Vec<Vec<NativeVal>> = elem_types
            .iter()
            .map(|et| decode_native_col(r, et, n_rows))
            .collect();
        let mut out = Vec::with_capacity(n_rows);
        for row_i in 0..n_rows {
            let mut fields = Vec::with_capacity(cols.len());
            for c in &cols {
                fields.push(c[row_i].clone());
            }
            out.push(NativeVal::Tuple(fields));
        }
        return out;
    }
    match t {
        "UInt8" => (0..n_rows).map(|_| NativeVal::UInt(u64::from(read_u8(r)))).collect(),
        "UInt16" => (0..n_rows)
            .map(|_| NativeVal::UInt(u64::from(read_u16_le(r))))
            .collect(),
        "UInt32" => (0..n_rows)
            .map(|_| NativeVal::UInt(u64::from(read_u32_le(r))))
            .collect(),
        "UInt64" => (0..n_rows).map(|_| NativeVal::UInt(read_u64_le(r))).collect(),
        "Int8" => (0..n_rows)
            .map(|_| NativeVal::Int(i64::from(read_u8(r) as i8)))
            .collect(),
        "Int16" => (0..n_rows)
            .map(|_| NativeVal::Int(i64::from(read_i16_le(r))))
            .collect(),
        "Int32" => (0..n_rows)
            .map(|_| NativeVal::Int(i64::from(read_i32_le(r))))
            .collect(),
        "Int64" => (0..n_rows).map(|_| NativeVal::Int(read_i64_le(r))).collect(),
        "Float64" => (0..n_rows)
            .map(|_| NativeVal::Float(read_f64_le(r)))
            .collect(),
        "String" => (0..n_rows)
            .map(|_| NativeVal::Str(read_ch_string(r, 1024 * 1024).unwrap()))
            .collect(),
        "Date" => (0..n_rows)
            .map(|_| {
                let mut buf = [0u8; 2];
                r.read_exact(&mut buf).unwrap();
                NativeVal::Int(i64::from(u16::from_le_bytes(buf)))
            })
            .collect(),
        t if t.starts_with("DateTime64(") => {
            (0..n_rows).map(|_| NativeVal::Int(read_i64_le(r))).collect()
        }
        "Bool" => (0..n_rows)
            .map(|_| NativeVal::UInt(u64::from(read_u8(r))))
            .collect(),
        "Nothing" => (0..n_rows)
            .map(|_| {
                let b = read_u8(r);
                assert_eq!(b, b'0', "ClickHouse Nothing wire byte must be ASCII '0'");
                NativeVal::Null
            })
            .collect(),
        other => panic!("unexpected Native column type in test decoder: '{other}'"),
    }
}

fn read_block_info<R: Read>(r: &mut R) {
    loop {
        match read_varint(r).unwrap() {
            0 => break,
            1 => {
                let _ = read_u8(r);
            }
            2 => {
                let _ = read_i32_le(r);
            }
            other => panic!("unexpected BlockInfo field {other}"),
        }
    }
}

/// Execute a single SQL query over uncompressed ClickHouse Native TCP (protocol rev 54405).
fn native_tcp_query(addr: SocketAddr, sql: &str) -> Result<NativeQueryResult, (i32, String)> {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Client::Hello (rev 54405)
    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap();
    write_ch_string(&mut hello, "tuple-type-test").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 1).unwrap();
    write_varint(&mut hello, 54405).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    stream.write_all(&hello).unwrap();

    // Server::Hello
    assert_eq!(read_varint(&mut stream).unwrap(), 0);
    let _srv_name = read_ch_string(&mut stream, 4096).unwrap();
    let _major = read_varint(&mut stream).unwrap();
    let _minor = read_varint(&mut stream).unwrap();
    let srv_rev = read_varint(&mut stream).unwrap();
    let _tz = read_ch_string(&mut stream, 4096).unwrap();
    let _disp = read_ch_string(&mut stream, 4096).unwrap();
    if srv_rev >= 54401 {
        let _patch = read_varint(&mut stream).unwrap();
    }

    // Client::Query (uncompressed) + empty Client::Data
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap();
    write_ch_string(&mut q, "q-tuple-test").unwrap();
    q.push(0); // ClientInfo: query_kind = 0
    write_ch_string(&mut q, "").unwrap(); // end of settings
    write_varint(&mut q, 2).unwrap(); // stage = Complete
    write_varint(&mut q, 0).unwrap(); // compression = Disabled
    write_ch_string(&mut q, sql).unwrap();
    write_varint(&mut q, 2).unwrap(); // Client::Data
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap(); // BlockInfo end
    write_varint(&mut q, 0).unwrap(); // 0 cols
    write_varint(&mut q, 0).unwrap(); // 0 rows
    stream.write_all(&q).unwrap();

    let mut columns: Vec<(String, String)> = Vec::new();
    let mut rows: Vec<Vec<NativeVal>> = Vec::new();

    loop {
        match read_varint(&mut stream).unwrap() {
            1 => {
                // Server::Data
                let _table = read_ch_string(&mut stream, 4096).unwrap();
                read_block_info(&mut stream);
                let num_cols = read_varint(&mut stream).unwrap() as usize;
                let num_rows = read_varint(&mut stream).unwrap() as usize;
                let mut block_cols = Vec::with_capacity(num_cols);
                let mut col_data = Vec::with_capacity(num_cols);
                for _ in 0..num_cols {
                    let cname = read_ch_string(&mut stream, 4096).unwrap();
                    let ctype = read_ch_string(&mut stream, 4096).unwrap();
                    let vals = if num_rows > 0 {
                        read_native_state_prefix(&mut stream, &ctype);
                        decode_native_col(&mut stream, &ctype, num_rows)
                    } else {
                        Vec::new()
                    };
                    block_cols.push((cname, ctype));
                    col_data.push(vals);
                }
                if !block_cols.is_empty() && columns.is_empty() {
                    columns = block_cols;
                }
                for r in 0..num_rows {
                    let mut row = Vec::with_capacity(num_cols);
                    for c in &col_data {
                        row.push(c[r].clone());
                    }
                    rows.push(row);
                }
            }
            2 => {
                // Server::Exception
                let code = read_i32_le(&mut stream);
                let _name = read_ch_string(&mut stream, 4096).unwrap();
                let msg = read_ch_string(&mut stream, 16384).unwrap();
                let _stack = read_ch_string(&mut stream, 16384).unwrap();
                let _nested = read_u8(&mut stream);
                return Err((code, msg));
            }
            3 => {
                // Server::Progress
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
            }
            5 => break, // Server::EndOfStream
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_u8(&mut stream);
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_u8(&mut stream);
            }
            14 => {
                // Server::ProfileEvents (0-row block)
                let _table = read_ch_string(&mut stream, 4096).unwrap();
                read_block_info(&mut stream);
                let num_cols = read_varint(&mut stream).unwrap() as usize;
                let num_rows = read_varint(&mut stream).unwrap() as usize;
                assert_eq!(num_rows, 0, "expected empty ProfileEvents block");
                for _ in 0..num_cols {
                    let _ = read_ch_string(&mut stream, 4096).unwrap();
                    let _ = read_ch_string(&mut stream, 4096).unwrap();
                }
            }
            other => panic!("unexpected ClickHouse Native packet {other} for `{sql}`"),
        }
    }

    Ok(NativeQueryResult { columns, rows })
}

fn ch_http_post(addr: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST /?output_format_json_quote_64bit_integers=0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
        sql.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().replace(' ', "") == "transfer-encoding:chunked");
    if !chunked {
        return (status, body.to_string());
    }
    let mut out = String::new();
    let mut rest = body;
    while let Some((size_line, tail)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        out.push_str(tail.get(..size).unwrap_or(tail));
        rest = tail.get(size + 2..).unwrap_or("");
    }
    (status, out)
}

fn http_json_compact(addr: &str, sql: &str) -> (Vec<String>, Vec<JsonValue>) {
    let full_sql = format!("{sql} FORMAT JSONCompact");
    let (status, body) = ch_http_post(addr, &full_sql);
    assert_eq!(status, 200, "HTTP JSONCompact failed for `{sql}`: {body}");
    let doc = trajectdb::codec::json::parse(&body).unwrap_or_else(|e| {
        panic!("invalid JSONCompact body for `{sql}`: {e}\n{body}");
    });
    let meta = doc
        .get("meta")
        .and_then(JsonValue::as_array)
        .expect("JSONCompact meta array");
    let types: Vec<String> = meta
        .iter()
        .map(|m| {
            m.get("type")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string()
        })
        .collect();
    let data = doc
        .get("data")
        .and_then(JsonValue::as_array)
        .expect("JSONCompact data array")
        .to_vec();
    (types, data)
}

#[test]
fn tuple_functions_native_tcp_and_http_jsoncompact() {
    let g = DirGuard(temp_dir("core_four"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // Positive control: SELECT 1
    let ctrl_tcp = native_tcp_query(tcp_addr, "SELECT 1").unwrap();
    assert_eq!(ctrl_tcp.rows, vec![vec![NativeVal::Int(1)]]);
    let (_, ctrl_http) = http_json_compact(&http_addr, "SELECT 1");
    assert_eq!(ctrl_http, vec![JsonValue::Array(vec![JsonValue::Int(1)])]);

    // 1. tupleConcat(tuple(1), tuple('x')) -> Tuple(UInt8, String), (1, 'x')
    let q1 = "SELECT tupleConcat(tuple(1), tuple('x'))";
    let tcp1 = native_tcp_query(tcp_addr, q1).unwrap();
    assert_eq!(tcp1.columns[0].1, "Tuple(UInt8, String)");
    assert_eq!(
        tcp1.rows,
        vec![vec![NativeVal::Tuple(vec![
            NativeVal::UInt(1),
            NativeVal::Str("x".into()),
        ])]]
    );
    let (http1_types, http1_data) = http_json_compact(&http_addr, q1);
    assert_eq!(http1_types, vec!["Tuple(UInt8, String)"]);
    assert_eq!(
        http1_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::String("x".into()),
        ])])]
    );

    // 2. arrayZip([1,2], [3,4]) -> Array(Tuple(UInt8, UInt8)), [(1, 3), (2, 4)]
    let q2 = "SELECT arrayZip([1,2], [3,4])";
    let tcp2 = native_tcp_query(tcp_addr, q2).unwrap();
    assert_eq!(tcp2.columns[0].1, "Array(Tuple(UInt8, UInt8))");
    assert_eq!(
        tcp2.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::UInt(1), NativeVal::UInt(3)]),
            NativeVal::Tuple(vec![NativeVal::UInt(2), NativeVal::UInt(4)]),
        ])]]
    );
    let (http2_types, http2_data) = http_json_compact(&http_addr, q2);
    assert_eq!(http2_types, vec!["Array(Tuple(UInt8, UInt8))"]);
    assert_eq!(
        http2_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(3)]),
            JsonValue::Array(vec![JsonValue::Int(2), JsonValue::Int(4)]),
        ])])]
    );

    // 3. JSONExtractKeysAndValues('{"a":1,"b":2}', 'Int64') -> Array(Tuple(String, Int64))
    let q3 = r#"SELECT JSONExtractKeysAndValues('{"a":1,"b":2}', 'Int64')"#;
    let tcp3 = native_tcp_query(tcp_addr, q3).unwrap();
    assert_eq!(tcp3.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp3.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("a".into()), NativeVal::Int(1)]),
            NativeVal::Tuple(vec![NativeVal::Str("b".into()), NativeVal::Int(2)]),
        ])]]
    );
    let (http3_types, http3_data) = http_json_compact(&http_addr, q3);
    assert_eq!(http3_types, vec!["Array(Tuple(String, Int64))"]);
    assert_eq!(
        http3_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("a".into()), JsonValue::Int(1)]),
            JsonValue::Array(vec![JsonValue::String("b".into()), JsonValue::Int(2)]),
        ])])]
    );

    // 4. JSONExtractKeysAndValuesRaw('{"a":1}') -> Array(Tuple(String, String))
    let q4 = r#"SELECT JSONExtractKeysAndValuesRaw('{"a":1}')"#;
    let tcp4 = native_tcp_query(tcp_addr, q4).unwrap();
    assert_eq!(tcp4.columns[0].1, "Array(Tuple(String, String))");
    assert_eq!(
        tcp4.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
            NativeVal::Str("a".into()),
            NativeVal::Str("1".into()),
        ])])]]
    );
    let (http4_types, http4_data) = http_json_compact(&http_addr, q4);
    assert_eq!(http4_types, vec!["Array(Tuple(String, String))"]);
    assert_eq!(
        http4_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::String("1".into()),
            ]),
        ])])]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn tuple_edge_cases_non_tuple_args_json_coercion_and_precision() {
    let g = DirGuard(temp_dir("edge_cases"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // Non-nullable JSONExtractKeysAndValues emits ClickHouse default 0 (never NULL) when
    // conversion fails, matching the announced non-nullable Int64 type on both TCP and HTTP.
    let q_non_null = r#"SELECT JSONExtractKeysAndValues('{"a":1,"b":"oops","c":null}', 'Int64')"#;
    let tcp_nn = native_tcp_query(tcp_addr, q_non_null).unwrap();
    assert_eq!(tcp_nn.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp_nn.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("a".into()), NativeVal::Int(1)]),
            NativeVal::Tuple(vec![NativeVal::Str("b".into()), NativeVal::Int(0)]),
            NativeVal::Tuple(vec![NativeVal::Str("c".into()), NativeVal::Int(0)]),
        ])]]
    );
    let (http_nn_types, http_nn_data) = http_json_compact(&http_addr, q_non_null);
    assert_eq!(http_nn_types, vec!["Array(Tuple(String, Int64))"]);
    assert_eq!(
        http_nn_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("a".into()), JsonValue::Int(1)]),
            JsonValue::Array(vec![JsonValue::String("b".into()), JsonValue::Int(0)]),
            JsonValue::Array(vec![JsonValue::String("c".into()), JsonValue::Int(0)]),
        ])])]
    );

    // Explicit Nullable(Int64) preserves NULLs and announces Nullable(Int64) on both TCP and HTTP.
    let q_nullable =
        r#"SELECT JSONExtractKeysAndValues('{"a":1,"b":"oops","c":null}', 'Nullable(Int64)')"#;
    let tcp_nl = native_tcp_query(tcp_addr, q_nullable).unwrap();
    assert_eq!(tcp_nl.columns[0].1, "Array(Tuple(String, Nullable(Int64)))");
    assert_eq!(
        tcp_nl.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("a".into()), NativeVal::Int(1)]),
            NativeVal::Tuple(vec![NativeVal::Str("b".into()), NativeVal::Null]),
            NativeVal::Tuple(vec![NativeVal::Str("c".into()), NativeVal::Null]),
        ])]]
    );
    let (http_nl_types, http_nl_data) = http_json_compact(&http_addr, q_nullable);
    assert_eq!(http_nl_types, vec!["Array(Tuple(String, Nullable(Int64)))"]);
    assert_eq!(
        http_nl_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("a".into()), JsonValue::Int(1)]),
            JsonValue::Array(vec![JsonValue::String("b".into()), JsonValue::Null]),
            JsonValue::Array(vec![JsonValue::String("c".into()), JsonValue::Null]),
        ])])]
    );

    // tupleConcat with a non-tuple argument must not announce a mismatched Tuple type that
    // shifts fields; tupleConcat with an array inside a tuple preserves Tuple(UInt8, Array(UInt8), String).
    let q_nontuple = "SELECT tupleConcat(tuple(1), [2, 3], tuple('x'))";
    let tcp_nt = native_tcp_query(tcp_addr, q_nontuple).unwrap();
    assert_eq!(tcp_nt.columns[0].1, "Array(String)");
    assert_eq!(
        tcp_nt.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Str("1".into()),
            NativeVal::Str("2".into()),
            NativeVal::Str("3".into()),
            NativeVal::Str("x".into()),
        ])]]
    );

    let q_nested_arr = "SELECT tupleConcat(tuple(1), tuple([2, 3]), tuple('x'))";
    let tcp_na = native_tcp_query(tcp_addr, q_nested_arr).unwrap();
    assert_eq!(tcp_na.columns[0].1, "Tuple(UInt8, Array(UInt8), String)");
    assert_eq!(
        tcp_na.rows,
        vec![vec![NativeVal::Tuple(vec![
            NativeVal::UInt(1),
            NativeVal::Arr(vec![NativeVal::UInt(2), NativeVal::UInt(3)]),
            NativeVal::Str("x".into()),
        ])]]
    );

    // Mixed signed/unsigned array literal keeps Int64 precision (never collapses to Float64).
    let q_prec = "SELECT [-1, 1700000000000000001]";
    let tcp_prec = native_tcp_query(tcp_addr, q_prec).unwrap();
    assert_eq!(tcp_prec.columns[0].1, "Array(Int64)");
    assert_eq!(
        tcp_prec.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Int(-1),
            NativeVal::Int(1_700_000_000_000_000_001),
        ])]]
    );
    let (http_prec_types, http_prec_data) = http_json_compact(&http_addr, q_prec);
    assert_eq!(http_prec_types, vec!["Array(Int64)"]);
    assert_eq!(
        http_prec_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(-1),
            JsonValue::Int(1_700_000_000_000_000_001),
        ])])]
    );

    // Empty array literal announces Array(Nothing) and encodes cleanly.
    let tcp_empty = native_tcp_query(tcp_addr, "SELECT []").unwrap();
    assert_eq!(tcp_empty.columns[0].1, "Array(Nothing)");
    assert_eq!(tcp_empty.rows, vec![vec![NativeVal::Arr(vec![])]]);

    // Tuple containing NULL encodes Nullable(Nothing) with ASCII '0' byte per row.
    let tcp_tup_null = native_tcp_query(tcp_addr, "SELECT tuple(1, NULL)").unwrap();
    assert_eq!(tcp_tup_null.columns[0].1, "Tuple(UInt8, Nullable(Nothing))");
    assert_eq!(
        tcp_tup_null.rows,
        vec![vec![NativeVal::Tuple(vec![
            NativeVal::UInt(1),
            NativeVal::Null,
        ])]]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn arrayzip_mismatched_lengths_raises_clickhouse_size_error() {
    let g = DirGuard(temp_dir("arrayzip_mismatch"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    for sql in [
        "SELECT arrayZip([1, 2], [3])",
        "SELECT arrayZip([1, 2], [3, 4], [5])",
    ] {
        let err = native_tcp_query(tcp_addr, sql)
            .expect_err("arrayZip with unequal lengths must fail over Native TCP");
        assert_eq!(
            err.0, CH_ERR_SIZES_OF_ARRAYS_DONT_MATCH,
            "`{sql}` wrong TCP code: {err:?}"
        );
        assert!(
            err.1.contains("different array size"),
            "`{sql}` missing size mismatch detail: {}",
            err.1
        );

        let (status, body) = ch_http_post(&http_addr, &format!("{sql} FORMAT JSONCompact"));
        assert_eq!(status, 400, "`{sql}` expected HTTP 400: {body}");
        assert!(
            body.contains("Code: 190") && body.contains("different array size"),
            "`{sql}` unexpected HTTP error body: {body}"
        );
    }

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn one_sided_structural_hints_do_not_corrupt_if_coalesce_union_wire_values() {
    let g = DirGuard(temp_dir("one_sided_hints"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE t_mix (id Int64, n Int64, c UInt8) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_mix VALUES (1, 1, 1), (2, 0, 0), (3, 300, 0)")
        .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. if(n > 0, [], arrayFilter(...)): must send ['a', 'b'], NEVER [NULL, NULL]!
    let q_if_empty =
        "SELECT id, if(n > 0, [], arrayFilter(x -> x != '', ['a', 'b'])) FROM t_mix WHERE id IN (1, 2) ORDER BY id";
    let tcp_if_empty = native_tcp_query(tcp_addr, q_if_empty).unwrap();
    assert_eq!(tcp_if_empty.columns[1].1, "Array(String)");
    assert_eq!(
        tcp_if_empty.rows,
        vec![
            vec![NativeVal::Int(1), NativeVal::Arr(vec![])],
            vec![
                NativeVal::Int(2),
                NativeVal::Arr(vec![
                    NativeVal::Str("a".into()),
                    NativeVal::Str("b".into()),
                ]),
            ],
        ]
    );
    let (http_if_empty_types, http_if_empty_data) = http_json_compact(&http_addr, q_if_empty);
    assert_eq!(http_if_empty_types, vec!["Int64", "Array(String)"]);
    assert_eq!(
        http_if_empty_data,
        vec![
            JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Array(vec![])]),
            JsonValue::Array(vec![
                JsonValue::Int(2),
                JsonValue::Array(vec![
                    JsonValue::String("a".into()),
                    JsonValue::String("b".into()),
                ]),
            ]),
        ]
    );

    // 2. if(c > 0, [0], groupArray(n)) with n = 300: must send [300], NEVER [44]!
    let q_if_u8 =
        "SELECT c, if(c > 0, [0], groupArray(n)) FROM t_mix WHERE id IN (1, 3) GROUP BY c ORDER BY c";
    let tcp_if_u8 = native_tcp_query(tcp_addr, q_if_u8).unwrap();
    assert_eq!(tcp_if_u8.columns[1].1, "Array(Int64)");
    assert_eq!(
        tcp_if_u8.rows,
        vec![
            vec![NativeVal::UInt(0), NativeVal::Arr(vec![NativeVal::Int(300)])],
            vec![NativeVal::UInt(1), NativeVal::Arr(vec![NativeVal::Int(0)])],
        ]
    );
    let (http_if_u8_types, http_if_u8_data) = http_json_compact(&http_addr, q_if_u8);
    assert_eq!(http_if_u8_types, vec!["UInt8", "Array(Int64)"]);
    assert_eq!(
        http_if_u8_data,
        vec![
            JsonValue::Array(vec![
                JsonValue::Int(0),
                JsonValue::Array(vec![JsonValue::Int(300)]),
            ]),
            JsonValue::Array(vec![
                JsonValue::Int(1),
                JsonValue::Array(vec![JsonValue::Int(0)]),
            ]),
        ]
    );

    // 3. coalesce(arrayFilter(...), []) and ifNull(groupArray(n), [0])
    let q_coal = "SELECT coalesce(arrayFilter(x -> x != '', ['a', 'b']), [])";
    let tcp_coal = native_tcp_query(tcp_addr, q_coal).unwrap();
    assert_eq!(tcp_coal.columns[0].1, "Array(String)");
    assert_eq!(
        tcp_coal.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Str("a".into()),
            NativeVal::Str("b".into()),
        ])]]
    );

    let q_ifnull = "SELECT ifNull(groupArray(n), [0]) FROM t_mix WHERE id = 3";
    let tcp_ifnull = native_tcp_query(tcp_addr, q_ifnull).unwrap();
    assert_eq!(tcp_ifnull.columns[0].1, "Array(Int64)");
    assert_eq!(
        tcp_ifnull.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::Int(300)])]]
    );

    // 4. UNION ALL mixing [] / [0] with untyped arrayFilter / groupArray
    let q_union_empty =
        "SELECT [] AS v UNION ALL SELECT arrayFilter(x -> x != '', ['a', 'b']) AS v";
    let tcp_ue = native_tcp_query(tcp_addr, q_union_empty).unwrap();
    assert_eq!(tcp_ue.columns[0].1, "Array(String)");
    assert_eq!(
        tcp_ue.rows,
        vec![
            vec![NativeVal::Arr(vec![])],
            vec![NativeVal::Arr(vec![
                NativeVal::Str("a".into()),
                NativeVal::Str("b".into()),
            ])],
        ]
    );

    let q_union_u8 = "SELECT [0] AS v UNION ALL SELECT groupArray(n) AS v FROM t_mix WHERE id = 3";
    let tcp_uu = native_tcp_query(tcp_addr, q_union_u8).unwrap();
    assert_eq!(tcp_uu.columns[0].1, "Array(Int64)");
    assert_eq!(
        tcp_uu.rows,
        vec![
            vec![NativeVal::Arr(vec![NativeVal::Int(0)])],
            vec![NativeVal::Arr(vec![NativeVal::Int(300)])],
        ]
    );

    // 5. Both-sides typed structural merges still compute exact ClickHouse supertypes.
    let tcp_both_str = native_tcp_query(tcp_addr, "SELECT if(1, [], ['a', 'b'])").unwrap();
    assert_eq!(tcp_both_str.columns[0].1, "Array(String)");
    assert_eq!(tcp_both_str.rows, vec![vec![NativeVal::Arr(vec![])]]);

    let tcp_both_u16 = native_tcp_query(tcp_addr, "SELECT if(0, [1], [300])").unwrap();
    assert_eq!(tcp_both_u16.columns[0].1, "Array(UInt16)");
    assert_eq!(
        tcp_both_u16.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::UInt(300)])]]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn json_extract_kv_narrow_int_ranges_and_tuple_object_values() {
    let g = DirGuard(temp_dir("jkv_narrow_and_tuple_obj"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // Narrow integer range checks: 300 as UInt8 must yield 0 (or NULL for Nullable), NEVER 44.
    let q_u8 = r#"SELECT JSONExtractKeysAndValues('{"ok":200,"over":300,"neg":-1}', 'UInt8')"#;
    let tcp_u8 = native_tcp_query(tcp_addr, q_u8).unwrap();
    assert_eq!(tcp_u8.columns[0].1, "Array(Tuple(String, UInt8))");
    assert_eq!(
        tcp_u8.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("neg".into()), NativeVal::UInt(0)]),
            NativeVal::Tuple(vec![NativeVal::Str("ok".into()), NativeVal::UInt(200)]),
            NativeVal::Tuple(vec![NativeVal::Str("over".into()), NativeVal::UInt(0)]),
        ])]]
    );
    let (http_u8_types, http_u8_data) = http_json_compact(&http_addr, q_u8);
    assert_eq!(http_u8_types, vec!["Array(Tuple(String, UInt8))"]);
    assert_eq!(
        http_u8_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("neg".into()), JsonValue::Int(0)]),
            JsonValue::Array(vec![JsonValue::String("ok".into()), JsonValue::Int(200)]),
            JsonValue::Array(vec![JsonValue::String("over".into()), JsonValue::Int(0)]),
        ])])]
    );

    let q_u8_null =
        r#"SELECT JSONExtractKeysAndValues('{"ok":200,"over":300,"neg":-1}', 'Nullable(UInt8)')"#;
    let tcp_u8n = native_tcp_query(tcp_addr, q_u8_null).unwrap();
    assert_eq!(tcp_u8n.columns[0].1, "Array(Tuple(String, Nullable(UInt8)))");
    assert_eq!(
        tcp_u8n.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("neg".into()), NativeVal::Null]),
            NativeVal::Tuple(vec![NativeVal::Str("ok".into()), NativeVal::UInt(200)]),
            NativeVal::Tuple(vec![NativeVal::Str("over".into()), NativeVal::Null]),
        ])]]
    );
    let (http_u8n_types, http_u8n_data) = http_json_compact(&http_addr, q_u8_null);
    assert_eq!(http_u8n_types, vec!["Array(Tuple(String, Nullable(UInt8)))"]);
    assert_eq!(
        http_u8n_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("neg".into()), JsonValue::Null]),
            JsonValue::Array(vec![JsonValue::String("ok".into()), JsonValue::Int(200)]),
            JsonValue::Array(vec![JsonValue::String("over".into()), JsonValue::Null]),
        ])])]
    );

    // Int8 out-of-range (200) must yield 0, NEVER -56; Nullable(UInt16) out-of-range (70000) yields NULL.
    let q_i8 = r#"SELECT JSONExtractKeysAndValues('{"ok":-100,"over":200}', 'Int8')"#;
    let tcp_i8 = native_tcp_query(tcp_addr, q_i8).unwrap();
    assert_eq!(tcp_i8.columns[0].1, "Array(Tuple(String, Int8))");
    assert_eq!(
        tcp_i8.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("ok".into()), NativeVal::Int(-100)]),
            NativeVal::Tuple(vec![NativeVal::Str("over".into()), NativeVal::Int(0)]),
        ])]]
    );
    let q_u16n =
        r#"SELECT JSONExtractKeysAndValues('{"ok":1000,"over":70000}', 'Nullable(UInt16)')"#;
    let tcp_u16n = native_tcp_query(tcp_addr, q_u16n).unwrap();
    assert_eq!(tcp_u16n.columns[0].1, "Array(Tuple(String, Nullable(UInt16)))");
    assert_eq!(
        tcp_u16n.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("ok".into()), NativeVal::UInt(1000)]),
            NativeVal::Tuple(vec![NativeVal::Str("over".into()), NativeVal::Null]),
        ])]]
    );

    // Tuple(...) value type on JSON objects (named, reordered) AND JSON arrays.
    for q in [
        r#"SELECT JSONExtractKeysAndValues('{"k":{"a":1,"b":"x"}}', 'Tuple(a Int64, b String)')"#,
        r#"SELECT JSONExtractKeysAndValues('{"k":{"b":"x","a":1}}', 'Tuple(a Int64, b String)')"#,
        r#"SELECT JSONExtractKeysAndValues('{"k":[1,"x"]}', 'Tuple(Int64, String)')"#,
    ] {
        let tcp_t = native_tcp_query(tcp_addr, q).unwrap();
        assert_eq!(tcp_t.columns[0].1, "Array(Tuple(String, Tuple(Int64, String)))", "{q}");
        assert_eq!(
            tcp_t.rows,
            vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
                NativeVal::Str("k".into()),
                NativeVal::Tuple(vec![NativeVal::Int(1), NativeVal::Str("x".into())]),
            ])])]],
            "{q}"
        );
        let (http_t_types, http_t_data) = http_json_compact(&http_addr, q);
        assert_eq!(
            http_t_types,
            vec!["Array(Tuple(String, Tuple(Int64, String)))"],
            "{q}"
        );
        assert_eq!(
            http_t_data,
            vec![JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Array(vec![
                    JsonValue::String("k".into()),
                    JsonValue::Array(vec![JsonValue::Int(1), JsonValue::String("x".into())]),
                ]),
            ])])],
            "{q}"
        );
    }

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn uint64_above_i64_max_mixed_with_signed_int64_preserves_nonzero_value() {
    let g = DirGuard(temp_dir("u64_signed_union"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t_big_u64 (id Int64, h UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_big_u64 VALUES (1, '10000000000000000000')")
        .unwrap();
    db.custom_tables().flush_table("t_big_u64").unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    let sql = "SELECT max(h) AS v FROM t_big_u64 UNION ALL SELECT toInt64(-1) AS v";
    let tcp = native_tcp_query(tcp_addr, sql).unwrap();
    assert_eq!(tcp.columns[0].1, "Float64");
    let mut tcp_vals: Vec<f64> = tcp
        .rows
        .iter()
        .map(|r| match r[0] {
            NativeVal::Float(f) => f,
            ref other => panic!("expected Float64 in UNION, got {other:?}"),
        })
        .collect();
    tcp_vals.sort_by(|a, b| a.total_cmp(b));
    assert_eq!(tcp_vals.len(), 2);
    assert!((tcp_vals[0] - (-1.0)).abs() < 1e-6, "got {tcp_vals:?}");
    assert!(tcp_vals[1] > 9.0e18, "UInt64 > i64::MAX must not become 0: {tcp_vals:?}");

    let (http_types, http_data) = http_json_compact(&http_addr, sql);
    assert_eq!(http_types, vec!["Float64"]);
    assert_eq!(http_data.len(), 2);

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn arrayzip_over_group_array_split_map_and_untyped_expressions() {
    let g = DirGuard(temp_dir("arrayzip_dynamic_exprs"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE t_zip (id Int64, v Int64, attrs Map(String, Int64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO t_zip VALUES (1, 10, map('p', 1, 'q', 2)), (2, 20, map('p', 3, 'q', 4))",
    )
    .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. arrayZip(splitByChar(...), groupArray(v))
    let q1 = "SELECT arrayZip(splitByChar(',', 'a,b'), groupArray(v)) FROM t_zip";
    let tcp1 = native_tcp_query(tcp_addr, q1).unwrap();
    assert_eq!(tcp1.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp1.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("a".into()), NativeVal::Int(10)]),
            NativeVal::Tuple(vec![NativeVal::Str("b".into()), NativeVal::Int(20)]),
        ])]]
    );
    let (http1_types, http1_data) = http_json_compact(&http_addr, q1);
    assert_eq!(http1_types, vec!["Array(Tuple(String, Int64))"]);
    assert_eq!(
        http1_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("a".into()), JsonValue::Int(10)]),
            JsonValue::Array(vec![JsonValue::String("b".into()), JsonValue::Int(20)]),
        ])])]
    );

    // 2. arrayZip(arrayMap(...), splitByChar(...))
    let q2 = "SELECT arrayZip(arrayMap(x -> x + 1, [1, 2]), splitByChar(',', 'x,y'))";
    let tcp2 = native_tcp_query(tcp_addr, q2).unwrap();
    assert_eq!(tcp2.columns[0].1, "Array(Tuple(Int64, String))");
    assert_eq!(
        tcp2.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Int(2), NativeVal::Str("x".into())]),
            NativeVal::Tuple(vec![NativeVal::Int(3), NativeVal::Str("y".into())]),
        ])]]
    );
    let (http2_types, _) = http_json_compact(&http_addr, q2);
    assert_eq!(http2_types, vec!["Array(Tuple(Int64, String))"]);

    // 3. arrayZip(mapKeys(attrs), mapValues(attrs))
    let q3 = "SELECT arrayZip(mapKeys(attrs), mapValues(attrs)) FROM t_zip WHERE id = 1";
    let tcp3 = native_tcp_query(tcp_addr, q3).unwrap();
    assert_eq!(tcp3.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp3.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("p".into()), NativeVal::Int(1)]),
            NativeVal::Tuple(vec![NativeVal::Str("q".into()), NativeVal::Int(2)]),
        ])]]
    );
    let (http3_types, _) = http_json_compact(&http_addr, q3);
    assert_eq!(http3_types, vec!["Array(Tuple(String, Int64))"]);

    // 4. arrayZip with an untyped expression exercises runtime tuple sampling (never Array(String)).
    let q4 = "SELECT arrayZip(splitByChar(',', 'm,n'), JSONExtract(doc, 'Array(Int64)')) \
              FROM (SELECT '[7,8]' AS doc)";
    let tcp4 = native_tcp_query(tcp_addr, q4).unwrap();
    assert_eq!(tcp4.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp4.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("m".into()), NativeVal::Int(7)]),
            NativeVal::Tuple(vec![NativeVal::Str("n".into()), NativeVal::Int(8)]),
        ])]]
    );
    let (http4_types, http4_data) = http_json_compact(&http_addr, q4);
    assert_eq!(http4_types, vec!["Array(Tuple(String, Int64))"]);
    assert_eq!(
        http4_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::String("m".into()), JsonValue::Int(7)]),
            JsonValue::Array(vec![JsonValue::String("n".into()), JsonValue::Int(8)]),
        ])])]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn json_extract_kv_narrow_int_aliases_and_unnamed_tuple_object_rejection() {
    let g = DirGuard(temp_dir("jkv_aliases_and_unnamed_tuple"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // Narrow integer aliases (TINYINT, INT1, SMALLINT, INT2, INT4) enforce exact bounds (no wrap).
    for (alias, expected_ty, ok_val, over_val) in [
        ("TINYINT", "Array(Tuple(String, Int8))", 100i64, 200i64),
        ("INT1", "Array(Tuple(String, Int8))", -100, 200),
        ("SMALLINT", "Array(Tuple(String, Int16))", 1000, 40000),
        ("INT2", "Array(Tuple(String, Int16))", -1000, 40000),
        ("INT4", "Array(Tuple(String, Int32))", 100_000, 3_000_000_000),
    ] {
        let q = format!(
            r#"SELECT JSONExtractKeysAndValues('{{"ok":{ok_val},"over":{over_val}}}', '{alias}')"#
        );
        let tcp = native_tcp_query(tcp_addr, &q).unwrap();
        assert_eq!(tcp.columns[0].1, expected_ty, "{q}");
        assert_eq!(
            tcp.rows,
            vec![vec![NativeVal::Arr(vec![
                NativeVal::Tuple(vec![NativeVal::Str("ok".into()), NativeVal::Int(ok_val)]),
                NativeVal::Tuple(vec![NativeVal::Str("over".into()), NativeVal::Int(0)]),
            ])]],
            "{q}"
        );
        let (http_types, http_data) = http_json_compact(&http_addr, &q);
        assert_eq!(http_types, vec![expected_ty], "{q}");
        assert_eq!(
            http_data,
            vec![JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Array(vec![JsonValue::String("ok".into()), JsonValue::Int(ok_val)]),
                JsonValue::Array(vec![JsonValue::String("over".into()), JsonValue::Int(0)]),
            ])])],
            "{q}"
        );

        let q_null = format!(
            r#"SELECT JSONExtractKeysAndValues('{{"ok":{ok_val},"over":{over_val}}}', 'Nullable({alias})')"#
        );
        let inner_ty = expected_ty
            .strip_prefix("Array(Tuple(String, ")
            .unwrap()
            .strip_suffix("))")
            .unwrap();
        let expected_null_ty = format!("Array(Tuple(String, Nullable({inner_ty})))");
        let tcp_n = native_tcp_query(tcp_addr, &q_null).unwrap();
        assert_eq!(tcp_n.columns[0].1, expected_null_ty, "{q_null}");
        assert_eq!(
            tcp_n.rows,
            vec![vec![NativeVal::Arr(vec![
                NativeVal::Tuple(vec![NativeVal::Str("ok".into()), NativeVal::Int(ok_val)]),
                NativeVal::Tuple(vec![NativeVal::Str("over".into()), NativeVal::Null]),
            ])]],
            "{q_null}"
        );
    }

    // Unnamed Tuple(...) over a JSON object succeeds (matching v1.12.0 non-refusal) and fills
    // elements positionally from the object's values (`JsonValue::Object` is a `BTreeMap`, so
    // `{"b":"x","a":1}` yields values `1`, `"x"` in sorted key order, coerced to String/Int64).
    let q_unnamed =
        r#"SELECT JSONExtractKeysAndValues('{"k":{"b":"x","a":1}}', 'Tuple(String, Int64)')"#;
    let tcp_u = native_tcp_query(tcp_addr, q_unnamed)
        .expect("unnamed Tuple over JSON object must succeed over Native TCP");
    assert_eq!(
        tcp_u.columns[0].1,
        "Array(Tuple(String, Tuple(String, Int64)))",
        "{q_unnamed}"
    );
    assert_eq!(
        tcp_u.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
            NativeVal::Str("k".into()),
            NativeVal::Tuple(vec![NativeVal::Str("1".into()), NativeVal::Int(0)]),
        ])])]],
        "{q_unnamed}"
    );
    let (http_types, http_data) = http_json_compact(&http_addr, q_unnamed);
    assert_eq!(
        http_types,
        vec!["Array(Tuple(String, Tuple(String, Int64)))"],
        "{q_unnamed}"
    );
    assert_eq!(
        http_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("k".into()),
                JsonValue::Array(vec![JsonValue::String("1".into()), JsonValue::Int(0)]),
            ]),
        ])])],
        "{q_unnamed}"
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn arrayzip_untyped_inside_subquery_cte_and_union() {
    let g = DirGuard(temp_dir("arrayzip_subquery_cte_union"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    let expected_row = vec![NativeVal::Arr(vec![
        NativeVal::Tuple(vec![NativeVal::Str("a".into()), NativeVal::Int(1)]),
        NativeVal::Tuple(vec![NativeVal::Str("b".into()), NativeVal::Int(2)]),
    ])];
    let expected_http_row = JsonValue::Array(vec![JsonValue::Array(vec![
        JsonValue::Array(vec![JsonValue::String("a".into()), JsonValue::Int(1)]),
        JsonValue::Array(vec![JsonValue::String("b".into()), JsonValue::Int(2)]),
    ])]);

    // 1. Subquery (projected column and SELECT *)
    for q in [
        "SELECT z FROM (SELECT arrayZip(splitByChar(',', 'a,b'), JSONExtract('[1,2]', 'Array(Int64)')) AS z)",
        "SELECT * FROM (SELECT arrayZip(splitByChar(',', 'a,b'), JSONExtract('[1,2]', 'Array(Int64)')) AS z)",
        // 2. CTE (projected column and SELECT *)
        "WITH c AS (SELECT arrayZip(splitByChar(',', 'a,b'), JSONExtract('[1,2]', 'Array(Int64)')) AS z) SELECT z FROM c",
        "WITH c AS (SELECT arrayZip(splitByChar(',', 'a,b'), JSONExtract('[1,2]', 'Array(Int64)')) AS z) SELECT * FROM c",
    ] {
        let tcp = native_tcp_query(tcp_addr, q).unwrap();
        assert_eq!(tcp.columns[0].1, "Array(Tuple(String, Int64))", "{q}");
        assert_eq!(tcp.rows, vec![expected_row.clone()], "{q}");
        let (http_types, http_data) = http_json_compact(&http_addr, q);
        assert_eq!(http_types, vec!["Array(Tuple(String, Int64))"], "{q}");
        assert_eq!(http_data, vec![expected_http_row.clone()], "{q}");
    }

    // 3. UNION ALL of two untyped arrayZip branches
    let q_union_untyped =
        "SELECT arrayZip(splitByChar(',', 'a,b'), JSONExtract('[1,2]', 'Array(Int64)')) AS z \
         UNION ALL \
         SELECT arrayZip(splitByChar(',', 'c,d'), JSONExtract('[3,4]', 'Array(Int64)')) AS z";
    let tcp_uu = native_tcp_query(tcp_addr, q_union_untyped).unwrap();
    assert_eq!(tcp_uu.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp_uu.rows,
        vec![
            expected_row.clone(),
            vec![NativeVal::Arr(vec![
                NativeVal::Tuple(vec![NativeVal::Str("c".into()), NativeVal::Int(3)]),
                NativeVal::Tuple(vec![NativeVal::Str("d".into()), NativeVal::Int(4)]),
            ])],
        ]
    );
    let (http_uu_types, _) = http_json_compact(&http_addr, q_union_untyped);
    assert_eq!(http_uu_types, vec!["Array(Tuple(String, Int64))"]);

    // 4. UNION ALL mixing static UInt8 arrayZip with untyped 300/400 arrayZip (never truncates to 44)
    let q_union_mixed =
        "SELECT arrayZip(['a', 'b'], [1, 2]) AS z \
         UNION ALL \
         SELECT arrayZip(splitByChar(',', 'c,d'), JSONExtract('[300,400]', 'Array(Int64)')) AS z";
    let tcp_um = native_tcp_query(tcp_addr, q_union_mixed).unwrap();
    assert_eq!(tcp_um.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp_um.rows,
        vec![
            expected_row,
            vec![NativeVal::Arr(vec![
                NativeVal::Tuple(vec![NativeVal::Str("c".into()), NativeVal::Int(300)]),
                NativeVal::Tuple(vec![NativeVal::Str("d".into()), NativeVal::Int(400)]),
            ])],
        ]
    );
    let (http_um_types, _) = http_json_compact(&http_addr, q_union_mixed);
    assert_eq!(http_um_types, vec!["Array(Tuple(String, Int64))"]);

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn arraymap_lambda_shadows_outer_column_and_if_null_preserves_nullability() {
    let g = DirGuard(temp_dir("lambda_shadow_and_if_null"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t_shadow (id Int64, x Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_shadow VALUES (1, 999)").unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. arrayMap lambda param `x` over untyped array must shadow outer Int64 column `x`.
    let q_shadow =
        r#"SELECT arrayMap(x -> x, JSONExtract('["hello","world"]', 'Array(String)')) FROM t_shadow"#;
    let tcp_sh = native_tcp_query(tcp_addr, q_shadow).unwrap();
    assert_eq!(tcp_sh.columns[0].1, "Array(String)");
    assert_eq!(
        tcp_sh.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Str("hello".into()),
            NativeVal::Str("world".into()),
        ])]]
    );
    let (http_sh_types, http_sh_data) = http_json_compact(&http_addr, q_shadow);
    assert_eq!(http_sh_types, vec!["Array(String)"]);
    assert_eq!(
        http_sh_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::String("hello".into()),
            JsonValue::String("world".into()),
        ])])]
    );

    // 2. if() with NULL inside Array, Tuple, and arrayMap must infer Nullable(...) so NULL is
    // never encoded as 0 over Native TCP.
    let q_arr_if = "SELECT [if(1, 10, NULL), if(0, 20, NULL)]";
    let tcp_ai = native_tcp_query(tcp_addr, q_arr_if).unwrap();
    assert_eq!(tcp_ai.columns[0].1, "Array(Nullable(Int64))");
    assert_eq!(
        tcp_ai.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Int(10),
            NativeVal::Null,
        ])]]
    );
    let (http_ai_types, http_ai_data) = http_json_compact(&http_addr, q_arr_if);
    assert_eq!(http_ai_types, vec!["Array(Nullable(Int64))"]);
    assert_eq!(
        http_ai_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(10),
            JsonValue::Null,
        ])])]
    );

    let q_tup_if = "SELECT tuple(1, if(0, 10, NULL))";
    let tcp_ti = native_tcp_query(tcp_addr, q_tup_if).unwrap();
    assert_eq!(tcp_ti.columns[0].1, "Tuple(UInt8, Nullable(Int64))");
    assert_eq!(
        tcp_ti.rows,
        vec![vec![NativeVal::Tuple(vec![
            NativeVal::UInt(1),
            NativeVal::Null,
        ])]]
    );
    let (http_ti_types, http_ti_data) = http_json_compact(&http_addr, q_tup_if);
    assert_eq!(http_ti_types, vec!["Tuple(UInt8, Nullable(Int64))"]);
    assert_eq!(
        http_ti_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::Null,
        ])])]
    );

    let q_map_if = "SELECT arrayMap(x -> if(x > 1, x, NULL), [1, 2])";
    let tcp_mi = native_tcp_query(tcp_addr, q_map_if).unwrap();
    assert_eq!(tcp_mi.columns[0].1, "Array(Nullable(UInt8))");
    assert_eq!(
        tcp_mi.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Null,
            NativeVal::UInt(2),
        ])]]
    );
    let (http_mi_types, http_mi_data) = http_json_compact(&http_addr, q_map_if);
    assert_eq!(http_mi_types, vec!["Array(Nullable(UInt8))"]);
    assert_eq!(
        http_mi_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Int(2),
        ])])]
    );

    let q_map_multi = "SELECT arrayMap(x -> multiIf(x = 1, NULL, x = 2, 20, 30), [1, 2, 3])";
    let tcp_mm = native_tcp_query(tcp_addr, q_map_multi).unwrap();
    assert_eq!(tcp_mm.columns[0].1, "Array(Nullable(Int64))");
    assert_eq!(
        tcp_mm.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Null,
            NativeVal::Int(20),
            NativeVal::Int(30),
        ])]]
    );
    let (http_mm_types, http_mm_data) = http_json_compact(&http_addr, q_map_multi);
    assert_eq!(http_mm_types, vec!["Array(Nullable(Int64))"]);
    assert_eq!(
        http_mm_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Int(20),
            JsonValue::Int(30),
        ])])]
    );

    let q_map_case = "SELECT arrayMap(x -> CASE WHEN x > 1 THEN x END, [1, 2])";
    let tcp_mc = native_tcp_query(tcp_addr, q_map_case).unwrap();
    assert_eq!(tcp_mc.columns[0].1, "Array(Nullable(UInt8))");
    assert_eq!(
        tcp_mc.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Null,
            NativeVal::UInt(2),
        ])]]
    );
    let (http_mc_types, http_mc_data) = http_json_compact(&http_addr, q_map_case);
    assert_eq!(http_mc_types, vec!["Array(Nullable(UInt8))"]);
    assert_eq!(
        http_mc_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Int(2),
        ])])]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn non_literal_null_and_untyped_if_branches_never_truncate_or_zero_nulls() {
    let g = DirGuard(temp_dir("nullif_arith_untyped_if"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t_null (id Int64, n Nullable(Int64)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_null VALUES (1, NULL), (2, 5)")
        .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. nullIf inside arrayMap/if must infer Nullable(UInt8), sending [NULL, 2], NEVER [0, 2].
    let q_nullif = "SELECT arrayMap(x -> if(x > 1, x, nullIf(x, 1)), [1, 2])";
    let tcp_ni = native_tcp_query(tcp_addr, q_nullif).unwrap();
    assert_eq!(tcp_ni.columns[0].1, "Array(Nullable(UInt8))");
    assert_eq!(
        tcp_ni.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Null,
            NativeVal::UInt(2),
        ])]]
    );
    let (http_ni_types, http_ni_data) = http_json_compact(&http_addr, q_nullif);
    assert_eq!(http_ni_types, vec!["Array(Nullable(UInt8))"]);
    assert_eq!(
        http_ni_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Int(2),
        ])])]
    );

    // 2. Arithmetic over Nullable expression/column inside array propagates Nullable(Int64).
    let q_arith = "SELECT [if(0, 10, NULL) + 1, if(1, 10, NULL) + 1]";
    let tcp_ar = native_tcp_query(tcp_addr, q_arith).unwrap();
    assert_eq!(tcp_ar.columns[0].1, "Array(Nullable(Int64))");
    assert_eq!(
        tcp_ar.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Null,
            NativeVal::Int(11),
        ])]]
    );
    let (http_ar_types, http_ar_data) = http_json_compact(&http_addr, q_arith);
    assert_eq!(http_ar_types, vec!["Array(Nullable(Int64))"]);
    assert_eq!(
        http_ar_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Int(11),
        ])])]
    );

    let q_col_arith = "SELECT id, [n + 1] FROM t_null ORDER BY id";
    let tcp_ca = native_tcp_query(tcp_addr, q_col_arith).unwrap();
    assert_eq!(tcp_ca.columns[1].1, "Array(Nullable(Int64))");
    assert_eq!(
        tcp_ca.rows,
        vec![
            vec![NativeVal::Int(1), NativeVal::Arr(vec![NativeVal::Null])],
            vec![NativeVal::Int(2), NativeVal::Arr(vec![NativeVal::Int(6)])],
        ]
    );
    let (http_ca_types, http_ca_data) = http_json_compact(&http_addr, q_col_arith);
    assert_eq!(http_ca_types, vec!["Int64", "Array(Nullable(Int64))"]);
    assert_eq!(
        http_ca_data,
        vec![
            JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Array(vec![JsonValue::Null])]),
            JsonValue::Array(vec![JsonValue::Int(2), JsonValue::Array(vec![JsonValue::Int(6)])]),
        ]
    );

    // 3. Untyped branch in if() / coalesce() must NOT adopt other branch's narrow UInt8 type
    // (must send [300, 2] as Array(Int64), NEVER [44, 2]).
    let q_untyped_if = "SELECT arrayMap(x -> if(x > 1, x, JSONExtract('300', 'Int64')), [1, 2])";
    let tcp_ui = native_tcp_query(tcp_addr, q_untyped_if).unwrap();
    assert_eq!(tcp_ui.columns[0].1, "Array(Int64)");
    assert_eq!(
        tcp_ui.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Int(300),
            NativeVal::Int(2),
        ])]]
    );
    let (http_ui_types, http_ui_data) = http_json_compact(&http_addr, q_untyped_if);
    assert_eq!(http_ui_types, vec!["Array(Int64)"]);
    assert_eq!(
        http_ui_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(300),
            JsonValue::Int(2),
        ])])]
    );

    let q_untyped_coal =
        "SELECT arrayMap(x -> coalesce(JSONExtract('300', 'Int64'), x), [1, 2])";
    let tcp_uc = native_tcp_query(tcp_addr, q_untyped_coal).unwrap();
    assert_eq!(tcp_uc.columns[0].1, "Array(Int64)");
    assert_eq!(
        tcp_uc.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Int(300),
            NativeVal::Int(300),
        ])]]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn low_cardinality_null_branch_and_multiword_unnamed_tuple_rejection() {
    let g = DirGuard(temp_dir("lc_null_and_multiword_tuple"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE t_lc (id Int64, status LowCardinality(String)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_lc VALUES (1, 'ok'), (2, 'err')")
        .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // if / multiIf / CASE with NULL over LowCardinality(String) must announce
    // LowCardinality(Nullable(String)), NEVER Nullable(LowCardinality(String)).
    for q in [
        "SELECT id, if(status = 'ok', status, NULL) FROM t_lc ORDER BY id",
        "SELECT id, multiIf(status = 'ok', status, NULL) FROM t_lc ORDER BY id",
        "SELECT id, CASE WHEN status = 'ok' THEN status END FROM t_lc ORDER BY id",
    ] {
        let tcp = native_tcp_query(tcp_addr, q).unwrap();
        assert_eq!(tcp.columns[1].1, "LowCardinality(Nullable(String))", "{q}");
        assert_eq!(
            tcp.rows,
            vec![
                vec![NativeVal::Int(1), NativeVal::Str("ok".into())],
                vec![NativeVal::Int(2), NativeVal::Null],
            ],
            "{q}"
        );
        let (http_types, http_data) = http_json_compact(&http_addr, q);
        assert_eq!(
            http_types,
            vec!["Int64", "LowCardinality(Nullable(String))"],
            "{q}"
        );
        assert_eq!(
            http_data,
            vec![
                JsonValue::Array(vec![JsonValue::Int(1), JsonValue::String("ok".into())]),
                JsonValue::Array(vec![JsonValue::Int(2), JsonValue::Null]),
            ],
            "{q}"
        );
    }

    // Multi-word unnamed Tuple types (DOUBLE PRECISION, CHARACTER VARYING) over JSON objects
    // succeed (matching v1.12.0 non-refusal) with canonical element types.
    for (q_mw, expected_ty, expected_tcp_val, expected_http_val) in [
        (
            r#"SELECT JSONExtractKeysAndValues('{"k":{"DOUBLE":1.5}}', 'Tuple(DOUBLE PRECISION)')"#,
            "Array(Tuple(String, Tuple(Float64)))",
            NativeVal::Float(1.5),
            JsonValue::Float(1.5),
        ),
        (
            r#"SELECT JSONExtractKeysAndValues('{"k":{"CHARACTER":"hi"}}', 'Tuple(CHARACTER VARYING)')"#,
            "Array(Tuple(String, Tuple(String)))",
            NativeVal::Str("hi".into()),
            JsonValue::String("hi".into()),
        ),
    ] {
        let tcp_mw = native_tcp_query(tcp_addr, q_mw)
            .expect("multi-word unnamed Tuple over JSON object must succeed over TCP");
        assert_eq!(tcp_mw.columns[0].1, expected_ty, "`{q_mw}`");
        assert_eq!(
            tcp_mw.rows,
            vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
                NativeVal::Str("k".into()),
                NativeVal::Tuple(vec![expected_tcp_val]),
            ])])]],
            "`{q_mw}`"
        );
        let (ht, hd) = http_json_compact(&http_addr, q_mw);
        assert_eq!(ht, vec![expected_ty], "`{q_mw}`");
        assert_eq!(
            hd,
            vec![JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Array(vec![
                    JsonValue::String("k".into()),
                    JsonValue::Array(vec![expected_http_val]),
                ]),
            ])])],
            "`{q_mw}`"
        );
    }

    // Multi-word unnamed Tuple over JSON array still extracts cleanly with canonical Float64 type.
    let q_ok = r#"SELECT JSONExtractKeysAndValues('{"k":[1.5]}', 'Tuple(DOUBLE PRECISION)')"#;
    let tcp_ok = native_tcp_query(tcp_addr, q_ok).unwrap();
    assert_eq!(tcp_ok.columns[0].1, "Array(Tuple(String, Tuple(Float64)))");
    assert_eq!(
        tcp_ok.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
            NativeVal::Str("k".into()),
            NativeVal::Tuple(vec![NativeVal::Float(1.5)]),
        ])])]]
    );
    let (http_ok_types, http_ok_data) = http_json_compact(&http_addr, q_ok);
    assert_eq!(http_ok_types, vec!["Array(Tuple(String, Tuple(Float64)))"]);
    assert_eq!(
        http_ok_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("k".into()),
                JsonValue::Array(vec![JsonValue::Float(1.5)]),
            ]),
        ])])]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn nested_cte_union_join_and_array_join_preserve_tuple_and_element_types() {
    let g = DirGuard(temp_dir("nested_cte_join_array_join"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. Nested/chained CTEs + UNION ALL propagate untyped arrayZip hints.
    let q_cte_union =
        "WITH a AS (SELECT arrayZip(splitByChar(',', 'x,y'), JSONExtract('[1,2]', 'Array(Int64)')) AS z), \
              b AS (SELECT z FROM a) \
         SELECT z FROM b \
         UNION ALL \
         SELECT arrayZip(splitByChar(',', 'x,y'), JSONExtract('[1,2]', 'Array(Int64)')) AS z";
    let expected_zip = NativeVal::Arr(vec![
        NativeVal::Tuple(vec![NativeVal::Str("x".into()), NativeVal::Int(1)]),
        NativeVal::Tuple(vec![NativeVal::Str("y".into()), NativeVal::Int(2)]),
    ]);
    let tcp_cu = native_tcp_query(tcp_addr, q_cte_union).unwrap();
    assert_eq!(tcp_cu.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp_cu.rows,
        vec![vec![expected_zip.clone()], vec![expected_zip]]
    );
    let (http_cu_types, http_cu_data) = http_json_compact(&http_addr, q_cte_union);
    assert_eq!(http_cu_types, vec!["Array(Tuple(String, Int64))"]);
    assert_eq!(http_cu_data.len(), 2);

    // 2. JOIN propagation of untyped arrayZip from a CTE.
    let q_join =
        "WITH a AS (SELECT 1 AS k, arrayZip(splitByChar(',', 'p,q'), JSONExtract('[7,8]', 'Array(Int64)')) AS z) \
         SELECT a.z FROM (SELECT 1 AS k) AS l JOIN a ON l.k = a.k";
    let tcp_j = native_tcp_query(tcp_addr, q_join).unwrap();
    assert_eq!(tcp_j.columns[0].1, "Array(Tuple(String, Int64))");
    assert_eq!(
        tcp_j.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![NativeVal::Str("p".into()), NativeVal::Int(7)]),
            NativeVal::Tuple(vec![NativeVal::Str("q".into()), NativeVal::Int(8)]),
        ])]]
    );
    let (http_j_types, _) = http_json_compact(&http_addr, q_join);
    assert_eq!(http_j_types, vec!["Array(Tuple(String, Int64))"]);

    // 3. ARRAY JOIN over an array column from a subquery unwraps Array(UInt8) -> UInt8 (never []).
    let q_aj_scalar = "SELECT x FROM (SELECT [1, 2] AS x) ARRAY JOIN x";
    let tcp_ajs = native_tcp_query(tcp_addr, q_aj_scalar).unwrap();
    assert_eq!(tcp_ajs.columns[0].1, "UInt8");
    assert_eq!(
        tcp_ajs.rows,
        vec![vec![NativeVal::UInt(1)], vec![NativeVal::UInt(2)]]
    );
    let (http_ajs_types, http_ajs_data) = http_json_compact(&http_addr, q_aj_scalar);
    assert_eq!(http_ajs_types, vec!["UInt8"]);
    assert_eq!(
        http_ajs_data,
        vec![
            JsonValue::Array(vec![JsonValue::Int(1)]),
            JsonValue::Array(vec![JsonValue::Int(2)]),
        ]
    );

    // 4. ARRAY JOIN over an untyped arrayZip column unwraps to Tuple(String, Int64) (never Array(Tuple(String, Nothing))).
    let q_aj_untyped =
        "SELECT z FROM (SELECT arrayZip(splitByChar(',', 'a,b'), JSONExtract('[10,20]', 'Array(Int64)')) AS z) ARRAY JOIN z";
    let tcp_aju = native_tcp_query(tcp_addr, q_aj_untyped).unwrap();
    assert_eq!(tcp_aju.columns[0].1, "Tuple(String, Int64)");
    assert_eq!(
        tcp_aju.rows,
        vec![
            vec![NativeVal::Tuple(vec![
                NativeVal::Str("a".into()),
                NativeVal::Int(10),
            ])],
            vec![NativeVal::Tuple(vec![
                NativeVal::Str("b".into()),
                NativeVal::Int(20),
            ])],
        ]
    );
    let (http_aju_types, http_aju_data) = http_json_compact(&http_addr, q_aj_untyped);
    assert_eq!(http_aju_types, vec!["Tuple(String, Int64)"]);
    assert_eq!(
        http_aju_data,
        vec![
            JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::Int(10),
            ])]),
            JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::String("b".into()),
                JsonValue::Int(20),
            ])]),
        ]
    );

    // 5. Aliased ARRAY JOIN over typed arrayZip unwraps Array(Tuple(UInt8, String)) -> Tuple(UInt8, String).
    let q_aj_alias = "SELECT elem FROM (SELECT arrayZip([1, 2], ['a', 'b']) AS z) ARRAY JOIN z AS elem";
    let tcp_aja = native_tcp_query(tcp_addr, q_aj_alias).unwrap();
    assert_eq!(tcp_aja.columns[0].1, "Tuple(UInt8, String)");
    assert_eq!(
        tcp_aja.rows,
        vec![
            vec![NativeVal::Tuple(vec![
                NativeVal::UInt(1),
                NativeVal::Str("a".into()),
            ])],
            vec![NativeVal::Tuple(vec![
                NativeVal::UInt(2),
                NativeVal::Str("b".into()),
            ])],
        ]
    );
    let (http_aja_types, _) = http_json_compact(&http_addr, q_aj_alias);
    assert_eq!(http_aja_types, vec!["Tuple(UInt8, String)"]);

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn nullable_scalar_funcs_coalesce_named_tuple_keywords_and_late_null_sampling() {
    let g = DirGuard(temp_dir("nullable_funcs_coalesce_keywords_sampling"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t_null_fn (id Int64, n Nullable(Int64)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_null_fn VALUES (1, NULL), (2, 5)")
        .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. NULL-preserving functions (toInt64, toString, lower, etc.) over Nullable args inside
    // arrays, tuples, and arrayMap must infer Nullable(...) and preserve NULLs on Native TCP & HTTP.
    let q_map_i64 = "SELECT arrayMap(x -> toInt64(x), [1, NULL])";
    let tcp_mi = native_tcp_query(tcp_addr, q_map_i64).unwrap();
    assert_eq!(tcp_mi.columns[0].1, "Array(Nullable(Int64))");
    assert_eq!(
        tcp_mi.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Int(1),
            NativeVal::Null,
        ])]]
    );
    let (http_mi_types, http_mi_data) = http_json_compact(&http_addr, q_map_i64);
    assert_eq!(http_mi_types, vec!["Array(Nullable(Int64))"]);
    assert_eq!(
        http_mi_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::Null,
        ])])]
    );

    let q_map_str = "SELECT arrayMap(x -> toString(x), [1, NULL])";
    let tcp_ms = native_tcp_query(tcp_addr, q_map_str).unwrap();
    assert_eq!(tcp_ms.columns[0].1, "Array(Nullable(String))");
    assert_eq!(
        tcp_ms.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Str("1".into()),
            NativeVal::Null,
        ])]]
    );
    let (http_ms_types, http_ms_data) = http_json_compact(&http_addr, q_map_str);
    assert_eq!(http_ms_types, vec!["Array(Nullable(String))"]);
    assert_eq!(
        http_ms_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::String("1".into()),
            JsonValue::Null,
        ])])]
    );

    let q_map_lower = "SELECT arrayMap(x -> lower(x), ['AB', NULL])";
    let tcp_ml = native_tcp_query(tcp_addr, q_map_lower).unwrap();
    assert_eq!(tcp_ml.columns[0].1, "Array(Nullable(String))");
    assert_eq!(
        tcp_ml.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Str("ab".into()),
            NativeVal::Null,
        ])]]
    );
    let (http_ml_types, http_ml_data) = http_json_compact(&http_addr, q_map_lower);
    assert_eq!(http_ml_types, vec!["Array(Nullable(String))"]);
    assert_eq!(
        http_ml_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::String("ab".into()),
            JsonValue::Null,
        ])])]
    );

    let q_map_untyped =
        "SELECT arrayMap(x -> toInt64(x), JSONExtract('[1, null]', 'Array(Nullable(Int64))'))";
    let tcp_mu = native_tcp_query(tcp_addr, q_map_untyped).unwrap();
    assert_eq!(tcp_mu.columns[0].1, "Array(Nullable(Int64))");
    assert_eq!(
        tcp_mu.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Int(1),
            NativeVal::Null,
        ])]]
    );
    let (http_mu_types, http_mu_data) = http_json_compact(&http_addr, q_map_untyped);
    assert_eq!(http_mu_types, vec!["Array(Nullable(Int64))"]);
    assert_eq!(
        http_mu_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::Null,
        ])])]
    );

    let q_col_fn =
        "SELECT id, [toInt64(n)], tuple(id, toString(n)) FROM t_null_fn ORDER BY id";
    let tcp_cf = native_tcp_query(tcp_addr, q_col_fn).unwrap();
    assert_eq!(tcp_cf.columns[1].1, "Array(Nullable(Int64))");
    assert_eq!(tcp_cf.columns[2].1, "Tuple(Int64, Nullable(String))");
    assert_eq!(
        tcp_cf.rows,
        vec![
            vec![
                NativeVal::Int(1),
                NativeVal::Arr(vec![NativeVal::Null]),
                NativeVal::Tuple(vec![NativeVal::Int(1), NativeVal::Null]),
            ],
            vec![
                NativeVal::Int(2),
                NativeVal::Arr(vec![NativeVal::Int(5)]),
                NativeVal::Tuple(vec![NativeVal::Int(2), NativeVal::Str("5".into())]),
            ],
        ]
    );
    let (http_cf_types, http_cf_data) = http_json_compact(&http_addr, q_col_fn);
    assert_eq!(
        http_cf_types,
        vec![
            "Int64",
            "Array(Nullable(Int64))",
            "Tuple(Int64, Nullable(String))",
        ]
    );
    assert_eq!(
        http_cf_data,
        vec![
            JsonValue::Array(vec![
                JsonValue::Int(1),
                JsonValue::Array(vec![JsonValue::Null]),
                JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Null]),
            ]),
            JsonValue::Array(vec![
                JsonValue::Int(2),
                JsonValue::Array(vec![JsonValue::Int(5)]),
                JsonValue::Array(vec![JsonValue::Int(2), JsonValue::String("5".into())]),
            ]),
        ]
    );

    // 2. coalesce / ifNull with an untyped Float64 sibling must NOT adopt the other branch's Int64
    // (must announce Array(Float64) and preserve 1.5, NEVER truncate to Array(Int64) [1]).
    for q_coal in [
        "SELECT [coalesce(JSONExtract('1.5', 'Float64'), 0)]",
        "SELECT [ifNull(JSONExtract('1.5', 'Float64'), 0)]",
    ] {
        let tcp_c = native_tcp_query(tcp_addr, q_coal).unwrap();
        assert_eq!(tcp_c.columns[0].1, "Array(Float64)", "{q_coal}");
        assert_eq!(
            tcp_c.rows,
            vec![vec![NativeVal::Arr(vec![NativeVal::Float(1.5)])]],
            "{q_coal}"
        );
        let (http_c_types, http_c_data) = http_json_compact(&http_addr, q_coal);
        assert_eq!(http_c_types, vec!["Array(Float64)"], "{q_coal}");
        assert_eq!(
            http_c_data,
            vec![JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Float(1.5),
            ])])],
            "{q_coal}"
        );
    }

    // 3. Named tuple fields called `timestamp`, `double`, `character`, `signed`, `unsigned`
    // must parse as named fields whenever the remainder is a valid ClickHouse type.
    let q_kw_1 = r#"SELECT JSONExtractKeysAndValues('{"k":{"timestamp":42,"double":3.5}}', 'Tuple(timestamp Int64, double Float64)')"#;
    let tcp_kw1 = native_tcp_query(tcp_addr, q_kw_1).unwrap();
    assert_eq!(
        tcp_kw1.columns[0].1,
        "Array(Tuple(String, Tuple(Int64, Float64)))"
    );
    assert_eq!(
        tcp_kw1.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
            NativeVal::Str("k".into()),
            NativeVal::Tuple(vec![NativeVal::Int(42), NativeVal::Float(3.5)]),
        ])])]]
    );
    let (http_kw1_types, http_kw1_data) = http_json_compact(&http_addr, q_kw_1);
    assert_eq!(
        http_kw1_types,
        vec!["Array(Tuple(String, Tuple(Int64, Float64)))"]
    );
    assert_eq!(
        http_kw1_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("k".into()),
                JsonValue::Array(vec![JsonValue::Int(42), JsonValue::Float(3.5)]),
            ]),
        ])])]
    );

    let q_kw_2 = r#"SELECT JSONExtractKeysAndValues('{"k":{"character":"hi","signed":-7,"unsigned":9}}', 'Tuple(character String, signed Int32, unsigned UInt64)')"#;
    let tcp_kw2 = native_tcp_query(tcp_addr, q_kw_2).unwrap();
    assert_eq!(
        tcp_kw2.columns[0].1,
        "Array(Tuple(String, Tuple(String, Int32, UInt64)))"
    );
    assert_eq!(
        tcp_kw2.rows,
        vec![vec![NativeVal::Arr(vec![NativeVal::Tuple(vec![
            NativeVal::Str("k".into()),
            NativeVal::Tuple(vec![
                NativeVal::Str("hi".into()),
                NativeVal::Int(-7),
                NativeVal::UInt(9),
            ]),
        ])])]]
    );
    let (http_kw2_types, http_kw2_data) = http_json_compact(&http_addr, q_kw_2);
    assert_eq!(
        http_kw2_types,
        vec!["Array(Tuple(String, Tuple(String, Int32, UInt64)))"]
    );
    assert_eq!(
        http_kw2_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("k".into()),
                JsonValue::Array(vec![
                    JsonValue::String("hi".into()),
                    JsonValue::Int(-7),
                    JsonValue::Int(9),
                ]),
            ]),
        ])])]
    );

    // 4. arrayZip and ARRAY JOIN tuple sampling must NOT stop early at the first String value,
    // so a later NULL still produces Nullable(String) instead of sending "" for NULL.
    let q_zip_late_null =
        r#"SELECT arrayZip(['a', 'b'], JSONExtract('["x", null]', 'Array(Nullable(String))'))"#;
    let tcp_zln = native_tcp_query(tcp_addr, q_zip_late_null).unwrap();
    assert_eq!(
        tcp_zln.columns[0].1,
        "Array(Tuple(String, Nullable(String)))"
    );
    assert_eq!(
        tcp_zln.rows,
        vec![vec![NativeVal::Arr(vec![
            NativeVal::Tuple(vec![
                NativeVal::Str("a".into()),
                NativeVal::Str("x".into()),
            ]),
            NativeVal::Tuple(vec![NativeVal::Str("b".into()), NativeVal::Null]),
        ])]]
    );
    let (http_zln_types, http_zln_data) = http_json_compact(&http_addr, q_zip_late_null);
    assert_eq!(
        http_zln_types,
        vec!["Array(Tuple(String, Nullable(String)))"]
    );
    assert_eq!(
        http_zln_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::String("x".into()),
            ]),
            JsonValue::Array(vec![JsonValue::String("b".into()), JsonValue::Null]),
        ])])]
    );

    let q_aj_late_null = r#"SELECT z FROM (SELECT arrayZip(['a', 'b'], JSONExtract('["x", null]', 'Array(Nullable(String))')) AS arr) ARRAY JOIN arr AS z"#;
    let tcp_ajln = native_tcp_query(tcp_addr, q_aj_late_null).unwrap();
    assert_eq!(tcp_ajln.columns[0].1, "Tuple(String, Nullable(String))");
    assert_eq!(
        tcp_ajln.rows,
        vec![
            vec![NativeVal::Tuple(vec![
                NativeVal::Str("a".into()),
                NativeVal::Str("x".into()),
            ])],
            vec![NativeVal::Tuple(vec![
                NativeVal::Str("b".into()),
                NativeVal::Null,
            ])],
        ]
    );
    let (http_ajln_types, http_ajln_data) = http_json_compact(&http_addr, q_aj_late_null);
    assert_eq!(http_ajln_types, vec!["Tuple(String, Nullable(String))"]);
    assert_eq!(
        http_ajln_data,
        vec![
            JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::String("x".into()),
            ])]),
            JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::String("b".into()),
                JsonValue::Null,
            ])]),
        ]
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn untyped_nullable_args_union_float_int_array_and_deep_nested_tostartofyear() {
    let g = DirGuard(temp_dir("untyped_union_nest"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. Untyped argument inside scalar func inside array preserves NULL over Native and HTTP.
    let q_untyped = "SELECT [toInt64(arrayElement([1, NULL], 2))] AS a";
    let tcp_u = native_tcp_query(tcp_addr, q_untyped).unwrap();
    assert_eq!(tcp_u.columns[0].1, "Array(Nullable(Int64))");
    assert_eq!(tcp_u.rows, vec![vec![NativeVal::Arr(vec![NativeVal::Null])]]);
    let (http_u_types, http_u_data) = http_json_compact(&http_addr, q_untyped);
    assert_eq!(http_u_types, vec!["Array(Nullable(Int64))"]);
    assert_eq!(
        http_u_data,
        vec![JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::Null])])]
    );

    // 2. UNION with unknown Float64 left and Int64 right inside an array never truncates 1.5 -> 1.
    let q_union = "SELECT [v] AS a FROM (SELECT JSONExtract('1.5', 'Float64') AS v UNION ALL SELECT toInt64(1) AS v)";
    let tcp_un = native_tcp_query(tcp_addr, q_union).unwrap();
    assert_eq!(tcp_un.columns[0].1, "Array(Float64)");
    let mut vals: Vec<f64> = tcp_un
        .rows
        .iter()
        .map(|r| match &r[0] {
            NativeVal::Arr(items) => match &items[0] {
                NativeVal::Float(f) => *f,
                other => panic!("expected Float64 element in UNION array, got {other:?}"),
            },
            other => panic!("expected array, got {other:?}"),
        })
        .collect();
    vals.sort_by(|a, b| a.total_cmp(b));
    assert_eq!(vals.len(), 2);
    assert!((vals[0] - 1.0).abs() < 1e-9);
    assert!((vals[1] - 1.5).abs() < 1e-9);
    let (http_un_types, http_un_data) = http_json_compact(&http_addr, q_union);
    assert_eq!(http_un_types, vec!["Array(Float64)"]);
    assert_eq!(http_un_data.len(), 2);

    // 3. 30-deep nested toStartOfYear completes linearly (well under 5s) instead of 2^30.
    let mut expr = "toDate('2026-06-15')".to_string();
    for _ in 0..30 {
        expr = format!("toStartOfYear({expr})");
    }
    let q_deep = format!("SELECT {expr} AS d");
    let start = std::time::Instant::now();
    let tcp_d = native_tcp_query(tcp_addr, &q_deep).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "30-deep nested toStartOfYear took {:?}",
        start.elapsed()
    );
    assert_eq!(tcp_d.columns[0].1, "Date");
    let (http_d_types, http_d_data) = http_json_compact(&http_addr, &q_deep);
    assert_eq!(http_d_types, vec!["Date"]);
    assert_eq!(http_d_data.len(), 1);

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn null_lit_union_nullable_array_and_http_bool_formats() {
    let g = DirGuard(temp_dir("null_lit_union_bool_fmt"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    // 1. 3-branch UNION with leading NULL and untyped middle branch must not narrow [300, 400] to UInt8 [44, 144].
    let q_u3 = "SELECT v FROM (\
        SELECT NULL AS v \
        UNION ALL SELECT arrayElement([[300, 400]], 1) AS v \
        UNION ALL SELECT [0] AS v\
    )";
    let tcp_u3 = native_tcp_query(tcp_addr, q_u3).unwrap();
    let has_300_400 = tcp_u3.rows.iter().any(|r| match &r[0] {
        NativeVal::Arr(items) if items.len() == 2 => {
            let nums: Vec<i128> = items
                .iter()
                .filter_map(|x| match x {
                    NativeVal::Int(i) => Some(*i as i128),
                    NativeVal::UInt(u) => Some(*u as i128),
                    _ => None,
                })
                .collect();
            nums == vec![300, 400]
        }
        _ => false,
    });
    assert!(
        has_300_400,
        "3-branch UNION must preserve [300, 400] instead of wrapping to UInt8: {:?}",
        tcp_u3.rows
    );

    // 2. Scalar 3-branch UNION with leading NULL must not truncate JSONExtract('1.5','Float64') to 1.
    let q_s3 = "SELECT v FROM (\
        SELECT NULL AS v \
        UNION ALL SELECT JSONExtract('1.5', 'Float64') AS v \
        UNION ALL SELECT toInt64(1) AS v\
    )";
    let tcp_s3 = native_tcp_query(tcp_addr, q_s3).unwrap();
    assert!(
        tcp_s3
            .rows
            .iter()
            .any(|r| matches!(&r[0], NativeVal::Float(f) if (*f - 1.5).abs() < 1e-9)),
        "3-branch scalar UNION must preserve 1.5: {:?}",
        tcp_s3.rows
    );

    // 3. Not/Div/Mod/Concat NULL and /0, %0 inside arrays preserve NULL values over Native and HTTP.
    for (sql, label) in [
        ("SELECT [NOT NULL] AS a", "not_null"),
        ("SELECT [1 / 0] AS a", "div_zero"),
        ("SELECT [1 % 0] AS a", "mod_zero"),
        ("SELECT [NULL / 2] AS a", "div_null"),
        ("SELECT ['a' || NULL] AS a", "concat_null"),
    ] {
        let t = native_tcp_query(tcp_addr, sql).unwrap();
        assert_eq!(
            t.rows,
            vec![vec![NativeVal::Arr(vec![NativeVal::Null])]],
            "{label} Native value mismatch (col={}): {:?}",
            t.columns[0].1,
            t.rows
        );
        let (_, hd) = http_json_compact(&http_addr, sql);
        assert_eq!(
            hd,
            vec![JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::Null])])],
            "{label} HTTP value mismatch: {hd:?}"
        );
    }

    // 4. Nullable(UInt8) predicate (LIKE) emits 1/0 (or "1"/"0" in JSONStringsEachRow) across HTTP formats.
    let q_like = "SELECT 'abc' LIKE 'a%' AS b UNION ALL SELECT NULL AS b";
    let (st_je, body_je) = ch_http_post(&http_addr, &format!("{q_like} FORMAT JSONEachRow"));
    assert_eq!(st_je, 200, "JSONEachRow: {body_je}");
    assert!(body_je.contains("\"b\":1"), "JSONEachRow expected 1, got: {body_je}");
    assert!(!body_je.contains("true"), "JSONEachRow must not emit true: {body_je}");

    let (st_js, body_js) = ch_http_post(&http_addr, &format!("{q_like} FORMAT JSONStringsEachRow"));
    assert_eq!(st_js, 200, "JSONStringsEachRow: {body_js}");
    assert!(body_js.contains("\"b\":\"1\""), "JSONStringsEachRow expected \"1\", got: {body_js}");
    assert!(!body_js.contains("true"), "JSONStringsEachRow must not emit true: {body_js}");

    let (st_tsv, body_tsv) = ch_http_post(&http_addr, &format!("{q_like} FORMAT TabSeparated"));
    assert_eq!(st_tsv, 200, "TabSeparated: {body_tsv}");
    assert!(body_tsv.lines().any(|l| l == "1"), "TabSeparated expected 1, got: {body_tsv:?}");
    assert!(!body_tsv.contains("true"), "TabSeparated must not emit true: {body_tsv:?}");

    let (st_jc, body_jc) = ch_http_post(&http_addr, &format!("{q_like} FORMAT JSONCompactEachRow"));
    assert_eq!(st_jc, 200, "JSONCompactEachRow: {body_jc}");
    assert!(body_jc.lines().any(|l| l == "[1]"), "JSONCompactEachRow expected [1], got: {body_jc:?}");
    assert!(!body_jc.contains("true"), "JSONCompactEachRow must not emit true: {body_jc:?}");

    // 5. UNION ALL SELECT NULL preserves Date, UInt64, and DateTime64 types and wire values
    // over both Native TCP and HTTP JSONCompact.
    let q_u_date = "SELECT toDate('2026-03-01') AS d UNION ALL SELECT NULL AS d";
    let t_date = native_tcp_query(tcp_addr, q_u_date).unwrap();
    assert_eq!(t_date.columns[0].1, "Nullable(Date)", "UNION Date type");
    assert!(
        t_date.rows.iter().any(|r| r[0] == NativeVal::Int(20513))
            && t_date.rows.iter().any(|r| r[0] == NativeVal::Null),
        "UNION Date wire values mismatch: {:?}",
        t_date.rows
    );
    let (h_date_t, h_date_d) = http_json_compact(&http_addr, q_u_date);
    assert_eq!(h_date_t, vec!["Nullable(Date)"], "HTTP UNION Date type");
    assert!(
        h_date_d.len() == 2
            && h_date_d.iter().any(|r| r.as_array().and_then(|a| a.first())
                == Some(&JsonValue::String("2026-03-01".into())))
            && h_date_d
                .iter()
                .any(|r| r.as_array().and_then(|a| a.first()) == Some(&JsonValue::Null)),
        "HTTP UNION Date wire values mismatch: {h_date_d:?}"
    );

    let q_u_u64 = "SELECT toUInt64(42) AS n UNION ALL SELECT NULL AS n";
    let t_u64 = native_tcp_query(tcp_addr, q_u_u64).unwrap();
    assert_eq!(t_u64.columns[0].1, "Nullable(UInt64)", "UNION UInt64 type");
    assert!(
        t_u64.rows.iter().any(|r| r[0] == NativeVal::UInt(42))
            && t_u64.rows.iter().any(|r| r[0] == NativeVal::Null),
        "UNION UInt64 wire values mismatch: {:?}",
        t_u64.rows
    );
    let (h_u64_t, h_u64_d) = http_json_compact(&http_addr, q_u_u64);
    assert_eq!(h_u64_t, vec!["Nullable(UInt64)"], "HTTP UNION UInt64 type");
    assert!(
        h_u64_d.len() == 2
            && h_u64_d.iter().any(|r| r.as_array().and_then(|a| a.first())
                == Some(&JsonValue::Int(42)))
            && h_u64_d
                .iter()
                .any(|r| r.as_array().and_then(|a| a.first()) == Some(&JsonValue::Null)),
        "HTTP UNION UInt64 wire values mismatch: {h_u64_d:?}"
    );

    let q_u_dt64 =
        "SELECT DATE_TRUNC('hour', '2026-03-01T12:34:56Z') AS ts UNION ALL SELECT NULL AS ts";
    let t_dt64 = native_tcp_query(tcp_addr, q_u_dt64).unwrap();
    assert_eq!(
        t_dt64.columns[0].1, "Nullable(DateTime64(9))",
        "UNION DateTime64 type"
    );
    assert!(
        t_dt64
            .rows
            .iter()
            .any(|r| r[0] == NativeVal::Int(1_772_366_400_000_000_000))
            && t_dt64.rows.iter().any(|r| r[0] == NativeVal::Null),
        "UNION DateTime64 wire values mismatch: {:?}",
        t_dt64.rows
    );
    let (h_dt64_t, h_dt64_d) = http_json_compact(&http_addr, q_u_dt64);
    assert_eq!(
        h_dt64_t,
        vec!["Nullable(DateTime64(9))"],
        "HTTP UNION DateTime64 type"
    );
    assert!(
        h_dt64_d.len() == 2
            && h_dt64_d.iter().any(|r| r.as_array().and_then(|a| a.first())
                == Some(&JsonValue::Int(1_772_366_400_000_000_000)))
            && h_dt64_d
                .iter()
                .any(|r| r.as_array().and_then(|a| a.first()) == Some(&JsonValue::Null)),
        "HTTP UNION DateTime64 wire values mismatch: {h_dt64_d:?}"
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn wildcard_union_untyped_ops_and_coordinator_bool_formats() {
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, parse_shard_spec,
    };
    use trajectdb::server::clickhouse_tcp::{
        spawn_clickhouse_tcp_server_with_handler, ClickHouseTcpConfig,
    };

    let g = DirGuard(temp_dir("wildcard_union_coord_fmt"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t_wc (a Array(Int64)) ENGINE = MergeTree ORDER BY tuple()")
        .unwrap();
    db.query("INSERT INTO t_wc VALUES ([300, 400])").unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    let arr_ints = |v: &NativeVal| -> Option<Vec<i128>> {
        match v {
            NativeVal::Arr(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        NativeVal::Int(i) => out.push(i128::from(*i)),
                        NativeVal::UInt(u) => out.push(i128::from(*u)),
                        _ => return None,
                    }
                }
                Some(out)
            }
            _ => None,
        }
    };
    let json_arr_ints = |v: &JsonValue| -> Option<Vec<i64>> {
        match v {
            JsonValue::Array(items) => items.iter().map(|i| i.as_i64()).collect(),
            _ => None,
        }
    };

    // 1. Untyped-operand repros inside arrays preserve NULL values and element header types over
    // Native and HTTP.
    for (sql, expected_ty, label) in [
        (
            "SELECT [NOT arrayElement([true, NULL], 2)] AS a",
            "Array(Nullable(Bool))",
            "untyped_not_null",
        ),
        (
            "SELECT [arrayElement([1, NULL], 2) / 2] AS a",
            "Array(Nullable(Float64))",
            "untyped_div_null",
        ),
        (
            "SELECT [arrayElement(['a', NULL], 2) || 'x'] AS a",
            "Array(Nullable(String))",
            "untyped_concat_null",
        ),
    ] {
        let t = native_tcp_query(tcp_addr, sql).unwrap();
        assert_eq!(t.columns[0].1, expected_ty, "{label} Native header type");
        assert_eq!(
            t.rows,
            vec![vec![NativeVal::Arr(vec![NativeVal::Null])]],
            "{label} Native value mismatch (col={}): {:?}",
            t.columns[0].1,
            t.rows
        );
        let (ht, hd) = http_json_compact(&http_addr, sql);
        assert_eq!(ht, vec![expected_ty], "{label} HTTP header type");
        assert_eq!(
            hd,
            vec![JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::Null])])],
            "{label} HTTP value mismatch: {hd:?}"
        );
    }

    // 2. Single-column SELECT * UNION (subquery, reversed subquery, CTE, and qualified wildcard)
    // must preserve exact multiset {[0], [300, 400]} over both Native TCP and HTTP JSONCompact.
    for (sql, label) in [
        (
            "SELECT [0] AS a UNION ALL SELECT * FROM (SELECT arrayElement([[300, 400]], 1) AS a)",
            "wildcard_subquery",
        ),
        (
            "SELECT * FROM (SELECT arrayElement([[300, 400]], 1) AS a) UNION ALL SELECT [0] AS a",
            "wildcard_subquery_first",
        ),
        (
            "SELECT a FROM (WITH s AS (SELECT arrayElement([[300, 400]], 1) AS a) SELECT [0] AS a UNION ALL SELECT * FROM s)",
            "wildcard_cte",
        ),
        (
            "WITH s AS (SELECT arrayElement([[300, 400]], 1) AS a) SELECT * FROM (SELECT [0] AS a UNION ALL SELECT * FROM s)",
            "wildcard_outer_cte",
        ),
        (
            "SELECT [0] AS a UNION ALL SELECT s.* FROM (SELECT arrayElement([[300, 400]], 1) AS a) AS s",
            "qualified_wildcard_subquery",
        ),
    ] {
        let t = native_tcp_query(tcp_addr, sql).unwrap();
        let has_300_400 = t
            .rows
            .iter()
            .any(|r| arr_ints(&r[0]).as_deref() == Some(&[300, 400][..]));
        let has_0 = t
            .rows
            .iter()
            .any(|r| arr_ints(&r[0]).as_deref() == Some(&[0][..]));
        assert!(
            t.rows.len() == 2 && has_300_400 && has_0,
            "{label} Native must return exact multiset {{[0], [300, 400]}} (col={}): {:?}",
            t.columns[0].1,
            t.rows
        );
        let (ht, hd) = http_json_compact(&http_addr, sql);
        let h_has_300_400 = hd
            .iter()
            .any(|r| r.as_array().and_then(|a| a.first()).and_then(json_arr_ints).as_deref() == Some(&[300, 400][..]));
        let h_has_0 = hd
            .iter()
            .any(|r| r.as_array().and_then(|a| a.first()).and_then(json_arr_ints).as_deref() == Some(&[0][..]));
        assert!(
            hd.len() == 2 && h_has_300_400 && h_has_0,
            "{label} HTTP must return exact multiset {{[0], [300, 400]}} (types={ht:?}): {hd:?}"
        );
    }

    // 3. Misaligned two-column SELECT * UNION must not apply position 1's [0] hint to position 0
    // over both Native TCP and HTTP JSONCompact.
    let q_misaligned = "SELECT NULL AS a, NULL AS b \
        UNION ALL SELECT * FROM (SELECT arrayElement([[300, 400]], 1) AS a, [0] AS b)";
    let t_mis = native_tcp_query(tcp_addr, q_misaligned).unwrap();
    let has_expected_pair = t_mis.rows.iter().any(|r| {
        arr_ints(&r[0]).as_deref() == Some(&[300, 400][..])
            && arr_ints(&r[1]).as_deref() == Some(&[0][..])
    });
    assert!(
        t_mis.rows.len() == 2 && has_expected_pair,
        "misaligned 2-col wildcard UNION must preserve ([300, 400], [0]) (cols={:?}): {:?}",
        t_mis.columns,
        t_mis.rows
    );
    let (h_mis_t, h_mis_d) = http_json_compact(&http_addr, q_misaligned);
    let h_expected_pair = h_mis_d.iter().any(|r| {
        r.as_array().is_some_and(|a| {
            a.first().and_then(json_arr_ints).as_deref() == Some(&[300, 400][..])
                && a.get(1).and_then(json_arr_ints).as_deref() == Some(&[0][..])
        })
    });
    assert!(
        h_mis_d.len() == 2 && h_expected_pair,
        "misaligned 2-col wildcard UNION HTTP must preserve ([300, 400], [0]) (types={h_mis_t:?}): {h_mis_d:?}"
    );

    // 4. 3-branch UNION with leading NULL, wildcard untyped middle branch, and trailing [0].
    let q_mis_3 = "SELECT NULL AS a, NULL AS b \
        UNION ALL SELECT * FROM (SELECT arrayElement([[300, 400]], 1) AS a, [0] AS b) \
        UNION ALL SELECT [0] AS a, [0] AS b";
    let t_mis_3 = native_tcp_query(tcp_addr, q_mis_3).unwrap();
    assert!(
        t_mis_3
            .rows
            .iter()
            .any(|r| arr_ints(&r[0]).as_deref() == Some(&[300, 400][..])),
        "3-branch misaligned wildcard UNION must preserve [300, 400] (cols={:?}): {:?}",
        t_mis_3.columns,
        t_mis_3.rows
    );

    // 5. Coordinator Bool-to-1/0 JSONEachRow and JSON paths + coordinator Native TCP wildcard
    // UNION against a custom table (db = None hint path).
    let ring = parse_shard_spec(&format!("0=http://{http_addr}")).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let (coord_tcp_handler, _) = coord.clickhouse_tcp_handler_with_cancel();
    let coord_tcp_srv = spawn_clickhouse_tcp_server_with_handler(
        coord_tcp_handler,
        ClickHouseTcpConfig::new("127.0.0.1:0"),
    )
    .unwrap();
    let t_coord_wc = native_tcp_query(
        coord_tcp_srv.addr(),
        "SELECT [0] AS a UNION ALL SELECT * FROM t_wc",
    )
    .unwrap();
    let c_has_300_400 = t_coord_wc
        .rows
        .iter()
        .any(|r| arr_ints(&r[0]).as_deref() == Some(&[300, 400][..]));
    let c_has_0 = t_coord_wc
        .rows
        .iter()
        .any(|r| arr_ints(&r[0]).as_deref() == Some(&[0][..]));
    assert!(
        t_coord_wc.rows.len() == 2 && c_has_300_400 && c_has_0,
        "coordinator Native TCP wildcard UNION must preserve {{[0], [300, 400]}} (col={}): {:?}",
        t_coord_wc.columns[0].1,
        t_coord_wc.rows
    );
    coord_tcp_srv.stop();

    let coord_addr = coord.addr.to_string();
    let q_coord_like = "SELECT 'abc' LIKE 'a%' AS b \
        UNION ALL SELECT 'abc' LIKE 'z%' AS b \
        UNION ALL SELECT NULL AS b";

    let (st_je, body_je) = ch_http_post(&coord_addr, &format!("{q_coord_like} FORMAT JSONEachRow"));
    assert_eq!(st_je, 200, "coordinator JSONEachRow: {body_je}");
    assert!(
        body_je.contains("\"b\":1"),
        "coordinator JSONEachRow expected \"b\":1, got: {body_je}"
    );
    assert!(
        body_je.contains("\"b\":0"),
        "coordinator JSONEachRow expected \"b\":0, got: {body_je}"
    );
    assert!(
        body_je.contains("\"b\":null"),
        "coordinator JSONEachRow expected \"b\":null, got: {body_je}"
    );
    assert!(
        !body_je.contains("true") && !body_je.contains("false"),
        "coordinator JSONEachRow must emit 1/0 instead of true/false: {body_je}"
    );

    let (st_j, body_j) = ch_http_post(&coord_addr, &format!("{q_coord_like} FORMAT JSON"));
    assert_eq!(st_j, 200, "coordinator JSON: {body_j}");
    assert!(
        body_j.contains("\"b\":1"),
        "coordinator JSON expected \"b\":1, got: {body_j}"
    );
    assert!(
        body_j.contains("\"b\":0"),
        "coordinator JSON expected \"b\":0, got: {body_j}"
    );
    assert!(
        body_j.contains("\"b\":null"),
        "coordinator JSON expected \"b\":null, got: {body_j}"
    );
    assert!(
        !body_j.contains("true") && !body_j.contains("false"),
        "coordinator JSON must emit 1/0 instead of true/false: {body_j}"
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn linear_chains_cte_union_scoping_and_totypename_nullability() {
    use std::time::Instant;

    let g = DirGuard(temp_dir("linear_chains_cte_totypename"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t_cte_scope (id Int64, a Array(Int64)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_cte_scope VALUES (1, [300, 400])").unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    let arr_ints = |v: &NativeVal| -> Option<Vec<i128>> {
        match v {
            NativeVal::Arr(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        NativeVal::Int(i) => out.push(i128::from(*i)),
                        NativeVal::UInt(u) => out.push(i128::from(*u)),
                        _ => return None,
                    }
                }
                Some(out)
            }
            _ => None,
        }
    };
    let json_arr_ints = |v: &JsonValue| -> Option<Vec<i64>> {
        match v {
            JsonValue::Array(items) => items.iter().map(|i| i.as_i64()).collect(),
            _ => None,
        }
    };

    // 60-term +, *, - chains and 60-deep NOT chain must stay linear and complete within 5s
    // over both Native TCP and HTTP JSONCompact.
    let sum_60 = vec!["1"; 60].join(" + ");
    let mul_60 = vec!["1"; 60].join(" * ");
    let sub_60 = format!("100 - {}", vec!["1"; 59].join(" - "));
    let not_60 = format!("{}1", "NOT ".repeat(60));
    for (expr, expected_i, label) in [
        (sum_60.as_str(), 60i64, "sum_60"),
        (mul_60.as_str(), 1i64, "mul_60"),
        (sub_60.as_str(), 41i64, "sub_60"),
    ] {
        let sql = format!("SELECT {expr} AS v");
        let t0 = Instant::now();
        let t = native_tcp_query(tcp_addr, &sql).unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "{label} Native took {:?}",
            t0.elapsed()
        );
        let got_tcp = match t.rows.first().and_then(|r| r.first()) {
            Some(NativeVal::Int(i)) => Some(*i),
            Some(NativeVal::UInt(u)) => i64::try_from(*u).ok(),
            _ => None,
        };
        assert_eq!(got_tcp, Some(expected_i), "{label} Native value: {:?}", t.rows);

        let h0 = Instant::now();
        let (_, hd) = http_json_compact(&http_addr, &sql);
        assert!(
            h0.elapsed() < Duration::from_secs(5),
            "{label} HTTP took {:?}",
            h0.elapsed()
        );
        assert_eq!(
            hd.first()
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_i64()),
            Some(expected_i),
            "{label} HTTP value: {hd:?}"
        );
    }

    let q_not_60 = format!("SELECT {not_60} AS v");
    let t0 = Instant::now();
    let t_not = native_tcp_query(tcp_addr, &q_not_60).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "not_60 Native took {:?}", t0.elapsed());
    assert!(
        matches!(
            t_not.rows.first().and_then(|r| r.first()),
            Some(NativeVal::UInt(1)) | Some(NativeVal::Int(1))
        ),
        "not_60 Native value: {:?}",
        t_not.rows
    );
    let h0 = Instant::now();
    let (_, hd_not) = http_json_compact(&http_addr, &q_not_60);
    assert!(h0.elapsed() < Duration::from_secs(5), "not_60 HTTP took {:?}", h0.elapsed());
    let not_val = hd_not
        .first()
        .and_then(|r| r.as_array())
        .and_then(|a| a.first());
    assert!(
        matches!(not_val, Some(JsonValue::Bool(true)) | Some(JsonValue::Int(1))),
        "not_60 HTTP value: {hd_not:?}"
    );

    let q_ttn_60 = format!("SELECT toTypeName({sum_60}) AS t");
    let t0 = Instant::now();
    let t_ttn = native_tcp_query(tcp_addr, &q_ttn_60).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "toTypeName sum_60 Native took {:?}", t0.elapsed());
    // Constant folding reduces the pure literal sum to `Literal::Int(60)` (`UInt8`).
    assert_eq!(t_ttn.rows, vec![vec![NativeVal::Str("UInt8".into())]]);
    let h0 = Instant::now();
    let (_, hd_ttn) = http_json_compact(&http_addr, &q_ttn_60);
    assert!(h0.elapsed() < Duration::from_secs(5), "toTypeName sum_60 HTTP took {:?}", h0.elapsed());
    assert_eq!(
        hd_ttn,
        vec![JsonValue::Array(vec![JsonValue::String("UInt8".into())])]
    );

    // Non-constant 60-term +, *, - chains and 60-deep NOT chain over table column `id = 1`
    // circumvention constant folding and directly prove linear-time type inference end-to-end.
    let col_sum_60 = format!("id + {}", vec!["1"; 59].join(" + "));
    let col_mul_60 = format!("id * {}", vec!["1"; 59].join(" * "));
    let col_sub_60 = format!("(id + 99) - {}", vec!["1"; 59].join(" - "));
    let col_not_60 = format!("{}id", "NOT ".repeat(60));
    for (expr, expected_i, label) in [
        (col_sum_60.as_str(), 60i64, "col_sum_60"),
        (col_mul_60.as_str(), 1i64, "col_mul_60"),
        (col_sub_60.as_str(), 41i64, "col_sub_60"),
    ] {
        let sql = format!("SELECT {expr} AS v FROM t_cte_scope");
        let t0 = Instant::now();
        let t = native_tcp_query(tcp_addr, &sql).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(5), "{label} Native took {:?}", t0.elapsed());
        let got_tcp = match t.rows.first().and_then(|r| r.first()) {
            Some(NativeVal::Int(i)) => Some(*i),
            Some(NativeVal::UInt(u)) => i64::try_from(*u).ok(),
            _ => None,
        };
        assert_eq!(got_tcp, Some(expected_i), "{label} Native value: {:?}", t.rows);

        let h0 = Instant::now();
        let (_, hd) = http_json_compact(&http_addr, &sql);
        assert!(h0.elapsed() < Duration::from_secs(5), "{label} HTTP took {:?}", h0.elapsed());
        assert_eq!(
            hd.first()
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_i64()),
            Some(expected_i),
            "{label} HTTP value: {hd:?}"
        );
    }

    let q_col_not_60 = format!("SELECT {col_not_60} AS v FROM t_cte_scope");
    let t0 = Instant::now();
    let t_cn = native_tcp_query(tcp_addr, &q_col_not_60).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "col_not_60 Native took {:?}", t0.elapsed());
    assert!(
        matches!(
            t_cn.rows.first().and_then(|r| r.first()),
            Some(NativeVal::UInt(1)) | Some(NativeVal::Int(1))
        ),
        "col_not_60 Native value: {:?}",
        t_cn.rows
    );
    let h0 = Instant::now();
    let (_, hd_cn) = http_json_compact(&http_addr, &q_col_not_60);
    assert!(h0.elapsed() < Duration::from_secs(5), "col_not_60 HTTP took {:?}", h0.elapsed());
    assert!(
        matches!(
            hd_cn.first().and_then(|r| r.as_array()).and_then(|a| a.first()),
            Some(JsonValue::Bool(true)) | Some(JsonValue::Int(1))
        ),
        "col_not_60 HTTP value: {hd_cn:?}"
    );

    let q_col_ttn_60 = format!("SELECT toTypeName({col_sum_60}) AS t FROM t_cte_scope");
    let t0 = Instant::now();
    let t_cttn = native_tcp_query(tcp_addr, &q_col_ttn_60).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "toTypeName col_sum_60 Native took {:?}", t0.elapsed());
    assert_eq!(t_cttn.rows, vec![vec![NativeVal::Str("Int64".into())]]);
    let h0 = Instant::now();
    let (_, hd_cttn) = http_json_compact(&http_addr, &q_col_ttn_60);
    assert!(h0.elapsed() < Duration::from_secs(5), "toTypeName col_sum_60 HTTP took {:?}", h0.elapsed());
    assert_eq!(
        hd_cttn,
        vec![JsonValue::Array(vec![JsonValue::String("Int64".into())])]
    );

    // Top-level left-side CTE must not shadow a physical table in the right side of UNION ALL.
    let q_cte_union =
        "WITH t_cte_scope AS (SELECT [0] AS a) SELECT a FROM t_cte_scope UNION ALL SELECT a FROM t_cte_scope";
    let t_cte_union = native_tcp_query(tcp_addr, q_cte_union).unwrap();
    assert_ne!(
        t_cte_union.columns[0].1,
        "Array(UInt8)",
        "CTE UNION Native type must widen"
    );
    assert!(
        t_cte_union.rows.len() == 2
            && t_cte_union
                .rows
                .iter()
                .any(|r| arr_ints(&r[0]).as_deref() == Some(&[0][..]))
            && t_cte_union
                .rows
                .iter()
                .any(|r| arr_ints(&r[0]).as_deref() == Some(&[300, 400][..])),
        "CTE UNION Native must preserve {{[0], [300, 400]}} (col={}): {:?}",
        t_cte_union.columns[0].1,
        t_cte_union.rows
    );
    let (h_cte_t, h_cte_d) = http_json_compact(&http_addr, q_cte_union);
    assert_ne!(
        h_cte_t[0], "Array(UInt8)",
        "CTE UNION HTTP meta type must not be Array(UInt8)"
    );
    assert!(
        h_cte_d.len() == 2
            && h_cte_d
                .iter()
                .any(|r| r.as_array().and_then(|a| a.first()).and_then(json_arr_ints).as_deref() == Some(&[0][..]))
            && h_cte_d
                .iter()
                .any(|r| r.as_array().and_then(|a| a.first()).and_then(json_arr_ints).as_deref() == Some(&[300, 400][..])),
        "CTE UNION HTTP must preserve {{[0], [300, 400]}} (types={h_cte_t:?}): {h_cte_d:?}"
    );

    // toTypeName over untyped subquery arguments (both top-level and inside containers) must not
    // report speculative Nullable(...) and must match column header types.
    let q_ttn =
        "SELECT lower(x), toTypeName(lower(x)), toTypeName(length(x)) FROM (SELECT 'a' AS x)";
    let t_ttn_sub = native_tcp_query(tcp_addr, q_ttn).unwrap();
    assert_eq!(t_ttn_sub.columns[0].1, "String", "Native lower(x) header");
    assert_eq!(
        t_ttn_sub.rows,
        vec![vec![
            NativeVal::Str("a".into()),
            NativeVal::Str("String".into()),
            NativeVal::Str("UInt64".into()),
        ]],
        "Native toTypeName values"
    );
    let (h_ttn_t, h_ttn_d) = http_json_compact(&http_addr, q_ttn);
    assert_eq!(h_ttn_t[0], "String", "HTTP lower(x) header");
    assert_eq!(
        h_ttn_d,
        vec![JsonValue::Array(vec![
            JsonValue::String("a".into()),
            JsonValue::String("String".into()),
            JsonValue::String("UInt64".into()),
        ])],
        "HTTP toTypeName values"
    );

    let q_ttn_containers = "SELECT \
        [lower(x)] AS arr_v, \
        tuple(lower(x)) AS tup_v, \
        arrayMap(y -> lower(x), [1, 2]) AS map_v, \
        toTypeName([lower(x)]) AS t_arr, \
        toTypeName(tuple(lower(x))) AS t_tup, \
        toTypeName(arrayMap(y -> lower(x), [1, 2])) AS t_map, \
        toTypeName([tuple(lower(x), length(x))]) AS t_nested, \
        toTypeName(tupleConcat(tuple(lower(x)), tuple(length(x)))) AS t_tconcat, \
        toTypeName(arrayZip([lower(x)], [length(x)])) AS t_zip, \
        toTypeName([lower(x), NULL]) AS t_arr_null \
        FROM (SELECT 'a' AS x)";
    let t_tc = native_tcp_query(tcp_addr, q_ttn_containers).unwrap();
    assert_eq!(t_tc.columns[0].1, "Array(String)", "Native [lower(x)] header");
    assert_eq!(t_tc.columns[1].1, "Tuple(String)", "Native tuple(lower(x)) header");
    assert_eq!(t_tc.columns[2].1, "Array(String)", "Native arrayMap header");
    let expected_container_types = vec![
        "Array(String)",
        "Tuple(String)",
        "Array(String)",
        "Array(Tuple(String, UInt64))",
        "Tuple(String, UInt64)",
        "Array(Tuple(String, UInt64))",
        "Array(Nullable(String))",
    ];
    let got_tc_native: Vec<&str> = t_tc.rows[0][3..]
        .iter()
        .map(|v| match v {
            NativeVal::Str(s) => s.as_str(),
            other => panic!("expected String toTypeName result, got {other:?}"),
        })
        .collect();
    assert_eq!(
        got_tc_native, expected_container_types,
        "Native container toTypeName values"
    );
    let (h_tc_t, h_tc_d) = http_json_compact(&http_addr, q_ttn_containers);
    assert_eq!(h_tc_t[0], "Array(String)", "HTTP [lower(x)] header");
    assert_eq!(h_tc_t[1], "Tuple(String)", "HTTP tuple(lower(x)) header");
    assert_eq!(h_tc_t[2], "Array(String)", "HTTP arrayMap header");
    let got_tc_http: Vec<&str> = h_tc_d[0].as_array().unwrap()[3..]
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        got_tc_http, expected_container_types,
        "HTTP container toTypeName values"
    );

    let q_ttn_ops_in_arr = "SELECT \
        toTypeName([NOT b]), \
        toTypeName([s || 'y']), \
        toTypeName([n / 2]) \
        FROM (SELECT true AS b, 'a' AS s, 4 AS n)";
    let t_ops = native_tcp_query(tcp_addr, q_ttn_ops_in_arr).unwrap();
    assert_eq!(
        t_ops.rows,
        vec![vec![
            NativeVal::Str("Array(Bool)".into()),
            NativeVal::Str("Array(String)".into()),
            NativeVal::Str("Array(Float64)".into()),
        ]],
        "Native ops-in-array toTypeName"
    );
    let (_, h_ops_d) = http_json_compact(&http_addr, q_ttn_ops_in_arr);
    assert_eq!(
        h_ops_d,
        vec![JsonValue::Array(vec![
            JsonValue::String("Array(Bool)".into()),
            JsonValue::String("Array(String)".into()),
            JsonValue::String("Array(Float64)".into()),
        ])],
        "HTTP ops-in-array toTypeName"
    );

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn wildcard_group_by_column_order_and_derived_wildcard_wire_types() {
    let g = DirGuard(temp_dir("wildcard_group_by_types"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE t_gb (id Int64, name String, arr Array(Int64)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_gb VALUES (42, 'alice', [300, 400])")
        .unwrap();
    db.query(
        "CREATE TABLE t_arith (id Int32, a Int32, b UInt8, f Float64, n Nullable(Int64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_arith VALUES (1, 10, 4, 2.5, 4), (2, 10, 0, 2.5, NULL)")
        .unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let tcp_addr = tcp_srv.addr();
    let http_addr = http_srv.addr.clone();

    let arr_ints = |v: &NativeVal| -> Option<Vec<i128>> {
        match v {
            NativeVal::Arr(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        NativeVal::Int(i) => out.push(i128::from(*i)),
                        NativeVal::UInt(u) => out.push(i128::from(*u)),
                        _ => return None,
                    }
                }
                Some(out)
            }
            _ => None,
        }
    };
    let json_arr_ints = |v: &JsonValue| -> Option<Vec<i64>> {
        match v {
            JsonValue::Array(items) => items.iter().map(|i| i.as_i64()).collect(),
            _ => None,
        }
    };

    // 1. SELECT * ... GROUP BY emits columns in GROUP BY order, not table schema order.
    // Header types and wire values must match the emitted columns rather than swapping types.
    for (sql, label) in [
        ("SELECT * FROM t_gb GROUP BY name, id", "table_group_by_swapped"),
        (
            "SELECT * FROM (SELECT id, name FROM t_gb) GROUP BY name, id",
            "subquery_group_by_swapped",
        ),
    ] {
        let t = native_tcp_query(tcp_addr, sql).unwrap();
        assert_eq!(
            t.columns,
            vec![
                ("name".to_string(), "String".to_string()),
                ("id".to_string(), "Int64".to_string()),
            ],
            "{label} Native columns"
        );
        assert_eq!(
            t.rows,
            vec![vec![NativeVal::Str("alice".into()), NativeVal::Int(42)]],
            "{label} Native rows"
        );
        let (ht, hd) = http_json_compact(&http_addr, sql);
        assert_eq!(ht, vec!["String", "Int64"], "{label} HTTP types");
        assert_eq!(
            hd,
            vec![JsonValue::Array(vec![
                JsonValue::String("alice".into()),
                JsonValue::Int(42),
            ])],
            "{label} HTTP rows"
        );
    }

    // 2. Three-column reversed GROUP BY and SELECT *, count() AS cnt.
    let q_gb3 = "SELECT * FROM t_gb GROUP BY arr, name, id";
    let t_gb3 = native_tcp_query(tcp_addr, q_gb3).unwrap();
    assert_eq!(
        t_gb3.columns,
        vec![
            ("arr".to_string(), "Array(Int64)".to_string()),
            ("name".to_string(), "String".to_string()),
            ("id".to_string(), "Int64".to_string()),
        ],
        "3-col GROUP BY Native columns"
    );
    assert_eq!(
        arr_ints(&t_gb3.rows[0][0]).as_deref(),
        Some(&[300, 400][..]),
        "3-col GROUP BY Native arr"
    );
    assert_eq!(t_gb3.rows[0][1], NativeVal::Str("alice".into()));
    assert_eq!(t_gb3.rows[0][2], NativeVal::Int(42));
    let (h_gb3_t, h_gb3_d) = http_json_compact(&http_addr, q_gb3);
    assert_eq!(h_gb3_t, vec!["Array(Int64)", "String", "Int64"]);
    assert_eq!(
        h_gb3_d[0].as_array().and_then(|a| a.first()).and_then(json_arr_ints).as_deref(),
        Some(&[300, 400][..])
    );

    let q_gb_cnt = "SELECT *, count() AS cnt FROM t_gb GROUP BY name, id";
    let t_cnt = native_tcp_query(tcp_addr, q_gb_cnt).unwrap();
    assert_eq!(
        t_cnt.columns,
        vec![
            ("name".to_string(), "String".to_string()),
            ("id".to_string(), "Int64".to_string()),
            ("cnt".to_string(), "UInt64".to_string()),
        ],
        "SELECT *, count() Native columns"
    );
    assert_eq!(
        t_cnt.rows,
        vec![vec![
            NativeVal::Str("alice".into()),
            NativeVal::Int(42),
            NativeVal::UInt(1),
        ]]
    );
    let (h_cnt_t, _) = http_json_compact(&http_addr, q_gb_cnt);
    assert_eq!(h_cnt_t, vec!["String", "Int64", "UInt64"]);

    // 3. UNION with a SELECT * ... GROUP BY branch must not pair source-schema positions.
    let q_gb_union = "SELECT * FROM t_gb GROUP BY name, id UNION ALL SELECT 'bob', 99";
    let t_gu = native_tcp_query(tcp_addr, q_gb_union).unwrap();
    assert_eq!(t_gu.columns[0].1, "String", "GROUP BY UNION col 0 Native type");
    assert_eq!(t_gu.columns[1].1, "Int64", "GROUP BY UNION col 1 Native type");
    assert!(
        t_gu.rows.len() == 2
            && t_gu
                .rows
                .iter()
                .any(|r| r == &vec![NativeVal::Str("alice".into()), NativeVal::Int(42)])
            && t_gu
                .rows
                .iter()
                .any(|r| r == &vec![NativeVal::Str("bob".into()), NativeVal::Int(99)]),
        "GROUP BY UNION Native rows: {:?}",
        t_gu.rows
    );
    let (h_gu_t, h_gu_d) = http_json_compact(&http_addr, q_gb_union);
    assert_eq!(h_gu_t, vec!["String", "Int64"], "GROUP BY UNION HTTP types");
    assert_eq!(h_gu_d.len(), 2);

    let q_gb_arr_union = "SELECT [0] AS a UNION ALL SELECT * FROM t_gb GROUP BY arr";
    let t_gau = native_tcp_query(tcp_addr, q_gb_arr_union).unwrap();
    assert_ne!(
        t_gau.columns[0].1, "Array(UInt8)",
        "GROUP BY arr UNION Native type must widen"
    );
    assert!(
        t_gau.rows.len() == 2
            && t_gau
                .rows
                .iter()
                .any(|r| arr_ints(&r[0]).as_deref() == Some(&[0][..]))
            && t_gau
                .rows
                .iter()
                .any(|r| arr_ints(&r[0]).as_deref() == Some(&[300, 400][..])),
        "GROUP BY arr UNION Native rows (col={}): {:?}",
        t_gau.columns[0].1,
        t_gau.rows
    );
    let (h_gau_t, h_gau_d) = http_json_compact(&http_addr, q_gb_arr_union);
    assert_ne!(h_gau_t[0], "Array(UInt8)", "GROUP BY arr UNION HTTP type");
    assert!(
        h_gau_d.len() == 2
            && h_gau_d
                .iter()
                .any(|r| r.as_array().and_then(|a| a.first()).and_then(json_arr_ints).as_deref() == Some(&[300, 400][..])),
        "GROUP BY arr UNION HTTP rows: {h_gau_d:?}"
    );

    // 4. Duplicate output names in a wildcard UNION must not apply col 1's narrower type to col 0.
    let q_dup_wc =
        "SELECT [0] AS x, [0] AS x UNION ALL SELECT * FROM (SELECT [300, 400] AS a, [1] AS b)";
    let t_dup = native_tcp_query(tcp_addr, q_dup_wc).unwrap();
    assert!(
        t_dup.rows.len() == 2
            && t_dup.rows.iter().any(|r| {
                arr_ints(&r[0]).as_deref() == Some(&[300, 400][..])
                    && arr_ints(&r[1]).as_deref() == Some(&[1][..])
            }),
        "duplicate-name wildcard UNION Native must preserve ([300, 400], [1]) (cols={:?}): {:?}",
        t_dup.columns,
        t_dup.rows
    );
    let (h_dup_t, h_dup_d) = http_json_compact(&http_addr, q_dup_wc);
    assert!(
        h_dup_d.len() == 2
            && h_dup_d.iter().any(|r| {
                r.as_array().is_some_and(|a| {
                    a.first().and_then(json_arr_ints).as_deref() == Some(&[300, 400][..])
                        && a.get(1).and_then(json_arr_ints).as_deref() == Some(&[1][..])
                })
            }),
        "duplicate-name wildcard UNION HTTP must preserve ([300, 400], [1]) (types={h_dup_t:?}): {h_dup_d:?}"
    );

    // 5. Direct queries with qualified wildcard or * EXCEPT over a derived subquery preserve the
    // derived subquery's projected column set over Native TCP and HTTP.
    let q_qual_sub = "SELECT s.* FROM (SELECT name FROM t_gb) AS s";
    let t_qs = native_tcp_query(tcp_addr, q_qual_sub).unwrap();
    assert_eq!(t_qs.columns, vec![("name".to_string(), "String".to_string())]);
    assert_eq!(t_qs.rows, vec![vec![NativeVal::Str("alice".into())]]);
    let (h_qs_t, h_qs_d) = http_json_compact(&http_addr, q_qual_sub);
    assert_eq!(h_qs_t, vec!["String"]);
    assert_eq!(
        h_qs_d,
        vec![JsonValue::Array(vec![JsonValue::String("alice".into())])]
    );

    let q_exc_sub = "SELECT * EXCEPT(arr) FROM (SELECT name, arr FROM t_gb) AS s";
    let t_es = native_tcp_query(tcp_addr, q_exc_sub).unwrap();
    assert_eq!(t_es.columns, vec![("name".to_string(), "String".to_string())]);
    assert_eq!(t_es.rows, vec![vec![NativeVal::Str("alice".into())]]);
    let (h_es_t, h_es_d) = http_json_compact(&http_addr, q_exc_sub);
    assert_eq!(h_es_t, vec!["String"]);
    assert_eq!(
        h_es_d,
        vec![JsonValue::Array(vec![JsonValue::String("alice".into())])]
    );

    // 6. Modulo and division over non-nullable columns keep non-nullable wire/toTypeName types
    // unless a literal zero divisor or nullable operand is present, while runtime /0 and %0
    // inside containers still promote wire element types to preserve NULL values.
    let q_arith_nz = "SELECT a % b AS m, a / b AS d, f % 2.0 AS fm, a % -7 AS mn, \
                      toTypeName(a % b), toTypeName(a / b) FROM t_arith WHERE id = 1";
    let t_anz = native_tcp_query(tcp_addr, q_arith_nz).unwrap();
    let expected_anz_types = ["Int64", "Float64", "Float64", "Int64", "String", "String"];
    assert_eq!(
        t_anz.columns.iter().map(|(_, ty)| ty.as_str()).collect::<Vec<_>>(),
        expected_anz_types,
        "non-nullable % and / Native header types"
    );
    assert_eq!(
        t_anz.rows,
        vec![vec![
            NativeVal::Int(2),
            NativeVal::Float(2.5),
            NativeVal::Float(0.5),
            NativeVal::Int(3),
            NativeVal::Str("Int64".into()),
            NativeVal::Str("Float64".into()),
        ]],
        "non-nullable % and / Native values and toTypeName"
    );
    let (h_anz_t, _) = http_json_compact(&http_addr, q_arith_nz);
    assert_eq!(h_anz_t, expected_anz_types, "non-nullable % and / HTTP header types");

    let q_arith_empty = "SELECT a % b AS m, a / b AS d, a % n AS mn, a / n AS dn \
                         FROM t_arith WHERE id = 999";
    let t_ae = native_tcp_query(tcp_addr, q_arith_empty).unwrap();
    let expected_ae_types = ["Int64", "Float64", "Nullable(Int64)", "Nullable(Float64)"];
    assert_eq!(
        t_ae.columns.iter().map(|(_, ty)| ty.as_str()).collect::<Vec<_>>(),
        expected_ae_types,
        "0-row % and / Native header types"
    );
    let (h_ae_t, _) = http_json_compact(&http_addr, q_arith_empty);
    assert_eq!(h_ae_t, expected_ae_types, "0-row % and / HTTP header types");

    let q_arith_container_nz =
        "SELECT [a % b] AS ma, tuple(a / b, 1) AS dt FROM t_arith WHERE id = 1";
    let t_ac_nz = native_tcp_query(tcp_addr, q_arith_container_nz).unwrap();
    assert_eq!(
        t_ac_nz.columns,
        vec![
            ("ma".to_string(), "Array(Int64)".to_string()),
            ("dt".to_string(), "Tuple(Float64, UInt8)".to_string()),
        ]
    );
    assert_eq!(
        t_ac_nz.rows,
        vec![vec![
            NativeVal::Arr(vec![NativeVal::Int(2)]),
            NativeVal::Tuple(vec![NativeVal::Float(2.5), NativeVal::UInt(1)]),
        ]]
    );

    let q_arith_container_z =
        "SELECT [a % b] AS ma, tuple(a / b, 1) AS dt FROM t_arith WHERE id = 2";
    let t_ac_z = native_tcp_query(tcp_addr, q_arith_container_z).unwrap();
    assert_eq!(
        t_ac_z.columns,
        vec![
            ("ma".to_string(), "Array(Nullable(Int64))".to_string()),
            ("dt".to_string(), "Tuple(Nullable(Float64), UInt8)".to_string()),
        ]
    );
    assert_eq!(
        t_ac_z.rows,
        vec![vec![
            NativeVal::Arr(vec![NativeVal::Null]),
            NativeVal::Tuple(vec![NativeVal::Null, NativeVal::UInt(1)]),
        ]]
    );

    tcp_srv.stop();
    http_srv.stop();
}
