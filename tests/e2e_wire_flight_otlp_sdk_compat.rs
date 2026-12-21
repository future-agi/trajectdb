//! End-to-end compatibility regression tests covering PGwire, ClickHouse HTTP,
//! OTLP/timestamp bounds, arbitrary trace/span ID preservation, and Arrow/Parquet typing.

use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use arrow_array::cast::AsArray;
use arrow_array::{Array, RecordBatchReader};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_schema::{DataType, TimeUnit};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::clickhouse_tcp::{
    decode_clickhouse_compressed_frame, read_ch_string, read_varint,
};
use trajectdb::server::http::{spawn_server_with_config, HttpRequest, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_wire_sdk_compat_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// PGwire wire-protocol helpers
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
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes());
    for (k, v) in [("user", "trajectdb"), ("database", "trajectdb")] {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let total_len = (payload.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' | b'S' | b'K' => {}
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

#[derive(Debug)]
struct PgResp {
    cols: Vec<(String, u32, i16)>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
    command_tag: String,
    error_code: Option<String>,
    error_msg: Option<String>,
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

fn pg_extract_err_field(body: &[u8], target: u8) -> String {
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..].iter().position(|&b| b == 0).unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == target {
            return val;
        }
    }
    String::new()
}

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgResp {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();
    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                resp.error_code = Some(pg_extract_err_field(&body, b'C'));
                resp.error_msg = Some(pg_extract_err_field(&body, b'M'));
            }
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_describe_stmt(stream: &mut TcpStream, name: &str, sql: &str) -> (Vec<u32>, Vec<(String, u32, i16)>) {
    let mut parse = Vec::new();
    parse.extend_from_slice(name.as_bytes());
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);
    let mut desc = vec![b'S'];
    desc.extend_from_slice(name.as_bytes());
    desc.push(0);
    pg_write_msg(stream, b'D', &desc);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    let mut params = Vec::new();
    let mut cols = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b't' => {
                let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                params = body[2..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(n)
                    .map(|c| u32::from_be_bytes(*c))
                    .collect();
            }
            b'T' => cols = pg_parse_row_desc(&body),
            b'E' => panic!("Describe error: {}", String::from_utf8_lossy(&body)),
            b'Z' => return (params, cols),
            _ => {}
        }
    }
}

fn pg_exec_one_param(
    stream: &mut TcpStream,
    stmt: &str,
    param_fmt: i16,
    param: Option<&[u8]>,
) -> PgResp {
    let mut bind = vec![0]; // unnamed portal
    bind.extend_from_slice(stmt.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&1u16.to_be_bytes());
    bind.extend_from_slice(&param_fmt.to_be_bytes());
    bind.extend_from_slice(&1u16.to_be_bytes());
    match param {
        Some(bytes) => {
            bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
            bind.extend_from_slice(bytes);
        }
        None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
    }
    bind.extend_from_slice(&0u16.to_be_bytes()); // text result format
    pg_write_msg(stream, b'B', &bind);
    pg_write_msg(stream, b'E', &[0; 5]);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                resp.error_code = Some(pg_extract_err_field(&body, b'C'));
                resp.error_msg = Some(pg_extract_err_field(&body, b'M'));
            }
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_cell_str(cell: &Option<Vec<u8>>) -> Option<String> {
    cell.as_ref().map(|b| String::from_utf8_lossy(b).to_string())
}

// ============================================================================
// HTTP helpers
// ============================================================================

fn send_http(addr: &str, method: &str, target: &str, body: &[u8]) -> (u16, BTreeMap<String, String>, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let mut raw_body = raw[split + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw_body.len() {
            let Some(rel_crlf) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let len_str = std::str::from_utf8(&raw_body[pos..pos + rel_crlf])
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .trim();
            let chunk_len = usize::from_str_radix(len_str, 16).unwrap();
            pos += rel_crlf + 2;
            if chunk_len == 0 {
                break;
            }
            decoded.extend_from_slice(&raw_body[pos..pos + chunk_len]);
            pos += chunk_len + 2;
        }
        raw_body = decoded;
    }
    (status, headers, raw_body)
}

fn call_inproc(db: &TrajectDb, method: &str, full_path: &str, body: &str) -> (u16, String) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let (path, query) = match full_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_path.to_string(), String::new()),
    };
    let resp = handle_request(
        db,
        &HttpRequest {
            method: method.into(),
            path,
            query,
            headers,
            body: body.as_bytes().to_vec(),
        },
    );
    (resp.status, String::from_utf8_lossy(&resp.body).to_string())
}

// ============================================================================
// 1. PGwire COPY ... FROM STDIN (Simple + Extended + CopyFail)
// ============================================================================

#[test]
fn pgwire_copy_from_stdin_simple_extended_and_fail() {
    let dir = TempDir::new("pg_copy_stdin");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE copy_items (id Int64, label String, score Float64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    // Simple Query COPY FROM STDIN (TSV with \N and escape sequences)
    let mut q = b"COPY copy_items (id, label, score) FROM STDIN".to_vec();
    q.push(0);
    pg_write_msg(&mut s, b'Q', &q);
    s.flush().unwrap();
    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'G', "expected CopyInResponse 'G', got {:?}", tag as char);
    assert_eq!(body[0], 0, "expected text format 0");
    assert_eq!(u16::from_be_bytes(body[1..3].try_into().unwrap()), 3);

    pg_write_msg(&mut s, b'd', b"1\thello\\tworld\t1.5\n2\t\\N\t2.25\n");
    pg_write_msg(&mut s, b'd', b"3\tthird\t3.0\n");
    pg_write_msg(&mut s, b'c', &[]);
    s.flush().unwrap();

    let mut cmd_tag = String::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'C' => cmd_tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).to_string(),
            b'E' => panic!("COPY failed unexpectedly: {}", String::from_utf8_lossy(&b)),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(cmd_tag, "COPY 3");

    // Extended Query COPY FROM STDIN WITH (FORMAT csv, HEADER true) using Flush('H') + CopyData + CopyDone + Sync('S')
    let mut parse = b"copy_csv\0COPY copy_items (id, label, score) FROM STDIN WITH (FORMAT csv, HEADER true)\0".to_vec();
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'P', &parse);
    let mut bind = vec![0];
    bind.extend_from_slice(b"copy_csv\0");
    bind.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    pg_write_msg(&mut s, b'B', &bind);
    pg_write_msg(&mut s, b'E', &[0; 5]);
    pg_write_msg(&mut s, b'H', &[]);
    s.flush().unwrap();

    loop {
        let (t, _b) = pg_read_msg(&mut s);
        if t == b'G' {
            break;
        }
        assert!(matches!(t, b'1' | b'2'), "unexpected pre-CopyIn msg {:?}", t as char);
    }
    pg_write_msg(&mut s, b'd', b"id,label,score\n4,\"quoted,label\",4.5\n");
    pg_write_msg(&mut s, b'c', &[]);
    pg_write_msg(&mut s, b'S', &[]);
    s.flush().unwrap();

    let mut csv_tag = String::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'C' => csv_tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).to_string(),
            b'E' => panic!("Extended COPY failed: {}", String::from_utf8_lossy(&b)),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(csv_tag, "COPY 1");

    // CopyFail aborts cleanly without inserting rows
    let mut q2 = b"COPY copy_items (id, label, score) FROM STDIN".to_vec();
    q2.push(0);
    pg_write_msg(&mut s, b'Q', &q2);
    s.flush().unwrap();
    assert_eq!(pg_read_msg(&mut s).0, b'G');
    pg_write_msg(&mut s, b'd', b"99\taborted\t9.9\n");
    pg_write_msg(&mut s, b'f', b"client cancelled\0");
    s.flush().unwrap();
    let mut saw_err = false;
    loop {
        let (t, _b) = pg_read_msg(&mut s);
        if t == b'E' {
            saw_err = true;
        }
        if t == b'Z' {
            break;
        }
    }
    assert!(saw_err, "CopyFail must yield ErrorResponse");

    // Verify exact committed rows
    let qr = db.query("SELECT id, label, score FROM copy_items ORDER BY id").unwrap();
    assert_eq!(qr.rows.len(), 4);
    assert_eq!(qr.rows[0][0], JsonValue::Int(1));
    assert_eq!(qr.rows[0][1], JsonValue::String("hello\tworld".into()));
    assert_eq!(qr.rows[1][0], JsonValue::Int(2));
    assert_eq!(qr.rows[3][0], JsonValue::Int(4));
    assert_eq!(qr.rows[3][1], JsonValue::String("quoted,label".into()));

    // Server-side file COPY FROM path remains restricted
    let blocked = pg_simple(&mut s, "COPY copy_items FROM '/etc/passwd'");
    assert!(blocked.error_code.is_some(), "server-side arbitrary file COPY must still be rejected");

    drop(srv);
}

// ============================================================================
// 2. PGwire Catalog: SQLAlchemy hstore, Qualified JOIN OIDs, pgjdbc getColumns
// ============================================================================

#[test]
fn pgwire_catalog_reflection_hstore_qualified_oids_and_pgjdbc_get_columns() {
    let dir = TempDir::new("pg_catalog_reflect");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE orders (id Int64, amount Float64, note String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    // SQLAlchemy 2 hstore reflection lookup must not return 35 duplicate pg_type rows.
    let hstore = pg_simple(
        &mut s,
        "SELECT t.oid, t.typname FROM pg_catalog.pg_type t \
         JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace \
         WHERE t.typname = 'hstore' AND n.nspname = ANY (current_schemas(false))",
    );
    assert!(hstore.error_code.is_none(), "hstore query error: {:?}", hstore.error_msg);
    assert!(hstore.rows.is_empty(), "expected 0 rows for absent hstore, got {}", hstore.rows.len());

    // Exact single-row lookup for built-in int8 type
    let int8_row = pg_simple(
        &mut s,
        "SELECT t.oid, t.typname FROM pg_catalog.pg_type t \
         JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace \
         WHERE t.typname = 'int8'",
    );
    assert!(int8_row.error_code.is_none(), "int8 query error: {:?}", int8_row.error_msg);
    assert_eq!(int8_row.rows.len(), 1);
    assert_eq!(pg_cell_str(&int8_row.rows[0][0]).as_deref(), Some("20"));

    // Unqualified pg_class OID vs 4-way qualified pg_catalog JOIN OIDs
    let rel_oid_resp = pg_simple(
        &mut s,
        "SELECT oid FROM pg_catalog.pg_class WHERE relname = 'orders'",
    );
    assert!(rel_oid_resp.error_code.is_none(), "pg_class oid error: {:?}", rel_oid_resp.error_msg);
    assert_eq!(rel_oid_resp.rows.len(), 1);
    let expected_oid = pg_cell_str(&rel_oid_resp.rows[0][0]).expect("non-null pg_class.oid");
    assert_ne!(expected_oid, "0");

    let join_resp = pg_simple(
        &mut s,
        "SELECT c.oid, c.relname, a.attname, a.atttypid, t.oid AS type_oid, t.typname \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid \
         JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
         WHERE n.nspname = 'public' AND c.relname = 'orders' AND a.attnum > 0 \
         ORDER BY a.attnum",
    );
    assert!(join_resp.error_code.is_none(), "qualified catalog JOIN error: {:?}", join_resp.error_msg);
    assert_eq!(join_resp.rows.len(), 3, "expected 3 columns for orders");
    for row in &join_resp.rows {
        assert_eq!(pg_cell_str(&row[0]).as_deref(), Some(expected_oid.as_str()), "c.oid must not be NULL");
        let atttypid = pg_cell_str(&row[3]).expect("non-null a.atttypid");
        let type_oid = pg_cell_str(&row[4]).expect("non-null t.oid");
        assert_eq!(atttypid, type_oid, "t.oid must match a.atttypid");
    }

    // pgjdbc DatabaseMetaData.getColumns query referencing ad.adsrc + pg_get_expr
    let pgjdbc_resp = pg_simple(
        &mut s,
        "SELECT n.nspname, c.relname, a.attname, a.atttypid, a.attnotnull, a.attnum, \
                t.typname, ad.adsrc, pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS ad_expr \
         FROM pg_catalog.pg_namespace n \
         JOIN pg_catalog.pg_class c ON (c.relnamespace = n.oid) \
         JOIN pg_catalog.pg_attribute a ON (a.attrelid = c.oid) \
         JOIN pg_catalog.pg_type t ON (a.atttypid = t.oid) \
         LEFT JOIN pg_catalog.pg_attrdef ad ON (a.attrelid = ad.adrelid AND a.attnum = ad.adnum) \
         WHERE n.nspname = 'public' AND c.relname = 'orders' AND a.attnum > 0 AND NOT a.attisdropped \
         ORDER BY a.attnum",
    );
    assert!(pgjdbc_resp.error_code.is_none(), "pgjdbc getColumns error: {:?}", pgjdbc_resp.error_msg);
    assert_eq!(pgjdbc_resp.rows.len(), 3);
    assert_eq!(pg_cell_str(&pgjdbc_resp.rows[0][2]).as_deref(), Some("id"));
    assert_eq!(pg_cell_str(&pgjdbc_resp.rows[1][2]).as_deref(), Some("amount"));
    assert_eq!(pg_cell_str(&pgjdbc_resp.rows[2][2]).as_deref(), Some("note"));

    drop(srv);
}

// ============================================================================
// 3. PGwire DateTime64(9) text output precision (<= 6 fractional digits)
// ============================================================================

#[test]
fn pgwire_datetime64_ns_text_wire_truncates_to_microseconds() {
    let dir = TempDir::new("pg_dt64_us");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE ts_events (id Int64, ts DateTime64(9)) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ts_events VALUES \
         (1, '1969-12-31 23:59:59.123456789'), \
         (2, '1970-01-01 00:00:00.123456000'), \
         (3, '2026-01-02 03:04:05.123456789')",
    )
    .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    let resp = pg_simple(&mut s, "SELECT id, ts, toUnixTimestamp64Nano(ts) FROM ts_events ORDER BY id");
    assert!(resp.error_code.is_none(), "dt64 query error: {:?}", resp.error_msg);
    assert_eq!(resp.rows.len(), 3);
    for (i, expected_prefix) in [
        "1969-12-31 23:59:59.123456",
        "1970-01-01 00:00:00.123456",
        "2026-01-02 03:04:05.123456",
    ]
    .iter()
    .enumerate()
    {
        let wire_ts = pg_cell_str(&resp.rows[i][1]).expect("non-null ts");
        if let Some((_, frac)) = wire_ts.split_once('.') {
            let frac_digits = frac.chars().take_while(|c| c.is_ascii_digit()).count();
            assert!(
                frac_digits <= 6,
                "PGwire text timestamp '{}' has {} fractional digits (> 6)",
                wire_ts,
                frac_digits
            );
        }
        assert!(
            wire_ts.starts_with(expected_prefix),
            "expected '{}' to start with '{}'",
            wire_ts,
            expected_prefix
        );
    }
    // Nanosecond projection remains exact
    assert_eq!(pg_cell_str(&resp.rows[1][2]).as_deref(), Some("123456000"));

    drop(srv);
}

// ============================================================================
// 4. PGwire array params, = ANY($1), typed Describe, and 42804 mismatch
// ============================================================================

#[test]
fn pgwire_array_params_quantified_any_and_typed_describe() {
    let dir = TempDir::new("pg_array_params");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE nums (id Int32, val Int64, label String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO nums VALUES (1, 10, 'one'), (2, 20, 'two'), (3, 30, 'three')")
        .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    // ParameterDescription OID inference for arrays, ANY, arithmetic, BETWEEN, LIMIT
    let (p1, _) = pg_describe_stmt(&mut s, "st_cast_arr", "SELECT $1::int4[]");
    assert_eq!(p1, vec![1007], "$1::int4[] must describe as OID 1007 (int4[])");

    let (p2, _) = pg_describe_stmt(&mut s, "st_pgcat_arr", "SELECT $1::pg_catalog.text[]");
    assert_eq!(p2, vec![1009], "$1::pg_catalog.text[] must describe as OID 1009 (text[])");

    let (p3, _) = pg_describe_stmt(&mut s, "st_any", "SELECT id FROM nums WHERE id = ANY($1) ORDER BY id");
    assert_eq!(p3, vec![1007], "id = ANY($1) must describe as OID 1007 (int4[])");

    let (p4, _) = pg_describe_stmt(&mut s, "st_arith", "SELECT id + $1 FROM nums");
    assert_eq!(p4, vec![23], "id + $1 must describe as OID 23 (int4)");

    let (p5, _) = pg_describe_stmt(&mut s, "st_between", "SELECT id FROM nums WHERE id BETWEEN -10 AND $1");
    assert_eq!(p5, vec![23], "id BETWEEN -10 AND $1 must describe as OID 23 (int4)");

    let (p6, _) = pg_describe_stmt(&mut s, "st_limit", "SELECT id FROM nums LIMIT $1 + 1");
    assert_eq!(p6, vec![20], "LIMIT $1 + 1 must describe as OID 20 (int8)");

    // Execute = ANY($1) with text PG array "{1,3}"
    let text_any = pg_exec_one_param(&mut s, "st_any", 0, Some(b"{1,3}"));
    assert!(text_any.error_code.is_none(), "text ANY error: {:?}", text_any.error_msg);
    let ids: Vec<_> = text_any.rows.iter().map(|r| pg_cell_str(&r[0]).unwrap()).collect();
    assert_eq!(ids, vec!["1", "3"]);

    // Execute = ANY($1) with binary PG int4[] ([1, 3])
    let mut bin_int4_arr = Vec::new();
    bin_int4_arr.extend_from_slice(&1i32.to_be_bytes()); // ndim = 1
    bin_int4_arr.extend_from_slice(&0i32.to_be_bytes()); // has_null = 0
    bin_int4_arr.extend_from_slice(&23u32.to_be_bytes()); // elem OID = int4
    bin_int4_arr.extend_from_slice(&2i32.to_be_bytes()); // dim = 2
    bin_int4_arr.extend_from_slice(&1i32.to_be_bytes()); // lbound = 1
    bin_int4_arr.extend_from_slice(&4i32.to_be_bytes());
    bin_int4_arr.extend_from_slice(&1i32.to_be_bytes());
    bin_int4_arr.extend_from_slice(&4i32.to_be_bytes());
    bin_int4_arr.extend_from_slice(&3i32.to_be_bytes());
    let bin_any = pg_exec_one_param(&mut s, "st_any", 1, Some(&bin_int4_arr));
    assert!(bin_any.error_code.is_none(), "binary ANY error: {:?}", bin_any.error_msg);
    let bin_ids: Vec<_> = bin_any.rows.iter().map(|r| pg_cell_str(&r[0]).unwrap()).collect();
    assert_eq!(bin_ids, vec!["1", "3"]);

    // Binary array element OID mismatch (int8 element inside int4[] parameter) -> SQLSTATE 42804
    let mut wrong_elem_arr = Vec::new();
    wrong_elem_arr.extend_from_slice(&1i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&0i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&20u32.to_be_bytes()); // int8 != int4
    wrong_elem_arr.extend_from_slice(&1i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&1i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&8i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&1i64.to_be_bytes());
    let bad_any = pg_exec_one_param(&mut s, "st_any", 1, Some(&wrong_elem_arr));
    assert_eq!(bad_any.error_code.as_deref(), Some("42804"));

    // Literal PG array cast
    let lit_cast = pg_simple(&mut s, "SELECT '{1,2}'::int8[]");
    assert!(lit_cast.error_code.is_none(), "literal array cast error: {:?}", lit_cast.error_msg);
    assert_eq!(lit_cast.rows.len(), 1);

    drop(srv);
}

// ============================================================================
// 5. ClickHouse HTTP Grafana Handshake + system.settings readonly
// ============================================================================

#[test]
fn clickhouse_http_grafana_native_handshake_and_system_settings_readonly() {
    let dir = TempDir::new("ch_http_grafana");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let hello_sql = "SELECT displayName(), version(), revision(), serverTimezone(), toUInt8(getSetting('readonly'))";
    // Uncompressed Native with client_protocol_version=54460
    let (status, _hdrs, body) = send_http(
        &addr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460",
        hello_sql.as_bytes(),
    );
    assert_eq!(status, 200, "Native server-hello failed: {}", String::from_utf8_lossy(&body));
    verify_grafana_native_hello_block(&body);

    // Compressed (?compress=1) Native with client_protocol_version=54460
    let (status_c, _hdrs_c, body_c) = send_http(
        &addr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460&compress=1",
        hello_sql.as_bytes(),
    );
    assert_eq!(status_c, 200, "Compressed Native server-hello failed");
    let decompressed =
        decode_clickhouse_compressed_frame(&body_c, 1024 * 1024).expect("decode CH compressed frame");
    verify_grafana_native_hello_block(&decompressed);

    // clickhouse-connect: system.settings readonly column must be integer 0/1, not null
    let (s_ro, _, b_ro) = send_http(
        &addr,
        "POST",
        "/?default_format=JSON",
        b"SELECT name, value, readonly FROM system.settings WHERE name = 'readonly'",
    );
    assert_eq!(s_ro, 200, "system.settings query failed: {}", String::from_utf8_lossy(&b_ro));
    let parsed = json::parse(&String::from_utf8_lossy(&b_ro)).unwrap();
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].get("readonly").and_then(|v| v.as_i64()), Some(0));

    drop(srv);
}

fn verify_grafana_native_hello_block(bytes: &[u8]) {
    let mut cur = Cursor::new(bytes);
    // BlockInfo (rev >= 51903): field1=1, is_overflows=0, field2=2, bucket_num=-1, end=0
    assert_eq!(read_varint(&mut cur).unwrap(), 1);
    let mut b1 = [0u8; 1];
    cur.read_exact(&mut b1).unwrap();
    assert_eq!(b1[0], 0);
    assert_eq!(read_varint(&mut cur).unwrap(), 2);
    let mut b4 = [0u8; 4];
    cur.read_exact(&mut b4).unwrap();
    assert_eq!(i32::from_le_bytes(b4), -1);
    assert_eq!(read_varint(&mut cur).unwrap(), 0);

    let ncols = read_varint(&mut cur).unwrap();
    let nrows = read_varint(&mut cur).unwrap();
    assert_eq!(ncols, 5);
    assert_eq!(nrows, 1);

    let mut types = Vec::new();
    for i in 0..5 {
        let _name = read_ch_string(&mut cur, 1024 * 1024).unwrap();
        let ty = read_ch_string(&mut cur, 1024 * 1024).unwrap();
        // has_custom_serialization byte (rev >= 54454)
        let mut hcs = [0u8; 1];
        cur.read_exact(&mut hcs).unwrap();
        assert_eq!(hcs[0], 0);
        match ty.as_str() {
            "String" => {
                let val = read_ch_string(&mut cur, 1024 * 1024).unwrap();
                assert!(!val.is_empty(), "col {i} string value must be non-empty");
            }
            "UInt32" => {
                let mut u = [0u8; 4];
                cur.read_exact(&mut u).unwrap();
                assert!(u32::from_le_bytes(u) >= 54454);
            }
            "UInt8" => {
                let mut u = [0u8; 1];
                cur.read_exact(&mut u).unwrap();
                assert_eq!(u[0], 0);
            }
            other => panic!("unexpected Native type '{other}' for col {i}"),
        }
        types.push(ty);
    }
    assert_eq!(types, vec!["String", "String", "UInt32", "String", "UInt8"]);
}

// ============================================================================
// 6. ClickHouse HTTP JSONEachRow UInt64 max preservation
// ============================================================================

#[test]
fn clickhouse_http_json_each_row_preserves_uint64_max() {
    assert_eq!(APPLY_LEVEL_MAX, 2, "APPLY_LEVEL_MAX must remain 2");
    let dir = TempDir::new("ch_u64_max");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE u64_items (id Int64, big UInt64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let payload = concat!(
        "{\"id\":1,\"big\":18446744073709551615}\n",
        "{\"id\":2,\"big\":9223372036854775807}\n",
        "{\"id\":3,\"big\":0}\n",
    );
    let (status, _, body) = send_http(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20u64_items%20FORMAT%20JSONEachRow",
        payload.as_bytes(),
    );
    assert_eq!(status, 200, "JSONEachRow UInt64 insert failed: {}", String::from_utf8_lossy(&body));

    let qr = db.query("SELECT id, toString(big) FROM u64_items ORDER BY id").unwrap();
    assert_eq!(qr.rows.len(), 3);
    assert_eq!(qr.rows[0][1].as_str(), Some("18446744073709551615"));
    assert_eq!(qr.rows[1][1].as_str(), Some("9223372036854775807"));
    assert_eq!(qr.rows[2][1].as_str(), Some("0"));

    // Out-of-range UInt64 (> u64::MAX) must be rejected at level 2
    let (bad_s, _, _) = send_http(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20u64_items%20FORMAT%20JSONEachRow",
        b"{\"id\":4,\"big\":18446744073709551616}\n",
    );
    assert_ne!(bad_s, 200, "out-of-range UInt64 must be rejected");

    drop(srv);
}

// ============================================================================
// 7. OTLP & Span uint64 timestamps > i64::MAX rejected at ingress, trusted replay preserved
// ============================================================================

#[test]
fn otlp_and_span_uint64_timestamps_reject_above_i64_max_but_preserve_trusted_replay() {
    let dir = TempDir::new("otlp_ts_bounds");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    let over_i64 = (i64::MAX as u64) + 1; // 9223372036854775808
    let max_i64 = i64::MAX as u64;

    // OTLP JSON > i64::MAX rejected
    let bad_otlp_json = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"bad-ts",
            "startTimeUnixNano":"{over_i64}","endTimeUnixNano":"{over_i64}"
        }}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    assert!(db.ingest_otlp_json(&bad_otlp_json).is_err(), "OTLP JSON > i64::MAX must fail");

    // OTLP JSON == i64::MAX accepted
    let ok_otlp_json = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"ok-ts",
            "startTimeUnixNano":"{max_i64}","endTimeUnixNano":"{max_i64}"
        }}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    assert_eq!(db.ingest_otlp_json(&ok_otlp_json).unwrap(), 1);

    // OTLP Protobuf > i64::MAX rejected
    let mut sp = ProtoWriter::new();
    sp.write_bytes(1, &TraceId::new_random().0);
    sp.write_bytes(2, &SpanId::new_random().0);
    sp.write_string(5, "bad-pb");
    sp.write_fixed64(7, over_i64);
    sp.write_fixed64(8, over_i64);
    let mut scope = ProtoWriter::new();
    scope.write_message(2, &sp.buf);
    let mut res = ProtoWriter::new();
    res.write_message(2, &scope.buf);
    let mut req = ProtoWriter::new();
    req.write_message(1, &res.buf);
    assert!(db.ingest_otlp_protobuf(&req.buf).is_err(), "OTLP protobuf > i64::MAX must fail");

    // REST /api/v1/spans > i64::MAX rejected
    let rest_body = format!(
        r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"rest-bad","start_ns":"{over_i64}","end_ns":"{over_i64}"}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (rest_status, _) = call_inproc(&db, "POST", "/api/v1/spans", &rest_body);
    assert_eq!(rest_status, 400, "REST span > i64::MAX must return 400");

    // Internal trusted round-trip preserves legacy spans > i64::MAX
    let legacy = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "legacy-replicated".into(),
        start_ns: over_i64,
        end_ns: over_i64,
        ..Span::default()
    };
    let encoded = legacy.to_internal_json();
    let decoded = Span::from_internal_json(&encoded).expect("internal JSON must decode legacy u64 > i64::MAX");
    assert_eq!(decoded.start_ns, over_i64);
    assert_eq!(decoded.end_ns, over_i64);
}

// ============================================================================
// 8. DateTime64 post-2262 range validation & level-1 parity
// ============================================================================

#[test]
fn datetime64_rejects_post_2262_overflow_at_level2_and_preserves_level1() {
    let dir = TempDir::new("dt64_range");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE dt_bounds (id Int64, ts DateTime64(9)) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    // Valid extremes accepted
    db.query("INSERT INTO dt_bounds VALUES (1, '2262-04-11 23:47:16.854775807'), (2, '1969-12-31 23:59:59.999999999')")
        .unwrap();
    let qr = db.query("SELECT id, toUnixTimestamp64Nano(ts) FROM dt_bounds ORDER BY id").unwrap();
    assert_eq!(qr.rows[0][1], JsonValue::Int(i64::MAX));
    assert_eq!(qr.rows[1][1], JsonValue::Int(-1));

    // Past-2262 overflow rejected on INSERT and UPDATE at level 2
    assert!(
        db.query("INSERT INTO dt_bounds VALUES (3, '2262-04-11 23:47:16.854775808')").is_err(),
        "post-2262 DateTime64(9) INSERT must fail at level 2"
    );
    assert!(
        db.query("UPDATE dt_bounds SET ts = '2262-04-11 23:47:16.854775808' WHERE id = 1").is_err(),
        "post-2262 DateTime64(9) UPDATE must fail at level 2"
    );

    // Level-1 replicated apply retains legacy behavior for rolling-upgrade parity
    let level1_res = {
        let _scope = ApplyLevelScope::enter(1);
        db.query("INSERT INTO dt_bounds VALUES (4, '2262-04-11 23:47:16.854775808')")
    };
    assert!(level1_res.is_ok(), "level-1 replay must keep legacy parity: {:?}", level1_res.err());
}

// ============================================================================
// 9. Arbitrary trace/span IDs preserved across annotations, hybrid, and vectors
// ============================================================================

#[test]
fn arbitrary_trace_and_span_ids_preserved_across_annotations_hybrid_and_vectors() {
    let dir = TempDir::new("raw_ids_e2e");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    let raw_trace = "run-42-trace";
    let raw_span_a = "run-42-span-a";
    let raw_span_b = "run-42-span-b";

    // Ingest two spans with arbitrary non-hex trace/span IDs
    let ingest_body = format!(
        r#"{{"spans":[
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_a}","name":"planner","input_text":"alpha quantum retrieval","output_text":"alpha result","start_ns":1700000000000000000,"end_ns":1700000001000000000}},
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_b}","name":"executor","input_text":"beta synthesis","output_text":"beta result","start_ns":1700000002000000000,"end_ns":1700000003000000000}}
        ]}}"#
    );
    let (st_ing, body_ing) = call_inproc(&db, "POST", "/api/v1/spans", &ingest_body);
    assert!(st_ing == 200 || st_ing == 201, "ingest failed ({st_ing}): {body_ing}");

    // Annotations POST + GET preserve raw IDs and keep rationale free of internal metadata
    let ann_body = format!(
        r#"{{"trace_id":"{raw_trace}","span_id":"{raw_span_a}","name":"quality","value_num":0.95,"rationale":"clean note"}}"#
    );
    let (st_ann, body_ann) = call_inproc(&db, "POST", "/api/v1/annotations", &ann_body);
    assert!(st_ann == 200 || st_ann == 201, "annotation POST failed ({st_ann}): {body_ann}");
    let ann_post = json::parse(&body_ann).unwrap();
    assert_eq!(ann_post.get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(ann_post.get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    let (st_list, body_list) = call_inproc(
        &db,
        "GET",
        &format!("/api/v1/annotations?trace_id={raw_trace}"),
        "",
    );
    assert_eq!(st_list, 200, "annotation GET failed: {body_list}");
    let ann_list = json::parse(&body_list).unwrap();
    let anns = ann_list.as_array().expect("annotations array");
    assert_eq!(anns.len(), 1);
    assert_eq!(anns[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(anns[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));
    let rat = anns[0]
        .get("rationale")
        .or_else(|| anns[0].get("comment"))
        .and_then(|v| v.as_str())
        .unwrap();
    assert_eq!(rat, "clean note");
    assert!(!rat.contains("__meta__"));

    // SQL query on annotations returns exact raw IDs
    let sql_ann = db
        .query(&format!("SELECT trace_id, span_id FROM annotations WHERE trace_id = '{raw_trace}'"))
        .unwrap();
    assert_eq!(sql_ann.rows.len(), 1);
    assert_eq!(sql_ann.rows[0][0].as_str(), Some(raw_trace));
    assert_eq!(sql_ann.rows[0][1].as_str(), Some(raw_span_a));

    // Hybrid search preserves exact raw trace_id & span_id
    let (st_hyb, body_hyb) = call_inproc(
        &db,
        "POST",
        "/api/v1/search/hybrid",
        r#"{"query":"quantum retrieval","limit":5}"#,
    );
    assert_eq!(st_hyb, 200, "hybrid search failed: {body_hyb}");
    let hyb = json::parse(&body_hyb).unwrap();
    let hyb_hits = hyb.as_array().expect("hybrid hits array");
    assert!(!hyb_hits.is_empty(), "expected hybrid search hit");
    assert_eq!(hyb_hits[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(hyb_hits[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    // Vector build + search preserves exact raw trace_id & span_id (including after reopen!)
    let build_body = format!(
        r#"{{"items":[
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_a}","vector":[1.0,0.0,0.0,0.0]}},
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_b}","vector":[0.0,1.0,0.0,0.0]}}
        ]}}"#
    );
    let (st_vb, body_vb) = call_inproc(&db, "POST", "/api/v1/vectors/build", &build_body);
    assert_eq!(st_vb, 200, "vectors/build failed: {body_vb}");

    let (st_vs, body_vs) = call_inproc(
        &db,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":2}"#,
    );
    assert_eq!(st_vs, 200, "vectors/search failed: {body_vs}");
    let vs = json::parse(&body_vs).unwrap();
    let vhits = vs.get("hits").and_then(|v| v.as_array()).unwrap();
    assert!(!vhits.is_empty());
    assert_eq!(vhits[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(vhits[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    // Reopen DB from disk and verify .tivf persisted raw IDs survive restart
    db.flush().unwrap();
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (st_vs2, body_vs2) = call_inproc(
        &db2,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":2}"#,
    );
    assert_eq!(st_vs2, 200, "vectors/search after reopen failed: {body_vs2}");
    let vs2 = json::parse(&body_vs2).unwrap();
    let vhits2 = vs2.get("hits").and_then(|v| v.as_array()).unwrap();
    assert_eq!(vhits2[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(vhits2[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));
}

// ============================================================================
// 10. Arrow IPC & Parquet typed Map, Tuple, DateTime64, and all-NULL columns
// ============================================================================

#[test]
fn arrow_ipc_and_parquet_export_typed_map_tuple_and_all_null_columns() {
    let dir = TempDir::new("arrow_typed_export");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query(
        "CREATE TABLE typed_export (\
            id Int64, \
            tags Map(String, Int64), \
            pair Tuple(Int64, String), \
            opt_num Nullable(Int64), \
            opt_ts Nullable(DateTime64(3)), \
            opt_map Nullable(Map(String, String)), \
            ts_d1 DateTime64(1)\
         ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO typed_export VALUES \
         (1, map('k', 7), tuple(9, 'ok'), NULL, NULL, NULL, '2026-01-01 00:00:00.5')",
    )
    .unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // HTTP Arrow IPC streaming export (/api/v1/arrow/query)
    let (st_ipc, _, ipc_bytes) = send_http(
        &addr,
        "POST",
        "/api/v1/arrow/query",
        br#"{"sql":"SELECT id, tags, pair, opt_num, opt_ts, opt_map, ts_d1 FROM typed_export"}"#,
    );
    assert_eq!(st_ipc, 200, "Arrow IPC export failed: {}", String::from_utf8_lossy(&ipc_bytes));
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_bytes), None).expect("parse Arrow IPC");
    let schema = reader.schema();
    assert_eq!(schema.field(0).data_type(), &DataType::Int64);
    assert!(matches!(schema.field(1).data_type(), DataType::Map(_, _)), "tags must be Arrow Map, got {:?}", schema.field(1).data_type());
    assert!(matches!(schema.field(2).data_type(), DataType::Struct(_)), "pair must be Arrow Struct, got {:?}", schema.field(2).data_type());
    assert_eq!(schema.field(3).data_type(), &DataType::Int64, "all-NULL Nullable(Int64) must stay Int64");
    assert!(matches!(schema.field(4).data_type(), DataType::Timestamp(TimeUnit::Millisecond, _)), "all-NULL Nullable(DateTime64(3)) must stay Timestamp(ms)");
    assert!(matches!(schema.field(5).data_type(), DataType::Map(_, _)), "all-NULL Nullable(Map) must stay Map");
    assert!(matches!(schema.field(6).data_type(), DataType::Timestamp(TimeUnit::Millisecond, _)), "DateTime64(1) must map to Timestamp(ms)");

    let batches: Vec<_> = reader.map(|b| b.unwrap()).collect();
    assert_eq!(batches.len(), 1);
    let b = &batches[0];
    assert_eq!(b.num_rows(), 1);
    assert!(b.column(3).is_null(0));
    assert!(b.column(4).is_null(0));
    assert!(b.column(5).is_null(0));
    // Verify DateTime64(1) tick scaling: 2026-01-01 00:00:00.5 UTC == 1_767_225_600_500 ms
    let ts_d1_arr = b.column(6).as_primitive::<arrow_array::types::TimestampMillisecondType>();
    assert_eq!(ts_d1_arr.value(0), 1_767_225_600_500);

    // HTTP Parquet export (/api/v1/export/parquet)
    let (st_pq, _, pq_bytes) = send_http(
        &addr,
        "POST",
        "/api/v1/export/parquet",
        br#"{"sql":"SELECT id, tags, pair, opt_num, opt_ts, opt_map, ts_d1 FROM typed_export"}"#,
    );
    assert_eq!(st_pq, 200, "Parquet export failed: {}", String::from_utf8_lossy(&pq_bytes));
    let pq_reader = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(pq_bytes))
        .expect("parse Parquet")
        .build()
        .unwrap();
    let pq_schema = pq_reader.schema();
    assert!(matches!(pq_schema.field(1).data_type(), DataType::Map(_, _)));
    assert!(matches!(pq_schema.field(2).data_type(), DataType::Struct(_)));
    assert_eq!(pq_schema.field(3).data_type(), &DataType::Int64);
    let pq_batches: Vec<_> = pq_reader.map(|b| b.unwrap()).collect();
    assert_eq!(pq_batches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);

    // Non-default database declared_arrow_type_hints_with_db resolves exact declared column types
    db.query("CREATE DATABASE db_alpha").unwrap();
    db.query("CREATE DATABASE db_beta").unwrap();
    db.query("CREATE TABLE db_alpha.alpha_t (val Int64) ENGINE = MergeTree() ORDER BY val").unwrap();
    db.query("CREATE TABLE db_beta.beta_t (val Map(String, Int64)) ENGINE = MergeTree() ORDER BY val").unwrap();
    let res_a = db.query("SELECT val FROM db_alpha.alpha_t").unwrap();
    let res_b = db.query("SELECT val FROM db_beta.beta_t").unwrap();
    let hints_a = res_a.declared_arrow_type_hints_with_db(&db, Some("SELECT val FROM db_alpha.alpha_t"));
    let hints_b = res_b.declared_arrow_type_hints_with_db(&db, Some("SELECT val FROM db_beta.beta_t"));
    assert_eq!(hints_a[0].as_deref(), Some("Int64"));
    assert_eq!(hints_b[0].as_deref(), Some("Map(String, Int64)"));

    drop(srv);
}
