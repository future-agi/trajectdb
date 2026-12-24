//! Query timeout and memory-budget errors must return DbError::Timeout /
//! DbError::ResourceExhausted -> HTTP 504/429, ClickHouse 159/241, PGwire 57014/53200.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;
use trajectdb::model::span::Span;
use trajectdb::query::executor::QueryExecutionContext;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra220_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn ingest_spans(db: &TrajectDb, count: usize) {
    let mut batch = Vec::with_capacity(count);
    for i in 0..count {
        let j = json::parse(&format!(
            r#"{{"trace_id":"0000000000000000000000000000{:04x}","span_id":"000000000000{:04x}","name":"span-{i}","kind":"llm","status":"ok","start_time_ns":{},"end_time_ns":{}}}"#,
            i + 1,
            i + 1,
            1_000_000 + i,
            2_000_000 + i
        ))
        .unwrap();
        batch.push(Span::from_json(&j).unwrap());
    }
    db.ingest_spans(batch).expect("ingest spans");
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, BTreeMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.lines();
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
    (
        status,
        headers,
        String::from_utf8_lossy(&raw[split + 4..]).to_string(),
    )
}

fn ch_tcp_query(addr: std::net::SocketAddr, sql: &str) -> Result<(), (i32, String)> {
    let stream = TcpStream::connect(addr).expect("connect ch tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    let rev = 54405u64;
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "tra220-ch").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, rev).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "").unwrap();
    writer.flush().unwrap();

    let read_exc = |r: &mut BufReader<TcpStream>| -> (i32, String) {
        let mut cbuf = [0u8; 4];
        r.read_exact(&mut cbuf).unwrap();
        let code = i32::from_le_bytes(cbuf);
        let _name = read_ch_string(r, 4096).unwrap();
        let msg = read_ch_string(r, 8192).unwrap();
        let _stack = read_ch_string(r, 16384).unwrap();
        let mut has_nested = [0u8; 1];
        let _ = r.read_exact(&mut has_nested);
        (code, msg)
    };

    let pkt = read_varint(&mut reader).unwrap();
    if pkt == 2 {
        return Err(read_exc(&mut reader));
    }
    assert_eq!(pkt, 0);
    let _ = read_ch_string(&mut reader, 4096).unwrap();
    let _ = read_varint(&mut reader).unwrap();
    let _ = read_varint(&mut reader).unwrap();
    let srev = read_varint(&mut reader).unwrap();
    let used_rev = rev.min(srev);
    if used_rev >= 54058 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54372 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54401 {
        let _ = read_varint(&mut reader).unwrap();
    }

    // Client::Query (1)
    write_varint(&mut writer, 1).unwrap();
    write_ch_string(&mut writer, "tra220-q").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "tester").unwrap();
    write_ch_string(&mut writer, "tra220-q").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "tra220").unwrap();
    write_ch_string(&mut writer, "tra220").unwrap();
    write_ch_string(&mut writer, "tra220-ch").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap(); // end settings
    write_varint(&mut writer, 2).unwrap(); // COMPLETE
    write_varint(&mut writer, 0).unwrap(); // uncompressed
    write_ch_string(&mut writer, sql).unwrap();
    // Empty Client::Data block (2)
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap(); // end block info
    write_varint(&mut writer, 0).unwrap(); // ncols
    write_varint(&mut writer, 0).unwrap(); // nrows
    writer.flush().unwrap();

    loop {
        let p = read_varint(&mut reader).unwrap();
        match p {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(()),
            1 => {
                // Server::Data
                let _tmp = read_ch_string(&mut reader, 4096).unwrap();
                let _flags = read_varint(&mut reader).unwrap();
                let _is_over = read_varint(&mut reader).unwrap();
                let _bucket = read_varint(&mut reader).unwrap();
                let mut unused = [0u8; 4];
                let _ = reader.read_exact(&mut unused);
                let ncols = read_varint(&mut reader).unwrap();
                let nrows = read_varint(&mut reader).unwrap();
                if ncols == 0 && nrows == 0 {
                    continue;
                }
                // Non-empty block means query succeeded
                return Ok(());
            }
            3 => {
                // Progress
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                if used_rev >= 54401 {
                    let _ = read_varint(&mut reader).unwrap();
                    let _ = read_varint(&mut reader).unwrap();
                }
            }
            4 | 6..=14 => {
                return Ok(());
            }
            _ => return Ok(()),
        }
    }
}

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pg hdr");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pg body");
    }
    (hdr[0], body)
}

fn parse_pg_error_code(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let field = body[i];
        i += 1;
        let end = body[i..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
        i += end + 1;
    }
    (code, msg)
}

fn pg_simple_query(addr: &str, sql: &str) -> Result<usize, (String, String)> {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0default\0database\0default\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'Z' => break,
            b'E' => return Err(parse_pg_error_code(&b)),
            _ => {}
        }
    }
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    let len = (buf.len() + 4) as u32;
    s.write_all(b"Q").unwrap();
    s.write_all(&len.to_be_bytes()).unwrap();
    s.write_all(&buf).unwrap();
    s.flush().unwrap();
    let mut nrows = 0usize;
    let mut err = None;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'D' => nrows += 1,
            b'E' => err = Some(parse_pg_error_code(&b)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(nrows),
    }
}

#[test]
fn test_query_execution_context_unit_errors() {
    let t_err = QueryExecutionContext::new(Some(0), 0, None)
        .check()
        .expect_err("expected timeout");
    assert!(matches!(t_err, DbError::Timeout(_)), "got {t_err:?}");
    assert!(t_err.is_retryable());

    let m_err = QueryExecutionContext::new(None, 1024, None)
        .reserve_memory(2048)
        .expect_err("expected resource exhausted");
    assert!(
        matches!(m_err, DbError::ResourceExhausted(_)),
        "got {m_err:?}"
    );
    assert!(m_err.is_retryable());
}

#[test]
fn test_engine_and_all_wire_protocols_timeout_and_memory_budget() {
    // 1. Timeout (max_query_ms = Some(0))
    {
        let dir = make_temp_dir("timeout");
        let mut cfg = DbConfig::new(&dir.0);
        cfg.max_query_ms = Some(0);
        let db = TrajectDb::open(cfg).unwrap();
        ingest_spans(&db, 100);

        let err = db.query("SELECT * FROM spans").expect_err("timeout");
        assert!(matches!(err, DbError::Timeout(_)), "engine got {err:?}");

        let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
        let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
        pg_cfg.auth_mode = PgAuthMode::Cleartext;
        let pg = spawn_pgwire_server_with_config(db, pg_cfg).unwrap();

        let (st, _, _) = http_call(
            &http.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT * FROM spans"}"#,
        );
        assert_eq!(st, 504);

        let (st, hdrs, body) = http_call(&http.addr, "POST", "/", b"SELECT * FROM spans");
        assert_eq!(st, 504);
        assert_eq!(
            hdrs.get("x-clickhouse-exception-code").map(String::as_str),
            Some("159")
        );
        assert!(body.contains("Code: 159"), "body={body}");

        let (code, _) = ch_tcp_query(tcp.addr, "SELECT * FROM spans").expect_err("tcp timeout");
        assert_eq!(code, 159);

        let (sqlstate, _) = pg_simple_query(&pg.addr, "SELECT * FROM spans").expect_err("pg timeout");
        assert_eq!(sqlstate, "57014");
    }

    // 2. Memory budget (max_query_memory_bytes = 1)
    {
        let dir = make_temp_dir("mem");
        let mut cfg = DbConfig::new(&dir.0);
        cfg.max_query_ms = None;
        cfg.max_query_memory_bytes = 1;
        let db = TrajectDb::open(cfg).unwrap();
        ingest_spans(&db, 100);

        let err = db.query("SELECT * FROM spans").expect_err("mem budget");
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "engine got {err:?}"
        );

        let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
        let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
        pg_cfg.auth_mode = PgAuthMode::Cleartext;
        let pg = spawn_pgwire_server_with_config(db, pg_cfg).unwrap();

        let (st, _, _) = http_call(
            &http.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT * FROM spans"}"#,
        );
        assert_eq!(st, 429);

        let (_, hdrs, body) = http_call(&http.addr, "POST", "/", b"SELECT * FROM spans");
        assert_eq!(
            hdrs.get("x-clickhouse-exception-code").map(String::as_str),
            Some("241")
        );
        assert!(body.contains("Code: 241"), "body={body}");

        let (code, _) = ch_tcp_query(tcp.addr, "SELECT * FROM spans").expect_err("tcp mem");
        assert_eq!(code, 241);

        let (sqlstate, _) = pg_simple_query(&pg.addr, "SELECT * FROM spans").expect_err("pg mem");
        assert_eq!(sqlstate, "53200");
    }

    // 3. Positive controls (default limits)
    {
        let dir = make_temp_dir("pos");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        ingest_spans(&db, 100);

        let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
        let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
        pg_cfg.auth_mode = PgAuthMode::Cleartext;
        let pg = spawn_pgwire_server_with_config(db, pg_cfg).unwrap();

        let (st, _, _) = http_call(
            &http.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT * FROM spans"}"#,
        );
        assert_eq!(st, 200);
        let (st, _, _) = http_call(&http.addr, "POST", "/", b"SELECT * FROM spans");
        assert_eq!(st, 200);
        assert!(ch_tcp_query(tcp.addr, "SELECT * FROM spans").is_ok());
        assert_eq!(pg_simple_query(&pg.addr, "SELECT * FROM spans").unwrap(), 100);

        let (st, _, _) = http_call(&http.addr, "POST", "/api/v1/query", br#"{"query":"SELEC 1"}"#);
        assert_eq!(st, 400);
        let (st, hdrs, _) = http_call(&http.addr, "POST", "/", b"SELEC 1");
        assert_eq!(st, 400);
        assert_eq!(
            hdrs.get("x-clickhouse-exception-code").map(String::as_str),
            Some("62")
        );
        let (code, _) = ch_tcp_query(tcp.addr, "SELEC 1").expect_err("tcp syntax");
        assert_eq!(code, 62);
    }
}
