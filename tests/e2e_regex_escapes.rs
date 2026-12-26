//! Standalone E2E verification:
//! - Unsupported regex escapes (`\b`, `\B`, `\p{L}`, `\P{L}`, `\1`..`\9`, `[\d]`) fail closed
//!   with `InvalidArgument` across scalar, aggregate (`any(hay) ~ any(pat)`), `HAVING`,
//!   `arrayExists(..., tokens(...))`, `DELETE FROM spans` (memtable, local, AND cold remote
//!   segments), `CLUSTER FAILURES`, custom-table `DELETE`/`ALTER DELETE`/`UPDATE`/`ALTER UPDATE`
//!   (MergeTree + ReplacingMergeTree), and wire protocols (ClickHouse HTTP, ClickHouse Native TCP,
//!   PGwire simple + bound `$1`) on the shipped `trajectdb serve` binary.
//! - Supported `\A`, `\z`, `\xHH`, `\x{...}` and escaped `\\z` match RE2 semantics across `~`,
//!   `match`, `extract`, `extractAll`, `countMatches`, `regexp_replace`, `replaceRegexpAll`,
//!   custom-table `GROUP BY regexp_replace(...)`, and `ct_text_index` token regex pushdown.
//!
//! Uses only public APIs that predate the fix + `CARGO_BIN_EXE_trajectdb`.

use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;

use crate::ports::{
    ManagedChild, reserve_bound_ports, retry_on_addr_in_use, wait_ready_or_addr_in_use,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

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
    let dir = std::env::temp_dir().join(format!("trajectdb_e2e_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn send_http(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn http_health_ok(addr: &str) -> bool {
    if let Ok(mut s) = TcpStream::connect(addr) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = s.write_all(
            b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let mut buf = [0u8; 64];
        if let Ok(n) = s.read(&mut buf)
            && n > 0
            && String::from_utf8_lossy(&buf[..n]).contains("200")
        {
            return true;
        }
    }
    false
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0default\0database\0default\0\0");
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    pkt.extend_from_slice(&body);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut tmp = [0u8; 4096];
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "pgwire EOF during startup");
        buf.extend_from_slice(&tmp[..n]);
        let mut pos = 0usize;
        while pos + 5 <= buf.len() {
            let tag = buf[pos];
            let len = u32::from_be_bytes(buf[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if pos + 1 + len > buf.len() {
                break;
            }
            if tag == b'Z' {
                return s;
            }
            pos += 1 + len;
        }
    }
    panic!("pgwire did not reach ReadyForQuery");
}

fn pg_simple_query(s: &mut TcpStream, sql: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let mut q_body = sql.as_bytes().to_vec();
    q_body.push(0);
    out.push(b'Q');
    out.extend_from_slice(&((q_body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&q_body);
    s.write_all(&out).unwrap();
    s.flush().unwrap();

    let mut buf = Vec::new();
    let mut err_msg: Option<String> = None;
    let mut data_val: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut tmp = [0u8; 4096];
        let n = s.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let mut pos = 0usize;
        while pos + 5 <= buf.len() {
            let tag = buf[pos];
            let len = u32::from_be_bytes(buf[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if pos + 1 + len > buf.len() {
                break;
            }
            let payload = &buf[pos + 5..pos + 1 + len];
            match tag {
                b'E' => err_msg = Some(String::from_utf8_lossy(payload).into_owned()),
                b'D' => {
                    if payload.len() >= 6 {
                        let flen = i32::from_be_bytes(payload[2..6].try_into().unwrap());
                        if flen >= 0 && 6 + (flen as usize) <= payload.len() {
                            data_val = Some(
                                String::from_utf8_lossy(&payload[6..6 + flen as usize]).into_owned(),
                            );
                        }
                    }
                }
                b'Z' => {
                    return match err_msg {
                        Some(e) => Err(e),
                        None => Ok(data_val.unwrap_or_default()),
                    };
                }
                _ => {}
            }
            pos += 1 + len;
        }
        buf.drain(0..pos);
    }
    Err("pgwire timeout".into())
}

fn pg_extended_query_param(s: &mut TcpStream, sql: &str, param1: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let mut p_body = Vec::new();
    p_body.push(0);
    p_body.extend_from_slice(sql.as_bytes());
    p_body.push(0);
    p_body.extend_from_slice(&0u16.to_be_bytes());
    out.push(b'P');
    out.extend_from_slice(&((p_body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&p_body);

    let mut b_body = Vec::new();
    b_body.push(0);
    b_body.push(0);
    b_body.extend_from_slice(&0u16.to_be_bytes());
    b_body.extend_from_slice(&1u16.to_be_bytes());
    b_body.extend_from_slice(&(param1.len() as i32).to_be_bytes());
    b_body.extend_from_slice(param1.as_bytes());
    b_body.extend_from_slice(&0u16.to_be_bytes());
    out.push(b'B');
    out.extend_from_slice(&((b_body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&b_body);

    out.push(b'E');
    out.extend_from_slice(&9u32.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&0u32.to_be_bytes());

    out.push(b'S');
    out.extend_from_slice(&4u32.to_be_bytes());

    s.write_all(&out).unwrap();
    s.flush().unwrap();

    let mut buf = Vec::new();
    let mut err_msg: Option<String> = None;
    let mut data_val: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut tmp = [0u8; 4096];
        let n = s.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let mut pos = 0usize;
        while pos + 5 <= buf.len() {
            let tag = buf[pos];
            let len = u32::from_be_bytes(buf[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if pos + 1 + len > buf.len() {
                break;
            }
            let payload = &buf[pos + 5..pos + 1 + len];
            match tag {
                b'E' => err_msg = Some(String::from_utf8_lossy(payload).into_owned()),
                b'D' => {
                    if payload.len() >= 6 {
                        let flen = i32::from_be_bytes(payload[2..6].try_into().unwrap());
                        if flen >= 0 && 6 + (flen as usize) <= payload.len() {
                            data_val = Some(
                                String::from_utf8_lossy(&payload[6..6 + flen as usize]).into_owned(),
                            );
                        }
                    }
                }
                b'Z' => {
                    return match err_msg {
                        Some(e) => Err(e),
                        None => Ok(data_val.unwrap_or_default()),
                    };
                }
                _ => {}
            }
            pos += 1 + len;
        }
        buf.drain(0..pos);
    }
    Err("pgwire timeout".into())
}

fn write_varint(w: &mut impl Write, mut v: u64) -> std::io::Result<()> {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        w.write_all(&[b])?;
        if v == 0 {
            return Ok(());
        }
    }
}

fn read_varint(r: &mut impl Read) -> std::io::Result<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        out |= ((b[0] & 0x7f) as u64) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
}

fn write_ch_string(w: &mut impl Write, s: &str) -> std::io::Result<()> {
    write_varint(w, s.len() as u64)?;
    w.write_all(s.as_bytes())
}

fn read_ch_string(r: &mut impl Read, max_len: usize) -> std::io::Result<String> {
    let len = read_varint(r)? as usize;
    assert!(len <= max_len, "ch string too large: {len}");
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// ClickHouse regex predicates declare UInt8 on both the header and the data block.
fn ch_tcp_regex_query(port: u16, sql: &str) -> Result<(String, String), (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    let rev = 54405u64;
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "tdb-ch-client").unwrap();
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
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _sname = read_ch_string(&mut reader, 4096).unwrap();
    let _maj = read_varint(&mut reader).unwrap();
    let _min = read_varint(&mut reader).unwrap();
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
    write_ch_string(&mut writer, "tdb-q").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "tester").unwrap();
    write_ch_string(&mut writer, "tdb-q").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "os_user").unwrap();
    write_ch_string(&mut writer, "localhost").unwrap();
    write_ch_string(&mut writer, "tdb-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "quota-1").unwrap();
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 2).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, sql).unwrap();
    // Empty Client::Data block (2)
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    let mut result = None;
    loop {
        let spkt = read_varint(&mut reader).unwrap();
        match spkt {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(result.expect("missing ClickHouse regex result")),
            1 => {
                let _tname = read_ch_string(&mut reader, 4096).unwrap();
                loop {
                    let field = read_varint(&mut reader).unwrap();
                    if field == 0 {
                        break;
                    }
                    match field {
                        1 => {
                            let mut b = [0u8; 1];
                            reader.read_exact(&mut b).unwrap();
                        }
                        2 => {
                            let mut b = [0u8; 4];
                            reader.read_exact(&mut b).unwrap();
                        }
                        _ => break,
                    }
                }
                let ncols = read_varint(&mut reader).unwrap() as usize;
                let nrows = read_varint(&mut reader).unwrap() as usize;
                assert!(ncols <= 1 && nrows <= 1, "expected scalar result for {sql}");
                if ncols == 1 {
                    let _cname = read_ch_string(&mut reader, 4096).unwrap();
                    let ctype = read_ch_string(&mut reader, 4096).unwrap();
                    if nrows == 1 {
                        let val = match ctype.as_str() {
                            "UInt8" => {
                                let mut byte = [0u8; 1];
                                reader.read_exact(&mut byte).unwrap();
                                byte[0].to_string()
                            }
                            "String" => read_ch_string(&mut reader, 4096).unwrap(),
                            other => panic!("unexpected Native regex type {other} for {sql}"),
                        };
                        assert!(result.replace((ctype, val)).is_none(), "extra result for {sql}");
                    }
                }
            }
            3 => {
                // Server::Progress at rev 54405: rows, bytes, total_rows (3 varints)
                for _ in 0..3 {
                    let _ = read_varint(&mut reader).unwrap();
                }
            }
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                reader.read_exact(&mut b).unwrap();
            }
            _ => {}
        }
    }
}

fn mk_span_raw(name: &str, status_message: &str, is_err: bool) -> Span {
    let status = if is_err { "ERROR" } else { "OK" };
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","status_message":"{}","kind":"LLM","status":"{status}","start_ns":1710000000000000000,"end_ns":1710000001000000000}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
        status_message.replace('\\', "\\\\"),
    );
    Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap()
}

#[test]
fn anchors_escaped_z_and_all_error_paths() {
    let g = DirGuard(temp_dir("paths"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 1. \A, \z, and escaped \\z RE2 exactness in extract, countMatches, replaceRegexpAll, regexp_replace
    assert_eq!(
        db.query("SELECT replaceRegexpAll('xfoo', E'\\\\Afoo', 'Z')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("xfoo"),
        "\\A must not match mid-string in replaceRegexpAll"
    );
    assert_eq!(
        db.query("SELECT replaceRegexpAll('foox', E'\\\\Afoo', 'Z')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("Zx"),
        "\\A must match start of string and keep suffix in replaceRegexpAll"
    );
    assert_eq!(
        db.query("SELECT countMatches('foofoo', E'foo\\\\z')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "\\z must match only at end of string in countMatches"
    );
    assert_eq!(
        db.query("SELECT extract('xfoo', E'\\\\Afoo')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("")
    );
    assert_eq!(
        db.query("SELECT extract('foox', E'\\\\Afoo')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("foo")
    );
    assert_eq!(
        db.query("SELECT extract('xfoo', E'foo\\\\z')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("foo")
    );
    assert_eq!(
        db.query("SELECT extract('foox', E'foo\\\\z')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("")
    );

    // Escaped `\\z` (literal `\z`) MUST NOT be treated as `\z` anchor!
    assert_eq!(
        db.query("SELECT replaceRegexpAll(E'a\\\\zb', E'\\\\\\\\z', 'Q')")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("aQb"),
        "escaped \\\\z must match literal \\z mid-string (RE2 parity)"
    );
    db.query("CREATE TABLE esc_z (s String) ENGINE = MergeTree ORDER BY s")
        .unwrap();
    db.query("INSERT INTO esc_z VALUES (E'a\\\\zb')").unwrap();
    assert_eq!(
        db.query("SELECT regexp_replace(s, E'^a\\\\\\\\z', 'Q') AS r, count() FROM esc_z GROUP BY r")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("Qb"),
        "custom-table GROUP BY regexp_replace(s, '^a\\\\z', 'Q') must return 'Qb'"
    );

    // 2. arrayExists(..., tokens(...)) fast path & lambda validation
    let err_arr = db
        .query("SELECT arrayExists(x -> match(x, E'\\\\bfoo'), tokens('foo bar'))")
        .expect_err("arrayExists/tokens constant invalid regex must fail closed");
    assert!(
        err_arr.to_string().contains("unsupported regex escape"),
        "unexpected arrayExists error: {err_arr}"
    );

    // 3. Aggregate projection & HAVING `~` (`eval_agg_expr`)
    db.query("CREATE TABLE re_pats (hay String, pat String) ENGINE = MergeTree ORDER BY hay")
        .unwrap();
    db.query("INSERT INTO re_pats VALUES ('foo', E'\\\\bfoo'), ('a1', E'(a)\\\\1')")
        .unwrap();

    assert!(
        db.query("SELECT any(hay) ~ any(pat) FROM re_pats")
            .expect_err("eval_agg_expr ~ must propagate invalid regex error")
            .to_string()
            .contains("unsupported regex escape")
    );
    assert!(
        db.query("SELECT hay, pat FROM re_pats GROUP BY hay, pat HAVING hay ~ pat")
            .expect_err("GROUP BY ... HAVING hay ~ pat must propagate invalid regex error")
            .to_string()
            .contains("unsupported regex escape")
    );
    assert!(
        db.query("SELECT arrayExists(x -> match(x, pat), tokens(hay)) FROM re_pats")
            .expect_err("arrayExists/tokens runtime column invalid regex must fail closed")
            .to_string()
            .contains("unsupported regex escape")
    );

    // 4. DELETE FROM spans + CLUSTER FAILURES with invalid regex (constant AND runtime column)
    db.ingest_span(mk_span_raw("foo", "ok", true)).unwrap();
    db.ingest_span(mk_span_raw("a1", r"(a)\1", true)).unwrap();
    assert!(
        db.query("DELETE FROM spans WHERE name ~ E'\\\\bfoo'")
            .expect_err("DELETE FROM spans with constant invalid regex must fail closed")
            .to_string()
            .contains("unsupported regex escape")
    );
    assert!(
        db.query("DELETE FROM spans WHERE match(name, status_message)")
            .expect_err("DELETE FROM spans with runtime column invalid regex must fail closed")
            .to_string()
            .contains("unsupported regex escape")
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(2),
        "failed DELETE FROM spans must leave all 2 spans intact"
    );
    assert!(
        db.query("CLUSTER FAILURES WHERE name ~ E'\\\\bfoo'")
            .expect_err("CLUSTER FAILURES with constant invalid regex must fail closed")
            .to_string()
            .contains("unsupported regex escape")
    );
    assert!(
        db.query("CLUSTER FAILURES WHERE match(name, status_message)")
            .expect_err("CLUSTER FAILURES with runtime column invalid regex must fail closed")
            .to_string()
            .contains("unsupported regex escape")
    );

    // 5. Custom-table DELETE/ALTER DELETE AND UPDATE/ALTER UPDATE (MergeTree + ReplacingMergeTree)
    //    MUST evaluate ALL rows before committing ANY mutation!
    db.query("CREATE TABLE del_t (hay String, pat String) ENGINE = MergeTree ORDER BY hay")
        .unwrap();
    db.query("INSERT INTO del_t VALUES ('foo', 'foo'), ('a1', E'(a)\\\\1')")
        .unwrap();

    let del_err = db
        .query("DELETE FROM del_t WHERE match(hay, pat)")
        .expect_err("DELETE FROM custom table with runtime invalid regex must fail closed");
    assert!(
        del_err.to_string().contains("unsupported regex escape"),
        "unexpected DELETE error: {del_err}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM del_t").unwrap().rows[0][0].as_i64(),
        Some(2)
    );

    let alt_err = db
        .query("ALTER TABLE del_t DELETE WHERE match(hay, pat)")
        .expect_err("ALTER TABLE ... DELETE with runtime invalid regex must fail closed");
    assert!(
        alt_err.to_string().contains("unsupported regex escape"),
        "unexpected ALTER DELETE error: {alt_err}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM del_t").unwrap().rows[0][0].as_i64(),
        Some(2)
    );

    for (tbl, ddl) in [
        (
            "u_mt",
            "CREATE TABLE u_mt (hay String, pat String, v Int64) ENGINE = MergeTree ORDER BY hay",
        ),
        (
            "u_rmt",
            "CREATE TABLE u_rmt (hay String, pat String, v Int64) ENGINE = ReplacingMergeTree(v) ORDER BY hay",
        ),
    ] {
        db.query(ddl).unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES ('a', 'a', 0), ('b1', E'(b)\\\\1', 0)"
        ))
        .unwrap();

        let err_upd = db
            .query(&format!("UPDATE {tbl} SET v = 1 WHERE match(hay, pat)"))
            .expect_err("UPDATE with runtime invalid regex on later row must error");
        assert!(
            err_upd.to_string().contains("unsupported regex escape"),
            "{tbl} UPDATE unexpected error: {err_upd}"
        );
        assert_eq!(
            db.query(&format!("SELECT v FROM {tbl} WHERE hay = 'a'"))
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0),
            "{tbl} failed UPDATE must leave earlier matching row 'a' unchanged (v=0)"
        );

        let err_alt = db
            .query(&format!(
                "ALTER TABLE {tbl} UPDATE v = 1 WHERE match(hay, pat)"
            ))
            .expect_err("ALTER UPDATE with runtime invalid regex on later row must error");
        assert!(
            err_alt.to_string().contains("unsupported regex escape"),
            "{tbl} ALTER UPDATE unexpected error: {err_alt}"
        );
        assert_eq!(
            db.query(&format!("SELECT v FROM {tbl} WHERE hay = 'a'"))
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0),
            "{tbl} failed ALTER UPDATE must leave earlier matching row 'a' unchanged (v=0)"
        );
    }
}

#[test]
fn cold_tier_spans_delete_propagates_regex_error_before_local_deletes() {
    let g = DirGuard(temp_dir("cold_spans"));
    let data_dir = g.0.join("db");
    let cold_dir = g.0.join("cold_obj");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&cold_dir).unwrap();
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

    // Cold segment contains a row whose runtime pattern column has unsupported `\1`.
    {
        let segs_dir = data_dir.join("segments");
        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        let seg = store
            .flush_spans(&[mk_span_raw("cold_bad", r"(a)\1", false)], 1, 1)
            .unwrap();
        let seg_id = seg.zonemap.segment_id;
        let raw = std::fs::read(&seg.path).unwrap();
        let rkey = "cold/seg_tdb.tseg".to_string();
        cold_store.put(&rkey, &raw).unwrap();
        store
            .mark_segment_cold(seg_id, rkey, cold_store.clone())
            .unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert_eq!(db.attach_cold_object_store(cold_store).unwrap(), 1);
    // Hot local flushed segment contains a valid matching span (`match('ok', 'ok') == true`).
    db.ingest_span(mk_span_raw("ok", "ok", false)).unwrap();
    db.flush().unwrap();

    let err = db
        .query("DELETE FROM spans WHERE match(name, status_message)")
        .expect_err("DELETE FROM spans with invalid regex in cold segment must fail closed");
    assert!(
        err.to_string().contains("unsupported regex escape"),
        "unexpected cold spans DELETE error: {err}"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(2),
        "cold segment regex error must abort BEFORE committing local hot deletes (both spans intact!)"
    );
}

#[test]
fn ct_text_index_hex_and_anchor_escape_parity() {
    let g = DirGuard(temp_dir("ct_text_idx"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE t_plain (id Int64, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "CREATE TABLE t_idx (id Int64, s String, INDEX text_idx(s) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(s))) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    let rows = "VALUES (1, 'alpha beta'), (2, 'foo bar'), (3, 'xfoo baz'), (4, 'x61 only'), (5, 'zzzz')";
    db.query(&format!("INSERT INTO t_plain {rows}")).unwrap();
    db.query(&format!("INSERT INTO t_idx {rows}")).unwrap();
    db.query("OPTIMIZE TABLE t_plain FINAL").unwrap();
    db.query("OPTIMIZE TABLE t_idx FINAL").unwrap();

    // Positive controls + parity across `\x61` ('a'), `\x{61}` ('a'), `\Afoo`, `foo\z`
    for (pat, expected) in [
        (r"E'\\x61'", 3i64),    // 'alpha', 'bar', 'baz' contain 'a' (row 4 'x61' does NOT!)
        (r"E'\\x{61}'", 3i64),  // same via \x{61}
        (r"E'\\Afoo'", 1i64),   // only 'foo' starts with 'foo' ('xfoo' does NOT!)
        (r"E'foo\\z'", 2i64),   // 'foo' and 'xfoo' both end with 'foo'
    ] {
        let q_plain = format!(
            "SELECT count() FROM t_plain WHERE arrayExists(x -> match(x, {pat}), tokens(lower(s), 'splitByNonAlpha'))"
        );
        let q_idx = format!(
            "SELECT count() FROM t_idx WHERE arrayExists(x -> match(x, {pat}), tokens(lower(s), 'splitByNonAlpha'))"
        );
        let c_plain = db.query(&q_plain).unwrap().rows[0][0].as_i64().unwrap();
        let c_idx = db.query(&q_idx).unwrap().rows[0][0].as_i64().unwrap();
        assert_eq!(c_plain, expected, "plain table mismatch for {pat}");
        assert_eq!(
            c_idx, c_plain,
            "text-indexed table pruned matching rows for {pat}: idx={c_idx} vs plain={c_plain}"
        );
    }
}

#[test]
fn shipped_binary_wire_matrix_ch_http_ch_tcp_and_pgwire() {
    let g = DirGuard(temp_dir("serve"));
    let (_guard, http_addr, ch_tcp_port, pg_addr) =
        retry_on_addr_in_use(4, "regex_escapes serve", |attempt| {
            let bound = reserve_bound_ports(3);
            let http_port = bound[0].0;
            let ch_tcp_port = bound[1].0;
            let pg_port = bound[2].0;
            let http_addr = format!("127.0.0.1:{http_port}");
            let pg_addr = format!("127.0.0.1:{pg_port}");
            let ch_tcp_port_str = ch_tcp_port.to_string();
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
            cmd.args([
                "serve",
                "--data",
                g.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--clickhouse-tcp-port",
                &ch_tcp_port_str,
                "--pg-bind",
                &pg_addr,
            ]);
            let stderr_path = g.0.join(format!("serve_try{attempt}.stderr"));
            drop(bound);
            let mut children = vec![
                ManagedChild::spawn("regex_escapes_serve", &mut cmd, stderr_path)
                    .expect("spawn trajectdb serve"),
            ];
            wait_ready_or_addr_in_use(
                Duration::from_secs(15),
                &format!("trajectdb serve on {http_addr}"),
                &mut children,
                || http_health_ok(&http_addr),
            )?;
            Ok((children.pop().unwrap(), http_addr, ch_tcp_port, pg_addr))
        });

    // 1. ClickHouse HTTP (:4318) + ClickHouse Native TCP (:9000): `~` matrix + all 10 verbatim
    //    ticket repro rows (ClickHouse string literals unescape \\ -> \)
    let ch_err_queries = [
        r"SELECT 'foo' ~ '\\bfoo'",
        r"SELECT 'foo' ~ '\\Bfoo'",
        r"SELECT 'abc' ~ '\\p{L}'",
        r"SELECT 'abc' ~ '\\P{L}'",
        r"SELECT 'aa' ~ '(a)\\1'",
        r"SELECT '1' ~ '[\\d]'",
        // Verbatim repro error rows (rows 1, 2, 3, 7, 8)
        r"SELECT match('an ERROR here', '\\bERROR\\b')",
        r"SELECT 'an ERROR here' REGEXP '\\bERROR\\b'",
        r"SELECT match('ab', 'a\\Bb')",
        r"SELECT match('A', '\\p{L}')",
        r"SELECT match('a1', '(a)\\1')",
    ];
    for bad_q in ch_err_queries {
        let (st, body) = send_http(&http_addr, "POST", "/", bad_q.as_bytes());
        assert!(
            st >= 400 && body.contains("unsupported regex"),
            "CH HTTP expected unsupported-regex error for `{bad_q}`, got {st}: {body}"
        );
        let tcp_err = ch_tcp_regex_query(ch_tcp_port, bad_q)
            .expect_err(&format!("CH TCP expected error for `{bad_q}`"));
        assert!(
            tcp_err.1.contains("unsupported regex"),
            "CH TCP unexpected error for `{bad_q}`: {tcp_err:?}"
        );
    }

    // Both CH HTTP and CH TCP return UInt8 0/1 for `~`/REGEXP/match.
    let ch_ok_queries = [
        (r"SELECT 'xfoo' ~ '\\Afoo'", "UInt8", "0"),
        (r"SELECT 'foox' ~ '\\Afoo'", "UInt8", "1"),
        (r"SELECT 'foox' ~ 'foo\\z'", "UInt8", "0"),
        (r"SELECT 'xfoo' ~ 'foo\\z'", "UInt8", "1"),
        (r"SELECT 'A' ~ '\\x41'", "UInt8", "1"),
        (r"SELECT 'x41' ~ '\\x41'", "UInt8", "0"),
        (r"SELECT 'A' ~ '\\x{41}'", "UInt8", "1"),
        // Verbatim repro value rows (rows 4, 5, 6, 9, 10)
        (r"SELECT match('foo', '\\Afoo')", "UInt8", "1"),
        (r"SELECT match('foo', 'foo\\z')", "UInt8", "1"),
        (r"SELECT match('A', '\\x41')", "UInt8", "1"),
        (r"SELECT extract('id=A7', '\\x41(\\d)')", "String", "7"),
        (r"SELECT replaceRegexpAll('A', '\\x41', 'Z')", "String", "Z"),
    ];
    for (q, want_type, want) in ch_ok_queries {
        let (st, body) = send_http(&http_addr, "POST", "/", q.as_bytes());
        assert_eq!(st, 200, "CH HTTP `{q}` failed: {body}");
        assert_eq!(body.trim(), want, "CH HTTP `{q}` mismatch");

        let (got_type, got_val) = ch_tcp_regex_query(ch_tcp_port, q)
            .unwrap_or_else(|e| panic!("CH TCP `{q}` failed: {e:?}"));
        assert_eq!(got_type, want_type, "wrong Native regex type for `{q}`");
        assert_eq!(got_val, want, "CH TCP `{q}` mismatch");
    }

    // 2. PGwire (:5432) simple query (E'...') AND bound parameter `$1`: `~` + all 10 verbatim repro rows
    let mut pg = pg_connect(&pg_addr);
    let pg_simple_errs = [
        "SELECT 'foo' ~ E'\\\\bfoo'",
        "SELECT 'foo' ~ E'\\\\Bfoo'",
        "SELECT 'abc' ~ E'\\\\p{L}'",
        "SELECT 'abc' ~ E'\\\\P{L}'",
        "SELECT 'aa' ~ E'(a)\\\\1'",
        "SELECT '1' ~ E'[\\\\d]'",
        // Verbatim repro error rows (rows 1, 2, 3, 7, 8)
        "SELECT match('an ERROR here', E'\\\\bERROR\\\\b')",
        "SELECT 'an ERROR here' REGEXP E'\\\\bERROR\\\\b'",
        "SELECT match('ab', E'a\\\\Bb')",
        "SELECT match('A', E'\\\\p{L}')",
        "SELECT match('a1', E'(a)\\\\1')",
    ];
    for q in pg_simple_errs {
        let err = pg_simple_query(&mut pg, q)
            .expect_err(&format!("PGwire simple `{q}` must fail closed"));
        assert!(
            err.contains("unsupported regex"),
            "PGwire simple `{q}` unexpected error: {err}"
        );
    }
    let pg_simple_oks = [
        ("SELECT 'xfoo' ~ E'\\\\Afoo'", "f"),
        ("SELECT 'foox' ~ E'\\\\Afoo'", "t"),
        ("SELECT 'foox' ~ E'foo\\\\z'", "f"),
        ("SELECT 'xfoo' ~ E'foo\\\\z'", "t"),
        ("SELECT 'A' ~ E'\\\\x41'", "t"),
        ("SELECT 'x41' ~ E'\\\\x41'", "f"),
        ("SELECT 'A' ~ E'\\\\x{41}'", "t"),
        // Verbatim repro value rows (rows 4, 5, 6, 9, 10)
        ("SELECT match('foo', E'\\\\Afoo')", "t"),
        ("SELECT match('foo', E'foo\\\\z')", "t"),
        ("SELECT match('A', E'\\\\x41')", "t"),
        ("SELECT extract('id=A7', E'\\\\x41(\\\\d)')", "7"),
        ("SELECT replaceRegexpAll('A', E'\\\\x41', 'Z')", "Z"),
    ];
    for (q, want) in pg_simple_oks {
        let got = pg_simple_query(&mut pg, q).unwrap_or_else(|e| panic!("PG simple `{q}`: {e}"));
        assert_eq!(got, want, "PGwire simple `{q}` mismatch");
    }

    for (sql_tmpl, bad_pat) in [
        ("SELECT 'foo' ~ $1", r"\bfoo"),
        ("SELECT 'foo' ~ $1", r"\Bfoo"),
        ("SELECT 'abc' ~ $1", r"\p{L}"),
        ("SELECT 'abc' ~ $1", r"\P{L}"),
        ("SELECT 'aa' ~ $1", r"(a)\1"),
        ("SELECT '1' ~ $1", r"[\d]"),
        // Verbatim repro error rows via bound `$1`
        ("SELECT match('an ERROR here', $1)", r"\bERROR\b"),
        ("SELECT 'an ERROR here' REGEXP $1", r"\bERROR\b"),
        ("SELECT match('ab', $1)", r"a\Bb"),
        ("SELECT match('A', $1)", r"\p{L}"),
        ("SELECT match('a1', $1)", r"(a)\1"),
    ] {
        let err = pg_extended_query_param(&mut pg, sql_tmpl, bad_pat)
            .expect_err(&format!("PGwire bound `{sql_tmpl}` $1={bad_pat:?} must fail closed"));
        assert!(
            err.contains("unsupported regex"),
            "PGwire bound `{sql_tmpl}` $1={bad_pat:?} unexpected error: {err}"
        );
    }
    for (sql_tmpl, pat, want) in [
        ("SELECT 'xfoo' ~ $1", r"\Afoo", "f"),
        ("SELECT 'foox' ~ $1", r"\Afoo", "t"),
        ("SELECT 'foox' ~ $1", r"foo\z", "f"),
        ("SELECT 'xfoo' ~ $1", r"foo\z", "t"),
        ("SELECT 'A' ~ $1", r"\x41", "t"),
        ("SELECT 'x41' ~ $1", r"\x41", "f"),
        ("SELECT 'A' ~ $1", r"\x{41}", "t"),
        // Verbatim repro value rows via bound `$1`
        ("SELECT match('foo', $1)", r"\Afoo", "t"),
        ("SELECT match('foo', $1)", r"foo\z", "t"),
        ("SELECT match('A', $1)", r"\x41", "t"),
        ("SELECT extract('id=A7', $1)", r"\x41(\d)", "7"),
        ("SELECT replaceRegexpAll('A', $1, 'Z')", r"\x41", "Z"),
    ] {
        let got = pg_extended_query_param(&mut pg, sql_tmpl, pat)
            .unwrap_or_else(|e| panic!("PG bound `{sql_tmpl}` pat={pat}: {e}"));
        assert_eq!(got, want, "PGwire bound `{sql_tmpl}` pat={pat} mismatch");
    }
}

#[test]
fn extract_all_and_zero_match_update_set_constant_regex_validation() {
    let g = DirGuard(temp_dir("upd_set_regex"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Verify extractAll with supported \xHH and unsupported \b escapes
    let ok = db
        .query(r"SELECT extractAll('A1 A2', E'\\x41(\\d)')")
        .unwrap();
    assert_eq!(
        ok.rows[0][0],
        trajectdb::codec::json::JsonValue::Array(vec![
            trajectdb::codec::json::JsonValue::String("1".into()),
            trajectdb::codec::json::JsonValue::String("2".into()),
        ])
    );
    let err_ea = db
        .query(r"SELECT extractAll('an ERROR here', E'\\b(ERROR)\\b')")
        .expect_err("extractAll with unsupported \\b must fail closed");
    assert!(err_ea.to_string().contains("unsupported regex"));

    // Zero-match UPDATE SET and ALTER TABLE UPDATE SET with bad constant regex must fail up front
    db.query("CREATE TABLE u_mt (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO u_mt VALUES (1, 'hello')").unwrap();
    let err_u1 = db
        .query(r"UPDATE u_mt SET s = replaceRegexpAll(s, E'\\bfoo', 'bar') WHERE id = 999")
        .expect_err("zero-match UPDATE SET with unsupported regex must fail up front");
    assert!(err_u1.to_string().contains("unsupported regex"));

    let err_u2 = db
        .query(r"ALTER TABLE u_mt UPDATE s = replaceRegexpAll(s, E'(a)\\1', 'z') WHERE id = 999")
        .expect_err("zero-match ALTER TABLE UPDATE SET with unsupported regex must fail up front");
    assert!(err_u2.to_string().contains("unsupported regex"));

    db.query("CREATE TABLE u_leg (id INTEGER, s TEXT)").unwrap();
    db.query("INSERT INTO u_leg VALUES (1, 'hello')").unwrap();
    let err_u3 = db
        .query(r"ALTER TABLE u_leg UPDATE s = replaceRegexpAll(s, E'\\p{L}', 'z') WHERE id = 999")
        .expect_err("zero-match legacy ALTER UPDATE SET with unsupported regex must fail up front");
    assert!(err_u3.to_string().contains("unsupported regex"));
}
