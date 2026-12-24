//!  end-to-end regression suite:
//! 1. ClickHouse HTTP `:4318` backslash-escape corpus (including `\e`, `\"`), repro query, and
//!    `LIKE`/`ILIKE`/`match` printing `1`/`0` (UInt8) in both TSV and JSONCompact.
//! 2. ClickHouse `CREATE MATERIALIZED VIEW` + `REFRESH MATERIALIZED VIEW` with `'it\'s'`, plus
//!    Standard SQL view read over ClickHouse `:4318` preserving Standard `LIKE` semantics.
//! 3. Live 2-shard + Coordinator binary (`trajectdb coordinator --pg-bind ...`):
//!    - Coordinator PG-wire (`--pg-bind`) keeps `Standard` SQL (`SELECT length('\\'), length(E'\\')` = `2, 1`).
//!    - 2-shard Pass-2 late-payload `IN`-list with span name `a\b` matches on BOTH Standard
//!      `/api/v1/query` AND ClickHouse HTTP `/` (no over-escaping on Standard, no double-decoding on CH).
//!    - 2-shard ClickHouse `HAVING` `LIKE '%\\_%'` honors ClickHouse `\` escape.
//! 4. Cold-tier span `DELETE FROM spans WHERE name LIKE '%\_%'` on ClickHouse `:4318` deletes only
//!    literal underscore rows.
//!
//! Uses only public APIs and CLI flags present on the pre-fix baseline so it compiles and FAILS there.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("tra21_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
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
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();

    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head_str = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_raw = if head_end + 4 <= raw.len() {
        &raw[head_end + 4..]
    } else {
        &[]
    };
    let is_chunked = head_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    (status, String::from_utf8_lossy(&body_bytes).to_string())
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let sz_str = std::str::from_utf8(&input[..pos]).unwrap_or("0").trim();
        let sz = usize::from_str_radix(sz_str.split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        input = &input[pos + 2..];
        if sz == 0 || sz > input.len() {
            break;
        }
        out.extend_from_slice(&input[..sz]);
        input = if input.len() >= sz + 2 {
            &input[sz + 2..]
        } else {
            &[]
        };
    }
    out
}

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf)
                && n > 0
                && std::str::from_utf8(&buf[..n]).unwrap_or("").contains("200")
            {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {addr} did not become ready within 20s");
}

fn pg_connect(addr: &str) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(st) => break st,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("failed to connect PGwire at {addr}: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0postgres\0database\0default\0\0");
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    pkt.extend_from_slice(&payload);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();
    loop {
        let mut tag = [0u8; 1];
        s.read_exact(&mut tag).unwrap();
        let mut len_b = [0u8; 4];
        s.read_exact(&mut len_b).unwrap();
        let mlen = u32::from_be_bytes(len_b) as usize;
        let mut body = vec![0u8; mlen - 4];
        s.read_exact(&mut body).unwrap();
        match tag[0] {
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

fn pg_query_row(s: &mut TcpStream, sql: &str) -> Vec<String> {
    let mut q = Vec::new();
    q.push(b'Q');
    q.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    q.extend_from_slice(sql.as_bytes());
    q.push(0);
    s.write_all(&q).unwrap();
    s.flush().unwrap();

    let mut out = Vec::new();
    loop {
        let mut tag = [0u8; 1];
        s.read_exact(&mut tag).unwrap();
        let mut len_b = [0u8; 4];
        s.read_exact(&mut len_b).unwrap();
        let mlen = u32::from_be_bytes(len_b) as usize;
        let mut body = vec![0u8; mlen - 4];
        s.read_exact(&mut body).unwrap();
        match tag[0] {
            b'D' => {
                let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let flen = i32::from_be_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ]);
                    pos += 4;
                    if flen < 0 {
                        row.push("NULL".into());
                    } else {
                        let ulen = flen as usize;
                        row.push(String::from_utf8_lossy(&body[pos..pos + ulen]).to_string());
                        pos += ulen;
                    }
                }
                if out.is_empty() {
                    out = row;
                }
            }
            b'Z' => break,
            b'E' => panic!("PG query `{sql}` error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    out
}

#[test]
fn repro_corpus_and_1_0_on_4318() {
    let dir = temp_dir("repro");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let http = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. Repro query in TSV and JSONCompact on :4318
    let repro = r"SELECT length('\\') AS a, length('a\tb') AS b, length('\n') AS c, 'a_b' LIKE '%\\_%' AS d";
    let (st_tsv, body_tsv) = send_http(&http.addr, "POST", "/", &[], repro.as_bytes());
    assert_eq!(st_tsv, 200, "TSV repro failed: {body_tsv}");
    assert_eq!(
        body_tsv, "1\t3\t1\t1\n",
        "TRA-21 :4318 TSV repro must decode escapes and print 1 for LIKE"
    );

    let repro_jc = format!("{repro} FORMAT JSONCompact");
    let (st_jc, body_jc) = send_http(&http.addr, "POST", "/", &[], repro_jc.as_bytes());
    assert_eq!(st_jc, 200, "JSONCompact repro failed: {body_jc}");
    let jv = json::parse(&body_jc).unwrap();
    let row = jv
        .get("data")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|r| r.as_array())
        .unwrap();
    assert_eq!(row[0].as_i64(), Some(1));
    assert_eq!(row[1].as_i64(), Some(3));
    assert_eq!(row[2].as_i64(), Some(1));
    assert_eq!(row[3].as_i64(), Some(1), "JSONCompact LIKE must return 1");
    assert_eq!(
        jv.get("meta")
            .and_then(|v| v.as_array())
            .and_then(|a| a.get(3))
            .and_then(|m| m.get("type"))
            .and_then(|t| t.as_str()),
        Some("UInt8")
    );

    // 2. Corpus including \e and \"
    for &(lit, want_len, want_hex) in &[
        (r"'\\'", 1, "5C"),
        (r"'\n'", 1, "0A"),
        (r"'\t'", 1, "09"),
        (r"'\r'", 1, "0D"),
        (r"'\0'", 1, "00"),
        (r"'\''", 1, "27"),
        (r#"'\"'"#, 1, "22"),
        (r"'\e'", 1, "1B"),
        (r"'\x41'", 1, "41"),
        (r"'a\\b'", 3, "615C62"),
        // ClickHouse 24.8 drops the backslash before `/`, `=`, a backtick and a control
        // character (here TAB), and reads `\N` as an empty string.
        (r"'\/'", 1, "2F"),
        (r"'\='", 1, "3D"),
        ("'\\`'", 1, "60"),
        ("'\\\t'", 1, "09"),
        (r"'\N'", 0, ""),
    ] {
        let q = format!("SELECT length({lit}), hex({lit})");
        let (st, body) = send_http(&http.addr, "POST", "/", &[], q.as_bytes());
        assert_eq!(st, 200, "corpus `{q}` failed: {body}");
        assert_eq!(body, format!("{want_len}\t{want_hex}\n"), "corpus mismatch for {lit}");
    }

    // `\x` with one hex digit before the closing quote is a syntax error in ClickHouse 24.8.
    let bad_x = r"SELECT length('\x4'), hex('\x4')";
    let (st_bad, body_bad) = send_http(&http.addr, "POST", "/", &[], bad_x.as_bytes());
    assert_eq!(st_bad, 400, "`{bad_x}` must be a syntax error, got: {body_bad}");
    assert!(body_bad.contains("Code: 62"), "`{bad_x}`: {body_bad}");

    // 3. LIKE and match print 1/0 on :4318 (TSV & JSONCompact)
    for &(sql, want) in &[
        (r"SELECT 'a_b' LIKE '%\_%'", 1i64),
        (r"SELECT 'axb' LIKE '%\_%'", 0i64),
        (r"SELECT match('a.b', '\.')", 1i64),
        (r"SELECT match('axb', '\.')", 0i64),
    ] {
        let (st, body) = send_http(&http.addr, "POST", "/", &[], sql.as_bytes());
        assert_eq!(st, 200, "TSV `{sql}` failed: {body}");
        assert_eq!(body, format!("{want}\n"), "TSV `{sql}` expected {want}");

        let (st2, body2) = send_http(
            &http.addr,
            "POST",
            "/",
            &[],
            format!("{sql} FORMAT JSONCompact").as_bytes(),
        );
        assert_eq!(st2, 200);
        let j2 = json::parse(&body2).unwrap();
        let c0 = j2
            .get("data")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|r| r.as_array())
            .and_then(|r| r.first())
            .and_then(|v| v.as_i64());
        assert_eq!(c0, Some(want), "JSONCompact `{sql}` expected {want}");
    }

    // 4. Positive control: Standard /api/v1/query keeps standard_conforming_strings = on
    let (st_std, body_std) = send_http(
        &http.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        br#"{"query":"SELECT length('\\\\') AS a, length(E'\\\\') AS b"}"#,
    );
    assert_eq!(st_std, 200, "Standard query failed: {body_std}");
    let js = json::parse(&body_std).unwrap();
    let srow = js
        .get("rows")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .unwrap_or_else(|| panic!("missing row in Standard /api/v1/query response: {body_std}"));
    let (sa, sb) = if let Some(arr) = srow.as_array() {
        (arr[0].as_i64(), arr[1].as_i64())
    } else {
        (
            srow.get("a").and_then(|v| v.as_i64()),
            srow.get("b").and_then(|v| v.as_i64()),
        )
    };
    assert_eq!(sa, Some(2), "Standard /api/v1/query length('\\\\') must be 2: {body_std}");
    assert_eq!(sb, Some(1), "Standard /api/v1/query length(E'\\\\') must be 1: {body_std}");

    // Standard SQL keeps the backslash in `'\/'` and `'\N'`: length 2 each.
    let (st_std2, body_std2) = send_http(
        &http.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        br#"{"query":"SELECT length('\\/') AS a, length('\\N') AS b"}"#,
    );
    assert_eq!(st_std2, 200, "Standard query failed: {body_std2}");
    let js2 = json::parse(&body_std2).unwrap();
    let srow2 = js2
        .get("rows")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .unwrap_or_else(|| panic!("missing row in Standard /api/v1/query response: {body_std2}"));
    let (sa2, sb2) = if let Some(arr) = srow2.as_array() {
        (arr[0].as_i64(), arr[1].as_i64())
    } else {
        (
            srow2.get("a").and_then(|v| v.as_i64()),
            srow2.get("b").and_then(|v| v.as_i64()),
        )
    };
    assert_eq!(sa2, Some(2), "Standard length('\\/') must be 2: {body_std2}");
    assert_eq!(sb2, Some(2), "Standard length('\\N') must be 2: {body_std2}");

    http.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clickhouse_create_and_refresh_mv_and_std_view_on_ch_port() {
    let dir = temp_dir("mv");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let http = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. ClickHouse CREATE MATERIALIZED VIEW + REFRESH MATERIALIZED VIEW with `'it\'s'`
    let (st1, b1) = send_http(
        &http.addr,
        "POST",
        "/",
        &[],
        br"CREATE MATERIALIZED VIEW m_ch AS SELECT 'it\'s' AS s",
    );
    assert_eq!(st1, 200, "CREATE MV on :4318 failed: {b1}");

    let (st2, b2) = send_http(&http.addr, "POST", "/", &[], b"REFRESH MATERIALIZED VIEW m_ch");
    assert_eq!(st2, 200, "REFRESH MV on :4318 failed: {b2}");

    let (st3, b3) = send_http(&http.addr, "POST", "/", &[], b"SELECT hex(s) FROM m_ch");
    assert_eq!(st3, 200, "SELECT from refreshed MV failed: {b3}");
    assert_eq!(b3.trim(), "69742773", "hex('it\\'s') must be 69742773");

    // 2. Standard view created on /api/v1/query MUST keep Standard LIKE when read on :4318!
    // Under Standard SQL, `'%\_%'` has a literal backslash, so `'a_b'` does NOT match!
    let (st_v, b_v) = send_http(
        &http.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        br#"{"query":"CREATE VIEW v_std_like AS SELECT 'a_b' LIKE '%\\_%' AS hit"}"#,
    );
    assert_eq!(st_v, 200, "CREATE VIEW on /api/v1/query failed: {b_v}");

    let (st_r, b_r) = send_http(
        &http.addr,
        "POST",
        "/",
        &[],
        b"SELECT hit FROM v_std_like FORMAT JSONCompact",
    );
    assert_eq!(st_r, 200, "SELECT from Standard view on :4318 failed: {b_r}");
    let jr = json::parse(&b_r).unwrap();
    let v0 = jr
        .get("data")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|r| r.as_array())
        .and_then(|r| r.first())
        .unwrap();
    assert_eq!(
        v0.as_i64(),
        Some(0),
        "Standard view read on CH port MUST declare UInt8 and return 0 (not Bool), got: {b_r}"
    );

    http.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_pgwire_standard_and_2shard_pass2_backslash() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let root = temp_dir("coord");
    let s0_dir = root.join("s0");
    let s1_dir = root.join("s1");
    std::fs::create_dir_all(&s0_dir).unwrap();
    std::fs::create_dir_all(&s1_dir).unwrap();

    let s0_port = pick_free_port();
    let s1_port = pick_free_port();
    let coord_port = pick_free_port();
    let coord_pg_port = pick_free_port();

    let s0_addr = format!("127.0.0.1:{s0_port}");
    let s1_addr = format!("127.0.0.1:{s1_port}");
    let coord_addr = format!("127.0.0.1:{coord_port}");
    let coord_pg_addr = format!("127.0.0.1:{coord_pg_port}");

    let _s0 = ChildGuard(Some(
        Command::new(bin)
            .args(["serve", "--data-dir", s0_dir.to_str().unwrap(), "--bind", &s0_addr])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard 0"),
    ));
    let _s1 = ChildGuard(Some(
        Command::new(bin)
            .args(["serve", "--data-dir", s1_dir.to_str().unwrap(), "--bind", &s1_addr])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard 1"),
    ));
    wait_ready(&s0_addr);
    wait_ready(&s1_addr);

    let shards_arg = format!("0=http://{s0_addr},1=http://{s1_addr}");
    let _coord = ChildGuard(Some(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--pg-bind",
                &coord_pg_addr,
                "--shards",
                &shards_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    ));
    wait_ready(&coord_addr);

    // 1. Coordinator PG-wire (--pg-bind): `SELECT length('\\'), length(E'\\')` MUST be `2, 1`!
    let mut pg = pg_connect(&coord_pg_addr);
    let pg_row = pg_query_row(&mut pg, r"SELECT length('\\'), length(E'\\')");
    assert_eq!(
        pg_row,
        vec!["2".to_string(), "1".to_string()],
        "Coordinator PG-wire (--pg-bind) must stay Standard SQL (2, 1)"
    );

    // 2. Ingest spans across both shards: two `a\b` spans with payload `input`, plus `a_b` and `axb`
    for (idx, (name, inp)) in [
        (r"a\b", "payload-bs-1"),
        (r"a\b", "payload-bs-2"),
        ("a_b", "payload-under"),
        ("axb", "payload-plain"),
    ]
    .iter()
    .enumerate()
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let mut obj = std::collections::BTreeMap::new();
        obj.insert("trace_id".into(), JsonValue::String(tid));
        obj.insert("span_id".into(), JsonValue::String(sid));
        obj.insert("name".into(), JsonValue::String((*name).into()));
        obj.insert("kind".into(), JsonValue::String("LLM".into()));
        obj.insert("input".into(), JsonValue::String((*inp).into()));
        obj.insert("start_ns".into(), JsonValue::Int(1_700_000_000_000_000_000 + idx as i64));
        let body = JsonValue::Object(obj).to_canonical_string();
        let (st, resp) = send_http(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        );
        assert!(st == 200 || st == 201, "ingest span failed ({st}): {resp}");
    }

    // 3. 2-shard Pass-2 late-payload query on Standard `/api/v1/query` for `a\b`!
    let q_pass2 = r#"{"query":"SELECT name, any(input) AS i, count() AS c FROM spans GROUP BY name ORDER BY c DESC LIMIT 5"}"#;
    let (st_p2, body_p2) = send_http(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        q_pass2.as_bytes(),
    );
    assert_eq!(st_p2, 200, "2-shard Pass-2 Standard query failed: {body_p2}");
    let jp2 = json::parse(&body_p2).unwrap();
    let rows = jp2.get("rows").and_then(|v| v.as_array()).unwrap();
    let row_field = |r: &JsonValue, idx: usize, key: &str| -> Option<JsonValue> {
        if let Some(arr) = r.as_array() {
            arr.get(idx).cloned()
        } else {
            r.get(key).cloned()
        }
    };
    let bs_row = rows
        .iter()
        .find(|r| row_field(r, 0, "name").and_then(|v| v.as_str().map(str::to_string)).as_deref() == Some(r"a\b"))
        .unwrap_or_else(|| panic!("a\\b group missing from 2-shard Pass-2 result: {body_p2}"));
    assert_eq!(
        row_field(bs_row, 2, "c").and_then(|v| v.as_i64()),
        Some(2),
        "a\\b count must be 2: {body_p2}"
    );
    assert!(
        row_field(bs_row, 1, "i")
            .and_then(|v| v.as_str().map(str::to_string))
            .is_some_and(|s| s.starts_with("payload-bs-")),
        "Pass-2 IN-list on Standard /api/v1/query dropped a\\b payload hydration: {body_p2}"
    );

    // 4. 2-shard ClickHouse HTTP Dremel map SQL with literal backslash in expression (no double-decode!)
    let (st_ch_bs, body_ch_bs) = send_http(
        &coord_addr,
        "POST",
        "/",
        &[],
        br"SELECT name, any(input) AS i, count() AS c FROM spans WHERE name = 'a\\b' GROUP BY name ORDER BY c DESC LIMIT 5 FORMAT JSONCompact",
    );
    assert_eq!(st_ch_bs, 200, "2-shard CH Pass-2 query failed: {body_ch_bs}");
    let jch = json::parse(&body_ch_bs).unwrap();
    let ch_rows = jch.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(ch_rows.len(), 1, "CH WHERE name='a\\\\b' must return 1 group: {body_ch_bs}");
    let ch_r0 = ch_rows[0].as_array().unwrap();
    assert_eq!(ch_r0[0].as_str(), Some(r"a\b"));
    assert!(
        ch_r0[1].as_str().is_some_and(|s| s.starts_with("payload-bs-")),
        "Pass-2 IN-list on CH HTTP dropped a\\b hydration: {body_ch_bs}"
    );
    assert_eq!(ch_r0[2].as_i64(), Some(2));

    // 5. 2-shard ClickHouse HAVING LIKE '%\_%' must match only `a_b`, NOT `axb`!
    let (st_hav, body_hav) = send_http(
        &coord_addr,
        "POST",
        "/",
        &[],
        br"SELECT name, count() AS c FROM spans GROUP BY name HAVING name LIKE '%\_%' FORMAT JSONCompact",
    );
    assert_eq!(st_hav, 200, "2-shard CH HAVING LIKE failed: {body_hav}");
    let jhav = json::parse(&body_hav).unwrap();
    let hav_rows = jhav.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(
        hav_rows.len(),
        1,
        "2-shard CH HAVING LIKE '%\\_%' must match only 'a_b', got: {body_hav}"
    );
    assert_eq!(
        hav_rows[0]
            .as_array()
            .and_then(|r| r.first())
            .and_then(|v| v.as_str()),
        Some("a_b")
    );

    // 6. 2-shard CH HTTP Dremel SELECT/GROUP BY literal backslash (not just WHERE):
    //    HAVING forces the Dremel path, so the projection is re-quoted for the shards.
    //    `'\\n'` must reach the shards as backslash + `n`, not be decoded to a newline!
    let (st_drm, body_drm) = send_http(
        &coord_addr,
        "POST",
        "/",
        &[],
        br"SELECT concat(name, '\\n') AS k, count() AS c FROM spans WHERE name = 'a\\b' GROUP BY k HAVING count() > 0 FORMAT JSONCompact",
    );
    assert_eq!(st_drm, 200, "2-shard CH Dremel SELECT literal failed: {body_drm}");
    let jdrm = json::parse(&body_drm).unwrap();
    let drm_rows = jdrm.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(drm_rows.len(), 1, "Dremel literal backslash must return 1 group: {body_drm}");
    assert_eq!(
        drm_rows[0].as_array().and_then(|r| r.first()).and_then(|v| v.as_str()),
        Some(r"a\b\n"),
        "Dremel SELECT/GROUP BY literal backslash must preserve single backslash: {body_drm}"
    );

    // 7. Coordinator `/api/v1/query` MUST forward `X-TrajectDB-Sql-Dialect: clickhouse` to shards!
    let (st_hdr, body_hdr) = send_http(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Sql-Dialect", "clickhouse"),
        ],
        br#"{"sql":"SELECT length('\\\\') AS n FROM spans LIMIT 1"}"#,
    );
    assert_eq!(st_hdr, 200, "coordinator X-TrajectDB-Sql-Dialect header failed: {body_hdr}");
    let jhdr = json::parse(&body_hdr).unwrap();
    let n_val = jhdr
        .get("rows")
        .and_then(|v| v.as_array())
        .and_then(|r| r.first())
        .and_then(|r| row_field(r, 0, "n"))
        .and_then(|v| v.as_i64());
    assert_eq!(
        n_val,
        Some(1),
        "coordinator must forward X-TrajectDB-Sql-Dialect: clickhouse (length('\\\\') == 1), got: {body_hdr}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cold_tier_span_delete_clickhouse_like() {
    let dir = temp_dir("cold_del");
    let cold_dir = temp_dir("cold_store");
    let store: std::sync::Arc<dyn ObjectStore> =
        std::sync::Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(std::sync::Arc::clone(&store));
    let db = TrajectDb::open(cfg).unwrap();

    let base_ns: u64 = 1_700_000_000_000_000_000;
    let mk_span = |name: &str, ts: u64| -> Span {
        let mut m = std::collections::BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
        m.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
        m.insert("name".into(), JsonValue::String(name.into()));
        m.insert("kind".into(), JsonValue::String("LLM".into()));
        m.insert("start_ns".into(), JsonValue::Int(ts as i64));
        m.insert("end_ns".into(), JsonValue::Int((ts + 1_000_000) as i64));
        Span::from_json(&JsonValue::Object(m)).unwrap()
    };
    let sp1 = mk_span("a_b", base_ns);
    let sp2 = mk_span("axb", base_ns + 10);
    db.ingest_spans(vec![sp1, sp2]).unwrap();
    db.flush().unwrap();
    db.set_retention_policy(RetentionPolicy {
        policy_id: "tra21_cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3_600),
        tape_after_secs: None,
        expire_after_secs: None,
        ..RetentionPolicy::default()
    })
    .unwrap();
    db.apply_retention(None, None, Some(base_ns + 7_200 * 1_000_000_000))
        .unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st_del, b_del) = send_http(
        &http.addr,
        "POST",
        "/",
        &[],
        br"DELETE FROM spans WHERE name LIKE '%\_%'",
    );
    assert_eq!(st_del, 200, "CH cold-tier DELETE failed: {b_del}");

    let (st_cnt, b_cnt) = send_http(
        &http.addr,
        "POST",
        "/",
        &[],
        b"SELECT name FROM spans ORDER BY name",
    );
    assert_eq!(st_cnt, 200, "SELECT after cold DELETE failed: {b_cnt}");
    assert_eq!(
        b_cnt.trim(),
        "axb",
        "CH cold-tier DELETE WHERE name LIKE '%\\_%' must delete ONLY 'a_b' and keep 'axb'"
    );

    http.stop();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cold_dir);
}
