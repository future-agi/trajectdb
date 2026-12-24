//! End-to-end integration tests for custom-table `DateTime` / `DateTime64` instant
//! comparisons (`WHERE`, `SELECT`, `BETWEEN`, `IN`, `ORDER BY`, `min`, `max`),
//! column-name independence, PGwire naive/tz-aware datetime parameter binding, and
//! unified integer epoch normalization across `DateTime`, `DateTime64(3)`,
//! `DateTime64(6)`, and `DateTime64(9)` on HTTP, REST, and PGwire (memtable + flushed).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

const PG_EPOCH_UNIX_SECS: i64 = 946_684_800;
const OID_TIMESTAMP: u32 = 1114;
const OID_TIMESTAMPTZ: u32 = 1184;

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_dt64_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn send_http(addr: &str, path: &str, content_type: Option<&str>, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();

    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().replace(' ', "") == "transfer-encoding:chunked");
    if !chunked {
        return (status, resp_body.to_string());
    }
    let mut out = String::new();
    let mut rest = resp_body;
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

fn ch_http_json_rows(addr: &str, sql: &str) -> Vec<Vec<JsonValue>> {
    let q = format!("{sql} FORMAT JSONCompact");
    let (status, body) = send_http(addr, "/", None, &q);
    assert_eq!(status, 200, "ClickHouse HTTP `{sql}` failed: {body}");
    let parsed = trajectdb::codec::json::parse(&body)
        .unwrap_or_else(|e| panic!("invalid JSONCompact for `{sql}`: {e}: {body}"));
    parsed
        .get("data")
        .and_then(|v| match v {
            JsonValue::Array(arr) => Some(
                arr.iter()
                    .map(|row| match row {
                        JsonValue::Array(cells) => cells.clone(),
                        other => panic!("expected row array, got {other:?}"),
                    })
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing data array for `{sql}`: {body}"))
}

fn rest_query_rows(addr: &str, sql: &str) -> Vec<Vec<JsonValue>> {
    let escaped = sql.replace('\\', "\\\\").replace('"', "\\\"");
    let payload = format!(r#"{{"query":"{escaped}"}}"#);
    let (status, body) = send_http(addr, "/api/v1/query", Some("application/json"), &payload);
    assert_eq!(status, 200, "REST `/api/v1/query` `{sql}` failed: {body}");
    let parsed = trajectdb::codec::json::parse(&body)
        .unwrap_or_else(|e| panic!("invalid REST JSON for `{sql}`: {e}: {body}"));
    let cols: Vec<String> = parsed
        .get("columns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    parsed
        .get("rows")
        .and_then(|v| match v {
            JsonValue::Array(arr) => Some(
                arr.iter()
                    .map(|row| match row {
                        JsonValue::Array(cells) => cells.clone(),
                        JsonValue::Object(map) => cols
                            .iter()
                            .map(|c| map.get(c).cloned().unwrap_or(JsonValue::Null))
                            .collect(),
                        other => panic!("expected row array or object, got {other:?}"),
                    })
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing rows array for `{sql}`: {body}"))
}

fn extract_i64_col0(rows: &[Vec<JsonValue>]) -> Vec<i64> {
    rows.iter()
        .map(|r| {
            r[0].as_i64()
                .or_else(|| r[0].as_str().and_then(|s| s.parse::<i64>().ok()))
                .unwrap_or_else(|| panic!("expected integer in col 0, got {:?}", r[0]))
        })
        .collect()
}

fn pg_write_msg(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    let len = (body.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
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
    payload.extend_from_slice(&196608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0trajectdb\0database\0default\0\0");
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

struct PgResp {
    rows: Vec<Vec<Option<Vec<u8>>>>,
    error: Option<String>,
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

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgResp {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();
    let mut resp = PgResp {
        rows: Vec::new(),
        error: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'E' => resp.error = Some(String::from_utf8_lossy(&body).to_string()),
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_extended(
    stream: &mut TcpStream,
    sql: &str,
    param_oids: &[u32],
    param_fmts: &[i16],
    param_vals: &[Option<&[u8]>],
    result_fmts: &[i16],
) -> PgResp {
    let mut parse = Vec::new();
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
    for &oid in param_oids {
        parse.extend_from_slice(&oid.to_be_bytes());
    }
    pg_write_msg(stream, b'P', &parse);

    let mut bind = Vec::new();
    bind.push(0);
    bind.push(0);
    bind.extend_from_slice(&(param_fmts.len() as u16).to_be_bytes());
    for &f in param_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    bind.extend_from_slice(&(param_vals.len() as u16).to_be_bytes());
    for pv in param_vals {
        match pv {
            None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                bind.extend_from_slice(bytes);
            }
        }
    }
    bind.extend_from_slice(&(result_fmts.len() as u16).to_be_bytes());
    for &f in result_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    pg_write_msg(stream, b'B', &bind);
    pg_write_msg(stream, b'D', b"P\0");
    let mut exec = vec![0u8];
    exec.extend_from_slice(&0u32.to_be_bytes());
    pg_write_msg(stream, b'E', &exec);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut resp = PgResp {
        rows: Vec::new(),
        error: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'E' => resp.error = Some(String::from_utf8_lossy(&body).to_string()),
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_cell_str(cell: &Option<Vec<u8>>) -> String {
    String::from_utf8_lossy(cell.as_deref().expect("expected non-null PG cell")).to_string()
}

fn pg_col0_ids(resp: &PgResp) -> Vec<i64> {
    assert!(resp.error.is_none(), "PGwire error: {:?}", resp.error);
    resp.rows
        .iter()
        .map(|r| pg_cell_str(&r[0]).parse::<i64>().unwrap())
        .collect()
}

fn pg_col0_ids_binary_i64_or_i32(resp: &PgResp) -> Vec<i64> {
    assert!(resp.error.is_none(), "PGwire binary error: {:?}", resp.error);
    resp.rows
        .iter()
        .map(|r| {
            let b = r[0].as_deref().expect("non-null id cell");
            match b.len() {
                4 => i64::from(i32::from_be_bytes(b.try_into().unwrap())),
                8 => i64::from_be_bytes(b.try_into().unwrap()),
                other => panic!("unexpected binary int len {other}"),
            }
        })
        .collect()
}

fn json_cell_bool(v: &JsonValue) -> bool {
    match v {
        JsonValue::Bool(b) => *b,
        JsonValue::Int(i) => *i != 0,
        other => panic!("expected bool/int cell, got {other:?}"),
    }
}

#[test]
fn datetime64_instant_filters_order_by_min_max_across_protocols_and_flush() {
    let dir = DirGuard(temp_dir("instants"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut pg_conn = pg_connect(&pg.addr);

    db.query("CREATE TABLE ev (id UInt32, event_time DateTime64(3), z_custom_ts DateTime64(3)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ev VALUES \
         (1, '2026-03-07 22:00:00', '2026-03-07 22:00:00'), \
         (2, '2026-03-08 00:00:00', '2026-03-08 00:00:00'), \
         (3, '2026-03-08 09:15:00', '2026-03-08 09:15:00'), \
         (4, '2026-03-08 23:59:59', '2026-03-08 23:59:59'), \
         (5, '2026-03-09 01:00:00', '2026-03-09 01:00:00')",
    )
    .unwrap();

    db.query(
        "CREATE TABLE mixed (id UInt32, ts DateTime64(9), created_at DateTime64(9)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let ndjson = concat!(
        "INSERT INTO mixed FORMAT JSONEachRow\n",
        r#"{"id":1,"ts":"2026-03-08 07:30:00","created_at":"2026-03-08 07:30:00"}"#, "\n",
        r#"{"id":2,"ts":"2026-03-08T02:30:00-05:00","created_at":"2026-03-08T02:30:00-05:00"}"#, "\n",
        r#"{"id":3,"ts":"2026-03-08T13:00:00+05:30","created_at":"2026-03-08T13:00:00+05:30"}"#, "\n",
        r#"{"id":4,"ts":"2026-03-08T07:30:00Z","created_at":"2026-03-08T07:30:00Z"}"#, "\n",
        r#"{"id":5,"ts":"2026-03-08T23:30:00-08:00","created_at":"2026-03-08T23:30:00-08:00"}"#, "\n",
        r#"{"id":6,"ts":"2026-03-09 00:30:00","created_at":"2026-03-09 00:30:00"}"#, "\n",
    );
    let (st, body) = send_http(&http.addr, "/", None, ndjson);
    assert_eq!(st, 200, "JSONEachRow insert into mixed failed: {body}");

    // 2026-03-08T00:00:00Z in PostgreSQL binary microseconds since 2000-01-01T00:00:00Z.
    let pg_micros_2026_03_08: i64 = (1_772_928_000i64 - PG_EPOCH_UNIX_SECS) * 1_000_000;
    let pg_micros_be = pg_micros_2026_03_08.to_be_bytes();

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("ev").unwrap();
            db.custom_tables().flush_table("mixed").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };

        // 1. ev filters (column-name independent: event_time AND z_custom_ts) over HTTP, REST, PGwire.
        for col in ["event_time", "z_custom_ts"] {
            for (sql, expected) in [
                (
                    format!("SELECT id FROM ev WHERE {col} >= '2026-03-08 00:00:00' ORDER BY id"),
                    vec![2, 3, 4, 5],
                ),
                (
                    format!("SELECT id FROM ev WHERE {col} >= '2026-03-08T00:00:00Z' ORDER BY id"),
                    vec![2, 3, 4, 5],
                ),
                (
                    format!("SELECT id FROM ev WHERE {col} = '2026-03-08T00:00:00Z' ORDER BY id"),
                    vec![2],
                ),
                (
                    format!(
                        "SELECT id FROM ev WHERE {col} BETWEEN '2026-03-08T00:00:00Z' AND '2026-03-08T23:59:59Z' ORDER BY id"
                    ),
                    vec![2, 3, 4],
                ),
                (
                    format!(
                        "SELECT id FROM ev WHERE {col} IN ('2026-03-08T00:00:00Z', '2026-03-09T01:00:00+00:00') ORDER BY id"
                    ),
                    vec![2, 5],
                ),
            ] {
                assert_eq!(
                    extract_i64_col0(&ch_http_json_rows(&http.addr, &sql)),
                    expected,
                    "[{phase}] HTTP `{sql}`"
                );
                assert_eq!(
                    extract_i64_col0(&rest_query_rows(&http.addr, &sql)),
                    expected,
                    "[{phase}] REST `{sql}`"
                );
                assert_eq!(
                    pg_col0_ids(&pg_simple(&mut pg_conn, &sql)),
                    expected,
                    "[{phase}] PGwire simple `{sql}`"
                );
            }

            // PGwire psycopg-style text params (tz-aware ISO + naive ISO) & asyncpg-style binary params.
            let param_sql = format!("SELECT id FROM ev WHERE {col} >= $1 ORDER BY id");
            let r_psycopg_utc = pg_extended(
                &mut pg_conn,
                &param_sql,
                &[OID_TIMESTAMPTZ],
                &[0],
                &[Some(b"2026-03-08T00:00:00+00:00")],
                &[0],
            );
            assert_eq!(
                pg_col0_ids(&r_psycopg_utc),
                vec![2, 3, 4, 5],
                "[{phase}] psycopg tz-aware `{param_sql}`"
            );

            let r_psycopg_naive = pg_extended(
                &mut pg_conn,
                &param_sql,
                &[OID_TIMESTAMP],
                &[0],
                &[Some(b"2026-03-08T00:00:00")],
                &[0],
            );
            assert_eq!(
                pg_col0_ids(&r_psycopg_naive),
                vec![2, 3, 4, 5],
                "[{phase}] psycopg naive `{param_sql}`"
            );

            let r_asyncpg_naive = pg_extended(
                &mut pg_conn,
                &param_sql,
                &[OID_TIMESTAMP],
                &[1],
                &[Some(&pg_micros_be)],
                &[1],
            );
            assert_eq!(
                pg_col0_ids_binary_i64_or_i32(&r_asyncpg_naive),
                vec![2, 3, 4, 5],
                "[{phase}] asyncpg binary naive `{param_sql}`"
            );

            let r_asyncpg_tz = pg_extended(
                &mut pg_conn,
                &param_sql,
                &[OID_TIMESTAMPTZ],
                &[1],
                &[Some(&pg_micros_be)],
                &[1],
            );
            assert_eq!(
                pg_col0_ids_binary_i64_or_i32(&r_asyncpg_tz),
                vec![2, 3, 4, 5],
                "[{phase}] asyncpg binary tz-aware `{param_sql}`"
            );
        }

        // 2. mixed filters, ORDER BY (with & without LIMIT), and min/max must match for BOTH `ts` and `created_at`!
        for col in ["ts", "created_at"] {
            let filt_sql =
                format!("SELECT id FROM mixed WHERE {col} >= '2026-03-08T07:30:00Z' ORDER BY id");
            assert_eq!(
                extract_i64_col0(&ch_http_json_rows(&http.addr, &filt_sql)),
                vec![1, 2, 3, 4, 5, 6],
                "[{phase}] HTTP `{filt_sql}`"
            );
            assert_eq!(
                extract_i64_col0(&rest_query_rows(&http.addr, &filt_sql)),
                vec![1, 2, 3, 4, 5, 6],
                "[{phase}] REST `{filt_sql}`"
            );
            assert_eq!(
                pg_col0_ids(&pg_simple(&mut pg_conn, &filt_sql)),
                vec![1, 2, 3, 4, 5, 6],
                "[{phase}] PGwire `{filt_sql}`"
            );

            for ord_sql in [
                format!("SELECT id FROM mixed ORDER BY {col}, id"),
                format!("SELECT id FROM mixed ORDER BY {col}, id LIMIT 6"),
            ] {
                assert_eq!(
                    extract_i64_col0(&ch_http_json_rows(&http.addr, &ord_sql)),
                    vec![1, 2, 3, 4, 6, 5],
                    "[{phase}] HTTP `{ord_sql}`"
                );
                assert_eq!(
                    extract_i64_col0(&rest_query_rows(&http.addr, &ord_sql)),
                    vec![1, 2, 3, 4, 6, 5],
                    "[{phase}] REST `{ord_sql}`"
                );
                assert_eq!(
                    pg_col0_ids(&pg_simple(&mut pg_conn, &ord_sql)),
                    vec![1, 2, 3, 4, 6, 5],
                    "[{phase}] PGwire `{ord_sql}`"
                );
            }

            let agg_sql = format!(
                "SELECT toUnixTimestamp(max({col})), toUnixTimestamp(min({col})) FROM mixed"
            );
            let http_agg = ch_http_json_rows(&http.addr, &agg_sql);
            assert_eq!(
                (http_agg[0][0].as_i64(), http_agg[0][1].as_i64()),
                (Some(1_773_041_400), Some(1_772_955_000)),
                "[{phase}] HTTP `{agg_sql}`"
            );
            let rest_agg = rest_query_rows(&http.addr, &agg_sql);
            assert_eq!(
                (rest_agg[0][0].as_i64(), rest_agg[0][1].as_i64()),
                (Some(1_773_041_400), Some(1_772_955_000)),
                "[{phase}] REST `{agg_sql}`"
            );
            let pg_agg = pg_simple(&mut pg_conn, &agg_sql);
            assert!(pg_agg.error.is_none(), "[{phase}] PGwire `{agg_sql}`: {:?}", pg_agg.error);
            assert_eq!(pg_cell_str(&pg_agg.rows[0][0]), "1773041400");
            assert_eq!(pg_cell_str(&pg_agg.rows[0][1]), "1772955000");

            // Also verify filtered min/max (non-O(1) path) picks the same UTC instant!
            let filt_agg_sql = format!(
                "SELECT toUnixTimestamp(max({col})), toUnixTimestamp(min({col})) FROM mixed WHERE id >= 1"
            );
            let fa = rest_query_rows(&http.addr, &filt_agg_sql);
            assert_eq!(
                (fa[0][0].as_i64(), fa[0][1].as_i64()),
                (Some(1_773_041_400), Some(1_772_955_000)),
                "[{phase}] REST `{filt_agg_sql}`"
            );
        }
    }
}

#[test]
fn datetime_integer_epochs_agree_across_all_readers_and_precisions() {
    let dir = DirGuard(temp_dir("epochs"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut pg_conn = pg_connect(&pg.addr);

    db.query(
        "CREATE TABLE du (\
            id UInt32, \
            d DateTime, \
            d3 DateTime64(3), \
            d6 DateTime64(6), \
            d9 DateTime64(9)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO du VALUES \
         (1, 1767225600, 1767225600000, 1767225600000000, 1767225600000000000), \
         (2, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .unwrap();

    let expected_pg_micros: i64 = (1_767_225_600i64 - PG_EPOCH_UNIX_SECS) * 1_000_000;

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("du").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };

        for col in ["d", "d3", "d6", "d9"] {
            let expr_sql = format!(
                "SELECT id, toUnixTimestamp({col}), toYYYYMMDD({col}), toYear({col}), \
                 formatDateTime({col}, '%F'), toStartOfDay({col}), ({col} = '2026-01-01 00:00:00') \
                 FROM du ORDER BY id"
            );
            for (proto, rows) in [
                ("HTTP", ch_http_json_rows(&http.addr, &expr_sql)),
                ("REST", rest_query_rows(&http.addr, &expr_sql)),
            ] {
                assert_eq!(rows.len(), 2, "[{phase}] {proto} `{expr_sql}`");
                for (row_idx, expected_id) in [(0, 1i64), (1, 2i64)] {
                    let r = &rows[row_idx];
                    assert_eq!(r[0].as_i64(), Some(expected_id), "[{phase}] {proto} {col} id");
                    assert_eq!(
                        r[1].as_i64(),
                        Some(1_767_225_600),
                        "[{phase}] {proto} toUnixTimestamp({col}) row {expected_id}"
                    );
                    assert_eq!(
                        r[2].as_i64(),
                        Some(20_260_101),
                        "[{phase}] {proto} toYYYYMMDD({col}) row {expected_id}"
                    );
                    assert_eq!(
                        r[3].as_i64(),
                        Some(2026),
                        "[{phase}] {proto} toYear({col}) row {expected_id}"
                    );
                    assert_eq!(
                        r[4].as_str(),
                        Some("2026-01-01"),
                        "[{phase}] {proto} formatDateTime({col}) row {expected_id}"
                    );
                    assert_eq!(
                        r[5].as_i64(),
                        Some(1_767_225_600_000_000_000),
                        "[{phase}] {proto} toStartOfDay({col}) row {expected_id}"
                    );
                    assert!(
                        json_cell_bool(&r[6]),
                        "[{phase}] {proto} ({col} = '2026-01-01 00:00:00') row {expected_id}"
                    );
                }
            }

            let pg_expr = pg_simple(&mut pg_conn, &expr_sql);
            assert!(
                pg_expr.error.is_none(),
                "[{phase}] PGwire `{expr_sql}`: {:?}",
                pg_expr.error
            );
            assert_eq!(pg_expr.rows.len(), 2);
            for r in &pg_expr.rows {
                assert_eq!(pg_cell_str(&r[1]), "1767225600", "[{phase}] PG toUnixTimestamp({col})");
                assert_eq!(pg_cell_str(&r[2]), "20260101", "[{phase}] PG toYYYYMMDD({col})");
                assert_eq!(pg_cell_str(&r[3]), "2026", "[{phase}] PG toYear({col})");
                assert_eq!(pg_cell_str(&r[4]), "2026-01-01", "[{phase}] PG formatDateTime({col})");
                assert_eq!(
                    pg_cell_str(&r[5]),
                    "1767225600000000000",
                    "[{phase}] PG toStartOfDay({col})"
                );
                assert_eq!(pg_cell_str(&r[6]), "t", "[{phase}] PG ({col} = literal)");
            }

            // WHERE predicates: direct equality, ISO equality, and toYYYYMMDD equality.
            for where_sql in [
                format!("SELECT id FROM du WHERE {col} = '2026-01-01 00:00:00' ORDER BY id"),
                format!("SELECT id FROM du WHERE {col} = '2026-01-01T00:00:00Z' ORDER BY id"),
                format!("SELECT id FROM du WHERE toYYYYMMDD({col}) = 20260101 ORDER BY id"),
            ] {
                assert_eq!(
                    extract_i64_col0(&ch_http_json_rows(&http.addr, &where_sql)),
                    vec![1, 2],
                    "[{phase}] HTTP `{where_sql}`"
                );
                assert_eq!(
                    pg_col0_ids(&pg_simple(&mut pg_conn, &where_sql)),
                    vec![1, 2],
                    "[{phase}] PGwire `{where_sql}`"
                );
            }

            // Aggregations wrapping integer-epoch columns preserve declared precision.
            let agg_sql = format!(
                "SELECT toUnixTimestamp(max({col})), toYYYYMMDD(min({col})), formatDateTime(max({col}), '%F') FROM du WHERE id = 1"
            );
            let agg_rows = rest_query_rows(&http.addr, &agg_sql);
            assert_eq!(agg_rows[0][0].as_i64(), Some(1_767_225_600), "[{phase}] `{agg_sql}`");
            assert_eq!(agg_rows[0][1].as_i64(), Some(20_260_101), "[{phase}] `{agg_sql}`");
            assert_eq!(agg_rows[0][2].as_str(), Some("2026-01-01"), "[{phase}] `{agg_sql}`");
        }

        // Sub-second unix timestamp accessors agree on both rows.
        let sub_sql = "SELECT id, toUnixTimestamp64Milli(d3), toUnixTimestamp64Micro(d6), toUnixTimestamp64Nano(d9) FROM du ORDER BY id";
        let sub_rows = ch_http_json_rows(&http.addr, sub_sql);
        assert_eq!(sub_rows.len(), 2);
        for row in &sub_rows {
            assert_eq!(row[1].as_i64(), Some(1_767_225_600_000));
            assert_eq!(row[2].as_i64(), Some(1_767_225_600_000_000));
            assert_eq!(row[3].as_i64(), Some(1_767_225_600_000_000_000));
        }

        // SELECT d, d3, d6, d9 over PGwire binary & text must agree on the 2026-01-01 instant for both rows!
        let pg_bin = pg_extended(
            &mut pg_conn,
            "SELECT id, d, d3, d6, d9 FROM du ORDER BY id",
            &[],
            &[],
            &[],
            &[1],
        );
        assert!(pg_bin.error.is_none(), "[{phase}] PG binary SELECT: {:?}", pg_bin.error);
        assert_eq!(pg_bin.rows.len(), 2);
        for (row_idx, row) in pg_bin.rows.iter().enumerate() {
            for (col_idx, cell) in row.iter().enumerate().skip(1) {
                let raw = cell.as_deref().expect("non-null PG binary timestamp");
                assert_eq!(raw.len(), 8, "[{phase}] PG binary len row={row_idx} col={col_idx}");
                let micros = i64::from_be_bytes(raw.try_into().unwrap());
                assert_eq!(
                    micros, expected_pg_micros,
                    "[{phase}] PG binary timestamp mismatch row={row_idx} col={col_idx}"
                );
            }
        }

        let pg_txt = pg_simple(&mut pg_conn, "SELECT id, d, d3, d6, d9 FROM du ORDER BY id");
        assert!(pg_txt.error.is_none(), "[{phase}] PG text SELECT: {:?}", pg_txt.error);
        assert_eq!(pg_txt.rows.len(), 2);
        for (col_idx, (c0, c1)) in pg_txt.rows[0][1..=4]
            .iter()
            .zip(&pg_txt.rows[1][1..=4])
            .enumerate()
        {
            assert_eq!(
                pg_cell_str(c0),
                "2026-01-01 00:00:00+00",
                "[{phase}] PG text row 1 col={} must match row 2 canonical timestamptz",
                col_idx + 1
            );
            assert_eq!(
                pg_cell_str(c1),
                "2026-01-01 00:00:00+00",
                "[{phase}] PG text row 2 col={}",
                col_idx + 1
            );
        }

        // Plain SELECT d, d3, d6, d9 over HTTP & REST: DateTime / DateTime64(p < 9) render as
        // canonical UTC text for both rows; DateTime64(9) integer cells stay integer nanoseconds
        // on HTTP/REST (matching docs/reference/data-types.md and mixed-version replica parity).
        for (proto, rows) in [
            ("HTTP", ch_http_json_rows(&http.addr, "SELECT id, d, d3, d6, d9 FROM du ORDER BY id")),
            ("REST", rest_query_rows(&http.addr, "SELECT id, d, d3, d6, d9 FROM du ORDER BY id")),
        ] {
            assert_eq!(rows.len(), 2, "[{phase}] {proto} plain SELECT du");
            for (col_idx, (c0, c1)) in rows[0][1..=3].iter().zip(&rows[1][1..=3]).enumerate() {
                assert_eq!(
                    c0.as_str(),
                    Some("2026-01-01 00:00:00"),
                    "[{phase}] {proto} row 1 col={}",
                    col_idx + 1
                );
                assert_eq!(
                    c1.as_str(),
                    Some("2026-01-01 00:00:00"),
                    "[{phase}] {proto} row 2 col={}",
                    col_idx + 1
                );
            }
            assert_eq!(
                rows[0][4].as_i64(),
                Some(1_767_225_600_000_000_000),
                "[{phase}] {proto} row 1 d9 stays integer nanoseconds"
            );
            assert_eq!(
                rows[1][4].as_str(),
                Some("2026-01-01 00:00:00"),
                "[{phase}] {proto} row 2 d9 string"
            );
        }
    }

    // Separate-segment flush: integer-only segment (`Int64`/BP128 + `ZoneMapRange::Int`)
    // plus string-only segment (`DictStr`) must still agree on WHERE, min/max, and scalar readers!
    db.query(
        "CREATE TABLE du_sep (\
            id UInt32, \
            d DateTime, \
            d3 DateTime64(3), \
            d6 DateTime64(6), \
            d9 DateTime64(9)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO du_sep VALUES \
         (1, 1767225600, 1767225600000, 1767225600000000, 1767225600000000000)",
    )
    .unwrap();
    db.custom_tables().flush_table("du_sep").unwrap();
    db.query(
        "INSERT INTO du_sep VALUES \
         (2, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .unwrap();
    db.custom_tables().flush_table("du_sep").unwrap();

    for col in ["d", "d3", "d6", "d9"] {
        let eq_sql = format!("SELECT id FROM du_sep WHERE {col} = '2026-01-01 00:00:00' ORDER BY id");
        assert_eq!(
            extract_i64_col0(&ch_http_json_rows(&http.addr, &eq_sql)),
            vec![1, 2],
            "[separate-seg] HTTP `{eq_sql}`"
        );
        let ymd_sql = format!("SELECT id FROM du_sep WHERE toYYYYMMDD({col}) = 20260101 ORDER BY id");
        assert_eq!(
            extract_i64_col0(&rest_query_rows(&http.addr, &ymd_sql)),
            vec![1, 2],
            "[separate-seg] REST `{ymd_sql}`"
        );
        let mm_sql = format!("SELECT toUnixTimestamp(min({col})), toUnixTimestamp(max({col})) FROM du_sep");
        let mm = rest_query_rows(&http.addr, &mm_sql);
        assert_eq!(
            (mm[0][0].as_i64(), mm[0][1].as_i64()),
            (Some(1_767_225_600), Some(1_767_225_600)),
            "[separate-seg] REST `{mm_sql}`"
        );
    }
}

#[test]
fn datetime64_retention_delete_and_update_preserve_newer_rows_across_protocols_and_flush() {
    let dir = DirGuard(temp_dir("retention_dml"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut pg_conn = pg_connect(&pg.addr);

    // 2026-03-08T00:00:00Z in PostgreSQL binary microseconds since 2000-01-01T00:00:00Z.
    let pg_micros_2026_03_08: i64 = (1_772_928_000i64 - PG_EPOCH_UNIX_SECS) * 1_000_000;
    let pg_micros_be = pg_micros_2026_03_08.to_be_bytes();

    let reset_table = |tbl: &str, flushed: bool| {
        let _ = db.query(&format!("DROP TABLE IF EXISTS {tbl}"));
        db.query(&format!(
            "CREATE TABLE {tbl} (id UInt32, event_time DateTime64(3), tag String) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES \
             (1, '2026-03-07 22:00:00', 'keep'), \
             (2, '2026-03-08 00:00:00', 'keep'), \
             (3, '2026-03-08 09:15:00', 'keep')"
        ))
        .unwrap();
        if flushed {
            db.custom_tables().flush_table(tbl).unwrap();
        }
    };

    for flushed in [false, true] {
        let phase = if flushed { "flushed" } else { "memtable" };

        // 1. SQL DELETE FROM and ALTER TABLE DELETE WHERE with space, ISO Z, and +/- offsets
        // over ClickHouse HTTP and REST must delete ONLY row 1 and keep rows [2, 3].
        for (case_idx, stmt_tpl) in [
            "DELETE FROM {t} WHERE event_time < '2026-03-08 00:00:00'",
            "DELETE FROM {t} WHERE event_time < '2026-03-08T00:00:00Z'",
            "DELETE FROM {t} WHERE event_time < '2026-03-07T19:00:00-05:00'",
            "ALTER TABLE {t} DELETE WHERE event_time < '2026-03-08T00:00:00Z'",
            "ALTER TABLE {t} DELETE WHERE event_time < '2026-03-08T05:30:00+05:30'",
        ]
        .iter()
        .enumerate()
        {
            let tbl = format!("ret_del_{phase}_{case_idx}");
            reset_table(&tbl, flushed);
            let sql = stmt_tpl.replace("{t}", &tbl);
            let (st, body) = send_http(&http.addr, "/", None, &sql);
            assert_eq!(st, 200, "[{phase}] HTTP `{sql}` failed: {body}");
            let surviving = extract_i64_col0(&ch_http_json_rows(
                &http.addr,
                &format!("SELECT id FROM {tbl} ORDER BY id"),
            ));
            assert_eq!(
                surviving,
                vec![2, 3],
                "[{phase}] rows [2, 3] MUST survive `{sql}`"
            );
        }

        // 2. UPDATE ... SET and ALTER TABLE ... UPDATE ... WHERE with ISO Z bound must update
        // ONLY row 1, leaving rows [2, 3] untouched!
        for (case_idx, stmt_tpl) in [
            "UPDATE {t} SET tag = 'expired' WHERE event_time < '2026-03-08T00:00:00Z'",
            "ALTER TABLE {t} UPDATE tag = 'expired' WHERE event_time < '2026-03-08T00:00:00Z'",
        ]
        .iter()
        .enumerate()
        {
            let tbl = format!("ret_upd_{phase}_{case_idx}");
            reset_table(&tbl, flushed);
            let sql = stmt_tpl.replace("{t}", &tbl);
            let (st, body) = send_http(&http.addr, "/", None, &sql);
            assert_eq!(st, 200, "[{phase}] HTTP `{sql}` failed: {body}");
            let rows = rest_query_rows(&http.addr, &format!("SELECT id, tag FROM {tbl} ORDER BY id"));
            let tags: Vec<(Option<i64>, Option<&str>)> = rows
                .iter()
                .map(|r| (r[0].as_i64(), r[1].as_str()))
                .collect();
            assert_eq!(
                tags,
                vec![
                    (Some(1), Some("expired")),
                    (Some(2), Some("keep")),
                    (Some(3), Some("keep")),
                ],
                "[{phase}] ONLY row 1 should be updated by `{sql}`"
            );
        }

        // 3. PGwire psycopg-style text params (tz-aware, naive, offset) & asyncpg-style binary params
        // (including OID inference with param_oid = 0!) for DELETE FROM, ALTER TABLE DELETE, and UPDATE.
        let pg_del_cases: [(&str, u32, i16, &[u8]); 5] = [
            ("psycopg_utc", OID_TIMESTAMPTZ, 0, b"2026-03-08T00:00:00+00:00"),
            ("psycopg_naive", OID_TIMESTAMP, 0, b"2026-03-08T00:00:00"),
            ("psycopg_offset", OID_TIMESTAMPTZ, 0, b"2026-03-07T19:00:00-05:00"),
            ("asyncpg_tz_inferred", 0, 1, &pg_micros_be),
            ("asyncpg_naive_bin", OID_TIMESTAMP, 1, &pg_micros_be),
        ];
        for (label, p_oid, p_fmt, p_bytes) in pg_del_cases {
            let tbl = format!("ret_pg_del_{phase}_{label}");
            reset_table(&tbl, flushed);
            let del_sql = format!("DELETE FROM {tbl} WHERE event_time < $1");
            let resp = pg_extended(&mut pg_conn, &del_sql, &[p_oid], &[p_fmt], &[Some(p_bytes)], &[0]);
            assert!(resp.error.is_none(), "[{phase}] PG {label} `{del_sql}`: {:?}", resp.error);
            let surviving = pg_col0_ids(&pg_simple(
                &mut pg_conn,
                &format!("SELECT id FROM {tbl} ORDER BY id"),
            ));
            assert_eq!(
                surviving,
                vec![2, 3],
                "[{phase}] PG {label} rows [2, 3] MUST survive `{del_sql}`"
            );
        }

        // PGwire extended ALTER TABLE DELETE and UPDATE with inferred param OID (0) + binary timestamp.
        let tbl_alt = format!("ret_pg_alt_{phase}");
        reset_table(&tbl_alt, flushed);
        let alt_sql = format!("ALTER TABLE {tbl_alt} DELETE WHERE event_time < $1");
        let resp_alt = pg_extended(
            &mut pg_conn,
            &alt_sql,
            &[0],
            &[1],
            &[Some(&pg_micros_be)],
            &[0],
        );
        assert!(resp_alt.error.is_none(), "[{phase}] PG `{alt_sql}`: {:?}", resp_alt.error);
        assert_eq!(
            pg_col0_ids(&pg_simple(
                &mut pg_conn,
                &format!("SELECT id FROM {tbl_alt} ORDER BY id")
            )),
            vec![2, 3],
            "[{phase}] PG inferred-OID `{alt_sql}` must preserve rows [2, 3]"
        );

        let tbl_upd = format!("ret_pg_upd_{phase}");
        reset_table(&tbl_upd, flushed);
        let upd_sql = format!("UPDATE {tbl_upd} SET tag = 'expired' WHERE event_time < $1");
        let resp_upd = pg_extended(
            &mut pg_conn,
            &upd_sql,
            &[0],
            &[1],
            &[Some(&pg_micros_be)],
            &[0],
        );
        assert!(resp_upd.error.is_none(), "[{phase}] PG `{upd_sql}`: {:?}", resp_upd.error);
        let kept_ids = pg_col0_ids(&pg_simple(
            &mut pg_conn,
            &format!("SELECT id FROM {tbl_upd} WHERE tag = 'keep' ORDER BY id"),
        ));
        assert_eq!(
            kept_ids,
            vec![2, 3],
            "[{phase}] PG inferred-OID `{upd_sql}` must leave rows [2, 3] untouched"
        );

        // 4. Retention DELETE on integer-epoch DateTime / DateTime64(3) rows must also compare instants!
        let tbl_int = format!("ret_int_epoch_{phase}");
        let _ = db.query(&format!("DROP TABLE IF EXISTS {tbl_int}"));
        db.query(&format!(
            "CREATE TABLE {tbl_int} (id UInt32, d DateTime, d3 DateTime64(3)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        // Row 1 = 2025-12-31 23:00:00Z, Row 2 = 2026-01-01 00:00:00Z (int), Row 3 = 2026-01-01 00:00:00Z (str)
        db.query(&format!(
            "INSERT INTO {tbl_int} VALUES \
             (1, 1767222000, 1767222000000), \
             (2, 1767225600, 1767225600000), \
             (3, '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        ))
        .unwrap();
        if flushed {
            db.custom_tables().flush_table(&tbl_int).unwrap();
        }
        db.query(&format!(
            "DELETE FROM {tbl_int} WHERE d < '2026-01-01T00:00:00Z'"
        ))
        .unwrap();
        assert_eq!(
            extract_i64_col0(&rest_query_rows(
                &http.addr,
                &format!("SELECT id FROM {tbl_int} ORDER BY id")
            )),
            vec![2, 3],
            "[{phase}] integer-epoch retention DELETE must preserve rows [2, 3]"
        );
    }
}

#[test]
fn datetime64_all_precisions_0_to_9_exact_epochs_zonemaps_and_conditional_exprs() {
    let dir = DirGuard(temp_dir("all_precisions"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut pg_conn = pg_connect(&pg.addr);

    // 1. Exact integer-epoch matching without f64 ulp rounding (sub-second ticks on d3/d6/d9).
    db.query(
        "CREATE TABLE exact_ticks (\
            id UInt32, \
            d3 DateTime64(3), \
            d6 DateTime64(6), \
            d9 DateTime64(9)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO exact_ticks VALUES \
         (1, 1767225600123, 1767225600123456, 1767225600123456789), \
         (2, 1767225600124, 1767225600123457, 1767225600123456790)",
    )
    .unwrap();

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("exact_ticks").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };
        for (sql, expected) in [
            ("SELECT id FROM exact_ticks WHERE d3 = 1767225600123 ORDER BY id", vec![1]),
            ("SELECT id FROM exact_ticks WHERE d3 = 1767225600124 ORDER BY id", vec![2]),
            ("SELECT id FROM exact_ticks WHERE d6 = 1767225600123456 ORDER BY id", vec![1]),
            ("SELECT id FROM exact_ticks WHERE d9 = 1767225600123456789 ORDER BY id", vec![1]),
            ("SELECT id FROM exact_ticks WHERE d9 = 1767225600123456790 ORDER BY id", vec![2]),
        ] {
            assert_eq!(
                extract_i64_col0(&ch_http_json_rows(&http.addr, sql)),
                expected,
                "[{phase}] HTTP `{sql}`"
            );
            assert_eq!(
                extract_i64_col0(&rest_query_rows(&http.addr, sql)),
                expected,
                "[{phase}] REST `{sql}`"
            );
            assert_eq!(
                pg_col0_ids(&pg_simple(&mut pg_conn, sql)),
                expected,
                "[{phase}] PGwire `{sql}`"
            );
        }
    }

    // 2. ALL precisions DateTime + DateTime64(0..=9) across memtable AND separate flushed segments
    //    (segment 1 = pure Int64/ZoneMapRange::Int, segment 2 = DictStr), across HTTP, REST, PGwire.
    db.query(
        "CREATE TABLE all_p (\
            id UInt32, \
            d DateTime, \
            d0 DateTime64(0), \
            d1 DateTime64(1), \
            d2 DateTime64(2), \
            d3 DateTime64(3), \
            d4 DateTime64(4), \
            d5 DateTime64(5), \
            d6 DateTime64(6), \
            d7 DateTime64(7), \
            d8 DateTime64(8), \
            d9 DateTime64(9)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let cols_and_vals: [(&str, i64); 11] = [
        ("d", 1_767_225_600),
        ("d0", 1_767_225_600),
        ("d1", 17_672_256_000),
        ("d2", 176_722_560_000),
        ("d3", 1_767_225_600_000),
        ("d4", 17_672_256_000_000),
        ("d5", 176_722_560_000_000),
        ("d6", 1_767_225_600_000_000),
        ("d7", 1_767_225_600_000_000_000),
        ("d8", 1_767_225_600_000_000_000),
        ("d9", 1_767_225_600_000_000_000),
    ];
    let int_vals = cols_and_vals
        .iter()
        .map(|(_, v)| v.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let str_vals = cols_and_vals
        .iter()
        .map(|_| "'2026-01-01 00:00:00'")
        .collect::<Vec<_>>()
        .join(", ");
    db.query(&format!("INSERT INTO all_p VALUES (1, {int_vals})"))
        .unwrap();
    db.query(&format!("INSERT INTO all_p VALUES (2, {str_vals})"))
        .unwrap();

    let expected_pg_micros: i64 = (1_767_225_600i64 - PG_EPOCH_UNIX_SECS) * 1_000_000;
    let col_list = cols_and_vals
        .iter()
        .map(|(c, _)| *c)
        .collect::<Vec<_>>()
        .join(", ");

    for flushed in [false, true] {
        if flushed {
            // Re-seed as two separate flushed segments (pure Int64 + pure DictStr) to exercise
            // per-segment ZoneMapRange::Int pruning on every precision 0..=9!
            db.query("DROP TABLE all_p").unwrap();
            db.query(
                "CREATE TABLE all_p (\
                    id UInt32, \
                    d DateTime, \
                    d0 DateTime64(0), \
                    d1 DateTime64(1), \
                    d2 DateTime64(2), \
                    d3 DateTime64(3), \
                    d4 DateTime64(4), \
                    d5 DateTime64(5), \
                    d6 DateTime64(6), \
                    d7 DateTime64(7), \
                    d8 DateTime64(8), \
                    d9 DateTime64(9)\
                ) ENGINE = MergeTree ORDER BY id",
            )
            .unwrap();
            db.query(&format!("INSERT INTO all_p VALUES (1, {int_vals})"))
                .unwrap();
            db.custom_tables().flush_table("all_p").unwrap();
            db.query(&format!("INSERT INTO all_p VALUES (2, {str_vals})"))
                .unwrap();
            db.custom_tables().flush_table("all_p").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };

        // Plain SELECT across HTTP, REST, PGwire text, and PGwire binary: HTTP & REST render
        // precisions 0..=8 as canonical UTC text and keep DateTime64(9) integer cells as integer
        // nanoseconds, while PGwire text and binary agree across all precisions 0..=9.
        let sel_sql = format!("SELECT id, {col_list} FROM all_p ORDER BY id");
        for (proto, rows) in [
            ("HTTP", ch_http_json_rows(&http.addr, &sel_sql)),
            ("REST", rest_query_rows(&http.addr, &sel_sql)),
        ] {
            assert_eq!(rows.len(), 2, "[{phase}] {proto} `{sel_sql}`");
            for (idx, (col, _)) in cols_and_vals.iter().enumerate() {
                if *col == "d9" {
                    assert_eq!(
                        rows[0][idx + 1].as_i64(),
                        Some(1_767_225_600_000_000_000),
                        "[{phase}] {proto} row 1 {col} stays integer nanoseconds"
                    );
                } else {
                    assert_eq!(
                        rows[0][idx + 1].as_str(),
                        Some("2026-01-01 00:00:00"),
                        "[{phase}] {proto} row 1 {col}"
                    );
                }
                assert_eq!(
                    rows[1][idx + 1].as_str(),
                    Some("2026-01-01 00:00:00"),
                    "[{phase}] {proto} row 2 {col}"
                );
            }
        }

        let pg_txt = pg_simple(&mut pg_conn, &sel_sql);
        assert!(pg_txt.error.is_none(), "[{phase}] PG text `{sel_sql}`: {:?}", pg_txt.error);
        assert_eq!(pg_txt.rows.len(), 2);
        for (idx, (col, _)) in cols_and_vals.iter().enumerate() {
            assert_eq!(
                pg_cell_str(&pg_txt.rows[0][idx + 1]),
                "2026-01-01 00:00:00+00",
                "[{phase}] PG text row 1 {col}"
            );
            assert_eq!(
                pg_cell_str(&pg_txt.rows[1][idx + 1]),
                "2026-01-01 00:00:00+00",
                "[{phase}] PG text row 2 {col}"
            );
        }

        let pg_bin = pg_extended(&mut pg_conn, &sel_sql, &[], &[], &[], &[1]);
        assert!(pg_bin.error.is_none(), "[{phase}] PG binary `{sel_sql}`: {:?}", pg_bin.error);
        assert_eq!(pg_bin.rows.len(), 2);
        for (row_idx, row) in pg_bin.rows.iter().enumerate() {
            for (idx, (col, _)) in cols_and_vals.iter().enumerate() {
                let raw = row[idx + 1].as_deref().expect("non-null PG binary ts");
                assert_eq!(raw.len(), 8);
                let micros = i64::from_be_bytes(raw.try_into().unwrap());
                assert_eq!(
                    micros, expected_pg_micros,
                    "[{phase}] PG binary row={row_idx} {col}"
                );
            }
        }

        // WHERE with ISO Z, space literal, AND native integer epoch must return [1, 2] on EVERY precision 0..=9!
        for &(col, int_v) in &cols_and_vals {
            for sql in [
                format!("SELECT id FROM all_p WHERE {col} = '2026-01-01 00:00:00' ORDER BY id"),
                format!("SELECT id FROM all_p WHERE {col} = '2026-01-01T00:00:00Z' ORDER BY id"),
                format!("SELECT id FROM all_p WHERE {col} = {int_v} ORDER BY id"),
            ] {
                assert_eq!(
                    extract_i64_col0(&ch_http_json_rows(&http.addr, &sql)),
                    vec![1, 2],
                    "[{phase}] HTTP `{sql}`"
                );
            }
        }
    }

    // 3. Heterogeneous COALESCE / IF / CASE across DateTime (seconds) and DateTime64(3) (ms).
    db.query(
        "CREATE TABLE cond_ts (\
            id UInt32, \
            d DateTime, \
            d3 Nullable(DateTime64(3))\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO cond_ts VALUES \
         (1, 1767225600, NULL), \
         (2, 1767225600, 1767225600000)",
    )
    .unwrap();
    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("cond_ts").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };
        let sql = "SELECT id, \
            toYear(COALESCE(d3, d)), toYYYYMMDD(COALESCE(d3, d)), \
            toUnixTimestamp(COALESCE(d3, d)), formatDateTime(COALESCE(d3, d), '%F'), \
            toYear(IF(id = 1, d, d3)), toYear(CASE WHEN id = 1 THEN d ELSE d3 END), \
            (COALESCE(d3, d) = '2026-01-01 00:00:00') \
            FROM cond_ts ORDER BY id";
        let rows = rest_query_rows(&http.addr, sql);
        assert_eq!(rows.len(), 2, "[{phase}] `{sql}`");
        for row in &rows {
            assert_eq!(row[1].as_i64(), Some(2026), "[{phase}] toYear(COALESCE(d3, d))");
            assert_eq!(row[2].as_i64(), Some(20_260_101), "[{phase}] toYYYYMMDD(COALESCE(d3, d))");
            assert_eq!(row[3].as_i64(), Some(1_767_225_600), "[{phase}] toUnixTimestamp(COALESCE(d3, d))");
            assert_eq!(row[4].as_str(), Some("2026-01-01"), "[{phase}] formatDateTime(COALESCE(d3, d))");
            assert_eq!(row[5].as_i64(), Some(2026), "[{phase}] toYear(IF(...))");
            assert_eq!(row[6].as_i64(), Some(2026), "[{phase}] toYear(CASE ...)");
            assert!(json_cell_bool(&row[7]), "[{phase}] COALESCE(d3, d) = '2026-01-01 00:00:00'");
        }
        assert_eq!(
            extract_i64_col0(&ch_http_json_rows(
                &http.addr,
                "SELECT id FROM cond_ts WHERE COALESCE(d3, d) = '2026-01-01 00:00:00' ORDER BY id"
            )),
            vec![1, 2],
            "[{phase}] WHERE COALESCE(d3, d) = '2026-01-01 00:00:00'"
        );
    }

    // 4. Retention DELETE over stored rows with mixed UTC offsets (both memtable and flushed).
    for flushed in [false, true] {
        let phase = if flushed { "flushed" } else { "memtable" };
        let tbl = format!("ret_mixed_off_{phase}");
        db.query(&format!(
            "CREATE TABLE {tbl} (id UInt32, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        let ndjson = format!(
            "INSERT INTO {tbl} FORMAT JSONEachRow\n\
             {{\"id\":1,\"ts\":\"2026-03-08 07:30:00\"}}\n\
             {{\"id\":2,\"ts\":\"2026-03-08T02:30:00-05:00\"}}\n\
             {{\"id\":3,\"ts\":\"2026-03-08T13:00:00+05:30\"}}\n\
             {{\"id\":4,\"ts\":\"2026-03-08T07:30:00Z\"}}\n\
             {{\"id\":5,\"ts\":\"2026-03-08T23:30:00-08:00\"}}\n\
             {{\"id\":6,\"ts\":\"2026-03-09 00:30:00\"}}\n"
        );
        let (st, body) = send_http(&http.addr, "/", None, &ndjson);
        assert_eq!(st, 200, "[{phase}] JSONEachRow insert failed: {body}");
        if flushed {
            db.custom_tables().flush_table(&tbl).unwrap();
        }
        // Row 5 is 2026-03-09T07:30:00Z and Row 6 is 2026-03-09T00:30:00Z; rows 1..=4 are 2026-03-08T07:30:00Z.
        db.query(&format!("DELETE FROM {tbl} WHERE ts < '2026-03-09T00:00:00Z'"))
            .unwrap();
        assert_eq!(
            extract_i64_col0(&rest_query_rows(
                &http.addr,
                &format!("SELECT id FROM {tbl} ORDER BY id")
            )),
            vec![5, 6],
            "[{phase}] DELETE over mixed-offset stored rows must preserve [5, 6]"
        );
    }
}

#[test]
fn datetime64_flushed_p7_p8_zonemap_topk_pgwire_cast_coalesce_and_join() {
    let dir = DirGuard(temp_dir("p7_p8_topk_pgwire_join"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut pg_conn = pg_connect(&pg.addr);

    let pg_micros_1990: i64 = (631_152_000i64 - PG_EPOCH_UNIX_SECS) * 1_000_000;
    let pg_micros_2026: i64 = (1_767_225_600i64 - PG_EPOCH_UNIX_SECS) * 1_000_000;

    // 1. Flushed string-only AND int-only DateTime64(7) and DateTime64(8) segments for both
    //    1990 and 2026 must never false-prune via 10x/100x zone-map over-scaling.
    db.query(
        "CREATE TABLE p78_seg (\
            id UInt32, \
            d7 DateTime64(7), \
            d8 DateTime64(8)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO p78_seg VALUES \
         (1, '1990-01-01 00:00:00', '1990-01-01 00:00:00'), \
         (2, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .unwrap();
    db.custom_tables().flush_table("p78_seg").unwrap();
    db.query(
        "INSERT INTO p78_seg VALUES \
         (3, 631152000000000000, 631152000000000000), \
         (4, 1767225600000000000, 1767225600000000000)",
    )
    .unwrap();
    db.custom_tables().flush_table("p78_seg").unwrap();

    for col in ["d7", "d8"] {
        for (pred, expected) in [
            ("= '1990-01-01 00:00:00'", vec![1, 3]),
            ("= '1990-01-01T00:00:00Z'", vec![1, 3]),
            ("= '2026-01-01 00:00:00'", vec![2, 4]),
            ("= '2026-01-01T00:00:00Z'", vec![2, 4]),
            (">= '2026-01-01T00:00:00Z'", vec![2, 4]),
            ("< '2000-01-01 00:00:00'", vec![1, 3]),
        ] {
            let sql = format!("SELECT id FROM p78_seg WHERE {col} {pred} ORDER BY id");
            assert_eq!(
                extract_i64_col0(&ch_http_json_rows(&http.addr, &sql)),
                expected,
                "HTTP `{sql}`"
            );
            assert_eq!(
                pg_col0_ids(&pg_simple(&mut pg_conn, &sql)),
                expected,
                "PG `{sql}`"
            );
        }
    }

    // 2. PGwire COALESCE / IF / CASE across heterogeneous temporal precisions and
    //    CAST(... AS DateTime64(7|8)) in both text and binary modes.
    db.query(
        "CREATE TABLE cond_cast_pg (\
            id UInt32, \
            d DateTime, \
            d3 Nullable(DateTime64(3)), \
            d4 DateTime64(4)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO cond_cast_pg VALUES \
         (1, 1767225600, NULL, 17672256000000), \
         (2, 1767225600, 1767225600000, 17672256000000)",
    )
    .unwrap();
    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("cond_cast_pg").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };

        let cond_sql = "SELECT id, \
            COALESCE(d3, d), \
            COALESCE(NULL, d), \
            IF(id = 1, d, d3), \
            CASE WHEN id = 1 THEN d ELSE d3 END, \
            CAST('2026-01-01 00:00:00' AS DateTime64(7)), \
            CAST('1990-01-01 00:00:00' AS DateTime64(8)), \
            CAST(d4 AS DateTime64(8)), \
            CAST(1767225600 AS TIMESTAMP), \
            CAST(1767225600 AS DateTime), \
            CAST(1767225600000 AS TIMESTAMP), \
            COALESCE(d3, CAST(1767225600 AS TIMESTAMP)) \
            FROM cond_cast_pg ORDER BY id";

        let pg_txt = pg_simple(&mut pg_conn, cond_sql);
        assert!(pg_txt.error.is_none(), "[{phase}] PG text cond/cast: {:?}", pg_txt.error);
        assert_eq!(pg_txt.rows.len(), 2);
        for (row_idx, row) in pg_txt.rows.iter().enumerate() {
            for col_idx in [1usize, 2, 3, 4, 5, 7, 9, 11] {
                assert_eq!(
                    pg_cell_str(&row[col_idx]),
                    "2026-01-01 00:00:00+00",
                    "[{phase}] PG text row={row_idx} col={col_idx}"
                );
            }
            for col_idx in [8usize, 10] {
                assert_eq!(
                    pg_cell_str(&row[col_idx]),
                    "2026-01-01 00:00:00",
                    "[{phase}] PG text row={row_idx} col={col_idx} (TIMESTAMP)"
                );
            }
            assert_eq!(
                pg_cell_str(&row[6]),
                "1990-01-01 00:00:00+00",
                "[{phase}] PG text row={row_idx} CAST 1990 AS DateTime64(8)"
            );
        }

        let pg_bin = pg_extended(&mut pg_conn, cond_sql, &[], &[], &[], &[1]);
        assert!(pg_bin.error.is_none(), "[{phase}] PG binary cond/cast: {:?}", pg_bin.error);
        assert_eq!(pg_bin.rows.len(), 2);
        for (row_idx, row) in pg_bin.rows.iter().enumerate() {
            for col_idx in [1usize, 2, 3, 4, 5, 7, 8, 9, 10, 11] {
                let raw = row[col_idx].as_deref().expect("non-null PG binary ts");
                assert_eq!(raw.len(), 8);
                assert_eq!(
                    i64::from_be_bytes(raw.try_into().unwrap()),
                    pg_micros_2026,
                    "[{phase}] PG binary row={row_idx} col={col_idx}"
                );
            }
            let raw_1990 = row[6].as_deref().expect("non-null PG binary 1990 ts");
            assert_eq!(raw_1990.len(), 8);
            assert_eq!(
                i64::from_be_bytes(raw_1990.try_into().unwrap()),
                pg_micros_1990,
                "[{phase}] PG binary row={row_idx} CAST 1990 AS DateTime64(8)"
            );
        }

        // HTTP & REST must also format heterogeneous COALESCE/IF/CASE to exact 2026-01-01!
        let http_cond_sql = "SELECT id, COALESCE(d3, d), IF(id = 1, d, d3), \
            CASE WHEN id = 1 THEN d ELSE d3 END FROM cond_cast_pg ORDER BY id";
        for (proto, rows) in [
            ("HTTP", ch_http_json_rows(&http.addr, http_cond_sql)),
            ("REST", rest_query_rows(&http.addr, http_cond_sql)),
        ] {
            assert_eq!(rows.len(), 2, "[{phase}] {proto} cond_cast_pg");
            for (row_idx, row) in rows.iter().enumerate() {
                for (offset, cell) in row[1..=3].iter().enumerate() {
                    let col_idx = offset + 1;
                    assert_eq!(
                        cell.as_str(),
                        Some("2026-01-01 00:00:00"),
                        "[{phase}] {proto} row={row_idx} col={col_idx}"
                    );
                }
            }
        }
    }

    // 3. Multi-table JOIN across tables with different DateTime64 precisions over HTTP, REST,
    //    and PGwire (both text and binary).
    db.query(
        "CREATE TABLE join_a (id UInt32, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE join_b (id UInt32, ts DateTime64(6), ts4 DateTime64(4)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO join_a VALUES (1, 1767225600000)").unwrap();
    db.query("INSERT INTO join_b VALUES (1, 1767225600000000, 17672256000000)")
        .unwrap();

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("join_a").unwrap();
            db.custom_tables().flush_table("join_b").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };
        let join_sql = "SELECT a.id, a.ts, b.ts, b.ts4, ts4, COALESCE(a.ts, b.ts) \
            FROM join_a a JOIN join_b b ON a.id = b.id ORDER BY a.id";

        for (proto, rows) in [
            ("HTTP", ch_http_json_rows(&http.addr, join_sql)),
            ("REST", rest_query_rows(&http.addr, join_sql)),
        ] {
            assert_eq!(rows.len(), 1, "[{phase}] {proto} JOIN");
            for (offset, cell) in rows[0][1..=5].iter().enumerate() {
                let col_idx = offset + 1;
                assert_eq!(
                    cell.as_str(),
                    Some("2026-01-01 00:00:00"),
                    "[{phase}] {proto} JOIN col={col_idx}"
                );
            }
        }

        let pg_txt = pg_simple(&mut pg_conn, join_sql);
        assert!(pg_txt.error.is_none(), "[{phase}] PG text JOIN: {:?}", pg_txt.error);
        assert_eq!(pg_txt.rows.len(), 1);
        for (offset, cell) in pg_txt.rows[0][1..=5].iter().enumerate() {
            let col_idx = offset + 1;
            assert_eq!(
                pg_cell_str(cell),
                "2026-01-01 00:00:00+00",
                "[{phase}] PG text JOIN col={col_idx}"
            );
        }

        let pg_bin = pg_extended(&mut pg_conn, join_sql, &[], &[], &[], &[1]);
        assert!(pg_bin.error.is_none(), "[{phase}] PG binary JOIN: {:?}", pg_bin.error);
        assert_eq!(pg_bin.rows.len(), 1);
        for (offset, cell) in pg_bin.rows[0][1..=5].iter().enumerate() {
            let col_idx = offset + 1;
            let raw = cell.as_deref().expect("non-null PG binary JOIN ts");
            assert_eq!(raw.len(), 8);
            assert_eq!(
                i64::from_be_bytes(raw.try_into().unwrap()),
                pg_micros_2026,
                "[{phase}] PG binary JOIN col={col_idx}"
            );
        }
    }

    // 4. ORDER BY <col> LIMIT k (single-key and multi-key top-K) across all precisions 0..=9
    //    mixing integer epochs and ISO strings across separate flushed segments + memtable.
    db.query(
        "CREATE TABLE topk_all_p (\
            id UInt32, \
            d DateTime, \
            d0 DateTime64(0), \
            d1 DateTime64(1), \
            d2 DateTime64(2), \
            d3 DateTime64(3), \
            d4 DateTime64(4), \
            d5 DateTime64(5), \
            d6 DateTime64(6), \
            d7 DateTime64(7), \
            d8 DateTime64(8), \
            d9 DateTime64(9)\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    // Row 1: 2026-06-01 (int epochs in flushed segment 1)
    // 2026-06-01T00:00:00Z = 1_780_272_000
    db.query(
        "INSERT INTO topk_all_p VALUES \
         (1, 1780272000, 1780272000, 17802720000, 178027200000, 1780272000000, \
             17802720000000, 178027200000000, 1780272000000000, 1780272000000000000, \
             1780272000000000000, 1780272000000000000)",
    )
    .unwrap();
    // Row 2: 2025-01-01 (string in flushed segment 1)
    db.query(
        "INSERT INTO topk_all_p VALUES \
         (2, '2025-01-01 00:00:00', '2025-01-01 00:00:00', '2025-01-01 00:00:00', \
             '2025-01-01 00:00:00', '2025-01-01 00:00:00', '2025-01-01 00:00:00', \
             '2025-01-01 00:00:00', '2025-01-01 00:00:00', '2025-01-01 00:00:00', \
             '2025-01-01 00:00:00', '2025-01-01 00:00:00')",
    )
    .unwrap();
    db.custom_tables().flush_table("topk_all_p").unwrap();
    // Row 3: 2026-01-01 (int epochs in flushed segment 2)
    db.query(
        "INSERT INTO topk_all_p VALUES \
         (3, 1767225600, 1767225600, 17672256000, 176722560000, 1767225600000, \
             17672256000000, 176722560000000, 1767225600000000, 1767225600000000000, \
             1767225600000000000, 1767225600000000000)",
    )
    .unwrap();
    // Row 4: 2027-01-01 (ISO offset string in memtable: 2026-12-31T19:00:00-05:00 == 2027-01-01T00:00:00Z)
    db.query(
        "INSERT INTO topk_all_p VALUES \
         (4, '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00', \
             '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00', \
             '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00', \
             '2026-12-31T19:00:00-05:00', '2026-12-31T19:00:00-05:00')",
    )
    .unwrap();

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("topk_all_p").unwrap();
        }
        let phase = if flushed { "all-flushed" } else { "mixed-mem-seg" };
        // Chronological order: id=2 (2025-01-01) < id=3 (2026-01-01) < id=1 (2026-06-01) < id=4 (2027-01-01)
        for col in ["d", "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9"] {
            let full_asc = extract_i64_col0(&rest_query_rows(
                &http.addr,
                &format!("SELECT id FROM topk_all_p ORDER BY {col} ASC"),
            ));
            assert_eq!(full_asc, vec![2, 3, 1, 4], "[{phase}] full ORDER BY {col} ASC");

            let top2_asc = extract_i64_col0(&rest_query_rows(
                &http.addr,
                &format!("SELECT id FROM topk_all_p ORDER BY {col} ASC LIMIT 2"),
            ));
            assert_eq!(top2_asc, vec![2, 3], "[{phase}] ORDER BY {col} ASC LIMIT 2");

            let top2_desc = extract_i64_col0(&rest_query_rows(
                &http.addr,
                &format!("SELECT id FROM topk_all_p ORDER BY {col} DESC LIMIT 2"),
            ));
            assert_eq!(top2_desc, vec![4, 1], "[{phase}] ORDER BY {col} DESC LIMIT 2");

            let multi_top2 = extract_i64_col0(&rest_query_rows(
                &http.addr,
                &format!("SELECT id FROM topk_all_p ORDER BY {col} ASC, id DESC LIMIT 2"),
            ));
            assert_eq!(
                multi_top2,
                vec![2, 3],
                "[{phase}] ORDER BY {col} ASC, id DESC LIMIT 2"
            );
        }
    }
}

#[test]
fn pgwire_epoch_boundary_timestamp_casts_and_p78_ns_roundtrip() {
    let dir = temp_dir("dt64_pg_epoch_casts_p78_ns");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut pg_conn = pg_connect(&pg.addr);

    // 1. PGwire text & binary for epoch-boundary string TIMESTAMP casts (< 1e15 ns and 1e12 ns).
    let cast_sql =
        "SELECT CAST('1970-01-12 13:46:40' AS TIMESTAMP), CAST('1970-01-01 00:16:40' AS TIMESTAMP)";
    let expected_text = ["1970-01-12 13:46:40", "1970-01-01 00:16:40"];
    let expected_micros = [
        (1_000_000i64 - PG_EPOCH_UNIX_SECS) * 1_000_000,
        (1_000i64 - PG_EPOCH_UNIX_SECS) * 1_000_000,
    ];

    let pg_txt = pg_simple(&mut pg_conn, cast_sql);
    assert!(pg_txt.error.is_none(), "PG text cast error: {:?}", pg_txt.error);
    assert_eq!(pg_txt.rows.len(), 1);
    for (i, exp) in expected_text.iter().enumerate() {
        assert_eq!(pg_cell_str(&pg_txt.rows[0][i]), *exp, "PG text cast col {i}");
    }

    let pg_bin = pg_extended(&mut pg_conn, cast_sql, &[], &[], &[], &[1, 1]);
    assert!(pg_bin.error.is_none(), "PG binary cast error: {:?}", pg_bin.error);
    assert_eq!(pg_bin.rows.len(), 1);
    for (i, exp) in expected_micros.iter().enumerate() {
        let raw = pg_bin.rows[0][i].as_deref().expect("non-null PG binary ts");
        assert_eq!(raw.len(), 8);
        let got = i64::from_be_bytes(raw.try_into().unwrap());
        assert_eq!(got, *exp, "PG binary cast col {i}");
    }

    // 2. DateTime64(7) and DateTime64(8) stored as Unix nanoseconds (via toDateTime64 /
    //    ClickHouse Native TCP / pre-upgrade segments) across the full 1970..2026 range,
    //    explicitly covering 1970-01-01..1971-05-02 (p7) and 1970-01-01..1983-04-24 (p8)
    //    such as 1970-02-01, 1971-01-01, 1975-08-08, and 1980-01-01 across memtable + flushed.
    db.query(
        "CREATE TABLE p78_ns (id UInt32, d7 DateTime64(7), d8 DateTime64(8)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO p78_ns VALUES \
         (1, toDateTime64('1970-01-01 00:00:01', 7), toDateTime64('1970-01-01 00:00:01', 8)), \
         (2, toDateTime64('1970-02-01 00:00:00', 7), toDateTime64('1970-02-01 00:00:00', 8)), \
         (3, toDateTime64('1971-01-01 00:00:00', 7), toDateTime64('1980-01-01 00:00:00', 8)), \
         (4, toDateTime64('1971-06-01 00:00:00', 7), toDateTime64('1990-01-01 00:00:00', 8))",
    )
    .unwrap();

    let p78_cases: [(i64, &str, i64, &str, i64); 4] = [
        (1, "1970-01-01 00:00:01", 1, "1970-01-01 00:00:01", 1),
        (2, "1970-02-01 00:00:00", 2_678_400, "1970-02-01 00:00:00", 2_678_400),
        (3, "1971-01-01 00:00:00", 31_536_000, "1980-01-01 00:00:00", 315_532_800),
        (4, "1971-06-01 00:00:00", 44_582_400, "1990-01-01 00:00:00", 631_152_000),
    ];
    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("p78_ns").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };

        for &(id, d7_txt, d7_secs, d8_txt, d8_secs) in &p78_cases {
            let q_eq7 = format!("SELECT id FROM p78_ns WHERE d7 = '{d7_txt}' ORDER BY id");
            let q_eq8 = format!("SELECT id FROM p78_ns WHERE d8 = '{d8_txt}' ORDER BY id");
            assert_eq!(
                extract_i64_col0(&ch_http_json_rows(&http.addr, &q_eq7)),
                vec![id],
                "[{phase}] d7 WHERE = '{d7_txt}'"
            );
            assert_eq!(
                extract_i64_col0(&ch_http_json_rows(&http.addr, &q_eq8)),
                vec![id],
                "[{phase}] d8 WHERE = '{d8_txt}'"
            );

            let q_sel = format!(
                "SELECT d7, d8, toUnixTimestamp(d7), toUnixTimestamp(d8) FROM p78_ns WHERE id = {id}"
            );
            let rest = rest_query_rows(&http.addr, &q_sel);
            assert_eq!(rest.len(), 1);
            assert_eq!(rest[0][0].as_str(), Some(d7_txt), "[{phase}] REST d7 id={id}");
            assert_eq!(rest[0][1].as_str(), Some(d8_txt), "[{phase}] REST d8 id={id}");
            assert_eq!(rest[0][2].as_i64(), Some(d7_secs), "[{phase}] toUnixTimestamp(d7) id={id}");
            assert_eq!(rest[0][3].as_i64(), Some(d8_secs), "[{phase}] toUnixTimestamp(d8) id={id}");

            let pg_r = pg_simple(
                &mut pg_conn,
                &format!("SELECT d7, d8 FROM p78_ns WHERE id = {id}"),
            );
            assert!(pg_r.error.is_none(), "[{phase}] PG p78_ns id={id} error: {:?}", pg_r.error);
            assert_eq!(pg_cell_str(&pg_r.rows[0][0]), format!("{d7_txt}+00"), "[{phase}] PG d7 id={id}");
            assert_eq!(pg_cell_str(&pg_r.rows[0][1]), format!("{d8_txt}+00"), "[{phase}] PG d8 id={id}");
        }
    }

    // CAST('1980-01-01 00:00:00' AS DateTime64(8)) and CAST('1970-02-01 00:00:00' AS DateTime64(7))
    // must also render identically over PGwire text and binary.
    let pg_cast_80 = pg_simple(
        &mut pg_conn,
        "SELECT CAST('1980-01-01 00:00:00' AS DateTime64(8)), CAST('1970-02-01 00:00:00' AS DateTime64(7))",
    );
    assert!(pg_cast_80.error.is_none(), "PG cast 1980/1970 error: {:?}", pg_cast_80.error);
    assert_eq!(pg_cell_str(&pg_cast_80.rows[0][0]), "1980-01-01 00:00:00+00");
    assert_eq!(pg_cell_str(&pg_cast_80.rows[0][1]), "1970-02-01 00:00:00+00");

    // Near-epoch ISO string parsing via toDateTime64 / toDateTime / parseDateTime64BestEffort
    // must return exact Unix nanoseconds without rescaling < 1e16 ns values.
    let near_epoch = rest_query_rows(
        &http.addr,
        "SELECT toDateTime64('1970-01-01 00:00:01', 7), \
                toDateTime64('1970-02-01 00:00:00', 7), \
                toDateTime('1970-01-01 00:00:01'), \
                parseDateTime64BestEffort('1970-01-01 00:00:01', 7), \
                parseDateTime64BestEffort('1970-02-01 00:00:00', 7), \
                toDateTime64(toDateTime64('1970-01-01 00:00:01.123456789', 9), 7)",
    );
    assert_eq!(near_epoch.len(), 1);
    assert_eq!(near_epoch[0][0].as_i64(), Some(1_000_000_000));
    assert_eq!(near_epoch[0][1].as_i64(), Some(2_678_400_000_000_000));
    assert_eq!(near_epoch[0][2].as_i64(), Some(1_000_000_000));
    assert_eq!(near_epoch[0][3].as_i64(), Some(1_000_000_000));
    assert_eq!(near_epoch[0][4].as_i64(), Some(2_678_400_000_000_000));
    assert_eq!(near_epoch[0][5].as_i64(), Some(1_123_456_700));
}

#[test]
fn datetime64_tuple_in_subquery_matches_equivalent_instants() {
    let dir = temp_dir("dt64_tuple_in_subquery");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    db.query(
        "CREATE TABLE dt_tuple_lhs (id Int64, k Int64, ev_dt DateTime64(3)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE dt_tuple_rhs (k Int64, ev_dt Nullable(DateTime64(3))) \
         ENGINE = MergeTree ORDER BY k",
    )
    .unwrap();
    db.query(
        "INSERT INTO dt_tuple_lhs VALUES \
         (1, 10, '2024-01-01 00:00:00'), \
         (2, 20, '2024-06-15 12:30:00.500'), \
         (3, 30, 1704067200000), \
         (4, 40, '2024-01-01 00:00:01')",
    )
    .unwrap();
    db.query(
        "INSERT INTO dt_tuple_rhs VALUES \
         (10, '2024-01-01T00:00:00Z'), \
         (20, '2024-06-15T14:30:00.5+02:00'), \
         (30, '2024-01-01T00:00:00.000Z'), \
         (40, '2024-01-01T00:00:00Z')",
    )
    .unwrap();

    let query_ids = |sql: &str| -> Vec<i64> {
        db.query(sql)
            .unwrap()
            .rows
            .iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect()
    };

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("dt_tuple_lhs").unwrap();
            db.custom_tables().flush_table("dt_tuple_rhs").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_lhs \
                 WHERE (k, ev_dt) IN (SELECT k, ev_dt FROM dt_tuple_rhs) ORDER BY id"
            ),
            vec![1, 2, 3],
            "[{phase}] tuple IN subquery must match equivalent DateTime64 instants"
        );
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_lhs \
                 WHERE (k, ev_dt) NOT IN (SELECT k, ev_dt FROM dt_tuple_rhs) ORDER BY id"
            ),
            vec![4],
            "[{phase}] tuple NOT IN subquery must exclude matching DateTime64 instants"
        );
    }

    // Adding `(40, NULL)` makes `(40, '2024-01-01 00:00:01') NOT IN ...` evaluate to UNKNOWN
    // (excluded from WHERE) while rows 1..3 still match `IN` via instant equality.
    db.query("INSERT INTO dt_tuple_rhs VALUES (40, NULL)").unwrap();
    assert_eq!(
        query_ids(
            "SELECT id FROM dt_tuple_lhs \
             WHERE (k, ev_dt) IN (SELECT k, ev_dt FROM dt_tuple_rhs) ORDER BY id"
        ),
        vec![1, 2, 3]
    );
    assert!(
        query_ids(
            "SELECT id FROM dt_tuple_lhs \
             WHERE (k, ev_dt) NOT IN (SELECT k, ev_dt FROM dt_tuple_rhs) ORDER BY id"
        )
        .is_empty(),
        "tuple NOT IN with (40, NULL) in RHS must yield UNKNOWN for row 4"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_tuple_equality_matches_equivalent_instants() {
    let dir = temp_dir("dt64_tuple_equality");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    db.query(
        "CREATE TABLE dt_tuple_eq (id Int64, tag String, ev_dt DateTime64(3)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO dt_tuple_eq VALUES \
         (1, 'a', '2024-01-01 00:00:00'), \
         (2, 'b', '2024-06-15 12:30:00.500'), \
         (3, 'c', 1704067200000), \
         (4, 'a', '2024-01-01 00:00:01')",
    )
    .unwrap();

    let query_ids = |sql: &str| -> Vec<i64> {
        db.query(sql)
            .unwrap()
            .rows
            .iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect()
    };

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("dt_tuple_eq").unwrap();
        }
        let phase = if flushed { "flushed" } else { "memtable" };
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_eq \
                 WHERE (tag, ev_dt) = ('a', '2024-01-01T00:00:00Z') ORDER BY id"
            ),
            vec![1],
            "[{phase}] tuple equality space vs ISO-T Z"
        );
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_eq \
                 WHERE (tag, ev_dt) = ('b', '2024-06-15T14:30:00.5+02:00') ORDER BY id"
            ),
            vec![2],
            "[{phase}] tuple equality fractional ms vs timezone offset"
        );
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_eq \
                 WHERE (tag, ev_dt) = ('c', '2024-01-01 00:00:00.000') ORDER BY id"
            ),
            vec![3],
            "[{phase}] tuple equality epoch millis int vs ISO string"
        );
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_eq \
                 WHERE ('a', '2024-01-01T00:00:00.000Z') = (tag, ev_dt) ORDER BY id"
            ),
            vec![1],
            "[{phase}] reversed tuple equality literal tuple = column tuple"
        );
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_eq \
                 WHERE (tag, ev_dt) != ('a', '2024-01-01T00:00:00Z') ORDER BY id"
            ),
            vec![2, 3, 4],
            "[{phase}] tuple inequality != over equivalent DateTime64 instant"
        );
        assert_eq!(
            query_ids(
                "SELECT id FROM dt_tuple_eq \
                 WHERE (tag, ev_dt) IN (('a', '2024-01-01T00:00:00Z'), ('b', '2024-06-15T14:30:00.5+02:00')) \
                 ORDER BY id"
            ),
            vec![1, 2],
            "[{phase}] tuple IN literal list over equivalent DateTime64 instants"
        );
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_min_max_equal_instant_raw_text_is_identical_before_and_after_flush() {
    let dir = temp_dir("dt64_min_max_tie_raw_text");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // Four distinct string representations of the exact same instant `2026-03-08 07:30:00 UTC`.
    // Lexicographical byte order:
    //   "2026-03-08 07:30:00"       (' ' = 0x20, smallest)
    //   "2026-03-08T02:30:00-05:00" ('T', '0', '2')
    //   "2026-03-08T07:30:00+00:00" ('T', '0', '7', '+')
    //   "2026-03-08T07:30:00Z"      ('T', '0', '7', 'Z', largest)
    let expected_min = "2026-03-08 07:30:00";
    let expected_max = "2026-03-08T07:30:00Z";

    // Two tables with opposite insertion orders so memtable order differs from flushed ORDER BY.
    for (tbl, rows_sql) in [
        (
            "dt_tie_fwd",
            "(1, 1, '2026-03-08T07:30:00Z'), \
             (2, 1, '2026-03-08T07:30:00+00:00'), \
             (3, 1, '2026-03-08T02:30:00-05:00'), \
             (4, 1, '2026-03-08 07:30:00')",
        ),
        (
            "dt_tie_rev",
            "(1, 1, '2026-03-08 07:30:00'), \
             (2, 1, '2026-03-08T02:30:00-05:00'), \
             (3, 1, '2026-03-08T07:30:00+00:00'), \
             (4, 1, '2026-03-08T07:30:00Z')",
        ),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, k Int64, ts DateTime64(3)) \
             ENGINE = MergeTree ORDER BY (ts, id)"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES {rows_sql}"))
            .unwrap();
    }

    let check_raw_min_max = |tbl: &str, phase: &str| {
        for (label, sql) in [
            ("global", format!("SELECT min(ts), max(ts) FROM {tbl}")),
            (
                "grouped",
                format!("SELECT min(ts), max(ts) FROM {tbl} GROUP BY k"),
            ),
            (
                "row_fallback_minif_maxif",
                format!("SELECT minIf(ts, id > 0), maxIf(ts, id > 0) FROM {tbl}"),
            ),
        ] {
            let rows = db.query(&sql).unwrap().rows;
            assert_eq!(rows.len(), 1, "[{tbl}/{phase}/{label}] expected 1 row");
            assert_eq!(
                rows[0][0].as_str(),
                Some(expected_min),
                "[{tbl}/{phase}/{label}] raw min(ts) text must break equal-instant ties by bytes"
            );
            assert_eq!(
                rows[0][1].as_str(),
                Some(expected_max),
                "[{tbl}/{phase}/{label}] raw max(ts) text must break equal-instant ties by bytes"
            );
        }
    };

    for tbl in ["dt_tie_fwd", "dt_tie_rev"] {
        check_raw_min_max(tbl, "memtable");
        db.custom_tables().flush_table(tbl).unwrap();
        check_raw_min_max(tbl, "flushed");
        db.custom_tables().compact_table(tbl).unwrap();
        check_raw_min_max(tbl, "compacted");
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_int_min_max_equal_instant_is_identical_before_and_after_flush() {
    let dir = temp_dir("dt64_int_min_max_tie");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // In a `DateTime` (p=0) column, `1_700_000_000` (* 1e9) and `1_700_000_000_000` (overflow
    // fallback -> 4-band ms * 1e6) both normalize to 1.7e18 ns. Insert in BOTH orders and
    // verify `min(ts)` = `1_700_000_000` and `max(ts)` = `1_700_000_000_000` across memtable,
    // flushed segment (`TileAcc` / vectorized chunk loop), and compacted segment.
    for (tbl, rows_sql) in [
        (
            "dt_int_tie_a",
            "(1, 1, 1700000000), (2, 1, 1700000000000)",
        ),
        (
            "dt_int_tie_b",
            "(1, 1, 1700000000000), (2, 1, 1700000000)",
        ),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, k Int64, ts DateTime) \
             ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES {rows_sql}"))
            .unwrap();
    }

    let check = |tbl: &str, phase: &str| {
        for (label, sql) in [
            ("global", format!("SELECT min(ts), max(ts) FROM {tbl}")),
            (
                "grouped",
                format!("SELECT min(ts), max(ts) FROM {tbl} GROUP BY k"),
            ),
            (
                "filtered_tile",
                format!("SELECT min(ts), max(ts) FROM {tbl} WHERE id >= 1 GROUP BY k"),
            ),
            (
                "row_fallback",
                format!("SELECT minIf(ts, id > 0), maxIf(ts, id > 0) FROM {tbl}"),
            ),
        ] {
            let rows = db.query(&sql).unwrap().rows;
            assert_eq!(rows.len(), 1, "[{tbl}/{phase}/{label}] expected 1 row");
            assert_eq!(
                rows[0][0].as_i64(),
                Some(1_700_000_000),
                "[{tbl}/{phase}/{label}] min(ts) must deterministically pick smaller raw int"
            );
            assert_eq!(
                rows[0][1].as_i64(),
                Some(1_700_000_000_000),
                "[{tbl}/{phase}/{label}] max(ts) must deterministically pick larger raw int"
            );
        }
    };

    for tbl in ["dt_int_tie_a", "dt_int_tie_b"] {
        check(tbl, "memtable");
        db.custom_tables().flush_table(tbl).unwrap();
        check(tbl, "flushed");
        db.custom_tables().compact_table(tbl).unwrap();
        check(tbl, "compacted");
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_pre1970_and_unparseable_min_max_matches_across_permutations_and_flush() {
    let dir = temp_dir("dt64_pre1970_unparseable_min_max");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Pre-1970 + offset triple across multiple insertion permutations:
    //    C = '1969-12-31T22:00:00'        (-7200s, earliest)
    //    A = '1970-01-01T06:00:00+05:00'  (+3600s, middle)
    //    B = '1969-12-31T21:00:00-05:00'  (+7200s, latest)
    let perms_pre1970 = [
        (
            "dt_p1970_abc",
            "(1, 1, '1970-01-01T06:00:00+05:00'), \
             (2, 1, '1969-12-31T21:00:00-05:00'), \
             (3, 1, '1969-12-31T22:00:00')",
        ),
        (
            "dt_p1970_cab",
            "(1, 1, '1969-12-31T22:00:00'), \
             (2, 1, '1970-01-01T06:00:00+05:00'), \
             (3, 1, '1969-12-31T21:00:00-05:00')",
        ),
        (
            "dt_p1970_bac",
            "(1, 1, '1969-12-31T21:00:00-05:00'), \
             (2, 1, '1970-01-01T06:00:00+05:00'), \
             (3, 1, '1969-12-31T22:00:00')",
        ),
    ];

    for (tbl, rows_sql) in perms_pre1970 {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, k Int64, ts DateTime64(3)) \
             ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES {rows_sql}"))
            .unwrap();
        for phase in ["memtable", "flushed", "compacted"] {
            if phase == "flushed" {
                db.custom_tables().flush_table(tbl).unwrap();
            } else if phase == "compacted" {
                db.custom_tables().compact_table(tbl).unwrap();
            }
            for (label, sql) in [
                ("global", format!("SELECT min(ts), max(ts) FROM {tbl}")),
                (
                    "grouped",
                    format!("SELECT min(ts), max(ts) FROM {tbl} GROUP BY k"),
                ),
                (
                    "row_fallback",
                    format!("SELECT minIf(ts, id > 0), maxIf(ts, id > 0) FROM {tbl}"),
                ),
            ] {
                let rows = db.query(&sql).unwrap().rows;
                assert_eq!(rows.len(), 1);
                assert_eq!(
                    rows[0][0].as_str(),
                    Some("1969-12-31T22:00:00"),
                    "[{tbl}/{phase}/{label}] min(ts) must be earliest signed instant"
                );
                assert_eq!(
                    rows[0][1].as_str(),
                    Some("1969-12-31T21:00:00-05:00"),
                    "[{tbl}/{phase}/{label}] max(ts) must be latest signed instant"
                );
            }
        }
    }

    // 2. Adding an unparseable string (`None`) alongside the triple stays strictly order-independent
    //    across all permutations, memtable, flush, and compaction (`None < Some(_)`).
    let perms_unparseable = [
        (
            "dt_unp_1",
            "(1, 1, '1970-01-01T06:00:00+05:00'), \
             (2, 1, '1969-12-31T21:00:00-05:00'), \
             (3, 1, '1969-12-31T22:00:00'), \
             (4, 1, 'not-a-date')",
        ),
        (
            "dt_unp_2",
            "(1, 1, 'not-a-date'), \
             (2, 1, '1969-12-31T21:00:00-05:00'), \
             (3, 1, '1969-12-31T22:00:00'), \
             (4, 1, '1970-01-01T06:00:00+05:00')",
        ),
    ];

    for (tbl, rows_sql) in perms_unparseable {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, k Int64, ts DateTime64(3)) \
             ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        {
            let _legacy = trajectdb::cluster::apply_level::ApplyLevelScope::enter(
                trajectdb::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES - 1,
            );
            db.query(&format!("INSERT INTO {tbl} VALUES {rows_sql}"))
                .unwrap();
        }
        for phase in ["memtable", "flushed", "compacted"] {
            if phase == "flushed" {
                db.custom_tables().flush_table(tbl).unwrap();
            } else if phase == "compacted" {
                db.custom_tables().compact_table(tbl).unwrap();
            }
            for (label, sql) in [
                ("global", format!("SELECT min(ts), max(ts) FROM {tbl}")),
                (
                    "grouped",
                    format!("SELECT min(ts), max(ts) FROM {tbl} GROUP BY k"),
                ),
                (
                    "row_fallback",
                    format!("SELECT minIf(ts, id > 0), maxIf(ts, id > 0) FROM {tbl}"),
                ),
            ] {
                let rows = db.query(&sql).unwrap().rows;
                assert_eq!(rows.len(), 1);
                assert_eq!(
                    rows[0][0].as_str(),
                    Some("not-a-date"),
                    "[{tbl}/{phase}/{label}] unparseable string sorts before parsed instants"
                );
                assert_eq!(
                    rows[0][1].as_str(),
                    Some("1969-12-31T21:00:00-05:00"),
                    "[{tbl}/{phase}/{label}] max(ts) stays latest parsed instant"
                );
            }
        }
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_order_by_and_window_equal_instant_tie_break_is_deterministic() {
    let dir = temp_dir("dt64_order_by_tie_break");
    let db = TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap();

    // Two distinct DateTime64(3) strings representing the exact same instant (1970-01-01 01:00:00 UTC):
    // byte order: "1970-01-01 01:00:00" < "1970-01-01T06:00:00+05:00" (' ' = 0x20 < 'T' = 0x54).
    let s_lo = "1970-01-01 01:00:00";
    let s_hi = "1970-01-01T06:00:00+05:00";
    assert!(s_lo < s_hi);

    for (tbl, first, second) in [
        ("tie_str_asc_ins", s_lo, s_hi),
        ("tie_str_desc_ins", s_hi, s_lo),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, grp Int64, ts DateTime64(3)) \
             ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES (1, 1, '{first}')"))
            .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES (2, 1, '{second}')"))
            .unwrap();

        for phase in ["memtable", "flushed"] {
            if phase == "flushed" {
                db.custom_tables().flush_table(tbl).unwrap();
            }

            let asc = db
                .query(&format!("SELECT ts FROM {tbl} ORDER BY ts"))
                .unwrap()
                .rows;
            assert_eq!(
                asc.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
                vec![Some(s_lo), Some(s_hi)],
                "[{tbl}/{phase}] ORDER BY ts ASC must tie-break deterministically"
            );

            let desc = db
                .query(&format!("SELECT ts FROM {tbl} ORDER BY ts DESC"))
                .unwrap()
                .rows;
            assert_eq!(
                desc.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
                vec![Some(s_hi), Some(s_lo)],
                "[{tbl}/{phase}] ORDER BY ts DESC must reverse tie-break deterministically"
            );

            let lim_asc = db
                .query(&format!("SELECT ts FROM {tbl} ORDER BY ts LIMIT 1"))
                .unwrap()
                .rows;
            assert_eq!(
                lim_asc.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
                vec![Some(s_lo)],
                "[{tbl}/{phase}] ORDER BY ts LIMIT 1 must ignore scan order"
            );

            let lim_desc = db
                .query(&format!("SELECT ts FROM {tbl} ORDER BY ts DESC LIMIT 1"))
                .unwrap()
                .rows;
            assert_eq!(
                lim_desc.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
                vec![Some(s_hi)],
                "[{tbl}/{phase}] ORDER BY ts DESC LIMIT 1 must ignore scan order"
            );

            let agg_lim = db
                .query(&format!(
                    "SELECT ts, count() AS c FROM {tbl} GROUP BY ts ORDER BY ts LIMIT 1"
                ))
                .unwrap()
                .rows;
            assert_eq!(
                agg_lim.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
                vec![Some(s_lo)],
                "[{tbl}/{phase}] GROUP BY + ORDER BY ts LIMIT 1 must ignore scan order"
            );

            let win = db
                .query(&format!(
                    "SELECT ts, row_number() OVER (PARTITION BY grp ORDER BY ts) AS rn \
                     FROM {tbl} ORDER BY rn"
                ))
                .unwrap()
                .rows;
            assert_eq!(
                win.iter()
                    .map(|r| (r[0].as_str(), r[1].as_i64()))
                    .collect::<Vec<_>>(),
                vec![(Some(s_lo), Some(1)), (Some(s_hi), Some(2))],
                "[{tbl}/{phase}] window ORDER BY ts must tie-break deterministically"
            );
        }
    }

    // Equal-instant raw ints in DateTime (1_700_000_000 s vs 1_700_000_000_000 ms, both 1.7e18 ns)
    // must also tie-break deterministically by raw integer value under ORDER BY / LIMIT.
    for (tbl, first, second) in [
        ("tie_int_asc_ins", 1_700_000_000i64, 1_700_000_000_000i64),
        ("tie_int_desc_ins", 1_700_000_000_000i64, 1_700_000_000i64),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES (1, {first}), (2, {second})"))
            .unwrap();
        let asc = db
            .query(&format!("SELECT ts FROM {tbl} ORDER BY ts LIMIT 1"))
            .unwrap()
            .rows;
        assert_eq!(
            asc[0][0].as_i64(),
            Some(1_700_000_000),
            "[{tbl}] ORDER BY DateTime int LIMIT 1 must pick smaller raw int"
        );
        let desc = db
            .query(&format!("SELECT ts FROM {tbl} ORDER BY ts DESC LIMIT 1"))
            .unwrap()
            .rows;
        assert_eq!(
            desc[0][0].as_i64(),
            Some(1_700_000_000_000),
            "[{tbl}] ORDER BY DateTime int DESC LIMIT 1 must pick larger raw int"
        );
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_storage_topk_zonemap_pruning_and_group_by_temporal_limit() {
    let dir = temp_dir("dt64_topk_zm_gb_limit");
    let db = TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap();

    // 1. Storage row Top-K with zone-map segment pruning on declared DateTime64(3), including
    //    pre-1970 negative epoch values and multi-segment disjoint ranges.
    db.query(
        "CREATE TABLE topk_zm_segs (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    // Segment 1: pre-1970 (-86_400_000 ms = 1969-12-31T00:00:00Z)
    db.query("INSERT INTO topk_zm_segs VALUES (1, -86400000), (2, -43200000)")
        .unwrap();
    db.custom_tables().flush_table("topk_zm_segs").unwrap();
    // Segment 2: 2024
    db.query("INSERT INTO topk_zm_segs VALUES (3, 1704067200000), (4, 1704153600000)")
        .unwrap();
    db.custom_tables().flush_table("topk_zm_segs").unwrap();
    // Segment 3: 2025
    db.query("INSERT INTO topk_zm_segs VALUES (5, 1735689600000), (6, 1735776000000)")
        .unwrap();
    db.custom_tables().flush_table("topk_zm_segs").unwrap();
    // Segment 4: 2026
    db.query("INSERT INTO topk_zm_segs VALUES (7, 1767225600000), (8, 1767312000000)")
        .unwrap();
    db.custom_tables().flush_table("topk_zm_segs").unwrap();

    let desc1 = db
        .query("SELECT id, ts FROM topk_zm_segs ORDER BY ts DESC LIMIT 1")
        .unwrap()
        .rows;
    assert_eq!(desc1.len(), 1);
    assert_eq!(desc1[0][0].as_i64(), Some(8));
    let stats_desc = db.custom_tables().table_disk_stats("topk_zm_segs").unwrap();
    assert_eq!(stats_desc.segment_count, 4);
    assert!(
        stats_desc.last_scan_segments_pruned >= 3,
        "ORDER BY ts DESC LIMIT 1 must use O(k) storage Top-K with zone-map pruning, got pruned={}",
        stats_desc.last_scan_segments_pruned
    );

    let asc1 = db
        .query("SELECT id, ts FROM topk_zm_segs ORDER BY ts ASC LIMIT 1")
        .unwrap()
        .rows;
    assert_eq!(asc1.len(), 1);
    assert_eq!(asc1[0][0].as_i64(), Some(1), "pre-1970 negative epoch must sort first");
    let stats_asc = db.custom_tables().table_disk_stats("topk_zm_segs").unwrap();
    assert!(
        stats_asc.last_scan_segments_pruned >= 3,
        "ORDER BY ts ASC LIMIT 1 must prune later segments via signed zone-map bounds, got pruned={}",
        stats_asc.last_scan_segments_pruned
    );

    // Multi-segment equal-instant tie-breaking under single-key and multi-key storage Top-K
    // must match the exact prefix of the unlimited ORDER BY regardless of segment flush order.
    let s_lo = "1970-01-01 00:00:00";
    let s_mid = "1970-01-01T00:00:00Z";
    let s_hi = "1970-01-01T02:00:00+02:00";
    assert!(s_lo < s_mid && s_mid < s_hi);

    db.query(
        "CREATE TABLE topk_multi_tie (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(&format!("INSERT INTO topk_multi_tie VALUES (2, '{s_hi}'), (1, '{s_mid}')"))
        .unwrap();
    db.custom_tables().flush_table("topk_multi_tie").unwrap();
    db.query(&format!("INSERT INTO topk_multi_tie VALUES (2, '{s_lo}'), (3, '{s_lo}')"))
        .unwrap();
    db.custom_tables().flush_table("topk_multi_tie").unwrap();

    for (base_q, lim) in [
        ("SELECT id, ts FROM topk_multi_tie ORDER BY ts", 2),
        ("SELECT id, ts FROM topk_multi_tie ORDER BY ts DESC", 2),
        ("SELECT id, ts FROM topk_multi_tie ORDER BY ts, id", 2),
        ("SELECT id, ts FROM topk_multi_tie ORDER BY ts, id", 3),
        ("SELECT id, ts FROM topk_multi_tie ORDER BY ts DESC, id ASC", 2),
        ("SELECT id, ts FROM topk_multi_tie ORDER BY ts DESC, id ASC", 3),
    ] {
        let full = db.query(base_q).unwrap().rows;
        let limited = db.query(&format!("{base_q} LIMIT {lim}")).unwrap().rows;
        assert_eq!(
            limited,
            full[..lim].to_vec(),
            "storage Top-K LIMIT {lim} must match unlimited prefix for: {base_q}"
        );
    }

    // 2. GROUP BY <temporal> ORDER BY ... LIMIT must NOT truncate groups in storage by raw
    //    byte or raw integer order before instant sorting runs.
    db.query(
        "CREATE TABLE gb_dt64_str (k String, ts DateTime64(3)) ENGINE = MergeTree ORDER BY k",
    )
    .unwrap();
    // '1970-01-01 02:00:00' (02:00Z) sorts BEFORE '1970-01-01T06:00:00+05:00' (01:00Z) in bytes
    // (' ' < 'T'), but '1970-01-01T06:00:00+05:00' is an hour EARLIER in chronological instant!
    db.query(
        "INSERT INTO gb_dt64_str VALUES \
         ('late_byte_small', '1970-01-01 02:00:00'), \
         ('early_byte_large', '1970-01-01T06:00:00+05:00')",
    )
    .unwrap();

    db.query(
        "CREATE TABLE gb_dt_int (k String, ts DateTime) ENGINE = MergeTree ORDER BY k",
    )
    .unwrap();
    // 1_700_000_001 (seconds = 1.700000001e18 ns) is numerically smaller than 1_700_000_000_000
    // (millis = 1.700000000e18 ns), but 1 second LATER in chronological instant!
    db.query(
        "INSERT INTO gb_dt_int VALUES \
         ('late_int_small', 1700000001), \
         ('early_int_large', 1700000000000)",
    )
    .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("gb_dt64_str").unwrap();
            db.custom_tables().flush_table("gb_dt_int").unwrap();
        }

        // String DateTime64(3): GROUP BY ts ORDER BY ts [ASC|DESC] LIMIT 1
        let str_full_asc = db
            .query("SELECT ts, count() AS c FROM gb_dt64_str GROUP BY ts ORDER BY ts")
            .unwrap()
            .rows;
        let str_lim_asc = db
            .query("SELECT ts, count() AS c FROM gb_dt64_str GROUP BY ts ORDER BY ts LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(str_full_asc.len(), 2, "[{phase}] gb_dt64_str full ASC");
        assert_eq!(
            str_full_asc[0][0].as_str(),
            Some("1970-01-01T06:00:00+05:00"),
            "[{phase}] 01:00Z must sort before 02:00Z"
        );
        assert_eq!(
            str_lim_asc,
            str_full_asc[..1].to_vec(),
            "[{phase}] GROUP BY ts ORDER BY ts LIMIT 1 must match unlimited first row"
        );

        let str_full_desc = db
            .query("SELECT ts, count() AS c FROM gb_dt64_str GROUP BY ts ORDER BY ts DESC")
            .unwrap()
            .rows;
        let str_lim_desc = db
            .query("SELECT ts, count() AS c FROM gb_dt64_str GROUP BY ts ORDER BY ts DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            str_lim_desc,
            str_full_desc[..1].to_vec(),
            "[{phase}] GROUP BY ts ORDER BY ts DESC LIMIT 1 must match unlimited first row"
        );

        // GROUP BY k ORDER BY min(ts) LIMIT 1 and ORDER BY max(ts) DESC LIMIT 1
        let min_full = db
            .query("SELECT k, min(ts) AS m FROM gb_dt64_str GROUP BY k ORDER BY m")
            .unwrap()
            .rows;
        let min_lim = db
            .query("SELECT k, min(ts) AS m FROM gb_dt64_str GROUP BY k ORDER BY m LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(min_full[0][0].as_str(), Some("early_byte_large"));
        assert_eq!(
            min_lim,
            min_full[..1].to_vec(),
            "[{phase}] GROUP BY k ORDER BY min(ts) LIMIT 1 must match unlimited first row"
        );

        let max_full = db
            .query("SELECT k, max(ts) AS m FROM gb_dt64_str GROUP BY k ORDER BY m DESC")
            .unwrap()
            .rows;
        let max_lim = db
            .query("SELECT k, max(ts) AS m FROM gb_dt64_str GROUP BY k ORDER BY m DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(max_full[0][0].as_str(), Some("late_byte_small"));
        assert_eq!(
            max_lim,
            max_full[..1].to_vec(),
            "[{phase}] GROUP BY k ORDER BY max(ts) DESC LIMIT 1 must match unlimited first row"
        );

        // Integer DateTime: GROUP BY ts ORDER BY ts [ASC|DESC] LIMIT 1 and ORDER BY min(ts) LIMIT 1
        let int_full_asc = db
            .query("SELECT ts, count() AS c FROM gb_dt_int GROUP BY ts ORDER BY ts")
            .unwrap()
            .rows;
        let int_lim_asc = db
            .query("SELECT ts, count() AS c FROM gb_dt_int GROUP BY ts ORDER BY ts LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(int_full_asc.len(), 2, "[{phase}] gb_dt_int full ASC");
        assert_eq!(
            int_full_asc[0][0].as_i64(),
            Some(1_700_000_000_000),
            "[{phase}] 1_700_000_000_000 ms (1.7e18 ns) must sort before 1_700_000_001 s"
        );
        assert_eq!(
            int_lim_asc,
            int_full_asc[..1].to_vec(),
            "[{phase}] DateTime int GROUP BY ts ORDER BY ts LIMIT 1 must match unlimited"
        );

        let int_min_full = db
            .query("SELECT k, min(ts) AS m FROM gb_dt_int GROUP BY k ORDER BY m")
            .unwrap()
            .rows;
        let int_min_lim = db
            .query("SELECT k, min(ts) AS m FROM gb_dt_int GROUP BY k ORDER BY m LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(int_min_full[0][0].as_str(), Some("early_int_large"));
        assert_eq!(
            int_min_lim,
            int_min_full[..1].to_vec(),
            "[{phase}] DateTime int GROUP BY k ORDER BY min(ts) LIMIT 1 must match unlimited"
        );
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_storage_topk_malformed_offset_does_not_false_prune() {
    use trajectdb::cluster::apply_level::{
        ApplyLevelScope, LEVEL_DATETIME64_DML_INSTANT_COMPARE,
    };

    let dir = temp_dir("dt64_topk_malformed_offset");
    let db = TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap();

    for (idx, bad_ts) in [
        "2025-01-01 00:00:00++1",
        "2025-01-01 00:00:00++1:00",
        "2025-01-01 00:00:00+01:+5",
    ]
    .iter()
    .enumerate()
    {
        let tbl = format!("topk_bad_off_{idx}");
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();

        // Unflushed (memtable/executor) baseline: unparseable offset sorts before parsed instants.
        db.query(&format!("INSERT INTO {tbl} VALUES (1, '2024-01-01 00:00:00')"))
            .unwrap();
        {
            let _legacy = ApplyLevelScope::enter(
                trajectdb::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES - 1,
            );
            db.query(&format!("INSERT INTO {tbl} VALUES (2, '{bad_ts}')"))
                .unwrap();
        }

        let mem_asc_all = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY ts"))
            .unwrap()
            .rows;
        let mem_asc_1 = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY ts LIMIT 1"))
            .unwrap()
            .rows;
        let mem_desc_1 = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY ts DESC LIMIT 1"))
            .unwrap()
            .rows;
        assert_eq!(mem_asc_all.len(), 2);
        assert_eq!(
            mem_asc_1[0][0].as_i64(),
            Some(2),
            "unflushed ORDER BY ts LIMIT 1 for '{bad_ts}' must return unparseable row 2"
        );
        assert_eq!(mem_asc_1, mem_asc_all[..1].to_vec());
        assert_eq!(mem_desc_1[0][0].as_i64(), Some(1));

        // Now recreate in two separate flushed segments so storage Top-K zone-map pruning runs:
        // Segment A = (1, '2024-01-01 00:00:00'), Segment B = (2, bad_ts).
        let tbl_f = format!("topk_bad_off_flushed_{idx}");
        db.query(&format!(
            "CREATE TABLE {tbl_f} (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl_f} VALUES (1, '2024-01-01 00:00:00')"
        ))
        .unwrap();
        db.custom_tables().flush_table(&tbl_f).unwrap();
        {
            let _legacy = ApplyLevelScope::enter(
                trajectdb::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES - 1,
            );
            db.query(&format!("INSERT INTO {tbl_f} VALUES (2, '{bad_ts}')"))
                .unwrap();
        }
        db.custom_tables().flush_table(&tbl_f).unwrap();

        // Direct query must match memtable/executor identically.
        let disk_asc_all = db
            .query(&format!("SELECT id FROM {tbl_f} ORDER BY ts"))
            .unwrap()
            .rows;
        let disk_asc_1 = db
            .query(&format!("SELECT id FROM {tbl_f} ORDER BY ts LIMIT 1"))
            .unwrap()
            .rows;
        let disk_desc_1 = db
            .query(&format!("SELECT id FROM {tbl_f} ORDER BY ts DESC LIMIT 1"))
            .unwrap()
            .rows;
        assert_eq!(disk_asc_all, mem_asc_all);
        assert_eq!(
            disk_asc_1, mem_asc_1,
            "flushed direct ORDER BY ts LIMIT 1 must not false-prune segment with '{bad_ts}'"
        );
        assert_eq!(disk_desc_1, mem_desc_1);

        // Explicit level-2 replicated apply scope must also match memtable/executor identically.
        let _l2 = ApplyLevelScope::enter(LEVEL_DATETIME64_DML_INSTANT_COMPARE);
        let l2_asc_1 = db
            .query(&format!("SELECT id FROM {tbl_f} ORDER BY ts LIMIT 1"))
            .unwrap()
            .rows;
        let l2_desc_1 = db
            .query(&format!("SELECT id FROM {tbl_f} ORDER BY ts DESC LIMIT 1"))
            .unwrap()
            .rows;
        assert_eq!(
            l2_asc_1, mem_asc_1,
            "flushed level-2 ORDER BY ts LIMIT 1 must not false-prune segment with '{bad_ts}'"
        );
        assert_eq!(l2_desc_1, mem_desc_1);
    }

    // Compacted (`clean_deduped == true`) `CanonicalNs` segment with equal-instant strings
    // straddling the `LIMIT` boundary must still fall back and preserve exact raw tie-break order.
    let s_lo = "2025-09-23 00:31:00";
    let s_mid = "2025-09-23T00:31:00Z";
    let s_hi = "2025-09-23T02:31:00+02:00";
    assert!(s_lo < s_mid && s_mid < s_hi);
    db.query(
        "CREATE TABLE topk_compacted_tie (svc String, ts DateTime64(9)) \
         ENGINE = MergeTree ORDER BY (svc, ts)",
    )
    .unwrap();
    // Insert `s_hi` BEFORE `s_mid` BEFORE `s_lo` so compaction (which sorts by instant only)
    // places `s_hi` earlier in physical segment order than `s_lo`!
    db.query(&format!(
        "INSERT INTO topk_compacted_tie VALUES \
         ('cart', '2025-09-23 00:30:00'), \
         ('cart', '{s_hi}'), \
         ('cart', '{s_mid}'), \
         ('cart', '{s_lo}'), \
         ('cart', '2025-09-23 00:32:00')"
    ))
    .unwrap();
    db.custom_tables()
        .compact_table("topk_compacted_tie")
        .unwrap();

    for (base_q, lim) in [
        (
            "SELECT ts FROM topk_compacted_tie WHERE svc = 'cart' ORDER BY ts DESC",
            2,
        ),
        (
            "SELECT ts FROM topk_compacted_tie WHERE svc = 'cart' ORDER BY ts ASC",
            2,
        ),
    ] {
        let full = db.query(base_q).unwrap().rows;
        let limited = db.query(&format!("{base_q} LIMIT {lim}")).unwrap().rows;
        assert_eq!(
            limited,
            full[..lim].to_vec(),
            "compacted CanonicalNs sorted-tail boundary tie must match unlimited prefix: {base_q}"
        );
    }
    let desc2 = db
        .query("SELECT ts FROM topk_compacted_tie WHERE svc = 'cart' ORDER BY ts DESC LIMIT 2")
        .unwrap()
        .rows;
    assert_eq!(desc2[1][0].as_str(), Some(s_hi));
    let asc2 = db
        .query("SELECT ts FROM topk_compacted_tie WHERE svc = 'cart' ORDER BY ts ASC LIMIT 2")
        .unwrap()
        .rows;
    assert_eq!(asc2[1][0].as_str(), Some(s_lo));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datetime64_fractional_unix_seconds_values_json_and_copy_parity() {
    let dir = DirGuard(temp_dir("dt64_frac_secs"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let http = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();

    for (tbl, prec, whole_tick_f) in [
        ("dt_p3", 3u8, "1704067200500.0"),
        ("dt_p6", 6u8, "1704067200500000.0"),
        ("dt_p9", 9u8, "1704067200500000000.0"),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, ts DateTime64({prec})) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        // Fractional float, decimal string, ISO positive control, exact-second `.0` float,
        // and whole-tick float control.
        db.query(&format!(
            "INSERT INTO {tbl} VALUES \
             (1, 1704067200.5), \
             (2, '1704067200.5'), \
             (3, '2024-01-01 00:00:00.500'), \
             (4, {whole_tick_f}), \
             (8, 1704067200.0)"
        ))
        .unwrap();

        // JSONEachRow fractional Unix seconds (Python time.time() style).
        let (st, body) = send_http(
            &http.addr,
            &format!("/?query=INSERT%20INTO%20{tbl}%20FORMAT%20JSONEachRow"),
            Some("application/json"),
            "{\"id\":5,\"ts\":1704067200.5}\n",
        );
        assert_eq!(st, 200, "{tbl} JSONEachRow insert failed: {body}");

        // COPY CSV with both `.0` and `.5` fractional Unix seconds.
        let export_dir = dir.0.join("exports");
        std::fs::create_dir_all(&export_dir).unwrap();
        let csv_path = export_dir.join(format!("{tbl}.csv"));
        std::fs::write(&csv_path, "id,ts\n6,1704067200.0\n7,1704067200.5\n").unwrap();
        db.query(&format!(
            "COPY {tbl} FROM '{}' FORMAT CSV",
            csv_path.display()
        ))
        .unwrap();

        for phase in ["memtable", "flushed"] {
            if phase == "flushed" {
                db.custom_tables().flush_table(tbl).unwrap();
            }
            let rows = db
                .query(&format!(
                    "SELECT id, toYear(ts), toUnixTimestamp(ts), ts = '2024-01-01 00:00:00.500' \
                     FROM {tbl} WHERE ts >= '2024-01-01 00:00:00' ORDER BY id"
                ))
                .unwrap()
                .rows;
            let ids: Vec<i64> = rows.iter().filter_map(|r| r[0].as_i64()).collect();
            assert_eq!(
                ids,
                vec![1, 2, 3, 4, 5, 6, 7, 8],
                "{tbl} [{phase}]: every 2024 row (including exact-second float 1704067200.0) must satisfy ts >= 2024-01-01"
            );
            for r in &rows {
                let id = r[0].as_i64().unwrap();
                assert_eq!(r[1].as_i64(), Some(2024), "{tbl} [{phase}] id={id} toYear");
                assert_eq!(
                    r[2].as_i64(),
                    Some(1_704_067_200),
                    "{tbl} [{phase}] id={id} toUnixTimestamp"
                );
                let expect_half = id != 6 && id != 8;
                assert_eq!(
                    json_cell_bool(&r[3]),
                    expect_half,
                    "{tbl} [{phase}] id={id} half-second equality"
                );
            }
        }
    }

    // Coercion edge cases:
    // (a) Millisecond-magnitude fractional float (`>= 1e10`) must NOT multiply by 10^3 into year 56,000.
    // (b) Float and decimal-string inputs must agree on half-away-from-zero rounding.
    // (c) Apply level 2 preserves prior-release truncation/string behavior while level 3 scales and validates.
    db.query("CREATE TABLE dt_edge (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO dt_edge VALUES \
         (1, 1704067200.5559), \
         (2, '1704067200.5559'), \
         (3, 1704067200.9999), \
         (4, '1704067200.9999'), \
         (5, 1704067200500.5)",
    )
    .unwrap();
    let edge_rows = db
        .query("SELECT id, toUnixTimestamp64Milli(ts), toYear(ts) FROM dt_edge ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(edge_rows[0][1].as_i64(), Some(1_704_067_200_556));
    assert_eq!(edge_rows[1][1].as_i64(), Some(1_704_067_200_556));
    assert_eq!(edge_rows[2][1].as_i64(), Some(1_704_067_201_000));
    assert_eq!(edge_rows[3][1].as_i64(), Some(1_704_067_201_000));
    assert_eq!(edge_rows[4][1].as_i64(), Some(1_704_067_200_500));
    assert_eq!(edge_rows[4][2].as_i64(), Some(2024));

    db.query("CREATE TABLE dt_lvl9 (id Int64, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        // At level 2, 9223372037.5 truncates to raw ticks (fits i64) and is accepted just like v1.13.2.
        db.query("INSERT INTO dt_lvl9 VALUES (1, 9223372037.5)")
            .unwrap();
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        // At level 3, 9223372037.5 Unix seconds overflows signed 64-bit ns and is rejected.
        let err = db.query("INSERT INTO dt_lvl9 VALUES (2, 9223372037.5)");
        assert!(
            matches!(err, Err(trajectdb::error::DbError::InvalidArgument(_))),
            "level-3 DateTime64(9) must reject overflowing fractional Unix seconds, got {err:?}"
        );
    }

    http.stop();
}

#[test]
fn columnar_datetime64_group_by_and_extract_honors_declared_precision() {
    let dir = DirGuard(temp_dir("dt64_gb_prec"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. DateTime64(6) integer ticks (2026-01-01 00:00:00 and 01:00:00 UTC in microseconds).
    db.query("CREATE TABLE dt6_grp (grp String, ts DateTime64(6)) ENGINE = MergeTree ORDER BY grp")
        .unwrap();
    db.query("INSERT INTO dt6_grp VALUES ('a', 1767225600000000), ('b', 1767229200000000)")
        .unwrap();

    // 2. DateTime64(6) string-stored numeric tick segment (e.g. mixed ISO + numeric tick string).
    db.query("CREATE TABLE dt6_str (id Int64, ts DateTime64(6)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            "dt6_str",
            2,
            vec![
                (
                    "id".to_string(),
                    trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                        values: vec![1, 2],
                        null_bm: None,
                    },
                ),
                (
                    "ts".to_string(),
                    trajectdb::storage::custom_tables::BulkColumnInput::Str {
                        values: vec![
                            "2026-01-01 00:00:00".to_string(),
                            "1767225600000000".to_string(),
                        ],
                        null_bm: None,
                    },
                ),
            ],
        )
        .unwrap();

    // 3. Date column with integer day epoch (day 20000 = 2024-10-04 00:00:00 UTC -> hour 0).
    db.query("CREATE TABLE d_days (id Int64, d Date) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO d_days VALUES (1, 20000)").unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("dt6_grp").unwrap();
            db.custom_tables().flush_table("d_days").unwrap();
        }
        // Positive control: plain row-path evaluation.
        let plain_grp = db
            .query("SELECT grp, toHour(ts) FROM dt6_grp ORDER BY grp")
            .unwrap()
            .rows;
        assert_eq!(
            plain_grp,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(0)],
                vec![JsonValue::String("b".into()), JsonValue::Int(1)],
            ],
            "[{phase}] plain SELECT toHour(ts)"
        );

        let gb_str_hour = db
            .query("SELECT grp, toHour(ts), count() FROM dt6_grp GROUP BY grp, toHour(ts) ORDER BY grp")
            .unwrap()
            .rows;
        assert_eq!(
            gb_str_hour,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(0), JsonValue::Int(1)],
                vec![JsonValue::String("b".into()), JsonValue::Int(1), JsonValue::Int(1)],
            ],
            "[{phase}] GROUP BY grp, toHour(ts) on DateTime64(6)"
        );

        let gb_str_min = db
            .query("SELECT toStartOfMinute(ts), count() FROM dt6_str GROUP BY toStartOfMinute(ts)")
            .unwrap()
            .rows;
        assert_eq!(
            gb_str_min,
            vec![vec![
                JsonValue::Int(1_767_225_600_000_000_000),
                JsonValue::Int(2),
            ]],
            "[{phase}] GROUP BY toStartOfMinute(ts) on string-encoded DateTime64(6)"
        );

        let gb_str_hr = db
            .query("SELECT toHour(ts), count() FROM dt6_str GROUP BY toHour(ts)")
            .unwrap()
            .rows;
        assert_eq!(
            gb_str_hr,
            vec![vec![JsonValue::Int(0), JsonValue::Int(2)]],
            "[{phase}] GROUP BY toHour(ts) on string-encoded DateTime64(6)"
        );

        // Date(days) GROUP BY must match plain SELECT toStartOfMinute(d) / toHour(d).
        let plain_d = db
            .query("SELECT toStartOfMinute(d), toHour(d) FROM d_days")
            .unwrap()
            .rows;
        assert_eq!(
            plain_d,
            vec![vec![
                JsonValue::Int(20_000i64 * 86_400_000_000_000),
                JsonValue::Int(0),
            ]],
            "[{phase}] plain SELECT on Date(days)"
        );
        let gb_d_min = db
            .query("SELECT toStartOfMinute(d), count() FROM d_days GROUP BY toStartOfMinute(d)")
            .unwrap()
            .rows;
        assert_eq!(
            gb_d_min,
            vec![vec![
                JsonValue::Int(20_000i64 * 86_400_000_000_000),
                JsonValue::Int(1),
            ]],
            "[{phase}] GROUP BY toStartOfMinute(d) on Date(days)"
        );
        let gb_d_hr = db
            .query("SELECT toHour(d), count() FROM d_days GROUP BY toHour(d)")
            .unwrap()
            .rows;
        assert_eq!(
            gb_d_hr,
            vec![vec![JsonValue::Int(0), JsonValue::Int(1)]],
            "[{phase}] GROUP BY toHour(d) on Date(days)"
        );
    }

    // String-stored timezone offsets, 10-byte YYYY-MM-DD dates, and decimal epoch strings in
    // columnar `GROUP BY toHour(ts)` (validates `is_valid_utc_sec_tail` and fallbacks).
    db.query("CREATE TABLE dt_str_hr_edge (id Int64, ts String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            "dt_str_hr_edge",
            3,
            vec![
                (
                    "id".to_string(),
                    trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                        values: vec![1, 2, 3],
                        null_bm: None,
                    },
                ),
                (
                    "ts".to_string(),
                    trajectdb::storage::custom_tables::BulkColumnInput::Str {
                        values: vec![
                            "2026-01-01T02:00:00-05:00".to_string(), // UTC 07:00
                            "2024-10-04".to_string(),                // UTC 00:00
                            "1704070800.5".to_string(),              // 2024-01-01 01:00:00.5 UTC -> hour 1
                        ],
                        null_bm: None,
                    },
                ),
            ],
        )
        .unwrap();
    let edge_hr = db
        .query("SELECT toHour(ts), count() FROM dt_str_hr_edge GROUP BY toHour(ts) ORDER BY toHour(ts)")
        .unwrap()
        .rows;
    assert_eq!(
        edge_hr,
        vec![
            vec![JsonValue::Int(0), JsonValue::Int(1)],
            vec![JsonValue::Int(1), JsonValue::Int(1)],
            vec![JsonValue::Int(7), JsonValue::Int(1)],
        ],
        "columnar toHour(ts) must handle 10-byte Date, decimal epoch string, and timezone offset"
    );

    // Level-2 vs level-3 determinism for Date(days) columnar GROUP BY toHour(d):
    // Day 20000 interpreted as untyped epoch seconds gives hour 5 (`20000 % 86400 / 3600 == 5`)
    // at level 2 (matching v1.13.2), and hour 0 (DateDays) at level 3.
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let l2_d_hr = db
            .query("SELECT toHour(d), count() FROM d_days GROUP BY toHour(d)")
            .unwrap()
            .rows;
        assert_eq!(
            l2_d_hr,
            vec![vec![JsonValue::Int(5), JsonValue::Int(1)]],
            "level-2 apply must preserve pre-level-3 Auto scaling on Date(days) columnar GROUP BY"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let l3_d_hr = db
            .query("SELECT toHour(d), count() FROM d_days GROUP BY toHour(d)")
            .unwrap()
            .rows;
        assert_eq!(
            l3_d_hr,
            vec![vec![JsonValue::Int(0), JsonValue::Int(1)]],
            "level-3 apply must use DateDays scaling on Date(days) columnar GROUP BY"
        );
    }
}


#[test]
fn datetime64_level1_and_migration_preserve_declared_precision() {
    let dir = DirGuard(temp_dir("dt64_l1_mig_prec"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 2026-01-01 00:00:00 UTC and 2026-01-01 01:00:00 UTC in microseconds (DateTime64(6)).
    db.query("CREATE TABLE dt6_prec_l1 (id Int64, ts DateTime64(6)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO dt6_prec_l1 VALUES (1, 1767225600000000), (2, 1767229200000000)")
        .unwrap();
    db.custom_tables().flush_table("dt6_prec_l1").unwrap();

    // Level-1 apply must preserve declared DateTime64(6) precision in columnar GROUP BY
    // (1767225600000000 us -> hour 0 and 1767229200000000 us -> hour 1, identical to v1.13.2).
    {
        let _l1 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
        let l1_hr = db
            .query("SELECT toHour(ts), count() FROM dt6_prec_l1 GROUP BY toHour(ts) ORDER BY toHour(ts)")
            .unwrap()
            .rows;
        assert_eq!(
            l1_hr,
            vec![
                vec![JsonValue::Int(0), JsonValue::Int(1)],
                vec![JsonValue::Int(1), JsonValue::Int(1)],
            ],
            "level-1 apply must preserve declared DateTime64(6) precision in columnar GROUP BY"
        );
    }

    // Single-server migration (query_in_session_replicated_apply) must also preserve declared
    // DateTime64(6) precision.
    let mig_hr = db
        .query_in_session_replicated_apply(
            "SELECT toHour(ts), count() FROM dt6_prec_l1 GROUP BY toHour(ts) ORDER BY toHour(ts)",
            None,
            "mig_dt6_prec",
        )
        .unwrap()
        .rows;
    assert_eq!(
        mig_hr,
        vec![
            vec![JsonValue::Int(0), JsonValue::Int(1)],
            vec![JsonValue::Int(1), JsonValue::Int(1)],
        ],
        "migrations must preserve declared DateTime64(6) precision in columnar GROUP BY"
    );
}

#[test]
fn datetime64_whole_and_fractional_float_select_update_delete_parity() {
    let dir = DirGuard(temp_dir("dt64_float_pred_dml"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    for phase in ["memtable", "flushed"] {
        let tbl = format!("dt3_pred_{phase}");
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, ts DateTime64(3), tag String) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES              (1, 1704067200.0, 'whole_sec_float'),              (2, 1704067200.5, 'half_sec_float'),              (3, 1704067200.123, 'ms_float'),              (4, -0.5, 'neg_half_float'),              (5, 1704067200, 'raw_int_ticks')"
        ))
        .unwrap();
        if phase == "flushed" {
            db.custom_tables().flush_table(&tbl).unwrap();
        }

        // Exact SELECT matches for whole-second float, fractional float, non-dyadic ms float,
        // negative fractional float, decimal epoch string, and raw integer ticks.
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} WHERE ts = 1704067200.0")).unwrap().rows,
            vec![vec![JsonValue::Int(1)]],
            "[{phase}] WHERE ts = 1704067200.0 must match inserted 1704067200.0"
        );
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} WHERE ts = 1704067200.5")).unwrap().rows,
            vec![vec![JsonValue::Int(2)]],
            "[{phase}] WHERE ts = 1704067200.5 must match inserted 1704067200.5"
        );
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} WHERE ts = 1704067200.123")).unwrap().rows,
            vec![vec![JsonValue::Int(3)]],
            "[{phase}] WHERE ts = 1704067200.123 must match inserted 1704067200.123"
        );
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} WHERE ts = -0.5")).unwrap().rows,
            vec![vec![JsonValue::Int(4)]],
            "[{phase}] WHERE ts = -0.5 must match inserted -0.5"
        );
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} WHERE ts = 1704067200")).unwrap().rows,
            vec![vec![JsonValue::Int(5)]],
            "[{phase}] WHERE ts = 1704067200 (integer) must match raw integer ticks"
        );
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} WHERE ts = '1704067200.0'")).unwrap().rows,
            vec![vec![JsonValue::Int(1)]],
            "[{phase}] WHERE ts = '1704067200.0' must match inserted 1704067200.0"
        );

        // UPDATE and DELETE with `WHERE ts = 1704067200.0` must find and mutate row 1.
        db.query(&format!(
            "UPDATE {tbl} SET tag = 'updated' WHERE ts = 1704067200.0"
        ))
        .unwrap();
        assert_eq!(
            db.query(&format!("SELECT tag FROM {tbl} WHERE id = 1")).unwrap().rows,
            vec![vec![JsonValue::String("updated".into())]],
            "[{phase}] UPDATE WHERE ts = 1704067200.0 must update row 1"
        );

        db.query(&format!("DELETE FROM {tbl} WHERE ts = 1704067200.0"))
            .unwrap();
        let remaining: Vec<i64> = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY id"))
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(
            remaining,
            vec![2, 3, 4, 5],
            "[{phase}] DELETE WHERE ts = 1704067200.0 must delete only row 1"
        );
    }

    // Level-2 parity: under apply level 2, INSERT 1704067200.0 stores raw ticks (1704067200) and
    // WHERE ts = 1704067200.0 matches that raw-tick row identically to v1.13.2.
    db.query("CREATE TABLE dt3_l2_par (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        db.query("INSERT INTO dt3_l2_par VALUES (1, 1704067200.0)")
            .unwrap();
        assert_eq!(
            db.query("SELECT id FROM dt3_l2_par WHERE ts = 1704067200.0").unwrap().rows,
            vec![vec![JsonValue::Int(1)]],
            "level-2 apply must preserve v1.13.2 raw-tick parity on INSERT and WHERE"
        );
    }
}
