//! E2E verification for TRA-123:
//! ClickHouse functions `toYear`, `toMonth`, `toDayOfMonth`, `toDayOfWeek`,
//! `toStartOfYear`, `toStartOfQuarter`, `exp`, `log` (natural log), `log2`,
//! `dateAdd`/`date_add`, and `toTypeName` on single-node `db.query`, live HTTP `:4318`,
//! and Native TCP `:9000`, plus a function-inventory guard across ClickHouse benchmark
//! and query-builder function names.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::clickhouse_tcp::{
    decode_http_native_blocks, encode_http_native_block_with_hints, read_ch_string, read_varint,
    spawn_clickhouse_tcp_server, write_ch_string, write_varint, RowMap,
};
use trajectdb::server::http::spawn_server;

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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra123_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_sql(addr: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let escaped = sql.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!(r#"{{"query":"{escaped}"}}"#);
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body_out = raw
        .split_once("\r\n\r\n")
        .map(|x| x.1)
        .unwrap_or("")
        .to_string();
    (status, body_out)
}

/// ClickHouse HTTP interface: `POST /` with the SQL as the body. Returns the status and the
/// response body, de-chunked when the server uses chunked transfer encoding.
fn ch_http_post(addr: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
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

/// Send a single SQL query over ClickHouse Native TCP and verify it finishes without a ServerException.
fn ch_tcp_query_succeeds(addr: std::net::SocketAddr, sql: &str) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Client Hello (packet 0), rev=54405 (modern ClientInfo, no extra patch/otel fields)
    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap(); // Client::Hello
    write_ch_string(&mut hello, "trajectdb-test").unwrap();
    write_varint(&mut hello, 24).unwrap(); // major
    write_varint(&mut hello, 1).unwrap(); // minor
    write_varint(&mut hello, 54405).unwrap(); // protocol revision
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    stream.write_all(&hello).unwrap();

    // Read Server Hello (packet 0)
    let pkt = read_varint(&mut stream).unwrap();
    assert_eq!(pkt, 0, "expected ServerHello packet 0, got {pkt}");
    let _srv_name = read_ch_string(&mut stream, 4096).unwrap();
    let _major = read_varint(&mut stream).unwrap();
    let _minor = read_varint(&mut stream).unwrap();
    let _rev = read_varint(&mut stream).unwrap();
    let _tz = read_ch_string(&mut stream, 4096).unwrap();
    let _disp = read_ch_string(&mut stream, 4096).unwrap();

    // Client Query (packet 1)
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap(); // Client::Query
    write_ch_string(&mut q, "q1").unwrap(); // query_id
    q.push(0); // ClientInfo: query_kind = 0 (no client info body)
    // Settings (empty terminator)
    write_ch_string(&mut q, "").unwrap();
    // Stage = Complete (2), Compression = Disabled (0)
    write_varint(&mut q, 2).unwrap();
    write_varint(&mut q, 0).unwrap();
    // SQL body
    write_ch_string(&mut q, sql).unwrap();
    // Empty Data block (packet 2)
    write_varint(&mut q, 2).unwrap();
    write_ch_string(&mut q, "").unwrap();
    // BlockInfo: end marker 0
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap(); // 0 cols
    write_varint(&mut q, 0).unwrap(); // 0 rows
    stream.write_all(&q).unwrap();

    // Read response packets until EndOfStream (5) or Exception (2)
    loop {
        let ptype = read_varint(&mut stream).unwrap();
        match ptype {
            2 => {
                let code = {
                    let mut b = [0u8; 4];
                    stream.read_exact(&mut b).unwrap();
                    i32::from_le_bytes(b)
                };
                let name = read_ch_string(&mut stream, 4096).unwrap();
                let msg = read_ch_string(&mut stream, 4096).unwrap();
                panic!("Native TCP ServerException for `{sql}`: code={code} {name}: {msg}");
            }
            5 => break, // EndOfStream
            1 | 6 | 7 => {
                // Data (1), ProfileInfo (6), Totals (7) — read and skip cleanly via raw drain check
                // For simple queries, Data block precedes EndOfStream; break on seeing Data + no Exception
                // by continuing to read only if we got Progress (3).
                if ptype == 1 {
                    // Server sent a Data block (query succeeded without unknown-function error!)
                    break;
                }
            }
            3 => {
                // Progress: rows, bytes, total_rows
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
            }
            other => panic!("unexpected CH TCP packet {other} for `{sql}`"),
        }
    }
}

#[test]
fn tra123_clickhouse_functions_http_tcp_and_inventory() {
    let g = DirGuard(temp_dir("ch_funcs"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Repro 1: date parts & truncations
    let r1 = db
        .query(
            "SELECT toYear(d), toMonth(d), toDayOfMonth(d), toDayOfWeek(d), \
                    formatDateTime(toStartOfYear(d), '%F'), \
                    formatDateTime(toStartOfQuarter(d), '%F') \
             FROM (SELECT toDate('2024-11-17') AS d)",
        )
        .unwrap();
    assert_eq!(r1.rows[0][0].as_i64(), Some(2024));
    assert_eq!(r1.rows[0][1].as_i64(), Some(11));
    assert_eq!(r1.rows[0][2].as_i64(), Some(17));
    assert_eq!(r1.rows[0][3].as_i64(), Some(7)); // Sunday = 7
    assert_eq!(r1.rows[0][4].as_str(), Some("2024-01-01"));
    assert_eq!(r1.rows[0][5].as_str(), Some("2024-10-01"));

    // Repro 2-6: exp, log (natural), log2, dateAdd with unquoted unit keyword, toTypeName
    let r2 = db
        .query(
            "SELECT round(exp(1), 6), round(log(100), 6), log2(8), \
                    formatDateTime(dateAdd(day, 1, toDate('2024-11-17')), '%F'), \
                    toTypeName(1), toTypeName('abc'), toTypeName(1.5)",
        )
        .unwrap();
    assert!((r2.rows[0][0].as_f64().unwrap() - std::f64::consts::E).abs() < 1e-6);
    assert_eq!(r2.rows[0][1].as_f64(), Some(4.60517));
    assert_eq!(r2.rows[0][2].as_f64(), Some(3.0));
    assert_eq!(r2.rows[0][3].as_str(), Some("2024-11-18"));
    assert_eq!(r2.rows[0][4].as_str(), Some("UInt8"));
    assert_eq!(r2.rows[0][5].as_str(), Some("String"));
    assert_eq!(r2.rows[0][6].as_str(), Some("Float64"));

    // Exact ClickHouse toTypeName semantics for Date, UInt32 literals, and declared columns.
    let r_types = db
        .query(
            "SELECT toTypeName(toDate('2024-11-17')), toTypeName(70000), \
                    toTypeName(toStartOfYear(toDate('2024-11-17'))), \
                    toTypeName(dateAdd(day, 1, toDate('2024-11-17')))",
        )
        .unwrap();
    assert_eq!(r_types.rows[0][0].as_str(), Some("Date"));
    assert_eq!(r_types.rows[0][1].as_str(), Some("UInt32"));
    assert_eq!(r_types.rows[0][2].as_str(), Some("Date"));
    assert_eq!(r_types.rows[0][3].as_str(), Some("Date"));

    // Verify all 6 repro statements over HTTP /api/v1/query AND ClickHouse Native TCP
    let repro_sqls = [
        "SELECT toYear(d), toMonth(d), toDayOfMonth(d), toDayOfWeek(d), toStartOfYear(d), toStartOfQuarter(d) FROM (SELECT toDate('2024-11-17') AS d)",
        "SELECT round(exp(1), 6)",
        "SELECT round(log(100), 6)",
        "SELECT log2(8)",
        "SELECT dateAdd(day, 1, toDate('2024-11-17'))",
        "SELECT toTypeName(1)",
    ];
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    for sql in repro_sqls {
        let (st, body) = http_sql(&http_srv.addr, sql);
        assert_eq!(st, 200, "HTTP failed for `{sql}`: {body}");
        let parsed = trajectdb::codec::json::parse(&body).unwrap();
        let rows = parsed.get("rows").and_then(|v| v.as_array()).unwrap();
        assert_eq!(rows.len(), 1, "HTTP expected 1 row for `{sql}`: {body}");
        assert!(!matches!(rows[0], JsonValue::Null));

        ch_tcp_query_succeeds(tcp_srv.addr(), sql);
    }

    // Function-inventory guard: every scalar function used in ClickBench / JSONBench / FutureAGI
    // query builders must be recognized by the shipped executor (never "unknown SQL function").
    let inventory_queries = [
        "SELECT toYear(0), toMonth(0), toDayOfMonth(0), toDayOfWeek(0), toHour(0), toMinute(0), toSecond(0)",
        "SELECT toStartOfYear(0), toStartOfQuarter(0), toStartOfMonth(0), toStartOfWeek(0), toMonday(0), toStartOfDay(0), toStartOfHour(0), toStartOfMinute(0)",
        "SELECT exp(1), ln(1), log(1), log2(2), log10(10), sqrt(4), abs(-1), round(1.5, 0), floor(1.5), ceil(1.5)",
        "SELECT dateAdd(day, 1, 0), date_add('month', 1, 0), dateDiff('day', 0, 86400000000000), toTypeName(1)",
        "SELECT lowerUTF8('A'), upperUTF8('a'), substringUTF8('abc', 1, 2), positionCaseInsensitiveUTF8('abc', 'b'), length('abc')",
        "SELECT ifNull(NULL, 1), coalesce(NULL, 1), multiIf(1 = 1, 'a', 'b'), toString(1), toInt64('1'), toFloat64('1.5')",
    ];
    for q in inventory_queries {
        db.query(q)
            .unwrap_or_else(|e| panic!("inventory query failed: `{q}` -> {e}"));
    }
}

/// ClickHouse returns `Date`, not `DateTime64`, for `toDate`, `toStartOfYear`, `toStartOfQuarter`
/// and for `dateAdd` with a whole-day unit on a `Date`; a sub-day unit gives a timestamp. Check the
/// declared ClickHouse result types and that the Native block carries `Date` (UInt16 day numbers).
#[test]
fn tra123_date_returning_functions_are_typed_date() {
    const DAY_NS: i64 = 86_400_000_000_000;
    let g = DirGuard(temp_dir("date_types"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    let sql = "SELECT toYear(d) AS y, toStartOfYear(d) AS soy, toStartOfQuarter(d) AS soq, d, \
                      dateAdd(day, 1, d) AS plus_day, dateAdd('hour', 1, d) AS plus_hour, \
                      date_add('month', 1, d) AS plus_month \
               FROM (SELECT toDate('2024-11-17') AS d)";
    let res = db.query(sql).unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.columns.len(), 7);
    let types = res.clickhouse_column_types(Some(sql));
    assert_eq!(types.len(), 7, "types: {types:?}");
    assert_eq!(types[1], "Date", "toStartOfYear must be typed Date: {types:?}");
    assert_eq!(types[2], "Date", "toStartOfQuarter must be typed Date: {types:?}");
    assert_eq!(types[3], "Date", "toDate must be typed Date: {types:?}");
    assert_eq!(types[4], "Date", "dateAdd(day, n, Date) must stay Date: {types:?}");
    assert_eq!(
        types[5], "DateTime64(9)",
        "dateAdd('hour', n, Date) is a timestamp: {types:?}"
    );
    assert_eq!(types[6], "Date", "date_add('month', n, Date) must stay Date: {types:?}");

    // 2024-01-01 = day 19723, 2024-10-01 = 19997, 2024-11-17 = 20044, 2024-11-18 = 20045,
    // 2024-12-17 = 20074 (days since 1970-01-01).
    let row = &res.rows[0];
    assert_eq!(row[1].as_i64(), Some(19_723 * DAY_NS));
    assert_eq!(row[2].as_i64(), Some(19_997 * DAY_NS));
    assert_eq!(row[3].as_i64(), Some(20_044 * DAY_NS));
    assert_eq!(row[4].as_i64(), Some(20_045 * DAY_NS));
    assert_eq!(row[6].as_i64(), Some(20_074 * DAY_NS));

    // Native encoding of the Date columns: `Date` descriptors (never `DateTime64`) and day values
    // that decode back to the same calendar days.
    let date_idx = [1usize, 2, 3, 4, 6];
    let cols: Vec<String> = date_idx.iter().map(|&i| res.columns[i].clone()).collect();
    let hints: Vec<String> = date_idx.iter().map(|&i| types[i].clone()).collect();
    let mut rm = RowMap::new();
    for &i in &date_idx {
        rm.insert(res.columns[i].clone(), row[i].clone());
    }
    let bytes = encode_http_native_block_with_hints(&cols, &[rm], &hints);
    assert!(
        bytes.windows(5).any(|w| w == b"\x04Date"),
        "Native block must declare Date columns"
    );
    assert!(
        !bytes.windows(10).any(|w| w == b"DateTime64"),
        "Native block must not declare DateTime64 for Date-returning functions"
    );
    let (dec_cols, dec_rows) = decode_http_native_blocks(&bytes).unwrap();
    assert_eq!(dec_cols, cols);
    assert_eq!(dec_rows.len(), 1);
    for &i in &date_idx {
        assert_eq!(
            dec_rows[0].get(&res.columns[i]).and_then(|v| v.as_i64()),
            row[i].as_i64(),
            "Native Date round trip changed column {}",
            res.columns[i]
        );
    }
}

/// The six repro statements return the ticket's values over the wire: ClickHouse Native TCP
/// through a real server and `clickhouse_driver` (values and `Date` column types), and
/// ClickHouse HTTP `POST /` (the default `TabSeparated` text).
#[test]
fn tra123_repro_values_over_native_tcp_and_clickhouse_http() {
    let g = DirGuard(temp_dir("wire_values"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

    // HTTP text formats print the Date cells (toStartOfYear, toStartOfQuarter, dateAdd with a day
    // unit) as calendar dates, as ClickHouse does; every cell is the ClickHouse value.
    for (sql, expected) in [
        (
            "SELECT toYear(d), toMonth(d), toDayOfMonth(d), toDayOfWeek(d), toStartOfYear(d), \
             toStartOfQuarter(d) FROM (SELECT toDate('2024-11-17') AS d)",
            "2024\t11\t17\t7\t2024-01-01\t2024-10-01",
        ),
        ("SELECT round(exp(1), 6)", "2.718282"),
        ("SELECT round(log(100), 6)", "4.60517"),
        ("SELECT log2(8)", "3"),
        ("SELECT dateAdd(day, 1, toDate('2024-11-17'))", "2024-11-18"),
        ("SELECT toTypeName(1)", "UInt8"),
    ] {
        let (st, body) = ch_http_post(&http_srv.addr, sql);
        assert_eq!(st, 200, "POST / failed for `{sql}`: {body}");
        assert_eq!(body.trim_end_matches('\n'), expected, "POST / `{sql}`");
    }

    let port = tcp_srv.addr().port();
    let py_script = format!(
        r#"
from datetime import date
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={port})
try:
    rows, cols = c.execute(
        "SELECT toYear(d), toMonth(d), toDayOfMonth(d), toDayOfWeek(d), toStartOfYear(d), "
        "toStartOfQuarter(d) FROM (SELECT toDate('2024-11-17') AS d)",
        with_column_types=True,
    )
    assert rows == [(2024, 11, 17, 7, date(2024, 1, 1), date(2024, 10, 1))], repr(rows)
    assert [t for _, t in cols][4:] == ['Date', 'Date'], repr(cols)
    rows = c.execute('SELECT round(exp(1), 6)')
    assert abs(rows[0][0] - 2.718282) < 1e-9, repr(rows)
    rows = c.execute('SELECT round(log(100), 6)')
    assert abs(rows[0][0] - 4.60517) < 1e-9, repr(rows)
    rows = c.execute('SELECT log2(8)')
    assert rows[0][0] == 3, repr(rows)
    rows, cols = c.execute("SELECT dateAdd(day, 1, toDate('2024-11-17'))", with_column_types=True)
    assert rows == [(date(2024, 11, 18),)], repr(rows)
    assert cols[0][1] == 'Date', repr(cols)
    rows = c.execute('SELECT toTypeName(1)')
    assert rows == [('UInt8',)], repr(rows)
finally:
    c.disconnect()
print('TRA123_TCP_VALUES_OK')
"#
    );
    let has_uv = std::process::Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let output = if has_uv {
        std::process::Command::new("uv")
            .args(["run", "--with", "clickhouse-driver", "python3", "-c", &py_script])
            .output()
            .expect("failed to invoke uv python3 with clickhouse-driver")
    } else {
        std::process::Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .expect("failed to invoke python3 with clickhouse-driver (driver must be installed)")
    };
    tcp_srv.stop();
    http_srv.stop();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA123_TCP_VALUES_OK"),
        "TRA-123 Native TCP values failed\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}

/// ClickHouse HTTP text and JSON formats print a column declared `Date` as a `YYYY-MM-DD` calendar
/// date, as ClickHouse does, whether the value is computed (`toDate`, `toStartOfYear`,
/// `dateAdd(day, ...)`) or cast. A `DateTime64(9)` column (`dateAdd(hour, ...)`) stays the
/// epoch-nanosecond integer.
#[test]
fn tra123_http_text_formats_print_declared_date_as_calendar_date() {
    let g = DirGuard(temp_dir("http_date_text"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let addr = http_srv.addr.clone();

    let sql = "SELECT toDate('2024-11-17') AS d, toStartOfYear(toDate('2024-11-17')) AS y, \
               dateAdd(day, 1, toDate('2024-11-17')) AS a, CAST('2024-11-17' AS Date) AS c, \
               dateAdd(hour, 1, toDate('2024-11-17')) AS h";
    let data_line = "2024-11-17\t2024-01-01\t2024-11-18\t2024-11-17\t1731805200000000000";
    let hour_ns: i64 = 1_731_805_200_000_000_000;

    // Default TabSeparated.
    let (st, body) = ch_http_post(&addr, sql);
    assert_eq!(st, 200, "POST / failed for `{sql}`: {body}");
    assert_eq!(body.trim_end_matches('\n'), data_line, "TabSeparated `{sql}`");

    // TabSeparatedWithNamesAndTypes: the declared types and the same data line.
    let q = format!("{sql} FORMAT TabSeparatedWithNamesAndTypes");
    let (st, body) = ch_http_post(&addr, &q);
    assert_eq!(st, 200, "POST / failed for `{q}`: {body}");
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 3, "`{q}`: {body}");
    assert_eq!(lines[0], "d\ty\ta\tc\th", "`{q}`: {body}");
    assert_eq!(lines[1], "Date\tDate\tDate\tDate\tDateTime64(9)", "`{q}`: {body}");
    assert_eq!(lines[2], data_line, "`{q}`: {body}");

    // JSONEachRow: Date cells are JSON strings, the DateTime64(9) cell is the integer.
    let q = format!("{sql} FORMAT JSONEachRow");
    let (st, body) = ch_http_post(&addr, &q);
    assert_eq!(st, 200, "POST / failed for `{q}`: {body}");
    let row = trajectdb::codec::json::parse(body.trim_end()).unwrap();
    for (col, date) in [
        ("d", "2024-11-17"),
        ("y", "2024-01-01"),
        ("a", "2024-11-18"),
        ("c", "2024-11-17"),
    ] {
        assert_eq!(row.get(col).and_then(|v| v.as_str()), Some(date), "`{q}` {col}: {body}");
    }
    assert_eq!(row.get("h").and_then(|v| v.as_i64()), Some(hour_ns), "`{q}` h: {body}");

    // JSONStringsEachRow: the Date cells are the calendar dates.
    let q = format!("{sql} FORMAT JSONStringsEachRow");
    let (st, body) = ch_http_post(&addr, &q);
    assert_eq!(st, 200, "POST / failed for `{q}`: {body}");
    let row = trajectdb::codec::json::parse(body.trim_end()).unwrap();
    for (col, date) in [("d", "2024-11-17"), ("y", "2024-01-01"), ("a", "2024-11-18")] {
        assert_eq!(row.get(col).and_then(|v| v.as_str()), Some(date), "`{q}` {col}: {body}");
    }
    assert_eq!(
        row.get("h").and_then(|v| v.as_str()),
        Some("1731805200000000000"),
        "`{q}` h: {body}"
    );

    // JSON: the data object follows the same rule.
    let q = format!("{sql} FORMAT JSON");
    let (st, body) = ch_http_post(&addr, &q);
    assert_eq!(st, 200, "POST / failed for `{q}`: {body}");
    let doc = trajectdb::codec::json::parse(&body).unwrap();
    let data = doc.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 1, "`{q}`: {body}");
    assert_eq!(data[0].get("y").and_then(|v| v.as_str()), Some("2024-01-01"), "`{q}`: {body}");
    assert_eq!(data[0].get("h").and_then(|v| v.as_i64()), Some(hour_ns), "`{q}`: {body}");

    http_srv.stop();
}

/// `toTypeName` on a span column names the type Native TCP and HTTP declare for that column:
/// `UInt64` for `total_tokens`, `Nullable(UInt64)` for `duration_ns`, `DateTime64(9)` for
/// `start_time`, and `Nullable(DateTime64(9))` for `end_time` (with level-2 non-Nullable parity).
#[test]
fn tra123_totypename_on_span_columns_matches_wire_types() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let g = DirGuard(temp_dir("span_types"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.ingest_span(trajectdb::Span {
        trace_id: trajectdb::TraceId::new_random(),
        span_id: trajectdb::SpanId::new_random(),
        name: "llm".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_500_000,
        ..trajectdb::Span::default()
    })
    .unwrap();
    let cols = ["total_tokens", "duration_ns", "start_time", "end_time", "start_ns", "cost_usd"];
    let named: Vec<String> = cols.iter().map(|c| format!("toTypeName({c})")).collect();
    let names_sql = format!("SELECT {} FROM spans", named.join(", "));
    let names = db.query(&names_sql).unwrap();
    assert_eq!(names.rows.len(), 1, "{names_sql}");
    let got: Vec<&str> = names.rows[0].iter().map(|v| v.as_str().unwrap_or("?")).collect();
    assert_eq!(
        got,
        [
            "UInt64",
            "Nullable(UInt64)",
            "DateTime64(9)",
            "Nullable(DateTime64(9))",
            "Int64",
            "Float64",
        ],
        "{names_sql}"
    );
    let wire_sql = format!("SELECT {} FROM spans", cols.join(", "));
    let wire = db.query(&wire_sql).unwrap();
    assert_eq!(wire.clickhouse_column_types(Some(wire_sql.as_str())), got, "{wire_sql}");

    // Apply level 2 preserves legacy non-Nullable types across both toTypeName and wire metadata.
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let l2_names = db.query(&names_sql).unwrap();
        let l2_got: Vec<&str> = l2_names.rows[0]
            .iter()
            .map(|v| v.as_str().unwrap_or("?"))
            .collect();
        assert_eq!(
            l2_got,
            ["UInt64", "UInt64", "DateTime64(9)", "DateTime64(9)", "Int64", "Float64"],
            "level-2 {names_sql}"
        );
        let l2_wire = db.query(&wire_sql).unwrap();
        assert_eq!(
            l2_wire.clickhouse_column_types(Some(wire_sql.as_str())),
            l2_got,
            "level-2 {wire_sql}"
        );
    }
}
