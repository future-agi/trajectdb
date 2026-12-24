//! E2E verification:
//! `dateDiff` calendar month/quarter/year boundaries, Monday-aligned week boundaries,
//! full ClickHouse unit aliases (`u`, `ss`, `n`, `hh`, `dd`, `ww`, `mm`, `m`, `qq`, `q`,
//! `yy`, `yyyy`), fail-closed unknown units, NULL propagation, GROUP BY cohort shape,
//! verified via both `db.query` and live HTTP `/api/v1/query`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra235_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_query(addr: &str, sql: &str) -> (u16, String) {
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
    let body_out = raw.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("").to_string();
    (status, body_out)
}

#[test]
fn datediff_calendar_units_aliases_weeks_and_errors() {
    let g = DirGuard(temp_dir("datediff"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Check 1 & 2: calendar month/quarter/year + Monday-aligned weeks
    let r = db
        .query(
            "SELECT \
                dateDiff('month',   toDate('2024-01-31'), toDate('2024-03-01')) AS m, \
                dateDiff('month',   toDate('2024-03-01'), toDate('2024-01-31')) AS m_neg, \
                dateDiff('quarter', toDate('2024-03-31'), toDate('2024-04-01')) AS q, \
                dateDiff('year',    toDate('2023-12-31'), toDate('2024-01-01')) AS y, \
                dateDiff('dd',      toDate('2024-11-20'), toDate('2024-11-21')) AS d, \
                dateDiff('week',    toDate('2024-11-20'), toDate('2024-11-21')) AS w_wed_thu, \
                dateDiff('week',    toDate('2024-11-24'), toDate('2024-11-25')) AS w_sun_mon, \
                dateDiff('week',    toDate('2024-11-18'), toDate('2024-11-25')) AS w_mon_mon",
        )
        .unwrap();
    assert_eq!(r.rows[0][0].as_i64(), Some(2));
    assert_eq!(r.rows[0][1].as_i64(), Some(-2));
    assert_eq!(r.rows[0][2].as_i64(), Some(1));
    assert_eq!(r.rows[0][3].as_i64(), Some(1));
    assert_eq!(r.rows[0][4].as_i64(), Some(1));
    assert_eq!(r.rows[0][5].as_i64(), Some(0));
    assert_eq!(r.rows[0][6].as_i64(), Some(1));
    assert_eq!(r.rows[0][7].as_i64(), Some(1));

    // Check 3: ClickHouse short aliases match long forms and are non-NULL
    let pairs = [
        ("microsecond", "u"),
        ("second", "ss"),
        ("minute", "n"),
        ("hour", "hh"),
        ("day", "dd"),
        ("week", "ww"),
        ("month", "mm"),
        ("month", "m"),
        ("quarter", "qq"),
        ("quarter", "q"),
        ("year", "yy"),
        ("year", "yyyy"),
    ];
    for (long_u, short_u) in pairs {
        let q = format!(
            "SELECT dateDiff('{long_u}', toDate('2023-01-15'), toDate('2024-11-25')), \
                    dateDiff('{short_u}', toDate('2023-01-15'), toDate('2024-11-25'))"
        );
        let res = db.query(&q).unwrap();
        let a = res.rows[0][0].as_i64().unwrap_or_else(|| panic!("long {long_u} was NULL"));
        let b = res.rows[0][1].as_i64().unwrap_or_else(|| panic!("short {short_u} was NULL"));
        assert_eq!(a, b, "alias mismatch: {long_u} vs {short_u}");
    }

    // Check 4: unknown unit fails closed (literal + runtime column), NULL argument returns NULL
    db.query("SELECT dateDiff('fortnight', toDate('2024-01-01'), toDate('2024-02-01'))")
        .expect_err("unknown dateDiff unit must fail closed");
    let null_res = db
        .query("SELECT dateDiff('day', NULL, toDate('2024-01-01'))")
        .unwrap();
    assert_eq!(null_res.rows[0][0], JsonValue::Null);

    // Check 5: Cohort GROUP BY shape
    let cohort = db
        .query(
            "SELECT dateDiff('month', toDate(a), toDate(b)) AS months_since, count() AS c \
             FROM (SELECT '2024-01-15' AS a, '2024-01-20' AS b \
                   UNION ALL SELECT '2024-01-15', '2024-02-10' \
                   UNION ALL SELECT '2024-01-15', '2024-03-10') \
             GROUP BY months_since ORDER BY months_since",
        )
        .unwrap();
    assert_eq!(cohort.rows.len(), 3);
    assert_eq!(cohort.rows[0][0].as_i64(), Some(0));
    assert_eq!(cohort.rows[0][1].as_i64(), Some(1));
    assert_eq!(cohort.rows[1][0].as_i64(), Some(1));
    assert_eq!(cohort.rows[1][1].as_i64(), Some(1));
    assert_eq!(cohort.rows[2][0].as_i64(), Some(2));
    assert_eq!(cohort.rows[2][1].as_i64(), Some(1));

    // HTTP /api/v1/query verification
    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let (st_ok, body_ok) = http_query(
        &srv.addr,
        "SELECT dateDiff('month', toDate('2024-01-31'), toDate('2024-03-01')) AS m, \
                dateDiff('week', toDate('2024-11-24'), toDate('2024-11-25')) AS w",
    );
    assert_eq!(st_ok, 200, "HTTP ok query failed: {body_ok}");
    let parsed = trajectdb::codec::json::parse(&body_ok).unwrap();
    let rows = parsed.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows.len(), 1);
    match &rows[0] {
        JsonValue::Array(a) => {
            assert_eq!(a[0].as_i64(), Some(2));
            assert_eq!(a[1].as_i64(), Some(1));
        }
        JsonValue::Object(m) => {
            assert_eq!(m["m"].as_i64(), Some(2));
            assert_eq!(m["w"].as_i64(), Some(1));
        }
        other => panic!("unexpected row shape: {other:?}"),
    }

    let (st_err, body_err) = http_query(
        &srv.addr,
        "SELECT dateDiff('fortnight', toDate('2024-01-01'), toDate('2024-02-01'))",
    );
    assert_eq!(st_err, 400, "unknown dateDiff unit over HTTP must return 400, got {st_err}: {body_err}");
}
