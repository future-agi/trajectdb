//! E2E verification for TRA-87 date intervals after aggregation:
//! `date ± INTERVAL` keeps exact calendar math (month-end clamping, Int64 nanosecond
//! timestamps, aggregate interval counts, typed `DATE` literals) in grouped projections and
//! `HAVING` on a single node, and in the cluster coordinator's post-aggregation evaluator
//! (two-shard merge, `HAVING`) and derived-table (`FROM (SELECT ...)`) evaluators.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra87_interval_{prefix}_{}_{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const HOUR: i64 = 3_600_000_000_000;
const DAY: i64 = 24 * HOUR;
/// An Int64 nanosecond timestamp small enough to stay exact through any JSON transport.
const TS: i64 = 2 * DAY + 123;

fn post_rows(addr: &str, sql: &str) -> Vec<JsonValue> {
    let mut obj = std::collections::BTreeMap::new();
    obj.insert("sql".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(obj).to_canonical_string();
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let body_part = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    let parsed = json::parse(body_part)
        .unwrap_or_else(|e| panic!("invalid JSON for `{sql}`: {e} ({resp})"));
    parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_else(|| panic!("missing rows for `{sql}`: {resp}"))
}

fn cell<'a>(row: &'a JsonValue, col: &str, idx: usize) -> &'a JsonValue {
    row.as_object()
        .and_then(|m| m.get(col))
        .or_else(|| row.as_array().and_then(|a| a.get(idx)))
        .unwrap_or_else(|| panic!("missing column `{col}` in {row}"))
}

#[test]
fn tra87_interval_arithmetic_on_shipped_server_and_coordinator() {
    let g = DirGuard(temp_dir("cluster"));
    // Shard 0 holds (1, 2024-01-31, TS, 1) and shard 1 holds (1, 2024-01-30, TS - DAY, 2), so
    // the merged group has max(d) = 2024-01-31, max(ts) = TS, and max(k) = 2.
    let open_shard = |i: i64| {
        let db = TrajectDb::open(DbConfig::new(g.0.join(format!("shard{i}")))).unwrap();
        db.query("CREATE TABLE iv (id Int64, d Date, ts Int64, k Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(&format!(
            "INSERT INTO iv VALUES (1, '2024-01-{}', {}, {})",
            31 - i,
            TS - i * DAY,
            i + 1
        ))
        .unwrap();
        db
    };
    let db0 = open_shard(0);
    let db1 = open_shard(1);
    let s = |v: &str| JsonValue::String(v.to_string());

    // 1. Single node: grouped projections and HAVING shift the aggregate on the calendar
    //    (2024-01-31 + 1 month clamps to the leap day) instead of failing on a standalone
    //    calendar INTERVAL.
    let local = |sql: &str| {
        db0.query(sql)
            .unwrap_or_else(|e| panic!("`{sql}`: {e:?}"))
            .rows
    };
    assert_eq!(
        local(
            "SELECT id, max(d) + INTERVAL 1 MONTH AS leap, max(ts) - INTERVAL 1 HOUR AS earlier \
             FROM iv GROUP BY id HAVING max(d) + INTERVAL 1 DAY = '2024-02-01'"
        ),
        vec![vec![JsonValue::Int(1), s("2024-02-29"), JsonValue::Int(TS - HOUR)]]
    );
    assert!(
        local("SELECT id FROM iv GROUP BY id HAVING max(d) + INTERVAL 1 DAY = '2024-02-02'")
            .is_empty()
    );
    assert_eq!(
        local("SELECT max(d) + INTERVAL(max(k), 'month') AS nxt FROM iv"),
        vec![vec![s("2024-02-29")]]
    );
    assert_eq!(
        local(
            "SELECT id, max(d) + INTERVAL 1 MONTH AS leap FROM iv GROUP BY id \
             HAVING leap = DATE '2024-02-29'"
        ),
        vec![vec![JsonValue::Int(1), s("2024-02-29")]]
    );

    // 2. Two-shard coordinator: the merged aggregates are shifted after the merge.
    let srv0 =
        spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 =
        spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let ring =
        parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.clone();
    let remote = |sql: &str| post_rows(&addr, sql);

    // Post-aggregation projections and HAVING (`eval_having_val_guarded`).
    let rows = remote(
        "SELECT id, max(d) + INTERVAL 1 MONTH AS leap, max(ts) - INTERVAL 1 HOUR AS earlier \
         FROM iv GROUP BY id HAVING max(d) + INTERVAL 1 DAY = '2024-02-01'",
    );
    assert_eq!(rows.len(), 1, "coordinator HAVING with a calendar shift: {rows:?}");
    assert_eq!(cell(&rows[0], "id", 0), &JsonValue::Int(1), "{rows:?}");
    assert_eq!(cell(&rows[0], "leap", 1), &s("2024-02-29"), "{rows:?}");
    assert_eq!(cell(&rows[0], "earlier", 2), &JsonValue::Int(TS - HOUR), "{rows:?}");
    let rows =
        remote("SELECT id FROM iv GROUP BY id HAVING max(d) + INTERVAL 1 DAY = '2024-02-02'");
    assert!(rows.is_empty(), "{rows:?}");

    // An aggregate interval count resolves per merged group: 2024-01-31 + 2 months.
    let rows = remote("SELECT max(d) + INTERVAL(max(k), 'month') AS nxt FROM iv");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(cell(&rows[0], "nxt", 0), &s("2024-03-31"), "{rows:?}");

    // A typed DATE literal in coordinator HAVING compares with the shifted alias.
    let rows = remote(
        "SELECT id, max(d) + INTERVAL 1 MONTH AS leap FROM iv GROUP BY id \
         HAVING leap = DATE '2024-02-29'",
    );
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(cell(&rows[0], "leap", 1), &s("2024-02-29"), "{rows:?}");

    // Derived tables: row (`eval_derived_row_expr`) and group (`eval_derived_group_expr`) shifts
    // over the merged inner rows.
    let rows = remote(
        "SELECT id, day + INTERVAL 1 MONTH AS leap \
         FROM (SELECT id, max(d) AS day FROM iv GROUP BY id) AS grouped",
    );
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(cell(&rows[0], "leap", 1), &s("2024-02-29"), "{rows:?}");
    let rows = remote(
        "SELECT max(day) + INTERVAL 1 MONTH AS leap \
         FROM (SELECT id, max(d) AS day FROM iv GROUP BY id) AS grouped",
    );
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(cell(&rows[0], "leap", 0), &s("2024-02-29"), "{rows:?}");

    drop(coord);
    srv0.stop();
    srv1.stop();
}

#[test]
fn tra87_joined_calendar_aggregates_keep_dates_and_subsecond_values() {
    let g = DirGuard(temp_dir("join"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE ev (id Int64, d Date, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO ev VALUES (1, '2024-01-31', 1706659200000000123), (2, '2024-02-29', 0)")
        .unwrap();
    db.query("CREATE TABLE aux (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO aux VALUES (1), (2)").unwrap();
    let s = |v: &str| JsonValue::String(v.to_string());
    for flush in [false, true] {
        if flush {
            db.custom_tables().flush_table("ev").unwrap();
            db.custom_tables().flush_table("aux").unwrap();
        }
        // Vary the alias so a cached result cannot satisfy the flushed phase.
        let alias = if flush { "flushed" } else { "initial" };
        let sql = format!(
            "SELECT ev.id AS id, max(ev.d) + INTERVAL 1 MONTH AS {alias}, \
             max(ev.ts) - INTERVAL 1 HOUR AS earlier FROM ev JOIN aux ON ev.id = aux.id \
             GROUP BY ev.id HAVING max(ev.d) + INTERVAL 1 MONTH > '2024-02-28' ORDER BY id"
        );
        assert_eq!(
            db.query(&sql)
                .unwrap_or_else(|e| panic!("`{sql}`: {e:?}"))
                .rows,
            vec![
                vec![JsonValue::Int(1), s("2024-02-29"), JsonValue::Int(1_706_655_600_000_000_123)],
                vec![JsonValue::Int(2), s("2024-03-29"), JsonValue::Int(-3_600_000_000_000)],
            ],
            "{sql}"
        );
    }
}
