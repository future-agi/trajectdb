//! Regression tests for TRA-164:
//! 1. `stddevSamp` / `varSamp` / `STDDEV_SAMP` / `VAR_SAMP` over 1 non-null value return `NULL`
//!    on both vectorized fast paths and row paths (and finite values for N >= 2).
//! 2. `Int64` `+`, `-`, `*`, and unary `-` use two's-complement wrapping overflow (never clamping
//!    silently to `i64::MAX`).
//! 3. Aggregate and window functions directly inside `WHERE` are rejected with a query error
//!    (while aggregates inside scalar/IN subqueries in `WHERE` remain allowed).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra164_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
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

#[test]
fn test_tra164_stddev_samp_one_row_int64_overflow_and_agg_in_where() {
    let dir = TempDir::new("all");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. stddevSamp / varSamp / STDDEV_SAMP / VAR_SAMP on 1 span (both memtable and flushed, grouped & ungrouped)
    let tid = TraceId::new_random();
    let base: u64 = 1_760_000_000_000_000_000;
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "m1".into(),
        start_ns: base,
        end_ns: base + 1_000,
        ..Span::default()
    }])
    .unwrap();

    // The N=1 checks run twice: first with the span only in the memtable, then after a flush.
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush().unwrap();
        }
        let grp_fast = db
            .query("SELECT model, stddevSamp(duration_ns), varSamp(duration_ns), STDDEV_SAMP(duration_ns), VAR_SAMP(duration_ns) FROM spans GROUP BY model")
            .unwrap();
        assert_eq!(
            grp_fast.rows,
            vec![vec![
                JsonValue::String("m1".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ]],
            "grouped fast path with N=1 must return NULL for all sample functions ({stage})"
        );
        let grp_row = db
            .query("SELECT DISTINCT model, stddevSamp(duration_ns), varSamp(duration_ns), STDDEV_SAMP(duration_ns), VAR_SAMP(duration_ns) FROM spans GROUP BY model")
            .unwrap();
        assert_eq!(grp_row.rows, grp_fast.rows, "row path must match ({stage})");

        let ungrp_fast = db
            .query("SELECT stddevSamp(duration_ns), varSamp(duration_ns), STDDEV_SAMP(duration_ns), VAR_SAMP(duration_ns) FROM spans")
            .unwrap();
        assert_eq!(
            ungrp_fast.rows,
            vec![vec![
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ]],
            "ungrouped fast path with N=1 must return NULL for all sample functions ({stage})"
        );
    }

    // Control: with 2 values, both paths return the exact same finite sample stddev/variance!
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "m1".into(),
        start_ns: base + 10_000,
        end_ns: base + 13_000, // duration_ns = 3000; sample var of {1000, 3000} = 2_000_000
        ..Span::default()
    }])
    .unwrap();
    db.flush().unwrap();
    let n2_fast = db
        .query("SELECT model, stddevSamp(duration_ns), varSamp(duration_ns) FROM spans GROUP BY model")
        .unwrap();
    let n2_row = db
        .query("SELECT DISTINCT model, stddevSamp(duration_ns), varSamp(duration_ns) FROM spans GROUP BY model")
        .unwrap();
    assert_eq!(n2_fast.rows, n2_row.rows);
    assert_eq!(n2_fast.rows[0][2].as_f64(), Some(2_000_000.0));

    // 2. Int64 overflow wraps (two's-complement ClickHouse semantics, never saturates to i64::MAX)
    let ov = db
        .query("SELECT 9223372036854775807 + 1 AS a, 4611686018427387904 * 4 AS b, -(-9223372036854775807 - 1) AS c")
        .unwrap();
    assert_eq!(ov.rows[0][0], JsonValue::Int(i64::MIN), "i64::MAX + 1 must wrap to i64::MIN");
    assert_eq!(ov.rows[0][1], JsonValue::Int(0), "2^62 * 4 must wrap to 0");
    assert_eq!(ov.rows[0][2], JsonValue::Int(i64::MIN), "-i64::MIN must wrap to i64::MIN");

    // 3. Aggregates and window functions in WHERE must return a query error!
    db.query("CREATE TABLE t (x Int64) ENGINE = MergeTree ORDER BY x")
        .unwrap();
    db.query("INSERT INTO t VALUES (1), (2)").unwrap();

    for bad_sql in [
        "SELECT * FROM t WHERE sum(x) > 0",
        "SELECT * FROM t WHERE count() >= 0",
        "SELECT * FROM t WHERE avg(x) > 0",
        "SELECT * FROM t WHERE count(DISTINCT x) > 0",
        "SELECT * FROM t WHERE row_number() OVER (ORDER BY x) = 1",
    ] {
        let err = db
            .query(bad_sql)
            .expect_err(&format!("expected error for aggregate/window in WHERE: {bad_sql}"));
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("where"),
            "error should mention WHERE clause for `{bad_sql}`, got: {err}"
        );
    }

    // Positive control: aggregate inside scalar subquery in WHERE IS legal!
    let sub_ok = db
        .query("SELECT x FROM t WHERE x = (SELECT max(x) FROM t)")
        .unwrap();
    assert_eq!(sub_ok.rows, vec![vec![JsonValue::Int(2)]]);
}

/// Rows of a coordinator `POST /api/v1/query` answer.
fn coordinator_rows(addr: &str, sql: &str) -> Vec<JsonValue> {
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

/// Cell `col` (position `idx`) of a coordinator row, which is an object or an array.
fn row_cell<'a>(row: &'a JsonValue, col: &str, idx: usize) -> &'a JsonValue {
    row.as_object()
        .and_then(|m| m.get(col))
        .or_else(|| row.as_array().and_then(|a| a.get(idx)))
        .unwrap_or_else(|| panic!("missing column `{col}` in {row}"))
}

/// The cluster coordinator wraps Int64 `+`, `-` and `*` like a single node: in `HAVING`, in
/// projections over merged aggregates, and in `SELECT` over a derived table (row and group
/// paths). Results stay Int64; they are not computed in Float64.
#[test]
fn test_tra164_coordinator_int64_arithmetic_wraps_like_single_node() {
    let dir = TempDir::new("coord_wrap");
    let ddl = "CREATE TABLE t (id Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id";
    // Shard 0 holds (1, i64::MAX, 2^32) and shard 1 holds (1, 5, 3), so the merged group has
    // max(x) = i64::MAX, min(x) = 5 and max(y) = 2^32. Every operand is exact in Float64, so only
    // the wrapping rule decides the results below.
    let rows = ["(1, 9223372036854775807, 4294967296)", "(1, 5, 3)"];
    let open = |name: &str, values: &[&str]| {
        let mut cfg = DbConfig::new(dir.0.join(name));
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query(ddl).unwrap();
        db.query(&format!("INSERT INTO t VALUES {}", values.join(", ")))
            .unwrap();
        db
    };
    let db0 = open("shard0", &rows[..1]);
    let db1 = open("shard1", &rows[1..]);
    let single = open("single", &rows);

    let srv0 =
        spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 =
        spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let ring =
        parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.clone();

    // The merged aggregate itself reaches the coordinator's evaluator as an exact Int64.
    let got = coordinator_rows(&addr, "SELECT max(x) AS mx FROM t");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(row_cell(&got[0], "mx", 0), &JsonValue::Int(i64::MAX), "{got:?}");

    let wrapped_max = JsonValue::Int(i64::MIN);
    let two_pow_64 = JsonValue::Int(4_294_967_296i64.wrapping_mul(4_294_967_296));
    let cases: [(&str, &[&str], Vec<JsonValue>); 5] = [
        // Post-aggregate projections: overflow wraps, and no overflow stays Int64.
        (
            "SELECT id, max(x) + 1 AS a, max(y) * max(y) AS b, min(x) - 1 AS c \
             FROM t GROUP BY id",
            &["id", "a", "b", "c"],
            vec![
                JsonValue::Int(1),
                wrapped_max.clone(),
                two_pow_64.clone(),
                JsonValue::Int(4),
            ],
        ),
        // HAVING keeps the group only when the sum wraps below zero.
        (
            "SELECT id, max(x) + 1 AS a FROM t GROUP BY id HAVING max(x) + 1 < 0",
            &["id", "a"],
            vec![JsonValue::Int(1), wrapped_max.clone()],
        ),
        (
            "SELECT id FROM t GROUP BY id HAVING max(y) * max(y) = 0",
            &["id"],
            vec![JsonValue::Int(1)],
        ),
        // Derived table, row path.
        (
            "SELECT mx + 1 AS a, my * my AS b \
             FROM (SELECT id, max(x) AS mx, max(y) AS my FROM t GROUP BY id) AS g",
            &["a", "b"],
            vec![wrapped_max.clone(), two_pow_64.clone()],
        ),
        // Derived table, group path.
        (
            "SELECT max(mx) + 1 AS a, max(my) * max(my) AS b \
             FROM (SELECT id, max(x) AS mx, max(y) AS my FROM t GROUP BY id) AS g",
            &["a", "b"],
            vec![wrapped_max, two_pow_64],
        ),
    ];
    for (sql, cols, want) in cases {
        let local = single
            .query(sql)
            .unwrap_or_else(|e| panic!("single node `{sql}`: {e:?}"))
            .rows;
        assert_eq!(local, vec![want.clone()], "single node: {sql}");
        let got = coordinator_rows(&addr, sql);
        assert_eq!(got.len(), 1, "coordinator `{sql}`: {got:?}");
        for (idx, (col, want_cell)) in cols.iter().zip(&want).enumerate() {
            assert_eq!(
                row_cell(&got[0], col, idx),
                want_cell,
                "coordinator column `{col}` of `{sql}`: {got:?}"
            );
        }
    }

    drop(coord);
    srv0.stop();
    srv1.stop();
}

/// Int64 `+`, `-`, `*` and unary `-` in a generic `WHERE` wrap on the vectorized filter VM
/// (used for 256 or more rows) exactly as on the row path (used below 256 rows). None of these
/// predicates is a pushed-down column predicate, so both tables reach the executor's filter.
#[test]
fn test_tra164_where_int64_wrap_parity_vm_vs_row_path() {
    let dir = TempDir::new("vm_wrap");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let tables = [("w10", 10usize), ("w300", 300usize)];
    for (tbl, n) in tables {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        let vals: Vec<String> = (1..=n)
            .map(|i| format!("({i}, 9223372036854775807, -9223372036854775807)"))
            .collect();
        db.query(&format!("INSERT INTO {tbl} VALUES {}", vals.join(",")))
            .unwrap();
        let rt = db
            .query(&format!("SELECT x, y FROM {tbl} WHERE id = 1"))
            .unwrap();
        assert_eq!(
            rt.rows,
            vec![vec![JsonValue::Int(i64::MAX), JsonValue::Int(-i64::MAX)]],
            "{tbl}: stored values must round-trip exactly"
        );
    }
    // Each predicate holds on every row under wrapping and on no row under saturation.
    let preds = [
        "x + 1 < 0",        // i64::MAX + 1 wraps to i64::MIN
        "x * 2 < 0",        // i64::MAX * 2 wraps to -2
        "y - 2 > 0",        // (i64::MIN + 1) - 2 wraps to i64::MAX
        "-(x + 1) = x + 1", // -(i64::MIN) wraps to i64::MIN
    ];
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            for (tbl, _) in tables {
                db.custom_tables().flush_table(tbl).unwrap();
            }
        }
        for pred in preds {
            for (tbl, n) in tables {
                let sql = format!("SELECT id FROM {tbl} WHERE {pred}");
                let got = db
                    .query(&sql)
                    .unwrap_or_else(|e| panic!("{sql} failed: {e}"))
                    .rows
                    .len();
                assert_eq!(
                    got, n,
                    "`{pred}` on {tbl} ({stage}): every row must match under Int64 wrapping"
                );
            }
        }
    }
}

/// Row-path result of `SUM` over per-row Int64 values: exact 128-bit total, returned as Int64
/// when it fits and as Float64 otherwise.
fn expected_sum(vals: impl Iterator<Item = i64>) -> JsonValue {
    let total: i128 = vals.map(i128::from).sum();
    match i64::try_from(total) {
        Ok(v) => JsonValue::Int(v),
        Err(_) => JsonValue::Float(total as f64),
    }
}

/// Custom-table `SUM` over an Int64 expression wraps each `+`, `-` and `*` at Int64 exactly as
/// the row path does, on the memtable and flushed-segment fast paths, grouped and ungrouped,
/// including constants beyond 2^53. The oracle is computed here with Rust wrapping arithmetic.
#[test]
fn custom_table_sum_int64_expr_wraps_like_row_path() {
    let dir = TempDir::new("sum_wrap");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    type RowFn = fn(i64, i64) -> i64;
    let exprs: [(&str, RowFn); 8] = [
        ("x + 1", |x, _| x.wrapping_add(1)),
        ("x - 1", |x, _| x.wrapping_sub(1)),
        ("1 - x", |x, _| 1i64.wrapping_sub(x)),
        ("x * 3", |x, _| x.wrapping_mul(3)),
        ("(x + y) * 2", |x, y| x.wrapping_add(y).wrapping_mul(2)),
        ("x * (1 - y)", |x, y| x.wrapping_mul(1i64.wrapping_sub(y))),
        ("x * y", |x, y| x.wrapping_mul(y)),
        ("x + 9223372036854775807", |x, _| x.wrapping_add(i64::MAX)),
    ];
    // Seeded xorshift64: the same rows on every run.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // 40 rows stay on scalar paths; 300 rows reach the vectorized segment paths.
    for (tbl, n) in [("sum_wrap_small", 40i64), ("sum_wrap_wide", 300i64)] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, g Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        let mut rows: Vec<(i64, i64, i64, i64)> = Vec::new();
        for id in 0..n {
            let r = next();
            let x = match id % 4 {
                0 => i64::MAX - (r % 8) as i64,
                1 => i64::MIN + 1 + (r % 8) as i64,
                2 => (r as i64).max(i64::MIN + 1),
                _ => (r % 1000) as i64 - 500,
            };
            let y = match id % 3 {
                0 => 2,
                1 => -(((r >> 8) % 1000) as i64),
                _ => ((r >> 3) as i64).max(i64::MIN + 1),
            };
            rows.push((id, id % 3, x, y));
        }
        rows[0].2 = i64::MAX;
        let values: Vec<String> = rows
            .iter()
            .map(|(id, g, x, y)| format!("({id}, {g}, {x}, {y})"))
            .collect();
        // Two inserts with a flush between them: the "memtable" stage reads one segment plus
        // memtable rows, and the "flushed" stage reads two segments (multi-segment paths).
        let (first, second) = values.split_at(values.len() / 2);
        db.query(&format!("INSERT INTO {tbl} VALUES {}", first.join(",")))
            .unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES {}", second.join(",")))
            .unwrap();
        for stage in ["memtable", "flushed"] {
            if stage == "flushed" {
                db.custom_tables().flush_table(tbl).unwrap();
            }
            for (expr, f) in exprs {
                let sql = format!("SELECT sum({expr}) FROM {tbl}");
                let got = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                let want = expected_sum(rows.iter().map(|&(_, _, x, y)| f(x, y)));
                assert_eq!(got.rows, vec![vec![want]], "{sql} ({stage})");

                let sql = format!("SELECT g, sum({expr}) FROM {tbl} GROUP BY g ORDER BY g");
                let got = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                let want: Vec<Vec<JsonValue>> = (0..3)
                    .map(|g| {
                        vec![
                            JsonValue::Int(g),
                            expected_sum(
                                rows.iter()
                                    .filter(|r| r.1 == g)
                                    .map(|&(_, _, x, y)| f(x, y)),
                            ),
                        ]
                    })
                    .collect();
                assert_eq!(got.rows, want, "{sql} ({stage})");
            }
        }
        // The documented case: sum(x + 1) over the single row x = i64::MAX is i64::MIN.
        let one = db
            .query(&format!("SELECT sum(x + 1) FROM {tbl} WHERE id = 0"))
            .unwrap();
        assert_eq!(one.rows, vec![vec![JsonValue::Int(i64::MIN)]], "{tbl}");
    }

    // ClickBench Q29 shape: `SUM(col + k)` over small values stays exact (no row can overflow,
    // so the `SUM(col) + k * COUNT(col)` shortcut still applies after a flush).
    db.query("CREATE TABLE q29_shape (id Int64, w Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let widths: Vec<i64> = (0..300).map(|i| (i * 37) % 2000).collect();
    let values: Vec<String> = widths
        .iter()
        .enumerate()
        .map(|(i, w)| format!("({i}, {w})"))
        .collect();
    db.query(&format!("INSERT INTO q29_shape VALUES {}", values.join(",")))
        .unwrap();
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("q29_shape").unwrap();
        }
        let got = db
            .query("SELECT sum(w), sum(w + 1), sum(w + 2), sum(w + 89) FROM q29_shape")
            .unwrap();
        let want: Vec<JsonValue> = [0i64, 1, 2, 89]
            .iter()
            .map(|k| expected_sum(widths.iter().map(|w| w + k)))
            .collect();
        assert_eq!(got.rows, vec![want], "Q29 shape ({stage})");
    }
}

/// Exact `AVG` of per-row Int64 values: the 128-bit total divided by the count.
fn expected_avg(vals: &[i64]) -> f64 {
    let total: i128 = vals.iter().map(|&v| i128::from(v)).sum();
    total as f64 / vals.len() as f64
}

/// Asserts that `got` is a Float64 within `1e-9` of the mean magnitude `scale` of `want`. A
/// value that skipped one Int64 wrap is off by about 2^64 / rows, far outside this bound.
fn assert_float_close(got: &JsonValue, want: f64, scale: f64, ctx: &str) {
    let JsonValue::Float(g) = got else {
        panic!("{ctx}: expected a Float64, got {got:?}");
    };
    let tol = 1e-9 * scale.abs().max(1.0);
    assert!(
        (g - want).abs() <= tol,
        "{ctx}: got {g}, want {want} (tolerance {tol})"
    );
}

/// Seeded rows for the Int64 aggregate tests: `(id, g, x, y)` with `x` and `y` near +/-2^63.
fn seeded_wide_rows(n: i64, mut state: u64) -> Vec<(i64, i64, i64, i64)> {
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut rows: Vec<(i64, i64, i64, i64)> = (0..n)
        .map(|id| {
            let r = next();
            let x = match id % 4 {
                0 => i64::MAX - (r % 8) as i64,
                1 => i64::MIN + 1 + (r % 8) as i64,
                2 => (r as i64).max(i64::MIN + 1),
                _ => (r % 1000) as i64 - 500,
            };
            let y = match id % 3 {
                0 => 2,
                1 => -(((r >> 8) % 1000) as i64),
                _ => ((r >> 3) as i64).max(i64::MIN + 1),
            };
            (id, id % 3, x, y)
        })
        .collect();
    rows[0].2 = i64::MAX;
    rows
}

/// Creates `tbl` with `rows`, flushing after the first half so the "memtable" stage reads one
/// segment plus memtable rows.
fn load_wide_table(db: &TrajectDb, tbl: &str, rows: &[(i64, i64, i64, i64)]) {
    db.query(&format!(
        "CREATE TABLE {tbl} (id Int64, g Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id"
    ))
    .unwrap();
    let values: Vec<String> = rows
        .iter()
        .map(|(id, g, x, y)| format!("({id}, {g}, {x}, {y})"))
        .collect();
    let (first, second) = values.split_at(values.len() / 2);
    db.query(&format!("INSERT INTO {tbl} VALUES {}", first.join(",")))
        .unwrap();
    db.custom_tables().flush_table(tbl).unwrap();
    db.query(&format!("INSERT INTO {tbl} VALUES {}", second.join(",")))
        .unwrap();
}

/// A Float64 literal is never an Int64 operand on the custom-table fast paths, even when
/// integral: `x * 2.0` and `x + 1.0` compute in Float64 without wrapping, as on the row path.
/// `AVG` over an Int64 expression wraps each row like the row path and averages the exact sum.
#[test]
fn custom_table_float_literals_and_avg_follow_row_path() {
    let dir = TempDir::new("float_lit_avg");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let rows = seeded_wide_rows(300, 0xD1B5_4A32_D192_ED03);
    load_wide_table(&db, "flt", &rows);

    type FloatFn = fn(i64, i64) -> f64;
    let float_exprs: [(&str, FloatFn); 5] = [
        ("x * 2.0", |x, _| x as f64 * 2.0),
        ("x + 1.0", |x, _| x as f64 + 1.0),
        ("x - 1.0", |x, _| x as f64 - 1.0),
        ("(x + y) * 2.0", |x, y| x.wrapping_add(y) as f64 * 2.0),
        ("x * (1.0 - y)", |x, y| x as f64 * (1.0 - y as f64)),
    ];
    type RowFn = fn(i64, i64) -> i64;
    let int_exprs: [(&str, RowFn); 6] = [
        ("x + 1", |x, _| x.wrapping_add(1)),
        ("x - 1", |x, _| x.wrapping_sub(1)),
        ("x * 3", |x, _| x.wrapping_mul(3)),
        ("(x + y) * 2", |x, y| x.wrapping_add(y).wrapping_mul(2)),
        ("x * (1 - y)", |x, y| x.wrapping_mul(1i64.wrapping_sub(y))),
        ("x * y", |x, y| x.wrapping_mul(y)),
    ];
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("flt").unwrap();
        }
        // The documented single-row cases: x = i64::MAX.
        let one = db
            .query("SELECT sum(x * 2.0), sum(x + 1.0), avg(x + 1), avg(x * 2) FROM flt WHERE id = 0")
            .unwrap();
        assert_eq!(
            one.rows,
            vec![vec![
                JsonValue::Float(i64::MAX as f64 * 2.0),
                JsonValue::Float(i64::MAX as f64 + 1.0),
                JsonValue::Float(i64::MIN as f64),
                JsonValue::Float(-2.0),
            ]],
            "single-row Float64 literal and AVG cases ({stage})"
        );

        for (expr, f) in float_exprs {
            let per_row: Vec<f64> = rows.iter().map(|&(_, _, x, y)| f(x, y)).collect();
            let scale = per_row.iter().map(|v| v.abs()).sum::<f64>() / per_row.len() as f64;
            let want: f64 = per_row.iter().sum();
            for sql in [
                format!("SELECT sum({expr}) FROM flt"),
                format!("SELECT DISTINCT sum({expr}) FROM flt"),
            ] {
                let got = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                assert_eq!(got.rows.len(), 1, "{sql}");
                assert_float_close(
                    &got.rows[0][0],
                    want,
                    scale * per_row.len() as f64,
                    &format!("{sql} ({stage})"),
                );
            }
            let sql = format!("SELECT avg({expr}) FROM flt");
            let got = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_float_close(
                &got.rows[0][0],
                want / per_row.len() as f64,
                scale,
                &format!("{sql} ({stage})"),
            );
        }

        for (expr, f) in int_exprs {
            let per_row: Vec<i64> = rows.iter().map(|&(_, _, x, y)| f(x, y)).collect();
            let scale = per_row.iter().map(|&v| (v as f64).abs()).sum::<f64>() / per_row.len() as f64;
            let want = expected_avg(&per_row);
            // Fast path and row path (forced through DISTINCT) both average the wrapped values.
            for sql in [
                format!("SELECT avg({expr}) FROM flt"),
                format!("SELECT DISTINCT avg({expr}) FROM flt"),
            ] {
                let got = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                assert_eq!(got.rows.len(), 1, "{sql}");
                assert_float_close(&got.rows[0][0], want, scale, &format!("{sql} ({stage})"));
            }
            let sql = format!("SELECT g, avg({expr}) FROM flt GROUP BY g ORDER BY g");
            let got = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(got.rows.len(), 3, "{sql}");
            for (g, row) in got.rows.iter().enumerate() {
                assert_eq!(row[0], JsonValue::Int(g as i64), "{sql}");
                let group: Vec<i64> = rows
                    .iter()
                    .filter(|r| r.1 == g as i64)
                    .map(|&(_, _, x, y)| f(x, y))
                    .collect();
                let gscale =
                    group.iter().map(|&v| (v as f64).abs()).sum::<f64>() / group.len() as f64;
                assert_float_close(
                    &row[1],
                    expected_avg(&group),
                    gscale,
                    &format!("{sql} group {g} ({stage})"),
                );
            }
        }
    }
}

/// Seeded random Int64 expression over `x`, `y` and constants (including constants beyond 2^53
/// and near +/-2^63), evaluated by the oracle with wrapping arithmetic.
#[derive(Clone, Debug)]
enum PropExpr {
    X,
    Y,
    C(i64),
    Add(Box<PropExpr>, Box<PropExpr>),
    Sub(Box<PropExpr>, Box<PropExpr>),
    Mul(Box<PropExpr>, Box<PropExpr>),
}

impl PropExpr {
    fn sql(&self) -> String {
        match self {
            PropExpr::X => "x".into(),
            PropExpr::Y => "y".into(),
            PropExpr::C(c) if *c < 0 => format!("(-{})", c.unsigned_abs()),
            PropExpr::C(c) => c.to_string(),
            PropExpr::Add(a, b) => format!("({} + {})", a.sql(), b.sql()),
            PropExpr::Sub(a, b) => format!("({} - {})", a.sql(), b.sql()),
            PropExpr::Mul(a, b) => format!("({} * {})", a.sql(), b.sql()),
        }
    }

    fn eval(&self, x: i64, y: i64) -> i64 {
        match self {
            PropExpr::X => x,
            PropExpr::Y => y,
            PropExpr::C(c) => *c,
            PropExpr::Add(a, b) => a.eval(x, y).wrapping_add(b.eval(x, y)),
            PropExpr::Sub(a, b) => a.eval(x, y).wrapping_sub(b.eval(x, y)),
            PropExpr::Mul(a, b) => a.eval(x, y).wrapping_mul(b.eval(x, y)),
        }
    }

    fn random(next: &mut impl FnMut() -> u64, depth: u32) -> Self {
        let r = next();
        if depth == 0 || r % 10 < 3 {
            return match next() % 10 {
                0..=3 => PropExpr::X,
                4..=5 => PropExpr::Y,
                6..=7 => PropExpr::C((next() % 2001) as i64 - 1000),
                8 => PropExpr::C(((next() >> 11) as i64) * if r & 1 == 0 { 1 } else { -1 }),
                _ => PropExpr::C(
                    (i64::MAX - (next() % 1024) as i64) * if r & 2 == 0 { 1 } else { -1 },
                ),
            };
        }
        let a = Box::new(Self::random(next, depth - 1));
        let b = Box::new(Self::random(next, depth - 1));
        match next() % 3 {
            0 => PropExpr::Add(a, b),
            1 => PropExpr::Sub(a, b),
            _ => PropExpr::Mul(a, b),
        }
    }
}

/// Seeded property test: 64 random Int64 expressions over 300 rows near +/-2^63 (19,200
/// row evaluations per stage). `SUM` on the custom-table fast paths, grouped and ungrouped,
/// before and after a flush, equals the wrapping oracle and the row path (forced through
/// `DISTINCT`) exactly; `AVG` equals the exact average of the wrapped values.
#[test]
fn custom_table_int64_expr_aggregates_match_wrapping_oracle_property() {
    let dir = TempDir::new("prop");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let rows = seeded_wide_rows(300, 0x2545_F491_4F6C_DD1D);
    load_wide_table(&db, "prop_t", &rows);

    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let exprs: Vec<PropExpr> = (0..64).map(|_| PropExpr::random(&mut next, 3)).collect();
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("prop_t").unwrap();
        }
        for e in &exprs {
            let es = e.sql();
            let per_row: Vec<i64> = rows.iter().map(|&(_, _, x, y)| e.eval(x, y)).collect();
            let want_sum = expected_sum(per_row.iter().copied());
            let want_avg = expected_avg(&per_row);
            let scale =
                per_row.iter().map(|&v| (v as f64).abs()).sum::<f64>() / per_row.len() as f64;

            for sql in [
                format!("SELECT sum({es}), avg({es}) FROM prop_t"),
                format!("SELECT DISTINCT sum({es}), avg({es}) FROM prop_t"),
            ] {
                let got = db.query(&sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
                assert_eq!(got.rows.len(), 1, "{sql}");
                assert_eq!(got.rows[0][0], want_sum, "{sql} ({stage}) {e:?}");
                assert_float_close(&got.rows[0][1], want_avg, scale, &format!("{sql} ({stage})"));
            }

            let sql = format!("SELECT g, sum({es}), avg({es}) FROM prop_t GROUP BY g ORDER BY g");
            let got = db.query(&sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
            assert_eq!(got.rows.len(), 3, "{sql}");
            for (g, row) in got.rows.iter().enumerate() {
                let group: Vec<i64> = rows
                    .iter()
                    .filter(|r| r.1 == g as i64)
                    .map(|&(_, _, x, y)| e.eval(x, y))
                    .collect();
                assert_eq!(row[0], JsonValue::Int(g as i64), "{sql}");
                assert_eq!(
                    row[1],
                    expected_sum(group.iter().copied()),
                    "{sql} group {g} ({stage}) {e:?}"
                );
                let gscale =
                    group.iter().map(|&v| (v as f64).abs()).sum::<f64>() / group.len() as f64;
                assert_float_close(
                    &row[2],
                    expected_avg(&group),
                    gscale,
                    &format!("{sql} group {g} ({stage})"),
                );
            }
        }
    }
}

/// A seeded constant for [`custom_table_rewritten_shapes_match_wrapping_oracle_property`]: a
/// small value, a value beyond 2^53, a value near +/-2^63, any Int64 above `i64::MIN` (whose
/// literal is not an Int64), or one of 0, 1, -1 and 2.
fn shape_constant(next: &mut impl FnMut() -> u64) -> i64 {
    let r = next();
    let sign = if r & 1 == 0 { 1 } else { -1 };
    match (r >> 1) % 5 {
        0 => (next() % 2001) as i64 - 1000,
        1 => sign * (((next() >> 11) as i64) | (1i64 << 53)),
        2 => sign * (i64::MAX - (next() % 1024) as i64),
        3 => sign * ((next() >> 1) as i64),
        _ => [0, 1, -1, 2][(next() % 4) as usize],
    }
}

/// Seeded property test over the expression shapes that the custom-table `SUM` fast paths
/// rewrite: `x + c`, `x - c`, `x * c`, `(x + y) * c` and `x * (c - y)`, with 40 constants each,
/// over two tables. One has `x` and `y` near +/-2^63. The other has small values, the ClickBench
/// Q29 shape, where the `SUM(x) + c * COUNT(x)` shortcut applies when the zone maps prove that
/// no row overflows. That is 400 expression cases, or 120,000 row evaluations, per stage. `SUM`,
/// grouped and ungrouped, before and after a flush, equals the wrapping oracle and the row path
/// (forced through `DISTINCT`) exactly.
#[test]
fn custom_table_rewritten_shapes_match_wrapping_oracle_property() {
    let dir = TempDir::new("shapes");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let wide = seeded_wide_rows(300, 0x6A09_E667_F3BC_C908);
    let small: Vec<(i64, i64, i64, i64)> = (0..300i64)
        .map(|id| (id, id % 3, (id * 37) % 2000, (id * 53) % 2001 - 1000))
        .collect();
    load_wide_table(&db, "shape_wide", &wide);
    load_wide_table(&db, "shape_small", &small);

    let mut state = 0xBB67_AE85_84CA_A73Bu64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let col_x = || Box::new(PropExpr::X);
    let col_y = || Box::new(PropExpr::Y);
    let lit = |v: i64| Box::new(PropExpr::C(v));
    let mut exprs = Vec::new();
    for _ in 0..40 {
        let cs: Vec<i64> = (0..5).map(|_| shape_constant(&mut next)).collect();
        exprs.push(PropExpr::Add(col_x(), lit(cs[0])));
        exprs.push(PropExpr::Sub(col_x(), lit(cs[1])));
        exprs.push(PropExpr::Mul(col_x(), lit(cs[2])));
        exprs.push(PropExpr::Mul(Box::new(PropExpr::Add(col_x(), col_y())), lit(cs[3])));
        exprs.push(PropExpr::Mul(col_x(), Box::new(PropExpr::Sub(lit(cs[4]), col_y()))));
    }

    for (tbl, rows) in [("shape_wide", &wide), ("shape_small", &small)] {
        for stage in ["memtable", "flushed"] {
            if stage == "flushed" {
                db.custom_tables().flush_table(tbl).unwrap();
            }
            for e in &exprs {
                let es = e.sql();
                let want_sum = expected_sum(rows.iter().map(|&(_, _, x, y)| e.eval(x, y)));
                for sql in [
                    format!("SELECT sum({es}) FROM {tbl}"),
                    format!("SELECT DISTINCT sum({es}) FROM {tbl}"),
                ] {
                    let got = db.query(&sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
                    assert_eq!(got.rows, vec![vec![want_sum.clone()]], "{sql} ({stage}) {e:?}");
                }
                let sql = format!("SELECT g, sum({es}) FROM {tbl} GROUP BY g ORDER BY g");
                let got = db.query(&sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
                let want: Vec<Vec<JsonValue>> = (0..3)
                    .map(|g| {
                        vec![
                            JsonValue::Int(g),
                            expected_sum(
                                rows.iter()
                                    .filter(|r| r.1 == g)
                                    .map(|&(_, _, x, y)| e.eval(x, y)),
                            ),
                        ]
                    })
                    .collect();
                assert_eq!(got.rows, want, "{sql} ({stage}) {e:?}");
            }
        }
    }
}

/// On a single custom table, `MIN` and `MAX` over an integer expression return the exact
/// integer, also beyond 2^53 where Float64 rounds, on the memtable and after a flush, grouped,
/// ungrouped and on the row path (forced through `DISTINCT`). A Float64 literal keeps the
/// result Float64. `SUM` over Int64 values does not wrap its total: a total beyond `i64::MAX` is
/// returned as Float64.
#[test]
fn test_tra164_custom_table_minmax_int_expr_exact_and_sum_total_no_wrap() {
    let dir = TempDir::new("minmax_exact");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 2^53 + 1 and 2^53 + 3: neither is a Float64 value, so a Float64 MIN or MAX is off by one.
    let lo = 9_007_199_254_740_993i64;
    let hi = 9_007_199_254_740_995i64;
    db.query("CREATE TABLE mm_exact (g String, x Int64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query(&format!("INSERT INTO mm_exact VALUES ('a', {lo}), ('a', {hi})"))
        .unwrap();

    // i64::MAX + 1 leaves the Int64 range: the sum is 2^63 as Float64, not a wrapped i64::MIN.
    let big_sum = expected_sum([i64::MAX, 1].into_iter());
    assert_eq!(big_sum, JsonValue::Float(i64::MAX as f64), "oracle: 2^63 as Float64");
    db.query("CREATE TABLE sum_total (g String, x Int64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO sum_total VALUES ('a', 9223372036854775807), ('a', 1)")
        .unwrap();

    let a = || JsonValue::String("a".into());
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("mm_exact").unwrap();
            db.custom_tables().flush_table("sum_total").unwrap();
        }

        let cases: [(&str, Vec<JsonValue>); 3] = [
            (
                "SELECT min(x * 1), max(x * 1) FROM mm_exact",
                vec![JsonValue::Int(lo), JsonValue::Int(hi)],
            ),
            (
                "SELECT g, min(x * 1), max(x * 1) FROM mm_exact GROUP BY g",
                vec![a(), JsonValue::Int(lo), JsonValue::Int(hi)],
            ),
            (
                "SELECT DISTINCT g, max(x * 1) FROM mm_exact GROUP BY g",
                vec![a(), JsonValue::Int(hi)],
            ),
        ];
        for (sql, want) in cases {
            let got = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(got.rows, vec![want], "{sql} ({stage})");
        }

        // Positive control: a Float64 literal makes the expression Float64.
        let sql = "SELECT max(x * 1.0) FROM mm_exact";
        let got = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert_eq!(got.rows.len(), 1, "{sql} ({stage})");
        assert!(
            matches!(got.rows[0][0], JsonValue::Float(_)),
            "{sql} ({stage}): expected a Float64, got {:?}",
            got.rows[0][0]
        );

        let sum_cases: [(&str, Vec<JsonValue>); 3] = [
            (
                "SELECT sum(x), sum(x * 1) FROM sum_total",
                vec![big_sum.clone(), big_sum.clone()],
            ),
            (
                "SELECT g, sum(x), sum(x * 1) FROM sum_total GROUP BY g",
                vec![a(), big_sum.clone(), big_sum.clone()],
            ),
            (
                "SELECT DISTINCT g, sum(x), sum(x * 1) FROM sum_total GROUP BY g",
                vec![a(), big_sum.clone(), big_sum.clone()],
            ),
        ];
        for (sql, want) in sum_cases {
            let got = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(got.rows, vec![want], "{sql} ({stage})");
        }
    }
}

/// Custom-table `MIN` and `MAX` over `Int64` expressions preserve exact 64-bit integer
/// arithmetic and comparison for values above `2^53` (where `Float64` rounds `2^53 + 1` to
/// `2^53`), across memtable, flushed segments, small and wide (>256 row vectorized chunk)
/// tables, grouped and ungrouped queries, and direct columnar fast-path execution.
#[test]
fn custom_table_minmax_int64_expr_preserves_precision_above_2_pow_53() {
    use trajectdb::storage::custom_tables::{CtAggExpr, CustomFastAgg};

    let dir = TempDir::new("minmax_int64_prec");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 2^53 (exact in f64) vs 2^53 + 1 (rounds to 2^53 in f64!).
    let base: i64 = 9_007_199_254_740_992;
    let base_p1: i64 = 9_007_199_254_740_993;

    // Wide table (320 rows) ensures flushed segments hit compressed/vectorized 128-row chunk
    // paths in `custom_tables.rs`, while group 'w' tests Int64 wrapping overflow near i64::MAX.
    db.query("CREATE TABLE mm_prec (id Int64, g String, x Int64, y Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut vals = Vec::with_capacity(320);
    for i in 0..300i64 {
        let x = if i % 2 == 0 { base } else { base_p1 };
        vals.push(format!("({i}, 'a', {x}, 1)"));
    }
    for i in 300..310i64 {
        let x = if i == 300 { base } else { base_p1 };
        vals.push(format!("({i}, 'b', {x}, 2)"));
    }
    // Group 'w': x = i64::MAX and x = 5 -> x + 1 wraps to i64::MIN and 6.
    vals.push(format!("(310, 'w', {}, 1)", i64::MAX));
    vals.push("(311, 'w', 5, 1)".into());
    db.query(&format!("INSERT INTO mm_prec VALUES {}", vals.join(",")))
        .unwrap();

    let a = || JsonValue::String("a".into());
    let b = || JsonValue::String("b".into());
    let w = || JsonValue::String("w".into());

    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("mm_prec").unwrap();
        }

        // Direct columnar fast-path verification: `MinExpr` and `MaxExpr` themselves compute in
        // exact Int64 (not Float64) on both memtable and flushed compressed segments.
        let expr_x_plus_1 =
            CtAggExpr::Add(Box::new(CtAggExpr::Col("x".into())), Box::new(CtAggExpr::Const(1.0)));
        let expr_x_plus_y =
            CtAggExpr::Add(Box::new(CtAggExpr::Col("x".into())), Box::new(CtAggExpr::Col("y".into())));
        let fast = db
            .custom_tables()
            .aggregate_columnar_fast_multi(
                "mm_prec",
                false,
                &[],
                &["g".to_string()],
                &[
                    CustomFastAgg::MinExpr(expr_x_plus_1.clone()),
                    CustomFastAgg::MaxExpr(expr_x_plus_1),
                    CustomFastAgg::MinExpr(expr_x_plus_y.clone()),
                    CustomFastAgg::MaxExpr(expr_x_plus_y),
                ],
            )
            .unwrap()
            .expect("custom-table fast path must execute Int64 MinExpr/MaxExpr directly");
        let mut by_g: std::collections::BTreeMap<String, Vec<JsonValue>> =
            std::collections::BTreeMap::new();
        for (k, v) in fast {
            if let JsonValue::String(gs) = &k[0] {
                by_g.insert(gs.clone(), v);
            }
        }
        assert_eq!(
            by_g.get("a"),
            Some(&vec![
                JsonValue::Int(base + 1),
                JsonValue::Int(base_p1 + 1),
                JsonValue::Int(base + 1),
                JsonValue::Int(base_p1 + 1),
            ]),
            "fast path group a ({stage})"
        );
        assert_eq!(
            by_g.get("b"),
            Some(&vec![
                JsonValue::Int(base + 1),
                JsonValue::Int(base_p1 + 1),
                JsonValue::Int(base + 2),
                JsonValue::Int(base_p1 + 2),
            ]),
            "fast path group b ({stage})"
        );
        assert_eq!(
            by_g.get("w"),
            Some(&vec![
                JsonValue::Int(i64::MIN),
                JsonValue::Int(6),
                JsonValue::Int(i64::MIN),
                JsonValue::Int(6),
            ]),
            "fast path group w wrapping ({stage})"
        );

        // End-to-end SQL checks: grouped, ungrouped, and row-path parity.
        let sql_grp = "SELECT g, min(x + 1), max(x + 1), min(x * 1), max(x * 1), min(x - 1), max(x - 1) \
                       FROM mm_prec GROUP BY g ORDER BY g";
        let got_grp = db.query(sql_grp).unwrap();
        assert_eq!(
            got_grp.rows,
            vec![
                vec![
                    a(),
                    JsonValue::Int(base + 1),
                    JsonValue::Int(base_p1 + 1),
                    JsonValue::Int(base),
                    JsonValue::Int(base_p1),
                    JsonValue::Int(base - 1),
                    JsonValue::Int(base_p1 - 1),
                ],
                vec![
                    b(),
                    JsonValue::Int(base + 1),
                    JsonValue::Int(base_p1 + 1),
                    JsonValue::Int(base),
                    JsonValue::Int(base_p1),
                    JsonValue::Int(base - 1),
                    JsonValue::Int(base_p1 - 1),
                ],
                vec![
                    w(),
                    JsonValue::Int(i64::MIN),
                    JsonValue::Int(6),
                    JsonValue::Int(5),
                    JsonValue::Int(i64::MAX),
                    JsonValue::Int(4),
                    JsonValue::Int(i64::MAX - 1),
                ],
            ],
            "grouped SQL ({stage})"
        );

        let sql_ungrp = "SELECT min(x * 1), max(x * 1), min(x + 1), max(x + 1) FROM mm_prec WHERE g = 'a'";
        let got_ungrp = db.query(sql_ungrp).unwrap();
        assert_eq!(
            got_ungrp.rows,
            vec![vec![
                JsonValue::Int(base),
                JsonValue::Int(base_p1),
                JsonValue::Int(base + 1),
                JsonValue::Int(base_p1 + 1),
            ]],
            "ungrouped filtered SQL ({stage})"
        );

        // Positive control: Float64 literal preserves Float64 semantics.
        let got_flt = db.query("SELECT min(x * 1.0), max(x * 1.0) FROM mm_prec WHERE g = 'a'").unwrap();
        assert!(matches!(got_flt.rows[0][0], JsonValue::Float(_)), "{stage}: {got_flt:?}");
        assert!(matches!(got_flt.rows[0][1], JsonValue::Float(_)), "{stage}: {got_flt:?}");
    }
}

#[test]
fn coordinator_unsigned_min_max() {
    let dir = TempDir::new("coord_uint_minmax");
    let ddl = "CREATE TABLE t_coord_u (id Int64, tokens UInt32, d UInt64) ENGINE = MergeTree ORDER BY id";

    let open_shard = |name: &str, base: i64, mem_tok: i64, mem_d: &str| {
        let mut cfg = DbConfig::new(dir.0.join(name));
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query(ddl).unwrap();
        let vals: Vec<String> = (0..=200i64)
            .map(|id| {
                let v = base + 20 * id;
                format!("({id}, {v}, {v})")
            })
            .collect();
        db.query(&format!("INSERT INTO t_coord_u VALUES {}", vals.join(", ")))
            .unwrap();
        db.custom_tables().flush_table("t_coord_u").unwrap();
        db.query(&format!(
            "INSERT INTO t_coord_u VALUES (999, {mem_tok}, {mem_d})"
        ))
        .unwrap();
        db
    };

    // Shard 0: 1000..=5000 flushed, 1500 in memtable.
    let db0 = open_shard("shard0", 1000, 1500, "1500");
    // Shard 1: 2000..=6000 flushed, 2500 (tokens) and u64::MAX (d) in memtable.
    let db1 = open_shard("shard1", 2000, 2500, "18446744073709551615");

    let srv0 =
        spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 =
        spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let ring =
        parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let got = coordinator_rows(
        &coord.addr,
        "SELECT min(tokens) AS mn, max(tokens) AS mx, min(d) AS dmn, max(d) AS dmx FROM t_coord_u",
    );
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(row_cell(&got[0], "mn", 0), &JsonValue::Int(1000), "{got:?}");
    assert_eq!(row_cell(&got[0], "mx", 1), &JsonValue::Int(6000), "{got:?}");
    assert_eq!(row_cell(&got[0], "dmn", 2), &JsonValue::Int(1000), "{got:?}");
    assert_eq!(
        row_cell(&got[0], "dmx", 3),
        &JsonValue::UInt(u64::MAX),
        "{got:?}"
    );
}
