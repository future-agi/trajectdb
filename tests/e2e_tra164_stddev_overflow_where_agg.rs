//! Regression tests for TRA-164:
//! 1. `stddevSamp` / `varSamp` / `STDDEV_SAMP` / `VAR_SAMP` over 1 non-null value return `NULL`
//!    on both vectorized fast paths and row paths (and finite values for N >= 2).
//! 2. `Int64` `+`, `-`, `*`, and unary `-` use two's-complement wrapping overflow (never clamping
//!    silently to `i64::MAX`).
//! 3. Aggregate and window functions directly inside `WHERE` are rejected with a query error
//!    (while aggregates inside scalar/IN subqueries in `WHERE` remain allowed).

use std::path::PathBuf;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};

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
