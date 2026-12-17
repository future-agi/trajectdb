//! Regression test for TRA-84:
//! `p25..p99`, `median`, `quantileExact`, and `quantilesExact` on `spans` must compute exact
//! unbounded local percentiles above 2,048 values per group (including flushed + memtable merge,
//! two-argument syntax, and `SELECT DISTINCT` row-path parity) instead of degrading to ~1%-error
//! DDSketch.
//!
//! The cross-segment check compares every exact rank and shorthand with `SELECT DISTINCT` and
//! with a sorted oracle at 3,000 and 50,000 rows, grouped (with a forced spill and a one-row
//! control group) and ungrouped. Set `TRA84_FULL=1` to add a 1,000,000-row run.

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};

fn make_temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra84_{tag}_{}_{}",
        std::process::id(),
        trajectdb::model::ids::now_unix_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(i: u64) -> Span {
    let start = 1_700_000_000_000_000_000u64 + i;
    Span {
        trace_id: TraceId((i as u128).to_be_bytes()),
        span_id: SpanId(i.to_be_bytes()),
        name: "q84".into(),
        kind: SpanKind::Llm,
        user_id: "u_all".into(),
        start_ns: start,
        end_ns: start + i * 1_000_000, // duration_ns = i ms
        ..Span::default()
    }
}

#[test]
fn test_tra84_exact_quantiles_and_percentiles_above_2048_rows() {
    let dir = make_temp_dir("exact");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Insert 4,000 flushed spans + 1,000 memtable spans = 5,000 total spans (> 2,048 DDSketch cliff)
    let batch1: Vec<Span> = (1..=4000u64).map(make_span).collect();
    db.ingest_spans(batch1).unwrap();
    db.flush().unwrap();

    let batch2: Vec<Span> = (4001..=5000u64).map(make_span).collect();
    db.ingest_spans(batch2).unwrap();

    // Linear interpolation exact values for sorted 1..=5000 (index = p * 4999):
    // p50 / median: 2_500_500_000.0 ns; p95: 4_750_050_000.0 ns; p99: 4_950_010_000.0 ns.
    // ClickHouse quantileExact element selection (sorted[floor(p * 5000)]):
    // p=0.5 -> sorted[2500] = 2_501_000_000.0 ns; p=0.99 -> sorted[4950] = 4_951_000_000.0 ns.
    let sql = "SELECT \
               median(duration_ns), \
               p50(duration_ns), \
               p95(duration_ns), \
               p99(duration_ns), \
               quantileExact(0.99)(duration_ns), \
               quantileExact(0.99, duration_ns), \
               quantilesExact(0.5, 0.99)(duration_ns) \
             FROM spans \
             WHERE user_id = 'u_all'";
    let res = db.query(sql).unwrap();
    let res_distinct = db.query(&sql.replacen("SELECT ", "SELECT DISTINCT ", 1)).unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows, res_distinct.rows, "TRA-84: fast path must match SELECT DISTINCT bit-for-bit");
    let row = &res.rows[0];
    let med = row[0].as_f64().expect("median float");
    let p50 = row[1].as_f64().expect("p50 float");
    let p95 = row[2].as_f64().expect("p95 float");
    let p99 = row[3].as_f64().expect("p99 float");
    let qe99 = row[4].as_f64().expect("quantileExact(0.99) float");
    let qe99_two = row[5].as_f64().expect("quantileExact(0.99, duration_ns) float");

    assert_eq!(med.to_bits(), 2_500_500_000.0_f64.to_bits(), "TRA-84: median got {med}");
    assert_eq!(p50.to_bits(), 2_500_500_000.0_f64.to_bits(), "TRA-84: p50 got {p50}");
    assert_eq!(p95.to_bits(), 4_750_050_000.0_f64.to_bits(), "TRA-84: p95 got {p95}");
    assert_eq!(p99.to_bits(), 4_950_010_000.0_f64.to_bits(), "TRA-84: p99 got {p99}");
    assert_eq!(qe99.to_bits(), 4_951_000_000.0_f64.to_bits(), "TRA-84/234: quantileExact(0.99) got {qe99}");
    assert_eq!(qe99_two.to_bits(), 4_951_000_000.0_f64.to_bits(), "TRA-84/234: quantileExact(0.99, col) got {qe99_two}");
    let JsonValue::Array(ref qarr) = row[6] else {
        panic!("expected Array from quantilesExact, got {:?}", row[6]);
    };
    assert_eq!(qarr.len(), 2);
    assert_eq!(qarr[0].as_f64().unwrap().to_bits(), 2_501_000_000.0_f64.to_bits());
    assert_eq!(qarr[1].as_f64().unwrap().to_bits(), 4_951_000_000.0_f64.to_bits());

    // Positive control: grouped exact quantiles with GROUP BY user_id also exact!
    let grp = db
        .query("SELECT user_id, p99(duration_ns), quantileExact(0.99)(duration_ns), quantileExact(0.99, duration_ns) FROM spans GROUP BY user_id")
        .unwrap();
    assert_eq!(grp.rows.len(), 1);
    assert_eq!(grp.rows[0][1].as_f64().unwrap().to_bits(), 4_950_010_000.0_f64.to_bits());
    assert_eq!(grp.rows[0][2].as_f64().unwrap().to_bits(), 4_951_000_000.0_f64.to_bits());
    assert_eq!(grp.rows[0][3].as_f64().unwrap().to_bits(), 4_951_000_000.0_f64.to_bits());

    let _ = std::fs::remove_dir_all(&dir);
}

const LEVELS: [f64; 5] = [0.01, 0.5, 0.9, 0.99, 0.999];
const SHORTHANDS: [(&str, f64); 7] = [
    ("p25", 25.0),
    ("p50", 50.0),
    ("p75", 75.0),
    ("p90", 90.0),
    ("p95", 95.0),
    ("p99", 99.0),
    ("median", 50.0),
];

fn check_exact_quantiles_across_segments(n: u64) {
    // Clean up large generated fixtures even on an assertion failure.
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = Fixture(make_temp_dir("distinct"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.disable_inmem_secondary_indexes = true;
    cfg.auto_cost_estimation = false;
    cfg.auto_sketch_embeddings = false;
    cfg.span_memtable_flush_rows = 65_536;
    cfg.max_query_memory_bytes = 2 * 1024 * 1024 * 1024;
    cfg.max_query_ms = None;
    cfg.query_spill_threshold_bytes = Some(4096);
    let db = TrajectDb::open(cfg).unwrap();
    let sample = |k| {
        let mut span = make_span(k);
        span.trace_id = TraceId([1; 16]);
        span.model = "sample".into();
        span.end_ns = span.start_ns + k * 1000;
        span
    };
    let batch = if n < 4000 { 1000 } else { 40_000 };
    for start in (1..n).step_by(batch) {
        let end = (start + batch as u64).min(n);
        db.ingest_spans((start..end).map(sample).collect()).unwrap();
        db.flush().unwrap();
    }
    let mut singleton = sample(n + 1);
    singleton.model = "control".into();
    singleton.end_ns = singleton.start_ns + 17;
    db.ingest_spans(vec![sample(n), singleton]).unwrap();
    let stats = db.stats().unwrap();
    assert!(stats.columnar_segments >= 2);
    assert_eq!(stats.memtable_spans, 2);
    eprintln!(
        "n={n} segments={} memtable={}",
        stats.columnar_segments, stats.memtable_spans
    );

    // Put a hybrid leaf first to expose accidental sharing with an exact leaf.
    let mut projections = vec![
        "count(*) AS n".to_owned(),
        "quantile(0.99)(duration_ns) AS approx".into(),
    ];
    for (i, p) in LEVELS.iter().enumerate() {
        projections.push(format!("quantileExact({p})(duration_ns) AS param_{i}"));
        projections.push(format!("quantileExact({p}, duration_ns) AS direct_{i}"));
    }
    projections.push("quantilesExact(0.01,0.5,0.9,0.99,0.999)(duration_ns) AS qs".into());
    for (name, _) in SHORTHANDS {
        projections.push(format!("{name}(duration_ns) AS {name}_value"));
    }
    let columns = projections.join(", ");

    // ClickHouse exact ranks select an observed value. Shorthands interpolate.
    // Compute both from a sorted oracle independent of the selection kernels.
    let mut sorted: Vec<f64> = (1..=n).rev().map(|k| (k * 1000) as f64).collect();
    sorted.sort_unstable_by(f64::total_cmp);
    let exact = LEVELS.map(|p| sorted[((p * n as f64).floor() as usize).min(sorted.len() - 1)]);
    let interpolated = SHORTHANDS.map(|(_, pct)| {
        let r = pct / 100. * (sorted.len() - 1) as f64;
        let f = r - r.floor();
        let want = sorted[r.floor() as usize] * (1. - f) + sorted[r.ceil() as usize] * f;
        assert_eq!(
            want.to_bits(),
            trajectdb::eval::stats::percentile(&sorted, pct).to_bits()
        );
        want
    });
    for grouped in [false, true] {
        let run = |distinct: bool| {
            // Materialize only the two required columns for the large row oracle.
            let (prefix, source) = match (distinct, n) {
                (true, 1_000_000) => (
                    "WITH samples AS (SELECT duration_ns, model FROM spans) SELECT DISTINCT",
                    "samples",
                ),
                (true, _) => ("SELECT DISTINCT", "spans"),
                (false, _) => ("SELECT", "spans"),
            };
            let sql = if grouped {
                format!("{prefix} {columns}, model FROM {source} GROUP BY model")
            } else {
                format!("{prefix} {columns} FROM {source} WHERE model = 'sample'")
            };
            let mut result = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("n={n}, {sql}: {e}"));
            eprintln!(
                "n={n} grouped={grouped} distinct={distinct} scanned={} rows={} elapsed_ms={:.2}",
                result.segments_scanned,
                result.rows.len(),
                result.elapsed_ms
            );
            // The outer query of the CTE form reads materialized rows, not segments.
            if source == "spans" {
                assert!(result.segments_scanned >= 2, "{sql}");
            }
            assert_eq!(result.rows.len(), if grouped { 2 } else { 1 });
            if grouped {
                result
                    .rows
                    .sort_by(|a, b| a[20].as_str().cmp(&b[20].as_str()));
                assert_eq!(result.rows[0][20].as_str(), Some("control"));
                assert_eq!(result.rows[1][20].as_str(), Some("sample"));
            }
            for (index, row) in result.rows.iter_mut().enumerate() {
                let control = grouped && index == 0;
                assert_eq!(row[0], JsonValue::Int(if control { 1 } else { n as i64 }));
                let check = |cell: &JsonValue, expected: f64| {
                    let want = if control { 17. } else { expected };
                    assert_eq!(
                        cell.as_f64().unwrap().to_bits(),
                        want.to_bits(),
                        "n={n}, {sql}: {cell:?} vs {want}"
                    );
                };
                let plural = row[12].as_array().unwrap();
                assert_eq!(plural.len(), LEVELS.len());
                for (i, value) in exact.iter().enumerate() {
                    check(&row[2 + 2 * i], *value);
                    check(&row[3 + 2 * i], *value);
                    check(&plural[i], *value);
                }
                for (cell, expected) in row[13..20].iter().zip(interpolated) {
                    check(cell, expected);
                }
                // The approximate control has different semantics on the two paths.
                row.remove(1);
            }
            result.rows
        };
        assert_eq!(run(false), run(true), "n={n} grouped={grouped}");
    }
    assert!(dir.0.join(".spill").is_dir(), "grouped spill did not run");
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
}

#[test]
fn exact_quantiles_and_shorthands_match_distinct_across_segments() {
    // Set TRA84_FULL=1 to add the one-million-row run. Its SELECT DISTINCT
    // reference materializes every row.
    let full = std::env::var_os("TRA84_FULL").is_some();
    let sizes: &[u64] = if full {
        &[3000, 50_000, 1_000_000]
    } else {
        &[3000, 50_000]
    };
    for &n in sizes {
        check_exact_quantiles_across_segments(n);
    }
}
