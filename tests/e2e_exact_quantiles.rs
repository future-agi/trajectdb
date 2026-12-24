//! Regression test:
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
fn test_exact_quantiles_and_percentiles_above_2048_rows() {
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

/// The acceptance repro over durations 1000, 2000, ..., 10,000,000 ns (10,000 spans, one
/// flushed segment plus the memtable). `p99` and `median` interpolate linearly, like PostgreSQL
/// `percentile_cont`; `quantileExact` and `quantilesExact` select the element ClickHouse
/// `QuantileExact::getImpl` picks, `sorted[(size_t)(level * n)]`. Plain and DISTINCT agree, and
/// POST /api/v1/query returns the same values bit for bit.
#[test]
fn exact_quantile_repro_interpolates_shorthands_and_selects_clickhouse_elements() {
    let dir = make_temp_dir("repro");
    let mut cfg = DbConfig::new(&dir);
    // Off so the HTTP leg below evaluates the statement instead of reusing the direct result.
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let span = |k: u64| {
        let mut s = make_span(k);
        s.end_ns = s.start_ns + k * 1000;
        s.user_id = "repro".into();
        s
    };
    db.ingest_spans((1..=6000u64).map(span).collect()).unwrap();
    db.flush().unwrap();
    db.ingest_spans((6001..=10_000u64).map(span).collect()).unwrap();

    let sql = "SELECT p99(duration_ns) AS a, median(duration_ns) AS b, \
               quantileExact(0.99)(duration_ns) AS c, quantileExact(0.99, duration_ns) AS d, \
               quantilesExact(0.99)(duration_ns) AS e \
               FROM spans WHERE user_id = 'repro'";
    for (label, query) in [
        ("plain", sql.to_string()),
        ("distinct", sql.replacen("SELECT ", "SELECT DISTINCT ", 1)),
    ] {
        let res = db.query(&query).unwrap();
        assert_eq!(res.rows.len(), 1, "{label}");
        let row = &res.rows[0];
        let bits = |v: &JsonValue| v.as_f64().unwrap_or_else(|| panic!("{label}: {v:?}")).to_bits();
        // Linear interpolation is checked bit for bit against the library function and to the
        // nominal values within rounding (0.99 * 9999 is not exact in binary).
        let sorted: Vec<f64> = (1..=10_000u64).map(|k| (k * 1000) as f64).collect();
        let p99 = trajectdb::eval::stats::percentile(&sorted, 99.0);
        let p50 = trajectdb::eval::stats::percentile(&sorted, 50.0);
        assert!((p99 - 9_900_010.0).abs() < 1e-3, "p99 oracle {p99}");
        assert_eq!(p50.to_bits(), 5_000_500.0f64.to_bits(), "median oracle {p50}");
        assert_eq!(bits(&row[0]), p99.to_bits(), "{label}: a = p99");
        assert_eq!(bits(&row[1]), p50.to_bits(), "{label}: b = median");
        assert_eq!(bits(&row[2]), 9_901_000.0f64.to_bits(), "{label}: c = quantileExact(0.99)(x)");
        assert_eq!(bits(&row[3]), 9_901_000.0f64.to_bits(), "{label}: d = quantileExact(0.99, x)");
        let JsonValue::Array(ref e) = row[4] else {
            panic!("{label}: quantilesExact must be an array, got {:?}", row[4]);
        };
        assert_eq!(e.len(), 1, "{label}");
        assert_eq!(bits(&e[0]), 9_901_000.0f64.to_bits(), "{label}: quantilesExact(0.99)");

        // The same statement over POST /api/v1/query returns the same values, bit for bit.
        let mut body = std::collections::BTreeMap::new();
        body.insert("query".to_string(), JsonValue::String(query.clone()));
        let mut headers = std::collections::HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let req = trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers,
            body: JsonValue::Object(body).to_canonical_string().into_bytes(),
        };
        let resp = trajectdb::server::routes::handle_request(&db, &req);
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        assert_eq!(resp.status, 200, "{label}: POST /api/v1/query answered {text}");
        let parsed = trajectdb::codec::json::parse(&text)
            .unwrap_or_else(|e| panic!("{label}: response is not JSON ({e}): {text}"));
        let http_rows = parsed
            .get("rows")
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{label}: no rows in {text}"));
        assert_eq!(http_rows.len(), 1, "{label}: HTTP row count in {text}");
        for (i, name) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
            // Rows are objects keyed by column name when the names are unique, arrays otherwise.
            let cell = match &http_rows[0] {
                JsonValue::Object(m) => m.get(name),
                JsonValue::Array(a) => a.get(i),
                other => panic!("{label}: unexpected HTTP row {other:?}"),
            }
            .unwrap_or_else(|| panic!("{label}: HTTP row has no column {name}: {text}"));
            match (cell, &row[i]) {
                (JsonValue::Array(got), JsonValue::Array(want)) => {
                    assert_eq!(got.len(), want.len(), "{label}: HTTP {name} length");
                    for (g, w) in got.iter().zip(want.iter()) {
                        assert_eq!(bits(g), bits(w), "{label}: HTTP {name} element");
                    }
                }
                (got, want) => assert_eq!(bits(got), bits(want), "{label}: HTTP {name}"),
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Up to `max` levels within a few ulps of `k / n` (`0 < k < n`) for which the level as written
/// and the level after the earlier percent round trip (`level * 100 / 100`) truncate
/// `level * n` to different ranks. Short decimals such as `0.29` usually survive that round trip
/// unchanged, so without these levels a rank test cannot tell the two rules apart. Each level
/// prints in its shortest round-trip form and parses back to the same bits.
fn rank_separating_levels(n: u64, max: usize) -> Vec<f64> {
    let nf = n as f64;
    let mut found = Vec::new();
    for k in 1..n {
        let centre = (k as f64 / nf).to_bits();
        for bits in centre - 4..=centre + 4 {
            let level = f64::from_bits(bits);
            if level < 1.0 && (level * nf) as u64 != (level * 100.0 / 100.0 * nf) as u64 {
                found.push(level);
                if found.len() == max {
                    return found;
                }
            }
        }
    }
    assert!(!found.is_empty(), "no level near k/{n} separates the two rank rules");
    found
}

/// A statement applied from a replicated log keeps the earlier rank, computed on the level
/// after a round trip through a percentage (`level * 100 / 100`), so every voter and a replay
/// select the element the committing build selected. A direct statement uses the level as
/// written. Empty inputs give `NULL` and an array of `NULL` values on both paths.
#[test]
fn replicated_apply_keeps_the_earlier_exact_quantile_rank_and_empty_inputs_are_null() {
    let dir = make_temp_dir("apply_rank");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let n = 1000u64;
    db.ingest_spans((1..=n).map(make_span).collect()).unwrap();
    db.flush().unwrap();
    // Durations are k * 1_000_000 ns for k = 1..=n, so rank r holds (r + 1) * 1_000_000.
    let at_rank = |rank: usize| ((rank as u64 + 1) * 1_000_000) as f64;
    let last = n as usize - 1;
    let direct_rank = |level: f64| {
        if level < 1.0 {
            ((level * n as f64) as usize).min(last)
        } else {
            last
        }
    };
    let earlier_rank = |level: f64| {
        let p = (level * 100.0 / 100.0).clamp(0.0, 1.0);
        if p >= 1.0 {
            last
        } else {
            ((p * n as f64).floor() as usize).min(last)
        }
    };
    let mut levels = vec![0.0, 0.07, 0.29, 0.57, 0.999, 0.5, 0.33, 0.67, 1.0];
    levels.extend(rank_separating_levels(n, 8));
    // Without a level that separates the two rules, this test would pass with the apply guard
    // removed or with the earlier rule restored for direct statements.
    assert!(
        levels.iter().any(|&l| direct_rank(l) != earlier_rank(l)),
        "no level separates the direct rank from the replicated-apply rank"
    );
    let mut state = 0xD1B5_4A32_D192_ED03u64;
    while levels.len() < 64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        levels.push((state % 1000) as f64 / 1000.0);
    }
    for chunk in levels.chunks(8) {
        let cols: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(i, l)| format!("quantileExact({l})(duration_ns) AS q{i}"))
            .collect();
        let sql = format!("SELECT {} FROM spans WHERE user_id = 'u_all'", cols.join(", "));
        let direct = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        let applied = db
            .query_as_role_replicated_apply(&sql, None)
            .unwrap_or_else(|e| panic!("apply {sql}: {e}"));
        for (i, &level) in chunk.iter().enumerate() {
            assert_eq!(
                direct.rows[0][i].as_f64().unwrap().to_bits(),
                at_rank(direct_rank(level)).to_bits(),
                "direct quantileExact({level})"
            );
            assert_eq!(
                applied.rows[0][i].as_f64().unwrap().to_bits(),
                at_rank(earlier_rank(level)).to_bits(),
                "replicated apply quantileExact({level})"
            );
        }
    }

    // No value passes the condition: NULL and an array of NULL values.
    let empty_sql = "SELECT quantileExactIf(0.5)(duration_ns, duration_ns < 0) AS one, \
                     quantilesExactIf(0.5, 0.9)(duration_ns, duration_ns < 0) AS many \
                     FROM spans WHERE user_id = 'u_all'";
    let expected = vec![vec![
        JsonValue::Null,
        JsonValue::Array(vec![JsonValue::Null, JsonValue::Null]),
    ]];
    assert_eq!(db.query(empty_sql).unwrap().rows, expected, "direct empty input");
    assert_eq!(
        db.query_as_role_replicated_apply(empty_sql, None).unwrap().rows,
        expected,
        "replicated apply empty input"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ungrouped exact quantile keeps every value in memory and fails with a resource-exhausted
/// error, not an estimate, when the values exceed the query memory budget. Under the same
/// budget, a plain aggregate and the estimating `quantile` over the same column succeed, so the
/// failure comes from the exact value buffer and not from the rest of the scan.
#[test]
fn ungrouped_exact_quantile_over_the_memory_budget_fails_with_resource_exhausted() {
    let dir = make_temp_dir("budget");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    // 256 KiB holds at most 32,768 eight-byte values; 200,000 values need about 1.6 MB.
    cfg.max_query_memory_bytes = 256 * 1024;
    let db = TrajectDb::open(cfg).unwrap();
    for start in (1..=200_000u64).step_by(50_000) {
        db.ingest_spans((start..start + 50_000).map(make_span).collect())
            .unwrap();
        db.flush().unwrap();
    }
    let plain = db
        .query("SELECT count(*), max(duration_ns) FROM spans")
        .unwrap_or_else(|e| panic!("count and max must fit the same budget: {e}"));
    assert_eq!(plain.rows[0][0].as_i64(), Some(200_000), "count(*)");
    assert_eq!(
        plain.rows[0][1].as_f64().map(f64::to_bits),
        Some(200_000_000_000.0f64.to_bits()),
        "max(duration_ns)"
    );
    let estimate = db
        .query("SELECT quantile(0.5)(duration_ns) FROM spans")
        .unwrap_or_else(|e| panic!("the estimating quantile must fit the same budget: {e}"));
    let median = estimate.rows[0][0]
        .as_f64()
        .unwrap_or_else(|| panic!("quantile(0.5) returned {:?}", estimate.rows[0][0]));
    // The sketch has about 1% relative error; the exact median is about 100,000 ms.
    assert!(
        (median / 100_000_000_000.0 - 1.0).abs() < 0.05,
        "quantile(0.5) estimate {median} is not near the median"
    );
    for sql in [
        "SELECT quantileExact(0.5)(duration_ns) FROM spans",
        "SELECT quantilesExact(0.5, 0.99)(duration_ns) FROM spans",
        "SELECT p99(duration_ns) FROM spans",
    ] {
        let err = db
            .query(sql)
            .expect_err("an exact quantile over the budget must fail, not estimate");
        assert!(
            matches!(err, trajectdb::error::DbError::ResourceExhausted(_)),
            "{sql}: expected a resource-exhausted error, got {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `quantileExact`, its two-argument form, `quantilesExact` and the `SELECT DISTINCT` row path
/// all pick `sorted[(size_t)(level * n)]` (the last element for `level >= 1`) for levels written
/// in SQL, including short decimals whose product with `n` lies close to an integer, and levels
/// at which the earlier percent round trip (`level * 100 / 100`) would select a different rank.
#[test]
fn exact_quantile_rank_is_level_times_n_truncated_for_every_path() {
    let levels: Vec<f64> = {
        let mut v = vec![0.0, 1.0, 0.07, 0.29, 0.57, 0.999, 0.001, 0.5, 0.33, 0.67, 0.9999];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        while v.len() < 40 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            v.push((state % 1000) as f64 / 1000.0);
        }
        v.extend(rank_separating_levels(1000, 4));
        v.extend(rank_separating_levels(3001, 4));
        v
    };
    // The test fails if the earlier percent round trip comes back for direct statements.
    for n in [1000u64, 3001] {
        let nf = n as f64;
        assert!(
            levels
                .iter()
                .any(|&l| (l * nf) as u64 != (l * 100.0 / 100.0 * nf) as u64),
            "no level separates the written-level rank from the percent round trip at n = {n}"
        );
    }
    let dir = make_temp_dir("levels");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let mut next_id = 1u64;
    for n in [1u64, 2, 3, 10, 1000, 3001] {
        let group = format!("n{n}");
        // Durations n*1000, (n-1)*1000, ..., 1000 ns, split over a flushed segment and the memtable.
        let mut first: Vec<Span> = (1..=n)
            .rev()
            .map(|k| {
                let mut s = make_span(next_id);
                next_id += 1;
                s.end_ns = s.start_ns + k * 1000;
                s.user_id = group.clone();
                s
            })
            .collect();
        let rest = first.split_off(first.len().div_ceil(2));
        db.ingest_spans(first).unwrap();
        db.flush().unwrap();
        if !rest.is_empty() {
            db.ingest_spans(rest).unwrap();
        }
        let expected = |level: f64| -> f64 {
            let rank = if level < 1.0 {
                ((level * n as f64) as usize).min(n as usize - 1)
            } else {
                n as usize - 1
            };
            ((rank as u64 + 1) * 1000) as f64
        };
        for chunk in levels.chunks(8) {
            let mut cols = Vec::new();
            for level in chunk {
                cols.push(format!("quantileExact({level})(duration_ns)"));
                cols.push(format!("quantileExact({level}, duration_ns)"));
            }
            let list = chunk.iter().map(|l| l.to_string()).collect::<Vec<_>>().join(", ");
            cols.push(format!("quantilesExact({list})(duration_ns)"));
            let sql = format!(
                "SELECT {} FROM spans WHERE user_id = '{group}'",
                cols.join(", ")
            );
            let plain = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let distinct = db
                .query(&sql.replacen("SELECT ", "SELECT DISTINCT ", 1))
                .unwrap_or_else(|e| panic!("DISTINCT {sql}: {e}"));
            assert_eq!(plain.rows, distinct.rows, "n={n}: plain and DISTINCT differ for {sql}");
            let row = &plain.rows[0];
            let JsonValue::Array(ref plural) = row[2 * chunk.len()] else {
                panic!("n={n}: quantilesExact must be an array for {sql}");
            };
            assert_eq!(plural.len(), chunk.len());
            for (i, &level) in chunk.iter().enumerate() {
                let want = expected(level).to_bits();
                assert_eq!(row[2 * i].as_f64().unwrap().to_bits(), want, "n={n} quantileExact({level})(x)");
                assert_eq!(row[2 * i + 1].as_f64().unwrap().to_bits(), want, "n={n} quantileExact({level}, x)");
                assert_eq!(plural[i].as_f64().unwrap().to_bits(), want, "n={n} quantilesExact[{level}]");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
