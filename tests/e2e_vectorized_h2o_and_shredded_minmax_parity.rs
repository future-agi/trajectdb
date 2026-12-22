//! End-to-end parity & regression tests for:
//! 1. Vectorized `MIN`/`MAX`/`SUM`/`AVG` on shredded numeric span attributes (including ungrouped
//!    SIMD, Dict/DictRle SoA GROUP BY with spilling, mixed string/numeric fallback, and NaN parity).
//! 2. Vectorized `MEDIAN`, `STDDEV_SAMP`/`STDDEV_POP`/`VAR_SAMP`/`VAR_POP`, and
//!    `CORR`/`COVAR_POP`/`COVAR_SAMP` in `.ctseg` `CustomFastAgg`.
//! 3. Vectorized streaming 2-table `LEFT OUTER JOIN` aggregation (unique & duplicate right keys,
//!    empty right table, NULL keys, String keys, GROUP BY, ON/WHERE residuals, anti-join).
//! 4. Vectorized streaming partitioned Top-K `ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...) <= K`
//!    (Tier-1 Int64/Float64 fast path and Tier-2 general multi-column/payload/residual path).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

static TEST_CTR: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let n = TEST_CTR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_vec_h2o_minmax_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn assert_json_close(actual: &JsonValue, expected: &JsonValue, tol: f64, ctx: &str) {
    match (actual, expected) {
        (JsonValue::Null, JsonValue::Null) => {}
        (JsonValue::Bool(a), JsonValue::Bool(b)) => assert_eq!(a, b, "{ctx}"),
        (JsonValue::Int(a), JsonValue::Int(b)) => assert_eq!(a, b, "{ctx}"),
        (JsonValue::String(a), JsonValue::String(b)) => assert_eq!(a, b, "{ctx}"),
        (JsonValue::Float(a), JsonValue::Float(b)) => {
            if a.is_nan() && b.is_nan() {
                return;
            }
            let scale = a.abs().max(b.abs()).max(1.0);
            assert!(
                (a - b).abs() <= tol * scale,
                "{ctx}: float mismatch actual={a:?} expected={b:?}"
            );
        }
        (JsonValue::Int(a), JsonValue::Float(b)) | (JsonValue::Float(b), JsonValue::Int(a)) => {
            let af = *a as f64;
            let scale = af.abs().max(b.abs()).max(1.0);
            assert!(
                (af - b).abs() <= tol * scale,
                "{ctx}: numeric mismatch actual={actual:?} expected={expected:?}"
            );
        }
        _ => panic!("{ctx}: type/value mismatch actual={actual:?} expected={expected:?}"),
    }
}

fn assert_rows_parity(
    actual: &[Vec<JsonValue>],
    expected: &[Vec<JsonValue>],
    tol: f64,
    label: &str,
) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{label}: row count mismatch (actual={}, expected={})",
        actual.len(),
        expected.len()
    );
    for (ri, (ar, er)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(ar.len(), er.len(), "{label} row {ri}: column count mismatch");
        for (ci, (av, ev)) in ar.iter().zip(er.iter()).enumerate() {
            assert_json_close(av, ev, tol, &format!("{label} row {ri} col {ci}"));
        }
    }
}

#[test]
fn test_shredded_numeric_attr_minmax_fast_and_mixed_parity() {
    let g = make_temp_dir("shredded_minmax");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    // Exercise spill guard with strictly numeric shredded attributes active.
    cfg.query_spill_threshold_bytes = Some(64 * 1024);
    let db = TrajectDb::open(cfg).unwrap();

    let models = ["gpt-4o", "claude-3", "gemini-2", "empty-attr"];
    let big_base: i64 = 9_007_199_254_740_993; // 2^53 + 1

    // Segment 0: strictly numeric Floats & Ints + mixed attribute (Ints here).
    let mut seg0 = Vec::new();
    for i in 0..400usize {
        let m = models[i % models.len()];
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: m.into(),
            kind: SpanKind::Llm,
            status: if i % 5 == 0 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            start_ns: ts,
            end_ns: ts + 10_000_000,
            cost_usd: (i as f64) * 0.001,
            ..Span::default()
        };
        if m != "empty-attr" {
            let fval = -50.5 + (i as f64) * 0.75;
            sp.attributes
                .insert("score_f".into(), JsonValue::Float(fval));
            sp.attributes
                .insert("score_i".into(), JsonValue::Int(big_base - (i as i64) * 3));
            sp.attributes
                .insert("mixed_v".into(), JsonValue::Int((i % 20) as i64));
        }
        seg0.push(sp);
    }
    db.ingest_spans(seg0).unwrap();
    db.flush().unwrap();

    // Segment 1: strictly numeric Floats (including NaN in `nan_f`) & Ints + String in `mixed_v`.
    let mut seg1 = Vec::new();
    for i in 400..800usize {
        let m = models[i % models.len()];
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: m.into(),
            kind: SpanKind::Llm,
            status: if i % 5 == 0 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            start_ns: ts,
            end_ns: ts + 10_000_000,
            cost_usd: (i as f64) * 0.001,
            ..Span::default()
        };
        if m != "empty-attr" {
            let fval = -100.25 + (i as f64) * 0.5;
            sp.attributes
                .insert("score_f".into(), JsonValue::Float(fval));
            sp.attributes
                .insert("score_i".into(), JsonValue::Int(big_base + (i as i64) * 5));
            if i == 401 {
                sp.attributes
                    .insert("mixed_v".into(), JsonValue::String("zzz".into()));
            } else {
                sp.attributes
                    .insert("mixed_v".into(), JsonValue::Float((i % 30) as f64 + 0.5));
            }
            let nv = if i == 404 { f64::NAN } else { (i as f64) - 400.0 };
            sp.attributes.insert("nan_f".into(), JsonValue::Float(nv));
        }
        seg1.push(sp);
    }
    db.ingest_spans(seg1).unwrap();
    db.flush().unwrap();

    // Memtable rows to verify segment + memtable merge parity.
    let mut mem = Vec::new();
    for i in 800..820usize {
        let m = models[i % models.len()];
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: m.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: ts,
            end_ns: ts + 10_000_000,
            cost_usd: (i as f64) * 0.001,
            ..Span::default()
        };
        if m != "empty-attr" {
            sp.attributes
                .insert("score_f".into(), JsonValue::Float(999.5 - (i as f64)));
            sp.attributes
                .insert("score_i".into(), JsonValue::Int(-(i as i64)));
            sp.attributes
                .insert("mixed_v".into(), JsonValue::Int(-10));
        }
        mem.push(sp);
    }
    db.ingest_spans(mem).unwrap();

    // Compare vectorized path against generic row path (via CTE materialization).
    let queries = [
        (
            "ungrouped_all_attrs",
            "SELECT COUNT(*), SUM(cost_usd), MIN(attributes.score_f), MAX(attributes.score_f), \
             SUM(attributes.score_f), AVG(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i), \
             MIN(attributes.mixed_v), MAX(attributes.mixed_v), \
             MIN(attributes.nan_f), MAX(attributes.nan_f) FROM spans",
            "WITH s AS (SELECT * FROM spans) \
             SELECT COUNT(*), SUM(cost_usd), MIN(attributes.score_f), MAX(attributes.score_f), \
             SUM(attributes.score_f), AVG(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i), \
             MIN(attributes.mixed_v), MAX(attributes.mixed_v), \
             MIN(attributes.nan_f), MAX(attributes.nan_f) FROM s",
        ),
        (
            "ungrouped_filtered",
            "SELECT COUNT(*), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i) \
             FROM spans WHERE status = 'ERROR'",
            "WITH s AS (SELECT * FROM spans WHERE status = 'ERROR') \
             SELECT COUNT(*), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i) FROM s",
        ),
        (
            "grouped_model_strict_numeric_soa",
            "SELECT model, COUNT(*), SUM(cost_usd), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i), \
             MIN(attributes.nan_f), MAX(attributes.nan_f) \
             FROM spans GROUP BY model ORDER BY model",
            "WITH s AS (SELECT * FROM spans) \
             SELECT model, COUNT(*), SUM(cost_usd), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i), \
             MIN(attributes.nan_f), MAX(attributes.nan_f) \
             FROM s GROUP BY model ORDER BY model",
        ),
        (
            "grouped_model_filtered_strict_numeric",
            "SELECT model, COUNT(*), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i) \
             FROM spans WHERE status = 'OK' GROUP BY model ORDER BY model",
            "WITH s AS (SELECT * FROM spans WHERE status = 'OK') \
             SELECT model, COUNT(*), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i) \
             FROM s GROUP BY model ORDER BY model",
        ),
        (
            "grouped_model_mixed_type",
            "SELECT model, MIN(attributes.mixed_v), MAX(attributes.mixed_v) \
             FROM spans GROUP BY model ORDER BY model",
            "WITH s AS (SELECT * FROM spans) \
             SELECT model, MIN(attributes.mixed_v), MAX(attributes.mixed_v) \
             FROM s GROUP BY model ORDER BY model",
        ),
    ];

    for (label, fast_sql, generic_sql) in queries {
        let fast_res = db.query(fast_sql).unwrap();
        let gen_res = db.query(generic_sql).unwrap();
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
    }
}

#[test]
fn test_custom_table_vectorized_median_stddev_corr_parity() {
    let g = make_temp_dir("ct_stats");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE h2o_x (\
            id2 String, id4 Int64, id5 Int64, v1 Int64, v2 Int64, v3 Float64\
         ) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();

    // Flush 2 distinct `.ctseg` segments + leave live memtable rows to verify cross-segment merge!
    for seg in 0..3usize {
        let mut vals = Vec::new();
        for i in 0..300usize {
            let row_id = seg * 300 + i;
            let id2 = format!("id{:03}", (row_id % 7) + 1);
            let id4 = ((row_id / 3) % 5) as i64 + 1;
            let id5 = ((row_id / 5) % 4) as i64 + 1;
            let v1 = ((row_id * 17 + 3) % 11) as i64 - 5;
            let v2 = ((row_id * 29 + 7) % 19) as i64 - 9;
            let v3 = ((row_id * 37 % 1000) as f64) * 0.125 - 25.0;
            if row_id % 13 == 0 {
                vals.push(format!("('{id2}', {id4}, {id5}, NULL, {v2}, NULL)"));
            } else {
                vals.push(format!("('{id2}', {id4}, {id5}, {v1}, {v2}, {v3})"));
            }
        }
        // Edge-case groups:
        // - id4=90, id5=90: 1 single row (STDDEV_SAMP/VAR_SAMP/CORR => NULL, MEDIAN => value, STDDEV_POP => 0)
        // - id4=91, id5=91: constant values (CORR => NULL because sxx == 0, STDDEV_SAMP => 0)
        // - id4=92, id5=92: all NULL values (MEDIAN/STDDEV_SAMP/CORR => NULL)
        if seg == 0 {
            vals.push("('single', 90, 90, 42, 100, 12.5)".into());
            vals.push("('const', 91, 91, 7, 7, 3.5)".into());
            vals.push("('const', 91, 91, 7, 7, 3.5)".into());
            vals.push("('const', 91, 91, 7, 7, 3.5)".into());
            vals.push("('allnull', 92, 92, NULL, NULL, NULL)".into());
        }
        let sql = format!(
            "INSERT INTO h2o_x (id2, id4, id5, v1, v2, v3) VALUES {}",
            vals.join(",")
        );
        db.query(&sql).unwrap();
        if seg < 2 {
            db.flush().unwrap();
        }
    }

    let queries = [
        (
            "g6_median_stddev_samp_2d",
            "SELECT id4, id5, MEDIAN(v3) AS median_v3, STDDEV_SAMP(v3) AS sd_v3 \
             FROM h2o_x GROUP BY id4, id5 ORDER BY id4, id5",
            "WITH t AS (SELECT * FROM h2o_x) \
             SELECT id4, id5, MEDIAN(v3) AS median_v3, STDDEV_SAMP(v3) AS sd_v3 \
             FROM t GROUP BY id4, id5 ORDER BY id4, id5",
        ),
        (
            "g9_pow_corr_2d",
            "SELECT id2, id4, POW(CORR(v1, v2), 2) AS r2 \
             FROM h2o_x GROUP BY id2, id4 ORDER BY id2, id4",
            "WITH t AS (SELECT * FROM h2o_x) \
             SELECT id2, id4, POW(CORR(v1, v2), 2) AS r2 \
             FROM t GROUP BY id2, id4 ORDER BY id2, id4",
        ),
        (
            "ungrouped_all_stats",
            "SELECT MEDIAN(v3), STDDEV_SAMP(v3), STDDEV_POP(v3), VAR_SAMP(v3), VAR_POP(v3), \
             CORR(v1, v2), COVAR_SAMP(v1, v2), COVAR_POP(v1, v2), CORR(v1, v1) FROM h2o_x",
            "WITH t AS (SELECT * FROM h2o_x) \
             SELECT MEDIAN(v3), STDDEV_SAMP(v3), STDDEV_POP(v3), VAR_SAMP(v3), VAR_POP(v3), \
             CORR(v1, v2), COVAR_SAMP(v1, v2), COVAR_POP(v1, v2), CORR(v1, v1) FROM t",
        ),
        (
            "filtered_median_corr",
            "SELECT id4, MEDIAN(v3), STDDEV_SAMP(v3), CORR(v1, v2) \
             FROM h2o_x WHERE id4 <= 5 GROUP BY id4 ORDER BY id4",
            "WITH t AS (SELECT * FROM h2o_x WHERE id4 <= 5) \
             SELECT id4, MEDIAN(v3), STDDEV_SAMP(v3), CORR(v1, v2) \
             FROM t GROUP BY id4 ORDER BY id4",
        ),
    ];

    for (label, fast_sql, gen_sql) in queries {
        let fast_res = db.query(fast_sql).unwrap();
        let gen_res = db.query(gen_sql).unwrap();
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
    }
}

#[test]
fn test_custom_table_vectorized_left_join_agg_parity() {
    let g = make_temp_dir("ct_left_join");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE jx (id2 Int64, id5 String, grp String, v1 Float64, iv1 Int64) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jmedium (id2 Int64, id5 String, v2 Float64, iv2 Int64) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jdup (id2 Int64, v2 Float64) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jempty (id2 Int64, v2 Float64) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();

    // Populate `jx` across 2 flushed segments + memtable, including unmatched keys & NULL keys!
    for seg in 0..3usize {
        let mut vals = Vec::new();
        for i in 0..200usize {
            let r = seg * 200 + i;
            let grp = format!("g{}", r % 4);
            let v1 = (r as f64) * 0.5 + 1.0;
            let iv1 = (r as i64) * 3;
            if r % 19 == 0 {
                vals.push(format!("(NULL, NULL, '{grp}', {v1}, {iv1})"));
            } else {
                // Keys 1..=60 where jmedium only has 1..=40 -> 1/3 unmatched!
                let k = (r % 60) as i64 + 1;
                vals.push(format!("({k}, 'k{k}', '{grp}', {v1}, {iv1})"));
            }
        }
        db.query(&format!(
            "INSERT INTO jx (id2, id5, grp, v1, iv1) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
        if seg < 2 {
            db.flush().unwrap();
        }
    }

    // `jmedium`: unique keys 1..=40 + a NULL key row (must NEVER match NULL left keys!).
    {
        let mut vals = Vec::new();
        for k in 1..=40i64 {
            vals.push(format!("({k}, 'k{k}', {:.3}, {})", (k as f64) * 2.5, k * 10));
        }
        vals.push("(NULL, NULL, 9999.0, 9999)".into());
        db.query(&format!(
            "INSERT INTO jmedium (id2, id5, v2, iv2) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
        db.flush().unwrap();
    }

    // `jdup`: duplicate keys (each key in 1..=20 appears 2 or 3 times) + NULL key.
    {
        let mut vals = Vec::new();
        for k in 1..=20i64 {
            let reps = if k % 2 == 0 { 3 } else { 2 };
            for j in 0..reps {
                vals.push(format!("({k}, {:.3})", (k as f64) + (j as f64) * 0.1));
            }
        }
        vals.push("(NULL, 500.0)".into());
        db.query(&format!("INSERT INTO jdup (id2, v2) VALUES {}", vals.join(",")))
            .unwrap();
        db.flush().unwrap();
    }

    let queries = [
        (
            "j3_ungrouped_int_left_join",
            "SELECT COUNT(*) AS cnt, COUNT(r.v2) AS matched_cnt, \
             SUM(x.v1) AS sum_v1, SUM(r.v2) AS sum_v2, \
             SUM(x.iv1) AS sum_iv1, SUM(r.iv2) AS sum_iv2, \
             MIN(r.v2) AS min_v2, MAX(r.v2) AS max_v2 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT COUNT(*) AS cnt, COUNT(r.v2) AS matched_cnt, \
             SUM(x.v1) AS sum_v1, SUM(r.v2) AS sum_v2, \
             SUM(x.iv1) AS sum_iv1, SUM(r.iv2) AS sum_iv2, \
             MIN(r.v2) AS min_v2, MAX(r.v2) AS max_v2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_str_key_grouped",
            "SELECT x.grp, COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, \
             SUM(x.v1) AS sv1, AVG(r.v2) AS av2 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id5 = r.id5 \
             GROUP BY x.grp ORDER BY x.grp",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.grp, COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, \
             SUM(x.v1) AS sv1, AVG(r.v2) AS av2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id5 = r.id5 \
             GROUP BY x.grp ORDER BY x.grp",
        ),
        (
            "left_join_duplicate_right_keys",
            "SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM jx AS x LEFT JOIN jdup AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jdup) \
             SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_empty_right_table",
            "SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM jx AS x LEFT JOIN jempty AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jempty) \
             SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_anti_where_right_is_null",
            "SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             WHERE r.v2 IS NULL",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             WHERE r.v2 IS NULL",
        ),
        (
            "left_join_on_right_filter_keeps_unmatched_left",
            "SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 AND r.v2 > 50.0",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 AND r.v2 > 50.0",
        ),
    ];

    for (label, fast_sql, gen_sql) in queries {
        let fast_res = db.query(fast_sql).unwrap();
        let gen_res = db.query(gen_sql).unwrap();
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
    }
}

#[test]
fn test_custom_table_vectorized_row_number_topk_parity() {
    let g = make_temp_dir("ct_rn_topk");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE h2o_rn (id1 String, id4 Int64, id6 Int64, v1 Int64, v3 Float64) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();

    // Multi-segment flushed `.ctseg` + live memtable, including NULL partition keys, NULL order
    // keys, single-row partitions, and exact value ties!
    for seg in 0..3usize {
        let mut vals = Vec::new();
        for i in 0..250usize {
            let r = seg * 250 + i;
            let id1 = format!("s{}", r % 4);
            let id4 = (r % 5) as i64 + 1;
            let id6_s = if r % 31 == 0 {
                "NULL".to_string()
            } else {
                format!("{}", (r % 40) + 1)
            };
            let v1 = (r % 17) as i64;
            let v3_s = if r % 19 == 0 {
                "NULL".to_string()
            } else {
                // Include deliberate ties and negative floats
                format!("{:.3}", ((r * 23) % 100) as f64 * 0.5 - 15.0)
            };
            vals.push(format!("('{id1}', {id4}, {id6_s}, {v1}, {v3_s})"));
        }
        if seg == 0 {
            // Single-row partition
            vals.push("('solo', 99, 999, 1, 77.25)".into());
        }
        db.query(&format!(
            "INSERT INTO h2o_rn (id1, id4, id6, v1, v3) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
        if seg < 2 {
            db.flush().unwrap();
        }
    }

    let queries = [
        (
            "g8_tier1_desc_not_null",
            "SELECT id6, v3 AS largest2_v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY id6, largest2_v3 DESC",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 AS largest2_v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY id6, largest2_v3 DESC",
        ),
        (
            "tier1_desc_with_nulls",
            "SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn) t \
             WHERE rn <= 2 ORDER BY id6, rn",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 2 ORDER BY id6, rn",
        ),
        (
            "tier1_asc_nulls_last",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 ASC NULLS LAST) AS rn \
              FROM h2o_rn) t \
             WHERE rn = 1 ORDER BY id6",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 ASC NULLS LAST) AS rn \
              FROM base) t \
             WHERE rn = 1 ORDER BY id6",
        ),
        (
            "tier1_impossible_rn_le_0",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn) t \
             WHERE rn <= 0",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 0",
        ),
        (
            "tier2_multi_part_multi_order_payload_and_residual",
            "SELECT id1, id4, v3, v1, rn FROM \
             (SELECT id1, id4, v3, v1, ROW_NUMBER() OVER (PARTITION BY id1, id4 ORDER BY v3 DESC, v1 ASC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 3 AND v1 >= 2 ORDER BY id1, id4, rn",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id1, id4, v3, v1, rn FROM \
             (SELECT id1, id4, v3, v1, ROW_NUMBER() OVER (PARTITION BY id1, id4 ORDER BY v3 DESC, v1 ASC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 3 AND v1 >= 2 ORDER BY id1, id4, rn",
        ),
        (
            "tier2_exact_rn_eq_2",
            "SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn = 2 ORDER BY id6",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn = 2 ORDER BY id6",
        ),
    ];

    for (label, fast_sql, gen_sql) in queries {
        let fast_res = db.query(fast_sql).unwrap();
        let gen_res = db.query(gen_sql).unwrap();
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
    }
}
