//! Verifies that GROUP BY aggregations using `min`/`max`/`sum`/`avg` over shredded span
//! attributes stay on the bounded-memory vectorized aggregation path instead of materializing
//! every span under a tight `max_query_memory_bytes` budget, while preserving exact value types
//! (including >2^53 Int64, strings, CDC-interned large strings, mixed Int/Float, NULLs, and
//! special floats), matching `MAX`/`MIN` tie-breaking and spill ordering, and charging string
//! accumulator heap bytes to the query memory budget.
//!
//! Regression origin and relationship to relative time-window budget exhaustion:
//! - Commit `f4b4ab0930617a25e61a51be71f32d0b10d50c93` (integrated onto `dev` in
//!   `4da7aedb6bcafb678702bbc0153f22d13ef30656`, carried into public `dev` in `56f6df76`) added
//!   `if matches!(ns, NumSrc::Attr(_) | NumSrc::AttrSq(_)) { return None; }` for `MIN`/`MAX`
//!   inside `try_vectorized_span_aggregation` so attributes would preserve exact types on the
//!   row path. Because `expr_needs_payload_hydration` returns `true` for `attributes.*`, returning
//!   `None` tripped `needs_payload_fallback` onto the full-span row path
//!   (`for_each_row_group_filtered`), which reserves `512 + sp.output_text.len()` bytes per span
//!   before aggregating (`524,289 * 512 = 268,435,968 > 268,435,456` bytes at the default 256 MiB
//!   budget).
//! - Relative time-window (`now() - INTERVAL` / `toStartOfInterval` / `toStartOfTenMinutes` /
//!   `toStartOfMonth` / `toMonday`) budget failures had different upstream triggers (heavy-list
//!   marking, unfolded relative bounds, and unsupported time-bucket keys, fixed separately in
//!   `c0e4091b200dac303bf552c85f017f761ab28fbc` and `fc846823103bb0a26ef39b08f30b58f9758844da`),
//!   but hit the same downstream per-span (`512 + output_text.len()` B/span) and row-materializing
//!   (`1,024` B/row) fallback cliff once vectorized aggregation was circumvention.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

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
    let dir = std::env::temp_dir().join(format!("trajectdb_attr_agg_mem_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn group_by_attr_min_max_sum_avg_stay_within_memory_budget_and_preserve_types() {
    let g = DirGuard(temp_dir("budget"));
    // 512 KiB budget: full-span fallback charges >= 512 B/span (~1,024 spans max).
    // With 4,600 spans across 3 flushed segments + live memtable, any fallback fails with
    // `max_query_memory_bytes`.
    let mut cfg = DbConfig::new(&g.0);
    cfg.max_query_memory_bytes = 512 * 1024;
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    const SEG_COUNT: usize = 3;
    const ROWS_PER_SEG: usize = 1_500;
    const MEM_ROWS: usize = 100;
    const BIG_INT_BASE: i64 = 9_007_199_254_740_993; // 2^53 + 1

    let models = ["m0", "m1", "m2", "m3"];
    let tiers = ["alpha", "beta", "gamma", "omega"];

    let mut expected_lat_min = [f64::INFINITY; 4];
    let mut expected_lat_max = [f64::NEG_INFINITY; 4];
    let mut expected_lat_sum = [0.0f64; 4];
    let mut expected_lat_cnt = [0u64; 4];
    let mut expected_id_min = [i64::MAX; 4];
    let mut expected_id_max = [i64::MIN; 4];

    let total_rows = SEG_COUNT * ROWS_PER_SEG + MEM_ROWS;
    let mut batch = Vec::with_capacity(ROWS_PER_SEG);
    for i in 0..total_rows {
        let seg_idx = i / ROWS_PER_SEG;
        let mi = i % models.len();
        let start_ns = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "op".into(),
            model: models[mi].into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + 5_000_000,
            ..Span::default()
        };

        // Leave m3 without `latency_ms` / `exact_id` to verify per-group NULL output.
        if mi < 3 {
            // Unique float per row so each segment exceeds attr_val_bloom's 1,024-value cap.
            let lat = 10.0 + (i as f64) * 0.25;
            sp.attributes
                .insert("latency_ms".into(), JsonValue::Float(lat));
            expected_lat_min[mi] = expected_lat_min[mi].min(lat);
            expected_lat_max[mi] = expected_lat_max[mi].max(lat);
            expected_lat_sum[mi] += lat;
            expected_lat_cnt[mi] += 1;

            let exact_id = BIG_INT_BASE + (i as i64) * 2;
            sp.attributes
                .insert("exact_id".into(), JsonValue::Int(exact_id));
            expected_id_min[mi] = expected_id_min[mi].min(exact_id);
            expected_id_max[mi] = expected_id_max[mi].max(exact_id);
        }

        // String attribute with small cardinality (kept inside attr_val_bloom).
        let tier = tiers[(i / 4) % tiers.len()];
        sp.attributes
            .insert("tier".into(), JsonValue::String(tier.into()));

        // Mixed Int/Float attribute across segments (pure Int in seg 0, pure Float in seg >= 1).
        if seg_idx == 0 {
            sp.attributes
                .insert("mixed_num".into(), JsonValue::Int(100 + (i % 50) as i64));
        } else {
            sp.attributes
                .insert("mixed_num".into(), JsonValue::Float(50.5 + (i % 200) as f64));
        }

        // Special float attribute covering -Inf, +Inf, NaN, and finite values.
        let special = match i % 5 {
            0 => f64::NEG_INFINITY,
            1 => -10.0,
            2 => 10.0,
            3 => f64::INFINITY,
            _ => f64::NAN,
        };
        sp.attributes
            .insert("special_f".into(), JsonValue::Float(special));

        sp.attributes
            .insert("only_null".into(), JsonValue::Null);

        batch.push(sp);
        if seg_idx < SEG_COUNT && batch.len() == ROWS_PER_SEG {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            db.flush().unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }

    // 1. Exact reproduction query: max(attributes.latency_ms) GROUP BY model.
    let res_max = db
        .query("SELECT model, max(attributes.latency_ms) FROM spans GROUP BY model ORDER BY model")
        .expect("max(attributes.latency_ms) GROUP BY model must stay within 512 KiB budget");
    assert_eq!(res_max.rows.len(), 4);
    for (mi, row) in res_max.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        if mi < 3 {
            match row[1] {
                JsonValue::Float(v) => assert!((v - expected_lat_max[mi]).abs() < 1e-9),
                ref other => panic!("expected Float for {}, got {other:?}", models[mi]),
            }
        } else {
            assert_eq!(row[1], JsonValue::Null);
        }
    }

    // 2. Sibling numeric aggregates together in one query.
    let res_all = db
        .query(
            "SELECT model, min(attributes.latency_ms), max(attributes.latency_ms), \
             sum(attributes.latency_ms), avg(attributes.latency_ms) \
             FROM spans GROUP BY model ORDER BY model",
        )
        .expect("min/max/sum/avg(attributes.latency_ms) GROUP BY model must stay within budget");
    assert_eq!(res_all.rows.len(), 4);
    for (mi, row) in res_all.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        if mi < 3 {
            let expected_avg = expected_lat_sum[mi] / expected_lat_cnt[mi] as f64;
            match (&row[1], &row[2], &row[3], &row[4]) {
                (
                    JsonValue::Float(mn),
                    JsonValue::Float(mx),
                    JsonValue::Float(sm),
                    JsonValue::Float(av),
                ) => {
                    assert!((mn - expected_lat_min[mi]).abs() < 1e-9);
                    assert!((mx - expected_lat_max[mi]).abs() < 1e-9);
                    assert!((sm - expected_lat_sum[mi]).abs() < 1e-5);
                    assert!((av - expected_avg).abs() < 1e-9);
                }
                other => panic!("unexpected aggregate types for {}: {other:?}", models[mi]),
            }
        } else {
            assert_eq!(row[1], JsonValue::Null);
            assert_eq!(row[2], JsonValue::Null);
            assert_eq!(row[3], JsonValue::Null);
            assert_eq!(row[4], JsonValue::Null);
        }
    }

    // 3. Exact Int64 > 2^53 preserved as JsonValue::Int without f64 rounding.
    let res_int = db
        .query(
            "SELECT model, min(attributes.exact_id), max(attributes.exact_id) \
             FROM spans GROUP BY model ORDER BY model",
        )
        .expect("min/max(attributes.exact_id) must stay within budget");
    assert_eq!(res_int.rows.len(), 4);
    for (mi, row) in res_int.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        if mi < 3 {
            assert_eq!(row[1], JsonValue::Int(expected_id_min[mi]));
            assert_eq!(row[2], JsonValue::Int(expected_id_max[mi]));
        } else {
            assert_eq!(row[1], JsonValue::Null);
            assert_eq!(row[2], JsonValue::Null);
        }
    }

    // 4. String attributes preserve string min/max values.
    let res_str = db
        .query(
            "SELECT model, min(attributes.tier), max(attributes.tier) \
             FROM spans GROUP BY model ORDER BY model",
        )
        .expect("min/max(attributes.tier) must stay within budget");
    assert_eq!(res_str.rows.len(), 4);
    for (mi, row) in res_str.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        assert_eq!(row[1], JsonValue::String("alpha".into()));
        assert_eq!(row[2], JsonValue::String("omega".into()));
    }

    // 5. Mixed Int/Float attribute across segments merges cleanly.
    let res_mixed = db
        .query(
            "SELECT model, min(attributes.mixed_num), max(attributes.mixed_num) \
             FROM spans GROUP BY model ORDER BY model",
        )
        .expect("min/max(attributes.mixed_num) must stay within budget");
    assert_eq!(res_mixed.rows.len(), 4);
    for (mi, row) in res_mixed.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        assert_ne!(row[1], JsonValue::Null);
        assert_ne!(row[2], JsonValue::Null);
        match (&row[1], &row[2]) {
            (JsonValue::Float(mn), JsonValue::Float(mx)) => {
                assert!(*mn >= 50.5 && *mn < 100.0, "unexpected mixed min {mn}");
                assert!(*mx > 200.0 && *mx <= 249.5, "unexpected mixed max {mx}");
            }
            other => panic!("expected Float min/max for mixed_num, got {other:?}"),
        }
    }

    // 6. Special float ordering skips NaN and matches row-path ordering (-Inf < finite < +Inf).
    let res_special = db
        .query(
            "SELECT model, min(attributes.special_f), max(attributes.special_f) \
             FROM spans GROUP BY model ORDER BY model",
        )
        .expect("min/max(attributes.special_f) must stay within budget");
    assert_eq!(res_special.rows.len(), 4);
    for (mi, row) in res_special.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        assert_eq!(row[1], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(row[2], JsonValue::Float(f64::INFINITY));
    }

    // 7. All-NULL attribute yields NULL for every group.
    let res_null = db
        .query(
            "SELECT model, min(attributes.only_null), max(attributes.only_null) \
             FROM spans GROUP BY model ORDER BY model",
        )
        .expect("min/max(attributes.only_null) must stay within budget");
    assert_eq!(res_null.rows.len(), 4);
    for (mi, row) in res_null.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(models[mi].into()));
        assert_eq!(row[1], JsonValue::Null);
        assert_eq!(row[2], JsonValue::Null);
    }

    // 8. Global ungrouped min/max over shredded attribute stays within budget too.
    let global_expected_min = expected_lat_min[0]
        .min(expected_lat_min[1])
        .min(expected_lat_min[2]);
    let global_expected_max = expected_lat_max[0]
        .max(expected_lat_max[1])
        .max(expected_lat_max[2]);
    let res_global = db
        .query("SELECT min(attributes.latency_ms), max(attributes.latency_ms) FROM spans")
        .expect("global min/max(attributes.latency_ms) must stay within 512 KiB budget");
    assert_eq!(res_global.rows.len(), 1);
    match (&res_global.rows[0][0], &res_global.rows[0][1]) {
        (JsonValue::Float(mn), JsonValue::Float(mx)) => {
            assert!((mn - global_expected_min).abs() < 1e-9);
            assert!((mx - global_expected_max).abs() < 1e-9);
        }
        other => panic!("expected Float global min/max, got {other:?}"),
    }
}

#[test]
fn group_by_attr_min_max_tie_breaking_spill_parity_cdc_and_string_budget() {
    // Part A: Tie-breaking parity (MIN keeps first equal, MAX keeps last equal), exact >2^53 Int
    // vs Float ordering, and cross-type ordering parity between in-memory and spilled vectorized
    // execution (proven vectorized via >1,200 spans under a 512 KiB budget), plus CDC-interned
    // large string (>= 2 KiB) content ordering on a separate attribute key.
    let g_parity = DirGuard(temp_dir("parity"));
    let run_parity_queries = |spill_thresh: Option<usize>| {
        let mut cfg = DbConfig::new(&g_parity.0);
        cfg.max_query_memory_bytes = 512 * 1024;
        cfg.enable_query_cache = false;
        cfg.query_spill_threshold_bytes = spill_thresh;
        let db = TrajectDb::open(cfg).unwrap();

        let big_int_plus_one: i64 = 9_007_199_254_740_993; // 2^53 + 1
        let big_float_exact: f64 = 9_007_199_254_740_992.0; // 2^53
        let large_a = format!("a_{}", "x".repeat(2_500));
        let large_z = format!("z_{}", "y".repeat(2_500));

        if spill_thresh.is_none() {
            let make_span = |idx: u64, model: &str, k: &str, v: JsonValue| {
                let start_ns = 1_700_000_000_000_000_000u64 + idx * 1_000_000;
                let mut sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: "op".into(),
                    model: model.into(),
                    kind: SpanKind::Llm,
                    status: SpanStatus::Ok,
                    start_ns,
                    end_ns: start_ns + 1_000_000,
                    ..Span::default()
                };
                sp.attributes.insert(k.into(), v);
                sp
            };

            // Segment 0 holds the first value of each test group plus 40 padding groups and 1,200
            // extra spans on `pad_000` (> 512 KiB / 512 B = 1,024 spans) so any full-span fallback
            // would exceed the 512 KiB query budget.
            let mut seg0 = Vec::with_capacity(1_300);
            // Group `tie_if`: Int(5) in seg 0, Float(5.0) in memtable -> min keeps Int(5), max keeps Float(5.0).
            seg0.push(make_span(0, "tie_if", "val", JsonValue::Int(5)));
            // Group `tie_fi`: Float(5.0) in seg 0, Int(5) in memtable -> min keeps Float(5.0), max keeps Int(5).
            seg0.push(make_span(1, "tie_fi", "val", JsonValue::Float(5.0)));
            // Group `exact_cmp`: Float(2^53) in seg 0, Int(2^53 + 1) in memtable -> Int > Float.
            seg0.push(make_span(
                2,
                "exact_cmp",
                "val",
                JsonValue::Float(big_float_exact),
            ));
            // Group `cross_type`: Numeric(10) in seg 0, String("2") in memtable -> Numeric < String.
            seg0.push(make_span(3, "cross_type", "val", JsonValue::Int(10)));
            // Separate CDC-interned attribute key so `attributes.val` stays strictly indexed on
            // the vectorized path while `attributes.cdc_val` verifies >= 2 KiB content ordering.
            seg0.push(make_span(
                4,
                "cdc_str",
                "cdc_val",
                JsonValue::String("b_mid".into()),
            ));
            seg0.push(make_span(
                5,
                "cdc_str",
                "cdc_val",
                JsonValue::String(large_a.clone()),
            ));
            for p in 0..40u64 {
                seg0.push(make_span(
                    10 + p,
                    &format!("pad_{p:03}"),
                    "val",
                    JsonValue::Int(p as i64),
                ));
            }
            for r in 0..1_200u64 {
                seg0.push(make_span(1_000 + r, "pad_000", "val", JsonValue::Int(0)));
            }
            db.ingest_spans(seg0).unwrap();
            db.flush().unwrap();

            // Memtable holds the second value of each test group plus 40 more padding groups.
            // Because only 1 flushed segment exists, segment 0 always runs before memtable in
            // deterministic order both in-memory and across ExternalHashAggregator spill merges.
            let mut mem = vec![
                make_span(5_000, "tie_if", "val", JsonValue::Float(5.0)),
                make_span(5_001, "tie_fi", "val", JsonValue::Int(5)),
                make_span(
                    5_002,
                    "exact_cmp",
                    "val",
                    JsonValue::Int(big_int_plus_one),
                ),
                make_span(5_003, "cross_type", "val", JsonValue::String("2".into())),
                make_span(5_004, "cdc_str", "cdc_val", JsonValue::String(large_z.clone())),
            ];
            for p in 40..80u64 {
                mem.push(make_span(
                    5_010 + p,
                    &format!("pad_{p:03}"),
                    "val",
                    JsonValue::Int(p as i64),
                ));
            }
            db.ingest_spans(mem).unwrap();
        }

        let res = db
            .query(
                "SELECT model, min(attributes.val), max(attributes.val) \
                 FROM spans GROUP BY model ORDER BY model",
            )
            .unwrap();
        assert_eq!(res.rows.len(), 85);
        let map: std::collections::BTreeMap<String, (JsonValue, JsonValue)> = res
            .rows
            .into_iter()
            .map(|r| {
                let JsonValue::String(m) = r[0].clone() else {
                    panic!("expected String model");
                };
                (m, (r[1].clone(), r[2].clone()))
            })
            .collect();

        assert_eq!(
            map["tie_if"],
            (JsonValue::Int(5), JsonValue::Float(5.0)),
            "spill_thresh={spill_thresh:?}: MIN keeps first equal, MAX keeps last equal"
        );
        assert_eq!(
            map["tie_fi"],
            (JsonValue::Float(5.0), JsonValue::Int(5)),
            "spill_thresh={spill_thresh:?}: MIN keeps first equal, MAX keeps last equal"
        );
        assert_eq!(
            map["exact_cmp"],
            (
                JsonValue::Float(big_float_exact),
                JsonValue::Int(big_int_plus_one)
            ),
            "spill_thresh={spill_thresh:?}: exact Int64>2^53 vs Float comparison"
        );
        assert_eq!(
            map["cross_type"],
            (JsonValue::Int(10), JsonValue::String("2".into())),
            "spill_thresh={spill_thresh:?}: Numeric < String type rank"
        );

        let res_cdc = db
            .query(
                "SELECT model, min(attributes.cdc_val), max(attributes.cdc_val) \
                 FROM spans WHERE model = 'cdc_str' GROUP BY model",
            )
            .unwrap();
        assert_eq!(res_cdc.rows.len(), 1);
        assert_eq!(
            (res_cdc.rows[0][1].clone(), res_cdc.rows[0][2].clone()),
            (JsonValue::String(large_a), JsonValue::String(large_z)),
            "spill_thresh={spill_thresh:?}: CDC-interned strings compare hydrated content"
        );
    };

    run_parity_queries(None);
    run_parity_queries(Some(2 * 1024));

    // Part B: String values held by MinJson/MaxJson on the vectorized path are charged to
    // max_query_memory_bytes. Use 450 B strings (<= 512 B value-Bloom length limit) across 800
    // groups (<= 1,024 unique values per key) so `big_label` stays strictly on the vectorized
    // path. Base group metadata for 800 groups is ~160-200 KiB (< 256 KiB), while adding 800 x
    // 450 B = 360 KiB of string heap exceeds 256 KiB without spill. Enabling a 64 KiB spill
    // threshold drains and releases MinJson string heap bytes incrementally so all 800 groups pass.
    let g_budget = DirGuard(temp_dir("str_budget"));
    {
        let mut cfg = DbConfig::new(&g_budget.0);
        cfg.max_query_memory_bytes = 256 * 1024;
        // Disable auto-spill (which defaults to max_query_memory_bytes / 2 when None) so we
        // strictly verify that MinJson string heap bytes are charged against max_query_memory_bytes.
        cfg.query_spill_threshold_bytes = Some(16 * 1024 * 1024);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        let payload = "s".repeat(445);
        let mut batch = Vec::with_capacity(800);
        for i in 0..800usize {
            let start_ns = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
            let mut sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "op".into(),
                model: format!("grp_{i:04}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns,
                end_ns: start_ns + 1_000_000,
                ..Span::default()
            };
            sp.attributes.insert(
                "big_label".into(),
                JsonValue::String(format!("{i:04}_{payload}")),
            );
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();

        let err = db
            .query("SELECT model, min(attributes.big_label) FROM spans GROUP BY model")
            .expect_err("800 groups x 450 B string MinJson must exceed 256 KiB budget");
        let msg = err.to_string();
        assert!(
            msg.contains("max_query_memory_bytes"),
            "expected max_query_memory_bytes error, got: {msg}"
        );
    }

    {
        let mut cfg = DbConfig::new(&g_budget.0);
        cfg.max_query_memory_bytes = 256 * 1024;
        cfg.query_spill_threshold_bytes = Some(64 * 1024);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        let res = db
            .query(
                "SELECT model, min(attributes.big_label) FROM spans GROUP BY model ORDER BY model",
            )
            .expect("with 64 KiB spill threshold, 800 groups x 450 B string MinJson must pass");
        assert_eq!(res.rows.len(), 800);
        assert_eq!(res.rows[0][0], JsonValue::String("grp_0000".into()));
        let expected_first = format!("0000_{}", "s".repeat(445));
        assert_eq!(res.rows[0][1], JsonValue::String(expected_first));
        assert_eq!(res.rows[799][0], JsonValue::String("grp_0799".into()));
        let expected_last = format!("0799_{}", "s".repeat(445));
        assert_eq!(res.rows[799][1], JsonValue::String(expected_last));
    }
}

#[test]
fn aggregate_payload_budget_tracks_live_groups_and_limit_winners() {
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;
    use trajectdb::DbError;

    let dir = DirGuard(temp_dir("payloads"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let prompt = |id| format!("input-{id:03}-{}", "p".repeat(32 * 1024));
    let response = |id| format!("output-{id:03}-{}", "r".repeat(32 * 1024));
    db.ingest_spans((1..=128u64).map(|id| {
        let mut sp = Span {
            trace_id: TraceId(u128::from(id).to_be_bytes()),
            span_id: SpanId(id.to_be_bytes()),
            start_ns: 1_790_000_000_000_000_000 + id,
            end_ns: 1_790_000_000_000_000_500 + id,
            output_text: response(id),
            ..Span::default()
        };
        sp.attributes.insert("input".into(), JsonValue::String(prompt(id)));
        sp
    }).collect()).unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        let run = |sql: &str, cancelled: bool| {
            let qc = QueryExecutionContext::new(None, 1024 * 1024, None);
            qc.cancel.store(cancelled, Ordering::Relaxed);
            let result = execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "", &qc);
            if result.is_ok() {
                assert_eq!(qc.exec_stats.vectorized_span_aggs(), 1);
            }
            (result, qc.used_bytes.load(Ordering::Relaxed))
        };
        for sql in [
            "SELECT trace_id, any(input) AS p FROM spans GROUP BY trace_id HAVING length(any(input)) > 0",
            "SELECT trace_id, anyLast(output) AS o FROM spans GROUP BY trace_id ORDER BY o LIMIT 1",
            "SELECT trace_id, any(input) AS p FROM spans GROUP BY trace_id",
        ] {
            let (result, used) = run(sql, false);
            assert!(matches!(result, Err(DbError::ResourceExhausted(_))), "{sql}, flushed={flushed}: {:?}", result.as_ref().map(|r| r.rows.len()));
            assert_eq!(used, 0, "{sql}, flushed={flushed}");
        }
        let sql = "SELECT trace_id, any(input), anyLast(output), anyLast(input) FROM spans GROUP BY trace_id ORDER BY trace_id LIMIT 1";
        let (result, used) = run(sql, false);
        let rows = result.unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][1], JsonValue::String(prompt(1)));
        assert_eq!(rows[0][2], JsonValue::String(response(1)));
        assert_eq!(rows[0][3], rows[0][1]);
        assert_eq!(used, 0);
        assert!(matches!(run(sql, true).0, Err(DbError::QueryCancelled(_))));
    }
}

/// Each path of the vectorized aggregation charges groups, keys, segment buffers and samples in
/// amounts of its own. Whatever it charged, it returns, and never bytes that the query around it
/// holds. Checked for finished queries and for ones that stop at any point of the budget.
#[test]
fn vectorized_aggregation_returns_exactly_what_it_reserved() {
    use trajectdb::DbError;
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;

    const HELD: usize = 4096 + 7;
    let dir = DirGuard(temp_dir("exact_release"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let ingest = |part: u64| {
        let spans = (0..600u64).map(|i| {
            let id = part * 600 + i;
            let start_ns = 1_790_000_000_000_000_000 + id * 60_000_000_000;
            let mut sp = Span {
                trace_id: TraceId(u128::from(id / 3 + 1).to_be_bytes()),
                span_id: SpanId((id + 1).to_be_bytes()),
                name: format!("name-{}", i % 40),
                model: format!("model-{}", i % 7),
                start_ns,
                end_ns: start_ns + 1_000_000 * (i % 50 + 1),
                input_tokens: i % 90,
                output_text: format!("answer {id}"),
                ..Span::default()
            };
            sp.attributes.insert("input".into(), JsonValue::String(format!("question {id}")));
            if i % 4 != 0 {
                sp.attributes.insert("tier".into(), JsonValue::Int((i % 5) as i64));
                sp.attributes.insert("label".into(), JsonValue::String(format!("label-{}", i % 60)));
            }
            sp
        });
        db.ingest_spans(spans.collect()).unwrap();
    };
    let aggregations = [
        "SELECT trace_id AS g, count() AS c FROM spans GROUP BY trace_id",
        "SELECT trace_id AS g, any(input) AS c FROM spans GROUP BY trace_id",
        "SELECT trace_id AS g, anyLast(output) AS c FROM spans GROUP BY trace_id ORDER BY c LIMIT 3",
        "SELECT model AS g, count() AS c FROM spans GROUP BY model",
        "SELECT model AS g, any(input) AS c FROM spans GROUP BY model",
        "SELECT model AS g, uniqExact(trace_id) AS c FROM spans GROUP BY model",
        "SELECT name AS g, count(DISTINCT span_id) AS c FROM spans WHERE input_tokens > 3 GROUP BY name",
        "SELECT name AS g, quantileExact(0.5)(duration_ms) AS c FROM spans GROUP BY name",
        "SELECT toStartOfHour(start_time) AS g, count() AS c FROM spans GROUP BY g",
        "SELECT toStartOfHour(start_time) AS g, any(output) AS c FROM spans GROUP BY g",
        "SELECT attributes.tier AS g, count() AS c FROM spans GROUP BY attributes.tier",
        "SELECT attributes.tier AS g, max(attributes.label) AS c FROM spans GROUP BY attributes.tier",
        "SELECT attributes.label AS g, uniqExact(model) AS c FROM spans GROUP BY attributes.label",
        "SELECT model AS g, name, min(attributes.label) AS c FROM spans GROUP BY model, name",
        "SELECT 1 AS g, uniqExact(span_id) AS c, median(duration_ms) FROM spans",
        "SELECT model AS g, hex(model) AS c FROM spans GROUP BY model",
        "SELECT trace_id AS g, count() AS c FROM spans GROUP BY trace_id ORDER BY hex(trace_id) LIMIT 5",
    ];
    db.query("CREATE TABLE wide (n Int64, pad String) ENGINE = MergeTree ORDER BY n").unwrap();
    let wide = (0..500).map(|n| {
        let pad = JsonValue::String("x".repeat(200));
        [("n".to_string(), JsonValue::Int(n)), ("pad".to_string(), pad)].into()
    });
    db.custom_tables().insert_rows("wide", wide.collect()).unwrap();
    // These rows are charged while the aggregation inside the query runs.
    let outer = "WITH held AS (SELECT n, pad FROM wide)";
    let nested = [
        format!("{outer} SELECT count(), max(length(pad)) FROM held WHERE n < (SELECT count() FROM ({{}}) a)"),
        format!("{outer}, a AS ({{}}) SELECT count(), max(length(pad)) FROM held WHERE n < (SELECT count() FROM a)"),
    ];
    let execute = |sql: &str, limit: usize| {
        let qc = QueryExecutionContext::new(None, limit, None);
        qc.reserve_memory(HELD).unwrap();
        let result = execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "", &qc);
        (result, qc.used_bytes.load(Ordering::Relaxed), qc.exec_stats.vectorized_span_aggs())
    };
    let run = |sql: &str, limit: usize| {
        let (result, used, vectorized) = execute(sql, limit);
        assert_eq!(used, HELD, "limit {limit}: {sql}");
        if result.is_ok() {
            assert_eq!(vectorized, 1, "{sql}");
        }
        result
    };
    // Unflushed rows, one segment, then two segments with rows in memory.
    for part in 0..3 {
        ingest(part);
        for aggregation in aggregations {
            let mut statements = vec![aggregation.to_string()];
            statements.extend(nested.iter().map(|sql| sql.replace("{}", aggregation)));
            for sql in statements {
                let rows = run(&sql, 256 << 20).unwrap_or_else(|e| panic!("{sql}: {e:?}")).rows;
                assert!(!rows.is_empty(), "{sql}");
                let mut refused = 0;
                for limit in (6..=20).map(|shift| HELD + (1usize << shift)) {
                    match run(&sql, limit) {
                        Ok(result) => assert_eq!(result.rows.len(), rows.len(), "{sql}"),
                        Err(DbError::ResourceExhausted(_)) => refused += 1,
                        Err(e) => panic!("limit {limit}: {sql}: {e:?}"),
                    }
                }
                assert!(refused > 0, "no limit stopped {sql}");
            }
        }
        // A search keeps its hits until the query ends. The aggregation works on copies of them,
        // here one for WHERE and one for the condition, and returns those.
        let search = "SELECT model, count(), countIf(MATCHES 'answer') FROM spans WHERE MATCHES 'answer' GROUP BY model";
        let (result, used, vectorized) = execute(search, 256 << 20);
        let hits: i64 = result.unwrap().rows.iter().map(|row| row[1].as_i64().unwrap()).sum();
        assert_eq!((hits as usize, vectorized), ((part as usize + 1) * 600, 1));
        assert_eq!(used, HELD + hits as usize * 64);
        // A join keeps the charge of its output rows until the query ends. It is the same whether
        // the joined rows come from the aggregation or from a table that holds its result.
        for (i, aggregation) in aggregations.into_iter().enumerate().filter(|(i, _)| [0, 3, 4, 8].contains(i)) {
            let copy = format!("copy_{part}_{i}");
            db.query(&format!("CREATE TABLE {copy} (g String, c String) ENGINE = MergeTree ORDER BY g")).unwrap();
            let text = |v: &JsonValue| match v {
                JsonValue::String(s) => JsonValue::String(s.clone()),
                other => JsonValue::String(other.to_canonical_string()),
            };
            let rows = db.query(aggregation).unwrap().rows;
            let rows = rows.iter().map(|row| {
                [("g".to_string(), text(&row[0])), ("c".to_string(), text(&row[1]))].into()
            });
            db.custom_tables().insert_rows(&copy, rows.collect()).unwrap();
            let join = |source: &str| {
                let sql = format!(
                    "{outer} SELECT count(), max(length(h.pad)) FROM held h CROSS JOIN \
                     (SELECT toString(g) AS g, toString(c) AS c FROM ({source}) x) a WHERE h.n < 20"
                );
                let (result, used, vectorized) = execute(&sql, 256 << 20);
                (result.unwrap().rows, used, vectorized)
            };
            let (rows, used, vectorized) = join(aggregation);
            assert_eq!(vectorized, 1);
            assert_eq!((rows, used, 0), join(&format!("SELECT g, c FROM {copy}")), "{aggregation}");
        }
        if part < 2 {
            db.flush().unwrap();
        }
    }
}

#[test]
fn vectorized_join_governs_live_duplicate_key_probes() {
    use std::time::{Duration, Instant};
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;
    use trajectdb::DbError;

    let dir = DirGuard(temp_dir("join_limits"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_ms = Some(10_000);
    let db = TrajectDb::open(cfg).unwrap();
    for (table, value) in [("lhs", "v"), ("rhs", "w")] {
        db.query(&format!("CREATE TABLE {table} (k Int64, {value} Int64) ENGINE = MergeTree ORDER BY k")).unwrap();
        let rows = (0..65536).map(|i| {
            [(String::from("k"), JsonValue::Int(1)), (value.to_string(), JsonValue::Int(i))].into()
        }).collect();
        db.custom_tables().insert_rows_bulk_no_wal(table, rows).unwrap();
        db.custom_tables().flush_table(table).unwrap();
    }
    let sql = "SELECT a.v, count(), sum(b.w) FROM lhs a INNER JOIN rhs b ON a.k=b.k GROUP BY a.v";
    let qc = QueryExecutionContext::new(Some(500), 16 << 20, None);
    let start = Instant::now();
    let result = execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "", &qc);
    assert!(matches!(result, Err(DbError::ResourceExhausted(_) | DbError::Timeout(_))), "{:?}", result.as_ref().map(|r| r.rows.len()));
    assert!(start.elapsed() < Duration::from_secs(5));
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| db.query(sql));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) && !worker.is_finished() {
            let active = db.query("SHOW PROCESSLIST").unwrap();
            if let Some(id) = active.rows.iter().find_map(|row| {
                if row.get(2)?.as_str()?.contains("FROM lhs a") { row.first()?.as_str() } else { None }
            }) {
                db.query(&format!("KILL QUERY '{id}'")).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(4));
        }
        assert!(matches!(worker.join().unwrap(), Err(DbError::QueryCancelled(_))));
        assert!(start.elapsed() < Duration::from_secs(5));
    });
}
