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
//!   (`1,024` B/row) fallback cliff once vectorized aggregation was bypassed.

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

    // 6. Special float ordering skips NaN at level 3+ (-Inf < finite < +Inf) while preserving
    //    legacy NaN > +Inf total_cmp under apply level <= 2.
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
        assert_eq!(
            row[2],
            JsonValue::Float(f64::INFINITY),
            "expected +Inf max when NaN is skipped at level 3+, got {:?}",
            row[2]
        );
    }
    // At apply level 2, replicated apply preserves prior-release NaN > +Inf ordering.
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let res_special_l2 = db
            .query(
                "SELECT model, min(attributes.special_f), max(attributes.special_f) \
                 FROM spans GROUP BY model ORDER BY model",
            )
            .expect("level-2 min/max(attributes.special_f) must succeed");
        assert_eq!(res_special_l2.rows.len(), 4);
        for (mi, row) in res_special_l2.rows.iter().enumerate() {
            assert_eq!(row[0], JsonValue::String(models[mi].into()));
            assert_eq!(row[1], JsonValue::Float(f64::NEG_INFINITY));
            match row[2] {
                JsonValue::Float(v) => assert!(v.is_nan(), "expected level-2 NaN max, got {v}"),
                ref other => panic!("expected level-2 Float(NaN) max, got {other:?}"),
            }
        }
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
fn custom_table_k5_and_1str_group_by_enforces_query_memory_budget() {
    let dir = temp_dir("ct_k5_1str_budget");
    let mut cfg = DbConfig::new(&dir);
    // 2 MiB budget: plenty for low-cardinality controls, far below 30,000 distinct 200-byte keys.
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE gb_mem (ts DateTime, key String) ENGINE = MergeTree ORDER BY ts")
        .unwrap();

    const N: usize = 30_000;
    let pad = "x".repeat(185);
    let mut ts_vals = Vec::with_capacity(N);
    let mut key_vals = Vec::with_capacity(N);
    for i in 0..N {
        ts_vals.push(1_704_067_200 + (i as i64 % 3) * 60);
        key_vals.push(format!("k{i:010}_{pad}"));
    }
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            "gb_mem",
            N,
            vec![
                (
                    "ts".to_string(),
                    trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                        values: ts_vals,
                        null_bm: None,
                    },
                ),
                (
                    "key".to_string(),
                    trajectdb::storage::custom_tables::BulkColumnInput::Str {
                        values: key_vals,
                        null_bm: None,
                    },
                ),
            ],
        )
        .unwrap();

    // Positive control: low-cardinality GROUP BY fits comfortably within the 2 MiB budget.
    let ctrl = db
        .query("SELECT toStartOfMinute(ts), count() FROM gb_mem GROUP BY toStartOfMinute(ts)")
        .expect("low-cardinality GROUP BY control must succeed under 2 MiB budget");
    assert_eq!(ctrl.rows.len(), 3);

    // K5 path (expression key + String column + COUNT(*) with Top-K LIMIT 10):
    // output is only 10 rows, so only internal K5 map/arena accounting triggers the budget error.
    let k5_err = db
        .query(
            "SELECT toStartOfMinute(ts), key, count() FROM gb_mem \
             GROUP BY toStartOfMinute(ts), key ORDER BY count() DESC LIMIT 10",
        )
        .expect_err("K5 high-cardinality GROUP BY must fail with memory budget error");
    assert!(
        matches!(k5_err, trajectdb::error::DbError::ResourceExhausted(_)),
        "expected ResourceExhausted on K5 path, got {k5_err:?}"
    );

    // Sibling Mode 1StrArenaHash path (single String column + COUNT(*) with Top-K LIMIT 10):
    let str1_err = db
        .query("SELECT key, count() FROM gb_mem GROUP BY key ORDER BY count() DESC LIMIT 10")
        .expect_err("1-String arena hash GROUP BY must fail with memory budget error");
    assert!(
        matches!(str1_err, trajectdb::error::DbError::ResourceExhausted(_)),
        "expected ResourceExhausted on 1StrArenaHash path, got {str1_err:?}"
    );

    // Large Top-K LIMIT (> 65,536) bypasses bounded heap selection and must reserve output bytes.
    let large_lim_err = db
        .query(
            "SELECT toStartOfMinute(ts), key, count() FROM gb_mem \
             GROUP BY toStartOfMinute(ts), key ORDER BY count() DESC LIMIT 100000",
        )
        .expect_err("large-LIMIT K5 GROUP BY must fail with memory budget error");
    assert!(
        matches!(large_lim_err, trajectdb::error::DbError::ResourceExhausted(_)),
        "expected ResourceExhausted on large-LIMIT K5 path, got {large_lim_err:?}"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_multi_segment_dict_str_k5_enforces_query_memory_budget() {
    let dir = temp_dir("ct_multi_seg_k5_budget");
    let mut cfg = DbConfig::new(&dir);
    // 2 MiB budget: ample for low-cardinality controls, far below 32,000 distinct 200-byte keys
    // split across multiple flushed segments.
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE gb_mem_ms (\
            k1 Int64, \
            k_low Int64, \
            ts DateTime, \
            s1 LowCardinality(String), \
            s2 LowCardinality(String), \
            s3 LowCardinality(String)\
        ) ENGINE = MergeTree ORDER BY k1",
    )
    .unwrap();

    const SEGS: usize = 2;
    const ROWS_PER_SEG: usize = 16_000;
    let pad = "y".repeat(180);
    for seg in 0..SEGS {
        let mut k1_vals = Vec::with_capacity(ROWS_PER_SEG);
        let mut k_low_vals = Vec::with_capacity(ROWS_PER_SEG);
        let mut ts_vals = Vec::with_capacity(ROWS_PER_SEG);
        let mut s1_vals = Vec::with_capacity(ROWS_PER_SEG);
        let mut s2_vals = Vec::with_capacity(ROWS_PER_SEG);
        let mut s3_vals = Vec::with_capacity(ROWS_PER_SEG);
        for i in 0..ROWS_PER_SEG {
            let gid = seg * ROWS_PER_SEG + i;
            k1_vals.push((gid % 1024) as i64);
            k_low_vals.push((gid % 4) as i64);
            ts_vals.push(1_704_067_200 + (gid as i64 % 5) * 60);
            s1_vals.push(format!("s1_{gid:08}_{pad}"));
            s2_vals.push(format!("s2_{:04}", gid % 16));
            s3_vals.push(format!("s3_{:02}", gid % 4));
        }
        db.custom_tables()
            .ingest_columnar_segment_no_wal(
                "gb_mem_ms",
                ROWS_PER_SEG,
                vec![
                    (
                        "k1".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                            values: k1_vals,
                            null_bm: None,
                        },
                    ),
                    (
                        "k_low".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                            values: k_low_vals,
                            null_bm: None,
                        },
                    ),
                    (
                        "ts".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                            values: ts_vals,
                            null_bm: None,
                        },
                    ),
                    (
                        "s1".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Str {
                            values: s1_vals,
                            null_bm: None,
                        },
                    ),
                    (
                        "s2".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Str {
                            values: s2_vals,
                            null_bm: None,
                        },
                    ),
                    (
                        "s3".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Str {
                            values: s3_vals,
                            null_bm: None,
                        },
                    ),
                ],
            )
            .unwrap();
    }

    // Positive control 1: low-cardinality multi-segment GROUP BY succeeds under 2 MiB budget.
    let ctrl = db
        .query("SELECT toStartOfMinute(ts), s2, count() FROM gb_mem_ms GROUP BY toStartOfMinute(ts), s2")
        .expect("low-cardinality multi-segment GROUP BY control must succeed");
    assert!(!ctrl.rows.is_empty());

    // Positive control 2: low-cardinality 2-Int + 2-Str multi-segment K5 GROUP BY hits the
    // exact `execute_multi_seg_shape_d_multi_int_str` path and must SUCCEED under the 2 MiB
    // budget, proving high-cardinality K5 below fails inside map growth/merge rather than on
    // eager shard initialization!
    let ctrl_k5_2int_2str = db
        .query(
            "SELECT k_low, EXTRACT(MINUTE FROM ts), s2, s3, count() FROM gb_mem_ms \
             GROUP BY k_low, EXTRACT(MINUTE FROM ts), s2, s3 ORDER BY count() DESC LIMIT 10",
        )
        .expect("low-cardinality 2-Int + 2-Str multi-segment K5 must succeed under 2 MiB budget");
    assert_eq!(ctrl_k5_2int_2str.rows.len(), 10);
    let total_low_rows: i64 = db
        .query(
            "SELECT sum(c) FROM (\
                SELECT k_low, EXTRACT(MINUTE FROM ts), s2, s3, count() AS c FROM gb_mem_ms \
                GROUP BY k_low, EXTRACT(MINUTE FROM ts), s2, s3\
            )",
        )
        .expect("low-cardinality 2-Int + 2-Str multi-segment K5 full count must succeed")
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total_low_rows, (SEGS * ROWS_PER_SEG) as i64);

    // Multi-segment K5 with 2 Ints (including EXTRACT(MINUTE FROM ts)) + 2 DictStrs hits
    // `execute_multi_seg_shape_d_multi_int_str` (FlatMultiIntStrCountMap + shard merges) directly!
    let k5_ms_err = db
        .query(
            "SELECT k1, EXTRACT(MINUTE FROM ts), s1, s2, count() FROM gb_mem_ms \
             GROUP BY k1, EXTRACT(MINUTE FROM ts), s1, s2 ORDER BY count() DESC LIMIT 10",
        )
        .expect_err("multi-segment DictStr+Int K5 GROUP BY must fail with memory budget error");
    assert!(
        matches!(k5_ms_err, trajectdb::error::DbError::ResourceExhausted(_)),
        "expected ResourceExhausted on multi-segment K5 path, got {k5_ms_err:?}"
    );

    // Multi-segment K5 with 2 Ints + 1 DictStr (`fast_int_dict_spec` / radix path) and large LIMIT:
    let k5_ms_1str_err = db
        .query(
            "SELECT k1, EXTRACT(MINUTE FROM ts), s1, count() FROM gb_mem_ms \
             GROUP BY k1, EXTRACT(MINUTE FROM ts), s1 ORDER BY count() DESC LIMIT 100000",
        )
        .expect_err("multi-segment 2-Int + 1-DictStr K5 GROUP BY must fail with memory budget error");
    assert!(
        matches!(k5_ms_1str_err, trajectdb::error::DbError::ResourceExhausted(_)),
        "expected ResourceExhausted on multi-segment 2-Int+1-DictStr K5 path, got {k5_ms_1str_err:?}"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn multi_seg_five_plus_collector_charges_key_lengths_without_double_counting() {
    use trajectdb::storage::custom_tables::BulkColumnInput;

    let dir = temp_dir("gb_5seg_collector_mem");
    const SEGS: usize = 6;

    // 1. Long string keys across 6 segments (6 * 128 groups * 4 KiB = 3 MiB of distinct keys):
    //    must trip a 2 MiB budget (previously missed because the 5+ segment collector omitted key
    //    lengths from its estimate).
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query(
            "CREATE TABLE gb_5seg_long (ts DateTime64(3), s String, x Int64) ENGINE = MergeTree ORDER BY ts",
        )
        .unwrap();
        let pad = "k".repeat(4_096);
        for seg_i in 0..SEGS {
            let mut ts = Vec::with_capacity(128);
            let mut s = Vec::with_capacity(128);
            let mut x = Vec::with_capacity(128);
            for j in 0..128i64 {
                ts.push(1_704_067_200_000 + j * 60_000);
                s.push(format!("seg{seg_i}_{j:04}_{pad}"));
                x.push(j);
            }
            db.custom_tables()
                .ingest_columnar_segment_no_wal(
                    "gb_5seg_long",
                    128,
                    vec![
                        ("ts".into(), BulkColumnInput::Int64 { values: ts, null_bm: None }),
                        ("s".into(), BulkColumnInput::Str { values: s, null_bm: None }),
                        ("x".into(), BulkColumnInput::Int64 { values: x, null_bm: None }),
                    ],
                )
                .unwrap();
        }
        // 2. Shared groups across 6 segments: 64 groups * 3 KiB (~200 KiB per segment -> ~1.2 MiB
        //    total across 6 unmerged segments, ~200 KiB merged). Under a 2 MiB budget, a
        //    non-double-counting merge succeeds cleanly.
        db.query(
            "CREATE TABLE gb_5seg_shared (ts DateTime64(3), s String, x Int64) ENGINE = MergeTree ORDER BY ts",
        )
        .unwrap();
        let pad2 = "m".repeat(3_072);
        for _ in 0..SEGS {
            let mut ts = Vec::with_capacity(64);
            let mut s = Vec::with_capacity(64);
            let mut x = Vec::with_capacity(64);
            for j in 0..64i64 {
                ts.push(1_704_067_200_000 + j * 60_000);
                s.push(format!("shared_{j:04}_{pad2}"));
                x.push(1);
            }
            db.custom_tables()
                .ingest_columnar_segment_no_wal(
                    "gb_5seg_shared",
                    64,
                    vec![
                        ("ts".into(), BulkColumnInput::Int64 { values: ts, null_bm: None }),
                        ("s".into(), BulkColumnInput::Str { values: s, null_bm: None }),
                        ("x".into(), BulkColumnInput::Int64 { values: x, null_bm: None }),
                    ],
                )
                .unwrap();
        }
        drop(db);
    }

    let mut tight = DbConfig::new(&dir);
    tight.enable_query_cache = false;
    tight.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(tight).unwrap();

    // `GROUP BY toStartOfMinute(ts), s` with `sum(x)` uses the general Mergeable collector
    // (active_segs.len() == 6 >= 5).
    let err = db
        .query("SELECT toStartOfMinute(ts), s, sum(x) FROM gb_5seg_long GROUP BY toStartOfMinute(ts), s")
        .expect_err("6-segment collector with 3 MiB of long string keys must exceed 2 MiB budget");
    assert!(
        matches!(err, trajectdb::error::DbError::ResourceExhausted(_)),
        "expected ResourceExhausted for long string keys across 6 segments, got {err:?}"
    );

    // Positive control: 6 segments with 64 shared 3 KiB groups (~1.2 MiB total unmerged,
    // ~200 KiB merged) must succeed under 2 MiB without double-counting during merge.
    let ok = db
        .query("SELECT toStartOfMinute(ts), s, sum(x) FROM gb_5seg_shared GROUP BY toStartOfMinute(ts), s")
        .expect("6-segment shared groups fitting within 2 MiB must not fail from double-counting");
    assert_eq!(ok.rows.len(), 64);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
