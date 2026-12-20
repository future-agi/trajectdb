//! End-to-End verification for v0.9 ClickHouse Incremental AggregatingMergeTree
//! Materialized Views, Dictionaries (`dictGet`/`dictGetOrDefault`/`dictHas`),
//! and Generic `ReplacingMergeTree` User-Defined Tables (including FutureAGI
//! `008_per_session_rollup`, `009_per_eval_rollup`, `trace_dict`, `tracer_trace`,
//! `trace_session`, and `tracer_eval_logger` schemas).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::custom_tables::{
    check_owner_access, is_reserved_table_name, CompactionOptions, CustomColDef, CustomColType,
    CustomRow, CustomTableEngine, CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::dictionaries::{
    DictKey, DictValue, DictionaryAttrDef, DictionaryAttrType, DictionaryDef, DictionaryLayout,
    DictionarySource, DictionaryStore,
};
use trajectdb::storage::materialized_views::{
    eval_mv_expr_on_span, merge_states, AggregateState, MaterializedViewCatalog,
    MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvFilter, MvGroupKey, MvSourceTable,
    QuantileState, TimeBucketGranularity, UniqState,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_v09_{tag}_{pid}_{seq}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[allow(clippy::too_many_arguments)]
fn make_span(
    project_id: &str,
    session_id: &str,
    model: &str,
    name: &str,
    status: SpanStatus,
    start_ns: u64,
    latency_ms: u64,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost_usd: f64,
    env: &str,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(project_id.into()));
    attrs.insert("env".into(), JsonValue::String(env.into()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        session_id: session_id.into(),
        name: name.into(),
        kind: SpanKind::Llm,
        model: model.into(),
        status,
        start_ns,
        end_ns: start_ns + latency_ms * 1_000_000,
        input_tokens: prompt_tokens,
        output_tokens: completion_tokens,
        cost_usd,
        attributes: attrs,
        ..Span::default()
    }
}

fn make_score(
    eval_name: &str,
    score_num: Option<f64>,
    passed: Option<bool>,
    is_error: bool,
    created_ns: u64,
) -> EvalScore {
    EvalScore {
        score_id: format!("sc_{}", SpanId::new_random().to_hex()),
        trace_id: TraceId::new_random(),
        span_id: Some(SpanId::new_random()),
        name: eval_name.into(),
        value_num: score_num,
        value_bool: passed,
        value_cat: if is_error { Some("ERROR".into()) } else { None },
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: "exp-1".into(),
        dataset_item_id: String::new(),
        created_ns,
        version_ns: created_ns,
    }
}

#[test]
fn test_mv_all_9_combinators_time_buckets_merge_and_crash_restart() {
    let dir = temp_test_dir("mv_all9");

    // Base timestamp: 2026-01-15 10:00:00 UTC in nanoseconds
    let hour_10_ns: u64 = 1_768_471_200_000_000_000;
    let hour_11_ns: u64 = hour_10_ns + 3_600_000_000_000;
    let day_ns: u64 = (hour_10_ns / 86_400_000_000_000) * 86_400_000_000_000;

    let mv_hourly = MaterializedViewDef::new(
        "llm_metrics_hourly_mv",
        MvSourceTable::Spans,
        Some("llm_metrics_hourly".into()),
        vec![
            MvGroupKey::TimeBucket {
                column: "start_time".into(),
                granularity: TimeBucketGranularity::Hour,
                alias: "hour".into(),
            },
            MvGroupKey::Column("model".into()),
            MvGroupKey::Attribute {
                key: "env".into(),
                alias: "deploy_env".into(),
            },
        ],
        None,
        vec![
            MvAggregateSpec::new("cnt", MvAggregateFunc::Count, ""),
            MvAggregateSpec::new("tok_sum", MvAggregateFunc::Sum, "total_tokens"),
            MvAggregateSpec::new("cost_avg", MvAggregateFunc::Avg, "cost_usd"),
            MvAggregateSpec::new("min_lat", MvAggregateFunc::Min, "latency_ms"),
            MvAggregateSpec::new("max_lat", MvAggregateFunc::Max, "latency_ms"),
            MvAggregateSpec::new("uniq_sessions", MvAggregateFunc::Uniq, "session_id"),
            MvAggregateSpec::new("p95_lat", MvAggregateFunc::Quantile(0.95), "latency_ms"),
            MvAggregateSpec::new(
                "slowest_span",
                MvAggregateFunc::ArgMax {
                    arg_expr: "latency_ms".into(),
                },
                "name",
            ),
            MvAggregateSpec::new(
                "fastest_span",
                MvAggregateFunc::ArgMin {
                    arg_expr: "latency_ms".into(),
                },
                "name",
            ),
        ],
    );

    let mv_daily = MaterializedViewDef::new(
        "llm_metrics_daily_mv",
        MvSourceTable::Spans,
        Some("llm_metrics_daily".into()),
        vec![
            MvGroupKey::TimeBucket {
                column: "start_time".into(),
                granularity: TimeBucketGranularity::Day,
                alias: "day".into(),
            },
            MvGroupKey::Column("model".into()),
        ],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "")],
    );

    {
        let cat = MaterializedViewCatalog::open(&dir).expect("open MV catalog");
        cat.create_mv(mv_hourly.clone(), false)
            .expect("create hourly MV");
        cat.create_mv(mv_daily.clone(), false)
            .expect("create daily MV");

        // Batch 1: 3 spans in hour 10
        let batch1 = vec![
            make_span(
                "proj-1",
                "sess-a",
                "gpt-4o",
                "chat-fast",
                SpanStatus::Ok,
                hour_10_ns + 10_000_000_000,
                100,
                50,
                50,
                0.10,
                "prod",
            ),
            make_span(
                "proj-1",
                "sess-b",
                "gpt-4o",
                "chat-mid",
                SpanStatus::Ok,
                hour_10_ns + 20_000_000_000,
                200,
                100,
                100,
                0.20,
                "prod",
            ),
            make_span(
                "proj-1",
                "sess-a", // duplicate session to verify uniq!
                "gpt-4o",
                "chat-slow",
                SpanStatus::Error,
                hour_10_ns + 30_000_000_000,
                500,
                200,
                100,
                0.30,
                "prod",
            ),
        ];
        assert_eq!(cat.on_spans_ingested(&batch1).unwrap(), 6); // 3 spans * 2 MVs

        // Batch 2: 1 span in hour 10 + 1 span in hour 11
        let batch2 = vec![
            make_span(
                "proj-1",
                "sess-c",
                "gpt-4o",
                "chat-very-slow",
                SpanStatus::Ok,
                hour_10_ns + 40_000_000_000,
                1000,
                300,
                100,
                0.60,
                "prod",
            ),
            make_span(
                "proj-1",
                "sess-d",
                "gpt-4o",
                "chat-hr11",
                SpanStatus::Ok,
                hour_11_ns + 5_000_000_000,
                50,
                25,
                25,
                0.05,
                "prod",
            ),
        ];
        assert_eq!(cat.on_spans_ingested(&batch2).unwrap(), 4);
    }

    // Simulate process restart: reopen catalog from disk and verify every combinator!
    let cat = MaterializedViewCatalog::open(&dir).expect("reopen MV catalog");
    assert_eq!(cat.list_mvs().unwrap().len(), 2);

    // Query by target table name ("llm_metrics_hourly")
    let rows = cat.query_mv_rows("llm_metrics_hourly").unwrap();
    assert_eq!(rows.len(), 2);

    let hr10 = rows
        .iter()
        .find(|r| r.group_keys.get("hour").and_then(|v| v.as_u64()) == Some(hour_10_ns))
        .expect("hour 10 row");
    assert_eq!(
        hr10.group_keys.get("deploy_env").and_then(|v| v.as_str()),
        Some("prod")
    );
    assert_eq!(hr10.values.get("cnt").and_then(|v| v.as_u64()), Some(4));
    assert_eq!(
        hr10.values.get("tok_sum").and_then(|v| v.as_f64()),
        Some(1000.0)
    );
    let cost_avg = hr10.values.get("cost_avg").and_then(|v| v.as_f64()).unwrap();
    assert!((cost_avg - 0.30).abs() < 1e-9);
    assert_eq!(
        hr10.values.get("min_lat").and_then(|v| v.as_f64()),
        Some(100.0)
    );
    assert_eq!(
        hr10.values.get("max_lat").and_then(|v| v.as_f64()),
        Some(1000.0)
    );
    assert_eq!(
        hr10.values.get("uniq_sessions").and_then(|v| v.as_u64()),
        Some(3)
    );
    let p95 = hr10.values.get("p95_lat").and_then(|v| v.as_f64()).unwrap();
    assert!((500.0..=1000.0).contains(&p95));
    assert_eq!(
        hr10.values.get("slowest_span").and_then(|v| v.as_str()),
        Some("chat-very-slow")
    );
    assert_eq!(
        hr10.values.get("fastest_span").and_then(|v| v.as_str()),
        Some("chat-fast")
    );

    // Verify daily bucket grouped both hours together
    let daily_rows = cat.query_mv_rows("llm_metrics_daily").unwrap();
    assert_eq!(daily_rows.len(), 1);
    assert_eq!(
        daily_rows[0].group_keys.get("day").and_then(|v| v.as_u64()),
        Some(day_ns)
    );
    assert_eq!(
        daily_rows[0].values.get("cnt").and_then(|v| v.as_u64()),
        Some(5)
    );

    // Verify merge_states across hour 10 + hour 11 rows
    let hr11 = rows
        .iter()
        .find(|r| r.group_keys.get("hour").and_then(|v| v.as_u64()) == Some(hour_11_ns))
        .expect("hour 11 row");

    let merged_cnt = cat
        .merge_states(&[
            hr10.states["cnt"].clone(),
            hr11.states["cnt"].clone(),
        ])
        .unwrap();
    assert_eq!(merged_cnt.finalize().as_u64(), Some(5));

    let merged_avg = merge_states(&[
        hr10.states["cost_avg"].clone(),
        hr11.states["cost_avg"].clone(),
    ])
    .unwrap();
    assert!((merged_avg.finalize().as_f64().unwrap() - 0.25).abs() < 1e-9);

    let merged_uniq = merge_states(&[
        hr10.states["uniq_sessions"].clone(),
        hr11.states["uniq_sessions"].clone(),
    ])
    .unwrap();
    assert_eq!(merged_uniq.finalize().as_u64(), Some(4));

    let merged_argmin = merge_states(&[
        hr10.states["fastest_span"].clone(),
        hr11.states["fastest_span"].clone(),
    ])
    .unwrap();
    assert_eq!(merged_argmin.finalize().as_str(), Some("chat-hr11"));

    assert!(cat.drop_mv("llm_metrics_daily").unwrap());
    assert!(cat.query_mv_rows("llm_metrics_daily").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mv_uniq_hll_spillover_and_quantile_compression_merge() {
    // 1. UniqState exact -> HyperLogLog spillover beyond UNIQ_EXACT_CAP (4096)
    let mut u1 = UniqState::new();
    let mut u2 = UniqState::new();
    for i in 0..6_000 {
        u1.add(&format!("user_{i}"));
    }
    assert!(u1.is_hll(), "UniqState must spill to HLL past exact cap");
    for i in 4_000..10_000 {
        u2.add(&format!("user_{i}"));
    }
    u1.merge(&u2);
    let est = u1.finalize();
    // True distinct count is 10,000; 1024-register HLL standard error is ~3.25%
    let rel_err = (est as f64 - 10_000.0).abs() / 10_000.0;
    assert!(
        rel_err < 0.10,
        "HLL merged estimate {est} drifted too far from 10000 (rel_err={rel_err:.4})"
    );

    // Verify JSON round-trip of HLL state
    let st = AggregateState::Uniq(u1.clone());
    let rt = AggregateState::from_json(&st.to_json()).unwrap();
    assert_eq!(rt.finalize().as_u64(), Some(est));

    // 2. QuantileState bounded-memory compression & merge accuracy across 2,000 samples
    let mut q1 = QuantileState::new(vec![0.5, 0.95, 0.99]);
    let mut q2 = QuantileState::new(vec![0.5, 0.95, 0.99]);
    for i in 1..=1_000 {
        q1.add(i as f64);
    }
    for i in 1_001..=2_000 {
        q2.add(i as f64);
    }
    q1.merge(&q2);
    assert!(
        q1.centroids.len() <= q1.max_centroids,
        "quantile centroids must stay memory-bounded"
    );
    let p50 = q1.quantile(0.50).unwrap();
    let p95 = q1.quantile(0.95).unwrap();
    let p99 = q1.quantile(0.99).unwrap();
    assert!((p50 - 1000.0).abs() < 60.0, "p50={p50}");
    assert!((p95 - 1900.0).abs() < 50.0, "p95={p95}");
    assert!((p99 - 1980.0).abs() < 30.0, "p99={p99}");
    assert_eq!(q1.min, Some(1.0));
    assert_eq!(q1.max, Some(2000.0));
}

#[test]
fn test_mv_futureagi_008_per_session_and_009_per_eval_rollups() {
    let dir = temp_test_dir("mv_futureagi_008_009");
    let hour_ns: u64 = 1_768_500_000_000_000_000;
    let bucket_ns = TimeBucketGranularity::Hour.floor_ns(hour_ns);

    {
        let cat = MaterializedViewCatalog::open(&dir).expect("open catalog");
        cat.create_mv(MaterializedViewDef::futureagi_per_session_rollup(), false)
            .expect("create 008 rollup");
        cat.create_mv(MaterializedViewDef::futureagi_per_eval_rollup(), false)
            .expect("create 009 scores rollup");
        cat.create_mv(
            MaterializedViewDef::futureagi_per_eval_logger_rollup(),
            false,
        )
        .expect("create 009 eval_logger rollup");

        // 008: Spans with session_id (and one span WITHOUT session_id that must be filtered out!)
        let spans = vec![
            make_span(
                "proj-fa",
                "sess-001",
                "claude-3-7-sonnet",
                "step1",
                SpanStatus::Ok,
                hour_ns + 1_000_000,
                120,
                400,
                100,
                0.015,
                "prod",
            ),
            make_span(
                "proj-fa",
                "sess-001",
                "claude-3-7-sonnet",
                "step2",
                SpanStatus::Error,
                hour_ns + 5_000_000_000,
                480,
                600,
                200,
                0.025,
                "prod",
            ),
            make_span(
                "proj-fa",
                "", // empty session_id -> excluded by WHERE trace_session_id IS NOT EMPTY
                "claude-3-7-sonnet",
                "orphan",
                SpanStatus::Ok,
                hour_ns + 9_000_000_000,
                50,
                10,
                10,
                0.001,
                "prod",
            ),
        ];
        assert_eq!(cat.on_spans_ingested(&spans).unwrap(), 2);

        // 009 (native scores): 3 pass, 1 fail, 1 error
        let scores = vec![
            make_score("hallucination_cfg", Some(0.95), Some(true), false, hour_ns + 100),
            make_score("hallucination_cfg", Some(0.85), Some(true), false, hour_ns + 200),
            make_score("hallucination_cfg", Some(0.75), Some(true), false, hour_ns + 300),
            make_score("hallucination_cfg", Some(0.20), Some(false), false, hour_ns + 400),
            make_score("hallucination_cfg", Some(0.0), Some(false), true, hour_ns + 500),
        ];
        assert_eq!(cat.on_scores_ingested(&scores).unwrap(), 5);

        // 009 (custom table tracer_eval_logger)
        let mut r1 = CustomRow::new();
        r1.insert("created_at".into(), JsonValue::Int((hour_ns / 1_000) as i64)); // microseconds!
        r1.insert(
            "custom_eval_config_id".into(),
            JsonValue::String("cfg-uuid-1".into()),
        );
        r1.insert("output_bool".into(), JsonValue::Int(1));
        r1.insert("output_float".into(), JsonValue::Float(0.9));
        r1.insert("error".into(), JsonValue::Int(0));
        r1.insert("is_deleted".into(), JsonValue::Int(0));

        let mut r2 = CustomRow::new();
        r2.insert("created_at".into(), JsonValue::Int((hour_ns / 1_000) as i64));
        r2.insert(
            "custom_eval_config_id".into(),
            JsonValue::String("cfg-uuid-1".into()),
        );
        r2.insert("output_bool".into(), JsonValue::Int(0));
        r2.insert("output_float".into(), JsonValue::Float(0.1));
        r2.insert("error".into(), JsonValue::Int(1));
        r2.insert("is_deleted".into(), JsonValue::Int(0));

        let mut r_del = r1.clone();
        r_del.insert("is_deleted".into(), JsonValue::Int(1)); // filtered out by WHERE is_deleted = 0

        assert_eq!(
            cat.on_custom_rows_ingested("tracer_eval_logger", &[r1, r2, r_del])
                .unwrap(),
            2
        );
    }

    // Reopen after crash-restart and verify all 3 rollups!
    let cat = MaterializedViewCatalog::open(&dir).expect("reopen catalog");

    let sess_rows = cat.query_mv_rows("spans_per_session").unwrap();
    assert_eq!(sess_rows.len(), 1);
    let s = &sess_rows[0];
    assert_eq!(
        s.group_keys.get("project_id").and_then(|v| v.as_str()),
        Some("proj-fa")
    );
    assert_eq!(
        s.group_keys.get("trace_session_id").and_then(|v| v.as_str()),
        Some("sess-001")
    );
    assert_eq!(
        s.group_keys.get("hour_first_seen").and_then(|v| v.as_u64()),
        Some(bucket_ns)
    );
    assert_eq!(s.values.get("span_count").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        s.values.get("total_tokens_sum").and_then(|v| v.as_f64()),
        Some(1300.0)
    );
    assert_eq!(
        s.values.get("prompt_tokens_sum").and_then(|v| v.as_f64()),
        Some(1000.0)
    );
    assert_eq!(
        s.values
            .get("completion_tokens_sum")
            .and_then(|v| v.as_f64()),
        Some(300.0)
    );
    assert!((s.values.get("cost_sum").and_then(|v| v.as_f64()).unwrap() - 0.04).abs() < 1e-9);
    assert_eq!(s.values.get("error_count").and_then(|v| v.as_u64()), Some(1));
    let lat_pcts = s.values.get("latency_q").and_then(|v| v.as_array()).unwrap();
    assert_eq!(lat_pcts.len(), 3);
    assert_eq!(
        s.values.get("first_seen").and_then(|v| v.as_u64()),
        Some(hour_ns + 1_000_000)
    );
    assert_eq!(
        s.values.get("last_seen").and_then(|v| v.as_u64()),
        Some(hour_ns + 5_000_000_000 + 480 * 1_000_000)
    );

    // Verify 009 native scores rollup
    let eval_rows = cat.query_mv_rows("eval_per_config").unwrap();
    assert_eq!(eval_rows.len(), 1);
    let e = &eval_rows[0];
    assert_eq!(e.values.get("n").and_then(|v| v.as_u64()), Some(5));
    assert_eq!(e.values.get("passes").and_then(|v| v.as_f64()), Some(3.0));
    assert_eq!(e.values.get("fails").and_then(|v| v.as_f64()), Some(2.0));
    assert_eq!(e.values.get("errors").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(
        e.values.get("score_q").and_then(|v| v.as_array()).unwrap().len(),
        3
    );

    // Verify 009 tracer_eval_logger rollup
    let logger_rows = cat.query_mv_rows("eval_per_config_logger").unwrap();
    assert_eq!(logger_rows.len(), 1);
    assert_eq!(logger_rows[0].values.get("n").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        logger_rows[0].values.get("passes").and_then(|v| v.as_f64()),
        Some(1.0)
    );
    assert_eq!(
        logger_rows[0].values.get("fails").and_then(|v| v.as_f64()),
        Some(1.0)
    );
    assert_eq!(
        logger_rows[0].values.get("errors").and_then(|v| v.as_u64()),
        Some(1)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_dictionaries_hashed_complex_json_reload_table_reload_and_persistence() {
    let dir = temp_test_dir("dicts_e2e");
    let json_src_path = dir.join("pricing_source.json");

    fs::write(
        &json_src_path,
        r#"[
            {"model_id": "gpt-4o", "input_cost_per_1k": 0.0025, "tier": "flagship"},
            {"model_id": "gpt-4o-mini", "input_cost_per_1k": 0.00015, "tier": "mini"}
        ]"#,
    )
    .expect("write json source");

    {
        let store = DictionaryStore::open(&dir).expect("open dict store");

        // 1. Single-key HASHED dictionary backed by JsonFile
        let pricing_def = DictionaryDef::new(
            "model_pricing_dict",
            DictionaryLayout::Hashed,
            vec!["model_id".into()],
            vec![
                DictionaryAttrDef::new(
                    "input_cost_per_1k",
                    DictionaryAttrType::Float64,
                    DictValue::Float64(0.0),
                ),
                DictionaryAttrDef::new(
                    "tier",
                    DictionaryAttrType::String,
                    DictValue::String("unknown".into()),
                ),
            ],
            DictionarySource::JsonFile(json_src_path.clone()),
            60,
        );
        store
            .set_allowed_file_dirs(vec![dir.clone()])
            .expect("set allowed file dirs");
        store
            .create_dictionary(pricing_def, false)
            .expect("create pricing dict");

        assert!(store
            .dict_has("model_pricing_dict", &DictKey::single("gpt-4o"))
            .unwrap());
        assert!(!store
            .dict_has("model_pricing_dict", &DictKey::single("nonexistent"))
            .unwrap());
        assert_eq!(
            store
                .dict_get(
                    "model_pricing_dict",
                    "input_cost_per_1k",
                    &DictKey::single("gpt-4o")
                )
                .unwrap(),
            Some(DictValue::Float64(0.0025))
        );
        assert_eq!(
            store
                .dict_get_or_default(
                    "model_pricing_dict",
                    "tier",
                    &DictKey::single("missing-model"),
                    DictValue::String("fallback".into()),
                )
                .unwrap(),
            DictValue::String("fallback".into())
        );

        // Update JSON source and trigger RELOAD DICTIONARY
        fs::write(
            &json_src_path,
            r#"[
                {"model_id": "gpt-4o", "input_cost_per_1k": 0.0020, "tier": "flagship-v2"},
                {"model_id": "claude-sonnet", "input_cost_per_1k": 0.0030, "tier": "reasoning"}
            ]"#,
        )
        .expect("update json source");
        assert_eq!(store.reload_dictionary("model_pricing_dict").unwrap(), 2);
        assert!(!store
            .dict_has("model_pricing_dict", &DictKey::single("gpt-4o-mini"))
            .unwrap());
        assert_eq!(
            store
                .dict_get("model_pricing_dict", "tier", &DictKey::single("gpt-4o"))
                .unwrap(),
            Some(DictValue::String("flagship-v2".into()))
        );

        // 2. Multi-key COMPLEX_KEY_HASHED Inline dictionary
        let quota_def = DictionaryDef::new(
            "tenant_model_quota",
            DictionaryLayout::ComplexKeyHashed,
            vec!["org_id".into(), "model".into()],
            vec![
                DictionaryAttrDef::new("rpm_limit", DictionaryAttrType::UInt64, DictValue::UInt64(60)),
                DictionaryAttrDef::new("enabled", DictionaryAttrType::Bool, DictValue::Bool(true)),
            ],
            DictionarySource::Inline,
            30,
        );
        store
            .create_dictionary(quota_def, false)
            .expect("create complex dict");

        let mut r1 = BTreeMap::new();
        r1.insert("org_id".into(), DictValue::String("org-1".into()));
        r1.insert("model".into(), DictValue::String("gpt-4o".into()));
        r1.insert("rpm_limit".into(), DictValue::UInt64(5000));
        r1.insert("enabled".into(), DictValue::Bool(true));

        let mut r2 = BTreeMap::new();
        r2.insert("org_id".into(), DictValue::String("org-2".into()));
        r2.insert("model".into(), DictValue::String("gpt-4o".into()));
        r2.insert("rpm_limit".into(), DictValue::UInt64(100));
        r2.insert("enabled".into(), DictValue::Bool(false));

        assert_eq!(store.upsert_rows("tenant_model_quota", vec![r1, r2]).unwrap(), 2);
        assert!(store
            .dict_has("tenant_model_quota", &DictKey::complex(["org-1", "gpt-4o"]))
            .unwrap());
        assert_eq!(
            store
                .dict_get(
                    "tenant_model_quota",
                    "rpm_limit",
                    &DictKey::complex(["org-1", "gpt-4o"])
                )
                .unwrap(),
            Some(DictValue::UInt64(5000))
        );
        assert_eq!(
            store
                .dict_get_or_attr_default(
                    "tenant_model_quota",
                    "rpm_limit",
                    &DictKey::complex(["org-999", "gpt-4o"])
                )
                .unwrap(),
            DictValue::UInt64(60)
        );

        // 3. FutureAGI `trace_dict` backed by `traces` CustomTableStore (including Nullable(String) name!)
        let tables = CustomTableStore::open(&dir).expect("open custom tables");
        tables
            .create_table(CustomTableSchema::futureagi_traces_v2(), false)
            .unwrap();
        let mut t1 = CustomRow::new();
        t1.insert("id".into(), JsonValue::String("11111111-1111-1111-1111-111111111111".into()));
        t1.insert("project_id".into(), JsonValue::String("proj-1".into()));
        t1.insert("name".into(), JsonValue::String("checkout-agent".into()));
        t1.insert("_version".into(), JsonValue::Int(10));
        t1.insert("is_deleted".into(), JsonValue::Int(0));

        let mut t2 = CustomRow::new();
        t2.insert("id".into(), JsonValue::String("22222222-2222-2222-2222-222222222222".into()));
        t2.insert("project_id".into(), JsonValue::String("proj-1".into()));
        t2.insert("name".into(), JsonValue::Null); // found-but-NULL trace!
        t2.insert("_version".into(), JsonValue::Int(10));
        t2.insert("is_deleted".into(), JsonValue::Int(0));

        tables.insert_rows("traces_v2", vec![t1, t2]).unwrap();

        store
            .create_dictionary(DictionaryDef::futureagi_trace_dict(), true)
            .unwrap();
        assert_eq!(
            store
                .reload_dictionary_from_table("trace_dict", &tables)
                .unwrap(),
            2
        );

        // Named trace -> returns name
        assert_eq!(
            store
                .dict_get_or_default(
                    "trace_dict",
                    "name",
                    &DictKey::single("11111111-1111-1111-1111-111111111111"),
                    DictValue::String("missing-default".into()),
                )
                .unwrap(),
            DictValue::String("checkout-agent".into())
        );
        // Found-but-NULL trace -> preserves DictValue::Null (exact ClickHouse 015 semantics!)
        assert_eq!(
            store
                .dict_get_or_default(
                    "trace_dict",
                    "name",
                    &DictKey::single("22222222-2222-2222-2222-222222222222"),
                    DictValue::String("missing-default".into()),
                )
                .unwrap(),
            DictValue::Null
        );
        // Missing trace -> returns supplied default
        assert_eq!(
            store
                .dict_get_or_default(
                    "trace_dict",
                    "name",
                    &DictKey::single("99999999-9999-9999-9999-999999999999"),
                    DictValue::String("missing-default".into()),
                )
                .unwrap(),
            DictValue::String("missing-default".into())
        );
    }

    // Reopen DictionaryStore after restart and verify durability + DROP!
    let store = DictionaryStore::open(&dir).expect("reopen dict store");
    assert_eq!(store.list_dictionaries().unwrap().len(), 3);
    assert_eq!(
        store
            .dict_get(
                "tenant_model_quota",
                "rpm_limit",
                &DictKey::complex(["org-1", "gpt-4o"])
            )
            .unwrap(),
        Some(DictValue::UInt64(5000))
    );
    assert_eq!(
        store
            .dict_get(
                "trace_dict",
                "name",
                &DictKey::single("11111111-1111-1111-1111-111111111111")
            )
            .unwrap(),
        Some(DictValue::String("checkout-agent".into()))
    );

    assert!(store.drop_dictionary("model_pricing_dict").unwrap());
    assert!(!store.drop_dictionary("model_pricing_dict").unwrap());
    assert!(store
        .dict_has("model_pricing_dict", &DictKey::single("gpt-4o"))
        .is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_custom_tables_replacing_mergetree_lww_tombstones_delete_compact_and_crash_recovery() {
    let dir = temp_test_dir("custom_tables_e2e");

    {
        let store = CustomTableStore::open(&dir).expect("open custom table store");

        // Create all FutureAGI companion presets + a custom user table with Map & Array types
        store
            .create_table(CustomTableSchema::futureagi_tracer_trace(), false)
            .unwrap();
        store
            .create_table(CustomTableSchema::futureagi_trace_session(), false)
            .unwrap();
        store
            .create_table(CustomTableSchema::futureagi_tracer_eval_logger(), false)
            .unwrap();

        let custom_schema = CustomTableSchema::new(
            "agent_feature_flags",
            vec![
                CustomColDef::new("tenant_id", CustomColType::String),
                CustomColDef::new("flag_key", CustomColType::String),
                CustomColDef::new("enabled", CustomColType::Bool),
                CustomColDef::new(
                    "labels",
                    CustomColType::Map(
                        Box::new(CustomColType::String),
                        Box::new(CustomColType::String),
                    ),
                ),
                CustomColDef::new(
                    "tags",
                    CustomColType::Array(Box::new(CustomColType::String)),
                ),
                CustomColDef::new("updated_at", CustomColType::DateTime64(9)),
                CustomColDef::new("_version", CustomColType::UInt64),
                CustomColDef::new("is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("_version".into()),
                is_deleted_col: Some("is_deleted".into()),
            },
            vec!["tenant_id".into(), "flag_key".into()],
        );
        store.create_table(custom_schema, false).unwrap();

        // 1. tracer_trace: out-of-order _peerdb_version updates + equal-version delete > live tie-break!
        let make_trace_row = |id: &str, name: &str, ver: i64, del: i64| {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::String(id.into()));
            r.insert("project_id".into(), JsonValue::String("proj-1".into()));
            r.insert("created_at".into(), JsonValue::Int(1_700_000_000_000));
            r.insert("updated_at".into(), JsonValue::Int(1_700_000_000_000));
            r.insert("_peerdb_synced_at".into(), JsonValue::Int(1_700_000_000_000_000));
            r.insert("name".into(), JsonValue::String(name.into()));
            r.insert("_peerdb_version".into(), JsonValue::Int(ver));
            r.insert("_peerdb_is_deleted".into(), JsonValue::Int(del));
            r
        };

        store
            .insert_rows(
                "tracer_trace",
                vec![
                    // Key "tr-1": insert v20 first, then stale v10 arrives out-of-order!
                    make_trace_row("tr-1", "v20-winner", 20, 0),
                    make_trace_row("tr-1", "v10-stale", 10, 0),
                    // Key "tr-2": equal version v50 live vs v50 delete -> delete MUST beat live!
                    make_trace_row("tr-2", "v50-live", 50, 0),
                    make_trace_row("tr-2", "v50-deleted", 50, 1),
                    make_trace_row("tr-2", "v50-live-later", 50, 0),
                    // Key "tr-3": equal version v30 live twice -> later write wins!
                    make_trace_row("tr-3", "v30-first", 30, 0),
                    make_trace_row("tr-3", "v30-second", 30, 0),
                ],
            )
            .unwrap();

        // Raw scan has all 7 rows; FINAL scan has only 2 surviving rows ("tr-1" and "tr-3")
        assert_eq!(store.scan_rows("tracer_trace", false).unwrap().len(), 7);
        let final_rows = store.scan_rows("tracer_trace", true).unwrap();
        assert_eq!(final_rows.len(), 2);

        let tr1 = final_rows
            .iter()
            .find(|r| r.get("id").and_then(|v| v.as_str()) == Some("tr-1"))
            .unwrap();
        assert_eq!(tr1.get("name").and_then(|v| v.as_str()), Some("v20-winner"));

        let tr3 = final_rows
            .iter()
            .find(|r| r.get("id").and_then(|v| v.as_str()) == Some("tr-3"))
            .unwrap();
        assert_eq!(tr3.get("name").and_then(|v| v.as_str()), Some("v30-second"));

        // 2. Compact table: merges WAL + purges superseded versions. As in ClickHouse, the
        // winning delete row of "tr-2" is kept so a late lower version cannot revive the key;
        // FINAL still hides it.
        let report = store.compact_table("tracer_trace").unwrap();
        assert_eq!(report.rows_before, 7);
        assert_eq!(report.rows_after, 3);
        assert_eq!(report.tombstones_purged, 0);
        assert_eq!(report.delete_rows_kept, 1);
        assert_eq!(report.delete_rows_purged, 0);
        assert_eq!(report.versions_collapsed, 4);
        assert_eq!(store.scan_rows("tracer_trace", false).unwrap().len(), 3);
        assert_eq!(store.scan_rows("tracer_trace", true).unwrap().len(), 2);
        // A late lower-version live row for the deleted key stays hidden under FINAL.
        store
            .insert_rows("tracer_trace", vec![make_trace_row("tr-2", "v40-late", 40, 0)])
            .unwrap();
        assert_eq!(store.scan_rows("tracer_trace", true).unwrap().len(), 2);

        // `OPTIMIZE ... FINAL CLEANUP` drops the delete row and every version beneath it.
        let report = store
            .compact_table_with("tracer_trace", CompactionOptions::for_current_context(true))
            .unwrap();
        assert_eq!(report.rows_before, 4);
        assert_eq!(report.rows_after, 2);
        assert_eq!(report.tombstones_purged, 1);
        assert_eq!(report.delete_rows_purged, 1);
        assert_eq!(report.delete_rows_kept, 0);
        assert_eq!(store.scan_rows("tracer_trace", false).unwrap().len(), 2);

        // 3. ALTER TABLE DELETE WHERE on custom table (must delete all versions of matching key!)
        let mut f1_v1 = CustomRow::new();
        f1_v1.insert("tenant_id".into(), JsonValue::String("t1".into()));
        f1_v1.insert("flag_key".into(), JsonValue::String("streaming".into()));
        f1_v1.insert("enabled".into(), JsonValue::Bool(false));
        f1_v1.insert("_version".into(), JsonValue::Int(1));

        let mut f1_v2 = f1_v1.clone();
        f1_v2.insert("enabled".into(), JsonValue::Bool(true));
        f1_v2.insert("_version".into(), JsonValue::Int(2));

        let mut f2 = CustomRow::new();
        f2.insert("tenant_id".into(), JsonValue::String("t1".into()));
        f2.insert("flag_key".into(), JsonValue::String("cache".into()));
        f2.insert("enabled".into(), JsonValue::Bool(true));
        f2.insert(
            "tags".into(),
            JsonValue::Array(vec![JsonValue::String("perf".into())]),
        );
        f2.insert("_version".into(), JsonValue::Int(1));

        store
            .insert_rows("agent_feature_flags", vec![f1_v1, f1_v2, f2])
            .unwrap();

        let deleted = store
            .delete_where("agent_feature_flags", |row| {
                row.get("flag_key").and_then(|v| v.as_str()) == Some("streaming")
            })
            .unwrap();
        assert_eq!(deleted, 1);
        let remaining = store.scan_rows("agent_feature_flags", true).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0].get("flag_key").and_then(|v| v.as_str()),
            Some("cache")
        );

        // 4. Insert into trace_session and tracer_eval_logger (uncompacted WAL writes)
        let mut sess = CustomRow::new();
        sess.insert("id".into(), JsonValue::String("sess-uuid-1".into()));
        sess.insert("project_id".into(), JsonValue::String("proj-1".into()));
        sess.insert("name".into(), JsonValue::String("checkout-flow".into()));
        sess.insert("created_at".into(), JsonValue::Int(1_700_000_000_000));
        sess.insert("updated_at".into(), JsonValue::Int(1_700_000_000_000));
        sess.insert("_peerdb_synced_at".into(), JsonValue::Int(1_700_000_000_000_000));
        sess.insert("_peerdb_version".into(), JsonValue::Int(7));
        sess.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
        store.insert_rows("trace_session", vec![sess]).unwrap();

        let mut eval_row = CustomRow::new();
        eval_row.insert("id".into(), JsonValue::String("ev-1".into()));
        eval_row.insert("trace_id".into(), JsonValue::String("tr-1".into()));
        eval_row.insert(
            "custom_eval_config_id".into(),
            JsonValue::String("cfg-1".into()),
        );
        eval_row.insert("output_float".into(), JsonValue::Float(0.92));
        eval_row.insert("output_bool".into(), JsonValue::Int(1));
        eval_row.insert("created_at".into(), JsonValue::Int(1_700_000_000_000_000));
        eval_row.insert("updated_at".into(), JsonValue::Int(1_700_000_000_000_000));
        eval_row.insert("_peerdb_synced_at".into(), JsonValue::Int(1_700_000_000_000_000));
        eval_row.insert("_peerdb_version".into(), JsonValue::Int(1));
        eval_row.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
        store
            .insert_rows("tracer_eval_logger", vec![eval_row])
            .unwrap();
    }

    // Simulate a torn/corrupt crash tail at the end of `trace_session.wal`!
    {
        let wal_path = dir.join("custom_tables").join("trace_session.wal");
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[1u8, 0xFF, 0x00, 0x00, 0x00, 0xDE, 0xAD])
            .unwrap();
        f.sync_data().unwrap();
    }

    // Reopen after crash: torn WAL tail is cleanly truncated, all committed data survives!
    let store = CustomTableStore::open(&dir).expect("reopen after crash");
    assert_eq!(store.list_tables().unwrap().len(), 4);
    assert_eq!(store.describe_table("tracer_trace").unwrap().name, "tracer_trace");
    assert_eq!(store.scan_rows("tracer_trace", true).unwrap().len(), 2);
    assert_eq!(store.scan_rows("agent_feature_flags", true).unwrap().len(), 1);

    let sessions = store.scan_rows("trace_session", true).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0].get("name").and_then(|v| v.as_str()),
        Some("checkout-flow")
    );

    let evals = store.scan_rows("tracer_eval_logger", true).unwrap();
    assert_eq!(evals.len(), 1);
    assert_eq!(
        evals[0].get("output_float").and_then(|v| v.as_f64()),
        Some(0.92)
    );

    // DROP TABLE cleans up schema + files
    assert!(store.drop_table("agent_feature_flags").unwrap());
    assert!(store.describe_table("agent_feature_flags").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_flat_dictionary_minute_buckets_filters_and_ch_type_parsing() {
    let dir = temp_test_dir("flat_dict_minute_filter");

    // 1. Flat layout dictionary (UInt64 primary key)
    let dict_store = DictionaryStore::open(&dir).unwrap();
    let flat_def = DictionaryDef::new(
        "status_code_dict",
        DictionaryLayout::Flat,
        vec!["code".into()],
        vec![DictionaryAttrDef::new(
            "label",
            DictionaryAttrType::String,
            DictValue::String("UNKNOWN".into()),
        )],
        DictionarySource::Inline,
        300,
    );
    dict_store.create_dictionary(flat_def, false).unwrap();
    let mut row = BTreeMap::new();
    row.insert("code".into(), DictValue::UInt64(200));
    row.insert("label".into(), DictValue::String("OK".into()));
    dict_store.upsert_rows("status_code_dict", vec![row]).unwrap();
    assert_eq!(
        dict_store
            .dict_get("status_code_dict", "label", &DictKey::from_u64(200))
            .unwrap(),
        Some(DictValue::String("OK".into()))
    );
    assert!(dict_store
        .dict_get("status_code_dict", "label", &DictKey::single("not-a-u64"))
        .is_err());

    // 2. toStartOfMinute + rich MvFilter (GreaterThan + NotEquals)
    let cat = MaterializedViewCatalog::open(&dir).unwrap();
    let mv = MaterializedViewDef::new(
        "expensive_minute_mv",
        MvSourceTable::Spans,
        Some("expensive_minute".into()),
        vec![MvGroupKey::TimeBucket {
            column: "start_time".into(),
            granularity: TimeBucketGranularity::Minute,
            alias: "minute".into(),
        }],
        Some(MvFilter::And(vec![
            MvFilter::GreaterThan {
                field: "cost_usd".into(),
                value: 0.05,
            },
            MvFilter::NotEquals {
                field: "status".into(),
                value: "UNSET".into(),
            },
        ])),
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "")],
    );
    cat.create_mv(mv, false).unwrap();

    let min0: u64 = 1_768_500_000_000_000_000;
    let bucket0 = TimeBucketGranularity::Minute.floor_ns(min0);
    let spans = vec![
        make_span("p", "s1", "m", "a", SpanStatus::Ok, bucket0 + 5_000_000_000, 10, 10, 10, 0.10, "prod"),
        make_span("p", "s1", "m", "b", SpanStatus::Ok, bucket0 + 15_000_000_000, 10, 10, 10, 0.01, "prod"), // filtered (cost <= 0.05)
        make_span("p", "s1", "m", "c", SpanStatus::Unset, bucket0 + 25_000_000_000, 10, 10, 10, 0.50, "prod"), // filtered (UNSET)
    ];
    assert_eq!(cat.on_spans_ingested(&spans).unwrap(), 1);
    let rows = cat.query_mv_rows("expensive_minute").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].group_keys["minute"].as_u64(), Some(bucket0));
    assert_eq!(rows[0].values["cnt"].as_u64(), Some(1));

    // 3. ClickHouse type parser round-trip
    for ty in [
        "String",
        "Int64",
        "UInt64",
        "Float64",
        "Bool",
        "DateTime64(9)",
        "UUID",
        "Map(String, String)",
        "Array(String)",
        "Nullable(Float64)",
        "LowCardinality(String)",
        "AggregateFunction(quantilesTDigest(0.5, 0.95, 0.99), Int32)",
    ] {
        let parsed = CustomColType::parse_ch_type(ty).expect(ty);
        assert_eq!(parsed.to_ch_type_str(), ty);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_p0_6_tenancy_ownership_and_reserved_table_names() {
    let dir = temp_test_dir("p0_6_tenancy_reserved");

    // 1. All 10 built-in names are reserved
    for reserved in [
        "spans",
        "TRACES",
        "scores",
        "annotations",
        "users",
        "conversations",
        "experiments",
        "attribute_catalog",
        "observations",
        "tracer_observation_span",
    ] {
        assert!(is_reserved_table_name(reserved), "{reserved} must be reserved");
    }
    assert!(!is_reserved_table_name("tracer_trace"));
    assert!(!is_reserved_table_name("spans_per_session"));

    let tables = CustomTableStore::open(&dir).unwrap();
    let bad_tbl = CustomTableSchema::new(
        "spans",
        vec![CustomColDef::new("id", CustomColType::String)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    assert!(tables.create_table(bad_tbl, false).is_err());

    // 2. Owner-scoped table: tenant_a creates, tenant_b cannot drop, admin can
    let tbl_a = CustomTableSchema::new(
        "tenant_a_events",
        vec![CustomColDef::new("id", CustomColType::String)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_owner_role(Some("role_a".into()))
    .with_tenant_scope(Some("tenant_a".into()));
    tables.create_table(tbl_a, false).unwrap();

    assert!(tables
        .drop_table_checked("tenant_a_events", Some("role_b"), false, Some("tenant_b"))
        .is_err());
    assert!(tables
        .drop_table_checked("tenant_a_events", Some("role_a"), false, Some("tenant_b"))
        .is_err());
    assert!(tables
        .drop_table_checked("tenant_a_events", Some("role_a"), false, Some("tenant_a"))
        .unwrap());

    // Unowned table cannot be dropped by non-admin caller
    let unowned = CustomTableSchema::new(
        "global_tbl",
        vec![CustomColDef::new("id", CustomColType::String)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    tables.create_table(unowned, false).unwrap();
    assert!(tables
        .drop_table_checked("global_tbl", Some("role_a"), false, Some("tenant_a"))
        .is_err());
    assert!(tables
        .drop_table_checked("global_tbl", Some("admin"), true, None)
        .unwrap());
    assert!(check_owner_access(None, None, None, false, None).is_ok());

    // 3. MV reserved-name protection + owner drop + tenant-scoped MV read
    let cat = MaterializedViewCatalog::open(&dir).unwrap();
    let bad_mv = MaterializedViewDef::new(
        "bad_mv",
        MvSourceTable::Spans,
        Some("traces".into()),
        vec![MvGroupKey::Column("project_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "")],
    );
    assert!(cat.create_mv(bad_mv, false).is_err());

    let shared_mv = MaterializedViewDef::new(
        "proj_counts_mv",
        MvSourceTable::Spans,
        Some("proj_counts".into()),
        vec![MvGroupKey::Column("project_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "")],
    )
    .with_owner_role(Some("role_a".into()))
    .with_tenant_scope(None);
    cat.create_mv(shared_mv, false).unwrap();

    let s_a = make_span("tenant_a", "s1", "m", "a", SpanStatus::Ok, 1_768_500_000_000_000_000, 10, 10, 10, 0.01, "prod");
    let s_b = make_span("tenant_b", "s2", "m", "b", SpanStatus::Ok, 1_768_500_000_000_000_000, 10, 10, 10, 0.01, "prod");
    cat.on_spans_ingested(&[s_a, s_b]).unwrap();

    let rows_a = cat
        .query_mv_rows_scoped("proj_counts", Some("tenant_a"), false)
        .unwrap();
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_a[0].group_keys["project_id"].as_str(), Some("tenant_a"));

    assert!(cat
        .drop_mv_checked("proj_counts", Some("role_b"), false, Some("tenant_b"))
        .is_err());
    assert!(cat
        .drop_mv_checked("proj_counts", Some("role_a"), false, Some("tenant_a"))
        .unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_p0_8_file_dictionary_security_allowlist_symlink_device_ttl_and_rls() {
    let dir = temp_test_dir("p0_8_file_dict_sec");
    let allowed_dir = dir.join("allowed_dicts");
    let outside_dir = dir.join("outside_secret");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let good_file = allowed_dir.join("good.json");
    fs::write(&good_file, r#"[{"id":"k1","val":"v1"}]"#).unwrap();

    let secret_file = outside_dir.join("secret.json");
    fs::write(&secret_file, r#"[{"id":"k1","val":"SECRET"}]"#).unwrap();

    // Creating a symlink needs extra privileges on Windows, so the escape case is Unix-only.
    #[cfg(unix)]
    let symlink_escape = allowed_dir.join("escape.json");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret_file, &symlink_escape).unwrap();

    let make_file_def = |name: &str, path: PathBuf, lifetime_secs: u64| {
        DictionaryDef::new(
            name,
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "val",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::JsonFile(path),
            lifetime_secs,
        )
    };

    let store = DictionaryStore::open(&dir).unwrap();

    // 1. Non-admin rejected even for valid file
    assert!(store
        .create_dictionary_checked(
            make_file_def("d_nonadmin", good_file.clone(), 60),
            false,
            Some("tenant_user"),
            false,
            Some("tenant_a"),
        )
        .is_err());

    // 2. Admin rejected when allowed_file_dirs is empty (fail-closed)
    assert!(store
        .create_dictionary_checked(
            make_file_def("d_no_allowlist", good_file.clone(), 60),
            false,
            Some("admin"),
            true,
            None,
        )
        .is_err());

    // Configure allowlist
    store.set_allowed_file_dirs(vec![allowed_dir.clone()]).unwrap();

    // 3. Symlink escaping outside allowlist rejected!
    #[cfg(unix)]
    assert!(store
        .create_dictionary_checked(
            make_file_def("d_symlink", symlink_escape, 60),
            false,
            Some("admin"),
            true,
            None,
        )
        .is_err());

    // 4. Device file (/dev/zero) rejected via metadata.is_file() (never hangs/OOMs!)
    #[cfg(unix)]
    assert!(store
        .create_dictionary_checked(
            make_file_def("d_devzero", PathBuf::from("/dev/zero"), 60),
            false,
            Some("admin"),
            true,
            None,
        )
        .is_err());

    // 5. Regular file inside allowlist succeeds for admin
    store
        .create_dictionary_checked(
            make_file_def("d_good", good_file.clone(), 1),
            false,
            Some("admin"),
            true,
            None,
        )
        .unwrap();
    assert_eq!(
        store
            .dict_get("d_good", "val", &DictKey::single("k1"))
            .unwrap(),
        Some(DictValue::String("v1".into()))
    );

    // 6. LIFETIME TTL auto-refresh: update file & sleep 1.1s -> dict_get refreshes automatically!
    fs::write(&good_file, r#"[{"id":"k1","val":"v2_refreshed"}]"#).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(store.is_expired("d_good").unwrap());
    assert_eq!(
        store
            .dict_get("d_good", "val", &DictKey::single("k1"))
            .unwrap(),
        Some(DictValue::String("v2_refreshed".into()))
    );

    // 7. Tenant RLS on dict_get_scoped / dict_has_scoped / reload_dictionary_from_table_scoped
    let tables = CustomTableStore::open(&dir).unwrap();
    tables
        .create_table(CustomTableSchema::futureagi_tracer_trace(), false)
        .unwrap();
    let mut ra = CustomRow::new();
    ra.insert("id".into(), JsonValue::String("trace-a".into()));
    ra.insert("project_id".into(), JsonValue::String("tenant_a".into()));
    ra.insert("name".into(), JsonValue::String("alpha".into()));
    ra.insert("created_at".into(), JsonValue::Int(1));
    ra.insert("updated_at".into(), JsonValue::Int(1));
    ra.insert("_peerdb_synced_at".into(), JsonValue::Int(1));
    ra.insert("_peerdb_version".into(), JsonValue::Int(1));
    ra.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));

    let mut rb = ra.clone();
    rb.insert("id".into(), JsonValue::String("trace-b".into()));
    rb.insert("project_id".into(), JsonValue::String("tenant_b".into()));
    rb.insert("name".into(), JsonValue::String("beta".into()));
    tables.insert_rows("tracer_trace", vec![ra, rb]).unwrap();

    let mut td = DictionaryDef::futureagi_trace_dict();
    td.source = DictionarySource::Table("tracer_trace".into());
    store.create_dictionary(td, true).unwrap();
    store
        .reload_dictionary_from_table("trace_dict", &tables)
        .unwrap();

    // Tenant A sees trace-a, CANNOT see trace-b!
    assert!(store
        .dict_has_scoped("trace_dict", &DictKey::single("trace-a"), Some("tenant_a"), false)
        .unwrap());
    assert!(!store
        .dict_has_scoped("trace_dict", &DictKey::single("trace-b"), Some("tenant_a"), false)
        .unwrap());
    assert_eq!(
        store
            .dict_get_or_default_scoped(
                "trace_dict",
                "name",
                &DictKey::single("trace-b"),
                DictValue::String("hidden".into()),
                Some("tenant_a"),
                false,
            )
            .unwrap(),
        DictValue::String("hidden".into())
    );

    // Tenant-scoped table reload loads ONLY tenant_a rows
    assert_eq!(
        store
            .reload_dictionary_from_table_scoped("trace_dict", &tables, Some("tenant_a"), false)
            .unwrap(),
        1
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_p0_9_custom_table_snap_next_seq_dedup_coercion_default_expr_and_quarantine() {
    let dir = temp_test_dir("p0_9_custom_tables");

    let schema = CustomTableSchema::new(
        "coerced_rmt",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("label", CustomColType::String),
            CustomColDef::new("ts", CustomColType::DateTime64(9))
                .with_default_expr("now64(9, 'UTC')"),
            CustomColDef::new("_version", CustomColType::UInt64),
            CustomColDef::new("is_deleted", CustomColType::UInt64)
                .with_default(JsonValue::Int(0)),
            CustomColDef::new(
                "agg_col",
                CustomColType::parse_ch_type("AggregateFunction(sumIf, UInt64, UInt8)").unwrap(),
            ),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_version".into()),
            is_deleted_col: Some("is_deleted".into()),
        },
        vec!["id".into()],
    );

    let wal_backup;
    {
        let store = CustomTableStore::open(&dir).unwrap();
        store.create_table(schema.clone(), false).unwrap();

        // Insert id=42 as Int at v1, then id="42" as String at v2 -> MUST coerce & dedup!
        let mut r1 = CustomRow::new();
        r1.insert("id".into(), JsonValue::Int(42));
        r1.insert("label".into(), JsonValue::String("old".into()));
        r1.insert("_version".into(), JsonValue::Int(1));

        let mut r2 = CustomRow::new();
        r2.insert("id".into(), JsonValue::String("42".into()));
        r2.insert("label".into(), JsonValue::String("new_coerced".into()));
        r2.insert("_version".into(), JsonValue::Int(2));

        store.insert_rows("coerced_rmt", vec![r1, r2]).unwrap();

        // Save pre-compaction WAL to simulate crash right after `.snap` rename & before `.wal` reset!
        let wal_path = dir.join("custom_tables").join("coerced_rmt.wal");
        wal_backup = fs::read(&wal_path).unwrap();

        let report = store.compact_table("coerced_rmt").unwrap();
        assert_eq!(report.rows_before, 2);
        assert_eq!(report.rows_after, 1);

        // Restore stale pre-compaction WAL on top of the compacted v2 `.snap`!
        fs::write(&wal_path, &wal_backup).unwrap();
    }

    // Reopen: WAL entries with write_seq < snap.next_write_seq MUST be skipped!
    let store = CustomTableStore::open(&dir).unwrap();
    let raw_rows = store.scan_rows_arc("coerced_rmt", false).unwrap();
    assert_eq!(
        raw_rows.len(),
        1,
        "stale WAL entries already in .snap must NOT be replayed"
    );
    assert_eq!(raw_rows[0].get("id").and_then(|v| v.as_i64()), Some(42));
    assert_eq!(
        raw_rows[0].get("label").and_then(|v| v.as_str()),
        Some("new_coerced")
    );
    assert!(raw_rows[0].get("ts").and_then(|v| v.as_u64()).unwrap_or(0) > 1_700_000_000_000_000_000);

    // DROP TABLE deletes BOTH `.snap` and `.wal`!
    assert!(store.drop_table("coerced_rmt").unwrap());
    assert!(!dir.join("custom_tables").join("coerced_rmt.snap").exists());
    assert!(!dir.join("custom_tables").join("coerced_rmt.wal").exists());

    // Corrupt catalog file MUST fail closed instead of silently quarantining and losing all tables (TRA-40)
    let cat_path = dir.join("custom_tables").join("catalog.json");
    fs::write(&cat_path, b"{corrupt!!!").unwrap();
    let res = CustomTableStore::open(&dir);
    assert!(
        res.is_err(),
        "corrupt catalog.json must fail closed on open rather than returning an empty table list"
    );
    assert_eq!(
        fs::read(&cat_path).unwrap().as_slice(),
        b"{corrupt!!!",
        "corrupt catalog.json must remain untouched (not silently quarantined)"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_p0_13_mv_incremental_wal_nested_exprs_and_lww_retract_dedup() {
    let dir = temp_test_dir("p0_13_mv_wal_expr_lww");
    let base_ns: u64 = 1_768_500_000_000_000_000;
    let bucket_5m = TimeBucketGranularity::IntervalSecs(300).floor_ns(base_ns);

    let mv_def = MaterializedViewDef::new(
        "nested_expr_mv",
        MvSourceTable::Spans,
        Some("nested_expr_target".into()),
        vec![
            MvGroupKey::Column("project_id".into()),
            MvGroupKey::Expr {
                expr: "toStartOfInterval(start_time, INTERVAL 5 MINUTE)".into(),
                alias: "bucket_5m".into(),
            },
        ],
        None,
        vec![
            MvAggregateSpec::new("cnt", MvAggregateFunc::Count, ""),
            MvAggregateSpec::new("tok_sum", MvAggregateFunc::Sum, "toInt64(total_tokens)"),
            MvAggregateSpec::new("cost_avg", MvAggregateFunc::Avg, "coalesce(cost, 0.0)"),
            MvAggregateSpec::new(
                "err_sum",
                MvAggregateFunc::Sum,
                "if(status = 'ERROR', 1, 0)",
            ),
        ],
    );

    let sibling_mv = MaterializedViewDef::new(
        "sibling_mv",
        MvSourceTable::Spans,
        Some("sibling_target".into()),
        vec![MvGroupKey::Column("project_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "")],
    );

    let trace_id = TraceId::new_random();
    let span_id_1 = SpanId::new_random();
    let span_id_2 = SpanId::new_random();

    let make_versioned_span = |sid: SpanId, tokens: u64, cost: f64, status: SpanStatus, ver: u64, del: bool| {
        let mut s = make_span("p1", "sess1", "gpt-4o", "call", status, base_ns + 10_000_000_000, 100, tokens, 0, cost, "prod");
        s.trace_id = trace_id;
        s.span_id = sid;
        s.attributes.insert("_version".into(), JsonValue::Int(ver as i64));
        if del {
            s.attributes.insert("is_deleted".into(), JsonValue::Int(1));
        }
        s
    };

    // Verify direct nested expression evaluation helper
    let sample_span = make_versioned_span(span_id_1, 100, 0.10, SpanStatus::Error, 1, false);
    assert_eq!(
        eval_mv_expr_on_span("toInt64(total_tokens)", &sample_span).and_then(|v| v.as_i64()),
        Some(100)
    );
    assert_eq!(
        eval_mv_expr_on_span("if(status = 'ERROR', 1, 0)", &sample_span).and_then(|v| v.as_i64()),
        Some(1)
    );

    let wal_path = dir.join("mv_states").join("nested_expr_mv.wal");
    {
        let cat = MaterializedViewCatalog::open(&dir)
            .unwrap()
            .with_checkpoint_every(4);
        cat.create_mv(mv_def, false).unwrap();
        cat.create_mv(sibling_mv, false).unwrap();

        // Batch 1: span_1 v1 (100 tokens, cost 0.10, ERROR)
        cat.on_spans_ingested(std::slice::from_ref(&sample_span))
            .unwrap();
        assert!(fs::metadata(&wal_path).unwrap().len() > 8, "WAL must contain delta frame");

        // Batch 2: exact duplicate retry of span_1 v1 -> MUST NOT double-count!
        cat.on_spans_ingested(std::slice::from_ref(&sample_span))
            .unwrap();

        // Batch 3: LWW update span_1 v2 (250 tokens, cost 0.50, OK) -> retracts v1, applies v2!
        let span_1_v2 = make_versioned_span(span_id_1, 250, 0.50, SpanStatus::Ok, 2, false);
        cat.on_spans_ingested(&[span_1_v2]).unwrap();

        // Stale v1 arriving after v2 -> ignored!
        cat.on_spans_ingested(std::slice::from_ref(&sample_span))
            .unwrap();
    }

    // Reopen from disk BEFORE checkpoint_every=4 reached -> recovers from `.bin` + `.wal`!
    {
        let cat = MaterializedViewCatalog::open(&dir)
            .unwrap()
            .with_checkpoint_every(4);
        let rows = cat.query_mv_rows("nested_expr_target").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].group_keys["bucket_5m"].as_u64(), Some(bucket_5m));
        assert_eq!(rows[0].values["cnt"].as_u64(), Some(1));
        assert_eq!(rows[0].values["tok_sum"].as_f64(), Some(250.0));
        assert!((rows[0].values["cost_avg"].as_f64().unwrap() - 0.50).abs() < 1e-9);
        assert_eq!(rows[0].values["err_sum"].as_f64(), Some(0.0));

        // Tombstone span_1 at v3 -> retracts span_1 completely!
        let span_1_del = make_versioned_span(span_id_1, 0, 0.0, SpanStatus::Ok, 3, true);
        cat.on_spans_ingested(&[span_1_del]).unwrap();

        // Ingest span_2 v1 (400 tokens, cost 0.40, ERROR) -> triggers checkpoint & flush
        let span_2_v1 = make_versioned_span(span_id_2, 400, 0.40, SpanStatus::Error, 1, false);
        cat.on_spans_ingested(&[span_2_v1]).unwrap();
        cat.flush().unwrap();

        let rows_after = cat.query_mv_rows("nested_expr_target").unwrap();
        assert_eq!(rows_after[0].values["cnt"].as_u64(), Some(1));
        assert_eq!(rows_after[0].values["tok_sum"].as_f64(), Some(400.0));
        assert_eq!(rows_after[0].values["err_sum"].as_f64(), Some(1.0));

        // Verify populate_mv_from_spans ONLY affects target MV, not sibling_mv!
        let backfill_span = make_span("p2", "s", "m", "bf", SpanStatus::Ok, base_ns, 10, 50, 0, 0.05, "prod");
        let sibling_before = cat.query_mv_rows("sibling_target").unwrap().len();
        assert_eq!(
            cat.populate_mv_from_spans("nested_expr_mv", &[backfill_span])
                .unwrap(),
            1
        );
        assert_eq!(
            cat.query_mv_rows("sibling_target").unwrap().len(),
            sibling_before,
            "populate_mv_from_spans must not touch sibling MVs"
        );
    }

    // Reopen after flush + populate to verify persistence
    let cat = MaterializedViewCatalog::open(&dir).unwrap();
    assert_eq!(cat.query_mv_rows("nested_expr_target").unwrap().len(), 2);

    let _ = fs::remove_dir_all(&dir);
}
