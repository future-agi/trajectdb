//! End-to-end SQL + ATQL query engine, trajectory pattern, hybrid search, eval diff, and replay tests.

use std::collections::BTreeMap;
use std::fs;
use trajectdb::codec::json::JsonValue;
use trajectdb::{
    ChatMessage, EvalScore, ScoreSource, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb,
};

#[test]
fn test_full_sql_and_atql_suite() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_test_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let mut tids_a = Vec::new();
    let mut tids_b = Vec::new();

    for i in 0..10usize {
        for &(exp, model, is_b) in &[("exp_a", "gpt-4o", false), ("exp_b", "claude-4-sonnet", true)] {
            let tid = TraceId::new_random();
            if is_b {
                tids_b.push(tid);
            } else {
                tids_a.push(tid);
            }
            let root = SpanId::new_random();
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "http".into(),
                JsonValue::Object(BTreeMap::from([(
                    "status_code".into(),
                    JsonValue::Int(if !is_b && i < 6 { 429 } else { 200 }),
                )])),
            );

            let mut spans = vec![
                Span {
                    trace_id: tid,
                    span_id: root,
                    agent_name: "SqlAgent".into(),
                    kind: SpanKind::Agent,
                    start_ns: 1_000 + (i as u64) * 10_000,
                    end_ns: 9_000 + (i as u64) * 10_000,
                    step_index: 0,
                    experiment_id: exp.into(),
                    dataset_item_id: format!("ds_{i}"),
                    ..Span::default()
                },
                Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    parent_span_id: Some(root),
                    agent_name: "SqlAgent".into(),
                    kind: SpanKind::Llm,
                    model: model.into(),
                    start_ns: 2_000 + (i as u64) * 10_000,
                    end_ns: 4_000 + (i as u64) * 10_000,
                    input_tokens: 1000,
                    output_tokens: 200,
                    step_index: 1,
                    input_messages: vec![
                        ChatMessage::new("system", "Write accurate SQL"),
                        ChatMessage::new("user", format!("Query item {i}")),
                    ],
                    output_text: if !is_b && i < 6 {
                        "Hit HTTP 429 rate limit backoff".into()
                    } else {
                        "SELECT * FROM orders".into()
                    },
                    experiment_id: exp.into(),
                    dataset_item_id: format!("ds_{i}"),
                    attributes: attrs,
                    ..Span::default()
                },
            ];

            if !is_b && i < 4 {
                // Inject bash retry loop
                for r in 0..3u32 {
                    spans.push(Span {
                        trace_id: tid,
                        span_id: SpanId::new_random(),
                        parent_span_id: Some(root),
                        kind: SpanKind::Tool,
                        tool_name: "bash".into(),
                        status: SpanStatus::Error,
                        status_message: "HTTP 429 rate limit exceeded".into(),
                        tool_args: r#"{"cmd":"curl api"}"#.into(),
                        tool_result: "429 Too Many Requests".into(),
                        start_ns: 5_000 + (r as u64) * 500 + (i as u64) * 10_000,
                        end_ns: 5_400 + (r as u64) * 500 + (i as u64) * 10_000,
                        step_index: 2 + r,
                        experiment_id: exp.into(),
                        dataset_item_id: format!("ds_{i}"),
                        ..Span::default()
                    });
                }
            }
            db.ingest_spans(spans).unwrap();

            let pass = if is_b { i < 9 } else { i >= 6 };
            db.put_score(EvalScore {
                score_id: format!("sc_{exp}_{i}"),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(if pass { 0.95 } else { 0.15 }),
                value_bool: Some(pass),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "checked".into(),
                experiment_id: exp.into(),
                dataset_item_id: format!("ds_{i}"),
                created_ns: 50_000,
                version_ns: 50_000,
            })
            .unwrap();
        }
    }
    db.flush().unwrap();

    // 1. SQL Group-By + P95 + Cost
    let r1 = db
        .query("SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS cost, P95(duration_ms) AS p95 FROM spans WHERE kind = 'LLM' GROUP BY model ORDER BY cnt DESC")
        .unwrap();
    assert_eq!(r1.rows.len(), 2);

    // 2. JSONPath extraction
    let r2 = db
        .query("SELECT trace_id, attributes->'http.status_code' AS code FROM spans WHERE attributes->'http.status_code' = 429")
        .unwrap();
    assert_eq!(r2.rows.len(), 6);

    // 3. Structural Trajectory Pattern
    let r3 = db
        .query("SELECT trace_id FROM traces WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=2}'")
        .unwrap();
    assert_eq!(r3.rows.len(), 4);

    // 4. BM25 Full-Text & HNSW Vector predicates inside SQL WHERE
    let r4 = db
        .query("SELECT span_id FROM spans WHERE MATCHES '429 rate limit'")
        .unwrap();
    assert!(r4.rows.len() >= 6);

    let r5 = db
        .query("SELECT trace_id FROM traces WHERE SIMILAR_TO 'rate limit exceeded' TOP 5")
        .unwrap();
    assert!(!r5.rows.is_empty());

    // 5. Eval Score Overlay Join + PASS_AT_K + PASS_POW_K
    let r6 = db
        .query("SELECT experiment_id, PASS_AT_K(pass, 1) AS p1, PASS_POW_K(pass, 3) AS p3 FROM traces GROUP BY experiment_id ORDER BY p1 DESC")
        .unwrap();
    assert_eq!(r6.rows.len(), 2);
    assert!((r6.rows[0][1].as_f64().unwrap() - 0.9).abs() < 1e-6);

    // 6. Experiment Statistical Diff
    let diff = db.diff_experiments("exp_a", "exp_b", "correctness").unwrap();
    assert_eq!(diff.paired_items, 10);
    assert!(diff.exp_b.pass_rate > diff.exp_a.pass_rate);
    assert!(diff.welch.significant_at_05);

    // 7. EXPLAIN Plan
    let exp_res = db
        .query("EXPLAIN SELECT * FROM spans WHERE model = 'gpt-4o' AND MATCHES '429'")
        .unwrap();
    assert!(exp_res.text_output.unwrap().contains("bm25=true"));

    // 8. Zero-Copy Dataset Promotion & Replay & Failure Clustering
    let prom = db
        .query("PROMOTE TO DATASET 'failed_cases' FROM TRACES WHERE error_count > 0")
        .unwrap();
    assert_eq!(prom.rows[0][2].as_i64(), Some(4));

    let rep = db
        .query(&format!("REPLAY '{}' FROM STEP 2", tids_a[0].to_hex()))
        .unwrap();
    assert_eq!(rep.rows[0][2].as_i64(), Some(2));

    let cl = db.query("CLUSTER FAILURES K 2").unwrap();
    assert!(!cl.rows.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn matches_exact_key_value_and_negation_over_128_bytes() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_matches_long_kv_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let url_100 = format!("https://example.test/short/{}", "a".repeat(73));
    let url_150 = format!("https://example.test/mid/{}", "b".repeat(125));
    let url_300 = format!("https://example.test/long/{}", "c".repeat(274));
    assert_eq!(url_100.len(), 100);
    assert_eq!(url_150.len(), 150);
    assert_eq!(url_300.len(), 300);

    let make_span = |url: &str, ts: u64| {
        let mut attrs = BTreeMap::new();
        attrs.insert("http.url".into(), JsonValue::String(url.into()));
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            parent_span_id: None,
            name: "error".into(),
            kind: SpanKind::Tool,
            start_ns: ts,
            end_ns: ts + 1000,
            status: SpanStatus::Error,
            status_message: "error".into(),
            model: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: 0.0,
            input_messages: Vec::new(),
            output_text: "error".into(),
            tool_name: String::new(),
            tool_args: String::new(),
            tool_result: String::new(),
            attributes: attrs,
            ..Default::default()
        }
    };

    let check_queries = |db: &TrajectDb, stage: &str| {
        // Control (100 bytes)
        let r100 = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'http.url={url_100}'"
            ))
            .unwrap();
        assert_eq!(r100.rows.len(), 1, "{stage}: 100-byte positive control");

        let r100_neg = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'error -http.url={url_100}'"
            ))
            .unwrap();
        assert_eq!(r100_neg.rows.len(), 2, "{stage}: 100-byte negated control");

        // 150-byte URL (> 128 bytes, <= 256 bytes: index path before reopen, scan path after)
        let r150 = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'http.url={url_150}'"
            ))
            .unwrap();
        assert_eq!(r150.rows.len(), 1, "{stage}: 150-byte key=val match");

        let r150_neg = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'error -http.url={url_150}'"
            ))
            .unwrap();
        assert_eq!(r150_neg.rows.len(), 2, "{stage}: 150-byte -key=val exclusion");

        // 300-byte URL (> 256 bytes: exact fallback scan path)
        let r300 = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'http.url={url_300}'"
            ))
            .unwrap();
        assert_eq!(r300.rows.len(), 1, "{stage}: 300-byte key=val match");

        let r300_neg = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE MATCHES 'error -http.url={url_300}'"
            ))
            .unwrap();
        assert_eq!(r300_neg.rows.len(), 2, "{stage}: 300-byte -key=val exclusion");

        // Positive prefix queries must not expose internal `jp:` or `jp_h:` posting keys.
        for pfx_q in ["jp_h*", "jp*"] {
            let pfx_res = db
                .query(&format!("SELECT span_id FROM spans WHERE MATCHES '{pfx_q}'"))
                .unwrap();
            assert_eq!(
                pfx_res.rows.len(),
                0,
                "{stage}: positive prefix '{pfx_q}' must not match internal JSON-path postings"
            );
        }
    };

    {
        let mut cfg = trajectdb::DbConfig::new(&dir);
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(vec![
            make_span(&url_100, 1_700_000_000_000_000_001),
            make_span(&url_150, 1_700_000_000_000_000_002),
            make_span(&url_300, 1_700_000_000_000_000_003),
        ])
        .unwrap();
        check_queries(&db, "before_flush");
        db.flush().unwrap();
        check_queries(&db, "after_flush");
    }

    // Reopen from disk to exercise exact scan path after restart as well.
    {
        let mut cfg = trajectdb::DbConfig::new(&dir);
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();
        check_queries(&db, "after_reopen");

        // Multi-Raft apply-level gating: below level 3 (matching shipped v1.13.2 at level 2),
        // replicated apply ignores >128-byte exact key=val matches; at level 3 it matches them.
        {
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let l2_res = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE MATCHES 'http.url={url_150}' LIMIT 9"
                ))
                .unwrap();
            assert_eq!(
                l2_res.rows.len(),
                0,
                "level-2 replicated apply must preserve <=128-byte exact MATCHES semantics"
            );
        }
        {
            let _lvl3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(
                trajectdb::cluster::apply_level::LEVEL_FULLTEXT_LONG_JP_EXACT,
            );
            let l3_res = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE MATCHES 'http.url={url_150}' LIMIT 8"
                ))
                .unwrap();
            assert_eq!(
                l3_res.rows.len(),
                1,
                "level-3 replicated apply must match >128-byte exact MATCHES key=val"
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn large_json_object_attribute_escaped_chars_survive_flush_filters() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_large_json_attr_escape_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let make_obj_span = |pad_len: usize, ts: u64| {
        let mut inner = BTreeMap::new();
        inner.insert("code".into(), JsonValue::String(r#"print("done")"#.into()));
        inner.insert(
            "log".into(),
            JsonValue::String("failed\nTraceback".into()),
        );
        inner.insert(
            "path".into(),
            JsonValue::String(r"C:\Users\demo".into()),
        );
        inner.insert("tab".into(), JsonValue::String("col1\tcol2".into()));
        inner.insert("pad".into(), JsonValue::String("p".repeat(pad_len)));
        let mut attrs = BTreeMap::new();
        attrs.insert("request".into(), JsonValue::Object(inner));
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            parent_span_id: None,
            name: format!("obj_{pad_len}"),
            kind: SpanKind::Llm,
            start_ns: ts,
            end_ns: ts + 1000,
            status: SpanStatus::Ok,
            status_message: String::new(),
            model: "gpt-4o".into(),
            input_tokens: 1,
            output_tokens: 1,
            cost_usd: 0.0,
            input_messages: Vec::new(),
            output_text: String::new(),
            tool_name: String::new(),
            tool_args: String::new(),
            tool_result: String::new(),
            attributes: attrs,
            ..Default::default()
        }
    };

    // One large (>= 2 KiB) object attribute + one small (< 2 KiB) control span.
    db.ingest_spans(vec![
        make_obj_span(2100, 1_700_000_000_000_000_001),
        make_obj_span(100, 1_700_000_000_000_000_002),
    ])
    .unwrap();

    let nested_queries = [
        ("like_quote", r#"SELECT span_id FROM spans WHERE attributes->'request'->>'code' LIKE '%print("done")%'"#),
        ("pos_newline", "SELECT span_id FROM spans WHERE position(attributes->'request'->>'log', 'failed\nTraceback') > 0"),
        ("contains_backslash", r"SELECT span_id FROM spans WHERE CONTAINS(attributes->'request'->>'path', 'C:\Users')"),
        ("contains_tab", "SELECT span_id FROM spans WHERE CONTAINS(attributes->'request'->>'tab', 'col1\tcol2')"),
    ];
    let attr_scan_queries = [
        ("any_attr_quote", r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('print("done")')"#),
        ("search_text_quote", r#"SELECT span_id FROM spans WHERE SEARCH_TEXT('print("done")')"#),
    ];

    // Before flush: nested path filters match both spans.
    for (label, q) in &nested_queries {
        let res = db.query(&format!("{q} LIMIT 10")).unwrap();
        assert_eq!(res.rows.len(), 2, "before flush '{label}'");
    }

    // Flush to disk (.tseg + .tidx), then re-query with LIMIT 11 to avoid query cache reuse.
    db.query("SYSTEM FLUSH").unwrap();

    for (label, q) in nested_queries.iter().chain(attr_scan_queries.iter()) {
        let res = db.query(&format!("{q} LIMIT 11")).unwrap();
        assert_eq!(
            res.rows.len(),
            2,
            "after flush '{label}' must still return both the >=2KiB object and the <2KiB control"
        );
    }

    // Negative false-positive parity: raw JSON escape sequences (`\n`, `\"`) and JSON syntax
    // punctuation (`":"`) do not exist in the decoded attribute values, so offloaded >= 2 KiB
    // JSON attributes must return 0 rows just like inline < 2 KiB attributes.
    for (label, q) in [
        (
            "any_attr_literal_backslash_n",
            r"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('\n')",
        ),
        (
            "any_attr_literal_backslash_quote",
            r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('\"')"#,
        ),
        (
            "any_attr_json_syntax_colon_quote",
            r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('":"')"#,
        ),
        (
            "search_text_literal_backslash_n",
            r"SELECT span_id FROM spans WHERE SEARCH_TEXT('\n')",
        ),
    ] {
        let res = db.query(&format!("{q} LIMIT 12")).unwrap();
        assert_eq!(
            res.rows.len(),
            0,
            "after flush '{label}' must not false-positive on raw JSON escape sequences or syntax"
        );
    }

    // Multi-Raft apply-level gating: level-2 replicated apply keeps legacy raw-byte behavior on
    // offloaded >= 2 KiB JSON blobs, while level-3 replicated apply matches direct SQL semantics.
    {
        let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let l2_res = db
            .query(r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('print("done")') LIMIT 13"#)
            .unwrap();
        assert_eq!(
            l2_res.rows.len(),
            1,
            "level-2 replicated apply must preserve v1.13.2 semantics (only inline <2KiB matches)"
        );
    }
    {
        let _lvl3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(
            trajectdb::cluster::apply_level::LEVEL_OFFLOADED_JSON_ESCAPE_FILTER,
        );
        let l3_res = db
            .query(r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('print("done")') LIMIT 14"#)
            .unwrap();
        assert_eq!(
            l3_res.rows.len(),
            2,
            "level-3 replicated apply must match both >=2KiB offloaded and <2KiB inline attributes"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn large_json_object_attribute_escape_filter_level2_parallel_workers() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_large_json_attr_escape_par_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Seed 72 offloaded >= 2 KiB JSON object spans (exceeding the >= 64 parallel Merkle worker
    // threshold in `filter_spans_streaming_pred`) plus 8 small < 2 KiB inline control spans.
    let mut batch = Vec::with_capacity(80);
    for i in 0..80u64 {
        let pad_len = if i < 72 { 2100 } else { 100 };
        let mut inner = BTreeMap::new();
        inner.insert("code".into(), JsonValue::String(r#"print("done")"#.into()));
        inner.insert(
            "pad".into(),
            JsonValue::String(format!("p{i:03}_") + &"x".repeat(pad_len)),
        );
        let mut attrs = BTreeMap::new();
        attrs.insert("request".into(), JsonValue::Object(inner));
        batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("par_obj_{i}"),
            kind: SpanKind::Llm,
            start_ns: 1_700_000_000_000_000_000 + i,
            end_ns: 1_700_000_000_000_001_000 + i,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            attributes: attrs,
            ..Default::default()
        });
    }
    db.ingest_spans(batch).unwrap();
    db.query("SYSTEM FLUSH").unwrap();

    // Direct SQL (no apply scope): all 80 spans match across parallel workers.
    let direct = db
        .query(r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('print("done")') LIMIT 200"#)
        .unwrap();
    assert_eq!(direct.rows.len(), 80);

    // Level-2 replicated apply: EVERY ScopedWorkerPool worker thread must inherit
    // `legacy_offloaded_json_escape_filter_active = true` and return only the 8 inline spans.
    {
        let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let l2 = db
            .query(
                r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('print("done")') LIMIT 201"#,
            )
            .unwrap();
        assert_eq!(
            l2.rows.len(),
            8,
            "parallel worker threads under level-2 apply must preserve legacy offloaded filter semantics"
        );
    }

    // Level-3 replicated apply: parallel worker threads decode offloaded JSON and match all 80.
    {
        let _lvl3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(
            trajectdb::cluster::apply_level::LEVEL_OFFLOADED_JSON_ESCAPE_FILTER,
        );
        let l3 = db
            .query(
                r#"SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('print("done")') LIMIT 202"#,
            )
            .unwrap();
        assert_eq!(
            l3.rows.len(),
            80,
            "parallel worker threads under level-3 apply must match all 72 offloaded + 8 inline spans"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
