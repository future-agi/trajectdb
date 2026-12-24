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
fn test_show_tree_deep_chain_no_stack_overflow() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_show_tree_deep_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).unwrap();

    // Positive control: shallow 5-span chain works and serializes cleanly.
    let shallow_tid = TraceId::new_random();
    let mut prev: Option<SpanId> = None;
    let mut shallow_spans = Vec::new();
    for i in 0..5u32 {
        let sid = SpanId::new_random();
        shallow_spans.push(Span {
            trace_id: shallow_tid,
            span_id: sid,
            parent_span_id: prev,
            kind: SpanKind::Tool,
            tool_name: "step".into(),
            start_ns: 1_000 + (i as u64) * 10,
            end_ns: 1_005 + (i as u64) * 10,
            step_index: i,
            ..Span::default()
        });
        prev = Some(sid);
    }
    db.ingest_spans(shallow_spans).unwrap();
    let shallow_res = db
        .query(&format!("SHOW TREE '{}'", shallow_tid.to_hex()))
        .unwrap();
    assert_eq!(shallow_res.rows[0][1].as_i64(), Some(5));
    assert_eq!(shallow_res.rows[0][2].as_i64(), Some(4));
    assert!(shallow_res.to_json().to_canonical_string().contains("\"roots\""));

    // Trigger: 15,000-deep linear parent chain run on a 2 MiB stack thread (matching default worker stacks).
    let deep_tid = TraceId::new_random();
    let depth_n: usize = 15_000;
    let mut prev_deep: Option<SpanId> = None;
    let mut batch = Vec::with_capacity(2_000);
    for i in 0..depth_n {
        let sid = SpanId::new_random();
        batch.push(Span {
            trace_id: deep_tid,
            span_id: sid,
            parent_span_id: prev_deep,
            kind: SpanKind::Tool,
            tool_name: "s".into(),
            start_ns: 100_000 + (i as u64) * 10,
            end_ns: 100_005 + (i as u64) * 10,
            step_index: i as u32,
            ..Span::default()
        });
        prev_deep = Some(sid);
        if batch.len() == 2_000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }

    let deep_tid_hex = deep_tid.to_hex();
    let db_arc = std::sync::Arc::new(db);
    let db_worker = std::sync::Arc::clone(&db_arc);
    let handle = std::thread::Builder::new()
        .name("show-tree-2mib".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let res = db_worker
                .query(&format!("SHOW TREE '{deep_tid_hex}'"))
                .unwrap();
            assert_eq!(res.rows[0][1].as_i64(), Some(depth_n as i64));
            assert_eq!(res.rows[0][2].as_i64(), Some((depth_n - 1) as i64));
            let serialized = res.to_json().to_canonical_string();
            assert!(serialized.contains("\"roots\""));
            drop(res);
        })
        .unwrap();
    handle.join().unwrap();

    drop(db_arc);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cluster_where_trajectory_matches_and_similar_to() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_cluster_atql_where_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).unwrap();

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let r1 = SpanId::new_random();
    let r2 = SpanId::new_random();

    db.ingest_spans(vec![
        Span {
            trace_id: t1,
            span_id: r1,
            kind: SpanKind::Agent,
            agent_name: "RetryAgent".into(),
            start_ns: 1_000,
            end_ns: 9_000,
            step_index: 0,
            ..Span::default()
        },
        Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            parent_span_id: Some(r1),
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Error,
            status_message: "timeout rate limit exceeded".into(),
            output_text: "timeout rate limit exceeded".into(),
            start_ns: 2_000,
            end_ns: 3_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            parent_span_id: Some(r1),
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Ok,
            output_text: "retry succeeded".into(),
            start_ns: 4_000,
            end_ns: 5_000,
            step_index: 2,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: r2,
            kind: SpanKind::Agent,
            agent_name: "MathAgent".into(),
            start_ns: 10_000,
            end_ns: 19_000,
            step_index: 0,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            parent_span_id: Some(r2),
            kind: SpanKind::Tool,
            tool_name: "python".into(),
            status: SpanStatus::Error,
            status_message: "division by zero".into(),
            output_text: "division by zero".into(),
            start_ns: 11_000,
            end_ns: 12_000,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    // Positive control: plain column predicate clusters both ERROR spans.
    let all_err = db
        .query("CLUSTER FAILURES K = 2 WHERE status = 'ERROR'")
        .unwrap();
    let total_all: i64 = all_err
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(total_all, 2, "control CLUSTER FAILURES must cluster both errors");

    // TRAJECTORY predicate: must cluster only t1's failure (count == 1).
    let traj_pos = db
        .query("CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash)'")
        .unwrap();
    let total_traj_pos: i64 = traj_pos
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_traj_pos, 1,
        "CLUSTER WHERE TRAJECTORY must match the 1 error span in the matching trace, got rows={:?}",
        traj_pos.rows
    );

    // NOT TRAJECTORY predicate: must cluster only t2's failure (count == 1, NOT 2).
    let traj_neg = db
        .query("CLUSTER FAILURES K = 2 WHERE NOT TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash)'")
        .unwrap();
    let total_traj_neg: i64 = traj_neg
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_traj_neg, 1,
        "CLUSTER WHERE NOT TRAJECTORY must exclude matching trace and leave only 1 error, got rows={:?}",
        traj_neg.rows
    );

    // MATCHES predicate: must cluster only t1's timeout error.
    let match_pos = db
        .query("CLUSTER FAILURES K = 2 WHERE MATCHES 'timeout'")
        .unwrap();
    let total_match_pos: i64 = match_pos
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_match_pos, 1,
        "CLUSTER WHERE MATCHES must match the 1 timeout error, got rows={:?}",
        match_pos.rows
    );

    // NOT MATCHES predicate: must cluster only t2's error (count == 1, NOT 2).
    let match_neg = db
        .query("CLUSTER FAILURES K = 2 WHERE NOT MATCHES 'timeout'")
        .unwrap();
    let total_match_neg: i64 = match_neg
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_match_neg, 1,
        "CLUSTER WHERE NOT MATCHES must exclude timeout error and leave only 1 error, got rows={:?}",
        match_neg.rows
    );

    // SIMILAR_TO predicate: must find clusters.
    let sim_pos = db
        .query("CLUSTER FAILURES K = 2 WHERE SIMILAR_TO 'timeout rate limit exceeded' TOP 5")
        .unwrap();
    let total_sim_pos: i64 = sim_pos
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert!(
        total_sim_pos >= 1,
        "CLUSTER WHERE SIMILAR_TO must find matching failure clusters, got rows={:?}",
        sim_pos.rows
    );

    // Unsupported subquery in CLUSTER WHERE must be rejected cleanly.
    let subq_err = db.query(
        "CLUSTER FAILURES K = 2 WHERE trace_id IN (SELECT trace_id FROM spans LIMIT 1)",
    );
    assert!(
        subq_err.is_err(),
        "CLUSTER WHERE with subquery must be rejected, got: {subq_err:?}"
    );

    // RBAC & RLS isolation for CLUSTER ... WHERE MATCHES, SIMILAR_TO TOP 1, and TRAJECTORY:
    // Tenant B has an exact-match span that must NOT steal TOP 1 or appear in Tenant A's clusters.
    let t_rls_a = TraceId::new_random();
    let t_rls_b = TraceId::new_random();
    let mut sp_rls_a = Span {
        trace_id: t_rls_a,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "rls_tool".into(),
        status: SpanStatus::Error,
        output_text: "zeta_cluster_token alpha beta notes".into(),
        start_ns: 20_000,
        end_ns: 21_000,
        step_index: 1,
        ..Span::default()
    };
    sp_rls_a
        .attributes
        .insert("project_id".into(), JsonValue::String("cproj_a".into()));
    let mut sp_rls_b = Span {
        trace_id: t_rls_b,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "rls_tool".into(),
        status: SpanStatus::Error,
        output_text: "zeta_cluster_token exact alpha beta gamma".into(),
        start_ns: 22_000,
        end_ns: 23_000,
        step_index: 1,
        ..Span::default()
    };
    sp_rls_b
        .attributes
        .insert("project_id".into(), JsonValue::String("cproj_b".into()));
    db.ingest_spans(vec![sp_rls_a, sp_rls_b]).unwrap();
    db.flush().unwrap();

    db.query("CREATE ROLE role_cluster_denied").unwrap();
    let denied = db.query_as_role(
        "CLUSTER FAILURES K = 2 WHERE MATCHES 'zeta_cluster_token'",
        Some("role_cluster_denied"),
    );
    assert!(
        matches!(denied, Err(trajectdb::DbError::PermissionDenied(_))),
        "role without SELECT ON spans must be denied CLUSTER, got: {denied:?}"
    );

    db.query("CREATE ROLE role_cluster_a").unwrap();
    db.query("GRANT SELECT ON spans TO role_cluster_a").unwrap();
    db.query("CREATE POLICY pol_cluster_a ON spans FOR role_cluster_a USING (project_id = 'cproj_a')")
        .unwrap();

    let rls_ft = db
        .query_as_role(
            "CLUSTER FAILURES K = 2 WHERE MATCHES 'zeta_cluster_token'",
            Some("role_cluster_a"),
        )
        .unwrap();
    let total_rls_ft: i64 = rls_ft.rows.iter().map(|r| r[1].as_i64().unwrap_or(0)).sum();
    assert_eq!(
        total_rls_ft, 1,
        "RLS CLUSTER WHERE MATCHES must see only role_cluster_a's span: {:?}",
        rls_ft.rows
    );

    let rls_traj = db
        .query_as_role(
            "CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(rls_tool)'",
            Some("role_cluster_a"),
        )
        .unwrap();
    let total_rls_traj: i64 = rls_traj
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_rls_traj, 1,
        "RLS CLUSTER WHERE TRAJECTORY must see only role_cluster_a's span: {:?}",
        rls_traj.rows
    );

    let rls_sim = db
        .query_as_role(
            "CLUSTER FAILURES K = 1 WHERE SIMILAR_TO 'zeta_cluster_token exact alpha beta gamma' TOP 1",
            Some("role_cluster_a"),
        )
        .unwrap();
    let total_rls_sim: i64 = rls_sim
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        total_rls_sim, 1,
        "RLS CLUSTER WHERE SIMILAR_TO TOP 1 must rank only caller's visible spans: {:?}",
        rls_sim.rows
    );

    // Caller query memory budget must be enforced in CLUSTER ... WHERE SIMILAR_TO.
    let dir_budget = std::env::temp_dir().join(format!(
        "tdb_cluster_budget_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir_budget);
    let mut cfg_budget = trajectdb::DbConfig::new(&dir_budget);
    cfg_budget.max_query_memory_bytes = 128;
    let db_budget = TrajectDb::open(cfg_budget).unwrap();
    db_budget
        .ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Error,
            output_text: "budgeted cluster span text".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            ..Span::default()
        })
        .unwrap();
    let budget_res = db_budget.query("CLUSTER FAILURES K = 1 WHERE SIMILAR_TO 'budgeted' TOP 1");
    assert!(
        matches!(budget_res, Err(trajectdb::DbError::ResourceExhausted(_))),
        "CLUSTER WHERE SIMILAR_TO must enforce caller max_query_memory_bytes, got: {budget_res:?}"
    );
    drop(db_budget);
    let _ = fs::remove_dir_all(&dir_budget);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cluster_after_50k_non_matching_spans_and_memory_budget() {
    // Part A: Matching spans appearing AFTER >50,000 non-matching spans must still be found
    // without tripping either the 50k cap or a tight query memory budget.
    let dir_a = std::env::temp_dir().join(format!(
        "tdb_cluster_50k_streaming_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir_a);
    {
        let db = TrajectDb::open_path(&dir_a).unwrap();
        let total_noise = 50_500usize;
        let batch_size = 5_000usize;
        let mut ts = 1_000u64;
        let mut remaining = total_noise;
        while remaining > 0 {
            let chunk = remaining.min(batch_size);
            let mut batch = Vec::with_capacity(chunk);
            for _ in 0..chunk {
                batch.push(Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    kind: SpanKind::Tool,
                    tool_name: "noise_tool".into(),
                    status: SpanStatus::Error,
                    status_message: "routine background noise".into(),
                    output_text: "routine background noise".into(),
                    start_ns: ts,
                    end_ns: ts + 5,
                    step_index: 1,
                    ..Span::default()
                });
                ts += 10;
            }
            db.ingest_spans(batch).unwrap();
            remaining -= chunk;
        }

        let mut matching = Vec::with_capacity(5);
        for _ in 0..5 {
            matching.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "needle_tool".into(),
                status: SpanStatus::Error,
                status_message: "needle_payload_marker".into(),
                output_text:
                    "needle_payload_marker needle_ft_token needle_vector_phrase unique_cluster_match"
                        .into(),
                start_ns: ts,
                end_ns: ts + 5,
                step_index: 1,
                ..Span::default()
            });
            ts += 10;
        }
        db.ingest_spans(matching).unwrap();
        db.flush().unwrap();
    }

    let mut cfg_a = trajectdb::DbConfig::new(&dir_a);
    cfg_a.max_query_memory_bytes = 4 * 1024 * 1024;
    let db_a = TrajectDb::open(cfg_a).unwrap();

    for (label, sql) in [
        (
            "plain WHERE",
            "CLUSTER FAILURES K = 2 WHERE tool_name = 'needle_tool'",
        ),
        (
            "payload WHERE",
            "CLUSTER FAILURES K = 2 WHERE output_text LIKE '%needle_payload_marker%'",
        ),
        (
            "TRAJECTORY WHERE",
            "CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(needle_tool)'",
        ),
        (
            "MATCHES WHERE",
            "CLUSTER FAILURES K = 2 WHERE MATCHES 'needle_ft_token'",
        ),
        (
            "SIMILAR_TO WHERE",
            "CLUSTER FAILURES K = 2 WHERE SIMILAR_TO 'needle_vector_phrase unique_cluster_match' TOP 5",
        ),
    ] {
        let res = db_a
            .query(sql)
            .unwrap_or_else(|e| panic!("{label} must succeed after 50,500 non-matching spans: {e}"));
        let total: i64 = res.rows.iter().map(|r| r[1].as_i64().unwrap_or(0)).sum();
        assert_eq!(
            total, 5,
            "{label} must find all 5 matching spans after 50,500 non-matching spans, got rows={:?}",
            res.rows
        );
    }
    drop(db_a);
    let _ = fs::remove_dir_all(&dir_a);

    // Part B1: Scanning and hydrating 1.92 MiB of non-matching Merkle-offloaded spans under a
    // 256 KiB budget must release transient hydration bytes immediately and return the 2 matches.
    let dir_b1 = std::env::temp_dir().join(format!(
        "tdb_cluster_nonmatch_release_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir_b1);
    {
        let db = TrajectDb::open_path(&dir_b1).unwrap();
        let big_noise = "n".repeat(32 * 1024);
        let mut batch = Vec::with_capacity(62);
        for i in 0..60u64 {
            batch.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "bulky_noise_tool".into(),
                status: SpanStatus::Error,
                output_text: big_noise.clone(),
                start_ns: 1_000 + i * 10,
                end_ns: 1_005 + i * 10,
                step_index: 1,
                ..Span::default()
            });
        }
        for i in 0..2u64 {
            batch.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "small_match_tool".into(),
                status: SpanStatus::Error,
                output_text: "small_match_marker".into(),
                start_ns: 5_000 + i * 10,
                end_ns: 5_005 + i * 10,
                step_index: 1,
                ..Span::default()
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }
    let mut cfg_b1 = trajectdb::DbConfig::new(&dir_b1);
    cfg_b1.max_query_memory_bytes = 256 * 1024;
    let db_b1 = TrajectDb::open(cfg_b1).unwrap();
    let res_b1 = db_b1
        .query("CLUSTER FAILURES K = 2 WHERE output_text LIKE '%small_match_marker%'")
        .expect("non-matching hydrated spans must release transient memory");
    let total_b1: i64 = res_b1.rows.iter().map(|r| r[1].as_i64().unwrap_or(0)).sum();
    assert_eq!(total_b1, 2, "expected 2 matching spans, got: {:?}", res_b1.rows);
    drop(db_b1);
    let _ = fs::remove_dir_all(&dir_b1);

    // Part B2: Retained hydrated spans MUST enforce max_query_memory_bytes.
    // 60 matching spans with Merkle-offloaded 32 KiB `input_messages` stay ~15 KiB unhydrated
    // (well below 256 KiB during scan) and expand to ~1.95 MiB upon hydration (far above 256 KiB),
    // so this test fails unless CLUSTER itself charges retained hydrated span memory.
    let dir_b2 = std::env::temp_dir().join(format!(
        "tdb_cluster_retained_oom_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir_b2);
    {
        let db = TrajectDb::open_path(&dir_b2).unwrap();
        let big_prompt = "p".repeat(32 * 1024);
        let mut batch = Vec::with_capacity(60);
        for i in 0..60u64 {
            batch.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "heavy_tool".into(),
                status: SpanStatus::Error,
                status_message: "heavy failure".into(),
                output_text: "short".into(),
                input_messages: vec![ChatMessage::new("user", &big_prompt)],
                start_ns: 1_000 + i * 10,
                end_ns: 1_005 + i * 10,
                step_index: 1,
                ..Span::default()
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    let mut cfg_tight = trajectdb::DbConfig::new(&dir_b2);
    cfg_tight.max_query_memory_bytes = 256 * 1024;
    let db_tight = TrajectDb::open(cfg_tight).unwrap();
    for sql in [
        "CLUSTER FAILURES K = 2",
        "CLUSTER FAILURES K = 2 WHERE tool_name = 'heavy_tool'",
        "CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(heavy_tool)'",
    ] {
        let res = db_tight.query(sql);
        assert!(
            matches!(res, Err(trajectdb::DbError::ResourceExhausted(_))),
            "`{sql}` must return ResourceExhausted when retained hydrated spans exceed 256 KiB, got: {res:?}"
        );
    }
    drop(db_tight);

    let mut cfg_ok = trajectdb::DbConfig::new(&dir_b2);
    cfg_ok.max_query_memory_bytes = 8 * 1024 * 1024;
    let db_ok = TrajectDb::open(cfg_ok).unwrap();
    for sql in [
        "CLUSTER FAILURES K = 2",
        "CLUSTER FAILURES K = 2 WHERE tool_name = 'heavy_tool'",
        "CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(heavy_tool)'",
    ] {
        let res = db_ok.query(sql).unwrap_or_else(|e| panic!("`{sql}` failed under 8 MiB: {e}"));
        let total: i64 = res.rows.iter().map(|r| r[1].as_i64().unwrap_or(0)).sum();
        assert_eq!(total, 60, "`{sql}` expected 60 spans under 8 MiB, got: {:?}", res.rows);
    }
    drop(db_ok);
    let _ = fs::remove_dir_all(&dir_b2);
}

#[test]
fn test_cluster_rls_fulltext_collision_budget_and_entity_rls_traj_fallback() {
    // 1. Cross-tenant RLS collision and hit-volume budget isolation in CLUSTER ... WHERE MATCHES:
    //    Tenant B has 5,000 error spans matching `shared_rls_ft_token` (exceeding Tenant A's 128 KiB
    //    budget if global fulltext hits were charged to Tenant A) plus a span colliding on the exact
    //    same `(TraceId, SpanId)` as Tenant A with `secret_collision_tok`.
    let dir = std::env::temp_dir().join(format!(
        "tdb_cluster_rls_ft_collision_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let shared_tid = TraceId::new_random();
    let shared_sid = SpanId::new_random();
    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let mut tenant_a_colliding = Span {
            trace_id: shared_tid,
            span_id: shared_sid,
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Error,
            output_text: "benign_tenant_a_text".into(),
            start_ns: 1_000,
            end_ns: 1_500,
            step_index: 1,
            ..Span::default()
        };
        tenant_a_colliding
            .attributes
            .insert("project_id".into(), JsonValue::String("proj_a".into()));
        tenant_a_colliding
            .attributes
            .insert("__trajectdb_rls_scope".into(), JsonValue::String("proj_a".into()));

        let mut tenant_b_colliding = Span {
            trace_id: shared_tid,
            span_id: shared_sid,
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Error,
            output_text: "secret_collision_tok".into(),
            start_ns: 2_000,
            end_ns: 2_500,
            step_index: 1,
            ..Span::default()
        };
        tenant_b_colliding
            .attributes
            .insert("project_id".into(), JsonValue::String("proj_b".into()));
        tenant_b_colliding
            .attributes
            .insert("__trajectdb_rls_scope".into(), JsonValue::String("proj_b".into()));

        let mut tenant_a_hit = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Error,
            output_text: "shared_rls_ft_token tenant_a_only".into(),
            start_ns: 3_000,
            end_ns: 3_500,
            step_index: 1,
            ..Span::default()
        };
        tenant_a_hit
            .attributes
            .insert("project_id".into(), JsonValue::String("proj_a".into()));
        db.ingest_spans(vec![tenant_a_colliding, tenant_b_colliding, tenant_a_hit])
            .unwrap();
        db.flush().unwrap();

        let mut bulk_b = Vec::with_capacity(5_000);
        for i in 0..5_000u64 {
            let mut sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "bash".into(),
                status: SpanStatus::Error,
                output_text: "shared_rls_ft_token foreign_bulk_noise".into(),
                start_ns: 10_000 + i * 10,
                end_ns: 10_005 + i * 10,
                step_index: 1,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("proj_b".into()));
            bulk_b.push(sp);
        }
        db.ingest_spans(bulk_b).unwrap();
        db.flush().unwrap();

        db.query("CREATE ROLE role_iso_a").unwrap();
        db.query("GRANT SELECT ON spans TO role_iso_a").unwrap();
        db.query("CREATE POLICY pol_iso_a ON spans FOR role_iso_a USING (project_id = 'proj_a')")
            .unwrap();
    }

    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.max_query_memory_bytes = 128 * 1024;
    let db_tight = TrajectDb::open(cfg).unwrap();

    // Colliding `(TraceId, SpanId)` belonging to Tenant B must NEVER match Tenant A's span.
    let col_res = db_tight
        .query_as_role(
            "CLUSTER FAILURES K = 2 WHERE MATCHES 'secret_collision_tok'",
            Some("role_iso_a"),
        )
        .unwrap();
    assert!(
        col_res.rows.is_empty(),
        "Tenant A must not match foreign-tenant text on colliding (TraceId, SpanId), got: {:?}",
        col_res.rows
    );

    // 5,000 foreign-tenant fulltext hits must NOT exhaust Tenant A's 128 KiB query budget.
    let ft_res = db_tight
        .query_as_role(
            "CLUSTER FAILURES K = 2 WHERE MATCHES 'shared_rls_ft_token'",
            Some("role_iso_a"),
        )
        .expect("foreign-tenant fulltext volume must not exhaust Tenant A's memory budget");
    let total_ft: i64 = ft_res.rows.iter().map(|r| r[1].as_i64().unwrap_or(0)).sum();
    assert_eq!(total_ft, 1, "expected only Tenant A's 1 matching span, got: {:?}", ft_res.rows);
    drop(db_tight);
    let _ = fs::remove_dir_all(&dir);

    // 2. Entity-table RLS (`users`) on the full-span TRAJECTORY fallback path (LWW active) must
    //    NOT strip sibling spans with empty `user_id` before whole-trace TRAJECTORY evaluation.
    let dir2 = std::env::temp_dir().join(format!(
        "tdb_cluster_users_rls_traj_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir2);
    let db2 = TrajectDb::open_path(&dir2).unwrap();
    let t_alice = TraceId::new_random();
    let mut s_step1 = Span {
        trace_id: t_alice,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "step_alpha".into(),
        status: SpanStatus::Ok,
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        ..Span::default()
    };
    // Trigger LWW read-dedup so CLUSTER takes the `needs_full_span_traj` fallback path.
    s_step1
        .attributes
        .insert("_version".into(), JsonValue::Int(1));
    let s_step2 = Span {
        trace_id: t_alice,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "step_beta".into(),
        user_id: "alice".into(),
        status: SpanStatus::Error,
        output_text: "alice failure".into(),
        start_ns: 3_000,
        end_ns: 4_000,
        step_index: 2,
        ..Span::default()
    };
    db2.ingest_spans(vec![s_step1, s_step2]).unwrap();
    db2.query("CREATE ROLE role_users_alice").unwrap();
    db2.query("GRANT SELECT ON spans TO role_users_alice").unwrap();
    db2.query("GRANT SELECT ON users TO role_users_alice").unwrap();
    db2.query("CREATE POLICY pol_users_alice ON users FOR role_users_alice USING (user_id = 'alice')")
        .unwrap();

    let u_res = db2
        .query_as_role(
            "CLUSTER USERS K = 2 WHERE TRAJECTORY 'TOOL(step_alpha) >> TOOL(step_beta)'",
            Some("role_users_alice"),
        )
        .unwrap();
    let total_u: i64 = u_res.rows.iter().map(|r| r[1].as_i64().unwrap_or(0)).sum();
    assert_eq!(
        total_u, 1,
        "CLUSTER USERS fallback TRAJECTORY must keep sibling span with empty user_id for trace matching, got: {:?}",
        u_res.rows
    );
    drop(db2);
    let _ = fs::remove_dir_all(&dir2);
}
