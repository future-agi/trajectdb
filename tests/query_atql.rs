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

fn flip_marker_in_dir(dir: &std::path::Path, marker: &[u8]) -> usize {
    let mut flipped = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file()
                && let Ok(mut bytes) = fs::read(&p)
                && let Some(pos) = bytes.windows(marker.len()).position(|w| w == marker)
            {
                bytes[pos] ^= 0xFF;
                fs::write(&p, &bytes).unwrap();
                flipped += 1;
            }
        }
    }
    flipped
}

#[test]
fn test_replay_propagates_tool_payload_read_error() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_replay_payload_err_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let tid = TraceId::new_random();
    let result_marker = "replay_tool_result_unique_payload_42";
    let args_marker = "{\"q\":\"replay_tool_args_unique_payload_77\"}";

    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let tool = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "search".into(),
            tool_args: args_marker.into(),
            tool_result: result_marker.into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        db.ingest_span(tool).unwrap();
        db.flush().unwrap();

        // Positive control: uncorrupted replay returns the exact tool payload.
        let plan = db.create_replay_plan(&tid, 1).unwrap();
        assert_eq!(plan.checkpoint.cassettes.len(), 1);
        assert_eq!(plan.checkpoint.cassettes[0].args_text, args_marker);
        assert_eq!(plan.checkpoint.cassettes[0].result_text, result_marker);
    }

    // Corrupt the stored tool_result chunk (or move chunks aside if compressed) and reopen.
    let chunks_dir = dir.join("chunks");
    let flipped = flip_marker_in_dir(&chunks_dir, result_marker.as_bytes());
    if flipped == 0 {
        let backup = dir.join("chunks.bak");
        fs::rename(&chunks_dir, &backup).unwrap();
    }

    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let err = db.create_replay_plan(&tid, 1);
        assert!(
            err.is_err(),
            "REPLAY must return an error when a tool payload chunk cannot be read, got: {err:?}"
        );
        let sql_err = db.query(&format!("REPLAY '{}' FROM STEP 1", tid.to_hex()));
        assert!(
            sql_err.is_err(),
            "SQL REPLAY must return an error when a tool payload chunk cannot be read, got: {sql_err:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replay_from_tool_step_keeps_call_in_remaining_cassettes() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_replay_tool_step_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).unwrap();
    let tid = TraceId::new_random();

    let spans = vec![
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            input_messages: vec![
                ChatMessage::new("system", "You are a helpful agent."),
                ChatMessage::new("user", "Find alpha then beta."),
            ],
            output_text: "Calling search(a)".into(),
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "search".into(),
            tool_args: r#"{"q":"a"}"#.into(),
            tool_result: "A".into(),
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 2,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 5_000,
            end_ns: 6_000,
            step_index: 3,
            input_messages: vec![
                ChatMessage::new("system", "You are a helpful agent."),
                ChatMessage::new("user", "Find alpha then beta."),
                ChatMessage::new("assistant", "Calling search(a)"),
                ChatMessage::new("tool", "A"),
            ],
            output_text: "Calling search(b)".into(),
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "search".into(),
            tool_args: r#"{"q":"b"}"#.into(),
            tool_result: "B".into(),
            start_ns: 7_000,
            end_ns: 8_000,
            step_index: 4,
            ..Span::default()
        },
    ];
    db.ingest_spans(spans).unwrap();

    // Positive control 1: replay from LLM step 1 starts before call A, so remaining_cassettes starts with A.
    let plan1 = db.create_replay_plan(&tid, 1).unwrap();
    assert_eq!(plan1.reconstructed_messages.len(), 2);
    assert_eq!(plan1.checkpoint.cassettes.len(), 0);
    assert_eq!(plan1.remaining_cassettes.len(), 2);
    assert_eq!(plan1.remaining_cassettes[0].result_text, "A");
    assert_eq!(plan1.remaining_cassettes[1].result_text, "B");

    // Positive control 2: replay from LLM step 3 already includes A in reconstructed_messages, so remaining starts with B.
    let plan3 = db.create_replay_plan(&tid, 3).unwrap();
    assert_eq!(plan3.reconstructed_messages.len(), 4);
    assert_eq!(plan3.checkpoint.cassettes.len(), 1);
    assert_eq!(plan3.checkpoint.cassettes[0].result_text, "A");
    assert_eq!(plan3.remaining_cassettes.len(), 1);
    assert_eq!(plan3.remaining_cassettes[0].result_text, "B");

    // Trigger: replay from TOOL step 2 returns the step-1 prompt (2 messages, before call A),
    // so call A must remain unplayed at the head of remaining_cassettes.
    let plan2 = db.create_replay_plan(&tid, 2).unwrap();
    assert_eq!(plan2.reconstructed_messages.len(), 2);
    assert_eq!(
        plan2.remaining_cassettes.first().map(|c| c.result_text.as_str()),
        Some("A"),
        "replaying from tool step 2 must keep step 2's cassette 'A' at the head of remaining_cassettes; got prior={:?}, remaining={:?}",
        plan2.checkpoint.cassettes,
        plan2.remaining_cassettes
    );
    assert_eq!(plan2.remaining_cassettes.len(), 2);
    assert_eq!(plan2.remaining_cassettes[1].result_text, "B");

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

    // RLS isolation for CLUSTER ... WHERE MATCHES and SIMILAR_TO TOP 1:
    // Tenant B has an exact-match span that must NOT steal TOP 1 or appear in Tenant A's clusters.
    let t_rls_a = TraceId::new_random();
    let t_rls_b = TraceId::new_random();
    let mut sp_rls_a = Span {
        trace_id: t_rls_a,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "bash".into(),
        status: SpanStatus::Error,
        output_text: "zeta_cluster_token alpha beta notes".into(),
        start_ns: 10_000,
        end_ns: 11_000,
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
        tool_name: "bash".into(),
        status: SpanStatus::Error,
        output_text: "zeta_cluster_token exact alpha beta gamma".into(),
        start_ns: 12_000,
        end_ns: 13_000,
        step_index: 1,
        ..Span::default()
    };
    sp_rls_b
        .attributes
        .insert("project_id".into(), JsonValue::String("cproj_b".into()));
    db.ingest_spans(vec![sp_rls_a, sp_rls_b]).unwrap();
    db.flush().unwrap();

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
        budget_res.is_err(),
        "CLUSTER WHERE SIMILAR_TO must enforce caller max_query_memory_bytes, got: {budget_res:?}"
    );
    drop(db_budget);
    let _ = fs::remove_dir_all(&dir_budget);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_trajectory_matches_similar_in_select_having_case_orderby() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_traj_non_where_{}",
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
            start_ns: 1_000,
            end_ns: 5_000,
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
            output_text: "critical timeout error".into(),
            start_ns: 2_000,
            end_ns: 3_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: r2,
            kind: SpanKind::Agent,
            start_ns: 6_000,
            end_ns: 9_000,
            step_index: 0,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            parent_span_id: Some(r2),
            kind: SpanKind::Tool,
            tool_name: "read".into(),
            status: SpanStatus::Ok,
            output_text: "all clear".into(),
            start_ns: 7_000,
            end_ns: 8_000,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    // Positive control: plain WHERE TRAJECTORY matches 1 trace.
    let ctrl = db
        .query("SELECT count() FROM traces WHERE TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert_eq!(ctrl.rows[0][0].as_i64(), Some(1));

    // (a) countIf(TRAJECTORY ...) in SELECT list.
    let qa = db
        .query("SELECT countIf(TRAJECTORY 'TOOL(bash, ERROR)') AS bad, count() AS n FROM traces")
        .unwrap();
    assert_eq!(qa.rows[0][0].as_i64(), Some(1), "countIf(TRAJECTORY) failed: {:?}", qa.rows);
    assert_eq!(qa.rows[0][1].as_i64(), Some(2));

    // (b) Projected boolean TRAJECTORY in SELECT list + ORDER BY.
    let qb = db
        .query("SELECT trace_id, TRAJECTORY 'TOOL(bash)' AS hit FROM traces ORDER BY hit DESC")
        .unwrap();
    assert_eq!(qb.rows.len(), 2);
    assert_eq!(qb.rows[0][1].as_bool(), Some(true), "SELECT TRAJECTORY failed: {:?}", qb.rows);
    assert_eq!(qb.rows[1][1].as_bool(), Some(false));

    // (c) HAVING TRAJECTORY on GROUP BY trace_id.
    let qc = db
        .query("SELECT trace_id FROM spans GROUP BY trace_id HAVING TRAJECTORY 'TOOL(bash)'")
        .unwrap();
    assert_eq!(qc.rows.len(), 1, "HAVING TRAJECTORY failed: {:?}", qc.rows);
    assert_eq!(qc.rows[0][0].as_str(), Some(t1.to_hex().as_str()));

    // (d) CASE WHEN TRAJECTORY inside WHERE.
    let qd = db
        .query("SELECT count() FROM traces WHERE CASE WHEN TRAJECTORY 'TOOL(bash)' THEN 1 ELSE 0 END = 1")
        .unwrap();
    assert_eq!(qd.rows[0][0].as_i64(), Some(1), "CASE WHEN TRAJECTORY failed: {:?}", qd.rows);

    // (e) countIf(MATCHES ...) in SELECT list.
    let qe = db
        .query("SELECT countIf(MATCHES 'critical timeout') AS m, count() AS n FROM spans")
        .unwrap();
    assert_eq!(qe.rows[0][0].as_i64(), Some(1), "countIf(MATCHES) failed: {:?}", qe.rows);

    // (f) countIf(SIMILAR_TO ...) in SELECT list.
    let qf = db
        .query("SELECT countIf(SIMILAR_TO 'critical timeout error' TOP 2) AS s, count() AS n FROM traces")
        .unwrap();
    assert!(
        qf.rows[0][0].as_i64().unwrap_or(0) >= 1,
        "countIf(SIMILAR_TO) failed: {:?}",
        qf.rows
    );

    // (g) countIf(SIMILAR_TO ... TOP 1) with WHERE filter AND multi-tenant RLS must rank ONLY
    // rows permitted by WHERE and RLS (never let a closer excluded row steal TOP 1).
    let t_other = TraceId::new_random();
    let mut sp_other = Span {
        trace_id: t_other,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "bash".into(),
        status: SpanStatus::Error,
        output_text: "exact match alpha beta gamma".into(),
        start_ns: 10_000,
        end_ns: 11_000,
        step_index: 1,
        ..Span::default()
    };
    sp_other
        .attributes
        .insert("project_id".into(), JsonValue::String("proj_b".into()));
    let mut sp_mine = Span {
        trace_id: t2,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "bash".into(),
        status: SpanStatus::Ok,
        output_text: "alpha beta notes".into(),
        start_ns: 12_000,
        end_ns: 13_000,
        step_index: 2,
        ..Span::default()
    };
    sp_mine
        .attributes
        .insert("project_id".into(), JsonValue::String("proj_a".into()));
    db.ingest_spans(vec![sp_other, sp_mine]).unwrap();
    db.flush().unwrap();

    // With WHERE project_id = 'proj_a', proj_b's closer text must not steal TOP 1.
    let q_where_sim = db
        .query("SELECT countIf(SIMILAR_TO 'exact match alpha beta gamma' TOP 1) FROM spans WHERE project_id = 'proj_a'")
        .unwrap();
    assert_eq!(
        q_where_sim.rows[0][0].as_i64(),
        Some(1),
        "WHERE-filtered countIf(SIMILAR_TO TOP 1) must rank within WHERE scope: {:?}",
        q_where_sim.rows
    );

    // With RLS policy restricting role_a to project_id = 'proj_a', proj_b must not steal TOP 1.
    db.query("CREATE ROLE role_sim_a").unwrap();
    db.query("GRANT SELECT ON spans TO role_sim_a").unwrap();
    db.query("CREATE POLICY pol_sim_a ON spans FOR role_sim_a USING (project_id = 'proj_a')")
        .unwrap();
    let q_rls_sim = db
        .query_as_role(
            "SELECT countIf(SIMILAR_TO 'exact match alpha beta gamma' TOP 1) FROM spans",
            Some("role_sim_a"),
        )
        .unwrap();
    assert_eq!(
        q_rls_sim.rows[0][0].as_i64(),
        Some(1),
        "RLS-scoped countIf(SIMILAR_TO TOP 1) must rank only caller's visible spans: {:?}",
        q_rls_sim.rows
    );

    // (h) SIMILAR_TO inside JOIN ON must evaluate against left-side ranking before join execution.
    db.put_score(EvalScore {
        score_id: "sc_join_sim".into(),
        trace_id: t1,
        span_id: None,
        name: "q".into(),
        value_num: Some(1.0),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: "exp_sim".into(),
        dataset_item_id: "item_sim".into(),
        created_ns: 20_000,
        version_ns: 20_000,
    })
    .unwrap();
    let q_join_sim = db
        .query("SELECT s.trace_id FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id AND SIMILAR_TO 'critical timeout error' TOP 2")
        .unwrap();
    assert!(
        !q_join_sim.rows.is_empty(),
        "JOIN ON with SIMILAR_TO must evaluate vector ranking before join execution"
    );
    assert_eq!(q_join_sim.rows[0][0].as_str(), Some(t1.to_hex().as_str()));

    // JOIN ON with SIMILAR_TO combined with a right-table WHERE filter must not evaluate the
    // right-table predicate against left-only rows before `execute_join`.
    let q_join_sim_where = db
        .query("SELECT s.trace_id FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id AND SIMILAR_TO 'critical timeout error' TOP 2 WHERE sc.name = 'q'")
        .unwrap();
    assert!(
        !q_join_sim_where.rows.is_empty(),
        "JOIN ON with SIMILAR_TO and right-table WHERE filter must return matching rows"
    );
    assert_eq!(
        q_join_sim_where.rows[0][0].as_str(),
        Some(t1.to_hex().as_str())
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_trajectory_on_scores_joins_conversations_users_and_custom_tables() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_traj_sources_{}",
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
            conversation_id: "conv_hit".into(),
            user_id: "user_hit".into(),
            start_ns: 1_000,
            end_ns: 5_000,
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
            conversation_id: "conv_hit".into(),
            user_id: "user_hit".into(),
            start_ns: 2_000,
            end_ns: 3_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: r2,
            kind: SpanKind::Agent,
            conversation_id: "conv_miss".into(),
            user_id: "user_miss".into(),
            start_ns: 6_000,
            end_ns: 9_000,
            step_index: 0,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            parent_span_id: Some(r2),
            kind: SpanKind::Tool,
            tool_name: "read".into(),
            status: SpanStatus::Ok,
            conversation_id: "conv_miss".into(),
            user_id: "user_miss".into(),
            start_ns: 7_000,
            end_ns: 8_000,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    db.put_score(EvalScore {
        score_id: "sc_hit".into(),
        trace_id: t1,
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.0),
        value_bool: Some(false),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: "exp1".into(),
        dataset_item_id: "item1".into(),
        created_ns: 10_000,
        version_ns: 10_000,
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_miss".into(),
        trace_id: t2,
        span_id: None,
        name: "quality".into(),
        value_num: Some(1.0),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: "exp1".into(),
        dataset_item_id: "item2".into(),
        created_ns: 11_000,
        version_ns: 11_000,
    })
    .unwrap();

    db.query("CREATE TABLE items (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO items (id, label) VALUES (1, 'a')")
        .unwrap();

    // Positive control: spans-first JOIN scores with s.TRAJECTORY matches t1.
    let ctrl = db
        .query("SELECT s.trace_id FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id WHERE s.TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert!(!ctrl.rows.is_empty());

    // (a) FROM scores WHERE TRAJECTORY
    let qa = db
        .query("SELECT count() FROM scores WHERE TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert_eq!(qa.rows[0][0].as_i64(), Some(1), "scores WHERE TRAJECTORY failed: {:?}", qa.rows);

    // (b) scores JOIN spans WHERE s.TRAJECTORY
    let qb = db
        .query("SELECT sc.trace_id FROM scores sc JOIN spans s ON sc.trace_id = s.trace_id WHERE s.TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert!(!qb.rows.is_empty(), "scores JOIN spans WHERE s.TRAJECTORY returned empty");
    assert_eq!(qb.rows[0][0].as_str(), Some(t1.to_hex().as_str()));

    // (c) conversations & users WHERE TRAJECTORY / NOT TRAJECTORY
    let qc = db
        .query("SELECT count() FROM conversations WHERE TRAJECTORY 'TOOL(bash)'")
        .unwrap();
    assert_eq!(qc.rows[0][0].as_i64(), Some(1), "conversations WHERE TRAJECTORY failed: {:?}", qc.rows);
    let qc_not = db
        .query("SELECT count() FROM conversations WHERE NOT TRAJECTORY 'TOOL(bash)'")
        .unwrap();
    assert_eq!(qc_not.rows[0][0].as_i64(), Some(1), "conversations WHERE NOT TRAJECTORY failed: {:?}", qc_not.rows);

    let qu = db
        .query("SELECT count() FROM users WHERE TRAJECTORY 'TOOL(bash)'")
        .unwrap();
    assert_eq!(qu.rows[0][0].as_i64(), Some(1), "users WHERE TRAJECTORY failed: {:?}", qu.rows);
    let qu_not = db
        .query("SELECT count() FROM users WHERE NOT TRAJECTORY 'TOOL(bash)'")
        .unwrap();
    assert_eq!(qu_not.rows[0][0].as_i64(), Some(1), "users WHERE NOT TRAJECTORY failed: {:?}", qu_not.rows);

    // (d) scores WHERE NOT TRAJECTORY
    let qd = db
        .query("SELECT count() FROM scores WHERE NOT TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert_eq!(qd.rows[0][0].as_i64(), Some(1), "scores WHERE NOT TRAJECTORY failed: {:?}", qd.rows);

    // (e) Custom table without trace_id must fail with a clear error rather than silently returning 0.
    let qe = db.query("SELECT count() FROM items WHERE TRAJECTORY 'TOOL(bash)'");
    assert!(
        qe.is_err(),
        "TRAJECTORY on a custom table without trace_id must return an error, got: {qe:?}"
    );

    // (f) Custom table WITH trace_id column must retain trace_id during projection pruning
    // (e.g. SELECT count() without projecting trace_id).
    db.query("CREATE TABLE events (id Int64, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO events (id, trace_id) VALUES (1, '{}'), (2, '{}')",
        t1.to_hex(),
        t2.to_hex()
    ))
    .unwrap();
    let q_ct_pos = db
        .query("SELECT count() FROM events WHERE TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert_eq!(
        q_ct_pos.rows[0][0].as_i64(),
        Some(1),
        "custom table with trace_id must match TRAJECTORY even when trace_id is not projected: {:?}",
        q_ct_pos.rows
    );
    let q_ct_neg = db
        .query("SELECT count() FROM events WHERE NOT TRAJECTORY 'TOOL(bash, ERROR)'")
        .unwrap();
    assert_eq!(
        q_ct_neg.rows[0][0].as_i64(),
        Some(1),
        "custom table with trace_id must evaluate NOT TRAJECTORY accurately: {:?}",
        q_ct_neg.rows
    );

    // (g) Keyless CTE, subquery, and view must be rejected explicitly rather than silently
    // returning false.
    let q_cte = db.query("WITH c AS (SELECT 1 AS x) SELECT * FROM c WHERE TRAJECTORY 'TOOL(bash)'");
    assert!(
        q_cte.is_err(),
        "TRAJECTORY on a keyless CTE must return an error, got: {q_cte:?}"
    );
    let q_subq = db.query("SELECT * FROM (SELECT 1 AS x) sub WHERE TRAJECTORY 'TOOL(bash)'");
    assert!(
        q_subq.is_err(),
        "TRAJECTORY on a keyless subquery must return an error, got: {q_subq:?}"
    );
    db.query("CREATE VIEW v_keyless_traj AS SELECT 1 AS x")
        .unwrap();
    let q_view = db.query("SELECT * FROM v_keyless_traj WHERE TRAJECTORY 'TOOL(bash)'");
    assert!(
        q_view.is_err(),
        "TRAJECTORY on a keyless view must return an error, got: {q_view:?}"
    );

    // (h) FROM users WHERE TRAJECTORY must match anonymous user rows when user_id is empty.
    let t_anon = TraceId::new_random();
    db.ingest_spans(vec![Span {
        trace_id: t_anon,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "anon_tool".into(),
        status: SpanStatus::Ok,
        user_id: String::new(),
        start_ns: 20_000,
        end_ns: 21_000,
        step_index: 1,
        ..Span::default()
    }])
    .unwrap();
    let q_anon = db
        .query("SELECT user_id FROM users WHERE TRAJECTORY 'TOOL(anon_tool)'")
        .unwrap();
    assert_eq!(
        q_anon.rows,
        vec![vec![JsonValue::String("anonymous".into())]],
        "FROM users WHERE TRAJECTORY must match anonymous user_id spans"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_trajectory_non_span_sources_require_spans_select_and_rls() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_rbac_rls_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let t_acme = TraceId::new_random();
    let t_beta = TraceId::new_random();
    let mut a_attrs = BTreeMap::new();
    a_attrs.insert("project_id".into(), JsonValue::String("acme".into()));
    let mut b_attrs = BTreeMap::new();
    b_attrs.insert("project_id".into(), JsonValue::String("beta".into()));

    db.ingest_spans(vec![
        Span {
            trace_id: t_acme,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "invoice".into(),
            status: SpanStatus::Ok,
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            attributes: a_attrs,
            ..Span::default()
        },
        Span {
            trace_id: t_beta,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "payroll".into(),
            status: SpanStatus::Error,
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 1,
            attributes: b_attrs,
            ..Span::default()
        },
    ])
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_acme".into(),
        trace_id: t_acme,
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 5_000,
        version_ns: 5_000,
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_beta".into(),
        trace_id: t_beta,
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.2),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 6_000,
        version_ns: 6_000,
    })
    .unwrap();

    db.query("CREATE TABLE custom_trace_links (id Int64, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO custom_trace_links (id, trace_id) VALUES (1, '{}'), (2, '{}')",
        t_acme.to_hex(),
        t_beta.to_hex()
    ))
    .unwrap();
    db.query("CREATE VIEW v_scores_links AS SELECT score_id, trace_id FROM scores")
        .unwrap();

    // Role with SELECT on scores, custom_trace_links, and v_scores_links ONLY (no spans grant).
    db.query("CREATE ROLE scores_only").unwrap();
    db.query("GRANT SELECT ON scores TO scores_only").unwrap();
    db.query("GRANT SELECT ON custom_trace_links TO scores_only").unwrap();
    db.query("GRANT SELECT ON v_scores_links TO scores_only").unwrap();

    for sql in [
        "SELECT count() FROM scores WHERE TRAJECTORY 'TOOL(payroll, ERROR)'".to_string(),
        "SELECT count() FROM custom_trace_links WHERE TRAJECTORY 'TOOL(payroll, ERROR)'"
            .to_string(),
        "SELECT count() FROM v_scores_links WHERE TRAJECTORY 'TOOL(payroll, ERROR)'"
            .to_string(),
        format!(
            "WITH t AS (SELECT '{}' AS trace_id) SELECT trace_id FROM t WHERE TRAJECTORY 'TOOL(payroll, ERROR)'",
            t_beta.to_hex()
        ),
    ] {
        let err = db
            .query_as_role(&sql, Some("scores_only"))
            .expect_err(&format!("scores_only must be denied spans-backed TRAJECTORY: {sql}"));
        assert!(
            err.to_string().contains("spans"),
            "expected spans privilege error for `{sql}`, got: {err}"
        );
    }

    // Role with SELECT on spans + scores + custom_trace_links + v_scores_links, scoped to acme via spans RLS.
    db.query("CREATE ROLE acme_reader").unwrap();
    db.query("GRANT SELECT ON spans TO acme_reader").unwrap();
    db.query("GRANT SELECT ON scores TO acme_reader").unwrap();
    db.query("GRANT SELECT ON custom_trace_links TO acme_reader").unwrap();
    db.query("GRANT SELECT ON v_scores_links TO acme_reader").unwrap();
    db.query("CREATE POLICY acme_spans ON spans FOR acme_reader USING project_id = 'acme'")
        .unwrap();

    // acme_reader must never see beta's payroll trace through any non-span TRAJECTORY source.
    for sql in [
        "SELECT count() FROM scores WHERE TRAJECTORY 'TOOL(payroll, ERROR)'".to_string(),
        "SELECT count() FROM custom_trace_links WHERE TRAJECTORY 'TOOL(payroll, ERROR)'"
            .to_string(),
        "SELECT count() FROM v_scores_links WHERE TRAJECTORY 'TOOL(payroll, ERROR)'"
            .to_string(),
        format!(
            "WITH t AS (SELECT '{}' AS trace_id) SELECT count() FROM t WHERE TRAJECTORY 'TOOL(payroll, ERROR)'",
            t_beta.to_hex()
        ),
    ] {
        let qr = db.query_as_role(&sql, Some("acme_reader")).unwrap();
        assert_eq!(
            qr.rows,
            vec![vec![JsonValue::Int(0)]],
            "acme_reader must not observe beta's traces via `{sql}`"
        );
    }

    // Positive control: acme_reader sees its own acme invoice trace via scores and CTE.
    let ok_scores = db
        .query_as_role(
            "SELECT count() FROM scores WHERE TRAJECTORY 'TOOL(invoice)'",
            Some("acme_reader"),
        )
        .unwrap();
    assert_eq!(ok_scores.rows, vec![vec![JsonValue::Int(1)]]);
    let ok_cte = db
        .query_as_role(
            &format!(
                "WITH t AS (SELECT '{}' AS trace_id) SELECT count() FROM t WHERE TRAJECTORY 'TOOL(invoice)'",
                t_acme.to_hex()
            ),
            Some("acme_reader"),
        )
        .unwrap();
    assert_eq!(ok_cte.rows, vec![vec![JsonValue::Int(1)]]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_similar_to_on_scores_enforces_spans_rls_and_select_alias_where() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_sim_scores_rls_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let t_acme = TraceId::new_random();
    let t_beta = TraceId::new_random();
    let s_acme = SpanId::new_random();
    let s_beta = SpanId::new_random();
    let mut a_attrs = BTreeMap::new();
    a_attrs.insert("project_id".into(), JsonValue::String("acme".into()));
    let mut b_attrs = BTreeMap::new();
    b_attrs.insert("project_id".into(), JsonValue::String("beta".into()));

    db.ingest_spans(vec![
        Span {
            trace_id: t_acme,
            span_id: s_acme,
            kind: SpanKind::Llm,
            name: "target_acme".into(),
            output_text: "quarterly ledger reconciliation report".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            attributes: a_attrs,
            ..Span::default()
        },
        Span {
            trace_id: t_beta,
            span_id: s_beta,
            kind: SpanKind::Llm,
            name: "target_beta".into(),
            output_text: "acme payroll export wire transfer".into(),
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 1,
            attributes: b_attrs,
            ..Span::default()
        },
    ])
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_acme".into(),
        trace_id: t_acme,
        span_id: Some(s_acme),
        name: "eval".into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 5_000,
        version_ns: 5_000,
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_beta".into(),
        trace_id: t_beta,
        span_id: Some(s_beta),
        name: "eval".into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 6_000,
        version_ns: 6_000,
    })
    .unwrap();

    db.query("CREATE ROLE scores_no_spans").unwrap();
    db.query("GRANT SELECT ON scores TO scores_no_spans").unwrap();
    let denied = db.query_as_role(
        "SELECT countIf(SIMILAR_TO 'acme payroll export wire transfer' TOP 1) FROM scores",
        Some("scores_no_spans"),
    );
    assert!(
        denied.is_err(),
        "role without spans SELECT must be denied SIMILAR_TO on scores, got: {denied:?}"
    );

    db.query("CREATE ROLE acme_sim").unwrap();
    db.query("GRANT SELECT ON spans TO acme_sim").unwrap();
    db.query("GRANT SELECT ON scores TO acme_sim").unwrap();
    db.query("CREATE POLICY acme_spans_sim ON spans FOR acme_sim USING project_id = 'acme'")
        .unwrap();

    // Under acme RLS, beta's exact-match span is excluded before ranking TOP 1, so acme's
    // own span wins TOP 1 and its score row matches (countIf == 1, not 0).
    let qr = db
        .query_as_role(
            "SELECT countIf(SIMILAR_TO 'acme payroll export wire transfer' TOP 1) FROM scores",
            Some("acme_sim"),
        )
        .unwrap();
    assert_eq!(
        qr.rows,
        vec![vec![JsonValue::Int(1)]],
        "SIMILAR_TO on scores must rank strictly within the caller's RLS-visible spans"
    );

    // SIMILAR_TO in the SELECT list when WHERE references a SELECT alias must evaluate true for
    // matching rows instead of filtering out every candidate.
    let alias_qr = db
        .query(
            "SELECT name AS span_label, SIMILAR_TO 'quarterly ledger reconciliation' TOP 1 AS hit FROM spans WHERE span_label = 'target_acme'",
        )
        .unwrap();
    assert_eq!(
        alias_qr.rows,
        vec![vec![
            JsonValue::String("target_acme".into()),
            JsonValue::Bool(true)
        ]],
        "SIMILAR_TO in SELECT with SELECT-alias WHERE must rank filtered candidates accurately"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_incremental_no_duplicate_rows_with_special_predicate_in_select() {
    use trajectdb::storage::iceberg::IcebergRefreshSchedule;

    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_iceberg_special_sel_{}",
        SpanId::new_random().to_hex()
    ));
    let lake_dir = dir.join("lake");
    fs::create_dir_all(&lake_dir).unwrap();
    let mut cfg = trajectdb::DbConfig::new(&dir);
    let mut pol = trajectdb::storage::external_lake::ExternalAccessPolicy::default();
    pol.allowed_local_roots.push(lake_dir.clone());
    cfg.external_access_policy = Some(pol);
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "refund".into(),
            output_text: "refund approved".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            name: "reply".into(),
            output_text: "done".into(),
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 2,
            ..Span::default()
        },
    ])
    .unwrap();
    db.flush().unwrap();

    for (idx, query) in [
        "SELECT span_id, trace_id, TRAJECTORY 'TOOL(refund)' AS has_refund FROM spans",
        "SELECT span_id, trace_id, MATCHES 'refund' AS matched FROM spans",
        "SELECT span_id, trace_id, SIMILAR_TO 'refund approved' TOP 1 AS sim FROM spans",
    ]
    .iter()
    .enumerate()
    {
        let sched_name = format!("special-sel-refresh-{idx}");
        let tbl_name = format!("tbl_{idx}");
        let target = lake_dir.join(&tbl_name);
        let sched = IcebergRefreshSchedule::new(
            &sched_name,
            &tbl_name,
            target.to_string_lossy().as_ref(),
            false,
            *query,
            60,
        )
        .unwrap();
        db.add_iceberg_refresh_schedule(sched).unwrap();

        let expected_before = 2 + idx;
        let s1 = db.run_iceberg_refresh_schedule_now(&sched_name).unwrap();
        assert_eq!(s1.last_error, None);
        assert_eq!(s1.last_rows_exported, expected_before);

        // Ingest one more span and flush so the watermark advances and triggers a second refresh:
        // it must run a full overwrite (producing expected_before + 1 total rows), NOT append
        // already-exported segments a second time!
        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            name: format!("extra_{idx}"),
            output_text: "extra turn".into(),
            start_ns: 10_000 + (idx as u64) * 100,
            end_ns: 10_050 + (idx as u64) * 100,
            step_index: 3 + idx as u32,
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();

        let expected_after = expected_before + 1;
        let s2 = db.run_iceberg_refresh_schedule_now(&sched_name).unwrap();
        assert_eq!(s2.last_error, None);
        assert_eq!(
            s2.last_rows_exported, 1,
            "query `{query}` incremental refresh must export only the 1 new row (no duplicate earlier rows)"
        );
        let exported = db
            .query(&format!(
                "SELECT count() FROM iceberg('{}')",
                target.to_string_lossy()
            ))
            .unwrap();
        assert_eq!(
            exported.rows,
            vec![vec![JsonValue::Int(expected_after as i64)]],
            "Iceberg table for `{query}` must contain each row exactly once"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_having_and_projected_trajectory_without_trace_id_group_by_rejected() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_having_traj_gb_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            model: "gpt-4o".into(),
            tool_name: "search".into(),
            start_ns: 2_000,
            end_ns: 3_000,
            step_index: 2,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 4_000,
            end_ns: 5_000,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    // Ungrouped TRAJECTORY in HAVING or SELECT of an aggregated query must be refused cleanly.
    let err_having = db.query(
        "SELECT model, count() FROM spans GROUP BY model HAVING TRAJECTORY 'LLM -> TOOL'",
    );
    assert!(
        err_having.is_err(),
        "HAVING TRAJECTORY without trace_id in GROUP BY must fail, got: {err_having:?}"
    );
    let err_proj = db.query("SELECT count(), TRAJECTORY 'LLM -> TOOL' FROM spans");
    assert!(
        err_proj.is_err(),
        "projected TRAJECTORY in global aggregate query must fail, got: {err_proj:?}"
    );
    let err_rollup = db.query(
        "SELECT trace_id, count() FROM spans GROUP BY trace_id WITH ROLLUP HAVING TRAJECTORY 'LLM -> TOOL'",
    );
    assert!(
        err_rollup.is_err(),
        "HAVING TRAJECTORY with WITH ROLLUP must fail, got: {err_rollup:?}"
    );

    // Valid forms: trace_id in GROUP BY, aggregate wrapper countIf(TRAJECTORY ...), or GROUP BY TRAJECTORY alias.
    let ok_gb = db
        .query("SELECT trace_id, count() FROM spans GROUP BY trace_id HAVING TRAJECTORY 'LLM -> TOOL'")
        .unwrap();
    assert_eq!(ok_gb.rows.len(), 1);
    let ok_agg = db
        .query("SELECT model, countIf(TRAJECTORY 'LLM -> TOOL') FROM spans GROUP BY model")
        .unwrap();
    assert_eq!(
        ok_agg.rows,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(2)]]
    );
    let ok_gb_traj = db
        .query("SELECT TRAJECTORY 'LLM -> TOOL' AS matched, count() FROM spans GROUP BY matched ORDER BY matched")
        .unwrap();
    assert_eq!(ok_gb_traj.rows.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_trajectory_join_empty_left_and_joined_table_condition() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_join_edge_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "deploy".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            name: "plain".into(),
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    db.query("CREATE TABLE empty_left (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE keyless_right (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE keyed_left (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE keyed_right (id Int64, trace_id String, flag Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO keyed_left (id) VALUES (1), (2)")
        .unwrap();
    db.query(&format!(
        "INSERT INTO keyed_right (id, trace_id, flag) VALUES (1, '{}', 0), (2, '{}', 1)",
        t1.to_hex(),
        t2.to_hex()
    ))
    .unwrap();

    // 1. Empty left side joined to a trace_id-bearing table must return 0 rows cleanly (no error).
    let empty_join = db
        .query("SELECT a.id FROM empty_left a INNER JOIN keyed_right b ON a.id = b.id WHERE TRAJECTORY 'TOOL(deploy)'")
        .unwrap();
    assert!(empty_join.rows.is_empty());

    // 2. Empty left side joined to a keyless table must still return an error.
    let keyless_join = db.query(
        "SELECT a.id FROM empty_left a INNER JOIN keyless_right b ON a.id = b.id WHERE TRAJECTORY 'TOOL(deploy)'",
    );
    assert!(
        keyless_join.is_err(),
        "empty left joined to keyless right must still error, got: {keyless_join:?}"
    );

    // 3. Joined-table condition containing qualified or unqualified TRAJECTORY must succeed cleanly.
    let qual_join = db
        .query("SELECT a.id FROM keyed_left a INNER JOIN keyed_right b ON a.id = b.id WHERE b.TRAJECTORY 'TOOL(deploy)' ORDER BY a.id")
        .unwrap();
    assert_eq!(qual_join.rows, vec![vec![JsonValue::Int(1)]]);

    let or_join = db
        .query("SELECT a.id FROM keyed_left a INNER JOIN keyed_right b ON a.id = b.id WHERE (b.flag = 1 OR TRAJECTORY 'TOOL(deploy)') ORDER BY a.id")
        .unwrap();
    assert_eq!(
        or_join.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cluster_trajectory_memory_budget_and_scores_trace_pruning() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_cluster_scores_budget_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let target_tid = TraceId::new_random();
    let mut batch = Vec::new();
    for i in 0..40u32 {
        let tid = if i == 0 {
            target_tid
        } else {
            TraceId::new_random()
        };
        batch.push(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: if i == 0 { "target_tool" } else { "other_tool" }.into(),
            status: SpanStatus::Error,
            output_text: "x".repeat(512),
            start_ns: 1_000 + u64::from(i) * 10,
            end_ns: 1_005 + u64::from(i) * 10,
            step_index: 1,
            ..Span::default()
        });
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    db.put_score(EvalScore {
        score_id: "sc_target".into(),
        trace_id: target_tid,
        span_id: None,
        name: "ok".into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 5_000,
        version_ns: 5_000,
    })
    .unwrap();

    // With normal budget, CLUSTER with TRAJECTORY succeeds via columnar LightTrajSpan path.
    let ok_cluster = db
        .query("CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(target_tool)'")
        .unwrap();
    assert_eq!(ok_cluster.rows.len(), 1);

    // Reopen with tight query memory budgets to verify both CLUSTER+TRAJECTORY memory accounting
    // and scores+TRAJECTORY trace_id pruning.
    drop(db);

    let mut tiny_cfg = trajectdb::DbConfig::new(&dir);
    tiny_cfg.max_query_memory_bytes = 2_048;
    let db_tiny = TrajectDb::open(tiny_cfg).unwrap();
    let cluster_oom =
        db_tiny.query("CLUSTER FAILURES K = 2 WHERE TRAJECTORY 'TOOL(target_tool)'");
    assert!(
        cluster_oom.is_err(),
        "CLUSTER with TRAJECTORY must enforce max_query_memory_bytes budget, got: {cluster_oom:?}"
    );
    drop(db_tiny);

    let mut pruned_cfg = trajectdb::DbConfig::new(&dir);
    pruned_cfg.max_query_memory_bytes = 16_384;
    let db_pruned = TrajectDb::open(pruned_cfg).unwrap();
    let pruned_sql = format!(
        "SELECT score_id FROM scores WHERE trace_id = '{}' AND TRAJECTORY 'TOOL(target_tool)'",
        target_tid.to_hex()
    );
    let pruned_res = db_pruned.query(&pruned_sql).unwrap();
    assert_eq!(
        pruned_res.rows,
        vec![vec![JsonValue::String("sc_target".into())]],
        "TRAJECTORY on scores with trace_id filter must prune spans cleanly under tight memory budget"
    );
    drop(db_pruned);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_trajectory_join_multi_trace_id_scores_projection_and_qualified_group_by() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_atql_join_r3_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let t_deploy = TraceId::new_random();
    let t_plain = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: t_deploy,
            span_id: SpanId::new_random(),
            kind: SpanKind::Tool,
            tool_name: "deploy".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            ..Span::default()
        },
        Span {
            trace_id: t_plain,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            name: "plain".into(),
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    db.put_score(EvalScore {
        score_id: "sc_deploy".into(),
        trace_id: t_deploy,
        span_id: None,
        name: "quality".into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 5_000,
        version_ns: 5_000,
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_plain".into(),
        trace_id: t_plain,
        span_id: None,
        name: "quality".into(),
        value_num: Some(2.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 6_000,
        version_ns: 6_000,
    })
    .unwrap();

    db.query("CREATE TABLE left_with_tid (id Int64, flag Int64, score_id String, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE right_with_tid (id Int64, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    // Row 1: a.trace_id = t_plain (no deploy), b.trace_id = t_deploy (HAS deploy!), a.flag = 1
    // Row 2: a.trace_id = t_plain (no deploy), b.trace_id = t_plain (no deploy), a.flag = 0
    db.query(&format!(
        "INSERT INTO left_with_tid (id, flag, score_id, trace_id) VALUES (1, 1, 'sc_deploy', '{}'), (2, 0, 'sc_plain', '{}')",
        t_plain.to_hex(),
        t_plain.to_hex()
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO right_with_tid (id, trace_id) VALUES (1, '{}'), (2, '{}')",
        t_deploy.to_hex(),
        t_plain.to_hex()
    ))
    .unwrap();

    // P1-2: Joined RowMap has BOTH `a.trace_id` (and unqualified `trace_id`) AND `b.trace_id`;
    // `extract_row_trace_ids` must collect `b.trace_id` so `b.TRAJECTORY` matches row 1!
    let p12_res = db
        .query("SELECT a.id FROM left_with_tid a INNER JOIN right_with_tid b ON a.id = b.id WHERE a.flag = 0 OR b.TRAJECTORY 'TOOL(deploy)' ORDER BY a.id")
        .unwrap();
    assert_eq!(
        p12_res.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
        "joined OR b.TRAJECTORY must collect b.trace_id even when a.trace_id is also present"
    );

    // P1-4: Joined non-custom table (`scores`) must preserve `b.trace_id` during right-side
    // projection pushdown even when the outer query only selects `a.id` and joins on `score_id`.
    let p14_res = db
        .query("SELECT a.id FROM left_with_tid a INNER JOIN scores b ON a.score_id = b.score_id WHERE b.TRAJECTORY 'TOOL(deploy)' ORDER BY a.id")
        .unwrap();
    assert_eq!(
        p14_res.rows,
        vec![vec![JsonValue::Int(1)]],
        "INNER JOIN scores WHERE b.TRAJECTORY must retain b.trace_id in pushed projections"
    );

    // P2-5: GROUP BY a.trace_id on a join must NOT satisfy HAVING b.TRAJECTORY (different alias),
    // while GROUP BY a.trace_id HAVING a.TRAJECTORY (same alias) must succeed!
    let p25_reject = db.query(
        "SELECT a.trace_id, count() FROM left_with_tid a INNER JOIN right_with_tid b ON a.id = b.id GROUP BY a.trace_id HAVING b.TRAJECTORY 'TOOL(deploy)'",
    );
    assert!(
        p25_reject.is_err(),
        "GROUP BY a.trace_id HAVING b.TRAJECTORY must be rejected, got: {p25_reject:?}"
    );
    let p25_ok = db
        .query(
            "SELECT b.trace_id, count() FROM left_with_tid a INNER JOIN right_with_tid b ON a.id = b.id GROUP BY b.trace_id HAVING b.TRAJECTORY 'TOOL(deploy)'",
        )
        .unwrap();
    assert_eq!(
        p25_ok.rows,
        vec![vec![
            JsonValue::String(t_deploy.to_hex()),
            JsonValue::Int(1)
        ]],
        "GROUP BY b.trace_id HAVING b.TRAJECTORY must succeed"
    );

    let _ = fs::remove_dir_all(&dir);
}
