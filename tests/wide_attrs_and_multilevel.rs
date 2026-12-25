//! Integration test: 2,000+ attributes per span (ShreddedAttrBlock hot subcolumns + overflow tail),
//! zero-hydration columnar fast-path, 4-level analytics (spans, traces, conversations, users),
//! SQL 3-valued NULL semantics, HAVING aggregates, and unprojected ORDER BY.

use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn test_2000_attributes_shredded_columnar_and_4_level_analytics() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_wide_4lvl_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let cfg = DbConfig::new(&dir);
    let db = TrajectDb::open(cfg).expect("open db");

    let base_ns = 1_730_000_000_000_000_000u64;
    let users = ["u_alice", "u_bob", "u_carol", "u_dave"];
    let regions = ["us-west", "eu-central"];
    let mut trace_ids = Vec::new();

    // 4 users x 2 conversations each = 8 conversations; 2 traces per conversation = 16 traces;
    // 2 spans per trace = 32 spans, each carrying 2,060 heterogeneous attributes!
    let mut seq = 0u64;
    for (u_idx, &uid) in users.iter().enumerate() {
        let tier = if u_idx < 2 { "enterprise" } else { "starter" };
        let region = regions[u_idx % 2];
        for c_idx in 0..2usize {
            let conv_id = format!("conv_{uid}_{c_idx}");
            let env_tag = if c_idx == 0 { "prod" } else { "staging" };
            for t_idx in 0..2usize {
                let tid = TraceId::new_random();
                trace_ids.push((tid, u_idx, c_idx, t_idx));
                let root_id = SpanId::new_random();

                let mut batch = Vec::new();
                for s_idx in 0..2u32 {
                    seq += 1;
                    let mut attrs = BTreeMap::new();
                    // Hot typed attributes (will be shredded into typed sparse subcolumns!)
                    attrs.insert("tenant.region".into(), JsonValue::String(region.into()));
                    attrs.insert("tier".into(), JsonValue::String(tier.into()));
                    attrs.insert("env".into(), JsonValue::String(env_tag.into()));
                    attrs.insert("gpu.temp_c".into(), JsonValue::Float(58.0 + (u_idx as f64) * 4.5));
                    attrs.insert("flag.canary".into(), JsonValue::Bool(c_idx == 0));
                    attrs.insert("retry.budget".into(), JsonValue::Int((u_idx as i64 + 1) * 3));

                    // Add 2,054 additional wide attributes so total > 2,048 (forces overflow tail too!)
                    for k in 0..2054usize {
                        let key = format!("attr_{k:04}");
                        let val = match k % 4 {
                            0 => JsonValue::Int((k as i64) + (u_idx as i64)),
                            1 => JsonValue::Float((k as f64) * 0.25),
                            2 => JsonValue::Bool((k + u_idx) % 2 == 0),
                            _ => JsonValue::String(format!("v_{}_{}", k % 17, region)),
                        };
                        attrs.insert(key, val);
                    }

                    let sp = Span {
                        trace_id: tid,
                        span_id: if s_idx == 0 { root_id } else { SpanId::new_random() },
                        parent_span_id: if s_idx == 0 { None } else { Some(root_id) },
                        user_id: uid.into(),
                        conversation_id: conv_id.clone(),
                        session_id: conv_id.clone(),
                        agent_name: "WideAttrAgent".into(),
                        name: if s_idx == 0 { "llm_call".into() } else { "tool_exec".into() },
                        kind: if s_idx == 0 { SpanKind::Llm } else { SpanKind::Tool },
                        model: if u_idx % 2 == 0 { "claude-4-sonnet".into() } else { "gpt-4o".into() },
                        tool_name: if s_idx == 1 { "sql_query".into() } else { String::new() },
                        start_ns: base_ns + seq * 1_000_000_000,
                        end_ns: base_ns + seq * 1_000_000_000 + (120 + u_idx as u64 * 40) * 1_000_000,
                        status: if u_idx == 3 && s_idx == 1 { SpanStatus::Error } else { SpanStatus::Ok },
                        input_tokens: 1000 + (u_idx as u64) * 500,
                        output_tokens: 200 + (u_idx as u64) * 100,
                        cost_usd: 0.01 * (u_idx as f64 + 1.0),
                        step_index: s_idx,
                        input_messages: if s_idx == 0 {
                            vec![ChatMessage::new("user", format!("Question from {uid}"))]
                        } else {
                            Vec::new()
                        },
                        attributes: attrs,
                        ..Span::default()
                    };
                    batch.push(sp);
                }
                db.ingest_spans(batch).expect("ingest wide spans");
            }
        }
    }

    // Score all traces EXCEPT the very last one (to verify 3-valued SQL NULL semantics!)
    let unscored_tid = trace_ids.last().unwrap().0;
    for &(tid, u_idx, _, _) in &trace_ids[..trace_ids.len() - 1] {
        let score = if u_idx == 0 { 0.95 } else if u_idx == 1 { 0.80 } else { 0.30 };
        db.put_score(EvalScore {
            score_id: format!("sc_{}", tid.to_hex()),
            trace_id: tid,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(score),
            value_bool: Some(score >= 0.5),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: "test".into(),
            experiment_id: "exp_wide".into(),
            dataset_item_id: String::new(),
            created_ns: now_unix_nanos(),
            version_ns: now_unix_nanos(),
        })
        .expect("put score");
    }

    db.flush().expect("flush to tseg v2");

    // 1. Verify EXPLAIN selects zero-hydration columnar + shredded attribute fast-path!
    let exp = db
        .query("EXPLAIN SELECT attributes->'tenant.region', COUNT(*) FROM spans WHERE attributes->'tier' = 'enterprise' GROUP BY attributes->'tenant.region'")
        .expect("explain");
    let exp_txt = exp.text_output.unwrap_or_default();
    assert!(
        exp_txt.contains("columnar_projection=true"),
        "expected columnar_projection=true in EXPLAIN, got:\n{exp_txt}"
    );
    assert!(
        exp_txt.contains("shredded_attr_subcolumns=true"),
        "expected shredded_attr_subcolumns=true in EXPLAIN, got:\n{exp_txt}"
    );

    // 2. Span-level analytics over shredded hot subcolumns + HAVING
    let t0 = Instant::now();
    let r_span = db
        .query("SELECT attributes->'tenant.region' AS region, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, P95(duration_ms) AS p95_ms FROM spans WHERE attributes->'flag.canary' = true GROUP BY attributes->'tenant.region' HAVING COUNT(*) >= 4 ORDER BY total_cost DESC")
        .expect("span level attr query");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r_span.rows.len(), 2, "expected 2 regions for canary=true");
    let total_cnt: i64 = r_span
        .rows
        .iter()
        .filter_map(|r| r[1].as_i64())
        .sum();
    assert_eq!(total_cnt, 16, "half of 32 spans have flag.canary=true");
    assert!(
        elapsed_ms < 500.0,
        "shredded columnar query took unexpectedly long: {elapsed_ms:.2}ms"
    );

    // 3. Overflow-tail attribute lookup (attribute beyond 2,048 hot shredded slots!)
    let r_overflow = db
        .query("SELECT COUNT(*) AS cnt FROM spans WHERE attributes->'attr_2052' = 2052")
        .expect("overflow attr query");
    assert_eq!(
        r_overflow.rows[0][0].as_i64(),
        Some(8),
        "only u_alice (u_idx=0, 8 spans) has attr_2052 == 2052"
    );

    // 4. Trace-level analytics with attribute filtering
    let r_trace = db
        .query("SELECT trace_id, user_id, cost_usd, attributes->'tier' AS tier FROM traces WHERE attributes->'tier' = 'enterprise' ORDER BY cost_usd DESC")
        .expect("trace level query");
    assert_eq!(r_trace.rows.len(), 8, "2 enterprise users x 4 traces = 8 traces");

    // 5. Conversation-level analytics with attribute filtering
    let r_conv = db
        .query("SELECT conversation_id, user_id, trace_count, span_count, cost_usd, avg_score FROM conversations WHERE attributes->'env' = 'prod' ORDER BY cost_usd DESC")
        .expect("conversation level query");
    assert_eq!(r_conv.rows.len(), 4, "4 users x 1 prod conversation = 4 conversations");
    for row in &r_conv.rows {
        assert_eq!(row[2].as_i64(), Some(2), "each conversation has 2 traces");
        assert_eq!(row[3].as_i64(), Some(4), "each conversation has 4 spans");
    }

    // 6. User-level analytics + unprojected ORDER BY!
    let r_users = db
        .query("SELECT user_id, conversation_count, trace_count, span_count, total_cost_usd, pass_rate, avg_score FROM users ORDER BY total_cost_usd DESC")
        .expect("user level query");
    assert_eq!(r_users.rows.len(), 4, "expected 4 users");
    // u_dave (u_idx=3) has highest cost_usd (0.04/span * 8 = 0.32)
    assert_eq!(r_users.rows[0][0].as_str(), Some("u_dave"));
    assert_eq!(r_users.rows[0][1].as_i64(), Some(2));
    assert_eq!(r_users.rows[0][2].as_i64(), Some(4));
    assert_eq!(r_users.rows[0][3].as_i64(), Some(8));

    let r_unproj = db
        .query("SELECT user_id FROM users ORDER BY total_cost_usd DESC LIMIT 1")
        .expect("unprojected order by");
    assert_eq!(
        r_unproj.rows[0][0].as_str(),
        Some("u_dave"),
        "ORDER BY unprojected column must still sort by total_cost_usd"
    );

    // 7. Strict SQL 3-Valued NULL semantics on unscored trace!
    let r_low = db
        .query("SELECT trace_id FROM traces WHERE scores.correctness < 0.5")
        .expect("low score traces");
    let unscored_hex = unscored_tid.to_hex();
    assert!(
        !r_low
            .rows
            .iter()
            .any(|r| r[0].as_str() == Some(unscored_hex.as_str())),
        "unscored trace (NULL) must NOT match `scores.correctness < 0.5`!"
    );
    assert_eq!(
        r_low.rows.len(),
        7,
        "u_carol (4 traces) + u_dave (3 scored traces) = 7 low-score traces"
    );

    let r_null = db
        .query("SELECT trace_id FROM traces WHERE scores.correctness IS NULL")
        .expect("null score traces");
    assert_eq!(r_null.rows.len(), 1);
    assert_eq!(r_null.rows[0][0].as_str(), Some(unscored_hex.as_str()));

    // 8. Cold reopen durability check for shredded 2,060-attr segments
    drop(db);
    let db2 = TrajectDb::open_path(&dir).expect("reopen db");
    let r_after = db2
        .query("SELECT COUNT(*) FROM spans WHERE attributes->'tenant.region' = 'us-west'")
        .expect("post reopen shredded query");
    assert_eq!(r_after.rows[0][0].as_i64(), Some(16));

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn traces_filter_by_promoted_columns() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_traces_promoted_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let base_ns = 1_740_000_000_000_000_000u64;

    let keys_and_vals: &[(&str, JsonValue, &str, JsonValue)] = &[
        ("project_id", JsonValue::String("p".into()), "'p'", JsonValue::String("q".into())),
        ("org_id", JsonValue::String("org_p".into()), "'org_p'", JsonValue::String("org_q".into())),
        ("workspace_id", JsonValue::String("ws_p".into()), "'ws_p'", JsonValue::String("ws_q".into())),
        ("service_name", JsonValue::String("svc_p".into()), "'svc_p'", JsonValue::String("svc_q".into())),
        ("environment", JsonValue::String("env_p".into()), "'env_p'", JsonValue::String("env_q".into())),
        ("prompt_name", JsonValue::String("pmt_p".into()), "'pmt_p'", JsonValue::String("pmt_q".into())),
        ("prompt_version", JsonValue::String("v1".into()), "'v1'", JsonValue::String("v2".into())),
        ("trace_name", JsonValue::String("tr_p".into()), "'tr_p'", JsonValue::String("tr_q".into())),
        ("ttft_ms", JsonValue::Float(42.5), "42.5", JsonValue::Float(99.5)),
        ("guardrail_triggered", JsonValue::Bool(true), "true", JsonValue::Bool(false)),
        ("guardrail_policy", JsonValue::String("pol_p".into()), "'pol_p'", JsonValue::String("pol_q".into())),
        ("cache_hit", JsonValue::Bool(true), "true", JsonValue::Bool(false)),
        ("fallback_used", JsonValue::Bool(true), "true", JsonValue::Bool(false)),
    ];

    let make_trace = |user_id: &str, conv_id: &str, attrs: BTreeMap<String, JsonValue>, offset: u64| -> (TraceId, Vec<Span>) {
        let tid = TraceId::new_random();
        let root_id = SpanId::new_random();
        let child_id = SpanId::new_random();
        let root = Span {
            trace_id: tid,
            span_id: root_id,
            parent_span_id: None,
            session_id: conv_id.into(),
            conversation_id: conv_id.into(),
            user_id: user_id.into(),
            name: "root".into(),
            kind: SpanKind::Llm,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            start_ns: base_ns + offset,
            end_ns: base_ns + offset + 10_000_000,
            status: SpanStatus::Ok,
            cost_usd: 0.01,
            attributes: attrs.clone(),
            ..Default::default()
        };
        let child = Span {
            trace_id: tid,
            span_id: child_id,
            parent_span_id: Some(root_id),
            session_id: conv_id.into(),
            conversation_id: conv_id.into(),
            user_id: user_id.into(),
            name: "child".into(),
            kind: SpanKind::Llm,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            start_ns: base_ns + offset + 1_000_000,
            end_ns: base_ns + offset + 6_000_000,
            status: SpanStatus::Ok,
            cost_usd: 0.02,
            attributes: attrs,
            ..Default::default()
        };
        (tid, vec![root, child])
    };

    let mut p_attrs = BTreeMap::new();
    let mut q_attrs = BTreeMap::new();
    for (k, pv, _, qv) in keys_and_vals {
        p_attrs.insert((*k).to_string(), pv.clone());
        q_attrs.insert((*k).to_string(), qv.clone());
    }

    let (tid_p, spans_p) = make_trace("u_p", "c_p", p_attrs, 0);
    let (_tid_q, spans_q) = make_trace("u_q", "c_q", q_attrs, 100_000_000);
    let (tid_none, spans_none) = make_trace("u_none", "c_none", BTreeMap::new(), 200_000_000);
    db.ingest_spans(spans_p).expect("ingest p");
    db.ingest_spans(spans_q).expect("ingest q");
    db.ingest_spans(spans_none).expect("ingest none");

    let check_all = |db: &TrajectDb, stage: &str| {
        for (key, _, lit, _) in keys_and_vals {
            let r_star = db
                .query(&format!("SELECT * FROM traces WHERE {key} = {lit}"))
                .unwrap_or_else(|e| panic!("{stage} SELECT * {key}: {e}"));
            assert_eq!(r_star.rows.len(), 1, "{stage}: SELECT * WHERE {key} = {lit}");
            assert_eq!(r_star.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));
            assert!(
                !r_star.columns.iter().any(|c| c == key),
                "{stage}: SELECT * must not add promoted column {key} to output columns"
            );

            let r_tid = db
                .query(&format!("SELECT trace_id FROM traces WHERE {key} = {lit}"))
                .unwrap_or_else(|e| panic!("{stage} SELECT trace_id {key}: {e}"));
            assert_eq!(r_tid.rows.len(), 1, "{stage}: SELECT trace_id WHERE {key} = {lit}");
            assert_eq!(r_tid.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

            let r_depth = db
                .query(&format!("SELECT trace_id, max_depth FROM traces WHERE {key} = {lit}"))
                .unwrap_or_else(|e| panic!("{stage} SELECT max_depth {key}: {e}"));
            assert_eq!(r_depth.rows.len(), 1, "{stage}: SELECT trace_id, max_depth WHERE {key} = {lit}");
            assert_eq!(r_depth.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

            let r_alias = db
                .query(&format!("SELECT t.trace_id FROM traces AS t WHERE t.{key} = {lit}"))
                .unwrap_or_else(|e| panic!("{stage} SELECT alias {key}: {e}"));
            assert_eq!(r_alias.rows.len(), 1, "{stage}: SELECT t.trace_id WHERE t.{key} = {lit}");
            assert_eq!(r_alias.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

            let r_tbl = db
                .query(&format!("SELECT traces.trace_id FROM traces WHERE traces.{key} = {lit}"))
                .unwrap_or_else(|e| panic!("{stage} SELECT table qual {key}: {e}"));
            assert_eq!(r_tbl.rows.len(), 1, "{stage}: SELECT traces.trace_id WHERE traces.{key} = {lit}");
            assert_eq!(r_tbl.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

            let r_null = db
                .query(&format!("SELECT * FROM traces WHERE {key} IS NULL"))
                .unwrap_or_else(|e| panic!("{stage} IS NULL {key}: {e}"));
            assert_eq!(r_null.rows.len(), 1, "{stage}: SELECT * WHERE {key} IS NULL");
            assert_eq!(r_null.rows[0][0].as_str(), Some(tid_none.to_hex().as_str()));
        }

        // Also check row-path SELECT * on conversations and users
        let r_conv = db
            .query("SELECT * FROM conversations WHERE project_id = 'p'")
            .expect("conversations SELECT *");
        assert_eq!(r_conv.rows.len(), 1, "{stage}: conversations WHERE project_id = 'p'");
        assert_eq!(r_conv.rows[0][0].as_str(), Some("c_p"));
        let r_user = db
            .query("SELECT * FROM users WHERE project_id = 'p'")
            .expect("users SELECT *");
        assert_eq!(r_user.rows.len(), 1, "{stage}: users WHERE project_id = 'p'");
        assert_eq!(r_user.rows[0][0].as_str(), Some("u_p"));
    };

    check_all(&db, "memory");
    db.flush().expect("flush");
    check_all(&db, "flushed");
    drop(db);
    let db2 = TrajectDb::open_path(&dir).expect("reopen db");
    check_all(&db2, "reopened");

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn trace_split_over_segments() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_trace_split_segs_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let base_ns = 1_741_000_000_000_000_000u64;

    let tid_split = TraceId::new_random();
    let root_id = SpanId::new_random();
    let child_id = SpanId::new_random();

    // Segment 1: only the root span carries project_id = 'p'.
    let mut root_attrs = BTreeMap::new();
    root_attrs.insert("project_id".into(), JsonValue::String("p".into()));
    let root = Span {
        trace_id: tid_split,
        span_id: root_id,
        parent_span_id: None,
        user_id: "u_split".into(),
        conversation_id: "c_split".into(),
        session_id: "c_split".into(),
        name: "root".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns,
        end_ns: base_ns + 10_000_000,
        cost_usd: 0.05,
        status: SpanStatus::Ok,
        attributes: root_attrs,
        ..Default::default()
    };
    db.ingest_spans(vec![root]).expect("ingest root");
    db.flush().expect("flush seg 1");

    // Segment 2: child span of the same trace has NO project_id, plus an unrelated trace q.
    let child = Span {
        trace_id: tid_split,
        span_id: child_id,
        parent_span_id: Some(root_id),
        user_id: "u_split".into(),
        conversation_id: "c_split".into(),
        session_id: "c_split".into(),
        name: "child".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 5_000_000,
        end_ns: base_ns + 15_000_000,
        cost_usd: 0.07,
        status: SpanStatus::Ok,
        ..Default::default()
    };
    let tid_other = TraceId::new_random();
    let mut q_attrs = BTreeMap::new();
    q_attrs.insert("project_id".into(), JsonValue::String("q".into()));
    let other_root = Span {
        trace_id: tid_other,
        span_id: SpanId::new_random(),
        user_id: "u_other".into(),
        conversation_id: "c_other".into(),
        session_id: "c_other".into(),
        name: "other".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 20_000_000,
        end_ns: base_ns + 25_000_000,
        cost_usd: 0.03,
        status: SpanStatus::Ok,
        attributes: q_attrs.clone(),
        ..Default::default()
    };
    db.ingest_spans(vec![child, other_root])
        .expect("ingest child + other");
    db.flush().expect("flush seg 2");

    // SELECT * must collect BOTH segments of tid_split so span_count == 2!
    let r = db
        .query("SELECT * FROM traces WHERE project_id = 'p'")
        .expect("SELECT * split trace");
    assert_eq!(r.rows.len(), 1, "split trace must match project_id = 'p'");
    let tid_col = r.columns.iter().position(|c| c == "trace_id").unwrap();
    let sc_col = r.columns.iter().position(|c| c == "span_count").unwrap();
    assert_eq!(r.rows[0][tid_col].as_str(), Some(tid_split.to_hex().as_str()));
    assert_eq!(
        r.rows[0][sc_col].as_i64(),
        Some(2),
        "split trace must keep full span_count = 2 across segments"
    );

    // Row-path SELECT alias taking a promoted name from another column must not be shadowed.
    let r_alias = db
        .query("SELECT user_id AS service_name, max_depth FROM traces WHERE service_name = 'u_split'")
        .expect("select alias shadowing on row path");
    assert_eq!(r_alias.rows.len(), 1);
    assert_eq!(r_alias.rows[0][0].as_str(), Some("u_split"));
    let r_alias_proj = db
        .query("SELECT user_id AS project_id, max_depth FROM traces WHERE project_id = 'u_split'")
        .expect("select alias shadowing project_id in WHERE on row path");
    assert_eq!(r_alias_proj.rows.len(), 1);
    assert_eq!(r_alias_proj.rows[0][0].as_str(), Some("u_split"));
    let r_alias_ord = db
        .query("SELECT user_id AS project_id, max_depth FROM traces ORDER BY project_id")
        .expect("select alias shadowing project_id in ORDER BY");
    assert_eq!(r_alias_ord.rows.len(), 2);
    assert_eq!(r_alias_ord.rows[0][0].as_str(), Some("u_other"));
    assert_eq!(r_alias_ord.rows[1][0].as_str(), Some("u_split"));

    // Qualified table-name reference in ORDER BY / LIMIT BY without FROM alias.
    let r_ord = db
        .query("SELECT trace_id FROM traces ORDER BY traces.project_id LIMIT 1 BY traces.project_id")
        .expect("qualified order/limit by");
    assert_eq!(r_ord.rows.len(), 2);

    // Segment 3: later span on tid_split sets project_id = 'q'.
    // Latest non-null value by (start_ns, span_id) is now 'q', so filter 'p' must return 0
    // both before and after compaction!
    let later = Span {
        trace_id: tid_split,
        span_id: SpanId::new_random(),
        parent_span_id: Some(root_id),
        user_id: "u_split".into(),
        conversation_id: "c_split".into(),
        session_id: "c_split".into(),
        name: "later".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 50_000_000,
        end_ns: base_ns + 55_000_000,
        cost_usd: 0.02,
        status: SpanStatus::Ok,
        attributes: q_attrs,
        ..Default::default()
    };
    db.ingest_spans(vec![later]).expect("ingest later span");
    db.flush().expect("flush seg 3");

    let before_compact_p = db
        .query("SELECT * FROM traces WHERE project_id = 'p'")
        .expect("filter p before compact");
    assert_eq!(
        before_compact_p.rows.len(),
        0,
        "later segment setting project_id = 'q' must make filter 'p' return 0 before compaction"
    );
    let before_compact_q = db
        .query("SELECT * FROM traces WHERE project_id = 'q'")
        .expect("filter q before compact");
    assert_eq!(before_compact_q.rows.len(), 2);
    let split_row = before_compact_q
        .rows
        .iter()
        .find(|row| row[tid_col].as_str() == Some(tid_split.to_hex().as_str()))
        .expect("tid_split present under q");
    assert_eq!(split_row[sc_col].as_i64(), Some(3));

    // OR group across segments must keep all segments and preserve full span_count.
    let r_or = db
        .query("SELECT * FROM traces WHERE project_id = 'p' OR project_id = 'q'")
        .expect("or group filter");
    assert_eq!(r_or.rows.len(), 2);

    db.query("OPTIMIZE TABLE spans").expect("compact spans");

    let after_compact_p = db
        .query("SELECT * FROM traces WHERE project_id = 'p'")
        .expect("filter p after compact");
    assert_eq!(
        after_compact_p.rows.len(),
        0,
        "filter 'p' must still return 0 after compaction"
    );
    let after_compact_q = db
        .query("SELECT * FROM traces WHERE project_id = 'q'")
        .expect("filter q after compact");
    assert_eq!(after_compact_q.rows.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_traces_row_path_project_id_in_disjoint_segments() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_traces_proj_in_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let base_ns = 1_730_500_000_000_000_000u64;

    // Disjoint flushed segments for project p (split across seg 1 + seg 2)
    let tid_p = TraceId::new_random();
    let root_p_id = SpanId::new_random();
    let mut p_attrs = BTreeMap::new();
    p_attrs.insert("project_id".into(), JsonValue::String("p".into()));
    db.ingest_spans(vec![Span {
        trace_id: tid_p,
        span_id: root_p_id,
        parent_span_id: None,
        user_id: "u_p".into(),
        conversation_id: "c_p".into(),
        session_id: "c_p".into(),
        name: "root_p".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns,
        end_ns: base_ns + 10_000_000,
        cost_usd: 0.02,
        status: SpanStatus::Ok,
        attributes: p_attrs,
        ..Default::default()
    }])
    .expect("ingest root_p");
    db.flush().expect("flush seg 1");

    db.ingest_spans(vec![Span {
        trace_id: tid_p,
        span_id: SpanId::new_random(),
        parent_span_id: Some(root_p_id),
        user_id: "u_p".into(),
        conversation_id: "c_p".into(),
        session_id: "c_p".into(),
        name: "child_p".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 5_000_000,
        end_ns: base_ns + 12_000_000,
        cost_usd: 0.03,
        status: SpanStatus::Ok,
        ..Default::default()
    }])
    .expect("ingest child_p");
    db.flush().expect("flush seg 2");

    // Disjoint flushed segments for project q (split across seg 3 + seg 4)
    let tid_q = TraceId::new_random();
    let root_q_id = SpanId::new_random();
    let mut q_attrs = BTreeMap::new();
    q_attrs.insert("project_id".into(), JsonValue::String("q".into()));
    db.ingest_spans(vec![Span {
        trace_id: tid_q,
        span_id: root_q_id,
        parent_span_id: None,
        user_id: "u_q".into(),
        conversation_id: "c_q".into(),
        session_id: "c_q".into(),
        name: "root_q".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 20_000_000,
        end_ns: base_ns + 30_000_000,
        cost_usd: 0.04,
        status: SpanStatus::Ok,
        attributes: q_attrs,
        ..Default::default()
    }])
    .expect("ingest root_q");
    db.flush().expect("flush seg 3");

    db.ingest_spans(vec![Span {
        trace_id: tid_q,
        span_id: SpanId::new_random(),
        parent_span_id: Some(root_q_id),
        user_id: "u_q".into(),
        conversation_id: "c_q".into(),
        session_id: "c_q".into(),
        name: "child_q".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 25_000_000,
        end_ns: base_ns + 32_000_000,
        cost_usd: 0.05,
        status: SpanStatus::Ok,
        ..Default::default()
    }])
    .expect("ingest child_q");
    db.flush().expect("flush seg 4");

    // Unrelated project r in seg 5
    let tid_r = TraceId::new_random();
    let mut r_attrs = BTreeMap::new();
    r_attrs.insert("project_id".into(), JsonValue::String("r".into()));
    db.ingest_spans(vec![Span {
        trace_id: tid_r,
        span_id: SpanId::new_random(),
        parent_span_id: None,
        user_id: "u_r".into(),
        conversation_id: "c_r".into(),
        session_id: "c_r".into(),
        name: "root_r".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 40_000_000,
        end_ns: base_ns + 45_000_000,
        cost_usd: 0.01,
        status: SpanStatus::Ok,
        attributes: r_attrs,
        ..Default::default()
    }])
    .expect("ingest root_r");
    db.flush().expect("flush seg 5");

    let expected: std::collections::BTreeSet<String> =
        [tid_p.to_hex(), tid_q.to_hex()].into_iter().collect();

    let r_star = db
        .query("SELECT * FROM traces WHERE project_id IN ('p', 'q')")
        .expect("SELECT * WHERE project_id IN");
    assert_eq!(r_star.rows.len(), 2, "must return both p and q traces");
    let tid_col = r_star.columns.iter().position(|c| c == "trace_id").unwrap();
    let sc_col = r_star.columns.iter().position(|c| c == "span_count").unwrap();
    let got_star: std::collections::BTreeSet<String> = r_star
        .rows
        .iter()
        .map(|row| row[tid_col].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_star, expected);
    for row in &r_star.rows {
        assert_eq!(
            row[sc_col].as_i64(),
            Some(2),
            "each split trace must retain full span_count = 2 across disjoint segments"
        );
    }

    let r_depth = db
        .query("SELECT trace_id, max_depth FROM traces WHERE project_id IN ('p', 'q')")
        .expect("SELECT trace_id, max_depth WHERE project_id IN");
    assert_eq!(
        r_depth.rows.len(),
        2,
        "must return both p and q traces for max_depth"
    );
    let got_depth: std::collections::BTreeSet<String> = r_depth
        .rows
        .iter()
        .map(|row| row[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_depth, expected);
    for row in &r_depth.rows {
        assert!(
            row[1].as_i64().unwrap_or(0) >= 1,
            "split root+child trace must preserve depth across disjoint segments, got {:?}",
            row[1]
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_traces_row_path_project_id_respects_lsn_bounds() {
    use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
    use trajectdb::query::parser::parse_query;

    let dir = std::env::temp_dir().join(format!(
        "trajectdb_traces_proj_lsn_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let base_ns = 1_730_600_000_000_000_000u64;

    let make_span = |tid: TraceId, start_off_ns: u64, msg: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("p".into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            parent_span_id: None,
            user_id: "u_lsn".into(),
            conversation_id: "c_lsn".into(),
            session_id: "c_lsn".into(),
            name: "root".into(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: base_ns + start_off_ns,
            end_ns: base_ns + start_off_ns + 5_000_000,
            cost_usd: 0.01,
            status: SpanStatus::Ok,
            input_messages: vec![ChatMessage::new("user", msg)],
            attributes: attrs,
            ..Default::default()
        }
    };

    let tid_1 = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid_1, 0, "alpha_lsn_token")])
        .expect("ingest tid_1");
    db.flush().expect("flush seg 1");
    let lsn_1 = db.flushed_lsn();

    let tid_2 = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid_2, 10_000_000, "alpha_lsn_token")])
        .expect("ingest tid_2");
    db.flush().expect("flush seg 2");
    let lsn_2 = db.flushed_lsn();

    let tid_3 = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid_3, 20_000_000, "alpha_lsn_token")])
        .expect("ingest tid_3");
    db.flush().expect("flush seg 3");
    let lsn_3 = db.flushed_lsn();

    assert!(lsn_1 > 0 && lsn_2 > lsn_1 && lsn_3 > lsn_2);

    let run_window = |sql: &str,
                      min_ex: Option<u64>,
                      max_inc: Option<u64>|
     -> std::collections::BTreeSet<String> {
        let qctx = QueryExecutionContext::default()
            .with_min_lsn_exclusive(min_ex)
            .with_max_lsn_inclusive(max_inc);
        let stmt = parse_query(sql).expect("parse sql");
        let res = execute_statement_with_ctx(&db, stmt, None, "__default__", &qctx)
            .expect("execute with lsn bounds");
        let tid_col = res.columns.iter().position(|c| c == "trace_id").unwrap();
        res.rows
            .iter()
            .map(|r| r[tid_col].as_str().unwrap().to_string())
            .collect()
    };

    let sql = "SELECT * FROM traces WHERE project_id = 'p'";
    assert_eq!(
        run_window(sql, None, Some(lsn_1)),
        [tid_1.to_hex()].into_iter().collect(),
        "max_lsn_inclusive = lsn_1 must return only seg 1 trace"
    );
    assert_eq!(
        run_window(sql, Some(lsn_1), Some(lsn_2)),
        [tid_2.to_hex()].into_iter().collect(),
        "window (lsn_1, lsn_2] must return only seg 2 trace"
    );
    assert_eq!(
        run_window(sql, Some(lsn_2), None),
        [tid_3.to_hex()].into_iter().collect(),
        "min_lsn_exclusive = lsn_2 must return only seg 3 trace"
    );
    assert!(
        run_window(sql, Some(lsn_3), None).is_empty(),
        "min_lsn_exclusive = lsn_3 must return 0 traces"
    );

    // Also verify LSN bounds apply unconditionally to two-step entity pruning alongside MATCHES
    let sql_ft = "SELECT * FROM traces WHERE project_id = 'p' AND MATCHES 'alpha_lsn_token'";
    assert_eq!(
        run_window(sql_ft, None, Some(lsn_1)),
        [tid_1.to_hex()].into_iter().collect(),
        "max_lsn_inclusive must apply to two-step entity pruning alongside MATCHES"
    );
    assert_eq!(
        run_window(sql_ft, Some(lsn_1), Some(lsn_2)),
        [tid_2.to_hex()].into_iter().collect(),
        "min_lsn_exclusive + max_lsn_inclusive must apply alongside MATCHES"
    );

    let _ = fs::remove_dir_all(&dir);
}
