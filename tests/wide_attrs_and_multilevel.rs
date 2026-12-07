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
