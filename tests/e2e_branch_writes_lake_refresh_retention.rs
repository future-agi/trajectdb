//! End-to-End Integration Tests for branch writes, scheduled Iceberg refresh, trace retention rules, and `/ui` saved searches:
//! - Writing replayed/alternate turns onto CoW data branches (HTTP, SQL INSERT ... BRANCH,
//!   MCP `manage_branch`), `SELECT ... FROM spans BRANCH`, diff, main isolation, and merge.
//! - Scheduled incremental Iceberg v2 lakehouse refresh, selector/rule-based longer
//!   retention for flagged traces (including mixed segments), and `/ui` browser-local saved searches.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::branching::MergeConflictPolicy;
use trajectdb::storage::iceberg::IcebergRefreshSchedule;
use trajectdb::storage::iceberg_catalog::read_iceberg_table_to_rows;
use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};

fn tmp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tdb_e2e_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ))
}

fn http_req(
    method: &str,
    path: &str,
    query: &str,
    headers: Vec<(&str, &str)>,
    body: &str,
) -> HttpRequest {
    let mut h = HashMap::new();
    for (k, v) in headers {
        h.insert(k.to_ascii_lowercase(), v.to_string());
    }
    HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers: h,
        body: body.as_bytes().to_vec(),
    }
}

fn parse_body(resp: &trajectdb::server::http::HttpResponse) -> JsonValue {
    let s = std::str::from_utf8(&resp.body).unwrap();
    json::parse(s).unwrap_or_else(|e| panic!("invalid JSON body ({e}): {s}"))
}

#[test]
fn test_replay_checkpoint_branch_writes_diff_and_merge_e2e() {
    let dir = tmp_dir("br_branch_replay");
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-secret-br1".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ROLE writer WRITE API_KEY 'writer-secret-br1'").unwrap();
    db.query("GRANT ALL ON spans TO writer").unwrap();
    db.query("CREATE ROLE reader API_KEY 'reader-secret-br1'").unwrap();
    db.query("GRANT SELECT ON spans TO reader").unwrap();
    let admin_hdr = ("authorization", "Bearer admin-secret-br1");
    let writer_hdr = ("authorization", "Bearer writer-secret-br1");
    let reader_hdr = ("authorization", "Bearer reader-secret-br1");

    // 1. Ingest a 5-step fixture trace onto main.
    let tid = TraceId([0xaa; 16]);
    let tid_hex = tid.to_hex();
    let sids: Vec<SpanId> = (1u8..=5).map(|i| SpanId([i; 8])).collect();
    let base_ns = 1_700_100_000_000_000_000u64;
    let spans = vec![
        Span {
            trace_id: tid,
            span_id: sids[0],
            name: "step_1_system".into(),
            kind: SpanKind::Agent,
            model: "claude-4-sonnet".into(),
            step_index: 1,
            start_ns: base_ns + 1_000,
            end_ns: base_ns + 2_000,
            status: SpanStatus::Ok,
            input_messages: vec![
                ChatMessage::new("system", "You are a debugger."),
                ChatMessage::new("user", "Inspect failure"),
            ],
            output_text: "plan step 1".into(),
            cost_usd: 0.002,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: sids[1],
            parent_span_id: Some(sids[0]),
            name: "step_2_tool".into(),
            kind: SpanKind::Tool,
            tool_name: "read_logs".into(),
            tool_args: "{\"file\":\"app.log\"}".into(),
            tool_result: "ERROR timeout line 42".into(),
            step_index: 2,
            start_ns: base_ns + 3_000,
            end_ns: base_ns + 4_000,
            status: SpanStatus::Ok,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: sids[2],
            parent_span_id: Some(sids[1]),
            name: "step_3_think".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            step_index: 3,
            start_ns: base_ns + 5_000,
            end_ns: base_ns + 6_000,
            status: SpanStatus::Ok,
            input_messages: vec![
                ChatMessage::new("system", "You are a debugger."),
                ChatMessage::new("user", "Inspect failure"),
                ChatMessage::new("assistant", "Tool output shows timeout at line 42."),
            ],
            output_text: "checkpoint step 3".into(),
            cost_usd: 0.003,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: sids[3],
            parent_span_id: Some(sids[2]),
            name: "step_4_patch".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            step_index: 4,
            start_ns: base_ns + 7_000,
            end_ns: base_ns + 8_000,
            status: SpanStatus::Ok,
            output_text: "original step 4".into(),
            cost_usd: 0.010,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: sids[4],
            parent_span_id: Some(sids[3]),
            name: "step_5_verify".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            step_index: 5,
            start_ns: base_ns + 9_000,
            end_ns: base_ns + 10_000,
            status: SpanStatus::Ok,
            output_text: "original step 5".into(),
            cost_usd: 0.005,
            ..Span::default()
        },
    ];
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // 2. Replay checkpoint at step 3 over HTTP.
    let replay_resp = handle_request(
        &db,
        &http_req("POST", &format!("/api/v1/replay/{tid_hex}/3"), "", vec![admin_hdr], ""),
    );
    assert_eq!(replay_resp.status, 200);
    let replay_json = parse_body(&replay_resp);
    let cp = replay_json.get("checkpoint").unwrap();
    assert_eq!(cp.get("trace_id").and_then(|v| v.as_str()), Some(tid_hex.as_str()));
    assert_eq!(cp.get("step_index").and_then(|v| v.as_i64()), Some(3));
    let fork_tid = replay_json
        .get("suggested_fork_trace_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    assert_ne!(fork_tid, tid_hex);

    // 3. Create branch `alt` off `main`.
    let cr = handle_request(
        &db,
        &http_req("POST", "/api/v1/branches", "", vec![writer_hdr], r#"{"name":"alt","parent":"main"}"#),
    );
    assert_eq!(cr.status, 201);
    let cr_json = parse_body(&cr);
    let branch_id = cr_json.get("branch_id").and_then(|v| v.as_str()).unwrap();
    assert!(!branch_id.is_empty());

    // Reader cannot write spans to branch `alt` (403) and read-only header cannot write (403).
    let ro_rej = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/branches/alt/spans",
            "",
            vec![reader_hdr],
            &format!(r#"{{"trace_id":"{tid_hex}","span_id":"{}","name":"denied","step_index":4}}"#, sids[3].to_hex()),
        ),
    );
    assert_eq!(ro_rej.status, 403);
    let ro_hdr_rej = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/spans",
            "branch=alt",
            vec![writer_hdr, ("x-trajectdb-read-only", "1")],
            &format!(r#"{{"trace_id":"{tid_hex}","span_id":"{}","name":"denied","step_index":4}}"#, sids[3].to_hex()),
        ),
    );
    assert_eq!(ro_hdr_rej.status, 403);

    // 4a. Write alternate step 4 onto branch `alt` via POST /api/v1/branches/alt/spans (replaces sids[3]).
    let alt_step4_body = format!(
        r#"{{"spans":[{{"trace_id":"{tid_hex}","span_id":"{}","parent_span_id":"{}","name":"step_4_patch","kind":"LLM","model":"gpt-5.4","step_index":4,"start_ns":{},"end_ns":{},"status":"OK","output_text":"alternate step 4 branch","cost_usd":0.004,"forked_from_trace":"{tid_hex}","forked_from_step":3,"input_messages":[{{"role":"system","content":"You are a debugger."}},{{"role":"user","content":"Inspect failure"}},{{"role":"assistant","content":"Applied alternate timeout fix."}}]}}]}}"#,
        sids[3].to_hex(),
        sids[2].to_hex(),
        base_ns + 7_000,
        base_ns + 8_000,
    );
    let w_alt = handle_request(
        &db,
        &http_req("POST", "/api/v1/branches/alt/spans", "", vec![writer_hdr], &alt_step4_body),
    );
    assert_eq!(w_alt.status, 201, "branch write failed: {}", String::from_utf8_lossy(&w_alt.body));
    let w_alt_json = parse_body(&w_alt);
    assert_eq!(w_alt_json.get("ingested").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(w_alt_json.get("branch").and_then(|v| v.as_str()), Some("alt"));

    // 4b. Write an additional turn onto branch `alt` via SQL `INSERT INTO spans BRANCH 'alt'`.
    let sql_ins = format!(
        "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, kind, model, output_text, step_index, status) VALUES ('{tid_hex}', '0606060606060606', 'step_4b_alt_check', 'LLM', 'gpt-5.4', 'branch sql insert turn', 4, 'OK')"
    );
    let q_ins = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/query",
            "",
            vec![writer_hdr],
            &JsonValue::Object(BTreeMap::from([("query".into(), JsonValue::String(sql_ins))])).to_canonical_string(),
        ),
    );
    assert_eq!(q_ins.status, 200, "SQL INSERT BRANCH failed: {}", String::from_utf8_lossy(&q_ins.body));

    // 5. Main MUST remain unchanged (both via REST and SQL, with and without query cache!).
    let main_traces = handle_request(
        &db,
        &http_req("GET", &format!("/api/v1/traces/{tid_hex}/spans"), "", vec![admin_hdr], ""),
    );
    assert_eq!(main_traces.status, 200);
    let main_traces_val = parse_body(&main_traces);
    let main_spans_arr = main_traces_val.as_array().unwrap();
    assert_eq!(main_spans_arr.len(), 5);
    assert!(main_spans_arr.iter().any(|s| s.get("output_text").and_then(|v| v.as_str()) == Some("original step 4")));
    assert!(!main_spans_arr.iter().any(|s| s.get("output_text").and_then(|v| v.as_str()) == Some("alternate step 4 branch")));

    // Warm main query cache intentionally, then verify SELECT ... BRANCH 'alt' never hits main cached result.
    let main_sql_q = r#"{"query":"SELECT span_id, output_text FROM spans ORDER BY start_ns"}"#;
    let q_main_1 = handle_request(&db, &http_req("POST", "/api/v1/query", "", vec![admin_hdr], main_sql_q));
    assert_eq!(q_main_1.status, 200);
    let q_main_body = String::from_utf8_lossy(&q_main_1.body);
    assert!(q_main_body.contains("original step 4"));
    assert!(!q_main_body.contains("alternate step 4 branch"));

    let q_alt_sql = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/query",
            "",
            vec![admin_hdr],
            r#"{"query":"SELECT span_id, output_text FROM spans BRANCH 'alt' ORDER BY start_ns"}"#,
        ),
    );
    assert_eq!(q_alt_sql.status, 200, "SELECT BRANCH failed: {}", String::from_utf8_lossy(&q_alt_sql.body));
    let q_alt_body = String::from_utf8_lossy(&q_alt_sql.body);
    assert!(q_alt_body.contains("alternate step 4 branch"), "got: {q_alt_body}");
    assert!(q_alt_body.contains("branch sql insert turn"), "got: {q_alt_body}");
    assert!(!q_alt_body.contains("original step 4"), "main step 4 leaked into alt: {q_alt_body}");

    // Also verify GET /api/v1/branches/alt/traces/<tid> & MCP manage_branch write_spans/spans!
    let get_br_tr = handle_request(
        &db,
        &http_req("GET", &format!("/api/v1/branches/alt/traces/{tid_hex}"), "", vec![reader_hdr], ""),
    );
    assert_eq!(get_br_tr.status, 200);
    let get_br_s = String::from_utf8_lossy(&get_br_tr.body);
    assert!(get_br_s.contains("alternate step 4 branch"), "got: {get_br_s}");

    let mcp_write = handle_request(
        &db,
        &http_req(
            "POST",
            "/mcp",
            "",
            vec![writer_hdr],
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"manage_branch","arguments":{{"action":"write_spans","branch":"alt","spans":[{{"trace_id":"{tid_hex}","span_id":"0707070707070707","name":"mcp_branch_turn","kind":"LLM","step_index":5,"start_ns":{},"end_ns":{},"status":"OK","output_text":"mcp alt turn"}}]}}}}}}"#,
                base_ns + 11_000,
                base_ns + 12_000,
            ),
        ),
    );
    assert_eq!(mcp_write.status, 200);
    let mcp_write_body = String::from_utf8_lossy(&mcp_write.body);
    assert!(mcp_write_body.contains("ingested") && !mcp_write_body.contains(r#""isError":true"#), "MCP write_spans error: {mcp_write_body}");

    let mcp_read = handle_request(
        &db,
        &http_req(
            "POST",
            "/mcp",
            "",
            vec![reader_hdr],
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"manage_branch","arguments":{{"action":"spans","branch":"alt","trace_id":"{tid_hex}"}}}}}}"#
            ),
        ),
    );
    assert_eq!(mcp_read.status, 200);
    let mcp_read_body = String::from_utf8_lossy(&mcp_read.body);
    assert!(mcp_read_body.contains("mcp alt turn"), "MCP branch spans missing turn: {mcp_read_body}");

    // Also verify branch rehydration cleanly reconstructs alternate prompt!
    let rehyd = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/compaction/rehydrate",
            "",
            vec![reader_hdr],
            &format!(r#"{{"trace_id":"{tid_hex}","branch":"alt"}}"#),
        ),
    );
    assert_eq!(rehyd.status, 200, "branch rehydrate failed: {}", String::from_utf8_lossy(&rehyd.body));
    let rehyd_s = String::from_utf8_lossy(&rehyd.body);
    assert!(rehyd_s.contains("Applied alternate timeout fix"), "got: {rehyd_s}");

    // 6. Diff main vs alt shows modified + added span!
    let diff_resp = handle_request(
        &db,
        &http_req("POST", "/api/v1/branches/diff", "", vec![reader_hdr], r#"{"base":"main","target":"alt"}"#),
    );
    assert_eq!(diff_resp.status, 200);
    let diff_json = parse_body(&diff_resp);
    let modified_cnt = diff_json.get("modified_spans").and_then(|v| v.as_i64()).unwrap();
    let added_cnt = diff_json.get("added_spans").and_then(|v| v.as_i64()).unwrap();
    assert!(modified_cnt >= 1, "expected modified span in diff: {diff_json:?}");
    assert!(added_cnt >= 2, "expected added spans in diff: {diff_json:?}");

    // 7. Merge `alt` into `main`, then verify `main` now serves the merged alternate turns!
    let merge_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/branches/merge",
            "",
            vec![writer_hdr],
            r#"{"source":"alt","target":"main","policy":"source_wins"}"#,
        ),
    );
    assert_eq!(merge_resp.status, 200, "merge failed: {}", String::from_utf8_lossy(&merge_resp.body));
    let m_json = parse_body(&merge_resp);
    assert_eq!(m_json.get("spans_merged").and_then(|v| v.as_i64()), Some(3));

    let post_merge_main = handle_request(
        &db,
        &http_req("POST", "/api/v1/query", "", vec![admin_hdr], main_sql_q),
    );
    assert_eq!(post_merge_main.status, 200);
    let pm_s = String::from_utf8_lossy(&post_merge_main.body);
    assert!(pm_s.contains("alternate step 4 branch"), "merged span missing on main: {pm_s}");
    assert!(pm_s.contains("branch sql insert turn"), "merged sql span missing on main: {pm_s}");
    assert!(!pm_s.contains("original step 4"), "stale step 4 still visible on main: {pm_s}");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_scheduled_iceberg_refresh_creates_incremental_snapshots() {
    let dir = tmp_dir("lake_iceberg_sched");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("scheduled_lake");

    let cfg = DbConfig::new(&dir).with_iceberg_refresh(
        1,
        lake_dir.to_string_lossy().as_ref(),
        "spans",
        "SELECT trace_id, span_id, model, cost_usd FROM spans ORDER BY start_ns",
        false,
    );
    let db = TrajectDb::open(cfg).unwrap();

    // Ingest Span 1 and wait for automatic background scheduled refresh Snapshot 1.
    let tid1 = TraceId([0x11; 16]);
    db.ingest_spans(vec![Span {
        trace_id: tid1,
        span_id: SpanId([0x01; 8]),
        name: "turn_1".into(),
        model: "claude-4-sonnet".into(),
        start_ns: 1_700_000_001_000_000_000,
        end_ns: 1_700_000_002_000_000_000,
        cost_usd: 0.011,
        ..Span::default()
    }])
    .unwrap();

    let deadline1 = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(s) = db
            .list_iceberg_refresh_schedules()
            .into_iter()
            .find(|s| s.schedule_id == "default-iceberg-refresh")
            && s.last_sequence_number == Some(1)
        {
            break;
        }
        assert!(Instant::now() < deadline1, "timed out waiting for Iceberg Snapshot 1");
        thread::sleep(Duration::from_millis(100));
    }

    let meta_s1 = fs::read_to_string(lake_dir.join("metadata").join("v1.metadata.json")).unwrap();
    let table_loc = json::parse(&meta_s1)
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, rows_s1) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(rows_s1.len(), 1);

    // Ingest Span 2; next scheduled tick appends ONLY Span 2 as Snapshot 2.
    let tid2 = TraceId([0x22; 16]);
    db.ingest_spans(vec![Span {
        trace_id: tid2,
        span_id: SpanId([0x02; 8]),
        name: "turn_2".into(),
        model: "gpt-5.4".into(),
        start_ns: 1_700_000_003_000_000_000,
        end_ns: 1_700_000_004_000_000_000,
        cost_usd: 0.022,
        ..Span::default()
    }])
    .unwrap();

    let deadline2 = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(s) = db
            .list_iceberg_refresh_schedules()
            .into_iter()
            .find(|s| s.schedule_id == "default-iceberg-refresh")
            && s.last_sequence_number == Some(2)
        {
            break;
        }
        assert!(Instant::now() < deadline2, "timed out waiting for Iceberg Snapshot 2");
        thread::sleep(Duration::from_millis(100));
    }

    let (_, rows_s2) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(rows_s2.len(), 2, "Snapshot 2 should preserve Snapshot 1 row and append Span 2");

    // Verify HTTP GET/POST/DELETE schedule management as admin too.
    let list_r = handle_request(&db, &http_req("GET", "/api/v1/iceberg/schedules", "", vec![], ""));
    assert_eq!(list_r.status, 200);
    assert_eq!(parse_body(&list_r).get("count").and_then(|v| v.as_i64()), Some(1));

    let post_r = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/iceberg/schedules",
            "",
            vec![],
            r#"{"schedule_id":"manual-check","target":"manual_lake","table_name":"spans","interval_secs":3600,"run_now":true}"#,
        ),
    );
    assert_eq!(post_r.status, 201, "POST schedule failed: {}", String::from_utf8_lossy(&post_r.body));
    let del_r = handle_request(&db, &http_req("DELETE", "/api/v1/iceberg/schedules/manual-check", "", vec![], ""));
    assert_eq!(del_r.status, 200);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rule_based_retention_preserves_flagged_traces_beyond_base_ttl() {
    let dir = tmp_dir("lake_retention_rules");
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Configure rule-based policy over HTTP: base expires after 60s, flagged traces kept 365 days!
    let pol_body = r#"{
        "policy_id": "flagged_1yr",
        "warm_after_secs": 30,
        "expire_after_secs": 60,
        "keep_eval_scores_forever": true,
        "rules": [
            {
                "rule_id": "keep-flagged-1yr",
                "match_field": "flagged",
                "match_value": "true",
                "warm_after_secs": 30,
                "expire_after_secs": 31536000
            }
        ]
    }"#;
    let set_r = handle_request(&db, &http_req("POST", "/api/v1/admin/retention/policy", "", vec![], pol_body));
    assert_eq!(set_r.status, 200, "set policy failed: {}", String::from_utf8_lossy(&set_r.body));
    let get_r = handle_request(&db, &http_req("GET", "/api/v1/admin/retention/policy", "", vec![], ""));
    assert_eq!(get_r.status, 200);
    let got_pol = parse_body(&get_r);
    assert_eq!(got_pol.get("rules").and_then(|v| v.as_array()).map(|a| a.len()), Some(1));

    // Confirm RetentionPolicy round-trip and ingest both a flagged and an unflagged trace 5 min ago into ONE segment.
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(300 * 1_000_000_000);
    let flagged_tid = TraceId([0xf1; 16]);
    let unflagged_tid = TraceId([0x0e; 16]);
    let mut flagged_attrs = BTreeMap::new();
    flagged_attrs.insert("flagged".into(), JsonValue::Bool(true));

    db.ingest_spans(vec![
        Span {
            trace_id: flagged_tid,
            span_id: SpanId([0xf1; 8]),
            name: "important_flagged".into(),
            start_ns: old_ns,
            end_ns: old_ns + 1_000,
            attributes: flagged_attrs,
            ..Span::default()
        },
        Span {
            trace_id: unflagged_tid,
            span_id: SpanId([0x0e; 8]),
            name: "routine_ephemeral".into(),
            start_ns: old_ns,
            end_ns: old_ns + 1_000,
            ..Span::default()
        },
    ])
    .unwrap();
    db.flush().unwrap();

    // Verify policy directly matches RetentionRule helper cleanly as well.
    let loaded_pol: RetentionPolicy = RetentionPolicy::from_json(&got_pol).unwrap();
    assert_eq!(loaded_pol.rules, vec![RetentionRule {
        rule_id: "keep-flagged-1yr".into(),
        match_field: "flagged".into(),
        match_value: Some("true".into()),
        warm_after_secs: Some(30),
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(31_536_000),
        never_expire: false,
    }]);

    // Apply retention at `now` (age = 300s >= base 60s, but < rule 31536000s!).
    let res = db.apply_retention(None, None, Some(now)).unwrap();
    assert_eq!(res.get("expired_spans").and_then(|v| v.as_i64()), Some(1), "res={res:?}");
    assert_eq!(res.get("protected_spans").and_then(|v| v.as_i64()), Some(1), "res={res:?}");

    assert!(db.get_trace_spans(&unflagged_tid).unwrap().is_empty(), "unflagged span should have expired");
    let kept = db.get_trace_spans(&flagged_tid).unwrap();
    assert_eq!(kept.len(), 1, "flagged span must survive base TTL under retention rule");
    assert_eq!(kept[0].name, "important_flagged");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_web_ui_contains_browser_local_saved_searches_without_xss() {
    let dir = tmp_dir("lake_ui");
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let resp = handle_request(&db, &http_req("GET", "/", "", vec![], ""));
    assert_eq!(resp.status, 200);
    let html = String::from_utf8(resp.body).unwrap();
    assert!(html.contains("tdb_ui_saved_searches"));
    assert!(html.contains("saveSearchBtn"));
    assert!(html.contains("openSearchBtn"));
    assert!(html.contains("savedSearchSelect"));
    assert!(html.contains("browser-locally per origin"));
    let script_start = html.find("<script>").expect("expected <script> tag in web UI HTML") + "<script>".len();
    let script_end = html[script_start..]
        .find("</script>")
        .map(|off| script_start + off)
        .expect("expected closing </script> tag in web UI HTML");
    let js_path = dir.join("web_ui_script_check.js");
    fs::write(&js_path, &html[script_start..script_end]).unwrap();
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let out = std::process::Command::new("node")
            .arg("--check")
            .arg(&js_path)
            .output()
            .expect("run node --check");
        assert!(
            out.status.success(),
            "embedded web UI script failed node --check: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_default_branch_diffs_project_scoped_spans_when_single_tenant() {
    let dir = tmp_dir("br_project_diff");
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId([0x5a; 16]);
    let sid = SpanId([0x04; 8]);
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("acme_prod".into()));
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: sid,
        name: "step_4".into(),
        output_text: "original step 4".into(),
        attributes: attrs.clone(),
        ..Span::default()
    }])
    .unwrap();

    let br_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/branches",
            "",
            vec![("content-type", "application/json")],
            r#"{"name":"alt","parent":"main"}"#,
        ),
    );
    assert!(br_resp.status == 200 || br_resp.status == 201, "br={}", br_resp.status);

    let wr_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/branches/alt/spans",
            "",
            vec![("content-type", "application/json")],
            &format!(
                r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","project_id":"acme_prod","name":"step_4","output_text":"alt step 4"}}]}}"#,
                tid.to_hex(),
                sid.to_hex(),
            ),
        ),
    );
    assert!(wr_resp.status == 200 || wr_resp.status == 201, "status={}", wr_resp.status);

    let diff_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/branches/diff",
            "",
            vec![("content-type", "application/json")],
            r#"{"base":"main","target":"alt"}"#,
        ),
    );
    assert_eq!(diff_resp.status, 200);
    let diff = parse_body(&diff_resp);
    assert_eq!(diff.get("modified_spans").and_then(|v| v.as_i64()), Some(1), "diff={diff:?}");
    assert_eq!(diff.get("added_spans").and_then(|v| v.as_i64()), Some(0), "diff={diff:?}");

    // When an RLS policy enables multi-tenant isolation, the "default" branch tenant
    // must NOT treat another project's spans as part of its baseline!
    db.query("CREATE ROLE acme_reader API_KEY 'acme-key-1'").unwrap();
    db.query("CREATE POLICY acme_only ON spans FOR acme_reader USING (tenant_id = 'acme_prod')").unwrap();
    let multi_diff = db.diff_branches("main", "alt", "default").unwrap();
    assert_eq!(multi_diff.modified_spans.len(), 0);
    assert_eq!(multi_diff.added_spans.len(), 1);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_rule_based_retention_preserves_entire_five_span_trace_across_segments() {
    let dir = tmp_dir("lake_retention_whole_trace");
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let pol_body = r#"{
        "policy_id": "flagged_trace_1yr",
        "warm_after_secs": 30,
        "expire_after_secs": 60,
        "keep_eval_scores_forever": true,
        "rules": [
            {
                "rule_id": "keep-flagged-1yr",
                "match_field": "flagged",
                "match_value": "true",
                "warm_after_secs": 30,
                "expire_after_secs": 31536000
            }
        ]
    }"#;
    let set_r = handle_request(
        &db,
        &http_req("POST", "/api/v1/admin/retention/policy", "", vec![], pol_body),
    );
    assert_eq!(set_r.status, 200, "set policy failed: {}", String::from_utf8_lossy(&set_r.body));

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(300 * 1_000_000_000);
    let flagged_tid = TraceId([0xf5; 16]);
    let unflagged_tid = TraceId([0x0a; 16]);
    let root_sid = SpanId([0x10; 8]);
    let mut root_attrs = BTreeMap::new();
    root_attrs.insert("flagged".into(), JsonValue::Bool(true));

    // Segment 1: flagged root span + 1 unflagged control span.
    db.ingest_spans(vec![
        Span {
            trace_id: flagged_tid,
            span_id: root_sid,
            name: "flagged_root".into(),
            start_ns: old_ns,
            end_ns: old_ns + 1_000,
            attributes: root_attrs,
            ..Span::default()
        },
        Span {
            trace_id: unflagged_tid,
            span_id: SpanId([0xa1; 8]),
            name: "control_1".into(),
            start_ns: old_ns,
            end_ns: old_ns + 1_000,
            ..Span::default()
        },
    ])
    .unwrap();
    db.flush().unwrap();

    // Segment 2: 4 unflagged child spans of `flagged_tid` + 1 unflagged control span.
    let mut seg2_spans = Vec::new();
    for i in 1u8..=4 {
        seg2_spans.push(Span {
            trace_id: flagged_tid,
            span_id: SpanId([0x10 + i; 8]),
            parent_span_id: Some(root_sid),
            name: format!("child_{i}"),
            start_ns: old_ns + u64::from(i) * 2_000,
            end_ns: old_ns + u64::from(i) * 2_000 + 1_000,
            ..Span::default()
        });
    }
    seg2_spans.push(Span {
        trace_id: unflagged_tid,
        span_id: SpanId([0xa2; 8]),
        parent_span_id: Some(SpanId([0xa1; 8])),
        name: "control_2".into(),
        start_ns: old_ns + 10_000,
        end_ns: old_ns + 11_000,
        ..Span::default()
    });
    db.ingest_spans(seg2_spans).unwrap();
    db.flush().unwrap();

    let res = db.apply_retention(None, None, Some(now)).unwrap();
    assert_eq!(res.get("expired_spans").and_then(|v| v.as_i64()), Some(2), "res={res:?}");
    assert_eq!(res.get("protected_spans").and_then(|v| v.as_i64()), Some(5), "res={res:?}");

    assert!(
        db.get_trace_spans(&unflagged_tid).unwrap().is_empty(),
        "unflagged control trace must expire"
    );
    let kept = db.get_trace_spans(&flagged_tid).unwrap();
    assert_eq!(
        kept.len(),
        5,
        "all 5 spans (root + 4 unflagged siblings in segment 2) must survive trace-level retention"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rls_merge_delete_tombstone_removes_scoped_span_on_main_without_affecting_other_tenant() {
    let dir = tmp_dir("br_rls_merge_del");
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-rls-m1".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ROLE acme_writer WRITE API_KEY 'acme-w-key'").unwrap();
    db.query("GRANT ALL ON spans TO acme_writer").unwrap();
    db.query("CREATE POLICY acme_w_pol ON spans FOR acme_writer USING (tenant_id = 'acme_prod')").unwrap();
    db.query("CREATE ROLE acme_reader API_KEY 'acme-r-key'").unwrap();
    db.query("GRANT SELECT ON spans TO acme_reader").unwrap();
    db.query("CREATE POLICY acme_r_pol ON spans FOR acme_reader USING (tenant_id = 'acme_prod')").unwrap();

    db.query("CREATE ROLE other_writer WRITE API_KEY 'other-w-key'").unwrap();
    db.query("GRANT ALL ON spans TO other_writer").unwrap();
    db.query("CREATE POLICY other_w_pol ON spans FOR other_writer USING (tenant_id = 'other_prod')").unwrap();
    db.query("CREATE ROLE other_reader API_KEY 'other-r-key'").unwrap();
    db.query("GRANT SELECT ON spans TO other_reader").unwrap();
    db.query("CREATE POLICY other_r_pol ON spans FOR other_reader USING (tenant_id = 'other_prod')").unwrap();

    let tid = TraceId([0x7b; 16]);
    let sid = SpanId([0x42; 8]);
    let base_ns = 1_700_200_000_000_000_000u64;

    let mut acme_attrs = BTreeMap::new();
    acme_attrs.insert("tenant_id".into(), JsonValue::String("acme_prod".into()));
    let mut other_attrs = BTreeMap::new();
    other_attrs.insert("tenant_id".into(), JsonValue::String("other_prod".into()));

    db.write_spans_to_branch_as_role(
        "main",
        "acme_prod",
        vec![Span {
            trace_id: tid,
            span_id: sid,
            name: "acme_span_to_delete".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            attributes: acme_attrs,
            ..Span::default()
        }],
        Some("acme_writer"),
    )
    .unwrap();
    db.write_spans_to_branch_as_role(
        "main",
        "other_prod",
        vec![Span {
            trace_id: tid,
            span_id: sid,
            name: "other_tenant_survives".into(),
            start_ns: base_ns + 2_000,
            end_ns: base_ns + 3_000,
            attributes: other_attrs,
            ..Span::default()
        }],
        Some("other_writer"),
    )
    .unwrap();
    db.flush().unwrap();

    // Fork branch for acme_prod, delete the span on the branch, and merge into main.
    db.create_branch("rls_del_branch", Some("main"), "acme_prod", "rls delete test")
        .unwrap();
    db.branches
        .delete_span_in_branch_for_trace("rls_del_branch", "acme_prod", &tid.to_hex(), &sid.to_hex())
        .unwrap();
    let rep = db
        .merge_branch("rls_del_branch", "main", "acme_prod", MergeConflictPolicy::SourceWins)
        .unwrap();
    assert_eq!(rep.tombstones_merged, 1, "expected tombstone merge count, got {rep:?}");

    let acme_res = db
        .query_as_role("SELECT span_id, name FROM spans", Some("acme_reader"))
        .unwrap();
    assert!(
        acme_res.rows.is_empty(),
        "acme_reader must see 0 spans after RLS merge-delete, got {:?}",
        acme_res.rows
    );
    let other_res = db
        .query_as_role("SELECT span_id, name FROM spans", Some("other_reader"))
        .unwrap();
    assert_eq!(
        other_res.rows.len(),
        1,
        "other_prod span with same (trace_id, span_id) must survive acme_prod merge-delete"
    );

    // Flush and reopen to verify LWW tombstone persistence on disk.
    db.flush().unwrap();
    drop(db);
    let mut cfg2 = DbConfig::new(&dir);
    cfg2.api_keys = vec!["admin-rls-m1".into()];
    let db2 = TrajectDb::open(cfg2).unwrap();
    let acme_after_reopen = db2
        .query_as_role("SELECT span_id, name FROM spans", Some("acme_reader"))
        .unwrap();
    assert!(
        acme_after_reopen.rows.is_empty(),
        "deleted RLS span must stay deleted across reopen: {:?}",
        acme_after_reopen.rows
    );
    let other_after_reopen = db2
        .query_as_role("SELECT span_id, name FROM spans", Some("other_reader"))
        .unwrap();
    assert_eq!(other_after_reopen.rows.len(), 1);

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_scheduled_iceberg_refresh_exceeding_50k_rows_across_restart_no_reappend() {
    let dir = tmp_dir("lake_iceberg_50k");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_50k");

    let mut sched = IcebergRefreshSchedule::new(
        "over-50k-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id, name FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;

    let total_initial = 50_050usize;
    let base_ns = 1_700_300_000_000_000_000u64;
    let make_span = |idx: usize| -> Span {
        let mut tid_bytes = [0u8; 16];
        tid_bytes[..8].copy_from_slice(&(idx as u64).to_be_bytes());
        let mut sid_bytes = [0u8; 8];
        sid_bytes.copy_from_slice(&((idx as u64) + 1).to_be_bytes());
        Span {
            trace_id: TraceId(tid_bytes),
            span_id: SpanId(sid_bytes),
            name: format!("span_{idx}"),
            start_ns: base_ns + (idx as u64) * 1_000,
            end_ns: base_ns + (idx as u64) * 1_000 + 500,
            ..Span::default()
        }
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.add_iceberg_refresh_schedule(sched).unwrap();
        for chunk_start in (0..total_initial).step_by(10_010) {
            let chunk_end = (chunk_start + 10_010).min(total_initial);
            let batch: Vec<Span> = (chunk_start..chunk_end).map(&make_span).collect();
            db.ingest_spans(batch).unwrap();
        }
        db.flush().unwrap();

        let s1 = db.run_iceberg_refresh_schedule_now("over-50k-sched").unwrap();
        assert_eq!(s1.last_rows_exported, total_initial);
        assert_eq!(s1.total_rows_exported, total_initial as u64);
        assert_eq!(s1.runs_total, 1);
    }

    // Reopen DB from disk: fingerprint sidecar + WAL watermark must prevent re-appending any of the 50,050 rows.
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let s2 = db2.run_iceberg_refresh_schedule_now("over-50k-sched").unwrap();
        assert_eq!(
            s2.last_rows_exported, 0,
            "unchanged tick after restart must export 0 duplicate rows"
        );
        assert_eq!(s2.total_rows_exported, total_initial as u64);

        // Now ingest 10 new spans after reopen; only those 10 must be appended.
        let extra_batch: Vec<Span> = (total_initial..total_initial + 10).map(&make_span).collect();
        db2.ingest_spans(extra_batch).unwrap();
        db2.flush().unwrap();

        let s3 = db2.run_iceberg_refresh_schedule_now("over-50k-sched").unwrap();
        assert_eq!(s3.last_rows_exported, 10, "only the 10 new spans must export");
        assert_eq!(s3.total_rows_exported, (total_initial + 10) as u64);

        let meta_s1 = fs::read_to_string(lake_dir.join("metadata").join("v1.metadata.json")).unwrap();
        let table_loc = json::parse(&meta_s1)
            .unwrap()
            .get("location")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
        assert_eq!(
            all_rows.len(),
            total_initial + 10,
            "lake table must contain exactly 50,060 unique rows across restart"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_branch_read_enforces_multi_policy_rls_and_denied_role() {
    let dir = tmp_dir("br_multi_rls");
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-br-rls".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ROLE reader_u1 API_KEY 'r-u1-key'").unwrap();
    db.query("GRANT SELECT ON spans TO reader_u1").unwrap();
    db.query("CREATE POLICY r_u1_t ON spans FOR reader_u1 USING (tenant_id = 'acme_prod')")
        .unwrap();
    db.query("CREATE POLICY r_u1_u ON spans FOR reader_u1 USING (user_id = 'u1')")
        .unwrap();

    db.query("CREATE ROLE reader_u1_no_spans API_KEY 'r-nospans-key'").unwrap();
    db.query("GRANT SELECT ON eval_results TO reader_u1_no_spans").unwrap();
    db.query(
        "CREATE POLICY r_ns_t ON eval_results FOR reader_u1_no_spans USING (tenant_id = 'acme_prod')",
    )
    .unwrap();

    let mk = |tid_val: u8, sid_val: u8, tenant: &str, uid: &str, name: &str| -> Span {
        let mut attrs = BTreeMap::new();
        attrs.insert("tenant_id".into(), JsonValue::String(tenant.into()));
        Span {
            trace_id: TraceId([tid_val; 16]),
            span_id: SpanId([sid_val; 8]),
            user_id: uid.into(),
            name: name.into(),
            start_ns: 1_700_400_000_000_000_000,
            end_ns: 1_700_400_000_001_000_000,
            attributes: attrs,
            ..Span::default()
        }
    };

    // Write u1 and u2 spans onto main (both inside tenant acme_prod), plus a different tenant span.
    let main_u1 = mk(0xA1, 1, "acme_prod", "u1", "main_u1");
    let main_u2 = mk(0xA1, 2, "acme_prod", "u2", "main_u2");
    let other_u1 = mk(0xA2, 3, "other_prod", "u1", "other_u1");
    let main_u2_only = mk(0xA3, 4, "acme_prod", "u2", "main_u2_only");
    db.ingest_spans(vec![main_u1, main_u2, other_u1, main_u2_only])
        .unwrap();

    db.create_branch("feat_rls", Some("main"), "acme_prod", "branch rls read test")
        .unwrap();
    let br_u1 = mk(0xA1, 5, "acme_prod", "u1", "branch_u1");
    let br_u2 = mk(0xA1, 6, "acme_prod", "u2", "branch_u2");
    db.write_spans_to_branch("feat_rls", "acme_prod", vec![br_u1, br_u2])
        .unwrap();

    // HTTP GET /api/v1/branches/{id}/spans must filter both base & overlay by tenant_id AND user_id.
    let r_feat = handle_request(
        &db,
        &http_req(
            "GET",
            "/api/v1/branches/feat_rls/spans",
            "",
            vec![("authorization", "Bearer r-u1-key")],
            "",
        ),
    );
    assert_eq!(r_feat.status, 200, "{}", String::from_utf8_lossy(&r_feat.body));
    let b_feat = parse_body(&r_feat);
    let names_feat: Vec<&str> = b_feat
        .get("spans")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|s| s.get("name").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(names_feat, vec!["main_u1", "branch_u1"]);

    // HTTP GET /api/v1/branches/main/spans must enforce full RLS too.
    let r_main = handle_request(
        &db,
        &http_req(
            "GET",
            "/api/v1/branches/main/spans",
            "",
            vec![("authorization", "Bearer r-u1-key")],
            "",
        ),
    );
    assert_eq!(r_main.status, 200);
    let b_main = parse_body(&r_main);
    let names_main: Vec<&str> = b_main
        .get("spans")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|s| s.get("name").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(names_main, vec!["main_u1"]);

    // HTTP GET /api/v1/branches/feat_rls/traces/{tid} on a u2-only trace yields 0 visible spans.
    let tid_u2_only = TraceId([0xA3; 16]).to_hex();
    let r_tr = handle_request(
        &db,
        &http_req(
            "GET",
            &format!("/api/v1/branches/feat_rls/traces/{tid_u2_only}"),
            "",
            vec![("authorization", "Bearer r-u1-key")],
            "",
        ),
    );
    assert_eq!(r_tr.status, 200);
    assert_eq!(parse_body(&r_tr).get("span_count").and_then(|v| v.as_i64()), Some(0));

    // Role without SELECT on spans must fail closed on branch reads.
    let r_denied = handle_request(
        &db,
        &http_req(
            "GET",
            "/api/v1/branches/feat_rls/spans",
            "",
            vec![("authorization", "Bearer r-nospans-key")],
            "",
        ),
    );
    assert_eq!(r_denied.status, 403);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_merge_branch_default_tenant_delete_preserves_other_tenant_under_rls() {
    let dir = tmp_dir("br_default_rls_del");
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-def-rls".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ROLE other_writer WRITE API_KEY 'ow-key'").unwrap();
    db.query("GRANT ALL ON spans TO other_writer").unwrap();
    db.query("CREATE POLICY ow_pol ON spans FOR other_writer USING (tenant_id = 'other_prod')")
        .unwrap();
    db.query("CREATE ROLE other_reader API_KEY 'or-key'").unwrap();
    db.query("GRANT SELECT ON spans TO other_reader").unwrap();
    db.query("CREATE POLICY or_pol ON spans FOR other_reader USING (tenant_id = 'other_prod')")
        .unwrap();

    let shared_tid = TraceId([0xB7; 16]);
    let shared_sid = SpanId([0x17; 8]);
    let mut other_attrs = BTreeMap::new();
    other_attrs.insert("tenant_id".into(), JsonValue::String("other_prod".into()));
    let other_sp = Span {
        trace_id: shared_tid,
        span_id: shared_sid,
        name: "other_keep".into(),
        start_ns: 1_700_410_000_000_000_000,
        end_ns: 1_700_410_000_001_000_000,
        attributes: other_attrs,
        ..Span::default()
    };
    db.ingest_spans_lww_as_role(vec![other_sp], Some("other_writer"))
        .unwrap();

    // Also ingest a default-tenant span using the exact same (trace_id, span_id).
    let default_sp = Span {
        trace_id: shared_tid,
        span_id: shared_sid,
        name: "default_drop".into(),
        start_ns: 1_700_410_000_000_000_000,
        end_ns: 1_700_410_000_001_000_000,
        ..Span::default()
    };
    db.ingest_spans(vec![default_sp]).unwrap();

    db.create_branch("def_del_branch", Some("main"), "default", "default tenant rls merge delete test")
        .unwrap();
    db.branches
        .delete_span_in_branch_for_trace(
            "def_del_branch",
            "default",
            &shared_tid.to_hex(),
            &shared_sid.to_hex(),
        )
        .unwrap();
    let rep = db
        .merge_branch(
            "def_del_branch",
            "main",
            "default",
            MergeConflictPolicy::SourceWins,
        )
        .unwrap();
    assert_eq!(rep.tombstones_merged, 1);

    let other_res = db
        .query_as_role("SELECT name FROM spans", Some("other_reader"))
        .unwrap();
    assert_eq!(other_res.rows.len(), 1);
    assert_eq!(other_res.rows[0][0].as_str(), Some("other_keep"));

    // Verify default_drop was deleted while other_keep remains across flush & reopen.
    let all_main = db
        .query("SELECT COUNT(*) FROM spans WHERE name = 'default_drop'")
        .unwrap();
    assert_eq!(all_main.rows[0][0].as_i64(), Some(0));

    db.flush().unwrap();
    drop(db);
    let mut cfg2 = DbConfig::new(&dir);
    cfg2.api_keys = vec!["admin-def-rls".into()];
    let db2 = TrajectDb::open(cfg2).unwrap();
    let other_after = db2
        .query_as_role("SELECT name FROM spans", Some("other_reader"))
        .unwrap();
    assert_eq!(other_after.rows.len(), 1);
    assert_eq!(other_after.rows[0][0].as_str(), Some("other_keep"));

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_scheduler_seen_cache_cap_eviction_and_watermark_pruning() {
    use trajectdb::storage::iceberg::{IcebergRefreshScheduler, ICEBERG_SEEN_CACHE_CAP};

    let dir = tmp_dir("iceberg_cap_prune");
    let _ = fs::remove_dir_all(&dir);

    // 1. Direct scheduler cap: exact cap persists cleanly, and exceeding cap fails closed (zero FIFO eviction).
    let cap_dir = dir.join("cap_only");
    fs::create_dir_all(&cap_dir).unwrap();
    let scheduler = IcebergRefreshScheduler::open(&cap_dir).unwrap();
    let s_cap = IcebergRefreshSchedule::new(
        "cap-sched",
        "spans",
        cap_dir.join("out").to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        60,
    )
    .unwrap();
    scheduler.upsert(s_cap).unwrap();

    let fps: Vec<[u8; 16]> = (0..=ICEBERG_SEEN_CACHE_CAP)
        .map(|i| {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            b
        })
        .collect();
    let saved = scheduler
        .finish_tick_success(
            "cap-sched",
            ICEBERG_SEEN_CACHE_CAP,
            None,
            fps[..ICEBERG_SEEN_CACHE_CAP].to_vec(),
            100,
        )
        .unwrap();
    assert_eq!(saved.tracked_rows, ICEBERG_SEEN_CACHE_CAP);

    let over =
        scheduler.finish_tick_success("cap-sched", 1, None, vec![fps[ICEBERG_SEEN_CACHE_CAP]], 200);
    assert!(
        matches!(over, Err(trajectdb::DbError::ResourceExhausted(_))),
        "exceeding ICEBERG_SEEN_CACHE_CAP must fail closed instead of FIFO-evicting: {over:?}"
    );
    assert_eq!(
        scheduler.get("cap-sched").unwrap().tracked_rows,
        ICEBERG_SEEN_CACHE_CAP
    );

    let sidecar = fs::read_dir(&cap_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("iceberg_seen_") && n.ends_with(".bin"))
        })
        .expect("expected iceberg_seen sidecar file");
    let sidecar_len = fs::metadata(&sidecar).unwrap().len() as usize;
    assert_eq!(sidecar_len, 4 + ICEBERG_SEEN_CACHE_CAP * 16);
    drop(scheduler);

    // Reopen scheduler and verify tracked_rows stays capped at ICEBERG_SEEN_CACHE_CAP.
    let reopened = IcebergRefreshScheduler::open(&cap_dir).unwrap();
    let listed = reopened.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].tracked_rows, ICEBERG_SEEN_CACHE_CAP);
    drop(reopened);

    // 2. End-to-end DB watermark pruning on plain `FROM spans` incremental schedule.
    let db_dir = dir.join("db_prune");
    let lake_dir = dir.join("lake_prune");
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    let mut sched = IcebergRefreshSchedule::new(
        "prune-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id, name FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    let mk = |idx: u8| Span {
        trace_id: TraceId([idx; 16]),
        span_id: SpanId([idx; 8]),
        name: format!("prune_{idx}"),
        start_ns: 1_700_420_000_000_000_000 + u64::from(idx),
        end_ns: 1_700_420_000_000_001_000 + u64::from(idx),
        ..Span::default()
    };
    db.ingest_spans((1..=10).map(mk).collect()).unwrap();

    // Pre-flush: spans are in memtable, so fingerprints must be tracked.
    let t1 = db.run_iceberg_refresh_schedule_now("prune-sched").unwrap();
    assert_eq!(t1.last_rows_exported, 10);
    assert_eq!(t1.tracked_rows, 10);

    // Flush spans to columnar segments with LSNs <= watermark_lsn, then tick again:
    // flushed fingerprints at or below watermark_lsn must be pruned without losing dedup.
    db.flush().unwrap();
    let t2 = db.run_iceberg_refresh_schedule_now("prune-sched").unwrap();
    assert_eq!(t2.last_rows_exported, 0);
    assert_eq!(t2.tracked_rows, 0, "flushed fingerprints below watermark must be pruned");

    db.ingest_spans((11..=13).map(mk).collect()).unwrap();
    let t3 = db.run_iceberg_refresh_schedule_now("prune-sched").unwrap();
    assert_eq!(t3.last_rows_exported, 3);
    assert_eq!(t3.total_rows_exported, 13);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_plain_refresh_after_compact_does_not_reexport() {
    let dir = tmp_dir("iceberg_compact_barrier");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_compact");

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut sched = IcebergRefreshSchedule::new(
        "compact-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id, name FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    let mk = |idx: u8| Span {
        trace_id: TraceId([idx; 16]),
        span_id: SpanId([idx; 8]),
        name: format!("compact_span_{idx}"),
        start_ns: 1_700_430_000_000_000_000 + u64::from(idx),
        end_ns: 1_700_430_000_000_001_000 + u64::from(idx),
        ..Span::default()
    };

    // 1. Ingest 10 spans, flush, and run tick -> 10 exported, 0 cached.
    db.ingest_spans((1..=10).map(mk).collect()).unwrap();
    db.flush().unwrap();
    let t1 = db
        .run_iceberg_refresh_schedule_now("compact-sched")
        .unwrap();
    assert_eq!(t1.last_rows_exported, 10);
    assert_eq!(t1.tracked_rows, 0);

    // 2. Ingest 3 more spans, flush, and compact -> exported 3 only (total 13), never re-exporting the 10!
    db.ingest_spans((11..=13).map(mk).collect()).unwrap();
    db.flush().unwrap();
    let _ = db.compact().unwrap();
    let t2 = db
        .run_iceberg_refresh_schedule_now("compact-sched")
        .unwrap();
    assert_eq!(
        t2.last_rows_exported, 3,
        "compaction between ticks must not cause already-exported segments to be rescanned"
    );
    assert_eq!(t2.total_rows_exported, 13);

    // 3. Running vacuum + another tick must export 0 rows.
    let _ = db.vacuum().unwrap();
    let t3 = db
        .run_iceberg_refresh_schedule_now("compact-sched")
        .unwrap();
    assert_eq!(t3.last_rows_exported, 0);
    assert_eq!(t3.total_rows_exported, 13);

    let meta_path = lake_dir.join("metadata").join("v1.metadata.json");
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(
        all_rows.len(),
        13,
        "lake table must contain exactly 13 unique rows"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_nonplain_refresh_over_cap_fails_closed_without_reexport() {
    use trajectdb::storage::iceberg::ICEBERG_SEEN_CACHE_CAP;

    let dir = tmp_dir("iceberg_nonplain_cap");
    let _ = fs::remove_dir_all(&dir);
    let lake_exact = dir.join("exports").join("lake_nonplain_exact");
    let lake_over = dir.join("exports").join("lake_nonplain_over");

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mk = |idx: usize| -> Span {
        let mut tid = [0u8; 16];
        tid[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&(idx as u64 + 1).to_be_bytes());
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("distinct_span_{idx}"),
            start_ns: 1_700_440_000_000_000_000 + (idx as u64),
            end_ns: 1_700_440_000_000_001_000 + (idx as u64),
            ..Span::default()
        }
    };

    // Ingest ICEBERG_SEEN_CACHE_CAP spans and run a DISTINCT incremental schedule at exact cap.
    for start in (0..ICEBERG_SEEN_CACHE_CAP).step_by(16_384) {
        let end = (start + 16_384).min(ICEBERG_SEEN_CACHE_CAP);
        db.ingest_spans((start..end).map(&mk).collect()).unwrap();
    }
    db.flush().unwrap();

    let mut exact_sched = IcebergRefreshSchedule::new(
        "nonplain-exact",
        "spans",
        lake_exact.to_string_lossy().as_ref(),
        false,
        "SELECT DISTINCT trace_id, span_id, name FROM spans",
        3600,
    )
    .unwrap();
    exact_sched.incremental = true;
    db.add_iceberg_refresh_schedule(exact_sched).unwrap();

    let s1 = db
        .run_iceberg_refresh_schedule_now("nonplain-exact")
        .unwrap();
    assert_eq!(s1.last_rows_exported, ICEBERG_SEEN_CACHE_CAP);
    assert_eq!(s1.tracked_rows, ICEBERG_SEEN_CACHE_CAP);

    // Ingest 1 more span (exceeding ICEBERG_SEEN_CACHE_CAP): next tick must fail closed cleanly,
    // never FIFO-evicting and re-exporting cached rows!
    db.ingest_spans(vec![mk(ICEBERG_SEEN_CACHE_CAP)]).unwrap();
    db.flush().unwrap();
    let s2 = db.run_iceberg_refresh_schedule_now("nonplain-exact");
    assert!(
        matches!(s2, Err(trajectdb::DbError::ResourceExhausted(_))),
        "non-plain incremental tick over cap must fail closed: {s2:?}"
    );
    let stored = db
        .list_iceberg_refresh_schedules()
        .into_iter()
        .find(|s| s.schedule_id == "nonplain-exact")
        .unwrap();
    assert_eq!(stored.total_rows_exported, ICEBERG_SEEN_CACHE_CAP as u64);
    assert!(stored.last_error.is_some());

    let meta_path = lake_exact.join("metadata").join("v1.metadata.json");
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_exact, None, None).unwrap();
    assert_eq!(all_rows.len(), ICEBERG_SEEN_CACHE_CAP);

    // A brand-new non-plain schedule over > cap rows must fail closed on tick 1 with 0 exports.
    let mut over_sched = IcebergRefreshSchedule::new(
        "nonplain-over",
        "spans",
        lake_over.to_string_lossy().as_ref(),
        false,
        "SELECT DISTINCT trace_id, span_id, name FROM spans",
        3600,
    )
    .unwrap();
    over_sched.incremental = true;
    db.add_iceberg_refresh_schedule(over_sched).unwrap();
    let over_res = db.run_iceberg_refresh_schedule_now("nonplain-over");
    assert!(matches!(
        over_res,
        Err(trajectdb::DbError::ResourceExhausted(_))
    ));
    assert!(!lake_over.join("metadata").join("v1.metadata.json").exists());

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_upsert_query_change_resets_watermark_and_cache() {
    let dir = tmp_dir("iceberg_upsert_reset");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_upsert");

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mk = |idx: u8| Span {
        trace_id: TraceId([idx; 16]),
        span_id: SpanId([idx; 8]),
        name: format!("upsert_{idx}"),
        start_ns: 1_700_450_000_000_000_000 + u64::from(idx),
        end_ns: 1_700_450_000_000_001_000 + u64::from(idx),
        ..Span::default()
    };
    db.ingest_spans((1..=4).map(mk).collect()).unwrap();

    let mut s1 = IcebergRefreshSchedule::new(
        "upsert-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id FROM spans",
        3600,
    )
    .unwrap();
    s1.incremental = true;
    db.add_iceberg_refresh_schedule(s1).unwrap();
    let t1 = db.run_iceberg_refresh_schedule_now("upsert-sched").unwrap();
    assert_eq!(t1.last_rows_exported, 4);
    assert!(t1.watermark_lsn > 0);
    assert_eq!(t1.tracked_rows, 4);

    // Updating query must clear stale watermark and seen fingerprints so filtered matching spans re-export cleanly.
    let mut s2 = IcebergRefreshSchedule::new(
        "upsert-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id FROM spans WHERE name = 'upsert_1' OR name = 'upsert_2'",
        3600,
    )
    .unwrap();
    s2.incremental = true;
    let updated = db.add_iceberg_refresh_schedule(s2).unwrap();
    assert_eq!(updated.watermark_lsn, 0);
    assert_eq!(updated.tracked_rows, 0);
    let t2 = db.run_iceberg_refresh_schedule_now("upsert-sched").unwrap();
    assert_eq!(t2.last_rows_exported, 2);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_iceberg_plain_refresh_unflushed_rows_not_reexported_after_next_flush() {
    let dir = tmp_dir("iceberg_unflushed_next_flush");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_unflushed");

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mk = |idx: u64| {
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&idx.to_be_bytes());
        let sid = (idx + 1).to_be_bytes();
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("unf_{idx}"),
            start_ns: 1_700_500_000_000_000_000 + idx,
            end_ns: 1_700_500_000_000_001_000 + idx,
            ..Span::default()
        }
    };

    db.ingest_spans((1..=10).map(&mk).collect()).unwrap();
    db.flush().unwrap();
    db.ingest_spans((11..=12).map(&mk).collect()).unwrap();

    let mut sched = IcebergRefreshSchedule::new(
        "unflushed-plain",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id, name FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    let t1 = db.run_iceberg_refresh_schedule_now("unflushed-plain").unwrap();
    assert_eq!(t1.last_rows_exported, 12);
    assert_eq!(t1.tracked_rows, 2);

    db.ingest_spans((13..=15).map(&mk).collect()).unwrap();
    db.flush().unwrap();

    let t2 = db.run_iceberg_refresh_schedule_now("unflushed-plain").unwrap();
    assert_eq!(t2.last_rows_exported, 3);
    assert_eq!(t2.total_rows_exported, 15);
    assert_eq!(t2.tracked_rows, 0);

    let meta_path = lake_dir.join("metadata").join("v2.metadata.json");
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(all_rows.len(), 15);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_plain_refresh_steady_ingest_with_unflushed_and_concurrent_writers() {
    let dir = tmp_dir("iceberg_steady_concurrent");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_steady");

    let mut cfg = DbConfig::new(&dir);
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    let db = TrajectDb::open(cfg).unwrap();
    let mk = |idx: u64| {
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&idx.to_be_bytes());
        let sid = (idx + 1).to_be_bytes();
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("steady_{idx}"),
            start_ns: 1_700_510_000_000_000_000 + idx,
            end_ns: 1_700_510_000_000_001_000 + idx,
            ..Span::default()
        }
    };

    let mut sched = IcebergRefreshSchedule::new(
        "steady-plain",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    for round in 0..9u64 {
        let base = round * 10_001;
        db.ingest_spans((base..base + 10_000).map(&mk).collect())
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![mk(base + 10_000)]).unwrap();
        let st = db.run_iceberg_refresh_schedule_now("steady-plain").unwrap();
        assert_eq!(st.last_rows_exported, 10_001, "round {round}");
        assert_eq!(st.tracked_rows, 1, "round {round} tracked_rows bounded");
    }

    let final_st = db
        .list_iceberg_refresh_schedules()
        .into_iter()
        .find(|s| s.schedule_id == "steady-plain")
        .unwrap();
    assert_eq!(final_st.total_rows_exported, 90_009);
    assert!(final_st.last_error.is_none());

    let meta_path = lake_dir.join("metadata").join("v9.metadata.json");
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(all_rows.len(), 90_009);
    let unique_sids: HashSet<String> = all_rows
        .iter()
        .filter_map(|r| r.get("span_id").and_then(|v| v.as_str()).map(ToString::to_string))
        .collect();
    assert_eq!(unique_sids.len(), 90_009);
    drop(db);

    // Concurrent background ingest thread with auto-flush running alongside repeated schedule ticks.
    let dir2 = tmp_dir("iceberg_concurrent_thread");
    let _ = fs::remove_dir_all(&dir2);
    let lake2 = dir2.join("exports").join("lake_conc");
    let mut cfg2 = DbConfig::new(&dir2);
    cfg2.span_memtable_flush_rows = 1_024;
    let db2 = TrajectDb::open(cfg2).unwrap();
    let mut sched2 = IcebergRefreshSchedule::new(
        "conc-plain",
        "spans",
        lake2.to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        3600,
    )
    .unwrap();
    sched2.incremental = true;
    db2.add_iceberg_refresh_schedule(sched2).unwrap();

    let writer_done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for batch in 0..100u64 {
                let start = batch * 150;
                db2.ingest_spans((start..start + 150).map(&mk).collect())
                    .unwrap();
                thread::sleep(Duration::from_millis(1));
            }
            writer_done.store(true, std::sync::atomic::Ordering::Release);
        });
        while !writer_done.load(std::sync::atomic::Ordering::Acquire) {
            let st = db2.run_iceberg_refresh_schedule_now("conc-plain").unwrap();
            assert!(st.last_error.is_none());
            thread::sleep(Duration::from_millis(2));
        }
    });
    let settled = db2.run_iceberg_refresh_schedule_now("conc-plain").unwrap();
    assert_eq!(settled.total_rows_exported, 15_000);
    assert!(settled.last_error.is_none());

    let ver_hint = fs::read_to_string(lake2.join("metadata").join("version-hint.text")).unwrap();
    let ver = ver_hint.trim();
    let meta2 = lake2.join("metadata").join(format!("v{ver}.metadata.json"));
    let loc2 = json::parse(&fs::read_to_string(&meta2).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, rows2) = read_iceberg_table_to_rows(&loc2, &lake2, None, None).unwrap();
    assert_eq!(rows2.len(), 15_000);
    let unique_sids2: HashSet<String> = rows2
        .iter()
        .filter_map(|r| r.get("span_id").and_then(|v| v.as_str()).map(ToString::to_string))
        .collect();
    assert_eq!(unique_sids2.len(), 15_000);

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn test_iceberg_concurrent_schedule_runs_do_not_duplicate_or_conflict() {
    let dir = tmp_dir("iceberg_concurrent_runs");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_race");

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mk = |idx: u64| {
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&idx.to_be_bytes());
        let sid = (idx + 1).to_be_bytes();
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("race_{idx}"),
            start_ns: 1_700_520_000_000_000_000 + idx,
            end_ns: 1_700_520_000_000_001_000 + idx,
            ..Span::default()
        }
    };

    let mut sched = IcebergRefreshSchedule::new(
        "race-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    for round in 0..5u64 {
        let base = round * 20_000;
        db.ingest_spans((base..base + 20_000).map(&mk).collect())
            .unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let h1 = scope.spawn(|| {
                barrier.wait();
                db.run_iceberg_refresh_schedule_now("race-sched").unwrap()
            });
            let h2 = scope.spawn(|| {
                barrier.wait();
                db.run_iceberg_refresh_schedule_now("race-sched").unwrap()
            });
            let r1 = h1.join().unwrap();
            let r2 = h2.join().unwrap();
            assert_eq!(
                r1.last_rows_exported + r2.last_rows_exported,
                20_000,
                "round {round}: concurrent runs must export exactly once"
            );
        });
    }

    let stored = db
        .list_iceberg_refresh_schedules()
        .into_iter()
        .find(|s| s.schedule_id == "race-sched")
        .unwrap();
    assert_eq!(stored.total_rows_exported, 100_000);
    assert!(stored.last_error.is_none());

    let ver_hint = fs::read_to_string(lake_dir.join("metadata").join("version-hint.text")).unwrap();
    let ver = ver_hint.trim();
    let meta_path = lake_dir.join("metadata").join(format!("v{ver}.metadata.json"));
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(all_rows.len(), 100_000);
    let unique_sids: HashSet<String> = all_rows
        .iter()
        .filter_map(|r| r.get("span_id").and_then(|v| v.as_str()).map(ToString::to_string))
        .collect();
    assert_eq!(unique_sids.len(), 100_000);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_iceberg_plain_refresh_over_cap_backlog_with_nonempty_memtable() {
    use trajectdb::storage::iceberg::ICEBERG_SEEN_CACHE_CAP;

    let dir = tmp_dir("iceberg_over_cap_nonempty_mem");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_over_cap");

    let mut cfg = DbConfig::new(&dir);
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    let db = TrajectDb::open(cfg).unwrap();

    let mk = |idx: u64| {
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&idx.to_be_bytes());
        let sid = (idx + 1).to_be_bytes();
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("backlog_{idx}"),
            start_ns: 1_700_530_000_000_000_000 + idx,
            end_ns: 1_700_530_000_000_001_000 + idx,
            ..Span::default()
        }
    };

    let mut sched = IcebergRefreshSchedule::new(
        "backlog-plain",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    // Initial flushed backlog strictly larger than ICEBERG_SEEN_CACHE_CAP (65,536),
    // while keeping 1 unflushed span in the memtable on every tick.
    let initial_flushed = (ICEBERG_SEEN_CACHE_CAP as u64) + 4_464; // 70,000
    for start in (0..initial_flushed).step_by(20_000) {
        let end = (start + 20_000).min(initial_flushed);
        db.ingest_spans((start..end).map(&mk).collect()).unwrap();
    }
    db.flush().unwrap();
    db.ingest_spans(vec![mk(initial_flushed)]).unwrap();

    let t0 = db.run_iceberg_refresh_schedule_now("backlog-plain").unwrap();
    assert_eq!(t0.last_rows_exported, (initial_flushed + 1) as usize);
    assert_eq!(t0.tracked_rows, 1);
    assert!(t0.last_error.is_none());

    let mut next_idx = initial_flushed + 1;
    for round in 0..5u64 {
        db.ingest_spans((next_idx..next_idx + 10_000).map(&mk).collect())
            .unwrap();
        next_idx += 10_000;
        db.flush().unwrap();
        db.ingest_spans(vec![mk(next_idx)]).unwrap();
        next_idx += 1;

        let st = db.run_iceberg_refresh_schedule_now("backlog-plain").unwrap();
        assert_eq!(st.last_rows_exported, 10_001, "round {round}");
        assert_eq!(st.tracked_rows, 1, "round {round} tracked_rows");
        assert!(st.last_error.is_none(), "round {round} last_error");
    }

    db.flush().unwrap();
    let settled = db.run_iceberg_refresh_schedule_now("backlog-plain").unwrap();
    assert_eq!(settled.last_rows_exported, 0);
    assert_eq!(settled.tracked_rows, 0);
    assert_eq!(settled.total_rows_exported, next_idx);

    let ver_hint = fs::read_to_string(lake_dir.join("metadata").join("version-hint.text")).unwrap();
    let ver = ver_hint.trim();
    let meta_path = lake_dir.join("metadata").join(format!("v{ver}.metadata.json"));
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(all_rows.len(), next_idx as usize);
    let unique_sids: HashSet<String> = all_rows
        .iter()
        .filter_map(|r| r.get("span_id").and_then(|v| v.as_str()).map(ToString::to_string))
        .collect();
    assert_eq!(unique_sids.len(), next_idx as usize);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_iceberg_plain_refresh_writer_flusher_compactor_race_zero_duplicates() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    let dir = tmp_dir("iceberg_flush_compact_race");
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("exports").join("lake_race_compact");

    let mut cfg = DbConfig::new(&dir);
    cfg.span_memtable_flush_rows = 512;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    let mk = |idx: u64| {
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&idx.to_be_bytes());
        let sid = (idx + 1).to_be_bytes();
        Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("race_fc_{idx}"),
            start_ns: 1_700_540_000_000_000_000 + idx,
            end_ns: 1_700_540_000_000_001_000 + idx,
            ..Span::default()
        }
    };

    let mut sched = IcebergRefreshSchedule::new(
        "race-fc-sched",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        3600,
    )
    .unwrap();
    sched.incremental = true;
    db.add_iceberg_refresh_schedule(sched).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let next_id = Arc::new(AtomicU64::new(0));
    let committed_total = Arc::new(AtomicU64::new(0));
    let flushes_done = Arc::new(AtomicU64::new(0));
    let compactions_done = Arc::new(AtomicU64::new(0));
    let ticks_exported = Arc::new(AtomicU64::new(0));
    let deadline = Instant::now() + Duration::from_secs(4);

    thread::scope(|scope| {
        for w in 0..4u64 {
            let db_w = Arc::clone(&db);
            let stop_w = Arc::clone(&stop);
            let next_w = Arc::clone(&next_id);
            let committed_w = Arc::clone(&committed_total);
            scope.spawn(move || {
                let mut iter = 0u64;
                while !stop_w.load(Ordering::Relaxed) && Instant::now() < deadline {
                    let count = 1 + ((w + iter) % 32);
                    let base = next_w.fetch_add(count, Ordering::Relaxed);
                    let batch: Vec<Span> = (base..base + count).map(&mk).collect();
                    db_w.ingest_spans(batch).unwrap();
                    committed_w.fetch_add(count, Ordering::Relaxed);
                    iter += 1;
                    thread::sleep(Duration::from_millis(1 + (iter % 3)));
                }
            });
        }

        let db_f = Arc::clone(&db);
        let stop_f = Arc::clone(&stop);
        let flushes_f = Arc::clone(&flushes_done);
        scope.spawn(move || {
            let mut iter = 0u64;
            while !stop_f.load(Ordering::Relaxed) && Instant::now() < deadline {
                if db_f.flush().is_ok() {
                    flushes_f.fetch_add(1, Ordering::Relaxed);
                }
                iter += 1;
                thread::sleep(Duration::from_millis(1 + (iter % 5)));
            }
        });

        let db_c = Arc::clone(&db);
        let stop_c = Arc::clone(&stop);
        let compacts_c = Arc::clone(&compactions_done);
        scope.spawn(move || {
            while !stop_c.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((segs, _)) = db_c.compact()
                    && segs > 0
                {
                    compacts_c.fetch_add(1, Ordering::Relaxed);
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        for _ in 0..2 {
            let db_t = Arc::clone(&db);
            let stop_t = Arc::clone(&stop);
            let ticks_t = Arc::clone(&ticks_exported);
            scope.spawn(move || {
                while !stop_t.load(Ordering::Relaxed) && Instant::now() < deadline {
                    let st = db_t.run_iceberg_refresh_schedule_now("race-fc-sched").unwrap();
                    if st.last_rows_exported > 0 {
                        ticks_t.fetch_add(1, Ordering::Relaxed);
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });
        }

        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::Release);
    });

    db.flush().unwrap();
    for _ in 0..3 {
        db.run_iceberg_refresh_schedule_now("race-fc-sched").unwrap();
    }

    let expected = committed_total.load(Ordering::Acquire) as usize;
    assert!(expected > 500, "expected substantial ingested spans, got {expected}");
    assert!(
        flushes_done.load(Ordering::Acquire) > 5,
        "expected concurrent flushes during race test"
    );
    assert!(
        compactions_done.load(Ordering::Acquire) > 0,
        "expected concurrent compactions to merge segments during race test"
    );
    assert!(
        ticks_exported.load(Ordering::Acquire) > 5,
        "expected multiple exporting refresh ticks during race test"
    );

    let stored = db
        .list_iceberg_refresh_schedules()
        .into_iter()
        .find(|s| s.schedule_id == "race-fc-sched")
        .unwrap();
    assert_eq!(stored.total_rows_exported, expected as u64);
    assert!(stored.last_error.is_none());

    let ver_hint = fs::read_to_string(lake_dir.join("metadata").join("version-hint.text")).unwrap();
    let ver = ver_hint.trim();
    let meta_path = lake_dir.join("metadata").join(format!("v{ver}.metadata.json"));
    let table_loc = json::parse(&fs::read_to_string(&meta_path).unwrap())
        .unwrap()
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let (_, all_rows) = read_iceberg_table_to_rows(&table_loc, &lake_dir, None, None).unwrap();
    assert_eq!(
        all_rows.len(),
        expected,
        "lake row count must match committed spans with zero duplicates or losses"
    );
    let unique_sids: HashSet<String> = all_rows
        .iter()
        .filter_map(|r| r.get("span_id").and_then(|v| v.as_str()).map(ToString::to_string))
        .collect();
    assert_eq!(unique_sids.len(), expected, "zero duplicate span_ids in lake");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_branch_writes_reject_reserved_cdc_blob_prefix() {
    let dir = tmp_dir("br_reserved_cdc_prefix");
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin-cdc-br-key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ROLE role_b WRITE API_KEY 'role-b-cdc-key'").unwrap();
    db.query("GRANT ALL ON spans TO role_b").unwrap();
    db.query("CREATE POLICY pol_b ON spans FOR role_b USING (project_id = 'B')").unwrap();
    let role_b_hdr = ("authorization", "Bearer role-b-cdc-key");

    let blob = db
        .put_blob_fastcdc(b"stored attribute text payload for branch prefix check")
        .unwrap();
    let hash_hex = blob.blob_hash.to_hex();
    let cdc_str = format!("__tdb_cdc__:{hash_hex}");
    let cdc_json = format!("__tdb_cdc_json__:{hash_hex}");

    let cr = handle_request(
        &db,
        &http_req("POST", "/api/v1/branches", "", vec![role_b_hdr], r#"{"name":"exp"}"#),
    );
    assert_eq!(cr.status, 201, "create branch failed: {}", String::from_utf8_lossy(&cr.body));

    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let span_json = |val: &str| {
        format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"x","start_ns":1760000000000000000,"attributes":{{"project_id":"B","x":"{val}"}}}}"#
        )
    };
    let span_str = span_json(&cdc_str);
    let span_json_pref = span_json(&cdc_json);
    let otlp_body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid}","spanId":"{sid}","name":"x","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{{"key":"project_id","value":{{"stringValue":"B"}}}},{{"key":"x","value":{{"stringValue":"{cdc_str}"}}}}]}}]}}]}}]}}"#
    );

    // REST /api/v1/branches/<name>/spans (both reserved prefixes)
    for (label, body) in [
        ("REST branch str prefix", span_str.as_str()),
        ("REST branch json prefix", span_json_pref.as_str()),
    ] {
        let r = handle_request(
            &db,
            &http_req("POST", "/api/v1/branches/exp/spans", "", vec![role_b_hdr], body),
        );
        assert_eq!(r.status, 400, "{label}: expected 400, got {} ({})", r.status, String::from_utf8_lossy(&r.body));
    }

    // ?branch= query parameter on /api/v1/spans and /api/v1/spans/batch
    for path in ["/api/v1/spans", "/api/v1/spans/batch"] {
        let r = handle_request(
            &db,
            &http_req("POST", path, "branch=exp", vec![role_b_hdr], &span_str),
        );
        assert_eq!(r.status, 400, "{path} ?branch=: expected 400, got {} ({})", r.status, String::from_utf8_lossy(&r.body));
    }

    // X-TrajectDB-Branch header on /api/v1/spans and /api/v1/spans/batch
    for path in ["/api/v1/spans", "/api/v1/spans/batch"] {
        let r = handle_request(
            &db,
            &http_req(
                "POST",
                path,
                "",
                vec![role_b_hdr, ("x-trajectdb-branch", "exp")],
                &span_str,
            ),
        );
        assert_eq!(r.status, 400, "{path} header: expected 400, got {} ({})", r.status, String::from_utf8_lossy(&r.body));
    }

    // JSON body branch field on /api/v1/spans
    let body_branch = format!(r#"{{"branch":"exp","spans":[{span_str}]}}"#);
    let r = handle_request(
        &db,
        &http_req("POST", "/api/v1/spans", "", vec![role_b_hdr], &body_branch),
    );
    assert_eq!(r.status, 400, "body branch: expected 400, got {} ({})", r.status, String::from_utf8_lossy(&r.body));

    // OTLP /v1/traces with ?branch= and with X-TrajectDB-Branch header
    let r_otlp_q = handle_request(
        &db,
        &http_req("POST", "/v1/traces", "branch=exp", vec![role_b_hdr], &otlp_body),
    );
    assert_eq!(r_otlp_q.status, 400, "OTLP ?branch=: expected 400, got {} ({})", r_otlp_q.status, String::from_utf8_lossy(&r_otlp_q.body));

    let r_otlp_h = handle_request(
        &db,
        &http_req(
            "POST",
            "/v1/traces",
            "",
            vec![role_b_hdr, ("x-trajectdb-branch", "exp")],
            &otlp_body,
        ),
    );
    assert_eq!(r_otlp_h.status, 400, "OTLP header: expected 400, got {} ({})", r_otlp_h.status, String::from_utf8_lossy(&r_otlp_h.body));

    // SQL INSERT INTO spans BRANCH 'exp' and SQL via ?branch= / header
    let sql_branch = format!(
        "INSERT INTO spans BRANCH 'exp' (trace_id, span_id, name, start_ns, attributes) VALUES ('{tid}', '{sid}', 'x', 1760000000000000000, map('project_id', 'B', 'x', '{cdc_str}'))"
    );
    let sql_branch_meta = format!(
        r#"INSERT INTO spans BRANCH 'exp' (trace_id, span_id, name, start_ns, metadata) VALUES ('{tid}', '{sid}', 'x', 1760000000000000000, '{{"project_id":"B","x":"{cdc_str}"}}')"#
    );
    let sql_plain = format!(
        "INSERT INTO spans (trace_id, span_id, name, start_ns, attributes) VALUES ('{tid}', '{sid}', 'x', 1760000000000000000, map('project_id', 'B', 'x', '{cdc_str}'))"
    );
    let q_body = |sql: &str| {
        JsonValue::Object(BTreeMap::from([("query".into(), JsonValue::String(sql.into()))]))
            .to_canonical_string()
    };
    let r_sql = handle_request(
        &db,
        &http_req("POST", "/api/v1/query", "", vec![role_b_hdr], &q_body(&sql_branch)),
    );
    assert_eq!(r_sql.status, 400, "SQL BRANCH map: expected 400, got {} ({})", r_sql.status, String::from_utf8_lossy(&r_sql.body));

    let r_sql_meta = handle_request(
        &db,
        &http_req("POST", "/api/v1/query", "", vec![role_b_hdr], &q_body(&sql_branch_meta)),
    );
    assert_eq!(r_sql_meta.status, 400, "SQL BRANCH metadata: expected 400, got {} ({})", r_sql_meta.status, String::from_utf8_lossy(&r_sql_meta.body));

    let r_sql_q = handle_request(
        &db,
        &http_req("POST", "/api/v1/query", "branch=exp", vec![role_b_hdr], &q_body(&sql_plain)),
    );
    assert_eq!(r_sql_q.status, 400, "SQL ?branch=: expected 400, got {} ({})", r_sql_q.status, String::from_utf8_lossy(&r_sql_q.body));

    let r_sql_h = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/query",
            "",
            vec![role_b_hdr, ("x-trajectdb-branch", "exp")],
            &q_body(&sql_plain),
        ),
    );
    assert_eq!(r_sql_h.status, 400, "SQL header: expected 400, got {} ({})", r_sql_h.status, String::from_utf8_lossy(&r_sql_h.body));

    // MCP manage_branch write_spans (spans array + single span) and trajectdb_query_sql -> 200 with isError: true
    let mcp_write_arr = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"manage_branch","arguments":{{"action":"write_spans","branch":"exp","spans":[{span_str}]}}}}}}"#
    );
    let mcp_write_one = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"manage_branch","arguments":{{"action":"write_spans","branch":"exp","span":{span_str}}}}}}}"#
    );
    let mcp_sql = JsonValue::Object(BTreeMap::from([
        ("jsonrpc".into(), JsonValue::String("2.0".into())),
        ("id".into(), JsonValue::Int(3)),
        ("method".into(), JsonValue::String("tools/call".into())),
        (
            "params".into(),
            JsonValue::Object(BTreeMap::from([
                ("name".into(), JsonValue::String("trajectdb_query_sql".into())),
                (
                    "arguments".into(),
                    JsonValue::Object(BTreeMap::from([(
                        "query".into(),
                        JsonValue::String(sql_branch.clone()),
                    )])),
                ),
            ])),
        ),
    ]))
    .to_canonical_string();
    for (label, body) in [
        ("MCP write_spans array", mcp_write_arr.as_str()),
        ("MCP write_spans single", mcp_write_one.as_str()),
        ("MCP trajectdb_query_sql", mcp_sql.as_str()),
    ] {
        let r = handle_request(
            &db,
            &http_req("POST", "/mcp", "", vec![role_b_hdr], body),
        );
        assert_eq!(r.status, 200, "{label}: expected HTTP 200, got {}", r.status);
        let parsed = parse_body(&r);
        assert_eq!(
            parsed
                .get("result")
                .and_then(|res| res.get("isError"))
                .and_then(|v| v.as_bool()),
            Some(true),
            "{label}: expected isError: true, got {}",
            String::from_utf8_lossy(&r.body)
        );
    }

    // Branch must remain completely unchanged.
    let list_before = handle_request(
        &db,
        &http_req("GET", "/api/v1/branches/exp/spans", "", vec![role_b_hdr], ""),
    );
    assert_eq!(list_before.status, 200);
    assert_eq!(
        parse_body(&list_before).get("span_count").and_then(|v| v.as_i64()),
        Some(0),
        "branch must have zero spans after rejected writes"
    );

    // In a transaction, INSERT must fail immediately before staging.
    db.query_as_role("BEGIN", Some("role_b")).unwrap();
    let tx_err = db
        .query_as_role(&sql_branch, Some("role_b"))
        .expect_err("INSERT with reserved prefix must fail inside a transaction");
    assert!(
        matches!(tx_err, trajectdb::error::DbError::InvalidArgument(_)),
        "expected InvalidArgument in transaction, got {tx_err:?}"
    );
    db.query_as_role("ROLLBACK", Some("role_b")).unwrap();

    let list_after_tx = handle_request(
        &db,
        &http_req("GET", "/api/v1/branches/exp/spans", "", vec![role_b_hdr], ""),
    );
    assert_eq!(list_after_tx.status, 200);
    assert_eq!(
        parse_body(&list_after_tx).get("span_count").and_then(|v| v.as_i64()),
        Some(0),
        "branch must remain unchanged after failed transaction INSERT"
    );

    // Reserved prefix inside text (not at the start) must succeed with 201 and remain unchanged.
    let inside_str = format!("literal text {cdc_str} suffix");
    let inside_json = format!("literal text {cdc_json} suffix");
    let ok_body = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"x","start_ns":1760000000000000000,"attributes":{{"project_id":"B","x":"{inside_str}","y":"{inside_json}"}}}}"#
    );
    let r_ok = handle_request(
        &db,
        &http_req("POST", "/api/v1/branches/exp/spans", "", vec![role_b_hdr], &ok_body),
    );
    assert_eq!(r_ok.status, 201, "interior prefix should succeed: {}", String::from_utf8_lossy(&r_ok.body));

    let list_ok = handle_request(
        &db,
        &http_req("GET", "/api/v1/branches/exp/spans", "", vec![role_b_hdr], ""),
    );
    assert_eq!(list_ok.status, 200);
    let list_val = parse_body(&list_ok);
    assert_eq!(list_val.get("span_count").and_then(|v| v.as_i64()), Some(1));
    let stored_attrs = list_val
        .get("spans")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|s| s.get("attributes"))
        .expect("stored span attributes");
    assert_eq!(
        stored_attrs.get("x").and_then(|v| v.as_str()),
        Some(inside_str.as_str())
    );
    assert_eq!(
        stored_attrs.get("y").and_then(|v| v.as_str()),
        Some(inside_json.as_str())
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_branch_overlay_omits_reserved_cdc_prefix_attributes_across_reopen() {
    let dir = tmp_dir("br_overlay_strip_cdc");
    let _ = fs::remove_dir_all(&dir);
    let open_db = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["admin-secret-cdc-ov".into()];
        TrajectDb::open(cfg).unwrap()
    };
    let admin_hdr = ("authorization", "Bearer admin-secret-cdc-ov");

    let db = open_db();
    let known_str_payload = "stored-fastcdc-string-alpha-payload-9999";
    let known_json_marker = "stored-fastcdc-json-alpha-payload-8888";
    let known_json_payload = format!(r#"{{"secret":"{known_json_marker}"}}"#);
    let known_str_hex = db
        .put_blob_fastcdc(known_str_payload.as_bytes())
        .unwrap()
        .blob_hash
        .to_hex();
    let known_json_hex = db
        .put_blob_fastcdc(known_json_payload.as_bytes())
        .unwrap()
        .blob_hash
        .to_hex();
    let unknown_hex = "1".repeat(64);

    // Real long attribute `x` on `main` (>= 2048 bytes so it is offloaded via FastCDC).
    let main_tid = TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
    let main_tid_hex = main_tid.to_hex();
    let main_sid = SpanId::from_hex("00f067aa0ba90201").unwrap();
    let main_sid_hex = main_sid.to_hex();
    let ov_override_sid = SpanId::from_hex("00f067aa0ba90202").unwrap();
    let ov_unknown_str_sid = SpanId::from_hex("00f067aa0ba90203").unwrap();
    let ov_known_json_sid = SpanId::from_hex("00f067aa0ba90204").unwrap();
    let ov_unknown_json_sid = SpanId::from_hex("00f067aa0ba90205").unwrap();
    let base_ns = 1_760_000_000_000_000_000u64;
    let long_main_x = "m".repeat(3000);

    let mut main_span = Span {
        trace_id: main_tid,
        span_id: main_sid,
        name: "main_long_x".into(),
        kind: SpanKind::Llm,
        step_index: 1,
        start_ns: base_ns + 1_000,
        end_ns: base_ns + 2_000,
        status: SpanStatus::Ok,
        output_text: "main_output".into(),
        ..Span::default()
    };
    main_span
        .attributes
        .insert("x".into(), JsonValue::String(long_main_x.clone()));
    main_span
        .attributes
        .insert("keep".into(), JsonValue::String("main_keep".into()));

    let base_to_override = Span {
        trace_id: main_tid,
        span_id: ov_override_sid,
        name: "base_override_orig".into(),
        kind: SpanKind::Llm,
        step_index: 2,
        start_ns: base_ns + 3_000,
        end_ns: base_ns + 4_000,
        status: SpanStatus::Ok,
        output_text: "orig_output".into(),
        ..Span::default()
    };

    db.ingest_spans(vec![main_span, base_to_override]).unwrap();
    db.flush().unwrap();

    db.create_branch("exp", Some("main"), "default", "")
        .unwrap();

    let mk_overlay_span = |sid: SpanId, step: u32, name: &str, out: &str, keep: &str, x_val: String| {
        let mut sp = Span {
            trace_id: main_tid,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            step_index: step,
            start_ns: base_ns + (step as u64) * 10_000,
            end_ns: base_ns + (step as u64) * 10_000 + 500,
            status: SpanStatus::Ok,
            output_text: out.into(),
            ..Span::default()
        };
        sp.attributes.insert("x".into(), JsonValue::String(x_val));
        sp.attributes
            .insert("keep".into(), JsonValue::String(keep.into()));
        sp
    };

    let mut ov_known_str = mk_overlay_span(
        ov_override_sid,
        2,
        "ov_known_str",
        "out_known_str",
        "k1",
        format!("__tdb_cdc__:{known_str_hex}"),
    );
    ov_known_str.attributes.insert(
        "mid".into(),
        JsonValue::String("inline __tdb_cdc__:not_a_prefix".into()),
    );
    let ov_unknown_str = mk_overlay_span(
        ov_unknown_str_sid,
        3,
        "ov_unknown_str",
        "out_unknown_str",
        "k2",
        format!("__tdb_cdc__:{unknown_hex}"),
    );
    let ov_known_json = mk_overlay_span(
        ov_known_json_sid,
        4,
        "ov_known_json",
        "out_known_json",
        "k3",
        format!("__tdb_cdc_json__:{known_json_hex}"),
    );
    let ov_unknown_json = mk_overlay_span(
        ov_unknown_json_sid,
        5,
        "ov_unknown_json",
        "out_unknown_json",
        "k4",
        format!("__tdb_cdc_json__:{unknown_hex}"),
    );

    db.branches
        .write_spans_to_branch(
            "exp",
            "default",
            vec![ov_known_str, ov_unknown_str, ov_known_json, ov_unknown_json],
        )
        .unwrap();

    let expected_overlays = [
        (ov_override_sid.to_hex(), "ov_known_str", "out_known_str", "k1"),
        (
            ov_unknown_str_sid.to_hex(),
            "ov_unknown_str",
            "out_unknown_str",
            "k2",
        ),
        (
            ov_known_json_sid.to_hex(),
            "ov_known_json",
            "out_known_json",
            "k3",
        ),
        (
            ov_unknown_json_sid.to_hex(),
            "ov_unknown_json",
            "out_unknown_json",
            "k4",
        ),
    ];

    let assert_span_array = |spans_arr: &[JsonValue], label: &str| {
        assert_eq!(spans_arr.len(), 5, "{label}: expected 1 main + 4 overlay spans");

        let main_obj = spans_arr
            .iter()
            .find(|s| s.get("span_id").and_then(JsonValue::as_str) == Some(main_sid_hex.as_str()))
            .unwrap_or_else(|| panic!("{label}: missing main base span"));
        assert_eq!(
            main_obj
                .get("attributes")
                .and_then(|a| a.get("x"))
                .and_then(JsonValue::as_str),
            Some(long_main_x.as_str()),
            "{label}: real long x on main must remain intact in branch view"
        );
        assert_eq!(
            main_obj
                .get("attributes")
                .and_then(|a| a.get("keep"))
                .and_then(JsonValue::as_str),
            Some("main_keep"),
            "{label}: main keep attribute"
        );

        for (sid_hex, exp_name, exp_out, exp_keep) in &expected_overlays {
            let sp = spans_arr
                .iter()
                .find(|s| s.get("span_id").and_then(JsonValue::as_str) == Some(sid_hex.as_str()))
                .unwrap_or_else(|| panic!("{label}: missing overlay span {exp_name}"));
            assert_eq!(sp.get("name").and_then(JsonValue::as_str), Some(*exp_name), "{label}: {exp_name} name");
            assert_eq!(
                sp.get("output_text").and_then(JsonValue::as_str),
                Some(*exp_out),
                "{label}: {exp_name} output_text"
            );
            let attrs = sp
                .get("attributes")
                .and_then(JsonValue::as_object)
                .unwrap_or_else(|| panic!("{label}: {exp_name} missing attributes"));
            assert!(
                !attrs.contains_key("x"),
                "{label}: {exp_name} must omit reserved-prefix attribute x, got {attrs:?}"
            );
            assert_eq!(
                attrs.get("keep").and_then(JsonValue::as_str),
                Some(*exp_keep),
                "{label}: {exp_name} must retain other attributes"
            );
            if *exp_name == "ov_known_str" {
                assert_eq!(
                    attrs.get("mid").and_then(JsonValue::as_str),
                    Some("inline __tdb_cdc__:not_a_prefix"),
                    "{label}: mid-string attribute must remain intact"
                );
            }
        }
    };

    let assert_all_read_paths = |db: &TrajectDb, phase: &str| {
        // 1. REST: GET /api/v1/branches/exp/spans
        let rest_resp = handle_request(
            db,
            &http_req("GET", "/api/v1/branches/exp/spans", "", vec![admin_hdr], ""),
        );
        assert_eq!(
            rest_resp.status,
            200,
            "{phase} REST branch spans failed: {}",
            String::from_utf8_lossy(&rest_resp.body)
        );
        let rest_raw = String::from_utf8_lossy(&rest_resp.body);
        assert!(!rest_raw.contains(known_str_payload), "{phase} REST returned blob string");
        assert!(!rest_raw.contains(known_json_marker), "{phase} REST returned blob json");
        assert!(!rest_raw.contains(&unknown_hex), "{phase} REST returned unknown hash");
        let rest_json = parse_body(&rest_resp);
        let rest_spans = rest_json.get("spans").and_then(JsonValue::as_array).unwrap();
        assert_span_array(rest_spans, &format!("{phase} REST"));

        // 2. MCP: manage_branch action=spans
        let mcp_resp = handle_request(
            db,
            &http_req(
                "POST",
                "/mcp",
                "",
                vec![admin_hdr],
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"manage_branch","arguments":{"action":"spans","branch":"exp"}}}"#,
            ),
        );
        assert_eq!(
            mcp_resp.status,
            200,
            "{phase} MCP manage_branch spans HTTP status: {}",
            String::from_utf8_lossy(&mcp_resp.body)
        );
        let mcp_raw = String::from_utf8_lossy(&mcp_resp.body);
        assert!(!mcp_raw.contains(r#""isError":true"#), "{phase} MCP error: {mcp_raw}");
        assert!(!mcp_raw.contains(known_str_payload), "{phase} MCP returned blob string");
        assert!(!mcp_raw.contains(known_json_marker), "{phase} MCP returned blob json");
        assert!(!mcp_raw.contains(&unknown_hex), "{phase} MCP returned unknown hash");
        let mcp_env = parse_body(&mcp_resp);
        let mcp_text = mcp_env
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("text"))
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("{phase} MCP missing text payload: {mcp_raw}"));
        let mcp_payload = json::parse(mcp_text).unwrap();
        let mcp_spans = mcp_payload.get("spans").and_then(JsonValue::as_array).unwrap();
        assert_span_array(mcp_spans, &format!("{phase} MCP"));

        // 3. SQL: SELECT * FROM spans BRANCH 'exp'
        let sql_resp = handle_request(
            db,
            &http_req(
                "POST",
                "/api/v1/query",
                "",
                vec![admin_hdr],
                r#"{"query":"SELECT * FROM spans BRANCH 'exp'"}"#,
            ),
        );
        assert_eq!(
            sql_resp.status,
            200,
            "{phase} SQL BRANCH query failed: {}",
            String::from_utf8_lossy(&sql_resp.body)
        );
        let sql_raw = String::from_utf8_lossy(&sql_resp.body);
        assert!(!sql_raw.contains(known_str_payload), "{phase} SQL returned blob string");
        assert!(!sql_raw.contains(known_json_marker), "{phase} SQL returned blob json");
        assert!(!sql_raw.contains(&unknown_hex), "{phase} SQL returned unknown hash");
        let sql_json = parse_body(&sql_resp);
        let rows = sql_json.get("rows").and_then(JsonValue::as_array).unwrap();
        assert_eq!(rows.len(), 5, "{phase} SQL expected 5 rows");

        let find_row = |sid: &str| {
            rows.iter()
                .find(|r| r.get("span_id").and_then(JsonValue::as_str) == Some(sid))
                .and_then(JsonValue::as_object)
                .unwrap_or_else(|| panic!("{phase} SQL missing span_id {sid} in {rows:?}"))
        };
        let parse_attrs = |cell: &JsonValue| -> BTreeMap<String, JsonValue> {
            match cell {
                JsonValue::Object(m) => m.clone(),
                JsonValue::String(s) => json::parse(s)
                    .unwrap()
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                other => panic!("{phase} SQL unexpected attributes cell: {other:?}"),
            }
        };

        let main_row = find_row(&main_sid_hex);
        let main_attrs = parse_attrs(main_row.get("attributes").unwrap());
        assert_eq!(
            main_attrs.get("x").and_then(JsonValue::as_str),
            Some(long_main_x.as_str()),
            "{phase} SQL: real long x on main must remain intact"
        );
        for (sid_hex, exp_name, _exp_out, exp_keep) in &expected_overlays {
            let row = find_row(sid_hex);
            assert_eq!(
                row.get("name").and_then(JsonValue::as_str),
                Some(*exp_name),
                "{phase} SQL {exp_name} name"
            );
            let attrs = parse_attrs(row.get("attributes").unwrap());
            assert!(
                !attrs.contains_key("x"),
                "{phase} SQL {exp_name} must omit attribute x, got {attrs:?}"
            );
            assert_eq!(
                attrs.get("keep").and_then(JsonValue::as_str),
                Some(*exp_keep),
                "{phase} SQL {exp_name} keep"
            );
            if *exp_name == "ov_known_str" {
                assert_eq!(
                    attrs.get("mid").and_then(JsonValue::as_str),
                    Some("inline __tdb_cdc__:not_a_prefix"),
                    "{phase} SQL: mid-string attribute must remain intact"
                );
            }
        }

        // Also verify output_text explicitly via SQL projection.
        let sql_out_res = db
            .query("SELECT span_id, output_text FROM spans BRANCH 'exp'")
            .unwrap();
        for (sid_hex, exp_name, exp_out, _) in &expected_overlays {
            let row = sql_out_res
                .rows
                .iter()
                .find(|r| r[0].as_str() == Some(sid_hex.as_str()))
                .unwrap_or_else(|| panic!("{phase} SQL output_text missing {exp_name}"));
            assert_eq!(
                row[1].as_str(),
                Some(*exp_out),
                "{phase} SQL {exp_name} output_text"
            );
        }

        let cnt_res = db
            .query("SELECT count() FROM spans BRANCH 'exp' WHERE attributes.x LIKE '%alpha%'")
            .unwrap();
        assert_eq!(cnt_res.rows[0][0].as_i64(), Some(0), "{phase} SQL LIKE count must be 0");
    };

    assert_all_read_paths(&db, "before_reopen");
    drop(db);

    let db = open_db();
    assert_all_read_paths(&db, "after_reopen");

    // Merging the branch with stored reserved-prefix attributes into main returns 400.
    let merge_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/branches/merge",
            "",
            vec![admin_hdr],
            r#"{"source":"exp","target":"main","policy":"source_wins"}"#,
        ),
    );
    assert_eq!(
        merge_resp.status,
        400,
        "merging branch with reserved prefix attributes into main must return 400, got {}: {}",
        merge_resp.status,
        String::from_utf8_lossy(&merge_resp.body)
    );

    // Real long `x` on `main` remains intact after the refused merge and after another reopen.
    let assert_main_intact = |db: &TrajectDb, phase: &str| {
        let main_rest = handle_request(
            db,
            &http_req(
                "GET",
                &format!("/api/v1/traces/{main_tid_hex}/spans"),
                "",
                vec![admin_hdr],
                "",
            ),
        );
        assert_eq!(main_rest.status, 200, "{phase} main trace spans");
        let main_arr = parse_body(&main_rest);
        let arr = main_arr.as_array().unwrap();
        let main_sp = arr
            .iter()
            .find(|s| s.get("span_id").and_then(JsonValue::as_str) == Some(main_sid_hex.as_str()))
            .unwrap();
        assert_eq!(
            main_sp
                .get("attributes")
                .and_then(|a| a.get("x"))
                .and_then(JsonValue::as_str),
            Some(long_main_x.as_str()),
            "{phase}: long x on main must remain intact"
        );
        assert!(
            arr.iter()
                .all(|s| s.get("name").and_then(JsonValue::as_str) != Some("ov_unknown_str")),
            "{phase}: refused merge must not write overlay spans to main"
        );
    };

    assert_main_intact(&db, "after_refused_merge");
    drop(db);
    let db = open_db();
    assert_main_intact(&db, "after_final_reopen");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_http_shards_sql_insert_spans_respects_request_branch() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use trajectdb::cluster::coordinator::spawn_coordinator;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::server::http::spawn_server;

    let raw_http_req = |addr: &str,
                        method: &str,
                        path: &str,
                        body: &[u8],
                        extra_headers: &[(&str, &str)]|
     -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect coordinator");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        let mut has_ct = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_ct {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header separator");
        let header_str = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = header_str
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
        (status, resp_body)
    };

    let dir = tmp_dir("coord_http_sql_insert_branch");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let db = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let caddr = coord.addr.to_string();

    // Create branch `exp` on both shards via coordinator.
    let (st, body) = raw_http_req(&caddr, "POST", "/api/v1/branches", br#"{"name":"exp"}"#, &[]);
    assert!(
        (200..300).contains(&st),
        "create branch exp failed ({st}): {body}"
    );
    for (sid, db) in dbs.iter().enumerate() {
        assert!(
            db.branches.get_branch("exp", "default").is_ok(),
            "shard {sid} must have branch exp"
        );
    }

    let main_span_count = |dbs: &[TrajectDb]| -> i64 {
        dbs.iter()
            .map(|db| {
                db.query("SELECT count() FROM spans")
                    .unwrap()
                    .rows[0][0]
                    .as_i64()
                    .unwrap()
            })
            .sum()
    };
    let all_exp_spans = |dbs: &[TrajectDb]| -> Vec<Span> {
        let mut out = Vec::new();
        for db in dbs {
            out.extend(db.list_branch_spans("exp", "default", None).unwrap());
        }
        out
    };
    let all_exp_overlay_names = |dbs: &[TrajectDb]| -> HashSet<String> {
        let mut out = HashSet::new();
        for db in dbs {
            let meta = db.branches.get_branch("exp", "default").unwrap();
            for sp in meta.overlay_spans.values() {
                out.insert(sp.name.clone());
            }
        }
        out
    };
    let post_query = |path: &str, query: &str, body_branch: Option<&str>, headers: &[(&str, &str)]| {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(query.into()));
        if let Some(br) = body_branch {
            m.insert("branch".into(), JsonValue::String(br.into()));
        }
        let payload = JsonValue::Object(m).to_canonical_string();
        raw_http_req(&caddr, "POST", path, payload.as_bytes(), headers)
    };

    let lambda_expr = "arrayStringConcat(arrayMap(x -> upper(x), ['a','b']), '-')";

    // 1. Body `"branch": "exp"`, plain constant values.
    let tid1 = TraceId::new_random().to_hex();
    let sql_body_plain = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid1}', '00000000000000b1', 'body_plain', 'ok_plain')"
    );
    let (st, b) = post_query("/api/v1/query", &sql_body_plain, Some("exp"), &[]);
    assert_eq!(st, 200, "body plain insert failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "body plain must not write to main");
    let exp = all_exp_spans(&dbs);
    assert!(
        exp.iter()
            .any(|s| s.name == "body_plain" && s.output_text == "ok_plain"),
        "body plain missing from exp: {exp:?}"
    );

    // 2. Body `"branch": "exp"`, lambda output_text.
    let tid2 = TraceId::new_random().to_hex();
    let sql_body_lambda = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid2}', '00000000000000b2', 'body_lambda', {lambda_expr})"
    );
    let (st, b) = post_query("/api/v1/query", &sql_body_lambda, Some("exp"), &[]);
    assert_eq!(st, 200, "body lambda insert failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "body lambda must not write to main");
    let exp = all_exp_spans(&dbs);
    assert!(
        exp.iter()
            .any(|s| s.name == "body_lambda" && s.output_text == "A-B"),
        "body lambda missing from exp: {exp:?}"
    );

    // 3. Query param `?branch=exp`, plain constant values.
    let tid3 = TraceId::new_random().to_hex();
    let sql_q_plain = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid3}', '00000000000000b3', 'query_plain', 'ok_q')"
    );
    let (st, b) = post_query("/api/v1/query?branch=exp", &sql_q_plain, None, &[]);
    assert_eq!(st, 200, "query plain insert failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "query plain must not write to main");
    let exp = all_exp_spans(&dbs);
    assert!(
        exp.iter()
            .any(|s| s.name == "query_plain" && s.output_text == "ok_q"),
        "query plain missing from exp: {exp:?}"
    );

    // 4. Query param `?branch=exp`, lambda output_text.
    let tid4 = TraceId::new_random().to_hex();
    let sql_q_lambda = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid4}', '00000000000000b4', 'query_lambda', {lambda_expr})"
    );
    let (st, b) = post_query("/api/v1/query?branch=exp", &sql_q_lambda, None, &[]);
    assert_eq!(st, 200, "query lambda insert failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "query lambda must not write to main");
    let exp = all_exp_spans(&dbs);
    assert!(
        exp.iter()
            .any(|s| s.name == "query_lambda" && s.output_text == "A-B"),
        "query lambda missing from exp: {exp:?}"
    );

    // 5. Header `X-TrajectDB-Branch: exp` control (plain and lambda).
    let tid5 = TraceId::new_random().to_hex();
    let sql_hdr_plain = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid5}', '00000000000000b5', 'hdr_plain', 'ok_h')"
    );
    let (st, b) = post_query(
        "/api/v1/query",
        &sql_hdr_plain,
        None,
        &[("X-TrajectDB-Branch", "exp")],
    );
    assert_eq!(st, 200, "header plain insert failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "header plain must not write to main");
    let tid6 = TraceId::new_random().to_hex();
    let sql_hdr_lambda = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid6}', '00000000000000b6', 'hdr_lambda', {lambda_expr})"
    );
    let (st, b) = post_query(
        "/api/v1/query",
        &sql_hdr_lambda,
        None,
        &[("X-TrajectDB-Branch", "exp")],
    );
    assert_eq!(st, 200, "header lambda insert failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "header lambda must not write to main");
    let exp = all_exp_spans(&dbs);
    assert_eq!(exp.len(), 6, "expected 6 spans on exp: {exp:?}");
    assert!(exp.iter().any(|s| s.name == "hdr_plain" && s.output_text == "ok_h"));
    assert!(exp.iter().any(|s| s.name == "hdr_lambda" && s.output_text == "A-B"));

    // 6. Missing branch `typo`: constant values -> 404 via /api/v1/spans/batch,
    // lambda fallback -> 400 Not found via /api/v1/query; nothing stored on main or exp.
    for (label, path, body_br, expected_status, sql) in [
        (
            "typo_body_plain",
            "/api/v1/query",
            Some("typo"),
            404u16,
            format!(
                "INSERT INTO spans (trace_id, span_id, name) VALUES ('{}', '00000000000000c1', 'typo_bp')",
                TraceId::new_random().to_hex()
            ),
        ),
        (
            "typo_query_plain",
            "/api/v1/query?branch=typo",
            None,
            404u16,
            format!(
                "INSERT INTO spans (trace_id, span_id, name) VALUES ('{}', '00000000000000c2', 'typo_qp')",
                TraceId::new_random().to_hex()
            ),
        ),
        (
            "typo_body_lambda",
            "/api/v1/query",
            Some("typo"),
            400u16,
            format!(
                "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{}', '00000000000000c3', 'typo_bl', {lambda_expr})",
                TraceId::new_random().to_hex()
            ),
        ),
        (
            "typo_query_lambda",
            "/api/v1/query?branch=typo",
            None,
            400u16,
            format!(
                "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{}', '00000000000000c4', 'typo_ql', {lambda_expr})",
                TraceId::new_random().to_hex()
            ),
        ),
    ] {
        let (st, b) = post_query(path, &sql, body_br, &[]);
        assert_eq!(st, expected_status, "{label}: expected {expected_status}, got {st}: {b}");
        assert!(
            b.contains("branch 'typo' not found"),
            "{label}: expected missing-branch error message, got {b}"
        );
        assert_eq!(main_span_count(&dbs), 0, "{label}: nothing stored on main");
        assert_eq!(all_exp_spans(&dbs).len(), 6, "{label}: exp untouched");
    }

    // 7. Controls: no branch, explicit `main` (body, query, header), and `?branch=main` overriding header.
    let exp_overlay_before_main = all_exp_overlay_names(&dbs);
    let main_cases = [
        ("no_branch", "/api/v1/query", None, vec![]),
        ("body_main", "/api/v1/query", Some("main"), vec![]),
        ("query_main", "/api/v1/query?branch=main", None, vec![]),
        (
            "hdr_main",
            "/api/v1/query",
            None,
            vec![("X-TrajectDB-Branch", "main")],
        ),
        (
            "query_main_over_hdr_exp",
            "/api/v1/query?branch=main",
            None,
            vec![("X-TrajectDB-Branch", "exp")],
        ),
        (
            "query_empty_over_hdr_exp",
            "/api/v1/query?branch=",
            None,
            vec![("X-TrajectDB-Branch", "exp")],
        ),
    ];
    for (idx, (label, path, body_br, hdrs)) in main_cases.iter().enumerate() {
        let tid = TraceId::new_random().to_hex();
        let sid = format!("{:016x}", 0xd0 + idx as u64);
        let sql = format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '{sid}', '{label}')"
        );
        let (st, b) = post_query(path, &sql, *body_br, hdrs);
        assert_eq!(st, 200, "{label}: expected 200, got {st}: {b}");
    }
    assert_eq!(
        main_span_count(&dbs),
        main_cases.len() as i64,
        "main controls must land on main"
    );
    assert_eq!(
        all_exp_overlay_names(&dbs),
        exp_overlay_before_main,
        "main controls must not write into exp overlay"
    );

    drop(coord);
    drop(servers);
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_sql_insert_spans_with_dict_get_routes_to_request_branch() {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;
    use std::time::Duration;
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::server::http::spawn_server;

    let raw_http_req = |addr: &str,
                        method: &str,
                        path: &str,
                        body: &[u8],
                        extra_headers: &[(&str, &str)]|
     -> (u16, String) {
        let mut stream = std::net::TcpStream::connect(addr).expect("tcp connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        let mut has_ct = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_ct {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header separator");
        let header_str = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = header_str
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
        (status, resp_body)
    };

    let dir = std::env::temp_dir().join(format!(
        "tdb_coord_dict_insert_branch_{}",
        TraceId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.join(format!("shard_{sid}")));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open shard"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn shard");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }

    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coordinator");
    let caddr = coord.addr.to_string();

    let post_query = |path: &str, query: &str, body_branch: Option<&str>, headers: &[(&str, &str)]| {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(query.into()));
        if let Some(br) = body_branch {
            m.insert("branch".into(), JsonValue::String(br.into()));
        }
        let payload = JsonValue::Object(m).to_canonical_string();
        raw_http_req(&caddr, "POST", path, payload.as_bytes(), headers)
    };
    let main_span_count = |dbs: &[Arc<TrajectDb>]| -> i64 {
        dbs.iter()
            .map(|db| {
                db.query("SELECT count() FROM spans")
                    .unwrap()
                    .rows[0][0]
                    .as_i64()
                    .unwrap()
            })
            .sum()
    };
    let all_exp_spans = |dbs: &[Arc<TrajectDb>]| -> Vec<Span> {
        let mut out = Vec::new();
        for db in dbs {
            let meta = db.branches.get_branch("exp", "default").unwrap();
            out.extend(meta.overlay_spans.values().cloned());
        }
        out
    };

    let (st, b) = post_query(
        "/api/v1/query",
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
        None,
        &[],
    );
    assert_eq!(st, 200, "CREATE DICTIONARY labels failed: {b}");
    let (st, b) = raw_http_req(
        &caddr,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        br#"{"rows":[{"key":"a","value":"good"},{"key":"b","value":"beta"}]}"#,
        &[],
    );
    assert!((200..300).contains(&st), "upsert labels failed ({st}): {b}");

    let (st, b) = raw_http_req(&caddr, "POST", "/api/v1/branches", br#"{"name":"exp"}"#, &[]);
    assert!((200..300).contains(&st), "create branch exp failed ({st}): {b}");

    // 1. Branch in body `"branch": "exp"`.
    let tid1 = TraceId::new_random().to_hex();
    let sql1 = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid1}', '0000000000000d01', 'dict_body', dictGet('labels', 'value', 'a'))"
    );
    let (st, b) = post_query("/api/v1/query", &sql1, Some("exp"), &[]);
    assert_eq!(st, 200, "dict body branch failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "dict body branch must not write to main");
    let exp = all_exp_spans(&dbs);
    assert!(
        exp.iter().any(|s| s.name == "dict_body" && s.output_text == "good"),
        "dict_body missing from exp: {exp:?}"
    );

    // 2. Branch in query string `?branch=exp`.
    let tid2 = TraceId::new_random().to_hex();
    let sql2 = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid2}', '0000000000000d02', 'dict_query', dictGet('labels', 'value', 'b'))"
    );
    let (st, b) = post_query("/api/v1/query?branch=exp", &sql2, None, &[]);
    assert_eq!(st, 200, "dict ?branch=exp failed: {b}");
    assert_eq!(main_span_count(&dbs), 0, "dict ?branch=exp must not write to main");
    let exp = all_exp_spans(&dbs);
    assert_eq!(exp.len(), 2, "expected 2 spans on exp: {exp:?}");
    assert!(
        exp.iter().any(|s| s.name == "dict_query" && s.output_text == "beta"),
        "dict_query missing from exp: {exp:?}"
    );

    // 3. `?branch=main` overrides `X-TrajectDB-Branch: exp` -> lands on main, exp untouched.
    let tid3 = TraceId::new_random().to_hex();
    let sql3 = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid3}', '0000000000000d03', 'dict_main_override', dictGet('labels', 'value', 'a'))"
    );
    let (st, b) = post_query(
        "/api/v1/query?branch=main",
        &sql3,
        None,
        &[("X-TrajectDB-Branch", "exp")],
    );
    assert_eq!(st, 200, "dict ?branch=main with header exp failed: {b}");
    assert_eq!(main_span_count(&dbs), 1, "dict ?branch=main must land on main");
    assert_eq!(all_exp_spans(&dbs).len(), 2, "exp must stay untouched by ?branch=main");
    let main_text: Vec<String> = dbs
        .iter()
        .flat_map(|db| {
            db.query("SELECT output_text FROM spans WHERE name = 'dict_main_override'")
                .unwrap()
                .rows
                .into_iter()
                .filter_map(|r| r[0].as_str().map(str::to_string))
        })
        .collect();
    assert_eq!(main_text, vec!["good".to_string()]);

    // 4. Non-existent branch name (body and ?branch=) -> error, nothing stored.
    for (label, path, body_br) in [
        ("missing_body", "/api/v1/query", Some("no_such_branch")),
        ("missing_query", "/api/v1/query?branch=no_such_branch", None),
    ] {
        let tid = TraceId::new_random().to_hex();
        let sql = format!(
            "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid}', '0000000000000d99', '{label}', dictGet('labels', 'value', 'a'))"
        );
        let (st, b) = post_query(path, &sql, body_br, &[]);
        assert!(
            (st == 400 || st == 404) && b.contains("no_such_branch"),
            "{label}: expected 400/404 naming unknown branch, got {st}: {b}"
        );
        assert_eq!(main_span_count(&dbs), 1, "{label}: main count must stay unchanged");
        assert_eq!(all_exp_spans(&dbs).len(), 2, "{label}: exp count must stay unchanged");
    }

    drop(coord);
    drop(servers);
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}
