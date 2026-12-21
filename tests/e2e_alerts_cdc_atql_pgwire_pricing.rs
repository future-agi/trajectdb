//! End-to-end regression suite covering:
//! 1. Per-model automatic cost estimation rates & snapshot boundary matching
//! 2. Durable continuous-alert `seq_id` monotonicity across clean & crash restarts
//! 3. Outbound CDC sink delivery (Webhook + NATS), stats, DLQ fallback & replay
//! 4. Trace-indexed `DIFF TRAJECTORIES`, project-pruned `ANALYZE KV_CACHE` / `DETECT AGENT_LOOPS`,
//!    and budget-error propagation from `MERKLE_LCA` / `DIVERGENCE_POINT` / `MERKLE_PREFIX_SHARE`
//! 5. PGwire `SHOW TREE`, `SHOW TIMELINE`, `REPLAY`, sibling ATQL row-returning statements & GUC parity
//! 6. PGwire `USE <db>` session database switching across Simple and Extended query protocols

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::pricing::{estimate_cost_usd, lookup_pricing};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::streaming_alerts::{
    AlertCondition, AlertRule, AlertSeverity, AlertSinkConfig, ComparisonOp, StreamingAlertEngine,
    StreamingAlertEngineConfig,
};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::streaming::cdc_sink::{
    CdcOp, CdcRecord, CdcSinkDef, CdcSinkManager, CdcSinkTarget, CdcUnlockedDeliveryOutcome,
};
use trajectdb::streaming::MAX_STREAMING_STATE_FILE_BYTES;
use trajectdb::{DbConfig, TrajectDb};

fn unique_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tdb_prE_{}_{}_{}",
        tag,
        std::process::id(),
        SpanId::new_random().to_hex()
    ))
}

fn http_req(
    db: &TrajectDb,
    method: &str,
    path: &str,
    query: &str,
    headers: HashMap<String, String>,
    body: String,
) -> (u16, String) {
    let resp = handle_request(
        db,
        &HttpRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            headers,
            body: body.into_bytes(),
        },
    );
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

fn post_json(db: &TrajectDb, path: &str, body: String) -> (u16, String) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    http_req(db, "POST", path, "", headers, body)
}

fn get_req(db: &TrajectDb, path: &str, query: &str) -> (u16, String) {
    http_req(db, "GET", path, query, HashMap::new(), String::new())
}

// ============================================================================
// 1. Per-Model Auto Cost Estimation & Boundary Matching
// ============================================================================

#[test]
fn test_model_pricing_per_model_list_rates_and_boundary_matching() {
    // Verify exact per-1M rates (input, cache_read, output) including provider prefixes and dates.
    let expected_rates = [
        ("o3", 2.0, 0.50, 8.0),
        ("openai/o3", 2.0, 0.50, 8.0),
        ("o3-2025-04-16", 2.0, 0.50, 8.0),
        ("claude-opus-4-5", 5.0, 0.50, 25.0),
        ("anthropic/claude-opus-4-5-20251101", 5.0, 0.50, 25.0),
        ("us.anthropic.claude-opus-4-5-20251101-v1:0", 5.0, 0.50, 25.0),
        ("jp.anthropic.claude-opus-4-5-20251101-v1:0", 5.0, 0.50, 25.0),
        ("apac.anthropic.claude-sonnet-4-5-20250929-v1:0", 3.0, 0.30, 15.0),
        ("us-gov.anthropic.claude-3-5-sonnet-20240620-v1:0", 3.0, 0.30, 15.0),
        ("au.anthropic.claude-haiku-4-5-20251001-v1:0", 1.0, 0.10, 5.0),
        ("claude-opus-4-6", 5.0, 0.50, 25.0),
        ("claude-opus-4-1", 15.0, 1.50, 75.0),
        ("claude-opus-4-20250514", 15.0, 1.50, 75.0),
        ("claude-haiku-4-5", 1.0, 0.10, 5.0),
        ("anthropic/claude-haiku-4-5-20251001", 1.0, 0.10, 5.0),
        ("claude-haiku-5-5", 0.10, 0.01, 0.50),
        ("claude-3-5-haiku", 0.80, 0.08, 4.0),
        ("gpt-4.1-mini", 0.40, 0.10, 1.60),
        ("openai/gpt-4.1-mini-2025-04-14", 0.40, 0.10, 1.60),
        ("gpt-4.1", 2.0, 0.50, 8.0),
        ("gpt-5", 1.25, 0.125, 10.0),
        ("openai/gpt-5-2025-08-07", 1.25, 0.125, 10.0),
        ("gpt-5.1", 1.25, 0.125, 10.0),
        ("gpt-5-mini", 0.25, 0.025, 2.0),
        ("gemini-2.5-flash", 0.30, 0.03, 2.50),
        ("google/gemini-2.5-flash", 0.30, 0.03, 2.50),
        ("gemini-2.5-flash-001", 0.30, 0.03, 2.50),
        ("gemini-2.5-flash-preview-05-20", 0.30, 0.03, 2.50),
        ("gpt-4o", 2.50, 1.25, 10.0),
        ("claude-sonnet-4-5", 3.0, 0.30, 15.0),
        // Provider-prefixed open-weight model IDs preserve their family rates.
        ("us.deepseek.r1-v1:0", 0.55, 0.14, 2.19),
        ("deepseek.r1-v1:0", 0.55, 0.14, 2.19),
        ("mistral.mixtral-8x7b-instruct-v0:1", 0.20, 0.10, 0.60),
        ("mistralai/mixtral-8x7b-instruct", 0.20, 0.10, 0.60),
        ("qwen/qwq-32b", 0.20, 0.10, 0.60),
    ];

    for (model, inp, cached, out) in expected_rates {
        let p = lookup_pricing(model).unwrap_or_else(|| panic!("expected pricing for {model}"));
        assert!(
            (p.input_per_million - inp).abs() < 1e-9,
            "{model}: input got {}, expected {inp}",
            p.input_per_million
        );
        assert!(
            (p.cache_read_per_million - cached).abs() < 1e-9,
            "{model}: cache_read got {}, expected {cached}",
            p.cache_read_per_million
        );
        assert!(
            (p.output_per_million - out).abs() < 1e-9,
            "{model}: output got {}, expected {out}",
            p.output_per_million
        );
    }

    // Verify o3 cache-token billing: 100k input (30k cached, 70k uncached) + 20k output = $0.315
    let o3_cached = estimate_cost_usd("o3", 100_000, 20_000, 30_000, 0, 0);
    assert!(
        (o3_cached - 0.315).abs() < 1e-9,
        "o3 cached cost got {o3_cached}, expected 0.315"
    );

    // Unlisted newer versions and tiers must NOT be captured by older family rates.
    for unlisted in [
        "claude-opus-4-7",
        "claude-opus-5",
        "claude-haiku-6-0",
        "gpt-5.9",
        "gpt-5.9-mini",
        "gpt-4o-nano",
        "o3-pro",
        "gemini-3-flash",
    ] {
        assert!(
            lookup_pricing(unlisted).is_none(),
            "unlisted model {unlisted} must return None, not an older family rate"
        );
        assert_eq!(estimate_cost_usd(unlisted, 100_000, 20_000, 0, 0, 0), 0.0);
    }

    // End-to-end OTLP JSON ingest check matching exact vendor list prices.
    let dir = unique_dir("pricing_otlp");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let trace_hex = "11223344556677889900aabbccddeeff";
    let cases = [
        ("o3", 100_000u64, 20_000u64, 0.36f64),
        ("claude-haiku-5-5", 50_000, 20_000, 0.015),
        ("claude-opus-4-5", 100_000, 20_000, 1.0),
        ("claude-opus-4-6", 100_000, 20_000, 1.0),
        ("claude-haiku-4-5", 100_000, 20_000, 0.20),
        ("gpt-5", 100_000, 20_000, 0.325),
        ("gpt-4.1-mini", 100_000, 20_000, 0.072),
        ("gemini-2.5-flash", 100_000, 20_000, 0.08),
        ("gpt-4o", 100_000, 20_000, 0.45),
        ("claude-sonnet-4-5", 100_000, 20_000, 0.60),
        ("claude-opus-4-1", 100_000, 20_000, 3.0),
    ];
    let mut span_json = Vec::new();
    for (idx, (model, tin, tout, _)) in cases.iter().enumerate() {
        span_json.push(format!(
            r#"{{"traceId":"{trace_hex}","spanId":"{:016x}","name":"{model}","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000001000000000","attributes":[{{"key":"gen_ai.request.model","value":{{"stringValue":"{model}"}}}},{{"key":"gen_ai.response.model","value":{{"stringValue":"{model}"}}}},{{"key":"gen_ai.usage.input_tokens","value":{{"intValue":{tin}}}}},{{"key":"gen_ai.usage.output_tokens","value":{{"intValue":{tout}}}}}]}}"#,
            idx + 1
        ));
    }
    let body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{}]}}]}}]}}"#,
        span_json.join(",")
    );
    let (status, reply) = post_json(&db, "/v1/traces", body);
    assert_eq!(status, 200, "OTLP ingest failed: {reply}");

    let qr = db.query("SELECT name, cost_usd FROM spans").unwrap();
    let stored: BTreeMap<String, f64> = qr
        .rows
        .iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_f64().unwrap()))
        .collect();
    for (model, _, _, expected) in cases {
        let got = *stored.get(model).unwrap();
        assert!(
            (got - expected).abs() < 1e-9,
            "stored OTLP cost for {model}: got {got}, expected {expected}"
        );
    }
    // Verify Multi-Raft apply-level gate on both single-span and parallel (>=128 spans)
    // preparation paths: level 1 retains previous level-1 rates, level 2 uses updated rates.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        db.ingest_span(Span {
            trace_id: TraceId::from_hex("22334455667788990011aabbccddeeff").unwrap(),
            span_id: SpanId::from_hex("0000000000000101").unwrap(),
            name: "o3_apply_level_1".into(),
            kind: SpanKind::Llm,
            model: "o3".into(),
            input_tokens: 100_000,
            output_tokens: 20_000,
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_001_000_000_000,
            ..Default::default()
        })
        .unwrap();
        let batch_lvl1: Vec<Span> = (0..150u64)
            .map(|i| Span {
                trace_id: TraceId::from_hex("22334455667788990011aabbccddeef1").unwrap(),
                span_id: SpanId((1_000 + i).to_be_bytes()),
                name: "o3_batch_lvl1".into(),
                kind: SpanKind::Llm,
                model: "o3".into(),
                input_tokens: 100_000,
                output_tokens: 20_000,
                start_ns: 1_760_000_000_000_000_000 + i * 1_000,
                end_ns: 1_760_000_001_000_000_000 + i * 1_000,
                ..Default::default()
            })
            .collect();
        db.ingest_spans(batch_lvl1).unwrap();
    }
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        db.ingest_span(Span {
            trace_id: TraceId::from_hex("22334455667788990011aabbccddeeff").unwrap(),
            span_id: SpanId::from_hex("0000000000000102").unwrap(),
            name: "o3_apply_level_2".into(),
            kind: SpanKind::Llm,
            model: "o3".into(),
            input_tokens: 100_000,
            output_tokens: 20_000,
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_001_000_000_000,
            ..Default::default()
        })
        .unwrap();
        let batch_lvl2: Vec<Span> = (0..150u64)
            .map(|i| Span {
                trace_id: TraceId::from_hex("22334455667788990011aabbccddeef2").unwrap(),
                span_id: SpanId((2_000 + i).to_be_bytes()),
                name: "o3_batch_lvl2".into(),
                kind: SpanKind::Llm,
                model: "o3".into(),
                input_tokens: 100_000,
                output_tokens: 20_000,
                start_ns: 1_760_000_000_000_000_000 + i * 1_000,
                end_ns: 1_760_000_001_000_000_000 + i * 1_000,
                ..Default::default()
            })
            .collect();
        db.ingest_spans(batch_lvl2).unwrap();
    }
    let qr_lvl = db
        .query("SELECT name, cost_usd FROM spans WHERE name IN ('o3_apply_level_1', 'o3_apply_level_2') ORDER BY name")
        .unwrap();
    assert_eq!(qr_lvl.rows.len(), 2);
    assert!(
        (qr_lvl.rows[0][1].as_f64().unwrap() - 1.8).abs() < 1e-9,
        "apply level 1 o3 must preserve previous level-1 rate (1.8), got {:?}",
        qr_lvl.rows[0]
    );
    assert!(
        (qr_lvl.rows[1][1].as_f64().unwrap() - 0.36).abs() < 1e-9,
        "apply level 2 o3 must apply updated per-model rate (0.36), got {:?}",
        qr_lvl.rows[1]
    );
    let qr_b1 = db
        .query("SELECT cost_usd FROM spans WHERE name = 'o3_batch_lvl1'")
        .unwrap();
    assert_eq!(qr_b1.rows.len(), 150);
    assert!(
        qr_b1
            .rows
            .iter()
            .all(|r| (r[0].as_f64().unwrap() - 1.8).abs() < 1e-9),
        "all 150 spans in parallel batch at apply level 1 must use level-1 rate (1.8)"
    );
    let qr_b2 = db
        .query("SELECT cost_usd FROM spans WHERE name = 'o3_batch_lvl2'")
        .unwrap();
    assert_eq!(qr_b2.rows.len(), 150);
    assert!(
        qr_b2
            .rows
            .iter()
            .all(|r| (r[0].as_f64().unwrap() - 0.36).abs() < 1e-9),
        "all 150 spans in parallel batch at apply level 2 must use level-2 rate (0.36)"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// 2. Durable Alert seq_id Monotonicity Across Clean & Crash Restarts
// ============================================================================

fn ingest_breaching_spans(db: &TrajectDb, tenant: &str, count: usize, base_id: u64) {
    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        let idx = base_id + i as u64;
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
        let start_ns = 1_760_000_000_000_000_000 + idx * 10_000_000_000;
        let end_ns = start_ns + 1_500_000_000; // 1500 ms latency
        spans.push(Span {
            trace_id: TraceId(((idx as u128) + 100).to_be_bytes()),
            span_id: SpanId(idx.to_be_bytes()),
            name: format!("slow_call_{idx}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            status: SpanStatus::Ok,
            start_ns,
            end_ns,
            attributes: attrs,
            ..Default::default()
        });
    }
    db.ingest_spans(spans).unwrap();
}

fn assert_all_alert_resume_endpoints(db: &TrajectDb, tenant: &str, cursor: u64, expected_count: usize) -> Vec<u64> {
    // 1) GET /api/v1/alerts/history?tenant_id=A&since_seq=<cursor>
    let (st, body) = get_req(
        db,
        "/api/v1/alerts/history",
        &format!("tenant_id={tenant}&since_seq={cursor}"),
    );
    assert_eq!(st, 200, "history status: {body}");
    let parsed = json::parse(&body).unwrap();
    let events = parsed
        .get("events")
        .and_then(|v| v.as_array())
        .expect("history events array");
    assert_eq!(
        events.len(),
        expected_count,
        "history?since_seq={cursor} returned wrong count: {body}"
    );
    let seqs: Vec<u64> = events
        .iter()
        .map(|e| e.get("seq_id").and_then(|v| v.as_u64()).unwrap())
        .collect();
    assert!(
        seqs.iter().all(|&s| s > cursor),
        "all resumed seq_ids must exceed cursor {cursor}, got {seqs:?}"
    );

    // 2) GET /api/v1/alerts/stream?tenant_id=A&since_seq=<cursor>
    let (st_sse_q, body_sse_q) = get_req(
        db,
        "/api/v1/alerts/stream",
        &format!("tenant_id={tenant}&since_seq={cursor}"),
    );
    assert_eq!(st_sse_q, 200);
    let sse_q_count = body_sse_q.lines().filter(|l| l.starts_with("id: ")).count();
    assert_eq!(
        sse_q_count, expected_count,
        "SSE ?since_seq={cursor} returned {sse_q_count} frames: {body_sse_q}"
    );

    // 3) GET /api/v1/alerts/stream?tenant_id=A with Last-Event-ID: <cursor>
    let mut hdrs = HashMap::new();
    hdrs.insert("last-event-id".into(), cursor.to_string());
    let (st_sse_h, body_sse_h) = http_req(
        db,
        "GET",
        "/api/v1/alerts/stream",
        &format!("tenant_id={tenant}"),
        hdrs,
        String::new(),
    );
    assert_eq!(st_sse_h, 200);
    let sse_h_count = body_sse_h.lines().filter(|l| l.starts_with("id: ")).count();
    assert_eq!(
        sse_h_count, expected_count,
        "SSE Last-Event-ID: {cursor} returned {sse_h_count} frames: {body_sse_h}"
    );

    // 4) MCP manage_continuous_alert {action: "history", tenant_id: "A", since_seq: <cursor>}
    let mcp_body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"manage_continuous_alert","arguments":{{"action":"history","tenant_id":"{tenant}","since_seq":{cursor}}}}}}}"#
    );
    let (st_mcp, body_mcp) = post_json(db, "/mcp", mcp_body);
    assert_eq!(st_mcp, 200, "MCP status: {body_mcp}");
    let mcp_val = json::parse(&body_mcp).unwrap();
    let content_text = mcp_val
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(|t| t.as_str())
        .expect("MCP content text");
    let inner = json::parse(content_text).unwrap();
    let mcp_events = inner
        .get("events")
        .and_then(|v| v.as_array())
        .expect("MCP history events");
    assert_eq!(
        mcp_events.len(),
        expected_count,
        "MCP history since_seq={cursor} returned wrong count: {content_text}"
    );

    seqs
}

#[test]
fn test_alert_seq_id_monotonic_across_clean_and_crash_restart() {
    // Part A: clean restart (SIGTERM / Drop writes `clean:<n>`)
    let dir_clean = unique_dir("alert_seq_clean");
    {
        let db = TrajectDb::open(DbConfig::new(&dir_clean)).unwrap();
        let (st, body) = post_json(
            &db,
            "/api/v1/alerts",
            r#"{"name":"lat","tenant_id":"A","metric":"latency_ms","condition":"GT","threshold":1000}"#.into(),
        );
        assert!(st == 200 || st == 201, "create alert failed: {st} {body}");
        ingest_breaching_spans(&db, "A", 5, 1);
        let seqs = assert_all_alert_resume_endpoints(&db, "A", 0, 5);
        assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
        // Clean drop persists `clean:5`
    }

    let cursor_after_clean = 5u64;
    {
        let db = TrajectDb::open(DbConfig::new(&dir_clean)).unwrap();
        ingest_breaching_spans(&db, "A", 3, 100);
        let seqs = assert_all_alert_resume_endpoints(&db, "A", cursor_after_clean, 3);
        assert_eq!(seqs, vec![6, 7, 8]);
    }
    let _ = std::fs::remove_dir_all(&dir_clean);

    // Part B: simulated unclean crash (`open:<ceiling>` left on disk without Drop)
    let dir_crash = unique_dir("alert_seq_crash");
    {
        let db = TrajectDb::open(DbConfig::new(&dir_crash)).unwrap();
        let (st, body) = post_json(
            &db,
            "/api/v1/alerts",
            r#"{"name":"lat","tenant_id":"A","metric":"latency_ms","condition":"GT","threshold":1000}"#.into(),
        );
        assert!(st == 200 || st == 201, "create alert failed: {st} {body}");
        ingest_breaching_spans(&db, "A", 5, 1);
        let seqs = assert_all_alert_resume_endpoints(&db, "A", 0, 5);
        assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
        // Capture the pre-drop `open:<ceiling>` mark that was durably written on first alert.
        let hwm_path = dir_crash.join("alerts").join(".alert_seq_hwm");
        let open_mark = std::fs::read_to_string(&hwm_path).expect("open hwm must exist on disk");
        assert!(
            open_mark.trim().starts_with("open:"),
            "expected open:<ceiling> mark before shutdown, got {open_mark:?}"
        );
        drop(db);
        // Restore the pre-drop `open:<ceiling>` mark to simulate `kill -9` skipping clean drop.
        std::fs::write(&hwm_path, &open_mark).unwrap();
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir_crash)).unwrap();
        ingest_breaching_spans(&db, "A", 3, 200);
        let seqs = assert_all_alert_resume_endpoints(&db, "A", 5, 3);
        assert!(
            seqs[0] > 1000,
            "post-crash seq_id should start strictly above reserved ceiling, got {seqs:?}"
        );
        assert_eq!(seqs[1], seqs[0] + 1);
        assert_eq!(seqs[2], seqs[0] + 2);
    }
    let _ = std::fs::remove_dir_all(&dir_crash);

    // Part C: StreamingAlertEngineConfig.read_only enforces zero disk writes (catalog, dedup, hwm).
    let dir_ro = unique_dir("alert_ro");
    std::fs::create_dir_all(&dir_ro).unwrap();
    {
        let eng = StreamingAlertEngine::with_config(StreamingAlertEngineConfig {
            data_dir: Some(dir_ro.clone()),
            read_only: true,
            ..StreamingAlertEngineConfig::default()
        })
        .unwrap();
        let rule = AlertRule {
            name: "ro_lat".into(),
            tenant_id: "A".into(),
            metric_name: "latency_ms".into(),
            condition: AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 1000.0,
                consecutive_breaches: 1,
            },
            severity: AlertSeverity::Warning,
            sink: AlertSinkConfig::InMemoryRing,
            cooldown_ms: 0,
            dedup_window_secs: 0,
            enabled: true,
            is_global_superuser: false,
            created_ns: now_unix_nanos(),
        };
        let err = eng
            .add_rule(rule)
            .expect_err("read-only alert engine must refuse catalog persistence");
        assert!(matches!(err, DbError::PermissionDenied(_)));
        eng.checkpoint_lww_dedup().unwrap();
        eng.persist_clean_hwm();
    }
    assert!(
        !dir_ro.join("alerts").exists(),
        "read-only alert engine must not create any files under alerts/"
    );
    let _ = std::fs::remove_dir_all(&dir_ro);
}

// ============================================================================
// 3. Outbound CDC Sinks (Webhook + NATS) Delivery, Stats, Failure & DLQ Replay
// ============================================================================

struct MockWebhookReceiver {
    addr: String,
    fail_mode: Arc<AtomicBool>,
    received_records: Arc<AtomicUsize>,
    received_requests: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockWebhookReceiver {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let fail_mode = Arc::new(AtomicBool::new(false));
        let received_records = Arc::new(AtomicUsize::new(0));
        let received_requests = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let f = fail_mode.clone();
        let recs = received_records.clone();
        let reqs = received_requests.clone();
        let sd = shutdown.clone();
        let handle = thread::spawn(move || {
            while !sd.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdr_str.lines() {
                                            if let Some((k, v)) = line.split_once(':')
                                                && k.trim().eq_ignore_ascii_case("content-length")
                                            {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(he) = header_end
                                        && buf.len() >= he + content_len
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if f.load(Ordering::Acquire) {
                            let _ = stream.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else {
                            if let Some(he) = header_end {
                                let body_slice = &buf[he..(he + content_len).min(buf.len())];
                                if let Ok(s) = std::str::from_utf8(body_slice)
                                    && let Ok(val) = json::parse(s)
                                    && let Some(cnt) = val
                                        .get("record_count")
                                        .and_then(|v| v.as_u64())
                                {
                                    recs.fetch_add(cnt as usize, Ordering::Relaxed);
                                }
                            }
                            reqs.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            );
                        }
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            fail_mode,
            received_records,
            received_requests,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for MockWebhookReceiver {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct MockNatsReceiver {
    addr: String,
    received_records: Arc<AtomicUsize>,
    received_subjects: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockNatsReceiver {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let received_records = Arc::new(AtomicUsize::new(0));
        let received_subjects = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let recs = received_records.clone();
        let subjs = received_subjects.clone();
        let sd = shutdown.clone();
        let handle = thread::spawn(move || {
            while !sd.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut writer = stream.try_clone().unwrap();
                        let _ = writer.write_all(
                            b"INFO {\"server_id\":\"MOCK\",\"version\":\"2.10.0\",\"headers\":true,\"max_payload\":1048576}\r\n",
                        );
                        let _ = writer.flush();
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        while reader.read_line(&mut line).unwrap_or(0) > 0 {
                            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                            if trimmed.starts_with("CONNECT ") {
                                // ignore
                            } else if trimmed == "PING" {
                                let _ = writer.write_all(b"PONG\r\n");
                                let _ = writer.flush();
                            } else if trimmed.starts_with("HPUB ") {
                                // HPUB <subject> [reply-to] <#header-bytes> <#total-bytes>
                                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                                if parts.len() >= 4 {
                                    let subj = parts[1].to_string();
                                    let hdr_len: usize =
                                        parts[parts.len() - 2].parse().unwrap_or(0);
                                    let total_len: usize =
                                        parts[parts.len() - 1].parse().unwrap_or(0);
                                    let mut payload_buf = vec![0u8; total_len + 2];
                                    if reader.read_exact(&mut payload_buf).is_ok() {
                                        let body = &payload_buf[hdr_len..total_len];
                                        if let Ok(s) = std::str::from_utf8(body)
                                            && let Ok(val) = json::parse(s)
                                            && let Some(cnt) = val
                                                .get("record_count")
                                                .and_then(|v| v.as_u64())
                                        {
                                            recs.fetch_add(cnt as usize, Ordering::Relaxed);
                                        }
                                        subjs.lock().unwrap().push(subj);
                                    }
                                }
                            }
                            line.clear();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            received_records,
            received_subjects,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for MockNatsReceiver {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_outbound_cdc_sinks_webhook_nats_delivery_and_dlq_replay() {
    let webhook = MockWebhookReceiver::spawn();
    let nats = MockNatsReceiver::spawn();
    let dir = unique_dir("cdc_sinks_e2e");

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.register_cdc_sink(CdcSinkDef {
            sink_id: "cs_web".into(),
            tenant_id: String::new(),
            target: CdcSinkTarget::Webhook {
                url: format!("http://{}/cdc", webhook.addr),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 2_000,
                max_retries: 1,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            },
            batch_size: 25,
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        db.register_cdc_sink(CdcSinkDef {
            sink_id: "cs_nats".into(),
            tenant_id: String::new(),
            target: CdcSinkTarget::NatsPublish {
                addr: nats.addr.clone(),
                subject: "tdb.cdc.spans".into(),
                jetstream_ack: false,
                auth_token: None,
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 2_000,
                max_retries: 1,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            },
            batch_size: 25,
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let shutdown = Arc::new(AtomicBool::new(false));
        let worker = db.spawn_cdc_sink_worker(shutdown.clone());

        // Ingest 100 spans via HTTP /api/v1/spans/batch (4 batches of 25).
        for b in 0..4u64 {
            let mut batch = Vec::new();
            for i in 0..25u64 {
                let id = b * 25 + i + 1;
                batch.push(format!(
                    r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"cdc_span_{id}","kind":"LLM","model":"gpt-4o","start_ns":{},"end_ns":{}}}"#,
                    id,
                    id,
                    1_760_000_000_000_000_000 + id * 1_000_000,
                    1_760_000_000_000_500_000 + id * 1_000_000,
                ));
            }
            let (st, reply) = post_json(
                &db,
                "/api/v1/spans/batch",
                format!(r#"{{"spans":[{}]}}"#, batch.join(",")),
            );
            assert_eq!(st, 201, "batch ingest failed: {reply}");
        }

        // Wait for background worker delivery to both Webhook and NATS AND stats commit.
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let committed = db
                .cdc_sink_stats()
                .ok()
                .and_then(|s| s.get("delivered_records").and_then(|v| v.as_u64()))
                .unwrap_or(0);
            if webhook.received_records.load(Ordering::Relaxed) >= 100
                && nats.received_records.load(Ordering::Relaxed) >= 100
                && committed >= 200
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            webhook.received_records.load(Ordering::Relaxed),
            100,
            "webhook must receive all 100 ingested records"
        );
        assert!(
            webhook.received_requests.load(Ordering::Relaxed) >= 4,
            "webhook must receive batched HTTP POST requests"
        );
        assert_eq!(
            nats.received_records.load(Ordering::Relaxed),
            100,
            "NATS must receive all 100 ingested records"
        );
        assert!(
            nats.received_subjects
                .lock()
                .unwrap()
                .iter()
                .all(|s| s == "tdb.cdc.spans")
        );

        // Verify stats endpoint counters reflect real deliveries.
        let (st, stats_body) = get_req(&db, "/api/v1/streaming/cdc-sinks/stats", "");
        assert_eq!(st, 200);
        let stats = json::parse(&stats_body).unwrap();
        assert_eq!(
            stats.get("delivered_records").and_then(|v| v.as_u64()),
            Some(200),
            "stats: {stats_body}"
        );
        assert_eq!(
            stats.get("failed_deliveries").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(stats.get("dlq_depth").and_then(|v| v.as_u64()), Some(0));

        // Now force Webhook 503 failure -> failed_deliveries and dlq_depth grow.
        webhook.fail_mode.store(true, Ordering::Release);
        let mut fail_batch = Vec::new();
        for i in 101..=110u64 {
            fail_batch.push(format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"cdc_fail_{i}","kind":"LLM","model":"gpt-4o","start_ns":{},"end_ns":{}}}"#,
                i,
                i,
                1_760_000_000_000_000_000 + i * 1_000_000,
                1_760_000_000_000_500_000 + i * 1_000_000,
            ));
        }
        let (st, reply) = post_json(
            &db,
            "/api/v1/spans/batch",
            format!(r#"{{"spans":[{}]}}"#, fail_batch.join(",")),
        );
        assert_eq!(st, 201, "fail_batch ingest failed: {reply}");

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_dlq = false;
        while Instant::now() < deadline {
            let s = db.cdc_sink_stats().unwrap();
            if s.get("dlq_depth").and_then(|v| v.as_u64()).unwrap_or(0) >= 1
                && s.get("failed_deliveries")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    >= 1
            {
                saw_dlq = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(saw_dlq, "failed webhook batch must increment failed_deliveries and dlq_depth");

        // Recover Webhook and replay DLQ via REST endpoint.
        webhook.fail_mode.store(false, Ordering::Release);
        let (st_rep, body_rep) = post_json(
            &db,
            "/api/v1/streaming/cdc-sinks/cs_web/replay-dlq",
            "{}".into(),
        );
        assert_eq!(st_rep, 200, "replay-dlq failed: {body_rep}");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if webhook.received_records.load(Ordering::Relaxed) >= 110 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(webhook.received_records.load(Ordering::Relaxed), 110);
        assert_eq!(
            db.cdc_sink_stats()
                .unwrap()
                .get("dlq_depth")
                .and_then(|v| v.as_u64()),
            Some(0)
        );

        shutdown.store(true, Ordering::Release);
        db.notify_cdc_sink_worker();
        let _ = worker.join();
    }

    // Reopen on same dir and verify post-restart spans get seq > persisted cursor and deliver.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker = db.spawn_cdc_sink_worker(shutdown.clone());
        let mut post_batch = Vec::new();
        for i in 201..=205u64 {
            post_batch.push(format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"cdc_post_{i}","kind":"LLM","model":"gpt-4o","start_ns":{},"end_ns":{}}}"#,
                i,
                i,
                1_760_000_000_000_000_000 + i * 1_000_000,
                1_760_000_000_000_500_000 + i * 1_000_000,
            ));
        }
        let (st, _) = post_json(
            &db,
            "/api/v1/spans/batch",
            format!(r#"{{"spans":[{}]}}"#, post_batch.join(",")),
        );
        assert_eq!(st, 201);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if webhook.received_records.load(Ordering::Relaxed) >= 115
                && nats.received_records.load(Ordering::Relaxed) >= 115
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(webhook.received_records.load(Ordering::Relaxed), 115);
        assert_eq!(nats.received_records.load(Ordering::Relaxed), 115);

        shutdown.store(true, Ordering::Release);
        db.notify_cdc_sink_worker();
        let _ = worker.join();
    }

    let _ = std::fs::remove_dir_all(&dir);

    // Stateless S3 LWW / dedup enqueue + Multi-Raft replica guard skips outbox.
    let dir_s3 = unique_dir("cdc_sinks_stateless_s3");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("cdc-test", dir_s3.join("cache"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let db_s3 = TrajectDb::open(DbConfig::new(&dir_s3).with_stateless_s3(store, s3_cfg)).unwrap();
    let s3_webhook = MockWebhookReceiver::spawn();
    db_s3
        .register_cdc_sink(CdcSinkDef {
            sink_id: "cs_s3".into(),
            tenant_id: String::new(),
            target: CdcSinkTarget::Webhook {
                url: format!("http://{}/cdc", s3_webhook.addr),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 2_000,
                max_retries: 1,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: true,
            },
            batch_size: 10,
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    let lww_spans: Vec<Span> = (1..=4u64)
        .map(|i| Span {
            trace_id: TraceId((i as u128 + 900).to_be_bytes()),
            span_id: SpanId(i.to_be_bytes()),
            name: format!("s3_lww_{i}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_760_000_000_000_000_000 + i * 1_000_000,
            end_ns: 1_760_000_000_500_000_000 + i * 1_000_000,
            ..Default::default()
        })
        .collect();
    db_s3.ingest_spans_lww(lww_spans).unwrap();
    let summary = db_s3.drain_cdc_sinks_once().unwrap();
    assert_eq!(summary.records_delivered, 4);
    assert_eq!(s3_webhook.received_records.load(Ordering::Relaxed), 4);

    // Multi-Raft replica guard suppresses outbox enqueue so undrained replicas never accumulate memory.
    db_s3.set_multi_raft_replica_guard(true);
    db_s3
        .ingest_spans_lww(vec![Span {
            trace_id: TraceId(9999u128.to_be_bytes()),
            span_id: SpanId(99u64.to_be_bytes()),
            name: "replica_span".into(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_001_000_000_000,
            ..Default::default()
        }])
        .unwrap();
    let replica_summary = db_s3.drain_cdc_sinks_once().unwrap();
    assert_eq!(replica_summary.records_drained, 0);
    drop(db_s3);
    let _ = std::fs::remove_dir_all(&dir_s3);
}

// ============================================================================
// 4. ATQL Scale: Trace-Indexed DIFF, Project-Pruned KV_CACHE/AGENT_LOOPS,
//    and MERKLE_* Budget Error Propagation
// ============================================================================

fn build_trajectory_spans(
    trace_hex: &str,
    project_id: &str,
    diverge_after: usize,
    tag: &str,
) -> Vec<Span> {
    let tid = TraceId::from_hex(trace_hex).unwrap();
    let root_sid = SpanId::from_hex("0000000000000001").unwrap();
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(project_id.into()));

    let mut spans = Vec::with_capacity(11);
    let base_ns = 1_760_100_000_000_000_000u64;
    spans.push(Span {
        trace_id: tid,
        span_id: root_sid,
        name: format!("agent_root_{tag}"),
        kind: SpanKind::Agent,
        status: SpanStatus::Ok,
        start_ns: base_ns,
        end_ns: base_ns + 12_000_000_000,
        attributes: attrs.clone(),
        ..Default::default()
    });

    let mut msgs = vec![ChatMessage::new("system", "You are a helpful coding assistant.")];
    for step in 1..=10u32 {
        let user_text = if (step as usize) <= diverge_after {
            format!("Shared step {step} prompt content")
        } else {
            format!("Divergent step {step} prompt content for {tag}")
        };
        msgs.push(ChatMessage::new("user", user_text));
        let sid = SpanId(((step as u64) + 1).to_be_bytes());
        spans.push(Span {
            trace_id: tid,
            span_id: sid,
            parent_span_id: Some(root_sid),
            name: format!("llm_step_{step}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            status: SpanStatus::Ok,
            step_index: step,
            start_ns: base_ns + (step as u64) * 1_000_000_000,
            end_ns: base_ns + (step as u64) * 1_000_000_000 + 500_000_000,
            input_tokens: (step as u64) * 100,
            output_tokens: 50,
            input_messages: msgs.clone(),
            output_text: format!("Response at step {step} ({tag})"),
            attributes: attrs.clone(),
            ..Default::default()
        });
        let asst_text = if (step as usize) <= diverge_after {
            format!("Shared assistant reply {step}")
        } else {
            format!("Divergent assistant reply {step} for {tag}")
        };
        msgs.push(ChatMessage::new("assistant", asst_text));
    }
    spans
}

#[test]
fn test_atql_diff_kv_cache_loops_and_merkle_budget_errors() {
    let dir = unique_dir("atql_scale");
    let mut cfg = DbConfig::new(&dir);
    // 2 MiB budget: 12,000 filler spans with 600-byte output (~13+ MiB) exceed this budget if full-scanned!
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    let pass_tid = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
    let fail_tid = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";
    db.ingest_spans(build_trajectory_spans(pass_tid, "p", 7, "pass"))
        .unwrap();
    db.ingest_spans(build_trajectory_spans(fail_tid, "p", 7, "fail"))
        .unwrap();
    db.flush().unwrap();

    // Baseline queries before unrelated filler spans.
    let base_diff = db
        .query(&format!("DIFF TRAJECTORIES '{pass_tid}' VS '{fail_tid}'"))
        .unwrap();
    assert_eq!(
        base_diff.columns,
        vec!["op", "step_a", "step_b", "label_a", "label_b", "detail"]
    );
    assert!(
        base_diff.rows.len() >= 11,
        "expected LCS step-by-step rows for 11-span traces, got {}",
        base_diff.rows.len()
    );
    let base_merkle_diff = db
        .query(&format!("DIFF TRAJECTORY '{pass_tid}' AND '{fail_tid}'"))
        .unwrap();
    assert_eq!(base_merkle_diff.rows.len(), 1);
    let base_merkle = db
        .query(&format!(
            "SELECT MERKLE_LCA('{pass_tid}', '{fail_tid}') AS lca, DIVERGENCE_POINT('{pass_tid}', '{fail_tid}') AS dp, MERKLE_PREFIX_SHARE('{pass_tid}', '{fail_tid}') AS ps"
        ))
        .unwrap();
    assert_eq!(base_merkle.rows.len(), 1);
    assert!(base_merkle.rows[0][0].as_str().is_some(), "expected non-null lca");
    assert!(base_merkle.rows[0][1].as_i64().unwrap() > 0);
    assert!(base_merkle.rows[0][2].as_f64().unwrap() > 0.0);

    let base_kv = db
        .query("ANALYZE KV_CACHE WHERE project_id = 'p'")
        .unwrap();
    let base_loops = db
        .query("DETECT AGENT_LOOPS WHERE project_id = 'p'")
        .unwrap();

    // Ingest 12,000 unrelated filler spans in project_id = 'other' (exceeds 2 MiB budget if scanned!).
    let filler_payload = "x".repeat(600);
    let mut filler_attrs = BTreeMap::new();
    filler_attrs.insert("project_id".into(), JsonValue::String("other".into()));
    for chunk in 0..12u64 {
        let mut batch = Vec::with_capacity(1000);
        for i in 0..1000u64 {
            let g = chunk * 1000 + i + 1;
            let tid = TraceId((((g / 100) + 10_000) as u128).to_be_bytes());
            let sid = SpanId(g.to_be_bytes());
            batch.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("filler_{g}"),
                kind: SpanKind::Llm,
                model: "gpt-4o".into(),
                status: SpanStatus::Ok,
                start_ns: 1_760_200_000_000_000_000 + g * 1_000_000,
                end_ns: 1_760_200_000_000_500_000 + g * 1_000_000,
                output_text: filler_payload.clone(),
                attributes: filler_attrs.clone(),
                ..Default::default()
            });
        }
        db.ingest_spans(batch).unwrap();
    }
    db.flush().unwrap();

    // All queries MUST still succeed with identical results under the 2 MiB budget!
    let after_diff = db
        .query(&format!("DIFF TRAJECTORIES '{pass_tid}' VS '{fail_tid}'"))
        .expect("DIFF TRAJECTORIES must use trace-indexed lookups, not full scan");
    assert_eq!(after_diff.rows, base_diff.rows);

    let after_merkle_diff = db
        .query(&format!("DIFF TRAJECTORY '{pass_tid}' AND '{fail_tid}'"))
        .expect("DIFF TRAJECTORY must use trace-indexed lookups, not full scan");
    assert_eq!(after_merkle_diff.rows, base_merkle_diff.rows);

    let after_merkle = db
        .query(&format!(
            "SELECT MERKLE_LCA('{pass_tid}', '{fail_tid}') AS lca, DIVERGENCE_POINT('{pass_tid}', '{fail_tid}') AS dp, MERKLE_PREFIX_SHARE('{pass_tid}', '{fail_tid}') AS ps"
        ))
        .expect("MERKLE_* scalar functions must succeed with trace-indexed lookups");
    assert_eq!(after_merkle.rows, base_merkle.rows);

    let after_kv = db
        .query("ANALYZE KV_CACHE WHERE project_id = 'p'")
        .expect("ANALYZE KV_CACHE WHERE project_id must prune unrelated projects");
    assert_eq!(after_kv.rows, base_kv.rows);

    let after_loops = db
        .query("DETECT AGENT_LOOPS WHERE project_id = 'p'")
        .expect("DETECT AGENT_LOOPS WHERE project_id must prune unrelated projects");
    assert_eq!(after_loops.rows, base_loops.rows);

    drop(db);

    // Budget error propagation: under a tiny 1 KiB budget, MERKLE_* must raise ResourceExhausted (HTTP 429), not 200 NULL!
    let mut tiny_cfg = DbConfig::new(&dir);
    tiny_cfg.max_query_memory_bytes = 1024;
    let tiny_db = TrajectDb::open(tiny_cfg).unwrap();
    let merkle_sql = format!(
        "SELECT MERKLE_LCA('{pass_tid}', '{fail_tid}') AS lca, DIVERGENCE_POINT('{pass_tid}', '{fail_tid}') AS dp, MERKLE_PREFIX_SHARE('{pass_tid}', '{fail_tid}') AS ps"
    );
    let err = tiny_db
        .query(&merkle_sql)
        .expect_err("MERKLE_* must raise ResourceExhausted under 1 KiB budget");
    assert!(
        matches!(err, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err:?}"
    );

    let (http_status, http_body) = post_json(
        &tiny_db,
        "/api/v1/query",
        format!(r#"{{"sql":"{}"}}"#, merkle_sql.replace('"', "\\\"")),
    );
    assert_eq!(
        http_status, 429,
        "HTTP /api/v1/query for MERKLE_* budget exceeded must return 429, got {http_status}: {http_body}"
    );

    drop(tiny_db);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 5 & 6. PGwire Minimal V3 Client + SHOW TREE / SHOW TIMELINE / REPLAY / USE
// ============================================================================

struct PgWireResp {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
    command_tag: Option<String>,
    error: Option<(String, String)>,
}

fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).unwrap();
    stream.flush().unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect(addr: &str, dbname: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut params = Vec::new();
    params.extend_from_slice(&196_608u32.to_be_bytes());
    params.extend_from_slice(b"user\0trajectdb\0database\0");
    params.extend_from_slice(dbname.as_bytes());
    params.extend_from_slice(b"\0\0");
    let mut startup = Vec::with_capacity(4 + params.len());
    startup.extend_from_slice(&((4 + params.len()) as u32).to_be_bytes());
    startup.extend_from_slice(&params);
    stream.write_all(&startup).unwrap();
    stream.flush().unwrap();

    loop {
        let (tag, _) = pg_read_msg(&mut stream);
        if tag == b'Z' {
            break;
        }
    }
    stream
}

fn pg_read_until_ready(stream: &mut TcpStream) -> PgWireResp {
    let mut out = PgWireResp {
        columns: Vec::new(),
        rows: Vec::new(),
        command_tag: None,
        error: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => {
                // RowDescription
                let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2;
                out.columns.clear();
                for _ in 0..ncols {
                    let end = body[pos..].iter().position(|&b| b == 0).unwrap() + pos;
                    let name = String::from_utf8_lossy(&body[pos..end]).to_string();
                    out.columns.push(name);
                    pos = end + 1 + 18; // null + 18 bytes of field metadata
                }
            }
            b'D' => {
                // DataRow
                let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let flen = i32::from_be_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ]);
                    pos += 4;
                    if flen < 0 {
                        row.push(None);
                    } else {
                        let flen = flen as usize;
                        let val = String::from_utf8_lossy(&body[pos..pos + flen]).to_string();
                        row.push(Some(val));
                        pos += flen;
                    }
                }
                out.rows.push(row);
            }
            b'C' => {
                let s = String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body))
                    .to_string();
                out.command_tag = Some(s);
            }
            b'E' => {
                let mut code = String::new();
                let mut msg = String::new();
                let mut pos = 0;
                while pos < body.len() && body[pos] != 0 {
                    let field = body[pos];
                    pos += 1;
                    let end = body[pos..].iter().position(|&b| b == 0).unwrap_or(body.len() - pos)
                        + pos;
                    let val = String::from_utf8_lossy(&body[pos..end]).to_string();
                    match field {
                        b'C' => code = val,
                        b'M' => msg = val,
                        _ => {}
                    }
                    pos = (end + 1).min(body.len());
                }
                out.error = Some((code, msg));
            }
            b'Z' => break,
            _ => {}
        }
    }
    out
}

fn pg_simple_query(stream: &mut TcpStream, sql: &str) -> PgWireResp {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    pg_write_msg(stream, b'Q', &payload);
    pg_read_until_ready(stream)
}

fn pg_extended_query(stream: &mut TcpStream, sql: &str) -> PgWireResp {
    // Parse unnamed statement
    let mut parse = Vec::new();
    parse.push(0); // unnamed stmt
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);

    // Bind unnamed portal
    let mut bind = Vec::new();
    bind.push(0); // portal
    bind.push(0); // stmt
    bind.extend_from_slice(&0u16.to_be_bytes()); // param formats
    bind.extend_from_slice(&0u16.to_be_bytes()); // param values
    bind.extend_from_slice(&0u16.to_be_bytes()); // result formats
    pg_write_msg(stream, b'B', &bind);

    // Describe portal ('P')
    pg_write_msg(stream, b'D', &[b'P', 0]);

    // Execute portal (max_rows = 0)
    pg_write_msg(stream, b'E', &[0, 0, 0, 0, 0]);

    // Sync
    pg_write_msg(stream, b'S', &[]);

    pg_read_until_ready(stream)
}

fn pg_describe_stmt_and_execute(stream: &mut TcpStream, sql: &str) -> PgWireResp {
    // asyncpg / pgjdbc server-prepared sequence: Parse -> Describe('S') -> Bind -> Execute -> Sync
    let mut parse = Vec::new();
    parse.push(0); // unnamed stmt
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);

    // Describe statement ('S') WITHOUT Describe('P')
    pg_write_msg(stream, b'D', &[b'S', 0]);

    let mut bind = Vec::new();
    bind.push(0);
    bind.push(0);
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'B', &bind);

    pg_write_msg(stream, b'E', &[0, 0, 0, 0, 0]);
    pg_write_msg(stream, b'S', &[]);

    pg_read_until_ready(stream)
}

#[test]
fn test_pgwire_show_tree_timeline_replay_and_guc_parity() {
    let dir = unique_dir("pgwire_show_replay");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let trace_hex = "cacacacacacacacacacacacacacaca0b";
    let tid = TraceId::from_hex(trace_hex).unwrap();
    let root_sid = SpanId::from_hex("0000000000000001").unwrap();
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("p".into()));
    let base_ns = 1_760_300_000_000_000_000u64;

    let mut spans = vec![Span {
        trace_id: tid,
        span_id: root_sid,
        name: "agent_root".into(),
        kind: SpanKind::Agent,
        status: SpanStatus::Ok,
        start_ns: base_ns,
        end_ns: base_ns + 5_000_000_000,
        attributes: attrs.clone(),
        ..Default::default()
    }];
    let mut msgs = vec![ChatMessage::new("system", "system prompt")];
    for step in 1..=3u32 {
        msgs.push(ChatMessage::new("user", format!("turn {step}")));
        spans.push(Span {
            trace_id: tid,
            span_id: SpanId(((step as u64) + 1).to_be_bytes()),
            parent_span_id: Some(root_sid),
            name: format!("llm_{step}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            status: SpanStatus::Ok,
            step_index: step,
            start_ns: base_ns + (step as u64) * 1_000_000_000,
            end_ns: base_ns + (step as u64) * 1_000_000_000 + 400_000_000,
            input_tokens: 100,
            output_tokens: 40,
            input_messages: msgs.clone(),
            output_text: format!("answer {step}"),
            attributes: attrs.clone(),
            ..Default::default()
        });
        spans.push(Span {
            trace_id: tid,
            span_id: SpanId(((step as u64) + 10).to_be_bytes()),
            parent_span_id: Some(root_sid),
            name: format!("bash_{step}"),
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            status: SpanStatus::Ok,
            step_index: step,
            start_ns: base_ns + (step as u64) * 1_000_000_000 + 500_000_000,
            end_ns: base_ns + (step as u64) * 1_000_000_000 + 700_000_000,
            attributes: attrs.clone(),
            ..Default::default()
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").unwrap();
    let mut conn = pg_connect(&pg.addr, "trajectdb");

    // Test both Simple Query and Extended Query protocols!
    for mode in ["simple", "extended"] {
        let run = |c: &mut TcpStream, sql: &str| {
            if mode == "simple" {
                pg_simple_query(c, sql)
            } else {
                pg_extended_query(c, sql)
            }
        };

        // 1. SHOW TREE '<id>' matches HTTP /api/v1/query columns & row
        let tree_sql = format!("SHOW TREE '{trace_hex}'");
        let http_tree = db.query(&tree_sql).unwrap();
        let pg_tree = run(&mut conn, &tree_sql);
        assert!(pg_tree.error.is_none(), "{mode} SHOW TREE err: {:?}", pg_tree.error);
        assert_eq!(pg_tree.columns, http_tree.columns, "{mode} SHOW TREE cols");
        assert_eq!(pg_tree.rows.len(), 1, "{mode} SHOW TREE row count");
        assert_eq!(pg_tree.rows[0][0].as_deref(), Some(trace_hex));
        assert_eq!(pg_tree.rows[0][1].as_deref(), Some("7"));

        // 2. SHOW TIMELINE '<id>' matches HTTP /api/v1/query columns & rows
        let tl_sql = format!("SHOW TIMELINE '{trace_hex}'");
        let http_tl = db.query(&tl_sql).unwrap();
        let pg_tl = run(&mut conn, &tl_sql);
        assert!(pg_tl.error.is_none(), "{mode} SHOW TIMELINE err: {:?}", pg_tl.error);
        assert_eq!(pg_tl.columns, http_tl.columns, "{mode} SHOW TIMELINE cols");
        assert_eq!(pg_tl.rows.len(), http_tl.rows.len(), "{mode} SHOW TIMELINE rows");
        assert_eq!(pg_tl.rows.len(), 7);

        // 3. REPLAY '<id>' FROM STEP 2 returns RowDescription + 1 DataRow
        let rep_sql = format!("REPLAY '{trace_hex}' FROM STEP 2");
        let pg_rep = run(&mut conn, &rep_sql);
        assert!(pg_rep.error.is_none(), "{mode} REPLAY err: {:?}", pg_rep.error);
        assert_eq!(
            pg_rep.columns,
            vec![
                "checkpoint_id",
                "step",
                "reconstructed_msgs",
                "remaining_cassettes",
                "fork_trace_id"
            ],
            "{mode} REPLAY columns"
        );
        assert_eq!(pg_rep.rows.len(), 1, "{mode} REPLAY must return 1 row");
        assert_eq!(pg_rep.rows[0][1].as_deref(), Some("2"));

        // 4. SHOW TREE of unknown trace returns error (not an empty string row)
        let pg_missing = run(&mut conn, "SHOW TREE 'ffffffffffffffffffffffffffffffff'");
        assert!(
            pg_missing.error.is_some(),
            "{mode} unknown SHOW TREE must error, got cols={:?} rows={:?}",
            pg_missing.columns,
            pg_missing.rows
        );

        // 5. Real PostgreSQL session parameters keep working
        let pg_ver = run(&mut conn, "SHOW server_version");
        assert!(pg_ver.error.is_none());
        assert_eq!(pg_ver.columns, vec!["server_version"]);
        assert!(
            pg_ver.rows[0][0]
                .as_deref()
                .unwrap_or("")
                .contains("TrajectDB")
        );

        let pg_all = run(&mut conn, "SHOW ALL");
        assert!(pg_all.error.is_none());
        assert_eq!(pg_all.columns, vec!["name", "setting"]);
        assert!(!pg_all.rows.is_empty());

        // 6. Describe('S') + Bind + Execute (asyncpg / pgjdbc sequence, no Describe('P'))
        //    must succeed without SQLSTATE 0A000 for SHOW TREE/TIMELINE/DATABASES, REPLAY,
        //    DESC, and non-described ANALYZE/DETECT statements.
        let ds_tree = pg_describe_stmt_and_execute(&mut conn, &tree_sql);
        assert!(ds_tree.error.is_none(), "Describe('S') SHOW TREE err: {:?}", ds_tree.error);
        assert_eq!(ds_tree.columns, http_tree.columns);
        assert_eq!(ds_tree.rows.len(), 1);

        let ds_tl = pg_describe_stmt_and_execute(&mut conn, &tl_sql);
        assert!(ds_tl.error.is_none(), "Describe('S') SHOW TIMELINE err: {:?}", ds_tl.error);
        assert_eq!(ds_tl.columns, http_tl.columns);
        assert_eq!(ds_tl.rows.len(), 7);

        let ds_rep = pg_describe_stmt_and_execute(&mut conn, &rep_sql);
        assert!(ds_rep.error.is_none(), "Describe('S') REPLAY err: {:?}", ds_rep.error);
        assert_eq!(ds_rep.rows.len(), 1);

        let ds_desc = pg_describe_stmt_and_execute(&mut conn, "DESC spans");
        assert!(ds_desc.error.is_none(), "Describe('S') DESC spans err: {:?}", ds_desc.error);
        assert_eq!(ds_desc.columns, vec!["name", "type"]);

        let ds_tables = pg_describe_stmt_and_execute(&mut conn, "SHOW TABLES");
        assert!(ds_tables.error.is_none(), "Describe('S') SHOW TABLES err: {:?}", ds_tables.error);
        assert_eq!(ds_tables.columns, vec!["table_name", "engine", "description"]);
        assert!(!ds_tables.rows.is_empty());

        let ds_tables_from = pg_describe_stmt_and_execute(&mut conn, "SHOW TABLES FROM default");
        assert!(
            ds_tables_from.error.is_none(),
            "Describe('S') SHOW TABLES FROM default err: {:?}",
            ds_tables_from.error
        );
        assert!(!ds_tables_from.rows.is_empty());

        let ds_kv = pg_describe_stmt_and_execute(&mut conn, "ANALYZE KV_CACHE WHERE project_id = 'p'");
        assert!(ds_kv.error.is_none(), "Describe('S') ANALYZE KV_CACHE err: {:?}", ds_kv.error);

        let ds_loops = pg_describe_stmt_and_execute(&mut conn, "DETECT AGENT_LOOPS WHERE project_id = 'p'");
        assert!(ds_loops.error.is_none(), "Describe('S') DETECT AGENT_LOOPS err: {:?}", ds_loops.error);
    }

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pgwire_use_database_session_switching() {
    let dir = unique_dir("pgwire_use_db");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE DATABASE analytics").unwrap();
    db.query("CREATE TABLE analytics.daily (id UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.ingest_span(Span {
        trace_id: TraceId::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
        span_id: SpanId::from_hex("0000000000000001").unwrap(),
        name: "default_span".into(),
        kind: SpanKind::Llm,
        start_ns: 1_760_400_000_000_000_000,
        end_ns: 1_760_400_001_000_000_000,
        ..Default::default()
    })
    .unwrap();

    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").unwrap();

    for (mode, tbl_name) in [("simple", "pgmade_simple"), ("extended", "pgmade_ext")] {
        let mut conn = pg_connect(&pg.addr, "trajectdb");
        let run = |c: &mut TcpStream, sql: &str| {
            if mode == "simple" {
                pg_simple_query(c, sql)
            } else {
                pg_extended_query(c, sql)
            }
        };

        // 1. Missing database fails with SQLSTATE 3D000 (InvalidCatalogName) and keeps session in default.
        let bad_use = run(&mut conn, "USE no_such_db");
        assert_eq!(
            bad_use.error.as_ref().map(|(c, _)| c.as_str()),
            Some("3D000"),
            "{mode} USE no_such_db must return 3D000, got {:?}",
            bad_use.error
        );
        let before_cur = run(&mut conn, "SELECT currentDatabase()");
        assert_eq!(before_cur.rows[0][0].as_deref(), Some("default"));

        // 2. USE analytics switches session database.
        let ok_use = run(&mut conn, "USE analytics");
        assert!(ok_use.error.is_none(), "{mode} USE analytics err: {:?}", ok_use.error);
        assert_eq!(ok_use.command_tag.as_deref(), Some("USE"));

        let cur_ch = run(&mut conn, "SELECT currentDatabase()");
        assert!(cur_ch.error.is_none());
        assert_eq!(
            cur_ch.rows[0][0].as_deref(),
            Some("analytics"),
            "{mode} currentDatabase() after USE analytics"
        );

        let cur_pg = run(&mut conn, "SELECT current_database()");
        assert!(cur_pg.error.is_none());
        assert_eq!(
            cur_pg.rows[0][0].as_deref(),
            Some("analytics"),
            "{mode} current_database() after USE analytics"
        );

        // 3. Unqualified INSERT and SELECT resolve in analytics.
        let ins = run(&mut conn, "INSERT INTO daily (id) VALUES (2)");
        assert!(ins.error.is_none(), "{mode} unqualified INSERT err: {:?}", ins.error);

        let sel = run(&mut conn, "SELECT count() FROM daily");
        assert!(sel.error.is_none(), "{mode} unqualified SELECT err: {:?}", sel.error);
        assert!(
            sel.rows[0][0]
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                >= 1
        );

        // 4. Unqualified CREATE TABLE lands in analytics.<tbl_name>, NOT default.<tbl_name>.
        let ddl = run(
            &mut conn,
            &format!("CREATE TABLE {tbl_name} (id UInt64) ENGINE = MergeTree ORDER BY id"),
        );
        assert!(ddl.error.is_none(), "{mode} unqualified CREATE TABLE err: {:?}", ddl.error);
        assert!(
            db.query(&format!("SELECT count() FROM analytics.{tbl_name}")).is_ok(),
            "{mode} analytics.{tbl_name} must exist"
        );
        assert!(
            db.query(&format!("SELECT count() FROM default.{tbl_name}")).is_err(),
            "{mode} default.{tbl_name} must NOT exist"
        );

        // 5. Unqualified spans read in analytics returns not found (matching Native TCP & HTTP).
        let spans_in_analytics = run(&mut conn, "SELECT count() FROM spans");
        assert!(
            spans_in_analytics.error.is_some(),
            "{mode} unqualified spans in analytics must fail, got rows={:?}",
            spans_in_analytics.rows
        );

        // 6. USE default switches back so unqualified spans works again, and comment-wrapped USE works too.
        let back = run(&mut conn, "USE default");
        assert!(back.error.is_none(), "{mode} USE default err: {:?}", back.error);
        let cur_back = run(&mut conn, "SELECT currentDatabase()");
        assert_eq!(cur_back.rows[0][0].as_deref(), Some("default"));
        let spans_in_default = run(&mut conn, "SELECT count() FROM spans");
        assert!(spans_in_default.error.is_none());
        assert_eq!(spans_in_default.rows[0][0].as_deref(), Some("1"));

        let commented_use = run(&mut conn, "/* switch */ USE analytics -- note");
        assert!(commented_use.error.is_none(), "{mode} commented USE err: {:?}", commented_use.error);
        let cur_commented = run(&mut conn, "SELECT currentDatabase()");
        assert_eq!(cur_commented.rows[0][0].as_deref(), Some("analytics"));
    }

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cdc_sinks_concurrent_ingest_monotonic_seq_no_drops() {
    let dir = unique_dir("cdc_concurrent_seq");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let webhook = MockWebhookReceiver::spawn();
    db.register_cdc_sink(CdcSinkDef {
        sink_id: "cs_conc".into(),
        tenant_id: String::new(),
        target: CdcSinkTarget::Webhook {
            url: format!("http://{}/cdc", webhook.addr),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 2_000,
            max_retries: 1,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 4,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let shutdown = Arc::new(AtomicBool::new(false));
    let worker = db.spawn_cdc_sink_worker(shutdown.clone());

    let writers = 8usize;
    let batches_per_writer = 5usize;
    let spans_per_batch = 4usize;
    let total_expected = writers * batches_per_writer * spans_per_batch;

    thread::scope(|scope| {
        for w in 0..writers {
            let db_w = db.clone();
            scope.spawn(move || {
                for b in 0..batches_per_writer {
                    let mut batch = Vec::with_capacity(spans_per_batch);
                    for s in 0..spans_per_batch {
                        let id = (w * 1000 + b * 10 + s + 1) as u64;
                        batch.push(Span {
                            trace_id: TraceId((id as u128).to_be_bytes()),
                            span_id: SpanId(id.to_be_bytes()),
                            name: format!("conc_{w}_{b}_{s}"),
                            kind: SpanKind::Llm,
                            model: "gpt-4o".into(),
                            start_ns: 1_760_500_000_000_000_000 + id * 1_000,
                            end_ns: 1_760_500_000_001_000_000 + id * 1_000,
                            ..Default::default()
                        });
                    }
                    db_w.ingest_spans(batch).unwrap();
                }
            });
        }
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let delivered = db
            .cdc_sink_stats()
            .ok()
            .and_then(|s| s.get("delivered_records").and_then(|v| v.as_u64()))
            .unwrap_or(0) as usize;
        if delivered >= total_expected
            && webhook.received_records.load(Ordering::Relaxed) >= total_expected
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        webhook.received_records.load(Ordering::Relaxed),
        total_expected,
        "concurrent writers must deliver all {total_expected} records without out-of-order drops"
    );
    assert_eq!(
        db.cdc_sink_stats()
            .unwrap()
            .get("delivered_records")
            .and_then(|v| v.as_u64()),
        Some(total_expected as u64)
    );

    shutdown.store(true, Ordering::Release);
    db.notify_cdc_sink_worker();
    let _ = worker.join();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cdc_sinks_per_sink_isolation_and_graceful_shutdown_dlq() {
    // Part A: A black-holed/stalled sink must NOT block a healthy sink's consecutive batches
    // or another sink's manual DLQ replay.
    let dir = unique_dir("cdc_per_sink_isolation");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let fast_webhook = MockWebhookReceiver::spawn();

    // Black-hole TCP listener: accepts connections and holds them silent until released.
    let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_addr = slow_listener.local_addr().unwrap().to_string();
    slow_listener.set_nonblocking(true).unwrap();
    let slow_connected = Arc::new(AtomicBool::new(false));
    let slow_stop = Arc::new(AtomicBool::new(false));
    let sc_flag = slow_connected.clone();
    let ss_flag = slow_stop.clone();
    let slow_thread = thread::spawn(move || {
        let mut held = Vec::new();
        while !ss_flag.load(Ordering::Acquire) {
            match slow_listener.accept() {
                Ok((stream, _)) => {
                    sc_flag.store(true, Ordering::Release);
                    held.push(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    db.register_cdc_sink(CdcSinkDef {
        sink_id: "cs_fast".into(),
        tenant_id: String::new(),
        target: CdcSinkTarget::Webhook {
            url: format!("http://{}/fast", fast_webhook.addr),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 1_500,
            max_retries: 0,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 2,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.register_cdc_sink(CdcSinkDef {
        sink_id: "cs_slow".into(),
        tenant_id: String::new(),
        target: CdcSinkTarget::Webhook {
            url: format!("http://{slow_addr}/blackhole"),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 2_500,
            max_retries: 2,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 2,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Seed one DLQ entry on cs_fast before starting the slow sink timeout.
    fast_webhook.fail_mode.store(true, Ordering::Release);
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker = db.spawn_cdc_sink_worker(shutdown.clone());

    db.ingest_spans(vec![
        Span {
            trace_id: TraceId(1u128.to_be_bytes()),
            span_id: SpanId(1u64.to_be_bytes()),
            name: "seed_1".into(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_760_600_000_000_000_000,
            end_ns: 1_760_600_000_001_000_000,
            ..Default::default()
        },
        Span {
            trace_id: TraceId(2u128.to_be_bytes()),
            span_id: SpanId(2u64.to_be_bytes()),
            name: "seed_2".into(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_760_600_000_002_000_000,
            end_ns: 1_760_600_000_003_000_000,
            ..Default::default()
        },
    ])
    .unwrap();

    // Wait until cs_slow is actively connected & stalled AND cs_fast has placed its failed batch in DLQ.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let dlq = db
            .cdc_sink_stats()
            .ok()
            .and_then(|s| s.get("dlq_depth").and_then(|v| v.as_u64()))
            .unwrap_or(0);
        if slow_connected.load(Ordering::Acquire) && dlq >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(slow_connected.load(Ordering::Acquire), "cs_slow must be mid-timeout");

    // While cs_slow is blocked inside its 2.5s timeout:
    // 1) Replaying cs_fast's DLQ must complete immediately (< 1s), unblocked by cs_slow.
    fast_webhook.fail_mode.store(false, Ordering::Release);
    let replay_t0 = Instant::now();
    let (replayed_ok, remaining_failed) = db.replay_cdc_sink_dlq("cs_fast").unwrap();
    let replay_elapsed = replay_t0.elapsed();
    assert_eq!(replayed_ok, 1, "cs_fast DLQ entry must replay immediately");
    assert_eq!(remaining_failed, 0);
    assert!(
        replay_elapsed < Duration::from_secs(1),
        "cs_fast replay-dlq took {replay_elapsed:?}; must not be blocked by cs_slow"
    );

    // 2) Delivering 3 consecutive new batches to cs_fast must complete in < 1s while cs_slow is still stalled.
    let fast_t0 = Instant::now();
    for b in 0..3u64 {
        let batch: Vec<Span> = (0..4u64)
            .map(|i| {
                let id = 100 + b * 10 + i;
                Span {
                    trace_id: TraceId((id as u128).to_be_bytes()),
                    span_id: SpanId(id.to_be_bytes()),
                    name: format!("fast_iso_{id}"),
                    kind: SpanKind::Llm,
                    model: "gpt-4o".into(),
                    start_ns: 1_760_600_000_000_000_000 + id * 1_000,
                    end_ns: 1_760_600_000_001_000_000 + id * 1_000,
                    ..Default::default()
                }
            })
            .collect();
        db.ingest_spans(batch).unwrap();
    }
    let fast_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < fast_deadline {
        if fast_webhook.received_records.load(Ordering::Relaxed) >= 14 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        fast_webhook.received_records.load(Ordering::Relaxed),
        14,
        "healthy cs_fast must deliver all 14 records in {:?} while cs_slow is black-holed",
        fast_t0.elapsed()
    );

    // Part B: Graceful worker shutdown persists ALL remaining queued/unattempted records for
    // cs_slow (2 seed + 12 fast_iso = 14 records total) into the durable DLQ so zero committed
    // spans are lost across clean restart.
    shutdown.store(true, Ordering::Release);
    db.notify_cdc_sink_worker();
    let _ = worker.join();
    slow_stop.store(true, Ordering::Release);
    let _ = slow_thread.join();
    drop(db);

    let reopened = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let stats_after = reopened.cdc_sink_stats().unwrap();
    assert!(
        stats_after
            .get("dlq_depth")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 2,
        "graceful shutdown must persist both cancelled attempt and outbox-flushed batches: {stats_after:?}"
    );
    assert_eq!(
        stats_after.get("dlq_records").and_then(|v| v.as_u64()),
        Some(14),
        "graceful shutdown must persist all 14 undelivered cs_slow records to durable DLQ: {stats_after:?}"
    );
    assert_eq!(
        stats_after
            .get("dlq_evicted_entries")
            .and_then(|v| v.as_u64()),
        Some(0)
    );
    assert_eq!(
        stats_after
            .get("dlq_evicted_records")
            .and_then(|v| v.as_u64()),
        Some(0)
    );
    assert!(
        stats_after
            .get("dlq_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cdc_dlq_entry_and_byte_caps_evict_with_counters_and_reopen_below_limit() {
    let dir = unique_dir("cdc_dlq_caps");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cdc_sinks.tcdc");

    let make_sink = || CdcSinkDef {
        sink_id: "cs_cap".into(),
        tenant_id: String::new(),
        target: CdcSinkTarget::Webhook {
            url: "http://127.0.0.1:9/unused".into(),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 500,
            max_retries: 0,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 1,
        enabled: true,
        created_ns: now_unix_nanos(),
    };
    let make_outcome = |i: u64, payload: &str| {
        let sp = Span {
            trace_id: TraceId((i as u128).to_be_bytes()),
            span_id: SpanId(i.to_be_bytes()),
            name: format!("cap_span_{i}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            output_text: payload.to_string(),
            start_ns: 1_760_700_000_000_000_000 + i * 1_000,
            end_ns: 1_760_700_000_001_000_000 + i * 1_000,
            ..Default::default()
        };
        CdcUnlockedDeliveryOutcome {
            delivery_id: format!("del-cap-{i}"),
            sink_id: "cs_cap".into(),
            tenant_id: String::new(),
            batch_start_seq: i,
            batch_end_seq: i,
            records: vec![CdcRecord::from_span(i, CdcOp::Insert, &sp)],
            delivered: false,
            attempts: 1,
            http_status: Some(503),
            last_error: Some("503".into()),
        }
    };

    // 1. Entry cap (max_dlq_entries = 3, generous byte cap): pushing 5 keeps 3 and evicts 2.
    let mut entry_mgr = CdcSinkManager::new_with_limits(3, 1_000_000);
    entry_mgr.register_sink(make_sink()).unwrap();
    for i in 1..=5u64 {
        let rep = entry_mgr
            .apply_delivery_outcome(make_outcome(i, "short"))
            .unwrap();
        assert!(rep.dlq_enqueued);
    }
    assert_eq!(entry_mgr.dlq().len(), 3, "entry cap must retain 3 entries");
    assert_eq!(entry_mgr.dlq_evicted_entries(), 2);
    assert_eq!(entry_mgr.dlq_evicted_records(), 2);

    // 2. Byte cap (max_dlq_entries = 100, max_dlq_bytes = 2_200): retains >= 1 entry under cap
    //    and evicts older entries with explicit counters.
    let mut mgr = CdcSinkManager::new_with_limits(100, 2_200);
    mgr.register_sink(make_sink()).unwrap();
    let payload = "p".repeat(250);
    for i in 1..=8u64 {
        let rep = mgr
            .apply_delivery_outcome(make_outcome(i, &payload))
            .unwrap();
        assert!(rep.dlq_enqueued, "each ~1 KiB entry must fit under 2200 B cap");
    }

    assert!(
        !mgr.dlq().is_empty() && mgr.dlq().len() < 8,
        "byte cap must retain recent entries and evict older ones, len={}",
        mgr.dlq().len()
    );
    assert!(
        mgr.dlq_bytes() <= 2_200,
        "DLQ must enforce max_dlq_bytes, got {}",
        mgr.dlq_bytes()
    );
    assert_eq!(
        mgr.dlq_evicted_entries(),
        (8 - mgr.dlq().len()) as u64,
        "evicted entry counter must equal exact evictions"
    );
    assert_eq!(mgr.dlq_evicted_records(), mgr.dlq_evicted_entries());
    let sink_st = mgr.get_sink("cs_cap").unwrap();
    assert_eq!(sink_st.dlq_evicted_entries, mgr.dlq_evicted_entries());
    assert_eq!(sink_st.dlq_evicted_records, mgr.dlq_evicted_records());

    // 3. A single oversized entry exceeding max_dlq_bytes is rejected and increments eviction counters.
    let before_evicted = mgr.dlq_evicted_entries();
    let big_rep = mgr
        .apply_delivery_outcome(make_outcome(99, &"z".repeat(3_000)))
        .unwrap();
    assert!(!big_rep.dlq_enqueued);
    assert_eq!(mgr.dlq_evicted_entries(), before_evicted + 1);
    assert!(mgr.dlq_bytes() <= 2_200);

    // 4. Bounded persistence stays strictly below MAX_STREAMING_STATE_FILE_BYTES and reloads cleanly.
    mgr.save_to_path_bounded(&path, None).unwrap();
    let disk_len = std::fs::metadata(&path).unwrap().len() as usize;
    assert!(disk_len < MAX_STREAMING_STATE_FILE_BYTES);
    let reloaded = CdcSinkManager::load_from_path(&path, None).unwrap();
    assert_eq!(reloaded.dlq().len(), mgr.dlq().len());
    assert_eq!(reloaded.dlq_bytes(), mgr.dlq_bytes());
    assert_eq!(reloaded.dlq_evicted_entries(), mgr.dlq_evicted_entries());
    assert_eq!(reloaded.dlq_evicted_records(), mgr.dlq_evicted_records());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cdc_replay_dlq_cancelled_on_shutdown_and_bounded_by_deadline() {
    let dir = unique_dir("cdc_replay_cancel_deadline");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Black-hole TCP listener that accepts and never replies.
    let blackhole = TcpListener::bind("127.0.0.1:0").unwrap();
    let bh_addr = blackhole.local_addr().unwrap().to_string();
    blackhole.set_nonblocking(true).unwrap();
    let bh_stop = Arc::new(AtomicBool::new(false));
    let bh_flag = bh_stop.clone();
    let bh_thread = thread::spawn(move || {
        let mut held = Vec::new();
        while !bh_flag.load(Ordering::Acquire) {
            match blackhole.accept() {
                Ok((stream, _)) => held.push(stream),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    db.register_cdc_sink(CdcSinkDef {
        sink_id: "cs_cancel".into(),
        tenant_id: String::new(),
        target: CdcSinkTarget::Webhook {
            url: format!("http://{bh_addr}/bh"),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 5_000,
            max_retries: 2,
            initial_backoff_ms: 50,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 1,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Queue 5 spans and flush directly to durable DLQ via immediate worker shutdown (0 network wait).
    let spans: Vec<Span> = (1..=5u64)
        .map(|i| Span {
            trace_id: TraceId((i as u128 + 500).to_be_bytes()),
            span_id: SpanId(i.to_be_bytes()),
            name: format!("dlq_cancel_{i}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_760_800_000_000_000_000 + i * 1_000,
            end_ns: 1_760_800_000_001_000_000 + i * 1_000,
            ..Default::default()
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    let immediate_shutdown = Arc::new(AtomicBool::new(true));
    let w = db.spawn_cdc_sink_worker(immediate_shutdown);
    let _ = w.join();
    assert_eq!(
        db.cdc_sink_stats()
            .unwrap()
            .get("dlq_depth")
            .and_then(|v| v.as_u64()),
        Some(5)
    );

    // 1. Deadline-bounded replay stops promptly with Timeout and leaves all 5 DLQ entries intact.
    let t0 = Instant::now();
    let deadline_err = db
        .replay_cdc_sink_dlq_with_cancel(
            "cs_cancel",
            None,
            Some(Instant::now() + Duration::from_millis(300)),
        )
        .expect_err("replay against black-holed target must respect deadline");
    assert!(
        matches!(deadline_err, DbError::Timeout(_)),
        "expected Timeout, got {deadline_err:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "deadline-bounded replay took {:?}; must not block for full timeout_ms",
        t0.elapsed()
    );
    assert_eq!(
        db.cdc_sink_stats()
            .unwrap()
            .get("dlq_depth")
            .and_then(|v| v.as_u64()),
        Some(5)
    );

    // 2. Shutdown cancellation interrupts HTTP replay-dlq immediately and keeps DLQ intact.
    let db_canceller = db.clone();
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        db_canceller.cancel_cdc_dlq_replays();
    });
    let t1 = Instant::now();
    let cancel_err = db
        .replay_cdc_sink_dlq_http("cs_cancel")
        .expect_err("HTTP replay-dlq must cancel promptly on shutdown");
    let _ = canceller.join();
    assert!(
        matches!(cancel_err, DbError::QueryCancelled(_)),
        "expected QueryCancelled, got {cancel_err:?}"
    );
    assert!(
        t1.elapsed() < Duration::from_secs(2),
        "cancelled HTTP replay-dlq took {:?}; must exit promptly on shutdown",
        t1.elapsed()
    );
    assert_eq!(
        db.cdc_sink_stats()
            .unwrap()
            .get("dlq_depth")
            .and_then(|v| v.as_u64()),
        Some(5)
    );
    assert_eq!(
        db.cdc_sink_stats()
            .unwrap()
            .get("dlq_records")
            .and_then(|v| v.as_u64()),
        Some(5)
    );

    bh_stop.store(true, Ordering::Release);
    let _ = bh_thread.join();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
