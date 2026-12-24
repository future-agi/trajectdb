//! Regression covers the public estimator, including provider prefixes and dated model IDs.
use trajectdb::model::pricing::{estimate_cost_usd, lookup_pricing};

#[test]
fn small_openai_tiers() {
    for (name, input, cached, output) in [
        ("gpt-4.1-nano", 0.10, 0.025, 0.40),
        ("GPT-4.1-NANO-2025-04-14", 0.10, 0.025, 0.40),
        ("gpt-5-nano", 0.05, 0.005, 0.40),
        ("openai/gpt-5-nano-2025-08-07", 0.05, 0.005, 0.40),
        ("gpt-4o-mini", 0.15, 0.075, 0.60),
        ("gpt-4.1-mini", 0.40, 0.10, 1.60),
        ("gpt-5-mini", 0.25, 0.025, 2.00),
    ] {
        let price = lookup_pricing(name).unwrap();
        assert_eq!(price.input_per_million, input, "{name}");
        assert_eq!(price.cache_read_per_million, cached, "{name}");
        assert_eq!(price.output_per_million, output, "{name}");
        let cost = estimate_cost_usd(name, 1_000_000, 100_000, 0, 0, 0);
        assert!((cost - (input + 0.1 * output)).abs() < 1e-9 && cost < 3.5);
    }
    assert!(lookup_pricing("gpt-4o-nano").is_none());
    assert!(lookup_pricing("gpt-5.9-mini").is_none());
}

#[test]
fn other_tiers_unchanged() {
    assert!((estimate_cost_usd("gpt-4o", 1_000_000, 100_000, 0, 0, 0) - 3.5).abs() < 1e-9);
    assert!((estimate_cost_usd("gpt-4.1", 1_000_000, 100_000, 0, 0, 0) - 2.8).abs() < 1e-9);
    assert!((estimate_cost_usd("gpt-5", 1_000_000, 100_000, 0, 0, 0) - 2.25).abs() < 1e-9);
    assert!((estimate_cost_usd("gpt-4o-mini", 1_000_000, 100_000, 0, 0, 0) - 0.21).abs() < 1e-9);
    assert!((estimate_cost_usd("gpt-4.1-mini", 1_000_000, 100_000, 0, 0, 0) - 0.56).abs() < 1e-9);
    assert!((estimate_cost_usd("gpt-5-mini", 1_000_000, 100_000, 0, 0, 0) - 0.45).abs() < 1e-9);
    assert!(
        (estimate_cost_usd("claude-3-7-sonnet", 100_000, 10_000, 80_000, 0, 0) - 0.234).abs()
            < 1e-9
    );
}

use std::collections::{BTreeMap, HashMap};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, SpanId, TrajectDb};

const NANO_TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const TOKENS_IN: u64 = 1_000_000;
const TOKENS_OUT: u64 = 100_000;

/// Stored `cost_usd` per span name for 1,000,000 input and 100,000 output tokens. Every name
/// except `explicit` and `native` is also the OTLP model. `explicit` is a gpt-4.1-nano OTLP span
/// that carries `gen_ai.usage.cost_usd` = 0.5; `native` is a gpt-5-nano span sent to
/// `POST /api/v1/spans`.
const EXPECTED_COSTS: [(&str, f64); 9] = [
    ("gpt-4.1", 2.8),
    ("gpt-5", 2.25),
    ("gpt-4.1-mini", 0.56),
    ("gpt-4o-mini", 0.21),
    ("gpt-4.1-nano", 0.14),
    ("gpt-5-nano", 0.09),
    ("GPT-4.1-NANO-2025-04-14", 0.14),
    ("explicit", 0.5),
    ("native", 0.09),
];

fn post_json(db: &TrajectDb, path: &str, body: String) -> (u16, String) {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let response = handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers,
            body: body.into_bytes(),
        },
    );
    (
        response.status,
        String::from_utf8_lossy(&response.body).into_owned(),
    )
}

fn otlp_span(index: usize, name: &str, model: &str, cost_usd: Option<f64>) -> String {
    let mut attrs = vec![
        format!(r#"{{"key":"gen_ai.request.model","value":{{"stringValue":"{model}"}}}}"#),
        format!(r#"{{"key":"gen_ai.usage.input_tokens","value":{{"intValue":{TOKENS_IN}}}}}"#),
        format!(r#"{{"key":"gen_ai.usage.output_tokens","value":{{"intValue":{TOKENS_OUT}}}}}"#),
    ];
    if let Some(cost) = cost_usd {
        attrs.push(format!(
            r#"{{"key":"gen_ai.usage.cost_usd","value":{{"doubleValue":{cost}}}}}"#
        ));
    }
    let attrs = attrs.join(",");
    format!(
        r#"{{"traceId":"{NANO_TRACE}","spanId":"{index:016x}","name":"{name}","startTimeUnixNano":"1733990000000000000","endTimeUnixNano":"1733990001000000000","attributes":[{attrs}]}}"#
    )
}

fn assert_stored_costs(db: &TrajectDb, phase: &str) {
    let result = db.query("SELECT name, cost_usd FROM spans").unwrap();
    assert_eq!(
        result.rows.len(),
        EXPECTED_COSTS.len(),
        "{phase}: {:?}",
        result.rows
    );
    let stored: BTreeMap<String, f64> = result
        .rows
        .iter()
        .map(|row| {
            (
                row[0].as_str().expect("span name").to_string(),
                row[1].as_f64().expect("numeric cost_usd"),
            )
        })
        .collect();
    for (name, expected) in EXPECTED_COSTS {
        let actual = stored
            .get(name)
            .copied()
            .unwrap_or_else(|| panic!("{phase}: no span named {name}: {stored:?}"));
        assert!(
            (actual - expected).abs() < 1e-9,
            "{phase}: {name} stored cost_usd {actual}, expected {expected}"
        );
    }
}

/// Acceptance check 3 and the explicit-cost control in a hosted cargo test: nano spans sent as
/// OTLP JSON (`POST /v1/traces`) and as native JSON (`POST /api/v1/spans`) store the nano tier
/// estimate, an explicit `gen_ai.usage.cost_usd` is kept, and the stored values are unchanged
/// after WAL replay on reopen and after a flush and a second reopen.
#[test]
fn nano_costs_over_otlp_and_native_http_survive_reopen() {
    let dir = std::env::temp_dir().join(format!("tra300-http-{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut spans = Vec::new();
    for (i, (name, _)) in EXPECTED_COSTS.iter().enumerate() {
        match *name {
            "native" => {}
            "explicit" => spans.push(otlp_span(i + 1, name, "gpt-4.1-nano", Some(0.5))),
            model => spans.push(otlp_span(i + 1, name, model, None)),
        }
    }
    let spans = spans.join(",");
    let (status, reply) = post_json(
        &db,
        "/v1/traces",
        format!(r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{spans}]}}]}}]}}"#),
    );
    assert_eq!(status, 200, "OTLP JSON ingest: {reply}");
    let (status, reply) = post_json(
        &db,
        "/api/v1/spans",
        format!(
            r#"{{"trace_id":"{NANO_TRACE}","span_id":"00f067aa0ba902c5","name":"native","kind":"LLM","model":"gpt-5-nano","input_tokens":{TOKENS_IN},"output_tokens":{TOKENS_OUT}}}"#
        ),
    );
    assert_eq!(status, 201, "native JSON ingest: {reply}");
    assert_stored_costs(&db, "after ingest");

    db.sync_wal().unwrap();
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_stored_costs(&db, "after reopen (WAL replay)");

    db.flush().unwrap();
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_stored_costs(&db, "after flush and reopen");
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}
