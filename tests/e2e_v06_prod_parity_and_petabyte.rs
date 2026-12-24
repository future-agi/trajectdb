//! End-to-End Verification Suite for TrajectDB v0.6.0:
//! 1. Full FutureAGI Filter Operator Matrix (exact, !=, CS LIKE vs CI ILIKE, NOT LIKE/ILIKE,
//!    CONTAINS/STARTS_WITH/ENDS_WITH/positionCaseInsensitive/positionUTF8, linear-time ReDoS-proof
//!    regex ~ / ~* / !~ / !~* / REGEXP / REGEXP_LIKE, numeric </<=/>/>=/BETWEEN/NOT BETWEEN,
//!    booleans, unlimited IN/NOT IN, IS [NOT] NULL, array HAS/HAS_ANY/HAS_ALL, ->>, strict SQL 3VL,
//!    global ANY_ATTR_CONTAINS, and unparsed payload SEARCH_TEXT with payload_trigram_bloom pruning!)
//! 2. Multi-Key Time-Series Graphs, Histograms & O(1)-RAM Sketches (DATE_TRUNC, toStartOf*, toDate,
//!    TIME_BUCKET, WIDTH_BUCKET, GROUP BY aliases & ordinals, HLL++ COUNT(DISTINCT), Hybrid DdSketch
//!    P25..P99/QUANTILE, Welford STDDEV/VAR, COUNT_IF/SUM_IF/FILTER, post-agg arithmetic, HAVING!)
//! 3. Fast Columnar `traces`, `users`, `sessions` Rollups + Child-Span Attr Filtering + Evals &
//!    Human Annotations + Bloom-Pruned Semi-Join Subqueries!
//! 4. Multi-Tenant RLS Isolation on General-Purpose Clustering (FAILURES/SPANS/TRACES/USERS/SESSIONS)
//!    & Instant O(dict_len) Attribute Values Autocomplete!
//! 5. SA02 Direct-Seek Per-Key Skip-Index Isolation (`unindexed_attr_val_keys`) + Multi-Tenant
//!    StatelessCompactor Ordering & Exact Dedup!
//! 6. Live 3-Shard Distributed Coordinator: Single-Shard `trace_id` Routing, Distributed HLL++
//!    `COUNT(DISTINCT)`, Distributed `DdSketch` `P50`/`P95`/`P99`, Distributed `COUNT_IF` Error Rate,
//!    Cross-Shard `users`/`sessions` Entity Merge, and Cluster/Autocomplete/Annotations Routes!

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::hll::HllSketch;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::compactor::StatelessCompactor;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

fn http_req_hdrs(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    hdrs: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "trajectdb_v06_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&d);
    d
}

#[allow(clippy::too_many_arguments)]
fn make_span(
    tid: TraceId,
    name: &str,
    model: &str,
    user: &str,
    sess: &str,
    start_ns: u64,
    dur_ms: u64,
    cost: f64,
    status: SpanStatus,
    attrs: BTreeMap<String, JsonValue>,
) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        model: model.to_string(),
        provider: "openai".to_string(),
        agent_name: "prod_agent".to_string(),
        tool_name: if status == SpanStatus::Error {
            "sql_query".to_string()
        } else {
            "search".to_string()
        },
        user_id: user.to_string(),
        session_id: sess.to_string(),
        conversation_id: sess.to_string(),
        start_ns,
        end_ns: start_ns + dur_ms * 1_000_000,
        input_tokens: 200,
        output_tokens: 100,
        cost_usd: cost,
        status,
        status_message: if status == SpanStatus::Error {
            "RateLimitError: HTTP 429 quota exceeded".to_string()
        } else {
            String::new()
        },
        attributes: attrs,
        ..Span::default()
    }
}

#[test]
fn test_v06_full_operator_matrix_parsed_and_unparsed_and_3vl() {
    let dir = temp_dir("op_matrix");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    // Segment 1: 4 spans with mixed case, numeric/bool/array attributes, and unparsed payloads
    let mut a1 = BTreeMap::new();
    a1.insert("project_id".into(), JsonValue::String("proj_main".into()));
    a1.insert("customer.tier".into(), JsonValue::String("VIP-Gold".into()));
    a1.insert("eval.temp".into(), JsonValue::Float(0.85));
    a1.insert("flag.canary".into(), JsonValue::Bool(true));
    a1.insert(
        "tags".into(),
        JsonValue::Array(vec![
            JsonValue::String("rag".into()),
            JsonValue::String("prod".into()),
        ]),
    );
    a1.insert(
        "deep.secret".into(),
        JsonValue::String("quantum-sentinel-77".into()),
    );
    let mut sp1 = make_span(
        TraceId::new_random(),
        "Checkout_API",
        "GPT-5",
        "alice_prod",
        "sess_1",
        base_ns,
        120,
        0.05,
        SpanStatus::Ok,
        a1,
    );
    sp1.output_text = "Completed order with traceback-sentinel-99 attached".into();
    sp1.input_messages = vec![ChatMessage::new("user", "Run billing reconciliation now")];
    db.ingest_span(sp1).unwrap();

    let mut a2 = BTreeMap::new();
    a2.insert("project_id".into(), JsonValue::String("proj_main".into()));
    a2.insert("customer.tier".into(), JsonValue::String("vip-silver".into()));
    a2.insert("eval.temp".into(), JsonValue::Float(0.25));
    a2.insert("flag.canary".into(), JsonValue::Bool(false));
    a2.insert(
        "tags".into(),
        JsonValue::Array(vec![JsonValue::String("rag".into())]),
    );
    let sp2 = make_span(
        TraceId::new_random(),
        "checkout_api",
        "gpt-5",
        "bob_staging",
        "sess_2",
        base_ns + 1_000_000_000,
        450,
        0.15,
        SpanStatus::Error,
        a2,
    );
    db.ingest_span(sp2).unwrap();

    // Span 3: deliberately MISSING `customer.tier`, `eval.temp`, `flag.canary` (tests strict SQL 3VL!)
    let mut a3 = BTreeMap::new();
    a3.insert("project_id".into(), JsonValue::String("proj_main".into()));
    let sp3 = make_span(
        TraceId::new_random(),
        "health_ping",
        "claude-4-sonnet",
        "carol_dev",
        "sess_3",
        base_ns + 2_000_000_000,
        50,
        0.01,
        SpanStatus::Ok,
        a3,
    );
    db.ingest_span(sp3).unwrap();
    db.flush().unwrap();

    // Segment 2: 20 unrelated noise spans (verifies payload_trigram_bloom & attr_val_bloom pruning!)
    for i in 0..20u64 {
        let mut an = BTreeMap::new();
        an.insert("project_id".into(), JsonValue::String("proj_other".into()));
        an.insert("customer.tier".into(), JsonValue::String("free".into()));
        let mut sp = make_span(
            TraceId::new_random(),
            &format!("noise_{i}"),
            "gemini-2.5-pro",
            &format!("noise_u_{i}"),
            &format!("noise_s_{i}"),
            base_ns + (10 + i) * 1_000_000_000,
            80,
            0.002,
            SpanStatus::Ok,
            an,
        );
        sp.output_text = format!("ordinary benign response number {i}");
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    // 1. Case-sensitive `LIKE` vs case-insensitive `ILIKE` + `NOT LIKE` / `NOT ILIKE`
    let r_cs = db
        .query("SELECT model FROM spans WHERE model LIKE 'GPT-%'")
        .unwrap();
    assert_eq!(r_cs.rows.len(), 1);
    assert_eq!(r_cs.rows[0][0].as_str(), Some("GPT-5"));

    let r_ci = db
        .query("SELECT COUNT(*) FROM spans WHERE model ILIKE 'gpt-%'")
        .unwrap();
    assert_eq!(r_ci.rows[0][0].as_i64(), Some(2));

    let r_nlike = db
        .query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND model NOT LIKE 'GPT-%'")
        .unwrap();
    assert_eq!(r_nlike.rows[0][0].as_i64(), Some(2));

    // 2. Partial string helpers: CONTAINS, STARTS_WITH, ENDS_WITH, positionCaseInsensitive, positionUTF8
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE CONTAINS(name, 'CHECKOUT')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE STARTS_WITH(name, 'Checkout_')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE ENDS_WITH(user_id, '_prod')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE positionCaseInsensitive(attributes->'customer.tier', 'gold') > 0")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE positionUTF8(attributes->'customer.tier', 'VIP-') > 0")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );

    // 3. Linear-time ReDoS-proof Regex (~, ~*, !~, !~*, REGEXP, REGEXP_LIKE) + Postgres ->>
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE attributes->>'customer.tier' ~ '^VIP-[A-Z]'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE attributes->>'customer.tier' ~* '^vip-'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE REGEXP_LIKE(name, 'checkout_api', 'i')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    // ReDoS safety check: adversarial nested quantifier on a 64-char `"aaaa...!"` span name MUST finish in < 50ms!
    let mut redos_attrs = BTreeMap::new();
    redos_attrs.insert("project_id".into(), JsonValue::String("proj_redos".into()));
    let redos_name = format!("{}!", "a".repeat(63));
    assert_eq!(redos_name.len(), 64);
    db.ingest_span(make_span(
        TraceId::new_random(),
        &redos_name,
        "gpt-5",
        "redos_u",
        "redos_s",
        base_ns + 50_000_000_000,
        10,
        0.001,
        SpanStatus::Ok,
        redos_attrs,
    ))
    .unwrap();
    db.flush().unwrap();
    let t_redos = Instant::now();
    let r_redos = db
        .query("SELECT COUNT(*) FROM spans WHERE name ~ '(a+)+b'")
        .unwrap();
    assert_eq!(r_redos.rows[0][0].as_i64(), Some(0));
    assert!(
        t_redos.elapsed() < Duration::from_millis(200),
        "ReDoS regex on 64-char 'a...!' took too long: {:?}",
        t_redos.elapsed()
    );

    // 4. Strict SQL 3-valued NULL semantics on missing attributes (`sp3` has NO `customer.tier` / `eval.temp`)!
    // `!=`, `NOT IN`, `NOT LIKE`, `NOT ILIKE`, `NOT REGEXP`, `NOT BETWEEN` MUST NOT match `sp3`!
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'customer.tier' != 'VIP-Gold'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'customer.tier' NOT IN ('VIP-Gold')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'customer.tier' NOT ILIKE '%gold%'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'customer.tier' !~* 'gold'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'eval.temp' NOT BETWEEN 0.5 AND 1.0")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'customer.tier' IS NULL")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE project_id = 'proj_main' AND attributes->'customer.tier' IS NOT NULL")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );

    // 5. Unlimited `IN` list (>64 items!) + Booleans + Numeric range + Array HAS / HAS_ANY / HAS_ALL
    let mut big_in = vec!["'alice_prod'".to_string()];
    for i in 0..99 {
        big_in.push(format!("'ghost_user_{i}'"));
    }
    let q_big_in = format!(
        "SELECT COUNT(*) FROM spans WHERE user_id IN ({})",
        big_in.join(", ")
    );
    assert_eq!(db.query(&q_big_in).unwrap().rows[0][0].as_i64(), Some(1));
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE attributes->'flag.canary' = true")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE attributes->'eval.temp' >= 0.8 AND duration_ms BETWEEN 100 AND 200")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE HAS(attributes->'tags', 'prod')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE HAS_ALL(attributes->'tags', 'rag', 'prod')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE HAS_ANY(attributes->'tags', 'rag', 'missing')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );

    // 6. Global "Search ALL Attributes" (`ANY_ATTR_CONTAINS`) + Unparsed Payload Search (`SEARCH_TEXT`)!
    let r_any = db
        .query("SELECT user_id FROM spans WHERE ANY_ATTR_CONTAINS('quantum-sentinel-77')")
        .unwrap();
    assert_eq!(r_any.rows.len(), 1);
    assert_eq!(r_any.rows[0][0].as_str(), Some("alice_prod"));
    assert!(
        r_any.segments_pruned >= 1,
        "ANY_ATTR_CONTAINS must prune unrelated segments via attr_trigram_bloom!"
    );

    let r_unparsed = db
        .query("SELECT user_id, output_text FROM spans WHERE SEARCH_TEXT('traceback-sentinel-99')")
        .unwrap();
    assert_eq!(r_unparsed.rows.len(), 1);
    assert_eq!(r_unparsed.rows[0][0].as_str(), Some("alice_prod"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v06_multikey_timeseries_graphs_histograms_and_o1_sketches() {
    let dir = temp_dir("graphs");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    // 2 hours apart, 3,000 spans (exceeds 2,048 exact threshold -> proves Hybrid HllSketch & DdSketch!)
    let hour0 = 1_730_000_400_000_000_000u64 - (1_730_000_400_000_000_000u64 % 3_600_000_000_000);
    let hour1 = hour0 + 3_600_000_000_000;

    let mut batch = Vec::with_capacity(3_000);
    for i in 0..3_000u64 {
        let tid = TraceId::new_random();
        let hr = if i < 1_500 { hour0 } else { hour1 };
        let model = if i % 2 == 0 { "gpt-5" } else { "claude-4" };
        let status = if (i / 2) % 10 == 0 {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        };
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("proj_g".into()));
        attrs.insert(
            "eval.score".into(),
            JsonValue::Float(if model == "gpt-5" { 0.9 } else { 0.7 }),
        );
        batch.push(make_span(
            tid,
            "llm_call",
            model,
            &format!("user_{}", i % 2_600),
            &format!("sess_{}", i % 500),
            hr + (i % 1_500) * 1_000_000_000,
            10 + (i % 990),
            0.01,
            status,
            attrs,
        ));
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    // 1. Multi-key hourly time-series graph with HLL++ COUNT(DISTINCT), DdSketch P25..P99/QUANTILE,
    //    Welford STDDEV, COUNT_IF error_rate arithmetic, shredded numeric AVG, HAVING, alias GROUP BY!
    let r = db
        .query(
            "SELECT toStartOfHour(start_ns) AS hr, model, COUNT(*) AS spans, \
             COUNT(DISTINCT user_id) AS dau, \
             COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS error_rate, \
             P25(duration_ms) AS p25, P50(duration_ms) AS p50, P75(duration_ms) AS p75, \
             P90(duration_ms) AS p90, P95(duration_ms) AS p95, P99(duration_ms) AS p99, \
             QUANTILE(0.95)(duration_ms) AS q95, STDDEV(duration_ms) AS sd, \
             AVG(attributes->'eval.score') AS avg_eval \
             FROM spans WHERE project_id = 'proj_g' \
             GROUP BY hr, model HAVING COUNT(*) >= 100 \
             ORDER BY hr ASC, model ASC",
        )
        .unwrap();
    assert_eq!(r.rows.len(), 4, "expected 2 hours x 2 models = 4 series");
    for row in &r.rows {
        assert_eq!(row[2].as_i64(), Some(750));
        let err_rate = row[4].as_f64().unwrap();
        assert!((err_rate - 10.0).abs() < 0.01, "expected 10% error rate, got {err_rate}");
        let p25 = row[5].as_f64().unwrap();
        let p50 = row[6].as_f64().unwrap();
        let p95 = row[9].as_f64().unwrap();
        let p99 = row[10].as_f64().unwrap();
        assert!(p25 < p50 && p50 < p95 && p95 <= p99, "monotonic quantiles failed");
        assert!(row[12].as_f64().unwrap() > 100.0, "STDDEV must be positive");
    }

    // 2. Global HLL++ (>2048 unique users -> dense HLL++) & DdSketch (>2048 samples -> DdSketch) accuracy!
    let r_big = db
        .query(
            "SELECT COUNT(DISTINCT user_id) AS uniq_u, P50(duration_ms) AS p50, P95(duration_ms) AS p95, \
             COUNT(*) FILTER (WHERE status = 'ERROR') AS errs, \
             SUM(cost_usd) FILTER (WHERE status = 'OK') AS ok_cost \
             FROM spans",
        )
        .unwrap();
    let uniq_u = r_big.rows[0][0].as_i64().unwrap();
    assert!(
        (uniq_u - 2600).abs() <= 80,
        "HLL++ estimate {uniq_u} drifted >3% from exact 2600"
    );
    let p50 = r_big.rows[0][1].as_f64().unwrap();
    let p95 = r_big.rows[0][2].as_f64().unwrap();
    assert!((p50 - 505.0).abs() < 25.0, "DdSketch P50={p50} drifted");
    assert!((p95 - 950.0).abs() < 30.0, "DdSketch P95={p95} drifted");
    assert_eq!(r_big.rows[0][3].as_i64(), Some(300));
    assert!((r_big.rows[0][4].as_f64().unwrap() - 27.0).abs() < 0.01);

    // 3. WIDTH_BUCKET latency histogram + GROUP BY 1 ordinal + ORDER BY 1 ASC!
    let r_hist = db
        .query(
            "SELECT WIDTH_BUCKET(duration_ms, 0, 1000, 10) AS bucket, COUNT(*) AS cnt \
             FROM spans GROUP BY 1 ORDER BY 1 ASC",
        )
        .unwrap();
    assert_eq!(r_hist.rows.len(), 10, "expected 10 histogram buckets");
    let sum_hist: i64 = r_hist.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
    assert_eq!(sum_hist, 3_000);

    // 4. DATE_TRUNC('15minute', start_ns)
    let r_15m = db
        .query("SELECT DATE_TRUNC('15minute', start_ns) AS b, COUNT(*) FROM spans GROUP BY b ORDER BY b ASC")
        .unwrap();
    assert!(r_15m.rows.len() >= 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v06_columnar_traces_users_sessions_evals_and_annotations_joins() {
    let dir = temp_dir("entities_evals");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    let t_bad = TraceId::new_random();
    let t_good = TraceId::new_random();
    let t_other = TraceId::new_random();

    // Multi-span trace `t_bad` (child span carries `customer.tier = 'vip'`)
    let mut a_root = BTreeMap::new();
    a_root.insert("project_id".into(), JsonValue::String("proj_e".into()));
    let mut a_child = BTreeMap::new();
    a_child.insert("project_id".into(), JsonValue::String("proj_e".into()));
    a_child.insert("customer.tier".into(), JsonValue::String("vip".into()));
    db.ingest_span(make_span(t_bad, "root_bad", "gpt-5", "alice", "sess_A", base_ns, 100, 0.05, SpanStatus::Ok, a_root.clone())).unwrap();
    db.ingest_span(make_span(t_bad, "child_bad", "gpt-5", "alice", "sess_A", base_ns + 50_000_000, 200, 0.08, SpanStatus::Error, a_child)).unwrap();
    db.flush().unwrap();

    // Trace `t_good` in a separate segment (verifies Bloom-pruned semi-join segment skipping!)
    db.ingest_span(make_span(t_good, "root_good", "claude-4", "alice", "sess_B", base_ns + 86_400_000_000_000, 90, 0.04, SpanStatus::Ok, a_root.clone())).unwrap();
    db.flush().unwrap();

    // Trace `t_other` in a third segment
    db.ingest_span(make_span(t_other, "root_other", "gemini-2.5", "bob", "sess_C", base_ns + 3_600_000_000_000, 60, 0.02, SpanStatus::Ok, a_root)).unwrap();
    db.flush().unwrap();

    // Add LLM eval score + WAL-durable Human Annotation!
    db.put_score(EvalScore {
        score_id: "sc_halluc_1".into(),
        trace_id: t_bad,
        span_id: None,
        name: "hallucination".into(),
        value_num: Some(0.15),
        value_bool: Some(false),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "judge_v2".into(),
        rationale: "fabricated citation".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    })
    .unwrap();
    let ann = db
        .add_annotation(
            t_bad,
            None,
            "qa_review",
            Some("bad".into()),
            Some(0.1),
            "needs prompt fix",
            "qa_alice",
        )
        .unwrap();
    assert_eq!(ann.evaluator_version, "qa_alice");

    // 1. Columnar `traces` list + child-span attribute filter + trace-level time-series graph!
    let r_tr = db
        .query("SELECT trace_id, user_id, span_count, cost_usd, start_ns, end_ns, attributes->'customer.tier' AS tier FROM traces WHERE attributes->'customer.tier' = 'vip'")
        .unwrap();
    assert_eq!(r_tr.rows.len(), 1);
    assert_eq!(r_tr.rows[0][0].as_str(), Some(t_bad.to_hex().as_str()));
    assert_eq!(r_tr.rows[0][2].as_i64(), Some(2));
    assert!(r_tr.rows[0][4].as_i64().unwrap() > 0);
    assert!(r_tr.rows[0][5].as_i64().unwrap() > r_tr.rows[0][4].as_i64().unwrap());

    let r_tr_graph = db
        .query("SELECT toStartOfHour(start_ns) AS hr, COUNT(*) AS trace_cnt, SUM(cost_usd) FROM traces GROUP BY hr ORDER BY hr ASC")
        .unwrap();
    assert_eq!(r_tr_graph.rows.len(), 3);

    // 2. Columnar `users` rollup (active_days, session_count, first_seen_ns, last_seen_ns, total_cost_usd)
    let r_usr = db
        .query("SELECT user_id, trace_count, session_count, active_days, first_seen_ns, last_seen_ns, total_cost_usd FROM users ORDER BY total_cost_usd DESC")
        .unwrap();
    assert_eq!(r_usr.rows.len(), 2);
    assert_eq!(r_usr.rows[0][0].as_str(), Some("alice"));
    assert_eq!(r_usr.rows[0][1].as_i64(), Some(2));
    assert_eq!(r_usr.rows[0][2].as_i64(), Some(2));
    assert_eq!(r_usr.rows[0][3].as_i64(), Some(2));

    // 3. Columnar `sessions` rollup
    let r_sess = db
        .query("SELECT session_id, user_id, trace_count, span_count, cost_usd FROM sessions ORDER BY cost_usd DESC")
        .unwrap();
    assert_eq!(r_sess.rows.len(), 3);
    assert_eq!(r_sess.rows[0][0].as_str(), Some("sess_A"));
    assert_eq!(r_sess.rows[0][3].as_i64(), Some(2));

    // 4. Bloom-pruned Eval & Annotation semi-joins (`trace_id IN / NOT IN (SELECT trace_id FROM scores/annotations)`)!
    let r_eval_join = db
        .query("SELECT trace_id, user_id FROM traces WHERE trace_id IN (SELECT trace_id FROM scores WHERE score_name = 'hallucination' AND value_num < 0.3)")
        .unwrap();
    assert_eq!(r_eval_join.rows.len(), 1);
    assert_eq!(r_eval_join.rows[0][0].as_str(), Some(t_bad.to_hex().as_str()));
    assert!(
        r_eval_join.segments_pruned >= 2,
        "semi-join must Bloom-prune non-matching segments!"
    );

    let r_ann_join = db
        .query("SELECT trace_id, name FROM spans WHERE trace_id IN (SELECT trace_id FROM annotations WHERE label = 'bad' AND annotator = 'qa_alice')")
        .unwrap();
    assert_eq!(r_ann_join.rows.len(), 2);
    assert!(r_ann_join.segments_pruned >= 2);

    let r_not_in_ann = db
        .query("SELECT COUNT(*) FROM traces WHERE trace_id NOT IN (SELECT trace_id FROM annotations WHERE label = 'bad')")
        .unwrap();
    assert_eq!(r_not_in_ann.rows[0][0].as_i64(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v06_multitenant_rls_clustering_and_instant_attr_autocomplete() {
    let dir = temp_dir("rls_cluster");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    // Tenant A data (billing timeouts + auth errors)
    for i in 0..8u64 {
        let mut a = BTreeMap::new();
        a.insert("project_id".into(), JsonValue::String("proj_alpha".into()));
        a.insert(
            "customer.secret".into(),
            JsonValue::String(format!("sec_alpha_{}", i % 3)),
        );
        let mut sp = make_span(
            TraceId::new_random(),
            "alpha_span",
            "gpt-5",
            &format!("alpha_u_{}", i % 2),
            &format!("alpha_s_{}", i % 2),
            base_ns + i * 1_000_000_000,
            150,
            0.03,
            SpanStatus::Error,
            a,
        );
        sp.status_message = if i < 4 {
            "Stripe billing gateway timeout exceeded".into()
        } else {
            "OAuth JWT token signature invalid".into()
        };
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    // Tenant B data (COMPLETELY SECRET from Tenant A!)
    for i in 0..8u64 {
        let mut a = BTreeMap::new();
        a.insert("project_id".into(), JsonValue::String("proj_beta".into()));
        a.insert(
            "customer.secret".into(),
            JsonValue::String(format!("sec_beta_classified_{i}")),
        );
        let mut sp = make_span(
            TraceId::new_random(),
            "beta_span",
            "claude-4",
            &format!("beta_u_{i}"),
            &format!("beta_s_{i}"),
            base_ns + (20 + i) * 1_000_000_000,
            200,
            0.05,
            SpanStatus::Error,
            a,
        );
        sp.status_message = "TOP_SECRET_BETA_NUCLEAR_FAILURE".into();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    // Set up RBAC + strict tenant RLS policies
    db.query("CREATE ROLE admin_su SUPERUSER API_KEY 'sk_admin_v06'").unwrap();
    db.query_as_role("CREATE ROLE tenant_alpha API_KEY 'sk_alpha_v06'", Some("admin_su")).unwrap();
    db.query_as_role("GRANT SELECT ON * TO tenant_alpha", Some("admin_su")).unwrap();
    db.query_as_role(
        "CREATE POLICY pol_alpha ON spans FOR tenant_alpha USING (project_id = 'proj_alpha')",
        Some("admin_su"),
    )
    .unwrap();

    // 1. SQL `CLUSTER FAILURES/SPANS/TRACES/USERS/SESSIONS` under tenant_alpha RLS -> 0 leaks!
    for sql in [
        "CLUSTER FAILURES K=2",
        "CLUSTER SPANS K=2 WHERE model = 'gpt-5'",
        "CLUSTER TRACES K=2",
        "CLUSTER USERS K=2",
        "CLUSTER SESSIONS K=2",
    ] {
        let qr = db.query_as_role(sql, Some("tenant_alpha")).unwrap();
        assert!(!qr.rows.is_empty(), "{sql} returned 0 clusters");
        let extra = qr.extra_json.unwrap().to_canonical_string();
        assert!(
            !extra.contains("BETA") && !extra.contains("beta"),
            "RLS LEAK in {sql}: {extra}"
        );
        assert!(extra.contains("distinct_users") && extra.contains("trend_buckets"));
    }

    // 2. HTTP REST `/api/v1/failures/cluster`, `/api/v1/cluster`, `/api/v1/attributes/values`,
    //    `/api/v1/autocomplete` under tenant_alpha API key -> 0 leaks!
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let alpha_hdr = [("Authorization", "Bearer sk_alpha_v06")];

    let (st_fc, body_fc) = http_req_hdrs(
        &srv.addr,
        "POST",
        "/api/v1/failures/cluster",
        br#"{"k":2}"#,
        &alpha_hdr,
    );
    assert_eq!(st_fc, 200);
    assert!(!body_fc.contains("BETA") && !body_fc.contains("beta"));

    let (st_cl, body_cl) = http_req_hdrs(
        &srv.addr,
        "POST",
        "/api/v1/cluster",
        br#"{"entity":"traces","k":2,"where_sql":"model = 'gpt-5'"}"#,
        &alpha_hdr,
    );
    assert_eq!(st_cl, 200, "cluster failed: {body_cl}");
    assert!(!body_cl.contains("BETA") && !body_cl.contains("beta"));
    assert!(body_cl.contains("\"entity\":\"traces\""));

    let (st_av, body_av) = http_req_hdrs(
        &srv.addr,
        "GET",
        "/api/v1/attributes/values?key=customer.secret&prefix=sec_&limit=20",
        &[],
        &alpha_hdr,
    );
    assert_eq!(st_av, 200);
    assert!(body_av.contains("sec_alpha_0"));
    assert!(
        !body_av.contains("sec_beta_classified"),
        "RLS LEAK in /api/v1/attributes/values: {body_av}"
    );

    let (st_ac, body_ac) = http_req_hdrs(
        &srv.addr,
        "GET",
        "/api/v1/autocomplete?table=spans&column=attributes.customer.secret&prefix=sec_&limit=20",
        &[],
        &alpha_hdr,
    );
    assert_eq!(st_ac, 200);
    assert!(body_ac.contains("sec_alpha_0"));
    assert!(
        !body_ac.contains("sec_beta_classified"),
        "RLS LEAK in /api/v1/autocomplete: {body_ac}"
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v06_sa02_direct_seek_per_key_skip_and_compactor_dedup() {
    let dir = temp_dir("sa02_compact");
    let obj_dir = temp_dir("sa02_obj");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    // Segment 1: has a >512B big attribute + array attribute + scalar `customer.tier = 'platinum'`
    let mut a1 = BTreeMap::new();
    a1.insert("project_id".into(), JsonValue::String("proj_p".into()));
    a1.insert("payload.big".into(), JsonValue::String("X".repeat(1200)));
    a1.insert(
        "tags".into(),
        JsonValue::Array(vec![JsonValue::String("alpha".into())]),
    );
    a1.insert("customer.tier".into(), JsonValue::String("platinum".into()));
    let dup_tid = TraceId::new_random();
    let sp_dup = make_span(dup_tid, "dup_span", "gpt-5", "u1", "s1", base_ns, 50, 0.01, SpanStatus::Ok, a1);
    db.ingest_span(sp_dup.clone()).unwrap();
    db.flush().unwrap();

    // Segment 2: ALSO has >512B big attr + array attr, scalar `customer.tier = 'standard'`
    let mut a2 = BTreeMap::new();
    a2.insert("project_id".into(), JsonValue::String("proj_p".into()));
    a2.insert("payload.big".into(), JsonValue::String("Y".repeat(1200)));
    a2.insert(
        "tags".into(),
        JsonValue::Array(vec![JsonValue::String("beta".into())]),
    );
    a2.insert("customer.tier".into(), JsonValue::String("standard".into()));
    db.ingest_span(make_span(TraceId::new_random(), "std_span", "gpt-5", "u2", "s2", base_ns + 1_000_000, 60, 0.02, SpanStatus::Ok, a2)).unwrap();
    db.flush().unwrap();

    // Per-key `unindexed_attr_val_keys` MUST NOT disable `attr_val_bloom` pruning for `customer.tier`!
    let qr = db
        .query("SELECT name FROM spans WHERE attributes->'customer.tier' = 'platinum'")
        .unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.segments_pruned, 1, "Segment 2 must be pruned despite >512B + array attrs!");

    // Also verify StatelessCompactor deduplicates identical `(trace_id, span_id)` across object-store segments!
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let mut cfg_c = DbConfig::new(dir.join("comp_node"));
    cfg_c.node_id = "node_comp_v06".into();
    cfg_c.object_store_primary = true;
    cfg_c.object_store_prefix = "trajectdb/node_comp_v06".into();
    let db_c = TrajectDb::open(cfg_c).unwrap();
    db_c.attach_cold_object_store(store.clone()).unwrap();
    db_c.ingest_span(sp_dup.clone()).unwrap();
    db_c.flush().unwrap();
    // Ingest exact duplicate `(trace_id, span_id)` into a second segment
    db_c.ingest_span(sp_dup).unwrap();
    db_c.flush().unwrap();

    let compactor = StatelessCompactor::new(
        "comp-v06",
        store.clone(),
        "trajectdb/node_comp_v06",
        dir.join("comp_scratch"),
        None,
    )
    .unwrap();
    let report = compactor.compact_once(2, 100_000).unwrap();
    assert!(report.committed, "compaction should commit cleanly");
    assert_eq!(
        report.compacted_rows, 1,
        "StatelessCompactor must deduplicate identical (trace_id, span_id)!"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&obj_dir);
}

#[test]
fn test_v06_distributed_coordinator_hll_ddsketch_routing_and_entity_merge() {
    let base_dir = temp_dir("dist_v06");
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}")))).unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let caddr = coord.addr.clone();

    let base_ns = 1_730_000_000_000_000_000u64;
    let mut pinned_tid = String::new();
    // Ingest 30 traces across 3 shards for 2 shared users (`user_shared_0`, `user_shared_1`) & 2 shared sessions
    for i in 0..30usize {
        let tid = TraceId::new_random().to_hex();
        if i == 0 {
            pinned_tid = tid.clone();
        }
        let user = format!("user_shared_{}", i % 2);
        let sess = format!("sess_shared_{}", i % 2);
        let model = if i % 3 == 0 { "gpt-5" } else { "claude-4" };
        let status = if i % 5 == 0 { "ERROR" } else { "OK" };
        let dur_ns = ((i + 1) * 20) as u64 * 1_000_000;
        let st_ns = base_ns + (i as u64) * 1_000_000_000;
        let payload = format!(
            r#"{{"trace_id":"{tid}","name":"step_{i}","kind":"LLM","model":"{model}","user_id":"{user}","session_id":"{sess}","conversation_id":"{sess}","start_ns":{st_ns},"end_ns":{},"status":"{status}","status_message":"{}","cost_usd":0.1,"attributes":{{"env":"prod","tier":"tier_{}"}}}}"#,
            st_ns + dur_ns,
            if status == "ERROR" { "upstream timeout error" } else { "" },
            i % 3
        );
        let (st, body) = http_req_hdrs(&caddr, "POST", "/api/v1/spans", payload.as_bytes(), &[]);
        assert!(st == 200 || st == 201, "ingest span failed: {st} {body}");
    }

    // 1. Single-shard `trace_id` SQL routing -> `shards_queried == 1`!
    let q_pin = format!(
        r#"{{"sql":"SELECT trace_id, name FROM spans WHERE trace_id = '{pinned_tid}'"}}"#
    );
    let (st_pin, body_pin) = http_req_hdrs(&caddr, "POST", "/api/v1/query", q_pin.as_bytes(), &[]);
    assert_eq!(st_pin, 200, "pinned query failed: {body_pin}");
    let doc_pin = json::parse(&body_pin).unwrap();
    assert_eq!(
        doc_pin.get("shards_queried").and_then(|v| v.as_i64()),
        Some(1),
        "trace_id-pinned SQL MUST route to 1 shard, got: {body_pin}"
    );
    assert_eq!(doc_pin.get("rows").and_then(|v| v.as_array()).unwrap().len(), 1);

    // 2. Distributed HLL++ `COUNT(DISTINCT user_id)`, `DdSketch` `P50`/`P95`, `COUNT_IF` error_rate, `AVG`!
    let q_dist = r#"{"sql":"SELECT COUNT(*) AS n, COUNT(DISTINCT user_id) AS uniq_u, P50(duration_ms) AS p50, P95(duration_ms) AS p95, COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS err_pct, AVG(cost_usd) AS avg_c FROM spans"}"#;
    let (st_d, body_d) = http_req_hdrs(&caddr, "POST", "/api/v1/query", q_dist.as_bytes(), &[]);
    assert_eq!(st_d, 200, "distributed agg failed: {body_d}");
    let cell = |row: &JsonValue, idx: usize, cols: &[String]| -> JsonValue {
        match row {
            JsonValue::Array(a) => a[idx].clone(),
            JsonValue::Object(m) => m.get(&cols[idx]).cloned().unwrap_or(JsonValue::Null),
            _ => JsonValue::Null,
        }
    };
    let doc_d = json::parse(&body_d).unwrap();
    let cols_d: Vec<String> = doc_d
        .get("columns")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|c| c.as_str().map(|s| s.to_string()))
        .collect();
    let rows_d = doc_d.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows_d.len(), 1);
    assert_eq!(cell(&rows_d[0], 0, &cols_d).as_i64(), Some(30));
    assert_eq!(
        cell(&rows_d[0], 1, &cols_d).as_i64(),
        Some(2),
        "distributed COUNT(DISTINCT user_id) must be 2"
    );
    let p50_d = cell(&rows_d[0], 2, &cols_d).as_f64().unwrap();
    let p95_d = cell(&rows_d[0], 3, &cols_d).as_f64().unwrap();
    assert!(p50_d > 100.0 && p95_d > p50_d);
    assert!(
        (cell(&rows_d[0], 4, &cols_d).as_f64().unwrap() - 20.0).abs() < 0.01,
        "expected 20% error rate"
    );
    assert!((cell(&rows_d[0], 5, &cols_d).as_f64().unwrap() - 0.1).abs() < 1e-6);

    // 3. Cross-shard `FROM users` & `FROM sessions` merge (ZERO duplicate users/sessions across 3 shards!)
    let (st_u, body_u) = http_req_hdrs(
        &caddr,
        "POST",
        "/api/v1/query",
        br#"{"sql":"SELECT user_id, trace_count, span_count, total_cost_usd FROM users ORDER BY user_id ASC"}"#,
        &[],
    );
    assert_eq!(st_u, 200, "users query failed: {body_u}");
    let doc_u = json::parse(&body_u).unwrap();
    let cols_u: Vec<String> = doc_u
        .get("columns")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|c| c.as_str().map(|s| s.to_string()))
        .collect();
    let urows = doc_u.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(
        urows.len(),
        2,
        "cross-shard FROM users MUST merge duplicates into 2 users, got: {body_u}"
    );
    assert_eq!(cell(&urows[0], 1, &cols_u).as_i64(), Some(15));
    assert_eq!(cell(&urows[0], 2, &cols_u).as_i64(), Some(15));

    let (st_s, body_s) = http_req_hdrs(
        &caddr,
        "POST",
        "/api/v1/query",
        br#"{"sql":"SELECT conversation_id, trace_count, span_count FROM sessions ORDER BY conversation_id ASC"}"#,
        &[],
    );
    assert_eq!(st_s, 200);
    let doc_s = json::parse(&body_s).unwrap();
    let srows = doc_s.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(srows.len(), 2, "cross-shard FROM sessions MUST merge into 2 sessions");

    // 4. Coordinator routes: annotations, attributes/values, autocomplete, cluster!
    let ann_body = format!(
        r#"{{"trace_id":"{pinned_tid}","name":"review","label":"good","score":0.95,"annotator":"bob","comment":"clean"}}"#
    );
    let (st_pa, body_pa) = http_req_hdrs(&caddr, "POST", "/api/v1/annotations", ann_body.as_bytes(), &[]);
    assert_eq!(st_pa, 201, "POST annotation failed: {body_pa}");
    let (st_ga, body_ga) = http_req_hdrs(
        &caddr,
        "GET",
        &format!("/api/v1/annotations?trace_id={pinned_tid}"),
        &[],
        &[],
    );
    assert_eq!(st_ga, 200);
    assert!(body_ga.contains("\"label\":\"good\""));

    let (st_av, body_av) = http_req_hdrs(
        &caddr,
        "GET",
        "/api/v1/attributes/values?key=tier&prefix=tier_&limit=10",
        &[],
        &[],
    );
    assert_eq!(st_av, 200);
    assert!(body_av.contains("tier_0") && body_av.contains("tier_1") && body_av.contains("tier_2"));

    let (st_cl, body_cl) = http_req_hdrs(
        &caddr,
        "POST",
        "/api/v1/cluster",
        br#"{"entity":"failures","k":2}"#,
        &[],
    );
    assert_eq!(st_cl, 200, "coordinator cluster failed: {body_cl}");
    assert!(body_cl.contains("\"clusters\""));

    drop(coord);
    drop(shard_handles);
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_v06_audit_rbac_rls_mixed_tenant_annotations_and_env_pruning() {
    let dir = temp_dir("audit_rbac_rls");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    // 1. Mixed-tenant trace split across TWO separate segments (Finding #2!)
    let t_mixed = TraceId::new_random();
    let t_excl_a = TraceId::new_random();
    let t_excl_b = TraceId::new_random();

    let mut attr_a = BTreeMap::new();
    attr_a.insert("project_id".into(), JsonValue::String("proj_a".into()));
    attr_a.insert("environment".into(), JsonValue::String("staging".into()));
    attr_a.insert("custom_org".into(), JsonValue::String("org_a".into()));
    attr_a.insert("secret_tag".into(), JsonValue::String("alpha_tag".into()));

    let sp_a_mixed = make_span(
        t_mixed,
        "mixed_a_span",
        "gpt-5",
        "user_mixed",
        "sess_mixed",
        base_ns,
        100,
        0.05,
        SpanStatus::Error,
        attr_a.clone(),
    );
    let sp_a_excl = make_span(
        t_excl_a,
        "excl_a_span",
        "gpt-5",
        "user_excl_a",
        "sess_excl_a",
        base_ns + 1_000_000_000,
        120,
        0.04,
        SpanStatus::Ok,
        attr_a.clone(),
    );
    let sp_a_excl_sid = sp_a_excl.span_id;
    db.ingest_span(sp_a_mixed).unwrap();
    db.ingest_span(sp_a_excl).unwrap();
    db.flush().unwrap(); // Segment 1: Tenant A only

    let mut attr_b = BTreeMap::new();
    attr_b.insert("project_id".into(), JsonValue::String("proj_b".into()));
    attr_b.insert("environment".into(), JsonValue::String("prod".into()));
    attr_b.insert("custom_org".into(), JsonValue::String("org_b".into()));
    attr_b.insert("secret_tag".into(), JsonValue::String("beta_classified".into()));

    let sp_b_mixed = make_span(
        t_mixed,
        "mixed_b_span",
        "claude-4",
        "user_mixed",
        "sess_mixed",
        base_ns + 2_000_000_000,
        200,
        0.09,
        SpanStatus::Error,
        attr_b.clone(),
    );
    let sp_b_excl = make_span(
        t_excl_b,
        "excl_b_span",
        "claude-4",
        "user_excl_b",
        "sess_excl_b",
        base_ns + 3_000_000_000,
        150,
        0.07,
        SpanStatus::Error,
        attr_b.clone(),
    );
    db.ingest_span(sp_b_mixed).unwrap();
    db.ingest_span(sp_b_excl).unwrap();
    db.flush().unwrap(); // Segment 2: Tenant B only (contains foreign span of `t_mixed`!)

    // Also add one un-flushed memtable span for Tenant A with `status = OK`, `kind = TOOL`
    let mut mem_a = make_span(
        t_excl_a,
        "mem_a_tool",
        "gpt-5",
        "user_excl_a",
        "sess_excl_a",
        base_ns + 4_000_000_000,
        30,
        0.01,
        SpanStatus::Ok,
        attr_a.clone(),
    );
    mem_a.kind = SpanKind::Tool;
    db.ingest_span(mem_a).unwrap();

    // Attach EvalScores to `t_mixed` (MUST NOT leak to Tenant A!) and `t_excl_a` (MUST be visible!)
    db.put_score(EvalScore {
        score_id: "sc_mixed_secret".into(),
        trace_id: t_mixed,
        span_id: None,
        name: "secret_eval".into(),
        value_num: Some(0.99),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "confidential".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_excl_a".into(),
        trace_id: t_excl_a,
        span_id: None,
        name: "secret_eval".into(),
        value_num: Some(0.75),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "ok".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    })
    .unwrap();

    // Configure RBAC roles & policies
    db.query("CREATE ROLE admin_su SUPERUSER API_KEY 'sk_adm_aud'").unwrap();
    db.query_as_role("CREATE ROLE role_a WRITE API_KEY 'sk_role_a'", Some("admin_su")).unwrap();
    db.query_as_role("GRANT WRITE ON * TO role_a", Some("admin_su")).unwrap();
    db.query_as_role(
        "CREATE POLICY pol_a_spans ON spans FOR role_a USING (project_id = 'proj_a')",
        Some("admin_su"),
    )
    .unwrap();

    // Role granted ONLY `scores` (NO `spans` / `traces` grant -> MUST be denied on CLUSTER & autocomplete!)
    db.query_as_role("CREATE ROLE scores_only WRITE API_KEY 'sk_scores_only'", Some("admin_su"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON scores TO scores_only", Some("admin_su"))
        .unwrap();

    // Role granted `spans` only (NOT `traces` -> CLUSTER SPANS allowed, CLUSTER TRACES denied!)
    db.query_as_role("CREATE ROLE spans_only API_KEY 'sk_spans_only'", Some("admin_su"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON spans TO spans_only", Some("admin_su"))
        .unwrap();

    // Role with `environment = 'staging'` RLS (Finding #14 — MUST NOT false-prune via project_bloom!)
    db.query_as_role("CREATE ROLE env_staging API_KEY 'sk_env_stg'", Some("admin_su"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON * TO env_staging", Some("admin_su"))
        .unwrap();
    db.query_as_role(
        "CREATE POLICY pol_env_stg ON spans FOR env_staging USING (environment = 'staging')",
        Some("admin_su"),
    )
    .unwrap();

    // Role with direct entity-table RLS (`ON traces USING (custom_org = 'org_a')`) (Findings #1 & #4!)
    db.query_as_role("CREATE ROLE trace_rls_role API_KEY 'sk_trace_rls'", Some("admin_su"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON * TO trace_rls_role", Some("admin_su"))
        .unwrap();
    db.query_as_role(
        "CREATE POLICY pol_tr_org ON traces FOR trace_rls_role USING (custom_org = 'org_a')",
        Some("admin_su"),
    )
    .unwrap();

    // Role with `status = 'OK'` & `kind = 'TOOL'` core-column RLS (Finding #1 item 3!)
    db.query_as_role("CREATE ROLE status_ok_role API_KEY 'sk_status_ok'", Some("admin_su"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON * TO status_ok_role", Some("admin_su"))
        .unwrap();
    db.query_as_role(
        "CREATE POLICY pol_st_ok ON spans FOR status_ok_role USING (status = 'OK')",
        Some("admin_su"),
    )
    .unwrap();

    // Finding #1: RBAC `allowed_tables` enforcement on `cluster_entities` & `autocomplete_attribute_values`
    assert!(
        db.cluster_entities("spans", 2, None, None, Some("scores_only")).is_err(),
        "role without spans grant MUST be denied cluster_entities"
    );
    assert!(
        db.autocomplete_attribute_values("secret_tag", "", 20, Some("scores_only")).is_err(),
        "role without spans grant MUST be denied autocomplete_attribute_values"
    );
    assert!(
        db.cluster_entities("traces", 2, None, None, Some("spans_only")).is_err(),
        "role granted only spans MUST be denied CLUSTER TRACES"
    );
    assert!(
        db.cluster_entities("spans", 2, None, None, Some("spans_only")).is_ok(),
        "role granted spans MUST be allowed CLUSTER SPANS"
    );

    // Finding #1 item 2 & Finding #4 item 2: entity-table RLS (`ON traces USING (custom_org = 'org_a')`)
    // Note: `t_mixed` has a later `org_b` span so its rolled-up `custom_org` is `org_b`; `t_excl_a` has `org_a`!
    let tr_rows = db
        .query_as_role("SELECT trace_id FROM traces", Some("trace_rls_role"))
        .unwrap();
    assert_eq!(
        tr_rows.rows.len(),
        1,
        "direct_rls on traces custom attr must populate needed_attrs and match exclusive org_a trace"
    );
    assert_eq!(
        tr_rows.rows[0][0].as_str(),
        Some(t_excl_a.to_hex().as_str()),
        "only org_a trace must be visible under trace_rls_role"
    );

    let cl_tr = db
        .cluster_entities("traces", 2, None, None, Some("trace_rls_role"))
        .unwrap();
    let cl_tr_json = JsonValue::Array(cl_tr.iter().map(|c| c.to_json()).collect()).to_canonical_string();
    assert!(!cl_tr_json.contains("excl_b_span"), "CLUSTER TRACES must enforce entity-table RLS!");

    // Finding #1 item 3: core column RLS (`status = 'OK'`) in BOTH memtable & segments for autocomplete
    let ok_tags = db
        .autocomplete_attribute_values("secret_tag", "", 20, Some("status_ok_role"))
        .unwrap();
    assert_eq!(ok_tags, vec!["alpha_tag".to_string()], "status='OK' RLS must work on segments + memtable and exclude ERROR beta_classified");

    // Finding #14: `environment = 'staging'` RLS policy MUST NOT be falsely pruned by `project_bloom`!
    let env_spans = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("env_staging"))
        .unwrap();
    assert_eq!(env_spans.rows[0][0].as_i64(), Some(3), "environment='staging' RLS on spans must find all 3 staging spans");
    let env_traces = db
        .query_as_role("SELECT COUNT(*) FROM traces", Some("env_staging"))
        .unwrap();
    assert_eq!(env_traces.rows[0][0].as_i64(), Some(2), "environment='staging' RLS on traces must NOT false-prune");
    let env_vals = db
        .autocomplete_attribute_values("secret_tag", "", 20, Some("env_staging"))
        .unwrap();
    assert_eq!(env_vals, vec!["alpha_tag".to_string()], "environment='staging' RLS in autocomplete must NOT false-prune");

    // Finding #2: Cross-tenant EvalScore non-leakage on mixed-tenant trace split across segments!
    let r_tr_scores = db
        .query_as_role(
            "SELECT trace_id, scores.secret_eval FROM traces ORDER BY trace_id ASC",
            Some("role_a"),
        )
        .unwrap();
    assert_eq!(r_tr_scores.rows.len(), 2);
    for row in &r_tr_scores.rows {
        let tid = row[0].as_str().unwrap();
        if tid == t_mixed.to_hex() {
            assert_eq!(
                row[1],
                JsonValue::Null,
                "LEAK: mixed-tenant trace score leaked across segments into Tenant A traces!"
            );
        } else if tid == t_excl_a.to_hex() {
            assert_eq!(row[1].as_f64(), Some(0.75));
        }
    }
    let r_usr_scores = db
        .query_as_role(
            "SELECT user_id, avg_score FROM users ORDER BY user_id ASC",
            Some("role_a"),
        )
        .unwrap();
    for row in &r_usr_scores.rows {
        if row[0].as_str() == Some("user_mixed") {
            assert_eq!(
                row[1],
                JsonValue::Null,
                "LEAK: mixed-tenant EvalScore leaked into users.avg_score!"
            );
        } else if row[0].as_str() == Some("user_excl_a") {
            assert_eq!(row[1].as_f64(), Some(0.75));
        }
    }
    let r_sess_scores = db
        .query_as_role(
            "SELECT conversation_id, avg_score FROM sessions ORDER BY conversation_id ASC",
            Some("role_a"),
        )
        .unwrap();
    for row in &r_sess_scores.rows {
        if row[0].as_str() == Some("sess_mixed") {
            assert_eq!(
                row[1],
                JsonValue::Null,
                "LEAK: mixed-tenant EvalScore leaked into sessions.avg_score!"
            );
        } else if row[0].as_str() == Some("sess_excl_a") {
            assert_eq!(row[1].as_f64(), Some(0.75));
        }
    }

    // Finding #3: HTTP `POST /api/v1/annotations` cross-tenant injection + RBAC + `Idempotency-Key`!
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let role_a_hdr = [("Authorization", "Bearer sk_role_a")];
    let scores_only_hdr = [("Authorization", "Bearer sk_scores_only")];

    // 403 on HTTP cluster & attribute values for `scores_only`
    let (st_c403, _) = http_req_hdrs(&srv.addr, "POST", "/api/v1/cluster", br#"{"entity":"spans","k":2}"#, &scores_only_hdr);
    assert_eq!(st_c403, 403, "scores_only must receive 403 on /api/v1/cluster");
    let (st_a403, _) = http_req_hdrs(&srv.addr, "GET", "/api/v1/attributes/values?key=secret_tag", &[], &scores_only_hdr);
    assert_eq!(st_a403, 403, "scores_only must receive 403 on /api/v1/attributes/values");

    // 403 injecting annotation onto Tenant B's foreign trace
    let bad_foreign = format!(r#"{{"trace_id":"{}","name":"pwn","label":"bad"}}"#, t_excl_b.to_hex());
    let (st_for, _) = http_req_hdrs(&srv.addr, "POST", "/api/v1/annotations", bad_foreign.as_bytes(), &role_a_hdr);
    assert_eq!(st_for, 403, "cross-tenant annotation write on foreign trace MUST return 403");

    // 403 injecting annotation onto mixed-tenant trace
    let bad_mixed = format!(r#"{{"trace_id":"{}","name":"pwn","label":"bad"}}"#, t_mixed.to_hex());
    let (st_mix, _) = http_req_hdrs(&srv.addr, "POST", "/api/v1/annotations", bad_mixed.as_bytes(), &role_a_hdr);
    assert_eq!(st_mix, 403, "annotation write on mixed-tenant trace MUST return 403");

    // 403 injecting annotation onto non-existent trace under RLS
    let bad_ghost = format!(r#"{{"trace_id":"{}","name":"pwn","label":"bad"}}"#, TraceId::new_random().to_hex());
    let (st_gh, _) = http_req_hdrs(&srv.addr, "POST", "/api/v1/annotations", bad_ghost.as_bytes(), &role_a_hdr);
    assert_eq!(st_gh, 403, "annotation write on unknown trace under RLS MUST return 403");

    // 201 on exclusive own trace + Idempotency-Key deduplication!
    let good_ann = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"qa","label":"good","score":0.9}}"#,
        t_excl_a.to_hex(),
        sp_a_excl_sid.to_hex()
    );
    let idemp_hdrs = [
        ("Authorization", "Bearer sk_role_a"),
        ("Idempotency-Key", "ann-idemp-key-001"),
    ];
    let (st_ok1, body_ok1) = http_req_hdrs(&srv.addr, "POST", "/api/v1/annotations", good_ann.as_bytes(), &idemp_hdrs);
    assert_eq!(st_ok1, 201, "own exclusive trace annotation must succeed: {body_ok1}");
    let (st_ok2, body_ok2) = http_req_hdrs(&srv.addr, "POST", "/api/v1/annotations", good_ann.as_bytes(), &idemp_hdrs);
    assert_eq!(st_ok2, 201, "idempotent replay must return 201");
    assert_eq!(body_ok1, body_ok2, "idempotent replay must return exact same annotation_id!");

    let (st_list, body_list) = http_req_hdrs(
        &srv.addr,
        "GET",
        &format!("/api/v1/annotations?trace_id={}", t_excl_a.to_hex()),
        &[],
        &role_a_hdr,
    );
    assert_eq!(st_list, 200);
    let anns = json::parse(&body_list).unwrap();
    assert_eq!(
        anns.as_array().unwrap().len(),
        1,
        "Idempotency-Key must prevent duplicate annotations!"
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v06_audit_sql_3vl_cyclic_aliases_parser_hll_unicode_and_memory() {
    let dir = temp_dir("audit_sql_core");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    // Ingest spans with NULL attrs, nested objects, Unicode 'über', experiment_id, varied durations/costs/step_index
    let mut a1 = BTreeMap::new();
    a1.insert("customer.tier".into(), JsonValue::String("gold".into()));
    a1.insert("unicode_note".into(), JsonValue::String("über-fast".into()));
    let mut nested = BTreeMap::new();
    nested.insert("region".into(), JsonValue::String("eu-central".into()));
    a1.insert("meta".into(), JsonValue::Object(nested));
    let mut s1 = make_span(
        TraceId::new_random(),
        "über_span",
        "gpt-5",
        "u1",
        "s1",
        base_ns,
        100,
        0.10,
        SpanStatus::Ok,
        a1,
    );
    s1.experiment_id = "exp_sentinel_needle_42".into();
    s1.step_index = 10;
    s1.input_tokens = 100;
    db.ingest_span(s1).unwrap();

    // Span 2: missing `customer.tier` (NULL!), cost = -0.0 (tests HLL -0.0 normalization!), status = ERROR
    let mut a2 = BTreeMap::new();
    a2.insert("eval.score".into(), JsonValue::Float(0.4));
    let mut s2 = make_span(
        TraceId::new_random(),
        "second_span",
        "claude-4",
        "u2",
        "s2",
        base_ns + 1_000_000_000,
        500,
        -0.0,
        SpanStatus::Error,
        a2,
    );
    s2.step_index = 20;
    s2.input_tokens = 200;
    db.ingest_span(s2).unwrap();

    // Span 3: OK status, missing `customer.tier`, cost = +0.0, high duration 900ms
    let mut s3 = make_span(
        TraceId::new_random(),
        "third_span",
        "gemini-2.5",
        "u3",
        "s3",
        base_ns + 2_000_000_000,
        900,
        0.0,
        SpanStatus::Ok,
        BTreeMap::new(),
    );
    s3.step_index = 30;
    s3.input_tokens = 300;
    db.ingest_span(s3).unwrap();
    db.flush().unwrap();

    // Finding #5: Cyclic aliases MUST NOT stack-overflow!
    for q in [
        "SELECT model AS model, COUNT(*) FROM spans",
        "SELECT (COUNT(*) + x) AS x FROM spans",
        "SELECT (COUNT(*) + b) AS a, (COUNT(*) + a) AS b FROM spans",
        "SELECT (COUNT(*) + a) AS a FROM spans HAVING a > 0",
    ] {
        let res = db.query(q);
        assert!(res.is_ok(), "cyclic alias query crashed or failed unexpectedly: {q} => {res:?}");
    }

    // Finding #6: Strict SQL 3VL NULL on `NOT (status IN ('OK', NULL))` & `NOT IN (SELECT ... with NULL)`
    let r_not_in_list = db
        .query("SELECT COUNT(*) FROM spans WHERE NOT (status IN ('OK', NULL))")
        .unwrap();
    assert_eq!(
        r_not_in_list.rows[0][0].as_i64(),
        Some(0),
        "NOT (status IN ('OK', NULL)) must evaluate to UNKNOWN (0 rows), not match ERROR!"
    );
    let r_not_in_sub = db
        .query("SELECT COUNT(*) FROM spans WHERE model NOT IN (SELECT attributes->'customer.tier' FROM spans)")
        .unwrap();
    assert_eq!(
        r_not_in_sub.rows[0][0].as_i64(),
        Some(0),
        "NOT IN (SELECT ...) containing NULL MUST return 0 rows under SQL 3VL!"
    );

    // Finding #7: Vectorized `IN` / `NOT IN (SELECT ...)` with integer subquery values MUST NOT drop ints!
    let r_int_in = db
        .query("SELECT COUNT(*) FROM spans WHERE step_index IN (SELECT step_index FROM spans WHERE status = 'ERROR')")
        .unwrap();
    assert_eq!(r_int_in.rows[0][0].as_i64(), Some(1), "int IN (SELECT int) must match step_index=20");
    let r_int_not_in = db
        .query("SELECT COUNT(*) FROM spans WHERE step_index NOT IN (SELECT step_index FROM spans WHERE status = 'ERROR')")
        .unwrap();
    assert_eq!(r_int_not_in.rows[0][0].as_i64(), Some(2), "int NOT IN (SELECT int) must match 2 spans");

    // Finding #8: Cross-path HLL_SKETCH hash identity (vectorized vs slow path + -0.0 == 0.0)
    // Merging vectorized HLL with slow-path HLL over the exact same data MUST have ZERO duplicate inflation!
    for col in ["trace_id", "span_id", "input_tokens", "cost_usd", "model"] {
        let vec_hll = db
            .query(&format!("SELECT HLL_SKETCH({col}) FROM spans"))
            .unwrap()
            .rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        // Force slow path via `EXISTS (SELECT 1 FROM spans)` which disables span fast path
        let slow_hll = db
            .query(&format!("SELECT HLL_SKETCH({col}) FROM spans WHERE EXISTS (SELECT 1 FROM spans)"))
            .unwrap()
            .rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        let sk_vec = HllSketch::from_wire_b64(&vec_hll).unwrap();
        let sk_slow = HllSketch::from_wire_b64(&slow_hll).unwrap();
        let mut merged = sk_vec.clone();
        merged.merge(&sk_slow);
        assert_eq!(
            sk_vec.estimate(),
            sk_slow.estimate(),
            "HLL_SKETCH({col}) estimate differed between vectorized and slow paths!"
        );
        assert_eq!(
            merged.estimate(),
            sk_vec.estimate(),
            "HLL_SKETCH({col}) hashes mismatched between vectorized and slow paths (merge inflated cardinality)!"
        );
    }
    // Specifically verify -0.0 and +0.0 count as 1 distinct value (2 total: 0.10 and 0.0)
    assert_eq!(
        db.query("SELECT COUNT(DISTINCT cost_usd) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );

    // Finding #10 item 1: `COUNT(col) FILTER (WHERE cond)` excludes NULLs, unsupported FILTER errors!
    let r_filt_cnt = db
        .query("SELECT COUNT(attributes->'customer.tier') FILTER (WHERE status = 'OK') FROM spans")
        .unwrap();
    assert_eq!(
        r_filt_cnt.rows[0][0].as_i64(),
        Some(1),
        "COUNT(col) FILTER must exclude NULLs (only s1 has customer.tier among 2 OK spans)"
    );
    // v1.1.0 natively supports `MIN(...) FILTER (WHERE ...)` across all aggregates,
    // while unsupported non-aggregate `FILTER` still fails closed with a parse error!
    let r_filt_min = db
        .query("SELECT MIN(cost_usd) FILTER (WHERE status = 'OK') FROM spans")
        .unwrap();
    assert!(
        r_filt_min.rows[0][0].as_f64().is_some(),
        "v1.1.0 MIN(...) FILTER (WHERE ...) must evaluate cleanly"
    );
    assert!(
        db.query("SELECT LOWER(model) FILTER (WHERE status = 'OK') FROM spans").is_err(),
        "unsupported non-aggregate FILTER must return parse error instead of silently dropping FILTER"
    );

    // Finding #10 item 2: `PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_ms DESC)` flips to 0.05!
    let p_asc = db
        .query("SELECT PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_ms ASC) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_f64()
        .unwrap();
    let p_desc = db
        .query("SELECT PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_ms DESC) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_f64()
        .unwrap();
    assert!(
        p_asc > 700.0 && p_desc < 300.0,
        "PERCENTILE_CONT(0.95) DESC ({p_desc}) must be much smaller than ASC ({p_asc})"
    );

    // `SUM_IF` with 0 matching rows returns 0.0 (ClickHouse semantics), while `SUMORNULLIF` returns NULL!
    let r_sum_if_empty = db
        .query("SELECT SUM_IF(cost_usd, status = 'NONEXISTENT'), SUMORNULLIF(cost_usd, status = 'NONEXISTENT') FROM spans WHERE EXISTS (SELECT 1 FROM spans)")
        .unwrap();
    assert_eq!(
        r_sum_if_empty.rows[0][0].as_f64(),
        Some(0.0),
        "slow-path SUM_IF with 0 matches must return 0.0"
    );
    assert_eq!(
        r_sum_if_empty.rows[0][1],
        JsonValue::Null,
        "slow-path SUMORNULLIF with 0 matches must return NULL"
    );

    // Finding #10 item 4: Unprojected `ORDER BY` in vectorized aggregation!
    let r_ob_gb = db
        .query("SELECT COUNT(*), SUM(cost_usd) FROM spans GROUP BY model ORDER BY model ASC")
        .unwrap();
    assert_eq!(r_ob_gb.rows.len(), 3);
    // Alphabetical model order: claude-4 (cost 0.0), gemini-2.5 (cost 0.0), gpt-5 (cost 0.10)
    assert!((r_ob_gb.rows[2][1].as_f64().unwrap() - 0.10).abs() < 1e-6);

    let r_ob_agg = db
        .query("SELECT model FROM spans GROUP BY model ORDER BY SUM(duration_ms) DESC")
        .unwrap();
    assert_eq!(r_ob_agg.rows[0][0].as_str(), Some("gemini-2.5"));
    assert_eq!(r_ob_agg.rows[1][0].as_str(), Some("claude-4"));
    assert_eq!(r_ob_agg.rows[2][0].as_str(), Some("gpt-5"));

    // Finding #10 item 5: Invalid regex on `!~` / `~` MUST error (NEVER match all rows!)
    assert!(
        db.query("SELECT COUNT(*) FROM spans WHERE name !~ '[unclosed'").is_err(),
        "invalid regex on !~ must fail with error instead of matching all rows"
    );
    assert!(
        db.query("SELECT COUNT(*) FROM spans WHERE REGEXP_LIKE(name, '[unclosed')").is_err(),
        "invalid regex in REGEXP_LIKE must fail with error"
    );

    // Storage/Planner/Executor integration checks: SEARCH_TEXT on experiment_id, Unicode CI, nested object equality!
    let r_st_exp = db
        .query("SELECT name FROM spans WHERE SEARCH_TEXT('exp_sentinel_needle_42')")
        .unwrap();
    assert_eq!(r_st_exp.rows.len(), 1);
    assert_eq!(r_st_exp.rows[0][0].as_str(), Some("über_span"));

    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE name ILIKE '%ÜBER%'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "Unicode ILIKE 'über' vs 'ÜBER' must match"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE ANY_ATTR_CONTAINS('ÜBER')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "Unicode ANY_ATTR_CONTAINS 'über' vs 'ÜBER' must match"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE attributes->'meta' = '{\"region\":\"eu-central\"}'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "Nested object equality must NOT be falsely pruned by attr_val_bloom!"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE attributes->'meta.region' = 'eu-central'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "Nested object leaf equality must match via flattened shredded attr!"
    );

    // Finding #13a: Tight `max_query_memory_bytes` trips cleanly in vectorized agg & entity rollup!
    let mut tight_cfg = DbConfig::new(dir.join("tight_mem"));
    tight_cfg.max_query_memory_bytes = 256;
    let db_tight = TrajectDb::open(tight_cfg).unwrap();
    db_tight
        .ingest_span(make_span(
            TraceId::new_random(),
            "mem_test",
            "gpt-5",
            "u_mem",
            "s_mem",
            base_ns,
            100,
            0.05,
            SpanStatus::Ok,
            BTreeMap::new(),
        ))
        .unwrap();
    db_tight.flush().unwrap();
    assert!(
        db_tight
            .query("SELECT model, COUNT(DISTINCT user_id), P95(duration_ms) FROM spans GROUP BY model")
            .is_err(),
        "vectorized span aggregation exceeding max_query_memory_bytes MUST return error cleanly"
    );
    assert!(
        db_tight.query("SELECT user_id, trace_count FROM users").is_err(),
        "vectorized entity rollup exceeding max_query_memory_bytes MUST return error cleanly"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v06_audit_coordinator_dremel_routing_3vl_and_entity_merge() {
    let base_dir = temp_dir("audit_coord");
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}")))).unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let caddr = coord.addr.clone();

    let base_ns = 1_730_000_000_000_000_000u64;
    let mut pinned_tid = String::new();
    let mut trace_ids = Vec::new();

    // Ingest 12 traces across 3 shards:
    // - Even traces: model = 'gpt-5', status = 'OK', attributes.eval_val = 0.8 (present on 4 traces, NULL on 2 traces!)
    // - Odd traces: model = 'alpha-model', status = 'OK', attributes.eval_val = 0.4
    for i in 0..12usize {
        let tid = TraceId::new_random().to_hex();
        if i == 0 {
            pinned_tid = tid.clone();
        }
        trace_ids.push(tid.clone());
        let model = if i % 2 == 0 { "gpt-5" } else { "alpha-model" };
        let attrs = if i % 2 == 0 && i >= 8 {
            r#"{"env":"prod"}"#.to_string() // eval_val intentionally NULL!
        } else if i % 2 == 0 {
            r#"{"env":"prod","eval_val":0.8}"#.to_string()
        } else {
            r#"{"env":"prod","eval_val":0.4}"#.to_string()
        };
        let st_ns = base_ns + (i as u64) * 1_000_000_000;
        let payload = format!(
            r#"{{"trace_id":"{tid}","name":"sp_{i}","kind":"LLM","model":"{model}","user_id":"alice","session_id":"sess_1","conversation_id":"sess_1","start_ns":{st_ns},"end_ns":{},"status":"OK","cost_usd":0.1,"attributes":{attrs}}}"#,
            st_ns + 100_000_000
        );
        let (st, body) = http_req_hdrs(&caddr, "POST", "/api/v1/spans", payload.as_bytes(), &[]);
        assert!(st == 200 || st == 201, "ingest failed: {st} {body}");
    }

    // Add uneven scores across alice's traces so weighted average != unweighted average!
    // Trace 0 gets 3 scores of 1.0; Trace 1 gets 1 score of 0.0 -> exact weighted avg = 3.0 / 4 = 0.75!
    for sc_i in 0..3 {
        let sb = format!(
            r#"{{"score_id":"w_hi_{sc_i}","trace_id":"{}","name":"q","value_num":1.0}}"#,
            trace_ids[0]
        );
        let (st, _) = http_req_hdrs(&caddr, "POST", "/api/v1/scores", sb.as_bytes(), &[]);
        assert!(st == 200 || st == 201);
    }
    let sb_lo = format!(
        r#"{{"score_id":"w_lo_0","trace_id":"{}","name":"q","value_num":0.0}}"#,
        trace_ids[1]
    );
    let (st_lo, _) = http_req_hdrs(&caddr, "POST", "/api/v1/scores", sb_lo.as_bytes(), &[]);
    assert!(st_lo == 200 || st_lo == 201);

    let cell = |row: &JsonValue, idx: usize, cols: &[String]| -> JsonValue {
        match row {
            JsonValue::Array(a) => a[idx].clone(),
            JsonValue::Object(m) => m.get(&cols[idx]).cloned().unwrap_or(JsonValue::Null),
            _ => JsonValue::Null,
        }
    };
    let run_q = |sql: &str| -> (u16, JsonValue) {
        let body = format!(r#"{{"sql":{}}}"#, JsonValue::String(sql.to_string()).to_canonical_string());
        let (st, resp) = http_req_hdrs(&caddr, "POST", "/api/v1/query", body.as_bytes(), &[]);
        (st, json::parse(&resp).unwrap_or(JsonValue::String(resp)))
    };

    // Finding #9 item 1: Shifted `GROUP BY 2` ordinal with expanded Dremel `AVG`!
    let (st_gb, doc_gb) = run_q("SELECT AVG(cost_usd) AS avg_c, model FROM spans GROUP BY 2 ORDER BY model ASC");
    assert_eq!(st_gb, 200, "GROUP BY 2 failed: {doc_gb:?}");
    let cols_gb: Vec<String> = doc_gb.get("columns").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let rows_gb = doc_gb.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows_gb.len(), 2, "GROUP BY 2 must produce 2 distinct model groups!");
    assert_eq!(cell(&rows_gb[0], 1, &cols_gb).as_str(), Some("alpha-model"));
    assert_eq!(cell(&rows_gb[1], 1, &cols_gb).as_str(), Some("gpt-5"));

    // Finding #9 item 2: String `MIN`/`MAX` across shards!
    let (st_mm, doc_mm) = run_q("SELECT MIN(model) AS mn, MAX(model) AS mx FROM spans");
    assert_eq!(st_mm, 200, "string MIN/MAX failed: {doc_mm:?}");
    let cols_mm: Vec<String> = doc_mm.get("columns").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let rows_mm = doc_mm.get("rows").unwrap().as_array().unwrap();
    assert_eq!(cell(&rows_mm[0], 0, &cols_mm).as_str(), Some("alpha-model"));
    assert_eq!(cell(&rows_mm[0], 1, &cols_mm).as_str(), Some("gpt-5"));

    // Finding #8 item 2: Distributed `AVG_IF` excludes NULL values from denominator!
    // For gpt-5: 4 rows have eval_val = 0.8, 2 rows have eval_val = NULL -> AVG_IF MUST be 0.8 (NOT 3.2/6 = 0.533)!
    let (st_aif, doc_aif) = run_q("SELECT AVG_IF(attributes->'eval_val', model = 'gpt-5') AS a FROM spans");
    assert_eq!(st_aif, 200, "AVG_IF failed: {doc_aif:?}");
    let cols_aif: Vec<String> = doc_aif.get("columns").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let rows_aif = doc_aif.get("rows").unwrap().as_array().unwrap();
    let avg_if_val = cell(&rows_aif[0], 0, &cols_aif).as_f64().unwrap();
    assert!(
        (avg_if_val - 0.8).abs() < 1e-6,
        "distributed AVG_IF included NULLs in denominator: got {avg_if_val}, expected 0.8"
    );

    // Finding #6 item 3: Coordinator `HAVING NOT (AVG(missing_col) > 5)` preserves 3VL NULL (0 rows)!
    let (st_h3, doc_h3) = run_q("SELECT model, AVG(attributes->'does_not_exist') AS av FROM spans GROUP BY model HAVING NOT (AVG(attributes->'does_not_exist') > 5)");
    assert_eq!(st_h3, 200, "HAVING NOT NULL failed: {doc_h3:?}");
    assert_eq!(
        doc_h3.get("rows").unwrap().as_array().unwrap().len(),
        0,
        "Coordinator HAVING NOT (NULL > 5) must stay NULL (0 rows)!"
    );

    // Finding #5 item 2: Cyclic aliases on coordinator MUST NOT stack-overflow!
    let (st_cyc1, _) = run_q("SELECT (COUNT(*) + x) AS x FROM spans");
    assert_eq!(st_cyc1, 200);
    let (st_cyc2, _) = run_q("SELECT (COUNT(*) + b) AS a, (COUNT(*) + a) AS b FROM spans");
    assert_eq!(st_cyc2, 200);

    // Finding #9 item 3: Single-shard `trace_id` routing MUST NOT bypass multi-shard subquery rejection!
    let q_sub_pin = format!(
        "SELECT name FROM spans WHERE trace_id = '{pinned_tid}' AND user_id IN (SELECT user_id FROM spans WHERE model = 'alpha-model')"
    );
    let (st_sub_pin, _) = run_q(&q_sub_pin);
    assert_eq!(
        st_sub_pin, 400,
        "trace_id-filtered query with subquery MUST NOT silently single-shard pin!"
    );

    // v0.7 Distributed Arrow IPC Shuffle merge replaces v0.6 fail-closed rejections:
    // exact deduped COUNT(*) = 1 and post-merge WHERE total_cost_usd > 0.5 returns alice ($1.2)!
    let (st_ucnt, doc_ucnt) = run_q("SELECT COUNT(*) FROM users");
    assert_eq!(st_ucnt, 200, "SELECT COUNT(*) FROM users via Arrow Shuffle failed: {doc_ucnt:?}");
    let cols_uc: Vec<String> = doc_ucnt.get("columns").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let rows_uc = doc_ucnt.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows_uc.len(), 1);
    assert_eq!(cell(&rows_uc[0], 0, &cols_uc).as_i64(), Some(1), "deduped cross-shard user COUNT(*) must be 1");

    let (st_uwhere, doc_uwhere) = run_q("SELECT user_id, total_cost_usd FROM users WHERE total_cost_usd > 0.5");
    assert_eq!(st_uwhere, 200, "post-merge WHERE total_cost_usd > 0.5 via Arrow Shuffle failed: {doc_uwhere:?}");
    let cols_uw: Vec<String> = doc_uwhere.get("columns").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let rows_uw = doc_uwhere.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows_uw.len(), 1);
    assert_eq!(cell(&rows_uw[0], 0, &cols_uw).as_str(), Some("alice"));
    assert!((cell(&rows_uw[0], 1, &cols_uw).as_f64().unwrap() - 1.2).abs() < 1e-6);

    let (st_ualias, doc_ualias) = run_q("SELECT user_id AS uid, span_count AS sc, total_cost_usd AS spend, avg_score AS asc_v, score_count AS sc_cnt FROM users");
    assert_eq!(st_ualias, 200, "aliased users merge failed: {doc_ualias:?}");
    let cols_ua: Vec<String> = doc_ualias.get("columns").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let rows_ua = doc_ualias.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows_ua.len(), 1, "aliased user_id AS uid must merge into 1 row for alice");
    assert_eq!(cell(&rows_ua[0], 0, &cols_ua).as_str(), Some("alice"));
    assert_eq!(cell(&rows_ua[0], 1, &cols_ua).as_i64(), Some(12));
    assert!((cell(&rows_ua[0], 2, &cols_ua).as_f64().unwrap() - 1.2).abs() < 1e-6);
    assert_eq!(cell(&rows_ua[0], 4, &cols_ua).as_i64(), Some(4));
    assert!(
        (cell(&rows_ua[0], 3, &cols_ua).as_f64().unwrap() - 0.75).abs() < 1e-6,
        "weighted avg_score across shards must be 0.75, got {:?}",
        cell(&rows_ua[0], 3, &cols_ua)
    );

    drop(coord);
    drop(shard_handles);
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_v06_audit_cluster_entities_no_tenant_starvation_past_50k() {
    let dir = temp_dir("audit_starvation");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let base_ns = 1_730_000_000_000_000_000u64;

    // Tenant A ingests 50,050 spans FIRST (exceeding the 50k cap!)
    let mut a_attrs = BTreeMap::new();
    a_attrs.insert("project_id".into(), JsonValue::String("proj_whale".into()));
    let mut batch = Vec::with_capacity(50_050);
    let whale_tid = TraceId::new_random();
    for i in 0..50_050u64 {
        batch.push(make_span(
            whale_tid,
            "whale_span",
            "gpt-5",
            "whale_u",
            "whale_s",
            base_ns + i * 1_000,
            10,
            0.0001,
            SpanStatus::Error,
            a_attrs.clone(),
        ));
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    // Tenant B ingests 3 spans AFTER Tenant A's 50,050 spans!
    let mut b_attrs = BTreeMap::new();
    b_attrs.insert("project_id".into(), JsonValue::String("proj_minnow".into()));
    for i in 0..3u64 {
        db.ingest_span(make_span(
            TraceId::new_random(),
            "minnow_span",
            "claude-4",
            "minnow_u",
            "minnow_s",
            base_ns + 100_000_000_000 + i * 1_000_000,
            50,
            0.01,
            SpanStatus::Error,
            b_attrs.clone(),
        ))
        .unwrap();
    }
    db.flush().unwrap();

    db.query("CREATE ROLE admin_st SUPERUSER API_KEY 'sk_adm_st'").unwrap();
    db.query_as_role("CREATE ROLE minnow_role API_KEY 'sk_minnow'", Some("admin_st")).unwrap();
    db.query_as_role("GRANT SELECT ON * TO minnow_role", Some("admin_st")).unwrap();
    db.query_as_role(
        "CREATE POLICY pol_minnow ON spans FOR minnow_role USING (project_id = 'proj_minnow')",
        Some("admin_st"),
    )
    .unwrap();

    // Tenant B MUST NOT be starved by Tenant A's 50,050 spans!
    let clusters = db
        .cluster_entities("spans", 2, None, None, Some("minnow_role"))
        .unwrap();
    let total_clustered: usize = clusters.iter().map(|c| c.count).sum();
    assert_eq!(
        total_clustered, 3,
        "Tenant B MUST NOT be starved by Tenant A's 50,050 spans in cluster_entities!"
    );

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn traces_policy_project_filter() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_policy_traces_proj_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let base_ns = 1_746_000_000_000_000_000u64;

    let make_pair = |proj: Option<&str>, offset: u64| -> (TraceId, Vec<Span>) {
        let tid = TraceId::new_random();
        let root_id = SpanId::new_random();
        let child_id = SpanId::new_random();
        let mut attrs = BTreeMap::new();
        if let Some(pv) = proj {
            attrs.insert("project_id".into(), JsonValue::String(pv.into()));
        }
        let root = Span {
            trace_id: tid,
            span_id: root_id,
            name: "root".into(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: base_ns + offset,
            end_ns: base_ns + offset + 10_000,
            status: SpanStatus::Ok,
            attributes: attrs.clone(),
            ..Default::default()
        };
        let child = Span {
            trace_id: tid,
            span_id: child_id,
            parent_span_id: Some(root_id),
            name: "child".into(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: base_ns + offset + 2_000,
            end_ns: base_ns + offset + 8_000,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Default::default()
        };
        (tid, vec![root, child])
    };

    let (tid_p, sp_p) = make_pair(Some("p"), 0);
    let (_tid_q, sp_q) = make_pair(Some("q"), 100_000);
    let (_tid_none, sp_none) = make_pair(None, 200_000);
    db.ingest_spans(sp_p).unwrap();
    db.ingest_spans(sp_q).unwrap();
    db.ingest_spans(sp_none).unwrap();
    db.flush().unwrap();

    db.query("CREATE ROLE admin_pol_p SUPERUSER API_KEY 'sk_adm_pol_p'").unwrap();
    db.query_as_role("CREATE ROLE role_span_p API_KEY 'sk_span_p'", Some("admin_pol_p"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON * TO role_span_p", Some("admin_pol_p"))
        .unwrap();
    db.query_as_role(
        "CREATE POLICY pol_span_p ON spans FOR role_span_p USING (project_id = 'p')",
        Some("admin_pol_p"),
    )
    .unwrap();

    db.query_as_role("CREATE ROLE role_trace_p API_KEY 'sk_trace_p'", Some("admin_pol_p"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON * TO role_trace_p", Some("admin_pol_p"))
        .unwrap();
    db.query_as_role(
        "CREATE POLICY pol_trace_p ON traces FOR role_trace_p USING (project_id = 'p')",
        Some("admin_pol_p"),
    )
    .unwrap();

    for role in ["role_span_p", "role_trace_p"] {
        let r_p = db
            .query_as_role("SELECT * FROM traces WHERE project_id = 'p'", Some(role))
            .unwrap();
        assert_eq!(r_p.rows.len(), 1, "{role}: SELECT * WHERE project_id = 'p' must return 1");
        assert_eq!(r_p.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));

        let r_p_depth = db
            .query_as_role(
                "SELECT trace_id, max_depth FROM traces WHERE project_id = 'p'",
                Some(role),
            )
            .unwrap();
        assert_eq!(
            r_p_depth.rows.len(),
            1,
            "{role}: SELECT trace_id, max_depth WHERE project_id = 'p' must return 1"
        );

        let r_q = db
            .query_as_role("SELECT * FROM traces WHERE project_id = 'q'", Some(role))
            .unwrap();
        assert_eq!(r_q.rows.len(), 0, "{role}: SELECT * WHERE project_id = 'q' must always return 0");

        let r_null = db
            .query_as_role("SELECT * FROM traces WHERE project_id IS NULL", Some(role))
            .unwrap();
        assert_eq!(r_null.rows.len(), 0, "{role}: SELECT * WHERE project_id IS NULL must return 0");
    }

    let _ = fs::remove_dir_all(&dir);
}
