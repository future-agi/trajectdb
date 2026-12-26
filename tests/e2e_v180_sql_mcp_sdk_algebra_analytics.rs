//! End-to-End Integration, Parity, Security (RBAC/RLS), HTTP, MCP, SDK & Release Tests
//! for TrajectDB v1.8.0:
//! - 9 First-Class SQL/ATQL Statements (Factorized Merkle-DAG Algebra + Vectorized Analytics)
//! - 9 Authenticated RBAC/RLS-Enforced HTTP REST Endpoints
//! - 6 New Built-In MCP Server Tools (`tools/list` + `tools/call`)
//! - Strict Cross-Tenant Isolation (including non-superuser `can_admin` roles with RLS!)
//! - Parser Validation, resource-limit Bounds & Multi-Byte UTF-8 Safety
//! - Live Python & TypeScript SDK Client Verification
//! - Prebuilt Multi-Arch Container (`deploy/Dockerfile.prebuilt`) & `.github/workflows/release.yml`

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::query::dag_algebra::FactorizedMerkleDag;
use trajectdb::server::http::spawn_server;
use trajectdb::{ChatMessage, DbConfig, RlsPolicy, RoleDef, Span, SpanKind, SpanStatus, TrajectDb};

fn temp_db_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v180_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn raw_http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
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
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        let mut out = Vec::new();
        let mut rest = &raw[split + 4..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap().trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            rest = &rest[pos + 2..];
            if sz == 0 {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = &rest[sz + 2..];
        }
        out
    } else {
        raw[split + 4..].to_vec()
    };
    (status, head, body_bytes)
}

fn http_post_json(
    addr: &str,
    path: &str,
    api_key: Option<&str>,
    body: &str,
) -> (u16, JsonValue) {
    let mut hdrs: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
    let bearer;
    if let Some(k) = api_key {
        bearer = format!("Bearer {k}");
        hdrs.push(("Authorization", &bearer));
    }
    let (status, _, bytes) = raw_http_request(addr, "POST", path, &hdrs, body.as_bytes());
    let text = String::from_utf8_lossy(&bytes);
    let parsed = json::parse(&text)
        .unwrap_or_else(|e| panic!("invalid JSON from {path} (status {status}): {e}: {text}"));
    (status, parsed)
}

fn mcp_call(addr: &str, api_key: Option<&str>, method: &str, params: &str) -> (u16, JsonValue) {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    http_post_json(addr, "/mcp", api_key, &body)
}

fn mcp_tool_call(
    addr: &str,
    api_key: Option<&str>,
    tool: &str,
    arguments: &str,
) -> (bool, String) {
    let params = format!(r#"{{"name":"{tool}","arguments":{arguments}}}"#);
    let (st, resp) = mcp_call(addr, api_key, "tools/call", &params);
    assert_eq!(st, 200, "MCP JSON-RPC must return HTTP 200, got: {resp:?}");
    let res = resp
        .get("result")
        .unwrap_or_else(|| panic!("missing result in MCP response: {resp:?}"));
    let is_err = res
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let text = res
        .get("content")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (is_err, text)
}

fn make_trajectory_span(
    tenant: &str,
    model: &str,
    status: SpanStatus,
    cost_usd: f64,
    duration_ms: f64,
    messages: Vec<ChatMessage>,
) -> Span {
    let now = now_unix_nanos();
    let dur_ns = (duration_ms * 1_000_000.0) as u64;
    let mut sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "agent_turn".into(),
        kind: SpanKind::Llm,
        model: model.into(),
        start_ns: now,
        end_ns: now + dur_ns,
        status,
        cost_usd,
        input_tokens: 120,
        output_tokens: 40,
        input_messages: messages,
        output_text: "done".into(),
        ..Span::default()
    };
    sp.attributes
        .insert("project_id".into(), JsonValue::String(tenant.into()));
    sp.attributes
        .insert("tenant_id".into(), JsonValue::String(tenant.into()));
    sp
}

/// Seed a rich multi-tenant dataset with shared Merkle prefixes, PII secrets, UTF-8 terms,
/// a statistically unmistakable causal failure fork, dynamic-root KV cache busting, and
/// custom analytical tables for cohort retention, drift, changepoints, and correlation.
fn seed_v180_dataset(db: &TrajectDb) {
    let mut spans = Vec::new();

    // 1. Causal failure fork in tenant "acme":
    //    Shared root + shared planning turn -> forks into:
    //    - healthy branch (15 trajectories, 0 failed)
    //    - broken_tool branch (15 trajectories, 14 failed, high cost)
    let shared_sys = ChatMessage::new(
        "system",
        "You are an enterprise SRE agent running distributed query_planner checks.",
    );
    let shared_plan = ChatMessage::new(
        "assistant",
        "Planning diagnostics step_1 with quorum_commit and café_résumé verification.",
    );
    for i in 0..15usize {
        let msgs = vec![
            shared_sys.clone(),
            shared_plan.clone(),
            ChatMessage::new(
                "tool",
                "tool=health_check_v2 status=healthy latency_ok",
            ),
            ChatMessage::new(
                "assistant",
                format!("Healthy completion #{i} verified quorum_commit."),
            ),
        ];
        spans.push(make_trajectory_span(
            "acme",
            "gpt-v1",
            SpanStatus::Ok,
            0.02,
            100.0 + (i as f64) * 2.0,
            msgs,
        ));
    }
    for i in 0..15usize {
        let failed = i < 14;
        let msgs = vec![
            shared_sys.clone(),
            shared_plan.clone(),
            ChatMessage::new(
                "tool",
                "tool=unsafe_sql_migrator retry_exhausted deadlock_abort 日本語クエリ",
            ),
            ChatMessage::new(
                "assistant",
                format!("Migrator attempt #{i} aborted after timeout."),
            ),
        ];
        spans.push(make_trajectory_span(
            "acme",
            "gpt-v2",
            if failed {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            0.25,
            500.0 + (i as f64) * 10.0,
            msgs,
        ));
    }

    // 2. Dynamic-root cache-busting trajectories in tenant "acme" (for SIMULATE KV_ROUTING)
    //    plus PII secrets (AWS key, email, SSN) in a few acme trajectories.
    for i in 0..12usize {
        let dyn_root = format!(
            "System prompt timestamp=2026-12-06T12:{:02}:00Z request_id=550e8400-e29b-41d4-a716-44665544{:04x} static_policy_block_for_kv_routing_simulation_acme",
            i % 60,
            i
        );
        let mut msgs = vec![
            ChatMessage::new("system", dyn_root),
            ChatMessage::new(
                "user",
                "Analyze deployment pipeline telemetry and verify SLA compliance across clusters.",
            ),
        ];
        if i == 0 {
            msgs.push(ChatMessage::new(
                "tool",
                "leaked_aws=AKIAIOSFODNN7EXAMPLE contact=ops.acme@acme.io",
            ));
        } else if i == 1 {
            msgs.push(ChatMessage::new(
                "tool",
                "customer_ssn=123-45-6789 CAFÉ_RÉSUMÉ_ALERT",
            ));
        } else {
            msgs.push(ChatMessage::new(
                "assistant",
                format!("Clean SLA trajectory #{i} with zero secrets."),
            ));
        }
        spans.push(make_trajectory_span(
            "acme",
            "gpt-v1",
            SpanStatus::Ok,
            0.05,
            120.0 + (i as f64),
            msgs,
        ));
    }

    // 3. Tenant "globex" trajectories with distinct secret & canary terms (MUST NEVER LEAK TO ACME!).
    for i in 0..8usize {
        let msgs = vec![
            ChatMessage::new(
                "system",
                "GLOBEX_CONFIDENTIAL_SYSTEM_PROMPT strictly isolated tenant globex",
            ),
            ChatMessage::new(
                "tool",
                if i == 0 {
                    "GLOBEX_CANARY_TOKEN sk-proj-globexsecretkey0123456789abcdef012345"
                } else {
                    "GLOBEX_CANARY_TOKEN routine globex execution"
                },
            ),
        ];
        spans.push(make_trajectory_span(
            "globex",
            "gpt-v1",
            if i < 6 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            0.40,
            250.0,
            msgs,
        ));
    }

    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // 4. Custom table for Cohort Retention (`events_cohort`)
    db.query(
        "CREATE TABLE events_cohort (user_id String, day_bucket Int64, region String) ENGINE = MergeTree ORDER BY day_bucket",
    )
    .unwrap();
    // Cohort 0: 4 users in US (u1, u2, u3, u4)
    //   day 0: u1, u2, u3, u4 (4/4 = 1.00)
    //   day 1: u1, u2, u3     (3/4 = 0.75)
    //   day 2: u1, u2         (2/4 = 0.50)
    // Cohort 1: 2 users in US (u5, u6)
    //   day 1: u5, u6         (2/2 = 1.00)
    //   day 2: u5             (1/2 = 0.50)
    // Plus 1 EU user to verify WHERE filtering!
    db.query(
        "INSERT INTO events_cohort (user_id, day_bucket, region) VALUES \
         ('u1', 0, 'us'), ('u2', 0, 'us'), ('u3', 0, 'us'), ('u4', 0, 'us'), \
         ('u1', 1, 'us'), ('u2', 1, 'us'), ('u3', 1, 'us'), \
         ('u1', 2, 'us'), ('u2', 2, 'us'), \
         ('u5', 1, 'us'), ('u6', 1, 'us'), ('u5', 2, 'us'), \
         ('eu1', 0, 'eu'), ('eu1', 1, 'eu')",
    )
    .unwrap();

    // 5. Custom table for Drift & Correlation (`model_perf`)
    db.query(
        "CREATE TABLE model_perf (variant String, latency_ms Float64, x_val Float64, y_val Float64, z_val Float64, region String) ENGINE = MergeTree ORDER BY variant",
    )
    .unwrap();
    let mut perf_vals = Vec::new();
    for i in 1..=30 {
        let x = i as f64;
        let y = 2.5 * x + 10.0;
        let z = -x + 5.0;
        let lat_v1 = 100.0 + (i as f64) * 1.5;
        perf_vals.push(format!("('v1', {lat_v1}, {x}, {y}, {z}, 'us')"));
        let lat_v2 = 300.0 + (i as f64) * 2.5;
        perf_vals.push(format!("('v2', {lat_v2}, {x}, {y}, {z}, 'us')"));
    }
    // Add an EU outlier row to test WHERE region = 'us'
    perf_vals.push("('v1', 99999.0, 1.0, -5000.0, 5000.0, 'eu')".into());
    db.query(&format!(
        "INSERT INTO model_perf (variant, latency_ms, x_val, y_val, z_val, region) VALUES {}",
        perf_vals.join(", ")
    ))
    .unwrap();

    // 6. Custom table for Changepoints & MAD Anomalies (`latency_metrics`)
    db.query(
        "CREATE TABLE latency_metrics (seq_id Int64, service String, latency_ms Float64) ENGINE = MergeTree ORDER BY seq_id",
    )
    .unwrap();
    let mut metric_vals = Vec::new();
    for seq in 0..45i64 {
        let val = if seq == 12 {
            // Single isolated extreme outlier -> caught by rolling MAD!
            450.0
        } else if seq < 25 {
            10.0 + ((seq % 3) as f64) * 0.2
        } else {
            // Sustained regime shift from ~10 to ~55 -> caught by CUSUM!
            55.0 + ((seq % 3) as f64) * 0.2
        };
        metric_vals.push(format!("({seq}, 'checkout', {val})"));
    }
    metric_vals.push("(100, 'other_svc', 9999.0)".into());
    db.query(&format!(
        "INSERT INTO latency_metrics (seq_id, service, latency_ms) VALUES {}",
        metric_vals.join(", ")
    ))
    .unwrap();
}

#[test]
fn test_v180_sql_merkle_algebra_all_5_statements_and_exact_parity() {
    let dir = temp_db_dir("sql_merkle");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    seed_v180_dataset(&db);

    // 1. SCAN MERKLE_PII
    let pii_all = db.query("SCAN MERKLE_PII").unwrap();
    assert_eq!(
        pii_all.columns,
        vec![
            "span_id",
            "trace_id",
            "mask_hex",
            "kinds",
            "first_intro_node_hash"
        ]
    );
    assert_eq!(
        pii_all.rows.len(),
        3,
        "2 acme PII spans + 1 globex PII span expected"
    );

    let pii_acme = db.query("SCAN MERKLE_PII TENANT 'acme' LIMIT 2").unwrap();
    assert_eq!(pii_acme.rows.len(), 2);
    let mut seen_kinds: HashSet<String> = HashSet::new();
    for row in &pii_acme.rows {
        assert!(row[2].as_str().unwrap().starts_with("0x"));
        assert_eq!(row[4].as_str().unwrap().len(), 64);
        for k in row[3].as_array().unwrap() {
            seen_kinds.insert(k.as_str().unwrap().to_string());
        }
    }
    assert!(seen_kinds.contains("api_key"));
    assert!(seen_kinds.contains("email"));
    assert!(seen_kinds.contains("ssn"));

    let pii_lim1 = db.query("SCAN MERKLE_PII TENANT 'acme' LIMIT 1").unwrap();
    assert_eq!(pii_lim1.rows.len(), 1);

    // 2. SCAN MERKLE_PATTERNS (case-sensitive vs CASE_INSENSITIVE + multi-byte UTF-8)
    let pat_cs = db
        .query("SCAN MERKLE_PATTERNS ('retry_exhausted', '日本語クエリ') TENANT 'acme' LIMIT 5")
        .unwrap();
    assert_eq!(
        pat_cs.columns,
        vec![
            "span_id",
            "trace_id",
            "mask_hex",
            "matched_patterns",
            "first_intro_node_hash"
        ]
    );
    assert_eq!(pat_cs.rows.len(), 5);
    for row in &pat_cs.rows {
        assert_eq!(row[2].as_str().unwrap(), "0x3");
        let matched: Vec<&str> = row[3]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(matched, vec!["retry_exhausted", "日本語クエリ"]);
    }

    let pat_ci = db
        .query("SCAN MERKLE_PATTERNS ('café_résumé_alert') CASE_INSENSITIVE TENANT 'acme'")
        .unwrap();
    assert_eq!(pat_ci.rows.len(), 1);

    // 3. SEARCH MERKLE_BM25 + bit-exact parity against FactorizedMerkleDag::search_bm25_factorized
    let bm25_sql = db
        .query("SEARCH MERKLE_BM25 'deadlock_abort 日本語クエリ' TENANT 'acme' LIMIT 5")
        .unwrap();
    assert_eq!(
        bm25_sql.columns,
        vec!["rank", "span_id", "trace_id", "bm25_score", "doc_len"]
    );
    assert_eq!(bm25_sql.rows.len(), 5);
    let dag = FactorizedMerkleDag::from_db(&db, Some("acme")).unwrap();
    let direct = dag
        .search_bm25_factorized("deadlock_abort 日本語クエリ", 5)
        .unwrap();
    assert_eq!(bm25_sql.rows.len(), direct.hits.len());
    for (idx, (row, hit)) in bm25_sql.rows.iter().zip(direct.hits.iter()).enumerate() {
        assert_eq!(row[0].as_i64().unwrap(), (idx + 1) as i64);
        assert_eq!(row[1].as_str().unwrap(), hit.span_id);
        assert_eq!(row[2].as_str().unwrap(), hit.trace_id);
        let diff = (row[3].as_f64().unwrap() - hit.score).abs();
        assert!(diff < 1e-12, "BM25 SQL/direct score mismatch: {diff}");
        assert_eq!(row[4].as_i64().unwrap(), hit.doc_len as i64);
    }

    // 4. DISCOVER CAUSAL_FORKS
    let forks = db
        .query("DISCOVER CAUSAL_FORKS MIN_SUPPORT 5 TENANT 'acme' LIMIT 5")
        .unwrap();
    assert_eq!(
        forks.columns,
        vec![
            "rank",
            "depth",
            "fail_rate",
            "parent_fail_rate",
            "lift",
            "relative_risk",
            "chi2",
            "mi_bits",
            "wasted_usd",
            "subtree_total",
            "subtree_failed",
            "node_hash",
            "payload_preview"
        ]
    );
    assert!(!forks.rows.is_empty(), "must detect the broken_tool causal fork");
    let top = &forks.rows[0];
    assert_eq!(top[0].as_i64().unwrap(), 1);
    assert!(top[2].as_f64().unwrap() > 0.90, "fail_rate should be 14/15");
    assert!(top[4].as_f64().unwrap() > 0.40, "positive failure lift");
    assert!(top[6].as_f64().unwrap() > 20.0, "high Pearson chi2");
    assert!(top[7].as_f64().unwrap() > 0.5, "high mutual information bits");
    assert!(top[8].as_f64().unwrap() > 3.0, "wasted_usd > $3");
    assert_eq!(top[9].as_i64().unwrap(), 15);
    assert_eq!(top[10].as_i64().unwrap(), 14);
    assert!(
        top[12].as_str().unwrap().contains("unsafe_sql_migrator"),
        "payload_preview must point to the root-cause tool turn, got: {}",
        top[12].as_str().unwrap()
    );

    // 5. SIMULATE KV_ROUTING
    let sim = db
        .query("SIMULATE KV_ROUTING REPLICAS 4 INPUT_USD 3.0 CACHED_USD 0.30 TENANT 'acme'")
        .unwrap();
    assert_eq!(
        sim.columns,
        vec![
            "baseline_roots",
            "counterfactual_roots",
            "collapsed_nodes",
            "baseline_kv_hit_ratio",
            "counterfactual_kv_hit_ratio",
            "random_replica_hit_ratio",
            "routed_replica_hit_ratio",
            "monthly_refactor_savings_usd",
            "monthly_routing_savings_usd",
            "combined_monthly_savings_usd",
            "load_imbalance",
            "routing_rules_count"
        ]
    );
    assert_eq!(sim.rows.len(), 1);
    let srow = &sim.rows[0];
    let base_roots = srow[0].as_i64().unwrap();
    let cf_roots = srow[1].as_i64().unwrap();
    let collapsed = srow[2].as_i64().unwrap();
    assert!(
        base_roots > cf_roots,
        "stripping dynamic timestamp/UUID must collapse roots: base={base_roots}, cf={cf_roots}"
    );
    assert!(collapsed > 0);
    assert!(srow[4].as_f64().unwrap() > srow[3].as_f64().unwrap());
    assert!(srow[9].as_f64().unwrap() > 0.0, "combined monthly savings > 0");
    assert!(srow[11].as_i64().unwrap() >= 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v180_sql_vectorized_analytics_all_4_statements_spans_and_custom_tables() {
    let dir = temp_db_dir("sql_analytics");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    seed_v180_dataset(&db);

    // 6. ANALYZE COHORT_RETENTION (custom table with WHERE filter)
    let cohort = db
        .query("ANALYZE COHORT_RETENTION FROM events_cohort (user_id, day_bucket) WHERE region = 'us'")
        .unwrap();
    assert_eq!(
        cohort.columns,
        vec![
            "cohort_bucket",
            "cohort_size",
            "period_offset",
            "retained_count",
            "retention_rate"
        ]
    );
    // Cohort 0: periods 0,1,2 -> (4, 3, 2); Cohort 1: periods 0,1 -> (2, 1) => 5 rows total
    assert_eq!(cohort.rows.len(), 5);
    assert_eq!(cohort.rows[0][0].as_i64().unwrap(), 0);
    assert_eq!(cohort.rows[0][1].as_i64().unwrap(), 4);
    assert_eq!(cohort.rows[0][2].as_i64().unwrap(), 0);
    assert_eq!(cohort.rows[0][3].as_i64().unwrap(), 4);
    assert!((cohort.rows[0][4].as_f64().unwrap() - 1.0).abs() < 1e-12);
    assert_eq!(cohort.rows[1][3].as_i64().unwrap(), 3);
    assert!((cohort.rows[1][4].as_f64().unwrap() - 0.75).abs() < 1e-12);
    assert_eq!(cohort.rows[2][3].as_i64().unwrap(), 2);
    assert!((cohort.rows[2][4].as_f64().unwrap() - 0.50).abs() < 1e-12);
    assert_eq!(cohort.rows[3][0].as_i64().unwrap(), 1);
    assert_eq!(cohort.rows[3][1].as_i64().unwrap(), 2);
    assert_eq!(cohort.rows[4][3].as_i64().unwrap(), 1);
    assert!((cohort.rows[4][4].as_f64().unwrap() - 0.50).abs() < 1e-12);

    // 7. ANALYZE DRIFT (custom table AND spans!)
    let drift_custom = db
        .query("ANALYZE DRIFT FROM model_perf (latency_ms, variant = 'v1' VS 'v2') BINS 16 WHERE region = 'us'")
        .unwrap();
    assert_eq!(
        drift_custom.columns,
        vec![
            "baseline_count",
            "current_count",
            "psi",
            "jsd_bits",
            "symmetric_kl",
            "ks_statistic",
            "bins"
        ]
    );
    assert_eq!(drift_custom.rows.len(), 1);
    let dr = &drift_custom.rows[0];
    assert_eq!(dr[0].as_i64().unwrap(), 30);
    assert_eq!(dr[1].as_i64().unwrap(), 30);
    assert!(dr[2].as_f64().unwrap() > 1.0, "large distribution shift -> high PSI");
    assert!(dr[3].as_f64().unwrap() > 0.8, "disjoint distributions -> high JSD bits");
    assert!((dr[5].as_f64().unwrap() - 1.0).abs() < 1e-9, "disjoint KS = 1.0");
    assert_eq!(dr[6].as_i64().unwrap(), 16);

    // Also run ANALYZE DRIFT directly on `spans`!
    let drift_spans = db
        .query("ANALYZE DRIFT FROM spans (cost_usd, model = 'gpt-v1' VS 'gpt-v2') BINS 10")
        .unwrap();
    assert_eq!(drift_spans.rows.len(), 1);
    assert!(drift_spans.rows[0][0].as_i64().unwrap() >= 20);
    assert_eq!(drift_spans.rows[0][1].as_i64().unwrap(), 15);
    assert!(drift_spans.rows[0][5].as_f64().unwrap() > 0.5);

    // 8. DETECT CHANGEPOINTS (CUSUM + rolling MAD with ORDER BY + WHERE)
    let cp = db
        .query(
            "DETECT CHANGEPOINTS FROM latency_metrics (latency_ms) \
             ORDER BY seq_id DRIFT 2.0 THRESHOLD 15.0 MAD_WINDOW 7 MAD_Z 3.0 \
             WHERE service = 'checkout'",
        )
        .unwrap();
    assert_eq!(
        cp.columns,
        vec!["index", "kind", "value", "statistic", "direction"]
    );
    let has_cusum_shift = cp.rows.iter().any(|r| {
        r[1].as_str() == Some("cusum")
            && r[4].as_str() == Some("upward")
            && r[0].as_i64().unwrap() >= 25
    });
    let has_mad_spike = cp.rows.iter().any(|r| {
        r[1].as_str() == Some("mad")
            && r[0].as_i64() == Some(12)
            && (r[2].as_f64().unwrap() - 450.0).abs() < 1e-6
    });
    assert!(has_cusum_shift, "CUSUM must detect upward shift at index >= 25: {:?}", cp.rows);
    assert!(has_mad_spike, "MAD must detect isolated outlier at index 12: {:?}", cp.rows);

    // 9. ANALYZE CORRELATION (3 columns => 3 pairs with exact Pearson r + OLS)
    let corr = db
        .query("ANALYZE CORRELATION FROM model_perf (x_val, y_val, z_val) WHERE region = 'us'")
        .unwrap();
    assert_eq!(
        corr.columns,
        vec![
            "col_x",
            "col_y",
            "pearson_r",
            "ols_slope",
            "ols_intercept",
            "r_squared",
            "sample_count"
        ]
    );
    assert_eq!(corr.rows.len(), 3);
    // Pair (x_val, y_val): y = 2.5*x + 10.0
    assert_eq!(corr.rows[0][0].as_str().unwrap(), "x_val");
    assert_eq!(corr.rows[0][1].as_str().unwrap(), "y_val");
    assert!((corr.rows[0][2].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert!((corr.rows[0][3].as_f64().unwrap() - 2.5).abs() < 1e-9);
    assert!((corr.rows[0][4].as_f64().unwrap() - 10.0).abs() < 1e-9);
    assert!((corr.rows[0][5].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert_eq!(corr.rows[0][6].as_i64().unwrap(), 60);
    // Pair (x_val, z_val): z = -1.0*x + 5.0
    assert_eq!(corr.rows[1][0].as_str().unwrap(), "x_val");
    assert_eq!(corr.rows[1][1].as_str().unwrap(), "z_val");
    assert!((corr.rows[1][2].as_f64().unwrap() + 1.0).abs() < 1e-9);
    assert!((corr.rows[1][3].as_f64().unwrap() + 1.0).abs() < 1e-9);
    assert!((corr.rows[1][4].as_f64().unwrap() - 5.0).abs() < 1e-9);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v180_parser_validation_dos_bounds_and_utf8_safety() {
    let dir = temp_db_dir("dos_utf8");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 0 patterns & 65 patterns (> 64)
    assert!(db.query("SCAN MERKLE_PATTERNS ()").is_err());
    let pats_65 = (0..65)
        .map(|i| format!("'p{i}'"))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(db
        .query(&format!("SCAN MERKLE_PATTERNS ({pats_65})"))
        .is_err());
    assert!(db.query("SCAN MERKLE_PATTERNS ('')").is_err());

    // top_k / limit bounds (> 10_000 or 0)
    assert!(db.query("SCAN MERKLE_PII LIMIT 0").is_err());
    assert!(db.query("SCAN MERKLE_PII LIMIT 10001").is_err());
    assert!(db.query("SEARCH MERKLE_BM25 ''").is_err());
    assert!(db.query("SEARCH MERKLE_BM25 'hello' LIMIT 10001").is_err());
    assert!(db.query("DISCOVER CAUSAL_FORKS MIN_SUPPORT 0").is_err());
    assert!(db.query("DISCOVER CAUSAL_FORKS LIMIT 10001").is_err());

    // replicas (> 1024 or 0) & negative pricing
    assert!(db.query("SIMULATE KV_ROUTING REPLICAS 0").is_err());
    assert!(db.query("SIMULATE KV_ROUTING REPLICAS 1025").is_err());
    assert!(db.query("SIMULATE KV_ROUTING INPUT_USD -1.0").is_err());
    assert!(db.query("SIMULATE KV_ROUTING CACHED_USD -0.5").is_err());

    // bins (> 4096 or 0)
    assert!(db
        .query("ANALYZE DRIFT FROM spans (duration_ms, model = 'a' VS 'b') BINS 0")
        .is_err());
    assert!(db
        .query("ANALYZE DRIFT FROM spans (duration_ms, model = 'a' VS 'b') BINS 4097")
        .is_err());

    // changepoints bounds
    assert!(db
        .query("DETECT CHANGEPOINTS FROM spans (duration_ms) THRESHOLD 0")
        .is_err());
    assert!(db
        .query("DETECT CHANGEPOINTS FROM spans (duration_ms) DRIFT -0.1")
        .is_err());
    assert!(db
        .query("DETECT CHANGEPOINTS FROM spans (duration_ms) MAD_WINDOW 0")
        .is_err());

    // correlation column bounds (< 2 or > 32)
    assert!(db.query("ANALYZE CORRELATION FROM spans (duration_ms)").is_err());
    let cols_33 = (0..33)
        .map(|_| "duration_ms")
        .collect::<Vec<_>>()
        .join(", ");
    assert!(db
        .query(&format!("ANALYZE CORRELATION FROM spans ({cols_33})"))
        .is_err());

    // Syntax errors & multi-byte UTF-8 malformed inputs must return Err, never panic!
    for bad in [
        "SCAN UNKNOWN_OP",
        "SEARCH SOMETHING 'foo'",
        "DISCOVER INVALID",
        "SIMULATE INVALID",
        "SCAN MERKLE_PATTERNS ('🚀日本語_unterminated",
        "ANALYZE DRIFT FROM spans (duration_ms, model 'a' VS 'b')",
        "SCAN MERKLE_PII TENANT ''",
        "SCAN MERKLE_PII EXTRA_GARBAGE",
    ] {
        assert!(db.query(bad).is_err(), "expected parse/arg error for: {bad}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v180_live_http_endpoints_mcp_tools_and_strict_rbac_rls_isolation() {
    let dir = temp_db_dir("http_mcp_rbac");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["static_admin_key".into()];
    let db = TrajectDb::open(cfg).unwrap();
    seed_v180_dataset(&db);

    // Also create a custom multi-tenant table (`sec_metrics`) to verify custom-table RLS!
    db.query(
        "CREATE TABLE sec_metrics (tenant String, seq_id Int64, variant String, latency_ms Float64, tokens Float64, day_bucket Int64, user_id String) ENGINE = MergeTree ORDER BY seq_id",
    )
    .unwrap();
    let mut sec_rows = Vec::new();
    for i in 1..=20i64 {
        let variant = if i <= 10 { "v1" } else { "v2" };
        let lat_acme = if i <= 10 { 20.0 + i as f64 } else { 80.0 + i as f64 };
        let tok_acme = lat_acme * 3.0 + 5.0;
        sec_rows.push(format!(
            "('acme', {i}, '{variant}', {lat_acme}, {tok_acme}, {}, 'acme_u{}')",
            i % 3,
            i % 4
        ));
        let lat_globex = if i <= 10 { 500.0 + i as f64 } else { 900.0 + i as f64 };
        let tok_globex = lat_globex * 10.0;
        sec_rows.push(format!(
            "('globex', {i}, '{variant}', {lat_globex}, {tok_globex}, {}, 'globex_u{}')",
            i % 3,
            i % 4
        ));
    }
    db.query(&format!(
        "INSERT INTO sec_metrics (tenant, seq_id, variant, latency_ms, tokens, day_bucket, user_id) VALUES {}",
        sec_rows.join(", ")
    ))
    .unwrap();

    // Provision 4 distinct RBAC roles:
    // 1. superuser
    db.create_role(RoleDef {
        role_name: "role_super".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        api_key: Some("key_super".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 2. standard tenant role restricted to 'acme'
    db.create_role(RoleDef {
        role_name: "role_acme".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key_acme".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_acme_spans".into(),
        table_name: "spans".into(),
        role_name: "role_acme".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_acme_sec".into(),
        table_name: "sec_metrics".into(),
        role_name: "role_acme".into(),
        filter_column: "tenant".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 3. NON-SUPERUSER `can_admin = true` role restricted by RLS to 'acme'!
    //    CRITICAL SECURITY INVARIANT: `!role.is_superuser` MUST STILL ENFORCE RLS & TENANT SCOPE!
    db.create_role(RoleDef {
        role_name: "role_can_admin_acme".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key_can_admin".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_can_admin_spans".into(),
        table_name: "spans".into(),
        role_name: "role_can_admin_acme".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_can_admin_sec".into(),
        table_name: "sec_metrics".into(),
        role_name: "role_can_admin_acme".into(),
        filter_column: "tenant".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 4. role lacking SELECT on `spans` and `sec_metrics` (only allowed `scores`)
    db.create_role(RoleDef {
        role_name: "role_no_spans".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["scores".to_string()]),
        api_key: Some("key_no_spans".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // ── A. Direct SQL RBAC & RLS Enforcement (including non-superuser `can_admin`!) ──
    for role in ["role_acme", "role_can_admin_acme"] {
        // Omitting TENANT -> strictly scoped to 'acme' (2 PII spans, NOT 3!)
        let pii = db.query_as_role("SCAN MERKLE_PII", Some(role)).unwrap();
        assert_eq!(pii.rows.len(), 2, "{role} must see only 2 acme PII spans");

        // Searching globex canary without TENANT -> ZERO hits!
        let bm25 = db
            .query_as_role("SEARCH MERKLE_BM25 'GLOBEX_CANARY_TOKEN'", Some(role))
            .unwrap();
        assert_eq!(bm25.rows.len(), 0, "{role} MUST NOT see globex trajectories");

        // Explicit TENANT 'globex' -> PermissionDenied!
        for sql in [
            "SCAN MERKLE_PII TENANT 'globex'",
            "SCAN MERKLE_PATTERNS ('GLOBEX_CANARY_TOKEN') TENANT 'globex'",
            "SEARCH MERKLE_BM25 'GLOBEX_CANARY_TOKEN' TENANT 'globex'",
            "DISCOVER CAUSAL_FORKS MIN_SUPPORT 2 TENANT 'globex'",
            "SIMULATE KV_ROUTING REPLICAS 4 TENANT 'globex'",
        ] {
            let err = db.query_as_role(sql, Some(role)).unwrap_err();
            assert!(
                matches!(err, DbError::PermissionDenied(_)),
                "expected PermissionDenied for {role} on `{sql}`, got: {err:?}"
            );
        }

        // Custom table analytics under RLS: sees ONLY 20 acme rows (10 v1 + 10 v2), NOT 40!
        let dr = db
            .query_as_role(
                "ANALYZE DRIFT FROM sec_metrics (latency_ms, variant = 'v1' VS 'v2') BINS 8",
                Some(role),
            )
            .unwrap();
        assert_eq!(dr.rows[0][0].as_i64().unwrap(), 10);
        assert_eq!(dr.rows[0][1].as_i64().unwrap(), 10);

        let cr = db
            .query_as_role("ANALYZE CORRELATION FROM sec_metrics (latency_ms, tokens)", Some(role))
            .unwrap();
        assert_eq!(cr.rows[0][6].as_i64().unwrap(), 20);
        // Acme slope is 3.0 (globex slope is 10.0) -> proves zero globex row leakage!
        assert!((cr.rows[0][3].as_f64().unwrap() - 3.0).abs() < 1e-6);
    }

    // Role without spans/sec_metrics grant -> PermissionDenied on SQL!
    for sql in [
        "SCAN MERKLE_PII",
        "SCAN MERKLE_PATTERNS ('retry_exhausted')",
        "SEARCH MERKLE_BM25 'quorum_commit'",
        "DISCOVER CAUSAL_FORKS MIN_SUPPORT 5",
        "SIMULATE KV_ROUTING REPLICAS 4",
        "ANALYZE DRIFT FROM sec_metrics (latency_ms, variant = 'v1' VS 'v2')",
        "ANALYZE CORRELATION FROM sec_metrics (latency_ms, tokens)",
    ] {
        let err = db.query_as_role(sql, Some("role_no_spans")).unwrap_err();
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "expected PermissionDenied for role_no_spans on `{sql}`, got: {err:?}"
        );
    }

    // ── B. Live HTTP Server: ALL 9 Endpoints + ALL 6 MCP Tools + RBAC/RLS/resource-limit ──
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();

    // Unauthenticated -> 401
    let (st_unauth, _) = http_post_json(&srv.addr, "/api/v1/merkle/scan-pii", None, "{}");
    assert_eq!(st_unauth, 401);

    // 1. POST /api/v1/merkle/scan-pii (superuser sees 3; tenant_acme & can_admin_acme see 2; cross-tenant -> 403)
    let (st, j) = http_post_json(&srv.addr, "/api/v1/merkle/scan-pii", Some("key_super"), "{}");
    assert_eq!(st, 200);
    assert_eq!(j.get("matched_count").and_then(|v| v.as_i64()), Some(3));

    for k in ["key_acme", "key_can_admin"] {
        let (st_ok, j_ok) = http_post_json(&srv.addr, "/api/v1/merkle/scan-pii", Some(k), "{}");
        assert_eq!(st_ok, 200);
        assert_eq!(j_ok.get("matched_count").and_then(|v| v.as_i64()), Some(2));

        let (st_forb, _) = http_post_json(
            &srv.addr,
            "/api/v1/merkle/scan-pii",
            Some(k),
            r#"{"tenant":"globex"}"#,
        );
        assert_eq!(st_forb, 403, "{k} requesting globex MUST get 403");
    }
    let (st_no_sp, _) =
        http_post_json(&srv.addr, "/api/v1/merkle/scan-pii", Some("key_no_spans"), "{}");
    assert_eq!(st_no_sp, 403);

    // 2. POST /api/v1/merkle/scan-patterns
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/scan-patterns",
        Some("key_acme"),
        r#"{"patterns":["retry_exhausted","日本語クエリ"],"case_insensitive":false,"limit":4}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(
        j.get("matched_trajectories")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(4)
    );
    // Cross-tenant 403 + >64 patterns 400
    let (st_forb, _) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/scan-patterns",
        Some("key_can_admin"),
        r#"{"patterns":["GLOBEX_CANARY_TOKEN"],"tenant":"globex"}"#,
    );
    assert_eq!(st_forb, 403);
    let pats65_json = format!(
        r#"{{"patterns":[{}]}}"#,
        (0..65)
            .map(|i| format!(r#""p{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (st_dos, _) =
        http_post_json(&srv.addr, "/api/v1/merkle/scan-patterns", Some("key_super"), &pats65_json);
    assert_eq!(st_dos, 400);

    // 3. POST /api/v1/merkle/bm25
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/bm25",
        Some("key_acme"),
        r#"{"query":"deadlock_abort 日本語クエリ","top_k":5}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(j.get("hits").and_then(|v| v.as_array()).map(|a| a.len()), Some(5));
    // Non-superuser can_admin cannot see globex canary
    let (st_iso, j_iso) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/bm25",
        Some("key_can_admin"),
        r#"{"query":"GLOBEX_CANARY_TOKEN","top_k":5}"#,
    );
    assert_eq!(st_iso, 200);
    assert_eq!(
        j_iso.get("hits").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(0)
    );
    let (st_dos, _) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/bm25",
        Some("key_super"),
        r#"{"query":"test","top_k":10001}"#,
    );
    assert_eq!(st_dos, 400);

    // 4. POST /api/v1/merkle/causal-forks
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/causal-forks",
        Some("key_acme"),
        r#"{"min_support":5,"top_k":5}"#,
    );
    assert_eq!(st, 200);
    let findings = j.get("findings").and_then(|v| v.as_array()).unwrap();
    assert!(!findings.is_empty());
    assert!(findings[0]
        .get("payload_preview")
        .and_then(|v| v.as_str())
        .unwrap()
        .contains("unsafe_sql_migrator"));

    // 5. POST /api/v1/merkle/simulate-kv
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/simulate-kv",
        Some("key_acme"),
        r#"{"replicas":4,"input_usd_per_1m":3.0,"cached_input_usd_per_1m":0.30}"#,
    );
    assert_eq!(st, 200);
    assert!(j.get("counterfactual_collapsed_nodes").and_then(|v| v.as_i64()).unwrap() > 0);
    let (st_dos, _) = http_post_json(
        &srv.addr,
        "/api/v1/merkle/simulate-kv",
        Some("key_super"),
        r#"{"replicas":2048}"#,
    );
    assert_eq!(st_dos, 400);

    // 6. POST /api/v1/analytics/cohort-retention
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/cohort-retention",
        Some("key_super"),
        r#"{"table":"events_cohort","entity_col":"user_id","bucket_col":"day_bucket","where":"region = 'us'"}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(j.get("unique_entities").and_then(|v| v.as_i64()), Some(6));
    assert_eq!(j.get("rows").and_then(|v| v.as_array()).map(|a| a.len()), Some(5));

    // SQL literal escaping attempt in table field -> 400!
    let (st_inj, _) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/cohort-retention",
        Some("key_super"),
        r#"{"table":"events_cohort; DROP TABLE events_cohort","entity_col":"user_id","bucket_col":"day_bucket"}"#,
    );
    assert_eq!(st_inj, 400);

    // 7. POST /api/v1/analytics/drift (with RLS + resource-limit bins check)
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/drift",
        Some("key_can_admin"),
        r#"{"table":"sec_metrics","value_col":"latency_ms","split_col":"variant","baseline":"v1","current":"v2","bins":12}"#,
    );
    assert_eq!(st, 200);
    assert_eq!(j.get("baseline_count").and_then(|v| v.as_i64()), Some(10));
    assert_eq!(j.get("current_count").and_then(|v| v.as_i64()), Some(10));
    assert!(j.get("ks_statistic").and_then(|v| v.as_f64()).unwrap() > 0.9);

    let (st_dos, _) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/drift",
        Some("key_super"),
        r#"{"table":"model_perf","value_col":"latency_ms","split_col":"variant","baseline":"v1","current":"v2","bins":5000}"#,
    );
    assert_eq!(st_dos, 400);

    // 8. POST /api/v1/analytics/changepoints
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/changepoints",
        Some("key_super"),
        r#"{"table":"latency_metrics","value_col":"latency_ms","order_by":"seq_id","drift_k":2.0,"threshold_h":15.0,"mad_window":7,"mad_z":3.0,"where":"service = 'checkout'"}"#,
    );
    assert_eq!(st, 200);
    let evs = j.get("events").and_then(|v| v.as_array()).unwrap();
    assert!(evs.iter().any(|e| e.get("kind").and_then(|v| v.as_str()) == Some("cusum")));
    assert!(evs.iter().any(|e| e.get("kind").and_then(|v| v.as_str()) == Some("mad")));

    // 9. POST /api/v1/analytics/correlation (verifies RLS isolation on `sec_metrics`!)
    let (st, j) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/correlation",
        Some("key_acme"),
        r#"{"table":"sec_metrics","columns":["latency_ms","tokens"]}"#,
    );
    assert_eq!(st, 200);
    let pairs = j.get("pairs").and_then(|v| v.as_array()).unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].get("sample_count").and_then(|v| v.as_i64()), Some(20));
    assert!((pairs[0].get("ols_slope").and_then(|v| v.as_f64()).unwrap() - 3.0).abs() < 1e-6);

    let (st_no_sp, _) = http_post_json(
        &srv.addr,
        "/api/v1/analytics/correlation",
        Some("key_no_spans"),
        r#"{"table":"sec_metrics","columns":["latency_ms","tokens"]}"#,
    );
    assert_eq!(st_no_sp, 403);

    // ── C. Built-in MCP Server (`POST /mcp`): `tools/list` + ALL 6 New Tools + RLS ──
    let (st_list, list_resp) = mcp_call(&srv.addr, Some("key_super"), "tools/list", "{}");
    assert_eq!(st_list, 200);
    let tool_names: HashSet<String> = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(String::from))
        .collect();
    for expected in [
        "discover_causal_forks",
        "scan_merkle_pii",
        "search_merkle_bm25",
        "simulate_kv_routing",
        "analyze_drift",
        "detect_changepoints",
    ] {
        assert!(
            tool_names.contains(expected),
            "MCP tools/list missing required tool '{expected}'; found: {tool_names:?}"
        );
    }

    // Call ALL 6 MCP tools live over HTTP!
    let (err, txt) = mcp_tool_call(&srv.addr, Some("key_acme"), "discover_causal_forks", r#"{"min_support":5,"top_k":5}"#);
    assert!(!err, "discover_causal_forks failed: {txt}");
    assert!(txt.contains("unsafe_sql_migrator"));

    let (err, txt) = mcp_tool_call(&srv.addr, Some("key_acme"), "scan_merkle_pii", r#"{"limit":10}"#);
    assert!(!err, "scan_merkle_pii failed: {txt}");
    let pii_mcp = json::parse(&txt).unwrap();
    assert_eq!(pii_mcp.get("matched_count").and_then(|v| v.as_i64()), Some(2));

    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_acme"),
        "search_merkle_bm25",
        r#"{"query":"deadlock_abort","top_k":3}"#,
    );
    assert!(!err, "search_merkle_bm25 failed: {txt}");
    let bm_mcp = json::parse(&txt).unwrap();
    assert_eq!(bm_mcp.get("hits").and_then(|v| v.as_array()).map(|a| a.len()), Some(3));

    let (err, txt) = mcp_tool_call(&srv.addr, Some("key_acme"), "simulate_kv_routing", r#"{"replicas":4}"#);
    assert!(!err, "simulate_kv_routing failed: {txt}");
    let sim_mcp = json::parse(&txt).unwrap();
    assert!(sim_mcp.get("counterfactual_collapsed_nodes").and_then(|v| v.as_i64()).unwrap() > 0);

    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_acme"),
        "analyze_drift",
        r#"{"table":"sec_metrics","value_col":"latency_ms","split_col":"variant","baseline":"v1","current":"v2","bins":8}"#,
    );
    assert!(!err, "analyze_drift failed: {txt}");
    let dr_mcp = json::parse(&txt).unwrap();
    assert_eq!(dr_mcp.get("baseline_count").and_then(|v| v.as_i64()), Some(10));

    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "detect_changepoints",
        r#"{"table":"latency_metrics","value_col":"latency_ms","order_by":"seq_id","drift_k":2.0,"threshold_h":15.0,"mad_window":7,"mad_z":3.0,"where":"service = 'checkout'"}"#,
    );
    assert!(!err, "detect_changepoints failed: {txt}");
    let cp_mcp = json::parse(&txt).unwrap();
    assert!(!cp_mcp.get("events").and_then(|v| v.as_array()).unwrap().is_empty());

    // MCP strict cross-tenant & non-superuser `can_admin` isolation!
    for k in ["key_acme", "key_can_admin"] {
        let (err, txt) = mcp_tool_call(
            &srv.addr,
            Some(k),
            "scan_merkle_pii",
            r#"{"tenant":"globex"}"#,
        );
        assert!(err, "MCP scan_merkle_pii cross-tenant MUST fail for {k}: {txt}");
        assert!(txt.to_ascii_lowercase().contains("permission denied"));

        let (err, txt) = mcp_tool_call(
            &srv.addr,
            Some(k),
            "search_merkle_bm25",
            r#"{"query":"GLOBEX_CANARY_TOKEN"}"#,
        );
        assert!(!err);
        let parsed = json::parse(&txt).unwrap();
        assert_eq!(parsed.get("hits").and_then(|v| v.as_array()).map(|a| a.len()), Some(0));
    }

    // Role without spans/sec_metrics grant -> MCP tool returns isError: true!
    let (err, txt) = mcp_tool_call(&srv.addr, Some("key_no_spans"), "discover_causal_forks", "{}");
    assert!(err, "role_no_spans must be denied in MCP: {txt}");
    assert!(txt.to_ascii_lowercase().contains("permission denied"));

    // ── D. Live Python & TypeScript SDK Client Verification against Running Server! ──
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let py_script = format!(
        r#"
import sys
sys.path.insert(0, r"{py_dir}")
from trajectdb import TrajectClient
with TrajectClient(base_url="http://{addr}", api_key="key_super") as c:
    r1 = c.scan_merkle_pii(tenant="acme", limit=5)
    assert r1["matched_count"] == 2, r1
    r2 = c.scan_merkle_patterns(["retry_exhausted", "日本語クエリ"], tenant="acme", limit=3)
    assert len(r2["matched_trajectories"]) == 3, r2
    r3 = c.search_merkle_bm25("deadlock_abort", top_k=3, tenant="acme")
    assert len(r3["hits"]) == 3, r3
    r4 = c.discover_causal_forks(min_support=5, top_k=5, tenant="acme")
    assert len(r4["findings"]) >= 1, r4
    r5 = c.simulate_kv_routing(replicas=4, tenant="acme")
    assert r5["counterfactual_collapsed_nodes"] > 0, r5
    r6 = c.analyze_cohort_retention("events_cohort", "user_id", "day_bucket", where="region = 'us'")
    assert r6["unique_entities"] == 6, r6
    r7 = c.analyze_drift("model_perf", "latency_ms", "variant", "v1", "v2", bins=12, where="region = 'us'")
    assert r7["baseline_count"] == 30 and r7["ks_statistic"] > 0.9, r7
    r8 = c.detect_changepoints("latency_metrics", "latency_ms", order_by="seq_id", drift_k=2.0, threshold_h=15.0, mad_window=7, mad_z=3.0, where="service = 'checkout'")
    assert len(r8["events"]) >= 2, r8
    r9 = c.analyze_correlation("model_perf", ["x_val", "y_val", "z_val"], where="region = 'us'")
    assert len(r9["pairs"]) == 3 and abs(r9["pairs"][0]["ols_slope"] - 2.5) < 1e-6, r9
print("PY_SDK_LIVE_OK")
"#,
        py_dir = manifest_dir.join("sdk/python").display(),
        addr = srv.addr
    );
    if let Ok(out) = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
    {
        assert!(
            out.status.success(),
            "Python SDK live E2E failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("PY_SDK_LIVE_OK"));
    }

    let ts_path = manifest_dir.join("sdk/typescript/trajectdb.ts");
    let ts_script = format!(
        r#"
import {{ TrajectClient }} from "file://{ts_path}";
const c = new TrajectClient({{ baseUrl: "http://{addr}", apiKey: "key_super" }});
try {{
  const r1 = await c.scanMerklePii({{ tenant: "acme", limit: 5 }});
  if (r1.matched_count !== 2) throw new Error("scanMerklePii: " + JSON.stringify(r1));
  const r2 = await c.scanMerklePatterns(["retry_exhausted", "日本語クエリ"], {{ tenant: "acme", limit: 3 }});
  if (r2.matched_trajectories.length !== 3) throw new Error("scanMerklePatterns");
  const r3 = await c.searchMerkleBm25("deadlock_abort", {{ top_k: 3, tenant: "acme" }});
  if (r3.hits.length !== 3) throw new Error("searchMerkleBm25");
  const r4 = await c.discoverCausalForks({{ min_support: 5, top_k: 5, tenant: "acme" }});
  if (r4.findings.length < 1) throw new Error("discoverCausalForks");
  const r5 = await c.simulateKvRouting({{ replicas: 4, tenant: "acme" }});
  if (r5.counterfactual_collapsed_nodes <= 0) throw new Error("simulateKvRouting");
  const r6 = await c.analyzeCohortRetention({{ table: "events_cohort", entity_col: "user_id", bucket_col: "day_bucket", where: "region = 'us'" }});
  if (r6.unique_entities !== 6) throw new Error("analyzeCohortRetention");
  const r7 = await c.analyzeDrift({{ table: "model_perf", value_col: "latency_ms", split_col: "variant", baseline: "v1", current: "v2", bins: 12, where: "region = 'us'" }});
  if (r7.baseline_count !== 30) throw new Error("analyzeDrift");
  const r8 = await c.detectChangepoints({{ table: "latency_metrics", value_col: "latency_ms", order_by: "seq_id", drift_k: 2.0, threshold_h: 15.0, mad_window: 7, mad_z: 3.0, where: "service = 'checkout'" }});
  if (r8.events.length < 2) throw new Error("detectChangepoints");
  const r9 = await c.analyzeCorrelation({{ table: "model_perf", columns: ["x_val", "y_val", "z_val"], where: "region = 'us'" }});
  if (r9.pairs.length !== 3) throw new Error("analyzeCorrelation");
  console.log("TS_SDK_LIVE_OK");
}} finally {{
  c.close();
}}
"#,
        ts_path = ts_path.display(),
        addr = srv.addr
    );
    if let Ok(out) = std::process::Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&ts_script)
        .output()
    {
        // Node 22.6+ supports native TS stripping; assert success when available.
        if out.status.success() {
            assert!(String::from_utf8_lossy(&out.stdout).contains("TS_SDK_LIVE_OK"));
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("ERR_UNKNOWN_FILE_EXTENSION"),
                "TypeScript SDK live E2E failed unexpectedly:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                stderr
            );
        }
    }

    drop(srv);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v180_release_workflow_and_prebuilt_dockerfile_integrity() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let df_prebuilt =
        std::fs::read_to_string(root.join("deploy/Dockerfile.prebuilt")).expect("read Dockerfile.prebuilt");
    assert!(df_prebuilt.contains("ARG TARGETARCH"));
    assert!(df_prebuilt.contains("binaries/linux-${TARGETARCH}/trajectdb"));
    assert!(df_prebuilt.contains("/usr/local/bin/trajectdb"));
    assert!(df_prebuilt.contains("USER 10001:10001"));
    assert!(df_prebuilt.contains("EXPOSE 4317 4318 5432 7000 8081"));
    assert!(df_prebuilt.contains("VOLUME [\"/data\"]"));
    assert!(df_prebuilt.contains("ENTRYPOINT [\"/usr/local/bin/trajectdb\"]"));
    assert!(df_prebuilt.contains("HEALTHCHECK"));
    let df_root = std::fs::read_to_string(root.join("Dockerfile")).expect("read Dockerfile");
    for (name, text) in [("Dockerfile", &df_root), ("deploy/Dockerfile.prebuilt", &df_prebuilt)] {
        let health = text
            .lines()
            .find(|l| l.starts_with("HEALTHCHECK"))
            .unwrap_or_else(|| panic!("{name} must define a HEALTHCHECK"));
        assert!(health.contains("\"healthcheck\""), "{name}: {health}");
        assert!(
            !health.contains("--url"),
            "{name}: HEALTHCHECK must not pass --url so TRAJECTDB_HEALTH_URL applies: {health}"
        );
    }
    assert!(
        !df_prebuilt.contains("cargo build"),
        "Dockerfile.prebuilt MUST NOT compile Rust under QEMU!"
    );

    let wf = std::fs::read_to_string(root.join(".github/workflows/release.yml"))
        .expect("read release.yml");
    let pub_idx = wf
        .find("publish-container:")
        .expect("missing publish-container job");
    let pub_section = &wf[pub_idx..];
    assert!(pub_section.contains("needs: [build-binaries]"));
    assert!(pub_section.contains("release-x86_64-unknown-linux-gnu"));
    assert!(pub_section.contains("release-aarch64-unknown-linux-gnu"));
    assert!(pub_section.contains("binaries/linux-amd64"));
    assert!(pub_section.contains("binaries/linux-arm64"));
    assert!(pub_section.contains("file: deploy/Dockerfile.prebuilt"));
    assert!(pub_section.contains("platforms: linux/amd64,linux/arm64"));
    assert!(pub_section.contains("sbom: true"));
    assert!(pub_section.contains("provenance: mode=max"));
    assert!(pub_section.contains("actions/attest-build-provenance@v4"));
    assert!(pub_section.contains("github-release:"));
}

#[test]
fn merkle_bm25_tied_cutoff_is_stable_across_rebuilds() {
    use trajectdb::query::dag_algebra::{TrajectoryMeta, TurnInput};

    // A fresh SQL query and a direct DAG rebuild can enumerate the same
    // trajectories in different orders. All four documents tie at rank two.
    let ids = [("b", "1"), ("a", "2"), ("a", "1"), ("b", "2")];
    for order in [[0, 1, 2, 3], [3, 2, 0, 1]] {
        let mut dag = FactorizedMerkleDag::new();
        for i in order {
            dag.add_trajectory(
                &[TurnInput::new("tool", b"database retry")],
                TrajectoryMeta {
                    trace_id: ids[i].0.into(),
                    span_id: ids[i].1.into(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let result = dag.search_bm25_factorized("retry", 2).unwrap();
        let hits: Vec<_> = result
            .hits
            .iter()
            .map(|hit| (hit.trace_id.as_str(), hit.span_id.as_str()))
            .collect();
        assert_eq!(hits, [("a", "1"), ("a", "2")]);
        assert_eq!(result.hits[0].score, result.hits[1].score);
    }
}
