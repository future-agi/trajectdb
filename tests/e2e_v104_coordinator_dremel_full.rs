//! End-to-End 4-Shard Coordinator Dremel, `HYBRID SEARCH`, `EXPLAIN`/`EXPLAIN ANALYZE`,
//! `SELECT DISTINCT`, Post-Aggregation Decomposition, Single-Shard `scores`/`traces` Routing,
//! and Full 134-Template Zero-Rejection Verification (`v1.0.4`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, validate_coordinator_multi_shard_sql,
    CoordinatorClickHouseHandler, CoordinatorConfig, CoordinatorQueryPlanKind,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
use trajectdb::server::http::spawn_server;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_v104_coord_dremel_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_req_raw(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    content_type: &str,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect coordinator");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let hdr = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header separator");
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let raw_body = &raw[sep + 4..];
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    if is_chunked {
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw_body.len() {
            let Some(crlf) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz_hex = String::from_utf8_lossy(&raw_body[pos..pos + crlf]);
            let sz = usize::from_str_radix(sz_hex.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            pos += crlf + 2;
            if sz == 0 {
                break;
            }
            let end = (pos + sz).min(raw_body.len());
            decoded.extend_from_slice(&raw_body[pos..end]);
            pos = (end + 2).min(raw_body.len());
        }
        (status, decoded)
    } else {
        (status, raw_body.to_vec())
    }
}

fn http_json(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let (st, bytes) = http_req_raw(addr, method, path, body.as_bytes(), "application/json");
    (st, String::from_utf8_lossy(&bytes).into_owned())
}

fn coord_query_status(addr: &str, sql: &str) -> (u16, String) {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(m).to_canonical_string();
    http_json(addr, "POST", "/api/v1/query", &body)
}

fn coord_query_ok(addr: &str, sql: &str) -> JsonValue {
    let (st, body) = coord_query_status(addr, sql);
    assert_eq!(st, 200, "coordinator query failed ({st}): {body}\nSQL: {sql}");
    json::parse(&body).expect("valid JSON response")
}

fn coord_rows(v: &JsonValue) -> Vec<Vec<JsonValue>> {
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    v.get("rows")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .map(|row| match row {
                    JsonValue::Array(a) => a.clone(),
                    JsonValue::Object(m) => cols
                        .iter()
                        .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect(),
                    other => vec![other.clone()],
                })
                .collect()
        })
        .unwrap_or_default()
}

fn approx_eq(a: f64, b: f64, rel: f64, abs: f64) -> bool {
    let diff = (a - b).abs();
    diff <= abs || diff <= rel * a.abs().max(b.abs())
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[test]
fn test_v104_coordinator_4shard_dremel_hybrid_explain_distinct_and_routing() {
    let base = temp_dir("4shard_parity");
    let gt_db = TrajectDb::open(DbConfig::new(base.join("ground_truth"))).unwrap();

    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..4u32 {
        let sdb = TrajectDb::open(DbConfig::new(base.join(format!("shard_{sid}")))).unwrap();
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(sdb);
        shard_srvs.push(srv);
    }

    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    // Create physical `traces` table across all 4 shards + ground truth
    let create_traces_ddl = "CREATE TABLE IF NOT EXISTS traces ( \
        id String, project_id String, name String, session_id String, \
        error_analysis_status String, created_at DateTime64(6) \
    ) ENGINE = ReplacingMergeTree() ORDER BY (project_id, id)";
    coord_query_ok(&coord_addr, create_traces_ddl);
    gt_db.query(create_traces_ddl).unwrap();

    let proj_main = "e1e00001-0000-4000-8000-000000000001";
    let proj_empty = "5a000099-0000-4000-8000-000000000099";
    let eval_cfg = "7b904873-65df-4d87-9004-c60cd3d360ec";
    let models = ["gpt-4o", "claude-3-7-sonnet", "gemini-2.5-flash", "llama-3.3-70b"];
    let providers = ["openai", "anthropic", "google", "meta"];
    let eval_names = ["hallucination_free", "context_relevance", "latency_sla_pass"];

    // 1. Ingest 48 traces (144 spans) + 48 traces-table rows + 96 eval scores across all 4 shards!
    let base_ns: u64 = 1_762_000_000_000_000_000; // 2025-11-01T...
    let mut sample_trace_dashed = String::new();
    let mut span_batch = Vec::new();
    let mut score_batch = Vec::new();
    let mut trace_ndjson_lines = Vec::new();

    for t in 0..48usize {
        let tid_dashed = format!("11111111-2222-4333-8444-{:012x}", t + 1);
        if t == 7 {
            sample_trace_dashed = tid_dashed.clone();
        }
        let session_id = format!("22222222-3333-4444-8555-{:012x}", (t % 12) + 1);
        let user_id = format!("33333333-4444-4555-8666-{:012x}", (t % 16) + 1);
        let hour_offset_ns = ((t % 6) as u64) * 3_600_000_000_000;

        for s in 0..3usize {
            let idx = t * 3 + s;
            let span_id_hex = format!("{:016x}", idx + 1);
            let m_idx = idx % models.len();
            let model = models[m_idx];
            let provider = providers[m_idx];
            let is_err = (idx % 5) == 0;
            let status = if is_err { "ERROR" } else { "OK" };
            let start_ns = base_ns + hour_offset_ns + ((idx as u64) * 1_000_000_000);
            let dur_ms = 50.0 + ((idx % 25) as f64) * 17.5;
            let end_ns = start_ns + ((dur_ms * 1_000_000.0) as u64);
            let cost = 0.002 + ((idx % 10) as f64) * 0.0015;
            let p_toks = 120 + (idx as i64 % 8) * 40;
            let c_toks = 60 + (idx as i64 % 5) * 25;
            let input_txt = if idx % 3 == 0 {
                format!(
                    "voice agent barge-in audio latency spike tok_voice_barge_in trace={t} step={s}"
                )
            } else {
                format!(
                    "standard customer rag citation pipeline tok_citation_verified_ok trace={t} step={s}"
                )
            };
            let output_txt = if is_err {
                format!("upstream gateway 504 timeout error trace={t} step={s}")
            } else {
                format!("verified grounded response ok trace={t} step={s}")
            };

            let mut attrs = BTreeMap::new();
            attrs.insert("project_id".into(), JsonValue::String(proj_main.into()));
            attrs.insert("provider".into(), JsonValue::String(provider.into()));
            attrs.insert(
                "service_name".into(),
                JsonValue::String(if t % 2 == 0 {
                    "checkout-agent".into()
                } else {
                    "rag-research-pipeline".into()
                }),
            );
            attrs.insert(
                "observation_type".into(),
                JsonValue::String(if s == 0 { "LLM" } else { "TOOL" }.into()),
            );
            attrs.insert("environment".into(), JsonValue::String("production".into()));

            let mut sp = BTreeMap::new();
            sp.insert("trace_id".into(), JsonValue::String(tid_dashed.clone()));
            sp.insert("span_id".into(), JsonValue::String(span_id_hex));
            if s > 0 {
                sp.insert(
                    "parent_span_id".into(),
                    JsonValue::String(format!("{:016x}", t * 3 + 1)),
                );
            }
            sp.insert("name".into(), JsonValue::String(format!("step_{s}_{model}")));
            sp.insert(
                "kind".into(),
                JsonValue::String(if s == 0 { "LLM" } else { "TOOL" }.into()),
            );
            sp.insert("model".into(), JsonValue::String(model.into()));
            sp.insert("status".into(), JsonValue::String(status.into()));
            sp.insert("start_ns".into(), JsonValue::Int(start_ns as i64));
            sp.insert("end_ns".into(), JsonValue::Int(end_ns as i64));
            sp.insert("cost_usd".into(), JsonValue::Float(cost));
            sp.insert("input_tokens".into(), JsonValue::Int(p_toks));
            sp.insert("output_tokens".into(), JsonValue::Int(c_toks));
            sp.insert("user_id".into(), JsonValue::String(user_id.clone()));
            sp.insert("session_id".into(), JsonValue::String(session_id.clone()));
            sp.insert("input_text".into(), JsonValue::String(input_txt));
            sp.insert("output_text".into(), JsonValue::String(output_txt));
            sp.insert("attributes".into(), JsonValue::Object(attrs));
            let sp_val = JsonValue::Object(sp);
            span_batch.push(sp_val.clone());

            let parsed_sp = trajectdb::model::span::Span::from_json(&sp_val).unwrap();
            gt_db.ingest_span(parsed_sp).unwrap();
        }

        // Physical `traces` row
        let mut tr = BTreeMap::new();
        tr.insert("id".into(), JsonValue::String(tid_dashed.clone()));
        tr.insert("project_id".into(), JsonValue::String(proj_main.into()));
        tr.insert("name".into(), JsonValue::String(format!("trace_name_{t}")));
        tr.insert("session_id".into(), JsonValue::String(session_id.clone()));
        tr.insert(
            "error_analysis_status".into(),
            JsonValue::String("COMPLETED".into()),
        );
        tr.insert(
            "created_at".into(),
            JsonValue::String(format!("2025-11-01 {:02}:15:00.000000", t % 6)),
        );
        let tr_json = JsonValue::Object(tr).to_canonical_string();
        trace_ndjson_lines.push(tr_json);

        // 2 Eval scores per trace
        for e in 0..2usize {
            let sc_idx = t * 2 + e;
            let ev_name = eval_names[sc_idx % eval_names.len()];
            let val_num = 0.25 + ((sc_idx % 11) as f64) * 0.07;
            let passed = val_num >= 0.55;
            let created_ns = base_ns + hour_offset_ns + ((sc_idx as u64) * 500_000_000);
            let mut sc = BTreeMap::new();
            sc.insert("score_id".into(), JsonValue::String(format!("sc_{t}_{e}")));
            sc.insert("trace_id".into(), JsonValue::String(tid_dashed.clone()));
            sc.insert(
                "span_id".into(),
                JsonValue::String(format!("{:016x}", t * 3 + 1)),
            );
            sc.insert("project_id".into(), JsonValue::String(proj_main.into()));
            sc.insert(
                "custom_eval_config_id".into(),
                JsonValue::String(eval_cfg.into()),
            );
            sc.insert("name".into(), JsonValue::String(ev_name.into()));
            sc.insert("value_num".into(), JsonValue::Float(val_num));
            sc.insert("value_bool".into(), JsonValue::Bool(passed));
            sc.insert("pass".into(), JsonValue::Bool(passed));
            sc.insert("source".into(), JsonValue::String("llm_judge".into()));
            sc.insert("created_ns".into(), JsonValue::Int(created_ns as i64));
            let sc_val = JsonValue::Object(sc);
            score_batch.push(sc_val.clone());

            let parsed_sc = trajectdb::model::eval::EvalScore::from_json(&sc_val).unwrap();
            gt_db.ingest_scores_as_role(vec![parsed_sc], None).unwrap();
        }
    }

    let (st_sp, body_sp) = http_json(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &JsonValue::Array(span_batch).to_canonical_string(),
    );
    assert!(
        (200..300).contains(&st_sp),
        "span batch ingest failed ({st_sp}): {body_sp}"
    );

    let (st_sc, body_sc) = http_json(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &JsonValue::Array(score_batch).to_canonical_string(),
    );
    assert!(
        (200..300).contains(&st_sc),
        "score batch ingest failed ({st_sc}): {body_sc}"
    );

    let trace_insert_payload = format!(
        "INSERT INTO traces FORMAT JSONEachRow\n{}",
        trace_ndjson_lines.join("\n")
    );
    let (st_tr, body_tr) = http_req_raw(
        &coord_addr,
        "POST",
        "/",
        trace_insert_payload.as_bytes(),
        "text/plain",
    );
    assert_eq!(
        st_tr,
        200,
        "traces insert failed ({st_tr}): {}",
        String::from_utf8_lossy(&body_tr)
    );
    for line in &trace_ndjson_lines {
        if let JsonValue::Object(m) = json::parse(line).unwrap() {
            gt_db.insert_custom_rows("traces", vec![m]).unwrap();
        }
    }

    // Flush all 4 shards + ground truth so FST / HNSW / `.tseg` / `.tsst` indexes are materialized!
    let (st_fl, _) = http_json(&coord_addr, "POST", "/api/v1/admin/flush", "{}");
    assert_eq!(st_fl, 200);
    gt_db.flush().unwrap();

    // Verify spans are genuinely spread across all 4 shards!
    for (sid, sdb) in shard_dbs.iter().enumerate() {
        let cnt = sdb.query("SELECT count() FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert!(cnt > 0, "shard {sid} must own > 0 spans (got {cnt})");
    }

    // ── 1. HYBRID SEARCH cross-shard top-K merge (HTTP + ClickHouse HTTP + Arrow Flight + TCP) ──
    let hybrid_sql = "HYBRID SEARCH 'voice agent barge-in audio latency spike tok_voice_barge_in' LIMIT 7";
    let hs_res = coord_query_ok(&coord_addr, hybrid_sql);
    assert_eq!(
        hs_res.get("shards_queried").and_then(|x| x.as_i64()),
        Some(4),
        "HYBRID SEARCH must scatter across all 4 shards"
    );
    let hs_rows = coord_rows(&hs_res);
    assert_eq!(hs_rows.len(), 7, "HYBRID SEARCH LIMIT 7 must return 7 merged top-K rows");
    let mut prev_score = f64::INFINITY;
    let mut seen_ids = std::collections::HashSet::new();
    for r in &hs_rows {
        let tid = r[0].as_str().unwrap();
        let sid = r[1].as_str().unwrap();
        let score = r[2].as_f64().unwrap();
        assert!(
            score <= prev_score + 1e-12,
            "HYBRID SEARCH rows must be sorted by rrf_score DESC: {score} > {prev_score}"
        );
        prev_score = score;
        assert!(
            seen_ids.insert((tid.to_string(), sid.to_string())),
            "HYBRID SEARCH must not return duplicate hits"
        );
    }

    // Verify HYBRID SEARCH via ClickHouse HTTP interface (`GET /?query=...&default_format=JSON`)
    let ch_hs_path = format!(
        "/?query={}&default_format=JSON",
        url_encode_query(hybrid_sql)
    );
    let (ch_st, ch_body) = http_json(&coord_addr, "GET", &ch_hs_path, "");
    assert_eq!(ch_st, 200, "ClickHouse HTTP HYBRID SEARCH failed: {ch_body}");
    let ch_hs_json = json::parse(&ch_body).unwrap();
    assert_eq!(ch_hs_json.get("rows").and_then(|x| x.as_i64()), Some(7));

    // Verify HYBRID SEARCH via Arrow Flight (`/api/v1/flight/query`)
    let mut fl_obj = BTreeMap::new();
    fl_obj.insert("query".into(), JsonValue::String(hybrid_sql.into()));
    let (fl_st, fl_bytes) = http_req_raw(
        &coord_addr,
        "POST",
        "/api/v1/flight/query",
        JsonValue::Object(fl_obj).to_canonical_string().as_bytes(),
        "application/json",
    );
    assert_eq!(fl_st, 200, "Arrow Flight HYBRID SEARCH failed");
    assert!(!fl_bytes.is_empty(), "Arrow Flight HYBRID SEARCH returned empty stream");

    // ── 2. EXPLAIN, EXPLAIN ANALYZE, and EXPLAIN ESTIMATE (cross-shard + single-shard pinned) ──
    let exp_sql = format!(
        "EXPLAIN SELECT model, count() AS n FROM spans WHERE project_id = '{proj_main}' GROUP BY model"
    );
    let exp_res = coord_query_ok(&coord_addr, &exp_sql);
    assert_eq!(exp_res.get("shards_queried").and_then(|x| x.as_i64()), Some(4));
    let exp_rows = coord_rows(&exp_res);
    assert_eq!(exp_rows.len(), 5, "4 shards + 1 coordinator_summary row");
    assert_eq!(exp_rows[0][0].as_str(), Some("shard_0"));
    assert_eq!(exp_rows[3][0].as_str(), Some("shard_3"));
    assert_eq!(exp_rows[4][0].as_str(), Some("coordinator_summary"));
    assert!(
        exp_rows[4][1]
            .as_str()
            .unwrap_or("")
            .contains("DistributedExplain: shards_queried=4"),
        "missing summary line: {:?}",
        exp_rows[4]
    );

    let expa_sql = format!(
        "EXPLAIN ANALYZE SELECT model, count() AS n FROM spans WHERE project_id = '{proj_main}' GROUP BY model"
    );
    let expa_res = coord_query_ok(&coord_addr, &expa_sql);
    assert_eq!(expa_res.get("shards_queried").and_then(|x| x.as_i64()), Some(4));
    let expa_rows = coord_rows(&expa_res);
    assert_eq!(expa_rows.len(), 5, "4 shards + 1 coordinator_summary row");
    let summary_str = expa_rows[4][1].as_str().unwrap_or("");
    assert!(
        summary_str.contains("DistributedExplainAnalyze: shards_queried=4")
            && summary_str.contains("segments_scanned=")
            && summary_str.contains("segments_pruned=")
            && summary_str.contains("rows_scanned="),
        "unexpected EXPLAIN ANALYZE summary: {summary_str}"
    );

    let expe_sql = "EXPLAIN ESTIMATE SELECT count() FROM spans";
    let expe_res = coord_query_ok(&coord_addr, expe_sql);
    assert_eq!(expe_res.get("shards_queried").and_then(|x| x.as_i64()), Some(4));
    let expe_rows = coord_rows(&expe_res);
    assert_eq!(expe_rows.len(), 1);
    assert_eq!(
        expe_rows[0][3].as_i64(),
        Some(144),
        "EXPLAIN ESTIMATE must sum rows across all 4 shards"
    );

    // Pinned single-shard EXPLAIN ANALYZE (`trace_id = '...'` -> hits 1 shard!)
    let expa_pinned = format!(
        "EXPLAIN ANALYZE SELECT score_id, name, value_num FROM scores WHERE project_id = '{proj_main}' AND trace_id = '{sample_trace_dashed}'"
    );
    let expa_p_res = coord_query_ok(&coord_addr, &expa_pinned);
    assert_eq!(
        expa_p_res.get("shards_queried").and_then(|x| x.as_i64()),
        Some(1),
        "EXPLAIN ANALYZE with pinned trace_id must route to exactly 1 shard"
    );

    // Mutating EXPLAIN ANALYZE MUST STILL be rejected!
    let (mut_exp_st, _) = coord_query_status(&coord_addr, "EXPLAIN ANALYZE DELETE FROM spans");
    assert_eq!(mut_exp_st, 400, "mutating EXPLAIN ANALYZE must be rejected");

    // ── 3. Post-Aggregation Compound Expressions (`CASE WHEN`, ratios, `STDDEV`/`VAR`, `PASS_AT_K`, scalar wrappers) ──
    // 3a. KPI summary with `CASE WHEN count() = 0 THEN 0.0 ELSE (COUNT_IF(...) * 100.0) / count() END`
    let q_kpi = format!(
        "SELECT count() AS total_spans, uniq(trace_id) AS total_traces, COUNT_IF(status = 'ERROR') AS error_count, \
         CASE WHEN count() = 0 THEN 0.0 ELSE (COUNT_IF(status = 'ERROR') * 100.0) / count() END AS error_rate_pct, \
         avg(latency_ms) AS avg_latency_ms, P50(latency_ms) AS p50_ms, P95(latency_ms) AS p95_ms, P99(latency_ms) AS p99_ms \
         FROM spans WHERE project_id = '{proj_main}'"
    );
    let d_kpi = coord_rows(&coord_query_ok(&coord_addr, &q_kpi));
    let g_kpi = gt_db.query(&q_kpi).unwrap().rows;
    assert_eq!(d_kpi.len(), 1);
    assert_eq!(d_kpi[0][0], g_kpi[0][0], "total_spans parity");
    assert_eq!(d_kpi[0][2], g_kpi[0][2], "error_count parity");
    assert!(
        approx_eq(
            d_kpi[0][3].as_f64().unwrap(),
            g_kpi[0][3].as_f64().unwrap(),
            1e-9,
            1e-9
        ),
        "CASE WHEN error_rate_pct parity: dist={:?} gt={:?}",
        d_kpi[0][3],
        g_kpi[0][3]
    );
    assert!(
        approx_eq(
            d_kpi[0][4].as_f64().unwrap(),
            g_kpi[0][4].as_f64().unwrap(),
            1e-6,
            1e-6
        ),
        "avg_latency_ms parity"
    );
    assert!(approx_eq(
        d_kpi[0][5].as_f64().unwrap(),
        g_kpi[0][5].as_f64().unwrap(),
        0.05,
        5.0
    ));
    assert!(approx_eq(
        d_kpi[0][6].as_f64().unwrap(),
        g_kpi[0][6].as_f64().unwrap(),
        0.05,
        5.0
    ));
    assert!(approx_eq(
        d_kpi[0][7].as_f64().unwrap(),
        g_kpi[0][7].as_f64().unwrap(),
        0.05,
        5.0
    ));

    // 3b. Empty-tenant `CASE WHEN count() = 0 THEN 0.0 ...` must return 0.0 (NOT Null/error!)
    let q_empty_kpi = format!(
        "SELECT count() AS total_spans, \
         CASE WHEN count() = 0 THEN 0.0 ELSE (COUNT_IF(status = 'ERROR') * 100.0) / count() END AS error_rate_pct \
         FROM spans WHERE project_id = '{proj_empty}'"
    );
    let d_empty = coord_rows(&coord_query_ok(&coord_addr, &q_empty_kpi));
    assert_eq!(d_empty.len(), 1);
    assert_eq!(d_empty[0][0].as_i64(), Some(0));
    assert_eq!(d_empty[0][1].as_f64(), Some(0.0));

    // 3c. Hourly time-series `CASE WHEN count() = 0 THEN NULL ELSE COUNT_IF(...) / count() END` + cache-buster `1000074 = 1000074`
    let q_err_ts = format!(
        "SELECT toStartOfHour(start_time) AS time_bucket, \
         CASE WHEN count() = 0 THEN NULL ELSE COUNT_IF(status = 'ERROR') / count() END AS value, \
         count() AS sample_count \
         FROM spans WHERE project_id = '{proj_main}' AND 1000074 = 1000074 \
         GROUP BY time_bucket ORDER BY time_bucket ASC"
    );
    let d_ts = coord_rows(&coord_query_ok(&coord_addr, &q_err_ts));
    let g_ts = gt_db.query(&q_err_ts).unwrap().rows;
    assert_eq!(d_ts.len(), g_ts.len());
    assert!(!d_ts.is_empty());
    for (dr, gr) in d_ts.iter().zip(g_ts.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert!(approx_eq(
            dr[1].as_f64().unwrap(),
            gr[1].as_f64().unwrap(),
            1e-9,
            1e-9
        ));
        assert_eq!(dr[2], gr[2]);
    }

    // 3d. `CASE WHEN uniq(trace_session_id) = 0 THEN NULL ELSE 1.0 - (COUNT_IF(...) / greatest(count(), 1)) END`
    let q_greatest = format!(
        "SELECT CASE WHEN uniq(trace_session_id) = 0 THEN NULL \
         ELSE 1.0 - (COUNT_IF(status = 'ERROR') / greatest(count(), 1)) END AS ok_rate \
         FROM spans WHERE project_id = '{proj_main}'"
    );
    let d_gr = coord_rows(&coord_query_ok(&coord_addr, &q_greatest));
    let g_gr = gt_db.query(&q_greatest).unwrap().rows;
    assert_eq!(d_gr.len(), 1);
    assert!(approx_eq(
        d_gr[0][0].as_f64().unwrap(),
        g_gr[0][0].as_f64().unwrap(),
        1e-9,
        1e-9
    ));

    // 3e. `scores`: `avg(sc.value_num) * 100.0`, `STDDEV`, `STDDEVSAMP`, `VAR`, `VARSAMP` (exact Chan's parallel merge!)
    let q_eval_stats = format!(
        "SELECT toStartOfHour(sc.created_at) AS time_bucket, \
         avg(sc.value_num) * 100.0 AS value, \
         STDDEV(sc.value_num) AS score_stddev, \
         STDDEVSAMP(sc.value_num) AS score_std_samp, \
         VAR(sc.value_num) AS score_var, \
         VARSAMP(sc.value_num) AS score_var_samp, \
         count() AS primary_traffic \
         FROM scores AS sc \
         WHERE sc.project_id = '{proj_main}' AND sc.custom_eval_config_id = '{eval_cfg}' \
         GROUP BY time_bucket ORDER BY time_bucket ASC"
    );
    let d_es = coord_rows(&coord_query_ok(&coord_addr, &q_eval_stats));
    let g_es = gt_db.query(&q_eval_stats).unwrap().rows;
    assert_eq!(d_es.len(), g_es.len());
    assert!(!d_es.is_empty());
    for (dr, gr) in d_es.iter().zip(g_es.iter()) {
        assert_eq!(dr[0], gr[0], "time_bucket parity");
        for col_i in 1..=5 {
            assert!(
                approx_eq(
                    dr[col_i].as_f64().unwrap(),
                    gr[col_i].as_f64().unwrap(),
                    1e-7,
                    1e-7
                ),
                "eval stats col {col_i} mismatch: dist={dr:?} vs gt={gr:?}"
            );
        }
        assert_eq!(dr[6], gr[6], "primary_traffic parity");
    }

    // 3f. `countIf(pass = true) / count()`, `PASS_AT_K(pass, 3) * 100.0`, `ROUND(avg(value_num) * 100.0, 2)`
    let q_pass_ratio = format!(
        "SELECT name, countIf(pass = true) / count() AS pass_ratio, \
         PASS_AT_K(pass, 3) * 100.0 AS pass3_pct, \
         ROUND(avg(value_num) * 100.0, 2) AS avg_pct \
         FROM scores WHERE project_id = '{proj_main}' \
         GROUP BY name ORDER BY name ASC"
    );
    let d_pr = coord_rows(&coord_query_ok(&coord_addr, &q_pass_ratio));
    let g_pr = gt_db.query(&q_pass_ratio).unwrap().rows;
    assert_eq!(d_pr.len(), g_pr.len());
    assert_eq!(d_pr.len(), 3);
    for (dr, gr) in d_pr.iter().zip(g_pr.iter()) {
        assert_eq!(dr[0], gr[0]);
        for col_i in 1..=3 {
            assert!(
                approx_eq(
                    dr[col_i].as_f64().unwrap(),
                    gr[col_i].as_f64().unwrap(),
                    1e-6,
                    1e-6
                ),
                "pass ratio col {col_i} mismatch: dist={dr:?} vs gt={gr:?}"
            );
        }
    }

    // 3g. `COALESCE`, `NULLIF`, `CAST`, `quantile(0.5)(...)`, `QUANTILES` combined with arithmetic & HAVING
    let q_scalar_post = format!(
        "SELECT model, COALESCE(P50(latency_ms), 0.0) + 1.0 AS p50_plus_1, \
         COALESCE(quantile(0.5)(latency_ms), 0.0) * 2.0 AS q50_x2, \
         NULLIF(count(), 0) AS nn_cnt, CAST(avg(latency_ms) AS INT) AS avg_int, \
         QUANTILES(0.5, 0.95)(latency_ms) AS qs \
         FROM spans WHERE project_id = '{proj_main}' \
         GROUP BY model \
         HAVING CASE WHEN count() = 0 THEN 0.0 ELSE COUNT_IF(status = 'ERROR') * 100.0 / count() END >= 0.0 \
         ORDER BY model ASC"
    );
    let d_sp = coord_rows(&coord_query_ok(&coord_addr, &q_scalar_post));
    let g_sp = gt_db.query(&q_scalar_post).unwrap().rows;
    assert_eq!(d_sp.len(), g_sp.len());
    for (dr, gr) in d_sp.iter().zip(g_sp.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert!(approx_eq(
            dr[1].as_f64().unwrap(),
            gr[1].as_f64().unwrap(),
            0.05,
            5.0
        ));
        assert!(approx_eq(
            dr[2].as_f64().unwrap(),
            gr[2].as_f64().unwrap(),
            0.05,
            10.0
        ));
        assert_eq!(dr[3], gr[3]);
        assert_eq!(dr[4], gr[4]);
        assert_eq!(dr[5].as_array().map(|a| a.len()), Some(2));
    }

    // 3h. Trace-colocated JOIN (`scores AS sc INNER JOIN spans AS s ON sc.trace_id = s.trace_id`)
    let q_eval_join = format!(
        "SELECT s.model AS model, count() AS eval_count, PASS_AT_K(sc.pass, 3) AS pass_at_k, \
         avg(sc.value_num) AS avg_score, COUNT_IF(sc.pass = 1) AS passed \
         FROM scores AS sc INNER JOIN spans AS s ON sc.trace_id = s.trace_id \
         WHERE sc.project_id = '{proj_main}' AND sc.custom_eval_config_id = '{eval_cfg}' \
         GROUP BY s.model ORDER BY model ASC"
    );
    let d_ej = coord_rows(&coord_query_ok(&coord_addr, &q_eval_join));
    let g_ej = gt_db.query(&q_eval_join).unwrap().rows;
    assert_eq!(d_ej.len(), g_ej.len());
    for (dr, gr) in d_ej.iter().zip(g_ej.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert_eq!(dr[1], gr[1]);
        assert!(approx_eq(
            dr[2].as_f64().unwrap(),
            gr[2].as_f64().unwrap(),
            1e-6,
            1e-6
        ));
        assert!(approx_eq(
            dr[3].as_f64().unwrap(),
            gr[3].as_f64().unwrap(),
            1e-6,
            1e-6
        ));
        assert_eq!(dr[4], gr[4]);
    }
    let q_eval_join_bool = q_eval_join.replace("COUNT_IF(sc.pass = 1)", "COUNT_IF(sc.pass = true)");
    let g_ej_bool = gt_db.query(&q_eval_join_bool).unwrap().rows;
    assert_eq!(d_ej.len(), g_ej_bool.len());
    for (dr, br) in d_ej.iter().zip(g_ej_bool.iter()) {
        assert_eq!(
            dr[4], br[4],
            "COUNT_IF(sc.pass = 1) must equal COUNT_IF(sc.pass = true) for model {:?}",
            dr[0]
        );
        assert!(
            dr[4].as_i64().unwrap_or(0) > 0,
            "expected positive passed count for model {:?}, got {:?}",
            dr[0],
            dr[4]
        );
    }

    // ── 4. `SELECT DISTINCT` cross-shard merge (with and without ORDER BY + LIMIT/OFFSET) ──
    let q_dist_all =
        "SELECT DISTINCT model, provider FROM spans ORDER BY model ASC, provider ASC";
    let d_da = coord_rows(&coord_query_ok(&coord_addr, q_dist_all));
    let g_da = gt_db.query(q_dist_all).unwrap().rows;
    assert_eq!(d_da.len(), 4);
    assert_eq!(d_da, g_da, "SELECT DISTINCT model, provider parity");

    let q_dist_page =
        "SELECT DISTINCT model, provider FROM spans WHERE 1000074 = 1000074 ORDER BY model ASC, provider ASC LIMIT 2 OFFSET 1";
    let d_dp = coord_rows(&coord_query_ok(&coord_addr, q_dist_page));
    let g_dp = gt_db.query(q_dist_page).unwrap().rows;
    assert_eq!(d_dp.len(), 2);
    assert_eq!(d_dp, g_dp, "SELECT DISTINCT paginated parity");

    // ── 5. Single-Shard Routing for `scores`, `traces`, `spans`, and colocated JOIN ──
    for (label, sql) in [
        (
            "scores WHERE trace_id = ...",
            format!(
                "SELECT score_id, trace_id, name, value_num, pass FROM scores \
                 WHERE project_id = '{proj_main}' AND trace_id = '{sample_trace_dashed}' AND 1000074 = 1000074 \
                 ORDER BY score_id ASC"
            ),
        ),
        (
            "scores WHERE trace_id IN (single)",
            format!(
                "SELECT score_id, trace_id, name FROM scores \
                 WHERE trace_id IN ('{sample_trace_dashed}') ORDER BY score_id ASC"
            ),
        ),
        (
            "traces WHERE id = ...",
            format!(
                "SELECT id, name, session_id FROM traces WHERE id = '{sample_trace_dashed}'"
            ),
        ),
        (
            "colocated scores JOIN spans pinned trace_id",
            format!(
                "SELECT sc.score_id, s.model FROM scores AS sc INNER JOIN spans AS s \
                 ON sc.trace_id = s.trace_id WHERE sc.trace_id = '{sample_trace_dashed}' \
                 ORDER BY sc.score_id ASC, s.model ASC"
            ),
        ),
    ] {
        let dist = coord_query_ok(&coord_addr, &sql);
        assert_eq!(
            dist.get("shards_queried").and_then(|x| x.as_i64()),
            Some(1),
            "{label} MUST route to exactly 1 shard!"
        );
        let d_rows = coord_rows(&dist);
        let g_rows = gt_db.query(&sql).unwrap().rows;
        assert!(!g_rows.is_empty(), "{label} expected non-empty rows");
        assert_eq!(d_rows, g_rows, "{label} single-shard exact parity");
    }

    // ── 6. ClickHouse Native TCP Coordinator Handler parity (`HYBRID SEARCH`, `EXPLAIN ANALYZE`, `CASE WHEN`, `DISTINCT`) ──
    let tcp_handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    let admin_principal = tcp_handler.authenticate(None).expect("open coordinator auth");
    let tcp_hs = tcp_handler
        .execute_query(hybrid_sql, &admin_principal)
        .expect("TCP HYBRID SEARCH");
    assert_eq!(tcp_hs.rows.len(), 7);
    let tcp_expa = tcp_handler
        .execute_query(&expa_sql, &admin_principal)
        .expect("TCP EXPLAIN ANALYZE");
    assert_eq!(tcp_expa.rows.len(), 5);
    let tcp_kpi = tcp_handler
        .execute_query(&q_kpi, &admin_principal)
        .expect("TCP CASE WHEN KPI");
    assert_eq!(tcp_kpi.rows.len(), 1);
    let tcp_dist = tcp_handler
        .execute_query(q_dist_all, &admin_principal)
        .expect("TCP SELECT DISTINCT");
    assert_eq!(tcp_dist.rows, g_da);

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_v104_all_134_prod_10k_templates_zero_rejections() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let gen_script = manifest_dir
        .join("benchmarks")
        .join("prod_10k_suite")
        .join("generate_10k_queries.py");
    assert!(
        gen_script.is_file(),
        "missing generator script at {}",
        gen_script.display()
    );

    let fagi_repo = manifest_dir
        .parent()
        .map(|p| p.join("future-agi"))
        .filter(|p| p.join("futureagi/tracer/services/trajectdb/registry.py").is_file());

    let work_dir = temp_dir("all_134_templates");
    let templates_json = work_dir.join("templates.json");
    let all_10k_txt = work_dir.join("all_10k.jsonl");

    let py_code = r#"
import json, sys
from pathlib import Path
gen_dir = sys.argv[1]
out_path = Path(sys.argv[2])
all_path = Path(sys.argv[3])
fagi_arg = Path(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else None
sys.path.insert(0, gen_dir)
import generate_10k_queries as g
cat = g.build_fallback_synthetic_catalog()
recs, summary = g.generate_corpus(cat, fagi_repo=fagi_arg, shuffle_output=False)
by_key = {}
for r in recs:
    has_sub = "FROM (" in r["sql"] or "FROM(\n" in r["sql"]
    k = (r["family"], r["subfamily"], r["mode"], has_sub)
    if k not in by_key:
        by_key[k] = r["sql"]
items = [{"family": k[0], "subfamily": k[1], "mode": k[2], "has_sub": k[3], "sql": v} for k, v in sorted(by_key.items())]
out_path.write_text(json.dumps(items))
with all_path.open("w") as f:
    for r in recs:
        f.write(json.dumps({"family": r["family"], "subfamily": r["subfamily"], "mode": r["mode"], "sql": r["sql"]}) + "\n")
print(f"templates={len(items)} total_queries={len(recs)} fagi_seeds={summary['fagi_registry_seeds_injected']}")
"#;

    let mut cmd = Command::new("python3");
    cmd.arg("-c")
        .arg(py_code)
        .arg(gen_script.parent().unwrap())
        .arg(&templates_json)
        .arg(&all_10k_txt);
    if let Some(ref fr) = fagi_repo {
        cmd.arg(fr);
    } else {
        cmd.arg("");
    }
    let output = cmd.output().expect("run python3 template extractor");
    assert!(
        output.status.success(),
        "python3 template extraction failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let raw_json = std::fs::read_to_string(&templates_json).expect("read templates.json");
    let parsed = json::parse(&raw_json).expect("parse templates.json");
    let items = parsed.as_array().expect("templates array");
    if fagi_repo.is_some() {
        assert!(
            items.len() >= 134,
            "expected >= 134 unique (family, subfamily, mode, has_sub) templates when future-agi repo is present (got {})",
            items.len()
        );
    } else {
        assert!(
            items.len() >= 60,
            "expected >= 60 standalone templates (got {})",
            items.len()
        );
    }

    // Phase A: Static Coordinator multi-shard planner validation on ALL 10,000 generated queries (0 rejections!)
    let mut plan_failures = Vec::new();
    let mut dremel_count = 0usize;
    let mut hybrid_count = 0usize;
    let mut pinned_count = 0usize;
    let mut derived_count = 0usize;
    let mut total_checked = 0usize;
    let all_10k_raw = std::fs::read_to_string(&all_10k_txt).expect("read all_10k.jsonl");
    for line in all_10k_raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let item = json::parse(line).expect("valid jsonl record");
        let fam = item.get("family").and_then(|v| v.as_str()).unwrap_or("");
        let sub = item.get("subfamily").and_then(|v| v.as_str()).unwrap_or("");
        let mode = item.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        let sql = item.get("sql").and_then(|v| v.as_str()).unwrap_or("");
        total_checked += 1;
        match validate_coordinator_multi_shard_sql(sql) {
            Ok(kind) => match kind {
                CoordinatorQueryPlanKind::DremelMapReduce { .. } => dremel_count += 1,
                CoordinatorQueryPlanKind::HybridSearchScatter { .. } => hybrid_count += 1,
                CoordinatorQueryPlanKind::SingleShardPinned { .. } => pinned_count += 1,
                CoordinatorQueryPlanKind::DerivedSubquery => derived_count += 1,
                _ => {}
            },
            Err(err) => {
                if plan_failures.len() < 20 {
                    plan_failures.push(format!("[{fam}/{sub}/{mode}] {err}\n  SQL: {sql}"));
                }
            }
        }
    }
    assert!(
        plan_failures.is_empty(),
        "Coordinator rejected queries out of {total_checked} total corpus queries:\n{}",
        plan_failures.join("\n\n")
    );
    assert!(
        total_checked >= 10_000,
        "expected >= 10,000 queries checked (got {total_checked})"
    );
    assert!(dremel_count > 0 && hybrid_count > 0 && pinned_count > 0);
    if fagi_repo.is_some() {
        assert!(
            derived_count > 0,
            "expected derived-table monitor_hist_stddev queries in 10k corpus"
        );
    }

    // Phase B: LIVE execution of ALL templates against a real 4-shard Coordinator cluster!
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..4u32 {
        let sdb = TrajectDb::open(DbConfig::new(work_dir.join(format!("live_shard_{sid}"))))
            .unwrap();
        let srv = spawn_server(sdb, "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_srvs.push(srv);
    }
    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    // Create all custom tables referenced by the 10k benchmark templates across all 4 shards
    for ddl in [
        "CREATE TABLE IF NOT EXISTS traces (id String, project_id String, name String, session_id String, error_analysis_status String, agent_name String, span_count Int64, error_count Int64, cost_usd Float64, duration_ms Float64, created_at DateTime64(6)) ENGINE = ReplacingMergeTree() ORDER BY (project_id, id)",
        "CREATE TABLE IF NOT EXISTS trace_sessions (trace_session_id String, project_id String, external_session_id String, first_seen DateTime64(6), version Int64, is_deleted UInt8) ENGINE = ReplacingMergeTree() ORDER BY (project_id, trace_session_id)",
        "CREATE TABLE IF NOT EXISTS end_users (end_user_id String, project_id String, user_id String, user_id_type String, first_seen DateTime64(6), is_deleted UInt8) ENGINE = ReplacingMergeTree() ORDER BY (project_id, end_user_id)",
        "CREATE TABLE IF NOT EXISTS trajectory_items (project_id String, scope_id String, item_hash String, item_type String, item_kind String, role String, content String, content_bytes Int64, persisted_at DateTime64(6)) ENGINE = ReplacingMergeTree() ORDER BY (project_id, scope_id, item_hash)",
        "CREATE TABLE IF NOT EXISTS model_hub_cell (id String, project_id String, dataset_id String, row_id String, column_id String, status String, prompt_tokens Int64, completion_tokens Int64, response_time Float64, deleted UInt8, created_at DateTime64(6)) ENGINE = ReplacingMergeTree() ORDER BY (dataset_id, id)",
        "CREATE TABLE IF NOT EXISTS usage_apicalllog (id String, log_id String, project_id String, organization_id String, source_id String, status String, status_code Int64, cost Float64, input_token_count Int64, total_tokens Int64, deleted UInt8, created_at DateTime64(6)) ENGINE = ReplacingMergeTree() ORDER BY (organization_id, id)",
        "CREATE TABLE IF NOT EXISTS tracer_eval_logger (id String, trace_id String, custom_eval_config_id String, output_bool UInt8, output_float Float64, error UInt8, is_deleted UInt8, created_at DateTime64(6)) ENGINE = ReplacingMergeTree() ORDER BY (custom_eval_config_id, id)",
    ] {
        coord_query_ok(&coord_addr, ddl);
    }

    let mut live_failures = Vec::new();
    for item in items {
        let fam = item.get("family").and_then(|v| v.as_str()).unwrap_or("");
        let sub = item.get("subfamily").and_then(|v| v.as_str()).unwrap_or("");
        let mode = item.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        let sql = item.get("sql").and_then(|v| v.as_str()).unwrap_or("");
        let (st, body) = coord_query_status(&coord_addr, sql);
        if st != 200 {
            live_failures.push(format!(
                "[{fam}/{sub}/{mode}] HTTP {st}: {body}\n  SQL: {sql}"
            ));
        }
    }
    assert!(
        live_failures.is_empty(),
        "Live 4-shard Coordinator failed {}/{} templates:\n{}",
        live_failures.len(),
        items.len(),
        live_failures.join("\n\n")
    );

    // Sanity check: EXPLAIN & EXPLAIN ANALYZE on a representative complex Dremel template also pass!
    let sample_complex = "SELECT toStartOfDay(start_time) AS time_bucket, \
        CASE WHEN count() = 0 THEN 0.0 ELSE (COUNT_IF(status = 'ERROR') * 100.0) / count() END AS value \
        FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' \
        GROUP BY time_bucket ORDER BY time_bucket ASC";
    for prefix in ["EXPLAIN", "EXPLAIN ANALYZE", "EXPLAIN ESTIMATE"] {
        let q = format!("{prefix} {sample_complex}");
        assert!(validate_coordinator_multi_shard_sql(&q).is_ok());
        coord_query_ok(&coord_addr, &q);
    }

    eprintln!(
        "[v104-coord-dremel] VERIFIED {total_checked}/{total_checked} prod-10k queries statically + {0}/{0} unique template variants live-executed on 4 shards with ZERO errors (dremel={dremel_count}, derived={derived_count}, hybrid={hybrid_count}, pinned={pinned_count})",
        items.len()
    );

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn test_v104_wave3_derived_subquery_and_late_payload_2pass() {
    let base = temp_dir("wave3_derived_and_lp");
    let gt_db = TrajectDb::open(DbConfig::new(base.join("ground_truth"))).unwrap();

    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..4u32 {
        let sdb = TrajectDb::open(DbConfig::new(base.join(format!("shard_{sid}")))).unwrap();
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(sdb);
        shard_srvs.push(srv);
    }

    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    let proj_main = "e1e00001-0000-4000-8000-000000000001";
    let proj_empty = "5a000099-0000-4000-8000-000000000099";
    let eval_cfg = "7b904873-65df-4d87-9004-c60cd3d360ec";
    let base_ns: u64 = 1_762_000_000_000_000_000;

    // Track exact set of non-empty input payloads per session so we verify Pass-2 hydration exactness!
    let mut session_inputs: std::collections::HashMap<String, std::collections::HashSet<String>> =
        std::collections::HashMap::new();
    let mut span_batch = Vec::new();
    let mut score_batch = Vec::new();

    // 48 traces across 12 sessions (4 traces per session, guaranteed cross-shard!) and 6 hourly buckets.
    for t in 0..48usize {
        let tid_dashed = format!("aaaa1111-2222-4333-8444-{:012x}", t + 1);
        let session_id = format!("sess-{:02}", (t % 12) + 1);
        let hour_bucket = t % 6;
        let hour_offset_ns = (hour_bucket as u64) * 3_600_000_000_000;

        for s in 0..3usize {
            let idx = t * 3 + s;
            let span_id_hex = format!("{:016x}", idx + 1);
            // Vary error rate across hourly buckets so STDDEV & VAR across buckets are non-zero!
            let is_err = (idx % (hour_bucket + 2)) == 0;
            let status = if is_err { "ERROR" } else { "OK" };
            let start_ns = base_ns + hour_offset_ns + ((idx as u64) * 1_000_000_000);
            let dur_ms = 40.0 + ((idx % 20) as f64) * 15.0;
            let end_ns = start_ns + ((dur_ms * 1_000_000.0) as u64);
            let cost = 0.003 + ((idx % 7) as f64) * 0.002;
            let p_toks = 100 + ((hour_bucket + 1) as i64) * 30 + (s as i64) * 10;
            let c_toks = 50 + (idx as i64 % 5) * 15;
            let input_txt = format!("payload_input_for_{session_id}_trace_{t}_step_{s}");
            let output_txt = format!("payload_output_for_{session_id}_trace_{t}_step_{s}");
            session_inputs
                .entry(session_id.clone())
                .or_default()
                .insert(input_txt.clone());

            let mut attrs = BTreeMap::new();
            attrs.insert("project_id".into(), JsonValue::String(proj_main.into()));
            attrs.insert("provider".into(), JsonValue::String("openai".into()));
            attrs.insert(
                "observation_type".into(),
                JsonValue::String(if s == 0 { "llm" } else { "tool" }.into()),
            );

            let mut sp = BTreeMap::new();
            sp.insert("trace_id".into(), JsonValue::String(tid_dashed.clone()));
            sp.insert("span_id".into(), JsonValue::String(span_id_hex));
            sp.insert("name".into(), JsonValue::String(format!("op_{s}")));
            sp.insert(
                "kind".into(),
                JsonValue::String(if s == 0 { "LLM" } else { "TOOL" }.into()),
            );
            sp.insert("model".into(), JsonValue::String("gpt-4o".into()));
            sp.insert("status".into(), JsonValue::String(status.into()));
            sp.insert("start_ns".into(), JsonValue::Int(start_ns as i64));
            sp.insert("end_ns".into(), JsonValue::Int(end_ns as i64));
            sp.insert("cost_usd".into(), JsonValue::Float(cost));
            sp.insert("input_tokens".into(), JsonValue::Int(p_toks));
            sp.insert("output_tokens".into(), JsonValue::Int(c_toks));
            sp.insert("session_id".into(), JsonValue::String(session_id.clone()));
            sp.insert("input_text".into(), JsonValue::String(input_txt));
            sp.insert("output_text".into(), JsonValue::String(output_txt));
            sp.insert("attributes".into(), JsonValue::Object(attrs));
            let sp_val = JsonValue::Object(sp);
            span_batch.push(sp_val.clone());
            gt_db
                .ingest_span(trajectdb::model::span::Span::from_json(&sp_val).unwrap())
                .unwrap();
        }

        // 2 Eval scores per trace across 6 hourly buckets
        for e in 0..2usize {
            let sc_idx = t * 2 + e;
            let val_num = 0.2 + ((hour_bucket * 2 + e) as f64) * 0.06;
            let passed = val_num >= 0.5;
            let created_ns = base_ns + hour_offset_ns + ((sc_idx as u64) * 500_000_000);
            let mut sc = BTreeMap::new();
            sc.insert("score_id".into(), JsonValue::String(format!("w3sc_{t}_{e}")));
            sc.insert("trace_id".into(), JsonValue::String(tid_dashed.clone()));
            sc.insert("span_id".into(), JsonValue::String(format!("{:016x}", t * 3 + 1)));
            sc.insert("project_id".into(), JsonValue::String(proj_main.into()));
            sc.insert(
                "custom_eval_config_id".into(),
                JsonValue::String(eval_cfg.into()),
            );
            sc.insert("name".into(), JsonValue::String("faithfulness".into()));
            sc.insert("value_num".into(), JsonValue::Float(val_num));
            sc.insert("value_bool".into(), JsonValue::Bool(passed));
            sc.insert("pass".into(), JsonValue::Bool(passed));
            sc.insert("source".into(), JsonValue::String("llm_judge".into()));
            sc.insert("created_ns".into(), JsonValue::Int(created_ns as i64));
            let sc_val = JsonValue::Object(sc);
            score_batch.push(sc_val.clone());
            gt_db
                .ingest_scores_as_role(
                    vec![trajectdb::model::eval::EvalScore::from_json(&sc_val).unwrap()],
                    None,
                )
                .unwrap();
        }
    }

    let (st_sp, body_sp) = http_json(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &JsonValue::Array(span_batch).to_canonical_string(),
    );
    assert!((200..300).contains(&st_sp), "span ingest failed: {body_sp}");
    let (st_sc, body_sc) = http_json(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &JsonValue::Array(score_batch).to_canonical_string(),
    );
    assert!((200..300).contains(&st_sc), "score ingest failed: {body_sc}");
    let (st_fl, _) = http_json(&coord_addr, "POST", "/api/v1/admin/flush", "{}");
    assert_eq!(st_fl, 200);
    gt_db.flush().unwrap();

    for (sid, sdb) in shard_dbs.iter().enumerate() {
        let cnt = sdb.query("SELECT count() FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert!(cnt > 0, "shard {sid} must hold spans");
    }

    // ── Part A: Derived-Table Subquery (`fagi_native_monitor_hist_stddev`) Exact Parity ─────────
    let derived_queries = [
        (
            "LLM_API_FAILURE_RATES",
            format!(
                "SELECT avg(value) AS mean_val, STDDEV(value) AS stddev_val, VAR(value) AS var_val, \
                 min(value) AS min_val, max(value) AS max_val, count() AS bucket_count \
                 FROM (\n\
                   SELECT toStartOfHour(start_time) AS time_bucket, \
                          CASE WHEN count() = 0 THEN NULL ELSE COUNT_IF(status = 'ERROR') / count() END AS value, \
                          count() AS sample_count \
                   FROM spans WHERE project_id = '{proj_main}' AND observation_type = 'LLM' \
                   GROUP BY time_bucket ORDER BY time_bucket ASC\n\
                 ) AS monitor_buckets"
            ),
        ),
        (
            "TOKEN_USAGE",
            format!(
                "SELECT avg(value) AS mean_val, STDDEV(value) AS stddev_val, VAR(value) AS var_val, \
                 min(value) AS min_val, max(value) AS max_val, count() AS bucket_count \
                 FROM (\n\
                   SELECT toStartOfHour(start_time) AS time_bucket, \
                          sum(total_tokens) AS value, count() AS sample_count \
                   FROM spans WHERE project_id = '{proj_main}' \
                   GROUP BY time_bucket ORDER BY time_bucket ASC\n\
                 ) AS monitor_buckets"
            ),
        ),
        (
            "ERROR_FREE_SESSION_RATES",
            format!(
                "SELECT avg(monitor_buckets.value) AS mean_val, STDDEV(monitor_buckets.value) AS stddev_val, \
                 VAR(monitor_buckets.value) AS var_val, min(value) AS min_val, max(value) AS max_val, \
                 count() AS bucket_count \
                 FROM (\n\
                   SELECT toStartOfHour(start_time) AS time_bucket, \
                          CASE WHEN uniq(trace_session_id) = 0 THEN NULL \
                               ELSE 1.0 - (COUNT_IF(status = 'ERROR') / greatest(count(), 1)) END AS value, \
                          count() AS sample_count \
                   FROM spans WHERE project_id = '{proj_main}' \
                     AND trace_session_id IS NOT NULL AND trace_session_id != '' \
                   GROUP BY time_bucket ORDER BY time_bucket ASC\n\
                 ) AS monitor_buckets"
            ),
        ),
        (
            "EVALUATION_METRICS_SCORES",
            format!(
                "SELECT avg(value) AS mean_val, STDDEV(value) AS stddev_val, VAR(value) AS var_val, \
                 min(value) AS min_val, max(value) AS max_val, count() AS bucket_count \
                 FROM (\n\
                   SELECT toStartOfHour(created_at) AS time_bucket, \
                          avg(value_num) AS value, count() AS sample_count \
                   FROM scores WHERE project_id = '{proj_main}' AND custom_eval_config_id = '{eval_cfg}' \
                   GROUP BY time_bucket ORDER BY time_bucket ASC\n\
                 ) AS monitor_buckets"
            ),
        ),
    ];

    for (label, q) in &derived_queries {
        assert_eq!(
            validate_coordinator_multi_shard_sql(q).unwrap(),
            CoordinatorQueryPlanKind::DerivedSubquery,
            "{label} must classify as DerivedSubquery"
        );
        let d_json = coord_query_ok(&coord_addr, q);
        assert_eq!(
            d_json.get("shards_queried").and_then(|x| x.as_i64()),
            Some(4),
            "{label} inner query must scatter across all 4 shards"
        );
        let d_rows = coord_rows(&d_json);
        let g_rows = gt_db.query(q).unwrap().rows;
        assert_eq!(d_rows.len(), 1, "{label} expected 1 summary row");
        assert_eq!(g_rows.len(), 1);
        assert_eq!(
            d_rows[0][5].as_i64(),
            Some(6),
            "{label} expected 6 hourly buckets"
        );
        assert_eq!(d_rows[0][5], g_rows[0][5], "{label} bucket_count exact parity");
        for ci in 0..5 {
            let dv = d_rows[0][ci].as_f64().unwrap();
            let gv = g_rows[0][ci].as_f64().unwrap();
            assert!(
                approx_eq(dv, gv, 1e-8, 1e-8),
                "{label} col {ci} mismatch: dist={dv} vs gt={gv} (dist_row={:?}, gt_row={:?})",
                d_rows[0],
                g_rows[0]
            );
        }
    }

    // Derived table with outer WHERE, STDDEVSAMP, ORDER BY, and 2-level nesting!
    let q_nested = format!(
        "SELECT count() AS n_buckets, avg(v2) AS mean_v2, STDDEVSAMP(v2) AS sd_samp \
         FROM ( \
           SELECT time_bucket, value * 2.0 AS v2 \
           FROM ( \
             SELECT toStartOfHour(start_time) AS time_bucket, sum(total_tokens) AS value \
             FROM spans WHERE project_id = '{proj_main}' GROUP BY time_bucket \
           ) AS lvl1 \
           WHERE value > 0 \
           ORDER BY time_bucket ASC \
         ) AS lvl2"
    );
    assert_eq!(
        validate_coordinator_multi_shard_sql(&q_nested).unwrap(),
        CoordinatorQueryPlanKind::DerivedSubquery
    );
    let d_nest = coord_rows(&coord_query_ok(&coord_addr, &q_nested));
    let g_nest = gt_db.query(&q_nested).unwrap().rows;
    assert_eq!(d_nest.len(), 1);
    assert_eq!(d_nest[0][0], g_nest[0][0]);
    assert!(approx_eq(
        d_nest[0][1].as_f64().unwrap(),
        g_nest[0][1].as_f64().unwrap(),
        1e-8,
        1e-8
    ));
    assert!(approx_eq(
        d_nest[0][2].as_f64().unwrap(),
        g_nest[0][2].as_f64().unwrap(),
        1e-8,
        1e-8
    ));

    // Empty-tenant derived-table subquery: MUST return 1 row with bucket_count=0 and NULL stats (0 errors!)
    let q_empty_derived = format!(
        "SELECT avg(value) AS mean_val, STDDEV(value) AS stddev_val, VAR(value) AS var_val, \
         min(value) AS min_val, max(value) AS max_val, count() AS bucket_count \
         FROM ( \
           SELECT toStartOfHour(start_time) AS time_bucket, \
                  CASE WHEN count() = 0 THEN NULL ELSE COUNT_IF(status = 'ERROR') / count() END AS value \
           FROM spans WHERE project_id = '{proj_empty}' GROUP BY time_bucket \
         ) AS monitor_buckets"
    );
    let d_emp = coord_rows(&coord_query_ok(&coord_addr, &q_empty_derived));
    assert_eq!(d_emp.len(), 1);
    assert_eq!(d_emp[0][5].as_i64(), Some(0));
    for (ci, cell) in d_emp[0].iter().enumerate().take(5) {
        assert_eq!(
            *cell,
            JsonValue::Null,
            "empty derived table stat col {ci} must be Null"
        );
    }

    // Verify DerivedSubquery over ClickHouse Native TCP + Arrow Flight (`/api/v1/flight/query`)!
    let tcp_handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    let admin_principal = tcp_handler.authenticate(None).expect("open coordinator auth");
    let tcp_derived = tcp_handler
        .execute_query(&derived_queries[0].1, &admin_principal)
        .expect("TCP derived-table subquery");
    assert_eq!(tcp_derived.rows.len(), 1);
    assert_eq!(tcp_derived.rows[0][5].as_i64(), Some(6));

    let mut fl_derived_obj = BTreeMap::new();
    fl_derived_obj.insert("query".into(), JsonValue::String(derived_queries[0].1.clone()));
    let (fl_st, fl_bytes) = http_req_raw(
        &coord_addr,
        "POST",
        "/api/v1/flight/query",
        JsonValue::Object(fl_derived_obj)
            .to_canonical_string()
            .as_bytes(),
        "application/json",
    );
    assert_eq!(fl_st, 200, "Arrow Flight derived-table subquery failed");
    assert!(!fl_bytes.is_empty());

    // ── Part B: Exact 2-Pass Late-Payload Dremel Merge (`fagi_native_session_nav`) ─────────────
    let q_session_nav = format!(
        "SELECT trace_session_id, \
                min(start_time) AS started_at, \
                max(coalesce(end_time, start_time)) AS ended_at, \
                uniq(trace_id) AS trace_count, \
                sum(total_tokens) AS total_tokens, \
                sum(cost) AS total_cost, \
                any(input) AS first_message, \
                anyLast(input) AS last_message \
         FROM spans \
         WHERE project_id = '{proj_main}' \
           AND trace_session_id IS NOT NULL AND trace_session_id != '' \
         GROUP BY trace_session_id \
         ORDER BY started_at DESC, trace_session_id DESC \
         LIMIT 5 OFFSET 2"
    );

    // 1. Prove Pass-1 `map_sql` OMITS heavy `ANY(input)` / `ANYLAST(input)` payload hydration!
    match validate_coordinator_multi_shard_sql(&q_session_nav).unwrap() {
        CoordinatorQueryPlanKind::DremelMapReduce { map_sql } => {
            let low = map_sql.to_ascii_lowercase();
            assert!(
                !low.contains("any(") && !low.contains("anylast(") && !low.contains("input"),
                "Pass-1 map_sql MUST NOT hydrate heavy payload columns (`ANY(input)`/`ANYLAST(input)`), got: {map_sql}"
            );
        }
        other => panic!("expected DremelMapReduce for session_nav, got {other:?}"),
    }

    // 2. Prove Pass-1 + Pass-2 combined output matches ground truth on all metrics AND hydrates exact payloads!
    let d_nav_json = coord_query_ok(&coord_addr, &q_session_nav);
    assert_eq!(
        d_nav_json.get("shards_queried").and_then(|x| x.as_i64()),
        Some(4)
    );
    let d_nav = coord_rows(&d_nav_json);
    let g_nav = gt_db.query(&q_session_nav).unwrap().rows;
    assert_eq!(d_nav.len(), 5, "LIMIT 5 OFFSET 2 must return 5 rows");
    assert_eq!(d_nav.len(), g_nav.len());
    for (dr, gr) in d_nav.iter().zip(g_nav.iter()) {
        assert_eq!(dr[0], gr[0], "trace_session_id exact order parity");
        assert_eq!(dr[1], gr[1], "started_at exact parity");
        assert_eq!(dr[2], gr[2], "ended_at exact parity");
        assert_eq!(dr[3], gr[3], "trace_count exact parity");
        assert_eq!(dr[4], gr[4], "total_tokens exact parity");
        assert!(
            approx_eq(
                dr[5].as_f64().unwrap(),
                gr[5].as_f64().unwrap(),
                1e-9,
                1e-9
            ),
            "total_cost exact parity: dist={:?} gt={:?}",
            dr[5],
            gr[5]
        );
        let sid = dr[0].as_str().unwrap();
        let valid_inputs = session_inputs.get(sid).expect("known session inputs");
        let first_msg = dr[6]
            .as_str()
            .expect("Pass-2 MUST hydrate non-null first_message");
        let last_msg = dr[7]
            .as_str()
            .expect("Pass-2 MUST hydrate non-null last_message");
        assert!(
            valid_inputs.contains(first_msg),
            "hydrated first_message `{first_msg}` must belong to session {sid}"
        );
        assert!(
            valid_inputs.contains(last_msg),
            "hydrated last_message `{last_msg}` must belong to session {sid}"
        );
    }

    // 3. Also verify over ClickHouse Native TCP handler!
    let tcp_nav = tcp_handler
        .execute_query(&q_session_nav, &admin_principal)
        .expect("TCP 2-pass session_nav");
    assert_eq!(tcp_nav.rows.len(), 5);
    assert!(
        tcp_nav.rows.iter().all(|r| r[6].as_str().is_some_and(|s| !s.is_empty())
            && r[7].as_str().is_some_and(|s| !s.is_empty())),
        "TCP session_nav must hydrate Pass-2 payloads"
    );

    // 4. Safety check: if ORDER BY references `first_message`, Pass-1 MUST NOT defer `ANY(input)`!
    let q_order_by_payload = format!(
        "SELECT trace_session_id, any(input) AS first_message, count() AS n \
         FROM spans WHERE project_id = '{proj_main}' \
         GROUP BY trace_session_id ORDER BY first_message ASC LIMIT 5"
    );
    match validate_coordinator_multi_shard_sql(&q_order_by_payload).unwrap() {
        CoordinatorQueryPlanKind::DremelMapReduce { map_sql } => {
            assert!(
                map_sql.to_ascii_lowercase().contains("any(input)"),
                "ORDER BY on deferred alias MUST keep ANY(input) in Pass-1 map_sql: {map_sql}"
            );
        }
        other => panic!("expected DremelMapReduce, got {other:?}"),
    }
    let d_obp = coord_rows(&coord_query_ok(&coord_addr, &q_order_by_payload));
    assert_eq!(d_obp.len(), 5);

    // 5. Empty-project `fagi_native_session_nav` skips Pass-2 cleanly and returns 0 rows!
    let q_nav_empty = format!(
        "SELECT trace_session_id, min(start_time) AS started_at, any(input) AS first_message \
         FROM spans WHERE project_id = '{proj_empty}' \
         GROUP BY trace_session_id ORDER BY started_at DESC LIMIT 10"
    );
    let d_nav_emp = coord_rows(&coord_query_ok(&coord_addr, &q_nav_empty));
    assert!(d_nav_emp.is_empty());

    eprintln!(
        "[v104-wave3] VERIFIED derived-table subqueries (4 monitor metrics + 2-level nested + empty + TCP + Flight) AND 2-pass late-payload Dremel merge (`fagi_native_session_nav`) with exact single-node parity!"
    );

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    let _ = std::fs::remove_dir_all(&base);
}
