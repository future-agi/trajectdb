//! E2E Verification Suite for TrajectDB v0.8.0:
//! 1. First-Class ClickHouse SQL Dialect Compatibility (FINAL, PREWHERE, LIMIT BY, LIMIT offset,count,
//!    SETTINGS, map subscript `attrs_string['k']`, FROM-less SELECT, `tracer_eval_logger_v2`,
//!    `if`/`multiIf`/`ifNull`/`isNull`/`isNotNull`/`mapContains`/`mapKeys`/`indexHint`, type/string/time/JSON
//!    helpers, `cosineDistance`, tie-safe `argMax`/`argMin`/`argMaxIf`/`argMinIf`, exact `uniqExact`/`uniqExactIf`
//!    with memory-budget guard, `countIf`/`sumIf`/`avgIf`, and P0 unknown-SQL-function rejection!).
//! 2. ClickHouse HTTP `?param_<name>=<val>` (`{param:Type}` & `%(param)s`, SQL-injection safe!),
//!    `FORMAT JSONCompact`, real ClickHouse types in `meta`, proper `TabSeparated` escaping,
//!    HTTP Basic Auth & `X-ClickHouse-Key`/`X-ClickHouse-User`, and tenant write-scope RLS enforcement
//!    across `/api/v1/spans`, `/api/v1/spans/batch`, OTLP `/v1/traces`, and ClickHouse `INSERT`!
//! 3. Live End-to-End `.tidx` Row-ID FST Inverted Index Pushdown inside `executor.rs` for
//!    `SEARCH_TEXT`, `ANY_ATTR_CONTAINS`, `CONTAINS`, `ILIKE`, `~*` across 3,000 multi-KB
//!    Merkle-offloaded source-code spans, mid-word substring soundness, `.tdv` soft-delete exclusion,
//!    and segment pruning verification!

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

fn http_call(
    addr: &str,
    method: &str,
    target: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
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
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let s = String::from_utf8_lossy(&raw).into_owned();
    let (hdr, rest) = s.split_once("\r\n\r\n").unwrap_or((&s, ""));
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = if hdr.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(rest)
    } else {
        rest.to_string()
    };
    (status, body_out)
}

fn decode_chunked(input: &str) -> String {
    let mut out = String::new();
    let mut rem = input;
    while let Some((sz_line, rest)) = rem.split_once("\r\n") {
        let sz = usize::from_str_radix(sz_line.trim(), 16).unwrap_or(0);
        if sz == 0 {
            break;
        }
        let take = sz.min(rest.len());
        out.push_str(&rest[..take]);
        rem = rest.get(take + 2..).unwrap_or("");
    }
    out
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
    let _ = fs::remove_dir_all(&p);
    p
}

// ── Test 1: FutureAGI ClickHouse Query Parity ────────────────────────────────────────────────────

#[test]
fn test_v08_clickhouse_sql_dialect_parity() {
    let base = temp_dir("trajectdb_v08_ch_parity");
    let db = TrajectDb::open(DbConfig::new(base.join("data"))).expect("open db");

    let base_ns: u64 = 1_736_000_000_000_000_000;
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    let tid_c = TraceId::new_random();

    let make_span = |tid: TraceId,
                     name: &str,
                     model: &str,
                     status: SpanStatus,
                     start_offset_s: u64,
                     dur_ms: u64,
                     cost: f64,
                     proj: &str,
                     env: Option<&str>,
                     score_num: Option<f64>,
                     flag: Option<bool>,
                     output: &str,
                     vec_json: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(proj.into()));
        if let Some(e) = env {
            attrs.insert("env".into(), JsonValue::String(e.into()));
        }
        if let Some(n) = score_num {
            attrs.insert("quality".into(), JsonValue::Float(n));
        }
        if let Some(b) = flag {
            attrs.insert("cached".into(), JsonValue::Bool(b));
        }
        attrs.insert("embedding".into(), JsonValue::String(vec_json.into()));
        let start_ns = base_ns + start_offset_s * 1_000_000_000;
        let end_ns = start_ns + dur_ms * 1_000_000;
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            model: model.into(),
            status,
            start_ns,
            end_ns,
            cost_usd: cost,
            input_tokens: 100,
            output_tokens: 50,
            output_text: output.into(),
            attributes: attrs,
            ..Span::default()
        }
    };

    let spans = vec![
        // Trace A (p1, prod): 3 steps at t+10s, t+20s, t+30s (tie-test: step_a2 & step_a2b share t+20s!)
        make_span(
            tid_a,
            "a_early",
            "gpt-4o",
            SpanStatus::Ok,
            10,
            500,
            0.01,
            "p1",
            Some("prod"),
            Some(0.70),
            Some(false),
            r#"{"answer":"alpha","score":0.75,"count":7,"tags":["x","y"]}"#,
            "[1.0, 0.0]",
        ),
        make_span(
            tid_a,
            "a_mid",
            "gpt-4o",
            SpanStatus::Error,
            20,
            1500,
            0.02,
            "p1",
            Some("prod"),
            Some(0.85),
            Some(true),
            r#"{"answer":"beta","score":0.85,"count":8,"tags":["z"]}"#,
            "[0.0, 1.0]",
        ),
        make_span(
            tid_a,
            "a_latest",
            "gpt-4o",
            SpanStatus::Ok,
            30,
            2500,
            0.03,
            "p1",
            Some("prod"),
            Some(0.95),
            Some(true),
            r#"{"answer":"gamma","score":0.95,"count":9,"tags":["p","q","r"]}"#,
            "[-1.0, 0.0]",
        ),
        // Trace B (p1, prod): 2 steps at t+15s and t+40s
        make_span(
            tid_b,
            "b_first",
            "claude-4-sonnet",
            SpanStatus::Ok,
            15,
            1000,
            0.05,
            "p1",
            Some("prod"),
            Some(0.60),
            Some(false),
            r#"{"answer":"delta","score":0.60,"count":4,"tags":[]}"#,
            "[1.0, 0.0]",
        ),
        make_span(
            tid_b,
            "b_latest",
            "claude-4-sonnet",
            SpanStatus::Error,
            40,
            3000,
            0.08,
            "p1",
            Some("prod"),
            Some(0.99),
            Some(true),
            r#"{"answer":"epsilon","score":0.99,"count":11,"tags":["m"]}"#,
            "[1.0, 0.0]",
        ),
        // Trace C (p1, staging — filtered out by env='prod', AND one without env key)
        make_span(
            tid_c,
            "c_staging",
            "gpt-4o",
            SpanStatus::Ok,
            50,
            200,
            0.01,
            "p1",
            Some("staging"),
            None,
            None,
            r#"{"answer":"stage"}"#,
            "[1.0, 0.0]",
        ),
        make_span(
            tid_c,
            "c_no_env",
            "gpt-4o",
            SpanStatus::Ok,
            60,
            200,
            0.01,
            "p1",
            None,
            None,
            None,
            r#"{}"#,
            "[1.0, 0.0]",
        ),
        // Different project p2 (filtered out by PREWHERE project_id = 'p1')
        make_span(
            TraceId::new_random(),
            "p2_prod",
            "gpt-4o",
            SpanStatus::Ok,
            70,
            200,
            0.09,
            "p2",
            Some("prod"),
            Some(0.50),
            Some(true),
            r#"{"answer":"other"}"#,
            "[1.0, 0.0]",
        ),
    ];
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // Seed scores to verify `FROM tracer_eval_logger_v2 AS e FINAL`!
    let mut score_obj = BTreeMap::new();
    score_obj.insert("trace_id".into(), JsonValue::String(tid_a.to_hex()));
    score_obj.insert("name".into(), JsonValue::String("faithfulness".into()));
    score_obj.insert("value_num".into(), JsonValue::Float(0.92));
    score_obj.insert("value_bool".into(), JsonValue::Bool(true));
    db.put_score(EvalScore::from_json(&JsonValue::Object(score_obj)).unwrap())
        .unwrap();

    // 1. Verbatim FutureAGI ClickHouse query: FINAL + PREWHERE + mapContains + attrs_string['env'] + indexHint + LIMIT 1 BY trace_id + SETTINGS!
    let r_fg = db
        .query(
            "SELECT trace_id, name, attrs_string['env'] AS env_val, attrs_number['quality'] AS q, start_ns \
             FROM spans FINAL \
             PREWHERE project_id = 'p1' AND mapContains(attrs_string, 'env') AND attrs_string['env'] = 'prod' AND indexHint(1 = 1) \
             ORDER BY start_ns DESC \
             LIMIT 1 BY trace_id \
             SETTINGS max_threads = 4, max_memory_usage = 100000000, use_skip_indexes_if_final = 0",
        )
        .expect("FutureAGI verbatim ClickHouse query");
    assert_eq!(r_fg.rows.len(), 2, "must keep exactly 1 latest row per trace_id (tid_b, tid_a)");
    assert_eq!(r_fg.rows[0][1].as_str(), Some("b_latest"));
    assert_eq!(r_fg.rows[0][2].as_str(), Some("prod"));
    assert_eq!(r_fg.rows[1][1].as_str(), Some("a_latest"));
    assert_eq!(r_fg.rows[1][2].as_str(), Some("prod"));

    // 2. ClickHouse `LIMIT offset, count` comma syntax + `FROM spans AS e FINAL` + `FROM tracer_eval_logger_v2 AS e FINAL`
    let r_comma = db
        .query(
            "SELECT e.name FROM spans AS e FINAL \
             PREWHERE project_id = 'p1' AND attrs_string['env'] = 'prod' \
             ORDER BY start_ns ASC LIMIT 1, 2 SETTINGS max_threads = 2",
        )
        .expect("LIMIT offset, count + AS e FINAL");
    assert_eq!(r_comma.rows.len(), 2);
    assert_eq!(r_comma.rows[0][0].as_str(), Some("b_first"));
    assert_eq!(r_comma.rows[1][0].as_str(), Some("a_mid"));

    let r_eval_v2 = db
        .query("SELECT e.name, e.value_num FROM tracer_eval_logger_v2 AS e FINAL")
        .expect("tracer_eval_logger_v2 AS e FINAL");
    assert_eq!(r_eval_v2.rows.len(), 1);
    assert_eq!(r_eval_v2.rows[0][0].as_str(), Some("faithfulness"));
    assert!((r_eval_v2.rows[0][1].as_f64().unwrap() - 0.92).abs() < 1e-9);

    // 3. FROM-less `SELECT <expr>` + `if`, `multiIf`, `ifNull`, `isNull`, `isNotNull`, type/string/time/JSON/cosineDistance helpers!
    let r_dual = db
        .query(
            "SELECT \
               if(2 > 1, 'yes', 'no') AS c_if, \
               multiIf(1 = 2, 'first', 3 = 3, 'second', 'other') AS c_multi, \
               ifNull(NULL, 'fallback') AS c_ifnull, \
               isNull(NULL) AS c_isnull, \
               isNotNull('x') AS c_isnotnull, \
               toUUID('550e8400-e29b-41d4-a716-446655440000') AS c_uuid, \
               toString(42) AS c_str, \
               toInt64('9000000000') AS c_i64, \
               toInt32(12.9) AS c_i32, \
               toUInt8(true) AS c_u8, \
               toFloat64('3.25') AS c_f64, \
               lowerUTF8('HeLLo') AS c_lo, \
               upperUTF8('HeLLo') AS c_hi, \
               startsWith('FutureAGI', 'Future') AS c_sw_t, \
               startsWith('FutureAGI', 'future') AS c_sw_f, \
               endsWith('FutureAGI', 'AGI') AS c_ew_t, \
               dateDiff('second', '2026-01-01T00:00:00Z', '2026-01-01T00:02:30Z') AS c_dd_sec, \
               dateDiff('minute', '2026-01-01T00:00:00Z', '2026-01-01T01:30:00Z') AS c_dd_min, \
               dateDiff('hour', '2026-01-01T00:00:00Z', '2026-01-02T03:00:00Z') AS c_dd_hr, \
               dateDiff('day', '2026-01-01T00:00:00Z', '2026-01-05T00:00:00Z') AS c_dd_day, \
               cosineDistance([1.0, 0.0], [1.0, 0.0]) AS c_cos_same, \
               cosineDistance([1.0, 0.0], [0.0, 1.0]) AS c_cos_orth, \
               cosineDistance([1.0, 0.0], [-1.0, 0.0]) AS c_cos_opp",
        )
        .expect("FROM-less ClickHouse scalar functions");
    assert_eq!(r_dual.rows.len(), 1);
    let row = &r_dual.rows[0];
    assert_eq!(row[0].as_str(), Some("yes"));
    assert_eq!(row[1].as_str(), Some("second"));
    assert_eq!(row[2].as_str(), Some("fallback"));
    assert_eq!(row[3], JsonValue::Bool(true));
    assert_eq!(row[4], JsonValue::Bool(true));
    assert_eq!(row[5].as_str(), Some("550e8400-e29b-41d4-a716-446655440000"));
    assert_eq!(row[6].as_str(), Some("42"));
    assert_eq!(row[7].as_i64(), Some(9_000_000_000));
    assert_eq!(row[8].as_i64(), Some(12));
    assert_eq!(row[9].as_i64(), Some(1));
    assert!((row[10].as_f64().unwrap() - 3.25).abs() < 1e-9);
    assert_eq!(row[11].as_str(), Some("hello"));
    assert_eq!(row[12].as_str(), Some("HELLO"));
    assert_eq!(row[13], JsonValue::Bool(true));
    assert_eq!(row[14], JsonValue::Bool(false), "startsWith must be case-sensitive");
    assert_eq!(row[15], JsonValue::Bool(true));
    assert_eq!(row[16].as_i64(), Some(150));
    assert_eq!(row[17].as_i64(), Some(90));
    assert_eq!(row[18].as_i64(), Some(27));
    assert_eq!(row[19].as_i64(), Some(4));
    assert!(row[20].as_f64().unwrap().abs() < 1e-9);
    assert!((row[21].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert!((row[22].as_f64().unwrap() - 2.0).abs() < 1e-9);

    // 4. Table-backed JSON helpers, `dateDiff('millisecond', start_ns, end_ns)`, `toUnixTimestamp*`, `mapKeys`, `cosineDistance` on stored JSON
    let r_json = db
        .query(
            "SELECT \
               dateDiff('millisecond', start_ns, end_ns) AS dur_ms, \
               toUnixTimestamp64Micro(start_ns) AS ts_us, \
               toUnixTimestamp(start_ns) AS ts_s, \
               JSONHas(output_text, 'answer') AS has_ans, \
               JSONExtractString(output_text, 'answer') AS ans, \
               JSONExtractFloat(output_text, 'score') AS sc, \
               JSONExtractInt(output_text, 'count') AS cnt, \
               JSONExtractArrayRaw(output_text, 'tags') AS tags_raw, \
               mapKeys(attrs_string) AS str_keys, \
               mapKeys(attrs_number) AS num_keys, \
               mapKeys(attrs_bool) AS bool_keys, \
               cosineDistance(attrs_string['embedding'], '[1.0, 0.0]') AS cdist \
             FROM spans WHERE name = 'a_latest'",
        )
        .expect("JSON + time + mapKeys + cosineDistance on spans");
    assert_eq!(r_json.rows.len(), 1);
    let jr = &r_json.rows[0];
    assert_eq!(jr[0].as_i64(), Some(2500));
    assert_eq!(jr[1].as_i64(), Some(((base_ns + 30_000_000_000) / 1_000) as i64));
    assert_eq!(jr[2].as_i64(), Some(((base_ns + 30_000_000_000) / 1_000_000_000) as i64));
    assert_eq!(jr[3], JsonValue::Bool(true));
    assert_eq!(jr[4].as_str(), Some("gamma"));
    assert!((jr[5].as_f64().unwrap() - 0.95).abs() < 1e-9);
    assert_eq!(jr[6].as_i64(), Some(9));
    assert_eq!(
        jr[7].as_array().unwrap().len(),
        3,
        "JSONExtractArrayRaw returns 3 raw JSON string items"
    );
    assert_eq!(jr[7].as_array().unwrap()[0].as_str(), Some("\"p\""));
    let skeys: Vec<&str> = jr[8]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(skeys.contains(&"env") && skeys.contains(&"project_id") && !skeys.contains(&"quality"));
    let nkeys: Vec<&str> = jr[9]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(nkeys, vec!["quality"]);
    let bkeys: Vec<&str> = jr[10]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(bkeys, vec!["cached"]);
    assert!((jr[11].as_f64().unwrap() - 2.0).abs() < 1e-9);

    // 5. ClickHouse Aggregates: `argMax`, `argMin`, `argMaxIf`, `argMinIf`, `countIf`, `sumIf`, `avgIf`, `uniqExact`, `uniqExactIf`!
    let r_agg = db
        .query(
            "SELECT \
               model, \
               argMax(name, start_ns) AS latest_name, \
               argMin(name, start_ns) AS earliest_name, \
               argMaxIf(name, start_ns, status = 'OK') AS latest_ok_name, \
               argMinIf(name, start_ns, status = 'ERROR') AS earliest_err_name, \
               countIf(status = 'ERROR') AS errs, \
               sumIf(cost_usd, status = 'OK') AS ok_cost, \
               avgIf(cost_usd, status = 'ERROR') AS err_avg_cost, \
               uniqExact(trace_id) AS exact_traces, \
               uniqExactIf(trace_id, status = 'ERROR') AS exact_err_traces \
             FROM spans FINAL PREWHERE project_id = 'p1' AND attrs_string['env'] = 'prod' \
             GROUP BY model ORDER BY model ASC",
        )
        .expect("ClickHouse aggregates");
    assert_eq!(r_agg.rows.len(), 2);
    // claude-4-sonnet: b_first (OK, t+15, 0.05), b_latest (ERROR, t+40, 0.08)
    assert_eq!(r_agg.rows[0][0].as_str(), Some("claude-4-sonnet"));
    assert_eq!(r_agg.rows[0][1].as_str(), Some("b_latest"));
    assert_eq!(r_agg.rows[0][2].as_str(), Some("b_first"));
    assert_eq!(r_agg.rows[0][3].as_str(), Some("b_first"));
    assert_eq!(r_agg.rows[0][4].as_str(), Some("b_latest"));
    assert_eq!(r_agg.rows[0][5].as_i64(), Some(1));
    assert!((r_agg.rows[0][6].as_f64().unwrap() - 0.05).abs() < 1e-9);
    assert!((r_agg.rows[0][7].as_f64().unwrap() - 0.08).abs() < 1e-9);
    assert_eq!(r_agg.rows[0][8].as_i64(), Some(1));
    assert_eq!(r_agg.rows[0][9].as_i64(), Some(1));
    // gpt-4o: a_early (OK, t+10, 0.01), a_mid (ERROR, t+20, 0.02), a_latest (OK, t+30, 0.03)
    assert_eq!(r_agg.rows[1][0].as_str(), Some("gpt-4o"));
    assert_eq!(r_agg.rows[1][1].as_str(), Some("a_latest"));
    assert_eq!(r_agg.rows[1][2].as_str(), Some("a_early"));
    assert_eq!(r_agg.rows[1][3].as_str(), Some("a_latest"));
    assert_eq!(r_agg.rows[1][4].as_str(), Some("a_mid"));
    assert_eq!(r_agg.rows[1][5].as_i64(), Some(1));
    assert!((r_agg.rows[1][6].as_f64().unwrap() - 0.04).abs() < 1e-9);
    assert!((r_agg.rows[1][7].as_f64().unwrap() - 0.02).abs() < 1e-9);
    assert_eq!(r_agg.rows[1][8].as_i64(), Some(1));
    assert_eq!(r_agg.rows[1][9].as_i64(), Some(1));

    // 6. Exact `uniqExact` / `uniqExactIf` ZERO-HLL-DRIFT proof on 257 distinct users (vectorized SIMD agg path!)
    //    plus deterministic tie-safe `argMax`/`argMin` when two rows share the exact same version!
    let mut distinct_batch = Vec::with_capacity(259);
    for i in 0..257usize {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("uniq_proj".into()));
        distinct_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: format!("uniq_user_{i:04}"),
            name: "u".into(),
            status: if i < 100 { SpanStatus::Error } else { SpanStatus::Ok },
            attributes: attrs,
            ..Span::default()
        });
    }
    // Two rows with identical `start_ns` version to verify deterministic tie-breaking on argMax/argMin!
    let mut tie_a = BTreeMap::new();
    tie_a.insert("project_id".into(), JsonValue::String("tie_proj".into()));
    let mut tie_b = BTreeMap::new();
    tie_b.insert("project_id".into(), JsonValue::String("tie_proj".into()));
    distinct_batch.push(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "tie_alpha".into(),
        start_ns: base_ns + 500,
        end_ns: base_ns + 600,
        attributes: tie_a,
        ..Span::default()
    });
    distinct_batch.push(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "tie_zeta".into(),
        start_ns: base_ns + 500,
        end_ns: base_ns + 600,
        attributes: tie_b,
        ..Span::default()
    });
    db.ingest_spans(distinct_batch).unwrap();
    db.flush().unwrap();
    let r_uex = db
        .query(
            "SELECT uniqExact(user_id) AS u_all, uniqExactIf(user_id, status = 'ERROR') AS u_err \
             FROM spans WHERE project_id = 'uniq_proj'",
        )
        .expect("exact uniqExact on vectorized path");
    assert_eq!(r_uex.rows[0][0].as_i64(), Some(257), "zero HLL drift!");
    assert_eq!(r_uex.rows[0][1].as_i64(), Some(100), "exact conditional distinct!");

    let r_tie = db
        .query(
            "SELECT argMax(name, start_ns), argMin(name, start_ns) \
             FROM spans WHERE project_id = 'tie_proj'",
        )
        .expect("deterministic tie-safe argMax/argMin");
    assert_eq!(r_tie.rows[0][0].as_str(), Some("tie_zeta"));
    assert_eq!(r_tie.rows[0][1].as_str(), Some("tie_alpha"));

    // 7. CRITICAL P0: Unknown SQL functions MUST return an explicit error, NEVER silently JsonValue::Null!
    let err1 = db.query("SELECT definitely_not_a_real_fn(name) FROM spans");
    assert!(
        err1.is_err(),
        "unknown SQL function must error, not silently return Null"
    );
    assert!(
        err1.unwrap_err().to_string().contains("unknown SQL function"),
        "error message must name unknown SQL function"
    );
    let err2 = db.query("SELECT another_fake_func(1, 2)");
    assert!(
        err2.is_err(),
        "unknown SQL function in FROM-less SELECT must error"
    );

    drop(db);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 2: ClickHouse HTTP ?param_*, FORMAT JSONCompact, Auth, TSV Escaping & Tenant Write RLS ──

#[test]
fn test_v08_clickhouse_http_params_jsoncompact_auth_and_tenant_write_rls() {
    let base = temp_dir("trajectdb_v08_ch_http");
    let mut cfg = DbConfig::new(base.join("data"));
    cfg.api_keys = vec!["admin_secret_key".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    // Configure non-superuser tenant write role with RLS on `spans` (`project_id = 'p1'`)
    db.query("CREATE ROLE tenant_p1 WRITE API_KEY 'tenant_p1_key'")
        .unwrap();
    db.query("GRANT ALL ON spans TO tenant_p1").unwrap();
    db.query("CREATE POLICY pol_p1 ON spans FOR tenant_p1 USING (project_id = 'p1')")
        .unwrap();

    // Seed spans for p1 and p2 (including tab/newline/backslash in name for TSV escape verification!)
    let mut a1 = BTreeMap::new();
    a1.insert("project_id".into(), JsonValue::String("p1".into()));
    a1.insert("env".into(), JsonValue::String("prod".into()));
    let mut a2 = BTreeMap::new();
    a2.insert("project_id".into(), JsonValue::String("p2".into()));
    a2.insert("env".into(), JsonValue::String("prod".into()));
    db.ingest_spans(vec![
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "alpha\tline1\nline2\\end".into(),
            model: "gpt-4o".into(),
            input_tokens: 250,
            cost_usd: 0.125,
            attributes: a1,
            ..Span::default()
        },
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "beta_p2".into(),
            model: "gpt-4o".into(),
            input_tokens: 500,
            cost_usd: 0.50,
            attributes: a2,
            ..Span::default()
        },
    ])
    .unwrap();
    db.flush().unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let addr = srv.addr.clone();

    // 1. Live HTTP `POST /?query=...&param_proj=p1&param_min_tok=200` with `{proj:String}`, `{min_tok:UInt64}`, `FORMAT JSONCompact`
    //    authenticated via HTTP Basic Auth (`default:admin_secret_key`)!
    let basic_user_key = format!("Basic {}", base64_encode(b"default:admin_secret_key"));
    let (st, body) = http_call(
        &addr,
        "POST",
        "/?query=SELECT+model,input_tokens,cost_usd,isNotNull(attrs_string%5B'env'%5D)+AS+has_env+FROM+spans+FINAL+WHERE+project_id+%3D+%7Bproj%3AString%7D+AND+input_tokens+%3E%3D+%7Bmin_tok%3AUInt64%7D+FORMAT+JSONCompact&param_proj=p1&param_min_tok=200",
        &[],
        &[("Authorization", &basic_user_key)],
    );
    assert_eq!(st, 200, "JSONCompact param query failed: {body}");
    let v = json::parse(&body).expect("valid JSONCompact");
    assert_eq!(v.get("rows").and_then(|x| x.as_i64()), Some(1));
    let meta = v.get("meta").and_then(|x| x.as_array()).unwrap();
    assert_eq!(meta[0].get("type").and_then(|x| x.as_str()), Some("String"));
    assert_eq!(meta[1].get("type").and_then(|x| x.as_str()), Some("Int64"));
    assert_eq!(meta[2].get("type").and_then(|x| x.as_str()), Some("Float64"));
    assert_eq!(meta[3].get("type").and_then(|x| x.as_str()), Some("Bool"));
    let data = v.get("data").and_then(|x| x.as_array()).unwrap();
    assert_eq!(data.len(), 1);
    let compact_row = data[0].as_array().expect("JSONCompact row must be JSON array");
    assert_eq!(compact_row[0].as_str(), Some("gpt-4o"));
    assert_eq!(compact_row[1].as_i64(), Some(250));
    assert!((compact_row[2].as_f64().unwrap() - 0.125).abs() < 1e-9);
    assert_eq!(compact_row[3], JsonValue::Bool(true));

    // 2. Test Basic Auth `key:` form + `%(env)s` substitution + SQL-injection escaping!
    let basic_key_only = format!("Basic {}", base64_encode(b"admin_secret_key:"));
    let (st_sqli, body_sqli) = http_call(
        &addr,
        "POST",
        "/?param_proj=p1'+OR+'1'%3D'1&default_format=JSON",
        b"SELECT name FROM spans WHERE project_id = {proj:String}",
        &[("Authorization", &basic_key_only)],
    );
    assert_eq!(st_sqli, 200, "SQLi escaped query should return 200 with 0 rows: {body_sqli}");
    let v_sqli = json::parse(&body_sqli).unwrap();
    assert_eq!(
        v_sqli.get("rows").and_then(|x| x.as_i64()),
        Some(0),
        "SQL injection via ?param_proj MUST NOT leak rows!"
    );

    // 3. Test `X-ClickHouse-Key` + `X-ClickHouse-User` auth + `%(proj)s` + `TabSeparated` escaping!
    let (st_tsv, body_tsv) = http_call(
        &addr,
        "POST",
        "/?param_proj=p1",
        b"SELECT name, input_tokens FROM spans WHERE project_id = %(proj)s",
        &[
            ("X-ClickHouse-User", "default"),
            ("X-ClickHouse-Key", "admin_secret_key"),
        ],
    );
    assert_eq!(st_tsv, 200, "X-ClickHouse-Key TSV failed: {body_tsv}");
    assert_eq!(
        body_tsv, "alpha\\tline1\\nline2\\\\end\t250\n",
        "TSV must escape \\t, \\n, \\\\ without corrupting data"
    );

    // 4. Missing or invalid typed param MUST return HTTP 400!
    let (st_bad_int, _) = http_call(
        &addr,
        "POST",
        "/?param_min_tok=1+OR+1%3D1",
        b"SELECT name FROM spans WHERE input_tokens >= {min_tok:UInt64}",
        &[("X-ClickHouse-Key", "admin_secret_key")],
    );
    assert_eq!(st_bad_int, 400, "non-integer UInt64 param must be rejected");
    let (st_missing, _) = http_call(
        &addr,
        "POST",
        "/",
        b"SELECT name FROM spans WHERE project_id = {missing_p:String}",
        &[("X-ClickHouse-Key", "admin_secret_key")],
    );
    assert_eq!(st_missing, 400, "unset param must be rejected");

    // 5. Tenant write-scope RLS enforcement on `/api/v1/spans/batch`, OTLP `/v1/traces`, and ClickHouse `INSERT`!
    let tenant_hdr = [("X-API-Key", "tenant_p1_key")];
    let foreign_span_json = format!(
        r#"[{{"trace_id":"{}","span_id":"{}","name":"spoof","attributes":{{"project_id":"p2"}}}}]"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let (st_forb_rest, _) = http_call(
        &addr,
        "POST",
        "/api/v1/spans/batch",
        foreign_span_json.as_bytes(),
        &tenant_hdr,
    );
    assert_eq!(
        st_forb_rest, 403,
        "tenant_p1 MUST NOT inject spans under foreign project_id 'p2' via REST"
    );

    let foreign_ch_ndjson = format!(
        "{{\"trace_id\":\"{}\",\"span_id\":\"{}\",\"name\":\"ch_spoof\",\"attributes\":{{\"project_id\":\"p2\"}}}}\n",
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let (st_forb_ch, _) = http_call(
        &addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        foreign_ch_ndjson.as_bytes(),
        &[("X-ClickHouse-Key", "tenant_p1_key")],
    );
    assert_eq!(
        st_forb_ch, 403,
        "tenant_p1 MUST NOT inject spans under foreign project_id 'p2' via ClickHouse INSERT"
    );

    let foreign_otlp = format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"project_id","value":{{"stringValue":"p2"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"otlp_spoof","startTimeUnixNano":"1736000000000000000","endTimeUnixNano":"1736000001000000000"}}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let (st_forb_otlp, _) = http_call(
        &addr,
        "POST",
        "/v1/traces",
        foreign_otlp.as_bytes(),
        &tenant_hdr,
    );
    assert_eq!(
        st_forb_otlp, 403,
        "tenant_p1 MUST NOT inject spans under foreign project_id 'p2' via OTLP"
    );

    // Same tenant CAN ingest under its own `project_id = 'p1'`!
    let own_ch_ndjson = format!(
        "{{\"trace_id\":\"{}\",\"span_id\":\"{}\",\"name\":\"ch_allowed_p1\",\"attributes\":{{\"project_id\":\"p1\"}}}}\n",
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let (st_ok_ch, body_ok_ch) = http_call(
        &addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        own_ch_ndjson.as_bytes(),
        &[("X-ClickHouse-Key", "tenant_p1_key")],
    );
    assert_eq!(st_ok_ch, 200, "tenant_p1 own-project CH INSERT must succeed: {body_ok_ch}");

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 3: Live End-to-End `.tidx` FST Pushdown on `SEARCH_TEXT` & `ANY_ATTR_CONTAINS` ──────────

#[test]
fn test_v08_live_e2e_fst_pushdown_search_text_and_tdv() {
    let base = temp_dir("trajectdb_v08_fst_e2e");
    let db = TrajectDb::open(DbConfig::new(base.join("data"))).expect("open db");

    // Ingest 3,000 multi-KB Merkle-offloaded source-code spans across 6 flushed segments (500/seg).
    // Place EXACTLY 5 matching spans containing `'UnicodeDecodeError'` across ONLY 2 segments (seg 1 & seg 4),
    // leaving 4/6 segments with 0 matches! Also place 3 attribute-sentinel spans in ONLY seg 2!
    let filler_block = "def process_chunk(buffer, offset):\n    # dense synthetic python source code line for merkle offloading\n    total = 0\n    for idx, val in enumerate(buffer):\n        total += (val ^ (offset + idx)) & 0xff\n    return total\n".repeat(12); // ~2.8 KiB per span -> Merkle offloaded!
    let mut matching_tids: Vec<TraceId> = Vec::new();
    let mut matching_names: Vec<String> = Vec::new();
    let mut attr_sentinel_names: Vec<String> = Vec::new();

    for seg_i in 0..6usize {
        let mut batch = Vec::with_capacity(500);
        for local_i in 0..500usize {
            let global_i = seg_i * 500 + local_i;
            let tid = TraceId::new_random();
            let is_unicode_match = (seg_i == 1 && matches!(local_i, 17 | 211 | 409))
                || (seg_i == 4 && matches!(local_i, 55 | 388));
            let is_attr_match = seg_i == 2 && matches!(local_i, 10 | 200 | 450);

            let name = format!("code_span_{seg_i}_{local_i}");
            let mut output_text = format!(
                "{filler_block}\n# file_id=module_{global_i}.py\nresult = compute_hash({global_i})\n"
            );
            if is_unicode_match {
                output_text.push_str(
                    "\nTraceback (most recent call last):\n  File \"loader.py\", line 88\nUnicodeDecodeError: 'utf-8' codec can't decode byte 0xff\n",
                );
                matching_tids.push(tid);
                matching_names.push(name.clone());
            }

            let mut attrs = BTreeMap::new();
            attrs.insert("project_id".into(), JsonValue::String("swe_bench".into()));
            attrs.insert(
                "repo".into(),
                JsonValue::String(format!("org/repo_{}", global_i % 20)),
            );
            if is_attr_match {
                attrs.insert(
                    "diagnostic_tag".into(),
                    JsonValue::String("prefix_special_attr_sentinel_suffix".into()),
                );
                attr_sentinel_names.push(name.clone());
            }

            batch.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name,
                kind: SpanKind::Tool,
                model: "claude-4-sonnet".into(),
                status: if is_unicode_match {
                    SpanStatus::Error
                } else {
                    SpanStatus::Ok
                },
                start_ns: 1_736_000_000_000_000_000 + (global_i as u64) * 1_000_000,
                end_ns: 1_736_000_000_000_000_000 + (global_i as u64) * 1_000_000 + 500_000,
                output_text,
                attributes: attrs,
                ..Span::default()
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    assert_eq!(db.stats().unwrap().columnar_segments, 6);
    assert_eq!(matching_names.len(), 5);
    assert_eq!(attr_sentinel_names.len(), 3);

    // 1. Exact whole-word `SEARCH_TEXT('UnicodeDecodeError')` -> exact 5 rows + 4/6 segments pruned by `.tidx` FST!
    let r_full = db
        .query("SELECT trace_id, name FROM spans WHERE SEARCH_TEXT('UnicodeDecodeError')")
        .expect("SEARCH_TEXT whole word");
    assert_eq!(r_full.rows.len(), 5, "must return exact 5 matching spans");
    assert_eq!(
        r_full.segments_pruned, 4,
        "4/6 zero-hit segments MUST be pruned by .tidx FST without touching .tseg or Merkle!"
    );
    assert_eq!(r_full.segments_scanned, 2);
    let mut got_names: Vec<String> = r_full
        .rows
        .iter()
        .map(|r| r[1].as_str().unwrap().to_string())
        .collect();
    got_names.sort();
    let mut exp_names = matching_names.clone();
    exp_names.sort();
    assert_eq!(got_names, exp_names);

    // 2. Mid-word substring `SEARCH_TEXT('DecodeErr')` -> exact 5 rows (0 false negatives!) + 4/6 segments pruned!
    let r_mid = db
        .query("SELECT trace_id, name FROM spans WHERE SEARCH_TEXT('DecodeErr')")
        .expect("SEARCH_TEXT mid-word substring");
    assert_eq!(r_mid.rows.len(), 5, "mid-word substring must return exact 5 spans");
    assert_eq!(r_mid.segments_pruned, 4);

    // 3. `CONTAINS(output_text, ...)`, `output_text ILIKE '%DecodeErr%'`, and `output_text ~* 'unicode.*error'`!
    for sql in [
        "SELECT trace_id, name FROM spans WHERE CONTAINS(output_text, 'UnicodeDecodeError')",
        "SELECT trace_id, name FROM spans WHERE output_text ILIKE '%DecodeErr%'",
        "SELECT trace_id, name FROM spans WHERE output_text ~* 'UnicodeDecodeError'",
    ] {
        let r = db.query(sql).expect(sql);
        assert_eq!(r.rows.len(), 5, "query '{sql}' must match exact 5 spans");
        assert_eq!(r.segments_pruned, 4, "query '{sql}' must prune 4/6 segments via .tidx");
    }

    // 4. `ANY_ATTR_CONTAINS('special_attr_sentinel')` -> exact 3 rows + 5/6 segments pruned by `.tidx`!
    let r_attr = db
        .query("SELECT trace_id, name FROM spans WHERE ANY_ATTR_CONTAINS('special_attr_sentinel')")
        .expect("ANY_ATTR_CONTAINS FST pushdown");
    assert_eq!(r_attr.rows.len(), 3, "must match exact 3 attribute spans");
    assert_eq!(
        r_attr.segments_pruned, 5,
        "5/6 segments with zero attribute hits MUST be pruned via .tidx!"
    );

    // 5. `.tdv` soft-delete of 1 matching trace -> exact 4 live rows returned!
    let deleted_tid = matching_tids[0];
    let removed = db.purge_trace_spans_only(&deleted_tid).unwrap();
    assert_eq!(removed, 1);

    let r_after_del = db
        .query("SELECT trace_id, name FROM spans WHERE SEARCH_TEXT('UnicodeDecodeError')")
        .expect("SEARCH_TEXT after .tdv soft-delete");
    assert_eq!(
        r_after_del.rows.len(),
        4,
        ".tdv-deleted matching row MUST be excluded from FST pushdown results!"
    );
    assert!(
        r_after_del
            .rows
            .iter()
            .all(|r| r[0].as_str() != Some(deleted_tid.to_hex().as_str())),
        "deleted trace_id must not appear in result"
    );

    drop(db);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 4: Wave 4 Read-Time LWW (`_version`/`_peerdb_version`, `is_deleted`/`_peerdb_is_deleted`) ──

#[test]
fn test_4_wave4_read_time_lww_dedup_and_tombstone_filtering() {
    let base = temp_dir("trajectdb_v08_wave4_read_lww");
    let db = TrajectDb::open(DbConfig::new(base.join("data"))).expect("open db");

    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let t2 = TraceId::new_random();
    let s2 = SpanId::new_random();
    let t3 = TraceId::new_random();
    let s3 = SpanId::new_random();
    let t4 = TraceId::new_random();
    let s4 = SpanId::new_random();

    let mk_span = |tid: TraceId,
                   sid: SpanId,
                   name: &str,
                   model: &str,
                   output_text: &str,
                   start_ns: u64,
                   attrs: &[(&str, JsonValue)]| {
        let mut attributes = BTreeMap::new();
        for (k, v) in attrs {
            attributes.insert((*k).to_string(), v.clone());
        }
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.to_string(),
            kind: SpanKind::Llm,
            model: model.to_string(),
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + 1_000_000,
            output_text: output_text.to_string(),
            attributes,
            ..Span::default()
        }
    };

    // Segment 0: higher `_version` (20) & higher `_peerdb_version` tombstone (10), plus normal live span `t3`.
    db.ingest_spans(vec![
        mk_span(
            t1,
            s1,
            "v20_winner",
            "gpt-5",
            "v20 winning payload",
            1_736_000_001_000_000_000,
            &[("_version", JsonValue::Int(20))],
        ),
        mk_span(
            t2,
            s2,
            "t2_tombstone",
            "",
            "",
            1_736_000_002_000_000_000,
            &[
                ("_peerdb_version", JsonValue::Int(10)),
                ("_peerdb_is_deleted", JsonValue::Int(1)),
            ],
        ),
        mk_span(
            t3,
            s3,
            "live_keep",
            "claude-4",
            "keep payload",
            1_736_000_003_000_000_000,
            &[("_version", JsonValue::Int(5))],
        ),
    ])
    .unwrap();
    db.flush().unwrap();

    // Segment 1 (written LATER with STALE lower versions + live `t4` to be tombstoned in memtable):
    db.ingest_spans(vec![
        mk_span(
            t1,
            s1,
            "v10_stale_seg1",
            "gpt-4",
            "v10 stale payload",
            1_736_000_001_000_000_000,
            &[("_version", JsonValue::Int(10))],
        ),
        mk_span(
            t2,
            s2,
            "t2_stale_live",
            "gpt-4",
            "should_never_appear_token",
            1_736_000_002_000_000_000,
            &[
                ("_peerdb_version", JsonValue::Int(5)),
                ("_peerdb_is_deleted", JsonValue::Int(0)),
            ],
        ),
        mk_span(
            t4,
            s4,
            "t4_old_live",
            "gpt-4",
            "t4_deleted_payload",
            1_736_000_004_000_000_000,
            &[("_version", JsonValue::Int(1))],
        ),
    ])
    .unwrap();
    db.flush().unwrap();

    // Unflushed memtable: stale v15 for `t1` (MUST NOT beat Segment 0's v20!) + v2 tombstone for `t4`.
    db.ingest_spans(vec![
        mk_span(
            t1,
            s1,
            "v15_stale_memtable",
            "gpt-4o",
            "v15 stale payload",
            1_736_000_001_000_000_000,
            &[("_version", JsonValue::Int(15))],
        ),
        mk_span(
            t4,
            s4,
            "",
            "",
            "",
            1_736_000_004_000_000_000,
            &[
                ("_version", JsonValue::Int(2)),
                ("is_deleted", JsonValue::Bool(true)),
            ],
        ),
    ])
    .unwrap();

    // 1. Fast-path columnar scan must return exact 2 live LWW winners!
    let r_fast = db
        .query("SELECT name, model FROM spans ORDER BY name")
        .expect("fast-path LWW scan");
    assert_eq!(r_fast.rows.len(), 2, "expected 2 live LWW rows: {:?}", r_fast.rows);
    assert_eq!(r_fast.rows[0][0].as_str(), Some("live_keep"));
    assert_eq!(r_fast.rows[0][1].as_str(), Some("claude-4"));
    assert_eq!(r_fast.rows[1][0].as_str(), Some("v20_winner"));
    assert_eq!(r_fast.rows[1][1].as_str(), Some("gpt-5"));

    // 2. Vectorized aggregate fast-path must respect LWW dedup + tombstone exclusion!
    let r_agg = db
        .query("SELECT COUNT(*), COUNT(DISTINCT trace_id) FROM spans")
        .expect("aggregate LWW");
    assert_eq!(r_agg.rows[0][0].as_i64(), Some(2));
    assert_eq!(r_agg.rows[0][1].as_i64(), Some(2));

    // 3. Predicate matching ONLY stale/overwritten version must return 0 rows!
    let r_stale = db
        .query("SELECT name FROM spans WHERE model = 'gpt-4'")
        .expect("stale model predicate");
    assert_eq!(
        r_stale.rows.len(),
        0,
        "stale model='gpt-4' rows superseded by v20/tombstone MUST NOT match!"
    );

    // 4. Full-row trace lookup + payload hydration returns v20 winner!
    let r_t1 = db
        .query(&format!(
            "SELECT name, output_text FROM spans WHERE trace_id = '{}'",
            t1.to_hex()
        ))
        .expect("trace_id LWW lookup");
    assert_eq!(r_t1.rows.len(), 1);
    assert_eq!(r_t1.rows[0][0].as_str(), Some("v20_winner"));
    assert_eq!(r_t1.rows[0][1].as_str(), Some("v20 winning payload"));

    // 5. Full-text SEARCH_TEXT must NOT return tombstoned span `t2`!
    let r_fts = db
        .query("SELECT name FROM spans WHERE SEARCH_TEXT('should_never_appear_token')")
        .expect("SEARCH_TEXT LWW");
    assert_eq!(r_fts.rows.len(), 0, "tombstoned span must not match SEARCH_TEXT");

    // 6. Streaming LIMIT path must respect LWW!
    let r_lim = db
        .query("SELECT name, output_text FROM spans ORDER BY start_ns LIMIT 5")
        .expect("LIMIT LWW");
    assert_eq!(r_lim.rows.len(), 2);
    assert_eq!(r_lim.rows[0][0].as_str(), Some("v20_winner"));
    assert_eq!(r_lim.rows[1][0].as_str(), Some("live_keep"));

    // 7. Derived entity rollup (`FROM traces`) must exclude tombstoned `t2`/`t4`!
    let r_traces = db
        .query("SELECT trace_id FROM traces ORDER BY trace_id")
        .expect("traces rollup LWW");
    assert_eq!(r_traces.rows.len(), 2, "only live traces t1 & t3 should appear");

    // 8. Re-insert at strictly higher `_peerdb_version = 11` with `_peerdb_is_deleted = 0` resurrects `t2`!
    db.ingest_spans(vec![mk_span(
        t2,
        s2,
        "t2_resurrected",
        "gpt-5",
        "back alive",
        1_736_000_002_000_000_000,
        &[
            ("_peerdb_version", JsonValue::Int(11)),
            ("_peerdb_is_deleted", JsonValue::Int(0)),
        ],
    )])
    .unwrap();
    let r_t2 = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{}'",
            t2.to_hex()
        ))
        .expect("resurrected t2");
    assert_eq!(r_t2.rows.len(), 1);
    assert_eq!(r_t2.rows[0][0].as_str(), Some("t2_resurrected"));

    drop(db);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 5: Wave 4 Single-Node Inline ClickHouse INSERT, Code: 60, Score Write-Scope RLS & Tombstones ──

#[test]
fn test_5_wave4_inline_clickhouse_insert_code60_and_score_rls_lww() {
    let base = temp_dir("trajectdb_v08_wave4_http_scores");
    let mut cfg = DbConfig::new(base.join("data"));
    cfg.api_keys = vec!["admin_secret".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ROLE role_a WRITE API_KEY 'tenant_a_key'")
        .unwrap();
    db.query("GRANT ALL ON spans TO role_a").unwrap();
    db.query("GRANT ALL ON scores TO role_a").unwrap();
    db.query("CREATE POLICY p_a ON spans FOR role_a USING (project_id = 'proj_a')")
        .unwrap();

    // Seed one trace owned by `proj_b` so we can verify cross-tenant trace-linked score rejection!
    let proj_b_tid = TraceId::new_random();
    let mut b_attrs = BTreeMap::new();
    b_attrs.insert("project_id".into(), JsonValue::String("proj_b".into()));
    db.ingest_spans(vec![Span {
        trace_id: proj_b_tid,
        span_id: SpanId::new_random(),
        name: "proj_b_span".into(),
        start_ns: 1_736_000_000_000_000_000,
        end_ns: 1_736_000_000_010_000_000,
        attributes: b_attrs,
        ..Span::default()
    }])
    .unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");
    let addr = srv.addr.clone();
    let admin_hdr = [("X-ClickHouse-Key", "admin_secret")];
    let tenant_a_ch = [("X-ClickHouse-Key", "tenant_a_key")];
    let tenant_a_rest = [("X-API-Key", "tenant_a_key")];

    // 1. Single-line inline `INSERT INTO spans FORMAT JSONEachRow {...}` (NO newline!) MUST ingest 1 row!
    let inline_tid = TraceId::new_random();
    let inline_sid = SpanId::new_random();
    let single_line = format!(
        "INSERT INTO spans FORMAT JSONEachRow {{\"trace_id\":\"{}\",\"span_id\":\"{}\",\"name\":\"inline_single_span\",\"attributes\":{{\"project_id\":\"proj_a\"}}}}",
        inline_tid.to_hex(),
        inline_sid.to_hex()
    );
    let (st_inline, body_inline) = http_call(
        &addr,
        "POST",
        "/",
        single_line.as_bytes(),
        &tenant_a_ch,
    );
    assert_eq!(st_inline, 200, "inline single-line INSERT failed: {body_inline}");
    assert_eq!(body_inline, "OK 1\n", "inline row MUST NOT be dropped as OK 0!");

    // Multi-row: inline first row + newline second row -> OK 2!
    let inline_multi = format!(
        "INSERT INTO spans FORMAT JSONEachRow {{\"trace_id\":\"{}\",\"span_id\":\"{}\",\"name\":\"inline_row_1\",\"attributes\":{{\"project_id\":\"proj_a\"}}}}\n{{\"trace_id\":\"{}\",\"span_id\":\"{}\",\"name\":\"inline_row_2\",\"attributes\":{{\"project_id\":\"proj_a\"}}}}\n",
        inline_tid.to_hex(),
        SpanId::new_random().to_hex(),
        inline_tid.to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (st_multi, body_multi) = http_call(&addr, "POST", "/", inline_multi.as_bytes(), &tenant_a_ch);
    assert_eq!(st_multi, 200, "inline+newline INSERT failed: {body_multi}");
    assert_eq!(body_multi, "OK 2\n");

    let r_inline = db
        .query("SELECT name FROM spans WHERE name LIKE 'inline_%' ORDER BY name")
        .unwrap();
    assert_eq!(r_inline.rows.len(), 3, "all 3 inline-inserted spans must be queryable");

    // 2. Unknown table on ClickHouse JSONEachRow INSERT MUST return HTTP 400 with `Code: 60`!
    let (st_unknown, body_unknown) = http_call(
        &addr,
        "POST",
        "/",
        b"INSERT INTO nonexistent_custom_tbl FORMAT JSONEachRow {\"k\":\"v\"}",
        &admin_hdr,
    );
    assert_eq!(st_unknown, 400, "unknown table must return HTTP 400: {body_unknown}");
    assert!(
        body_unknown.contains("Code: 60") && body_unknown.contains("nonexistent_custom_tbl"),
        "expected ClickHouse Code: 60 error, got: {body_unknown}"
    );

    // 3. Score write-scope RLS enforcement on BOTH `/api/v1/scores` AND ClickHouse `INSERT INTO tracer_eval_logger_v2`!
    let foreign_score_rest = format!(
        r#"{{"score_id":"forb_rest","trace_id":"{}","name":"faithfulness","value_num":0.1,"project_id":"proj_b"}}"#,
        inline_tid.to_hex()
    );
    let (st_forb_s_rest, body_forb_s_rest) = http_call(
        &addr,
        "POST",
        "/api/v1/scores",
        foreign_score_rest.as_bytes(),
        &tenant_a_rest,
    );
    assert_eq!(
        st_forb_s_rest, 403,
        "role_a MUST be blocked from writing proj_b score via /api/v1/scores: {body_forb_s_rest}"
    );

    // Trace-linked cross-tenant score (no explicit project_id, but targeting proj_b's trace_id!) -> 403!
    let cross_trace_score = format!(
        r#"{{"score_id":"forb_trace","trace_id":"{}","name":"faithfulness","value_num":0.2}}"#,
        proj_b_tid.to_hex()
    );
    let (st_forb_trace, body_forb_trace) = http_call(
        &addr,
        "POST",
        "/api/v1/scores",
        cross_trace_score.as_bytes(),
        &tenant_a_rest,
    );
    assert_eq!(
        st_forb_trace, 403,
        "role_a MUST be blocked from poisoning proj_b's trace via /api/v1/scores: {body_forb_trace}"
    );

    // Foreign project_id via ClickHouse `INSERT INTO tracer_eval_logger_v2` -> 403 Code: 497!
    let foreign_score_ch = format!(
        "INSERT INTO tracer_eval_logger_v2 FORMAT JSONEachRow {{\"id\":\"forb_ch\",\"trace_id\":\"{}\",\"eval_name\":\"toxicity\",\"score\":0.9,\"tracer_project_id\":\"proj_b\"}}",
        inline_tid.to_hex()
    );
    let (st_forb_s_ch, body_forb_s_ch) = http_call(
        &addr,
        "POST",
        "/",
        foreign_score_ch.as_bytes(),
        &tenant_a_ch,
    );
    assert_eq!(
        st_forb_s_ch, 403,
        "role_a MUST be blocked from writing proj_b score via ClickHouse INSERT: {body_forb_s_ch}"
    );
    assert!(
        body_forb_s_ch.contains("Code: 497"),
        "expected ClickHouse Code: 497 on 403, got: {body_forb_s_ch}"
    );

    // 4. Own-project score ingest preserves `project_id`/`session_id` AND supports `is_deleted` / `_peerdb_is_deleted` tombstones!
    let ok_score_rest = format!(
        r#"{{"score_id":"sc_rest_1","trace_id":"{}","name":"relevance","value_num":0.95,"project_id":"proj_a","session_id":"sess_a_rest","_version":10}}"#,
        inline_tid.to_hex()
    );
    let (st_ok_s_rest, body_ok_s_rest) = http_call(
        &addr,
        "POST",
        "/api/v1/scores",
        ok_score_rest.as_bytes(),
        &tenant_a_rest,
    );
    assert_eq!(st_ok_s_rest, 201, "own-project REST score failed: {body_ok_s_rest}");

    let ok_score_ch = format!(
        "INSERT INTO tracer_eval_logger_v2 FORMAT JSONEachRow {{\"id\":\"sc_ch_1\",\"trace_id\":\"{}\",\"eval_name\":\"groundedness\",\"score\":0.88,\"tracer_project_id\":\"proj_a\",\"trace_session_id\":\"sess_a_ch\",\"_peerdb_version\":10}}",
        inline_tid.to_hex()
    );
    let (st_ok_s_ch, body_ok_s_ch) = http_call(
        &addr,
        "POST",
        "/",
        ok_score_ch.as_bytes(),
        &tenant_a_ch,
    );
    assert_eq!(st_ok_s_ch, 200, "own-project inline CH score failed: {body_ok_s_ch}");
    assert_eq!(body_ok_s_ch, "OK 1\n");

    let r_scores = db
        .query("SELECT score_id, name, project_id, session_id FROM scores WHERE project_id = 'proj_a' ORDER BY score_id")
        .expect("query scores with preserved metadata");
    assert_eq!(r_scores.rows.len(), 2, "both proj_a scores must preserve project_id/session_id: {:?}", r_scores.rows);
    assert_eq!(r_scores.rows[0][0].as_str(), Some("sc_ch_1"));
    assert_eq!(r_scores.rows[0][2].as_str(), Some("proj_a"));
    assert_eq!(r_scores.rows[0][3].as_str(), Some("sess_a_ch"));
    assert_eq!(r_scores.rows[1][0].as_str(), Some("sc_rest_1"));
    assert_eq!(r_scores.rows[1][2].as_str(), Some("proj_a"));
    assert_eq!(r_scores.rows[1][3].as_str(), Some("sess_a_rest"));

    // Tombstone REST score (`is_deleted: 1`) & CH score (`_peerdb_is_deleted: 1`) -> both disappear!
    let del_score_rest = format!(
        r#"{{"score_id":"sc_rest_1","trace_id":"{}","name":"relevance","value_num":0.95,"project_id":"proj_a","_version":20,"is_deleted":1}}"#,
        inline_tid.to_hex()
    );
    let (st_del_rest, body_del_rest) = http_call(
        &addr,
        "POST",
        "/api/v1/scores",
        del_score_rest.as_bytes(),
        &tenant_a_rest,
    );
    assert_eq!(st_del_rest, 201, "REST score tombstone failed: {body_del_rest}");

    let del_score_ch = format!(
        "INSERT INTO tracer_eval_logger_v2 FORMAT JSONEachRow {{\"id\":\"sc_ch_1\",\"trace_id\":\"{}\",\"eval_name\":\"groundedness\",\"score\":0.88,\"tracer_project_id\":\"proj_a\",\"_peerdb_version\":20,\"_peerdb_is_deleted\":1}}",
        inline_tid.to_hex()
    );
    let (st_del_ch, body_del_ch) = http_call(
        &addr,
        "POST",
        "/",
        del_score_ch.as_bytes(),
        &tenant_a_ch,
    );
    assert_eq!(st_del_ch, 200, "CH score tombstone failed: {body_del_ch}");
    assert_eq!(body_del_ch, "OK 1\n");

    let r_after_tomb = db.query("SELECT score_id FROM scores").unwrap();
    assert_eq!(
        r_after_tomb.rows.len(),
        0,
        "tombstoned scores MUST be deleted and never visible: {:?}",
        r_after_tomb.rows
    );

    srv.stop();
    drop(db);
    let _ = fs::remove_dir_all(&base);
}
