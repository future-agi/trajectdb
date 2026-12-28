//! End-to-end 3-shard coordinator vs single-node parity tests for distributed aggregate
//! merging, including `DISTINCT` aggregates (`sum`, `avg`, `string_agg`), `FILTER (WHERE ...)`,
//! `pass_total`/`pass_count`, incremental materialized view `*Merge` combinators, derived
//! `*State` -> `*Merge` queries, and fail-closed rejection of unmergeable queries.

use super::cluster_http_common::*;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use trajectdb::codec::json::{self, JsonValue};

fn http_request_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr)
        .unwrap_or_else(|e| panic!("connect to {addr} failed: {e}"));
    let mut hdrs = String::new();
    for (k, v) in extra_headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let raw_str = String::from_utf8_lossy(&raw);
    let (head, resp_body) = raw_str.split_once("\r\n\r\n").unwrap_or((&raw_str, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn sorted_canonical_array(v: &JsonValue) -> Vec<String> {
    let mut items: Vec<String> = v
        .as_array()
        .unwrap_or_else(|| panic!("expected JSON array, got {v:?}"))
        .iter()
        .map(|x| x.to_canonical_string())
        .collect();
    items.sort();
    items
}

fn run_sql_status(addr: &str, sql: &str) -> (u16, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    http_request(addr, "POST", "/api/v1/query", &body)
}

fn run_sql_ok(addr: &str, sql: &str) -> JsonValue {
    let (st, resp) = run_sql_status(addr, sql);
    assert_eq!(st, 200, "query `{sql}` on {addr} failed ({st}): {resp}");
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}) for `{sql}`: {resp}"))
}

fn extract_rows(doc: &JsonValue, sql: &str) -> Vec<Vec<JsonValue>> {
    let cols: Vec<String> = doc
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("missing columns for `{sql}`: {doc:?}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows = doc
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("missing rows for `{sql}`: {doc:?}"));
    rows.iter()
        .map(|r| match r {
            JsonValue::Array(arr) => arr.clone(),
            JsonValue::Object(map) => cols
                .iter()
                .map(|c| map.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect(),
            other => vec![other.clone()],
        })
        .collect()
}

fn exact_eq_val(a: &JsonValue, b: &JsonValue, tol: f64) -> bool {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        (JsonValue::Int(x), JsonValue::Int(y)) => x == y,
        (JsonValue::Float(x), JsonValue::Float(y)) => {
            if x.is_nan() && y.is_nan() {
                true
            } else {
                (x - y).abs() <= tol.max(tol * x.abs().max(y.abs()))
            }
        }
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| exact_eq_val(x, y, tol))
        }
        (JsonValue::Object(xm), JsonValue::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| exact_eq_val(xv, yv, tol)))
        }
        _ => false,
    }
}

fn assert_rows_parity(
    coord_addr: &str,
    single_addr: &str,
    sql: &str,
    tol: f64,
    label: &str,
) -> Vec<Vec<JsonValue>> {
    let c_doc = run_sql_ok(coord_addr, sql);
    let s_doc = run_sql_ok(single_addr, sql);
    let c_rows = extract_rows(&c_doc, sql);
    let s_rows = extract_rows(&s_doc, sql);
    assert_eq!(
        c_rows.len(),
        s_rows.len(),
        "{label}: row count mismatch for `{sql}`\n  coordinator: {c_rows:?}\n  single_node: {s_rows:?}"
    );
    for (ri, (cr, sr)) in c_rows.iter().zip(s_rows.iter()).enumerate() {
        assert_eq!(
            cr.len(),
            sr.len(),
            "{label}: col count mismatch at row {ri} for `{sql}`\n  coordinator: {cr:?}\n  single_node: {sr:?}"
        );
        for (ci, (cv, sv)) in cr.iter().zip(sr.iter()).enumerate() {
            assert!(
                exact_eq_val(cv, sv, tol),
                "{label}: value/type mismatch at row {ri} col {ci} for `{sql}`\n  coordinator: {cv:?}\n  single_node: {sv:?}\n  all coord: {c_rows:?}\n  all single: {s_rows:?}"
            );
        }
    }
    c_rows
}

fn split_token_set(v: &JsonValue, sep: &str) -> BTreeSet<String> {
    match v {
        JsonValue::String(s) if !s.is_empty() => s.split(sep).map(str::to_string).collect(),
        _ => BTreeSet::new(),
    }
}

#[test]
fn coordinator_distinct_filter_pass_and_all_aggregates_match_single_node() {
    let dir = make_temp_dir("coord_agg_merge_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (\
        trace_id String, \
        id Int64, \
        k Int64, \
        x Float64, \
        ok Bool, \
        s String, \
        g String, \
        w Float64\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Build 36 rows spanning 18 distinct trace_ids so all 3 shards receive overlapping
    // distinct values of `k`, `s`, `ok`, and all 3 groups `g1`/`g2`/`g3`.
    let mut values_sql = Vec::new();
    let groups = ["g1", "g2", "g3"];
    let labels = ["alpha", "beta", "gamma", "delta", "alpha", "beta"];
    for i in 0..36i64 {
        let tid = format!("{:032x}", 0x10000 + (i / 2) * 7919);
        let id = i + 1;
        // Distinct k across full table: {1, 2, 3, 4, 5, 6} -> sum(DISTINCT k) = 21, avg(DISTINCT k) = 3.5
        let k = (i % 6) + 1;
        let x = ((i % 8) as f64) * 0.25;
        let ok = if i % 3 == 0 { "TRUE" } else { "FALSE" };
        let s = labels[(i as usize) % labels.len()];
        let g = groups[(i as usize) % groups.len()];
        let w = ((i % 4) + 1) as f64;
        values_sql.push(format!("('{tid}', {id}, {k}, {x}, {ok}, '{s}', '{g}', {w})"));
    }
    let insert_sql = format!(
        "INSERT INTO t (trace_id, id, k, x, ok, s, g, w) VALUES {}",
        values_sql.join(", ")
    );
    run_sql_ok(&coord, &insert_sql);
    run_sql_ok(&single, &insert_sql);

    // Verify all 3 shards hold rows so every query below genuinely exercises cross-shard merge.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt_doc = run_sql_ok(shard_addr, "SELECT count(*) AS n FROM t");
        let cnt = extract_rows(&cnt_doc, "shard count")[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 rows in `t`");
    }

    // 1. DISTINCT aggregates (ungrouped, grouped, and with FILTER)
    let exact_queries = [
        ("sum_distinct", "SELECT sum(DISTINCT k) AS sd FROM t"),
        ("avg_distinct", "SELECT avg(DISTINCT k) AS ad FROM t"),
        (
            "sum_avg_distinct_filter",
            "SELECT sum(DISTINCT k) FILTER (WHERE k > 3) AS sdf, \
                    avg(DISTINCT k) FILTER (WHERE k > 3) AS adf, \
                    count(DISTINCT k) FILTER (WHERE k > 3) AS cdf \
             FROM t",
        ),
        (
            "grouped_distinct",
            "SELECT g, sum(DISTINCT k) AS sd, avg(DISTINCT k) AS ad, count(DISTINCT k) AS cd \
             FROM t GROUP BY g ORDER BY g",
        ),
        (
            "grouped_distinct_filter",
            "SELECT g, \
                    sum(DISTINCT k) FILTER (WHERE k > 2) AS sdf, \
                    avg(DISTINCT k) FILTER (WHERE k > 2) AS adf \
             FROM t GROUP BY g ORDER BY g",
        ),
        (
            "distinct_post_agg_and_having",
            "SELECT g, sum(DISTINCT k) + 10 AS sd10 \
             FROM t GROUP BY g HAVING sum(DISTINCT k) >= 9 ORDER BY g",
        ),
        // 2. pass_total / pass_count / pass_at_k / pass_pow_k
        (
            "pass_totals_ungrouped",
            "SELECT pass_total(ok) AS pt, pass_count(ok) AS pc, \
                    pass_at_k(ok, 1) AS p1, pass_pow_k(ok, 2) AS pp2 \
             FROM t",
        ),
        (
            "pass_totals_grouped",
            "SELECT g, pass_total(ok) AS pt, pass_count(ok) AS pc \
             FROM t GROUP BY g ORDER BY g",
        ),
        // 3. GROUP BY with no aggregates (must deduplicate across shards, not emit per-shard dupes)
        ("group_by_no_agg", "SELECT g FROM t GROUP BY g ORDER BY g"),
        // 4. FILTER (WHERE ...) across aggregate families
        (
            "filter_suite_ungrouped",
            "SELECT count(*) FILTER (WHERE k > 3) AS cf, \
                    count(k) FILTER (WHERE k > 3) AS ckf, \
                    sum(k) FILTER (WHERE k > 3) AS sf, \
                    sumOrNull(k) FILTER (WHERE k > 999) AS snf, \
                    sum(k) FILTER (WHERE k > 999) AS szf, \
                    avg(x) FILTER (WHERE ok) AS af, \
                    min(k) FILTER (WHERE k > 2) AS mnf, \
                    max(k) FILTER (WHERE k < 5) AS mxf, \
                    argMax(s, id) FILTER (WHERE ok) AS amf, \
                    argMin(s, id) FILTER (WHERE ok) AS anf, \
                    quantileExact(0.5)(k) FILTER (WHERE k >= 3) AS qef \
             FROM t",
        ),
        (
            "filter_suite_grouped",
            "SELECT g, \
                    count(*) FILTER (WHERE ok) AS cf, \
                    sum(k) FILTER (WHERE k > 3) AS sf, \
                    avg(x) FILTER (WHERE k <= 4) AS af \
             FROM t GROUP BY g ORDER BY g",
        ),
        // 5. Core, statistical, quantile, extremum, collection & topK parity
        (
            "core_stats_ungrouped",
            "SELECT count(*) AS c, count(k) AS ck, count(DISTINCT k) AS cd, \
                    uniqExact(k) AS ue, sum(k) AS s, sumOrNull(k) AS sn, \
                    sumKahan(x) AS sk, avg(x) AS a, avgOrNull(x) AS an, \
                    min(k) AS mn, max(k) AS mx, \
                    stddev(x) AS sd, stddevSamp(x) AS sds, \
                    var(x) AS v, varSamp(x) AS vs, \
                    corr(x, w) AS cr, covarPop(x, w) AS cp, covarSamp(x, w) AS cs \
             FROM t",
        ),
        (
            "quantiles_and_extremum_ungrouped",
            "SELECT quantileExact(0.5)(k) AS qe50, \
                    quantilesExact(0.25, 0.75)(k) AS qse, \
                    quantileExactWeighted(0.5)(k, w) AS qew, \
                    PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY k) AS pd50, \
                    argMax(s, id) AS amax, argMin(s, id) AS amin, \
                    groupArraySorted(4)(k) AS gas, \
                    topK(2)(s) AS tk, \
                    topk_counts(s) AS tkc \
             FROM t",
        ),
        (
            "core_grouped",
            "SELECT g, count(*) AS c, sum(k) AS s, avg(x) AS a, \
                    min(k) AS mn, max(k) AS mx, stddev(x) AS sd, \
                    argMax(s, id) AS amax, argMin(s, id) AS amin, \
                    groupArraySorted(3)(k) AS gas \
             FROM t GROUP BY g ORDER BY g",
        ),
    ];

    for (label, sql) in exact_queries {
        assert_rows_parity(&coord, &single, sql, 1e-9, label);
    }

    // Approximate sketch-based aggregates (1% relative tolerance for DDSketch / HLL).
    for (label, sql) in [
        ("approx_uniq", "SELECT uniq(s) AS u, uniqCombined(k) AS uc FROM t"),
        ("approx_quantiles", "SELECT p50(x) AS p50, p95(x) AS p95, median(x) AS med FROM t"),
    ] {
        assert_rows_parity(&coord, &single, sql, 0.05, label);
    }

    // Wire sketch & internal helper aggregates must return 1 merged row (never 1 per shard).
    for (label, sql) in [
        ("hll_sketch", "SELECT hll_sketch(s) AS h FROM t"),
        ("ddsketch", "SELECT ddsketch(x) AS d FROM t"),
    ] {
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        assert_eq!(c_rows.len(), 1, "{label}: expected 1 merged row, got {c_rows:?}");
        assert!(
            c_rows[0][0].as_str().is_some_and(|s| !s.is_empty()),
            "{label}: expected non-empty sketch wire string, got {c_rows:?}"
        );
    }
    {
        let sql = "SELECT exact_distinct_set(k) AS eds FROM t";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "exact_distinct_set must return 1 row: {c_rows:?}");
        let c_set: BTreeSet<String> = c_rows[0][0]
            .as_array()
            .expect("coord eds array")
            .iter()
            .map(|v| v.to_canonical_string())
            .collect();
        let s_set: BTreeSet<String> = s_rows[0][0]
            .as_array()
            .expect("single eds array")
            .iter()
            .map(|v| v.to_canonical_string())
            .collect();
        assert_eq!(c_set, s_set, "exact_distinct_set parity mismatch");
    }
    {
        let sql = "SELECT weighted_pairs(k, w) AS wp FROM t";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "weighted_pairs must return 1 row: {c_rows:?}");
        let to_map = |v: &JsonValue| -> BTreeMap<String, f64> {
            let mut m = BTreeMap::new();
            for pair in v.as_array().expect("weighted_pairs array") {
                let ab = pair.as_array().expect("pair");
                let key = ab[0].to_canonical_string();
                *m.entry(key).or_insert(0.0) += ab[1].as_f64().unwrap_or(0.0);
            }
            m
        };
        assert_eq!(to_map(&c_rows[0][0]), to_map(&s_rows[0][0]), "weighted_pairs parity");
    }

    // 6. string_agg(DISTINCT ...) (1 merged row / 1 per group, exact distinct token set)
    {
        let sql = "SELECT string_agg(DISTINCT s, ',') AS sad FROM t";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "string_agg(DISTINCT) must return 1 row: {c_rows:?}");
        let c_toks = split_token_set(&c_rows[0][0], ",");
        let s_toks = split_token_set(&s_rows[0][0], ",");
        assert_eq!(c_toks, s_toks, "string_agg(DISTINCT) token set mismatch");
        assert_eq!(
            c_rows[0][0].as_str().unwrap().split(',').count(),
            c_toks.len(),
            "string_agg(DISTINCT) must not contain duplicate tokens: {:?}",
            c_rows[0][0]
        );
    }
    {
        let sql = "SELECT g, string_agg(DISTINCT s, '|') AS sad FROM t GROUP BY g ORDER BY g";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), s_rows.len(), "grouped string_agg(DISTINCT) row count");
        for (cr, sr) in c_rows.iter().zip(s_rows.iter()) {
            assert_eq!(cr[0], sr[0], "group key mismatch");
            let c_toks = split_token_set(&cr[1], "|");
            let s_toks = split_token_set(&sr[1], "|");
            assert_eq!(c_toks, s_toks, "grouped string_agg(DISTINCT) tokens mismatch for {:?}", cr[0]);
            assert_eq!(
                cr[1].as_str().unwrap().split('|').count(),
                c_toks.len(),
                "grouped string_agg(DISTINCT) duplicate tokens for {:?}: {:?}",
                cr[0],
                cr[1]
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_mv_merge_and_derived_state_merge_match_single_node() {
    let dir = make_temp_dir("coord_mv_merge_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let table_ddl = "CREATE TABLE ev (\
        trace_id String, \
        id Int64, \
        model String, \
        x Float64, \
        lat Float64, \
        u String, \
        s String, \
        k Int64\
    ) ENGINE = MergeTree() ORDER BY id";

    let mv_ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS ev_mv \
        TO ev_mv_t \
        ENGINE = AggregatingMergeTree \
        ORDER BY (model) \
        AS SELECT \
            model, \
            countState() AS c, \
            sumState(x) AS s_sum, \
            avgState(x) AS a, \
            minState(k) AS mn, \
            maxState(k) AS mx, \
            uniqState(u) AS u_hll, \
            uniqExactState(u) AS ue, \
            argMaxState(s, k) AS am, \
            argMinState(s, k) AS an, \
            quantileTDigestState(0.5)(x) AS q, \
            quantileIfState(0.5)(lat, lat > 0.0) AS q_if, \
            countIfState(x > 0.5) AS c_if, \
            sumIfState(x, x > 0.5) AS s_if, \
            avgIfState(x, k >= 50) AS a_if, \
            minIfState(k, x > 0.5) AS mn_if, \
            maxIfState(k, x > 0.5) AS mx_if, \
            uniqIfState(u, x > 0.5) AS u_if, \
            uniqExactIfState(u, x > 0.5) AS ue_if, \
            argMaxIfState(s, k, x > 0.5) AS am_if, \
            argMinIfState(s, k, x > 0.5) AS an_if \
        FROM ev \
        GROUP BY model";

    for addr in [&coord, &single] {
        run_sql_ok(addr, table_ddl);
        run_sql_ok(addr, mv_ddl);
    }

    // Probe which candidate trace_ids hash to shard 0 vs shard 1 so we can assign strictly
    // separated `lat` ranges ([10..40] on shard 0, [1000..4000] on shard 1) and prove
    // `quantileIfMerge` / `quantileExactIfMerge` genuinely merge across shards rather than
    // returning either individual shard's local quantile!
    run_sql_ok(
        &coord,
        "CREATE TABLE route_probe (trace_id String, id Int64) ENGINE = MergeTree() ORDER BY id",
    );
    let mut probe_vals = Vec::new();
    for i in 0..36i64 {
        let tid = format!("{:032x}", 0x50000 + i * 7919);
        probe_vals.push(format!("('{tid}', {})", i + 1));
    }
    run_sql_ok(
        &coord,
        &format!("INSERT INTO route_probe (trace_id, id) VALUES {}", probe_vals.join(", ")),
    );
    let s0_tids: BTreeSet<String> = extract_rows(
        &run_sql_ok(&a0, "SELECT trace_id FROM route_probe"),
        "s0 probe",
    )
    .into_iter()
    .filter_map(|r| r[0].as_str().map(str::to_string))
    .collect();
    let s1_tids: BTreeSet<String> = extract_rows(
        &run_sql_ok(&a1, "SELECT trace_id FROM route_probe"),
        "s1 probe",
    )
    .into_iter()
    .filter_map(|r| r[0].as_str().map(str::to_string))
    .collect();
    assert!(s0_tids.len() >= 4 && s1_tids.len() >= 4, "need >= 4 tids on s0 and s1");

    // 16 rows across 3 models and distinct trace_ids so all 3 shards receive rows for each model.
    // Values of `x` sum to 9.0 over 16 rows -> exact global average 9.0 / 16.0 = 0.5625.
    // On shard 0, 4 rows carry `lat` in {10, 20, 30, 40}; on shard 1, 4 rows carry `lat` in
    // {1000, 2000, 3000, 4000}; all other rows carry `lat = -1.0` (filtered out by `lat > 0.0`).
    let models = ["m1", "m2", "m3"];
    let s0_lats = [10.0f64, 20.0, 30.0, 40.0];
    let s1_lats = [1000.0f64, 2000.0, 3000.0, 4000.0];
    let mut s0_lat_idx = 0usize;
    let mut s1_lat_idx = 0usize;
    let mut vals = Vec::new();
    for i in 0..16i64 {
        let tid = format!("{:032x}", 0x50000 + i * 7919);
        let id = i + 1;
        let model = models[(i as usize) % models.len()];
        let x = if i < 9 { 1.0 } else { 0.0 };
        let lat = if s0_tids.contains(&tid) && s0_lat_idx < s0_lats.len() {
            let v = s0_lats[s0_lat_idx];
            s0_lat_idx += 1;
            v
        } else if s1_tids.contains(&tid) && s1_lat_idx < s1_lats.len() {
            let v = s1_lats[s1_lat_idx];
            s1_lat_idx += 1;
            v
        } else {
            -1.0
        };
        let u = format!("user_{}", i % 5);
        let s = format!("lbl_{id}");
        let k = (i + 1) * 10;
        vals.push(format!("('{tid}', {id}, '{model}', {x}, {lat}, '{u}', '{s}', {k})"));
    }
    assert!(s0_lat_idx >= 2 && s1_lat_idx >= 2, "must populate separated lat ranges on s0 and s1");
    let ins = format!(
        "INSERT INTO ev (trace_id, id, model, x, lat, u, s, k) VALUES {}",
        vals.join(", ")
    );
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    // Ensure rows landed on all 3 shards.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt_doc = run_sql_ok(shard_addr, "SELECT count(*) AS n FROM ev");
        let cnt = extract_rows(&cnt_doc, "shard ev count")[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 rows in `ev`");
    }

    // 1. Grouped MV target `*Merge` rollup: MUST return 3 rows (1 per model), NOT 9!
    let mv_grouped_sql = "SELECT model, \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            avgMerge(a) AS a, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            uniqMerge(u_hll) AS u_hll, \
            uniqExactMerge(ue) AS ue, \
            argMaxMerge(am) AS am, \
            arg_max_merge(am) AS am_snake, \
            argMinMerge(an) AS an, \
            arg_min_merge(an) AS an_snake, \
            countIfMerge(c_if) AS c_if, \
            sumIfMerge(s_if) AS s_if, \
            avgIfMerge(a_if) AS a_if, \
            minIfMerge(mn_if) AS mn_if, \
            maxIfMerge(mx_if) AS mx_if, \
            uniqIfMerge(u_if) AS u_if, \
            uniqExactIfMerge(ue_if) AS ue_if, \
            argMaxIfMerge(am_if) AS am_if, \
            argMinIfMerge(an_if) AS an_if \
        FROM ev_mv_t \
        GROUP BY model \
        ORDER BY model";
    let mv_grouped_rows = assert_rows_parity(&coord, &single, mv_grouped_sql, 1e-9, "mv_grouped_merge");
    assert_eq!(
        mv_grouped_rows.len(),
        3,
        "grouped MV merge must return exactly 3 rows (1 per model), got {mv_grouped_rows:?}"
    );
    assert_eq!(
        mv_grouped_rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or(""))
            .collect::<Vec<_>>(),
        vec!["m1", "m2", "m3"],
        "grouped MV merge must cover all 3 models"
    );

    // 2. Ungrouped MV target `*Merge` rollup across all buckets and shards.
    let mv_ungrouped_sql = "SELECT \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            avgMerge(a) AS a, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            uniqMerge(u_hll) AS u_hll, \
            uniqExactMerge(ue) AS ue, \
            argMaxMerge(am) AS am, \
            arg_max_merge(am) AS am_snake, \
            argMinMerge(an) AS an, \
            arg_min_merge(an) AS an_snake, \
            countIfMerge(c_if) AS c_if, \
            sumIfMerge(s_if) AS s_if, \
            avgIfMerge(a_if) AS a_if, \
            minIfMerge(mn_if) AS mn_if, \
            maxIfMerge(mx_if) AS mx_if, \
            uniqIfMerge(u_if) AS u_if, \
            uniqExactIfMerge(ue_if) AS ue_if, \
            argMaxIfMerge(am_if) AS am_if, \
            argMinIfMerge(an_if) AS an_if \
        FROM ev_mv_t";
    let mv_ungrouped_rows =
        assert_rows_parity(&coord, &single, mv_ungrouped_sql, 1e-9, "mv_ungrouped_merge");
    assert_eq!(mv_ungrouped_rows.len(), 1);

    // Single, conditional, and multi-quantile MV merge (t-digest state merge across shards).
    // Also prove `quantileIfMerge` over separated per-shard `lat` ranges produces a merged global
    // median strictly distinct from BOTH shard 0's local median and shard 1's local median!
    let q_mv_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT quantileTDigestMerge(0.5)(q) AS q50, \
                quantileMerge(0.5)(q) AS qm50, \
                quantileIfMerge(0.5)(q_if) AS qif50, \
                quantilesTDigestMerge(0.25, 0.5, 0.75)(q) AS qst, \
                quantilesMerge(0.25, 0.75)(q) AS qsm \
         FROM ev_mv_t",
        0.05,
        "mv_quantile_and_multi_quantile_merge",
    );
    let coord_qif = q_mv_rows[0][2].as_f64().expect("coord quantileIfMerge f64");
    let s0_qif = extract_rows(
        &run_sql_ok(&a0, "SELECT quantileIfMerge(0.5)(q_if) AS qif50 FROM ev_mv_t"),
        "s0 qif",
    )[0][0]
        .as_f64()
        .expect("s0 quantileIfMerge f64");
    let s1_qif = extract_rows(
        &run_sql_ok(&a1, "SELECT quantileIfMerge(0.5)(q_if) AS qif50 FROM ev_mv_t"),
        "s1 qif",
    )[0][0]
        .as_f64()
        .expect("s1 quantileIfMerge f64");
    assert!(
        (coord_qif - s0_qif).abs() > 100.0 && (coord_qif - s1_qif).abs() > 100.0,
        "merged quantileIfMerge ({coord_qif}) must be strictly distinct from shard 0 ({s0_qif}) and shard 1 ({s1_qif})"
    );

    // Conditional `*MergeIf` over MV target table.
    assert_rows_parity(
        &coord,
        &single,
        "SELECT countMergeIf(c, model = 'm1') AS c1, sumMergeIf(s_sum, model = 'm1') AS s1 FROM ev_mv_t",
        1e-9,
        "mv_merge_if",
    );

    // (a) Derived sub-select wrapping grouped avgMerge, uniqExactMerge, and argMaxMerge.
    let derived_grouped_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, av, ue, am FROM (SELECT model, avgMerge(a) AS av, uniqExactMerge(ue) AS ue, argMaxMerge(am) AS am FROM ev_mv_t GROUP BY model) t ORDER BY model",
        1e-9,
        "mv_merge_derived_grouped_avg_uniqexact_argmax",
    );
    assert_eq!(
        derived_grouped_rows.len(),
        3,
        "derived grouped MV merge must return all 3 models"
    );

    // (b) Derived sub-select wrapping quantileTDigestMerge(0.5).
    let derived_quantile_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT q50 FROM (SELECT quantileTDigestMerge(0.5)(q) AS q50 FROM ev_mv_t) t",
        0.05,
        "mv_merge_derived_quantile_tdigest",
    );
    assert_eq!(derived_quantile_rows.len(), 1);

    // (c) UNION ALL of two avgMerge reads (both ungrouped and grouped).
    let union_ungrouped_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT avgMerge(a) AS av FROM ev_mv_t UNION ALL SELECT avgMerge(a) AS av FROM ev_mv_t",
        1e-9,
        "mv_merge_union_all_avg_ungrouped",
    );
    assert_eq!(union_ungrouped_rows.len(), 2);
    let union_grouped_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, avgMerge(a) AS av FROM ev_mv_t WHERE model = 'm1' GROUP BY model UNION ALL SELECT model, avgMerge(a) AS av FROM ev_mv_t WHERE model = 'm2' GROUP BY model",
        1e-9,
        "mv_merge_union_all_avg_grouped",
    );
    assert_eq!(union_grouped_rows.len(), 2);

    // 3. Derived `*State` -> `*Merge` (both ungrouped and grouped).
    let derived_avg_sql = "SELECT avgMerge(a) AS av FROM (SELECT avgState(x) AS a FROM ev)";
    assert_rows_parity(&coord, &single, derived_avg_sql, 1e-9, "derived_avg_state_merge");
    let av_rows = extract_rows(&run_sql_ok(&coord, derived_avg_sql), derived_avg_sql);
    assert!(
        (av_rows[0][0].as_f64().unwrap() - 0.5625).abs() < 1e-9,
        "expected exact 0.5625, got {av_rows:?}"
    );

    let derived_grouped_sql = "SELECT model, \
            avgMerge(a) AS av, \
            uniqExactMerge(ue) AS ue, \
            argMaxMerge(am) AS am, \
            argMinMerge(an) AS an, \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx \
        FROM ( \
            SELECT model, \
                   avgState(x) AS a, \
                   uniqExactState(u) AS ue, \
                   argMaxState(s, k) AS am, \
                   argMinState(s, k) AS an, \
                   countState() AS c, \
                   sumState(x) AS s_sum, \
                   minState(k) AS mn, \
                   maxState(k) AS mx \
            FROM ev \
            GROUP BY model \
        ) \
        GROUP BY model \
        ORDER BY model";
    assert_rows_parity(&coord, &single, derived_grouped_sql, 1e-9, "derived_grouped_state_merge");

    assert_rows_parity(
        &coord,
        &single,
        "SELECT quantileExactMerge(0.5)(q) AS qe, \
                quantilesExactMerge(0.25, 0.5, 0.75)(q) AS qse \
         FROM (SELECT quantileExactState(0.5)(k) AS q FROM ev)",
        1e-9,
        "derived_quantile_and_multi_quantile_exact_state_merge",
    );
    let derived_qif_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT uniqMerge(u_st) AS um, \
                avgIfMerge(a_st) AS aim, \
                quantileIfMerge(0.5)(q_if_st) AS qim, \
                quantileExactIfMerge(0.5)(qe_if_st) AS qeim, \
                arg_max_merge(am_st) AS ams, \
                arg_min_merge(an_st) AS ans \
         FROM ( \
             SELECT uniqState(u) AS u_st, \
                    avgIfState(x, k >= 50) AS a_st, \
                    quantileIfState(0.5)(lat, lat > 0.0) AS q_if_st, \
                    quantileExactStateIf(0.5)(lat, lat > 0.0) AS qe_if_st, \
                    argMaxState(s, k) AS am_st, \
                    argMinState(s, k) AS an_st \
             FROM ev \
         )",
        1e-9,
        "derived_uniq_avgif_quantileif_and_snake_arg_merge",
    );
    let derived_qim = derived_qif_rows[0][2].as_f64().expect("derived qim f64");
    assert!(
        (derived_qim - s0_qif).abs() > 100.0 && (derived_qim - s1_qif).abs() > 100.0,
        "derived quantileIfMerge ({derived_qim}) must differ from shard 0 ({s0_qif}) and shard 1 ({s1_qif})"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_fail_closed_rejects_unmergeable_aggregates() {
    let dir = make_temp_dir("coord_agg_fail_closed");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (trace_id String, id Int64, k Int64, s String) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);
    let mut vals = Vec::new();
    for i in 0..9i64 {
        let tid = format!("{:032x}", 0x90000 + i * 7919);
        vals.push(format!("('{tid}', {}, {}, 'v{}')", i + 1, (i % 3) + 1, i % 3));
    }
    let ins = format!("INSERT INTO t (trace_id, id, k, s) VALUES {}", vals.join(", "));
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    let rejected_queries = [
        ("top_level_avg_state", "SELECT avgState(k) FROM t"),
        ("top_level_uniq_exact_state", "SELECT uniqExactState(s) FROM t"),
        ("top_level_arg_max_state", "SELECT argMaxState(s, id) FROM t"),
        (
            "union_all_top_level_avg_state",
            "SELECT avgState(k) FROM t UNION ALL SELECT avgState(k) FROM t",
        ),
        (
            "union_distinct_top_level_uniq_state",
            "SELECT uniqExactState(s) FROM t UNION SELECT uniqExactState(s) FROM t",
        ),
        (
            "intersect_top_level_state",
            "SELECT avgState(k) FROM t INTERSECT SELECT avgState(k) FROM t",
        ),
        (
            "except_top_level_state",
            "SELECT avgState(k) FROM t EXCEPT SELECT avgState(k) FROM t",
        ),
        (
            "direct_internal_mv_state_merge",
            "SELECT __MV_STATE_MERGE__('AVGMERGE', k) FROM t",
        ),
        (
            "derived_outer_corr_unimplemented",
            "SELECT corr(id, k) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_covar_pop_unimplemented",
            "SELECT covarPop(id, k) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_topk_unimplemented",
            "SELECT topK(2)(s) FROM (SELECT s FROM t)",
        ),
        (
            "derived_outer_sum_array_unimplemented",
            "SELECT sumArray(k) FROM (SELECT k FROM t)",
        ),
        (
            "derived_outer_group_array_array_unimplemented",
            "SELECT groupArrayArray(s) FROM (SELECT s FROM t)",
        ),
        (
            "derived_outer_quantile_non_literal_level",
            "SELECT quantile(k)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantile_negative_level",
            "SELECT quantile(-0.1)(id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_quantile_over_100_level",
            "SELECT quantile(150)(id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_quantile_exact_non_literal_level",
            "SELECT quantileExact(k)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantile_tdigest_non_literal_level",
            "SELECT quantileTDigest(k)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantiles_non_literal_level",
            "SELECT quantiles(k, 0.5)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantile_exact_if_non_literal_level",
            "SELECT quantileExactIf(k)(id, k > 0) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantiles_exact_if_non_literal_level",
            "SELECT quantilesExactIf(k, 0.5)(id, k > 0) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_percentile_disc_over_1",
            "SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_percentile_disc_negative",
            "SELECT PERCENTILE_DISC(-0.1) WITHIN GROUP (ORDER BY id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_percentile_disc_non_literal",
            "SELECT PERCENTILE_DISC(k) WITHIN GROUP (ORDER BY id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_empty_subquery_quantile_non_literal",
            "SELECT quantile(k)(id) FROM (SELECT id, k FROM t WHERE 1 = 0)",
        ),
        (
            "derived_outer_empty_subquery_percentile_disc_over_1",
            "SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY id) FROM (SELECT id FROM t WHERE 1 = 0)",
        ),
        ("window_over_shards", "SELECT id, sum(k) OVER (ORDER BY id) FROM t"),
        ("nested_agg", "SELECT sum(count(k)) FROM t"),
        ("non_literal_quantile_param", "SELECT quantile(k)(id) FROM t"),
        ("negative_quantile_param", "SELECT quantile(-0.1)(id) FROM t"),
        ("over_100_quantile_param", "SELECT quantile(150)(id) FROM t"),
        ("non_literal_string_agg_distinct_sep", "SELECT string_agg(DISTINCT s, s) FROM t"),
        ("wildcard_with_agg", "SELECT *, count(*) FROM t"),
        ("group_by_with_rollup", "SELECT s, count(*) FROM t GROUP BY s WITH ROLLUP"),
    ];

    for (label, sql) in rejected_queries {
        let (st, body) = run_sql_status(&coord, sql);
        assert_eq!(
            st, 400,
            "{label}: coordinator MUST reject unmergeable query with HTTP 400 (never 200 partial rows or silent NULL), got {st}: {body}\nSQL: {sql}"
        );
    }

    // Direct user SQL calling internal `__MV_STATE_MERGE__` must be rejected on single-node
    // BOTH with normal JSON Accept AND even if a client sets `Accept: application/x-trajectdb-rows`!
    let mv_internal_body = r#"{"query":"SELECT __MV_STATE_MERGE__('AVGMERGE', k) FROM t"}"#;
    let (st_json, body_json) = run_sql_status(&single, "SELECT __MV_STATE_MERGE__('AVGMERGE', k) FROM t");
    assert_eq!(
        st_json, 400,
        "single-node MUST reject direct __MV_STATE_MERGE__ in user SQL with HTTP 400, got {st_json}: {body_json}"
    );
    let (st_tdbr, body_tdbr) = http_request_with_headers(
        &single,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-rows")],
        mv_internal_body,
    );
    assert_eq!(
        st_tdbr, 400,
        "single-node MUST NOT allow client-settable Accept header to unlock __MV_STATE_MERGE__, got {st_tdbr}: {body_tdbr}"
    );
    // Coordinator must refuse direct client requests to `/api/v1/internal/dremel/query` with 404.
    let (st_coord_int, body_coord_int) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/internal/dremel/query",
        &[("X-TrajectDB-Internal-Dremel", "1")],
        mv_internal_body,
    );
    assert_eq!(
        st_coord_int, 404,
        "coordinator MUST refuse external /api/v1/internal/dremel/query with HTTP 404, got {st_coord_int}: {body_coord_int}"
    );
    // Shard `/api/v1/internal/dremel/query` without internal coordinator header must return 403.
    let (st_no_hdr, body_no_hdr) = http_request_with_headers(
        &single,
        "POST",
        "/api/v1/internal/dremel/query",
        &[],
        mv_internal_body,
    );
    assert_eq!(
        st_no_hdr, 403,
        "shard /api/v1/internal/dremel/query without internal header MUST return HTTP 403, got {st_no_hdr}: {body_no_hdr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_function_index_aggregate_sweep_matches_single_node() {
    let dir = make_temp_dir("coord_fn_index_sweep");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE sw (\
        trace_id String, \
        id Int64, \
        k Int64, \
        x Float64, \
        ok Bool, \
        s String, \
        g String, \
        w Float64, \
        nums Array(Float64), \
        tags Array(String)\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    let groups = ["g1", "g2", "g3"];
    let labels = ["alpha", "beta", "gamma", "delta"];
    let mut vals = Vec::new();
    for i in 0..48i64 {
        let tid = format!("{:032x}", 0x20000 + i * 7919);
        let id = i + 1;
        let k = (i % 6) + 1;
        let x = 10.0 + (i as f64) * 0.1;
        let ok = if i % 2 == 0 { "TRUE" } else { "FALSE" };
        let s = labels[(i as usize) % labels.len()];
        let g = groups[(i as usize) % groups.len()];
        let w = ((i % 4) + 1) as f64;
        let n0 = (k as f64) * 1.0;
        let n1 = x + 1.0;
        let n2 = w * 2.0;
        let t0 = labels[(i as usize) % labels.len()];
        let t1 = labels[((i as usize) + 1) % labels.len()];
        vals.push(format!(
            "('{tid}', {id}, {k}, {x}, {ok}, '{s}', '{g}', {w}, [{n0}, {n1}, {n2}], ['{t0}', '{t1}'])"
        ));
    }
    let ins = format!(
        "INSERT INTO sw (trace_id, id, k, x, ok, s, g, w, nums, tags) VALUES {}",
        vals.join(", ")
    );
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    // Ensure all 3 shards have rows.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM sw"), "cnt")[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have rows in `sw`");
    }

    // Exact parity sweep across all remaining scalar, conditional, distinct, statistical,
    // ordered-set, weighted-quantile, topK, -Array, and -ForEach aggregate spellings from
    // `docs/sql/function-index.md`.
    let exact_sweep = [
        (
            "cond_and_ornull_aliases",
            "SELECT count_if(ok) AS c1, countIf(ok) AS c2, sum_if(k, ok) AS s1, sumIf(k, ok) AS s2, \
                    sumKahanIf(x, ok) AS sk1, \
                    sumOrNullIf(k, ok) AS son1, sumIfOrNull(k, k > 999) AS sion1, \
                    avg_if(x, ok) AS a1, avgIf(x, ok) AS a2, \
                    avgOrNullIf(x, ok) AS aon1, avgIfOrNull(x, k > 999) AS aion1, \
                    min_if(k, ok) AS mn1, minIf(k, ok) AS mn2, minOrNull(k) AS mnn, \
                    minOrNullIf(k, ok) AS mnni, minIfOrNull(k, k > 999) AS mnin, \
                    max_if(k, ok) AS mx1, maxIf(k, ok) AS mx2, maxOrNull(k) AS mxn, \
                    maxOrNullIf(k, ok) AS mxni, maxIfOrNull(k, k > 999) AS mxin \
             FROM sw",
        ),
        (
            "distinct_if_and_stats_aliases",
            "SELECT sum_distinct_if(k, ok) AS sdi, avg_distinct_if(k, ok) AS adi, \
                    stddevPop(x) AS sp1, stddev_pop(x) AS sp2, stddev_samp(x) AS ss1, \
                    varPop(x) AS vp1, var_pop(x) AS vp2, variance(x) AS v1, var_samp(x) AS vs1, \
                    covar_pop(x, w) AS cp1, covar_samp(x, w) AS cs1, \
                    arg_max(s, id) AS am0, argMaxIf(s, id, ok) AS ami0, arg_max_if(s, id, ok) AS ami, \
                    arg_min(s, id) AS an1, argMinIf(s, id, ok) AS ani0, arg_min_if(s, id, ok) AS ani, \
                    uniq_exact(s) AS ue0, uniqExactIf(s, ok) AS uei0, uniq_exact_if(s, ok) AS uei \
             FROM sw",
        ),
        (
            "quantiles_exact_and_weighted",
            "SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY k ASC) AS pd_asc, \
                    PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY k DESC) AS pd_desc, \
                    quantileExactIf(0.5)(k, ok) AS qei, \
                    quantilesExactIf(0.25, 0.75)(k, ok) AS qsei, \
                    quantileExactWeightedIf(0.5)(k, w, ok) AS qewi, \
                    quantilesExactWeighted(0.25, 0.75)(k, w) AS qsew, \
                    quantilesExactWeightedIf(0.25, 0.75)(k, w, ok) AS qsewi \
             FROM sw",
        ),
        (
            "topk_and_sorted_arrays",
            "SELECT top_k(2)(s) AS tk1, topKIf(2)(s, ok) AS tk2, top_k_if(2)(s, ok) AS tk3, \
                    group_array_sorted(4)(k) AS gas1, \
                    groupArraySortedIf(4)(k, ok) AS gas2, \
                    group_array_sorted_if(4)(k, ok) AS gas3 \
             FROM sw",
        ),
        (
            "array_and_foreach_combinators",
            "SELECT g, \
                    countArray(nums) AS ca, sumArray(nums) AS sa, avgArray(nums) AS aa, \
                    minArray(nums) AS mna, maxArray(nums) AS mxa, uniqArray(tags) AS ua, \
                    countForEach(nums) AS cfe, sumForEach(nums) AS sfe, avgForEach(nums) AS afe, \
                    minForEach(nums) AS mnfe, maxForEach(nums) AS mxfe, \
                    groupArraySortedForEach(2)(nums) AS gsfe1, \
                    group_array_sorted_for_each(2)(nums) AS gsfe2 \
             FROM sw GROUP BY g ORDER BY g",
        ),
    ];
    for (label, sql) in exact_sweep {
        assert_rows_parity(&coord, &single, sql, 1e-9, label);
    }

    // Approximate sketch / quantile aliases (HLL / DDSketch tolerance).
    let approx_sweep = [
        (
            "approx_percentile_and_quantile_if",
            "SELECT p25(x) AS p25, p75(x) AS p75, p90(x) AS p90, p99(x) AS p99, \
                    quantile(0.5)(x) AS q0, quantileTDigest(0.5)(x) AS qt0, \
                    quantiles(0.25, 0.75)(x) AS qs0, quantilesTDigest(0.25, 0.75)(x) AS qst0, \
                    quantileIf(0.5)(x, ok) AS qi, quantileTDigestIf(0.5)(x, ok) AS qti, \
                    quantilesIf(0.25, 0.75)(x, ok) AS qsi, quantilesTDigestIf(0.25, 0.75)(x, ok) AS qsti \
             FROM sw",
        ),
        (
            "approx_uniq_aliases",
            "SELECT uniqCombined64(s) AS u1, uniqHLL12(s) AS u2, \
                    uniqIf(s, ok) AS u3, uniq_if(s, ok) AS u4, \
                    uniqCombinedIf(s, ok) AS u5, uniqCombined64If(s, ok) AS u6, \
                    uniqHLL12If(s, ok) AS u7 \
             FROM sw",
        ),
    ];
    for (label, sql) in approx_sweep {
        assert_rows_parity(&coord, &single, sql, 0.05, label);
    }

    // Order-insensitive collection aggregates: assert 1 merged row and identical sorted multiset/set.
    let collection_sweep = [
        "SELECT array_agg(s) AS c0, groupArray(s) AS ga0, group_array(s) AS ga1, \
                groupArrayIf(s, ok) AS c1, group_array_if(s, ok) AS c2, \
                groupUniqArray(s) AS c3, group_uniq_array(s) AS c4, \
                groupUniqArrayIf(s, ok) AS c5, group_uniq_array_if(s, ok) AS c6, \
                groupArrayArray(tags) AS c7, groupArrayArrayIf(tags, ok) AS c8, \
                groupUniqArrayArray(tags) AS c9, groupUniqArrayArrayIf(tags, ok) AS c10 \
         FROM sw",
    ];
    for sql in collection_sweep {
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "collection sweep must return 1 merged row");
        assert_eq!(s_rows.len(), 1);
        for ci in 0..c_rows[0].len() {
            assert_eq!(
                sorted_canonical_array(&c_rows[0][ci]),
                sorted_canonical_array(&s_rows[0][ci]),
                "collection sweep col {ci} sorted multiset mismatch"
            );
        }
    }

    // `group_concat` multiset parity.
    {
        let sql = "SELECT group_concat(s, ',') AS gc FROM sw";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1);
        let mut c_toks: Vec<&str> = c_rows[0][0].as_str().unwrap().split(',').collect();
        let mut s_toks: Vec<&str> = s_rows[0][0].as_str().unwrap().split(',').collect();
        c_toks.sort();
        s_toks.sort();
        assert_eq!(c_toks, s_toks, "group_concat multiset parity");
    }

    // `any*` family: must return 1 merged row (not 3 per-shard rows) with valid non-null candidates.
    {
        let sql = "SELECT any(s) AS a0, anyHeavy(s) AS a1, anyIf(s, ok) AS a2, any_if(s, ok) AS a3, \
                          anyLast(s) AS a4, any_last(s) AS a5, anyLastIf(s, ok) AS a6, any_last_if(s, ok) AS a7 \
                   FROM sw";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        assert_eq!(c_rows.len(), 1, "any* family must return 1 merged row: {c_rows:?}");
        let valid: BTreeSet<&str> = labels.iter().copied().collect();
        for (ci, v) in c_rows[0].iter().enumerate() {
            let s = v.as_str().unwrap_or_else(|| panic!("any* col {ci} returned non-string: {v:?}"));
            assert!(valid.contains(s), "any* col {ci} returned unexpected value {s:?}");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Spawn a lightweight HTTP/1.1 proxy simulating an older v1.12.0 shard that does not implement
/// `/api/v1/internal/dremel/query` (returns 404) and does not know `__MV_STATE_MERGE__` (returns
/// 400 on `/api/v1/query`), while proxying all standard requests to `real_addr`.
fn spawn_legacy_shard_proxy(
    real_addr: String,
) -> (String, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind legacy proxy");
    listener.set_nonblocking(true).expect("set_nonblocking");
    let proxy_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let internal_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = internal_hits.clone();

    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let real = real_addr.clone();
                    let hits = hits_bg.clone();
                    std::thread::spawn(move || {
                        // Read one HTTP/1.1 request and reply with `Connection: close`.
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            match client.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if let Some(pos) =
                                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        break pos + 4;
                                    }
                                }
                            }
                        };
                        let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head_str.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let _method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let bare_path = path.split('?').next().unwrap_or(path);
                        let content_len: usize = head_str
                            .lines()
                            .skip(1)
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        while buf.len() < header_end + content_len {
                            match client.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let body = &buf[header_end..buf.len().min(header_end + content_len)];
                        let body_str = String::from_utf8_lossy(body);

                        if bare_path == "/api/v1/internal/dremel/query" {
                            hits.fetch_add(1, Ordering::Relaxed);
                            let is_ro = head_str.lines().skip(1).any(|l| {
                                l.split_once(':').is_some_and(|(k, v)| {
                                    k.trim().eq_ignore_ascii_case("x-trajectdb-read-only")
                                        && matches!(
                                            v.trim().to_ascii_lowercase().as_str(),
                                            "1" | "true" | "yes"
                                        )
                                })
                            });
                            if is_ro {
                                // Legacy v1.12.0 shards reject unknown POST routes with 403 before
                                // route dispatch when `X-TrajectDB-Read-Only: 1` is set!
                                let err = r#"{"error":"read-only request: mutating HTTP endpoints are not permitted"}"#;
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                    err.len()
                                );
                                let _ = client.write_all(resp.as_bytes());
                            } else {
                                let err = r#"{"error":"route not found"}"#;
                                let resp = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                    err.len()
                                );
                                let _ = client.write_all(resp.as_bytes());
                            }
                            return;
                        }
                        if bare_path == "/api/v1/query" && body_str.contains("__MV_STATE_MERGE__") {
                            let err = r#"{"error":"unknown SQL function __MV_STATE_MERGE__"}"#;
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                err.len()
                            );
                            let _ = client.write_all(resp.as_bytes());
                            return;
                        }

                        // Forward standard request to real shard with `Connection: close`.
                        let Ok(mut upstream) = TcpStream::connect(&real) else {
                            return;
                        };
                        let mut fwd_head = String::new();
                        for (idx, line) in head_str.split("\r\n").enumerate() {
                            if line.is_empty() {
                                continue;
                            }
                            if idx > 0
                                && line
                                    .split_once(':')
                                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("connection"))
                            {
                                continue;
                            }
                            fwd_head.push_str(line);
                            fwd_head.push_str("\r\n");
                        }
                        fwd_head.push_str("Connection: close\r\n\r\n");
                        if upstream.write_all(fwd_head.as_bytes()).is_err()
                            || upstream.write_all(body).is_err()
                        {
                            return;
                        }
                        let mut resp_bytes = Vec::new();
                        let _ = upstream.read_to_end(&mut resp_bytes);
                        let _ = client.write_all(&resp_bytes);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (proxy_addr, stop, internal_hits)
}

#[test]
fn coordinator_mixed_version_legacy_shard_mv_merge_compat() {
    let dir = make_temp_dir("coord_mixed_version_mv_merge");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2_real) = spawn_shard(&dir, "s2");
    let (a2_legacy, proxy_stop, internal_hits) = spawn_legacy_shard_proxy(a2_real.clone());
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2_legacy.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let table_ddl = "CREATE TABLE mv_mix (\
        trace_id String, \
        id Int64, \
        model String, \
        x Float64, \
        k Int64\
    ) ENGINE = MergeTree() ORDER BY id";
    let mv_ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS mv_mix_v \
        TO mv_mix_t \
        ENGINE = AggregatingMergeTree \
        ORDER BY (model) \
        AS SELECT \
            model, \
            countState() AS c, \
            sumState(x) AS s_sum, \
            avgState(x) AS a, \
            minState(k) AS mn, \
            maxState(k) AS mx, \
            countIfState(x > 0.5) AS c_if, \
            sumIfState(x, x > 0.5) AS s_if, \
            minIfState(k, x > 0.5) AS mn_if, \
            maxIfState(k, x > 0.5) AS mx_if \
        FROM mv_mix \
        GROUP BY model";

    for addr in [&coord, &single] {
        run_sql_ok(addr, table_ddl);
        run_sql_ok(addr, mv_ddl);
    }

    let models = ["m1", "m2", "m3"];
    let mut vals = Vec::new();
    for i in 0..18i64 {
        let tid = format!("{:032x}", 0x70000 + i * 7919);
        let id = i + 1;
        let model = models[(i as usize) % models.len()];
        let x = if i % 2 == 0 { 1.5 } else { 0.25 };
        let k = (i + 1) * 10;
        vals.push(format!("('{tid}', {id}, '{model}', {x}, {k})"));
    }
    let ins = format!(
        "INSERT INTO mv_mix (trace_id, id, model, x, k) VALUES {}",
        vals.join(", ")
    );
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    // Ensure the legacy-proxied shard `s2` actually received rows.
    let s2_cnt = extract_rows(&run_sql_ok(&a2_real, "SELECT count(*) AS n FROM mv_mix"), "s2")[0][0]
        .as_i64()
        .unwrap_or(0);
    assert!(s2_cnt > 0, "legacy-proxied shard s2 must hold rows");

    // 1. Associative `*Merge` queries MUST succeed seamlessly across the mixed-version cluster
    //    via automatic legacy fallback onto `/api/v1/query`, matching single-node exact parity!
    let grouped_assoc = "SELECT model, \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            countIfMerge(c_if) AS c_if, \
            sumIfMerge(s_if) AS s_if, \
            minIfMerge(mn_if) AS mn_if, \
            maxIfMerge(mx_if) AS mx_if \
        FROM mv_mix_t \
        GROUP BY model \
        ORDER BY model";
    let rows = assert_rows_parity(&coord, &single, grouped_assoc, 1e-9, "mixed_ver_grouped_assoc");
    assert_eq!(rows.len(), 3, "mixed-version grouped *Merge must return 3 merged rows");

    let ungrouped_assoc = "SELECT \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            countMergeIf(c, model = 'm1') AS c1, \
            sumMergeIf(s_sum, model = 'm1') AS s1 \
        FROM mv_mix_t";
    let urows = assert_rows_parity(&coord, &single, ungrouped_assoc, 1e-9, "mixed_ver_ungrouped_assoc");
    assert_eq!(urows.len(), 1);
    assert!(
        internal_hits.load(Ordering::Relaxed) >= 2,
        "legacy shard proxy must have intercepted /api/v1/internal/dremel/query and triggered fallback"
    );

    // 2. Legacy 403 fallback (`X-TrajectDB-Read-Only: 1` hits legacy shard's pre-dispatch 403
    //    on `/api/v1/internal/dremel/query` and MUST fall back cleanly onto `/api/v1/query`!).
    let ro_body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(grouped_assoc.into()).to_canonical_string()
    );
    let (ro_st, ro_resp) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        &ro_body,
    );
    assert_eq!(
        ro_st, 200,
        "read-only associative *Merge over legacy shard returning 403 MUST fall back cleanly, got {ro_st}: {ro_resp}"
    );
    let ro_doc = json::parse(&ro_resp).expect("valid JSON for ro_resp");
    let ro_rows = extract_rows(&ro_doc, grouped_assoc);
    assert_eq!(ro_rows, rows, "read-only legacy-fallback rows must match exact parity");

    // 3. Non-associative `*Merge` (`avgMerge`) against a legacy shard MUST fail closed with 501
    //    (both normal and read-only, never silently returning partial per-shard rows).
    let (st, body) = run_sql_status(&coord, "SELECT avgMerge(a) AS a FROM mv_mix_t");
    assert_eq!(
        st, 501,
        "non-associative avgMerge over legacy shard MUST fail closed with HTTP 501, got {st}: {body}"
    );
    let avg_body = r#"{"query":"SELECT avgMerge(a) AS a FROM mv_mix_t"}"#;
    let (st_ro_avg, body_ro_avg) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        avg_body,
    );
    assert_eq!(
        st_ro_avg, 501,
        "read-only non-associative avgMerge over legacy shard returning 403 MUST fail closed with HTTP 501, got {st_ro_avg}: {body_ro_avg}"
    );

    proxy_stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_shard_with_extra(dir: &std::path::Path, name: &str, extra: &[&str]) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let mut args: Vec<String> = vec![
        "serve".into(),
        "--bind".into(),
        addr.clone(),
        "--data".into(),
        dir.join(name).to_str().unwrap().into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn shard with extra args");
    wait_ready(&addr, std::time::Duration::from_secs(30));
    (ChildGuard(child), addr)
}

#[test]
fn coordinator_internal_dremel_auth_and_header_stripping() {
    let dir = make_temp_dir("coord_internal_dremel_auth");
    let peer_tok = "coord-internal-dremel-secret-tok";
    let (_s0, a0) = spawn_shard_with_extra(&dir, "s0", &["--raft-peer-token", peer_tok]);
    let (_s1, a1) = spawn_shard_with_extra(&dir, "s1", &["--raft-peer-token", peer_tok]);
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &["--raft-peer-token", peer_tok]);

    let ddl = "CREATE TABLE auth_ev (trace_id String, id Int64, model String, x Float64) ENGINE = MergeTree() ORDER BY id";
    let mv_ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS auth_mv TO auth_mv_t \
        ENGINE = AggregatingMergeTree ORDER BY (model) AS \
        SELECT model, avgState(x) AS a FROM auth_ev GROUP BY model";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&coord, mv_ddl);

    let mut vals = Vec::new();
    for i in 0..10i64 {
        let tid = format!("{:032x}", 0x80000 + i * 7919);
        let x = if i < 6 { 1.0 } else { 0.0 };
        vals.push(format!("('{tid}', {}, 'm1', {x})", i + 1));
    }
    run_sql_ok(
        &coord,
        &format!("INSERT INTO auth_ev (trace_id, id, model, x) VALUES {}", vals.join(", ")),
    );

    let spoof_body = r#"{"query":"SELECT __MV_STATE_MERGE__('AVGMERGE', a) FROM auth_mv_t"}"#;

    // 1. External client spoofing `X-TrajectDB-Internal-Dremel: 1` on coordinator `/api/v1/query`
    //    must be stripped & rejected with HTTP 400.
    let (st1, b1) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Internal-Dremel", "1")],
        spoof_body,
    );
    assert_eq!(st1, 400, "coordinator must strip/reject external internal-dremel header: {st1} {b1}");

    // 2. External client spoofing `X-TrajectDB-Internal-Dremel: 1` + `Accept: TDBR` on shard
    //    `/api/v1/query` must be stripped at HTTP listener edge & rejected with HTTP 400.
    let (st2, b2) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/query",
        &[
            ("X-TrajectDB-Internal-Dremel", "1"),
            ("Accept", "application/x-trajectdb-rows"),
        ],
        spoof_body,
    );
    assert_eq!(st2, 400, "shard /api/v1/query must strip external internal-dremel header: {st2} {b2}");

    // 3. External client calling shard `/api/v1/internal/dremel/query` with spoofed
    //    `X-TrajectDB-Internal-Dremel: 1` (without token or with wrong token) MUST get HTTP 403!
    let (st3, b3) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/internal/dremel/query",
        &[("X-TrajectDB-Internal-Dremel", "1")],
        spoof_body,
    );
    assert_eq!(st3, 403, "shard internal dremel route without cluster peer token must return 403: {st3} {b3}");

    let (st4, b4) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/internal/dremel/query",
        &[
            ("X-TrajectDB-Internal-Dremel", "1"),
            ("X-TrajectDB-Cluster-Token", "wrong-token"),
        ],
        spoof_body,
    );
    assert_eq!(st4, 403, "shard internal dremel route with wrong cluster peer token must return 403: {st4} {b4}");

    // 4. Authenticated coordinator (matching `--raft-peer-token`) succeeds on `avgMerge` with
    //    exact merged global average (6.0 / 10.0 = 0.6).
    let rows = extract_rows(
        &run_sql_ok(&coord, "SELECT avgMerge(a) AS av FROM auth_mv_t"),
        "coord authed avgMerge",
    );
    assert_eq!(rows.len(), 1);
    assert!(
        (rows[0][0].as_f64().unwrap() - 0.6).abs() < 1e-9,
        "expected exact 0.6 merged average, got {rows:?}"
    );

    // 5. Real production HTTP listener WITHOUT `--raft-peer-token` on loopback with RBAC active:
    //    a non-admin caller setting `X-TrajectDB-Internal-Dremel: 1` MUST be refused with HTTP 403,
    //    while an admin caller on loopback succeeds!
    let keys_path = dir.join("dremel_rbac_keys.txt");
    std::fs::write(
        &keys_path,
        "admin:admin-key\nreader:reader-key\n",
    )
    .expect("write rbac api keys file");
    let keys_arg = keys_path.to_str().unwrap();
    let (_s_rbac, a_rbac) =
        spawn_shard_with_extra(&dir, "s_rbac", &["--api-keys-file", keys_arg]);
    let (st_setup, b_setup) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/query",
        &[("Authorization", "Bearer admin-key")],
        &format!(r#"{{"query":"{}"}}"#, ddl.replace('"', "\\\"")),
    );
    assert_eq!(st_setup, 200, "rbac shard DDL setup failed: {st_setup} {b_setup}");
    let (st_mv_setup, b_mv_setup) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/query",
        &[("Authorization", "Bearer admin-key")],
        &format!(r#"{{"query":"{}"}}"#, mv_ddl.replace('"', "\\\"")),
    );
    assert_eq!(st_mv_setup, 200, "rbac shard MV setup failed: {st_mv_setup} {b_mv_setup}");

    let (st_non_admin, b_non_admin) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/internal/dremel/query",
        &[
            ("Authorization", "Bearer reader-key"),
            ("X-TrajectDB-Internal-Dremel", "1"),
        ],
        spoof_body,
    );
    assert_eq!(
        st_non_admin, 403,
        "loopback non-admin caller without --raft-peer-token MUST be refused on production listener: {st_non_admin} {b_non_admin}"
    );

    let (st_admin_ok, b_admin_ok) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/internal/dremel/query",
        &[
            ("Authorization", "Bearer admin-key"),
            ("X-TrajectDB-Internal-Dremel", "1"),
        ],
        spoof_body,
    );
    assert_eq!(
        st_admin_ok, 200,
        "loopback admin caller on /api/v1/internal/dremel/query should succeed: {st_admin_ok} {b_admin_ok}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_sum_if_mixed_empty_and_all_empty_shards_match_single_node() {
    let dir = make_temp_dir("coord_sum_if_mixed_empty_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (\
        trace_id String, \
        id Int64, \
        k Int64, \
        x Float64, \
        g String\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Insert 18 rows across 18 distinct trace_ids so all 3 shards receive rows,
    // while narrow predicates (e.g. `id = 1`, `id < 3`, `k > 5`) match rows on only a strict
    // subset of shards (leaving at least one shard empty for the filtered aggregate).
    let mut values_sql = Vec::new();
    let groups = ["g1", "g2", "g3"];
    for i in 0..18i64 {
        let tid = format!("{:032x}", 0x20000 + i * 7919);
        let id = i + 1;
        // Only id == 1 has k == 10 (k > 5), guaranteeing 2 shards match 0 rows for `k > 5` and `id = 1`.
        let k = if id == 1 { 10 } else { (i % 5) + 1 };
        let x = ((i % 4) as f64) + 0.5;
        let g = groups[(i as usize) % groups.len()];
        values_sql.push(format!("('{tid}', {id}, {k}, {x}, '{g}')"));
    }
    let insert_sql = format!(
        "INSERT INTO t (trace_id, id, k, x, g) VALUES {}",
        values_sql.join(", ")
    );
    run_sql_ok(&coord, &insert_sql);
    run_sql_ok(&single, &insert_sql);

    // Confirm all 3 shards hold rows and at least 1 shard has 0 matches for the mixed predicates.
    let mut non_empty_shards = 0usize;
    let mut zero_match_k_gt_5 = 0usize;
    let mut zero_match_id_lt_3 = 0usize;
    for shard_addr in [&a0, &a1, &a2] {
        let total = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) FROM t"), "total")[0][0]
            .as_i64()
            .unwrap_or(0);
        if total > 0 {
            non_empty_shards += 1;
        }
        let m1 = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) FROM t WHERE k > 5"),
            "m1",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if m1 == 0 {
            zero_match_k_gt_5 += 1;
        }
        let m2 = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) FROM t WHERE id < 3"),
            "m2",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if m2 == 0 {
            zero_match_id_lt_3 += 1;
        }
    }
    assert_eq!(non_empty_shards, 3, "all 3 shards must hold rows");
    assert!(
        zero_match_k_gt_5 >= 1 && zero_match_id_lt_3 >= 1,
        "at least 1 shard must have 0 matches for mixed-empty predicates"
    );

    // 1. All-empty shards: bare declared Int64 column -> Int(0); non-column expression or Float64 -> Float(0.0).
    let all_empty_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT sum(k) FILTER (WHERE k > 999) AS szf, \
                sumIf(k, k > 999) AS sif, \
                sumIf(k * 2, k > 999) AS sife, \
                sumIf(x, k > 999) AS siff \
         FROM t",
        1e-9,
        "all_empty_sum_if",
    );
    assert_eq!(all_empty_rows[0][0], JsonValue::Int(0));
    assert_eq!(all_empty_rows[0][1], JsonValue::Int(0));
    assert_eq!(all_empty_rows[0][2], JsonValue::Float(0.0));
    assert_eq!(all_empty_rows[0][3], JsonValue::Float(0.0));

    // 2. Mixed empty + non-empty shards with computed integer expressions: must stay Int(N), never Float(N).
    let mixed_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT sumIf(k * 2, k > 5) AS s_mul, \
                sum(k + 0) FILTER (WHERE id < 3) AS s_add, \
                sumIf(k, k > 5) AS s_col \
         FROM t",
        1e-9,
        "mixed_empty_sum_if_expr",
    );
    assert_eq!(mixed_rows[0][0], JsonValue::Int(20));
    assert_eq!(mixed_rows[0][1], JsonValue::Int(12));
    assert_eq!(mixed_rows[0][2], JsonValue::Int(10));

    // 3. Grouped mixed empty/non-empty + all-empty shards + PostExpr on empty SUM_IF.
    for (label, sql) in [
        (
            "grouped_sum_if_mixed_and_empty",
            "SELECT g, \
                    sum(k) FILTER (WHERE k > 999) AS szf, \
                    sumIf(k * 2, k > 5) AS s_mul, \
                    sum(k + 0) FILTER (WHERE id < 3) AS s_add, \
                    sumIf(k * 2, k > 999) AS s_empty_expr \
             FROM t GROUP BY g ORDER BY g",
        ),
        (
            "post_expr_empty_sum_if",
            "SELECT sumIf(k, k > 999) + 1 AS p1 FROM t",
        ),
    ] {
        assert_rows_parity(&coord, &single, sql, 1e-9, label);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_arg_min_max_skips_nan_keys_across_shards() {
    let dir = make_temp_dir("coord_arg_minmax_nan");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t_arg_nan (        trace_id String,         id Int64,         grp String,         label String,         score Float64    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Co-locate `real_high` (100.0) and `nan_poison` (NaN) on the SAME shard via the same
    // trace_id, while placing other finite rows for `g1` across distinct trace_ids on other
    // shards. If a shard pairs MAX(score)=100.0 with ARGMAX(label, score)='nan_poison',
    // the coordinator would merge `nan_poison` as the winner for `g1`!
    let tid_shared_g1 = format!("{:032x}", 0x50001u64);
    let mut values_sql = vec![
        format!("('{tid_shared_g1}', 1, 'g1', 'real_high', 100.0)"),
        format!("('{tid_shared_g1}', 2, 'g1', 'nan_poison', 'nan')"),
    ];
    // Spread additional `g1`, `g_one_shard_nan`, and `g_all_nan` rows across many trace_ids
    // so all 3 shards receive rows.
    for i in 0..9i64 {
        let tid = format!("{:032x}", 0x50010 + i * 7919);
        let id = 10 + i;
        let score = 10.0 + (i as f64) * 5.0; // 10.0 .. 50.0 (all < 100.0)
        let label = if i == 0 {
            "low_other".to_string()
        } else {
            format!("mid_{i}")
        };
        values_sql.push(format!("('{tid}', {id}, 'g1', '{label}', {score})"));
    }
    // `g_all_nan`: only NaN ordering keys across all 3 shards -> must return NULL.
    for i in 0..6i64 {
        let tid = format!("{:032x}", 0x60010 + i * 7919);
        let id = 100 + i;
        values_sql.push(format!(
            "('{tid}', {id}, 'g_all_nan', 'nan_only_{i}', 'nan')"
        ));
    }
    // `g_mixed_shards`: finite rows on some shards and pure-NaN rows on distinct trace_ids.
    let tid_mix_fin = format!("{:032x}", 0x70001u64);
    values_sql.push(format!(
        "('{tid_mix_fin}', 200, 'g_mixed_shards', 'fin_min', 7.5)"
    ));
    values_sql.push(format!(
        "('{tid_mix_fin}', 201, 'g_mixed_shards', 'fin_max', 42.5)"
    ));
    for i in 0..6i64 {
        let tid = format!("{:032x}", 0x70010 + i * 7919);
        let id = 210 + i;
        values_sql.push(format!(
            "('{tid}', {id}, 'g_mixed_shards', 'mix_nan_{i}', 'nan')"
        ));
    }

    let insert_sql = format!(
        "INSERT INTO t_arg_nan (trace_id, id, grp, label, score) VALUES {}",
        values_sql.join(", ")
    );
    run_sql_ok(&coord, &insert_sql);
    run_sql_ok(&single, &insert_sql);

    // Confirm all 3 shards hold rows and that one shard holds BOTH `real_high` and `nan_poison`.
    let mut non_empty_shards = 0usize;
    let mut saw_colocated_shard = false;
    for shard_addr in [&a0, &a1, &a2] {
        let total = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) FROM t_arg_nan"),
            "total",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if total > 0 {
            non_empty_shards += 1;
        }
        let coloc = extract_rows(
            &run_sql_ok(
                shard_addr,
                "SELECT count(*) FROM t_arg_nan WHERE label IN ('real_high', 'nan_poison')",
            ),
            "coloc",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if coloc == 2 {
            saw_colocated_shard = true;
        }
    }
    assert_eq!(non_empty_shards, 3, "all 3 shards must hold rows");
    assert!(
        saw_colocated_shard,
        "one shard must co-locate both real_high (100.0) and nan_poison (NaN)"
    );

    // 1. Grouped argMax/argMin/max/min across shards must match single-node and never pick NaN rows.
    let grouped = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMax(label, score), argMin(label, score), max(score), min(score)          FROM t_arg_nan GROUP BY grp ORDER BY grp",
        1e-9,
        "grouped_arg_min_max_nan",
    );
    assert_eq!(
        grouped,
        vec![
            vec![
                JsonValue::String("g1".into()),
                JsonValue::String("real_high".into()),
                JsonValue::String("low_other".into()),
                JsonValue::Float(100.0),
                JsonValue::Float(10.0),
            ],
            vec![
                JsonValue::String("g_all_nan".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::String("g_mixed_shards".into()),
                JsonValue::String("fin_max".into()),
                JsonValue::String("fin_min".into()),
                JsonValue::Float(42.5),
                JsonValue::Float(7.5),
            ],
        ]
    );

    // 2. Global (ungrouped) argMax/argMin for mixed group and all-NaN group.
    let global_g1 = assert_rows_parity(
        &coord,
        &single,
        "SELECT argMax(label, score), argMin(label, score) FROM t_arg_nan WHERE grp = 'g1'",
        1e-9,
        "global_g1_arg_min_max_nan",
    );
    assert_eq!(
        global_g1,
        vec![vec![
            JsonValue::String("real_high".into()),
            JsonValue::String("low_other".into()),
        ]]
    );
    let global_nan = assert_rows_parity(
        &coord,
        &single,
        "SELECT argMax(label, score), argMin(label, score) FROM t_arg_nan WHERE grp = 'g_all_nan'",
        1e-9,
        "global_all_nan_arg_min_max",
    );
    assert_eq!(global_nan, vec![vec![JsonValue::Null, JsonValue::Null]]);

    // 3. Conditional argMaxIf/argMinIf across shards.
    let cond = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMaxIf(label, score, id > 0), argMinIf(label, score, id > 0)          FROM t_arg_nan GROUP BY grp ORDER BY grp",
        1e-9,
        "grouped_arg_min_max_if_nan",
    );
    assert_eq!(cond[0][1], JsonValue::String("real_high".into()));
    assert_eq!(cond[0][2], JsonValue::String("low_other".into()));
    assert_eq!(cond[1][1], JsonValue::Null);
    assert_eq!(cond[1][2], JsonValue::Null);

    // 4. Derived-table argMax/argMin over distributed query.
    let derived = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMax(label, score), argMin(label, score)          FROM (SELECT grp, label, score FROM t_arg_nan)          GROUP BY grp ORDER BY grp",
        1e-9,
        "derived_table_arg_min_max_nan",
    );
    assert_eq!(derived[0][1], JsonValue::String("real_high".into()));
    assert_eq!(derived[0][2], JsonValue::String("low_other".into()));
    assert_eq!(derived[1][1], JsonValue::Null);
    assert_eq!(derived[1][2], JsonValue::Null);

    // 5. All four State/Merge forms (min, max, argMin, argMax + *IfState) over 3-shard distributed query.
    let state_merge = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, maxMerge(s_max), minMerge(s_min), argMaxMerge(s_amax), argMinMerge(s_amin) FROM (              SELECT grp, maxState(score) AS s_max, minState(score) AS s_min, argMaxState(label, score) AS s_amax, argMinState(label, score) AS s_amin              FROM t_arg_nan GROUP BY grp          ) GROUP BY grp ORDER BY grp",
        1e-9,
        "state_merge_all_four_minmax_arg_nan",
    );
    assert_eq!(state_merge[0][1], JsonValue::Float(100.0));
    assert_eq!(state_merge[0][2], JsonValue::Float(10.0));
    assert_eq!(state_merge[0][3], JsonValue::String("real_high".into()));
    assert_eq!(state_merge[0][4], JsonValue::String("low_other".into()));
    assert_eq!(state_merge[1][1], JsonValue::Null);
    assert_eq!(state_merge[1][2], JsonValue::Null);
    assert_eq!(state_merge[1][3], JsonValue::Null);
    assert_eq!(state_merge[1][4], JsonValue::Null);
    assert_eq!(state_merge[2][1], JsonValue::Float(42.5));
    assert_eq!(state_merge[2][2], JsonValue::Float(7.5));
    assert_eq!(state_merge[2][3], JsonValue::String("fin_max".into()));
    assert_eq!(state_merge[2][4], JsonValue::String("fin_min".into()));

    // Global merge across groups where group g1 has [10.0, 100.0, NaN] and g_mixed_shards has [7.5, 42.5]:
    // maxState must skip NaN so real max 100.0 is never lost in favor of 42.5.
    let global_sm = assert_rows_parity(
        &coord,
        &single,
        "SELECT maxMerge(s_max), minMerge(s_min), argMaxMerge(s_amax), argMinMerge(s_amin), maxIfMerge(s_max_if), minIfMerge(s_min_if) FROM (              SELECT grp, maxState(score) AS s_max, minState(score) AS s_min, argMaxState(label, score) AS s_amax, argMinState(label, score) AS s_amin, maxIfState(score, id > 0) AS s_max_if, minIfState(score, id > 0) AS s_min_if              FROM t_arg_nan GROUP BY grp          )",
        1e-9,
        "global_state_merge_all_four_minmax_arg_nan",
    );
    assert_eq!(
        global_sm,
        vec![vec![
            JsonValue::Float(100.0),
            JsonValue::Float(7.5),
            JsonValue::String("real_high".into()),
            JsonValue::String("fin_min".into()),
            JsonValue::Float(100.0),
            JsonValue::Float(7.5),
        ]]
    );

    // 6. Cluster argMaxMerge/argMinMerge when winning key is +Infinity / -Infinity (serialized as JSON null):
    //    must preserve the winning row value instead of dropping it to NULL.
    let inf_ddl = "CREATE TABLE t_arg_inf (trace_id String, id Int64, grp String, label String, score Float64) ENGINE = MergeTree ORDER BY id";
    run_sql_ok(&coord, inf_ddl);
    run_sql_ok(&single, inf_ddl);
    let inf_ins = "INSERT INTO t_arg_inf (trace_id, id, grp, label, score) VALUES ('00000000000000000000000000000101', 1, 'g_pos', 'pos_inf_winner', 'inf'), ('00000000000000000000000000000102', 2, 'g_pos', 'nan_loser', 'nan'), ('00000000000000000000000000000103', 3, 'g_neg', 'neg_inf_winner', '-inf'), ('00000000000000000000000000000104', 4, 'g_neg', 'nan_loser2', 'nan')";
    run_sql_ok(&coord, inf_ins);
    run_sql_ok(&single, inf_ins);
    let inf_sm = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMaxMerge(s_amax), argMinMerge(s_amin) FROM (              SELECT grp, argMaxState(label, score) AS s_amax, argMinState(label, score) AS s_amin              FROM t_arg_inf GROUP BY grp          ) GROUP BY grp ORDER BY grp",
        1e-9,
        "cluster_arg_extreme_merge_infinite_key",
    );
    assert_eq!(
        inf_sm,
        vec![
            vec![
                JsonValue::String("g_neg".into()),
                JsonValue::String("neg_inf_winner".into()),
                JsonValue::String("neg_inf_winner".into()),
            ],
            vec![
                JsonValue::String("g_pos".into()),
                JsonValue::String("pos_inf_winner".into()),
                JsonValue::String("pos_inf_winner".into()),
            ],
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn http_request_full(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, BTreeMap<String, String>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr)
        .unwrap_or_else(|e| panic!("connect to {addr} failed: {e}"));
    let mut hdrs = String::new();
    for (k, v) in extra_headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]);
    let body_bytes = if split + 4 <= raw.len() {
        raw[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut resp_hdrs = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, resp_hdrs, body_bytes)
}

#[test]
fn width_error_needs_all_shards() {
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::query::executor::RebalanceExcludeFilter;

    let dir = make_temp_dir("width_error_needs_all_shards");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    let vec_json = |dim: usize, hot_idx: usize, slope: f32| -> String {
        let mut parts = vec!["0.0".to_string(); dim];
        parts[0] = "1.0".to_string();
        parts[hot_idx] = format!("{slope:.4}");
        format!("[{}]", parts.join(","))
    };

    // Ingest 20 spans with 768-wide embeddings directly on shard 0.
    for i in 0..20usize {
        let tid = format!("{:032x}", 0xA000 + i);
        let sid = format!("{:016x}", 0x1000 + i);
        let emb = vec_json(768, 1, (i as f32) * 0.02);
        let span_body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s0_768_{i:02}","kind":"LLM","status":"OK","output_text":"shared_migration_needle shard0_{i:02}","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            1_700_000_000_000_000_000u64 + (i as u64) * 1_000,
            1_700_000_000_000_000_500u64 + (i as u64) * 1_000,
        );
        let (st, resp) = http_request(&a0, "POST", "/api/v1/spans", &span_body);
        assert!(
            st == 200 || st == 201 || st == 202,
            "ingest s0 span {i} failed ({st}): {resp}"
        );
    }

    // Ingest 20 spans with 1024-wide embeddings directly on shard 1.
    for i in 0..20usize {
        let tid = format!("{:032x}", 0xB000 + i);
        let sid = format!("{:016x}", 0x2000 + i);
        let emb = vec_json(1024, 1, (i as f32) * 0.02);
        let span_body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s1_1024_{i:02}","kind":"LLM","status":"OK","output_text":"shared_migration_needle shard1_{i:02}","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            1_700_000_001_000_000_000u64 + (i as u64) * 1_000,
            1_700_000_001_000_000_500u64 + (i as u64) * 1_000,
        );
        let (st, resp) = http_request(&a1, "POST", "/api/v1/spans", &span_body);
        assert!(
            st == 200 || st == 201 || st == 202,
            "ingest s1 span {i} failed ({st}): {resp}"
        );
    }

    let q1024 = vec_json(1024, 1, 0.0);
    let q512 = vec_json(512, 1, 0.0);

    // 1a. 1024-wide vector query via coordinator returns 10 rows from shard 1 (not 400 from shard 0).
    let sql_1024 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, {q1024}) ASC LIMIT 10"
    );
    let doc_1024 = run_sql_ok(&coord, &sql_1024);
    let rows_1024 = extract_rows(&doc_1024, &sql_1024);
    assert_eq!(rows_1024.len(), 10, "1024D cluster query must return 10 rows");
    assert!(
        rows_1024
            .iter()
            .all(|r| r[0].as_str().unwrap_or("").starts_with("s1_1024_")),
        "1024D rows must come from shard 1: {rows_1024:?}"
    );

    // 1b. 1024-wide RRF query via coordinator returns text hits from BOTH shards.
    let sql_rrf = format!(
        "SELECT name FROM spans ORDER BY RRF(BM25('shared_migration_needle'), cosineDistance(embedding, {q1024})) DESC LIMIT 40"
    );
    let doc_rrf = run_sql_ok(&coord, &sql_rrf);
    let rows_rrf = extract_rows(&doc_rrf, &sql_rrf);
    let has_s0 = rows_rrf
        .iter()
        .any(|r| r[0].as_str().unwrap_or("").starts_with("s0_768_"));
    let has_s1 = rows_rrf
        .iter()
        .any(|r| r[0].as_str().unwrap_or("").starts_with("s1_1024_"));
    assert!(
        has_s0 && has_s1,
        "1024D RRF cluster query must return text hits from both shards, got {rows_rrf:?}"
    );

    // 2. 512-wide query, read-only, TWICE via coordinator: BOTH calls return 400 naming 768 and 1024.
    let sql_512 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 10"
    );
    let body_512 = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql_512.clone()).to_canonical_string()
    );
    for attempt in 1..=2 {
        let (st, resp) = http_request_with_headers(
            &coord,
            "POST",
            "/api/v1/query",
            &[("X-TrajectDB-Read-Only", "1")],
            &body_512,
        );
        assert_eq!(
            st, 400,
            "512D read-only cluster query attempt {attempt} must return 400, got ({st}): {resp}"
        );
        assert!(
            resp.contains("512") && resp.contains("768") && resp.contains("1024"),
            "512D read-only attempt {attempt} error must name 512, 768, and 1024: {resp}"
        );
    }

    // 2b. LIMIT 0 with 512-wide query via coordinator must NOT return 400.
    let sql_512_lim0 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 0"
    );
    let doc_lim0 = run_sql_ok(&coord, &sql_512_lim0);
    assert!(
        extract_rows(&doc_lim0, &sql_512_lim0).is_empty(),
        "LIMIT 0 query must succeed with 0 rows"
    );

    // 2c. EXPLAIN ANALYZE reports widths too: 1024D succeeds, 512D returns 400 naming 768 and 1024.
    let sql_ea_1024 = format!("EXPLAIN ANALYZE {sql_1024}");
    let _ = run_sql_ok(&coord, &sql_ea_1024);
    let sql_ea_512 = format!("EXPLAIN ANALYZE {sql_512}");
    let (st_ea, resp_ea) = run_sql_status(&coord, &sql_ea_512);
    assert_eq!(
        st_ea, 400,
        "EXPLAIN ANALYZE 512D cluster query must return 400, got ({st_ea}): {resp_ea}"
    );
    assert!(
        resp_ea.contains("768") && resp_ea.contains("1024"),
        "EXPLAIN ANALYZE 512D error must name 768 and 1024: {resp_ea}"
    );

    // 2d. Filtered EXPLAIN ANALYZE where shard 0 matches 768D rows and shard 1 matches 0 rows
    // must return 400 naming 512 and 768 (empty shard still reports unmatched width instead of
    // hiding behind its EXPLAIN ANALYZE plan row).
    let sql_ea_filtered = format!(
        "EXPLAIN ANALYZE SELECT name FROM spans WHERE name LIKE 's0_%' ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 10"
    );
    let (st_ea_f, resp_ea_f) = run_sql_status(&coord, &sql_ea_filtered);
    assert_eq!(
        st_ea_f, 400,
        "filtered EXPLAIN ANALYZE 512D query must return 400, got ({st_ea_f}): {resp_ea_f}"
    );
    assert!(
        resp_ea_f.contains("512") && resp_ea_f.contains("768"),
        "filtered EXPLAIN ANALYZE 512D error must name 512 and 768: {resp_ea_f}"
    );

    // 2f. Shard query cache stays active for non-vector read-only coordinator queries:
    // running the same non-vector read-only query twice increments shard query_cache_hits.
    let shard_cache_hits = |addr: &str| -> i64 {
        let (st, body) = http_request_with_headers(addr, "GET", "/api/v1/stats", &[], "");
        assert_eq!(st, 200, "GET /api/v1/stats on {addr} failed ({st}): {body}");
        let doc = json::parse(&body).expect("parse stats json");
        doc.get("query_cache_hits")
            .and_then(|v| v.as_i64())
            .expect("query_cache_hits in stats")
    };
    let non_vec_body = r#"{"query":"SELECT kind, count() AS c FROM spans GROUP BY kind"}"#;
    let (st_nv1, resp_nv1) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        non_vec_body,
    );
    assert_eq!(st_nv1, 200, "first non-vector read-only query failed: {resp_nv1}");
    let hits_before = shard_cache_hits(&a0) + shard_cache_hits(&a1);
    let (st_nv2, resp_nv2) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        non_vec_body,
    );
    assert_eq!(st_nv2, 200, "second non-vector read-only query failed: {resp_nv2}");
    let hits_after = shard_cache_hits(&a0) + shard_cache_hits(&a1);
    assert!(
        hits_after > hits_before,
        "repeated non-vector read-only coordinator query must hit shard query_cache (before={hits_before}, after={hits_after})"
    );

    // 2g. Clean-match vector query (shard 1 holds only 1024D embeddings) IS cached on shard 1,
    // while shard 0 (unmatched 768D) does not cache it.
    let body_1024_ro = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql_1024.clone()).to_canonical_string()
    );
    let (st_v1, resp_v1) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        &body_1024_ro,
    );
    assert_eq!(st_v1, 200, "first 1024D read-only query failed: {resp_v1}");
    let s0_hits_before = shard_cache_hits(&a0);
    let s1_hits_before = shard_cache_hits(&a1);
    let (st_v2, resp_v2) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        &body_1024_ro,
    );
    assert_eq!(st_v2, 200, "second 1024D read-only query failed: {resp_v2}");
    let s0_hits_after = shard_cache_hits(&a0);
    let s1_hits_after = shard_cache_hits(&a1);
    assert_eq!(
        s0_hits_after, s0_hits_before,
        "unmatched shard 0 must not cache 1024D vector query"
    );
    assert!(
        s1_hits_after > s1_hits_before,
        "clean-match shard 1 must hit shard query_cache on repeated 1024D vector query (before={s1_hits_before}, after={s1_hits_after})"
    );

    // 2e. 512-wide RRF query must still return 400 naming 768 and 1024 even when both shards
    // produce lexical BM25 rows.
    let sql_rrf_512 = format!(
        "SELECT name FROM spans ORDER BY RRF(BM25('shared_migration_needle'), cosineDistance(embedding, {q512})) DESC LIMIT 10"
    );
    let (st_rrf_512, resp_rrf_512) = run_sql_status(&coord, &sql_rrf_512);
    assert_eq!(
        st_rrf_512, 400,
        "512D RRF cluster query must return 400, got ({st_rrf_512}): {resp_rrf_512}"
    );
    assert!(
        resp_rrf_512.contains("512")
            && resp_rrf_512.contains("768")
            && resp_rrf_512.contains("1024"),
        "512D RRF cluster error must name 512, 768, and 1024: {resp_rrf_512}"
    );

    // 3. 1024-wide query as JSON directly on shard 0: still returns 400.
    let body_1024 = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql_1024.clone()).to_canonical_string()
    );
    let (st_s0_json, resp_s0_json) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/json")],
        &body_1024,
    );
    assert_eq!(
        st_s0_json, 400,
        "direct JSON 1024D query on 768D shard 0 must still return 400, got ({st_s0_json}): {resp_s0_json}"
    );
    assert!(
        resp_s0_json.contains("768"),
        "direct JSON 1024D error on shard 0 must name 768: {resp_s0_json}"
    );

    // 3b. Direct TDBR 1024D on shard 0 returns 200 with unmatched width header, and on shard 1
    // returns 200 with matched=20 width header (fails without width-report support).
    let (st_s0_tdbr, hdrs_s0_tdbr, _) = http_request_full(
        &a0,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-bin")],
        &body_1024,
    );
    assert_eq!(st_s0_tdbr, 200, "TDBR 1024D on shard 0 must return 200");
    assert_eq!(
        hdrs_s0_tdbr.get("x-trajectdb-vector-widths").map(String::as_str),
        Some("query=1024;matched=0;widths=768"),
        "TDBR 1024D on shard 0 must report unmatched width 768, got {hdrs_s0_tdbr:?}"
    );
    let (st_s1_tdbr, hdrs_s1_tdbr, _) = http_request_full(
        &a1,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-bin")],
        &body_1024,
    );
    assert_eq!(st_s1_tdbr, 200, "TDBR 1024D on shard 1 must return 200");
    assert_eq!(
        hdrs_s1_tdbr.get("x-trajectdb-vector-widths").map(String::as_str),
        Some("query=1024;matched=20;widths="),
        "TDBR 1024D on shard 1 must report matched=20, got {hdrs_s1_tdbr:?}"
    );

    // 4. Shard 1 with X-TrajectDB-Exclude-Migrated-To (and TDBR Accept): skips vector_topk/CBO
    // so it returns rows and NO width header (contrasting with 3b above).
    let mut target_ring = ConsistentHashRing::new(16);
    target_ring.add_shard(1, vec![a1.clone()]);
    target_ring.add_shard(99, vec![a0.clone()]);
    let exclude_hdr = RebalanceExcludeFilter::encode_header(99, &target_ring);
    assert!(
        RebalanceExcludeFilter::parse_header(&exclude_hdr).is_some(),
        "test exclude header must parse cleanly"
    );
    let (st_s1_ex, hdrs_s1_ex, body_s1_ex) = http_request_full(
        &a1,
        "POST",
        "/api/v1/query",
        &[
            ("Accept", "application/x-trajectdb-bin"),
            ("X-TrajectDB-Exclude-Migrated-To", &exclude_hdr),
        ],
        &body_1024,
    );
    assert_eq!(
        st_s1_ex,
        200,
        "shard 1 with Exclude-Migrated-To must return 200, got ({st_s1_ex}): {}",
        String::from_utf8_lossy(&body_s1_ex)
    );
    assert!(
        !hdrs_s1_ex.contains_key("x-trajectdb-vector-widths"),
        "shard 1 with Exclude-Migrated-To must not emit X-TrajectDB-Vector-Widths, got {hdrs_s1_ex:?}"
    );
    assert!(
        !body_s1_ex.is_empty(),
        "shard 1 with Exclude-Migrated-To must return TDBR rows"
    );
    // Also verify JSON response on shard 1 with Exclude-Migrated-To returns 10 rows and no header.
    let (st_s1_ex_json, hdrs_s1_ex_json, body_s1_ex_json) = http_request_full(
        &a1,
        "POST",
        "/api/v1/query",
        &[
            ("Accept", "application/json"),
            ("X-TrajectDB-Exclude-Migrated-To", &exclude_hdr),
        ],
        &body_1024,
    );
    assert_eq!(st_s1_ex_json, 200);
    assert!(!hdrs_s1_ex_json.contains_key("x-trajectdb-vector-widths"));
    let doc_s1_ex = json::parse(std::str::from_utf8(&body_s1_ex_json).unwrap()).unwrap();
    let ex_rows = extract_rows(&doc_s1_ex, &sql_1024);
    assert!(
        !ex_rows.is_empty() && ex_rows.len() <= 10,
        "shard 1 with Exclude-Migrated-To must return non-migrated rows, got {}",
        ex_rows.len()
    );

    // 5. Zero-norm matching-width shard: shard 0 holds 768D vectors, shard 1 holds ONLY
    // zero-norm 1024D vectors (returns 0 rows, but matched=5 > 0). Querying 1024D must return
    // 200 with 0 rows (NOT 400), while 512D still returns 400 naming 768 and 1024.
    let dir_z = make_temp_dir("width_error_zero_norm_shard");
    let (_zs0, za0) = spawn_shard(&dir_z, "s0");
    let (_zs1, za1) = spawn_shard(&dir_z, "s1");
    let (_zc, zcoord) = spawn_coordinator(&[za0.clone(), za1.clone()], &[]);
    for i in 0..5usize {
        let tid = format!("{:032x}", 0xC000 + i);
        let sid = format!("{:016x}", 0x3000 + i);
        let emb = vec_json(768, 1, 0.1);
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"zs0_{i}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            1_700_000_000_000_000_000u64 + (i as u64) * 1_000,
            1_700_000_000_000_000_500u64 + (i as u64) * 1_000,
        );
        let (st, resp) = http_request(&za0, "POST", "/api/v1/spans", &body);
        assert!(st == 200 || st == 201 || st == 202, "ingest zs0 failed ({st}): {resp}");
    }
    let zero_1024 = format!("[{}]", vec!["0.0"; 1024].join(","));
    for i in 0..5usize {
        let tid = format!("{:032x}", 0xD000 + i);
        let sid = format!("{:016x}", 0x4000 + i);
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"zs1_zero_{i}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"embedding":{zero_1024}}}"#,
            1_700_000_001_000_000_000u64 + (i as u64) * 1_000,
            1_700_000_001_000_000_500u64 + (i as u64) * 1_000,
        );
        let (st, resp) = http_request(&za1, "POST", "/api/v1/spans", &body);
        assert!(st == 200 || st == 201 || st == 202, "ingest zs1 failed ({st}): {resp}");
    }
    for attempt in 1..=2 {
        let doc_z1024 = run_sql_ok(&zcoord, &sql_1024);
        assert!(
            extract_rows(&doc_z1024, &sql_1024).is_empty(),
            "zero-norm 1024D shard attempt {attempt} must yield 200 with 0 rows instead of 400"
        );
    }
    let (st_z512, resp_z512) = run_sql_status(&zcoord, &sql_512);
    assert_eq!(st_z512, 400, "512D query on zero-norm 1024D cluster must still return 400: {resp_z512}");
    assert!(
        resp_z512.contains("768") && resp_z512.contains("1024"),
        "512D error must name 768 and 1024: {resp_z512}"
    );

    // 6. CREATE / REFRESH MATERIALIZED VIEW directly on a shard with TDBR must NOT swallow the
    //    inner SELECT width error into an empty view.
    let sql_create_mv = format!(
        "CREATE MATERIALIZED VIEW mv_bad_vec AS SELECT name FROM spans ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 5"
    );
    let body_create_mv = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql_create_mv).to_canonical_string()
    );
    let (st_mv, _hdrs_mv, body_mv) = http_request_full(
        &a0,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-bin")],
        &body_create_mv,
    );
    assert_eq!(
        st_mv,
        400,
        "CREATE MATERIALIZED VIEW with wrong width over TDBR must return 400, got ({st_mv}): {}",
        String::from_utf8_lossy(&body_mv)
    );
    let (st_mv_sel, _) = run_sql_status(&a0, "SELECT * FROM mv_bad_vec");
    assert_ne!(
        st_mv_sel, 200,
        "failed CREATE MATERIALIZED VIEW must not leave an empty view behind"
    );

    // Also verify REFRESH MATERIALIZED VIEW directly on a shard with TDBR returns 400 once wrong-width
    // rows arrive.
    let (_s_mv, a_mv) = spawn_shard(&dir, "s_mv");
    let sql_mv_def = format!(
        "CREATE MATERIALIZED VIEW mv_refresh_vec AS SELECT name FROM spans ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 5"
    );
    let _ = run_sql_ok(&a_mv, &sql_mv_def);
    let tid_mv = format!("{:032x}", 0xC101usize);
    let sid_mv = format!("{:016x}", 0x3101usize);
    let emb_768 = vec_json(768, 1, 0.1);
    let span_mv = format!(
        r#"{{"trace_id":"{tid_mv}","span_id":"{sid_mv}","name":"mv_768","kind":"LLM","status":"OK","start_ns":1700000002000000000,"end_ns":1700000002000000500,"embedding":{emb_768}}}"#
    );
    let (st_in_mv, resp_in_mv) = http_request(&a_mv, "POST", "/api/v1/spans", &span_mv);
    assert!(st_in_mv == 200 || st_in_mv == 201 || st_in_mv == 202, "ingest s_mv failed: {resp_in_mv}");
    let body_refresh_mv = r#"{"query":"REFRESH MATERIALIZED VIEW mv_refresh_vec"}"#;
    let (st_ref_mv, _, body_ref_mv) = http_request_full(
        &a_mv,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-bin")],
        body_refresh_mv,
    );
    assert_eq!(
        st_ref_mv,
        400,
        "REFRESH MATERIALIZED VIEW with wrong width over TDBR must return 400, got ({st_ref_mv}): {}",
        String::from_utf8_lossy(&body_ref_mv)
    );

    // 7. Real rebalance (`prune_source: false`) activating `X-TrajectDB-Exclude-Migrated-To` through
    //    the coordinator: place 768D traces on s0 that migrate to new shard s2 and 1024D traces on
    //    s1 that remain on s1. After rebalance with `prune_source: false`, s2 holds ONLY 768D rows
    //    (emits `query=1024;matched=0;widths=768`) while s1 receives `X-TrajectDB-Exclude-Migrated-To`
    //    (takes the generic scan path and emits NO width header). The coordinator must still succeed
    //    for 1024D (using s1's rows) and return 400 for 512D.
    let (_s_r0, a_r0) = spawn_shard(&dir, "s_r0");
    let (_s_r1, a_r1) = spawn_shard(&dir, "s_r1");
    let (_s_r2, a_r2) = spawn_shard(&dir, "s_r2");
    let (_c_reb, coord_reb) = spawn_coordinator(&[a_r0.clone(), a_r1.clone()], &[]);

    let mut ring3 = ConsistentHashRing::new(trajectdb::cluster::sharding::DEFAULT_VNODES_PER_SHARD);
    ring3.add_shard(0, vec![format!("http://{a_r0}")]);
    ring3.add_shard(1, vec![format!("http://{a_r1}")]);
    ring3.add_shard(2, vec![format!("http://{a_r2}")]);

    let mut migrated_768 = 0usize;
    let mut stayed_1024 = 0usize;
    let mut seq = 0u64;
    while migrated_768 < 10 || stayed_1024 < 10 {
        seq += 1;
        let tid = format!("{:032x}", 0xD000_0000u64 + seq);
        let target_sid = ring3.route_span(Some(&tid), None).unwrap().shard_id;
        if target_sid == 2 && migrated_768 < 10 {
            let sid = format!("{:016x}", 0x4000u64 + seq);
            let emb = vec_json(768, 1, (migrated_768 as f32) * 0.02);
            let body = format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"reb_768_{migrated_768:02}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
                1_700_000_010_000_000_000u64 + seq * 1_000,
                1_700_000_010_000_000_500u64 + seq * 1_000,
            );
            let (st, resp) = http_request(&a_r0, "POST", "/api/v1/spans", &body);
            assert!(st == 200 || st == 201 || st == 202, "ingest reb s0 failed: {resp}");
            migrated_768 += 1;
        } else if target_sid == 1 && stayed_1024 < 10 {
            let sid = format!("{:016x}", 0x5000u64 + seq);
            let emb = vec_json(1024, 1, (stayed_1024 as f32) * 0.02);
            let body = format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"reb_1024_{stayed_1024:02}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
                1_700_000_011_000_000_000u64 + seq * 1_000,
                1_700_000_011_000_000_500u64 + seq * 1_000,
            );
            let (st, resp) = http_request(&a_r1, "POST", "/api/v1/spans", &body);
            assert!(st == 200 || st == 201 || st == 202, "ingest reb s1 failed: {resp}");
            stayed_1024 += 1;
        }
    }

    let rebal_req = format!(
        r#"{{"shard_id":2,"endpoints":["http://{a_r2}"],"prune_source":false}}"#
    );
    let (st_reb, body_reb) = http_request(&coord_reb, "POST", "/api/v1/cluster/rebalance", &rebal_req);
    assert_eq!(st_reb, 200, "prune_source=false rebalance failed ({st_reb}): {body_reb}");
    assert!(
        body_reb.contains(r#""phase":"COMMITTED""#),
        "expected COMMITTED rebalance response, got: {body_reb}"
    );

    // Confirm s2 really holds migrated 768D spans and emits the width header for 1024D.
    let (st_r2_chk, hdrs_r2_chk, _) = http_request_full(
        &a_r2,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-bin")],
        &body_1024,
    );
    assert_eq!(st_r2_chk, 200);
    assert_eq!(
        hdrs_r2_chk.get("x-trajectdb-vector-widths").map(String::as_str),
        Some("query=1024;matched=0;widths=768"),
        "migrated target shard s2 must report unmatched 768D width, got {hdrs_r2_chk:?}"
    );

    // Through coordinator: s1 has `X-TrajectDB-Exclude-Migrated-To` (no width header, 10 rows),
    // s2 emits `query=1024;matched=0;widths=768` -> coordinator MUST succeed with 10 rows!
    let doc_reb_1024 = run_sql_ok(&coord_reb, &sql_1024);
    let rows_reb_1024 = extract_rows(&doc_reb_1024, &sql_1024);
    assert_eq!(
        rows_reb_1024.len(),
        10,
        "1024D query through coordinator with active Exclude-Migrated-To must return 10 rows"
    );
    assert!(
        rows_reb_1024
            .iter()
            .all(|r| r[0].as_str().unwrap_or("").starts_with("reb_1024_")),
        "expected reb_1024_* rows from s1: {rows_reb_1024:?}"
    );
    let (st_reb_512, resp_reb_512) = run_sql_status(&coord_reb, &sql_512);
    assert_eq!(
        st_reb_512, 400,
        "512D query after prune_source=false rebalance must still return 400, got ({st_reb_512}): {resp_reb_512}"
    );
    assert!(
        resp_reb_512.contains("512") && resp_reb_512.contains("768"),
        "512D rebalance error must name 512 and 768: {resp_reb_512}"
    );
}

#[test]
fn execute_prepared_wrong_width_returns_400_on_multiraft_coordinator_level3() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::engine::{DbConfig, TrajectDb};
    use trajectdb::server::http::spawn_server;

    let dir = make_temp_dir("execute_prepared_wrong_width_l3");
    let mut ring = ConsistentHashRing::new(16);
    let mut replica_map: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    let mut nodes = Vec::new();
    let mut servers = Vec::new();
    let mut http_eps = Vec::new();
    let mut mr_reps = Vec::new();

    for r in 0..3u64 {
        let nid = r + 1;
        let mut cfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("raft_{nid}")));
        cfg.heartbeat_ms = 50;
        cfg.election_timeout_ms = 240;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for node in &nodes {
        let nid = node.node_id();
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).unwrap();
        let http_url = format!("http://{}", srv.addr);
        http_eps.push(http_url.clone());
        mr_reps.push(ShardReplicaEndpoint::new(
            nid,
            0,
            http_url,
            node.addr().to_string(),
        ));
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
        servers.push(srv);
    }
    ring.add_shard(0, http_eps);
    replica_map.insert(0, mr_reps);

    // Wait for leader election and apply level 3 adoption on shard 0.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    while Instant::now() < deadline {
        if nodes.iter().any(|n| {
            n.shard_status(0).is_ok_and(|st| {
                st.role == RaftRole::Leader
                    && st.commit_index >= 1
                    && st.apply_level >= trajectdb::cluster::apply_level::APPLY_LEVEL_MAX
            })
        }) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "shard 0 must elect a leader and adopt apply level 3");

    let router = Arc::new(ShardLeaderRouter::with_replicas(
        replica_map,
        None,
        "localhost",
    ));
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .unwrap();
    let caddr = coord.addr.to_string();

    let vec_json = |dim: usize| -> String {
        let mut parts = vec!["0.0".to_string(); dim];
        parts[0] = "1.0".to_string();
        format!("[{}]", parts.join(","))
    };
    let emb_768 = vec_json(768);
    let q512 = vec_json(512);
    let span_body = format!(
        r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"mr_span_0","kind":"LLM","status":"OK","start_ns":1700000000000000000,"end_ns":1700000000000001000,"embedding":{emb_768}}}"#,
        0xE001u64, 0x5001u64
    );
    let (st_ing, resp_ing) = http_request(&caddr, "POST", "/api/v1/spans", &span_body);
    assert!(st_ing == 200 || st_ing == 201 || st_ing == 202, "ingest failed ({st_ing}): {resp_ing}");

    run_sql_ok(
        &caddr,
        &format!(
            "PREPARE bad_vec_q AS SELECT name FROM spans ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 5"
        ),
    );
    let (st_exec, resp_exec) = run_sql_status(&caddr, "EXECUTE bad_vec_q");
    assert_eq!(
        st_exec, 400,
        "EXECUTE of prepared wrong-width vector search on 1-shard Multi-Raft coordinator at level 3 must return 400, got ({st_exec}): {resp_exec}"
    );
    assert!(
        resp_exec.contains("512") && resp_exec.contains("768"),
        "EXECUTE error must name 512 and 768: {resp_exec}"
    );
}

#[test]
fn avg_float_literal_column_name_unchanged_across_shards() {
    let dir = make_temp_dir("avg_float_literal_col_name");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    for (idx, addr) in [(&a0), (&a1)].into_iter().enumerate() {
        let body = format!(
            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"cost_span_{idx}","kind":"LLM","status":"OK","cost_usd":0.5,"start_ns":{},"end_ns":{}}}"#,
            0xF100 + idx,
            0x6100 + idx,
            1_700_000_000_000_000_000u64 + (idx as u64) * 1_000,
            1_700_000_000_000_000_500u64 + (idx as u64) * 1_000,
        );
        let (st, resp) = http_request(addr, "POST", "/api/v1/spans", &body);
        assert!(st == 200 || st == 201 || st == 202, "ingest failed ({st}): {resp}");
    }

    let sql = "SELECT avg(cost_usd) * 100.0 FROM spans";
    let doc_cluster = run_sql_ok(&coord, sql);
    let cols_cluster: Vec<String> = doc_cluster
        .get("columns")
        .and_then(|v| v.as_array())
        .expect("cluster columns")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert_eq!(
        cols_cluster,
        vec!["(AVG(cost_usd) * 100)".to_string()],
        "unaliased float literal column label across shards must stay unchanged"
    );
}

#[test]
fn hierarchical_coordinators_defer_vector_width_errors_to_root() {
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::sharding::ConsistentHashRing;

    let dir = make_temp_dir("hier_coord_vector_width");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_s3, a3) = spawn_shard(&dir, "s3");

    let vec_json = |dim: usize, slope: f32| -> String {
        let mut parts = vec!["0.0".to_string(); dim];
        parts[0] = "1.0".to_string();
        parts[1] = format!("{slope:.4}");
        format!("[{}]", parts.join(","))
    };

    // Shards 0 & 1 (under mixer A): 768-dim embeddings only.
    for (s_idx, addr) in [&a0, &a1].into_iter().enumerate() {
        for i in 0..5usize {
            let tid = format!("{:032x}", 0x11000 + s_idx * 100 + i);
            let sid = format!("{:016x}", 0x21000 + s_idx * 100 + i);
            let emb = vec_json(768, (i as f32) * 0.05);
            let body = format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"mixA_s{s_idx}_{i}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
                1_700_000_000_000_000_000u64 + (i as u64) * 1_000,
                1_700_000_000_000_000_500u64 + (i as u64) * 1_000,
            );
            let (st, resp) = http_request(addr, "POST", "/api/v1/spans", &body);
            assert!(st == 200 || st == 201 || st == 202, "ingest mixA failed ({st}): {resp}");
        }
    }

    // Shards 2 & 3 (under mixer B): 1024-dim embeddings only.
    for (s_idx, addr) in [&a2, &a3].into_iter().enumerate() {
        for i in 0..5usize {
            let tid = format!("{:032x}", 0x12000 + s_idx * 100 + i);
            let sid = format!("{:016x}", 0x22000 + s_idx * 100 + i);
            let emb = vec_json(1024, (i as f32) * 0.05);
            let body = format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"mixB_s{s_idx}_{i}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
                1_700_000_001_000_000_000u64 + (i as u64) * 1_000,
                1_700_000_001_000_000_500u64 + (i as u64) * 1_000,
            );
            let (st, resp) = http_request(addr, "POST", "/api/v1/spans", &body);
            assert!(st == 200 || st == 201 || st == 202, "ingest mixB failed ({st}): {resp}");
        }
    }

    // Build two intermediate Mixer Coordinators with coordinator query cache enabled to also verify
    // deferred unmatched results are never cached on an intermediate coordinator.
    let mut ring_a = ConsistentHashRing::new(16);
    ring_a.add_shard(0, vec![format!("http://{a0}")]);
    ring_a.add_shard(1, vec![format!("http://{a1}")]);
    let mixer_a = spawn_coordinator_with_config(
        ring_a,
        CoordinatorConfig::new("127.0.0.1:0").with_query_cache(true),
    )
    .unwrap();

    let mut ring_b = ConsistentHashRing::new(16);
    ring_b.add_shard(0, vec![format!("http://{a2}")]);
    ring_b.add_shard(1, vec![format!("http://{a3}")]);
    let mixer_b = spawn_coordinator_with_config(
        ring_b,
        CoordinatorConfig::new("127.0.0.1:0").with_query_cache(true),
    )
    .unwrap();

    // Root Coordinator pointing at the two Mixer Coordinators.
    let mut ring_root = ConsistentHashRing::new(16);
    ring_root.add_shard(0, vec![format!("http://{}", mixer_a.addr)]);
    ring_root.add_shard(1, vec![format!("http://{}", mixer_b.addr)]);
    let root = spawn_coordinator_with_config(ring_root, CoordinatorConfig::new("127.0.0.1:0"))
        .unwrap();
    let root_addr = root.addr.to_string();
    let mixer_a_addr = mixer_a.addr.to_string();

    let q1024 = vec_json(1024, 0.0);
    let q768 = vec_json(768, 0.0);
    let q512 = vec_json(512, 0.0);
    let sql_1024 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, {q1024}) ASC LIMIT 6"
    );
    let sql_768 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, {q768}) ASC LIMIT 6"
    );
    let sql_512 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, {q512}) ASC LIMIT 6"
    );

    // 1. 1024D search via Root returns 6 rows from mixer B (twice, exercising mixer B's cache).
    for attempt in 1..=2 {
        let doc = run_sql_ok(&root_addr, &sql_1024);
        let rows = extract_rows(&doc, &sql_1024);
        assert_eq!(rows.len(), 6, "attempt {attempt}: 1024D hierarchical search must return 6 rows");
        assert!(
            rows.iter()
                .all(|r| r[0].as_str().unwrap_or("").starts_with("mixB_")),
            "attempt {attempt}: 1024D rows must come from mixer B: {rows:?}"
        );
    }

    // 2. 768D search via Root returns 6 rows from mixer A.
    let doc_768 = run_sql_ok(&root_addr, &sql_768);
    let rows_768 = extract_rows(&doc_768, &sql_768);
    assert_eq!(rows_768.len(), 6, "768D hierarchical search must return 6 rows");
    assert!(
        rows_768
            .iter()
            .all(|r| r[0].as_str().unwrap_or("").starts_with("mixA_")),
        "768D rows must come from mixer A: {rows_768:?}"
    );

    // 3. 512D search via Root returns HTTP 400 naming 512, 768, and 1024 (twice).
    for attempt in 1..=2 {
        let (st, resp) = run_sql_status(&root_addr, &sql_512);
        assert_eq!(
            st, 400,
            "attempt {attempt}: 512D hierarchical search must return 400, got ({st}): {resp}"
        );
        assert!(
            resp.contains("512") && resp.contains("768") && resp.contains("1024"),
            "attempt {attempt}: 512D hierarchical error must name 512, 768, and 1024: {resp}"
        );
    }

    // 4. Direct JSON 1024D query on mixer A must still return HTTP 400 (deferred TDBR empty
    //    answer from step 1 must NOT have poisoned mixer A's coordinator query cache).
    let (st_ma, resp_ma) = run_sql_status(&mixer_a_addr, &sql_1024);
    assert_eq!(
        st_ma, 400,
        "direct JSON 1024D query on 768D mixer A must return 400, got ({st_ma}): {resp_ma}"
    );
    assert!(
        resp_ma.contains("1024") && resp_ma.contains("768"),
        "direct JSON 1024D error on mixer A must name 1024 and 768: {resp_ma}"
    );
}


#[test]
fn coordinator_avg_and_sum_over_span_bool_attr_across_two_shards() {
    let dir = make_temp_dir("coord_span_bool_avg");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    let ingest = |addr: &str, seed: u64, model: &str, cost_usd: f64, cache_hit: Option<bool>| {
        let attrs = match cache_hit {
            Some(b) => format!(r#","attributes":{{"cache_hit":{b}}}"#),
            None => String::new(),
        };
        let body = format!(
            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"bool_span_{seed}","kind":"LLM","status":"OK","model":"{model}","cost_usd":{cost_usd},"start_ns":{},"end_ns":{}{attrs}}}"#,
            0xB000 + seed,
            0x7000 + seed,
            1_700_000_000_000_000_000u64 + seed * 1_000,
            1_700_000_000_000_000_500u64 + seed * 1_000,
        );
        let (st, resp) = http_request(addr, "POST", "/api/v1/spans", &body);
        assert!(st == 200 || st == 201 || st == 202, "ingest failed ({st}): {resp}");
    };

    // Two spans on shard 0 (true, true) and one span on shard 1 (false).
    ingest(&a0, 1, "m1", 0.1, Some(true));
    ingest(&a0, 2, "m1", 0.2, Some(true));
    ingest(&a1, 3, "m1", 0.3, Some(false));

    let sql_avg = "SELECT avg(cache_hit) FROM spans";
    let doc_avg = run_sql_ok(&coord, sql_avg);
    let rows_avg = extract_rows(&doc_avg, sql_avg);
    assert_eq!(rows_avg.len(), 1);
    let avg_val = rows_avg[0][0]
        .as_f64()
        .unwrap_or_else(|| panic!("expected numeric avg(cache_hit), got {:?}", rows_avg[0][0]));
    assert!(
        (avg_val - 2.0 / 3.0).abs() < 1e-6,
        "coordinator avg(cache_hit) over two shards must be ~0.667, got {avg_val}"
    );

    let sql_all = "SELECT sum(cache_hit), avg(cache_hit), sumIf(cache_hit, cost_usd >= 0), avgIf(cache_hit, cost_usd >= 0), median(cache_hit) FROM spans";
    let doc_all = run_sql_ok(&coord, sql_all);
    let rows_all = extract_rows(&doc_all, sql_all);
    assert_eq!(rows_all.len(), 1);
    assert!(
        (rows_all[0][0].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6,
        "coordinator sum(cache_hit) expected 2, got {:?}",
        rows_all[0][0]
    );
    assert!(
        (rows_all[0][1].as_f64().unwrap_or(f64::NAN) - 2.0 / 3.0).abs() < 1e-6,
        "coordinator avg(cache_hit) expected 2/3, got {:?}",
        rows_all[0][1]
    );
    assert!(
        (rows_all[0][2].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6,
        "coordinator sumIf(cache_hit) expected 2, got {:?}",
        rows_all[0][2]
    );
    assert!(
        (rows_all[0][3].as_f64().unwrap_or(f64::NAN) - 2.0 / 3.0).abs() < 1e-6,
        "coordinator avgIf(cache_hit) expected 2/3, got {:?}",
        rows_all[0][3]
    );
    assert_eq!(
        rows_all[0][4],
        JsonValue::Null,
        "coordinator median(cache_hit) must remain NULL"
    );

    // Derived-table aggregates evaluated by the coordinator itself must match single-server
    // semantics for stored Bool while keeping SUMKAHAN, median, and stddev unchanged.
    let sql_derived = "SELECT sum(c), avg(c), sumIf(c, k >= 0), avgIf(c, k >= 0)                        FROM (SELECT cache_hit AS c, cost_usd AS k FROM spans)";
    let doc_derived = run_sql_ok(&coord, sql_derived);
    let rows_derived = extract_rows(&doc_derived, sql_derived);
    assert_eq!(rows_derived.len(), 1);
    assert!(
        (rows_derived[0][0].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6,
        "coordinator derived sum(c) expected 2, got {:?}",
        rows_derived[0][0]
    );
    assert!(
        (rows_derived[0][1].as_f64().unwrap_or(f64::NAN) - 2.0 / 3.0).abs() < 1e-6,
        "coordinator derived avg(c) expected 2/3, got {:?}",
        rows_derived[0][1]
    );
    assert!(
        (rows_derived[0][2].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6,
        "coordinator derived sumIf(c, k >= 0) expected 2, got {:?}",
        rows_derived[0][2]
    );
    assert!(
        (rows_derived[0][3].as_f64().unwrap_or(f64::NAN) - 2.0 / 3.0).abs() < 1e-6,
        "coordinator derived avgIf(c, k >= 0) expected 2/3, got {:?}",
        rows_derived[0][3]
    );

    let sql_derived_extra = "SELECT sumOrNull(c), sumOrNullIf(c, k >= 0),                                     sumKahan(c), sumKahanIf(c, k >= 0), median(c), stddev(c)                              FROM (SELECT cache_hit AS c, cost_usd AS k FROM spans)";
    let doc_extra = run_sql_ok(&coord, sql_derived_extra);
    let rows_extra = extract_rows(&doc_extra, sql_derived_extra);
    assert_eq!(rows_extra.len(), 1);
    assert!(
        (rows_extra[0][0].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6,
        "coordinator derived sumOrNull(c) expected 2, got {:?}",
        rows_extra[0][0]
    );
    assert!(
        (rows_extra[0][1].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6,
        "coordinator derived sumOrNullIf(c, k >= 0) expected 2, got {:?}",
        rows_extra[0][1]
    );
    assert_eq!(
        rows_extra[0][2],
        JsonValue::Null,
        "coordinator derived sumKahan(c) must remain NULL"
    );
    assert!(
        (rows_extra[0][3].as_f64().unwrap_or(f64::NAN) - 0.0).abs() < 1e-6,
        "coordinator derived sumKahanIf(c, k >= 0) must remain 0.0, got {:?}",
        rows_extra[0][3]
    );
    assert_eq!(
        rows_extra[0][4],
        JsonValue::Null,
        "coordinator derived median(c) must remain NULL"
    );
    assert_eq!(
        rows_extra[0][5],
        JsonValue::Null,
        "coordinator derived stddev(c) must remain NULL"
    );

    // Add NULL and false-only groups across shards and verify GROUP BY parity.
    ingest(&a0, 4, "m2", 0.1, None);
    ingest(&a1, 5, "m2", 0.2, Some(false));
    ingest(&a0, 6, "m3", 0.1, None);

    let sql_gb = "SELECT model, sum(cache_hit), avg(cache_hit) FROM spans GROUP BY model ORDER BY model ASC";
    let doc_gb = run_sql_ok(&coord, sql_gb);
    let rows_gb = extract_rows(&doc_gb, sql_gb);
    assert_eq!(rows_gb.len(), 3);
    assert_eq!(rows_gb[0][0], JsonValue::String("m1".into()));
    assert!((rows_gb[0][1].as_f64().unwrap_or(f64::NAN) - 2.0).abs() < 1e-6);
    assert!((rows_gb[0][2].as_f64().unwrap_or(f64::NAN) - 2.0 / 3.0).abs() < 1e-6);
    assert_eq!(rows_gb[1][0], JsonValue::String("m2".into()));
    assert!((rows_gb[1][1].as_f64().unwrap_or(f64::NAN) - 0.0).abs() < 1e-6);
    assert!((rows_gb[1][2].as_f64().unwrap_or(f64::NAN) - 0.0).abs() < 1e-6);
    assert_eq!(rows_gb[2][0], JsonValue::String("m3".into()));
    assert_eq!(rows_gb[2][1], JsonValue::Null);
    assert_eq!(rows_gb[2][2], JsonValue::Null);
}

fn read_coordinator_scatter_queries_total(coord_addr: &str) -> u64 {
    let (st, body) = http_request(coord_addr, "GET", "/metrics", "");
    assert_eq!(st, 200, "GET /metrics on {coord_addr} failed ({st}): {body}");
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("trajectdb_coordinator_scatter_queries_total ") {
            return rest
                .trim()
                .parse::<u64>()
                .unwrap_or_else(|e| panic!("bad scatter metric line `{line}`: {e}"));
        }
    }
    panic!("trajectdb_coordinator_scatter_queries_total missing from /metrics: {body}");
}

fn spawn_describe_status_proxy(
    upstream_addr: String,
    override_status: u16,
    override_body: String,
) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut client, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            let upstream = upstream_addr.clone();
            let body_override = override_body.clone();
            std::thread::spawn(move || {
                let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                while let Ok(n) = client.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        let need = he + content_len.unwrap_or(0);
                        if buf.len() >= need {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&buf);
                if req_str.to_ascii_uppercase().contains("DESCRIBE TABLE") {
                    let reason = match override_status {
                        200 => "OK",
                        400 => "Bad Request",
                        403 => "Forbidden",
                        404 => "Not Found",
                        503 => "Service Unavailable",
                        _ => "Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {override_status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_override}",
                        body_override.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    return;
                }
                if let Ok(mut up) = TcpStream::connect(&upstream) {
                    let _ = up.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                    // Force Connection: close on upstream so the shard closes right after its
                    // HTTP/1.1 response instead of holding the socket open for keep-alive.
                    let fwd_req = if let Some(he) = header_end {
                        let hdr_txt = String::from_utf8_lossy(&buf[..he - 4]);
                        let mut out = String::with_capacity(buf.len() + 32);
                        for (i, line) in hdr_txt.split("\r\n").enumerate() {
                            if i > 0
                                && line
                                    .split_once(':')
                                    .is_some_and(|(k, _)| k.eq_ignore_ascii_case("connection"))
                            {
                                continue;
                            }
                            out.push_str(line);
                            out.push_str("\r\n");
                        }
                        out.push_str("Connection: close\r\n\r\n");
                        let mut bytes = out.into_bytes();
                        bytes.extend_from_slice(&buf[he..]);
                        bytes
                    } else {
                        buf
                    };
                    let _ = up.write_all(&fwd_req);
                    let mut resp_buf = Vec::new();
                    let _ = up.read_to_end(&mut resp_buf);
                    let _ = client.write_all(&resp_buf);
                }
            });
        }
    });

    (addr, stop)
}

#[test]
fn coordinator_datetime_and_date_having_and_computed_columns_match_single_node() {
    let dir = make_temp_dir("coord_datetime_compare_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // 1. Core `ev (k String, ts DateTime, d Date)` across 3 shards vs 1 server.
    let ev_ddl = "CREATE TABLE ev (k String, ts DateTime, d Date) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, ev_ddl);
    run_sql_ok(&single, ev_ddl);

    // Place rows across all 3 shards directly so each shard holds data while preserving
    // identical per-group rows on the single-server reference.
    let ev_rows = [
        (&a0, "INSERT INTO ev VALUES ('a', 1798279200, 20813)"),
        (&a1, "INSERT INTO ev VALUES ('b', 1797760800, 20777)"),
        (&a2, "INSERT INTO ev VALUES ('c', '2026-12-25 10:00:00', '2026-12-25')"),
        (&a0, "INSERT INTO ev VALUES ('e', 1798156800, 20812)"),
    ];
    for (shard_addr, ins) in ev_rows {
        run_sql_ok(shard_addr, ins);
        run_sql_ok(&single, ins);
    }

    let t = "CAST('2026-12-25 00:00:00' AS DateTime)";

    let cases: Vec<(&str, String, Vec<Vec<JsonValue>>)> = vec![
        (
            "having_max_ts_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING max(ts) > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "if_max_ts_lt_t",
            format!("SELECT k, if(max(ts) < {t}, 'stale', 'ok') AS st FROM ev GROUP BY k ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into()), JsonValue::String("ok".into())],
                vec![JsonValue::String("b".into()), JsonValue::String("stale".into())],
                vec![JsonValue::String("c".into()), JsonValue::String("ok".into())],
                vec![JsonValue::String("e".into()), JsonValue::String("ok".into())],
            ],
        ),
        (
            "having_max_d_ge_iso",
            "SELECT k FROM ev GROUP BY k HAVING max(d) >= '2026-12-01' ORDER BY k".into(),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
                vec![JsonValue::String("e".into())],
            ],
        ),
        (
            "having_max_ts_ge_iso_z",
            "SELECT k FROM ev GROUP BY k HAVING max(ts) >= '2026-12-25T00:00:00Z' ORDER BY k".into(),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
                vec![JsonValue::String("e".into())],
            ],
        ),
        (
            "having_max_ts_between_t",
            format!("SELECT k FROM ev GROUP BY k HAVING max(ts) BETWEEN {t} AND {t} ORDER BY k"),
            vec![vec![JsonValue::String("e".into())]],
        ),
        (
            "having_case_max_ts_when_t",
            format!("SELECT k FROM ev GROUP BY k HAVING CASE max(ts) WHEN {t} THEN 1 END = 1 ORDER BY k"),
            vec![vec![JsonValue::String("e".into())]],
        ),
        (
            "having_max_ts_in_ns",
            "SELECT k FROM ev GROUP BY k HAVING max(ts) IN (1798279200000000000) ORDER BY k".into(),
            vec![vec![JsonValue::String("a".into())]],
        ),
        (
            "having_max_if_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING maxIf(ts, k != 'b') > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "having_any_last_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING anyLast(ts) > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),

        (
            "having_coalesce_max_ts_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING coalesce(max(ts), min(ts)) > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "having_coalesce_max_ts_zero_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING coalesce(max(ts), 0) > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "having_coalesce_max_ts_neg_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING coalesce(max(ts), -1) > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "having_ifnull_max_ts_zero_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING ifNull(max(ts), 0) > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "having_case_else_zero_gt_t",
            format!("SELECT k FROM ev GROUP BY k HAVING CASE WHEN count(*) > 0 THEN max(ts) ELSE 0 END > {t} ORDER BY k"),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        // Unchanged: ts against raw seconds and against text
        (
            "unchanged_ts_against_seconds",
            "SELECT k FROM ev GROUP BY k HAVING max(ts) > 1798156800 ORDER BY k".into(),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
            ],
        ),
        (
            "unchanged_ts_against_text",
            "SELECT k FROM ev GROUP BY k HAVING max(ts) >= '2026-12-25' ORDER BY k".into(),
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("c".into())],
                vec![JsonValue::String("e".into())],
            ],
        ),
    ];

    for (label, sql, expected) in cases {
        let rows = assert_rows_parity(&coord, &single, &sql, 1e-9, label);
        assert_eq!(rows, expected, "unexpected rows for {label}: `{sql}`");
    }

    // Output alias `last > T` with `max(ts) AS last`: matching groups equal single server
    // (`a`, `c`), while shard cells stay unconverted as integers/strings.
    let alias_sql =
        format!("SELECT k, max(ts) AS last FROM ev GROUP BY k HAVING last > {t} ORDER BY k");
    let alias_coord_rows = extract_rows(&run_sql_ok(&coord, &alias_sql), &alias_sql);
    let alias_single_rows = extract_rows(&run_sql_ok(&single, &alias_sql), &alias_sql);
    let alias_coord_keys: Vec<JsonValue> = alias_coord_rows.iter().map(|r| r[0].clone()).collect();
    let alias_single_keys: Vec<JsonValue> = alias_single_rows.iter().map(|r| r[0].clone()).collect();
    assert_eq!(
        alias_coord_keys, alias_single_keys,
        "output alias `last > T` must return the same groups as single server"
    );
    assert_eq!(
        alias_coord_keys,
        vec![JsonValue::String("a".into()), JsonValue::String("c".into())]
    );
    assert_eq!(
        alias_coord_rows[0][1],
        JsonValue::Int(1_798_279_200),
        "numeric DateTime cell on shard must remain unconverted"
    );

    // 2. `jobs (k String, created DateTime, updated DateTime64(3))` with `('a', now(), now())`
    //    inserted through coordinator (where `now()` can store seconds in DateTime64(3)) as well
    //    as on single server.
    let jobs_ddl =
        "CREATE TABLE jobs (k String, created DateTime, updated DateTime64(3)) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, jobs_ddl);
    run_sql_ok(&single, jobs_ddl);
    run_sql_ok(&coord, "INSERT INTO jobs VALUES ('a', now(), now())");
    run_sql_ok(&single, "INSERT INTO jobs VALUES ('a', now(), now())");

    for (label, sql) in [
        (
            "jobs_updated_ge_created",
            "SELECT k FROM jobs GROUP BY k HAVING max(updated) >= max(created)",
        ),
        (
            "jobs_updated_gt_2020_cast",
            "SELECT k FROM jobs GROUP BY k HAVING max(updated) > CAST('2020-01-01 00:00:00' AS DateTime)",
        ),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, 1e-9, label);
        assert_eq!(rows, vec![vec![JsonValue::String("a".into())]], "{label}");
    }

    // 3. Unchanged: Int64 column named `ts` is never scaled as DateTime.
    let int_ddl = "CREATE TABLE ev_int (k String, ts Int64) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, int_ddl);
    run_sql_ok(&single, int_ddl);
    for (shard_addr, ins) in [
        (&a0, "INSERT INTO ev_int VALUES ('a', 1798279200)"),
        (&a1, "INSERT INTO ev_int VALUES ('b', 1797760800)"),
    ] {
        run_sql_ok(shard_addr, ins);
        run_sql_ok(&single, ins);
    }
    let int_rows = assert_rows_parity(
        &coord,
        &single,
        &format!("SELECT k FROM ev_int GROUP BY k HAVING max(ts) > {t} ORDER BY k"),
        1e-9,
        "unchanged_int64_ts",
    );
    assert!(int_rows.is_empty(), "Int64 column ts must stay unscaled: {int_rows:?}");

    // 4. Unchanged: `count(*) AS ts ... HAVING ts > 1` (output alias shadows DateTime column `ts`).
    let cnt_ddl = "CREATE TABLE ev_cnt (k String, ts DateTime) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, cnt_ddl);
    run_sql_ok(&single, cnt_ddl);
    for (shard_addr, ins) in [
        (&a0, "INSERT INTO ev_cnt VALUES ('a', 1798279200)"),
        (&a1, "INSERT INTO ev_cnt VALUES ('a', 1798279300)"),
        (&a2, "INSERT INTO ev_cnt VALUES ('b', 1797760800)"),
    ] {
        run_sql_ok(shard_addr, ins);
        run_sql_ok(&single, ins);
    }
    let cnt_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT k, count(*) AS ts FROM ev_cnt GROUP BY k HAVING ts > 1 ORDER BY k",
        1e-9,
        "unchanged_count_as_ts",
    );
    assert_eq!(
        cnt_rows,
        vec![vec![JsonValue::String("a".into()), JsonValue::Int(2)]]
    );

    // 5. Unchanged: `max(x) > min(x)` over DateTime64(3) values 5000000000 and 1798156800000.
    let dt3_ddl = "CREATE TABLE dt3_vals (k String, x DateTime64(3)) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, dt3_ddl);
    run_sql_ok(&single, dt3_ddl);
    for (shard_addr, ins) in [
        (&a0, "INSERT INTO dt3_vals VALUES ('g', 5000000000)"),
        (&a1, "INSERT INTO dt3_vals VALUES ('g', 1798156800000)"),
    ] {
        run_sql_ok(shard_addr, ins);
        run_sql_ok(&single, ins);
    }
    let dt3_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT k FROM dt3_vals GROUP BY k HAVING max(x) > min(x)",
        1e-9,
        "unchanged_dt3_same_type_minmax",
    );
    assert_eq!(dt3_rows, vec![vec![JsonValue::String("g".into())]]);

    // 6. Scatter query counter: `max(ts) > T` executes exactly one more scatter query (DESCRIBE)
    //    than `count(*) > 1`, while a written number below 10^7 avoids DESCRIBE.
    let m0 = read_coordinator_scatter_queries_total(&coord);
    run_sql_ok(&coord, "SELECT k FROM ev GROUP BY k HAVING count(*) > 1");
    let m1 = read_coordinator_scatter_queries_total(&coord);
    run_sql_ok(&coord, "SELECT k FROM ev GROUP BY k HAVING max(ts) > 100");
    let m2 = read_coordinator_scatter_queries_total(&coord);
    run_sql_ok(
        &coord,
        &format!("SELECT k FROM ev GROUP BY k HAVING max(ts) > {t}"),
    );
    let m3 = read_coordinator_scatter_queries_total(&coord);

    let delta_count = m1 - m0;
    let delta_small_num = m2 - m1;
    let delta_time = m3 - m2;
    assert_eq!(
        delta_small_num, delta_count,
        "written number < 10^7 must not issue DESCRIBE (delta_small_num={delta_small_num}, delta_count={delta_count})"
    );
    assert_eq!(
        delta_time,
        delta_count + 1,
        "max(ts) > T must rise by exactly one more scatter query than count(*) > 1 (delta_time={delta_time}, delta_count={delta_count})"
    );

    // 7. DESCRIBE error handling: 400 / 403 / 404 / empty fall back to baseline comparison;
    //    503 propagates for temporal comparisons while non-temporal sumIf continues with HTTP 200.
    let sum_ddl = "CREATE TABLE ev_sum (k String, n Int64) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, sum_ddl);
    run_sql_ok(&single, sum_ddl);
    for (shard_addr, ins) in [
        (&a0, "INSERT INTO ev_sum VALUES ('x', 10)"),
        (&a1, "INSERT INTO ev_sum VALUES ('x', 20)"),
        (&a2, "INSERT INTO ev_sum VALUES ('y', 5)"),
    ] {
        run_sql_ok(shard_addr, ins);
        run_sql_ok(&single, ins);
    }

    let q_gt_t = format!("SELECT k FROM ev GROUP BY k HAVING max(ts) > {t} ORDER BY k");
    for (status, body, expect_status) in [
        (400u16, r#"{"error":"describe bad request"}"#, 200u16),
        (403u16, r#"{"error":"describe forbidden"}"#, 200u16),
        (404u16, r#"{"error":"describe not found"}"#, 200u16),
        (200u16, r#"{"columns":["name","type"],"rows":[]}"#, 200u16),
        (503u16, r#"{"error":"describe unavailable"}"#, 503u16),
    ] {
        let mut stops = Vec::new();
        let mut paddrs = Vec::new();
        for upstream in [&a0, &a1, &a2] {
            let (paddr, stop) =
                spawn_describe_status_proxy(upstream.clone(), status, body.to_string());
            paddrs.push(paddr);
            stops.push(stop);
        }
        let (_pc, pcoord) = spawn_coordinator(&paddrs, &[]);
        let (st, resp) = run_sql_status(&pcoord, &q_gt_t);
        assert_eq!(
            st, expect_status,
            "DESCRIBE status {status} should yield HTTP {expect_status}, got {st}: {resp}"
        );
        if status == 503 {
            let sum_if_sql = "SELECT sumIf(n, k = 'x') AS total FROM ev_sum";
            let (st_sum, resp_sum) = run_sql_status(&pcoord, sum_if_sql);
            assert_eq!(
                st_sum, 200,
                "sumIf without temporal comparison must return 200 on 503 DESCRIBE, got {st_sum}: {resp_sum}"
            );
            assert_eq!(
                extract_rows(&trajectdb::codec::json::parse(&resp_sum).unwrap(), sum_if_sql),
                vec![vec![JsonValue::Int(30)]],
                "sumIf under 503 DESCRIBE must return merged sum"
            );
            let sum_if_grp_sql = "SELECT k, sumIf(n, k = 'x') AS total FROM ev_sum GROUP BY k ORDER BY k";
            let (st_grp, resp_grp) = run_sql_status(&pcoord, sum_if_grp_sql);
            assert_eq!(
                st_grp, 200,
                "grouped sumIf without temporal comparison must return 200 on 503 DESCRIBE, got {st_grp}: {resp_grp}"
            );
        }
        for s in stops {
            s.store(true, Ordering::Relaxed);
        }
    }

    // 8. Rollup views are not custom tables: HAVING on time_bucket_ns and filtered SUM over
    //    `rollup('v')` return HTTP 200 and match single-server rows across multiple shards.
    let create_rollup_body =
        r#"{"name":"v","bucket_secs":60,"group_by":["model"],"metrics":["COUNT"]}"#;
    for target in [&coord, &single] {
        let (st_cr, body_cr) =
            http_request(target, "POST", "/api/v1/streaming/rollups", create_rollup_body);
        assert!(
            st_cr == 200 || st_cr == 201,
            "create streaming rollup 'v' on {target} failed ({st_cr}): {body_cr}"
        );
    }
    let new_ts_ns: u64 = 1_798_156_800_000_000_000 + 1_000_000_000; // 2026-12-25 00:00:01Z
    let old_ts_ns: u64 = 1_798_156_740_000_000_000 + 1_000_000_000; // 2026-12-24 23:59:01Z
    let mut rollup_spans = Vec::new();
    for i in 1..=24u64 {
        let (model, ts_ns) = if i <= 12 { ("x", new_ts_ns) } else { ("y", old_ts_ns) };
        rollup_spans.push(format!(
            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"rv_{i}","model":"{model}","start_ns":{ts_ns},"end_ns":{}}}"#,
            u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128,
            i,
            ts_ns + 1_000
        ));
    }
    let rollup_batch = format!("[{}]", rollup_spans.join(","));
    for target in [&coord, &single] {
        let (st_ing, body_ing) =
            http_request(target, "POST", "/api/v1/spans/batch", &rollup_batch);
        assert!(
            (200..=299).contains(&st_ing),
            "ingest rollup spans on {target} failed ({st_ing}): {body_ing}"
        );
    }
    let populated_shards = [&a0, &a1, &a2]
        .iter()
        .filter(|sa| !extract_rows(&run_sql_ok(sa, "SELECT * FROM rollup('v')"), "rollup shard").is_empty())
        .count();
    assert!(
        populated_shards >= 2,
        "expected at least 2 shards with partial rollup('v') rows, got {populated_shards}"
    );
    for (label, sql, expected) in [
        (
            "rollup_having_time_bucket_ns",
            "SELECT model, SUM(count) AS total FROM rollup('v') GROUP BY model HAVING max(time_bucket_ns) >= 1798156800000000000 ORDER BY model",
            vec![vec![JsonValue::String("x".into()), JsonValue::Int(12)]],
        ),
        (
            "rollup_sum_filter_grouped",
            "SELECT model, SUM(count) FILTER (WHERE model = 'x') AS x_cnt FROM rollup('v') GROUP BY model ORDER BY model",
            vec![
                vec![JsonValue::String("x".into()), JsonValue::Int(12)],
                vec![JsonValue::String("y".into()), JsonValue::Float(0.0)],
            ],
        ),
        (
            "rollup_sum_filter_total",
            "SELECT SUM(count) FILTER (WHERE model = 'x') AS x_cnt FROM rollup('v')",
            vec![vec![JsonValue::Int(12)]],
        ),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, 1e-9, label);
        assert_eq!(rows, expected, "unexpected rows for {label}: `{sql}`");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_simple_merge_alias_of_total_matches_single_node() {
    let dir = make_temp_dir("coord_alias_of_total_p1");
    let spawn_node = |path: std::path::PathBuf| {
        let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(path)).unwrap();
        let srv = trajectdb::server::http::spawn_server(db.clone(), "127.0.0.1:0", 8).unwrap();
        let addr = srv.addr.clone();
        (db, addr, srv)
    };
    let (single_db, single, _single_srv) = spawn_node(dir.join("single"));
    let (s0_db, a0, _s0_srv) = spawn_node(dir.join("shard0"));
    let (s1_db, a1, _s1_srv) = spawn_node(dir.join("shard1"));
    let (s2_db, a2, _s2_srv) = spawn_node(dir.join("shard2"));
    let (_coord_h, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);

    let ingest_both = |shard_db: &trajectdb::TrajectDb, sp: trajectdb::Span| {
        shard_db.ingest_span(sp.clone()).unwrap();
        single_db.ingest_span(sp).unwrap();
    };

    // Three rows of model `m1` on each of 3 shards (9 total), with distinct costs per shard
    // and colocated traces for `GROUP BY trace_id`.
    let base_ns: u64 = 1_798_279_200 * 1_000_000_000;
    let shard_dbs = [&s0_db, &s1_db, &s2_db];
    for (si, sdb) in shard_dbs.iter().enumerate() {
        let tid = trajectdb::TraceId::new_random();
        for ri in 0..3u64 {
            let start_ns = base_ns + (si as u64) * 100_000_000_000 + ri * 5_000_000_000;
            let end_ns = start_ns + 2_000_000_000;
            let sp = trajectdb::Span {
                trace_id: tid,
                span_id: trajectdb::SpanId::new_random(),
                name: format!("op_{si}_{ri}"),
                model: "m1".into(),
                provider: format!("prov_{si}"),
                start_ns,
                end_ns,
                input_tokens: 10 + (si as u64) * 5,
                output_tokens: 5,
                cost_usd: 1.0 + (si as f64) * 2.0 + (ri as f64) * 0.25,
                ..trajectdb::Span::default()
            };
            ingest_both(sdb, sp);
        }
    }

    // 1. Statement 1: `count(*) AS n, n * 2 AS d` -> `(m1, 9, 18)`, and chained `d + 1 AS e`.
    let rows_stmt1 = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, count(*) AS n, n * 2 AS d FROM spans GROUP BY model",
        1e-9,
        "alias_total_stmt1",
    );
    assert_eq!(
        rows_stmt1,
        vec![vec![
            JsonValue::String("m1".into()),
            JsonValue::Int(9),
            JsonValue::Int(18),
        ]]
    );

    let rows_chained = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, count(*) AS n, n * 2 AS d, d + 1 AS e FROM spans GROUP BY model",
        1e-9,
        "alias_total_chained_d_plus_1",
    );
    assert_eq!(
        rows_chained,
        vec![vec![
            JsonValue::String("m1".into()),
            JsonValue::Int(9),
            JsonValue::Int(18),
            JsonValue::Int(19),
        ]]
    );

    // 2. `model AS m, count(*) AS n, if(n > 5, model, 'few') AS s`: returns model name (`m1`).
    //    With `provider` as second argument: rule b is skipped because `provider` is not in the
    //    merged row; all three shards sent `'few'` (each shard has n = 3 <= 5), so rule c keeps
    //    `'few'` rather than silently evaluating missing `provider` as NULL.
    let rows_if_model = assert_rows_parity(
        &coord,
        &single,
        "SELECT model AS m, count(*) AS n, if(n > 5, model, 'few') AS s FROM spans GROUP BY model",
        1e-9,
        "alias_total_if_model_key",
    );
    assert_eq!(
        rows_if_model,
        vec![vec![
            JsonValue::String("m1".into()),
            JsonValue::Int(9),
            JsonValue::String("m1".into()),
        ]]
    );
    let doc_if_provider = run_sql_ok(
        &coord,
        "SELECT model AS m, count(*) AS n, if(n > 5, provider, 'few') AS s FROM spans GROUP BY model",
    );
    let rows_if_provider = extract_rows(&doc_if_provider, "if_provider");
    assert_eq!(
        rows_if_provider,
        vec![vec![
            JsonValue::String("m1".into()),
            JsonValue::Int(9),
            JsonValue::String("few".into()),
        ]],
        "missing non-key column `provider` must keep shard `'few'`, never NULL"
    );

    // 3. `sum(total_tokens) AS total_tokens, if(total_tokens > 30, 'big', 'small') AS s` with
    //    15 on shard 0 and 25 on shard 1: stays `'small'` (matching single server).
    for (sdb, tok) in [(&s0_db, 15u64), (&s1_db, 25u64)] {
        let sp = trajectdb::Span {
            trace_id: trajectdb::TraceId::new_random(),
            span_id: trajectdb::SpanId::new_random(),
            name: "tok_check".into(),
            model: "tok_m".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000_000_000,
            input_tokens: tok,
            output_tokens: 0,
            cost_usd: 0.5,
            ..trajectdb::Span::default()
        };
        ingest_both(sdb, sp);
    }
    let rows_tok = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, sum(total_tokens) AS total_tokens, if(total_tokens > 30, 'big', 'small') AS s FROM spans WHERE model = 'tok_m' GROUP BY model",
        1e-9,
        "alias_total_shadowed_total_tokens",
    );
    assert_eq!(
        rows_tok,
        vec![vec![
            JsonValue::String("tok_m".into()),
            JsonValue::Int(40),
            JsonValue::String("small".into()),
        ]]
    );

    // 4. `sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r`, different costs per shard: 400
    //    naming `r`. Wrapping in `SELECT sum(cost_usd) FROM (...)` reruns unmarked and returns
    //    the full total matching the single server.
    let cost_sql =
        "SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model = 'm1' GROUP BY model";
    let (st_cost, body_cost) = run_sql_status(&coord, cost_sql);
    assert_eq!(
        st_cost, 400,
        "expected HTTP 400 for shadowed function alias `r`, got {st_cost}: {body_cost}"
    );
    assert!(
        body_cost.contains("'r'") || body_cost.contains("r"),
        "HTTP 400 message must name the column `r`: {body_cost}"
    );

    let outer_sum_sql = format!("SELECT sum(cost_usd) AS total_cost FROM ({cost_sql}) sub");
    let rows_outer = assert_rows_parity(
        &coord,
        &single,
        &outer_sum_sql,
        1e-9,
        "alias_total_derived_rerun_unmarked",
    );
    let expected_m1_cost: f64 = (0..3)
        .flat_map(|si| (0..3).map(move |ri| 1.0 + (si as f64) * 2.0 + (ri as f64) * 0.25))
        .sum();
    let got_m1_cost = rows_outer[0][0].as_f64().expect("float total_cost");
    assert!(
        (got_m1_cost - expected_m1_cost).abs() < 1e-6,
        "outer derived sum mismatch: got={got_m1_cost} expected={expected_m1_cost}"
    );

    // 5. `min(start_ns) AS t0, max(end_ns) AS t1, dateDiff('second', t0, t1) AS s`,
    //    GROUP BY trace_id: matches single server (and rule a avoids issuing DESCRIBE).
    let trace_diff_sql =
        "SELECT trace_id, min(start_ns) AS t0, max(end_ns) AS t1, dateDiff('second', t0, t1) AS s FROM spans GROUP BY trace_id ORDER BY trace_id";
    let m_before_trace = read_coordinator_scatter_queries_total(&coord);
    let rows_trace_diff = assert_rows_parity(
        &coord,
        &single,
        trace_diff_sql,
        1e-9,
        "alias_total_trace_datediff",
    );
    let m_after_trace = read_coordinator_scatter_queries_total(&coord);
    assert_eq!(
        rows_trace_diff.len(),
        5,
        "expected 3 m1 traces + 2 tok_m traces"
    );
    assert_eq!(
        m_after_trace - m_before_trace,
        1,
        "rule a on single-shard trace_id groups must not issue an extra DESCRIBE scatter query"
    );

    // 6. Scatter counter: multi-group rule b calls DESCRIBE TABLE at most once per query.
    let m_before_b = read_coordinator_scatter_queries_total(&coord);
    run_sql_ok(
        &coord,
        "SELECT model, count(*) AS n, n * 2 AS d, d + 1 AS e FROM spans GROUP BY model ORDER BY model",
    );
    let m_after_b = read_coordinator_scatter_queries_total(&coord);
    assert_eq!(
        m_after_b - m_before_b,
        2,
        "rule b must issue at most one DESCRIBE scatter query across all marked items and groups"
    );

    // 7. Date/DateTime column read via key/MIN/MAX/ANY: rule b does not evaluate it.
    let dt_ddl =
        "CREATE TABLE alias_dt_ev (k String, ts DateTime, d Date) ENGINE = MergeTree ORDER BY k";
    run_sql_ok(&coord, dt_ddl);
    run_sql_ok(&single, dt_ddl);
    for (addr, ins) in [
        (&a0, "INSERT INTO alias_dt_ev VALUES ('g', 1798279200, 20813)"),
        (&a0, "INSERT INTO alias_dt_ev VALUES ('g', 1798279260, 20814)"),
        (&a1, "INSERT INTO alias_dt_ev VALUES ('g', 1798365600, 20820)"),
        (&a1, "INSERT INTO alias_dt_ev VALUES ('g', 1798365720, 20822)"),
    ] {
        run_sql_ok(addr, ins);
        run_sql_ok(&single, ins);
    }
    let dt_alias_sql =
        "SELECT k, min(ts) AS t0, max(ts) AS t1, t1 - t0 AS s FROM alias_dt_ev GROUP BY k";
    let (st_dt, body_dt) = run_sql_status(&coord, dt_alias_sql);
    assert_eq!(
        st_dt, 400,
        "DateTime total read across shards must not use rule b, got {st_dt}: {body_dt}"
    );
    assert!(body_dt.contains("'s'"), "400 must name column `s`: {body_dt}");

    let date_alias_sql =
        "SELECT k, min(d) AS d0, max(d) AS d1, d1 - d0 AS days FROM alias_dt_ev GROUP BY k";
    let (st_date, body_date) = run_sql_status(&coord, date_alias_sql);
    assert_eq!(
        st_date, 400,
        "Date total read across shards must not use rule b, got {st_date}: {body_date}"
    );
    assert!(
        body_date.contains("'days'"),
        "400 must name column `days`: {body_date}"
    );

    // Date read by key (`GROUP BY d`): shard 0 has 1 row for day 20813 (n=1 -> 0),
    // shard 1 has 2 rows for day 20813 (n=2 -> 20813); rule b must be blocked by Bullet 4 -> 400.
    for (addr, ins) in [
        (&a1, "INSERT INTO alias_dt_ev VALUES ('dk', 1798279200, 20813)"),
        (&a1, "INSERT INTO alias_dt_ev VALUES ('dk', 1798279201, 20813)"),
    ] {
        run_sql_ok(addr, ins);
        run_sql_ok(&single, ins);
    }
    let date_key_sql =
        "SELECT d, count(*) AS n, if(n > 1, d, 0) AS dk FROM alias_dt_ev WHERE d = 20813 GROUP BY d";
    let (st_dk, body_dk) = run_sql_status(&coord, date_key_sql);
    assert_eq!(
        st_dk, 400,
        "Date key read in marked item must not use rule b, got {st_dk}: {body_dk}"
    );
    assert!(
        body_dk.contains("'dk'"),
        "400 must name column `dk`: {body_dk}"
    );

    // 8. Added column on `spans` is discovered via `DESCRIBE TABLE spans`: a function reading an
    //    alias that matches an added column blocks rule b (400 when shard values differ).
    let alter_sql = "ALTER TABLE spans ADD COLUMN added_metric Float64 DEFAULT 0.0";
    for addr in [&a0, &a1, &a2, &single] {
        run_sql_ok(addr, alter_sql);
    }
    for (si, sdb) in [(&s0_db, 1.25f64), (&s1_db, 2.75f64)] {
        let mut sp = trajectdb::Span {
            trace_id: trajectdb::TraceId::new_random(),
            span_id: trajectdb::SpanId::new_random(),
            name: "ext_span".into(),
            model: "ext_m".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000_000_000,
            ..trajectdb::Span::default()
        };
        sp.attributes
            .insert("added_metric".into(), JsonValue::Float(sdb));
        ingest_both(si, sp);
    }
    let ext_sql =
        "SELECT model, sum(added_metric) AS added_metric, round(added_metric, 2) AS r FROM spans WHERE model = 'ext_m' GROUP BY model";
    let (st_ext, body_ext) = run_sql_status(&coord, ext_sql);
    assert_eq!(
        st_ext, 400,
        "added spans column shadowed by aggregate alias must block rule b, got {st_ext}: {body_ext}"
    );
    assert!(body_ext.contains("'r'"), "400 must name `r`: {body_ext}");

    // 8b. UNION ALL (`subquery_depth > 0`) over a rule-d query reruns unmarked and preserves
    //     outer sum totals.
    let union_outer_sql = format!(
        "SELECT sum(cost_usd) AS total_cost FROM (({cost_sql}) UNION ALL (SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model = 'tok_m' GROUP BY model)) u"
    );
    let rows_union_outer = assert_rows_parity(
        &coord,
        &single,
        &union_outer_sql,
        1e-9,
        "alias_total_union_rerun_unmarked",
    );
    let got_union_cost = rows_union_outer[0][0].as_f64().expect("float union total_cost");
    assert!(
        (got_union_cost - (expected_m1_cost + 1.0)).abs() < 1e-6,
        "UNION ALL outer sum mismatch: got={got_union_cost} expected={}",
        expected_m1_cost + 1.0
    );

    // 9. DESCRIBE failure (400 / 403 / 503 / empty) means no answer -> no rule b (falls through
    //    to rule c when shards agree, or rule d HTTP 400 when shards differ — never HTTP 503).
    let stmt1_sql = "SELECT model, count(*) AS n, n * 2 AS d FROM spans WHERE model = 'm1' GROUP BY model";
    let agree_sql = "SELECT model, count(*) AS n, if(n > 5, model, 'few') AS s FROM spans WHERE model = 'm1' GROUP BY model";
    for (status, body) in [
        (400u16, r#"{"error":"describe bad request"}"#),
        (403u16, r#"{"error":"describe forbidden"}"#),
        (200u16, r#"{"columns":["name","type"],"rows":[]}"#),
        (503u16, r#"{"error":"describe unavailable"}"#),
    ] {
        let mut stops = Vec::new();
        let mut paddrs = Vec::new();
        for upstream in [&a0, &a1, &a2] {
            let (paddr, stop) =
                spawn_describe_status_proxy(upstream.clone(), status, body.to_string());
            paddrs.push(paddr);
            stops.push(stop);
        }
        let (_pc, pcoord) = spawn_coordinator(&paddrs, &[]);
        // All 3 shards have n = 3 so every shard sends d = 6 (rule c keeps 6 when rule b has no answer).
        let doc_c = run_sql_ok(&pcoord, stmt1_sql);
        let rows_c = extract_rows(&doc_c, "describe_fail_rule_c");
        assert_eq!(
            rows_c,
            vec![vec![
                JsonValue::String("m1".into()),
                JsonValue::Int(9),
                JsonValue::Int(6),
            ]],
            "DESCRIBE status {status}: no rule b should fall through to rule c"
        );
        // With differing per-shard counts (`m1` has 3/3/3 vs `ext_m` has 1/1 -> add 1 row to s0),
        // test via `agree_sql` (all shards send `'few'`, rule c keeps `'few'`).
        let doc_agree = run_sql_ok(&pcoord, agree_sql);
        assert_eq!(
            extract_rows(&doc_agree, "describe_fail_agree"),
            vec![vec![
                JsonValue::String("m1".into()),
                JsonValue::Int(9),
                JsonValue::String("few".into()),
            ]]
        );
        // When shards send different values for a marked item and DESCRIBE fails, rule d returns 400 (never 503).
        let diff_sql = "SELECT model, sum(cost_usd) AS c, c * 2 AS d FROM spans WHERE model = 'm1' GROUP BY model";
        let (st_diff, body_diff) = run_sql_status(&pcoord, diff_sql);
        assert_eq!(
            st_diff, 400,
            "DESCRIBE status {status} with differing shard values must return 400 (no rule b), got {st_diff}: {body_diff}"
        );
        assert!(body_diff.contains("'d'"), "400 must name `d`: {body_diff}");
        for s in stops {
            s.store(true, Ordering::Relaxed);
        }
    }

    // 10. Built-in `traces` row-builder columns (`total_tokens`) and undeclared custom-table keys
    //     (`tok`) are recognized as stored names so rule b does not shadow them.
    for (sdb, tok) in [(&s0_db, 15u64), (&s1_db, 25u64)] {
        let sp = trajectdb::Span {
            trace_id: trajectdb::TraceId::new_random(),
            span_id: trajectdb::SpanId::new_random(),
            user_id: "u_tok".into(),
            name: "trace_tok_check".into(),
            model: "trace_tok_m".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000_000_000,
            input_tokens: tok,
            output_tokens: 0,
            cost_usd: 0.25,
            ..trajectdb::Span::default()
        };
        ingest_both(sdb, sp);
    }
    let traces_tok_where_sql =
        "SELECT user_id, sum(total_tokens) AS total_tokens, if(total_tokens > 30, 'big', 'small') AS s FROM traces WHERE user_id = 'u_tok' GROUP BY user_id";
    let rows_traces_tok_where = assert_rows_parity(
        &coord,
        &single,
        traces_tok_where_sql,
        1e-9,
        "alias_total_traces_total_tokens_where",
    );
    let expected_u_tok = vec![
        JsonValue::String("u_tok".into()),
        JsonValue::Int(40),
        JsonValue::String("small".into()),
    ];
    assert_eq!(
        rows_traces_tok_where,
        vec![expected_u_tok.clone()],
        "traces sum(total_tokens) AS total_tokens must stay 'small' matching single server"
    );
    // Also verify the fixed `traces` row-builder column list blocks rule b even when
    // `total_tokens` does not appear inside any aggregate, WHERE, or GROUP BY clause:
    // merged count(*) = 2 <= 5, while each trace's stored total_tokens (15 and 25) is > 5 -> `'big'`.
    let traces_fixed_list_sql =
        "SELECT user_id, count(*) AS total_tokens, if(total_tokens > 5, 'big', 'small') AS s FROM traces WHERE user_id = 'u_tok' GROUP BY user_id";
    let rows_traces_fixed = assert_rows_parity(
        &coord,
        &single,
        traces_fixed_list_sql,
        1e-9,
        "alias_total_traces_fixed_builder_list",
    );
    assert_eq!(
        rows_traces_fixed,
        vec![vec![
            JsonValue::String("u_tok".into()),
            JsonValue::Int(2),
            JsonValue::String("big".into()),
        ]],
        "traces fixed row-builder list must keep 'big' matching single server"
    );

    let flex_ddl =
        "CREATE TABLE flex_tok (k String) ENGINE = MergeTree ORDER BY k SETTINGS allow_extra_columns = 1";
    run_sql_ok(&coord, flex_ddl);
    run_sql_ok(&single, flex_ddl);
    for (addr, ins) in [
        (&a0, "INSERT INTO flex_tok (k, tok) VALUES ('g', 15)"),
        (&a1, "INSERT INTO flex_tok (k, tok) VALUES ('g', 25)"),
    ] {
        run_sql_ok(addr, ins);
        run_sql_ok(&single, ins);
    }
    let desc_flex = extract_rows(&run_sql_ok(&a0, "DESCRIBE TABLE flex_tok"), "describe flex_tok");
    assert!(
        !desc_flex
            .iter()
            .any(|r| r.first().and_then(|v| v.as_str()) == Some("tok")),
        "tok must be an undeclared key omitted by DESCRIBE TABLE flex_tok: {desc_flex:?}"
    );
    let rows_flex_tok = assert_rows_parity(
        &coord,
        &single,
        "SELECT k, sum(tok) AS tok, if(tok > 30, 'big', 'small') AS s FROM flex_tok GROUP BY k",
        1e-9,
        "alias_total_custom_undeclared_tok",
    );
    assert_eq!(
        rows_flex_tok,
        vec![vec![
            JsonValue::String("g".into()),
            JsonValue::Int(40),
            JsonValue::String("small".into()),
        ]],
        "undeclared custom-table key `tok` must stay 'small' matching single server"
    );

    // 11. When DISTINCT, ORDER BY, and LIMIT BY read no marked item, sort and cut merged groups
    //     first so a group behind LIMIT that would return 400 does not fail the query.
    //     `'a_lim'` lives only on shard 0 (rule a succeeds); `'z_lim'` spans shards 0 and 1 with
    //     differing `cost_usd` (rule d returns 400).
    for (sdb, model, cost) in [
        (&s0_db, "a_lim", 1.25f64),
        (&s0_db, "a_lim", 1.25f64),
        (&s0_db, "z_lim", 1.11f64),
        (&s1_db, "z_lim", 2.22f64),
    ] {
        let sp = trajectdb::Span {
            trace_id: trajectdb::TraceId::new_random(),
            span_id: trajectdb::SpanId::new_random(),
            name: format!("lim_{model}"),
            model: model.into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000_000_000,
            cost_usd: cost,
            ..trajectdb::Span::default()
        };
        ingest_both(sdb, sp);
    }
    let lim1_sql =
        "SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model IN ('a_lim', 'z_lim') GROUP BY model ORDER BY model LIMIT 1";
    let rows_lim1 = assert_rows_parity(
        &coord,
        &single,
        lim1_sql,
        1e-9,
        "alias_total_limit_cuts_off_400_group",
    );
    assert_eq!(rows_lim1.len(), 1);
    assert_eq!(rows_lim1[0][0], JsonValue::String("a_lim".into()));
    assert!((rows_lim1[0][1].as_f64().unwrap() - 2.50).abs() < 1e-9);
    assert!((rows_lim1[0][2].as_f64().unwrap() - 1.25).abs() < 1e-9);

    let nolim_sql =
        "SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model IN ('a_lim', 'z_lim') GROUP BY model ORDER BY model";
    let (st_nolim, body_nolim) = run_sql_status(&coord, nolim_sql);
    assert_eq!(
        st_nolim, 400,
        "without LIMIT, the z_lim group must return 400, got {st_nolim}: {body_nolim}"
    );
    assert!(body_nolim.contains("'r'"), "400 must name `r`: {body_nolim}");

    for lim0_sql in [
        "SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model IN ('a_lim', 'z_lim') GROUP BY model ORDER BY model LIMIT 0",
        "SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model IN ('a_lim', 'z_lim') GROUP BY model LIMIT 0",
    ] {
        let (st_l0, body_l0) = run_sql_status(&coord, lim0_sql);
        assert_eq!(
            st_l0, 200,
            "LIMIT 0 must return 200 empty without failing on cut-off groups, got {st_l0}: {body_l0}"
        );
        let rows_l0 = extract_rows(&trajectdb::codec::json::parse(&body_l0).unwrap(), lim0_sql);
        assert!(rows_l0.is_empty(), "LIMIT 0 must return 0 rows: {rows_l0:?}");
    }

    // When ORDER BY reads the marked item (`r`), all groups must be resolved first -> 400.
    let ord_marked_sql =
        "SELECT model, sum(cost_usd) AS cost_usd, round(cost_usd, 2) AS r FROM spans WHERE model IN ('a_lim', 'z_lim') GROUP BY model ORDER BY r LIMIT 1";
    let (st_om, body_om) = run_sql_status(&coord, ord_marked_sql);
    assert_eq!(
        st_om, 400,
        "ORDER BY marked item must resolve all groups first and return 400, got {st_om}: {body_om}"
    );
    assert!(body_om.contains("'r'"), "400 must name `r`: {body_om}");

    // 12. Dictionary functions (`dictGet`, `dictHas`) are excluded from rule b so rules c and d
    //     decide rather than evaluating NULL / 0 on a coordinator without dictionaries.
    let create_dict_sql =
        "CREATE DICTIONARY alias_dict (key String, label String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())";
    let dict_rows_body =
        r#"{"rows":[{"key":"m1","label":"lbl_m1"},{"key":"m_dict_diff","label":"lbl_diff"}]}"#;
    for addr in [&a0, &a1, &a2, &single] {
        run_sql_ok(addr, create_dict_sql);
        let (st_dr, body_dr) =
            http_request(addr, "POST", "/api/v1/dictionaries/alias_dict/rows", dict_rows_body);
        assert!(
            (200..300).contains(&st_dr),
            "load alias_dict rows on {addr} failed ({st_dr}): {body_dr}"
        );
    }
    let dict_get_c_sql =
        "SELECT model, count(*) AS n, if(n > 5, dictGet('alias_dict', 'label', model), 'few') AS s FROM spans WHERE model = 'm1' GROUP BY model";
    let rows_dict_get_c = extract_rows(&run_sql_ok(&coord, dict_get_c_sql), "dict_get_rule_c");
    assert_eq!(
        rows_dict_get_c,
        vec![vec![
            JsonValue::String("m1".into()),
            JsonValue::Int(9),
            JsonValue::String("few".into()),
        ]],
        "dictGet must skip rule b and keep rule c `'few'`, never NULL"
    );

    let dict_has_c_sql =
        "SELECT model, count(*) AS n, if(n > 5, dictHas('alias_dict', model), -1) AS h FROM spans WHERE model = 'm1' GROUP BY model";
    let rows_dict_has_c = extract_rows(&run_sql_ok(&coord, dict_has_c_sql), "dict_has_rule_c");
    assert_eq!(
        rows_dict_has_c,
        vec![vec![
            JsonValue::String("m1".into()),
            JsonValue::Int(9),
            JsonValue::Int(-1),
        ]],
        "dictHas must skip rule b and keep rule c -1, never 0"
    );

    for (sdb, cnt) in [(&s0_db, 6u64), (&s1_db, 2u64)] {
        for i in 0..cnt {
            let sp = trajectdb::Span {
                trace_id: trajectdb::TraceId::new_random(),
                span_id: trajectdb::SpanId::new_random(),
                name: format!("dict_diff_{i}"),
                model: "m_dict_diff".into(),
                start_ns: base_ns,
                end_ns: base_ns + 1_000_000_000,
                ..trajectdb::Span::default()
            };
            ingest_both(sdb, sp);
        }
    }
    let (st_dg_d, body_dg_d) = run_sql_status(
        &coord,
        "SELECT model, count(*) AS n, if(n > 5, dictGet('alias_dict', 'label', model), 'few') AS s FROM spans WHERE model = 'm_dict_diff' GROUP BY model",
    );
    assert_eq!(
        st_dg_d, 400,
        "dictGet with differing shard values must return 400, got {st_dg_d}: {body_dg_d}"
    );
    assert!(body_dg_d.contains("'s'"), "400 must name `s`: {body_dg_d}");

    let (st_dh_d, body_dh_d) = run_sql_status(
        &coord,
        "SELECT model, count(*) AS n, if(n > 5, dictHas('alias_dict', model), -1) AS h FROM spans WHERE model = 'm_dict_diff' GROUP BY model",
    );
    assert_eq!(
        st_dh_d, 400,
        "dictHas with differing shard values must return 400, got {st_dh_d}: {body_dh_d}"
    );
    assert!(body_dh_d.contains("'h'"), "400 must name `h`: {body_dh_d}");

    // 13. `sumIf(CAST(x AS UInt64), ...)` without a match on `spans` resolves to integer `0`
    //     (not `0.0`) matching single server without sending DESCRIBE TABLE.
    let m_before_sumif = read_coordinator_scatter_queries_total(&coord);
    let rows_sumif_cast = assert_rows_parity(
        &coord,
        &single,
        "SELECT model, sumIf(CAST(input_tokens AS UInt64), model = 'no_match') AS z FROM spans WHERE model = 'm1' GROUP BY model",
        1e-9,
        "spans_sumif_cast_uint64_empty_zero",
    );
    let m_after_sumif = read_coordinator_scatter_queries_total(&coord);
    assert_eq!(
        rows_sumif_cast,
        vec![vec![JsonValue::String("m1".into()), JsonValue::Int(0)]],
        "sumIf(CAST(... AS UInt64), ...) without match on spans must return Int(0), not Float(0.0)"
    );
    assert_eq!(
        m_after_sumif - m_before_sumif,
        1,
        "sumIf on built-in spans must not send an extra DESCRIBE scatter query"
    );

    // Each trace has a short critical path even though the two durations sum to 40 ms.
    for (sdb, ms) in [(&s0_db, 15u64), (&s1_db, 25u64)] {
        ingest_both(
            sdb,
            trajectdb::Span {
                trace_id: trajectdb::TraceId::new_random(),
                span_id: trajectdb::SpanId::new_random(),
                name: "short_path".into(),
                user_id: "u_path".into(),
                start_ns: base_ns,
                end_ns: base_ns + ms * 1_000_000,
                ..trajectdb::Span::default()
            },
        );
    }
    let paths = assert_rows_parity(
        &coord,
        &single,
        "SELECT user_id, sum(critical_path_ms) AS critical_path_ms, if(critical_path_ms > 30, 'long', 'short') AS s FROM traces WHERE user_id = 'u_path' GROUP BY user_id",
        1e-9,
        "traces_critical_path_alias",
    );
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0][1].as_f64(), Some(40.0));
    assert_eq!(paths[0][2].as_str(), Some("short"));

    let cust_ddl = "CREATE TABLE cust (region String) ENGINE = MergeTree ORDER BY region";
    run_sql_ok(&coord, cust_ddl);
    run_sql_ok(&single, cust_ddl);
    for addr in [&a0, &a1, &a2] {
        let insert = "INSERT INTO cust VALUES ('eu'), ('eu'), ('eu')";
        run_sql_ok(addr, insert);
        run_sql_ok(&single, insert);
    }
    let cust_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT region AS g, count(*) AS n, if(n > 5, g, 'few') AS s FROM cust WHERE g != 'test' GROUP BY g",
        1e-9,
        "customer_where_alias",
    );
    assert_eq!(
        cust_rows,
        vec![vec![
            JsonValue::String("eu".into()),
            JsonValue::Int(9),
            JsonValue::String("eu".into()),
        ]]
    );

    for addr in [&a0, &a1, &a2, &single] {
        run_sql_ok(addr, "CREATE DATABASE analytics");
        run_sql_ok(
            addr,
            "CREATE TABLE analytics.traces (k String, tok UInt64) ENGINE = MergeTree ORDER BY k",
        );
    }
    run_sql_ok(&a0, "INSERT INTO analytics.traces VALUES ('x', 15)");
    run_sql_ok(&a1, "INSERT INTO analytics.traces VALUES ('x', 25)");
    run_sql_ok(
        &single,
        "INSERT INTO analytics.traces VALUES ('x', 15), ('x', 25)",
    );
    let analytics_sql =
        "SELECT k, sum(tok) AS total_tokens, if(total_tokens > 30, 'big', 'small') AS s FROM traces GROUP BY k";
    let analytics_body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(analytics_sql.into()).to_canonical_string()
    );
    let query_with_db = |addr: &str| {
        let (st, body) = http_request_with_headers(
            addr,
            "POST",
            "/api/v1/query",
            &[("X-ClickHouse-Database", "analytics")],
            &analytics_body,
        );
        assert_eq!(st, 200, "analytics query on {addr} failed ({st}): {body}");
        extract_rows(&json::parse(&body).unwrap(), analytics_sql)
    };
    let coord_analytics = query_with_db(&coord);
    let single_analytics = query_with_db(&single);
    assert_eq!(coord_analytics, single_analytics);
    assert_eq!(
        coord_analytics,
        vec![vec![
            JsonValue::String("x".into()),
            JsonValue::Int(40),
            JsonValue::String("big".into()),
        ]]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

