//! End-to-end verification of multi-shard coordinator clock and volatile function
//! handling across three shards against a single reference server.

use std::collections::BTreeSet;

use super::cluster_http_common::{http_request, make_temp_dir};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig, CoordinatorHandle,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::http::{spawn_server, ServerHandle};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const SEC_NS: u64 = 1_000_000_000;
const HOUR_NS: u64 = 3_600 * SEC_NS;

struct ClusterFixture {
    dir: std::path::PathBuf,
    reference: TrajectDb,
    ref_srv: Option<ServerHandle>,
    shard_dbs: Vec<TrajectDb>,
    shard_srvs: Vec<ServerHandle>,
    coord: Option<CoordinatorHandle>,
}

impl ClusterFixture {
    fn new(tag: &str) -> Self {
        let dir = make_temp_dir(tag);
        let reference = TrajectDb::open(DbConfig::new(dir.join("reference"))).unwrap();
        let ref_srv = spawn_server(reference.clone(), "127.0.0.1:0", 8).unwrap();
        let mut shard_dbs = Vec::with_capacity(3);
        let mut shard_srvs = Vec::with_capacity(3);
        let mut spec_parts = Vec::with_capacity(3);
        for sid in 0..3u32 {
            let db = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
            let srv = spawn_server(db.clone(), "127.0.0.1:0", 8).unwrap();
            spec_parts.push(format!("{sid}=http://{}", srv.addr));
            shard_dbs.push(db);
            shard_srvs.push(srv);
        }
        let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
        let coord =
            spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
        Self {
            dir,
            reference,
            ref_srv: Some(ref_srv),
            shard_dbs,
            shard_srvs,
            coord: Some(coord),
        }
    }

    fn ingest_span_and_score(&self, shard_idx: usize, span: Span, score_val: f64) {
        let tid_hex = span.trace_id.to_hex();
        let sid_hex = span.span_id.to_hex();
        self.shard_dbs[shard_idx].ingest_span(span.clone()).unwrap();
        self.reference.ingest_span(span).unwrap();
        let score_json = json::parse(&format!(
            r#"{{"trace_id":"{tid_hex}","score_id":"sc_{sid_hex}","name":"quality","version_ns":1,"value":{score_val}}}"#
        ))
        .unwrap();
        self.shard_dbs[shard_idx]
            .ingest_score_json_as_role(std::slice::from_ref(&score_json), None)
            .unwrap();
        self.reference
            .ingest_score_json_as_role(std::slice::from_ref(&score_json), None)
            .unwrap();
    }

    fn populate_three_shard_dataset(&self) {
        let now = now_unix_nanos();
        let recent = now.saturating_sub(600 * SEC_NS);
        let old = now.saturating_sub(3 * HOUR_NS);

        // Groups ("alpha", "beta", "gamma") live on ALL three shards so every group
        // requires cross-shard merging.
        // - "alpha": 2 spans/shard = 6 total (1 recent, 1 old per shard)
        // - "beta":  2 spans/shard = 6 total (all recent; same count as "alpha" for DISTINCT)
        // - "gamma": 3 spans/shard = 9 total (all old, latency > 1000ms)
        for shard in 0..3usize {
            let s_u = shard as u64;
            let entries: Vec<(&str, &str, u64, u64, u64, f64)> = vec![
                ("alpha", "chat", recent + s_u * 10 * SEC_NS, 100 + s_u * 40, 100 + s_u * 10, 0.10 + (shard as f64) * 0.05),
                ("alpha", "embed", old + s_u * 10 * SEC_NS, 120 + s_u * 40, 150 + s_u * 10, 0.20 + (shard as f64) * 0.05),
                ("beta", "chat", recent + (100 + s_u * 10) * SEC_NS, 300 + s_u * 100, 200 + s_u * 20, 0.30 + (shard as f64) * 0.05),
                ("beta", "embed", recent + (200 + s_u * 10) * SEC_NS, 350 + s_u * 100, 250 + s_u * 20, 0.40 + (shard as f64) * 0.05),
                ("gamma", "chat", old + (100 + s_u * 10) * SEC_NS, 1100 + s_u * 300, 500 + s_u * 30, 0.50 + (shard as f64) * 0.05),
                ("gamma", "embed", old + (200 + s_u * 10) * SEC_NS, 1200 + s_u * 300, 600 + s_u * 30, 0.60 + (shard as f64) * 0.05),
                ("gamma", "tool", old + (300 + s_u * 10) * SEC_NS, 1300 + s_u * 300, 700 + s_u * 30, 0.70 + (shard as f64) * 0.05),
            ];
            for (idx, (model, name, start_ns, lat_ms, in_tok, cost)) in entries.into_iter().enumerate() {
                let span = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: name.into(),
                    model: model.into(),
                    start_ns,
                    end_ns: start_ns + lat_ms * 1_000_000,
                    input_tokens: in_tok,
                    attributes: [("tokens".into(), JsonValue::Int(in_tok as i64))].into(),
                    output_tokens: 50 + (idx as u64) * 7,
                    cost_usd: cost,
                    ..Span::default()
                };
                self.ingest_span_and_score(shard, span, 0.5 + (idx as f64) * 0.1);
            }
        }
    }

    fn coord_addr(&self) -> &str {
        &self.coord.as_ref().unwrap().addr
    }

    fn ref_addr(&self) -> &str {
        &self.ref_srv.as_ref().unwrap().addr
    }
}

impl Drop for ClusterFixture {
    fn drop(&mut self) {
        if let Some(c) = self.coord.take() {
            c.stop();
        }
        if let Some(r) = self.ref_srv.take() {
            r.stop();
        }
        for srv in self.shard_srvs.drain(..) {
            srv.stop();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn query_http(addr: &str, sql: &str) -> (u16, Vec<String>, Vec<Vec<JsonValue>>, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let mut last = (0u16, String::new());
    for attempt in 0..8 {
        let (status, resp) = http_request(addr, "POST", "/api/v1/query", &body);
        if status == 503 && attempt < 7 {
            std::thread::sleep(std::time::Duration::from_millis(50 * (attempt + 1)));
            last = (status, resp);
            continue;
        }
        last = (status, resp);
        break;
    }
    let (status, resp) = last;
    if status != 200 {
        return (status, Vec::new(), Vec::new(), resp);
    }
    let v = json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}) for `{sql}`: {resp}"));
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("no columns for `{sql}`: {resp}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows: Vec<Vec<JsonValue>> = v
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("no rows for `{sql}`: {resp}"))
        .iter()
        .map(|row| match row {
            JsonValue::Array(cells) => cells.clone(),
            JsonValue::Object(m) => cols
                .iter()
                .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect(),
            other => vec![other.clone()],
        })
        .collect();
    (status, cols, rows, resp)
}

fn query_ok(addr: &str, sql: &str) -> (Vec<String>, Vec<Vec<JsonValue>>) {
    let (st, cols, rows, raw) = query_http(addr, sql);
    assert_eq!(st, 200, "`{sql}` failed with HTTP {st}: {raw}");
    (cols, rows)
}

fn json_approx_eq(a: &JsonValue, b: &JsonValue, rel_tol: f64) -> bool {
    match (a, b) {
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_approx_eq(x, y, rel_tol))
        }
        (JsonValue::Float(x), JsonValue::Float(y)) => {
            let diff = (x - y).abs();
            let scale = x.abs().max(y.abs()).max(1.0);
            diff <= scale * rel_tol + 1e-6
        }
        (JsonValue::Int(x), JsonValue::Float(y)) | (JsonValue::Float(y), JsonValue::Int(x)) => {
            let x = *x as f64;
            let diff = (x - y).abs();
            let scale = x.abs().max(y.abs()).max(1.0);
            diff <= scale * rel_tol + 1e-6
        }
        (JsonValue::Int(x), JsonValue::Int(y)) if rel_tol > 0.0 => {
            let diff = (*x as f64 - *y as f64).abs();
            let scale = (*x as f64).abs().max((*y as f64).abs()).max(1.0);
            diff <= scale * rel_tol + 1.0
        }
        _ => a == b,
    }
}

fn sort_key(row: &[JsonValue], skip_col: Option<usize>) -> Vec<String> {
    row.iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != skip_col)
        .map(|(_, v)| v.to_canonical_string())
        .collect()
}

/// Compare 3-shard coordinator vs 1-server reference where `clock_col` holds a clock
/// expression:
/// - Column names match exactly.
/// - Row count matches exactly.
/// - Every row in the cluster response carries the exact same clock value.
/// - The clock value is close to the single server clock value.
/// - All other columns match the single server (with optional `rel_tol` for sketches).
fn assert_clock_query_matches(
    fx: &ClusterFixture,
    sql: &str,
    clock_col: usize,
    ordered: bool,
    rel_tol: f64,
    clock_tol_ns: i64,
) {
    let (c_cols, mut c_rows) = query_ok(fx.coord_addr(), sql);
    let (r_cols, mut r_rows) = query_ok(fx.ref_addr(), sql);
    assert_eq!(c_cols, r_cols, "column names differ for `{sql}`");
    assert_eq!(
        c_rows.len(),
        r_rows.len(),
        "row count differs for `{sql}`: coord={c_rows:?} ref={r_rows:?}"
    );
    assert!(!c_rows.is_empty(), "expected non-empty rows for `{sql}`");

    // Every row in the cluster answer must carry the exact same clock value.
    let distinct_clocks: BTreeSet<String> = c_rows
        .iter()
        .map(|r| r[clock_col].to_canonical_string())
        .collect();
    assert_eq!(
        distinct_clocks.len(),
        1,
        "cluster returned multiple clock values for `{sql}`: {distinct_clocks:?} in {c_rows:?}"
    );
    assert!(
        !matches!(c_rows[0][clock_col], JsonValue::Null),
        "cluster returned NULL clock for `{sql}`"
    );

    if !ordered {
        c_rows.sort_by_key(|r| sort_key(r, Some(clock_col)));
        r_rows.sort_by_key(|r| sort_key(r, Some(clock_col)));
    }

    for (ri, (cr, rr)) in c_rows.iter().zip(r_rows.iter()).enumerate() {
        for ci in 0..cr.len() {
            if ci == clock_col {
                match (&cr[ci], &rr[ci]) {
                    (JsonValue::Int(cv), JsonValue::Int(rv)) => {
                        let diff = (cv - rv).abs();
                        assert!(
                            diff <= clock_tol_ns,
                            "clock drift too large for `{sql}` row {ri}: coord={cv} ref={rv} diff={diff}"
                        );
                    }
                    (JsonValue::String(cs), JsonValue::String(rs)) => {
                        assert!(
                            !cs.is_empty() && !rs.is_empty(),
                            "empty clock string for `{sql}`: coord={cs:?} ref={rs:?}"
                        );
                    }
                    (a, b) => panic!("clock type mismatch for `{sql}`: coord={a:?} ref={b:?}"),
                }
            } else {
                assert!(
                    json_approx_eq(&cr[ci], &rr[ci], rel_tol),
                    "col {ci} ({}) mismatch for `{sql}` row {ri}: coord={:?} ref={:?}",
                    c_cols[ci],
                    cr[ci],
                    rr[ci]
                );
            }
        }
    }
}

/// Compare 3-shard coordinator vs 1-server reference where `diff_col` holds a clock-derived
/// per-group value such as `now() - max(start_ns)`:
/// - Column names, row count, and all other columns match the single server.
/// - Each row's clock-derived value matches the single server within `clock_tol_ns`.
/// - All rows share the exact same clock delta `(coord_val - ref_val)`, proving every group
///   evaluated against one single coordinator clock reading.
fn assert_clock_diff_query_matches(
    fx: &ClusterFixture,
    sql: &str,
    diff_col: usize,
    clock_tol_ns: i64,
) {
    let (c_cols, mut c_rows) = query_ok(fx.coord_addr(), sql);
    let (r_cols, mut r_rows) = query_ok(fx.ref_addr(), sql);
    assert_eq!(c_cols, r_cols, "column names differ for `{sql}`");
    assert_eq!(
        c_rows.len(),
        r_rows.len(),
        "row count differs for `{sql}`: coord={c_rows:?} ref={r_rows:?}"
    );
    assert!(!c_rows.is_empty(), "expected non-empty rows for `{sql}`");
    c_rows.sort_by_key(|r| sort_key(r, Some(diff_col)));
    r_rows.sort_by_key(|r| sort_key(r, Some(diff_col)));

    let mut deltas: BTreeSet<i64> = BTreeSet::new();
    for (ri, (cr, rr)) in c_rows.iter().zip(r_rows.iter()).enumerate() {
        for ci in 0..cr.len() {
            if ci == diff_col {
                let cv = cr[ci]
                    .as_i64()
                    .unwrap_or_else(|| panic!("expected int diff for `{sql}`: {:?}", cr[ci]));
                let rv = rr[ci]
                    .as_i64()
                    .unwrap_or_else(|| panic!("expected int ref diff for `{sql}`: {:?}", rr[ci]));
                let delta = cv - rv;
                assert!(
                    delta.abs() <= clock_tol_ns,
                    "clock diff drift too large for `{sql}` row {ri}: coord={cv} ref={rv} delta={delta}"
                );
                deltas.insert(delta);
            } else {
                assert_eq!(
                    cr[ci], rr[ci],
                    "col {ci} mismatch for `{sql}` row {ri}: coord={:?} ref={:?}",
                    cr[ci], rr[ci]
                );
            }
        }
    }
    assert_eq!(
        deltas.len(),
        1,
        "groups used different clock readings for `{sql}`: deltas={deltas:?}"
    );
}

/// Compare 3-shard coordinator vs 1-server reference where `volatile_col` holds a volatile
/// non-clock expression (`generateUUIDv4()`, `concat(model, generateUUIDv4())`).
fn assert_volatile_query_matches(
    fx: &ClusterFixture,
    sql: &str,
    volatile_col: usize,
    rel_tol: f64,
    expected_prefix_col: Option<usize>,
) {
    let (c_cols, mut c_rows) = query_ok(fx.coord_addr(), sql);
    let (r_cols, mut r_rows) = query_ok(fx.ref_addr(), sql);
    assert_eq!(c_cols, r_cols, "column names differ for `{sql}`");
    assert_eq!(
        c_rows.len(),
        r_rows.len(),
        "row count differs for `{sql}`: coord={c_rows:?} ref={r_rows:?}"
    );
    c_rows.sort_by_key(|r| sort_key(r, Some(volatile_col)));
    r_rows.sort_by_key(|r| sort_key(r, Some(volatile_col)));
    for (ri, (cr, rr)) in c_rows.iter().zip(r_rows.iter()).enumerate() {
        for ci in 0..cr.len() {
            if ci == volatile_col {
                let s = cr[ci].as_str().unwrap_or_else(|| {
                    panic!("expected string volatile val for `{sql}`: {:?}", cr[ci])
                });
                assert!(
                    s.len() >= 36,
                    "expected UUID-bearing string for `{sql}`, got {s:?}"
                );
                if let Some(pcol) = expected_prefix_col {
                    let prefix = cr[pcol].as_str().unwrap();
                    assert!(
                        s.starts_with(prefix),
                        "volatile value {s:?} does not start with group key {prefix:?} for `{sql}`"
                    );
                }
            } else {
                assert!(
                    json_approx_eq(&cr[ci], &rr[ci], rel_tol),
                    "col {ci} mismatch for `{sql}` row {ri}: coord={:?} ref={:?}",
                    cr[ci],
                    rr[ci]
                );
            }
        }
    }
}

#[test]
fn coordinator_simple_merge_clock_and_volatile_matches_single_server() {
    let fx = ClusterFixture::new("tdb_clock_simple");
    fx.populate_three_shard_dataset();
    let tol = 30 * (SEC_NS as i64);

    // Base grouped count(*) + now()
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, now() AS ts FROM spans GROUP BY model",
        2,
        false,
        0.0,
        tol,
    );
    // ORDER BY n DESC LIMIT 2
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, now() AS ts FROM spans GROUP BY model ORDER BY n DESC, model ASC LIMIT 2",
        2,
        true,
        0.0,
        tol,
    );
    // LIMIT 1 BY
    assert_clock_query_matches(
        &fx,
        "SELECT model, name, count(*) AS n, now() AS ts FROM spans GROUP BY model, name ORDER BY model ASC, n DESC, name ASC LIMIT 1 BY model",
        3,
        true,
        0.0,
        tol,
    );
    // DISTINCT (both with model and collapsing equal-count groups)
    assert_clock_query_matches(
        &fx,
        "SELECT DISTINCT model, count(*) AS n, now() AS ts FROM spans GROUP BY model",
        2,
        false,
        0.0,
        tol,
    );
    assert_clock_query_matches(
        &fx,
        "SELECT DISTINCT count(*) AS n, now() AS ts FROM spans GROUP BY model",
        1,
        false,
        0.0,
        tol,
    );
    // Lambda item
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, arrayMap(x -> x + 1, [1, 2]) AS arr, now() AS ts FROM spans GROUP BY model",
        3,
        false,
        0.0,
        tol,
    );
    // Quoted alias
    assert_clock_query_matches(
        &fx,
        r#"SELECT model, count(*) AS "row count", now() AS "clock ts" FROM spans GROUP BY model"#,
        2,
        false,
        0.0,
        tol,
    );
    // Comment in front of GROUP BY
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, now() AS ts\nFROM spans -- comment\nGROUP BY model",
        2,
        false,
        0.0,
        tol,
    );
    // Join of spans and scores with ORDER BY model LIMIT 2
    assert_clock_query_matches(
        &fx,
        "SELECT s.model AS model, count(*) AS n, now() AS ts FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id GROUP BY s.model ORDER BY model LIMIT 2",
        2,
        true,
        0.0,
        tol,
    );

    // Clock & volatile function variants with count(*)
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, today() AS d FROM spans GROUP BY model",
        2,
        false,
        0.0,
        24 * (HOUR_NS as i64),
    );
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, now64(3) AS ts FROM spans GROUP BY model",
        2,
        false,
        0.0,
        tol,
    );
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, toStartOfHour(now()) AS h FROM spans GROUP BY model",
        2,
        false,
        0.0,
        HOUR_NS as i64,
    );
    assert_clock_query_matches(
        &fx,
        "SELECT model, count(*) AS n, CAST('now' AS DateTime) AS ts FROM spans GROUP BY model",
        2,
        false,
        0.0,
        tol,
    );
    assert_volatile_query_matches(
        &fx,
        "SELECT model, count(*) AS n, generateUUIDv4() AS u FROM spans GROUP BY model",
        2,
        0.0,
        None,
    );
    assert_volatile_query_matches(
        &fx,
        "SELECT model, count(*) AS n, concat(model, generateUUIDv4()) AS tag FROM spans GROUP BY model",
        2,
        0.0,
        Some(0),
    );

    // Non-aggregate volatile query keeps every row; GROUP BY generateUUIDv4() keeps per-row groups.
    let (_, c_uuid_rows) = query_ok(fx.coord_addr(), "SELECT generateUUIDv4() AS u FROM spans");
    let (_, r_uuid_rows) = query_ok(fx.ref_addr(), "SELECT generateUUIDv4() AS u FROM spans");
    assert_eq!(
        c_uuid_rows.len(),
        r_uuid_rows.len(),
        "generateUUIDv4() without agg must keep every row"
    );
    assert_eq!(c_uuid_rows.len(), 21);

    let (_, c_gb_uuid_rows) = query_ok(
        fx.coord_addr(),
        "SELECT generateUUIDv4() AS u, count(*) AS n FROM spans GROUP BY u",
    );
    let (_, r_gb_uuid_rows) = query_ok(
        fx.ref_addr(),
        "SELECT generateUUIDv4() AS u, count(*) AS n FROM spans GROUP BY u",
    );
    assert_eq!(
        c_gb_uuid_rows.len(),
        r_gb_uuid_rows.len(),
        "GROUP BY generateUUIDv4() must not collapse distinct rows"
    );

    // GROUP BY toStartOfDay(now()) by alias, by position, and by expression
    for gb in ["day", "1", "toStartOfDay(now())"] {
        let sql =
            format!("SELECT toStartOfDay(now()) AS day, count(*) AS n FROM spans GROUP BY {gb}");
        assert_clock_query_matches(&fx, &sql, 0, false, 0.0, 24 * (HOUR_NS as i64));
    }

    // Ungrouped scalar count(*), now() (with and without alias)
    assert_clock_query_matches(
        &fx,
        "SELECT count(*) AS n, now() AS ts FROM spans",
        1,
        false,
        0.0,
        tol,
    );
    let (c_cols, c_rows) = query_ok(fx.coord_addr(), "SELECT count(*), now() FROM spans");
    let (r_cols, r_rows) = query_ok(fx.ref_addr(), "SELECT count(*), now() FROM spans");
    assert_eq!(c_cols.len(), 2);
    assert_eq!(c_cols[0], r_cols[0]);
    assert_eq!(c_rows.len(), 1);
    assert_eq!(c_rows[0][0], r_rows[0][0]);
    let c_now = c_rows[0][1].as_i64().expect("non-null clock for count(*), now()");
    let r_now = r_rows[0][1].as_i64().expect("ref clock");
    assert!((c_now - r_now).abs() <= tol, "clock drift for count(*), now()");

    // Preserved 400 refusals
    for refused in [
        "SELECT count(*), now(), model FROM spans",
        "SELECT max(start_ns) AS l, now() - l, now() FROM spans",
        "SELECT model, count(*) AS n FROM spans GROUP BY model HAVING max(start_ns) < now()",
    ] {
        let (st, _, _, raw) = query_http(fx.coord_addr(), refused);
        assert_eq!(st, 400, "expected 400 for `{refused}`, got {st}: {raw}");
    }
}

#[test]
fn coordinator_split_plan_clock_and_volatile_matches_single_server() {
    let fx = ClusterFixture::new("tdb_clock_split");
    fx.populate_three_shard_dataset();
    let tol = 30 * (SEC_NS as i64);

    // Same matrix with avg, uniq, and quantiles
    let split_metrics = [
        ("avg(latency_ms)", "avg(s.latency_ms)", "a", 1e-6),
        ("uniq(trace_id)", "uniq(s.trace_id)", "u", 0.05),
        (
            "quantiles(0.5, 0.9)(latency_ms)",
            "quantiles(0.5, 0.9)(s.latency_ms)",
            "q",
            0.10,
        ),
    ];

    for (metric, join_metric, alias, rel_tol) in split_metrics {
        let base_sql =
            format!("SELECT model, {metric} AS {alias}, now() AS ts FROM spans GROUP BY model");
        assert_clock_query_matches(&fx, &base_sql, 2, false, rel_tol, tol);

        let top2_sql = format!(
            "SELECT model, {metric} AS {alias}, now() AS ts FROM spans GROUP BY model ORDER BY model DESC LIMIT 2"
        );
        assert_clock_query_matches(&fx, &top2_sql, 2, true, rel_tol, tol);

        let limit_by_sql = format!(
            "SELECT model, name, {metric} AS {alias}, now() AS ts FROM spans GROUP BY model, name ORDER BY model ASC, name ASC LIMIT 1 BY model"
        );
        assert_clock_query_matches(&fx, &limit_by_sql, 3, true, rel_tol, tol);

        let distinct_sql = format!(
            "SELECT DISTINCT model, {metric} AS {alias}, now() AS ts FROM spans GROUP BY model"
        );
        assert_clock_query_matches(&fx, &distinct_sql, 2, false, rel_tol, tol);

        let quoted_sql = format!(
            r#"SELECT model, {metric} AS "metric val", now() AS "clock ts" FROM spans GROUP BY model"#
        );
        assert_clock_query_matches(&fx, &quoted_sql, 2, false, rel_tol, tol);

        let join_sql = format!(
            "SELECT s.model AS model, {join_metric} AS {alias}, now() AS ts FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id GROUP BY s.model ORDER BY model LIMIT 2"
        );
        assert_clock_query_matches(&fx, &join_sql, 2, true, rel_tol, tol);

        // Clock & volatile variants under split plan
        for (expr, ctol) in [
            ("today() AS d", 24 * (HOUR_NS as i64)),
            ("now64(3) AS ts", tol),
            ("toStartOfHour(now()) AS h", HOUR_NS as i64),
            ("CAST('now' AS DateTime) AS ts", tol),
        ] {
            let sql =
                format!("SELECT model, {metric} AS {alias}, {expr} FROM spans GROUP BY model");
            assert_clock_query_matches(&fx, &sql, 2, false, rel_tol, ctol);
        }
        let uuid_sql = format!(
            "SELECT model, {metric} AS {alias}, generateUUIDv4() AS u FROM spans GROUP BY model"
        );
        assert_volatile_query_matches(&fx, &uuid_sql, 2, rel_tol, None);

        let concat_uuid_sql = format!(
            "SELECT model, {metric} AS {alias}, concat(model, generateUUIDv4()) AS tag FROM spans GROUP BY model"
        );
        assert_volatile_query_matches(&fx, &concat_uuid_sql, 2, rel_tol, Some(0));
    }

    // GROUP BY toStartOfDay(now()) by alias, position, and expression under split plan
    for gb in ["day", "1", "toStartOfDay(now())"] {
        let sql = format!(
            "SELECT toStartOfDay(now()) AS day, avg(latency_ms) AS a FROM spans GROUP BY {gb}"
        );
        assert_clock_query_matches(&fx, &sql, 0, false, 1e-6, 24 * (HOUR_NS as i64));
    }

    // Post-aggregate expressions reading the plan clock: now() - max(start_ns) and if(...)
    assert_clock_diff_query_matches(
        &fx,
        "SELECT now() - max(start_ns) AS lag FROM spans",
        0,
        tol,
    );
    assert_clock_diff_query_matches(
        &fx,
        "SELECT model, now() - max(start_ns) AS lag FROM spans GROUP BY model",
        1,
        tol,
    );
    // Same query combining projected now() with PostExpr now() - max(start_ns) shares one nanosecond clock
    let (_, combo_rows) = query_ok(
        fx.coord_addr(),
        "SELECT model, now() AS ts, max(start_ns) AS m, now() - max(start_ns) AS lag FROM spans GROUP BY model ORDER BY model",
    );
    assert_eq!(combo_rows.len(), 3);
    let ts0 = combo_rows[0][1].as_i64().unwrap();
    for row in &combo_rows {
        assert_eq!(row[1].as_i64().unwrap(), ts0, "all rows share plan clock: {combo_rows:?}");
        assert_eq!(
            ts0 - row[2].as_i64().unwrap(),
            row[3].as_i64().unwrap(),
            "PostExpr now() must equal folded plan clock: {row:?}"
        );
    }
    for sql in [
        "SELECT if(now() - max(start_ns) > 0, 'stale', 'ok') AS st FROM spans",
        "SELECT model, if(now() - max(start_ns) > 0, 'stale', 'ok') AS st FROM spans GROUP BY model ORDER BY model",
    ] {
        let (cc, cr) = query_ok(fx.coord_addr(), sql);
        let (rc, rr) = query_ok(fx.ref_addr(), sql);
        assert_eq!(cc, rc, "cols for `{sql}`");
        assert_eq!(cr, rr, "rows for `{sql}`");
    }

    // Additional clock functions in PostExpr
    assert_clock_diff_query_matches(
        &fx,
        "SELECT model, now64(3) - max(start_ns) AS lag FROM spans GROUP BY model",
        1,
        tol,
    );
    for expr in ["today() - max(start_ns)", "yesterday() - max(start_ns)"] {
        let sql = format!("SELECT model, {expr} AS lag FROM spans GROUP BY model");
        assert_clock_diff_query_matches(&fx, &sql, 1, 24 * (HOUR_NS as i64));
    }

    // countIf(..now()..) in SELECT and HAVING: never folded inside aggregate arguments, no 0 row
    for sql in [
        "SELECT model, countIf(start_ns > now() - INTERVAL 1 HOUR) AS recent FROM spans GROUP BY model HAVING countIf(start_ns > now() - INTERVAL 1 HOUR) > 0 ORDER BY model",
        "SELECT model, countIf(start_ns > now() - INTERVAL 1 HOUR) AS recent FROM spans WHERE start_ns > now() - INTERVAL 1 HOUR GROUP BY model ORDER BY model",
    ] {
        let (cc, cr) = query_ok(fx.coord_addr(), sql);
        let (rc, rr) = query_ok(fx.ref_addr(), sql);
        assert_eq!(cc, rc, "cols for `{sql}`");
        assert_eq!(cr, rr, "rows for `{sql}`");
        assert_eq!(
            cr.len(),
            2,
            "expected only alpha & beta (no 0 row for gamma): {cr:?}"
        );
        for row in &cr {
            assert!(
                row[1].as_i64().unwrap_or(0) > 0,
                "found 0 row for `{sql}`: {row:?}"
            );
        }
    }
}

#[test]
fn coordinator_single_populated_shard_avg_now_matches_single_server() {
    let fx = ClusterFixture::new("tdb_clock_one_shard");
    let now = now_unix_nanos();
    let tol = 30 * (SEC_NS as i64);

    // Populate ONLY shard 0; shards 1 and 2 remain completely empty.
    for (i, lat_ms) in [100u64, 200, 300].into_iter().enumerate() {
        let span = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "only_s0".into(),
            model: "alpha".into(),
            start_ns: now.saturating_sub((i as u64 + 10) * SEC_NS),
            end_ns: now.saturating_sub((i as u64 + 10) * SEC_NS) + lat_ms * 1_000_000,
            ..Span::default()
        };
        fx.shard_dbs[0].ingest_span(span.clone()).unwrap();
        fx.reference.ingest_span(span).unwrap();
    }

    assert_clock_query_matches(
        &fx,
        "SELECT avg(latency_ms) AS a, now() AS ts FROM spans",
        1,
        false,
        1e-6,
        tol,
    );
    assert_clock_query_matches(
        &fx,
        "SELECT count(*) AS n, now() AS ts FROM spans",
        1,
        false,
        0.0,
        tol,
    );
}

fn spawn_describe_override_proxy(
    upstream_addr: String,
    override_status: u16,
    override_body: String,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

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
fn coordinator_custom_table_clock_comparison_matches_single_server_and_keeps_null_when_untyped() {
    let fx = ClusterFixture::new("tdb_clock_custom");
    let ddl = "CREATE TABLE custom_events (        grp String,         ts DateTime,         n Int64,         ts1 DateTime64(1),         ts2 DateTime64(2),         ts4 DateTime64(4),         ts5 DateTime64(5)    ) ENGINE = MergeTree ORDER BY grp";
    fx.reference.query(ddl).unwrap();
    for db in &fx.shard_dbs {
        db.query(ddl).unwrap();
    }
    let now_sec = (now_unix_nanos() / SEC_NS) as i64;
    let today_sec = (now_sec / 86_400) * 86_400;
    // Group "a" is recent (60s ago -> 'ok'), group "b" is 2 days old (-> 'stale'),
    // group "mid" sits at today's UTC midnight so CASE max(ts) WHEN today() matches positively.
    for shard in 0..3usize {
        for (grp, ts_val) in [
            ("a", now_sec - 60 - (shard as i64) * 10),
            ("b", now_sec - 2 * 86_400 - (shard as i64) * 10),
            ("mid", today_sec),
        ] {
            let ins = format!(
                "INSERT INTO custom_events (grp, ts, n, ts1, ts2, ts4, ts5) VALUES                  ('{grp}', {ts_val}, {ts_val}, {}, {}, {}, {})",
                ts_val * 10,
                ts_val * 100,
                ts_val * 10_000,
                ts_val * 100_000
            );
            fx.shard_dbs[shard].query(&ins).unwrap();
            fx.reference.query(&ins).unwrap();
        }
    }

    // 1. Declared DateTime column comparisons against plan clock match single-server results.
    let stale_sql = "SELECT grp, if(max(ts) < now() - INTERVAL 1 DAY, 'stale', 'ok') AS st FROM custom_events GROUP BY grp ORDER BY grp";
    let (_, c_stale) = query_ok(fx.coord_addr(), stale_sql);
    let (_, r_stale) = query_ok(fx.ref_addr(), stale_sql);
    assert_eq!(c_stale, r_stale, "stale check must match single server");
    assert_eq!(
        c_stale,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::String("ok".into())],
            vec![JsonValue::String("b".into()), JsonValue::String("stale".into())],
            vec![JsonValue::String("mid".into()), JsonValue::String("ok".into())],
        ]
    );

    for cmp_sql in [
        "SELECT grp, max(ts) = now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, max(ts) <> now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, max(ts) < now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, max(ts) <= now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, max(ts) > now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, max(ts) >= now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, max(ts) BETWEEN now() - INTERVAL 1 DAY AND now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, CASE max(ts) WHEN now() THEN 'eq' ELSE 'ne' END AS c FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, CASE max(ts) WHEN today() THEN 'eq' ELSE 'ne' END AS c FROM custom_events GROUP BY grp ORDER BY grp",
    ] {
        let (_, c_rows) = query_ok(fx.coord_addr(), cmp_sql);
        let (_, r_rows) = query_ok(fx.ref_addr(), cmp_sql);
        assert_eq!(c_rows, r_rows, "clock comparison mismatch for `{cmp_sql}`");
    }
    let (_, today_case) = query_ok(
        fx.coord_addr(),
        "SELECT grp, CASE max(ts) WHEN today() THEN 'eq' ELSE 'ne' END AS c FROM custom_events GROUP BY grp ORDER BY grp",
    );
    assert_eq!(
        today_case[2],
        vec![JsonValue::String("mid".into()), JsonValue::String("eq".into())],
        "CASE max(ts) WHEN today() must match midnight row positively"
    );

    // 2. When the declared-type comparison gives no answer (unknown/non-temporal type Int64,
    //    unsupported DateTime64(1, 2, 4, 5), or derived table), the clock stays NULL.
    for col in ["n", "ts1", "ts2", "ts4", "ts5"] {
        let null_stale = format!(
            "SELECT grp, if(max({col}) < now() - INTERVAL 1 DAY, 'stale', 'ok') AS st FROM custom_events GROUP BY grp ORDER BY grp"
        );
        let (_, rows) = query_ok(fx.coord_addr(), &null_stale);
        for row in &rows {
            assert_eq!(
                row[1],
                JsonValue::String("ok".into()),
                "clock must stay NULL for `{null_stale}`: {row:?}"
            );
        }
        for cmp_sql in [
            format!("SELECT grp, max({col}) < now() AS r FROM custom_events GROUP BY grp ORDER BY grp"),
            format!("SELECT grp, max({col}) BETWEEN now() - INTERVAL 1 DAY AND now() AS r FROM custom_events GROUP BY grp ORDER BY grp"),
        ] {
            let (_, cmp_rows) = query_ok(fx.coord_addr(), &cmp_sql);
            for row in &cmp_rows {
                assert_eq!(row[1], JsonValue::Null, "expected NULL for `{cmp_sql}`: {row:?}");
            }
        }
        let case_sql = format!(
            "SELECT grp, CASE max({col}) WHEN today() THEN 'eq' ELSE 'ne' END AS c FROM custom_events GROUP BY grp ORDER BY grp"
        );
        let (_, case_rows) = query_ok(fx.coord_addr(), &case_sql);
        for row in &case_rows {
            assert_eq!(
                row[1],
                JsonValue::String("ne".into()),
                "CASE with clock must stay NULL for `{case_sql}`: {row:?}"
            );
        }
    }

    // Derived table outer clock stays rejected with 400 (unchanged from baseline).
    let derived_sql = "SELECT grp, max(ts) < now() AS r FROM (SELECT grp, ts FROM custom_events) sub GROUP BY grp ORDER BY grp";
    let (der_st, _, _, der_raw) = query_http(fx.coord_addr(), derived_sql);
    assert_eq!(
        der_st, 400,
        "derived table outer clock must stay 400 as in baseline, got {der_st}: {der_raw}"
    );

    // 3. DESCRIBE refused (400 / 403) or empty keeps clock NULL on customer table.
    for (status, body, label) in [
        (400u16, r#"{"error":"describe refused"}"#, "describe_400"),
        (403u16, r#"{"error":"forbidden"}"#, "describe_403"),
        (200u16, r#"{"columns":["name","type"],"rows":[]}"#, "describe_empty"),
    ] {
        let mut proxies = Vec::new();
        let mut spec_parts = Vec::new();
        for (sid, srv) in fx.shard_srvs.iter().enumerate() {
            let (paddr, stop) =
                spawn_describe_override_proxy(srv.addr.clone(), status, body.to_string());
            spec_parts.push(format!("{sid}=http://{paddr}"));
            proxies.push(stop);
        }
        let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
        let proxy_coord =
            spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
        let (_, p_stale) = query_ok(&proxy_coord.addr, stale_sql);
        for row in &p_stale {
            assert_eq!(
                row[1],
                JsonValue::String("ok".into()),
                "{label}: clock must stay NULL when DESCRIBE is unavailable: {row:?}"
            );
        }
        let (_, p_lt) = query_ok(
            &proxy_coord.addr,
            "SELECT grp, max(ts) < now() AS r FROM custom_events GROUP BY grp ORDER BY grp",
        );
        for row in &p_lt {
            assert_eq!(
                row[1],
                JsonValue::Null,
                "{label}: expected NULL when DESCRIBE is unavailable: {row:?}"
            );
        }
        proxy_coord.stop();
        for s in proxies {
            s.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // 4. Subtraction, coalesce, and if (outside comparison) still evaluate the plan clock.
    for ok_sql in [
        "SELECT grp, now() - max(ts) AS d FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, coalesce(NULL, now() + count(*) * 0) AS c FROM custom_events GROUP BY grp ORDER BY grp",
        "SELECT grp, if(count(*) > 0, now(), 0) AS t FROM custom_events GROUP BY grp ORDER BY grp",
    ] {
        let (_, rows) = query_ok(fx.coord_addr(), ok_sql);
        assert_eq!(rows.len(), 3, "rows for `{ok_sql}`");
        for row in &rows {
            assert!(
                row[1].as_i64().is_some_and(|v| v > 0),
                "expected positive clock value for `{ok_sql}`: {row:?}"
            );
        }
    }
}

#[test]
fn coordinator_aggregate_alias_queries_preserve_baseline_behavior() {
    let fx = ClusterFixture::new("tdb_clock_aliases");
    fx.populate_three_shard_dataset();

    // Ungrouped queries referencing an aggregate alias stay 400.
    for refused in [
        "SELECT max(start_ns) AS last_ns, now() - last_ns AS lag_ns FROM spans",
        "SELECT sum(cost_usd) AS c, count(*) AS n, c / n AS avg_cost FROM spans",
    ] {
        let (st, _, _, raw) = query_http(fx.coord_addr(), refused);
        assert_eq!(st, 400, "expected baseline 400 for `{refused}`, got {st}: {raw}");
    }

    // Queries that matched the single server at baseline continue to match the single server.
    for exact_sql in [
        "SELECT CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END AS bucket, sum(latency_ms) AS latency_ms FROM spans GROUP BY CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END ORDER BY bucket",
        "SELECT CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END AS bucket, sum(latency_ms) AS latency_ms FROM spans GROUP BY bucket ORDER BY bucket",
        "SELECT CASE WHEN latency_ms > 1000 THEN 'slow' ELSE 'fast' END AS bucket, sum(latency_ms) AS latency_ms FROM spans GROUP BY 1 ORDER BY bucket",
        "SELECT toStartOfHour(start_ns) AS hour, min(start_ns) AS start_ns, count(*) AS n FROM spans GROUP BY hour ORDER BY hour",
        "SELECT trace_id, min(start_ns) AS t0, max(end_ns) AS t1, dateDiff('second', t0, t1) AS secs FROM spans GROUP BY trace_id ORDER BY t0 DESC LIMIT 20",
        "SELECT trace_id, avg(latency_ms) AS a, a / 1000 AS secs FROM spans GROUP BY trace_id ORDER BY trace_id LIMIT 5",
        "SELECT toStartOfHour(start_ns) AS hour, min(start_ns) AS start_ns, toHour(start_ns) AS h FROM spans GROUP BY hour ORDER BY hour",
        "SELECT toString(trace_id) AS trace_id, count(*) AS n FROM spans GROUP BY trace_id ORDER BY trace_id LIMIT 20",
    ] {
        let (cc, cr) = query_ok(fx.coord_addr(), exact_sql);
        let (rc, rr) = query_ok(fx.ref_addr(), exact_sql);
        assert_eq!(cc, rc, "cols differ for `{exact_sql}`");
        assert_eq!(cr, rr, "rows differ for `{exact_sql}`");
    }

    // Grouped simple-merge queries referencing an aggregate alias now match the single server.
    let merged_alias_queries = [
        (
            "SELECT model, sum(prompt_tokens) AS prompt_tokens, round(prompt_tokens / 1000, 1) AS k FROM spans GROUP BY model ORDER BY model",
            vec!["model", "prompt_tokens", "k"],
            3usize,
        ),
        (
            "SELECT model, sum(latency_ms) AS latency_ms, round(latency_ms / 1000, 1) AS s FROM spans GROUP BY model ORDER BY model",
            vec!["model", "latency_ms", "s"],
            3usize,
        ),
        (
            "SELECT model, sum(attributes.tokens) AS tokens, round(tokens / 1000, 1) AS k FROM spans GROUP BY model ORDER BY model",
            vec!["model", "tokens", "k"],
            3usize,
        ),
        (
            "SELECT model, count(*) AS n, n * 2 AS d FROM spans GROUP BY model ORDER BY model",
            vec!["model", "n", "d"],
            3usize,
        ),
        (
            "SELECT total_tokens % 10 AS d, sum(total_tokens) AS total_tokens, toString(total_tokens % 10) AS ds FROM spans GROUP BY d ORDER BY d",
            vec!["d", "total_tokens", "ds"],
            7usize,
        ),
        (
            "SELECT model, sum(cost_usd) AS cost_usd, cost_usd * 1000 AS milli FROM spans GROUP BY model ORDER BY model",
            vec!["model", "cost_usd", "milli"],
            3usize,
        ),
        (
            "SELECT model, max(end_ns) AS e, toDateTime(e) AS t FROM spans GROUP BY model ORDER BY model",
            vec!["model", "e", "t"],
            3usize,
        ),
    ];
    for (sql, expected_cols, expected_rows) in merged_alias_queries {
        let (c_cols, c_rows) = query_ok(fx.coord_addr(), sql);
        let (r_cols, r_rows) = query_ok(fx.ref_addr(), sql);
        assert_eq!(c_cols, expected_cols, "cols for `{sql}`");
        assert_eq!(c_cols, r_cols, "cols vs single server for `{sql}`");
        assert_eq!(c_rows.len(), expected_rows, "row count for `{sql}`: {c_rows:?}");
        assert_eq!(c_rows.len(), r_rows.len(), "row count vs single server for `{sql}`");
        for (ri, (cr, rr)) in c_rows.iter().zip(r_rows.iter()).enumerate() {
            assert_eq!(cr.len(), rr.len(), "row {ri} width for `{sql}`");
            for (ci, (cv, rv)) in cr.iter().zip(rr.iter()).enumerate() {
                assert!(
                    json_approx_eq(cv, rv, 1e-9),
                    "row {ri} col {ci} mismatch for `{sql}`: coord={cv:?} ref={rv:?}"
                );
            }
        }
    }
}

/// Compare 3-shard coordinator vs 1-server reference where `clock_col` holds a per-row
/// evaluated clock expression (such as `CAST('now' AS DateTime)` or `now('UTC')`) alongside
/// `*` / `s.*` expanded columns:
/// - Column names, row count, and every non-clock column match the single server exactly.
/// - Every row's clock value is a non-null timestamp within `clock_tol_ns` of the single server.
fn assert_per_row_clock_query_matches(
    fx: &ClusterFixture,
    sql: &str,
    clock_col: usize,
    clock_tol_ns: i64,
) {
    let (c_cols, mut c_rows) = query_ok(fx.coord_addr(), sql);
    let (r_cols, mut r_rows) = query_ok(fx.ref_addr(), sql);
    assert_eq!(c_cols, r_cols, "column names differ for `{sql}`");
    assert_eq!(
        c_rows.len(),
        r_rows.len(),
        "row count differs for `{sql}`: coord={c_rows:?} ref={r_rows:?}"
    );
    assert!(!c_rows.is_empty(), "expected non-empty rows for `{sql}`");

    c_rows.sort_by_key(|r| sort_key(r, Some(clock_col)));
    r_rows.sort_by_key(|r| sort_key(r, Some(clock_col)));

    for (ri, (cr, rr)) in c_rows.iter().zip(r_rows.iter()).enumerate() {
        for ci in 0..cr.len() {
            if ci == clock_col {
                match (&cr[ci], &rr[ci]) {
                    (JsonValue::Int(cv), JsonValue::Int(rv)) => {
                        let diff = (cv - rv).abs();
                        assert!(
                            diff <= clock_tol_ns,
                            "clock drift too large for `{sql}` row {ri}: coord={cv} ref={rv} diff={diff}"
                        );
                    }
                    (a, b) => panic!("clock type mismatch for `{sql}`: coord={a:?} ref={b:?}"),
                }
            } else {
                assert!(
                    json_approx_eq(&cr[ci], &rr[ci], 0.0),
                    "col {ci} ({}) mismatch for `{sql}` row {ri}: coord={:?} ref={:?}",
                    c_cols[ci], cr[ci], rr[ci]
                );
            }
        }
    }
}

#[test]
fn coordinator_shuffle_star_and_unaliased_clock_names_match_single_server() {
    let fx = ClusterFixture::new("tdb_clock_shuffle_star_names");
    fx.populate_three_shard_dataset();
    let tol = 30 * (SEC_NS as i64);
    let now = now_unix_nanos();

    // Populate two users with distinct conversation_count values across two shards.
    for (shard, user_id, conv_count) in [(0usize, "user_alpha", 2usize), (1usize, "user_beta", 5usize)] {
        for c in 0..conv_count {
            let span = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "user_conv".into(),
                model: "alpha".into(),
                user_id: user_id.into(),
                conversation_id: format!("{user_id}_conv_{c}"),
                start_ns: now.saturating_sub(300 * SEC_NS) + (c as u64) * SEC_NS,
                end_ns: now.saturating_sub(300 * SEC_NS) + (c as u64) * SEC_NS + 100_000_000,
                ..Span::default()
            };
            fx.shard_dbs[shard].ingest_span(span.clone()).unwrap();
            fx.reference.ingest_span(span).unwrap();
        }
    }

    // SELECT *, CAST('now' AS DateTime) AS ts FROM users preserves every user's
    // own conversation_count (and every other expanded column) matching single-server output.
    let users_sql = "SELECT *, CAST('now' AS DateTime) AS ts FROM users";
    let (u_cols, u_rows) = query_ok(fx.coord_addr(), users_sql);
    let ts_col = u_cols
        .iter()
        .position(|c| c == "ts")
        .expect("ts column in users query");
    let uid_col = u_cols
        .iter()
        .position(|c| c == "user_id")
        .expect("user_id column in users query");
    let conv_col = u_cols
        .iter()
        .position(|c| c == "conversation_count")
        .expect("conversation_count column in users query");
    assert_per_row_clock_query_matches(&fx, users_sql, ts_col, tol);
    let mut conv_by_user = std::collections::BTreeMap::new();
    for row in &u_rows {
        let uid = row[uid_col].as_str().unwrap_or("").to_string();
        let conv = row[conv_col].as_i64().unwrap();
        conv_by_user.insert(uid, conv);
    }
    assert_eq!(conv_by_user.get("user_alpha"), Some(&2), "user_alpha conversation_count: {u_rows:?}");
    assert_eq!(conv_by_user.get("user_beta"), Some(&5), "user_beta conversation_count: {u_rows:?}");

    // Folded 0-arg now() alongside SELECT * FROM users keeps every column intact with one unified ts.
    let users_now_sql = "SELECT *, now() AS ts FROM users";
    assert_clock_query_matches(&fx, users_now_sql, ts_col, false, 0.0, tol);

    // SELECT s.*, now('UTC') AS ts over a shuffled join preserves every span's own
    // columns (notably column 1 `span_id`) without overwriting them.
    let assert_join_star_preserves_span_cols = |sql: &str, expect_unified_ts: bool| {
        let (c_cols, c_rows) = query_ok(fx.coord_addr(), sql);
        let (r_cols, r_rows) = query_ok(fx.ref_addr(), sql);
        assert_eq!(
            c_rows.len(),
            r_rows.len(),
            "row count differs for `{sql}`"
        );
        assert!(!c_rows.is_empty(), "expected non-empty rows for `{sql}`");

        let c_idx = |name: &str| {
            c_cols
                .iter()
                .position(|c| c == name)
                .unwrap_or_else(|| panic!("missing coord column `{name}` for `{sql}`"))
        };
        let r_idx = |name: &str| {
            r_cols
                .iter()
                .position(|c| c == name)
                .unwrap_or_else(|| panic!("missing ref column `{name}` for `{sql}`"))
        };

        let c_tid = c_idx("trace_id");
        let c_sid = c_idx("span_id");
        let c_ts = c_idx("ts");
        let r_tid = r_idx("trace_id");
        let r_sid = r_idx("span_id");
        let r_ts = r_idx("ts");

        // Every joined row must keep its own distinct span_id (column 1 in `s.*`).
        let distinct_spans: BTreeSet<String> = c_rows
            .iter()
            .map(|r| r[c_sid].to_canonical_string())
            .collect();
        assert_eq!(
            distinct_spans.len(),
            c_rows.len(),
            "span_id column overwritten in `{sql}`: {distinct_spans:?}"
        );

        if expect_unified_ts {
            let distinct_ts: BTreeSet<String> = c_rows
                .iter()
                .map(|r| r[c_ts].to_canonical_string())
                .collect();
            assert_eq!(
                distinct_ts.len(),
                1,
                "expected single unified ts for `{sql}`, got {distinct_ts:?}"
            );
        }

        let mut ref_by_key = std::collections::BTreeMap::new();
        for row in &r_rows {
            let key = (
                row[r_tid].to_canonical_string(),
                row[r_sid].to_canonical_string(),
            );
            ref_by_key.insert(key, row);
        }

        for row in &c_rows {
            let key = (
                row[c_tid].to_canonical_string(),
                row[c_sid].to_canonical_string(),
            );
            let r_row = ref_by_key
                .get(&key)
                .unwrap_or_else(|| panic!("missing ref row for key {key:?} in `{sql}`"));
            for col in [
                "trace_id",
                "span_id",
                "name",
                "model",
                "start_ns",
                "end_ns",
                "input_tokens",
                "output_tokens",
                "cost_usd",
            ] {
                let cv = &row[c_idx(col)];
                let rv = &r_row[r_idx(col)];
                assert!(
                    json_approx_eq(cv, rv, 0.0),
                    "col `{col}` mismatch for `{sql}` key {key:?}: coord={cv:?} ref={rv:?}"
                );
            }
            match (&row[c_ts], &r_row[r_ts]) {
                (JsonValue::Int(cv), JsonValue::Int(rv)) => {
                    assert!(
                        (cv - rv).abs() <= tol,
                        "ts drift too large for `{sql}` key {key:?}: coord={cv} ref={rv}"
                    );
                }
                (a, b) => panic!("ts type mismatch for `{sql}`: coord={a:?} ref={b:?}"),
            }
        }
    };

    assert_join_star_preserves_span_cols(
        "SELECT s.*, now('UTC') AS ts FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id",
        false,
    );
    assert_join_star_preserves_span_cols(
        "SELECT s.*, now() AS ts FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id",
        true,
    );

    // Unaliased `now() - s.start_ns` over a shuffled join keeps default_expr_name
    // `NOW() - start_ns` and evaluates against one coordinator clock reading.
    let join_diff_sql =
        "SELECT s.trace_id, now() - s.start_ns FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id";
    let (jd_cols, mut jd_c_rows) = query_ok(fx.coord_addr(), join_diff_sql);
    let (_, mut jd_r_rows) = query_ok(fx.ref_addr(), join_diff_sql);
    assert_eq!(
        jd_cols,
        vec!["trace_id".to_string(), "NOW() - start_ns".to_string()],
        "unexpected column names for `{join_diff_sql}`"
    );
    assert_eq!(jd_c_rows.len(), jd_r_rows.len(), "row count differs for `{join_diff_sql}`");
    assert!(!jd_c_rows.is_empty());
    jd_c_rows.sort_by_key(|r| sort_key(r, Some(1)));
    jd_r_rows.sort_by_key(|r| sort_key(r, Some(1)));
    let mut jd_deltas: BTreeSet<i64> = BTreeSet::new();
    for (cr, rr) in jd_c_rows.iter().zip(jd_r_rows.iter()) {
        assert_eq!(cr[0], rr[0], "trace_id mismatch for `{join_diff_sql}`");
        let cv = cr[1].as_i64().expect("int clock diff on coordinator");
        let rv = rr[1].as_i64().expect("int clock diff on reference");
        let delta = cv - rv;
        assert!(delta.abs() <= tol, "clock diff drift too large: coord={cv} ref={rv}");
        jd_deltas.insert(delta);
    }
    assert_eq!(
        jd_deltas.len(),
        1,
        "join rows used different clock readings for `{join_diff_sql}`: {jd_deltas:?}"
    );

    // Unaliased `now() - INTERVAL 1 HOUR` over a shuffled join keeps default_expr_name
    // `NOW() - INTERVAL(1,'HOUR')` and returns a single unified clock value across all rows.
    let join_interval_sql =
        "SELECT s.trace_id, now() - INTERVAL 1 HOUR FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id";
    let (ji_cols, mut ji_c_rows) = query_ok(fx.coord_addr(), join_interval_sql);
    let (_, mut ji_r_rows) = query_ok(fx.ref_addr(), join_interval_sql);
    assert_eq!(
        ji_cols,
        vec!["trace_id".to_string(), "NOW() - INTERVAL(1,'HOUR')".to_string()],
        "unexpected column names for `{join_interval_sql}`"
    );
    assert_eq!(ji_c_rows.len(), ji_r_rows.len(), "row count differs for `{join_interval_sql}`");
    assert!(!ji_c_rows.is_empty());
    let ji_distinct_clocks: BTreeSet<String> = ji_c_rows
        .iter()
        .map(|r| r[1].to_canonical_string())
        .collect();
    assert_eq!(
        ji_distinct_clocks.len(),
        1,
        "cluster returned multiple clock values for `{join_interval_sql}`: {ji_distinct_clocks:?}"
    );
    ji_c_rows.sort_by_key(|r| sort_key(r, Some(1)));
    ji_r_rows.sort_by_key(|r| sort_key(r, Some(1)));
    for (cr, rr) in ji_c_rows.iter().zip(ji_r_rows.iter()) {
        assert_eq!(cr[0], rr[0], "trace_id mismatch for `{join_interval_sql}`");
        let cv = cr[1].as_i64().expect("int clock interval on coordinator");
        let rv = rr[1].as_i64().expect("int clock interval on reference");
        assert!((cv - rv).abs() <= tol, "clock interval drift too large: coord={cv} ref={rv}");
    }
}
