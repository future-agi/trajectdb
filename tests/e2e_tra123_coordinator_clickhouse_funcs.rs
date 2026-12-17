//! TRA-123: a multi-shard coordinator evaluates the ClickHouse calendar and type functions
//! `toYear`, `toMonth`, `toDayOfMonth`, `toDayOfWeek`, `toStartOfYear`, `toStartOfQuarter`,
//! `dateAdd`/`date_add` and `toTypeName` when they wrap aggregates, over the merged shard
//! results, on JSON `/api/v1/query`, ClickHouse HTTP `POST /` and Native TCP. Before, the
//! coordinator refused these queries as unmergeable.

use super::cluster_http_common::{http_raw, http_request, make_temp_dir};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorClickHouseHandler,
    CoordinatorConfig,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const DAY_NS: i64 = 86_400_000_000_000;
/// 2024-11-17 12:00:00 UTC, a Sunday.
const MIN_TS: i64 = 1_731_844_800_000_000_000;
/// 2024-11-18 12:00:00 UTC, a Monday.
const MAX_TS: i64 = MIN_TS + DAY_NS;
/// 2024-01-01 and 2024-10-01 at UTC midnight.
const START_OF_2024: i64 = 1_704_067_200_000_000_000;
const START_OF_Q4_2024: i64 = 1_727_740_800_000_000_000;

fn span_at(start_ns: i64) -> Span {
    let start_ns = u64::try_from(start_ns).expect("timestamp after the epoch");
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "tra123".into(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        ..Span::default()
    }
}

/// Rows of a JSON `/api/v1/query` response, in column order.
fn json_rows(addr: &str, sql: &str) -> Vec<Vec<JsonValue>> {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let (status, resp) = http_request(addr, "POST", "/api/v1/query", &body);
    assert_eq!(status, 200, "`{sql}` failed: {resp}");
    let v = json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}): {resp}"));
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("no columns: {resp}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    v.get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("no rows: {resp}"))
        .iter()
        .map(|row| match row {
            JsonValue::Array(cells) => cells.clone(),
            JsonValue::Object(m) => cols
                .iter()
                .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect(),
            other => vec![other.clone()],
        })
        .collect()
}

#[test]
fn tra123_coordinator_wraps_merged_aggregates_with_clickhouse_functions() {
    let dir = make_temp_dir("tra123_coord");
    let reference = TrajectDb::open(DbConfig::new(dir.join("reference"))).unwrap();
    let mut shard_dbs = Vec::new();
    let mut shard_srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..2u32 {
        let db = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        shard_dbs.push(db);
        shard_srvs.push(srv);
    }
    // The earliest span is on shard 0 and the latest on shard 1, so no shard alone holds both
    // extremes. The reference node holds all three spans.
    for (shard, start_ns) in [(0usize, MIN_TS), (1, MIN_TS + 3_600_000_000_000), (1, MAX_TS)] {
        shard_dbs[shard].ingest_span(span_at(start_ns)).unwrap();
        reference.ingest_span(span_at(start_ns)).unwrap();
    }
    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.clone();

    // Calendar functions over merged MIN/MAX match the single node and ClickHouse.
    let calendar_sql = "SELECT toYear(min(start_ns)) AS y, toMonth(max(start_ns)) AS m, \
                        toDayOfMonth(max(start_ns)) AS d, toDayOfWeek(min(start_ns)) AS w, \
                        toStartOfYear(min(start_ns)) AS sy, toStartOfQuarter(max(start_ns)) AS sq, \
                        toDayOfMonth(dateAdd('day', 1, max(start_ns))) AS nd, \
                        date_add('month', 1, max(start_ns)) AS nm \
                        FROM spans";
    let expected = vec![vec![
        JsonValue::Int(2024),
        JsonValue::Int(11),
        JsonValue::Int(18),
        JsonValue::Int(7),
        JsonValue::Int(START_OF_2024),
        JsonValue::Int(START_OF_Q4_2024),
        JsonValue::Int(19),
        // November has 30 days: 2024-12-18 12:00:00 UTC.
        JsonValue::Int(MAX_TS + 30 * DAY_NS),
    ]];
    let coord_rows = json_rows(&coord_addr, calendar_sql);
    assert_eq!(coord_rows, expected, "coordinator `{calendar_sql}`");
    assert_eq!(
        coord_rows,
        reference.query(calendar_sql).unwrap().rows,
        "coordinator and single node differ for `{calendar_sql}`"
    );

    // A bare unit keyword is a unit, not a column. `count()` keeps its ClickHouse type name.
    let keyword_sql = "SELECT toDayOfMonth(dateAdd(day, 1, max(start_ns))) AS nd, \
                       toTypeName(count()) AS t, count() AS n FROM spans";
    let keyword_expected = vec![vec![
        JsonValue::Int(19),
        JsonValue::String("UInt64".into()),
        JsonValue::Int(3),
    ]];
    assert_eq!(json_rows(&coord_addr, keyword_sql), keyword_expected, "`{keyword_sql}`");

    // ClickHouse HTTP text output through the coordinator.
    let ch_sql = "SELECT toYear(min(start_ns)) AS y, toDayOfWeek(min(start_ns)) AS w, \
                  toTypeName(count()) AS t FROM spans";
    let (status, _, body) = http_raw(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        ch_sql.as_bytes(),
    );
    let text = String::from_utf8_lossy(&body).into_owned();
    assert_eq!(status, 200, "POST / `{ch_sql}`: {text}");
    assert_eq!(text.trim_end_matches('\n'), "2024\t7\tUInt64", "POST / `{ch_sql}`");

    // Native TCP through the coordinator's ClickHouse handler.
    let tcp = CoordinatorClickHouseHandler::new(coord.state().clone());
    let principal = tcp.authenticate(None).expect("open coordinator auth");
    let tcp_res = tcp
        .execute_query(keyword_sql, &principal)
        .expect("Native TCP coordinator query");
    assert_eq!(tcp_res.rows, keyword_expected, "Native TCP `{keyword_sql}`");

    // An unknown constant unit is still refused instead of returning NULL.
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String("SELECT dateAdd(fortnight, 1, max(start_ns)) AS d FROM spans".into())
            .to_canonical_string()
    );
    let (status, resp) = http_request(&coord_addr, "POST", "/api/v1/query", &body);
    assert_eq!(status, 400, "unknown dateAdd unit must be refused: {resp}");

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `tests/tra123_clickhouse_functions.py` with real clients: curl and clickhouse-driver against
/// one node and against a coordinator over two shards, all started from the built binary.
#[test]
fn tra123_clickhouse_functions_with_curl_and_clickhouse_driver() {
    use std::process::Command;
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tra123_clickhouse_functions.py");
    let binary = env!("CARGO_BIN_EXE_trajectdb");
    let has_uv = Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let output = if has_uv {
        Command::new("uv")
            .args(["run", "--with", "clickhouse-driver", "python3", script, binary])
            .output()
            .expect("failed to invoke uv python3 with clickhouse-driver")
    } else {
        Command::new("python3")
            .args([script, binary])
            .output()
            .expect("failed to invoke python3 with clickhouse-driver (driver must be installed)")
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA123_CLICKHOUSE_FUNCTIONS_OK"),
        "tests/tra123_clickhouse_functions.py failed\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}
