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

fn pg_simple_query_error_and_sqlstate(addr: &str, sql: &str) -> Option<(String, String)> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect(addr).expect("connect to coordinator pgwire");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    // StartupMessage (v3.0, user=postgres, database=default)
    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0postgres\0database\0default\0\0");
    let mut startup = ((payload.len() + 4) as u32).to_be_bytes().to_vec();
    startup.extend_from_slice(&payload);
    stream.write_all(&startup).unwrap();

    // Read until ReadyForQuery (Z)
    let read_msg = |s: &mut TcpStream| -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).expect("read pgwire header");
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        if !body.is_empty() {
            s.read_exact(&mut body).expect("read pgwire body");
        }
        (hdr[0], body)
    };
    loop {
        let (tag, _) = read_msg(&mut stream);
        if tag == b'Z' {
            break;
        }
    }

    // Simple Query (Q)
    let mut q_body = sql.as_bytes().to_vec();
    q_body.push(0);
    let mut q_pkt = vec![b'Q'];
    q_pkt.extend_from_slice(&((q_body.len() + 4) as u32).to_be_bytes());
    q_pkt.extend_from_slice(&q_body);
    stream.write_all(&q_pkt).unwrap();

    let mut err_res = None;
    loop {
        let (tag, body) = read_msg(&mut stream);
        if tag == b'E' {
            let mut sqlstate = String::new();
            let mut msg = String::new();
            let mut i = 0;
            while i < body.len() && body[i] != 0 {
                let code = body[i];
                i += 1;
                let end = body[i..].iter().position(|&b| b == 0).map_or(body.len(), |p| i + p);
                let val = String::from_utf8_lossy(&body[i..end]).into_owned();
                if code == b'C' {
                    sqlstate = val;
                } else if code == b'M' {
                    msg = val;
                }
                i = (end + 1).min(body.len());
            }
            err_res = Some((sqlstate, msg));
        } else if tag == b'Z' {
            break;
        }
    }
    err_res
}

#[test]
fn two_shard_derived_outer_rebucket_refused_across_protocols() {
    use super::cluster_http_common::{ChildGuard, free_port, wait_ready};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let dir = make_temp_dir("derived_outer_rebucket");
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

    // Spans in three distinct hours across the two shards.
    let hour_ns: i64 = 3_600_000_000_000;
    for (idx, (shard, h_off, model)) in [
        (0usize, 0i64, "gpt-4o"),
        (1, 1, "gpt-4o"),
        (0, 2, "claude-3"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut sp = span_at(MIN_TS + h_off * hour_ns + (idx as i64) * 1_000);
        sp.model = model.into();
        shard_dbs[shard].ingest_span(sp).unwrap();
    }

    let spec = spec_parts.join(",");
    let ring = parse_shard_spec(&spec).unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.clone();

    // Also spawn a coordinator binary with `--pg-bind` pointing to the same two shards for PGwire coverage.
    let bin_http_addr = format!("127.0.0.1:{}", free_port());
    let bin_pg_addr = format!("127.0.0.1:{}", free_port());
    let _pg_coord = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "coordinator",
                "--bind",
                &bin_http_addr,
                "--pg-bind",
                &bin_pg_addr,
                "--shards",
                &spec,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator with --pg-bind"),
    );
    wait_ready(&bin_http_addr, Duration::from_secs(30));

    let rebucket_sql = "SELECT toStartOfHour(ts) AS h, sum(n) AS n                         FROM (SELECT start_time AS ts, count() AS n FROM spans GROUP BY ts)                         GROUP BY h ORDER BY h";
    let filter_sql = "SELECT model FROM (SELECT model FROM spans)                       WHERE replaceAll(model, '-', '') = 'gpt4o'";

    // 1. REST POST /api/v1/query -> 400 naming TOSTARTOFHOUR
    let rest_body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(rebucket_sql.into()).to_canonical_string()
    );
    let (st_rest, resp_rest) = http_request(&coord_addr, "POST", "/api/v1/query", &rest_body);
    assert_eq!(st_rest, 400, "REST must refuse outer toStartOfHour: {resp_rest}");
    assert!(resp_rest.contains("TOSTARTOFHOUR"), "REST error must name TOSTARTOFHOUR: {resp_rest}");

    let filter_body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(filter_sql.into()).to_canonical_string()
    );
    let (st_filt, resp_filt) = http_request(&coord_addr, "POST", "/api/v1/query", &filter_body);
    assert_eq!(st_filt, 400, "REST must refuse outer replaceAll: {resp_filt}");
    assert!(resp_filt.contains("REPLACEALL"), "REST error must name REPLACEALL: {resp_filt}");

    // 2. ClickHouse HTTP POST / -> 400
    let (st_ch, _, body_ch) = http_raw(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        rebucket_sql.as_bytes(),
    );
    let txt_ch = String::from_utf8_lossy(&body_ch);
    assert_eq!(st_ch, 400, "ClickHouse HTTP POST / must refuse outer toStartOfHour: {txt_ch}");
    assert!(txt_ch.contains("TOSTARTOFHOUR"), "ClickHouse HTTP error: {txt_ch}");

    // 3. Native TCP handler -> Err
    let tcp = CoordinatorClickHouseHandler::new(coord.state().clone());
    let principal = tcp.authenticate(None).expect("open coordinator auth");
    let tcp_err = tcp
        .execute_query(rebucket_sql, &principal)
        .expect_err("Native TCP must refuse outer toStartOfHour");
    assert!(tcp_err.to_string().contains("TOSTARTOFHOUR"), "Native TCP error: {tcp_err}");

    // 4. PostgreSQL wire (--pg-bind) -> SQLSTATE 42000
    let (pg_code, pg_msg) = pg_simple_query_error_and_sqlstate(&bin_pg_addr, rebucket_sql)
        .expect("PGwire must return ErrorResponse for outer toStartOfHour");
    assert_eq!(pg_code, "42000", "PGwire SQLSTATE must be 42000, got {pg_code}: {pg_msg}");
    assert!(pg_msg.contains("TOSTARTOFHOUR"), "PGwire error: {pg_msg}");

    // 5. Arrow Flight POST /api/v1/flight/query -> 400
    let (st_fl, _, body_fl) = http_raw(
        &coord_addr,
        "POST",
        "/api/v1/flight/query",
        &[("Content-Type", "application/json")],
        rest_body.as_bytes(),
    );
    let txt_fl = String::from_utf8_lossy(&body_fl);
    assert_eq!(st_fl, 400, "Flight must refuse outer toStartOfHour: {txt_fl}");
    assert!(txt_fl.contains("TOSTARTOFHOUR"), "Flight error: {txt_fl}");

    // 6. MCP POST /mcp trajectdb_query_sql -> error mentioning TOSTARTOFHOUR
    let mcp_req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":{}}}}}}}"#,
        JsonValue::String(rebucket_sql.into()).to_canonical_string()
    );
    let (st_mcp, resp_mcp) = http_request(&coord_addr, "POST", "/mcp", &mcp_req);
    assert!(
        st_mcp == 400 || resp_mcp.contains(r#""isError":true"#) || resp_mcp.contains(r#""error""#),
        "MCP must refuse outer toStartOfHour: status={st_mcp} body={resp_mcp}"
    );
    assert!(resp_mcp.contains("TOSTARTOFHOUR"), "MCP error: {resp_mcp}");

    // 7. Moving toStartOfHour inside the subquery succeeds with 3 hourly rows.
    let inner_sql = "SELECT h, sum(n) AS n                      FROM (SELECT toStartOfHour(start_time) AS h, count() AS n FROM spans GROUP BY h)                      GROUP BY h ORDER BY h";
    let rows = json_rows(&coord_addr, inner_sql);
    assert_eq!(rows.len(), 3, "inner toStartOfHour must return 3 hourly rows: {rows:?}");
    for row in &rows {
        assert!(!matches!(row[0], JsonValue::Null), "hour bucket must not be NULL: {row:?}");
        assert_eq!(row[1], JsonValue::Int(1), "each hour has 1 span: {row:?}");
    }

    // 8. Outer validation runs BEFORE the inner query executes: unknown table is never hit.
    let bad_inner_body = r#"{"query":"SELECT toHour(x) FROM (SELECT x FROM no_such_table)"}"#;
    let (st_pre, resp_pre) = http_request(&coord_addr, "POST", "/api/v1/query", bad_inner_body);
    assert_eq!(st_pre, 400, "outer check must fail before inner query: {resp_pre}");
    assert!(resp_pre.contains("TOHOUR"), "error must name TOHOUR: {resp_pre}");
    assert!(
        !resp_pre.contains("no_such_table"),
        "error must fail before querying inner table: {resp_pre}"
    );

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn coordinator_not_uint8_totypename_order_by_tuple_and_interval_parity() {
    let dir = make_temp_dir("coord_not_uint8_parity");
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

    let ddl = "CREATE TABLE flags (id Int64, grp String, is_deleted UInt8, maybe_flag Nullable(UInt8), ts Int64, unit_col String, frac_k Float64, day_k String, big_i128 Int128) ENGINE = MergeTree ORDER BY id";
    let counts_ddl = "CREATE TABLE grp_vals (id Int64, grp String, v Nullable(Int64)) ENGINE = MergeTree ORDER BY id";
    for sql in [ddl, counts_ddl] {
        reference.query(sql).unwrap();
        for db in &shard_dbs {
            db.query(sql).unwrap();
        }
    }

    // Split rows across shard 0 and shard 1; reference holds the union.
    let s0_ins = format!(
        "INSERT INTO flags VALUES          (1, 'alpha', 0, 0, {MIN_TS}, 'day', 1.5, 'not-a-num', '170141183460469231731687303715884105727'),          (2, 'beta', 1, 1, {MAX_TS}, 'day', 1.5, '1', 0)"
    );
    let s1_ins = format!(
        "INSERT INTO flags VALUES          (3, 'alpha', 0, NULL, {MIN_TS}, 'day', 1.5, '2', '-170141183460469231731687303715884105728'),          (4, 'gamma', 1, 0, {MAX_TS}, 'day', 1.5, '1', 0)"
    );
    shard_dbs[0].query(&s0_ins).unwrap();
    shard_dbs[1].query(&s1_ins).unwrap();
    reference.query(&s0_ins).unwrap();
    reference.query(&s1_ins).unwrap();

    // Seed spans across two shards with 5 spans for `m_small` (first alphabetically) and 300 for `m_big`,
    // plus `grp_vals` with NULL in row 1 and 300 in row 2, for exact `toTypeName(max(...))` parity.
    for i in 0..5u64 {
        let mut s = span_at(MIN_TS + (i as i64) * 1_000);
        s.model = "a_small".into();
        shard_dbs[0].ingest_span(s.clone()).unwrap();
        reference.ingest_span(s).unwrap();
    }
    for i in 0..300u64 {
        let mut s = span_at(MIN_TS + (i as i64) * 1_000);
        s.model = "z_big".into();
        let target = if i % 2 == 0 { 0 } else { 1 };
        shard_dbs[target].ingest_span(s.clone()).unwrap();
        reference.ingest_span(s).unwrap();
    }
    let gv_s0 = "INSERT INTO grp_vals VALUES (1, 'a', NULL)";
    let gv_s1 = "INSERT INTO grp_vals VALUES (2, 'b', 300)";
    shard_dbs[0].query(gv_s0).unwrap();
    shard_dbs[1].query(gv_s1).unwrap();
    reference.query(gv_s0).unwrap();
    reference.query(gv_s1).unwrap();

    let ring = parse_shard_spec(&spec_parts.join(",")).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.clone();

    let run_sql = |sql: &str| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        http_request(&coord_addr, "POST", "/api/v1/query", &body)
    };

    // 1. NOT over a UInt8 (0/1) column across two shards: WHERE, projection, and HAVING.
    let not_where_sql =
        "SELECT id FROM (SELECT id, is_deleted FROM flags) WHERE NOT is_deleted ORDER BY id";
    assert_eq!(
        json_rows(&coord_addr, not_where_sql),
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(3)]],
        "WHERE NOT is_deleted across two shards"
    );
    assert_eq!(
        json_rows(&coord_addr, not_where_sql),
        reference.query(not_where_sql).unwrap().rows
    );

    let not_proj_sql = "SELECT id, NOT is_deleted AS active, NOT maybe_flag AS maybe_active FROM (SELECT id, is_deleted, maybe_flag FROM flags) ORDER BY id";
    let not_proj_rows = json_rows(&coord_addr, not_proj_sql);
    assert_eq!(
        not_proj_rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Bool(true), JsonValue::Bool(true)],
            vec![JsonValue::Int(2), JsonValue::Bool(false), JsonValue::Bool(false)],
            vec![JsonValue::Int(3), JsonValue::Bool(true), JsonValue::Null],
            vec![JsonValue::Int(4), JsonValue::Bool(false), JsonValue::Bool(true)],
        ],
        "SELECT NOT is_deleted / NOT maybe_flag across two shards"
    );

    let not_having_dremel_sql =
        "SELECT grp, min(is_deleted) AS d FROM flags GROUP BY grp HAVING NOT min(is_deleted) ORDER BY grp";
    assert_eq!(
        json_rows(&coord_addr, not_having_dremel_sql),
        vec![vec![JsonValue::String("alpha".into()), JsonValue::Int(0)]],
        "Dremel HAVING NOT min(is_deleted)"
    );

    let not_having_derived_sql = "SELECT grp, min(is_deleted) AS d FROM (SELECT grp, is_deleted FROM flags) GROUP BY grp HAVING NOT min(is_deleted) ORDER BY grp";
    assert_eq!(
        json_rows(&coord_addr, not_having_derived_sql),
        vec![vec![JsonValue::String("alpha".into()), JsonValue::Int(0)]],
        "Derived HAVING NOT min(is_deleted)"
    );

    // 1b. NOT over Int128 values outside Int64 range treats non-zero digit strings as truthy.
    let not_i128_sql =
        "SELECT id, NOT big_i128 AS is_zero FROM (SELECT id, big_i128 FROM flags) ORDER BY id";
    assert_eq!(
        json_rows(&coord_addr, not_i128_sql),
        vec![
            vec![JsonValue::Int(1), JsonValue::Bool(false)],
            vec![JsonValue::Int(2), JsonValue::Bool(true)],
            vec![JsonValue::Int(3), JsonValue::Bool(false)],
            vec![JsonValue::Int(4), JsonValue::Bool(true)],
        ],
        "NOT over Int128 column across two shards"
    );

    // 2. toTypeName(...) (including max(c) with 5 in row 0 and 300 max, and NULL in row 0),
    //    ORDER BY tuple(), dateAdd(unit_col, 1, ts), and non-numeric fixed-unit INTERVAL(day_k, 'day')
    //    all succeed and match single-node execution.
    for sql in [
        "SELECT toTypeName(toUInt8(1)) AS t FROM (SELECT id FROM flags) LIMIT 1",
        "SELECT toTypeName(tuple(1, 'a')) AS t FROM (SELECT id FROM flags) LIMIT 1",
        "SELECT toTypeName(max(c)) AS t FROM (SELECT model, count() AS c FROM spans GROUP BY model ORDER BY model)",
        "SELECT toTypeName(max(v)) AS t FROM (SELECT id, v FROM grp_vals ORDER BY id)",
        "SELECT id, dateAdd(unit_col, 1, ts) AS next_ts FROM (SELECT id, unit_col, ts FROM flags) ORDER BY id",
        "SELECT id, ts + INTERVAL(day_k, 'day') AS shifted FROM (SELECT id, day_k, ts FROM flags) ORDER BY id",
    ] {
        let coord_rows = json_rows(&coord_addr, sql);
        let ref_rows = reference.query(sql).unwrap().rows;
        assert_eq!(coord_rows, ref_rows, "coordinator vs single-node mismatch for `{sql}`");
    }
    assert_eq!(
        json_rows(
            &coord_addr,
            "SELECT toTypeName(max(c)) AS t FROM (SELECT model, count() AS c FROM spans GROUP BY model ORDER BY model)"
        ),
        vec![vec![JsonValue::String("UInt16".into())]],
        "toTypeName(max(c)) must report UInt16 for 300, not UInt8 from row 0"
    );
    assert_eq!(
        json_rows(
            &coord_addr,
            "SELECT toTypeName(max(v)) AS t FROM (SELECT id, v FROM grp_vals ORDER BY id)"
        ),
        vec![vec![JsonValue::String("UInt16".into())]],
        "toTypeName(max(v)) with NULL in row 0 must report UInt16"
    );
    let tuple_ob_rows = json_rows(&coord_addr, "SELECT id FROM (SELECT id FROM flags) ORDER BY tuple()");
    assert_eq!(tuple_ob_rows.len(), 4, "ORDER BY tuple() over nested query must return all 4 rows");

    // 3. Unknown dateAdd unit (bare or string) and fractional calendar INTERVAL (static,
    //    expression, or column `k = 1.5`) return 400 across derived-table and Dremel paths.
    for bad_sql in [
        "SELECT dateAdd(fortnight, 1, ts) FROM (SELECT ts FROM flags)",
        "SELECT dateAdd('fortnight', 1, ts) FROM (SELECT ts FROM flags)",
        "SELECT ts + INTERVAL 1.5 MONTH FROM (SELECT ts FROM flags)",
        "SELECT ts + INTERVAL(frac_k, 'month') FROM (SELECT ts, frac_k FROM flags)",
        "SELECT ts + INTERVAL(1 + 0.5, 'MONTH') FROM (SELECT ts FROM flags)",
        "SELECT max(ts) + INTERVAL(1 + 0.5, 'MONTH') FROM flags",
        "SELECT grp FROM flags GROUP BY grp HAVING max(ts) + INTERVAL(1 + 0.5, 'MONTH') > 0",
    ] {
        let (st, resp) = run_sql(bad_sql);
        assert_eq!(st, 400, "expected 400 for `{bad_sql}`, got {st}: {resp}");
    }

    // 4. User-facing 400 errors do not expose internal parser placeholder names like __IN_EXPR_LIST__.
    for bad_sql in [
        "SELECT id IN (id + 1, id + 2) FROM (SELECT id FROM flags)",
        "SELECT id NOT IN (id + 1, id + 2) FROM (SELECT id FROM flags)",
    ] {
        let (st, resp) = run_sql(bad_sql);
        assert_eq!(st, 400, "expected 400 for `{bad_sql}`, got {st}: {resp}");
        assert!(
            !resp.contains("__"),
            "400 error for `{bad_sql}` must not include internal names: {resp}"
        );
    }

    coord.stop();
    for srv in shard_srvs {
        srv.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
