//! E2E regressions for HTTP ingest into a `spans` table extended with the FutureAGI v2 columns.
//!
//! `ALTER TABLE spans ADD COLUMN observation_type LowCardinality(String)` registers a native-named
//! extension column. `Span::from_json` folds `observation_type` into the core `SpanKind`
//! (`"llm"` -> `LLM`, unknown values -> `CUSTOM`), so the HTTP ingest routes must keep the raw
//! value as an attribute for the column to read back what was sent, as ClickHouse Native TCP
//! ingest already does.
//!
//! Covered routes (all through the real HTTP server):
//! - `POST /api/v1/spans` (JSON array body; non-moving extension path);
//! - ClickHouse HTTP `POST /` with `INSERT INTO spans FORMAT JSONEachRow` (no extension renames
//!   or clears a native key here, so rows parse through `Span::from_json_owned_fast` and the
//!   moving extension path);
//! - `POST /api/v1/edge/sync` in `push` mode (edge-span normalization, then the non-moving
//!   extension path, then `ingest_spans_dedup`).
//!
//! The databases index synchronously (`async_secondary_indexing = false`), and every flush
//! asserts that the new segment has a `.tidx` sidecar, so the "flushed" checks really run the
//! text-index prefilter plan.
//!
//! Each route has three tests:
//! - one checks the stored attribute (`attributes->'observation_type'`) and reads the column
//!   through a query that also projects a non-native extension column (`trace_name`), which keeps
//!   it off the native span fast path and isolates the ingest side;
//! - one filters on `observation_type` directly (`=`, `!=`, `IN`, `LIKE`; unordered, ordered
//!   top-K and aggregate shapes), before and after `flush()`, so both memtable rows and columnar
//!   segment rows are checked (segment rows are where core-column prefilters could compare
//!   against the core `kind` instead of the raw value);
//! - one runs `LIMIT 1 BY observation_type`, including a query that projects only a native column
//!   so the `LIMIT BY` expression alone must route it off the native span fast path.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

const TRACE: &str = "4a5b6c7d8e9f40a1b2c3d4e5f6a7b8c9";
const SPAN_LLM: &str = "a1b2c3d4e5f60001";
const SPAN_RERANK: &str = "a1b2c3d4e5f60002";
const SPAN_GEN: &str = "a1b2c3d4e5f60003";

/// Explicit, increasing start times (November 2025) so ordered queries are deterministic: the
/// `reranker` span is newer than the `llm` span, and the `generation` span is the newest.
const START_LLM_NS: u64 = 1_764_000_000_000_000_000;
const START_RERANK_NS: u64 = 1_764_000_001_000_000_000;
const START_GEN_NS: u64 = 1_764_000_002_000_000_000;

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v10_http_builtin_ext_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let mut cfg = DbConfig::new(&dir);
        // Index synchronously, so a flushed segment and its `.tidx` sidecar are in place before
        // the next query and the text-index prefilter plan runs deterministically.
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open trajectdb");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The `spans` part of the embedded FutureAGI v2 schema used by
/// `tests/e2e_v10_real_futureagi_query_builders.rs` (`apply_embedded_futureagi_schema`), plus
/// `total_tokens`.
///
/// Note: `total_tokens` (like `start_time` / `end_time` above) is a core built-in `spans` column,
/// so `ADD COLUMN IF NOT EXISTS total_tokens` is accepted but registers no extension; reads are
/// served by the core value (`input_tokens + output_tokens`). Without `IF NOT EXISTS` the ALTER is
/// rejected as colliding with a core column.
fn apply_futureagi_spans_schema(db: &TrajectDb) {
    let ddl = [
        "ALTER TABLE spans
            ADD COLUMN IF NOT EXISTS project_id UUID,
            ADD COLUMN IF NOT EXISTS id String DEFAULT '',
            ADD COLUMN IF NOT EXISTS observation_type LowCardinality(String) DEFAULT '',
            ADD COLUMN IF NOT EXISTS service_name LowCardinality(String) DEFAULT '',
            ADD COLUMN IF NOT EXISTS start_time DateTime64(6, 'UTC'),
            ADD COLUMN IF NOT EXISTS end_time DateTime64(6, 'UTC'),
            ADD COLUMN IF NOT EXISTS trace_name String DEFAULT '',
            ADD COLUMN IF NOT EXISTS trace_session_id String DEFAULT '',
            ADD COLUMN IF NOT EXISTS end_user_id String DEFAULT '',
            ADD COLUMN IF NOT EXISTS latency_ms Float64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS cost Float64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS prompt_tokens Int64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS completion_tokens Int64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS input String DEFAULT '',
            ADD COLUMN IF NOT EXISTS output String DEFAULT '',
            ADD COLUMN IF NOT EXISTS attributes_extra String DEFAULT '{}',
            ADD COLUMN IF NOT EXISTS resource_attrs String DEFAULT '{}',
            ADD COLUMN IF NOT EXISTS _version UInt64 DEFAULT 1,
            ADD COLUMN IF NOT EXISTS is_deleted UInt8 DEFAULT 0",
        "ALTER TABLE spans ADD COLUMN IF NOT EXISTS total_tokens UInt64 DEFAULT 0",
    ];
    for sql in ddl {
        db.query(sql)
            .unwrap_or_else(|e| panic!("schema DDL failed: {sql}\nerr: {e}"));
    }
}

/// Minimal HTTP/1.1 client (Content-Length body, `Connection: close`).
fn http_req(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("write timeout");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("http write");
    stream.flush().expect("http flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("http read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

/// The two FutureAGI-shaped rows sent through every route. `"reranker"` has no `SpanKind`, so the
/// core field turns it into `CUSTOM`; `"llm"` becomes `LLM`.
fn span_rows() -> [String; 2] {
    [
        format!(
            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"chat\",\
\"trace_name\":\"tn-llm\",\"observation_type\":\"llm\",\"model\":\"gpt-4o\",\
\"prompt_tokens\":100,\"completion_tokens\":50,\"total_tokens\":150,\
\"start_ns\":{START_LLM_NS}}}"
        ),
        format!(
            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"rerank\",\
\"trace_name\":\"tn-rerank\",\"observation_type\":\"reranker\",\
\"start_ns\":{START_RERANK_NS}}}"
        ),
    ]
}

/// A third row whose raw value `"generation"` folds into the same core kind (`LLM`) as `"llm"`,
/// so only the raw value tells the two apart.
fn generation_row() -> String {
    format!(
        "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"gen\",\
\"trace_name\":\"tn-gen\",\"observation_type\":\"generation\",\"start_ns\":{START_GEN_NS}}}"
    )
}

#[derive(Clone, Copy)]
enum Route {
    /// `POST /api/v1/spans` with a JSON array body.
    Json,
    /// ClickHouse HTTP `POST /` with `INSERT INTO spans FORMAT JSONEachRow`.
    JsonEachRow,
    /// `POST /api/v1/edge/sync` with `{"mode":"push","spans":[...]}`.
    EdgeSyncPush,
}

impl Route {
    fn label(self) -> &'static str {
        match self {
            Route::Json => "POST /api/v1/spans",
            Route::JsonEachRow => "INSERT INTO spans FORMAT JSONEachRow",
            Route::EdgeSyncPush => "POST /api/v1/edge/sync (push)",
        }
    }

    fn post(self, addr: &str, rows: &[String]) {
        match self {
            Route::Json => {
                let body = format!("[{}]", rows.join(","));
                let (st, resp) = http_req(addr, "POST", "/api/v1/spans", &body);
                assert!(
                    st == 200 || st == 201,
                    "POST /api/v1/spans failed: status={st} body={resp}"
                );
            }
            Route::JsonEachRow => {
                let mut body = String::from("INSERT INTO spans FORMAT JSONEachRow\n");
                for row in rows {
                    body.push_str(row);
                    body.push('\n');
                }
                let (st, resp) = http_req(addr, "POST", "/", &body);
                assert_eq!(
                    st, 200,
                    "INSERT INTO spans FORMAT JSONEachRow failed: status={st} body={resp}"
                );
            }
            Route::EdgeSyncPush => {
                let body = format!("{{\"mode\":\"push\",\"spans\":[{}]}}", rows.join(","));
                let (st, resp) = http_req(addr, "POST", "/api/v1/edge/sync", &body);
                assert_eq!(
                    st, 200,
                    "POST /api/v1/edge/sync push failed: status={st} body={resp}"
                );
                assert!(
                    resp.contains(&format!("\"ingested_spans\":{}", rows.len())),
                    "edge sync push must ingest every span: {resp}"
                );
            }
        }
    }
}

/// `.tseg` segments under `<data_dir>/segments/` that have a `.tidx` sidecar. Only that directory
/// is searched: `indexes/fulltext.tidx` shares the extension but is not a segment sidecar.
fn segments_with_tidx(dir: &std::path::Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir.join("segments")) else {
        return 0;
    };
    rd.flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("tseg"))
        .filter(|p| p.with_extension("tidx").exists())
        .count()
}

fn post_json_spans(addr: &str) {
    Route::Json.post(addr, &span_rows());
}

fn post_jsoneachrow_spans(addr: &str) {
    Route::JsonEachRow.post(addr, &span_rows());
}

fn first_cell(db: &TrajectDb, sql: &str) -> JsonValue {
    let r = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    assert_eq!(r.rows.len(), 1, "expected 1 row for `{sql}`: {:?}", r.rows);
    r.rows[0][0].clone()
}

fn count(db: &TrajectDb, sql: &str) -> Option<i64> {
    first_cell(db, sql).as_i64()
}

/// The first column of every result row, as strings, in result order.
fn first_column_strings(db: &TrajectDb, sql: &str) -> Vec<String> {
    let r = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    r.rows
        .iter()
        .map(|row| match &row[0] {
            JsonValue::String(s) => s.clone(),
            other => panic!("{sql}: expected a string cell, got {other:?}"),
        })
        .collect()
}

/// Flushes the memtable into a columnar segment so the next reads go through the segment scan
/// (and its vectorized / `.tidx` prefilters) instead of the in-memory rows.
fn flush_to_segments(tdb: &TempDb, route: &str) {
    let db = &tdb.db;
    if let Err(e) = db.flush() {
        panic!("{route}: flush failed: {e}");
    }
    let st = db.stats().expect("stats after flush");
    assert_eq!(
        st.memtable_spans, 0,
        "{route}: flush must drain the memtable"
    );
    assert!(
        st.columnar_segments >= 1,
        "{route}: flush must write at least one columnar segment"
    );
    // Without a `.tidx` sidecar the text-index prefilter plan would not run at all, and the
    // "flushed" checks would only cover the plain segment scan.
    assert!(
        segments_with_tidx(&tdb.dir) >= 1,
        "{route}: the flushed segment must have a .tidx sidecar"
    );
}

/// Reads both rows through a query that also projects the non-native extension column
/// `trace_name`, so the native span fast path is not used and the value comes from the
/// extension read path.
fn assert_raw_values_read_back(db: &TrajectDb, route: &str) {
    // Ingest-side check, independent of how the query engine resolves the `observation_type`
    // column: the raw value must be stored under the extension's attribute key.
    for raw in ["llm", "reranker"] {
        let sql =
            format!("SELECT count() FROM spans WHERE attributes->'observation_type' = '{raw}'");
        assert_eq!(
            count(db, &sql),
            Some(1),
            "{route}: raw observation_type '{raw}' must be stored as an attribute"
        );
    }

    let sql = "SELECT span_id, observation_type, trace_name, total_tokens FROM spans \
               ORDER BY span_id ASC";
    let r = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    assert_eq!(r.rows.len(), 2, "{route}: expected 2 spans: {:?}", r.rows);

    assert_eq!(
        r.rows[0][0],
        JsonValue::String(SPAN_LLM.into()),
        "{route}: {:?}",
        r.rows
    );
    assert_eq!(
        r.rows[0][1],
        JsonValue::String("llm".into()),
        "{route}: raw observation_type must read back as sent, not the core kind 'LLM'"
    );
    assert_eq!(
        r.rows[0][2],
        JsonValue::String("tn-llm".into()),
        "{route}: {:?}",
        r.rows
    );
    // Served by the core sum here (`total_tokens` is a core column; see the schema helper).
    assert_eq!(r.rows[0][3].as_i64(), Some(150), "{route}: {:?}", r.rows);

    assert_eq!(
        r.rows[1][0],
        JsonValue::String(SPAN_RERANK.into()),
        "{route}: {:?}",
        r.rows
    );
    assert_eq!(
        r.rows[1][1],
        JsonValue::String("reranker".into()),
        "{route}: raw observation_type must read back as sent, not the core kind 'CUSTOM'"
    );
}

/// The FutureAGI filter shapes on `observation_type`, against the two rows of [`span_rows`].
/// `phase` says whether the rows are still in the memtable or already flushed to a segment.
///
/// Query shapes and the scan they exercise:
/// - `SELECT count()` / no `LIMIT`: the general span scan with its vectorized prefilter;
/// - unordered `LIMIT`: the streaming `LIMIT` scan;
/// - `ORDER BY start_time ... LIMIT 1`: the ordered top-K scan, which may truncate candidates
///   before the per-row check only when every conjunct is covered by the vectorized prefilter.
fn assert_where_observation_type_matches_raw(db: &TrajectDb, route: &str, phase: &str) {
    let ctx = format!("{route} ({phase})");

    let sql = "SELECT count() FROM spans WHERE observation_type = 'llm'";
    assert_eq!(
        count(db, sql),
        Some(1),
        "{ctx}: `{sql}` must match the span sent with 'llm'"
    );

    let sql = "SELECT count() FROM spans WHERE observation_type = 'reranker'";
    assert_eq!(
        count(db, sql),
        Some(1),
        "{ctx}: `{sql}` must match the span sent with 'reranker' (core kind 'CUSTOM')"
    );

    let sql = "SELECT count() FROM spans WHERE observation_type IN ('llm', 'reranker')";
    assert_eq!(
        count(db, sql),
        Some(2),
        "{ctx}: `{sql}` must match both spans"
    );

    let sql = "SELECT count() FROM spans WHERE observation_type LIKE 'rerank%'";
    assert_eq!(
        count(db, sql),
        Some(1),
        "{ctx}: `{sql}` must match the raw value"
    );

    let sql = "SELECT total_tokens FROM spans WHERE observation_type = 'llm'";
    assert_eq!(
        first_cell(db, sql).as_i64(),
        Some(150),
        "{ctx}: total_tokens of the 'llm' span"
    );

    let sql = "SELECT span_id FROM spans WHERE observation_type = 'reranker' LIMIT 10";
    assert_eq!(
        first_column_strings(db, sql),
        vec![SPAN_RERANK.to_string()],
        "{ctx}: unordered LIMIT scan: `{sql}`"
    );

    // The newest span (`reranker`) fails this filter; the answer is the older `llm` span. A
    // top-K cut to 1 candidate before the per-row check would keep only `reranker` and return
    // no rows.
    let sql = "SELECT span_id FROM spans WHERE observation_type != 'reranker' \
               ORDER BY start_time DESC LIMIT 1";
    assert_eq!(
        first_column_strings(db, sql),
        vec![SPAN_LLM.to_string()],
        "{ctx}: ordered top-K scan: `{sql}`"
    );

    // Same, plus a conjunct both spans pass that the vectorized prefilter does cover
    // (`name != ''`), so the ordered top-K scan runs with a prefilter. The `observation_type`
    // conjunct is left out of that prefilter, so the scan must not treat the WHERE as fully
    // covered and cut to 1 candidate before the per-row check.
    let sql = "SELECT span_id FROM spans WHERE observation_type != 'reranker' AND name != '' \
               ORDER BY start_time DESC LIMIT 1";
    assert_eq!(
        first_column_strings(db, sql),
        vec![SPAN_LLM.to_string()],
        "{ctx}: ordered top-K scan with a covered conjunct: `{sql}`"
    );

    let sql = "SELECT span_id FROM spans WHERE observation_type IN ('llm', 'reranker') \
               ORDER BY start_time DESC LIMIT 1";
    assert_eq!(
        first_column_strings(db, sql),
        vec![SPAN_RERANK.to_string()],
        "{ctx}: ordered top-K scan: `{sql}`"
    );
}

/// `LIMIT 1 BY observation_type` keys on the raw value. `with_gen` says whether
/// [`generation_row`] has been sent in addition to [`span_rows`].
fn assert_limit_by_observation_type(db: &TrajectDb, route: &str, phase: &str, with_gen: bool) {
    let ctx = format!("{route} ({phase})");

    let expected_raw: Vec<&str> = if with_gen {
        vec!["generation", "llm", "reranker"]
    } else {
        vec!["llm", "reranker"]
    };
    let sql = "SELECT observation_type FROM spans \
               ORDER BY observation_type ASC LIMIT 1 BY observation_type";
    assert_eq!(
        first_column_strings(db, sql),
        expected_raw,
        "{ctx}: `{sql}` must return one row per distinct raw value"
    );

    // Projects only the native `name` column, so only the `LIMIT BY` expression references the
    // extension. Keyed on the core kind, `llm` and `generation` would collapse into one `LLM`
    // group and drop a row.
    let expected_names: Vec<&str> = if with_gen {
        vec!["chat", "gen", "rerank"]
    } else {
        vec!["chat", "rerank"]
    };
    let sql = "SELECT name FROM spans ORDER BY name ASC LIMIT 1 BY observation_type";
    assert_eq!(
        first_column_strings(db, sql),
        expected_names,
        "{ctx}: `{sql}` must group on the raw observation_type"
    );
}

fn run_where_test(route: Route, label: &str) {
    let tdb = TempDb::open(label);
    let db = &tdb.db;
    apply_futureagi_spans_schema(db);
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    route.post(&http.addr, &span_rows());
    assert_where_observation_type_matches_raw(db, route.label(), "memtable");
    flush_to_segments(&tdb, route.label());
    assert_where_observation_type_matches_raw(db, route.label(), "flushed");

    http.stop();
}

fn run_limit_by_test(route: Route, label: &str) {
    let tdb = TempDb::open(label);
    let db = &tdb.db;
    apply_futureagi_spans_schema(db);
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    route.post(&http.addr, &span_rows());
    assert_limit_by_observation_type(db, route.label(), "memtable", false);
    route.post(&http.addr, &[generation_row()]);
    assert_limit_by_observation_type(db, route.label(), "memtable", true);
    flush_to_segments(&tdb, route.label());
    assert_limit_by_observation_type(db, route.label(), "flushed", true);

    http.stop();
}

#[test]
fn test_json_route_observation_type_raw_value_reads_back() {
    let tdb = TempDb::open("json_readback");
    let db = &tdb.db;
    apply_futureagi_spans_schema(db);
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    post_json_spans(&http.addr);
    assert_raw_values_read_back(db, "POST /api/v1/spans");

    http.stop();
}

#[test]
fn test_json_route_where_observation_type_matches_raw_value() {
    run_where_test(Route::Json, "json_where");
}

#[test]
fn test_json_route_limit_by_observation_type_uses_raw_value() {
    run_limit_by_test(Route::Json, "json_limit_by");
}

#[test]
fn test_jsoneachrow_route_observation_type_raw_value_reads_back() {
    let tdb = TempDb::open("jer_readback");
    let db = &tdb.db;
    apply_futureagi_spans_schema(db);
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    post_jsoneachrow_spans(&http.addr);
    assert_raw_values_read_back(db, "INSERT INTO spans FORMAT JSONEachRow");

    http.stop();
}

#[test]
fn test_jsoneachrow_route_where_observation_type_matches_raw_value() {
    run_where_test(Route::JsonEachRow, "jer_where");
}

#[test]
fn test_jsoneachrow_route_limit_by_observation_type_uses_raw_value() {
    run_limit_by_test(Route::JsonEachRow, "jer_limit_by");
}

#[test]
fn test_edge_sync_push_observation_type_raw_value_reads_back() {
    let tdb = TempDb::open("edge_readback");
    let db = &tdb.db;
    apply_futureagi_spans_schema(db);
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let route = Route::EdgeSyncPush;
    route.post(&http.addr, &span_rows());
    assert_raw_values_read_back(db, route.label());
    // The raw value must also survive the flush into a segment (with its `.tidx` sidecar).
    flush_to_segments(&tdb, route.label());
    assert_raw_values_read_back(db, route.label());

    http.stop();
}

#[test]
fn test_edge_sync_push_where_observation_type_matches_raw_value() {
    run_where_test(Route::EdgeSyncPush, "edge_where");
}

#[test]
fn test_edge_sync_push_limit_by_observation_type_uses_raw_value() {
    run_limit_by_test(Route::EdgeSyncPush, "edge_limit_by");
}

fn delete_count(db: &TrajectDb, sql: &str) -> i64 {
    db.query(sql)
        .unwrap_or_else(|e| panic!("DELETE failed: {sql}\nerr: {e}"))
        .rows[0][1]
        .as_i64()
        .expect("affected row count")
}

fn span_count(db: &TrajectDb) -> i64 {
    db.query("SELECT count() FROM spans")
        .expect("SELECT count()")
        .rows[0][0]
        .as_i64()
        .expect("count int")
}

fn post_three_http_spans(db: &TrajectDb, extra_on_first: &str, flushed: bool, tdb: &TempDb) {
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let first = if extra_on_first.is_empty() {
        format!(
            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"s1\",\"start_ns\":{START_LLM_NS}}}"
        )
    } else {
        format!(
            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"s1\",{extra_on_first},\"start_ns\":{START_LLM_NS}}}"
        )
    };
    let rows = [
        first,
        format!(
            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"s2\",\"start_ns\":{START_RERANK_NS}}}"
        ),
        format!(
            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"s3\",\"start_ns\":{START_GEN_NS}}}"
        ),
    ];
    Route::Json.post(&http.addr, &rows);
    http.stop();
    if flushed {
        flush_to_segments(tdb, "delete_added_columns");
    }
}

#[test]
fn test_delete_added_columns_http_ingest_matrix() {
    let delete_forms = |pred: &str| -> [String; 2] {
        [
            format!("DELETE FROM spans WHERE {pred}"),
            format!("ALTER TABLE spans DELETE WHERE {pred}"),
        ]
    };

    for flushed in [false, true] {
        // 1. team IS NULL -> 2; team = 'x' -> 1
        for (pred, expected) in [("team IS NULL", 2i64), ("team = 'x'", 1i64)] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open("del_team");
                tdb.db
                    .query("ALTER TABLE spans ADD COLUMN team String")
                    .expect("add team");
                post_three_http_spans(&tdb.db, "\"team\":\"x\"", flushed, &tdb);
                let deleted = delete_count(&tdb.db, &sql);
                assert_eq!(
                    deleted, expected,
                    "flushed={flushed} sql={sql}: deleted mismatch"
                );
                assert_eq!(
                    span_count(&tdb.db),
                    3 - expected,
                    "flushed={flushed} sql={sql}: remaining mismatch"
                );
            }
        }

        // 2. Dotted column name: app.team IS NULL -> 2 (unquoted and backtick-quoted)
        for pred in ["app.team IS NULL", "`app.team` IS NULL"] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open("del_app_team");
                tdb.db
                    .query("ALTER TABLE spans ADD COLUMN `app.team` String")
                    .expect("add app.team");
                post_three_http_spans(&tdb.db, "\"app.team\":\"x\"", flushed, &tdb);
                let deleted = delete_count(&tdb.db, &sql);
                assert_eq!(deleted, 2, "flushed={flushed} sql={sql}: deleted mismatch");
                assert_eq!(
                    span_count(&tdb.db),
                    1,
                    "flushed={flushed} sql={sql}: remaining mismatch"
                );
            }
        }

        // 3. After RENAME COLUMN team TO squad: squad IS NULL -> 2
        for sql in delete_forms("squad IS NULL") {
            let tdb = TempDb::open("del_rename_squad");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN team String")
                .expect("add team");
            post_three_http_spans(&tdb.db, "\"team\":\"x\"", flushed, &tdb);
            tdb.db
                .query("ALTER TABLE spans RENAME COLUMN team TO squad")
                .expect("rename team to squad");
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 2, "flushed={flushed} sql={sql}: deleted mismatch");
            assert_eq!(
                span_count(&tdb.db),
                1,
                "flushed={flushed} sql={sql}: remaining mismatch"
            );
        }

        // 4. tier String DEFAULT 'free': tier IS NULL -> 0, tier = 'free' -> 2,
        //    tier = 'free' AND whole-row text searches for 'free' -> 0
        for (pred, expected) in [
            ("tier IS NULL", 0i64),
            ("tier = 'free'", 2i64),
            ("tier = 'free' AND SEARCH_TEXT('free')", 0i64),
            ("tier = 'free' AND PHRASE_SEARCH('free')", 0i64),
            ("tier = 'free' AND FUZZY_SEARCH('free')", 0i64),
        ] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open("del_tier_default");
                tdb.db
                    .query("ALTER TABLE spans ADD COLUMN tier String DEFAULT 'free'")
                    .expect("add tier");
                post_three_http_spans(&tdb.db, "\"tier\":\"pro\"", flushed, &tdb);
                let deleted = delete_count(&tdb.db, &sql);
                assert_eq!(
                    deleted, expected,
                    "flushed={flushed} sql={sql}: deleted mismatch"
                );
                assert_eq!(
                    span_count(&tdb.db),
                    3 - expected,
                    "flushed={flushed} sql={sql}: remaining mismatch"
                );
            }
        }

        // 5. service_name String DEFAULT '': service_name = '' -> 2
        for sql in delete_forms("service_name = ''") {
            let tdb = TempDb::open("del_service_name_default");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN service_name String DEFAULT ''")
                .expect("add service_name");
            post_three_http_spans(&tdb.db, "\"service_name\":\"api\"", flushed, &tdb);
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 2, "flushed={flushed} sql={sql}: deleted mismatch");
            assert_eq!(
                span_count(&tdb.db),
                1,
                "flushed={flushed} sql={sql}: remaining mismatch"
            );
        }

        // 6. observation_type String sent with 3,000 letters, equal to that text -> 1
        let long_obs = "a".repeat(3000);
        let obs_pred = format!("observation_type = '{long_obs}'");
        for sql in delete_forms(&obs_pred) {
            let tdb = TempDb::open("del_long_obs");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN observation_type String")
                .expect("add observation_type");
            let extra = format!("\"observation_type\":\"{long_obs}\"");
            post_three_http_spans(&tdb.db, &extra, flushed, &tdb);
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 1, "flushed={flushed} sql={sql}: deleted mismatch");
            assert_eq!(
                span_count(&tdb.db),
                2,
                "flushed={flushed} sql={sql}: remaining mismatch"
            );
        }

        // 7. attrs_string.region IS NULL AND service_name = '' removes ONLY spans that have neither
        for sql in delete_forms("attrs_string.region IS NULL AND service_name = ''") {
            let tdb = TempDb::open("del_attr_map_and_default");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN service_name String DEFAULT ''")
                .expect("add service_name");
            let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
            let span_4 = "a1b2c3d4e5f60004";
            let rows = [
                // Has region only -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"only_region\",\"attributes\":{{\"region\":\"eu\"}},\"start_ns\":{START_LLM_NS}}}"
                ),
                // Has service_name only -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"only_svc\",\"service_name\":\"api\",\"start_ns\":{START_RERANK_NS}}}"
                ),
                // Has both -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"both\",\"service_name\":\"api\",\"attributes\":{{\"region\":\"us\"}},\"start_ns\":{START_GEN_NS}}}"
                ),
                // Has neither -> must be deleted
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{span_4}\",\"name\":\"neither\",\"start_ns\":{}}}",
                    START_GEN_NS + 1_000_000_000
                ),
            ];
            Route::Json.post(&http.addr, &rows);
            http.stop();
            if flushed {
                flush_to_segments(&tdb, "del_attr_map_and_default");
            }
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 1, "flushed={flushed} sql={sql}: deleted mismatch");
            let remaining_names: Vec<String> = tdb
                .db
                .query("SELECT name FROM spans ORDER BY start_ns")
                .expect("select remaining")
                .rows
                .into_iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                remaining_names,
                vec!["only_region", "only_svc", "both"],
                "flushed={flushed} sql={sql}: wrong surviving spans"
            );
        }

        // 8. Dotted JSON column name with nested path: `app.team` JSON,
        //    WHERE app.team.region IS NULL removes the 2 spans without region and keeps the 1 with it.
        for sql in delete_forms("app.team.region IS NULL") {
            let tdb = TempDb::open("del_app_team_json_nested");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN `app.team` JSON")
                .expect("add app.team JSON");
            let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
            let rows = [
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"s1\",\"app.team\":{{\"region\":\"eu\"}},\"start_ns\":{START_LLM_NS}}}"
                ),
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"s2\",\"app.team\":{{\"owner\":\"ops\"}},\"start_ns\":{START_RERANK_NS}}}"
                ),
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"s3\",\"start_ns\":{START_GEN_NS}}}"
                ),
            ];
            Route::Json.post(&http.addr, &rows);
            http.stop();
            if flushed {
                flush_to_segments(&tdb, "del_app_team_json_nested");
            }
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 2, "flushed={flushed} sql={sql}: deleted mismatch");
            let remaining_names: Vec<String> = tdb
                .db
                .query("SELECT name FROM spans ORDER BY start_ns")
                .expect("select remaining")
                .rows
                .into_iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                remaining_names,
                vec!["s1"],
                "flushed={flushed} sql={sql}: wrong surviving spans"
            );
        }

        // 9. Added column sharing a built-in name (`input_text`): when a span keeps its built-in
        //    value from `input_messages`, whole-row text search must still search `input_text`.
        for pred in [
            "input_text != '' AND NOT SEARCH_TEXT('keep')",
            "input_text != '' AND NOT PHRASE_SEARCH('please keep')",
            "input_text != '' AND NOT FUZZY_SEARCH('please')",
        ] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open("del_builtin_input_text_search");
                tdb.db
                    .query("ALTER TABLE spans ADD COLUMN input_text String")
                    .expect("add input_text");
                let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                let rows = [
                    format!(
                        "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"keep_span\",\"input_messages\":[{{\"role\":\"user\",\"content\":\"please keep\"}}],\"start_ns\":{START_LLM_NS}}}"
                    ),
                    format!(
                        "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"drop_span\",\"input_messages\":[{{\"role\":\"user\",\"content\":\"other message\"}}],\"start_ns\":{START_RERANK_NS}}}"
                    ),
                ];
                Route::Json.post(&http.addr, &rows);
                http.stop();
                if flushed {
                    flush_to_segments(&tdb, "del_builtin_input_text_search");
                }
                let deleted = delete_count(&tdb.db, &sql);
                assert_eq!(deleted, 1, "flushed={flushed} sql={sql}: deleted mismatch");
                let remaining_names: Vec<String> = tdb
                    .db
                    .query("SELECT name FROM spans ORDER BY start_ns")
                    .expect("select remaining")
                    .rows
                    .into_iter()
                    .map(|r| r[0].as_str().unwrap().to_string())
                    .collect();
                assert_eq!(
                    remaining_names,
                    vec!["keep_span"],
                    "flushed={flushed} sql={sql}: kept built-in input_text span must stay"
                );
            }
        }
    }
}

#[test]
fn test_delete_metadata_column_and_combined_predicates_http_ingest() {
    let delete_forms = |pred: &str| -> [String; 2] {
        [
            format!("DELETE FROM spans WHERE {pred}"),
            format!("ALTER TABLE spans DELETE WHERE {pred}"),
        ]
    };

    let long_note = "m".repeat(3000);
    let long_note_extra = format!(r#""metadata":{{"note":"{long_note}"}}"#);
    let long_note_eq_pred = format!("metadata.note = '{long_note}'");

    for flushed in [false, true] {
        // 1. Added column `metadata String`, 1 of 3 spans with value:
        //    - metadata.note IS NULL (3,000 letters) -> 2
        //    - spans.metadata.note IS NULL (3,000 letters, table-qualified) -> 2
        //    - metadata.note = '<3,000 letters>' -> 1
        for (label, pred, expected) in [
            ("meta_note_is_null", "metadata.note IS NULL", 2i64),
            ("spans_meta_note_is_null", "spans.metadata.note IS NULL", 2i64),
            ("meta_note_eq_3000", long_note_eq_pred.as_str(), 1i64),
        ] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open(label);
                tdb.db
                    .query("ALTER TABLE spans ADD COLUMN metadata String")
                    .expect("add metadata");
                post_three_http_spans(&tdb.db, &long_note_extra, flushed, &tdb);
                let deleted = delete_count(&tdb.db, &sql);
                assert_eq!(
                    deleted, expected,
                    "{label} (flushed={flushed}, sql={sql}): deleted mismatch"
                );
                assert_eq!(
                    span_count(&tdb.db),
                    3 - expected,
                    "{label} (flushed={flushed}, sql={sql}): remaining mismatch"
                );
            }
        }

        // 2. metadata.guardrail_policy IS NULL ({"name":"pii"}) -> 2
        for sql in delete_forms("metadata.guardrail_policy IS NULL") {
            let tdb = TempDb::open("meta_guardrail_policy");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN metadata String")
                .expect("add metadata");
            post_three_http_spans(
                &tdb.db,
                r#""metadata":{"guardrail_policy":{"name":"pii"}}"#,
                flushed,
                &tdb,
            );
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 2, "flushed={flushed} sql={sql}: deleted mismatch");
            assert_eq!(
                span_count(&tdb.db),
                1,
                "flushed={flushed} sql={sql}: remaining mismatch"
            );
        }

        // 3. Added column `metadata String`, span with `metadata.region` sent BEFORE the ALTER:
        //    `metadata.region IS NULL` -> 2, and `METADATA.region IS NULL` -> 2.
        //    Also `METADATA.region IS NULL` when sent AFTER the ALTER -> 2.
        for (label, pred, sent_before_alter) in [
            ("meta_region_before_alter", "metadata.region IS NULL", true),
            ("meta_upper_region_before_alter", "METADATA.region IS NULL", true),
            ("meta_upper_region_after_alter", "METADATA.region IS NULL", false),
        ] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open(label);
                if sent_before_alter {
                    let http =
                        spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                    let pre_row = [format!(
                        "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"s1\",\"metadata\":{{\"region\":\"eu\"}},\"start_ns\":{START_LLM_NS}}}"
                    )];
                    Route::Json.post(&http.addr, &pre_row);
                    http.stop();
                    tdb.db
                        .query("ALTER TABLE spans ADD COLUMN metadata String")
                        .expect("add metadata");
                    let http2 =
                        spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http2");
                    let post_rows = [
                        format!(
                            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"s2\",\"start_ns\":{START_RERANK_NS}}}"
                        ),
                        format!(
                            "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"s3\",\"start_ns\":{START_GEN_NS}}}"
                        ),
                    ];
                    Route::Json.post(&http2.addr, &post_rows);
                    http2.stop();
                    if flushed {
                        flush_to_segments(&tdb, label);
                    }
                } else {
                    tdb.db
                        .query("ALTER TABLE spans ADD COLUMN metadata String")
                        .expect("add metadata");
                    post_three_http_spans(
                        &tdb.db,
                        r#""metadata":{"region":"eu"}"#,
                        flushed,
                        &tdb,
                    );
                }
                let deleted = delete_count(&tdb.db, &sql);
                assert_eq!(
                    deleted, 2,
                    "{label} (flushed={flushed}, sql={sql}): deleted mismatch"
                );
                assert_eq!(
                    span_count(&tdb.db),
                    1,
                    "{label} (flushed={flushed}, sql={sql}): remaining mismatch"
                );
            }
        }

        // 4. Columns `metadata` and `team`, one span with `team = 'x'` and without `metadata`:
        //    `metadata.region IS NULL AND team = 'x'` -> removes 1.
        for sql in delete_forms("metadata.region IS NULL AND team = 'x'") {
            let tdb = TempDb::open("meta_and_team");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN metadata String, ADD COLUMN team String")
                .expect("add metadata and team");
            let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
            let rows = [
                // Has team='x' and NO metadata -> must be deleted
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"target_team_only\",\"team\":\"x\",\"start_ns\":{START_LLM_NS}}}"
                ),
                // Has team='x' AND metadata.region='eu' -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"has_both\",\"team\":\"x\",\"metadata\":{{\"region\":\"eu\"}},\"start_ns\":{START_RERANK_NS}}}"
                ),
                // Has team='y' and no metadata -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"other_team\",\"team\":\"y\",\"start_ns\":{START_GEN_NS}}}"
                ),
            ];
            Route::Json.post(&http.addr, &rows);
            http.stop();
            if flushed {
                flush_to_segments(&tdb, "meta_and_team");
            }
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 1, "flushed={flushed} sql={sql}: deleted mismatch");
            let remaining_names: Vec<String> = tdb
                .db
                .query("SELECT name FROM spans ORDER BY start_ns")
                .expect("select remaining")
                .rows
                .into_iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                remaining_names,
                vec!["has_both", "other_team"],
                "flushed={flushed} sql={sql}: wrong surviving spans"
            );
        }

        // 5. `attrs_string.region IS NULL AND metadata.env IS NULL AND team = 'x'`:
        //    removes ONLY the single span that fits all three.
        for sql in delete_forms("attrs_string.region IS NULL AND metadata.env IS NULL AND team = 'x'")
        {
            let tdb = TempDb::open("attr_map_meta_and_team");
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN metadata String, ADD COLUMN team String")
                .expect("add metadata and team");
            let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
            let span_4 = "a1b2c3d4e5f60004";
            let span_5 = "a1b2c3d4e5f60005";
            let rows = [
                // Has region only -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_LLM}\",\"name\":\"has_region\",\"team\":\"x\",\"attributes\":{{\"region\":\"eu\"}},\"start_ns\":{START_LLM_NS}}}"
                ),
                // Has metadata.env only -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_RERANK}\",\"name\":\"has_env\",\"team\":\"x\",\"metadata\":{{\"env\":\"prod\"}},\"start_ns\":{START_RERANK_NS}}}"
                ),
                // Wrong team -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{SPAN_GEN}\",\"name\":\"wrong_team\",\"team\":\"y\",\"start_ns\":{START_GEN_NS}}}"
                ),
                // Has both region and env -> must stay
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{span_4}\",\"name\":\"has_region_and_env\",\"team\":\"x\",\"attributes\":{{\"region\":\"us\"}},\"metadata\":{{\"env\":\"stage\"}},\"start_ns\":{}}}",
                    START_GEN_NS + 1_000_000_000
                ),
                // Fits all three (no region, no env, team='x') -> must be deleted
                format!(
                    "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"{span_5}\",\"name\":\"fits_all_three\",\"team\":\"x\",\"start_ns\":{}}}",
                    START_GEN_NS + 2_000_000_000
                ),
            ];
            Route::Json.post(&http.addr, &rows);
            http.stop();
            if flushed {
                flush_to_segments(&tdb, "attr_map_meta_and_team");
            }
            let deleted = delete_count(&tdb.db, &sql);
            assert_eq!(deleted, 1, "flushed={flushed} sql={sql}: deleted mismatch");
            let remaining_names: Vec<String> = tdb
                .db
                .query("SELECT name FROM spans ORDER BY start_ns")
                .expect("select remaining")
                .rows
                .into_iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                remaining_names,
                vec!["has_region", "has_env", "wrong_team", "has_region_and_env"],
                "flushed={flushed} sql={sql}: wrong surviving spans"
            );
        }

        // 6. Added column `attributes_extra String DEFAULT '{}'`:
        //    three spans, one with a 3,000-letter note (stored only in the column) and one with
        //    a short note: `attributes_extra->'note' IS NULL` (any letter case and behind `spans.`)
        //    removes 2 both normally and as a level 3 entry.
        let long_ae_note = "a".repeat(3000);
        for (note_label, extra_json) in [
            (
                "long_3000",
                format!(r#""attributes_extra":{{"note":"{long_ae_note}"}}"#),
            ),
            (
                "short",
                r#""attributes_extra":{"note":"short"}"#.to_string(),
            ),
        ] {
            for pred in [
                "attributes_extra->'note' IS NULL",
                "ATTRIBUTES_EXTRA->'note' IS NULL",
                "spans.attributes_extra->'note' IS NULL",
            ] {
                for as_level3_entry in [false, true] {
                    for sql in delete_forms(pred) {
                        let tdb = TempDb::open(&format!("ae_arrow_{note_label}"));
                        tdb.db
                            .query(
                                "ALTER TABLE spans ADD COLUMN attributes_extra String DEFAULT '{}'",
                            )
                            .expect("add attributes_extra");
                        post_three_http_spans(&tdb.db, &extra_json, flushed, &tdb);
                        let deleted = if as_level3_entry {
                            let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(
                                trajectdb::cluster::apply_level::LEVEL_DOTTED_ATTR_ROW_PATH,
                            );
                            delete_count(&tdb.db, &sql)
                        } else {
                            delete_count(&tdb.db, &sql)
                        };
                        assert_eq!(
                            deleted, 2,
                            "ae_arrow {note_label} l3={as_level3_entry} flushed={flushed} sql={sql}: deleted mismatch"
                        );
                        let remaining_names: Vec<String> = tdb
                            .db
                            .query("SELECT name FROM spans ORDER BY start_ns")
                            .expect("select remaining")
                            .rows
                            .into_iter()
                            .map(|r| r[0].as_str().unwrap().to_string())
                            .collect();
                        assert_eq!(
                            remaining_names,
                            vec!["s1"],
                            "ae_arrow {note_label} l3={as_level3_entry} flushed={flushed} sql={sql}: wrong survivors"
                        );
                    }
                }
            }
        }

        // 7. Combined #436 + #448: `metadata.region IS NULL AND NOT SEARCH_TEXT('keep')` with an
        //    added `input_text` column (plus `metadata String DEFAULT '{"note":"please keep"}'`).
        //    Verifies the per-row text-search skip list holds during rewritten metadata-map WHERE
        //    copies (skipping metadata's DEFAULT so the third span is deleted) while keeping
        //    built-in `input_messages` searchable and `metadata.region` spans intact.
        for pred in [
            "metadata.region IS NULL AND NOT SEARCH_TEXT('keep')",
            "metadata.region IS NULL AND input_text != '' AND NOT SEARCH_TEXT('keep')",
            "metadata.region IS NULL AND input_text != '' AND NOT PHRASE_SEARCH('please keep')",
            "metadata.region IS NULL AND input_text != '' AND NOT FUZZY_SEARCH('please')",
        ] {
            for as_level3_entry in [false, true] {
                for sql in delete_forms(pred) {
                    let tdb = TempDb::open("meta_and_search_text_skip");
                    tdb.db
                        .query("ALTER TABLE spans ADD COLUMN input_text String")
                        .expect("add input_text");
                    tdb.db
                        .query(
                            r#"ALTER TABLE spans ADD COLUMN metadata String DEFAULT '{"note":"please keep"}'"#,
                        )
                        .expect("add metadata");
                    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                    let rows = [
                        // Has metadata.region -> kept by rewritten copy
                        format!(
                            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_LLM}","name":"has_region","metadata":{{"region":"eu"}},"input_messages":[{{"role":"user","content":"other"}}],"start_ns":{START_LLM_NS}}}"#
                        ),
                        // Built-in input_messages contains 'please keep' -> kept (input_text not skipped)
                        format!(
                            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_RERANK}","name":"keep_builtin_input","input_messages":[{{"role":"user","content":"please keep"}}],"start_ns":{START_RERANK_NS}}}"#
                        ),
                        // No metadata, other input -> metadata gets DEFAULT '{"note":"please keep"}'
                        // which must be skipped on both original WHERE and rewritten copy -> deleted
                        format!(
                            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_GEN}","name":"drop_default_meta","input_messages":[{{"role":"user","content":"other"}}],"start_ns":{START_GEN_NS}}}"#
                        ),
                    ];
                    Route::Json.post(&http.addr, &rows);
                    http.stop();
                    if flushed {
                        flush_to_segments(&tdb, "meta_and_search_text_skip");
                    }
                    let deleted = if as_level3_entry {
                        let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(
                            trajectdb::cluster::apply_level::LEVEL_DOTTED_ATTR_ROW_PATH,
                        );
                        delete_count(&tdb.db, &sql)
                    } else {
                        delete_count(&tdb.db, &sql)
                    };
                    assert_eq!(
                        deleted, 1,
                        "combined skip guard l3={as_level3_entry} flushed={flushed} sql={sql}: deleted mismatch"
                    );
                    let remaining_names: Vec<String> = tdb
                        .db
                        .query("SELECT name FROM spans ORDER BY start_ns")
                        .expect("select remaining")
                        .rows
                        .into_iter()
                        .map(|r| r[0].as_str().unwrap().to_string())
                        .collect();
                    assert_eq!(
                        remaining_names,
                        vec!["has_region", "keep_builtin_input"],
                        "combined skip guard l3={as_level3_entry} flushed={flushed} sql={sql}: wrong survivors"
                    );
                }
            }
        }
    }

    // Guard: a custom table with its own column named `attributes_extra` keeps the exact same
    // behaviour for `attributes_extra->'note'` as before (does NOT bind as a Map subscript and
    // behaves identically to `attributes->'note'`, while `attributes_extra['note']` still reads
    // the custom Map column).
    let tdb = TempDb::open("custom_table_attributes_extra_arrow_guard");
    tdb.db
        .query(
            "CREATE TABLE custom_ae_map (id UInt64, attributes_extra Map(String, String), attributes Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .expect("create custom_ae_map");
    tdb.db
        .query(
            "INSERT INTO custom_ae_map VALUES (1, map('note', 'from_extra'), map('note', 'from_attrs')), (2, map('other', 'x'), map('note', 'from_attrs'))",
        )
        .expect("insert custom_ae_map");
    tdb.db
        .query(
            "CREATE TABLE custom_ae_only (id UInt64, attributes_extra String) ENGINE = MergeTree ORDER BY id",
        )
        .expect("create custom_ae_only");
    tdb.db
        .query(
            r#"INSERT INTO custom_ae_only VALUES (1, '{"note":"only_extra"}'), (2, '{}')"#,
        )
        .expect("insert custom_ae_only");
    for flushed in [false, true] {
        if flushed {
            tdb.db.custom_tables().flush_table("custom_ae_map").unwrap();
            tdb.db
                .custom_tables()
                .flush_table("custom_ae_only")
                .unwrap();
        }
        let arrow_rows = tdb
            .db
            .query("SELECT id, attributes_extra->'note' FROM custom_ae_map ORDER BY id")
            .unwrap()
            .rows;
        let attrs_arrow_rows = tdb
            .db
            .query("SELECT id, attributes->'note' FROM custom_ae_map ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(
            arrow_rows, attrs_arrow_rows,
            "flushed={flushed}: attributes_extra->'note' must match attributes->'note' on custom table"
        );
        let qual_arrow_rows = tdb
            .db
            .query("SELECT t.id, t.attributes_extra->'note' FROM custom_ae_map AS t ORDER BY t.id")
            .unwrap()
            .rows;
        assert_eq!(
            qual_arrow_rows, attrs_arrow_rows,
            "flushed={flushed}: qualified t.attributes_extra->'note' must match attributes->'note'"
        );
        let sub_rows = tdb
            .db
            .query("SELECT id, attributes_extra['note'] FROM custom_ae_map ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(
            sub_rows,
            vec![
                vec![
                    trajectdb::codec::json::JsonValue::Int(1),
                    trajectdb::codec::json::JsonValue::String("from_extra".into()),
                ],
                vec![
                    trajectdb::codec::json::JsonValue::Int(2),
                    trajectdb::codec::json::JsonValue::String("".into()),
                ],
            ],
            "flushed={flushed}: bracket subscript must keep reading custom Map column"
        );
        let only_arrow_rows = tdb
            .db
            .query("SELECT id, attributes_extra->'note' FROM custom_ae_only ORDER BY id")
            .unwrap()
            .rows;
        let only_attrs_rows = tdb
            .db
            .query("SELECT id, attributes->'note' FROM custom_ae_only ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(
            only_arrow_rows, only_attrs_rows,
            "flushed={flushed}: custom table with String attributes_extra must keep arrow behaviour"
        );
        let custom_deleted = tdb
            .db
            .query("DELETE FROM custom_ae_map WHERE attributes_extra->'note' = 'from_extra'")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(
            custom_deleted, 0,
            "flushed={flushed}: DELETE on custom table must keep arrow behaviour"
        );
    }
}

fn assert_attrs_string_long_and_nested_queries(
    db: &TrajectDb,
    route: &str,
    phase: &str,
    expected_notes: &[String],
) {
    let ctx = format!("{route} ({phase})");

    let notes = first_column_strings(
        db,
        "SELECT attrs_string['note'] FROM spans ORDER BY span_id ASC",
    );
    assert_eq!(
        notes, expected_notes,
        "{ctx}: SELECT attrs_string['note'] must return exact values (including 2047, 2048, 3000 bytes)"
    );

    assert_eq!(
        count(
            db,
            "SELECT count() FROM spans WHERE attrs_string.note IS NULL"
        ),
        Some(0),
        "{ctx}: attrs_string.note IS NULL must match 0 spans"
    );

    let cfgs = first_column_strings(
        db,
        "SELECT attrs_string['cfg'] FROM spans ORDER BY span_id ASC",
    );
    assert_eq!(
        cfgs,
        vec![r#"{"a":1}"#.to_string(); expected_notes.len()],
        "{ctx}: SELECT attrs_string['cfg'] must return serialized object"
    );

    let items = first_column_strings(
        db,
        "SELECT attrs_string['items'] FROM spans ORDER BY span_id ASC",
    );
    assert_eq!(
        items,
        vec!["[1,2]".to_string(); expected_notes.len()],
        "{ctx}: SELECT attrs_string['items'] must return serialized list"
    );

    db.query("DELETE FROM spans WHERE attrs_string['note'] IS NULL")
        .unwrap_or_else(|e| panic!("{ctx}: DELETE failed: {e}"));
    assert_eq!(
        count(db, "SELECT count() FROM spans"),
        Some(expected_notes.len() as i64),
        "{ctx}: DELETE WHERE attrs_string['note'] IS NULL must remove 0 spans"
    );
    assert_eq!(
        first_column_strings(
            db,
            "SELECT attrs_string['note'] FROM spans ORDER BY span_id ASC"
        ),
        expected_notes,
        "{ctx}: attrs_string['note'] must still read back after DELETE ... IS NULL"
    );
}

fn run_attrs_string_long_text_test(route: Route, label: &str) {
    let tdb = TempDb::open(label);
    let db = &tdb.db;
    db.query("ALTER TABLE spans ADD COLUMN attrs_string Map(String, String)")
        .expect("add attrs_string column");
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let note_2047 = "a".repeat(2047);
    let note_2048 = "b".repeat(2048);
    let note_3000 = "c".repeat(3000);
    let expected_notes = vec![note_2047.clone(), note_2048.clone(), note_3000.clone()];
    let rows = vec![
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_LLM}","name":"s2047","start_ns":{START_LLM_NS},"attrs_string":{{"note":"{note_2047}","cfg":{{"a":1}},"items":[1,2]}}}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_RERANK}","name":"s2048","start_ns":{START_RERANK_NS},"attrs_string":{{"note":"{note_2048}","cfg":{{"a":1}},"items":[1,2]}}}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_GEN}","name":"s3000","start_ns":{START_GEN_NS},"attrs_string":{{"note":"{note_3000}","cfg":{{"a":1}},"items":[1,2]}}}}"#
        ),
    ];

    route.post(&http.addr, &rows);
    assert_attrs_string_long_and_nested_queries(db, route.label(), "memtable", &expected_notes);
    flush_to_segments(&tdb, route.label());
    assert_attrs_string_long_and_nested_queries(db, route.label(), "flushed", &expected_notes);

    http.stop();
}

fn assert_attrs_string_survives_metadata_note(
    db: &TrajectDb,
    route: &str,
    phase: &str,
    expected_notes: &[String],
) {
    let ctx = format!("{route} ({phase})");
    assert_eq!(
        first_column_strings(
            db,
            "SELECT attrs_string['note'] FROM spans ORDER BY span_id ASC"
        ),
        expected_notes,
        "{ctx}: attrs_string['note'] must read the attrs_string value alongside a long metadata note"
    );
    assert_eq!(
        count(
            db,
            "SELECT count() FROM spans WHERE attrs_string.note IS NULL"
        ),
        Some(0),
        "{ctx}: attrs_string.note IS NULL must match 0 spans"
    );
    db.query("DELETE FROM spans WHERE attrs_string['note'] IS NULL")
        .unwrap_or_else(|e| panic!("{ctx}: DELETE failed: {e}"));
    assert_eq!(
        count(db, "SELECT count() FROM spans"),
        Some(expected_notes.len() as i64),
        "{ctx}: DELETE WHERE attrs_string['note'] IS NULL must remove 0 spans"
    );
}

fn run_attrs_string_metadata_coexistence_test(route: Route, label: &str) {
    let tdb = TempDb::open(label);
    let db = &tdb.db;
    db.query(
        "ALTER TABLE spans \
         ADD COLUMN attrs_string Map(String, String), \
         ADD COLUMN metadata String DEFAULT '{}'",
    )
    .expect("add attrs_string and metadata columns");
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let long_a = "a".repeat(3000);
    let short_a = "short-obj-note".to_string();
    let long_b = "b".repeat(3000);
    let short_b = "short-text-note".to_string();
    let long_meta = "m".repeat(3000);
    let meta_json_text = format!(r#"{{\"note\":\"{long_meta}\"}}"#);
    let expected_notes = vec![
        long_a.clone(),
        short_a.clone(),
        long_b.clone(),
        short_b.clone(),
    ];

    let rows = vec![
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"a1b2c3d4e5f60011","name":"long_obj","start_ns":{START_LLM_NS},"attrs_string":{{"note":"{long_a}"}},"metadata":{{"note":"{long_meta}"}}}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"a1b2c3d4e5f60012","name":"short_obj","start_ns":{START_RERANK_NS},"attrs_string":{{"note":"{short_a}"}},"metadata":{{"note":"{long_meta}"}}}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"a1b2c3d4e5f60013","name":"long_text","start_ns":{START_GEN_NS},"attrs_string":{{"note":"{long_b}"}},"metadata":"{meta_json_text}"}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"a1b2c3d4e5f60014","name":"short_text","start_ns":{},"attrs_string":{{"note":"{short_b}"}},"metadata":"{meta_json_text}"}}"#,
            START_GEN_NS + 1_000_000_000
        ),
    ];

    route.post(&http.addr, &rows);
    assert_attrs_string_survives_metadata_note(db, route.label(), "memtable", &expected_notes);
    flush_to_segments(&tdb, route.label());
    assert_attrs_string_survives_metadata_note(db, route.label(), "flushed", &expected_notes);

    http.stop();
}

#[test]
fn test_json_route_attrs_string_long_text_and_nested_values() {
    run_attrs_string_long_text_test(Route::Json, "json_attrs_string_long");
}

#[test]
fn test_jsoneachrow_route_attrs_string_long_text_and_nested_values() {
    run_attrs_string_long_text_test(Route::JsonEachRow, "jer_attrs_string_long");
}

#[test]
fn test_json_route_attrs_string_note_survives_long_metadata_note() {
    run_attrs_string_metadata_coexistence_test(Route::Json, "json_attrs_string_meta");
}

#[test]
fn test_jsoneachrow_route_attrs_string_note_survives_long_metadata_note() {
    run_attrs_string_metadata_coexistence_test(Route::JsonEachRow, "jer_attrs_string_meta");
}

fn run_attr_map_json_text_http_test(route: Route, as_map: bool, flush_first: bool, label: &str) {
    let tdb = TempDb::open(label);
    let db = &tdb.db;
    let ddl = if as_map {
        "ALTER TABLE spans          ADD COLUMN attrs_string Map(String, String),          ADD COLUMN attrs_number Map(String, Float64),          ADD COLUMN attrs_bool Map(String, Bool)"
    } else {
        "ALTER TABLE spans          ADD COLUMN attrs_string String DEFAULT '{}',          ADD COLUMN attrs_number String DEFAULT '{}',          ADD COLUMN attrs_bool String DEFAULT '{}'"
    };
    db.query(ddl).expect("add typed attr map columns");
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let long_note = "v".repeat(2500);
    let rows = vec![
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_LLM}","name":"jt_str","start_ns":{START_LLM_NS},"attrs_string":"{{\"region\":\"eu\",\"note\":\"{long_note}\"}}"}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_RERANK}","name":"jt_num","start_ns":{START_RERANK_NS},"attrs_number":"{{\"size\":5,\"score\":\"3.5\"}}"}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_GEN}","name":"jt_bool","start_ns":{START_GEN_NS},"attrs_bool":"{{\"ok\":true,\"cached\":\"1\"}}"}}"#
        ),
    ];

    route.post(&http.addr, &rows);
    if flush_first {
        flush_to_segments(&tdb, label);
    }

    let ctx = format!("{label} (route={}, as_map={as_map}, flushed={flush_first})", route.label());
    for (pred, desc) in [
        ("attrs_string['region'] = 'eu'", "attrs_string subscript"),
        ("attrs_string.region = 'eu'", "attrs_string dotted"),
        (&format!("attrs_string['note'] = '{long_note}'"), "attrs_string long text"),
        ("attrs_number['size'] = 5", "attrs_number subscript int"),
        ("attrs_number.score = 3.5", "attrs_number dotted float"),
        ("attrs_bool['ok'] = true", "attrs_bool subscript"),
        ("attrs_bool.cached = true", "attrs_bool dotted"),
    ] {
        assert_eq!(
            count(db, &format!("SELECT count() FROM spans WHERE {pred}")),
            Some(1),
            "{ctx}: count() must be 1 for {desc} ({pred})"
        );
    }

    assert_eq!(
        delete_count(db, "DELETE FROM spans WHERE attrs_string['region'] = 'eu'"),
        1,
        "{ctx}: DELETE by attrs_string value must remove 1"
    );
    assert_eq!(
        delete_count(db, "DELETE FROM spans WHERE attrs_number['size'] = 5"),
        1,
        "{ctx}: DELETE by attrs_number value must remove 1"
    );
    assert_eq!(
        delete_count(db, "DELETE FROM spans WHERE attrs_bool['ok'] = true"),
        1,
        "{ctx}: DELETE by attrs_bool value must remove 1"
    );
    assert_eq!(
        count(db, "SELECT count() FROM spans"),
        Some(0),
        "{ctx}: all 3 spans must be deleted"
    );

    http.stop();
}

#[test]
fn test_json_route_attr_map_json_text_string_and_map_cols() {
    for as_map in [false, true] {
        for flush_first in [false, true] {
            let tag = format!("json_jt_m{}_f{}", usize::from(as_map), usize::from(flush_first));
            run_attr_map_json_text_http_test(Route::Json, as_map, flush_first, &tag);
        }
    }
}

#[test]
fn test_jsoneachrow_route_attr_map_json_text_string_and_map_cols() {
    for as_map in [false, true] {
        for flush_first in [false, true] {
            let tag = format!("jer_jt_m{}_f{}", usize::from(as_map), usize::from(flush_first));
            run_attr_map_json_text_http_test(Route::JsonEachRow, as_map, flush_first, &tag);
        }
    }
}

fn assert_attrs_number_and_bool_survive_metadata(db: &TrajectDb, route: &str, phase: &str) {
    let ctx = format!("{route} ({phase})");
    assert_eq!(
        count(db, "SELECT count() FROM spans WHERE attrs_number['size'] = 5"),
        Some(2),
        "{ctx}: attrs_number['size'] must read 5 alongside object metadata.size"
    );
    assert_eq!(
        count(db, "SELECT count() FROM spans WHERE attrs_number.size IS NULL"),
        Some(0),
        "{ctx}: attrs_number.size IS NULL must match 0 spans"
    );
    assert_eq!(
        count(db, "SELECT count() FROM spans WHERE attrs_bool['ok'] = true"),
        Some(2),
        "{ctx}: attrs_bool['ok'] must read true alongside object metadata.ok"
    );
    assert_eq!(
        count(db, "SELECT count() FROM spans WHERE attrs_bool.ok IS NULL"),
        Some(0),
        "{ctx}: attrs_bool.ok IS NULL must match 0 spans"
    );
    assert_eq!(
        delete_count(db, "DELETE FROM spans WHERE attrs_number['size'] IS NULL"),
        0,
        "{ctx}: DELETE WHERE attrs_number['size'] IS NULL must remove 0 spans"
    );
    assert_eq!(
        delete_count(db, "DELETE FROM spans WHERE attrs_bool['ok'] IS NULL"),
        0,
        "{ctx}: DELETE WHERE attrs_bool['ok'] IS NULL must remove 0 spans"
    );
}

fn run_attrs_number_bool_metadata_coexistence_test(route: Route, label: &str) {
    let tdb = TempDb::open(label);
    let db = &tdb.db;
    db.query(
        "ALTER TABLE spans \
         ADD COLUMN attrs_number Map(String, Float64), \
         ADD COLUMN attrs_bool Map(String, Bool), \
         ADD COLUMN metadata String DEFAULT '{}'",
    )
    .expect("add attrs_number, attrs_bool, and metadata columns");
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let rows = vec![
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_LLM}","name":"nb_obj","start_ns":{START_LLM_NS},"attrs_number":{{"size":5}},"attrs_bool":{{"ok":true}},"metadata":{{"size":{{"w":1}},"ok":{{"w":2}}}}}}"#
        ),
        format!(
            r#"{{"trace_id":"{TRACE}","span_id":"{SPAN_RERANK}","name":"nb_text","start_ns":{START_RERANK_NS},"attrs_number":"{{\"size\":5}}","attrs_bool":"{{\"ok\":true}}","metadata":"{{\"size\":{{\"w\":1}},\"ok\":{{\"w\":2}}}}"}}"#
        ),
    ];

    route.post(&http.addr, &rows);
    assert_attrs_number_and_bool_survive_metadata(db, route.label(), "memtable");
    flush_to_segments(&tdb, route.label());
    assert_attrs_number_and_bool_survive_metadata(db, route.label(), "flushed");
    assert_eq!(
        delete_count(db, "DELETE FROM spans WHERE attrs_number['size'] = 5 AND attrs_bool['ok'] = true"),
        2,
        "{}: DELETE by preserved attrs_number and attrs_bool values must remove 2 spans",
        route.label()
    );
    assert_eq!(count(db, "SELECT count() FROM spans"), Some(0));

    http.stop();
}

#[test]
fn test_json_route_attrs_number_and_bool_survive_metadata_object() {
    run_attrs_number_bool_metadata_coexistence_test(Route::Json, "json_attrs_nb_meta");
}

#[test]
fn test_jsoneachrow_route_attrs_number_and_bool_survive_metadata_object() {
    run_attrs_number_bool_metadata_coexistence_test(Route::JsonEachRow, "jer_attrs_nb_meta");
}
