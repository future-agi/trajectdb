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

        // 2b. Dotted column literally named `metadata.region`:
        //     `metadata.region = 'eu'` -> 1, `metadata.region IS NULL` -> 2 (bare and `spans.`-qualified)
        for (pred, expected) in [
            ("metadata.region = 'eu'", 1i64),
            ("metadata.region IS NULL", 2i64),
            ("spans.metadata.region = 'eu'", 1i64),
            ("spans.metadata.region IS NULL", 2i64),
        ] {
            for sql in delete_forms(pred) {
                let tdb = TempDb::open("del_meta_region_col");
                tdb.db
                    .query("ALTER TABLE spans ADD COLUMN `metadata.region` String")
                    .expect("add metadata.region");
                post_three_http_spans(&tdb.db, "\"metadata.region\":\"eu\"", flushed, &tdb);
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


fn open_no_cache_db(label: &str, configure: impl FnOnce(&mut DbConfig)) -> TempDb {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v10_added_default_sel_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let mut cfg = DbConfig::new(&dir);
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    configure(&mut cfg);
    let db = TrajectDb::open(cfg).expect("open trajectdb");
    TempDb { dir, db }
}

#[allow(clippy::too_many_arguments)]
fn make_default_filter_span(
    tid: trajectdb::TraceId,
    sid_num: u64,
    parent_sid: Option<trajectdb::SpanId>,
    name: &str,
    model: &str,
    start_ns: u64,
    output_text: &str,
    attrs: &[(&str, JsonValue)],
) -> trajectdb::Span {
    let mut sp = trajectdb::Span {
        trace_id: tid,
        span_id: trajectdb::SpanId(sid_num.to_be_bytes()),
        parent_span_id: parent_sid,
        name: name.to_string(),
        model: model.to_string(),
        kind: trajectdb::model::span::SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 1_000_000,
        output_text: output_text.to_string(),
        ..Default::default()
    };
    for (k, v) in attrs {
        sp.attributes.insert((*k).to_string(), v.clone());
    }
    sp
}

#[test]
fn test_select_added_column_default_filter_cases_1_to_3() {
    use trajectdb::{EvalScore, ScoreSource, SpanId, TraceId};

    let case1_preds: &[(&str, i64)] = &[
        ("prompt_version = 'v1'", 2),
        ("prompt_version IN ('v1')", 2),
        ("prompt_version != 'v2'", 2),
        ("prompt_version LIKE 'v1%'", 2),
        ("NOT (prompt_version = 'v2')", 2),
        ("prompt_version NOT IN ('v2')", 2),
        ("prompt_version = 'v2'", 1),
        ("prompt_version IS NULL", 0),
        ("prompt_version IS NOT NULL", 3),
        ("prompt_version < 'v2'", 2),
        ("upper(prompt_version) = 'V1'", 2),
    ];

    // Case 1: single-table filters on `prompt_version LowCardinality(String) DEFAULT 'v1'`
    // with spans none, v1, v2, plus fast self-join of spans with spans.
    {
        let tdb = open_no_cache_db("case1_single", |_| {});
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'")
            .unwrap();
        let tid = TraceId([0x11; 16]);
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(tid, 1, None, "s_none", "m1", START_LLM_NS, "alpha", &[]),
                make_default_filter_span(
                    tid,
                    2,
                    None,
                    "s_v1",
                    "m2",
                    START_RERANK_NS,
                    "beta",
                    &[("prompt_version", JsonValue::String("v1".into()))],
                ),
                make_default_filter_span(
                    tid,
                    3,
                    None,
                    "s_v2",
                    "m3",
                    START_GEN_NS,
                    "gamma",
                    &[("prompt_version", JsonValue::String("v2".into()))],
                ),
            ])
            .unwrap();

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "case1_single");
            }
            for &(pred, expected) in case1_preds {
                let sql = format!("SELECT count() FROM spans WHERE {pred}");
                assert_eq!(
                    count(&tdb.db, &sql),
                    Some(expected),
                    "Case 1 single flushed={flushed} sql={sql}"
                );
                let qualified_pred = pred.replace("prompt_version", "spans.prompt_version");
                let qualified_sql = format!("SELECT count() FROM spans WHERE {qualified_pred}");
                assert_eq!(
                    count(&tdb.db, &qualified_sql),
                    Some(expected),
                    "Case 1 qualified flushed={flushed} sql={qualified_sql}"
                );
            }
        }
    }

    // Case 1 self-join: all Case 1 predicates on the fast join of spans with spans
    // (especially `c.prompt_version IS NULL` -> 0 and parent default filter).
    {
        let tdb = open_no_cache_db("case1_self_join", |_| {});
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'")
            .unwrap();
        let tid = TraceId([0x12; 16]);
        let parent_sid = SpanId(100u64.to_be_bytes());
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(
                    tid,
                    100,
                    None,
                    "root",
                    "m_root",
                    START_LLM_NS - 1_000_000,
                    "root",
                    &[],
                ),
                make_default_filter_span(
                    tid,
                    101,
                    Some(parent_sid),
                    "c_none",
                    "m1",
                    START_LLM_NS,
                    "alpha",
                    &[],
                ),
                make_default_filter_span(
                    tid,
                    102,
                    Some(parent_sid),
                    "c_v1",
                    "m2",
                    START_RERANK_NS,
                    "beta",
                    &[("prompt_version", JsonValue::String("v1".into()))],
                ),
                make_default_filter_span(
                    tid,
                    103,
                    Some(parent_sid),
                    "c_v2",
                    "m3",
                    START_GEN_NS,
                    "gamma",
                    &[("prompt_version", JsonValue::String("v2".into()))],
                ),
            ])
            .unwrap();

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "case1_self_join");
            }
            for &(pred, expected) in case1_preds {
                let c_pred = pred.replace("prompt_version", "c.prompt_version");
                let sql = format!(
                    "SELECT count() FROM spans c INNER JOIN spans p \
                     ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id \
                     WHERE {c_pred}"
                );
                assert_eq!(
                    count(&tdb.db, &sql),
                    Some(expected),
                    "Case 1 self-join child flushed={flushed} sql={sql}"
                );
            }
            // Parent relies on DEFAULT 'v1'.
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p \
                     ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id \
                     WHERE p.prompt_version = 'v1'"
                ),
                Some(3),
                "Case 1 self-join parent = 'v1' flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p \
                     ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id \
                     WHERE p.prompt_version IS NULL"
                ),
                Some(0),
                "Case 1 self-join parent IS NULL flushed={flushed}"
            );
        }
    }

    // Case 2: compound AND/OR/NOT with built-in column and second added column with DEFAULT,
    // comparison of two added columns, coalesce(), and CASE.
    {
        let tdb = open_no_cache_db("case2_compound", |_| {});
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'")
            .unwrap();
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'prod'")
            .unwrap();
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN service_name String DEFAULT 'v1'")
            .unwrap();
        let tid = TraceId([0x22; 16]);
        tdb.db
            .ingest_spans(vec![
                // Effective: (v1, prod, v1), model=gpt-4
                make_default_filter_span(tid, 1, None, "s1", "gpt-4", START_LLM_NS, "a", &[]),
                // Effective: (v1, staging, v1), model=gpt-4
                make_default_filter_span(
                    tid,
                    2,
                    None,
                    "s2",
                    "gpt-4",
                    START_RERANK_NS,
                    "b",
                    &[
                        ("prompt_version", JsonValue::String("v1".into())),
                        ("environment", JsonValue::String("staging".into())),
                    ],
                ),
                // Effective: (v2, prod, api), model=claude
                make_default_filter_span(
                    tid,
                    3,
                    None,
                    "s3",
                    "claude",
                    START_GEN_NS,
                    "c",
                    &[
                        ("prompt_version", JsonValue::String("v2".into())),
                        ("service_name", JsonValue::String("api".into())),
                    ],
                ),
                // Effective: (v2, v2, v2), model=claude
                make_default_filter_span(
                    tid,
                    4,
                    None,
                    "s4",
                    "claude",
                    START_GEN_NS + 1_000_000_000,
                    "d",
                    &[
                        ("prompt_version", JsonValue::String("v2".into())),
                        ("environment", JsonValue::String("v2".into())),
                        ("service_name", JsonValue::String("v2".into())),
                    ],
                ),
            ])
            .unwrap();

        let case2_checks: &[(&str, i64)] = &[
            ("prompt_version = 'v1' AND model = 'gpt-4'", 2),
            ("prompt_version = 'v1' OR model = 'claude'", 4),
            ("NOT (prompt_version = 'v2' AND model = 'claude')", 2),
            ("NOT (prompt_version = 'v1' OR model = 'claude')", 0),
            ("prompt_version = 'v1' AND environment = 'prod'", 1),
            ("prompt_version = 'v1' OR environment = 'prod'", 3),
            ("NOT (prompt_version = 'v2' OR environment = 'staging')", 1),
            ("prompt_version = 'v1' AND environment != 'staging'", 1),
            ("prompt_version = environment", 1),
            ("prompt_version != environment", 3),
            ("prompt_version = service_name", 3),
            ("coalesce(prompt_version, 'x') = 'v1'", 2),
            ("coalesce(prompt_version, 'x') = 'x'", 0),
            ("CASE WHEN prompt_version = 'v1' THEN 1 ELSE 0 END = 1", 2),
            (
                "CASE WHEN prompt_version = 'v1' AND environment = 'prod' THEN 'hit' ELSE 'miss' END = 'hit'",
                1,
            ),
            ("CASE prompt_version WHEN 'v1' THEN 'ok' ELSE 'no' END = 'ok'", 2),
        ];

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "case2_compound");
            }
            for &(pred, expected) in case2_checks {
                let sql = format!("SELECT count() FROM spans WHERE {pred}");
                assert_eq!(
                    count(&tdb.db, &sql),
                    Some(expected),
                    "Case 2 flushed={flushed} sql={sql}"
                );
            }
        }
    }

    // Case 3: table alias `FROM spans s`, both fast joins (`spans JOIN spans`, `spans JOIN scores`),
    // text search, SIMILAR_TO, GROUP BY model, ORDER BY start_time LIMIT 1, `countIf(...)`,
    // and one span with `_version` (LWW).
    {
        let tdb = open_no_cache_db("case3_paths", |_| {});
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'")
            .unwrap();
        let tid = TraceId([0x33; 16]);
        let parent_sid = SpanId(200u64.to_be_bytes());
        let s_none_sid = SpanId(201u64.to_be_bytes());
        let s_v1_sid = SpanId(202u64.to_be_bytes());
        let s_v2_sid = SpanId(203u64.to_be_bytes());
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(
                    tid,
                    200,
                    None,
                    "root",
                    "m_root",
                    START_LLM_NS - 1_000_000_000,
                    "unrelated root payload",
                    &[("prompt_version", JsonValue::String("root".into()))],
                ),
                make_default_filter_span(
                    tid,
                    201,
                    Some(parent_sid),
                    "s_none",
                    "m_alpha",
                    START_LLM_NS,
                    "needle alpha document",
                    &[],
                ),
                make_default_filter_span(
                    tid,
                    202,
                    Some(parent_sid),
                    "s_v1",
                    "m_beta",
                    START_RERANK_NS,
                    "needle alpha beta document",
                    &[("prompt_version", JsonValue::String("v1".into()))],
                ),
                make_default_filter_span(
                    tid,
                    203,
                    Some(parent_sid),
                    "s_v2",
                    "m_gamma",
                    START_GEN_NS,
                    "needle alpha gamma document",
                    &[("prompt_version", JsonValue::String("v2".into()))],
                ),
            ])
            .unwrap();
        for (idx, sid) in [s_none_sid, s_v1_sid, s_v2_sid].into_iter().enumerate() {
            tdb.db
                .put_score(EvalScore {
                    score_id: format!("sc-{idx}"),
                    trace_id: tid,
                    span_id: Some(sid),
                    name: "quality".into(),
                    value_num: Some(0.9),
                    value_bool: None,
                    value_cat: None,
                    source: ScoreSource::Heuristic,
                    evaluator_version: String::new(),
                    rationale: String::new(),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    created_ns: START_LLM_NS + idx as u64,
                    version_ns: START_LLM_NS + idx as u64,
                })
                .unwrap();
        }

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "case3_paths");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans s WHERE s.prompt_version = 'v1'"),
                Some(2),
                "Case 3 alias = 'v1' flushed={flushed}"
            );
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans s WHERE s.prompt_version IS NULL"),
                Some(0),
                "Case 3 alias IS NULL flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p \
                     ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id \
                     WHERE c.prompt_version = 'v1'"
                ),
                Some(2),
                "Case 3 spans-spans fast join flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc \
                     ON s.span_id = sc.span_id \
                     WHERE s.prompt_version = 'v1'"
                ),
                Some(2),
                "Case 3 spans-scores fast join flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc \
                     ON s.span_id = sc.span_id \
                     WHERE s.prompt_version IS NULL"
                ),
                Some(0),
                "Case 3 spans-scores fast join IS NULL flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans WHERE SEARCH_TEXT('needle') AND prompt_version = 'v1'"
                ),
                Some(2),
                "Case 3 SEARCH_TEXT flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans WHERE MATCHES 'needle' AND prompt_version = 'v1'"
                ),
                Some(2),
                "Case 3 MATCHES flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans WHERE SIMILAR_TO 'needle alpha' TOP 10 AND prompt_version = 'v1'"
                ),
                Some(2),
                "Case 3 SIMILAR_TO flushed={flushed}"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    "SELECT name FROM spans WHERE SIMILAR_TO 'needle alpha document' TOP 1 AND prompt_version = 'v1'"
                ),
                vec!["s_none"],
                "Case 3 SIMILAR_TO TOP 1 must rank defaulted span flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans WHERE SIMILAR_TO 'needle alpha' TOP 10 AND prompt_version IS NULL"
                ),
                Some(0),
                "Case 3 SIMILAR_TO IS NULL flushed={flushed}"
            );
            let grp = tdb
                .db
                .query(
                    "SELECT model, count() FROM spans WHERE prompt_version = 'v1' \
                     GROUP BY model ORDER BY model ASC",
                )
                .unwrap();
            assert_eq!(
                grp.rows,
                vec![
                    vec![JsonValue::String("m_alpha".into()), JsonValue::Int(1)],
                    vec![JsonValue::String("m_beta".into()), JsonValue::Int(1)],
                ],
                "Case 3 GROUP BY model flushed={flushed}"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    "SELECT name FROM spans WHERE prompt_version = 'v1' ORDER BY start_time ASC LIMIT 1"
                ),
                vec!["s_none"],
                "Case 3 ORDER BY start_time LIMIT 1 flushed={flushed}"
            );
            assert_eq!(
                count(&tdb.db, "SELECT countIf(prompt_version = 'v1') FROM spans"),
                Some(2),
                "Case 3 countIf = 'v1' flushed={flushed}"
            );
            assert_eq!(
                count(&tdb.db, "SELECT countIf(prompt_version IS NULL) FROM spans"),
                Some(0),
                "Case 3 countIf IS NULL flushed={flushed}"
            );
            assert_eq!(
                count(&tdb.db, "SELECT countIf(prompt_version != 'v2') FROM spans"),
                Some(3),
                "Case 3 countIf != 'v2' flushed={flushed}"
            );
        }

        // Now add one span with `_version` so read-time LWW is active (both LWW fast agg and LWW row fallback).
        tdb.db
            .ingest_spans(vec![make_default_filter_span(
                tid,
                204,
                None,
                "s_lww_none",
                "m_lww",
                START_GEN_NS + 1_000_000_000,
                "lww payload",
                &[("_version", JsonValue::Int(1))],
            )])
            .unwrap();
        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "case3_lww");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE prompt_version = 'v1'"),
                Some(3),
                "Case 3 LWW fast agg = 'v1' flushed={flushed}"
            );
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE prompt_version IS NULL"),
                Some(0),
                "Case 3 LWW fast agg IS NULL flushed={flushed}"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    "SELECT name FROM spans WHERE prompt_version = 'v1' ORDER BY start_ns ASC"
                ),
                vec!["s_none", "s_v1", "s_lww_none"],
                "Case 3 LWW row fallback flushed={flushed}"
            );
        }
    }

    // Fast-path promoted columns (`environment` and `service_name`): unlike `prompt_version`
    // (which falls back to the row path), these exercise `Ranking::try_columnar` (`SIMILAR_TO`),
    // the `*_IF` rewrite + vectorized span agg (`countIf`), and `try_lww_fast_agg` (LWW).
    for (col, def_val, other_val) in [
        ("environment", "prod", "staging"),
        ("service_name", "api", "worker"),
    ] {
        use trajectdb::query::executor::execute_statement_with_ctx;
        use trajectdb::query::parser::parse_query;

        let tdb = open_no_cache_db(&format!("case3_fast_{col}"), |_| {});
        tdb.db
            .query(&format!(
                "ALTER TABLE spans ADD COLUMN {col} String DEFAULT '{def_val}'"
            ))
            .unwrap();
        let tid = TraceId([0x34; 16]);
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(
                    tid,
                    300,
                    None,
                    "root",
                    "m_root",
                    START_LLM_NS - 1_000_000_000,
                    "unrelated root payload",
                    &[(col, JsonValue::String("root".into()))],
                ),
                make_default_filter_span(
                    tid,
                    301,
                    None,
                    "s_none",
                    "m_alpha",
                    START_LLM_NS,
                    "needle alpha document",
                    &[],
                ),
                make_default_filter_span(
                    tid,
                    302,
                    None,
                    "s_def",
                    "m_beta",
                    START_RERANK_NS,
                    "needle alpha beta document",
                    &[(col, JsonValue::String(def_val.into()))],
                ),
                make_default_filter_span(
                    tid,
                    303,
                    None,
                    "s_other",
                    "m_gamma",
                    START_GEN_NS,
                    "needle alpha gamma document",
                    &[(col, JsonValue::String(other_val.into()))],
                ),
            ])
            .unwrap();

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, &format!("case3_fast_{col}"));
            }
            assert_eq!(
                count(
                    &tdb.db,
                    &format!(
                        "SELECT count() FROM spans WHERE SIMILAR_TO 'needle alpha' TOP 10 AND {col} = '{def_val}'"
                    ),
                ),
                Some(2),
                "Case 3 fast {col} SIMILAR_TO = '{def_val}' flushed={flushed}"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    &format!(
                        "SELECT name FROM spans WHERE SIMILAR_TO 'needle alpha document' TOP 1 AND {col} = '{def_val}'"
                    ),
                ),
                vec!["s_none"],
                "Case 3 fast {col} SIMILAR_TO TOP 1 must rank defaulted span flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    &format!(
                        "SELECT count() FROM spans WHERE SIMILAR_TO 'needle alpha' TOP 10 AND {col} IS NULL"
                    ),
                ),
                Some(0),
                "Case 3 fast {col} SIMILAR_TO IS NULL flushed={flushed}"
            );
            for (cond, expected) in [
                (format!("{col} = '{def_val}'"), 2i64),
                (format!("{col} IS NULL"), 0i64),
                (format!("{col} != '{other_val}'"), 3i64),
            ] {
                let sql = format!("SELECT countIf({cond}) FROM spans");
                let qctx = tdb.db.default_query_ctx(None);
                let before = qctx.exec_stats.vectorized_span_aggs();
                let res = execute_statement_with_ctx(
                    &tdb.db,
                    parse_query(&sql).unwrap(),
                    None,
                    "",
                    &qctx,
                )
                .unwrap_or_else(|e| {
                    panic!("Case 3 fast {col} {sql} flushed={flushed} failed: {e}")
                });
                assert_eq!(
                    res.rows[0][0].as_i64(),
                    Some(expected),
                    "Case 3 fast {col} {sql} flushed={flushed}"
                );
                assert_eq!(
                    qctx.exec_stats.vectorized_span_aggs(),
                    before + 1,
                    "Case 3 fast {col} {sql} must hit vectorized span agg flushed={flushed}"
                );
            }
        }

        // Add one `_version` span so read-time LWW is active (`try_lww_fast_agg` + row fallback).
        tdb.db
            .ingest_spans(vec![make_default_filter_span(
                tid,
                304,
                None,
                "s_lww_none",
                "m_lww",
                START_GEN_NS + 1_000_000_000,
                "lww payload",
                &[("_version", JsonValue::Int(1))],
            )])
            .unwrap();
        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, &format!("case3_fast_lww_{col}"));
            }
            assert_eq!(
                count(
                    &tdb.db,
                    &format!("SELECT count() FROM spans WHERE {col} = '{def_val}'"),
                ),
                Some(3),
                "Case 3 fast {col} LWW fast agg = '{def_val}' flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    &format!("SELECT count() FROM spans WHERE {col} IS NULL"),
                ),
                Some(0),
                "Case 3 fast {col} LWW fast agg IS NULL flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    &format!("SELECT count() FROM spans WHERE {col} != '{other_val}'"),
                ),
                Some(4),
                "Case 3 fast {col} LWW fast agg != '{other_val}' flushed={flushed}"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    &format!(
                        "SELECT name FROM spans WHERE {col} = '{def_val}' ORDER BY start_ns ASC"
                    ),
                ),
                vec!["s_none", "s_def", "s_lww_none"],
                "Case 3 fast {col} LWW row fallback flushed={flushed}"
            );
        }
    }
}

#[test]
fn test_select_added_column_default_case_4_fast_memory_and_file_filter() {
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;
    use trajectdb::TraceId;

    let tdb = open_no_cache_db("case4_mem_fast", |cfg| {
        cfg.max_query_memory_bytes = 256 * 1024;
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN service_name String DEFAULT ''")
        .unwrap();

    let tid = TraceId([0x44; 16]);
    let spans: Vec<trajectdb::Span> = (1..=2_000u64)
        .map(|i| {
            make_default_filter_span(
                tid,
                i,
                None,
                "svc_span",
                "gpt-4o",
                START_LLM_NS + i * 1_000,
                "plain payload",
                &[],
            )
        })
        .collect();
    tdb.db.ingest_spans(spans).unwrap();

    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb, "case4_mem_fast");
        }
        let qctx_empty = tdb.db.default_query_ctx(None);
        let before = qctx_empty.exec_stats.vectorized_span_aggs();
        let res_empty = execute_statement_with_ctx(
            &tdb.db,
            parse_query("SELECT count() FROM spans WHERE service_name = ''").unwrap(),
            None,
            "",
            &qctx_empty,
        )
        .unwrap_or_else(|e| panic!("Case 4 service_name = '' flushed={flushed} failed: {e}"));
        assert_eq!(
            res_empty.rows[0][0].as_i64(),
            Some(2_000),
            "Case 4 service_name = '' count flushed={flushed}"
        );
        assert_eq!(
            qctx_empty.exec_stats.vectorized_span_aggs(),
            before + 1,
            "Case 4 service_name = '' must use vectorized span agg flushed={flushed}"
        );

        let qctx_api = tdb.db.default_query_ctx(None);
        let before_api = qctx_api.exec_stats.vectorized_span_aggs();
        let res_api = execute_statement_with_ctx(
            &tdb.db,
            parse_query("SELECT count() FROM spans WHERE service_name = 'api'").unwrap(),
            None,
            "",
            &qctx_api,
        )
        .unwrap_or_else(|e| panic!("Case 4 service_name = 'api' flushed={flushed} failed: {e}"));
        assert_eq!(
            res_api.rows[0][0].as_i64(),
            Some(0),
            "Case 4 service_name = 'api' count flushed={flushed}"
        );
        assert_eq!(
            qctx_api.exec_stats.vectorized_span_aggs(),
            before_api + 1,
            "Case 4 service_name = 'api' must stay on vectorized span agg flushed={flushed}"
        );

        // `service_name LIKE 'api%'` is also untouched by `where_with_defaults`, so the `.tidx`
        // file filter prunes every flushed segment that contains no `'api'` attribute value.
        let qctx_like = tdb.db.default_query_ctx(None);
        let before_like = qctx_like.exec_stats.vectorized_span_aggs();
        let res_like = execute_statement_with_ctx(
            &tdb.db,
            parse_query("SELECT count() FROM spans WHERE service_name LIKE 'api%'").unwrap(),
            None,
            "",
            &qctx_like,
        )
        .unwrap_or_else(|e| panic!("Case 4 service_name LIKE 'api%' flushed={flushed} failed: {e}"));
        assert_eq!(
            res_like.rows[0][0].as_i64(),
            Some(0),
            "Case 4 service_name LIKE 'api%' count flushed={flushed}"
        );
        assert_eq!(
            qctx_like.exec_stats.vectorized_span_aggs(),
            before_like + 1,
            "Case 4 service_name LIKE 'api%' must stay on vectorized span agg flushed={flushed}"
        );
        if flushed {
            assert_eq!(
                res_like.segments_scanned, 0,
                "Case 4 service_name LIKE 'api%' must keep its file filter and skip segments without 'api'"
            );
            assert!(
                res_like.segments_pruned >= 1,
                "Case 4 service_name LIKE 'api%' must prune segments without 'api'"
            );
        }
    }
}

#[test]
fn test_select_added_column_default_case_5_is_deleted() {
    use trajectdb::TraceId;

    let tdb = open_no_cache_db("case5_is_deleted", |_| {});
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN is_deleted UInt8 DEFAULT 0")
        .unwrap();
    let tid = TraceId([0x55; 16]);
    tdb.db
        .ingest_spans(vec![
            make_default_filter_span(tid, 1, None, "s1", "m1", START_LLM_NS, "", &[]),
            make_default_filter_span(tid, 2, None, "s2", "m2", START_RERANK_NS, "", &[]),
            make_default_filter_span(tid, 3, None, "s3", "m1", START_GEN_NS, "", &[]),
        ])
        .unwrap();

    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb, "case5_is_deleted");
        }
        assert_eq!(
            count(&tdb.db, "SELECT count() FROM spans WHERE is_deleted = 0"),
            Some(3),
            "Case 5 is_deleted = 0 flushed={flushed}"
        );
        assert_eq!(
            count(&tdb.db, "SELECT count() FROM spans WHERE is_deleted != 1"),
            Some(3),
            "Case 5 is_deleted != 1 flushed={flushed}"
        );
        assert_eq!(
            count(&tdb.db, "SELECT count() FROM spans WHERE is_deleted = 1"),
            Some(0),
            "Case 5 is_deleted = 1 flushed={flushed}"
        );
        assert_eq!(
            count(&tdb.db, "SELECT count() FROM spans WHERE is_deleted != 0"),
            Some(0),
            "Case 5 is_deleted != 0 flushed={flushed}"
        );
        assert_eq!(
            first_column_strings(
                &tdb.db,
                "SELECT DISTINCT model FROM spans WHERE is_deleted = 0 ORDER BY model ASC"
            ),
            vec!["m1", "m2"],
            "Case 5 SELECT DISTINCT model WHERE is_deleted = 0 flushed={flushed}"
        );
        assert!(
            tdb.db
                .query("SELECT DISTINCT model FROM spans WHERE is_deleted = 1 ORDER BY model ASC")
                .unwrap()
                .rows
                .is_empty(),
            "Case 5 SELECT DISTINCT model WHERE is_deleted = 1 flushed={flushed}"
        );
    }
}

#[test]
fn test_select_added_column_default_case_9_40_added_columns_guard() {
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;
    use trajectdb::TraceId;

    let base_db = open_no_cache_db("case9_base", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    let wide_db = open_no_cache_db("case9_wide40", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });

    // Add 40 columns on `wide_db` (promoted and non-promoted, with and without DEFAULT).
    let promoted_with_defaults = [
        "ALTER TABLE spans ADD COLUMN environment String DEFAULT 'prod'",
        "ALTER TABLE spans ADD COLUMN service_name String DEFAULT 'svc'",
        "ALTER TABLE spans ADD COLUMN prompt_name String DEFAULT 'p_default'",
        "ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'",
        "ALTER TABLE spans ADD COLUMN trace_name String DEFAULT 't_default'",
        "ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'proj_default'",
        "ALTER TABLE spans ADD COLUMN org_id String DEFAULT 'org_default'",
        "ALTER TABLE spans ADD COLUMN workspace_id String DEFAULT 'ws_default'",
        "ALTER TABLE spans ADD COLUMN guardrail_policy String DEFAULT 'strict'",
        "ALTER TABLE spans ADD COLUMN is_deleted UInt8 DEFAULT 0",
    ];
    for ddl in promoted_with_defaults {
        wide_db.db.query(ddl).unwrap();
    }
    for i in 1..=30usize {
        let ddl = if i % 2 == 0 {
            format!("ALTER TABLE spans ADD COLUMN extra_col_{i:02} String DEFAULT 'd{i}'")
        } else {
            format!("ALTER TABLE spans ADD COLUMN extra_col_{i:02} String")
        };
        wide_db.db.query(&ddl).unwrap();
    }
    assert_eq!(wide_db.db.builtin_table_extensions("spans").len(), 40);

    let tid = TraceId([0x99; 16]);
    let batch1: Vec<trajectdb::Span> = (1..=100u64)
        .map(|i| {
            make_default_filter_span(
                tid,
                i,
                None,
                "s",
                if i % 2 == 0 { "gpt-4o" } else { "claude" },
                START_LLM_NS + i * 1_000,
                "body",
                &[],
            )
        })
        .collect();
    let batch2: Vec<trajectdb::Span> = (101..=200u64)
        .map(|i| {
            make_default_filter_span(
                tid,
                i,
                None,
                "s",
                if i % 2 == 0 { "gpt-4o" } else { "claude" },
                START_LLM_NS + i * 1_000,
                "body",
                &[],
            )
        })
        .collect();

    base_db.db.ingest_spans(batch1.clone()).unwrap();
    wide_db.db.ingest_spans(batch1).unwrap();

    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&base_db, "case9_base_1");
            flush_to_segments(&wide_db, "case9_wide_1");
            base_db.db.ingest_spans(batch2.clone()).unwrap();
            wide_db.db.ingest_spans(batch2.clone()).unwrap();
            flush_to_segments(&base_db, "case9_base_2");
            flush_to_segments(&wide_db, "case9_wide_2");
        }
        for sql in [
            "SELECT count() FROM spans WHERE model = 'gpt-4o'",
            "SELECT model, count() FROM spans GROUP BY model ORDER BY model ASC",
        ] {
            let q_base = base_db.db.default_query_ctx(None);
            let q_wide = wide_db.db.default_query_ctx(None);
            let r_base = execute_statement_with_ctx(
                &base_db.db,
                parse_query(sql).unwrap(),
                None,
                "",
                &q_base,
            )
            .unwrap();
            let r_wide = execute_statement_with_ctx(
                &wide_db.db,
                parse_query(sql).unwrap(),
                None,
                "",
                &q_wide,
            )
            .unwrap();
            assert_eq!(r_wide.rows, r_base.rows, "Case 9 rows mismatch flushed={flushed} sql={sql}");
            assert_eq!(
                q_wide.exec_stats.vectorized_span_aggs(),
                q_base.exec_stats.vectorized_span_aggs(),
                "Case 9 vectorized_span_aggs mismatch flushed={flushed} sql={sql}"
            );
            assert_eq!(
                q_wide.exec_stats.vectorized_span_aggs(),
                1,
                "Case 9 must stay on vectorized span agg flushed={flushed} sql={sql}"
            );
            assert_eq!(
                r_wide.segments_scanned, r_base.segments_scanned,
                "Case 9 segments_scanned mismatch flushed={flushed} sql={sql}"
            );
            assert_eq!(
                r_wide.segments_pruned, r_base.segments_pruned,
                "Case 9 segments_pruned mismatch flushed={flushed} sql={sql}"
            );
        }

        // Store where no span carries `environment`: DEFAULT 'prod' still works cleanly.
        let expected_total = if flushed { 200i64 } else { 100i64 };
        let q_env = wide_db.db.default_query_ctx(None);
        let r_env = execute_statement_with_ctx(
            &wide_db.db,
            parse_query("SELECT count() FROM spans WHERE environment = 'prod'").unwrap(),
            None,
            "",
            &q_env,
        )
        .unwrap();
        assert_eq!(
            r_env.rows[0][0].as_i64(),
            Some(expected_total),
            "Case 9 absent environment = 'prod' flushed={flushed}"
        );
        assert_eq!(
            q_env.exec_stats.vectorized_span_aggs(),
            1,
            "Case 9 absent environment = 'prod' must stay vectorized flushed={flushed}"
        );
        assert_eq!(
            count(&wide_db.db, "SELECT count() FROM spans WHERE environment IS NULL"),
            Some(0),
            "Case 9 absent environment IS NULL flushed={flushed}"
        );
        let q_miss = wide_db.db.default_query_ctx(None);
        let r_miss = execute_statement_with_ctx(
            &wide_db.db,
            parse_query("SELECT count() FROM spans WHERE environment = 'staging'").unwrap(),
            None,
            "",
            &q_miss,
        )
        .unwrap();
        assert_eq!(
            r_miss.rows[0][0].as_i64(),
            Some(0),
            "Case 9 absent environment = 'staging' flushed={flushed}"
        );
        assert_eq!(
            q_miss.exec_stats.vectorized_span_aggs(),
            1,
            "Case 9 absent environment = 'staging' must stay vectorized flushed={flushed}"
        );
        let r_miss_like = wide_db
            .db
            .query("SELECT count() FROM spans WHERE environment LIKE 'staging%'")
            .unwrap();
        assert_eq!(
            r_miss_like.rows[0][0].as_i64(),
            Some(0),
            "Case 9 absent environment LIKE 'staging%' flushed={flushed}"
        );
        if flushed {
            assert_eq!(
                r_miss_like.segments_scanned, 0,
                "Case 9 absent environment LIKE 'staging%' must prune all segments"
            );
            assert_eq!(
                r_miss_like.segments_pruned, 2,
                "Case 9 absent environment LIKE 'staging%' must prune both segments"
            );
        }
    }
}

#[test]
fn test_select_added_column_default_case_12_select_matches_delete() {
    use trajectdb::TraceId;

    let case1_preds = [
        "prompt_version = 'v1'",
        "prompt_version IN ('v1')",
        "prompt_version != 'v2'",
        "prompt_version LIKE 'v1%'",
        "NOT (prompt_version = 'v2')",
        "prompt_version NOT IN ('v2')",
        "prompt_version = 'v2'",
        "prompt_version IS NULL",
        "prompt_version IS NOT NULL",
        "prompt_version < 'v2'",
        "upper(prompt_version) = 'V1'",
    ];

    for flushed in [false, true] {
        for pred in case1_preds {
            let tdb = open_no_cache_db("case12_sel_eq_del", |_| {});
            tdb.db
                .query(
                    "ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'",
                )
                .unwrap();
            let tid = TraceId([0xC2; 16]);
            tdb.db
                .ingest_spans(vec![
                    make_default_filter_span(tid, 1, None, "s1", "m1", START_LLM_NS, "", &[]),
                    make_default_filter_span(
                        tid,
                        2,
                        None,
                        "s2",
                        "m2",
                        START_RERANK_NS,
                        "",
                        &[("prompt_version", JsonValue::String("v1".into()))],
                    ),
                    make_default_filter_span(
                        tid,
                        3,
                        None,
                        "s3",
                        "m3",
                        START_GEN_NS,
                        "",
                        &[("prompt_version", JsonValue::String("v2".into()))],
                    ),
                ])
                .unwrap();
            if flushed {
                flush_to_segments(&tdb, "case12_sel_eq_del");
            }
            let sel_sql = format!("SELECT count() FROM spans WHERE {pred}");
            let del_sql = format!("DELETE FROM spans WHERE {pred}");
            let selected = count(&tdb.db, &sel_sql).expect("select count");
            let deleted = delete_count(&tdb.db, &del_sql);
            assert_eq!(
                selected, deleted,
                "Case 12 flushed={flushed} pred={pred}: SELECT count() must equal DELETE affected"
            );
            assert_eq!(
                span_count(&tdb.db),
                3 - deleted,
                "Case 12 flushed={flushed} pred={pred}: remaining rows mismatch"
            );
        }
    }
}

#[test]
fn test_select_added_column_default_multi_col_numeric_and_bool_guards() {
    use trajectdb::TraceId;

    // 1. Multi-column predicates mixing a defaulted promoted text column (`project_id`) with
    //    numeric bounds (`BETWEEN 1 AND step_index`, `if(project_id > 100, model, 'z') = 'gpt-4'`)
    //    must preserve `outside_attribute_range` protection identically on fast and row paths
    //    (unflushed, flushed, and with a `_version` span).
    {
        let tdb = open_no_cache_db("multi_col_numeric_guards", |_| {});
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
            .unwrap();
        let tid = TraceId([0xD1; 16]);
        let mut s_none =
            make_default_filter_span(tid, 1, None, "s_none", "gpt-4", START_LLM_NS, "", &[]);
        s_none.step_index = 5;
        let mut s_abc = make_default_filter_span(
            tid,
            2,
            None,
            "s_abc",
            "gpt-4",
            START_RERANK_NS,
            "",
            &[("project_id", JsonValue::String("abc".into()))],
        );
        s_abc.step_index = 5;
        let mut s_three = make_default_filter_span(
            tid,
            3,
            None,
            "s_three",
            "gpt-4",
            START_GEN_NS,
            "",
            &[("project_id", JsonValue::String("3".into()))],
        );
        s_three.step_index = 5;
        tdb.db.ingest_spans(vec![s_none, s_abc, s_three]).unwrap();

        let assert_queries = |phase: &str| {
            let between_cnt = tdb
                .db
                .query("SELECT count() FROM spans WHERE project_id BETWEEN 1 AND step_index")
                .unwrap_or_else(|e| panic!("{phase}: BETWEEN count failed: {e}"));
            assert_eq!(
                between_cnt.rows[0][0].as_i64(),
                Some(1),
                "{phase}: BETWEEN count mismatch"
            );
            let between_names: Vec<String> = tdb
                .db
                .query(
                    "SELECT name FROM spans WHERE project_id BETWEEN 1 AND step_index ORDER BY name ASC",
                )
                .unwrap_or_else(|e| panic!("{phase}: BETWEEN row path failed: {e}"))
                .rows
                .into_iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            assert_eq!(between_names, vec!["s_three"], "{phase}: BETWEEN row path names");

            let if_cnt = tdb
                .db
                .query("SELECT count() FROM spans WHERE if(project_id > 100, model, 'z') = 'gpt-4'")
                .unwrap_or_else(|e| panic!("{phase}: if(...) count failed: {e}"));
            assert_eq!(
                if_cnt.rows[0][0].as_i64(),
                Some(0),
                "{phase}: if(...) count mismatch"
            );
            let if_names = tdb
                .db
                .query("SELECT name FROM spans WHERE if(project_id > 100, model, 'z') = 'gpt-4'")
                .unwrap_or_else(|e| panic!("{phase}: if(...) row path failed: {e}"));
            assert!(
                if_names.rows.is_empty(),
                "{phase}: if(...) row path must match fast path"
            );

            // `*_IF` aggregate conditions and grouped evaluation (`HAVING`) agree as well.
            let count_if_between = tdb
                .db
                .query("SELECT countIf(project_id BETWEEN 1 AND step_index) FROM spans")
                .unwrap_or_else(|e| panic!("{phase}: countIf BETWEEN failed: {e}"));
            assert_eq!(
                count_if_between.rows[0][0].as_i64(),
                Some(1),
                "{phase}: countIf BETWEEN mismatch"
            );
            let count_if_expr = tdb
                .db
                .query(
                    "SELECT countIf(if(project_id > 100, model, 'z') = 'gpt-4') FROM spans",
                )
                .unwrap_or_else(|e| panic!("{phase}: countIf if(...) failed: {e}"));
            assert_eq!(
                count_if_expr.rows[0][0].as_i64(),
                Some(0),
                "{phase}: countIf if(...) mismatch"
            );

            // User-written COALESCE with a different fallback is NOT unwrapped.
            assert!(
                tdb.db
                    .query(
                        "SELECT count() FROM spans WHERE COALESCE(attributes->'project_id', 'other') > 100"
                    )
                    .is_err(),
                "{phase}: unrelated COALESCE must keep its numeric-comparison error"
            );
        };

        assert_queries("unflushed");
        flush_to_segments(&tdb, "multi_col_numeric_guards_1");
        assert_queries("flushed");

        // Add a `_version` span and re-check both unflushed and flushed.
        let mut s_ver = make_default_filter_span(
            tid,
            4,
            None,
            "s_ver",
            "gpt-4",
            START_GEN_NS + 1_000_000_000,
            "",
            &[("_version", JsonValue::Int(1))],
        );
        s_ver.step_index = 5;
        tdb.db.ingest_spans(vec![s_ver]).unwrap();
        assert_queries("versioned_unflushed");
        flush_to_segments(&tdb, "multi_col_numeric_guards_2");
        assert_queries("versioned_flushed");
    }

    // 2. Text-vs-Bool comparison on a defaulted promoted column inside a multi-column part
    //    must agree across fast path and row path (unflushed, flushed, and with `_version`).
    {
        let tdb = open_no_cache_db("multi_col_bool_guards", |_| {});
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'true'")
            .unwrap();
        let tid = TraceId([0xD2; 16]);
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(tid, 1, None, "s_def", "gpt-4", START_LLM_NS, "", &[]),
                make_default_filter_span(
                    tid,
                    2,
                    None,
                    "s_false",
                    "gpt-4",
                    START_RERANK_NS,
                    "",
                    &[("project_id", JsonValue::String("false".into()))],
                ),
            ])
            .unwrap();

        let assert_bool_queries = |phase: &str| {
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans WHERE if(project_id = true, model, 'z') = 'gpt-4'",
                ),
                Some(1),
                "{phase}: if(project_id = true, ...) count mismatch"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    "SELECT name FROM spans WHERE if(project_id = true, model, 'z') = 'gpt-4'",
                ),
                vec!["s_def"],
                "{phase}: if(project_id = true, ...) row path mismatch"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans WHERE (project_id, model) = (true, 'gpt-4')",
                ),
                Some(1),
                "{phase}: tuple (project_id, model) = (true, 'gpt-4') count mismatch"
            );
            assert_eq!(
                first_column_strings(
                    &tdb.db,
                    "SELECT name FROM spans WHERE (project_id, model) = (true, 'gpt-4')",
                ),
                vec!["s_def"],
                "{phase}: tuple (project_id, model) = (true, 'gpt-4') row path mismatch"
            );
        };

        assert_bool_queries("unflushed");
        flush_to_segments(&tdb, "multi_col_bool_guards_1");
        assert_bool_queries("flushed");

        tdb.db
            .ingest_spans(vec![make_default_filter_span(
                tid,
                3,
                None,
                "s_ver_false",
                "gpt-4",
                START_GEN_NS,
                "",
                &[
                    ("_version", JsonValue::Int(1)),
                    ("project_id", JsonValue::String("false".into())),
                ],
            )])
            .unwrap();
        assert_bool_queries("versioned_unflushed");
        flush_to_segments(&tdb, "multi_col_bool_guards_2");
        assert_bool_queries("versioned_flushed");
    }
}

#[test]
fn test_select_added_column_default_case_7_plan_hints() {
    use trajectdb::{EvalScore, ScoreSource, SpanId, TraceId};

    let explain_text = |db: &TrajectDb, sql: &str| -> String {
        db.query(&format!("EXPLAIN {sql}"))
            .unwrap_or_else(|e| panic!("EXPLAIN {sql} failed: {e}"))
            .rows[0][0]
            .as_str()
            .expect("explain string")
            .to_string()
    };

    let names = |db: &TrajectDb, sql: &str| -> Vec<String> {
        db.query(sql)
            .unwrap_or_else(|e| panic!("{sql} failed: {e}"))
            .rows
            .into_iter()
            .map(|r| r[0].as_str().expect("name str").to_string())
            .collect()
    };

    let put_score = |db: &TrajectDb, idx: usize, tid: TraceId, sid: SpanId| {
        db.put_score(EvalScore {
            score_id: format!("sc-c7-{idx}"),
            trace_id: tid,
            span_id: Some(sid),
            name: "quality".into(),
            value_num: Some(0.9),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: String::new(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: START_LLM_NS + idx as u64,
            version_ns: START_LLM_NS + idx as u64,
        })
        .unwrap();
    };

    // 7a. `billed_cost` renamed to `cost`, filter `cost > 10`: 1 (not 0), before and after FLUSH,
    // including vector ORDER BY, hybrid RRF, BM25 top-K, JOIN, and EXPLAIN.
    for flush_before_rename in [false, true] {
        let tdb = open_no_cache_db("case7_rename_cost", |cfg| {
            cfg.auto_sketch_embeddings = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN billed_cost Float64")
            .unwrap();
        let tid = TraceId([0x71; 16]);
        let mut s_hi = make_default_filter_span(
            tid,
            1,
            None,
            "s_hi",
            "m_match",
            START_LLM_NS,
            "alpha needle match",
            &[("billed_cost", JsonValue::Float(25.0))],
        );
        s_hi.cost_usd = 0.0;
        s_hi.embedding = Some(vec![1.0, 0.0, 0.0, 0.0]);
        let mut s_lo = make_default_filter_span(
            tid,
            2,
            None,
            "s_lo",
            "m_other",
            START_RERANK_NS,
            "beta needle other",
            &[("billed_cost", JsonValue::Float(2.0))],
        );
        s_lo.cost_usd = 0.0;
        s_lo.embedding = Some(vec![0.0, 1.0, 0.0, 0.0]);
        tdb.db.ingest_spans(vec![s_hi, s_lo]).unwrap();
        put_score(&tdb.db, 1, tid, SpanId(1u64.to_be_bytes()));
        put_score(&tdb.db, 2, tid, SpanId(2u64.to_be_bytes()));

        if flush_before_rename {
            flush_to_segments(&tdb, "case7_rename_cost_pre");
        }
        tdb.db
            .query("ALTER TABLE spans RENAME COLUMN billed_cost TO cost")
            .unwrap();

        let stages: &[bool] = if flush_before_rename {
            &[true]
        } else {
            &[false, true]
        };
        for &flushed in stages {
            if flushed && !flush_before_rename {
                flush_to_segments(&tdb, "case7_rename_cost_post");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE cost > 10").unwrap(),
                1,
                "7a (flush_before_rename={flush_before_rename}, flushed={flushed}): count"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost > 10 ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5",
                ),
                vec!["s_hi"],
                "7a (flush_before_rename={flush_before_rename}, flushed={flushed}): vector top-k"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost > 10 ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
                ),
                vec!["s_hi"],
                "7a (flush_before_rename={flush_before_rename}, flushed={flushed}): hybrid RRF"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost > 10 ORDER BY BM25('needle') DESC LIMIT 5",
                ),
                vec!["s_hi"],
                "7a (flush_before_rename={flush_before_rename}, flushed={flushed}): BM25 top-k"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost > 10 AND s.output_text != ''",
                )
                .unwrap(),
                1,
                "7a (flush_before_rename={flush_before_rename}, flushed={flushed}): join"
            );
            if flushed {
                let ex = explain_text(&tdb.db, "SELECT name FROM spans WHERE cost > 10");
                assert!(
                    ex.contains("pruned_by_zonemap_or_bloom=0, scanned=1"),
                    "7a EXPLAIN must not prune segment for renamed cost: {ex}"
                );
                let ex_model = explain_text(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost > 10 AND model = 'm_match'",
                );
                assert!(
                    ex_model.contains("Filter.model = 'm_match'")
                        && ex_model.contains("zonemap=true")
                        && ex_model.contains("pruned_by_zonemap_or_bloom=0, scanned=1"),
                    "7a EXPLAIN must keep sibling model hint: {ex_model}"
                );
                let ex_model_miss = explain_text(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost > 10 AND model = 'no_such_model'",
                );
                assert!(
                    ex_model_miss.contains("pruned_by_zonemap_or_bloom=1, scanned=0"),
                    "7a EXPLAIN must still prune on non-matching sibling model hint: {ex_model_miss}"
                );
                let ex_hyb = explain_text(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost > 10 ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
                );
                assert!(
                    ex_hyb.contains("HybridOrder(")
                        && ex_hyb.contains("HybridSearchPlan(")
                        && ex_hyb.contains("pruned_by_zonemap_or_bloom=0, scanned=1"),
                    "7a hybrid EXPLAIN must keep hybrid plan and recount segments: {ex_hyb}"
                );
            }
        }
    }

    // 7b. `cost Float64 DEFAULT 0` cleared, filter `cost < 1`: 1 (not 0), before and after FLUSH.
    for flush_before_clear in [false, true] {
        let tdb = open_no_cache_db("case7_clear_cost", |cfg| {
            cfg.auto_sketch_embeddings = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN cost Float64 DEFAULT 0")
            .unwrap();
        let tid = TraceId([0x72; 16]);
        let mut sp = make_default_filter_span(
            tid,
            1,
            None,
            "s_cleared",
            "m_clear",
            START_LLM_NS,
            "clear needle",
            &[("cost", JsonValue::Float(50.0))],
        );
        sp.cost_usd = 50.0;
        sp.embedding = Some(vec![1.0, 0.0, 0.0, 0.0]);
        tdb.db.ingest_spans(vec![sp]).unwrap();
        if flush_before_clear {
            flush_to_segments(&tdb, "case7_clear_cost_pre");
        }
        tdb.db.query("ALTER TABLE spans CLEAR COLUMN cost").unwrap();

        let stages: &[bool] = if flush_before_clear {
            &[true]
        } else {
            &[false, true]
        };
        for &flushed in stages {
            if flushed && !flush_before_clear {
                flush_to_segments(&tdb, "case7_clear_cost_post");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE cost < 1").unwrap(),
                1,
                "7b (flush_before_clear={flush_before_clear}, flushed={flushed}): count"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost < 1 ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5",
                ),
                vec!["s_cleared"],
                "7b (flush_before_clear={flush_before_clear}, flushed={flushed}): vector top-k"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost < 1 ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
                ),
                vec!["s_cleared"],
                "7b (flush_before_clear={flush_before_clear}, flushed={flushed}): hybrid RRF"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE cost < 1 ORDER BY BM25('needle') DESC LIMIT 5",
                ),
                vec!["s_cleared"],
                "7b (flush_before_clear={flush_before_clear}, flushed={flushed}): BM25 top-k"
            );
            if flushed {
                let ex = explain_text(&tdb.db, "SELECT name FROM spans WHERE cost < 1");
                assert!(
                    ex.contains("pruned_by_zonemap_or_bloom=0, scanned=1"),
                    "7b EXPLAIN must not prune segment for cleared cost: {ex}"
                );
            }
        }
    }

    // 7c. `ext_user` renamed to `end_user_id`, filter `end_user_id = 'alice'`: 1 (not 0), before
    // and after FLUSH.
    for flush_before_rename in [false, true] {
        let tdb = open_no_cache_db("case7_rename_user", |cfg| {
            cfg.auto_sketch_embeddings = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN ext_user String")
            .unwrap();
        let tid = TraceId([0x73; 16]);
        let mut s_alice = make_default_filter_span(
            tid,
            1,
            None,
            "s_alice",
            "m_user",
            START_LLM_NS,
            "alice needle",
            &[("ext_user", JsonValue::String("alice".into()))],
        );
        s_alice.user_id = String::new();
        s_alice.embedding = Some(vec![1.0, 0.0, 0.0, 0.0]);
        let mut s_bob = make_default_filter_span(
            tid,
            2,
            None,
            "s_bob",
            "m_user",
            START_RERANK_NS,
            "bob needle",
            &[("ext_user", JsonValue::String("bob".into()))],
        );
        s_bob.user_id = String::new();
        s_bob.embedding = Some(vec![0.0, 1.0, 0.0, 0.0]);
        tdb.db.ingest_spans(vec![s_alice, s_bob]).unwrap();
        if flush_before_rename {
            flush_to_segments(&tdb, "case7_rename_user_pre");
        }
        tdb.db
            .query("ALTER TABLE spans RENAME COLUMN ext_user TO end_user_id")
            .unwrap();

        let stages: &[bool] = if flush_before_rename {
            &[true]
        } else {
            &[false, true]
        };
        for &flushed in stages {
            if flushed && !flush_before_rename {
                flush_to_segments(&tdb, "case7_rename_user_post");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE end_user_id = 'alice'").unwrap(),
                1,
                "7c (flush_before_rename={flush_before_rename}, flushed={flushed}): count"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE end_user_id = 'alice' ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5",
                ),
                vec!["s_alice"],
                "7c (flush_before_rename={flush_before_rename}, flushed={flushed}): vector top-k"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE end_user_id = 'alice' ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
                ),
                vec!["s_alice"],
                "7c (flush_before_rename={flush_before_rename}, flushed={flushed}): hybrid RRF"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE end_user_id = 'alice' ORDER BY BM25('needle') DESC LIMIT 5",
                ),
                vec!["s_alice"],
                "7c (flush_before_rename={flush_before_rename}, flushed={flushed}): BM25 top-k"
            );
            if flushed {
                let ex = explain_text(&tdb.db, "SELECT name FROM spans WHERE end_user_id = 'alice'");
                assert!(
                    ex.contains("pruned_by_zonemap_or_bloom=0, scanned=1")
                        && ex.contains("bloom=false")
                        && !ex.contains("Filter.user_id"),
                    "7c EXPLAIN must drop renamed user_id bloom hint: {ex}"
                );
            }
        }
    }

    // 7d. `project_id String DEFAULT 'p1'`, spans none and `p2`, `FROM spans s WHERE s.project_id = 'p1'`: 1
    // (plus non-aliased, vector ORDER BY, hybrid RRF, BM25 top-K, JOIN, and EXPLAIN).
    {
        let tdb = open_no_cache_db("case7_default_project", |cfg| {
            cfg.auto_sketch_embeddings = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
            .unwrap();
        let tid = TraceId([0x74; 16]);
        let mut s_none = make_default_filter_span(
            tid,
            1,
            None,
            "s_none",
            "m_proj",
            START_LLM_NS,
            "proj needle default",
            &[],
        );
        s_none.embedding = Some(vec![1.0, 0.0, 0.0, 0.0]);
        let mut s_p2 = make_default_filter_span(
            tid,
            2,
            None,
            "s_p2",
            "m_proj",
            START_RERANK_NS,
            "proj needle other",
            &[("project_id", JsonValue::String("p2".into()))],
        );
        s_p2.embedding = Some(vec![0.0, 1.0, 0.0, 0.0]);
        tdb.db.ingest_spans(vec![s_none, s_p2]).unwrap();
        put_score(&tdb.db, 1, tid, SpanId(1u64.to_be_bytes()));
        put_score(&tdb.db, 2, tid, SpanId(2u64.to_be_bytes()));

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "case7_default_project");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans s WHERE s.project_id = 'p1'").unwrap(),
                1,
                "7d (flushed={flushed}): aliased default project_id"
            );
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE project_id = 'p1'").unwrap(),
                1,
                "7d (flushed={flushed}): bare default project_id"
            );
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans s WHERE s.project_id = 'p2'").unwrap(),
                1,
                "7d (flushed={flushed}): explicit non-default project_id"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT s.name FROM spans s WHERE s.project_id = 'p1' ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5",
                ),
                vec!["s_none"],
                "7d (flushed={flushed}): aliased vector top-k"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE project_id = 'p1' ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
                ),
                vec!["s_none"],
                "7d (flushed={flushed}): hybrid RRF"
            );
            assert_eq!(
                names(
                    &tdb.db,
                    "SELECT name FROM spans WHERE project_id = 'p1' ORDER BY BM25('needle') DESC LIMIT 5",
                ),
                vec!["s_none"],
                "7d (flushed={flushed}): BM25 top-k"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.project_id = 'p1'",
                )
                .unwrap(),
                1,
                "7d (flushed={flushed}): join"
            );
            if flushed {
                let ex_p1 = explain_text(
                    &tdb.db,
                    "SELECT s.name FROM spans s WHERE s.project_id = 'p1'",
                );
                assert!(
                    ex_p1.contains("pruned_by_zonemap_or_bloom=0, scanned=1")
                        && ex_p1.contains("bloom=false"),
                    "7d EXPLAIN for default p1 must drop project_id bloom hint: {ex_p1}"
                );
                let ex_hyb = explain_text(
                    &tdb.db,
                    "SELECT name FROM spans WHERE project_id = 'p1' ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
                );
                assert!(
                    ex_hyb.contains("HybridOrder(")
                        && ex_hyb.contains("HybridSearchPlan(")
                        && ex_hyb.contains("pruned_by_zonemap_or_bloom=0, scanned=1"),
                    "7d hybrid EXPLAIN must keep hybrid plan and recount segments: {ex_hyb}"
                );
            }
        }
    }

    // 7e. Non-default `project_id = 'p2'` keeps its bloom hint and prunes segments that only
    // store other projects (`p3` + missing), while default `project_id = 'p1'` scans the segment.
    {
        let tdb = open_no_cache_db("case7_non_default_prunes", |cfg| {
            cfg.auto_sketch_embeddings = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
            .unwrap();
        let tid = TraceId([0x75; 16]);
        let s_none = make_default_filter_span(
            tid,
            1,
            None,
            "s_none_only",
            "m_proj",
            START_LLM_NS,
            "only default",
            &[],
        );
        let s_p3 = make_default_filter_span(
            tid,
            2,
            None,
            "s_p3",
            "m_proj",
            START_RERANK_NS,
            "other project",
            &[("project_id", JsonValue::String("p3".into()))],
        );
        tdb.db.ingest_spans(vec![s_none, s_p3]).unwrap();
        flush_to_segments(&tdb, "case7_non_default_prunes");
        let ex_p2 = explain_text(
            &tdb.db,
            "SELECT s.name FROM spans s WHERE s.project_id = 'p2'",
        );
        assert!(
            ex_p2.contains("pruned_by_zonemap_or_bloom=1, scanned=0")
                && ex_p2.contains("bloom=true"),
            "7e EXPLAIN for non-default p2 must keep bloom pruning: {ex_p2}"
        );
        assert_eq!(
            count(&tdb.db, "SELECT count() FROM spans s WHERE s.project_id = 'p2'").unwrap(),
            0
        );
        let ex_p1 = explain_text(
            &tdb.db,
            "SELECT s.name FROM spans s WHERE s.project_id = 'p1'",
        );
        assert!(
            ex_p1.contains("pruned_by_zonemap_or_bloom=0, scanned=1")
                && ex_p1.contains("bloom=false"),
            "7e EXPLAIN for default p1 must drop bloom pruning: {ex_p1}"
        );
        assert_eq!(
            count(&tdb.db, "SELECT count() FROM spans s WHERE s.project_id = 'p1'").unwrap(),
            1
        );
    }

    // 7f. When the folded rewritten WHERE becomes literal FALSE (e.g. `is_deleted = 1 AND
    // user_id = 'u'` with `is_deleted UInt8 DEFAULT 0`), keep the plan's original hints so only
    // the matching file is scanned instead of scanning all 3 flushed files for 0 rows.
    {
        use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
        use trajectdb::query::parser::parse_query;

        let tdb = open_no_cache_db("case7_false_keeps_hints", |cfg| {
            cfg.auto_sketch_embeddings = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN is_deleted UInt8 DEFAULT 0")
            .unwrap();
        let tid = TraceId([0x76; 16]);
        for (idx, (uid, span_name, text, emb)) in [
            ("u", "s_u", "alpha needle", vec![1.0, 0.0, 0.0, 0.0]),
            ("v", "s_v", "beta needle", vec![0.0, 1.0, 0.0, 0.0]),
            ("w", "s_w", "gamma needle", vec![0.0, 0.0, 1.0, 0.0]),
        ]
        .into_iter()
        .enumerate()
        {
            let mut sp = make_default_filter_span(
                tid,
                (idx + 1) as u64,
                None,
                span_name,
                "m_del",
                START_LLM_NS + (idx as u64) * 1_000_000_000,
                text,
                &[],
            );
            sp.user_id = uid.to_string();
            sp.embedding = Some(emb);
            tdb.db.ingest_spans(vec![sp]).unwrap();
            flush_to_segments(&tdb, &format!("case7_false_keeps_hints_seg_{idx}"));
        }
        assert_eq!(
            tdb.db.stats().unwrap().columnar_segments,
            3,
            "7f expects 3 distinct flushed segments"
        );

        let sql_select = "SELECT name FROM spans WHERE is_deleted = 1 AND user_id = 'u'";
        let ex_select = explain_text(&tdb.db, sql_select);
        assert!(
            ex_select.contains("Filter.user_id = 'u'")
                && ex_select.contains("bloom=true")
                && ex_select.contains("pruned_by_zonemap_or_bloom=2, scanned=1"),
            "7f EXPLAIN SELECT must preserve user_id hint and scan 1 of 3 files: {ex_select}"
        );
        let res_select = tdb.db.query(sql_select).unwrap();
        assert!(res_select.rows.is_empty(), "7f SELECT must return 0 rows");
        assert_eq!(
            res_select.segments_scanned, 1,
            "7f SELECT must scan only 1 of 3 files"
        );
        assert_eq!(
            res_select.segments_pruned, 2,
            "7f SELECT must prune 2 of 3 files"
        );

        let res_count = tdb
            .db
            .query("SELECT count() FROM spans WHERE is_deleted = 1 AND user_id = 'u'")
            .unwrap();
        assert_eq!(res_count.rows[0][0].as_i64(), Some(0));
        assert_eq!(
            res_count.segments_scanned, 1,
            "7f SELECT count() must scan only 1 of 3 files"
        );
        assert_eq!(
            res_count.segments_pruned, 2,
            "7f SELECT count() must prune 2 of 3 files"
        );

        let sql_vec = "SELECT name FROM spans WHERE is_deleted = 1 AND user_id = 'u' ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5";
        let ex_vec = explain_text(&tdb.db, sql_vec);
        assert!(
            ex_vec.contains("Filter.user_id = 'u'")
                && ex_vec.contains("bloom=true")
                && ex_vec.contains("pruned_by_zonemap_or_bloom=2, scanned=1"),
            "7f EXPLAIN vector top-k must preserve user_id hint and scan 1 of 3 files: {ex_vec}"
        );
        let qctx_vec = QueryExecutionContext::default();
        let stmt_vec = parse_query(sql_vec).unwrap();
        let res_vec =
            execute_statement_with_ctx(&tdb.db, stmt_vec, None, "__default__", &qctx_vec).unwrap();
        assert_eq!(
            qctx_vec.exec_stats.vector_topk_routes(),
            1,
            "7f vector top-k query must take the vector_topk route"
        );
        assert!(res_vec.rows.is_empty(), "7f vector top-k must return 0 rows");
        assert_eq!(
            res_vec.segments_scanned, 1,
            "7f vector top-k must scan only 1 of 3 files"
        );
        assert_eq!(
            res_vec.segments_pruned, 2,
            "7f vector top-k must prune 2 of 3 files"
        );

        let sql_rrf = "SELECT name FROM spans WHERE is_deleted = 1 AND user_id = 'u' ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5";
        let qctx_rrf = QueryExecutionContext::default();
        let stmt_rrf = parse_query(sql_rrf).unwrap();
        let res_rrf =
            execute_statement_with_ctx(&tdb.db, stmt_rrf, None, "__default__", &qctx_rrf).unwrap();
        assert_eq!(
            qctx_rrf.exec_stats.vector_topk_routes(),
            1,
            "7f hybrid RRF query must take the vector_topk route"
        );
        assert!(res_rrf.rows.is_empty(), "7f hybrid RRF must return 0 rows");
        assert_eq!(
            res_rrf.segments_scanned, 1,
            "7f hybrid RRF must scan only 1 of 3 files"
        );
        assert_eq!(
            res_rrf.segments_pruned, 2,
            "7f hybrid RRF must prune 2 of 3 files"
        );

        // Positive control: `is_deleted = 0 AND user_id = 'u'` scans the same 1 file and returns `s_u`.
        let res_live = tdb
            .db
            .query("SELECT name FROM spans WHERE is_deleted = 0 AND user_id = 'u'")
            .unwrap();
        assert_eq!(res_live.rows.len(), 1);
        assert_eq!(res_live.rows[0][0].as_str(), Some("s_u"));
        assert_eq!(res_live.segments_scanned, 1);
        assert_eq!(res_live.segments_pruned, 2);

        let res_live_vec = tdb
            .db
            .query("SELECT name FROM spans WHERE is_deleted = 0 AND user_id = 'u' ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5")
            .unwrap();
        assert_eq!(res_live_vec.rows.len(), 1);
        assert_eq!(res_live_vec.rows[0][0].as_str(), Some("s_u"));
        assert_eq!(res_live_vec.segments_scanned, 1);
        assert_eq!(res_live_vec.segments_pruned, 2);
    }
}
