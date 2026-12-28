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

        // Absent-attribute value queries on `wide_db` (store where no span has `environment` or `project_id`):
        let expected_n = if flushed { 200i64 } else { 100i64 };
        let q_gb = wide_db.db.default_query_ctx(None);
        let r_gb = execute_statement_with_ctx(
            &wide_db.db,
            parse_query("SELECT environment, count() FROM spans GROUP BY environment").unwrap(),
            None,
            "",
            &q_gb,
        )
        .unwrap();
        assert_eq!(
            r_gb.rows,
            vec![vec![JsonValue::String("prod".into()), JsonValue::Int(expected_n)]],
            "Case 9 absent environment GROUP BY flushed={flushed}"
        );
        assert_eq!(
            q_gb.exec_stats.vectorized_span_aggs(),
            1,
            "Case 9 absent environment GROUP BY must stay vectorized flushed={flushed}"
        );
        let q_mc = wide_db.db.default_query_ctx(None);
        let r_mc = execute_statement_with_ctx(
            &wide_db.db,
            parse_query("SELECT min(environment), count(DISTINCT environment) FROM spans").unwrap(),
            None,
            "",
            &q_mc,
        )
        .unwrap();
        assert_eq!(
            r_mc.rows,
            vec![vec![JsonValue::String("prod".into()), JsonValue::Int(1)]],
            "Case 9 absent environment min + count(DISTINCT) flushed={flushed}"
        );
        assert_eq!(
            q_mc.exec_stats.vectorized_span_aggs(),
            1,
            "Case 9 absent environment min + count(DISTINCT) must stay vectorized flushed={flushed}"
        );
        let r_dist_proj = wide_db
            .db
            .query("SELECT DISTINCT project_id FROM spans")
            .unwrap();
        assert_eq!(
            r_dist_proj.rows,
            vec![vec![JsonValue::String("proj_default".into())]],
            "Case 9 absent project_id DISTINCT flushed={flushed}"
        );
        let r_lim_proj = wide_db
            .db
            .query("SELECT project_id FROM spans LIMIT 1 BY project_id")
            .unwrap();
        assert_eq!(
            r_lim_proj.rows,
            vec![vec![JsonValue::String("proj_default".into())]],
            "Case 9 absent project_id LIMIT 1 BY flushed={flushed}"
        );
        let r_raw_env = wide_db
            .db
            .query("SELECT attributes.environment, count() FROM spans GROUP BY attributes.environment")
            .unwrap();
        assert_eq!(
            r_raw_env.rows,
            vec![vec![JsonValue::Null, JsonValue::Int(expected_n)]],
            "Case 9 absent attributes.environment must remain NULL flushed={flushed}"
        );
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

        // Also check fast-path promoted column (`environment`) with the same Case 1 predicates.
        for pred_tpl in case1_preds {
            let pred = pred_tpl.replace("prompt_version", "environment");
            let tdb = open_no_cache_db("case12_env_sel_eq_del", |_| {});
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'v1'")
                .unwrap();
            let tid = TraceId([0xC3; 16]);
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
                        &[("environment", JsonValue::String("v1".into()))],
                    ),
                    make_default_filter_span(
                        tid,
                        3,
                        None,
                        "s3",
                        "m3",
                        START_GEN_NS,
                        "",
                        &[("environment", JsonValue::String("v2".into()))],
                    ),
                ])
                .unwrap();
            if flushed {
                flush_to_segments(&tdb, "case12_env_sel_eq_del");
            }
            let sel_sql = format!("SELECT count() FROM spans WHERE {pred}");
            let del_sql = format!("DELETE FROM spans WHERE {pred}");
            let selected = count(&tdb.db, &sel_sql).expect("select count");
            let deleted = delete_count(&tdb.db, &del_sql);
            assert_eq!(
                selected, deleted,
                "Case 12 (environment) flushed={flushed} pred={pred}: SELECT count() must equal DELETE affected"
            );
            assert_eq!(
                span_count(&tdb.db),
                3 - deleted,
                "Case 12 (environment) flushed={flushed} pred={pred}: remaining rows mismatch"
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


#[test]
fn test_select_added_column_default_case_13_fast_joins_renamed_and_cleared() {
    use trajectdb::{EvalScore, ScoreSource, SpanId, TraceId};

    // 1. Renamed column (`billed_cost` -> `cost`): spans with `billed_cost = 25` and `cost_usd = 0`
    //    must match `s.cost > 10` in both `spans INNER JOIN scores` (without `s.output_text != ''`)
    //    and `spans INNER JOIN spans` self-joins, and project `25` from `s.cost`, before & after FLUSH.
    for flush_before_rename in [false, true] {
        let tdb = open_no_cache_db("case13_renamed_joins", |cfg| {
            cfg.auto_sketch_embeddings = false;
            cfg.auto_cost_estimation = false;
        });
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN billed_cost Float64")
            .unwrap();
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'prod'")
            .unwrap();

        let tid = TraceId([0xD3; 16]);
        let parent_hi = SpanId(1u64.to_be_bytes());
        let parent_lo = SpanId(3u64.to_be_bytes());

        let mut sp_parent_hi = make_default_filter_span(
            tid,
            1,
            None,
            "parent_hi",
            "gpt-4o",
            START_LLM_NS,
            "parent hi",
            &[("billed_cost", JsonValue::Float(25.0))],
        );
        sp_parent_hi.cost_usd = 0.0;

        let mut sp_child_hi = make_default_filter_span(
            tid,
            2,
            Some(parent_hi),
            "child_hi",
            "gpt-4o",
            START_RERANK_NS,
            "child hi",
            &[("billed_cost", JsonValue::Float(25.0))],
        );
        sp_child_hi.cost_usd = 0.0;

        let mut sp_parent_lo = make_default_filter_span(
            tid,
            3,
            None,
            "parent_lo",
            "gpt-4o",
            START_GEN_NS,
            "parent lo",
            &[
                ("billed_cost", JsonValue::Float(1.0)),
                ("environment", JsonValue::String("staging".into())),
            ],
        );
        sp_parent_lo.cost_usd = 99.0;

        let mut sp_child_lo = make_default_filter_span(
            tid,
            4,
            Some(parent_lo),
            "child_lo",
            "gpt-4o",
            START_GEN_NS + 1_000,
            "child lo",
            &[
                ("billed_cost", JsonValue::Float(1.0)),
                ("environment", JsonValue::String("staging".into())),
            ],
        );
        sp_child_lo.cost_usd = 99.0;

        tdb.db
            .ingest_spans(vec![sp_parent_hi, sp_child_hi, sp_parent_lo, sp_child_lo])
            .unwrap();
        tdb.db
            .put_score(EvalScore {
                score_id: "sc-c13-hi".into(),
                trace_id: tid,
                span_id: Some(parent_hi),
                name: "quality".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: START_LLM_NS + 500,
                version_ns: START_LLM_NS + 500,
            })
            .unwrap();
        tdb.db
            .put_score(EvalScore {
                score_id: "sc-c13-lo".into(),
                trace_id: tid,
                span_id: Some(parent_lo),
                name: "quality".into(),
                value_num: Some(0.2),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: START_GEN_NS + 500,
                version_ns: START_GEN_NS + 500,
            })
            .unwrap();

        if flush_before_rename {
            flush_to_segments(&tdb, "case13_renamed_pre");
        }
        tdb.db
            .query("ALTER TABLE spans RENAME COLUMN billed_cost TO cost")
            .unwrap();

        for flushed in [false, true] {
            if flushed && !flush_before_rename {
                flush_to_segments(&tdb, "case13_renamed_post");
            }
            if !flushed && flush_before_rename {
                continue;
            }
            let ctx_tag = format!("renamed(pre={flush_before_rename}, flushed={flushed})");

            // Scores join WITHOUT `AND s.output_text != ''`
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost > 10",
                )
                .unwrap(),
                1,
                "{ctx_tag}: scores join count"
            );

            // Projection of `s.name, s.cost`
            let proj = tdb
                .db
                .query(
                    "SELECT s.name, s.cost FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost > 10",
                )
                .unwrap();
            assert_eq!(proj.rows.len(), 1, "{ctx_tag}: scores join projection len");
            assert_eq!(proj.rows[0][0].as_str(), Some("parent_hi"), "{ctx_tag}: name");
            assert_eq!(proj.rows[0][1].as_f64(), Some(25.0), "{ctx_tag}: cost");

            // Wildcard (`SELECT *` and `SELECT s.*`) and `ON` / `GROUP BY` / `ORDER BY`
            let star = tdb
                .db
                .query(
                    "SELECT * FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost > 10",
                )
                .unwrap();
            assert_eq!(star.rows.len(), 1, "{ctx_tag}: SELECT * len");
            let s_star = tdb
                .db
                .query(
                    "SELECT s.* FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost > 10",
                )
                .unwrap();
            assert_eq!(s_star.rows.len(), 1, "{ctx_tag}: SELECT s.* len");
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id AND s.cost > 10",
                )
                .unwrap(),
                1,
                "{ctx_tag}: ON s.cost > 10"
            );
            let gb_ob = tdb
                .db
                .query(
                    "SELECT s.cost, count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id GROUP BY s.cost ORDER BY s.cost DESC",
                )
                .unwrap();
            assert_eq!(
                gb_ob
                    .rows
                    .iter()
                    .map(|r| (r[0].as_f64(), r[1].as_i64()))
                    .collect::<Vec<_>>(),
                vec![(Some(25.0), Some(1)), (Some(1.0), Some(1))],
                "{ctx_tag}: GROUP BY / ORDER BY s.cost"
            );

            // Spans self-join (`c.parent_span_id = p.span_id`) with `c.cost > 10` and `p.cost > 10`
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.cost > 10",
                )
                .unwrap(),
                1,
                "{ctx_tag}: self-join c.cost > 10"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE p.cost > 10",
                )
                .unwrap(),
                1,
                "{ctx_tag}: self-join p.cost > 10"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.cost > 10 AND p.cost > 10",
                )
                .unwrap(),
                1,
                "{ctx_tag}: self-join c.cost > 10 AND p.cost > 10"
            );

            // Unrelated defaulted column (`environment`) with no mention of renamed `cost`
            // keeps both fast joins working.
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count(*) FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.environment = 'prod'",
                )
                .unwrap(),
                1,
                "{ctx_tag}: non-renamed column keeps scores fast join"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.environment = 'prod'",
                )
                .unwrap(),
                1,
                "{ctx_tag}: non-renamed column keeps self fast join"
            );
        }
    }

    // 2. Cleared column (`cost Float64 DEFAULT 0`, `cost_usd = 50`, `s.cost < 1` -> 1)
    for flush_before_clear in [false, true] {
        let tdb = open_no_cache_db("case13_cleared_joins", |cfg| {
            cfg.auto_sketch_embeddings = false;
            cfg.auto_cost_estimation = false;
        });
        let tid = TraceId([0xD4; 16]);
        let parent_sid = SpanId(11u64.to_be_bytes());
        let mut sp_parent = make_default_filter_span(
            tid,
            11,
            None,
            "p_cleared",
            "gpt-4o",
            START_LLM_NS,
            "parent",
            &[],
        );
        sp_parent.cost_usd = 50.0;
        let mut sp_child = make_default_filter_span(
            tid,
            12,
            Some(parent_sid),
            "c_cleared",
            "gpt-4o",
            START_RERANK_NS,
            "child",
            &[],
        );
        sp_child.cost_usd = 50.0;
        tdb.db.ingest_spans(vec![sp_parent, sp_child]).unwrap();
        tdb.db
            .put_score(EvalScore {
                score_id: "sc-c13-clr".into(),
                trace_id: tid,
                span_id: Some(parent_sid),
                name: "quality".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: START_LLM_NS + 500,
                version_ns: START_LLM_NS + 500,
            })
            .unwrap();
        if flush_before_clear {
            flush_to_segments(&tdb, "case13_cleared_pre");
        }
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN cost Float64 DEFAULT 0")
            .unwrap();
        tdb.db.query("ALTER TABLE spans CLEAR COLUMN cost").unwrap();

        for flushed in [false, true] {
            if flushed && !flush_before_clear {
                flush_to_segments(&tdb, "case13_cleared_post");
            }
            if !flushed && flush_before_clear {
                continue;
            }
            let ctx_tag = format!("cleared(pre={flush_before_clear}, flushed={flushed})");
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost < 1",
                )
                .unwrap(),
                1,
                "{ctx_tag}: cleared scores join count"
            );
            let proj = tdb
                .db
                .query(
                    "SELECT s.name, s.cost FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.cost < 1",
                )
                .unwrap();
            assert_eq!(proj.rows.len(), 1, "{ctx_tag}: cleared projection len");
            assert_eq!(proj.rows[0][0].as_str(), Some("p_cleared"), "{ctx_tag}: name");
            assert_eq!(proj.rows[0][1].as_f64(), Some(0.0), "{ctx_tag}: cost");
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.cost < 1",
                )
                .unwrap(),
                1,
                "{ctx_tag}: cleared self-join c.cost < 1"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE p.cost < 1",
                )
                .unwrap(),
                1,
                "{ctx_tag}: cleared self-join p.cost < 1"
            );
        }
    }
}


#[test]
fn test_select_added_column_default_case_8_fast_values_and_light_rows() {
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;
    use trajectdb::TraceId;

    // Part A: `environment String DEFAULT 'a'` with spans `(none, staging)` before and after FLUSH.
    let tdb = open_no_cache_db("case8_env", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'a'")
        .unwrap();
    let tid = TraceId([0x88; 16]);
    tdb.db
        .ingest_spans(vec![
            make_default_filter_span(
                tid,
                1,
                None,
                "s_none",
                "z_model",
                START_LLM_NS,
                "none",
                &[],
            ),
            make_default_filter_span(
                tid,
                2,
                None,
                "s_staging",
                "b_model",
                START_RERANK_NS,
                "staging",
                &[("environment", JsonValue::String("staging".into()))],
            ),
        ])
        .unwrap();

    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb, "case8_env");
        }
        let tag = format!("case8_env(flushed={flushed})");

        // GROUP BY environment (vectorized fast path)
        let q_gb = tdb.db.default_query_ctx(None);
        let r_gb = execute_statement_with_ctx(
            &tdb.db,
            parse_query(
                "SELECT environment, count() FROM spans GROUP BY environment ORDER BY environment ASC",
            )
            .unwrap(),
            None,
            "",
            &q_gb,
        )
        .unwrap();
        assert_eq!(r_gb.columns[0], "environment", "{tag}: GROUP BY col name");
        assert_eq!(
            r_gb.rows,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(1)],
                vec![JsonValue::String("staging".into()), JsonValue::Int(1)],
            ],
            "{tag}: GROUP BY environment"
        );
        assert_eq!(
            q_gb.exec_stats.vectorized_span_aggs(),
            1,
            "{tag}: GROUP BY environment must stay vectorized"
        );

        // min(environment) -> 'a', max(environment) -> 'staging', count(DISTINCT environment) -> 2
        let q_aggs = tdb.db.default_query_ctx(None);
        let r_aggs = execute_statement_with_ctx(
            &tdb.db,
            parse_query(
                "SELECT min(environment), max(environment), count(DISTINCT environment) FROM spans",
            )
            .unwrap(),
            None,
            "",
            &q_aggs,
        )
        .unwrap();
        assert_eq!(
            r_aggs.rows,
            vec![vec![
                JsonValue::String("a".into()),
                JsonValue::String("staging".into()),
                JsonValue::Int(2),
            ]],
            "{tag}: min/max/count(DISTINCT)"
        );
        assert_eq!(
            q_aggs.exec_stats.vectorized_span_aggs(),
            1,
            "{tag}: min/max/count(DISTINCT) must stay vectorized"
        );

        // Projection
        let r_proj = tdb
            .db
            .query("SELECT environment FROM spans ORDER BY start_time ASC")
            .unwrap();
        assert_eq!(r_proj.columns, vec!["environment"], "{tag}: projection col name");
        assert_eq!(
            r_proj.rows,
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("staging".into())],
            ],
            "{tag}: projection"
        );

        // DISTINCT
        let r_dist = tdb
            .db
            .query("SELECT DISTINCT environment FROM spans ORDER BY environment ASC")
            .unwrap();
        assert_eq!(
            r_dist.rows,
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("staging".into())],
            ],
            "{tag}: DISTINCT"
        );

        // ORDER BY LIMIT 1
        let r_ob = tdb
            .db
            .query("SELECT environment FROM spans ORDER BY environment ASC LIMIT 1")
            .unwrap();
        assert_eq!(
            r_ob.rows,
            vec![vec![JsonValue::String("a".into())]],
            "{tag}: ORDER BY LIMIT 1"
        );

        // HAVING
        let q_hav = tdb.db.default_query_ctx(None);
        let r_hav = execute_statement_with_ctx(
            &tdb.db,
            parse_query(
                "SELECT environment, count() FROM spans GROUP BY environment HAVING environment = 'a'",
            )
            .unwrap(),
            None,
            "",
            &q_hav,
        )
        .unwrap();
        assert_eq!(
            r_hav.rows,
            vec![vec![JsonValue::String("a".into()), JsonValue::Int(1)]],
            "{tag}: HAVING environment = 'a'"
        );
        assert_eq!(
            q_hav.exec_stats.vectorized_span_aggs(),
            1,
            "{tag}: HAVING must stay vectorized"
        );

        // Table-qualified `spans.environment`
        let r_qual = tdb
            .db
            .query(
                "SELECT spans.environment, count() FROM spans GROUP BY spans.environment ORDER BY spans.environment ASC",
            )
            .unwrap();
        assert_eq!(r_qual.columns[0], "environment", "{tag}: spans.environment col name");
        assert_eq!(
            r_qual.rows,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(1)],
                vec![JsonValue::String("staging".into()), JsonValue::Int(1)],
            ],
            "{tag}: GROUP BY spans.environment"
        );
        let r_qual_proj = tdb
            .db
            .query("SELECT spans.environment FROM spans ORDER BY start_time ASC")
            .unwrap();
        assert_eq!(
            r_qual_proj.rows,
            vec![
                vec![JsonValue::String("a".into())],
                vec![JsonValue::String("staging".into())],
            ],
            "{tag}: SELECT spans.environment"
        );

        // Alias named like another column (both `environment AS model` and `model AS environment`)
        let r_al_gb = tdb
            .db
            .query("SELECT environment AS model, count() FROM spans GROUP BY model ORDER BY model ASC")
            .unwrap();
        assert_eq!(r_al_gb.columns[0], "model", "{tag}: user alias preserved");
        assert_eq!(
            r_al_gb.rows,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(1)],
                vec![JsonValue::String("staging".into()), JsonValue::Int(1)],
            ],
            "{tag}: environment AS model GROUP BY model"
        );
        let r_al_ob = tdb
            .db
            .query("SELECT environment AS model FROM spans ORDER BY model ASC LIMIT 1")
            .unwrap();
        assert_eq!(r_al_ob.columns, vec!["model"]);
        assert_eq!(
            r_al_ob.rows,
            vec![vec![JsonValue::String("a".into())]],
            "{tag}: environment AS model ORDER BY model LIMIT 1"
        );
        let r_shadow_gb = tdb
            .db
            .query(
                "SELECT model AS environment, count() FROM spans GROUP BY environment ORDER BY environment ASC",
            )
            .unwrap();
        assert_eq!(r_shadow_gb.columns[0], "environment");
        assert_eq!(
            r_shadow_gb.rows,
            vec![
                vec![JsonValue::String("b_model".into()), JsonValue::Int(1)],
                vec![JsonValue::String("z_model".into()), JsonValue::Int(1)],
            ],
            "{tag}: model AS environment must group by model, not environment default"
        );
        let r_shadow_ob = tdb
            .db
            .query("SELECT model AS environment FROM spans ORDER BY environment ASC LIMIT 1")
            .unwrap();
        assert_eq!(
            r_shadow_ob.rows,
            vec![vec![JsonValue::String("b_model".into())]],
            "{tag}: model AS environment ORDER BY environment LIMIT 1 must sort by model"
        );

        // `GROUP BY attributes.environment` keeps NULL (raw attribute!)
        let r_raw = tdb
            .db
            .query("SELECT attributes.environment, count() FROM spans GROUP BY attributes.environment")
            .unwrap();
        assert!(
            r_raw
                .rows
                .iter()
                .any(|r| matches!(r[0], JsonValue::Null) && r[1].as_i64() == Some(1)),
            "{tag}: GROUP BY attributes.environment must keep NULL: {:?}",
            r_raw.rows
        );
        assert!(
            r_raw
                .rows
                .iter()
                .any(|r| r[0].as_str() == Some("staging") && r[1].as_i64() == Some(1)),
            "{tag}: GROUP BY attributes.environment must keep staging: {:?}",
            r_raw.rows
        );

        // Both defaulted `environment` and raw `attributes.environment` in one query!
        let r_both = tdb
            .db
            .query(
                "SELECT environment, attributes.environment, count() FROM spans GROUP BY environment, attributes.environment ORDER BY environment ASC",
            )
            .unwrap();
        assert_eq!(
            r_both.rows,
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Null, JsonValue::Int(1)],
                vec![
                    JsonValue::String("staging".into()),
                    JsonValue::String("staging".into()),
                    JsonValue::Int(1),
                ],
            ],
            "{tag}: defaulted environment + raw attributes.environment together"
        );

        // LIMIT 1 BY environment routed to light rows (when `environment` is not in SELECT)
        let r_lim_env = tdb
            .db
            .query("SELECT name FROM spans ORDER BY start_time ASC LIMIT 1 BY environment")
            .unwrap();
        assert_eq!(
            r_lim_env.rows,
            vec![
                vec![JsonValue::String("s_none".into())],
                vec![JsonValue::String("s_staging".into())],
            ],
            "{tag}: LIMIT 1 BY environment"
        );
    }

    // Part B: `project_id String DEFAULT 'p1'` (and `org_id`, `workspace_id`, `service_name`,
    // `is_deleted`) exercising light rows (`DISTINCT`, `ORDER BY`, `LIMIT BY`), vectorized scan,
    // and vectorized aggregation (`GROUP BY`, `width_bucket`).
    let tdb_p = open_no_cache_db("case8_proj_and_six", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb_p
        .db
        .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
        .unwrap();
    tdb_p
        .db
        .query("ALTER TABLE spans ADD COLUMN org_id String DEFAULT 'o1'")
        .unwrap();
    tdb_p
        .db
        .query("ALTER TABLE spans ADD COLUMN workspace_id String DEFAULT 'w1'")
        .unwrap();
    tdb_p
        .db
        .query("ALTER TABLE spans ADD COLUMN service_name String DEFAULT 'svc1'")
        .unwrap();
    tdb_p
        .db
        .query("ALTER TABLE spans ADD COLUMN is_deleted UInt8 DEFAULT 0")
        .unwrap();

    let tid_p = TraceId([0x89; 16]);
    tdb_p
        .db
        .ingest_spans(vec![
            make_default_filter_span(
                tid_p,
                1,
                None,
                "s_none_1",
                "z_model",
                START_LLM_NS,
                "",
                &[],
            ),
            make_default_filter_span(
                tid_p,
                2,
                None,
                "s_none_2",
                "m_model",
                START_RERANK_NS,
                "",
                &[],
            ),
            make_default_filter_span(
                tid_p,
                3,
                None,
                "s_p2",
                "a_model",
                START_GEN_NS,
                "",
                &[
                    ("project_id", JsonValue::String("p2".into())),
                    ("org_id", JsonValue::String("o2".into())),
                    ("workspace_id", JsonValue::String("w2".into())),
                    ("service_name", JsonValue::String("svc2".into())),
                ],
            ),
        ])
        .unwrap();

    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb_p, "case8_proj_and_six");
        }
        let tag = format!("case8_six(flushed={flushed})");

        // `SELECT DISTINCT project_id` -> p1, p2 (light rows!)
        let r_dp = tdb_p
            .db
            .query("SELECT DISTINCT project_id FROM spans ORDER BY project_id ASC")
            .unwrap();
        assert_eq!(r_dp.columns, vec!["project_id"]);
        assert_eq!(
            r_dp.rows,
            vec![
                vec![JsonValue::String("p1".into())],
                vec![JsonValue::String("p2".into())],
            ],
            "{tag}: SELECT DISTINCT project_id"
        );

        // `LIMIT 1 BY project_id` -> p1, p2 (deduplicates s_none_1 + s_none_2 into one p1!)
        let r_lbp = tdb_p
            .db
            .query("SELECT project_id FROM spans ORDER BY project_id ASC LIMIT 1 BY project_id")
            .unwrap();
        assert_eq!(
            r_lbp.rows,
            vec![
                vec![JsonValue::String("p1".into())],
                vec![JsonValue::String("p2".into())],
            ],
            "{tag}: LIMIT 1 BY project_id"
        );
        let r_lbp_name = tdb_p
            .db
            .query("SELECT name FROM spans ORDER BY start_time ASC LIMIT 1 BY project_id")
            .unwrap();
        assert_eq!(
            r_lbp_name.rows,
            vec![
                vec![JsonValue::String("s_none_1".into())],
                vec![JsonValue::String("s_p2".into())],
            ],
            "{tag}: SELECT name LIMIT 1 BY project_id"
        );

        // Light rows ORDER BY project_id LIMIT 1 + vectorized scan ORDER BY start_time LIMIT 2
        let r_obp = tdb_p
            .db
            .query("SELECT project_id FROM spans ORDER BY project_id ASC LIMIT 1")
            .unwrap();
        assert_eq!(
            r_obp.rows,
            vec![vec![JsonValue::String("p1".into())]],
            "{tag}: ORDER BY project_id ASC LIMIT 1"
        );
        let r_obp_desc = tdb_p
            .db
            .query("SELECT name, project_id FROM spans ORDER BY project_id DESC LIMIT 1")
            .unwrap();
        assert_eq!(
            r_obp_desc.rows,
            vec![vec![
                JsonValue::String("s_p2".into()),
                JsonValue::String("p2".into()),
            ]],
            "{tag}: ORDER BY project_id DESC LIMIT 1"
        );
        let r_scan_proj = tdb_p
            .db
            .query("SELECT project_id FROM spans ORDER BY start_time ASC LIMIT 2")
            .unwrap();
        assert_eq!(
            r_scan_proj.rows,
            vec![
                vec![JsonValue::String("p1".into())],
                vec![JsonValue::String("p1".into())],
            ],
            "{tag}: vectorized scan projection of project_id"
        );

        // Alias collision on light-row column `project_id`
        let r_p_shadow = tdb_p
            .db
            .query("SELECT model AS project_id FROM spans ORDER BY project_id ASC LIMIT 1")
            .unwrap();
        assert_eq!(
            r_p_shadow.rows,
            vec![vec![JsonValue::String("a_model".into())]],
            "{tag}: model AS project_id ORDER BY project_id LIMIT 1"
        );
        let r_p_as_model = tdb_p
            .db
            .query("SELECT project_id AS model FROM spans ORDER BY model ASC LIMIT 1")
            .unwrap();
        assert_eq!(
            r_p_as_model.rows,
            vec![vec![JsonValue::String("p1".into())]],
            "{tag}: project_id AS model ORDER BY model LIMIT 1"
        );

        // Remaining fast-path names: `org_id`, `workspace_id`, `service_name`, `is_deleted`
        for (col, dval, sval) in [
            ("org_id", "o1", "o2"),
            ("workspace_id", "w1", "w2"),
            ("service_name", "svc1", "svc2"),
        ] {
            let r_g = tdb_p
                .db
                .query(&format!(
                    "SELECT {col}, count() FROM spans GROUP BY {col} ORDER BY {col} ASC"
                ))
                .unwrap();
            assert_eq!(
                r_g.rows,
                vec![
                    vec![JsonValue::String(dval.into()), JsonValue::Int(2)],
                    vec![JsonValue::String(sval.into()), JsonValue::Int(1)],
                ],
                "{tag}: GROUP BY {col}"
            );
            let r_d = tdb_p
                .db
                .query(&format!("SELECT DISTINCT {col} FROM spans ORDER BY {col} ASC"))
                .unwrap();
            assert_eq!(
                r_d.rows,
                vec![
                    vec![JsonValue::String(dval.into())],
                    vec![JsonValue::String(sval.into())],
                ],
                "{tag}: DISTINCT {col}"
            );
            let r_l = tdb_p
                .db
                .query(&format!(
                    "SELECT {col} FROM spans ORDER BY {col} ASC LIMIT 1 BY {col}"
                ))
                .unwrap();
            assert_eq!(
                r_l.rows,
                vec![
                    vec![JsonValue::String(dval.into())],
                    vec![JsonValue::String(sval.into())],
                ],
                "{tag}: LIMIT 1 BY {col}"
            );
        }

        // `is_deleted`: GROUP BY, DISTINCT, LIMIT 1 BY, scan projection, and width_bucket!
        // Live spans either omit `is_deleted` (filled with DEFAULT 0) or store explicit 0.
        let r_del_gb = tdb_p
            .db
            .query("SELECT is_deleted, count() FROM spans GROUP BY is_deleted ORDER BY is_deleted ASC")
            .unwrap();
        assert_eq!(
            r_del_gb.rows,
            vec![vec![JsonValue::Int(0), JsonValue::Int(3)]],
            "{tag}: GROUP BY is_deleted"
        );
        let r_del_dist = tdb_p
            .db
            .query("SELECT DISTINCT is_deleted FROM spans ORDER BY is_deleted ASC")
            .unwrap();
        assert_eq!(
            r_del_dist.rows,
            vec![vec![JsonValue::Int(0)]],
            "{tag}: DISTINCT is_deleted"
        );
        let r_del_lb = tdb_p
            .db
            .query("SELECT is_deleted FROM spans ORDER BY is_deleted ASC LIMIT 1 BY is_deleted")
            .unwrap();
        assert_eq!(
            r_del_lb.rows,
            vec![vec![JsonValue::Int(0)]],
            "{tag}: LIMIT 1 BY is_deleted"
        );
        let r_del_scan = tdb_p
            .db
            .query("SELECT is_deleted FROM spans ORDER BY start_time ASC LIMIT 2")
            .unwrap();
        assert_eq!(
            r_del_scan.rows,
            vec![vec![JsonValue::Int(0)], vec![JsonValue::Int(0)]],
            "{tag}: vectorized scan projection of is_deleted"
        );
        let r_del_wb = tdb_p
            .db
            .query("SELECT width_bucket(is_deleted, 0, 2, 2) AS b, count() FROM spans GROUP BY b ORDER BY b ASC")
            .unwrap();
        assert_eq!(
            r_del_wb.rows,
            vec![vec![JsonValue::Int(1), JsonValue::Int(3)]],
            "{tag}: width_bucket(is_deleted, 0, 2, 2)"
        );
        let r_del_raw = tdb_p
            .db
            .query("SELECT attributes.is_deleted, count() FROM spans GROUP BY attributes.is_deleted")
            .unwrap();
        assert!(
            r_del_raw
                .rows
                .iter()
                .any(|r| matches!(r[0], JsonValue::Null) && r[1].as_i64() == Some(3)),
            "{tag}: raw attributes.is_deleted keeps NULL for missing rows: {:?}",
            r_del_raw.rows
        );
    }
}

#[test]
fn test_select_added_column_default_alias_shadowing_having_group_order() {
    use std::collections::BTreeMap;
    use trajectdb::{Span, SpanId, TraceId};

    for flush in [false, true] {
        let tag = if flush { "flushed" } else { "unflushed" };

        // 1. HAVING max(environment) = 'a' with `max(environment) AS environment`
        {
            let tdb = open_no_cache_db("alias_having_max_env", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'a'")
                .unwrap();
            tdb.db
                .ingest_spans(vec![Span {
                    trace_id: TraceId([0xA1; 16]),
                    span_id: SpanId(1u64.to_be_bytes()),
                    name: "s1".into(),
                    model: "m1".into(),
                    start_ns: 1_700_000_000_000_000_000,
                    end_ns: 1_700_000_001_000_000_000,
                    ..Default::default()
                }])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let expected = vec![vec![
                JsonValue::String("m1".into()),
                JsonValue::String("a".into()),
            ]];
            assert_eq!(
                tdb.db
                    .query("SELECT model, max(environment) AS environment FROM spans GROUP BY model HAVING max(environment) = 'a'")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: HAVING max(environment) = 'a' without alias"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT s.model, max(s.environment) AS environment FROM spans AS s GROUP BY s.model HAVING max(s.environment) = 'a'")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: HAVING max(environment) = 'a' with alias"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT model, max(environment) AS environment FROM spans GROUP BY model HAVING environment = 'a'")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: bare alias in HAVING still wins outside aggregates"
            );
        }

        // 2. GROUP BY upper(project_id) with `upper(project_id) AS project_id`
        {
            let tdb = open_no_cache_db("alias_group_by_upper_proj", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
                .unwrap();
            let mut a_set = BTreeMap::new();
            a_set.insert("project_id".into(), JsonValue::String("p1".into()));
            tdb.db
                .ingest_spans(vec![
                    Span {
                        trace_id: TraceId([0xA2; 16]),
                        span_id: SpanId(1u64.to_be_bytes()),
                        name: "s_missing".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_000_000_000_000,
                        end_ns: 1_700_000_001_000_000_000,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA2; 16]),
                        span_id: SpanId(2u64.to_be_bytes()),
                        name: "s_p1".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_002_000_000_000,
                        end_ns: 1_700_000_003_000_000_000,
                        attributes: a_set,
                        ..Default::default()
                    },
                ])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let expected = vec![vec![JsonValue::String("P1".into()), JsonValue::Int(2)]];
            assert_eq!(
                tdb.db
                    .query("SELECT upper(project_id) AS project_id, count() FROM spans GROUP BY upper(project_id)")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: GROUP BY upper(project_id) must collapse into one group of 2"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT upper(project_id) AS project_id, count() FROM spans GROUP BY project_id")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: bare alias in GROUP BY still wins"
            );
        }

        // 3. HAVING count(DISTINCT environment) > 1 with `count(DISTINCT environment) AS environment`
        {
            let tdb = open_no_cache_db("alias_having_count_distinct", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'a'")
                .unwrap();
            let mut a_b = BTreeMap::new();
            a_b.insert("environment".into(), JsonValue::String("b".into()));
            tdb.db
                .ingest_spans(vec![
                    Span {
                        trace_id: TraceId([0xA3; 16]),
                        span_id: SpanId(1u64.to_be_bytes()),
                        name: "s_missing".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_000_000_000_000,
                        end_ns: 1_700_000_001_000_000_000,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA3; 16]),
                        span_id: SpanId(2u64.to_be_bytes()),
                        name: "s_b".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_002_000_000_000,
                        end_ns: 1_700_000_003_000_000_000,
                        attributes: a_b,
                        ..Default::default()
                    },
                ])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let expected = vec![vec![JsonValue::String("m1".into()), JsonValue::Int(2)]];
            assert_eq!(
                tdb.db
                    .query("SELECT model, count(DISTINCT environment) AS environment FROM spans GROUP BY model HAVING count(DISTINCT environment) > 1")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: HAVING count(DISTINCT environment) > 1"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT model, count(DISTINCT environment) AS environment FROM spans GROUP BY model ORDER BY count(DISTINCT environment) DESC")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: ORDER BY count(DISTINCT environment) with alias"
            );
        }

        // 4. ORDER BY coalesce(project_id, 'zz') LIMIT 1 with `coalesce(project_id, 'zz') AS project_id`
        {
            let tdb = open_no_cache_db("alias_order_by_coalesce", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
                .unwrap();
            let mut a_p2 = BTreeMap::new();
            a_p2.insert("project_id".into(), JsonValue::String("p2".into()));
            tdb.db
                .ingest_spans(vec![
                    Span {
                        trace_id: TraceId([0xA4; 16]),
                        span_id: SpanId(1u64.to_be_bytes()),
                        name: "s_p2".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_000_000_000_000,
                        end_ns: 1_700_000_001_000_000_000,
                        attributes: a_p2,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA4; 16]),
                        span_id: SpanId(2u64.to_be_bytes()),
                        name: "s_missing".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_002_000_000_000,
                        end_ns: 1_700_000_003_000_000_000,
                        ..Default::default()
                    },
                ])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let expected = vec![vec![JsonValue::String("p1".into())]];
            assert_eq!(
                tdb.db
                    .query("SELECT coalesce(project_id, 'zz') AS project_id FROM spans ORDER BY coalesce(project_id, 'zz') LIMIT 1")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: ORDER BY coalesce(project_id, 'zz') LIMIT 1 must sort default 'p1' before 'p2'"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT coalesce(project_id, 'zz') AS project_id FROM spans ORDER BY project_id LIMIT 1")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: bare alias in ORDER BY still wins"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT coalesce(project_id, 'zz') AS project_id FROM spans ORDER BY coalesce(project_id, 'zz') LIMIT 1 BY coalesce(project_id, 'zz')")
                    .unwrap()
                    .rows,
                vec![
                    vec![JsonValue::String("p1".into())],
                    vec![JsonValue::String("p2".into())],
                ],
                "{tag}: LIMIT 1 BY coalesce(project_id, 'zz') with shadowing alias"
            );
        }
    }
}

#[test]
fn test_select_added_column_default_hidden_alias_after_aggregation() {
    use std::collections::BTreeMap;
    use trajectdb::{Span, SpanId, TraceId};

    for flush in [false, true] {
        let tag = if flush { "flushed" } else { "unflushed" };

        // 1. project_id String DEFAULT 'p1', first span stored without project_id, second with 'p1'.
        //    GROUP BY upper(project_id) and GROUP BY 1 with HAVING upper(project_id) = 'P1' -> (P1, 2).
        {
            let tdb = open_no_cache_db("hidden_alias_having_upper_proj", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
                .unwrap();
            let mut a_p1 = BTreeMap::new();
            a_p1.insert("project_id".into(), JsonValue::String("p1".into()));
            tdb.db
                .ingest_spans(vec![
                    Span {
                        trace_id: TraceId([0xA6; 16]),
                        span_id: SpanId(1u64.to_be_bytes()),
                        name: "s_missing".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_000_000_000_000,
                        end_ns: 1_700_000_001_000_000_000,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA6; 16]),
                        span_id: SpanId(2u64.to_be_bytes()),
                        name: "s_p1".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_002_000_000_000,
                        end_ns: 1_700_000_003_000_000_000,
                        attributes: a_p1,
                        ..Default::default()
                    },
                ])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let expected = vec![vec![JsonValue::String("P1".into()), JsonValue::Int(2)]];
            assert_eq!(
                tdb.db
                    .query("SELECT upper(project_id) AS project_id, count() FROM spans GROUP BY upper(project_id) HAVING upper(project_id) = 'P1'")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: GROUP BY upper(project_id) HAVING upper(project_id) = 'P1'"
            );
            assert_eq!(
                tdb.db
                    .query("SELECT upper(project_id) AS project_id, count() FROM spans GROUP BY 1 HAVING upper(project_id) = 'P1'")
                    .unwrap()
                    .rows,
                expected,
                "{tag}: GROUP BY 1 HAVING upper(project_id) = 'P1'"
            );
        }

        // 2. environment String DEFAULT 'a', m1 without environment, m2 with 'staging'.
        //    LIMIT 1 BY lower(environment) -> (m1, a) and (m2, staging).
        {
            let tdb = open_no_cache_db("hidden_alias_limit_by_lower_env", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'a'")
                .unwrap();
            let mut a_staging = BTreeMap::new();
            a_staging.insert("environment".into(), JsonValue::String("staging".into()));
            tdb.db
                .ingest_spans(vec![
                    Span {
                        trace_id: TraceId([0xA7; 16]),
                        span_id: SpanId(1u64.to_be_bytes()),
                        name: "s_m1".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_000_000_000_000,
                        end_ns: 1_700_000_001_000_000_000,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA7; 16]),
                        span_id: SpanId(2u64.to_be_bytes()),
                        name: "s_m2".into(),
                        model: "m2".into(),
                        start_ns: 1_700_000_002_000_000_000,
                        end_ns: 1_700_000_003_000_000_000,
                        attributes: a_staging,
                        ..Default::default()
                    },
                ])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let mut rows = tdb
                .db
                .query("SELECT model, max(environment) AS environment FROM spans GROUP BY model LIMIT 1 BY lower(environment)")
                .unwrap()
                .rows;
            rows.sort_by(|a, b| a[0].as_str().cmp(&b[0].as_str()));
            assert_eq!(
                rows,
                vec![
                    vec![JsonValue::String("m1".into()), JsonValue::String("a".into())],
                    vec![
                        JsonValue::String("m2".into()),
                        JsonValue::String("staging".into())
                    ],
                ],
                "{tag}: LIMIT 1 BY lower(environment)"
            );
        }

        // 3. project_id String DEFAULT 'p1' with p1 (missing -> default 'p1', and explicit 'p1') and p2.
        //    GROUP BY upper(project_id) LIMIT 1 BY lower(project_id) -> two rows.
        {
            let tdb = open_no_cache_db("hidden_alias_limit_by_lower_proj", |cfg| {
                cfg.auto_sketch_embeddings = false;
                cfg.auto_cost_estimation = false;
            });
            tdb.db
                .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
                .unwrap();
            let mut a_p1 = BTreeMap::new();
            a_p1.insert("project_id".into(), JsonValue::String("p1".into()));
            let mut a_p2 = BTreeMap::new();
            a_p2.insert("project_id".into(), JsonValue::String("p2".into()));
            tdb.db
                .ingest_spans(vec![
                    Span {
                        trace_id: TraceId([0xA8; 16]),
                        span_id: SpanId(1u64.to_be_bytes()),
                        name: "s_missing".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_000_000_000_000,
                        end_ns: 1_700_000_001_000_000_000,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA8; 16]),
                        span_id: SpanId(2u64.to_be_bytes()),
                        name: "s_p1".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_002_000_000_000,
                        end_ns: 1_700_000_003_000_000_000,
                        attributes: a_p1,
                        ..Default::default()
                    },
                    Span {
                        trace_id: TraceId([0xA8; 16]),
                        span_id: SpanId(3u64.to_be_bytes()),
                        name: "s_p2".into(),
                        model: "m1".into(),
                        start_ns: 1_700_000_004_000_000_000,
                        end_ns: 1_700_000_005_000_000_000,
                        attributes: a_p2,
                        ..Default::default()
                    },
                ])
                .unwrap();
            if flush {
                tdb.db.flush().unwrap();
            }
            let mut rows = tdb
                .db
                .query("SELECT upper(project_id) AS project_id, count() FROM spans GROUP BY upper(project_id) LIMIT 1 BY lower(project_id)")
                .unwrap()
                .rows;
            rows.sort_by(|a, b| a[0].as_str().cmp(&b[0].as_str()));
            assert_eq!(
                rows,
                vec![
                    vec![JsonValue::String("P1".into()), JsonValue::Int(2)],
                    vec![JsonValue::String("P2".into()), JsonValue::Int(1)],
                ],
                "{tag}: GROUP BY upper(project_id) LIMIT 1 BY lower(project_id) with p1 and p2"
            );
        }
    }
}

#[test]
fn test_select_added_column_default_scan_branch2_large_segment_small_limit() {
    use std::collections::BTreeMap;
    use trajectdb::{Span, SpanId, TraceId};

    let tdb = open_no_cache_db("scan_b2_large_seg_default", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
        .unwrap();

    let tid = TraceId([0xA5; 16]);
    let mut spans = Vec::with_capacity(1_200);
    for i in 0u64..1_200 {
        let mut attrs = BTreeMap::new();
        if i.is_multiple_of(3) {
            attrs.insert("project_id".into(), JsonValue::String("p2".into()));
        }
        spans.push(Span {
            trace_id: tid,
            span_id: SpanId((i + 1).to_be_bytes()),
            name: format!("sp_{i}"),
            model: if i >= 1_195 {
                "tail_hit".into()
            } else {
                "bulk".into()
            },
            start_ns: 1_700_000_000_000_000_000 + i * 1_000,
            end_ns: 1_700_000_000_000_000_500 + i * 1_000,
            attributes: attrs,
            ..Default::default()
        });
    }
    tdb.db.ingest_spans(spans).unwrap();
    tdb.db.flush().unwrap();

    // Unordered scan with small LIMIT over n=1200 (>1024) exercises branch 2 row-subset read.
    let res_head = tdb
        .db
        .query("SELECT name, project_id FROM spans LIMIT 5")
        .unwrap();
    assert_eq!(res_head.rows.len(), 5);
    for row in &res_head.rows {
        let name = row[0].as_str().unwrap();
        let idx: u64 = name.strip_prefix("sp_").unwrap().parse().unwrap();
        let expected = if idx.is_multiple_of(3) { "p2" } else { "p1" };
        assert_eq!(row[1].as_str(), Some(expected), "head row {name}");
    }

    // Filtered unordered scan hitting rows at the tail (1195..1200) -> 5 winners <= 256, n=1200.
    let res_tail = tdb
        .db
        .query("SELECT name, project_id FROM spans WHERE model = 'tail_hit' LIMIT 10")
        .unwrap();
    assert_eq!(res_tail.rows.len(), 5);
    for row in &res_tail.rows {
        let name = row[0].as_str().unwrap();
        let idx: u64 = name.strip_prefix("sp_").unwrap().parse().unwrap();
        let expected = if idx.is_multiple_of(3) { "p2" } else { "p1" };
        assert_eq!(row[1].as_str(), Some(expected), "tail row {name}");
    }

    // Raw attributes.project_id IS NULL must remain untouched (800 missing rows).
    assert_eq!(
        tdb.db
            .query("SELECT count() FROM spans WHERE attributes.project_id IS NULL")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(800)
    );
}

#[test]
fn test_select_added_column_org_and_parent_with_default() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;
    use trajectdb::{SpanId, TraceId};

    let tdb = open_no_cache_db("org_parent_with_def", |cfg| {
        cfg.auto_sketch_embeddings = true;
        cfg.auto_cost_estimation = false;
    });
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN organization_id String DEFAULT 'org_def'")
        .unwrap();
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN parent_id String DEFAULT 'par_def'")
        .unwrap();

    let tid = TraceId([0xB1; 16]);
    let root_sid = SpanId(400u64.to_be_bytes());
    let s_none_sid = SpanId(401u64.to_be_bytes());
    let s_def_sid = SpanId(402u64.to_be_bytes());
    let s_other_sid = SpanId(403u64.to_be_bytes());
    tdb.db
        .ingest_spans(vec![
            make_default_filter_span(
                tid,
                400,
                None,
                "root",
                "m_root",
                START_LLM_NS - 1_000_000_000,
                "unrelated root document",
                &[
                    ("organization_id", JsonValue::String("org_root".into())),
                    ("parent_id", JsonValue::String("par_root".into())),
                ],
            ),
            make_default_filter_span(
                tid,
                401,
                Some(root_sid),
                "s_none",
                "m_alpha",
                START_LLM_NS,
                "needle alpha document",
                &[],
            ),
            make_default_filter_span(
                tid,
                402,
                Some(root_sid),
                "s_def",
                "m_beta",
                START_RERANK_NS,
                "needle alpha beta document",
                &[
                    ("organization_id", JsonValue::String("org_def".into())),
                    ("parent_id", JsonValue::String("par_def".into())),
                ],
            ),
            make_default_filter_span(
                tid,
                403,
                Some(root_sid),
                "s_other",
                "m_gamma",
                START_GEN_NS,
                "needle alpha gamma document",
                &[
                    ("organization_id", JsonValue::String("org_z".into())),
                    ("parent_id", JsonValue::String("par_z".into())),
                ],
            ),
        ])
        .unwrap();
    for (idx, sid) in [s_none_sid, s_def_sid, s_other_sid].into_iter().enumerate() {
        tdb.db
            .put_score(EvalScore {
                score_id: format!("sc-orgpar-{idx}"),
                trace_id: tid,
                span_id: Some(sid),
                name: "quality".into(),
                value_num: Some(0.95),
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
            flush_to_segments(&tdb, "org_parent_with_def");
        }

        // Filters on both `organization_id` and `parent_id`.
        for (col, def_v, other_v, root_v, like_pat, upper_def) in [
            ("organization_id", "org_def", "org_z", "org_root", "org_d%", "ORG_DEF"),
            ("parent_id", "par_def", "par_z", "par_root", "par_d%", "PAR_DEF"),
        ] {
            for (label, sql, expected) in [
                ("=", format!("SELECT count() FROM spans WHERE {col} = '{def_v}'"), 2),
                ("IN", format!("SELECT count() FROM spans WHERE {col} IN ('{def_v}')"), 2),
                ("!=", format!("SELECT count() FROM spans WHERE {col} != '{other_v}'"), 3),
                ("LIKE", format!("SELECT count() FROM spans WHERE {col} LIKE '{like_pat}'"), 2),
                ("NOT =", format!("SELECT count() FROM spans WHERE NOT ({col} = '{other_v}')"), 3),
                ("NOT IN", format!("SELECT count() FROM spans WHERE {col} NOT IN ('{other_v}', '{root_v}')"), 2),
                ("= other", format!("SELECT count() FROM spans WHERE {col} = '{other_v}'"), 1),
                ("IS NULL", format!("SELECT count() FROM spans WHERE {col} IS NULL"), 0),
                ("IS NOT NULL", format!("SELECT count() FROM spans WHERE {col} IS NOT NULL"), 4),
                ("< other", format!("SELECT count() FROM spans WHERE {col} < '{other_v}'"), 3),
                ("upper", format!("SELECT count() FROM spans WHERE upper({col}) = '{upper_def}'"), 2),
                ("coalesce", format!("SELECT count() FROM spans WHERE coalesce({col}, 'x') = '{def_v}'"), 2),
                ("CASE", format!("SELECT count() FROM spans WHERE CASE WHEN {col} = '{def_v}' THEN 1 ELSE 0 END = 1"), 2),
                ("table prefix", format!("SELECT count() FROM spans WHERE spans.{col} = '{def_v}'"), 2),
                ("alias prefix", format!("SELECT count() FROM spans s WHERE s.{col} = '{def_v}'"), 2),
                ("countIf =", format!("SELECT countIf({col} = '{def_v}') FROM spans"), 2),
                ("countIf IS NULL", format!("SELECT countIf({col} IS NULL) FROM spans"), 0),
                ("SEARCH_TEXT", format!("SELECT count() FROM spans WHERE SEARCH_TEXT('needle') AND {col} = '{def_v}'"), 2),
                ("SIMILAR_TO", format!("SELECT count() FROM spans WHERE SIMILAR_TO 'needle alpha' TOP 10 AND {col} = '{def_v}'"), 2),
                ("fast join spans-spans =", format!("SELECT count() FROM spans c INNER JOIN spans p ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id WHERE c.{col} = '{def_v}'"), 2),
                ("fast join spans-spans IS NULL", format!("SELECT count() FROM spans c INNER JOIN spans p ON c.trace_id = p.trace_id AND c.parent_span_id = p.span_id WHERE c.{col} IS NULL"), 0),
                ("fast join spans-scores =", format!("SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.{col} = '{def_v}'"), 2),
                ("fast join spans-scores IS NULL", format!("SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.{col} IS NULL"), 0),
            ] {
                assert_eq!(
                    count(&tdb.db, &sql),
                    Some(expected),
                    "{col} {label} flushed={flushed}: {sql}"
                );
            }

            // GROUP BY, min/max/count(DISTINCT), HAVING, DISTINCT, ORDER BY LIMIT, LIMIT BY.
            let gb = tdb
                .db
                .query(&format!(
                    "SELECT {col}, count() FROM spans GROUP BY {col} ORDER BY {col} ASC"
                ))
                .unwrap();
            assert_eq!(gb.columns[0], col, "{col} GROUP BY column name preserved");
            assert_eq!(
                gb.rows,
                vec![
                    vec![JsonValue::String(def_v.into()), JsonValue::Int(2)],
                    vec![JsonValue::String(root_v.into()), JsonValue::Int(1)],
                    vec![JsonValue::String(other_v.into()), JsonValue::Int(1)],
                ],
                "{col} GROUP BY flushed={flushed}"
            );
            let agg = tdb
                .db
                .query(&format!(
                    "SELECT min({col}), max({col}), count(DISTINCT {col}) FROM spans"
                ))
                .unwrap();
            assert_eq!(
                agg.rows,
                vec![vec![
                    JsonValue::String(def_v.into()),
                    JsonValue::String(other_v.into()),
                    JsonValue::Int(3),
                ]],
                "{col} min/max/count(DISTINCT) flushed={flushed}"
            );
            let hav = tdb
                .db
                .query(&format!(
                    "SELECT {col}, count() AS c FROM spans GROUP BY {col} HAVING {col} = '{def_v}'"
                ))
                .unwrap();
            assert_eq!(
                hav.rows,
                vec![vec![JsonValue::String(def_v.into()), JsonValue::Int(2)]],
                "{col} HAVING flushed={flushed}"
            );
            let dist = tdb
                .db
                .query(&format!(
                    "SELECT DISTINCT {col} FROM spans ORDER BY {col} ASC"
                ))
                .unwrap();
            assert_eq!(
                dist.rows,
                vec![
                    vec![JsonValue::String(def_v.into())],
                    vec![JsonValue::String(root_v.into())],
                    vec![JsonValue::String(other_v.into())],
                ],
                "{col} DISTINCT flushed={flushed}"
            );
            let ord1 = tdb
                .db
                .query(&format!(
                    "SELECT {col} FROM spans ORDER BY {col} ASC LIMIT 1"
                ))
                .unwrap();
            assert_eq!(
                ord1.rows,
                vec![vec![JsonValue::String(def_v.into())]],
                "{col} ORDER BY LIMIT 1 flushed={flushed}"
            );
            let lim_by = tdb
                .db
                .query(&format!(
                    "SELECT {col} FROM spans ORDER BY {col} ASC LIMIT 1 BY {col}"
                ))
                .unwrap();
            assert_eq!(
                lim_by.rows,
                vec![
                    vec![JsonValue::String(def_v.into())],
                    vec![JsonValue::String(root_v.into())],
                    vec![JsonValue::String(other_v.into())],
                ],
                "{col} LIMIT 1 BY flushed={flushed}"
            );

            // `attributes.<col>` stays raw (NULL for s_none).
            assert_eq!(
                count(
                    &tdb.db,
                    &format!("SELECT count() FROM spans WHERE attributes.{col} IS NULL")
                ),
                Some(1),
                "attributes.{col} IS NULL stays raw flushed={flushed}"
            );
            let raw_gb = tdb
                .db
                .query(&format!(
                    "SELECT attributes.{col}, count() FROM spans GROUP BY attributes.{col}"
                ))
                .unwrap();
            assert!(
                raw_gb.rows.iter().any(|r| matches!(r[0], JsonValue::Null)),
                "GROUP BY attributes.{col} keeps NULL flushed={flushed}: {:?}",
                raw_gb.rows
            );
        }

        // Combined AND/OR across both added columns + built-in column.
        assert_eq!(
            count(
                &tdb.db,
                "SELECT count() FROM spans WHERE (organization_id = 'org_def' AND parent_id = 'par_def') OR model = 'm_gamma'"
            ),
            Some(3),
            "compound AND/OR flushed={flushed}"
        );

        // Self-join ON `c.parent_id = p.span_id` returns 0 (does NOT alias core `parent_span_id`).
        assert_eq!(
            count(
                &tdb.db,
                "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_id = p.span_id"
            ),
            Some(0),
            "self-join on added parent_id must not alias core parent_span_id flushed={flushed}"
        );

        // Fast join spans-scores projection emits defaulted values (not core `parent_span_id`).
        let j_proj = tdb
            .db
            .query(
                "SELECT s.name, s.organization_id, s.parent_id FROM spans s INNER JOIN scores sc                  ON s.span_id = sc.span_id ORDER BY s.name ASC",
            )
            .unwrap();
        assert_eq!(
            j_proj.rows,
            vec![
                vec![
                    JsonValue::String("s_def".into()),
                    JsonValue::String("org_def".into()),
                    JsonValue::String("par_def".into()),
                ],
                vec![
                    JsonValue::String("s_none".into()),
                    JsonValue::String("org_def".into()),
                    JsonValue::String("par_def".into()),
                ],
                vec![
                    JsonValue::String("s_other".into()),
                    JsonValue::String("org_z".into()),
                    JsonValue::String("par_z".into()),
                ],
            ],
            "spans-scores projection flushed={flushed}"
        );

        // Alias shadowing: user alias matching column name keeps its own value.
        let shadow = tdb
            .db
            .query(
                "SELECT 'custom' AS organization_id, count() FROM spans                  WHERE organization_id = 'org_def' GROUP BY organization_id",
            )
            .unwrap();
        assert_eq!(
            shadow.rows,
            vec![vec![JsonValue::String("custom".into()), JsonValue::Int(2)]],
            "alias shadowing flushed={flushed}"
        );
    }

    // `count()` matches `DELETE` count.
    let c_before = count(
        &tdb.db,
        "SELECT count() FROM spans WHERE organization_id = 'org_def' AND parent_id = 'par_def'",
    )
    .unwrap();
    let deleted = delete_count(
        &tdb.db,
        "DELETE FROM spans WHERE organization_id = 'org_def' AND parent_id = 'par_def'",
    );
    assert_eq!(deleted, c_before, "DELETE count must match SELECT count()");

    // Fast-path guard + file without attribute + 256 KiB memory limit + large segment small limit.
    let tdb_fast = open_no_cache_db("org_parent_fast_mem", |cfg| {
        cfg.max_query_memory_bytes = 256 * 1024;
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb_fast
        .db
        .query("ALTER TABLE spans ADD COLUMN organization_id String DEFAULT 'org_def'")
        .unwrap();
    tdb_fast
        .db
        .query("ALTER TABLE spans ADD COLUMN parent_id String DEFAULT 'par_def'")
        .unwrap();
    let tid2 = TraceId([0xB2; 16]);
    let bulk: Vec<trajectdb::Span> = (1..=2_000u64)
        .map(|i| {
            make_default_filter_span(
                tid2,
                i,
                None,
                &format!("sp_{i}"),
                "gpt-4o",
                START_LLM_NS + i * 1_000,
                "plain payload",
                &[],
            )
        })
        .collect();
    tdb_fast.db.ingest_spans(bulk).unwrap();
    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb_fast, "org_parent_fast_mem");
        }
        for (sql, expected) in [
            ("SELECT count() FROM spans WHERE organization_id = 'org_def'", 2_000i64),
            ("SELECT count() FROM spans WHERE parent_id = 'par_def'", 2_000i64),
            ("SELECT count() FROM spans WHERE organization_id = 'other'", 0i64),
            ("SELECT count() FROM spans WHERE parent_id = 'other'", 0i64),
        ] {
            let qctx = tdb_fast.db.default_query_ctx(None);
            let before = qctx.exec_stats.vectorized_span_aggs();
            let res = execute_statement_with_ctx(
                &tdb_fast.db,
                parse_query(sql).unwrap(),
                None,
                "",
                &qctx,
            )
            .unwrap();
            assert_eq!(res.rows[0][0].as_i64(), Some(expected), "{sql} flushed={flushed}");
            assert_eq!(
                qctx.exec_stats.vectorized_span_aggs(),
                before + 1,
                "{sql} must stay on vectorized fast path flushed={flushed}"
            );
        }
        for (col, def_v) in [("organization_id", "org_def"), ("parent_id", "par_def")] {
            let sql = format!("SELECT {col}, count() FROM spans GROUP BY {col}");
            let qctx = tdb_fast.db.default_query_ctx(None);
            let before = qctx.exec_stats.vectorized_span_aggs();
            let res = execute_statement_with_ctx(
                &tdb_fast.db,
                parse_query(&sql).unwrap(),
                None,
                "",
                &qctx,
            )
            .unwrap();
            assert_eq!(
                res.rows,
                vec![vec![JsonValue::String(def_v.into()), JsonValue::Int(2_000)]],
                "{sql} flushed={flushed}"
            );
            assert_eq!(
                qctx.exec_stats.vectorized_span_aggs(),
                before + 1,
                "{sql} must use vectorized agg flushed={flushed}"
            );
        }
        // Large segment with small LIMIT exercises branch-2 row-subset read.
        let lim_res = tdb_fast
            .db
            .query("SELECT name, organization_id, parent_id FROM spans LIMIT 5")
            .unwrap();
        assert_eq!(lim_res.rows.len(), 5);
        for row in &lim_res.rows {
            assert_eq!(row[1], JsonValue::String("org_def".into()));
            assert_eq!(row[2], JsonValue::String("par_def".into()));
        }
    }

    // Volatile DEFAULT stays on fast way as in v1.13.2 (NULL on fast way, NOT forced to row way).
    let tdb_vol = open_no_cache_db("org_parent_volatile", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb_vol
        .db
        .query("ALTER TABLE spans ADD COLUMN organization_id String DEFAULT generateUUIDv4()")
        .unwrap();
    tdb_vol
        .db
        .query("ALTER TABLE spans ADD COLUMN parent_id String DEFAULT generateUUIDv4()")
        .unwrap();
    let vol_spans: Vec<trajectdb::Span> = (1..=16u64)
        .map(|i| {
            make_default_filter_span(
                TraceId([0xB3; 16]),
                i,
                None,
                &format!("v_{i}"),
                "gpt-4o",
                START_LLM_NS + i * 1_000,
                "plain",
                &[],
            )
        })
        .collect();
    tdb_vol.db.ingest_spans(vol_spans).unwrap();
    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb_vol, "org_parent_volatile");
        }
        for col in ["organization_id", "parent_id"] {
            let res = tdb_vol
                .db
                .query(&format!("SELECT min({col}), count() FROM spans"))
                .unwrap();
            assert_eq!(
                res.rows,
                vec![vec![JsonValue::Null, JsonValue::Int(16)]],
                "volatile DEFAULT on {col} stays NULL on fast way flushed={flushed}"
            );
            let lim = tdb_vol
                .db
                .query(&format!("SELECT {col} FROM spans LIMIT 1"))
                .unwrap();
            assert_eq!(
                lim.rows,
                vec![vec![JsonValue::Null]],
                "volatile DEFAULT projection on {col} stays NULL on fast way flushed={flushed}"
            );
        }
        let qctx = tdb_vol.db.default_query_ctx(None);
        let before = qctx.exec_stats.vectorized_span_aggs();
        let res = execute_statement_with_ctx(
            &tdb_vol.db,
            parse_query("SELECT count() FROM spans WHERE model = 'gpt-4o'").unwrap(),
            None,
            "",
            &qctx,
        )
        .unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(16));
        assert_eq!(
            qctx.exec_stats.vectorized_span_aggs(),
            before + 1,
            "unrelated query with volatile org/parent schema stays on vectorized fast path flushed={flushed}"
        );
    }

    // Renamed / cleared guards on `organization_id` and `parent_id` keep row-way & join parity.
    let tdb_rc = open_no_cache_db("org_parent_rename_clear", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb_rc
        .db
        .query("ALTER TABLE spans ADD COLUMN ext_org String")
        .unwrap();
    tdb_rc
        .db
        .query("ALTER TABLE spans ADD COLUMN parent_id String DEFAULT 'par_clr'")
        .unwrap();
    let rc_tid = TraceId([0xB4; 16]);
    let rc_root = SpanId(500u64.to_be_bytes());
    let rc_child = SpanId(501u64.to_be_bytes());
    tdb_rc
        .db
        .ingest_spans(vec![
            make_default_filter_span(
                rc_tid,
                500,
                None,
                "rc_root",
                "m0",
                START_LLM_NS,
                "root",
                &[("ext_org", JsonValue::String("old_org".into()))],
            ),
            make_default_filter_span(
                rc_tid,
                501,
                Some(rc_root),
                "rc_child",
                "m1",
                START_RERANK_NS,
                "child",
                &[
                    ("ext_org", JsonValue::String("renamed_val".into())),
                    ("parent_id", JsonValue::String("stale_parent".into())),
                ],
            ),
        ])
        .unwrap();
    tdb_rc
        .db
        .put_score(EvalScore {
            score_id: "sc-rc".into(),
            trace_id: rc_tid,
            span_id: Some(rc_child),
            name: "q".into(),
            value_num: Some(1.0),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: String::new(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: START_GEN_NS,
            version_ns: START_GEN_NS,
        })
        .unwrap();
    tdb_rc
        .db
        .query("ALTER TABLE spans RENAME COLUMN ext_org TO organization_id")
        .unwrap();
    tdb_rc
        .db
        .query("ALTER TABLE spans CLEAR COLUMN parent_id")
        .unwrap();
    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb_rc, "org_parent_rename_clear");
        }
        assert_eq!(
            count(
                &tdb_rc.db,
                "SELECT count() FROM spans WHERE organization_id = 'renamed_val'"
            ),
            Some(1),
            "renamed organization_id single-table flushed={flushed}"
        );
        assert_eq!(
            count(
                &tdb_rc.db,
                "SELECT count() FROM spans WHERE parent_id = 'par_clr'"
            ),
            Some(2),
            "cleared parent_id returns default for pre-clear spans flushed={flushed}"
        );
        let rc_join = tdb_rc
            .db
            .query(
                "SELECT s.organization_id, s.parent_id FROM spans s INNER JOIN scores sc                  ON s.span_id = sc.span_id WHERE s.organization_id = 'renamed_val'",
            )
            .unwrap();
        assert_eq!(
            rc_join.rows,
            vec![vec![
                JsonValue::String("renamed_val".into()),
                JsonValue::String("par_clr".into()),
            ]],
            "renamed/cleared spans-scores join flushed={flushed}"
        );
    }
}

#[test]
fn test_select_added_column_org_and_parent_without_default() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;
    use trajectdb::{SpanId, TraceId};

    let tdb = open_no_cache_db("org_parent_no_def", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN organization_id String")
        .unwrap();
    tdb.db
        .query("ALTER TABLE spans ADD COLUMN parent_id String DEFAULT NULL")
        .unwrap();

    let tid = TraceId([0xB5; 16]);
    let root_sid = SpanId(600u64.to_be_bytes());
    let s_missing_sid = SpanId(601u64.to_be_bytes());
    let s_present_sid = SpanId(602u64.to_be_bytes());
    let s_other_sid = SpanId(603u64.to_be_bytes());
    let root_hex = root_sid.to_hex();

    tdb.db
        .ingest_spans(vec![
            make_default_filter_span(
                tid,
                600,
                None,
                "root",
                "m_root",
                START_LLM_NS - 1_000_000_000,
                "root payload",
                &[
                    ("organization_id", JsonValue::String("org_a".into())),
                    ("parent_id", JsonValue::String("par_root".into())),
                ],
            ),
            make_default_filter_span(
                tid,
                601,
                Some(root_sid),
                "s_missing",
                "m_alpha",
                START_LLM_NS,
                "missing attrs payload",
                &[("org_id", JsonValue::String("wrong_org_core".into()))],
            ),
            make_default_filter_span(
                tid,
                602,
                Some(root_sid),
                "s_present",
                "m_beta",
                START_RERANK_NS,
                "present attrs payload",
                &[
                    ("organization_id", JsonValue::String("org_a".into())),
                    ("parent_id", JsonValue::String("par_custom".into())),
                ],
            ),
            make_default_filter_span(
                tid,
                603,
                Some(root_sid),
                "s_other",
                "m_gamma",
                START_GEN_NS,
                "other attrs payload",
                &[
                    ("organization_id", JsonValue::String("org_b".into())),
                    ("parent_id", JsonValue::String(root_hex.clone())),
                ],
            ),
        ])
        .unwrap();

    for (idx, sid) in [s_missing_sid, s_present_sid, s_other_sid]
        .into_iter()
        .enumerate()
    {
        tdb.db
            .put_score(EvalScore {
                score_id: format!("sc-nodef-{idx}"),
                trace_id: tid,
                span_id: Some(sid),
                name: "quality".into(),
                value_num: Some(0.8),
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
            flush_to_segments(&tdb, "org_parent_no_def");
        }

        // Filters (SQL 3-valued logic: missing rows stay NULL, never core `org_id`/`parent_span_id`).
        for (label, sql, expected) in [
            ("org = org_a", "SELECT count() FROM spans WHERE organization_id = 'org_a'", 2),
            ("org != org_a", "SELECT count() FROM spans WHERE organization_id != 'org_a'", 1),
            ("NOT (org = org_a)", "SELECT count() FROM spans WHERE NOT (organization_id = 'org_a')", 1),
            ("org IS NULL", "SELECT count() FROM spans WHERE organization_id IS NULL", 1),
            ("org IS NOT NULL", "SELECT count() FROM spans WHERE organization_id IS NOT NULL", 3),
            ("NOT (org IS NOT NULL)", "SELECT count() FROM spans WHERE NOT (organization_id IS NOT NULL)", 1),
            ("org IN", "SELECT count() FROM spans WHERE organization_id IN ('org_a', 'org_b')", 3),
            ("org NOT IN", "SELECT count() FROM spans WHERE organization_id NOT IN ('org_a')", 1),
            ("org coalesce", "SELECT count() FROM spans WHERE coalesce(organization_id, 'fallback') = 'fallback'", 1),
            ("parent = par_custom", "SELECT count() FROM spans WHERE parent_id = 'par_custom'", 1),
            ("parent IS NULL", "SELECT count() FROM spans WHERE parent_id IS NULL", 1),
            ("parent IS NOT NULL", "SELECT count() FROM spans WHERE parent_id IS NOT NULL", 3),
            ("parent != par_custom", "SELECT count() FROM spans WHERE parent_id != 'par_custom'", 2),
            ("self-join ON c.parent_id = p.span_id", "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_id = p.span_id", 1),
            ("self-join ON parent_span_id WHERE c.org", "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.organization_id = 'org_a'", 1),
            ("self-join ON parent_span_id WHERE c.parent IS NULL", "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.parent_id IS NULL", 1),
        ] {
            assert_eq!(
                count(&tdb.db, sql),
                Some(expected),
                "no-default {label} flushed={flushed}: {sql}"
            );
        }

        // Fast-path guard: vectorized_span_aggs() rises on non-DEFAULT queries too.
        for (sql, expected) in [
            ("SELECT count() FROM spans WHERE organization_id = 'org_a'", 2i64),
            ("SELECT count() FROM spans WHERE parent_id IS NULL", 1i64),
        ] {
            let qctx = tdb.db.default_query_ctx(None);
            let before = qctx.exec_stats.vectorized_span_aggs();
            let res = execute_statement_with_ctx(
                &tdb.db,
                parse_query(sql).unwrap(),
                None,
                "",
                &qctx,
            )
            .unwrap();
            assert_eq!(res.rows[0][0].as_i64(), Some(expected), "{sql} flushed={flushed}");
            assert_eq!(
                qctx.exec_stats.vectorized_span_aggs(),
                before + 1,
                "{sql} must use vectorized span agg flushed={flushed}"
            );
        }

        // Projections on vectorized scan & light rows.
        let proj = tdb
            .db
            .query("SELECT name, organization_id, parent_id FROM spans ORDER BY start_time ASC")
            .unwrap();
        assert_eq!(
            proj.rows,
            vec![
                vec![
                    JsonValue::String("root".into()),
                    JsonValue::String("org_a".into()),
                    JsonValue::String("par_root".into()),
                ],
                vec![
                    JsonValue::String("s_missing".into()),
                    JsonValue::Null,
                    JsonValue::Null,
                ],
                vec![
                    JsonValue::String("s_present".into()),
                    JsonValue::String("org_a".into()),
                    JsonValue::String("par_custom".into()),
                ],
                vec![
                    JsonValue::String("s_other".into()),
                    JsonValue::String("org_b".into()),
                    JsonValue::String(root_hex.clone()),
                ],
            ],
            "no-default scan projection flushed={flushed}"
        );

        // GROUP BY, min/max/count(DISTINCT), HAVING, DISTINCT, ORDER BY LIMIT, LIMIT BY.
        let qctx_gb = tdb.db.default_query_ctx(None);
        let before_gb = qctx_gb.exec_stats.vectorized_span_aggs();
        let gb_org = execute_statement_with_ctx(
            &tdb.db,
            parse_query(
                "SELECT organization_id, count() FROM spans GROUP BY organization_id ORDER BY organization_id ASC",
            )
            .unwrap(),
            None,
            "",
            &qctx_gb,
        )
        .unwrap();
        assert_eq!(
            qctx_gb.exec_stats.vectorized_span_aggs(),
            before_gb + 1,
            "no-default GROUP BY organization_id must use vectorized span agg flushed={flushed}"
        );
        let mut org_counts: Vec<(Option<String>, i64)> = gb_org
            .rows
            .iter()
            .map(|r| (r[0].as_str().map(str::to_string), r[1].as_i64().unwrap()))
            .collect();
        org_counts.sort();
        assert_eq!(
            org_counts,
            vec![
                (None, 1),
                (Some("org_a".into()), 2),
                (Some("org_b".into()), 1),
            ],
            "no-default GROUP BY organization_id flushed={flushed}"
        );

        let agg_org = tdb
            .db
            .query("SELECT min(organization_id), max(organization_id), count(DISTINCT organization_id) FROM spans")
            .unwrap();
        assert_eq!(
            agg_org.rows,
            vec![vec![
                JsonValue::String("org_a".into()),
                JsonValue::String("org_b".into()),
                JsonValue::Int(2),
            ]],
            "no-default min/max/count(DISTINCT) organization_id flushed={flushed}"
        );
        let agg_par = tdb
            .db
            .query("SELECT count(DISTINCT parent_id) FROM spans")
            .unwrap();
        assert_eq!(
            agg_par.rows,
            vec![vec![JsonValue::Int(3)]],
            "no-default count(DISTINCT parent_id) flushed={flushed}"
        );
        let hav = tdb
            .db
            .query(
                "SELECT organization_id, count() AS c FROM spans GROUP BY organization_id HAVING count() > 1",
            )
            .unwrap();
        assert_eq!(
            hav.rows,
            vec![vec![JsonValue::String("org_a".into()), JsonValue::Int(2)]],
            "no-default HAVING flushed={flushed}"
        );
        let dist_org = tdb
            .db
            .query("SELECT DISTINCT organization_id FROM spans")
            .unwrap();
        let mut dist_vals: Vec<Option<String>> = dist_org
            .rows
            .iter()
            .map(|r| r[0].as_str().map(str::to_string))
            .collect();
        dist_vals.sort();
        assert_eq!(
            dist_vals,
            vec![None, Some("org_a".into()), Some("org_b".into())],
            "no-default SELECT DISTINCT organization_id flushed={flushed}"
        );
        let lim_by = tdb
            .db
            .query("SELECT organization_id FROM spans ORDER BY start_time ASC LIMIT 1 BY organization_id")
            .unwrap();
        assert_eq!(lim_by.rows.len(), 3, "no-default LIMIT 1 BY organization_id flushed={flushed}");

        // Fast join spans-scores emits exact attribute / NULL values.
        let j_rows = tdb
            .db
            .query(
                "SELECT s.name, s.organization_id, s.parent_id FROM spans s INNER JOIN scores sc                  ON s.span_id = sc.span_id ORDER BY s.name ASC",
            )
            .unwrap();
        assert_eq!(
            j_rows.rows,
            vec![
                vec![
                    JsonValue::String("s_missing".into()),
                    JsonValue::Null,
                    JsonValue::Null,
                ],
                vec![
                    JsonValue::String("s_other".into()),
                    JsonValue::String("org_b".into()),
                    JsonValue::String(root_hex.clone()),
                ],
                vec![
                    JsonValue::String("s_present".into()),
                    JsonValue::String("org_a".into()),
                    JsonValue::String("par_custom".into()),
                ],
            ],
            "no-default spans-scores join projection flushed={flushed}"
        );
    }

    // `count()` matches `DELETE` count for non-DEFAULT filters too.
    let c_null = count(&tdb.db, "SELECT count() FROM spans WHERE parent_id IS NULL").unwrap();
    let d_null = delete_count(&tdb.db, "DELETE FROM spans WHERE parent_id IS NULL");
    assert_eq!(d_null, c_null, "no-default DELETE IS NULL must match SELECT count()");

    // File without the attribute at all (all rows missing, flushed).
    let tdb_empty = open_no_cache_db("org_parent_nodef_empty_seg", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb_empty
        .db
        .query("ALTER TABLE spans ADD COLUMN organization_id String")
        .unwrap();
    tdb_empty
        .db
        .query("ALTER TABLE spans ADD COLUMN parent_id String")
        .unwrap();
    tdb_empty
        .db
        .ingest_spans(vec![
            make_default_filter_span(TraceId([0xB6; 16]), 1, None, "a", "m", START_LLM_NS, "x", &[]),
            make_default_filter_span(TraceId([0xB6; 16]), 2, None, "b", "m", START_RERANK_NS, "y", &[]),
        ])
        .unwrap();
    flush_to_segments(&tdb_empty, "org_parent_nodef_empty_seg");
    assert_eq!(count(&tdb_empty.db, "SELECT count() FROM spans WHERE organization_id = 'x'"), Some(0));
    assert_eq!(count(&tdb_empty.db, "SELECT count() FROM spans WHERE organization_id IS NULL"), Some(2));
    assert_eq!(
        tdb_empty.db.query("SELECT organization_id, count() FROM spans GROUP BY organization_id").unwrap().rows,
        vec![vec![JsonValue::Null, JsonValue::Int(2)]]
    );
    assert_eq!(
        tdb_empty.db.query("SELECT min(parent_id), count(DISTINCT parent_id) FROM spans").unwrap().rows,
        vec![vec![JsonValue::Null, JsonValue::Int(0)]]
    );

    // Type coercion on non-DEFAULT Int64 `organization_id` (stored as String `"42"` vs missing).
    let tdb_coerce = open_no_cache_db("org_parent_nodef_coerce", |cfg| {
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
    });
    tdb_coerce
        .db
        .query("ALTER TABLE spans ADD COLUMN organization_id Int64")
        .unwrap();
    tdb_coerce
        .db
        .ingest_spans(vec![
            make_default_filter_span(
                TraceId([0xB7; 16]),
                1,
                None,
                "a_set",
                "m",
                START_LLM_NS,
                "x",
                &[("organization_id", JsonValue::String("42".into()))],
            ),
            make_default_filter_span(
                TraceId([0xB7; 16]),
                2,
                None,
                "b_none",
                "m",
                START_RERANK_NS,
                "y",
                &[],
            ),
        ])
        .unwrap();
    for flushed in [false, true] {
        if flushed {
            flush_to_segments(&tdb_coerce, "org_parent_nodef_coerce");
        }
        let rows = tdb_coerce
            .db
            .query("SELECT name, organization_id FROM spans ORDER BY start_time ASC")
            .unwrap()
            .rows;
        assert_eq!(
            rows,
            vec![
                vec![JsonValue::String("a_set".into()), JsonValue::Int(42)],
                vec![JsonValue::String("b_none".into()), JsonValue::Null],
            ],
            "non-default Int64 coercion flushed={flushed}"
        );
    }
}


#[test]
fn test_select_added_column_org_and_parent_converted_types() {
    use trajectdb::{EvalScore, ScoreSource, SpanId, TraceId};

    // Case A: `ALTER TABLE spans ADD COLUMN organization_id Bool`, span stored BEFORE ALTER with
    // raw integer `1` (plus a non-matching parent span with `0` and scores on both).
    {
        let tdb = open_no_cache_db("org_converted_bool", |cfg| {
            cfg.auto_sketch_embeddings = false;
            cfg.auto_cost_estimation = false;
        });
        let tid = TraceId([0xB8; 16]);
        let root_sid = SpanId(1u64.to_be_bytes());
        let child_sid = SpanId(2u64.to_be_bytes());
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(
                    tid,
                    1,
                    None,
                    "root_zero",
                    "m1",
                    START_LLM_NS,
                    "r",
                    &[("organization_id", JsonValue::Int(0))],
                ),
                make_default_filter_span(
                    tid,
                    2,
                    Some(root_sid),
                    "child_one",
                    "m1",
                    START_RERANK_NS,
                    "c",
                    &[("organization_id", JsonValue::Int(1))],
                ),
            ])
            .unwrap();
        for (idx, sid) in [(1u8, root_sid), (2u8, child_sid)] {
            tdb.db
                .put_score(EvalScore {
                    score_id: format!("sc_bool_{idx}"),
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
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN organization_id Bool")
            .unwrap();

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "org_converted_bool");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE organization_id = true"),
                Some(1),
                "Bool plain WHERE flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s WHERE s.organization_id = true",
                ),
                Some(1),
                "Bool aliased WHERE flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.organization_id = true",
                ),
                Some(1),
                "Bool spans JOIN spans flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.organization_id = true",
                ),
                Some(1),
                "Bool spans JOIN scores flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT countIf(organization_id = true) FROM spans",
                ),
                Some(1),
                "Bool countIf flushed={flushed}"
            );
        }
    }

    // Case B: `ALTER TABLE spans ADD COLUMN organization_id Int64`, span stored BEFORE ALTER with
    // raw float `5.7` (`= 5`), plus a non-matching parent span with `9.2` and scores on both.
    {
        let tdb = open_no_cache_db("org_converted_int64", |cfg| {
            cfg.auto_sketch_embeddings = false;
            cfg.auto_cost_estimation = false;
        });
        let tid = TraceId([0xB9; 16]);
        let root_sid = SpanId(1u64.to_be_bytes());
        let child_sid = SpanId(2u64.to_be_bytes());
        tdb.db
            .ingest_spans(vec![
                make_default_filter_span(
                    tid,
                    1,
                    None,
                    "root_other",
                    "m1",
                    START_LLM_NS,
                    "r",
                    &[("organization_id", JsonValue::Float(9.2))],
                ),
                make_default_filter_span(
                    tid,
                    2,
                    Some(root_sid),
                    "child_57",
                    "m1",
                    START_RERANK_NS,
                    "c",
                    &[("organization_id", JsonValue::Float(5.7))],
                ),
            ])
            .unwrap();
        for (idx, sid) in [(1u8, root_sid), (2u8, child_sid)] {
            tdb.db
                .put_score(EvalScore {
                    score_id: format!("sc_i64_{idx}"),
                    trace_id: tid,
                    span_id: Some(sid),
                    name: "quality".into(),
                    value_num: Some(0.8),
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
        tdb.db
            .query("ALTER TABLE spans ADD COLUMN organization_id Int64")
            .unwrap();

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, "org_converted_int64");
            }
            assert_eq!(
                count(&tdb.db, "SELECT count() FROM spans WHERE organization_id = 5"),
                Some(1),
                "Int64 plain WHERE flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s WHERE s.organization_id = 5",
                ),
                Some(1),
                "Int64 aliased WHERE flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans c INNER JOIN spans p ON c.parent_span_id = p.span_id WHERE c.organization_id = 5",
                ),
                Some(1),
                "Int64 spans JOIN spans flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT count() FROM spans s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.organization_id = 5",
                ),
                Some(1),
                "Int64 spans JOIN scores flushed={flushed}"
            );
            assert_eq!(
                count(
                    &tdb.db,
                    "SELECT countIf(organization_id = 5) FROM spans",
                ),
                Some(1),
                "Int64 countIf flushed={flushed}"
            );
        }
    }
}

#[test]
fn test_http_ingest_added_parent_id_json_and_json_each_row() {
    for (route, label) in [
        (Route::Json, "added_parent_id_http_json"),
        (Route::JsonEachRow, "added_parent_id_http_json_each_row"),
    ] {
        let tdb = open_no_cache_db(label, |cfg| {
            cfg.auto_sketch_embeddings = false;
            cfg.auto_cost_estimation = false;
        });
        let db = &tdb.db;
        db.query("ALTER TABLE spans ADD COLUMN parent_id String")
            .unwrap();

        let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
        let rows = vec![
            format!(
                "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"0000000000000001\",\"name\":\"root\",\"start_ns\":{START_LLM_NS}}}"
            ),
            format!(
                "{{\"trace_id\":\"{TRACE}\",\"span_id\":\"0000000000000002\",\"parent_id\":\"0000000000000001\",\"name\":\"child\",\"start_ns\":{START_RERANK_NS}}}"
            ),
        ];
        route.post(&http.addr, &rows);

        for flushed in [false, true] {
            if flushed {
                flush_to_segments(&tdb, route.label());
            }
            assert_eq!(
                count(
                    db,
                    "SELECT count() FROM spans c JOIN spans p ON c.parent_id = p.span_id",
                ),
                Some(1),
                "{} flushed={flushed}: self-join on added parent_id must find 1 match",
                route.label()
            );
            let child_val = db
                .query("SELECT parent_id, parent_span_id FROM spans WHERE span_id = '0000000000000002'")
                .unwrap()
                .rows;
            assert_eq!(
                child_val,
                vec![vec![
                    JsonValue::String("0000000000000001".into()),
                    JsonValue::String("0000000000000001".into()),
                ]],
                "{} flushed={flushed}: SELECT parent_id and parent_span_id on child span",
                route.label()
            );
            let root_val = db
                .query("SELECT parent_id FROM spans WHERE span_id = '0000000000000001'")
                .unwrap()
                .rows;
            assert_eq!(
                root_val,
                vec![vec![JsonValue::Null]],
                "{} flushed={flushed}: SELECT parent_id on root span must be NULL",
                route.label()
            );
        }
    }
}
