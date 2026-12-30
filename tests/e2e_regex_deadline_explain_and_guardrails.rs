//! Regression tests: regex evaluation honors `max_query_ms` and `KILL QUERY`, `EXPLAIN` reports
//! real custom-table segment counts and logs the submitted SQL once, and invalid guardrail flags
//! and env vars fail closed at startup.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_regex_explain_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ingest_output_text(db: &TrajectDb, text: String) {
    let span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "regex_probe".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_001,
        output_text: text,
        ..Span::default()
    };
    db.ingest_spans(vec![span]).unwrap();
    db.flush().unwrap();
}

#[test]
fn replace_regexp_all_and_extract_all_stop_near_max_query_ms() {
    let dir = Dir::new("deadline");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = Some(1_000);
    let db = TrajectDb::open(cfg).unwrap();
    ingest_output_text(&db, "a".repeat(30_000));

    for sql in [
        "SELECT replaceRegexpAll(output_text, 'a(?:.*z)?', 'b') FROM spans",
        "SELECT extractAll(output_text, 'a(?:.*z)?') FROM spans",
    ] {
        let t0 = Instant::now();
        let err = db
            .query(sql)
            .expect_err("30,000-char all-match regex must hit the query deadline");
        let elapsed = t0.elapsed();
        let low = err.to_string().to_ascii_lowercase();
        assert!(
            low.contains("deadline") || low.contains("timeout"),
            "{sql}: expected a deadline error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(8),
            "{sql}: regex ran far past max_query_ms: {elapsed:?}"
        );
    }
}

#[test]
fn regex_query_aborts_promptly_on_kill_query() {
    let dir = Dir::new("kill_regex");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = None;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    ingest_output_text(&db, "a".repeat(30_000));

    let db_bg = Arc::clone(&db);
    let started = Arc::new(AtomicBool::new(false));
    let started_bg = Arc::clone(&started);
    let handle = std::thread::spawn(move || {
        started_bg.store(true, Ordering::Release);
        db_bg.query("SELECT replaceRegexpAll(output_text, 'a(?:.*z)?', 'b') FROM spans")
    });

    while !started.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut killed: Option<Instant> = None;
    let find_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < find_deadline {
        let pl = db.query("SHOW PROCESSLIST").unwrap();
        for row in &pl.rows {
            if let (Some(JsonValue::String(qid)), Some(JsonValue::String(qsql))) =
                (row.first(), row.get(2))
                && qsql.contains("replaceRegexpAll")
            {
                let at = Instant::now();
                db.query(&format!("KILL QUERY '{qid}'")).unwrap();
                killed = Some(at);
                break;
            }
        }
        if killed.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let kill_at = killed.expect("failed to find running regex query in SHOW PROCESSLIST");
    let res = handle.join().expect("regex worker thread panicked");
    let after_kill = kill_at.elapsed();
    let err = res.expect_err("regex query must abort after KILL QUERY");
    assert!(
        matches!(err, DbError::QueryCancelled(_))
            && err.to_string().contains("query cancelled by client request"),
        "expected QueryCancelled error after KILL QUERY, got: {err:?}"
    );
    assert!(
        after_kill < Duration::from_secs(3),
        "regex query took too long to abort after KILL QUERY: {after_kill:?}"
    );
}

#[test]
fn regex_control_without_pressure_is_unchanged() {
    let dir = Dir::new("control");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = Some(60_000);
    let db = TrajectDb::open(cfg).unwrap();
    ingest_output_text(&db, "a".repeat(2_000));
    let res = db
        .query("SELECT replaceRegexpAll(output_text, 'a(?:.*z)?', 'b') FROM spans")
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], JsonValue::String("b".repeat(2_000)));
}

fn custom_table_db(dir: &Dir) -> TrajectDb {
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE p (id Int64, v Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    for part in 0..5i64 {
        let vals: Vec<String> = (0..50i64)
            .map(|i| {
                let id = part * 1_000 + i;
                format!("({id}, {i})")
            })
            .collect();
        db.query(&format!("INSERT INTO p VALUES {}", vals.join(",")))
            .unwrap();
        db.custom_tables().flush_table("p").unwrap();
    }
    db
}

fn segments_line(text: &str) -> (usize, usize, usize) {
    let line = text
        .lines()
        .find(|l| l.contains("Segments: total="))
        .unwrap_or_else(|| panic!("no Segments line in:\n{text}"));
    let num = |key: &str| -> usize {
        let rest = line.split(key).nth(1).unwrap();
        rest.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap()
    };
    (
        num("total="),
        num("pruned_by_zonemap_or_bloom="),
        num("scanned="),
    )
}

#[test]
fn explain_reports_real_custom_table_segments_matching_analyze() {
    let dir = Dir::new("explain");
    let db = custom_table_db(&dir);
    let sql = "SELECT count(*) FROM p WHERE id >= 4000";

    let plain = db.query(&format!("EXPLAIN {sql}")).unwrap();
    let plain_txt = plain.text_output.clone().unwrap();
    let (total, pruned, scanned) = segments_line(&plain_txt);
    assert_eq!(total, 5, "EXPLAIN must report all 5 custom-table segments:\n{plain_txt}");
    assert_eq!(pruned, 4, "EXPLAIN must report 4 zone-map pruned segments:\n{plain_txt}");
    assert_eq!(scanned, 1, "EXPLAIN must report 1 scanned segment:\n{plain_txt}");
    assert!(
        plain_txt.contains("zonemap=true"),
        "EXPLAIN must reflect zonemap pushdown when segments are pruned:\n{plain_txt}"
    );

    let analyze = db.query(&format!("EXPLAIN ANALYZE {sql}")).unwrap();
    let txt = analyze.text_output.clone().unwrap();
    assert_eq!(segments_line(&txt), (5, 4, 1));
    assert!(
        txt.contains("segments_scanned=1") && txt.contains("segments_pruned=4"),
        "EXPLAIN ANALYZE must match EXPLAIN segment counts:\n{txt}"
    );

    let direct_agg = db.query(sql).unwrap();
    assert_eq!(direct_agg.rows, vec![vec![JsonValue::Int(50)]]);
    assert_eq!(direct_agg.segments_scanned, 1);
    assert_eq!(direct_agg.segments_pruned, 4);

    let direct_scan = db.query("SELECT id FROM p WHERE id >= 4000").unwrap();
    assert_eq!(direct_scan.rows.len(), 50);
    assert_eq!(direct_scan.segments_scanned, 1);
    assert_eq!(direct_scan.segments_pruned, 4);
}

#[test]
fn query_log_records_explain_sql_once() {
    let dir = Dir::new("qlog");
    let db = custom_table_db(&dir);
    let q1 = "EXPLAIN SELECT count(*) FROM p WHERE id >= 4000";
    let q2 = "EXPLAIN ANALYZE SELECT count(*) FROM p WHERE id >= 4000";
    db.query(q1).unwrap();
    db.query(q2).unwrap();
    let log = db.query("SELECT query FROM system.query_log").unwrap();
    let queries: Vec<String> = log
        .rows
        .iter()
        .filter_map(|r| match &r[0] {
            JsonValue::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert!(
        queries.iter().any(|q| q == q1),
        "expected exact EXPLAIN SQL once in query_log: {queries:?}"
    );
    assert!(
        queries.iter().any(|q| q == q2),
        "expected exact EXPLAIN ANALYZE SQL once in query_log: {queries:?}"
    );
    for q in &queries {
        let up = q.to_ascii_uppercase();
        assert!(!up.contains("EXPLAIN EXPLAIN"), "duplicated prefix: {q}");
        assert!(
            !up.contains("EXPLAIN ANALYZE EXPLAIN ANALYZE"),
            "duplicated prefix: {q}"
        );
    }
}

fn subcmd_rejects(subcmd: &str, flag_args: &[&str], env: Option<(&str, &str)>, needle: &str) {
    let dir = Dir::new("flags");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    cmd.arg(subcmd).arg("--bind").arg("127.0.0.1:0");
    if subcmd == "reader" {
        cmd.arg("--object-store-dir").arg(&dir.0);
    } else {
        cmd.arg("--data").arg(&dir.0);
    }
    cmd.env_remove("TRAJECTDB_MAX_QUERY_MS")
        .env_remove("TRAJECTDB_MAX_QUERY_MEMORY_MB")
        .env_remove("TRAJECTDB_RATE_LIMIT_RPS")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .args(flag_args);
    if let Some((k, v)) = env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn trajectdb");
    let wait_deadline = Instant::now() + Duration::from_secs(4);
    let status = loop {
        match child.try_wait().expect("poll child status") {
            Some(st) => break st,
            None if Instant::now() >= wait_deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "{subcmd} kept running instead of failing closed on invalid guardrail {flag_args:?}/{env:?}"
                );
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    assert!(
        !status.success(),
        "invalid {subcmd} guardrail {flag_args:?}/{env:?} must exit nonzero; stderr: {stderr}"
    );
    assert!(
        stderr.contains(needle),
        "{subcmd} stderr must name {needle}; got: {stderr}"
    );
}

fn serve_rejects(flag_args: &[&str], env: Option<(&str, &str)>, needle: &str) {
    subcmd_rejects("serve", flag_args, env, needle);
}

#[test]
fn invalid_guardrail_flags_fail_closed() {
    for bad in ["2000ms", "2s", "5.0", "-1", "+", "++5", "", "abc", "5/s"] {
        serve_rejects(&["--max-query-ms", bad], None, "--max-query-ms");
        serve_rejects(&["--max-query-memory-mb", bad], None, "--max-query-memory-mb");
        serve_rejects(&["--rate-limit-rps", bad], None, "--rate-limit-rps");
    }
    for bad in ["1MB", "1GiB", "1m", "5rps", "5req/s"] {
        serve_rejects(&["--max-query-memory-mb", bad], None, "--max-query-memory-mb");
        serve_rejects(&["--rate-limit-rps", bad], None, "--rate-limit-rps");
    }
    subcmd_rejects("reader", &["--max-query-ms", "2s"], None, "--max-query-ms");
    subcmd_rejects("reader", &["--max-query-ms", "+"], None, "--max-query-ms");
    subcmd_rejects("reader", &["--max-query-ms", "++5"], None, "--max-query-ms");
    subcmd_rejects(
        "reader",
        &["--max-query-memory-mb", "1GiB"],
        None,
        "--max-query-memory-mb",
    );
    subcmd_rejects("reader", &["--rate-limit-rps", "5rps"], None, "--rate-limit-rps");
}

#[test]
fn invalid_guardrail_env_vars_fail_closed() {
    for bad in ["2000ms", "2s", "5m", "+", "++5"] {
        serve_rejects(&[], Some(("TRAJECTDB_MAX_QUERY_MS", bad)), "--max-query-ms");
    }
    for bad in ["1MB", "1GiB", "1024KB", "+", "++5"] {
        serve_rejects(
            &[],
            Some(("TRAJECTDB_MAX_QUERY_MEMORY_MB", bad)),
            "--max-query-memory-mb",
        );
    }
    for bad in ["5rps", "5req/s", "5/s", "+", "++5"] {
        serve_rejects(&[], Some(("TRAJECTDB_RATE_LIMIT_RPS", bad)), "--rate-limit-rps");
    }
    subcmd_rejects(
        "reader",
        &[],
        Some(("TRAJECTDB_MAX_QUERY_MS", "2000ms")),
        "--max-query-ms",
    );
    subcmd_rejects(
        "reader",
        &[],
        Some(("TRAJECTDB_MAX_QUERY_MEMORY_MB", "1MB")),
        "--max-query-memory-mb",
    );
    subcmd_rejects(
        "reader",
        &[],
        Some(("TRAJECTDB_RATE_LIMIT_RPS", "5req/s")),
        "--rate-limit-rps",
    );
}

fn scalar_i64(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).unwrap_or_else(|e| panic!("`{sql}` failed: {e}"));
    match res.rows.first().and_then(|r| r.first()) {
        Some(JsonValue::Int(i)) => *i,
        Some(JsonValue::Float(f)) => *f as i64,
        other => panic!("expected integer from `{sql}`, got {other:?}"),
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

fn http_request(addr: &str, method: &str, path: &str, body: Option<&str>) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let req = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
        None => format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    };
    stream.write_all(req.as_bytes())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_out))
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    http_request(addr, "POST", path, Some(body))
        .unwrap_or_else(|e| panic!("POST {path} to {addr} failed: {e}"))
}

fn kill_matching_query_in_processlist(db: &TrajectDb, needle: &str) -> Instant {
    let find_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < find_deadline {
        let pl = db.query("SHOW PROCESSLIST").unwrap();
        for row in &pl.rows {
            if let (Some(JsonValue::String(qid)), Some(JsonValue::String(qsql))) =
                (row.first(), row.get(2))
                && qsql.contains(needle)
            {
                let at = Instant::now();
                db.query(&format!("KILL QUERY '{qid}'")).unwrap();
                return at;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("failed to find running query matching `{needle}` in SHOW PROCESSLIST");
}

struct AlterActionPauseGuard;

impl AlterActionPauseGuard {
    fn set(ms: u64) -> Self {
        trajectdb::query::executor::set_alter_action_test_pause_ms(ms);
        Self
    }
}

impl Drop for AlterActionPauseGuard {
    fn drop(&mut self) {
        trajectdb::query::executor::set_alter_action_test_pause_ms(0);
    }
}

struct RunningChild {
    child: Child,
}

impl RunningChild {
    fn spawn(mut cmd: Command) -> Self {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb binary");
        Self { child }
    }

    fn wait_ready(&mut self, addr: &str, label: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("poll child status") {
                let mut stderr = String::new();
                if let Some(mut pipe) = self.child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!("{label} exited prematurely with {status}; stderr:\n{stderr}");
            }
            if http_request(addr, "GET", "/readyz", None).is_ok_and(|(st, _)| st == 200) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{label} did not become ready on {addr} within 15s");
    }
}

impl Drop for RunningChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Regression guard: a regex deadline trip or `KILL QUERY` inside a DML `EXISTS` subquery at a
/// silent vectorized site (`CompiledCtTextPred::TokenRegex` via
/// `NOT arrayExists(x -> match(x, ...), tokens(lower(s)))` on a flushed `.ctseg` table, which
/// returns through the single-int-column `load_typed_columns_filtered` fast path with no trailing
/// `qctx.check()` and circumvention `NumericInKeys::build`) must fail closed in
/// `precompute_dml_subqueries` before any DML commit — never committing an inverted `EXISTS`
/// predicate or disagreeing with the HTTP status and `sql.query` audit outcome.
#[test]
fn dml_subquery_regex_deadline_and_kill_never_commit_wrong_rows() {
    let heavy_pat = format!("{}b", "a?".repeat(150));
    let matching_val = format!("{}b", "a".repeat(60_000));

    // 1. Custom MergeTree ALTER DELETE, legacy ALTER DELETE/UPDATE, and legacy DELETE FROM under
    // a tight deadline. Every row in `p` matches `heavy_pat`, so the oracle `EXISTS (...)`
    // subquery is empty (`EXISTS` is false). When the silent `TokenRegex` predicate trips, the
    // negated predicate flips to `true`, `load_typed_columns_filtered` returns non-empty rows
    // without a trailing `qctx.check()`, and `Expr::Exists` circumvention `NumericInKeys::build` —
    // so removing the `precompute_dml_subqueries` `is_tripped()` / `qctx.check()` block would
    // commit mutating all 21 rows before `execute_statement_inner` reports Timeout.
    {
        let dir = Dir::new("a1_dml_subq");
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        cfg.max_query_ms = Some(60_000);
        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query("CREATE TABLE p (id Int64, v Int64, s String) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            db.query("CREATE TABLE leg (id INT, v INT, s TEXT)").unwrap();
            for i in 1..=20i64 {
                db.query(&format!("INSERT INTO p VALUES ({i}, 10, '{matching_val}')"))
                    .unwrap();
                db.query(&format!("INSERT INTO leg VALUES ({i}, 10, 'ctl_{i}')"))
                    .unwrap();
            }
            db.query(&format!("INSERT INTO p VALUES (100, 10, '{matching_val}')"))
                .unwrap();
            db.query("INSERT INTO leg VALUES (100, 10, 'ctl_100')")
                .unwrap();
            db.custom_tables().flush_table("p").unwrap();

            // Positive oracle check: without timeout pressure, every row matches `heavy_pat`,
            // so the negated silent predicate returns 0 rows (`EXISTS` is false).
            let oracle_ct = db
                .query(&format!(
                    "SELECT id FROM p WHERE NOT arrayExists(x -> match(x, '{heavy_pat}'), tokens(lower(s)))"
                ))
                .unwrap();
            assert!(
                oracle_ct.rows.is_empty(),
                "oracle custom TokenRegex NOT arrayExists must be empty: {:?}",
                oracle_ct.rows
            );
        }

        cfg.max_query_ms = Some(50);
        let db = TrajectDb::open(cfg.clone()).unwrap();

        let silent_exists_subq = format!(
            "SELECT id FROM p WHERE NOT arrayExists(x -> match(x, '{heavy_pat}'), tokens(lower(s)))"
        );

        let dml_cases = [
            (
                "custom ALTER DELETE (silent TokenRegex EXISTS subquery)",
                format!("ALTER TABLE p DELETE WHERE EXISTS ({silent_exists_subq})"),
                "SELECT count(*) FROM p",
                "SELECT sum(v) FROM p",
            ),
            (
                "legacy ALTER DELETE (silent TokenRegex EXISTS subquery)",
                format!("ALTER TABLE leg DELETE WHERE EXISTS ({silent_exists_subq})"),
                "SELECT count(*) FROM leg",
                "SELECT sum(v) FROM leg",
            ),
            (
                "legacy ALTER UPDATE (silent TokenRegex EXISTS subquery)",
                format!("ALTER TABLE leg UPDATE v = 999 WHERE EXISTS ({silent_exists_subq})"),
                "SELECT count(*) FROM leg",
                "SELECT sum(v) FROM leg",
            ),
            (
                "legacy DELETE FROM (silent TokenRegex EXISTS subquery)",
                format!("DELETE FROM leg WHERE EXISTS ({silent_exists_subq})"),
                "SELECT count(*) FROM leg",
                "SELECT sum(v) FROM leg",
            ),
        ];

        for (label, sql, count_q, sum_q) in dml_cases {
            let t0 = Instant::now();
            let err = db
                .query(&sql)
                .expect_err(&format!("{label}: expected deadline error"));
            let elapsed = t0.elapsed();
            let low = err.to_string().to_ascii_lowercase();
            assert!(
                low.contains("deadline") || low.contains("timeout"),
                "{label}: expected deadline error, got: {err}"
            );
            assert!(
                elapsed < Duration::from_secs(8),
                "{label}: ran far past max_query_ms: {elapsed:?}"
            );
            assert_eq!(
                scalar_i64(&db, count_q),
                21,
                "{label}: row count changed after failed silent-site EXISTS subquery"
            );
            assert_eq!(
                scalar_i64(&db, sum_q),
                210,
                "{label}: row contents changed after failed silent-site EXISTS subquery"
            );
        }

        // HTTP status + sql.query audit outcome agreement on silent-site custom ALTER DELETE.
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();
        let http_sql = format!(
            "ALTER TABLE p DELETE WHERE id != -991234567 AND EXISTS ({silent_exists_subq})"
        );
        let payload = format!(r#"{{"query":"{http_sql}"}}"#);
        let (status, body) = http_post_json(&addr, "/api/v1/query", &payload);
        assert_eq!(status, 504, "expected HTTP 504 timeout, got {status}: {body}");
        assert_eq!(
            scalar_i64(&db, "SELECT count(*) FROM p"),
            21,
            "HTTP timeout must leave custom table rows untouched"
        );
        let logged: Vec<String> = db
            .audit_logger()
            .query_logs(200, Some("sql.query"))
            .unwrap()
            .into_iter()
            .filter(|e| e.resource.contains("991234567"))
            .map(|e| e.outcome)
            .collect();
        assert!(
            !logged.is_empty() && logged.iter().all(|o| o == "error"),
            "sql.query audit outcome must agree with failed HTTP 504: {logged:?}"
        );
        drop(srv);
        drop(db);
    }

    // 2. Built-in spans ALTER DELETE using the same silent-site EXISTS subquery (circumvention
    // `NumericInKeys::build` and trailing `SELECT` checks): must trip with deadline error and
    // delete zero spans.
    {
        let dir = Dir::new("a1_spans");
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        cfg.max_query_ms = Some(60_000);
        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query("CREATE TABLE sp_lkp (id Int64, s String) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            let mut spans = Vec::with_capacity(21);
            for i in 0..21u64 {
                db.query(&format!(
                    "INSERT INTO sp_lkp VALUES ({}, '{matching_val}')",
                    i + 1
                ))
                .unwrap();
                spans.push(Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: format!("span_{i}"),
                    start_ns: 1_700_000_000_000_000_000 + i,
                    end_ns: 1_700_000_000_000_000_010 + i,
                    input_tokens: i + 1,
                    ..Span::default()
                });
            }
            db.custom_tables().flush_table("sp_lkp").unwrap();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }

        cfg.max_query_ms = Some(50);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let t0 = Instant::now();
        let err = db
            .query(&format!(
                "ALTER TABLE spans DELETE WHERE EXISTS (SELECT id FROM sp_lkp WHERE NOT arrayExists(x -> match(x, '{heavy_pat}'), tokens(lower(s))))"
            ))
            .expect_err("silent-site spans ALTER DELETE EXISTS subquery must hit deadline");
        let elapsed = t0.elapsed();
        let low = err.to_string().to_ascii_lowercase();
        assert!(
            low.contains("deadline") || low.contains("timeout"),
            "spans ALTER DELETE: expected deadline error, got: {err}"
        );
        assert!(elapsed < Duration::from_secs(8));
        drop(db);

        cfg.max_query_ms = Some(60_000);
        let db_check = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            scalar_i64(&db_check, "SELECT count(*) FROM spans"),
            21,
            "silent-site EXISTS trip in spans ALTER DELETE must never delete surviving rows"
        );
    }

    // 3. KILL QUERY during action 2 of a two-action ALTER (custom and legacy) using the
    // silent-site `EXISTS` subquery: action 1 commits (+1 to v), action 2's subquery is killed
    // mid-scan before any deletion commits.
    for (label, ddl, table) in [
        (
            "custom two-action ALTER KILL (silent TokenRegex EXISTS subquery)",
            "CREATE TABLE k_ct (id Int64, v Int64, s String) ENGINE = MergeTree ORDER BY id",
            "k_ct",
        ),
        (
            "legacy two-action ALTER KILL (silent TokenRegex EXISTS subquery)",
            "CREATE TABLE k_leg (id INT, v INT, s TEXT)",
            "k_leg",
        ),
    ] {
        let dir = Dir::new(table);
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        cfg.max_query_ms = None;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        db.query(ddl).unwrap();
        db.query("CREATE TABLE k_lkp (id Int64, s String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        for i in 1..=20i64 {
            db.query(&format!("INSERT INTO {table} VALUES ({i}, 10, 'ctl_{i}')"))
                .unwrap();
        }
        db.query(&format!("INSERT INTO {table} VALUES (100, 10, 'ctl_100')"))
            .unwrap();
        if table == "k_ct" {
            db.custom_tables().flush_table(table).unwrap();
        }
        // Seed 120 rows in `k_lkp` so the unkilled silent TokenRegex scan runs several seconds,
        // giving `SHOW PROCESSLIST` + `KILL QUERY` reliable time to cancel action 2 mid-scan.
        for i in 1..=120i64 {
            db.query(&format!("INSERT INTO k_lkp VALUES ({i}, '{matching_val}')"))
                .unwrap();
        }
        db.custom_tables().flush_table("k_lkp").unwrap();

        let alter_sql = format!(
            "ALTER TABLE {table} UPDATE v = v + 1 WHERE id <= 20, DELETE WHERE id != -991234568 AND EXISTS (SELECT id FROM k_lkp WHERE NOT arrayExists(x -> match(x, '{heavy_pat}'), tokens(lower(s))))"
        );
        let db_bg = Arc::clone(&db);
        let started = Arc::new(AtomicBool::new(false));
        let started_bg = Arc::clone(&started);
        let handle = std::thread::spawn(move || {
            started_bg.store(true, Ordering::Release);
            db_bg.query(&alter_sql)
        });
        while !started.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Cancel only after action 1 is visible: a cancel that arrives earlier changes nothing.
        // Each read uses new text, so none is answered from the query cache.
        let visible_by = Instant::now() + Duration::from_secs(30);
        for probe in 1.. {
            let sum = format!("SELECT sum(v) FROM {table} WHERE id > -{probe}");
            if scalar_i64(&db, &sum) == 230 {
                break;
            }
            assert!(Instant::now() < visible_by, "{label}: action 1 did not become visible");
            std::thread::sleep(Duration::from_millis(5));
        }
        let kill_at = kill_matching_query_in_processlist(&db, "991234568");
        let res = handle.join().expect("alter thread panicked");
        let err = res.expect_err(&format!("{label}: expected cancellation error"));
        assert!(
            matches!(err, DbError::QueryCancelled(_))
                && err.to_string().contains("query cancelled by client request"),
            "{label}: expected QueryCancelled error, got: {err:?}"
        );
        assert!(
            kill_at.elapsed() < Duration::from_secs(5),
            "{label}: took too long after KILL QUERY"
        );
        assert_eq!(
            scalar_i64(&db, &format!("SELECT count(*) FROM {table}")),
            21,
            "{label}: killed action 2 must not delete any rows"
        );
        assert_eq!(
            scalar_i64(&db, &format!("SELECT sum(v) FROM {table}")),
            230,
            "{label}: action 1 update must remain intact while action 2 rolled back"
        );
    }
}

const PARTIAL_ALTER_CACHED_SUM: &str = "SELECT sum(v) FROM qc_ct";

/// Open a store with a 20-row `MergeTree` table `qc_ct` (`v = 10` everywhere).
fn open_partial_alter_db(dir: &Dir, max_query_ms: Option<u64>) -> Arc<TrajectDb> {
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = max_query_ms;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    db.query("CREATE TABLE qc_ct (id Int64, v Int64, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let rows: Vec<String> = (1..=20).map(|i| format!("({i}, 10, 'x')")).collect();
    db.query(&format!("INSERT INTO qc_ct VALUES {}", rows.join(", ")))
        .unwrap();
    db.custom_tables().flush_table("qc_ct").unwrap();
    db
}

/// Put `PARTIAL_ALTER_CACHED_SUM` in the query cache, checked through the cache hit counter.
fn prime_cached_sum(db: &TrajectDb) {
    let hits = db.stats().unwrap().query_cache_hits;
    for _ in 0..20 {
        assert_eq!(scalar_i64(db, PARTIAL_ALTER_CACHED_SUM), 200);
        if db.stats().unwrap().query_cache_hits > hits {
            return;
        }
    }
    panic!("`{PARTIAL_ALTER_CACHED_SUM}` was never served from the query cache");
}

/// `sum(v)` with new query text on every call, so the answer never comes from the query cache.
fn uncached_sum(db: &TrajectDb) -> i64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    scalar_i64(db, &format!("SELECT sum(v) FROM qc_ct WHERE id >= -{n}"))
}

/// Wait until action 1 (`v = v + 1` on all 20 rows) of a running ALTER is visible.
fn wait_for_first_action(db: &TrajectDb) {
    let give_up = Instant::now() + Duration::from_secs(30);
    while uncached_sum(db) != 220 {
        assert!(Instant::now() < give_up, "action 1 never became visible");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `KILL QUERY` during action 2 of a multi-action ALTER on a `MergeTree` table: action 1 stays
/// applied, so a SELECT cached before the ALTER must not be served again.
#[test]
fn killed_multi_action_alter_invalidates_query_cache() {
    let heavy_pat = format!("{}b", "a?".repeat(150));
    let matching_val = format!("{}b", "a".repeat(60_000));
    let dir = Dir::new("qc_kill");
    let db = open_partial_alter_db(&dir, None);
    db.query("CREATE TABLE qc_lkp (id Int64, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    // Enough rows that the subquery of action 2 runs for seconds unless it is killed.
    for i in 1..=120i64 {
        db.query(&format!("INSERT INTO qc_lkp VALUES ({i}, '{matching_val}')"))
            .unwrap();
    }
    db.custom_tables().flush_table("qc_lkp").unwrap();
    prime_cached_sum(&db);

    let alter_sql = format!(
        "ALTER TABLE qc_ct UPDATE v = v + 1 WHERE id > 0, DELETE WHERE id != -991234569 AND EXISTS (SELECT id FROM qc_lkp WHERE NOT arrayExists(x -> match(x, '{heavy_pat}'), tokens(lower(s))))"
    );
    let db_bg = Arc::clone(&db);
    let alter = std::thread::spawn(move || db_bg.query(&alter_sql));
    wait_for_first_action(&db);
    kill_matching_query_in_processlist(&db, "991234569");
    let err = alter
        .join()
        .expect("alter thread panicked")
        .expect_err("killed ALTER must return an error");
    assert!(
        matches!(err, DbError::QueryCancelled(_)),
        "expected QueryCancelled, got: {err:?}"
    );

    assert_eq!(uncached_sum(&db), 220, "action 1 must stay applied");
    assert_eq!(
        scalar_i64(&db, PARTIAL_ALTER_CACHED_SUM),
        220,
        "stale cached SELECT after an ALTER killed in action 2"
    );
}

/// `max_query_ms` runs out while a multi-action ALTER is still between its first and last
/// action. Later actions run without the deadline, so the ALTER itself goes on and returns Ok,
/// but other sessions must see action 1 at once and not the SELECT cached before the ALTER.
#[test]
fn multi_action_alter_past_its_deadline_invalidates_query_cache() {
    const BUDGET_MS: u64 = 1_000;
    let dir = Dir::new("qc_deadline");
    let db = open_partial_alter_db(&dir, Some(BUDGET_MS));
    prime_cached_sum(&db);

    let db_bg = Arc::clone(&db);
    let started = Instant::now();
    let alter = std::thread::spawn(move || {
        // Per thread: only this ALTER waits after each action.
        let _pause = AlterActionPauseGuard::set(BUDGET_MS * 3);
        db_bg.query("ALTER TABLE qc_ct UPDATE v = v + 1 WHERE id > 0, UPDATE s = 'z' WHERE id > 0")
    });
    wait_for_first_action(&db);
    std::thread::sleep(Duration::from_millis(BUDGET_MS + 100).saturating_sub(started.elapsed()));
    assert_eq!(
        scalar_i64(&db, PARTIAL_ALTER_CACHED_SUM),
        220,
        "stale cached SELECT after the ALTER deadline passed with action 1 applied"
    );

    alter
        .join()
        .expect("alter thread panicked")
        .expect("an ALTER must not time out once an action has committed");
    assert_eq!(scalar_i64(&db, PARTIAL_ALTER_CACHED_SUM), 220);
    assert_eq!(
        scalar_i64(&db, "SELECT count(*) FROM qc_ct WHERE s = 'z'"),
        20
    );
}

/// An error in action 2 of a multi-action ALTER on a `MergeTree` table leaves action 1 applied,
/// so a SELECT cached before the ALTER must not be served again.
#[test]
fn failed_multi_action_alter_invalidates_query_cache() {
    let dir = Dir::new("qc_error");
    let db = open_partial_alter_db(&dir, Some(60_000));
    prime_cached_sum(&db);

    db.query("ALTER TABLE qc_ct UPDATE v = v + 1 WHERE id > 0, DROP COLUMN no_such_column")
        .expect_err("dropping a missing column must fail");

    assert_eq!(uncached_sum(&db), 220, "action 1 must stay applied");
    assert_eq!(
        scalar_i64(&db, PARTIAL_ALTER_CACHED_SUM),
        220,
        "stale cached SELECT after an ALTER failed in action 2"
    );
}

/// Regression guard from `dev`: in the legacy relational multi-action `ALTER TABLE` loop, once
/// action 0 commits, action 1 must run with the regex deadline cleared so a regex evaluation in
/// action 1 never returns a retryable timeout after action 0 committed (preventing a client retry
/// from applying action 0 twice).
#[test]
fn legacy_multi_action_alter_clears_regex_deadline_after_first_commit() {
    let dir = Dir::new("a2_legacy_alter");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = Some(60_000);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.query("CREATE TABLE leg_alter (id INT, n INT, s TEXT)").unwrap();
        let long_s = "a".repeat(2_000); // > CHECK_EVERY (1024) ticks in LinearRegex::is_match
        db.query(&format!("INSERT INTO leg_alter VALUES (1, 10, '{long_s}')"))
            .unwrap();
        for i in 2..=100i64 {
            db.query(&format!("INSERT INTO leg_alter VALUES ({i}, 10, 'ok_{i}')"))
                .unwrap();
        }
    }

    cfg.max_query_ms = Some(200);
    let db = TrajectDb::open(cfg).unwrap();
    let start_sum = scalar_i64(&db, "SELECT sum(n) FROM leg_alter");
    assert_eq!(start_sum, 1_000);

    let sql = "ALTER TABLE leg_alter UPDATE n = n + 1 WHERE 1 = 1, DELETE WHERE s REGEXP 'a(?:.*z)?b'";
    let first = {
        // Outlast max_query_ms after action 0 commits so the original deadline has expired
        // before action 1 runs its regex predicate.
        let _pause = AlterActionPauseGuard::set(400);
        db.query(sql)
    };
    if first.is_err() {
        // Simulate a client retrying a failed ALTER once.
        let _ = db.query(sql);
    }
    let final_sum = scalar_i64(&db, "SELECT sum(n) FROM leg_alter");
    assert!(
        first.is_ok(),
        "legacy multi-action ALTER must not return timeout after action 0 committed: {first:?}"
    );
    assert_eq!(
        final_sum,
        start_sum + 100,
        "action 0 must apply exactly once (start={start_sum}, final={final_sum})"
    );
    assert_eq!(scalar_i64(&db, "SELECT count(*) FROM leg_alter"), 100);
}

/// Regression guard from `dev`: `INSERT ... VALUES` must evaluate regexes with the query's abort
/// context so a deadline or `KILL QUERY` trip fails before committing — never storing a partially
/// replaced string and returning a retryable timeout that duplicates the row on retry.
#[test]
fn insert_values_regex_deadline_and_kill_never_commit_partial_row() {
    let long_a = "a".repeat(30_000);
    let expected_full = "b".repeat(30_000);
    let dir = Dir::new("b1_insert_values");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = Some(60_000);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.query("CREATE TABLE ins_ct (id Int64, s String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE TABLE ins_leg (id INT, s TEXT)").unwrap();
        db.query("CREATE DICTIONARY ins_dict (id UInt64, s String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED())")
            .unwrap();
    }

    // 1. Deadline path on custom MergeTree table, legacy relational table, and inline dictionary.
    cfg.max_query_ms = Some(500);
    let db = TrajectDb::open(cfg.clone()).unwrap();

    for (label, target) in [
        ("custom MergeTree INSERT", "ins_ct"),
        ("legacy relational INSERT", "ins_leg"),
        ("dictionary INSERT", "ins_dict"),
    ] {
        let sql = format!(
            "INSERT INTO {target} (id, s) VALUES (1, replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b'))"
        );
        let t0 = Instant::now();
        let r1 = db.query(&sql);
        assert!(t0.elapsed() < Duration::from_secs(8), "{label} ran too long");
        if r1.is_err() {
            let t1 = Instant::now();
            let _ = db.query(&sql);
            assert!(t1.elapsed() < Duration::from_secs(8), "{label} retry ran too long");
        }
        assert!(r1.is_err(), "{label}: expected deadline error on 30,000-char regex");

        if target == "ins_dict" {
            let has = scalar_i64(&db, "SELECT dictHas('ins_dict', 1)");
            let val = db
                .query("SELECT dictGetOrDefault('ins_dict', 's', 1, '__absent__')")
                .unwrap();
            let got = match &val.rows[0][0] {
                JsonValue::String(s) => s.as_str(),
                other => panic!("unexpected dict value: {other:?}"),
            };
            assert!(
                has == 0 || got == expected_full,
                "{label}: partial replacement committed to dictionary (has={has}, len={})",
                got.len()
            );
        } else {
            let cnt = scalar_i64(&db, &format!("SELECT count(*) FROM {target} WHERE id = 1"));
            assert!(
                cnt <= 1,
                "{label}: duplicate rows after timeout + retry (count={cnt})"
            );
            let rows = db
                .query(&format!("SELECT s FROM {target} WHERE id = 1"))
                .unwrap();
            for row in &rows.rows {
                assert_eq!(
                    row[0],
                    JsonValue::String(expected_full.clone()),
                    "{label}: partially replaced value was committed"
                );
            }
        }
    }
    drop(db);

    // 2. Positive control: normal INSERT without timeout pressure stores the exact replaced value.
    cfg.max_query_ms = Some(60_000);
    let db_ok = TrajectDb::open(cfg.clone()).unwrap();
    let short_a = "a".repeat(500);
    let short_b = "b".repeat(500);
    for target in ["ins_ct", "ins_leg", "ins_dict"] {
        db_ok
            .query(&format!(
                "INSERT INTO {target} (id, s) VALUES (2, replaceRegexpAll('{short_a}', 'a(?:.*z)?', 'b'))"
            ))
            .unwrap();
    }
    for target in ["ins_ct", "ins_leg"] {
        let res = db_ok
            .query(&format!("SELECT s FROM {target} WHERE id = 2"))
            .unwrap();
        assert_eq!(res.rows, vec![vec![JsonValue::String(short_b.clone())]]);
    }
    let dict_res = db_ok
        .query("SELECT dictGetOrDefault('ins_dict', 's', 2, '__absent__')")
        .unwrap();
    assert_eq!(dict_res.rows, vec![vec![JsonValue::String(short_b)]]);
    drop(db_ok);

    // 3. KILL QUERY variant during INSERT ... VALUES.
    cfg.max_query_ms = None;
    let db_kill = Arc::new(TrajectDb::open(cfg).unwrap());
    let kill_sql = format!(
        "INSERT INTO ins_ct (id, s) VALUES (99, replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b'))"
    );
    let db_bg = Arc::clone(&db_kill);
    let started = Arc::new(AtomicBool::new(false));
    let started_bg = Arc::clone(&started);
    let handle = std::thread::spawn(move || {
        started_bg.store(true, Ordering::Release);
        db_bg.query(&kill_sql)
    });
    while !started.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let kill_at = kill_matching_query_in_processlist(&db_kill, "VALUES (99, replaceRegexpAll");
    let res = handle.join().expect("insert kill thread panicked");
    let err = res.expect_err("INSERT ... VALUES must abort after KILL QUERY");
    assert!(
        matches!(err, DbError::QueryCancelled(_))
            && err.to_string().contains("query cancelled by client request"),
        "expected QueryCancelled error after KILL QUERY, got: {err:?}"
    );
    assert!(
        kill_at.elapsed() < Duration::from_secs(5),
        "INSERT ... VALUES took too long after KILL QUERY"
    );
    let cnt = scalar_i64(&db_kill, "SELECT count(*) FROM ins_ct WHERE id = 99");
    assert!(cnt <= 1, "killed INSERT left {cnt} rows");
    if cnt == 1 {
        let rows = db_kill
            .query("SELECT s FROM ins_ct WHERE id = 99")
            .unwrap();
        assert_eq!(rows.rows[0][0], JsonValue::String(expected_full));
    }
}

/// Replicated log apply must not gain new deadline failures from the regex abort hook or the
/// `precompute_dml_subqueries` post-precompute check when a subquery or `INSERT ... VALUES`
/// regex runs past `max_query_ms`, while preserving `dev`'s existing statement-entry
/// `qctx.check()` behavior during level-1 replicated apply.
#[test]
fn replicated_apply_preserves_dev_deadline_and_precompute_behavior() {
    let slow_a = "a".repeat(16_000);
    let slow_b = "b".repeat(16_000);
    // Single-column `.ctseg` fast-path subquery (`load_typed_columns_filtered` + `TokenRegex`)
    // runs without a trailing `qctx.check()` inside `SELECT`, so the only post-subquery deadline
    // check on `ALTER`/`DELETE` is the new one in `precompute_dml_subqueries`.
    let rep_pat = format!("{}b", "a?".repeat(200));
    let matching_val = format!("{}b", "a".repeat(120_000));
    let dir = Dir::new("replicated_apply");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = Some(60_000);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.query(
            "CREATE TABLE rep_lookup (k Int64, val Int64, s String) ENGINE = MergeTree ORDER BY k",
        )
        .unwrap();
        db.query("CREATE TABLE rep_ct (id Int64, v Int64, s String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE TABLE rep_leg (id INT, v INT, s TEXT)").unwrap();
        for (k, val) in [(1i64, 77i64), (2, 2), (3, 3)] {
            db.query(&format!(
                "INSERT INTO rep_lookup VALUES ({k}, {val}, '{matching_val}')"
            ))
            .unwrap();
        }
        for i in 1..=4i64 {
            db.query(&format!("INSERT INTO rep_ct VALUES ({i}, 10, 'r{i}')"))
                .unwrap();
            db.query(&format!("INSERT INTO rep_leg VALUES ({i}, 10, 'r{i}')"))
                .unwrap();
        }
        db.custom_tables().flush_table("rep_lookup").unwrap();
        db.custom_tables().flush_table("rep_ct").unwrap();
        let spans = vec![
            Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "rep_del".into(),
                start_ns: 1_700_000_000_000_000_001,
                end_ns: 1_700_000_000_000_000_002,
                input_tokens: 3,
                ..Span::default()
            },
            Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "rep_keep".into(),
                start_ns: 1_700_000_000_000_000_003,
                end_ns: 1_700_000_000_000_000_004,
                input_tokens: 99,
                ..Span::default()
            },
        ];
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    // Part 1: Budget large enough for statement-entry `qctx.check()` at t=0, but shorter than
    // the regex evaluation inside each subquery / `INSERT VALUES`. The deadline expires before
    // `precompute_dml_subqueries` finishes; replicated apply must still succeed without tripping
    // the new regex abort hook or the new post-precompute check.
    cfg.max_query_ms = Some(100);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let cases = [
        format!(
            "ALTER TABLE rep_ct UPDATE v = (SELECT val FROM rep_lookup WHERE k = 1 AND arrayExists(x -> match(x, '{rep_pat}'), tokens(lower(s)))) WHERE id = 1"
        ),
        format!(
            "ALTER TABLE rep_ct DELETE WHERE id IN (SELECT val FROM rep_lookup WHERE k = 2 AND arrayExists(x -> match(x, '{rep_pat}'), tokens(lower(s))))"
        ),
        format!(
            "ALTER TABLE spans DELETE WHERE input_tokens IN (SELECT val FROM rep_lookup WHERE k = 3 AND arrayExists(x -> match(x, '{rep_pat}'), tokens(lower(s))))"
        ),
        format!(
            "ALTER TABLE rep_leg UPDATE v = (SELECT val FROM rep_lookup WHERE k = 1 AND arrayExists(x -> match(x, '{rep_pat}'), tokens(lower(s)))) WHERE id = 1"
        ),
        format!(
            "ALTER TABLE rep_leg DELETE WHERE id IN (SELECT val FROM rep_lookup WHERE k = 2 AND arrayExists(x -> match(x, '{rep_pat}'), tokens(lower(s))))"
        ),
        format!(
            "DELETE FROM rep_leg WHERE id IN (SELECT val FROM rep_lookup WHERE k = 3 AND arrayExists(x -> match(x, '{rep_pat}'), tokens(lower(s))))"
        ),
        format!(
            "INSERT INTO rep_ct (id, v, s) VALUES (10, 10, replaceRegexpAll('{slow_a}', 'a(?:.*z)?', 'b'))"
        ),
    ];
    for sql in &cases {
        let t0 = Instant::now();
        db.query_as_role_replicated_apply(sql, None)
            .unwrap_or_else(|e| panic!("replicated apply failed on `{sql}`: {e}"));
        assert!(
            t0.elapsed() >= Duration::from_millis(100),
            "replicated apply case `{sql}` finished in {:?} < 100ms; deadline did not expire during eval",
            t0.elapsed()
        );
    }
    drop(db);

    // Part 2: `dev` parity — level-1 replicated apply still carries `db.config.max_query_ms`
    // and enforces existing statement-entry `qctx.check()` when `max_query_ms = Some(0)`.
    cfg.max_query_ms = Some(0);
    let db_zero = TrajectDb::open(cfg.clone()).unwrap();
    let zero_err = db_zero
        .query_as_role_replicated_apply("ALTER TABLE rep_ct UPDATE v = 88 WHERE id = 4", None)
        .expect_err("level-1 replicated apply must preserve dev statement-entry deadline check under max_query_ms=0");
    let low = zero_err.to_string().to_ascii_lowercase();
    assert!(
        low.contains("deadline") || low.contains("timeout"),
        "expected timeout under max_query_ms=0, got: {zero_err}"
    );
    drop(db_zero);

    cfg.max_query_ms = Some(60_000);
    let verify = TrajectDb::open(cfg).unwrap();
    assert_eq!(scalar_i64(&verify, "SELECT count(*) FROM rep_ct"), 4);
    assert_eq!(scalar_i64(&verify, "SELECT v FROM rep_ct WHERE id = 1"), 77);
    assert_eq!(scalar_i64(&verify, "SELECT v FROM rep_ct WHERE id = 4"), 10);
    assert_eq!(
        verify.query("SELECT s FROM rep_ct WHERE id = 10").unwrap().rows,
        vec![vec![JsonValue::String(slow_b)]]
    );
    assert_eq!(scalar_i64(&verify, "SELECT count(*) FROM spans"), 1);
    assert_eq!(scalar_i64(&verify, "SELECT count(*) FROM rep_leg"), 2);
    assert_eq!(scalar_i64(&verify, "SELECT v FROM rep_leg WHERE id = 1"), 77);
}

/// Regression guard: constant column defaults in `CREATE TABLE` (custom and built-in extension)
/// and `CREATE DICTIONARY` must preserve `dev` behavior for non-abort eval errors (both directly
/// and in replicated apply), while still aborting before creation when a regex deadline trips
/// outside replicated apply.
#[test]
fn create_table_and_dictionary_constant_defaults_preserve_dev_eval_errors_and_abort_on_deadline() {
    let dir = Dir::new("create_defaults");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.max_query_ms = Some(60_000);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();

        // Non-abort eval errors accepted on `dev` / v1.12.0 (invalid regex pattern and
        // unsupported `dateAdd` unit) remain accepted on `CREATE TABLE` directly and in
        // replicated apply, and on `CREATE DICTIONARY` under legacy level-1 replicated apply;
        // direct `CREATE DICTIONARY` fails closed on invalid DEFAULT expressions.
        for sql in [
            "CREATE TABLE ct_bad_re (id Int64, s String DEFAULT replaceRegexpAll('x', '(', 'y')) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE ct_bad_date (id Int64, s String DEFAULT toString(dateAdd('bogus_unit', 1, '2026-01-01'))) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE IF NOT EXISTS spans (ext_bad_re String DEFAULT replaceRegexpAll('x', '(', 'y'))",
        ] {
            db.query(sql)
                .unwrap_or_else(|e| panic!("direct DDL must preserve dev acceptance on `{sql}`: {e}"));
        }
        assert!(
            db.query(
                "CREATE DICTIONARY dict_bad_re (id UInt64, s String DEFAULT replaceRegexpAll('x', '(', 'y')) PRIMARY KEY id LAYOUT(HASHED())"
            )
            .is_err(),
            "direct CREATE DICTIONARY must reject invalid DEFAULT regex expression"
        );
        assert!(
            db.dictionaries()
                .get_dictionary("dict_bad_re")
                .unwrap()
                .is_none(),
            "rejected direct CREATE DICTIONARY must not create dict_bad_re"
        );
        for sql in [
            "CREATE TABLE ct_bad_re_rep (id Int64, s String DEFAULT replaceRegexpAll('x', '(', 'y')) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE IF NOT EXISTS spans (ext_bad_re_rep String DEFAULT replaceRegexpAll('x', '(', 'y'))",
            "CREATE DICTIONARY dict_bad_re_rep (id UInt64, s String DEFAULT replaceRegexpAll('x', '(', 'y')) PRIMARY KEY id LAYOUT(HASHED())",
        ] {
            db.query_as_role_replicated_apply(sql, None)
                .unwrap_or_else(|e| panic!("replicated apply DDL must preserve dev acceptance on `{sql}`: {e}"));
        }
    }

    // Outside replicated apply, a regex deadline trip in a constant default still aborts
    // cleanly before creating the table or dictionary.
    cfg.max_query_ms = Some(100);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let long_a = "a".repeat(80_000);
    {
        let sql = format!(
            "CREATE TABLE ct_slow_re (id Int64, s String DEFAULT replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b')) ENGINE = MergeTree ORDER BY id"
        );
        let t0 = Instant::now();
        let err = db
            .query(&sql)
            .expect_err("custom CREATE TABLE slow regex default: expected deadline error");
        assert!(t0.elapsed() < Duration::from_secs(8));
        let low = err.to_string().to_ascii_lowercase();
        assert!(
            low.contains("deadline") || low.contains("timeout"),
            "custom CREATE TABLE slow regex default: expected deadline error, got: {err}"
        );
        assert!(
            db.query("SELECT count(*) FROM ct_slow_re").is_err(),
            "custom CREATE TABLE slow regex default: aborted DDL must not have created the table"
        );
    }
    {
        let sql = format!(
            "CREATE DICTIONARY dict_slow_re (id UInt64, s String DEFAULT replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b')) PRIMARY KEY id LAYOUT(HASHED())"
        );
        let t0 = Instant::now();
        let err = db
            .query(&sql)
            .expect_err("CREATE DICTIONARY slow regex default: expected deadline error");
        assert!(t0.elapsed() < Duration::from_secs(8));
        let low = err.to_string().to_ascii_lowercase();
        assert!(
            low.contains("deadline") || low.contains("timeout"),
            "CREATE DICTIONARY slow regex default: expected deadline error, got: {err}"
        );
        assert!(
            db.dictionaries()
                .get_dictionary("dict_slow_re")
                .unwrap()
                .is_none(),
            "CREATE DICTIONARY slow regex default: aborted DDL must not have created the dictionary"
        );
    }
    {
        let sql = format!(
            "CREATE TABLE IF NOT EXISTS spans (ext_slow_re String DEFAULT replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b'))"
        );
        let t0 = Instant::now();
        let err = db
            .query(&sql)
            .expect_err("builtin extension CREATE TABLE slow regex default: expected deadline error");
        assert!(t0.elapsed() < Duration::from_secs(8));
        let low = err.to_string().to_ascii_lowercase();
        assert!(
            low.contains("deadline") || low.contains("timeout"),
            "builtin extension CREATE TABLE slow regex default: expected deadline error, got: {err}"
        );
    }
    drop(db);

    // Also verify a tight budget (where `ctx.check_limits()` / `reserve_eval_memory()` can trip
    // before the regex tick counter fires) still aborts cleanly without creating the objects.
    cfg.max_query_ms = Some(1);
    let db_tight = TrajectDb::open(cfg.clone()).unwrap();
    for (label, sql) in [
        (
            "tight custom CREATE TABLE slow regex default",
            format!(
                "CREATE TABLE ct_slow_re_tight (id Int64, s String DEFAULT replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b')) ENGINE = MergeTree ORDER BY id"
            ),
        ),
        (
            "tight CREATE DICTIONARY slow regex default",
            format!(
                "CREATE DICTIONARY dict_slow_re_tight (id UInt64, s String DEFAULT replaceRegexpAll('{long_a}', 'a(?:.*z)?', 'b')) PRIMARY KEY id LAYOUT(HASHED())"
            ),
        ),
    ] {
        let err = db_tight
            .query(&sql)
            .expect_err(&format!("{label}: expected deadline error"));
        let low = err.to_string().to_ascii_lowercase();
        assert!(
            low.contains("deadline") || low.contains("timeout"),
            "{label}: expected deadline error, got: {err}"
        );
    }
    drop(db_tight);

    cfg.max_query_ms = Some(60_000);
    let db_verify = TrajectDb::open(cfg).unwrap();
    assert!(
        db_verify.query("SELECT count(*) FROM ct_slow_re_tight").is_err(),
        "tight custom CREATE TABLE: aborted DDL must not have created the table"
    );
    assert!(
        db_verify
            .dictionaries()
            .get_dictionary("dict_slow_re_tight")
            .unwrap()
            .is_none(),
        "tight CREATE DICTIONARY: aborted DDL must not have created the dictionary"
    );
}

fn seed_guardrail_spans(db: &TrajectDb) {
    let mut spans = Vec::with_capacity(601);
    spans.push(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "slow_regex".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_001,
        output_text: "a".repeat(30_000),
        ..Span::default()
    });
    let pad = "x".repeat(4_000);
    for i in 1..=600u64 {
        spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("mem_pad_{i}"),
            start_ns: 1_700_000_000_000_000_000 + i,
            end_ns: 1_700_000_000_000_000_001 + i,
            output_text: pad.clone(),
            ..Span::default()
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
}

fn spawn_guardrail_server(
    subcmd: &str,
    data_or_store: &Path,
    scratch: Option<&Path>,
    bind: &str,
    extra_args: &[&str],
    extra_env: Option<(&str, &str)>,
) -> RunningChild {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    cmd.arg(subcmd).arg("--bind").arg(bind);
    if subcmd == "reader" {
        cmd.arg("--object-store-dir")
            .arg(data_or_store)
            .arg("--object-store-prefix")
            .arg("trajectdb");
        if let Some(sc) = scratch {
            cmd.arg("--data").arg(sc);
        }
    } else {
        cmd.arg("--data").arg(data_or_store);
    }
    cmd.env_remove("TRAJECTDB_MAX_QUERY_MS")
        .env_remove("TRAJECTDB_MAX_QUERY_MEMORY_MB")
        .env_remove("TRAJECTDB_RATE_LIMIT_RPS")
        .args(extra_args);
    if let Some((k, v)) = extra_env {
        cmd.env(k, v);
    }
    let mut child = RunningChild::spawn(cmd);
    child.wait_ready(bind, &format!("{subcmd} {extra_args:?}/{extra_env:?}"));
    child
}

/// Compatibility guard: leading `+` on `--max-query-ms`, `--max-query-memory-mb`,
/// `--rate-limit-rps` and their env vars (accepted in v1.12.0) must still start both `serve`
/// and `reader` and enforce each configured value.
#[test]
fn leading_plus_guardrail_flags_and_env_vars_accepted_and_enforced() {
    let serve_dir = Dir::new("a3_serve_data");
    {
        let mut cfg = DbConfig::new(&serve_dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        seed_guardrail_spans(&db);
    }

    let reader_writer_dir = Dir::new("a3_reader_writer");
    let reader_store_dir = Dir::new("a3_reader_store");
    {
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&reader_store_dir.0).unwrap());
        let mut cfg = DbConfig::new(&reader_writer_dir.0);
        cfg.auto_sketch_embeddings = false;
        cfg.cold_store = Some(store);
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "trajectdb".into();
        let db = TrajectDb::open(cfg).unwrap();
        seed_guardrail_spans(&db);
    }

    for subcmd in ["serve", "reader"] {
        let data_or_store = if subcmd == "reader" {
            reader_store_dir.0.as_path()
        } else {
            serve_dir.0.as_path()
        };

        // 1. `--max-query-ms +2000` -> slow regex query returns HTTP 504 near 2s.
        {
            let scratch = Dir::new("a3_ms_scratch");
            let bind = format!("127.0.0.1:{}", free_port());
            let _child = spawn_guardrail_server(
                subcmd,
                data_or_store,
                Some(&scratch.0),
                &bind,
                &["--max-query-ms", "+2000"],
                None,
            );
            let t0 = Instant::now();
            let (status, body) = http_post_json(
                &bind,
                "/api/v1/query",
                r#"{"query":"SELECT replaceRegexpAll(output_text, 'a(?:.*z)?', 'b') FROM spans WHERE name = 'slow_regex'"}"#,
            );
            let elapsed = t0.elapsed();
            assert_eq!(
                status, 504,
                "{subcmd} --max-query-ms +2000 must enforce 2s timeout (HTTP 504), got {status}: {body}"
            );
            assert!(
                elapsed >= Duration::from_millis(1_000) && elapsed < Duration::from_secs(10),
                "{subcmd} --max-query-ms +2000 elapsed {elapsed:?} out of expected window"
            );
        }

        // 2. `TRAJECTDB_MAX_QUERY_MEMORY_MB=+1` -> >2 MiB span scan returns HTTP 429 memory error.
        {
            let scratch = Dir::new("a3_mem_scratch");
            let bind = format!("127.0.0.1:{}", free_port());
            let _child = spawn_guardrail_server(
                subcmd,
                data_or_store,
                Some(&scratch.0),
                &bind,
                &[],
                Some(("TRAJECTDB_MAX_QUERY_MEMORY_MB", "+1")),
            );
            let (status, body) = http_post_json(
                &bind,
                "/api/v1/query",
                r#"{"query":"SELECT * FROM spans"}"#,
            );
            assert_eq!(
                status, 429,
                "{subcmd} TRAJECTDB_MAX_QUERY_MEMORY_MB=+1 must reject >1 MiB scan with 429, got {status}: {body}"
            );
            assert!(
                body.to_ascii_lowercase().contains("memory"),
                "{subcmd} memory error body should mention memory: {body}"
            );
        }

        // 3. `--rate-limit-rps +5` -> 40-request burst triggers HTTP 429 rate limiting.
        {
            let scratch = Dir::new("a3_rl_scratch");
            let bind = format!("127.0.0.1:{}", free_port());
            let _child = spawn_guardrail_server(
                subcmd,
                data_or_store,
                Some(&scratch.0),
                &bind,
                &["--rate-limit-rps", "+5"],
                None,
            );
            let mut ok_count = 0usize;
            let mut limited_count = 0usize;
            for _ in 0..40 {
                let (status, body) = http_post_json(
                    &bind,
                    "/api/v1/query",
                    r#"{"query":"SELECT 1"}"#,
                );
                match status {
                    200 => ok_count += 1,
                    429 => limited_count += 1,
                    other => panic!("{subcmd} --rate-limit-rps +5 unexpected HTTP {other}: {body}"),
                }
            }
            assert!(
                ok_count >= 1 && limited_count >= 20,
                "{subcmd} --rate-limit-rps +5 burst expected >=1 200 and >=20 429, got ok={ok_count} limited={limited_count}"
            );
        }
    }
}
