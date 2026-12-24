use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra219_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_span(tid: TraceId, sid: u64, user_id: &str) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::from_hex(&format!("{sid:016x}")).unwrap(),
        name: format!("op-{sid}"),
        kind: SpanKind::Llm,
        user_id: user_id.to_string(),
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    // Fail instead of hanging if the server never answers.
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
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
    (status, body_out)
}

fn scalar_i64(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).expect("scalar query");
    match res.rows.first().and_then(|r| r.first()) {
        Some(JsonValue::Int(i)) => *i,
        Some(JsonValue::Float(f)) => *f as i64,
        other => panic!("expected int from `{sql}`, got {other:?}"),
    }
}

#[test]
fn test_committed_writes_never_return_timeout_error_or_double_apply() {
    let dir = TempDirGuard::new("engine");
    let tid_purge = TraceId::from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
    let tid_other = TraceId::from_hex("1112131415161718191a1b1c1d1e1f20").unwrap();

    // Seed spans and custom table with no timeout
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = None;
        let db = TrajectDb::open(cfg).unwrap();
        for batch in 0..4u64 {
            let mut spans = Vec::new();
            for i in 0..25u64 {
                let sid = batch * 100 + i + 1;
                spans.push(make_span(tid_other, sid, "u-123"));
                spans.push(make_span(tid_purge, sid + 1000, "u-purge"));
                spans.push(make_span(tid_other, sid + 2000, "u-456"));
            }
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }
        db.query("CREATE TABLE counters (id Int64, n Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let vals: Vec<String> = (1..=300).map(|i| format!("({i}, 10)")).collect();
        db.query(&format!("INSERT INTO counters VALUES {}", vals.join(",")))
            .unwrap();
    }

    // Reopen with tiny 1ms budget so every write takes longer than max_query_ms
    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(1);
    let db = TrajectDb::open(cfg).unwrap();

    // Helper: unlimited reader DB? We can just check counts using a fresh unlimited handle after closing,
    // or check with a read-only / generous config. Even simpler: test each mutation and verify consistency.
    let del_user_res = db.query("DELETE USER 'u-123'");
    let purge_res = db.query(&format!("PURGE TRACE '{}'", tid_purge.to_hex()));
    let del_spans_res = db.query("DELETE FROM spans WHERE user_id = 'u-456'");
    let upd_res = db.query("UPDATE counters SET n = n + 1");

    // Retry check: if UPDATE returned Err, retry once (simulating client retry)
    let upd_retried = if upd_res.is_err() {
        Some(db.query("UPDATE counters SET n = n + 1"))
    } else {
        None
    };

    drop(db);

    // Reopen with unlimited budget to inspect ground truth
    let mut check_cfg = DbConfig::new(dir.path());
    check_cfg.max_query_ms = None;
    let check_db = TrajectDb::open(check_cfg).unwrap();

    let u123_left = scalar_i64(&check_db, "SELECT COUNT(*) FROM spans WHERE user_id = 'u-123'");
    match &del_user_res {
        Ok(_) => assert_eq!(u123_left, 0, "DELETE USER returned Ok but rows remain"),
        Err(e) => assert_eq!(
            u123_left, 100,
            "DELETE USER returned Err({e}) AFTER committing erasure!"
        ),
    }

    let purge_left = scalar_i64(
        &check_db,
        &format!(
            "SELECT COUNT(*) FROM spans WHERE trace_id = '{}'",
            tid_purge.to_hex()
        ),
    );
    match &purge_res {
        Ok(_) => assert_eq!(purge_left, 0, "PURGE TRACE returned Ok but trace remains"),
        Err(e) => assert_eq!(
            purge_left, 100,
            "PURGE TRACE returned Err({e}) AFTER committing purge!"
        ),
    }

    let u456_left = scalar_i64(&check_db, "SELECT COUNT(*) FROM spans WHERE user_id = 'u-456'");
    match &del_spans_res {
        Ok(_) => assert_eq!(u456_left, 0, "DELETE FROM spans returned Ok but rows remain"),
        Err(e) => assert_eq!(
            u456_left, 100,
            "DELETE FROM spans returned Err({e}) AFTER committing delete!"
        ),
    }

    let sum_n = scalar_i64(&check_db, "SELECT SUM(n) FROM counters");
    let expected_sum_if_applied = 300 * 11;
    let expected_sum_if_untouched = 300 * 10;
    match (&upd_res, &upd_retried) {
        (Ok(_), None) => assert_eq!(sum_n, expected_sum_if_applied),
        (Err(_), Some(Ok(_))) => assert_eq!(
            sum_n, expected_sum_if_applied,
            "retry after Err double-applied UPDATE! sum_n={sum_n}"
        ),
        (Err(_), Some(Err(_))) => assert_eq!(
            sum_n, expected_sum_if_untouched,
            "UPDATE returned Err twice yet mutated counters! sum_n={sum_n}"
        ),
        _ => unreachable!(),
    }

    // Positive control: a SELECT that exceeds max_query_ms still returns an error
    drop(check_db);
    let mut sel_cfg = DbConfig::new(dir.path());
    sel_cfg.max_query_ms = Some(1);
    let sel_db = TrajectDb::open(sel_cfg).unwrap();
    let sel_err = sel_db
        .query("SELECT a.id, b.id FROM counters a CROSS JOIN counters b")
        .expect_err("slow SELECT must still enforce max_query_ms");
    assert!(
        sel_err.to_string().contains("max_query_ms"),
        "expected max_query_ms error on slow SELECT, got: {sel_err}"
    );
}

#[test]
fn test_http_query_and_audit_outcome_consistency() {
    let dir = TempDirGuard::new("http");
    let tid = TraceId::from_hex("2122232425262728292a2b2c2d2e2f30").unwrap();
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = None;
        let db = TrajectDb::open(cfg).unwrap();
        for batch in 0..3u64 {
            let spans: Vec<Span> = (0..30u64)
                .map(|i| make_span(tid, batch * 100 + i + 1, "u-http"))
                .collect();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }
    }

    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(1);
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let addr = srv.addr.to_string();

    let (status, body) = http_post_json(
        &addr,
        "/api/v1/query",
        r#"{"query":"DELETE USER 'u-http'"}"#,
    );

    // Also run a syntax-error query to ensure non-permission errors are NOT audited as "deny"
    let (bad_status, _) = http_post_json(
        &addr,
        "/api/v1/query",
        r#"{"query":"SELECT FROM WHERE"}"#,
    );
    assert_eq!(bad_status, 400);

    let sql_logs = db.audit_logger().query_logs(50, Some("sql.query")).unwrap();
    let gdpr_logs = db
        .audit_logger()
        .query_logs(50, Some("gdpr.delete"))
        .unwrap();

    // Never a gdpr.delete "success" paired with a sql.query "deny"
    let del_sql_log = sql_logs
        .iter()
        .find(|e| e.resource.contains("DELETE USER"))
        .expect("sql.query audit entry for DELETE USER");
    if status == 200 {
        assert_eq!(del_sql_log.outcome, "allow", "200 DELETE USER must be audited allow");
    } else {
        assert_ne!(
            del_sql_log.outcome, "deny",
            "non-permission error must not be audited as deny (status={status}, body={body})"
        );
        assert!(
            gdpr_logs.iter().all(|e| e.outcome != "success"),
            "HTTP {status} DELETE USER must not have committed gdpr.delete success!"
        );
    }

    let syntax_log = sql_logs
        .iter()
        .find(|e| {
            e.resource.contains("SELECT FROM WHERE")
                || e.resource == "[UNPARSEABLE SQL REDACTED]"
        })
        .expect("sql.query audit entry for syntax error");
    assert_eq!(
        syntax_log.outcome, "error",
        "syntax error must be audited as error, not deny"
    );

    drop(srv);
}

// ── Acceptance 1-4 with a deterministic late start (held engine write lock) ──────────────────

/// `max_query_ms` for the lock-hold cases. Generous, so the unblocked retries and the positive
/// control never overrun on a slow runner.
const LOCK_CASE_BUDGET_MS: u64 = 1_000;
/// Longer than the budget: a statement that waits for the whole hold has overrun its deadline
/// before it can commit.
const LOCK_HOLD: Duration = Duration::from_millis(1_800);
/// Slack for the gap between recording the submit time and the statement taking `q_start`.
const LOCK_CASE_SLACK: Duration = Duration::from_millis(300);

type Job<T> = Box<dyn FnOnce() -> T + Send>;

/// One acceptance-1 write and the scalar query that shows whether it was applied.
struct WriteCase {
    sql: String,
    probe: String,
    before: i64,
    applied: i64,
}

fn write_cases(tid_purge: TraceId) -> Vec<WriteCase> {
    let hex = tid_purge.to_hex();
    vec![
        WriteCase {
            sql: "DELETE USER 'u-123'".into(),
            probe: "SELECT COUNT(*) FROM spans WHERE user_id = 'u-123'".into(),
            before: 100,
            applied: 0,
        },
        WriteCase {
            sql: format!("PURGE TRACE '{hex}'"),
            probe: format!("SELECT COUNT(*) FROM spans WHERE trace_id = '{hex}'"),
            before: 100,
            applied: 0,
        },
        WriteCase {
            sql: "DELETE FROM spans WHERE user_id = 'u-456'".into(),
            probe: "SELECT COUNT(*) FROM spans WHERE user_id = 'u-456'".into(),
            before: 100,
            applied: 0,
        },
        WriteCase {
            sql: "UPDATE counters SET n = n + 1".into(),
            probe: "SELECT SUM(n) FROM counters".into(),
            before: 300 * 10,
            applied: 300 * 11,
        },
    ]
}

/// Seeds 100 spans each for u-123, u-456 and u-ctl (trace `tid_other`) and u-purge (trace
/// `tid_purge`) over 4 flushed segments, plus the 300-row custom table `counters` with n = 10.
fn seed_write_targets(dir: &std::path::Path, tid_purge: TraceId, tid_other: TraceId) {
    let mut cfg = DbConfig::new(dir);
    cfg.max_query_ms = None;
    let db = TrajectDb::open(cfg).unwrap();
    for batch in 0..4u64 {
        let mut spans = Vec::new();
        for i in 0..25u64 {
            let sid = batch * 100 + i + 1;
            spans.push(make_span(tid_other, sid, "u-123"));
            spans.push(make_span(tid_purge, sid + 1000, "u-purge"));
            spans.push(make_span(tid_other, sid + 2000, "u-456"));
            spans.push(make_span(tid_other, sid + 3000, "u-ctl"));
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }
    db.query("CREATE TABLE counters (id Int64, n Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let vals: Vec<String> = (1..=300).map(|i| format!("({i}, 10)")).collect();
    db.query(&format!("INSERT INTO counters VALUES {}", vals.join(",")))
        .unwrap();
}

/// A second thread takes the engine write lock and holds it for `LOCK_HOLD`. Only once it is
/// held is each job started, on its own thread, so every statement starts (and starts its
/// deadline) before it waits for the lock. Returns each job's output and how long before the
/// lock was released the job was submitted.
fn run_behind_write_lock<T: Send + 'static>(
    db: &TrajectDb,
    jobs: Vec<Job<T>>,
) -> Vec<(T, Duration)> {
    let (locked_tx, locked_rx) = mpsc::channel();
    let holder_db = db.clone();
    let holder = thread::spawn(move || {
        holder_db
            .hold_write_lock_for_test(LOCK_HOLD, move || {
                let _ = locked_tx.send(());
            })
            .expect("hold the engine write lock");
        Instant::now()
    });
    locked_rx
        .recv()
        .expect("the lock holder signals once the write lock is held");
    let workers: Vec<_> = jobs
        .into_iter()
        .map(|job| {
            thread::spawn(move || {
                let submitted = Instant::now();
                (job(), submitted)
            })
        })
        .collect();
    let released = holder.join().expect("write lock holder panicked");
    workers
        .into_iter()
        .map(|w| {
            let (out, submitted) = w.join().expect("statement thread panicked");
            (out, released.saturating_duration_since(submitted))
        })
        .collect()
}

/// Acceptance 1 and 3: each write starts, then waits behind a held engine write lock for longer
/// than its budget. It must fail with the deadline error and change nothing (Err after a commit
/// was the bug). Resent once without the hold, each applies exactly once, so a retried UPDATE
/// adds exactly the row count.
#[test]
fn test_writes_waiting_for_write_lock_past_deadline_change_nothing() {
    let dir = TempDirGuard::new("lock_engine");
    let tid_purge = TraceId::from_hex("3132333435363738393a3b3c3d3e3f40").unwrap();
    let tid_other = TraceId::from_hex("4142434445464748494a4b4c4d4e4f50").unwrap();
    seed_write_targets(dir.path(), tid_purge, tid_other);

    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(LOCK_CASE_BUDGET_MS);
    let db = TrajectDb::open(cfg).unwrap();
    let cases = write_cases(tid_purge);
    for c in &cases {
        assert_eq!(scalar_i64(&db, &c.probe), c.before, "seed for `{}`", c.sql);
    }

    let jobs: Vec<Job<Result<(), String>>> = cases
        .iter()
        .map(|c| -> Job<Result<(), String>> {
            let db = db.clone();
            let sql = c.sql.clone();
            Box::new(move || db.query(&sql).map(|_| ()).map_err(|e| e.to_string()))
        })
        .collect();
    let outcomes = run_behind_write_lock(&db, jobs);

    for (c, (res, blocked)) in cases.iter().zip(&outcomes) {
        let now = scalar_i64(&db, &c.probe);
        match res {
            Ok(()) => assert_eq!(now, c.applied, "`{}` returned Ok but did not apply", c.sql),
            Err(e) => assert_eq!(
                now, c.before,
                "`{}` returned Err({e}) AFTER changing data",
                c.sql
            ),
        }
        assert!(
            *blocked > Duration::from_millis(LOCK_CASE_BUDGET_MS) + LOCK_CASE_SLACK,
            "test setup: `{}` was submitted only {blocked:?} before the lock was released",
            c.sql
        );
        let err = res.as_ref().err().unwrap_or_else(|| {
            panic!(
                "`{}` waited {blocked:?} for the write lock with a {LOCK_CASE_BUDGET_MS} ms budget, \
                 yet committed: the deadline must count from the statement start",
                c.sql
            )
        });
        assert!(
            err.contains("max_query_ms"),
            "`{}`: expected the max_query_ms deadline error, got {err}",
            c.sql
        );
    }

    // Acceptance 3 (and every other write): resent once without the hold, it applies exactly once.
    for (c, (res, _)) in cases.iter().zip(&outcomes) {
        if res.is_err() {
            db.query(&c.sql)
                .unwrap_or_else(|e| panic!("`{}` resent without the lock hold: {e}", c.sql));
        }
        assert_eq!(
            scalar_i64(&db, &c.probe),
            c.applied,
            "`{}` must apply exactly once across the failed attempt and the retry",
            c.sql
        );
    }
}

/// Acceptance 2 and 4b: the same four writes through HTTP POST /api/v1/query behind a held
/// engine write lock. The HTTP status and the `sql.query` audit outcome must agree with whether
/// the data changed, and an unapplied DELETE USER must have no `gdpr.delete` success. Without
/// the hold, DELETE USER returns 200 with spans_purged = N and an `allow` audit event.
#[test]
fn test_http_writes_behind_write_lock_status_and_audit_match_data() {
    let dir = TempDirGuard::new("lock_http");
    let tid_purge = TraceId::from_hex("5152535455565758595a5b5c5d5e5f60").unwrap();
    let tid_other = TraceId::from_hex("6162636465666768696a6b6c6d6e6f70").unwrap();
    seed_write_targets(dir.path(), tid_purge, tid_other);

    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(LOCK_CASE_BUDGET_MS);
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 8).unwrap();
    let addr = srv.addr.to_string();
    let cases = write_cases(tid_purge);
    // Warm the request path (auth cache and friends) so the held lock is more likely to be met
    // inside the engine, after q_start. The checks below hold whichever way each request lands.
    let (warm, warm_body) = http_post_json(&addr, "/api/v1/query", r#"{"query":"SELECT 1"}"#);
    assert_eq!(warm, 200, "warm-up query: {warm_body}");

    let jobs: Vec<Job<(u16, String)>> = cases
        .iter()
        .map(|c| -> Job<(u16, String)> {
            let addr = addr.clone();
            let body = format!(r#"{{"query":"{}"}}"#, c.sql);
            Box::new(move || http_post_json(&addr, "/api/v1/query", &body))
        })
        .collect();
    let outcomes = run_behind_write_lock(&db, jobs);

    let sql_logs = db
        .audit_logger()
        .query_logs(1_000, Some("sql.query"))
        .unwrap();
    for (c, ((status, body), _)) in cases.iter().zip(&outcomes) {
        let now = scalar_i64(&db, &c.probe);
        assert!(
            now == c.before || now == c.applied,
            "`{}` left a partial change ({now})",
            c.sql
        );
        let applied = now == c.applied;
        assert_eq!(
            *status == 200,
            applied,
            "`{}`: HTTP {status} must agree with the data (applied={applied}, body={body})",
            c.sql
        );
        let logged: Vec<&str> = sql_logs
            .iter()
            .filter(|e| e.resource.contains(c.sql.as_str()))
            .map(|e| e.outcome.as_str())
            .collect();
        let want = if applied { "allow" } else { "error" };
        assert!(
            !logged.is_empty() && logged.iter().all(|o| *o == want),
            "`{}`: sql.query audit outcomes {logged:?}, expected only {want:?} (HTTP {status})",
            c.sql
        );
    }
    let erased = scalar_i64(&db, &cases[0].probe) == cases[0].applied;
    let gdpr_success = db
        .audit_logger()
        .query_logs(1_000, Some("gdpr.delete"))
        .unwrap()
        .iter()
        .filter(|e| e.resource.starts_with("user_id=u-123,") && e.outcome == "success")
        .count();
    assert_eq!(
        gdpr_success,
        usize::from(erased),
        "gdpr.delete success for u-123 must match whether the erasure ran"
    );

    // Each write that failed behind the lock applies exactly once when resent without it.
    for (c, ((status, _), _)) in cases.iter().zip(&outcomes) {
        if *status != 200 {
            let (st, body) = http_post_json(
                &addr,
                "/api/v1/query",
                &format!(r#"{{"query":"{}"}}"#, c.sql),
            );
            assert_eq!(st, 200, "`{}` resent without the lock hold: {body}", c.sql);
        }
        assert_eq!(
            scalar_i64(&db, &c.probe),
            c.applied,
            "`{}` must apply exactly once across the failed attempt and the retry",
            c.sql
        );
    }

    // Positive control 4b: DELETE USER with no lock hold returns 200, spans_purged = N, allow.
    let ctl_sql = "DELETE USER 'u-ctl'";
    let (status, body) = http_post_json(
        &addr,
        "/api/v1/query",
        &format!(r#"{{"query":"{ctl_sql}"}}"#),
    );
    assert_eq!(status, 200, "unblocked DELETE USER: {body}");
    let purged = json::parse(&body).ok().and_then(|v| {
        v.get("rows")?
            .get_index(0)?
            .get("spans_purged")?
            .as_i64()
    });
    assert_eq!(purged, Some(100), "spans_purged in {body}");
    assert_eq!(
        scalar_i64(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'u-ctl'"),
        0
    );
    let ctl_logged: Vec<String> = db
        .audit_logger()
        .query_logs(1_000, Some("sql.query"))
        .unwrap()
        .into_iter()
        .filter(|e| e.resource.contains(ctl_sql))
        .map(|e| e.outcome)
        .collect();
    assert!(
        !ctl_logged.is_empty() && ctl_logged.iter().all(|o| o == "allow"),
        "unblocked DELETE USER audit outcomes {ctl_logged:?}, expected allow"
    );
    assert!(
        db.audit_logger()
            .query_logs(1_000, Some("gdpr.delete"))
            .unwrap()
            .iter()
            .any(|e| e.resource.starts_with("user_id=u-ctl,") && e.outcome == "success"),
        "unblocked DELETE USER must log gdpr.delete success"
    );

    drop(srv);
}

/// Resets the calling thread's ALTER action test pause when dropped, so a failed assertion
/// never leaves it set.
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

/// A multi-action ALTER TABLE whose deadline expires after its first action committed must not
/// report a retryable max_query_ms timeout: later actions run without the deadline, so the
/// statement returns Ok and applies once. Control: the same ALTER behind a held write lock
/// either applies once with Ok or changes nothing with Err.
#[test]
fn test_multi_action_alter_never_times_out_after_an_action_commits() {
    let dir = TempDirGuard::new("alter_multi");
    let tid_purge = TraceId::from_hex("7172737475767778797a7b7c7d7e7f80").unwrap();
    let tid_other = TraceId::from_hex("8182838485868788898a8b8c8d8e8f90").unwrap();
    seed_write_targets(dir.path(), tid_purge, tid_other);

    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(LOCK_CASE_BUDGET_MS);
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(scalar_i64(&db, "SELECT SUM(n) FROM counters"), 300 * 10);
    assert_eq!(scalar_i64(&db, "SELECT COUNT(*) FROM counters"), 300);

    let alter_sql = "ALTER TABLE counters UPDATE n = n + 1 WHERE id > 0, DELETE WHERE id > 100000";
    {
        // The pause after the UPDATE outlasts the budget, so the deadline has passed by the
        // time the DELETE action runs. The pause applies to this thread only.
        let _pause = AlterActionPauseGuard::set(LOCK_CASE_BUDGET_MS + 500);
        let res = db.query(alter_sql);
        let sum_n = scalar_i64(&db, "SELECT SUM(n) FROM counters");
        if let Err(e) = &res {
            panic!(
                "multi-action ALTER returned Err({e}) after its UPDATE committed (SUM(n) = {sum_n})"
            );
        }
        assert_eq!(sum_n, 300 * 11, "the UPDATE action must apply exactly once");
        assert_eq!(scalar_i64(&db, "SELECT COUNT(*) FROM counters"), 300);
    }

    // Control (acceptance 1 rule) with the pause at 0: behind a held write lock the same ALTER
    // either applies once with Ok or changes nothing with Err.
    let before = scalar_i64(&db, "SELECT SUM(n) FROM counters");
    let job_db = db.clone();
    let job: Job<Result<(), String>> = Box::new(move || {
        job_db
            .query(alter_sql)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    let outcomes = run_behind_write_lock(&db, vec![job]);
    let (res, _) = &outcomes[0];
    let now = scalar_i64(&db, "SELECT SUM(n) FROM counters");
    match res {
        Ok(()) => assert_eq!(
            now,
            before + 300,
            "ALTER behind the write lock returned Ok but did not apply exactly once"
        ),
        Err(e) => assert_eq!(
            now, before,
            "ALTER behind the write lock returned Err({e}) AFTER changing data"
        ),
    }
    assert_eq!(scalar_i64(&db, "SELECT COUNT(*) FROM counters"), 300);
}
