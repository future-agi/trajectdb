//! End-to-end regression tests for:
//! 1. IEEE-754 NaN comparisons across direct and expression-wrapped custom-table Float64 queries.
//! 2. Per-query memory and wall-clock deadline enforcement on SHOW TREE, SHOW TIMELINE, REPLAY,
//!    and REST trace forensics routes.
//! 3. LCS step-by-step DIFF TRAJECTORIES output and mid-trajectory prompt-change divergence in
//!    Merkle trajectory diff / scalar functions.
//! 4. Exact distinct trace_count / conversation_count / session_count above 512 on users &
//!    conversations rollups.
//! 5. attribute_catalog LWW version resolution, tombstone suppression, mixed-type key retention
//!    across FLUSH/OPTIMIZE/restart, and admin-vs-RLS parity.
//! 6. Numeric-only avg_score / score_count on users & conversations rollups (excluding boolean
//!    pass/fail grades while preserving pass_rate).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_sql_atql_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_request(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

#[test]
fn nan_float64_comparisons_match_ieee_direct_and_wrapped() {
    let dir = TempDir::new("nan_cmp");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE fc (k Int64, a Float64, b Float64) ENGINE = MergeTree ORDER BY k")
        .unwrap();

    let rows_spec: [(i64, f64, f64); 8] = [
        (1, f64::NAN, 1.0),
        (2, 1.0, f64::NAN),
        (3, f64::NAN, f64::NAN),
        (4, 2.0, 1.0),
        (5, 1.0, 2.0),
        (6, 3.0, 3.0),
        (7, f64::INFINITY, f64::NAN),
        (8, f64::NEG_INFINITY, f64::NEG_INFINITY),
    ];
    let custom_rows: Vec<BTreeMap<String, JsonValue>> = rows_spec
        .iter()
        .map(|&(k, a, b)| {
            BTreeMap::from([
                ("k".into(), JsonValue::Int(k)),
                ("a".into(), JsonValue::Float(a)),
                ("b".into(), JsonValue::Float(b)),
            ])
        })
        .collect();
    db.custom_tables().insert_rows("fc", custom_rows).unwrap();

    let cases: [(&str, &str, &[i64]); 9] = [
        ("a > b", "coalesce(a, a) > coalesce(b, b)", &[4]),
        ("a >= b", "coalesce(a, a) >= coalesce(b, b)", &[4, 6, 8]),
        ("a < b", "coalesce(a, a) < coalesce(b, b)", &[5]),
        ("a <= b", "coalesce(a, a) <= coalesce(b, b)", &[5, 6, 8]),
        ("a = b", "coalesce(a, a) = coalesce(b, b)", &[6, 8]),
        (
            "a != b",
            "coalesce(a, a) != coalesce(b, b)",
            &[1, 2, 3, 4, 5, 7],
        ),
        (
            "NOT (a = b)",
            "NOT (coalesce(a, a) = coalesce(b, b))",
            &[1, 2, 3, 4, 5, 7],
        ),
        ("a = a", "coalesce(a, a) = coalesce(a, a)", &[2, 4, 5, 6, 7, 8]),
        ("a != a", "coalesce(a, a) != coalesce(a, a)", &[1, 3]),
    ];

    let fetch_ks = |pred: &str| -> Vec<i64> {
        let sql = format!("SELECT k FROM fc WHERE {pred} ORDER BY k");
        db.query(&sql)
            .unwrap_or_else(|e| panic!("query failed for `{sql}`: {e}"))
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect()
    };

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_all().unwrap();
        }
        for (direct, wrapped, expected) in cases {
            assert_eq!(
                fetch_ks(direct),
                expected,
                "{phase}: direct predicate `{direct}`"
            );
            assert_eq!(
                fetch_ks(wrapped),
                expected,
                "{phase}: wrapped predicate `{wrapped}`"
            );
        }
        // Sibling scalar and literal predicates with NaN.
        assert_eq!(
            fetch_ks("a != 1.0"),
            vec![1, 3, 4, 6, 7, 8],
            "{phase}: a != 1.0"
        );
        assert_eq!(fetch_ks("a = 1.0"), vec![2, 5], "{phase}: a = 1.0");
        assert_eq!(
            fetch_ks("a BETWEEN 0.0 AND 10.0"),
            vec![2, 4, 5, 6],
            "{phase}: a BETWEEN 0 AND 10"
        );
        assert_eq!(
            fetch_ks("a NOT BETWEEN 0.0 AND 10.0"),
            vec![1, 3, 7, 8],
            "{phase}: a NOT BETWEEN 0 AND 10"
        );
        // Expression IN / NOT IN lists, tuple equality, subqueries, and HAVING with NaN.
        assert_eq!(
            fetch_ks("a NOT IN (b)"),
            vec![1, 2, 3, 4, 5, 7],
            "{phase}: a NOT IN (b)"
        );
        assert_eq!(fetch_ks("a IN (b)"), vec![6, 8], "{phase}: a IN (b)");
        assert_eq!(
            fetch_ks("NOT (a IN (b))"),
            vec![1, 2, 3, 4, 5, 7],
            "{phase}: NOT (a IN (b))"
        );
        assert_eq!(
            fetch_ks("(a, k) != (b, k)"),
            vec![1, 2, 3, 4, 5, 7],
            "{phase}: (a, k) != (b, k)"
        );
        assert_eq!(
            fetch_ks("(a, k) = (b, k)"),
            vec![6, 8],
            "{phase}: (a, k) = (b, k)"
        );
        assert_eq!(
            fetch_ks("a IN (SELECT b FROM fc)"),
            vec![2, 4, 5, 6, 8],
            "{phase}: a IN (SELECT b FROM fc)"
        );
        assert_eq!(
            fetch_ks("a NOT IN (SELECT b FROM fc)"),
            vec![1, 3, 7],
            "{phase}: a NOT IN (SELECT b FROM fc)"
        );
        let having_not_in: Vec<i64> = db
            .query("SELECT k FROM fc GROUP BY k, a, b HAVING a NOT IN (b) ORDER BY k")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(
            having_not_in,
            vec![1, 2, 3, 4, 5, 7],
            "{phase}: HAVING a NOT IN (b)"
        );
        // Projection-level IEEE evaluation, val_eq_sql callers, and Int64 > 2^53 precision.
        let proj = db
            .query("SELECT k, a != a, a = a, a != b FROM fc WHERE k IN (1, 3, 6) ORDER BY k")
            .unwrap();
        assert_eq!(proj.rows.len(), 3);
        assert_eq!(proj.rows[0][1], JsonValue::Bool(true)); // k=1: nan != nan
        assert_eq!(proj.rows[0][2], JsonValue::Bool(false)); // k=1: nan = nan
        assert_eq!(proj.rows[0][3], JsonValue::Bool(true)); // k=1: nan != 1
        assert_eq!(proj.rows[1][1], JsonValue::Bool(true)); // k=3: nan != nan
        assert_eq!(proj.rows[1][3], JsonValue::Bool(true)); // k=3: nan != nan
        assert_eq!(proj.rows[2][1], JsonValue::Bool(false)); // k=6: 3 != 3
        assert_eq!(proj.rows[2][2], JsonValue::Bool(true)); // k=6: 3 = 3
        assert_eq!(proj.rows[2][3], JsonValue::Bool(false)); // k=6: 3 != 3

        let nullif_case = db
            .query(
                "SELECT k, NULLIF(a, a) IS NULL, CASE a WHEN b THEN 1 ELSE 0 END \
                 FROM fc WHERE k IN (1, 3, 6) ORDER BY k",
            )
            .unwrap();
        assert_eq!(nullif_case.rows[0][1], JsonValue::Bool(false)); // NULLIF(nan, nan) = nan (not NULL)
        assert_eq!(nullif_case.rows[1][1], JsonValue::Bool(false)); // NULLIF(nan, nan) = nan (not NULL)
        assert_eq!(nullif_case.rows[1][2], JsonValue::Int(0)); // CASE nan WHEN nan -> no match
        assert_eq!(nullif_case.rows[2][1], JsonValue::Bool(true)); // NULLIF(3, 3) = NULL
        assert_eq!(nullif_case.rows[2][2], JsonValue::Int(1)); // CASE 3 WHEN 3 -> match
    }

    // Exact Int64 (> 2^53) vs Float64 column-to-column comparison (no f64 rounding).
    db.query("CREATE TABLE ifc (k Int64, iv Int64, fv Float64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    let big_i = (1i64 << 53) + 1;
    let big_f = (1i64 << 53) as f64;
    db.custom_tables()
        .insert_rows(
            "ifc",
            vec![
                BTreeMap::from([
                    ("k".into(), JsonValue::Int(1)),
                    ("iv".into(), JsonValue::Int(big_i)),
                    ("fv".into(), JsonValue::Float(big_f)),
                ]),
                BTreeMap::from([
                    ("k".into(), JsonValue::Int(2)),
                    ("iv".into(), JsonValue::Int(big_i)),
                    ("fv".into(), JsonValue::Float(f64::NAN)),
                ]),
            ],
        )
        .unwrap();
    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_all().unwrap();
        }
        assert_eq!(
            db.query("SELECT k FROM ifc WHERE iv > fv ORDER BY k").unwrap().rows,
            vec![vec![JsonValue::Int(1)]],
            "{phase}: (2^53 + 1) > 2^53.0 must be exact"
        );
        assert_eq!(
            db.query("SELECT k FROM ifc WHERE iv != fv ORDER BY k").unwrap().rows,
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
            "{phase}: Int64 != Float64(NaN) must match"
        );
    }
}

#[test]
fn trace_forensics_honor_query_memory_and_deadline_budgets() {
    let dir_mem = TempDir::new("forensics_budget_mem");
    let dir_time = TempDir::new("forensics_budget_time");
    let big_tid = TraceId::new_random();
    let small_tid = TraceId::new_random();
    let root_sid = SpanId::new_random();
    let now = 1_770_000_000_000_000_000u64;

    let seed_dir = |data_dir: &std::path::Path, big_children: u32| {
        let db = TrajectDb::open(DbConfig::new(data_dir)).unwrap();
        let mut batch = Vec::with_capacity(big_children as usize + 4);
        batch.push(Span {
            trace_id: big_tid,
            span_id: root_sid,
            name: "agent-root".into(),
            kind: SpanKind::Agent,
            status: SpanStatus::Ok,
            step_index: 0,
            start_ns: now,
            end_ns: now + u64::from(big_children) * 1_000,
            ..Span::default()
        });
        for i in 1..=big_children {
            batch.push(Span {
                trace_id: big_tid,
                span_id: SpanId::new_random(),
                parent_span_id: Some(root_sid),
                name: format!("tool-call-{i}"),
                tool_name: "search".into(),
                tool_args: format!("{{\"q\":\"item-{i}-payload-padding-for-budget-test\"}}"),
                tool_result: format!("{{\"ok\":true,\"idx\":{i}}}"),
                kind: SpanKind::Tool,
                status: SpanStatus::Ok,
                step_index: i,
                start_ns: now + u64::from(i) * 1_000,
                end_ns: now + u64::from(i) * 1_000 + 500,
                ..Span::default()
            });
        }
        // Small control trace (3 spans).
        let sm_root = SpanId::new_random();
        batch.push(Span {
            trace_id: small_tid,
            span_id: sm_root,
            name: "small-root".into(),
            kind: SpanKind::Agent,
            status: SpanStatus::Ok,
            step_index: 0,
            start_ns: now,
            end_ns: now + 10_000,
            ..Span::default()
        });
        for i in 1..=2u32 {
            batch.push(Span {
                trace_id: small_tid,
                span_id: SpanId::new_random(),
                parent_span_id: Some(sm_root),
                name: format!("small-step-{i}"),
                tool_name: "ping".into(),
                kind: SpanKind::Tool,
                status: SpanStatus::Ok,
                step_index: i,
                start_ns: now + u64::from(i) * 1_000,
                end_ns: now + u64::from(i) * 1_000 + 500,
                ..Span::default()
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    };
    seed_dir(&dir_mem.0, 6_000);
    seed_dir(&dir_time.0, 35_000);

    // 1. Tight memory budget (2 MiB): 6k-span trace MUST fail with ResourceExhausted / 429
    //    without persisting any replay checkpoint, while the 3-span control trace succeeds.
    {
        let mut cfg = DbConfig::new(&dir_mem.0);
        cfg.max_query_memory_bytes = 2 * 1024 * 1024;
        cfg.max_query_ms = Some(30_000);
        let db = TrajectDb::open(cfg).unwrap();
        let big_hex = big_tid.to_hex();
        let small_hex = small_tid.to_hex();

        let err_tree = db
            .query(&format!("SHOW TREE '{big_hex}'"))
            .expect_err("SHOW TREE must reject oversized trace under memory budget");
        assert!(
            matches!(err_tree, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for SHOW TREE, got {err_tree:?}"
        );
        let err_tl = db
            .query(&format!("SHOW TIMELINE '{big_hex}'"))
            .expect_err("SHOW TIMELINE must reject oversized trace under memory budget");
        assert!(
            matches!(err_tl, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for SHOW TIMELINE, got {err_tl:?}"
        );
        let cps_before = db.stats().unwrap().checkpoints_count;
        let err_rep = db
            .query(&format!("REPLAY '{big_hex}' FROM STEP 3"))
            .expect_err("REPLAY must reject oversized trace under memory budget");
        assert!(
            matches!(err_rep, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for REPLAY, got {err_rep:?}"
        );
        assert_eq!(
            db.stats().unwrap().checkpoints_count,
            cps_before,
            "rejected SQL REPLAY must not persist a checkpoint"
        );

        // Small control trace succeeds on SQL.
        assert_eq!(db.query(&format!("SHOW TREE '{small_hex}'")).unwrap().rows.len(), 1);
        assert_eq!(
            db.query(&format!("SHOW TIMELINE '{small_hex}'")).unwrap().rows.len(),
            3
        );
        assert_eq!(
            db.query(&format!("REPLAY '{small_hex}' FROM STEP 1")).unwrap().rows.len(),
            1
        );
        let cps_after_small = db.stats().unwrap().checkpoints_count;
        assert_eq!(cps_after_small, cps_before + 1);

        // Verify unbounded QueryExecutionContext::new(None, 0, None) allows > 256 MiB reservations
        // and Multi-Raft replicated apply for REPLAY circumvention node-local query memory budgets.
        trajectdb::query::executor::QueryExecutionContext::new(None, 0, None)
            .reserve_memory(512 * 1024 * 1024)
            .expect("unbounded QueryExecutionContext (max_memory_bytes=0) must allow >256 MiB");
        db.query_as_role_replicated_apply(&format!("REPLAY '{big_hex}' FROM STEP 3"), None)
            .expect("REPLAY inside replicated apply must be exempt from node-local query budgets");
        let cps_after_replicated = db.stats().unwrap().checkpoints_count;
        assert_eq!(
            cps_after_replicated,
            cps_after_small + 1,
            "replicated apply REPLAY must succeed and persist its checkpoint"
        );

        // REST routes honor the exact same budget and return 429 (200 for small trace).
        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let addr = srv.addr.clone();

        let (st, body) = http_request(&addr, "GET", &format!("/api/v1/traces/{big_hex}/tree"), "");
        assert_eq!(st, 429, "GET /tree must return 429, got {st}: {body}");
        let (st, body) =
            http_request(&addr, "GET", &format!("/api/v1/traces/{big_hex}/timeline"), "");
        assert_eq!(st, 429, "GET /timeline must return 429, got {st}: {body}");
        let (st, body) = http_request(&addr, "POST", &format!("/api/v1/replay/{big_hex}/3"), "");
        assert_eq!(st, 429, "POST /replay must return 429, got {st}: {body}");
        assert_eq!(
            db.stats().unwrap().checkpoints_count,
            cps_after_replicated,
            "rejected REST REPLAY must not persist a checkpoint"
        );

        let (st, _) = http_request(&addr, "GET", &format!("/api/v1/traces/{small_hex}/tree"), "");
        assert_eq!(st, 200);
        let (st, _) = http_request(
            &addr,
            "GET",
            &format!("/api/v1/traces/{small_hex}/timeline"),
            "",
        );
        assert_eq!(st, 200);
        let (st, _) = http_request(&addr, "POST", &format!("/api/v1/replay/{small_hex}/1"), "");
        assert_eq!(st, 200);
        drop(srv);
    }

    // 2. Non-zero wall-clock deadline (60 ms): the 3-span control trace succeeds on all SQL and
    //    REST paths (proving dispatch runs normally), while the 35k-span trace is cancelled
    //    mid-execution with Timeout / 504 without persisting any checkpoint.
    {
        let mut cfg = DbConfig::new(&dir_time.0);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        cfg.max_query_ms = Some(60);
        let db = TrajectDb::open(cfg).unwrap();
        let big_hex = big_tid.to_hex();
        let small_hex = small_tid.to_hex();

        // Non-vacuous control: small trace MUST succeed under the same 60 ms deadline.
        // Retry only transient Timeout under busy CPU (at most 60 s); any other error fails at once.
        let query_control = |sql: &str| {
            let dl = Instant::now() + Duration::from_secs(60);
            loop {
                match db.query(sql) {
                    Ok(res) => return res,
                    Err(DbError::Timeout(_)) if Instant::now() < dl => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => panic!("control query `{sql}` failed: {e:?}"),
                }
            }
        };
        assert_eq!(query_control(&format!("SHOW TREE '{small_hex}'")).rows.len(), 1);
        assert_eq!(
            query_control(&format!("SHOW TIMELINE '{small_hex}'")).rows.len(),
            3
        );
        let cps_before_control = db.stats().unwrap().checkpoints_count;
        assert_eq!(
            query_control(&format!("REPLAY '{small_hex}' FROM STEP 1")).rows.len(),
            1
        );
        let cps_before_timeout = db.stats().unwrap().checkpoints_count;
        assert_eq!(
            cps_before_timeout,
            cps_before_control + 1,
            "control SQL REPLAY must persist exactly one checkpoint"
        );

        let err_tree = db
            .query(&format!("SHOW TREE '{big_hex}'"))
            .expect_err("SHOW TREE must enforce non-zero max_query_ms mid-execution");
        assert!(
            matches!(err_tree, DbError::Timeout(_)),
            "expected Timeout for SHOW TREE, got {err_tree:?}"
        );
        let err_tl = db
            .query(&format!("SHOW TIMELINE '{big_hex}'"))
            .expect_err("SHOW TIMELINE must enforce non-zero max_query_ms mid-execution");
        assert!(
            matches!(err_tl, DbError::Timeout(_)),
            "expected Timeout for SHOW TIMELINE, got {err_tl:?}"
        );
        let err_rep = db
            .query(&format!("REPLAY '{big_hex}' FROM STEP 3"))
            .expect_err("REPLAY must enforce non-zero max_query_ms mid-execution");
        assert!(
            matches!(err_rep, DbError::Timeout(_)),
            "expected Timeout for REPLAY, got {err_rep:?}"
        );
        assert_eq!(
            db.stats().unwrap().checkpoints_count,
            cps_before_timeout,
            "timed-out SQL REPLAY must not persist a checkpoint"
        );

        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let addr = srv.addr.clone();

        // Small control trace succeeds on REST under the same 60 ms deadline.
        // Retry only transient 504 Timeout (at most 60 s); every other status fails at once.
        let rest_control = |path: &str| {
            let dl = Instant::now() + Duration::from_secs(60);
            loop {
                let (st, body) = http_request(&addr, "GET", path, "");
                if st == 200 {
                    return;
                }
                if st == 504 && Instant::now() < dl {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                panic!("control GET {path} failed with HTTP {st}: {body}");
            }
        };
        rest_control(&format!("/api/v1/traces/{small_hex}/tree"));
        rest_control(&format!("/api/v1/traces/{small_hex}/timeline"));

        let t0 = Instant::now();
        let (st, body) = http_request(&addr, "GET", &format!("/api/v1/traces/{big_hex}/tree"), "");
        assert_eq!(st, 504, "GET /tree must return 504 on timeout, got {st}: {body}");
        let (st, body) =
            http_request(&addr, "GET", &format!("/api/v1/traces/{big_hex}/timeline"), "");
        assert_eq!(
            st, 504,
            "GET /timeline must return 504 on timeout, got {st}: {body}"
        );
        let (st, body) = http_request(&addr, "POST", &format!("/api/v1/replay/{big_hex}/3"), "");
        assert_eq!(st, 504, "POST /replay must return 504 on timeout, got {st}: {body}");
        assert_eq!(
            db.stats().unwrap().checkpoints_count,
            cps_before_timeout,
            "timed-out REST REPLAY must not persist a checkpoint"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "timed-out forensics routes must return promptly"
        );
        drop(srv);
    }
}

#[test]
fn diff_trajectories_lcs_and_merkle_mid_trajectory_prompt_change() {
    let dir = TempDir::new("diff_traj");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    let tid_a2 = TraceId::new_random();
    let tid_other = TraceId::new_random();
    let now = 1_770_000_000_000_000_000u64;

    let build_trace = |tid: TraceId,
                       project: &str,
                       sys_at: &dyn Fn(u32) -> &'static str,
                       user_at: &dyn Fn(u32) -> String|
     -> Vec<Span> {
        let root_sid = SpanId::new_random();
        let mut out = vec![Span {
            trace_id: tid,
            span_id: root_sid,
            name: "agent-root".into(),
            kind: SpanKind::Agent,
            status: SpanStatus::Ok,
            step_index: 0,
            start_ns: now,
            end_ns: now + 10_000,
            attributes: BTreeMap::from([(
                "project_id".into(),
                JsonValue::String(project.into()),
            )]),
            ..Span::default()
        }];
        for k in 1..=6u32 {
            let mut msgs = vec![ChatMessage::new("system", sys_at(k))];
            for turn in 1..=k {
                msgs.push(ChatMessage::new("user", user_at(turn)));
                if turn < k {
                    msgs.push(ChatMessage::new("assistant", format!("answer-{turn}")));
                }
            }
            out.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                parent_span_id: Some(root_sid),
                name: format!("chat-step-{k}"),
                model: "gpt-4o".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                step_index: k,
                start_ns: now + u64::from(k) * 1_000,
                end_ns: now + u64::from(k) * 1_000 + 500,
                input_messages: msgs,
                attributes: BTreeMap::from([(
                    "project_id".into(),
                    JsonValue::String(project.into()),
                )]),
                ..Span::default()
            });
        }
        out
    };

    let spans_a = build_trace(
        tid_a,
        "proj_a",
        &|_| "You are a helpful assistant.",
        &|t| format!("question-{t}"),
    );
    let spans_b = build_trace(
        tid_b,
        "proj_a",
        &|k| {
            if k <= 4 {
                "You are a helpful assistant."
            } else {
                "You are a terse assistant."
            }
        },
        &|t| format!("question-{t}"),
    );
    let spans_a2 = build_trace(
        tid_a2,
        "proj_a",
        &|_| "You are a helpful assistant.",
        &|t| {
            if t == 6 {
                "question-6-modified".into()
            } else {
                format!("question-{t}")
            }
        },
    );
    let spans_other = build_trace(
        tid_other,
        "proj_b",
        &|_| "Other tenant prompt.",
        &|t| format!("other-{t}"),
    );
    for sp in spans_a
        .into_iter()
        .chain(spans_b)
        .chain(spans_a2)
        .chain(spans_other)
    {
        db.ingest_span(sp).unwrap();
    }

    let a_hex = tid_a.to_hex();
    let b_hex = tid_b.to_hex();
    let a2_hex = tid_a2.to_hex();
    let other_hex = tid_other.to_hex();

    // 1. DIFF TRAJECTORIES returns documented LCS step-by-step columns and reports steps 1-4 equal
    //    with first divergence at step 5 (chat-step-5).
    let lcs = db
        .query(&format!("DIFF TRAJECTORIES '{a_hex}' VS '{b_hex}'"))
        .unwrap();
    assert_eq!(
        lcs.columns,
        vec!["op", "step_a", "step_b", "label_a", "label_b", "detail"]
    );
    assert_eq!(lcs.rows.len(), 7, "root + 6 steps");
    for (idx, row) in lcs.rows.iter().enumerate().take(5) {
        assert_eq!(
            row[0],
            JsonValue::String("SAME".into()),
            "row {idx} must be SAME: {row:?}"
        );
    }
    assert_eq!(lcs.rows[5][0], JsonValue::String("CHANGED".into()));
    assert_eq!(lcs.rows[5][1], JsonValue::Int(5));
    assert_eq!(lcs.rows[5][2], JsonValue::Int(5));
    assert!(
        lcs.rows[5][3].as_str().unwrap().contains("chat-step-5")
            || lcs.rows[5][5].as_str().unwrap().contains("chat-step-5"),
        "diverging row must identify chat-step-5: {:?}",
        lcs.rows[5]
    );
    assert_eq!(
        lcs.extra_json
            .as_ref()
            .and_then(|j| j.get("first_divergence_step"))
            .and_then(|v| v.as_i64()),
        Some(5)
    );

    // 2. DIFF TRAJECTORY (Merkle branch diff) and scalar MERKLE_* functions must NOT blame step 1
    //    or report 0% shared prefix when steps 1-4 are byte-identical!
    let merkle = db
        .query(&format!("DIFF TRAJECTORY '{a_hex}' AND '{b_hex}'"))
        .unwrap();
    assert_eq!(merkle.rows.len(), 1);
    let m_extra = merkle.extra_json.unwrap();
    assert!(
        m_extra
            .get("lca_hash")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.len() == 64),
        "expected non-null lca_hash for shared steps 1-4: {m_extra:?}"
    );
    assert_eq!(
        m_extra.get("common_prefix_depth").and_then(|v| v.as_i64()),
        Some(8),
        "steps 1-4 share 8 messages: {m_extra:?}"
    );
    assert!(
        m_extra
            .get("prefix_share_ratio")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            > 0.0
    );
    assert_eq!(
        m_extra
            .get("branch_a_div_span_name")
            .and_then(|v| v.as_str()),
        Some("chat-step-5")
    );
    assert_eq!(
        m_extra
            .get("branch_b_div_span_name")
            .and_then(|v| v.as_str()),
        Some("chat-step-5")
    );
    assert!(
        m_extra
            .get("chunk_reads_used")
            .and_then(|v| v.as_i64())
            .unwrap_or(99)
            <= 2
    );

    let fns = db
        .query(&format!(
            "SELECT MERKLE_LCA('{a_hex}', '{b_hex}'), DIVERGENCE_POINT('{a_hex}', '{b_hex}'), MERKLE_PREFIX_SHARE('{a_hex}', '{b_hex}')"
        ))
        .unwrap();
    assert!(fns.rows[0][0].as_str().is_some_and(|s| s.len() == 64));
    assert_eq!(fns.rows[0][1].as_i64(), Some(8));
    assert!(fns.rows[0][2].as_f64().unwrap() > 0.0);

    // 3. Control: A vs A2 (differs only at step 6 user message) still reports depth 11 / chat-step-6.
    let ctrl = db
        .query(&format!("DIFF TRAJECTORY '{a_hex}' AND '{a2_hex}'"))
        .unwrap();
    let c_extra = ctrl.extra_json.unwrap();
    assert_eq!(
        c_extra.get("common_prefix_depth").and_then(|v| v.as_i64()),
        Some(11)
    );
    assert_eq!(
        c_extra
            .get("branch_a_div_span_name")
            .and_then(|v| v.as_str()),
        Some("chat-step-6")
    );

    // 4. RLS scoping on DIFF TRAJECTORIES refuses cross-tenant trace comparison.
    db.query("CREATE ROLE role_proj_a").unwrap();
    db.query("GRANT SELECT ON * TO role_proj_a").unwrap();
    db.query("CREATE POLICY pol_a ON spans FOR role_proj_a USING (project_id = 'proj_a')")
        .unwrap();
    assert!(
        db.query_as_role(
            &format!("DIFF TRAJECTORIES '{a_hex}' VS '{other_hex}'"),
            Some("role_proj_a")
        )
        .is_err()
    );
    assert_eq!(
        db.query_as_role(
            &format!("DIFF TRAJECTORIES '{a_hex}' VS '{b_hex}'"),
            Some("role_proj_a")
        )
        .unwrap()
        .rows
        .len(),
        7
    );
}

#[test]
fn users_and_conversations_exact_distinct_counts_above_512() {
    let dir = TempDir::new("users_exact_counts");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query("CREATE ROLE role_p").unwrap();
    db.query("GRANT SELECT ON * TO role_p").unwrap();
    db.query("CREATE POLICY pol_p ON spans FOR role_p USING (project_id = 'P')")
        .unwrap();
    db.query("CREATE TABLE exact_thresh_tbl (t Int64) ENGINE = MergeTree ORDER BY t")
        .unwrap();
    db.query("INSERT INTO exact_thresh_tbl VALUES (600), (1000)")
        .unwrap();

    let now = 1_770_000_000_000_000_000u64;
    let mut batch = Vec::with_capacity(3_010);
    // User 'heavy': 1200 distinct traces, 600 distinct sessions (both above 512).
    for i in 0..1_200u64 {
        let tid = TraceId::new_random();
        let sess = format!("sess-{}", i % 600);
        for s in 0..2u32 {
            batch.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("op-{s}"),
                user_id: "heavy".into(),
                session_id: sess.clone(),
                start_ns: now + i * 1_000 + u64::from(s) * 100,
                end_ns: now + i * 1_000 + u64::from(s) * 100 + 50,
                attributes: BTreeMap::from([("project_id".into(), JsonValue::String("P".into()))]),
                ..Span::default()
            });
        }
    }
    // Sibling: one conversation with 600 distinct traces (> 512) for 'conv_user'.
    for i in 0..600u64 {
        batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "conv-op".into(),
            user_id: "conv_user".into(),
            conversation_id: "big-conv".into(),
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 50,
            attributes: BTreeMap::from([("project_id".into(), JsonValue::String("P".into()))]),
            ..Span::default()
        });
    }
    // Control user 'light': 5 traces, 3 sessions.
    for i in 0..5u64 {
        batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "light-op".into(),
            user_id: "light".into(),
            session_id: format!("lsess-{}", i % 3),
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 50,
            attributes: BTreeMap::from([("project_id".into(), JsonValue::String("P".into()))]),
            ..Span::default()
        });
    }
    db.ingest_spans(batch).unwrap();

    let verify = |phase: &str, role: Option<&str>| {
        let u = db
            .query_as_role(
                "SELECT user_id, trace_count, conversation_count, session_count FROM users ORDER BY user_id",
                role,
            )
            .unwrap();
        let mut by_user = BTreeMap::new();
        for r in u.rows {
            by_user.insert(
                r[0].as_str().unwrap().to_string(),
                (
                    r[1].as_i64().unwrap(),
                    r[2].as_i64().unwrap(),
                    r[3].as_i64().unwrap(),
                ),
            );
        }
        assert_eq!(
            by_user.get("heavy"),
            Some(&(1200, 600, 600)),
            "{phase} role={role:?}: heavy user counts must be exact"
        );
        assert_eq!(
            by_user.get("light"),
            Some(&(5, 3, 3)),
            "{phase} role={role:?}: light user counts"
        );

        let conv_cnt = db
            .query_as_role("SELECT count() FROM conversations WHERE user_id = 'heavy'", role)
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(conv_cnt, 600, "{phase} role={role:?}: conversations count");

        let big_conv = db
            .query_as_role(
                "SELECT trace_count FROM conversations WHERE conversation_id = 'big-conv'",
                role,
            )
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(
            big_conv, 600,
            "{phase} role={role:?}: conversations.trace_count must be exact above 512"
        );

        let uniq = db
            .query_as_role(
                "SELECT uniqExact(trace_id), uniqExact(session_id) FROM spans WHERE user_id = 'heavy'",
                role,
            )
            .unwrap();
        assert_eq!(uniq.rows[0][0].as_i64(), Some(1200));
        assert_eq!(uniq.rows[0][1].as_i64(), Some(600));

        // Qualified wildcards (`u.*`, `c.*`) and `SELECT * EXCEPT (...)` must still populate exact
        // `trace_count` / `conversation_count` / `session_count` on level-2 rollups.
        let col_i64 = |res: &trajectdb::query::executor::QueryResult, col: &str| -> i64 {
            let idx = res
                .columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(col))
                .unwrap_or_else(|| panic!("missing column {col} in {:?}", res.columns));
            res.rows[0][idx].as_i64().unwrap()
        };
        for sql in [
            "SELECT u.* FROM users u WHERE u.user_id = 'heavy'",
            "SELECT * EXCEPT (avg_score) FROM users WHERE user_id = 'heavy'",
        ] {
            let res = db.query_as_role(sql, role).unwrap();
            assert_eq!(res.rows.len(), 1, "{phase} role={role:?} sql={sql}");
            assert_eq!(
                col_i64(&res, "trace_count"),
                1200,
                "{phase} role={role:?} sql={sql}: trace_count must be exact"
            );
            assert_eq!(
                col_i64(&res, "conversation_count"),
                600,
                "{phase} role={role:?} sql={sql}: conversation_count must be exact"
            );
        }
        for sql in [
            "SELECT c.* FROM conversations c WHERE c.conversation_id = 'big-conv'",
            "SELECT * EXCEPT (avg_score) FROM conversations WHERE conversation_id = 'big-conv'",
        ] {
            let res = db.query_as_role(sql, role).unwrap();
            assert_eq!(res.rows.len(), 1, "{phase} role={role:?} sql={sql}");
            assert_eq!(
                col_i64(&res, "trace_count"),
                600,
                "{phase} role={role:?} sql={sql}: conversations.trace_count must be exact"
            );
        }

        // Unqualified outer count columns referenced inside correlated subqueries (`EXISTS` and
        // `ScalarSubquery`) must also trigger exact distinct set population on level-2 rollups.
        let exists_user_tc = db
            .query_as_role(
                "SELECT user_id FROM users WHERE EXISTS (SELECT 1 FROM exact_thresh_tbl WHERE t = 1000 AND t < trace_count)",
                role,
            )
            .unwrap();
        let exists_user_tc_ids: Vec<&str> = exists_user_tc
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        assert_eq!(
            exists_user_tc_ids,
            vec!["heavy"],
            "{phase} role={role:?}: EXISTS with unqualified trace_count must see 1200 for heavy"
        );

        let exists_conv_tc = db
            .query_as_role(
                "SELECT conversation_id FROM conversations WHERE EXISTS (SELECT 1 FROM exact_thresh_tbl WHERE t = 600 AND t = trace_count)",
                role,
            )
            .unwrap();
        let exists_conv_tc_ids: Vec<&str> = exists_conv_tc
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        assert_eq!(
            exists_conv_tc_ids,
            vec!["big-conv"],
            "{phase} role={role:?}: conversations EXISTS with unqualified trace_count must see 600"
        );

        let scalar_user_cc = db
            .query_as_role(
                "SELECT user_id, (SELECT count() FROM exact_thresh_tbl WHERE t = conversation_count) FROM users ORDER BY user_id",
                role,
            )
            .unwrap();
        let scalar_cc_map: BTreeMap<String, i64> = scalar_user_cc
            .rows
            .iter()
            .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_i64().unwrap()))
            .collect();
        assert_eq!(
            scalar_cc_map.get("heavy"),
            Some(&1),
            "{phase} role={role:?}: scalar subquery with unqualified conversation_count must see 600: {scalar_cc_map:?}"
        );
        assert_eq!(
            scalar_cc_map.get("light"),
            Some(&0),
            "{phase} role={role:?}: light user has conversation_count=3 != 600: {scalar_cc_map:?}"
        );

        let exists_user_sc = db
            .query_as_role(
                "SELECT user_id FROM users WHERE EXISTS (SELECT 1 FROM exact_thresh_tbl WHERE t = session_count)",
                role,
            )
            .unwrap();
        let exists_user_sc_ids: Vec<&str> = exists_user_sc
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        assert_eq!(
            exists_user_sc_ids,
            vec!["heavy"],
            "{phase} role={role:?}: EXISTS with unqualified session_count must see 600 for heavy"
        );
    };

    verify("memtable", None);
    verify("memtable", Some("role_p"));
    db.flush().unwrap();
    verify("flushed", None);
    verify("flushed", Some("role_p"));

    // Verify level-2 rollups skip exact distinct set allocation/charging when count columns
    // (`trace_count`, `conversation_count`, `session_count`) are not referenced:
    // 1,200 traces * 32 B = 38.4 KiB exceeds a 16 KiB budget, while 2 users without exact sets
    // use ~2 KiB.
    drop(db);
    let mut tight_cfg = DbConfig::new(&dir.0);
    tight_cfg.max_query_memory_bytes = 16 * 1024;
    let tight_db = TrajectDb::open(tight_cfg).unwrap();
    let u_no_cnt = tight_db
        .query("SELECT user_id, span_count FROM users WHERE user_id = 'heavy'")
        .expect("users rollup omitting count columns must not allocate exact distinct sets");
    assert_eq!(u_no_cnt.rows.len(), 1);
    assert_eq!(u_no_cnt.rows[0][1].as_i64(), Some(2400));
    let u_except_cnt = tight_db
        .query("SELECT * EXCEPT (trace_count, conversation_count, session_count, avg_score, pass_rate, score_count) FROM users WHERE user_id = 'heavy'")
        .expect("SELECT * EXCEPT all count/score columns must not allocate exact distinct sets");
    assert_eq!(u_except_cnt.rows.len(), 1);
    let u_with_cnt = tight_db
        .query("SELECT user_id, trace_count FROM users WHERE user_id = 'heavy'")
        .expect_err("users rollup requesting trace_count must charge exact distinct sets");
    assert!(
        matches!(u_with_cnt, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted for users trace_count under 16 KiB, got {u_with_cnt:?}"
    );
    let u_with_conv_cnt = tight_db
        .query("SELECT user_id, conversation_count FROM users WHERE user_id = 'heavy'")
        .expect_err("users rollup requesting conversation_count must charge exact distinct sets");
    assert!(
        matches!(u_with_conv_cnt, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted for users conversation_count under 16 KiB, got {u_with_conv_cnt:?}"
    );

    // Same check for `conversations`: 1 conversation with 600 traces (600 * 32 B = 19.2 KiB > 12 KiB).
    let conv_dir = TempDir::new("conv_exact_omit_budget");
    let mut conv_cfg = DbConfig::new(&conv_dir.0);
    conv_cfg.max_query_memory_bytes = 12 * 1024;
    let conv_db = TrajectDb::open(conv_cfg).unwrap();
    let conv_spans: Vec<Span> = (0..600u64)
        .map(|i| Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "step".into(),
            user_id: "u1".into(),
            conversation_id: "single-big-conv".into(),
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 100,
            ..Span::default()
        })
        .collect();
    conv_db.ingest_spans(conv_spans).unwrap();
    conv_db.flush().unwrap();
    let c_no_cnt = conv_db
        .query("SELECT conversation_id, span_count FROM conversations WHERE conversation_id = 'single-big-conv'")
        .expect("conversations rollup omitting trace_count must not allocate exact distinct sets");
    assert_eq!(c_no_cnt.rows.len(), 1);
    assert_eq!(c_no_cnt.rows[0][1].as_i64(), Some(600));
    let c_with_cnt = conv_db
        .query("SELECT conversation_id, trace_count FROM conversations WHERE conversation_id = 'single-big-conv'")
        .expect_err("conversations rollup requesting trace_count must charge exact distinct sets");
    assert!(
        matches!(c_with_cnt, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted for conversations trace_count under 12 KiB, got {c_with_cnt:?}"
    );
}

#[test]
fn attribute_catalog_mixed_types_and_lww_tombstones_match_rls() {
    let dir = TempDir::new("attr_cat_lww_mixed");
    let now = 1_770_000_000_000_000_000u64;
    let span_ids: Vec<(TraceId, SpanId)> = (0..200)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();

    let snapshot_catalog = |db: &TrajectDb, role: Option<&str>| -> BTreeMap<String, (String, i64)> {
        let res = db
            .query_as_role(
                "SELECT attr_key, value_type, non_null_rows FROM attribute_catalog ORDER BY attr_key",
                role,
            )
            .unwrap();
        res.rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_string(),
                    (
                        r[1].as_str().unwrap().to_string(),
                        r[2].as_i64().unwrap(),
                    ),
                )
            })
            .collect()
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE ROLE role_cat").unwrap();
        db.query("GRANT SELECT ON * TO role_cat").unwrap();
        db.query("CREATE POLICY pol_cat ON spans FOR role_cat USING (project_id = 'P')")
            .unwrap();

        // 1. Ingest 200 spans with _version=1, k.int=i, and k.mixed=int(even)/string(odd).
        let mut init = Vec::with_capacity(200);
        for (i, &(tid, sid)) in span_ids.iter().enumerate() {
            let mixed_val = if i % 2 == 0 {
                JsonValue::Int(i as i64)
            } else {
                JsonValue::String(format!("s{i}"))
            };
            init.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("sp-{i}"),
                start_ns: now + (i as u64) * 1_000,
                end_ns: now + (i as u64) * 1_000 + 500,
                attributes: BTreeMap::from([
                    ("project_id".into(), JsonValue::String("P".into())),
                    ("_version".into(), JsonValue::Int(1)),
                    ("k.int".into(), JsonValue::Int(i as i64)),
                    ("k.mixed".into(), mixed_val),
                ]),
                ..Span::default()
            });
        }
        db.ingest_spans(init).unwrap();

        let check_stage = |stage: &str, expected_live: i64| {
            let admin = snapshot_catalog(&db, None);
            let role = snapshot_catalog(&db, Some("role_cat"));
            assert_eq!(
                admin, role,
                "{stage}: admin and role seeing all spans must get identical attribute_catalog"
            );
            assert_eq!(
                admin.get("k.int"),
                Some(&("INT64".to_string(), expected_live)),
                "{stage}: k.int count mismatch"
            );
            assert_eq!(
                admin.get("k.mixed"),
                Some(&("STRING".to_string(), expected_live)),
                "{stage}: k.mixed must stay listed with live span count"
            );
            assert!(
                !admin.contains_key("is_deleted"),
                "{stage}: delete tombstones must not add is_deleted to attribute_catalog"
            );
            let oracle = db
                .query("SELECT count() FROM spans WHERE attributes['k.int'] IS NOT NULL")
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap();
            assert_eq!(oracle, expected_live, "{stage}: GROUP BY oracle");
        };

        check_stage("memtable_init", 200);
        db.flush().unwrap();
        check_stage("flushed_init", 200);

        // 2. Re-send 50 spans with _version=2 (LWW update) -> live count remains 200.
        let mut updates = Vec::with_capacity(50);
        for (i, &(tid, sid)) in span_ids.iter().enumerate().take(50) {
            let mixed_val = if i % 2 == 0 {
                JsonValue::Int((i + 1000) as i64)
            } else {
                JsonValue::String(format!("u{i}"))
            };
            updates.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("sp-upd-{i}"),
                start_ns: now + (i as u64) * 1_000,
                end_ns: now + (i as u64) * 1_000 + 500,
                attributes: BTreeMap::from([
                    ("project_id".into(), JsonValue::String("P".into())),
                    ("_version".into(), JsonValue::Int(2)),
                    ("k.int".into(), JsonValue::Int((i + 1000) as i64)),
                    ("k.mixed".into(), mixed_val),
                ]),
                ..Span::default()
            });
        }
        db.ingest_spans(updates).unwrap();
        check_stage("after_lww_updates_memtable", 200);

        // 3. Send 20 delete tombstones (_version=3, is_deleted=true) -> live count becomes 180.
        let mut deletes = Vec::with_capacity(20);
        for (i, &(tid, sid)) in span_ids.iter().enumerate().skip(50).take(20) {
            deletes.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("sp-del-{i}"),
                start_ns: now + (i as u64) * 1_000,
                end_ns: now + (i as u64) * 1_000 + 500,
                attributes: BTreeMap::from([
                    ("project_id".into(), JsonValue::String("P".into())),
                    ("_version".into(), JsonValue::Int(3)),
                    ("is_deleted".into(), JsonValue::Bool(true)),
                    ("k.int".into(), JsonValue::Int(i as i64)),
                ]),
                ..Span::default()
            });
        }
        db.ingest_spans(deletes).unwrap();
        check_stage("after_tombstones_memtable", 180);

        db.flush().unwrap();
        check_stage("after_tombstones_flushed", 180);

        db.query("OPTIMIZE TABLE spans").unwrap();
        check_stage("after_optimize", 180);
    }

    // 4. Reopen (restart) and confirm both k.mixed and live counts persist identically, AND that
    //    after OPTIMIZE on a versioned store unscoped attribute_catalog takes the SA02 metadata
    //    fast path (succeeds even under a tiny 4 KiB memory budget that would fail a span scan).
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let admin = snapshot_catalog(&db, None);
        let role = snapshot_catalog(&db, Some("role_cat"));
        assert_eq!(admin, role, "after_restart: admin vs role parity");
        assert_eq!(admin.get("k.int"), Some(&("INT64".to_string(), 180)));
        assert_eq!(admin.get("k.mixed"), Some(&("STRING".to_string(), 180)));
        assert!(!admin.contains_key("is_deleted"));
    }
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.max_query_memory_bytes = 4 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let admin = snapshot_catalog(&db, None);
        assert_eq!(admin.get("k.int"), Some(&("INT64".to_string(), 180)));
        assert_eq!(admin.get("k.mixed"), Some(&("STRING".to_string(), 180)));
    }

    // 5. Non-LWW mixed-type table (no _version at all): fast unscoped path must still list
    //    k.mixed after FLUSH, OPTIMIZE, and restart!
    let dir2 = TempDir::new("attr_cat_non_lww_mixed");
    {
        let db = TrajectDb::open(DbConfig::new(&dir2.0)).unwrap();
        let mut batch = Vec::with_capacity(100);
        for i in 0..100i64 {
            let mixed_val = if i % 2 == 0 {
                JsonValue::Int(i)
            } else {
                JsonValue::String(format!("s{i}"))
            };
            batch.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("plain-{i}"),
                start_ns: now + (i as u64) * 1_000,
                end_ns: now + (i as u64) * 1_000 + 500,
                attributes: BTreeMap::from([
                    ("k.int".into(), JsonValue::Int(i)),
                    ("k.mixed".into(), mixed_val),
                ]),
                ..Span::default()
            });
        }
        db.ingest_spans(batch).unwrap();
        assert_eq!(
            snapshot_catalog(&db, None).get("k.mixed"),
            Some(&("STRING".to_string(), 100))
        );
        db.flush().unwrap();
        assert_eq!(
            snapshot_catalog(&db, None).get("k.mixed"),
            Some(&("STRING".to_string(), 100))
        );
        db.query("OPTIMIZE TABLE spans").unwrap();
        assert_eq!(
            snapshot_catalog(&db, None).get("k.mixed"),
            Some(&("STRING".to_string(), 100))
        );
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir2.0)).unwrap();
        let cat = snapshot_catalog(&db, None);
        assert_eq!(cat.get("k.int"), Some(&("INT64".to_string(), 100)));
        assert_eq!(cat.get("k.mixed"), Some(&("STRING".to_string(), 100)));
    }
}

#[test]
fn users_and_conversations_avg_score_excludes_boolean_scores() {
    let dir = TempDir::new("scores_numeric_only");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = 1_770_000_000_000_000_000u64;

    let t_num = TraceId::new_random();
    let t_bool = TraceId::new_random();
    let t_mixed = TraceId::new_random();
    let t_none = TraceId::new_random();

    for (tid, user, sess) in [
        (t_num, "u-num-only", "c-num-only"),
        (t_bool, "u-bool-only", "c-bool-only"),
        (t_mixed, "u-mixed", "c-mixed"),
        (t_none, "u-none", "c-none"),
    ] {
        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: "root".into(),
            user_id: user.into(),
            session_id: sess.into(),
            start_ns: now,
            end_ns: now + 1_000,
            attributes: BTreeMap::from([("project_id".into(), JsonValue::String("P".into()))]),
            ..Span::default()
        })
        .unwrap();
    }

    let make_score = |id: &str, tid: TraceId, num: Option<f64>, b: Option<bool>| EvalScore {
        score_id: id.into(),
        trace_id: tid,
        span_id: None,
        name: id.into(),
        value_num: num,
        value_bool: b,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now,
        version_ns: now,
    };

    db.put_score(make_score("s1", t_num, Some(0.9), None))
        .unwrap();
    db.put_score(make_score("s2", t_num, Some(0.7), None))
        .unwrap();
    db.put_score(make_score("s3", t_bool, None, Some(false)))
        .unwrap();
    db.put_score(make_score("s4", t_bool, None, Some(false)))
        .unwrap();
    db.put_score(make_score("s5", t_mixed, Some(0.2), None))
        .unwrap();
    db.put_score(make_score("s6", t_mixed, None, Some(true)))
        .unwrap();

    db.query("CREATE ROLE role_sc").unwrap();
    db.query("GRANT SELECT ON * TO role_sc").unwrap();
    db.query("CREATE POLICY pol_sc ON spans FOR role_sc USING (project_id = 'P')")
        .unwrap();

    let assert_close = |v: &JsonValue, expected: f64, label: &str| {
        let got = v
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: expected float {expected}, got {v:?}"));
        assert!(
            (got - expected).abs() < 1e-9,
            "{label}: expected {expected}, got {got}"
        );
    };

    let check = |phase: &str, role: Option<&str>| {
        let u = db
            .query_as_role(
                "SELECT user_id, avg_score, score_count, pass_rate FROM users ORDER BY user_id",
                role,
            )
            .unwrap();
        let mut umap = BTreeMap::new();
        for r in u.rows {
            umap.insert(
                r[0].as_str().unwrap().to_string(),
                (r[1].clone(), r[2].clone(), r[3].clone()),
            );
        }
        // u-bool-only: avg_score NULL, score_count 0, pass_rate 0.0
        let (avg, cnt, pr) = &umap["u-bool-only"];
        assert_eq!(*avg, JsonValue::Null, "{phase} role={role:?} u-bool-only avg");
        assert_eq!(*cnt, JsonValue::Int(0), "{phase} role={role:?} u-bool-only cnt");
        assert_close(pr, 0.0, &format!("{phase} role={role:?} u-bool-only pass_rate"));

        // u-mixed: avg_score 0.2, score_count 1, pass_rate 0.5 (0.2 < 0.5 fails, true passes)
        let (avg, cnt, pr) = &umap["u-mixed"];
        assert_close(avg, 0.2, &format!("{phase} role={role:?} u-mixed avg"));
        assert_eq!(*cnt, JsonValue::Int(1), "{phase} role={role:?} u-mixed cnt");
        assert_close(pr, 0.5, &format!("{phase} role={role:?} u-mixed pass_rate"));

        // u-num-only: avg_score 0.8, score_count 2
        let (avg, cnt, _) = &umap["u-num-only"];
        assert_close(avg, 0.8, &format!("{phase} role={role:?} u-num-only avg"));
        assert_eq!(*cnt, JsonValue::Int(2), "{phase} role={role:?} u-num-only cnt");

        // u-none: avg_score NULL, score_count 0, pass_rate NULL
        let (avg, cnt, pr) = &umap["u-none"];
        assert_eq!(*avg, JsonValue::Null);
        assert_eq!(*cnt, JsonValue::Int(0));
        assert_eq!(*pr, JsonValue::Null);

        let c = db
            .query_as_role(
                "SELECT conversation_id, avg_score, score_count FROM conversations ORDER BY conversation_id",
                role,
            )
            .unwrap();
        let mut cmap = BTreeMap::new();
        for r in c.rows {
            cmap.insert(
                r[0].as_str().unwrap().to_string(),
                (r[1].clone(), r[2].clone()),
            );
        }
        assert_eq!(cmap["c-bool-only"].0, JsonValue::Null);
        assert_eq!(cmap["c-bool-only"].1, JsonValue::Int(0));
        assert_close(&cmap["c-mixed"].0, 0.2, &format!("{phase} role={role:?} c-mixed avg"));
        assert_eq!(cmap["c-mixed"].1, JsonValue::Int(1));
        assert_close(&cmap["c-num-only"].0, 0.8, &format!("{phase} role={role:?} c-num-only avg"));
        assert_eq!(cmap["c-num-only"].1, JsonValue::Int(2));
        assert_eq!(cmap["c-none"].0, JsonValue::Null);
        assert_eq!(cmap["c-none"].1, JsonValue::Int(0));
    };

    check("memtable", None);
    check("memtable", Some("role_sc"));
    db.flush().unwrap();
    check("flushed", None);
    check("flushed", Some("role_sc"));
}

#[test]
fn apply_level_2_gates_nan_rollup_scores_and_exact_counts() {
    let dir = TempDir::new("apply_level2_gates");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = 1_770_000_000_000_000_000u64;

    // 1. NaN comparison apply-level gate (level 1 legacy vs level 2 IEEE).
    db.query("CREATE TABLE nf (k Int64, a Float64, b Float64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "nf",
            vec![
                BTreeMap::from([
                    ("k".into(), JsonValue::Int(1)),
                    ("a".into(), JsonValue::Float(f64::NAN)),
                    ("b".into(), JsonValue::Float(1.0)),
                ]),
                BTreeMap::from([
                    ("k".into(), JsonValue::Int(2)),
                    ("a".into(), JsonValue::Float(f64::NAN)),
                    ("b".into(), JsonValue::Float(f64::NAN)),
                ]),
                BTreeMap::from([
                    ("k".into(), JsonValue::Int(3)),
                    ("a".into(), JsonValue::Float(2.0)),
                    ("b".into(), JsonValue::Float(1.0)),
                ]),
            ],
        )
        .unwrap();

    // 1. IEEE NaN & exact Int64-vs-Float64 comparisons apply-level gate (both memtable & flushed).
    db.query("CREATE TABLE ifc_gate (k Int64, iv Int64, fv Float64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "ifc_gate",
            vec![BTreeMap::from([
                ("k".into(), JsonValue::Int(1)),
                ("iv".into(), JsonValue::Int((1i64 << 53) + 1)),
                ("fv".into(), JsonValue::Float((1i64 << 53) as f64)),
            ])],
        )
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_all().unwrap();
        }
        // Level 1 keeps legacy wrapped total-order comparison (NaN == NaN, NaN > 1.0), legacy
        // direct a != b dropping NaN rows, and legacy lossy (i64 as f64) pushdown comparison.
        {
            let _lvl1 = ApplyLevelScope::enter(1);
            let wrapped_gt: Vec<i64> = db
                .query("SELECT k FROM nf WHERE coalesce(a, a) > coalesce(b, b) ORDER BY k")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert_eq!(
                wrapped_gt,
                vec![1, 3],
                "{phase}: level-1 keeps legacy wrapped NaN > 1.0"
            );
            let direct_neq: Vec<i64> = db
                .query("SELECT k FROM nf WHERE a != b ORDER BY k")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert_eq!(
                direct_neq,
                vec![3],
                "{phase}: level-1 keeps legacy direct a != b"
            );
            let int_float_gt: Vec<i64> = db
                .query("SELECT k FROM ifc_gate WHERE iv > fv ORDER BY k")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert!(
                int_float_gt.is_empty(),
                "{phase}: level-1 keeps legacy lossy i64-as-f64 pushdown: {int_float_gt:?}"
            );
        }
        // Level 2 activates IEEE NaN rules and exact Int64-vs-Float64 ordering on both paths.
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            let wrapped_gt: Vec<i64> = db
                .query("SELECT k FROM nf WHERE coalesce(a, a) > coalesce(b, b) ORDER BY k")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert_eq!(
                wrapped_gt,
                vec![3],
                "{phase}: level-2 uses IEEE NaN > 1.0"
            );
            let direct_neq: Vec<i64> = db
                .query("SELECT k FROM nf WHERE a != b ORDER BY k")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert_eq!(
                direct_neq,
                vec![1, 2, 3],
                "{phase}: level-2 uses IEEE a != b"
            );
            let int_float_gt: Vec<i64> = db
                .query("SELECT k FROM ifc_gate WHERE iv > fv ORDER BY k")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert_eq!(
                int_float_gt,
                vec![1],
                "{phase}: level-2 uses exact Int64 vs Float64 pushdown"
            );
        }
    }

    // 2. Numeric-only rollup scores apply-level gate (level 1 effective_numeric vs level 2 value_num).
    let t_bool = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: t_bool,
        span_id: SpanId::new_random(),
        name: "root".into(),
        user_id: "u_bool".into(),
        session_id: "s_bool".into(),
        start_ns: now,
        end_ns: now + 1_000,
        ..Span::default()
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sb1".into(),
        trace_id: t_bool,
        span_id: None,
        name: "pass_check".into(),
        value_num: None,
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now,
        version_ns: now,
    })
    .unwrap();

    // 3. Exact distinct rollup counts apply-level gate (level 1 deterministic HLL vs level 2 exact).
    let mut expected_traces_hll = trajectdb::cluster::hll::HllSketch::new();
    let mut expected_convs_hll = trajectdb::cluster::hll::HllSketch::new();
    let mut batch = Vec::with_capacity(3_000);
    for i in 0..3_000u64 {
        let mut tid_bytes = [0u8; 16];
        tid_bytes[0..8].copy_from_slice(&(i + 1).to_be_bytes());
        tid_bytes[8..16].copy_from_slice(&0xA55A_5AA5_1234_5678u64.to_be_bytes());
        let tid = TraceId(tid_bytes);
        let sess = format!("sess-{}", i % 1_500);
        expected_traces_hll.insert_bytes(&tid.0);
        expected_convs_hll.insert_str(&sess);
        batch.push(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: "op".into(),
            user_id: "u_heavy".into(),
            session_id: sess,
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 50,
            ..Span::default()
        });
    }
    let expected_hll_tc = expected_traces_hll.estimate() as i64;
    let expected_hll_cc = expected_convs_hll.estimate() as i64;
    assert_ne!(
        expected_hll_tc, 3_000,
        "fixture must distinguish HLL trace_count from exact 3000"
    );
    assert_ne!(
        expected_hll_cc, 1_500,
        "fixture must distinguish HLL conversation_count from exact 1500"
    );
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    // 4. Merkle step-prefix divergence apply-level gate (level 1 deepest-head vs level 2 step-prefix).
    let tid_ma = TraceId::new_random();
    let tid_mb = TraceId::new_random();
    for (tid, rewrite_step5) in [(tid_ma, false), (tid_mb, true)] {
        let root_sid = SpanId::new_random();
        let mut mspans = vec![Span {
            trace_id: tid,
            span_id: root_sid,
            name: "agent".into(),
            kind: SpanKind::Agent,
            start_ns: now,
            end_ns: now + 10_000,
            ..Span::default()
        }];
        for step in 1..=6u32 {
            let sys = if rewrite_step5 && step >= 5 {
                "You are a terse assistant."
            } else {
                "You are a helpful assistant."
            };
            let mut msgs = vec![ChatMessage::new("system", sys)];
            for turn in 1..=step {
                msgs.push(ChatMessage::new("user", format!("turn {turn}")));
                if turn < step {
                    msgs.push(ChatMessage::new("assistant", format!("reply {turn}")));
                }
            }
            mspans.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                parent_span_id: Some(root_sid),
                name: format!("chat-step-{step}"),
                kind: SpanKind::Llm,
                step_index: step,
                input_messages: msgs,
                start_ns: now + u64::from(step) * 1_000,
                end_ns: now + u64::from(step) * 1_000 + 500,
                ..Span::default()
            });
        }
        db.ingest_spans(mspans).unwrap();
    }
    let merkle_sql = format!(
        "SELECT MERKLE_LCA('{}', '{}'), DIVERGENCE_POINT('{}', '{}'), MERKLE_PREFIX_SHARE('{}', '{}')",
        tid_ma.to_hex(),
        tid_mb.to_hex(),
        tid_ma.to_hex(),
        tid_mb.to_hex(),
        tid_ma.to_hex(),
        tid_mb.to_hex()
    );

    {
        let _lvl1 = ApplyLevelScope::enter(1);
        let r_bool = db
            .query("SELECT avg_score, score_count FROM users WHERE user_id = 'u_bool'")
            .unwrap();
        assert_eq!(r_bool.rows[0][0], JsonValue::Float(1.0), "level-1 keeps effective_numeric");
        assert_eq!(r_bool.rows[0][1], JsonValue::Int(1));

        let r_heavy = db
            .query("SELECT trace_count, conversation_count FROM users WHERE user_id = 'u_heavy'")
            .unwrap();
        assert_eq!(
            r_heavy.rows[0][0].as_i64().unwrap(),
            expected_hll_tc,
            "level-1 must return exact HLL trace_count estimate (distinct from 3000)"
        );
        assert_eq!(
            r_heavy.rows[0][1].as_i64().unwrap(),
            expected_hll_cc,
            "level-1 must return exact HLL conversation_count estimate (distinct from 1500)"
        );

        let r_merkle = db.query(&merkle_sql).unwrap();
        assert_eq!(r_merkle.rows[0][0], JsonValue::Null, "level-1 keeps legacy MERKLE_LCA NULL");
        assert_eq!(r_merkle.rows[0][1], JsonValue::Int(0), "level-1 keeps legacy DIVERGENCE_POINT 0");
        assert_eq!(
            r_merkle.rows[0][2].as_f64().unwrap(),
            0.0,
            "level-1 keeps legacy MERKLE_PREFIX_SHARE 0.0"
        );
    }
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let r_bool = db
            .query("SELECT avg_score, score_count FROM users WHERE user_id = 'u_bool'")
            .unwrap();
        assert_eq!(r_bool.rows[0][0], JsonValue::Null, "level-2 excludes boolean score from avg");
        assert_eq!(r_bool.rows[0][1], JsonValue::Int(0));

        let r_heavy = db
            .query("SELECT trace_count, conversation_count FROM users WHERE user_id = 'u_heavy'")
            .unwrap();
        assert_eq!(r_heavy.rows[0][0], JsonValue::Int(3_000));
        assert_eq!(r_heavy.rows[0][1], JsonValue::Int(1_500));

        let r_merkle = db.query(&merkle_sql).unwrap();
        assert!(
            matches!(r_merkle.rows[0][0], JsonValue::String(_)),
            "level-2 returns shared step-prefix MERKLE_LCA"
        );
        assert_eq!(
            r_merkle.rows[0][1],
            JsonValue::Int(8),
            "level-2 returns step-prefix DIVERGENCE_POINT 8"
        );
        assert!(
            r_merkle.rows[0][2].as_f64().unwrap() > 0.0,
            "level-2 returns positive MERKLE_PREFIX_SHARE"
        );
    }

    // 5. Attribute catalog apply-level gate (level 1 legacy shredded-only / no unscoped LWW /
    //    first-seen types / NULL counting vs level 2 LWW + shared tail + widening + NULL skip).
    let cat_dir = TempDir::new("apply_level_attr_cat");
    let mut cat_cfg = DbConfig::new(&cat_dir.0);
    cat_cfg.max_query_memory_bytes = 64 * 1024;
    let cat_db = TrajectDb::open(cat_cfg).unwrap();
    let tid_c1 = TraceId::new_random();
    let sid_c1 = SpanId::new_random();
    let tid_c2 = TraceId::new_random();
    let sid_c2 = SpanId::new_random();
    let tid_c3 = TraceId::new_random();
    let sid_c3 = SpanId::new_random();
    cat_db
        .ingest_spans(vec![
            Span {
                trace_id: tid_c1,
                span_id: sid_c1,
                name: "s1".into(),
                start_ns: now,
                end_ns: now + 100,
                attributes: BTreeMap::from([
                    ("_version".into(), JsonValue::Int(1)),
                    ("k.gate_mixed".into(), JsonValue::Int(1)),
                    ("k.gate_val".into(), JsonValue::Int(10)),
                ]),
                ..Span::default()
            },
            Span {
                trace_id: tid_c2,
                span_id: sid_c2,
                name: "s2".into(),
                start_ns: now + 100,
                end_ns: now + 200,
                attributes: BTreeMap::from([
                    ("_version".into(), JsonValue::Int(1)),
                    ("k.gate_mixed".into(), JsonValue::String("two".into())),
                    ("k.gate_val".into(), JsonValue::Int(20)),
                ]),
                ..Span::default()
            },
            Span {
                trace_id: tid_c3,
                span_id: sid_c3,
                name: "s3".into(),
                start_ns: now + 200,
                end_ns: now + 300,
                attributes: BTreeMap::from([
                    ("_version".into(), JsonValue::Int(1)),
                    ("k.gate_val".into(), JsonValue::Int(30)),
                ]),
                ..Span::default()
            },
        ])
        .unwrap();
    cat_db.flush().unwrap();
    // LWW update on c1 + delete tombstone on c3 + memtable NULL attribute.
    cat_db
        .ingest_spans(vec![
            Span {
                trace_id: tid_c1,
                span_id: sid_c1,
                name: "s1".into(),
                start_ns: now + 400,
                end_ns: now + 500,
                attributes: BTreeMap::from([
                    ("_version".into(), JsonValue::Int(2)),
                    ("k.gate_mixed".into(), JsonValue::Int(11)),
                    ("k.gate_val".into(), JsonValue::Int(110)),
                    ("k.gate_null".into(), JsonValue::Null),
                ]),
                ..Span::default()
            },
            Span {
                trace_id: tid_c3,
                span_id: sid_c3,
                name: "s3".into(),
                start_ns: now + 500,
                end_ns: now + 600,
                attributes: BTreeMap::from([
                    ("_version".into(), JsonValue::Int(2)),
                    ("is_deleted".into(), JsonValue::Bool(true)),
                ]),
                ..Span::default()
            },
        ])
        .unwrap();

    let read_cat = |level: u32| -> BTreeMap<String, (String, i64)> {
        let _lvl = ApplyLevelScope::enter(level);
        cat_db
            .query_as_role_replicated_apply(
                "SELECT attr_key, value_type, non_null_rows FROM attribute_catalog",
                None,
            )
            .unwrap()
            .rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_string(),
                    (r[1].as_str().unwrap().to_string(), r[2].as_i64().unwrap()),
                )
            })
            .collect()
    };

    let cat_l1 = read_cat(1);
    assert_eq!(
        cat_l1.get("k.gate_val"),
        Some(&("INT64".to_string(), 4)),
        "level-1 keeps legacy un-deduplicated count (3 flushed + 1 memtable): {cat_l1:?}"
    );
    assert!(
        cat_l1.contains_key("is_deleted"),
        "level-1 keeps legacy tombstone attribute visibility: {cat_l1:?}"
    );
    assert!(
        cat_l1.contains_key("k.gate_null"),
        "level-1 keeps legacy memtable NULL counting: {cat_l1:?}"
    );
    assert_eq!(
        cat_l1.get("k.gate_mixed"),
        Some(&("INT64".to_string(), 1)),
        "level-1 omits flushed mixed-type tail key and keeps memtable-only INT64: {cat_l1:?}"
    );

    let cat_l2 = read_cat(2);
    assert_eq!(
        cat_l2.get("k.gate_val"),
        Some(&("INT64".to_string(), 2)),
        "level-2 resolves LWW updates and tombstones (2 live spans): {cat_l2:?}"
    );
    assert!(
        !cat_l2.contains_key("is_deleted"),
        "level-2 excludes delete tombstone attribute: {cat_l2:?}"
    );
    assert!(
        !cat_l2.contains_key("k.gate_null"),
        "level-2 skips NULL attribute values: {cat_l2:?}"
    );
    assert_eq!(
        cat_l2.get("k.gate_mixed"),
        Some(&("STRING".to_string(), 2)),
        "level-2 retains flushed mixed-type tail key widened to STRING: {cat_l2:?}"
    );

    // Level-1 soft-deleted segment scan must still skip NULL attribute values (matching dev).
    let sd_dir = TempDir::new("apply_level_soft_del_null");
    let sd_db = TrajectDb::open(DbConfig::new(&sd_dir.0)).unwrap();
    let tid_sd1 = TraceId::new_random();
    let tid_sd2 = TraceId::new_random();
    sd_db
        .ingest_spans(vec![
            Span {
                trace_id: tid_sd1,
                span_id: SpanId::new_random(),
                name: "keep".into(),
                start_ns: now,
                end_ns: now + 100,
                attributes: BTreeMap::from([
                    ("k.sd_live".into(), JsonValue::Int(1)),
                    ("k.sd_null".into(), JsonValue::Null),
                ]),
                ..Span::default()
            },
            Span {
                trace_id: tid_sd2,
                span_id: SpanId::new_random(),
                name: "drop".into(),
                start_ns: now + 100,
                end_ns: now + 200,
                attributes: BTreeMap::from([("k.sd_drop".into(), JsonValue::Int(2))]),
                ..Span::default()
            },
        ])
        .unwrap();
    sd_db.flush().unwrap();
    sd_db
        .query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            tid_sd2.to_hex()
        ))
        .unwrap();
    let sd_l1: BTreeMap<String, i64> = {
        let _lvl = ApplyLevelScope::enter(1);
        sd_db
            .query_as_role_replicated_apply(
                "SELECT attr_key, non_null_rows FROM attribute_catalog",
                None,
            )
            .unwrap()
            .rows
            .into_iter()
            .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_i64().unwrap()))
            .collect()
    };
    assert_eq!(sd_l1.get("k.sd_live"), Some(&1));
    assert!(
        !sd_l1.contains_key("k.sd_null"),
        "level-1 soft-deleted segment scan must skip NULL attribute values: {sd_l1:?}"
    );

    // Role-scoped attribute_catalog.segment_count must be deterministic (0 in local mode) inside
    // replicated apply at level 2 so replicas never diverge on node-local flush/compaction layout,
    // while direct role-scoped queries still report per-segment counts.
    sd_db.query("CREATE ROLE rls_seg_role").unwrap();
    sd_db.query("GRANT SELECT ON * TO rls_seg_role").unwrap();
    sd_db
        .query("CREATE POLICY pol_seg ON spans FOR rls_seg_role USING (name = 'keep')")
        .unwrap();
    let direct_seg_cnt: BTreeMap<String, i64> = sd_db
        .query_as_role(
            "SELECT attr_key, segment_count FROM attribute_catalog",
            Some("rls_seg_role"),
        )
        .unwrap()
        .rows
        .into_iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_i64().unwrap()))
        .collect();
    assert_eq!(direct_seg_cnt.get("k.sd_live"), Some(&1));
    let repl_seg_cnt: BTreeMap<String, i64> = {
        let _lvl = ApplyLevelScope::enter(2);
        sd_db
            .query_as_role_replicated_apply(
                "SELECT attr_key, segment_count FROM attribute_catalog",
                Some("rls_seg_role"),
            )
            .unwrap()
            .rows
            .into_iter()
            .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_i64().unwrap()))
            .collect()
    };
    assert_eq!(
        repl_seg_cnt.get("k.sd_live"),
        Some(&0),
        "replicated-apply role-scoped attribute_catalog.segment_count must be deterministic (0): {repl_seg_cnt:?}"
    );
}

#[test]
fn attribute_catalog_bounded_lww_and_post_compaction_fast_path() {
    let dir = TempDir::new("attr_cat_bounded");
    let mut cfg = DbConfig::new(&dir.0);
    // Tight 256 KiB budget forces radix partitioning on 3,000 versioned spans
    // (an unpartitioned 144 B/key map would need > 430 KiB and fail with 429).
    cfg.max_query_memory_bytes = 256 * 1024;
    let db = TrajectDb::open(cfg).unwrap();
    let now = 1_750_000_000_000_000_000u64;

    let mut tids = Vec::with_capacity(3_000);
    let mut sids = Vec::with_capacity(3_000);
    let mut batch1 = Vec::with_capacity(3_000);
    for i in 0..3_000u64 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        tids.push(tid);
        sids.push(sid);
        batch1.push(Span {
            trace_id: tid,
            span_id: sid,
            name: "op".into(),
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 50,
            attributes: BTreeMap::from([
                ("project_id".into(), JsonValue::String("P".into())),
                ("_version".into(), JsonValue::Int(1)),
                ("k.int".into(), JsonValue::Int(i as i64)),
            ]),
            ..Span::default()
        });
    }
    db.ingest_spans(batch1).unwrap();
    db.flush().unwrap();

    // Supersede 300 spans and tombstone 100 others.
    let mut batch2 = Vec::with_capacity(400);
    for i in 0..300usize {
        batch2.push(Span {
            trace_id: tids[i],
            span_id: sids[i],
            name: "op".into(),
            start_ns: now + i as u64 * 1_000,
            end_ns: now + i as u64 * 1_000 + 50,
            attributes: BTreeMap::from([
                ("project_id".into(), JsonValue::String("P".into())),
                ("_version".into(), JsonValue::Int(2)),
                ("k.int".into(), JsonValue::Int((i + 10_000) as i64)),
            ]),
            ..Span::default()
        });
    }
    for i in 300..400usize {
        batch2.push(Span {
            trace_id: tids[i],
            span_id: sids[i],
            name: "op".into(),
            start_ns: now + i as u64 * 1_000,
            end_ns: now + i as u64 * 1_000 + 50,
            attributes: BTreeMap::from([
                ("project_id".into(), JsonValue::String("P".into())),
                ("_version".into(), JsonValue::Int(3)),
                ("is_deleted".into(), JsonValue::Bool(true)),
            ]),
            ..Span::default()
        });
    }
    db.ingest_spans(batch2).unwrap();
    db.flush().unwrap();

    // Unscoped admin query must succeed under 256 KiB via radix partitioning and match 2,900 live spans.
    let res = db
        .query("SELECT attr_key, value_type, non_null_rows FROM attribute_catalog ORDER BY attr_key")
        .expect("bounded radix-partitioned attribute_catalog must succeed under 256 KiB budget");
    let map: BTreeMap<String, (String, i64)> = res
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_string(),
                (r[1].as_str().unwrap().to_string(), r[2].as_i64().unwrap()),
            )
        })
        .collect();
    assert_eq!(map.get("k.int"), Some(&("INT64".to_string(), 2_900)));
    assert!(!map.contains_key("is_deleted"), "tombstones must not leak is_deleted key");

    // Compact via OPTIMIZE TABLE spans: in-memory lww_tombstones stays non-empty, but
    // lww_read_dedup_needed clears so unscoped reads return to the O(segments) SA02 fast path.
    db.query("OPTIMIZE TABLE spans").unwrap();
    let res_post = db
        .query("SELECT attr_key, value_type, non_null_rows FROM attribute_catalog ORDER BY attr_key")
        .unwrap();
    let map_post: BTreeMap<String, (String, i64)> = res_post
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_string(),
                (r[1].as_str().unwrap().to_string(), r[2].as_i64().unwrap()),
            )
        })
        .collect();
    assert_eq!(map_post.get("k.int"), Some(&("INT64".to_string(), 2_900)));
    assert!(!map_post.contains_key("is_deleted"));
}

#[test]
fn diff_trajectories_lcs_enforces_query_bounds() {
    // Part 1 (non-vacuous vs base): 2 x 350 spans with empty output_text charge only
    // 700 * 512 B = 358,400 B (~350 KiB) during span loading, which fits under a 512 KiB budget
    // (so base Merkle DIFF TRAJECTORIES succeeds). At HEAD, LCS DP allocates a 351 x 351 table
    // (~962 KiB) in eval::diff::diff_trajectories_with_ctx and must fail with ResourceExhausted.
    let dir = TempDir::new("diff_lcs_bounds");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 512 * 1024;
    let db = TrajectDb::open(cfg).unwrap();
    let now = 1_750_000_000_000_000_000u64;
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    let mut spans = Vec::with_capacity(700);
    for (tid, tag) in [(tid_a, "a"), (tid_b, "b")] {
        for i in 0..350u64 {
            spans.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("step-{tag}-{i}"),
                start_ns: now + i * 1_000,
                end_ns: now + i * 1_000 + 50,
                ..Span::default()
            });
        }
    }
    db.ingest_spans(spans).unwrap();
    let sql = format!(
        "DIFF TRAJECTORIES '{}' VS '{}'",
        tid_a.to_hex(),
        tid_b.to_hex()
    );
    let err = db
        .query(&sql)
        .expect_err("LCS DP matrix reservation must fail under 512 KiB budget");
    assert!(
        matches!(err, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted from LCS DP budget, got {err:?}"
    );

    // Part 2: Linear-memory LCS path (m * n = 250,000 > 200,000) honors cooperative cancellation.
    let spans_a: Vec<Span> = (0..500u64)
        .map(|i| Span {
            trace_id: tid_a,
            span_id: SpanId::new_random(),
            name: format!("sa-{i}"),
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 50,
            ..Span::default()
        })
        .collect();
    let spans_b: Vec<Span> = (0..500u64)
        .map(|i| Span {
            trace_id: tid_b,
            span_id: SpanId::new_random(),
            name: format!("sb-{i}"),
            start_ns: now + i * 1_000,
            end_ns: now + i * 1_000 + 50,
            ..Span::default()
        })
        .collect();
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let cancelled_ctx =
        trajectdb::query::executor::QueryExecutionContext::new(None, 0, Some(cancel));
    let cerr = trajectdb::eval::diff::diff_trajectories_with_ctx(
        tid_a,
        spans_a,
        tid_b,
        spans_b,
        Some(&cancelled_ctx),
    )
    .expect_err("linear-memory LCS must honor cancellation");
    assert!(
        matches!(cerr, DbError::QueryCancelled(_)),
        "expected QueryCancelled, got {cerr:?}"
    );
}

#[test]
fn dictionary_file_source_allowlist_flag_and_security_gates() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let sql_escape_path = |p: &std::path::Path| -> String {
        p.display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('\'', "''")
    };

    // AC1: `trajectdb serve --help` documents `--dictionary-allowed-file-dirs`.
    let help = std::process::Command::new(bin)
        .args(["serve", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success(), "serve --help failed");
    let help_text = format!(
        "{}{}",
        String::from_utf8_lossy(&help.stdout),
        String::from_utf8_lossy(&help.stderr)
    );
    assert!(
        help_text.contains("--dictionary-allowed-file-dirs"),
        "serve --help must list --dictionary-allowed-file-dirs"
    );

    let dir = TempDir::new("dict_file_srv");
    let data_dir = dir.0.join("data");
    let allowed_dir = dir.0.join("allowed");
    let outside_dir = dir.0.join("outside");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let good_file = allowed_dir.join("f.json");
    std::fs::write(
        &good_file,
        "{\"k\":\"k1\",\"v\":1.5}\n{\"k\":\"k2\",\"v\":2.5}\n",
    )
    .unwrap();
    let outside_file = outside_dir.join("out.json");
    std::fs::write(&outside_file, "{\"k\":\"k1\",\"v\":9.9}\n").unwrap();
    let huge_file = allowed_dir.join("huge.json");
    {
        let f = std::fs::File::create(&huge_file).unwrap();
        f.set_len(33 * 1024 * 1024).unwrap();
    }
    #[cfg(unix)]
    let fifo_path = {
        let p = allowed_dir.join("pipe.fifo");
        let st = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .unwrap();
        assert!(st.success(), "mkfifo failed");
        p
    };

    let keys_file = dir.0.join("keys.txt");
    std::fs::write(
        &keys_file,
        "admin:adm_key_dict_file\nwriter:wrt_key_dict_file\n",
    )
    .unwrap();

    // Reserve an ephemeral port.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let bind_addr = format!("127.0.0.1:{port}");

    let child = std::process::Command::new(bin)
        .args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &bind_addr,
            "--api-keys-file",
            keys_file.to_str().unwrap(),
            "--dictionary-allowed-file-dirs",
            allowed_dir.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    struct KillChild(std::process::Child);
    impl Drop for KillChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let srv_guard = KillChild(child);

    // Wait for /healthz.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut s) = TcpStream::connect(&bind_addr) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            if buf.starts_with("HTTP/1.1 200") {
                break;
            }
        }
        assert!(Instant::now() < deadline, "trajectdb serve failed to become healthy");
        std::thread::sleep(Duration::from_millis(100));
    }

    let authed_sql = |key: &str, sql: &str| -> (u16, String) {
        let mut stream = TcpStream::connect(&bind_addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let body = format!(
            "{{\"sql\":{}}}",
            JsonValue::String(sql.to_string())
        );
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {bind_addr}\r\nAuthorization: Bearer {key}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw);
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, resp_body)
    };

    // Grant non-admin writer role SQL write access so the denial specifically tests FILE admin gate.
    let _ = authed_sql("adm_key_dict_file", "CREATE ROLE writer");
    let _ = authed_sql("adm_key_dict_file", "GRANT ALL ON * TO writer");

    // AC2: Admin CREATE DICTIONARY ... SOURCE(FILE(...)) succeeds with 200 and dictGetFloat64 returns 1.5.
    let create_ok = format!(
        "CREATE DICTIONARY df (k String, v Float64 DEFAULT -1) PRIMARY KEY k SOURCE(FILE(PATH '{}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(MIN 1 MAX 2)",
        sql_escape_path(&good_file)
    );
    let (st, body) = authed_sql("adm_key_dict_file", &create_ok);
    assert_eq!(st, 200, "admin FILE dictionary create failed: {body}");
    let (st_get, body_get) = authed_sql("adm_key_dict_file", "SELECT dictGetFloat64('df','v','k1')");
    assert_eq!(st_get, 200, "dictGetFloat64 failed: {body_get}");
    assert!(
        body_get.contains("1.5"),
        "expected dictGetFloat64 to return 1.5, got: {body_get}"
    );

    // AC3a: Non-admin gets 403.
    let create_non_admin = format!(
        "CREATE DICTIONARY df_nonadmin (k String, v Float64 DEFAULT -1) PRIMARY KEY k SOURCE(FILE(PATH '{}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)",
        sql_escape_path(&good_file)
    );
    let (st_na, body_na) = authed_sql("wrt_key_dict_file", &create_non_admin);
    assert_eq!(st_na, 403, "non-admin FILE dictionary must return 403: {body_na}");

    // AC3b: Path outside allowed_file_dirs refused with 403.
    let create_out = format!(
        "CREATE DICTIONARY df_out (k String, v Float64 DEFAULT -1) PRIMARY KEY k SOURCE(FILE(PATH '{}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)",
        sql_escape_path(&outside_file)
    );
    let (st_out, body_out) = authed_sql("adm_key_dict_file", &create_out);
    assert_eq!(st_out, 403, "outside-allowlist FILE dictionary must return 403: {body_out}");

    // AC3c: FIFO refused with 403.
    #[cfg(unix)]
    {
        let create_fifo = format!(
            "CREATE DICTIONARY df_fifo (k String, v Float64 DEFAULT -1) PRIMARY KEY k SOURCE(FILE(PATH '{}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)",
            sql_escape_path(&fifo_path)
        );
        let (st_fifo, body_fifo) = authed_sql("adm_key_dict_file", &create_fifo);
        assert_eq!(st_fifo, 403, "FIFO FILE dictionary must return 403: {body_fifo}");
    }

    // AC3d: File > 32 MiB refused.
    let create_huge = format!(
        "CREATE DICTIONARY df_huge (k String, v Float64 DEFAULT -1) PRIMARY KEY k SOURCE(FILE(PATH '{}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)",
        sql_escape_path(&huge_file)
    );
    let (st_huge, body_huge) = authed_sql("adm_key_dict_file", &create_huge);
    assert!(
        st_huge == 413 || st_huge == 400 || st_huge == 403,
        "oversized (>32 MiB) FILE dictionary must be refused, got {st_huge}: {body_huge}"
    );

    // Stop server and reopen data_dir WITHOUT --dictionary-allowed-file-dirs:
    // both new FILE dictionary creation and reloading a SQL-created FILE dictionary fail closed
    // when the allowlist is unset, while reloading a pre-existing embedded/v1.12.0 FILE dictionary
    // (without `require_file_allowlist`) preserves reload compatibility.
    drop(srv_guard);
    let reopened = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let create_without_flag = format!(
        "CREATE DICTIONARY df_new_unset (k String, v Float64 DEFAULT -1) PRIMARY KEY k SOURCE(FILE(PATH '{}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)",
        sql_escape_path(&good_file)
    );
    let create_err = reopened
        .query(&create_without_flag)
        .expect_err("new CREATE DICTIONARY with FILE source must fail closed when allowlist is unset");
    assert!(
        matches!(create_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied on unset allowlist CREATE, got {create_err:?}"
    );
    let reload_sql_err = reopened
        .query("RELOAD DICTIONARY df")
        .expect_err("SQL-created FILE dictionary reload must fail closed when allowlist is removed");
    assert!(
        matches!(reload_sql_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied on unset allowlist RELOAD of SQL FILE dictionary, got {reload_sql_err:?}"
    );
    reopened
        .dictionaries()
        .create_dictionary(
            trajectdb::storage::dictionaries::DictionaryDef::new(
                "df_embedded_legacy",
                trajectdb::storage::dictionaries::DictionaryLayout::Hashed,
                vec!["k".into()],
                vec![trajectdb::storage::dictionaries::DictionaryAttrDef::new(
                    "v",
                    trajectdb::storage::dictionaries::DictionaryAttrType::Float64,
                    trajectdb::storage::dictionaries::DictValue::from_json(&JsonValue::Float(-1.0)),
                )],
                trajectdb::storage::dictionaries::DictionarySource::JsonFile(good_file.clone()),
                0,
            ),
            false,
        )
        .unwrap();
    reopened
        .query("RELOAD DICTIONARY df_embedded_legacy")
        .expect("reloading pre-existing embedded/v1.12.0 FILE dictionary preserves reload compatibility");
    drop(reopened);

    // Multi-Raft server startup must refuse --dictionary-allowed-file-dirs (standalone-only).
    let mr_dir = dir.0.join("mr_reject");
    std::fs::create_dir_all(&mr_dir).unwrap();
    let mr_out = std::process::Command::new(bin)
        .args([
            "serve",
            "--data",
            mr_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            "127.0.0.1:0",
            "--dictionary-allowed-file-dirs",
            allowed_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !mr_out.status.success(),
        "trajectdb serve must refuse --dictionary-allowed-file-dirs in Multi-Raft mode"
    );
    let mr_stderr = String::from_utf8_lossy(&mr_out.stderr);
    assert!(
        mr_stderr.contains("standalone"),
        "expected standalone-only error message on stderr, got: {mr_stderr}"
    );
}

#[test]
fn dictionary_reload_missing_dropped_renamed_source_table_errors_and_control() {
    let dir = TempDir::new("dict_reload_missing");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

        // 1. Dictionary over a missing table: RELOAD & SYSTEM RELOAD must fail naming the table.
        db.query(
            "CREATE DICTIONARY dnx (k String, v Float64 DEFAULT -1) PRIMARY KEY k \
             SOURCE(CLICKHOUSE(TABLE 'no_such_table')) LAYOUT(HASHED()) LIFETIME(0)",
        )
        .unwrap();
        for stmt in ["RELOAD DICTIONARY dnx", "SYSTEM RELOAD DICTIONARY dnx"] {
            let err = db
                .query(stmt)
                .expect_err(&format!("{stmt} over missing table must fail"));
            assert!(
                matches!(err, DbError::NotFound(ref m) if m.contains("no_such_table")),
                "{stmt}: expected NotFound naming no_such_table, got {err:?}"
            );
        }

        // 2. Source table dropped: RELOAD & SYSTEM RELOAD must fail naming 'dr'.
        db.query("CREATE TABLE dr (k String, v Float64) ENGINE=MergeTree ORDER BY k")
            .unwrap();
        db.query("INSERT INTO dr VALUES ('a', 1.0)").unwrap();
        db.query(
            "CREATE DICTIONARY ddr (k String, v Float64 DEFAULT -1) PRIMARY KEY k \
             SOURCE(CLICKHOUSE(TABLE 'dr')) LAYOUT(HASHED()) LIFETIME(0)",
        )
        .unwrap();
        db.query("DROP TABLE dr").unwrap();
        for stmt in ["RELOAD DICTIONARY ddr", "SYSTEM RELOAD DICTIONARY ddr"] {
            let err = db
                .query(stmt)
                .expect_err(&format!("{stmt} after DROP TABLE must fail"));
            assert!(
                matches!(err, DbError::NotFound(ref m) if m.contains("dr")),
                "{stmt}: expected NotFound naming dr, got {err:?}"
            );
        }

        // Apply-level-1 keeps legacy no-op; level-2 returns error naming 'dr'.
        {
            let _lvl1 = ApplyLevelScope::enter(1);
            assert!(
                db.query("RELOAD DICTIONARY ddr").is_ok(),
                "level-1 apply must preserve legacy missing-source reload no-op"
            );
        }
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            let err = db
                .query("RELOAD DICTIONARY ddr")
                .expect_err("level-2 apply must reject missing-source reload");
            assert!(
                err.to_string().contains("dr"),
                "level-2 error must name missing table: {err}"
            );
        }

        // 3. Source table renamed: RELOAD & SYSTEM RELOAD must fail naming 'rn'.
        db.query("CREATE TABLE rn (k String, v Float64) ENGINE=MergeTree ORDER BY k")
            .unwrap();
        db.query("INSERT INTO rn VALUES ('a', 1.0)").unwrap();
        db.query(
            "CREATE DICTIONARY drn (k String, v Float64 DEFAULT -1) PRIMARY KEY k \
             SOURCE(CLICKHOUSE(TABLE 'rn')) LAYOUT(HASHED()) LIFETIME(0)",
        )
        .unwrap();
        db.query("RENAME TABLE rn TO rn2").unwrap();
        for stmt in ["RELOAD DICTIONARY drn", "SYSTEM RELOAD DICTIONARY drn"] {
            let err = db
                .query(stmt)
                .expect_err(&format!("{stmt} after RENAME TABLE must fail"));
            assert!(
                matches!(err, DbError::NotFound(ref m) if m.contains("rn")),
                "{stmt}: expected NotFound naming rn, got {err:?}"
            );
        }

        // 4. Analytics-DB control and normal reloads still succeed.
        db.query("CREATE DATABASE analytics").unwrap();
        db.query(
            "CREATE TABLE analytics.asrc (k String, v Float64) ENGINE=MergeTree ORDER BY k",
        )
        .unwrap();
        db.query("INSERT INTO analytics.asrc VALUES ('x', 42.0)")
            .unwrap();
        db.query(
            "CREATE DICTIONARY dasrc (k String, v Float64 DEFAULT -1) PRIMARY KEY k \
             SOURCE(CLICKHOUSE(TABLE 'asrc' DB 'analytics')) LAYOUT(HASHED()) LIFETIME(0)",
        )
        .unwrap();
        let rx = db.query("SELECT dictGetFloat64('dasrc', 'v', 'x')").unwrap();
        assert_eq!(rx.rows[0][0], JsonValue::Float(42.0));
        db.query("INSERT INTO analytics.asrc VALUES ('y', 43.0)")
            .unwrap();
        db.query("RELOAD DICTIONARY dasrc").unwrap();
        let ry = db.query("SELECT dictGetFloat64('dasrc', 'v', 'y')").unwrap();
        assert_eq!(ry.rows[0][0], JsonValue::Float(43.0));
        db.query("SYSTEM RELOAD DICTIONARY dasrc").unwrap();
        let ry2 = db.query("SELECT dictGetFloat64('dasrc', 'v', 'y')").unwrap();
        assert_eq!(ry2.rows[0][0], JsonValue::Float(43.0));
    }

    // 5. Persists across restart: missing/dropped/renamed reloads still fail naming the table,
    // and analytics-DB control still reloads cleanly.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        for (stmt, tbl) in [
            ("RELOAD DICTIONARY dnx", "no_such_table"),
            ("SYSTEM RELOAD DICTIONARY ddr", "dr"),
            ("RELOAD DICTIONARY drn", "rn"),
        ] {
            let err = db
                .query(stmt)
                .expect_err(&format!("post-restart {stmt} must fail"));
            assert!(
                matches!(err, DbError::NotFound(ref m) if m.contains(tbl)),
                "post-restart {stmt}: expected NotFound naming {tbl}, got {err:?}"
            );
        }
        db.query("RELOAD DICTIONARY dasrc").unwrap();
        let ry = db.query("SELECT dictGetFloat64('dasrc', 'v', 'y')").unwrap();
        assert_eq!(ry.rows[0][0], JsonValue::Float(43.0));
    }
}
