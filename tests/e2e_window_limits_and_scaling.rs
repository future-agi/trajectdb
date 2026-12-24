use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::query::ast::Statement;
use trajectdb::query::executor::{
    QueryExecutionContext, ShuffleTableMap, execute_select_over_table_rows_with_ctx,
};
use trajectdb::query::parser::parse_query;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra267_{tag}_{}_{id}",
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

fn parse_select(sql: &str) -> trajectdb::query::ast::SelectStmt {
    match parse_query(sql).expect("parse SQL") {
        Statement::Select(s) => s,
        other => panic!("expected Select, got {other:?}"),
    }
}

fn make_ev_table(n: usize) -> ShuffleTableMap {
    let cols = vec!["ts".into(), "grp".into(), "amount".into()];
    let mut rows = Vec::with_capacity(n);
    for i in 1..=n {
        let mut m = BTreeMap::new();
        m.insert("ts".into(), JsonValue::Int(i as i64));
        m.insert("grp".into(), JsonValue::Int(1));
        m.insert("amount".into(), JsonValue::Float((i as f64) * 0.01));
        rows.push(m);
    }
    let mut tables: ShuffleTableMap = HashMap::new();
    tables.insert("ev".into(), (cols, rows));
    tables
}

fn as_f64(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        other => panic!("expected numeric, got {other:?}"),
    }
}

#[test]
fn test_window_cancellation_and_deadline_all_functions() {
    let tables = make_ev_table(10_000);
    let cases = [
        ("running_sum_float", "SELECT ts, SUM(amount) OVER (ORDER BY ts) FROM ev"),
        ("running_avg_float", "SELECT ts, AVG(amount) OVER (ORDER BY ts) FROM ev"),
        ("whole_part_sum_float", "SELECT ts, SUM(amount) OVER (PARTITION BY grp) FROM ev"),
        (
            "range_preceding_count",
            "SELECT ts, COUNT(*) OVER (ORDER BY ts RANGE BETWEEN 100 PRECEDING AND CURRENT ROW) FROM ev",
        ),
        ("row_number", "SELECT ts, ROW_NUMBER() OVER (ORDER BY ts) FROM ev"),
        ("argmax_partition", "SELECT ts, argMax(ts, amount) OVER (PARTITION BY grp) FROM ev"),
        (
            "quantile_exact_weighted",
            "SELECT ts, quantileExactWeighted(0.5)(amount, 1) OVER (PARTITION BY grp) FROM ev",
        ),
    ];

    for (label, sql) in cases {
        let stmt = parse_select(sql);

        let cancel = Arc::new(AtomicBool::new(true));
        let qctx_cancel = QueryExecutionContext::new(None, 256 * 1024 * 1024, Some(cancel));
        let err = execute_select_over_table_rows_with_ctx(
            stmt.clone(),
            &tables,
            Instant::now(),
            Some(&qctx_cancel),
        )
        .expect_err(&format!("{label}: expected cancel error"));
        assert!(
            err.to_string().contains("query cancelled by client request"),
            "{label}: unexpected cancel error: {err}"
        );

        let qctx_dl = QueryExecutionContext::new(Some(0), 256 * 1024 * 1024, None);
        std::thread::sleep(Duration::from_millis(2));
        let err = execute_select_over_table_rows_with_ctx(
            stmt,
            &tables,
            Instant::now(),
            Some(&qctx_dl),
        )
        .expect_err(&format!("{label}: expected deadline error"));
        assert!(
            err.to_string().contains("deadline during execution"),
            "{label}: unexpected deadline error: {err}"
        );
    }
}

#[test]
fn test_window_linear_scaling() {
    let tables_big = make_ev_table(15_000);
    let qctx = QueryExecutionContext::new(Some(5_000), 256 * 1024 * 1024, None);

    let queries = [
        (
            "running_sum_float",
            "SELECT ts, SUM(amount) OVER (ORDER BY ts) FROM ev ORDER BY ts LIMIT 10",
        ),
        (
            "range_preceding_count",
            "SELECT ts, COUNT(*) OVER (ORDER BY ts RANGE BETWEEN 3600 PRECEDING AND CURRENT ROW) FROM ev ORDER BY ts LIMIT 10",
        ),
        (
            "whole_part_sum_float",
            "SELECT ts, SUM(amount) OVER (PARTITION BY grp) FROM ev LIMIT 10",
        ),
        (
            "argmax_partition",
            "SELECT ts, argMax(ts, amount) OVER (PARTITION BY grp) FROM ev LIMIT 10",
        ),
    ];

    for (label, sql) in queries {
        let stmt = parse_select(sql);
        let t0 = Instant::now();
        let res = execute_select_over_table_rows_with_ctx(
            stmt,
            &tables_big,
            Instant::now(),
            Some(&qctx),
        )
        .unwrap_or_else(|e| panic!("{label} failed on 15k rows: {e}"));
        let elapsed = t0.elapsed();
        assert_eq!(res.rows.len(), 10, "{label}: expected 10 rows");
        // With O(n^2) in debug mode, 15,000 rows = 1.125e8 inner steps (> 10s).
        // With O(n) / O(n log n), it completes well under 3s even in unoptimized debug builds!
        assert!(
            elapsed < Duration::from_secs(3),
            "{label} took {elapsed:?} on 15k rows (expected sub-quadratic < 3s)"
        );
    }
}

/// Acceptance 5 control: the running SUM over an integer expression of the Float column
/// (`SUM(toInt64(amount))`) uses prefix sums and completes on 200,000 rows under a deadline,
/// with the exact running total.
#[test]
fn test_int_running_sum_control_completes_on_200k_rows() {
    const N: usize = 200_000;
    let tables = make_ev_table(N);
    // A generous deadline and no memory budget: the control must complete, not race a clock.
    let qctx = QueryExecutionContext::new(Some(120_000), 0, None);
    let stmt = parse_select(
        "SELECT ts, SUM(toInt64(amount)) OVER (ORDER BY ts) AS running FROM ev ORDER BY ts DESC LIMIT 3",
    );
    let res = execute_select_over_table_rows_with_ctx(stmt, &tables, Instant::now(), Some(&qctx))
        .unwrap_or_else(|e| panic!("SUM(toInt64(amount)) OVER (ORDER BY ts) failed on 200k rows: {e}"));
    // make_ev_table stores amount = i * 0.01 and toInt64 truncates, so build the same prefix sums.
    let mut prefix = Vec::with_capacity(N + 1);
    prefix.push(0i64);
    for i in 1..=N {
        let last = *prefix.last().unwrap();
        prefix.push(last + ((i as f64) * 0.01) as i64);
    }
    let got: Vec<(f64, f64)> = res
        .rows
        .iter()
        .map(|row| (as_f64(&row[0]), as_f64(&row[1])))
        .collect();
    let want: Vec<(f64, f64)> = (N - 2..=N)
        .rev()
        .map(|ts| (ts as f64, prefix[ts] as f64))
        .collect();
    assert_eq!(got, want, "last three running totals of SUM(toInt64(amount))");
}

/// Acceptance 5 control: ARRAY JOIN checks the context for every source row and charges every
/// expanded row, so a 100,000-element array on 1,000 rows stops at the query budget within
/// 3 s on a server that also has a 1 s deadline. This shows the harness sees enforcement.
#[test]
fn test_array_join_control_stops_at_the_budget() {
    let dir = TempDirGuard::new("aj_control");
    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(1_000);
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE ev_aj (ts Int64, amount Float64) ENGINE = MergeTree ORDER BY ts")
        .unwrap();
    for chunk in 0..5 {
        let vals: Vec<String> = (0..200)
            .map(|i| {
                let id = chunk * 200 + i + 1;
                format!("({id}, {})", (id as f64) * 0.01)
            })
            .collect();
        db.query(&format!("INSERT INTO ev_aj VALUES {}", vals.join(",")))
            .unwrap();
    }
    let t0 = Instant::now();
    let err = db
        .query("SELECT count() FROM ev_aj ARRAY JOIN range(100000) AS x")
        .expect_err("a 100,000,000-row ARRAY JOIN must stop at the query budget");
    let elapsed = t0.elapsed();
    assert!(
        err.to_string()
            .contains("exceeded max_query_memory_bytes budget"),
        "expected the memory budget error from ARRAY JOIN, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ARRAY JOIN took {elapsed:?} to stop"
    );
}

/// Acceptance 5 control: the same ARRAY JOIN under a 100 ms deadline and a 512 MiB backstop
/// budget stops at the deadline. The loop checks the context per source row and per expanded
/// row, so the error is the in-execution deadline text, not the end-of-statement budget text.
#[test]
fn test_array_join_control_stops_at_the_deadline() {
    let dir = TempDirGuard::new("aj_deadline");
    // Load the table without a deadline, then reopen the same store with the 100 ms deadline.
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = None;
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE ev_aj (ts Int64, amount Float64) ENGINE = MergeTree ORDER BY ts")
            .unwrap();
        for chunk in 0..5 {
            let vals: Vec<String> = (0..200)
                .map(|i| {
                    let id = chunk * 200 + i + 1;
                    format!("({id}, {})", (id as f64) * 0.01)
                })
                .collect();
            db.query(&format!("INSERT INTO ev_aj VALUES {}", vals.join(",")))
                .unwrap();
        }
    }
    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(100);
    cfg.max_query_memory_bytes = 512 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();
    let t0 = Instant::now();
    let err = db
        .query("SELECT count() FROM ev_aj ARRAY JOIN range(100000) AS x")
        .expect_err("a 100,000,000-row ARRAY JOIN must stop at the 100 ms deadline");
    let elapsed = t0.elapsed();
    assert!(
        err.to_string().contains("deadline during execution"),
        "expected the in-execution deadline error from ARRAY JOIN, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ARRAY JOIN took {elapsed:?} to stop"
    );
}

#[test]
fn test_exact_values_and_kill_query() {
    let dir = TempDirGuard::new("exact");
    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = None;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    db.query("CREATE TABLE ev2 (ts Int64, grp Int64, amount Nullable(Float64)) ENGINE = MergeTree ORDER BY ts")
        .unwrap();
    db.query("INSERT INTO ev2 VALUES (1, 1, 1.5), (2, 1, 2.25), (2, 1, NULL), (4, 1, 0.25), (7, 1, 1.0)")
        .unwrap();

    // 1. Running SUM(amount) OVER (ORDER BY ts)
    let r = db
        .query("SELECT SUM(amount) OVER (ORDER BY ts) FROM ev2 ORDER BY ts")
        .unwrap();
    let got: Vec<f64> = r.rows.iter().map(|row| as_f64(&row[0])).collect();
    assert_eq!(got.len(), 5, "running SUM: got {got:?}");
    let exp = [1.5, 3.75, 3.75, 4.0, 5.0];
    for (g, e) in got.iter().zip(exp.iter()) {
        assert!((g - e).abs() < 1e-9, "running SUM: got {got:?}, exp {exp:?}");
    }

    // 2. Running AVG(amount) OVER (ORDER BY ts)
    let r = db
        .query("SELECT AVG(amount) OVER (ORDER BY ts) FROM ev2 ORDER BY ts")
        .unwrap();
    let got: Vec<f64> = r.rows.iter().map(|row| as_f64(&row[0])).collect();
    assert_eq!(got.len(), 5, "running AVG: got {got:?}");
    let exp = [1.5, 1.875, 1.875, 4.0 / 3.0, 1.25];
    for (g, e) in got.iter().zip(exp.iter()) {
        assert!((g - e).abs() < 1e-9, "running AVG: got {got:?}, exp {exp:?}");
    }

    // 3. Whole-partition SUM(amount) OVER (PARTITION BY grp)
    let r = db
        .query("SELECT SUM(amount) OVER (PARTITION BY grp) FROM ev2 ORDER BY ts")
        .unwrap();
    assert_eq!(r.rows.len(), 5, "whole-partition SUM: got {:?}", r.rows);
    for row in &r.rows {
        assert!((as_f64(&row[0]) - 5.0).abs() < 1e-9);
    }

    // 4. COUNT(*) OVER (ORDER BY ts RANGE BETWEEN 2 PRECEDING AND CURRENT ROW)
    let r = db
        .query("SELECT COUNT(*) OVER (ORDER BY ts RANGE BETWEEN 2 PRECEDING AND CURRENT ROW) FROM ev2 ORDER BY ts")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::Int(1)],
            vec![JsonValue::Int(3)],
            vec![JsonValue::Int(3)],
            vec![JsonValue::Int(3)],
            vec![JsonValue::Int(1)],
        ]
    );

    // 5. SUM(amount) OVER (ORDER BY ts RANGE BETWEEN 2 PRECEDING AND CURRENT ROW)
    let r = db
        .query("SELECT SUM(amount) OVER (ORDER BY ts RANGE BETWEEN 2 PRECEDING AND CURRENT ROW) FROM ev2 ORDER BY ts")
        .unwrap();
    let got: Vec<f64> = r.rows.iter().map(|row| as_f64(&row[0])).collect();
    assert_eq!(got.len(), 5, "range SUM: got {got:?}");
    let exp = [1.5, 3.75, 3.75, 2.5, 1.0];
    for (g, e) in got.iter().zip(exp.iter()) {
        assert!((g - e).abs() < 1e-9, "range SUM: got {got:?}, exp {exp:?}");
    }

    // 6. argMax(ts, amount) OVER (PARTITION BY grp)
    let r = db
        .query("SELECT argMax(ts, amount) OVER (PARTITION BY grp) FROM ev2 ORDER BY ts")
        .unwrap();
    assert_eq!(r.rows.len(), 5, "argMax: got {:?}", r.rows);
    for row in &r.rows {
        assert_eq!(row[0], JsonValue::Int(2));
    }

    // 7. End-to-end KILL QUERY on a heavy sliding quantileExactWeighted window query
    db.query("CREATE TABLE ev_kill (ts Int64, amount Float64) ENGINE = MergeTree ORDER BY ts")
        .unwrap();
    for chunk in 0..10 {
        let vals: Vec<String> = (0..300)
            .map(|i| {
                let id = chunk * 300 + i + 1;
                format!("({id}, {})", (id as f64) * 0.1)
            })
            .collect();
        db.query(&format!("INSERT INTO ev_kill VALUES {}", vals.join(",")))
            .unwrap();
    }

    let db_bg = Arc::clone(&db);
    let started = Arc::new(AtomicBool::new(false));
    let started_bg = Arc::clone(&started);
    let handle = std::thread::spawn(move || {
        started_bg.store(true, Ordering::Release);
        db_bg.query(
            "SELECT ts, quantileExactWeighted(0.5)(amount, 1) OVER (ORDER BY ts ROWS BETWEEN 2500 PRECEDING AND CURRENT ROW) FROM ev_kill LIMIT 5",
        )
    });

    while !started.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut killed: Option<(String, Instant)> = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let pl = db.query("SHOW PROCESSLIST").unwrap();
        for row in &pl.rows {
            if let (Some(JsonValue::String(qid)), Some(JsonValue::String(qsql))) =
                (row.first(), row.get(2))
                && qsql.contains("quantileExactWeighted")
            {
                let kill_at = Instant::now();
                db.query(&format!("KILL QUERY '{qid}'")).unwrap();
                killed = Some((qid.clone(), kill_at));
                break;
            }
        }
        if killed.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (qid, kill_at) = killed.expect("failed to find running window query in SHOW PROCESSLIST");

    // The client gets the cancellation error within 2 s of the KILL.
    let kill_res = handle.join().expect("window worker panicked");
    let returned_after = kill_at.elapsed();
    let kill_err = kill_res.expect_err("window query must abort after KILL QUERY");
    assert!(
        kill_err
            .to_string()
            .contains("query cancelled by client request"),
        "expected cancellation error after KILL QUERY, got: {kill_err}"
    );
    assert!(
        returned_after < Duration::from_secs(2),
        "window query returned {returned_after:?} after KILL QUERY"
    );

    // The id leaves SHOW PROCESSLIST within 2 s of the KILL.
    let gone = loop {
        let pl = db.query("SHOW PROCESSLIST").unwrap();
        if !pl
            .rows
            .iter()
            .any(|row| matches!(row.first(), Some(JsonValue::String(id)) if *id == qid))
        {
            break true;
        }
        if kill_at.elapsed() >= Duration::from_secs(2) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        gone,
        "query {qid} still listed in SHOW PROCESSLIST 2 s after KILL QUERY"
    );
}

fn make_sort_key_table(keys: Vec<JsonValue>) -> ShuffleTableMap {
    let cols = vec!["sort_key".to_string()];
    let rows: Vec<BTreeMap<String, JsonValue>> = keys
        .into_iter()
        .map(|k| {
            let mut m = BTreeMap::new();
            m.insert("sort_key".to_string(), k);
            m
        })
        .collect();
    let mut tables: ShuffleTableMap = HashMap::new();
    tables.insert("rk".into(), (cols, rows));
    tables
}

/// Run `SELECT sort_key, COUNT(*) OVER (...) ...` and map each key to its frame size. Peers
/// share one frame, so every row with the same key must report the same count.
fn window_counts_by_key(tables: &ShuffleTableMap, sql: &str) -> BTreeMap<String, i64> {
    let res = execute_select_over_table_rows_with_ctx(parse_select(sql), tables, Instant::now(), None)
        .unwrap_or_else(|e| panic!("`{sql}` failed: {e}"));
    let mut out = BTreeMap::new();
    for row in &res.rows {
        let key = match &row[0] {
            JsonValue::Null => "NULL".to_string(),
            JsonValue::Int(i) => i.to_string(),
            JsonValue::String(s) => s.clone(),
            other => panic!("`{sql}`: unexpected key {other:?}"),
        };
        let count = match &row[1] {
            JsonValue::Int(c) => *c,
            other => panic!("`{sql}`: expected an Int count, got {other:?}"),
        };
        if let Some(prev) = out.insert(key.clone(), count) {
            assert_eq!(prev, count, "`{sql}`: peers with key {key} got different frames");
        }
    }
    out
}

fn expected_counts(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
    pairs.iter().map(|(k, c)| ((*k).to_string(), *c)).collect()
}

#[test]
fn test_range_offset_string_keys_match_full_scan() {
    // String keys sort as text ('1' < '10' < '11' < '2' < '9') while RANGE bounds are numeric,
    // so the matching keys are not one contiguous run. Frames must equal the per-key full scan:
    // from the first key in [v - 2, v] to the last one, in sort order.
    let tables = make_sort_key_table(
        ["1", "2", "9", "10", "11"]
            .iter()
            .map(|s| JsonValue::String((*s).to_string()))
            .collect(),
    );
    let got = window_counts_by_key(
        &tables,
        "SELECT sort_key, COUNT(*) OVER (ORDER BY sort_key RANGE BETWEEN 2 PRECEDING AND CURRENT ROW) AS c FROM rk",
    );
    assert_eq!(
        got,
        expected_counts(&[("1", 1), ("10", 4), ("11", 4), ("2", 4), ("9", 1)])
    );

    // Leading NULL keys plus text-ordered string keys with an UNBOUNDED PRECEDING start.
    let mut keys = vec![JsonValue::Null];
    keys.extend(["1", "10", "2"].iter().map(|s| JsonValue::String((*s).to_string())));
    let tables = make_sort_key_table(keys);
    let got = window_counts_by_key(
        &tables,
        "SELECT sort_key, COUNT(*) OVER (ORDER BY sort_key RANGE BETWEEN UNBOUNDED PRECEDING AND 1 FOLLOWING) AS c FROM rk",
    );
    assert_eq!(
        got,
        expected_counts(&[("NULL", 1), ("1", 4), ("10", 4), ("2", 4)])
    );

    // Control: equal-width numeric strings sort the same as text and as numbers.
    let tables = make_sort_key_table(
        ["10", "11", "13", "20"]
            .iter()
            .map(|s| JsonValue::String((*s).to_string()))
            .collect(),
    );
    let got = window_counts_by_key(
        &tables,
        "SELECT sort_key, COUNT(*) OVER (ORDER BY sort_key RANGE BETWEEN 2 PRECEDING AND CURRENT ROW) AS c FROM rk",
    );
    assert_eq!(
        got,
        expected_counts(&[("10", 1), ("11", 2), ("13", 2), ("20", 1)])
    );
}

#[test]
fn test_range_offset_desc_and_null_keys() {
    // DESC numeric keys with duplicates: "n PRECEDING" reaches larger keys.
    let tables = make_sort_key_table([1, 2, 2, 4, 7].iter().map(|&k| JsonValue::Int(k)).collect());
    for (frame, want) in [
        (
            "2 PRECEDING AND CURRENT ROW",
            [("1", 3), ("2", 3), ("4", 1), ("7", 1)],
        ),
        (
            "CURRENT ROW AND 2 FOLLOWING",
            [("1", 1), ("2", 3), ("4", 3), ("7", 1)],
        ),
        (
            "1 PRECEDING AND 1 FOLLOWING",
            [("1", 3), ("2", 3), ("4", 1), ("7", 1)],
        ),
    ] {
        let sql = format!(
            "SELECT sort_key, COUNT(*) OVER (ORDER BY sort_key DESC RANGE BETWEEN {frame}) AS c FROM rk"
        );
        assert_eq!(window_counts_by_key(&tables, &sql), expected_counts(&want), "{sql}");
    }

    // NULL keys: a NULL row's frame holds its NULL peers (widened by an UNBOUNDED side); a
    // non-NULL row's frame holds NULLs only on an UNBOUNDED side.
    let mut keys = vec![JsonValue::Null, JsonValue::Null];
    keys.extend([1, 2, 4].iter().map(|&k| JsonValue::Int(k)));
    let tables = make_sort_key_table(keys);
    for (order, frame, want) in [
        (
            "sort_key",
            "2 PRECEDING AND CURRENT ROW",
            [("NULL", 2), ("1", 1), ("2", 2), ("4", 2)],
        ),
        (
            "sort_key",
            "UNBOUNDED PRECEDING AND 1 FOLLOWING",
            [("NULL", 2), ("1", 4), ("2", 4), ("4", 5)],
        ),
        (
            "sort_key DESC",
            "1 PRECEDING AND UNBOUNDED FOLLOWING",
            [("NULL", 2), ("1", 4), ("2", 4), ("4", 5)],
        ),
        (
            "sort_key DESC NULLS FIRST",
            "UNBOUNDED PRECEDING AND 1 FOLLOWING",
            [("NULL", 2), ("1", 5), ("2", 5), ("4", 3)],
        ),
    ] {
        let sql = format!(
            "SELECT sort_key, COUNT(*) OVER (ORDER BY {order} RANGE BETWEEN {frame}) AS c FROM rk"
        );
        assert_eq!(window_counts_by_key(&tables, &sql), expected_counts(&want), "{sql}");
    }
}

#[test]
fn test_range_offset_numeric_keys_match_brute_force() {
    // 300 Int keys in 0..61 with duplicates; COUNT(*) must equal the number of keys in range.
    let keys: Vec<i64> = (0..300i64).map(|i| (i * 37) % 61).collect();
    let tables = make_sort_key_table(keys.iter().map(|&k| JsonValue::Int(k)).collect());
    // (frame, ASC lower offset, ASC upper offset); `None` is unbounded. DESC mirrors the range.
    let frames: [(&str, Option<i64>, Option<i64>); 5] = [
        ("2 PRECEDING AND CURRENT ROW", Some(-2), Some(0)),
        ("CURRENT ROW AND 3 FOLLOWING", Some(0), Some(3)),
        ("5 PRECEDING AND 5 FOLLOWING", Some(-5), Some(5)),
        ("1 FOLLOWING AND 4 FOLLOWING", Some(1), Some(4)),
        ("UNBOUNDED PRECEDING AND 2 FOLLOWING", None, Some(2)),
    ];
    for (frame, lo_off, hi_off) in frames {
        for desc in [false, true] {
            let dir = if desc { " DESC" } else { "" };
            let sql = format!(
                "SELECT sort_key, COUNT(*) OVER (ORDER BY sort_key{dir} RANGE BETWEEN {frame}) AS c FROM rk"
            );
            let got = window_counts_by_key(&tables, &sql);
            for &v in &keys {
                let (lo, hi) = if desc {
                    (hi_off.map(|o| v - o), lo_off.map(|o| v - o))
                } else {
                    (lo_off.map(|o| v + o), hi_off.map(|o| v + o))
                };
                let want = keys
                    .iter()
                    .filter(|&&x| lo.is_none_or(|l| x >= l) && hi.is_none_or(|h| x <= h))
                    .count() as i64;
                assert_eq!(got.get(&v.to_string()).copied(), Some(want), "{sql}: key {v}");
            }
        }
    }
}
