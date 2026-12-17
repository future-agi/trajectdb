use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::cluster::shuffle::{ShuffleJoinConfig, execute_multiway_shuffle_select};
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
            "trajectdb_tra217_{tag}_{}_{id}",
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

fn make_int_rows(n: usize, key_mod: i64) -> (Vec<String>, Vec<BTreeMap<String, JsonValue>>) {
    let cols = vec!["id".into(), "k".into(), "v".into(), "ts".into()];
    let mut rows = Vec::with_capacity(n);
    for i in 0..n {
        let mut m = BTreeMap::new();
        let key = (i as i64) % key_mod;
        m.insert("id".into(), JsonValue::Int(key));
        m.insert("k".into(), JsonValue::String(format!("k{key}")));
        m.insert("v".into(), JsonValue::Int(i as i64));
        m.insert("ts".into(), JsonValue::Int((i as i64) * 10));
        rows.push(m);
    }
    (cols, rows)
}

type Table = (Vec<String>, Vec<BTreeMap<String, JsonValue>>);

fn build_tables(l_n: usize, r_n: usize, key_mod: i64) -> ShuffleTableMap {
    tables_of(make_int_rows(l_n, key_mod), make_int_rows(r_n, key_mod))
}

fn tables_of(l: Table, r: Table) -> ShuffleTableMap {
    let mut tables: ShuffleTableMap = HashMap::new();
    tables.insert("l".into(), l);
    tables.insert("r".into(), r);
    tables
}

fn int_col(t: &Table, c: &str) -> Vec<i64> {
    t.1.iter()
        .map(|r| r[c].as_i64().expect("int column"))
        .collect()
}

fn str_col(t: &Table, c: &str) -> Vec<String> {
    t.1.iter()
        .map(|r| r[c].as_str().expect("string column").to_string())
        .collect()
}

fn key_counts<K: std::hash::Hash + Eq + Clone>(keys: &[K]) -> HashMap<K, usize> {
    let mut m = HashMap::new();
    for k in keys {
        *m.entry(k.clone()).or_insert(0usize) += 1;
    }
    m
}

/// Number of (left, right) pairs with equal keys.
fn equi_pairs<K: std::hash::Hash + Eq + Clone>(l: &[K], r: &[K]) -> usize {
    let rc = key_counts(r);
    l.iter().map(|k| rc.get(k).copied().unwrap_or(0)).sum()
}

/// Rows of `a` whose key does not occur in `b`.
fn unmatched<K: std::hash::Hash + Eq + Clone>(a: &[K], b: &[K]) -> usize {
    let bc = key_counts(b);
    a.iter().filter(|k| !bc.contains_key(*k)).count()
}

/// One `execute_join` case. `rows` is the exact output of an unlimited run (from a test-side
/// oracle); `work` is the left rows or pairs the join walks, at least 10,000.
struct JoinCase<'a> {
    label: &'a str,
    sql: &'a str,
    tables: &'a ShuffleTableMap,
    strategy: &'a str,
    rows: usize,
    work: usize,
}

fn assert_join_case(c: &JoinCase<'_>) {
    assert!(
        c.work >= 10_000,
        "{}: a case must walk at least 10,000 left rows or pairs",
        c.label
    );
    let stmt = parse_select(c.sql);

    // Unlimited run: the exact rows, the strategy taken, and the interval checks the join made
    // past its entry check. Every in-loop check reads the same cancel flag and deadline as the
    // entry check, at least once per 1,024 rows or pairs walked.
    let qctx = QueryExecutionContext::new(None, 1 << 30, None);
    let res =
        execute_select_over_table_rows_with_ctx(stmt.clone(), c.tables, Instant::now(), Some(&qctx))
            .unwrap_or_else(|e| panic!("{}: unlimited run failed: {e}", c.label));
    assert_eq!(res.rows.len(), c.rows, "{}: output rows", c.label);
    assert_eq!(
        qctx.exec_stats.join_strategies(),
        vec![c.strategy],
        "{}: join strategy",
        c.label
    );
    let checks = qctx.exec_stats.join_checks();
    let min_checks = 1 + (c.work / 1024) as u64;
    assert!(
        checks >= min_checks,
        "{}: execute_join made {checks} checks; walking {} rows or pairs needs at least {min_checks}",
        c.label,
        c.work
    );

    // (a) Cancel flag already set: the entry check stops the join before any strategy runs.
    let cancel = Arc::new(AtomicBool::new(true));
    let qctx_cancel = QueryExecutionContext::new(None, 256 * 1024 * 1024, Some(cancel));
    let err = execute_select_over_table_rows_with_ctx(
        stmt.clone(),
        c.tables,
        Instant::now(),
        Some(&qctx_cancel),
    )
    .expect_err(&format!("{}: expected cancel error", c.label));
    assert!(
        err.to_string().contains("query cancelled by client request"),
        "{}: unexpected cancel error: {err}",
        c.label
    );
    assert!(qctx_cancel.exec_stats.join_strategies().is_empty());

    // (b) Deadline already passed: also stopped by the entry check.
    let qctx_dl = QueryExecutionContext::new(Some(0), 256 * 1024 * 1024, None);
    std::thread::sleep(Duration::from_millis(2));
    let err = execute_select_over_table_rows_with_ctx(
        stmt.clone(),
        c.tables,
        Instant::now(),
        Some(&qctx_dl),
    )
    .expect_err(&format!("{}: expected deadline error", c.label));
    assert!(
        err.to_string().contains("deadline during execution"),
        "{}: unexpected deadline error: {err}",
        c.label
    );
    assert!(qctx_dl.exec_stats.join_strategies().is_empty());

    // (c) Memory budget well below the output size: fails inside the chosen strategy.
    let qctx_mem = QueryExecutionContext::new(None, 4 * 1024, None);
    let err = execute_select_over_table_rows_with_ctx(
        stmt,
        c.tables,
        Instant::now(),
        Some(&qctx_mem),
    )
    .expect_err(&format!("{}: expected memory budget error", c.label));
    assert!(
        err.to_string().contains("exceeded max_query_memory_bytes budget"),
        "{}: unexpected memory budget error: {err}",
        c.label
    );
    assert_eq!(
        qctx_mem.exec_stats.join_strategies(),
        vec![c.strategy],
        "{}: the budget error must come from inside the join",
        c.label
    );
}

#[test]
fn test_tra217_execute_join_all_strategies_honor_limits() {
    // 1. Nested loop (range join): 200 x 100 = 20,000 pairs tried.
    let (l, r) = (make_int_rows(200, 50), make_int_rows(100, 50));
    let (lv, rv) = (int_col(&l, "v"), int_col(&r, "v"));
    let range_rows: usize = lv.iter().map(|a| rv.iter().filter(|&b| a < b).count()).sum();
    let nl_tables = tables_of(l, r);
    assert_join_case(&JoinCase {
        label: "nested_loop",
        sql: "SELECT l.id, r.id FROM l JOIN r ON l.v < r.v",
        tables: &nl_tables,
        strategy: "nested_loop",
        rows: range_rows,
        work: 200 * 100,
    });

    // 2. CROSS JOIN: 20,000 pairs.
    assert_join_case(&JoinCase {
        label: "cross_join",
        sql: "SELECT l.id, r.id FROM l CROSS JOIN r",
        tables: &nl_tables,
        strategy: "nested_loop",
        rows: 200 * 100,
        work: 200 * 100,
    });

    // 3. Morsel hash join: Inner, left >= 4,096 rows, right >= 1,024 rows, no residual.
    //    10,000 x 1,100 rows over 1,000 keys: 11,000 pairs.
    let morsel_tables = build_tables(10_000, 1_100, 1_000);
    let morsel_pairs = equi_pairs(
        &int_col(&morsel_tables["l"], "id"),
        &int_col(&morsel_tables["r"], "id"),
    );
    assert_join_case(&JoinCase {
        label: "morsel_hash",
        sql: "SELECT l.id, r.id FROM l INNER JOIN r ON l.id = r.id",
        tables: &morsel_tables,
        strategy: "morsel_hash",
        rows: morsel_pairs,
        work: morsel_pairs,
    });

    // 4. Single-int-key hash join: RIGHT JOIN on Int64, 20,000 pairs plus 200 unmatched right
    //    rows (keys 200..219 exist only on the right).
    let (l, r) = (make_int_rows(2_000, 200), make_int_rows(2_200, 220));
    let (lk, rk) = (int_col(&l, "id"), int_col(&r, "id"));
    let right_pairs = equi_pairs(&lk, &rk);
    let right_tables = tables_of(l, r);
    assert_join_case(&JoinCase {
        label: "single_int_hash_right",
        sql: "SELECT l.id, r.id FROM l RIGHT JOIN r ON l.id = r.id",
        tables: &right_tables,
        strategy: "int_hash",
        rows: right_pairs + unmatched(&rk, &lk),
        work: right_pairs,
    });

    // 5. General hash join: String key plus a cross-side residual, 20,000 key pairs tried.
    let (l, r) = (make_int_rows(2_000, 200), make_int_rows(2_000, 200));
    let mut r_vals: HashMap<String, Vec<i64>> = HashMap::new();
    for (k, v) in str_col(&r, "k").into_iter().zip(int_col(&r, "v")) {
        r_vals.entry(k).or_default().push(v);
    }
    let general_rows: usize = str_col(&l, "k")
        .iter()
        .zip(int_col(&l, "v"))
        .map(|(k, lv)| r_vals.get(k).map_or(0, |vs| vs.iter().filter(|&&rv| lv <= rv).count()))
        .sum();
    let general_pairs = equi_pairs(&str_col(&l, "k"), &str_col(&r, "k"));
    let general_tables = tables_of(l, r);
    assert_join_case(&JoinCase {
        label: "general_hash_residual",
        sql: "SELECT l.k, r.v FROM l INNER JOIN r ON l.k = r.k AND l.v <= r.v",
        tables: &general_tables,
        strategy: "general_hash",
        rows: general_rows,
        work: general_pairs,
    });

    // 6-8. LEFT SEMI, LEFT ANTI and FULL OUTER on a String key: 10,000 left rows, half of them
    //      matched once, plus 100 right rows that match nothing.
    let l = make_int_rows(10_000, 2_000);
    let mut r = make_int_rows(1_000, 1_000);
    for i in 0..100 {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::Int(i + 50_000));
        m.insert("k".into(), JsonValue::String(format!("other{i}")));
        m.insert("v".into(), JsonValue::Int(i));
        m.insert("ts".into(), JsonValue::Int(i));
        r.1.push(m);
    }
    let (lk, rk) = (str_col(&l, "k"), str_col(&r, "k"));
    let left_unmatched = unmatched(&lk, &rk);
    let outer_rows = equi_pairs(&lk, &rk) + left_unmatched + unmatched(&rk, &lk);
    let outer_tables = tables_of(l, r);
    assert_join_case(&JoinCase {
        label: "left_semi",
        sql: "SELECT l.id FROM l LEFT SEMI JOIN r ON l.k = r.k",
        tables: &outer_tables,
        strategy: "general_hash",
        rows: lk.len() - left_unmatched,
        work: lk.len(),
    });
    assert_join_case(&JoinCase {
        label: "left_anti",
        sql: "SELECT l.id FROM l LEFT ANTI JOIN r ON l.k = r.k",
        tables: &outer_tables,
        strategy: "general_hash",
        rows: left_unmatched,
        work: lk.len(),
    });
    assert_join_case(&JoinCase {
        label: "full_outer",
        sql: "SELECT l.k, r.k FROM l FULL OUTER JOIN r ON l.k = r.k",
        tables: &outer_tables,
        strategy: "general_hash",
        rows: outer_rows,
        work: lk.len(),
    });

    // 9. ASOF JOIN: 10,000 left rows; a left row matches when its key has a right row with
    //    ts <= its own ts.
    let (l, r) = (make_int_rows(10_000, 200), make_int_rows(2_000, 200));
    let mut first_ts: HashMap<String, i64> = HashMap::new();
    for (k, ts) in str_col(&r, "k").into_iter().zip(int_col(&r, "ts")) {
        let e = first_ts.entry(k).or_insert(ts);
        *e = (*e).min(ts);
    }
    let asof_rows = str_col(&l, "k")
        .iter()
        .zip(int_col(&l, "ts"))
        .filter(|(k, ts)| first_ts.get(*k).is_some_and(|&m| m <= *ts))
        .count();
    let asof_tables = tables_of(l, r);
    assert_join_case(&JoinCase {
        label: "asof_join",
        sql: "SELECT l.k, r.ts FROM l ASOF JOIN r ON l.k = r.k AND l.ts >= r.ts",
        tables: &asof_tables,
        strategy: "asof",
        rows: asof_rows,
        work: 10_000,
    });
}

#[test]
fn test_tra217_coordinator_shuffle_join_honors_limits() {
    let tables = build_tables(1_500, 1_500, 500);
    let cfg = ShuffleJoinConfig::default();

    for (label, sql) in [
        (
            "shuffle_hash",
            "SELECT l.k, r.v FROM l INNER JOIN r ON l.k = r.k",
        ),
        (
            "shuffle_nested_loop",
            "SELECT l.id, r.id FROM l JOIN r ON l.v < r.v",
        ),
    ] {
        let stmt = parse_select(sql);

        let cancel = Arc::new(AtomicBool::new(true));
        let qctx_cancel = QueryExecutionContext::new(None, 256 * 1024 * 1024, Some(cancel));
        let (_, msg) = execute_multiway_shuffle_select(
            &stmt,
            &tables,
            &cfg,
            Instant::now(),
            Some(&qctx_cancel),
        )
        .expect_err(&format!("{label}: expected cancel error"));
        assert!(
            msg.contains("query cancelled by client request"),
            "{label}: unexpected cancel error: {msg}"
        );

        let qctx_dl = QueryExecutionContext::new(Some(0), 256 * 1024 * 1024, None);
        std::thread::sleep(Duration::from_millis(2));
        let (_, msg) =
            execute_multiway_shuffle_select(&stmt, &tables, &cfg, Instant::now(), Some(&qctx_dl))
                .expect_err(&format!("{label}: expected deadline error"));
        assert!(
            msg.contains("deadline during execution"),
            "{label}: unexpected deadline error: {msg}"
        );

        let qctx_mem = QueryExecutionContext::new(None, 4 * 1024, None);
        let (_, msg) =
            execute_multiway_shuffle_select(&stmt, &tables, &cfg, Instant::now(), Some(&qctx_mem))
                .expect_err(&format!("{label}: expected memory budget error"));
        assert!(
            msg.contains("exceeded max_query_memory_bytes budget"),
            "{label}: unexpected memory budget error: {msg}"
        );
    }
}

#[test]
fn test_tra217_e2e_deadline_kill_and_memory_budget() {
    let dir = TempDirGuard::new("dl");
    {
        let mut seed_cfg = DbConfig::new(dir.path());
        seed_cfg.max_query_ms = None;
        let seed_db = TrajectDb::open(seed_cfg).unwrap();
        seed_db
            .query("CREATE TABLE lhs (id Int64, grp Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        seed_db
            .query("CREATE TABLE rhs (id Int64, grp Int64, start_ts Int64, end_ts Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();

        // Seed 2,000 lhs rows and 1,000 rhs rows -> 2M pairs in a range join
        let mut vals = Vec::with_capacity(200);
        for chunk in 0..10 {
            vals.clear();
            for i in 0..200 {
                let id = chunk * 200 + i;
                vals.push(format!("({id}, {}, {id})", id % 20));
            }
            seed_db
                .query(&format!("INSERT INTO lhs VALUES {}", vals.join(",")))
                .unwrap();
        }
        for chunk in 0..5 {
            vals.clear();
            for i in 0..200 {
                let id = chunk * 200 + i;
                vals.push(format!("({id}, {}, 0, 100000)", id % 20));
            }
            seed_db
                .query(&format!("INSERT INTO rhs VALUES {}", vals.join(",")))
                .unwrap();
        }
    }

    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = Some(250);
    // The 2,000,000-row range-join output is charged 400 B/row by estimate_rowmap_bytes
    // (800,000,000 B total), so a 1 GiB budget cannot trip before the 250 ms deadline.
    // The memory budget is covered on its own by step 3 (2 MiB DB).
    cfg.max_query_memory_bytes = 1024 * 1024 * 1024;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    // 1. Deadline enforcement on range join
    let t0 = Instant::now();
    let err = db
        .query("SELECT l.id, r.id FROM lhs l JOIN rhs r ON l.ts >= r.start_ts AND l.ts < r.end_ts")
        .expect_err("range join must abort at max_query_ms deadline");
    let elapsed = t0.elapsed();
    assert!(
        err.to_string().contains("deadline during execution"),
        "expected mid-execution deadline error, got: {err}"
    );
    assert!(
        elapsed >= Duration::from_millis(250),
        "deadline error before max_query_ms elapsed: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "range join took too long before aborting: {elapsed:?}"
    );

    // 2. Positive controls: small range, equi and ASOF joins succeed under both limits with
    //    exactly the expected rows.
    let ok = db
        .query("SELECT COUNT(*) FROM (SELECT * FROM lhs LIMIT 10) l JOIN (SELECT * FROM rhs LIMIT 5) r ON l.ts >= r.start_ts AND l.ts < r.end_ts")
        .expect("small range join must succeed");
    assert_eq!(ok.rows, vec![vec![JsonValue::Int(50)]]);
    // lhs ids 0..50 (grp = id % 20, ts = id) against rhs ids 0..5 (grp = id, start_ts = 0): each
    // lhs row with grp < 5 matches exactly one rhs row, the one whose id is its grp.
    let small_expected: Vec<Vec<JsonValue>> = (0..50i64)
        .filter(|id| id % 20 < 5)
        .map(|id| vec![JsonValue::Int(id), JsonValue::Int(id % 20)])
        .collect();
    let eq = db
        .query("SELECT l.id, r.id FROM (SELECT * FROM lhs WHERE id < 50) l JOIN (SELECT * FROM rhs WHERE id < 5) r ON l.grp = r.grp ORDER BY l.id")
        .expect("small equi-join must succeed");
    assert_eq!(eq.rows, small_expected, "small equi-join rows");
    let asof = db
        .query("SELECT l.id, r.id FROM (SELECT * FROM lhs WHERE id < 50) l ASOF JOIN (SELECT * FROM rhs WHERE id < 5) r ON l.grp = r.grp AND l.ts >= r.start_ts ORDER BY l.id")
        .expect("small ASOF join must succeed");
    assert_eq!(asof.rows, small_expected, "small ASOF join rows");

    // 3. Memory budget enforcement on fan-out equi-join
    let dir_mem = TempDirGuard::new("mem");
    let mut cfg_mem = DbConfig::new(dir_mem.path());
    cfg_mem.max_query_ms = Some(30_000);
    cfg_mem.max_query_memory_bytes = 2 * 1024 * 1024; // 2 MiB
    let db_mem = TrajectDb::open(cfg_mem).unwrap();
    db_mem
        .query("CREATE TABLE a (k Int64, pad String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db_mem
        .query("CREATE TABLE b (k Int64, pad String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    let pad = "x".repeat(64);
    for chunk in 0..5 {
        let mut v = Vec::with_capacity(200);
        for i in 0..200 {
            let k = (chunk * 200 + i) % 10;
            v.push(format!("({k}, '{pad}')"));
        }
        db_mem
            .query(&format!("INSERT INTO a VALUES {}", v.join(",")))
            .unwrap();
        db_mem
            .query(&format!("INSERT INTO b VALUES {}", v.join(",")))
            .unwrap();
    }
    // 1000 x 1000 / 10 = 100,000 merged rows (~30+ MiB) vs 2 MiB budget
    let mem_err = db_mem
        .query("SELECT a.k, b.pad FROM a JOIN b ON a.k = b.k")
        .expect_err("fan-out equi-join must fail memory budget");
    assert!(
        mem_err
            .to_string()
            .contains("exceeded max_query_memory_bytes budget"),
        "expected memory budget error, got: {mem_err}"
    );
    // Control: ARRAY JOIN already checks the context per row and charges every expanded row, so
    // a 100,000-element array on 1,000 rows stops at the 2 MiB budget well inside 3 s.
    let t_aj = Instant::now();
    let aj_err = db_mem
        .query("SELECT count() FROM a ARRAY JOIN range(100000) AS x")
        .expect_err("large ARRAY JOIN must stop at the memory budget");
    let aj_elapsed = t_aj.elapsed();
    assert!(
        aj_err
            .to_string()
            .contains("exceeded max_query_memory_bytes budget"),
        "expected memory budget error from ARRAY JOIN, got: {aj_err}"
    );
    assert!(
        aj_elapsed < Duration::from_secs(3),
        "ARRAY JOIN took {aj_elapsed:?} to stop"
    );

    // 4. KILL QUERY cancellation on a range join with no deadline. No pair matches, so the join
    //    tries 4,000 x 1,000 pairs without charging any output row and only the KILL can stop
    //    it. An all-match join is charged about 400 B per output row, so under this 256 MiB
    //    budget its budget error could end it before the KILL; whether that caused the earlier
    //    hosted failure of this test is not known.
    let dir_kill = TempDirGuard::new("kill");
    let mut cfg_kill = DbConfig::new(dir_kill.path());
    cfg_kill.max_query_ms = None;
    cfg_kill.max_query_memory_bytes = 256 * 1024 * 1024;
    let db_kill = Arc::new(TrajectDb::open(cfg_kill).unwrap());
    db_kill
        .query("CREATE TABLE lhs (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db_kill
        .query("CREATE TABLE rhs (id Int64, start_ts Int64, end_ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    for chunk in 0..20 {
        let mut v = Vec::with_capacity(200);
        for i in 0..200 {
            let id = chunk * 200 + i;
            v.push(format!("({id}, {id})"));
        }
        db_kill
            .query(&format!("INSERT INTO lhs VALUES {}", v.join(",")))
            .unwrap();
    }
    // Every window [1,000,000, 1,000,001) lies above all lhs ts values (0..4,000).
    for chunk in 0..5 {
        let mut v = Vec::with_capacity(200);
        for i in 0..200 {
            let id = chunk * 200 + i;
            v.push(format!("({id}, 1000000, 1000001)"));
        }
        db_kill
            .query(&format!("INSERT INTO rhs VALUES {}", v.join(",")))
            .unwrap();
    }

    let db_bg = Arc::clone(&db_kill);
    let started = Arc::new(AtomicBool::new(false));
    let started_bg = Arc::clone(&started);
    let handle = std::thread::spawn(move || {
        started_bg.store(true, Ordering::Release);
        db_bg.query(
            "SELECT COUNT(*) FROM lhs l JOIN rhs r ON l.ts >= r.start_ts AND l.ts < r.end_ts",
        )
    });

    while !started.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut killed: Option<(String, Instant)> = None;
    let kill_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < kill_deadline {
        let pl = db_kill.query("SHOW PROCESSLIST").unwrap();
        for row in &pl.rows {
            if let (Some(JsonValue::String(qid)), Some(JsonValue::String(qsql))) =
                (row.first(), row.get(2))
                && qsql.contains("lhs l JOIN rhs r")
            {
                let kill_at = Instant::now();
                db_kill.query(&format!("KILL QUERY '{qid}'")).unwrap();
                killed = Some((qid.clone(), kill_at));
                break;
            }
        }
        if killed.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (qid, kill_at) = killed.expect("failed to find running range join in SHOW PROCESSLIST");

    // The client gets the cancellation error within 2 s of the KILL.
    let kill_res = handle.join().expect("join worker panicked");
    let returned_after = kill_at.elapsed();
    let kill_err = kill_res.expect_err("range join must abort after KILL QUERY");
    assert!(
        kill_err
            .to_string()
            .contains("query cancelled by client request"),
        "expected cancellation error after KILL QUERY, got: {kill_err}"
    );
    assert!(
        returned_after < Duration::from_secs(2),
        "range join returned {returned_after:?} after KILL QUERY"
    );

    // The id leaves SHOW PROCESSLIST within 2 s of the KILL.
    let gone = loop {
        let pl = db_kill.query("SHOW PROCESSLIST").unwrap();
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

/// The morsel hash-join probe (execute_join's large Inner/Left equi-join path) must check the
/// query context while it builds pairs, not only before and after: a hot-key fan-out is charged
/// to the budget as its pair buffers grow, and cancel/deadline are seen between morsels.
#[test]
fn test_tra217_morsel_probe_charges_and_stops_hot_key_fan_out() {
    use std::sync::atomic::AtomicUsize;
    use trajectdb::error::{DbError, Result as DbResult};
    use trajectdb::query::morsel::{ParallelMorselHashJoin, PROBE_PAIR_BYTES};

    const CAP: usize = 1024 * 1024;
    // One hot key: 2,048 build rows x 8,192 probe rows is 16.7M pairs (128 MiB of pairs) if
    // the probe never stops.
    let hot_build = [7u64; 2_048];
    let hot_probe = [7u64; 8_192];
    let hot_join = ParallelMorselHashJoin::build(&hot_build, 4);
    // 12,288 keys that never match: three morsels with zero output.
    let miss_probe: Vec<u64> = (0..12_288u64).map(|i| 1_000_000 + i).collect();
    // Skewed positive control; 20,000 build keys also exercise the radix-partitioned build.
    let skew_build: Vec<u64> = (0..20_000u64).map(|i| i % 97).collect();
    let skew_probe: Vec<u64> = (0..6_000u64).map(|i| i % 131).collect();
    let skew_join = ParallelMorselHashJoin::build(&skew_build, 4);

    for threads in [1usize, 4] {
        // (a) A 1 MiB budget fails during the probe, long before the full fan-out exists.
        let charged = AtomicUsize::new(0);
        let budget = |bytes: usize| -> DbResult<()> {
            let total = charged.fetch_add(bytes, Ordering::Relaxed) + bytes;
            if total > CAP {
                return Err(DbError::ResourceExhausted(format!(
                    "probe budget exceeded ({total} > {CAP} bytes)"
                )));
            }
            Ok(())
        };
        let err = hot_join
            .try_probe_inner_partitioned(&hot_probe, threads, &budget)
            .expect_err("hot-key fan-out must fail the budget during the probe");
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "threads={threads}: unexpected error {err}"
        );
        let total = charged.load(Ordering::Relaxed);
        assert!(
            total < 8 * CAP,
            "threads={threads}: probe charged {total} bytes before stopping"
        );

        // (b) A check that fails on its first call (cancel flag already set) stops at once.
        let calls = AtomicUsize::new(0);
        let cancelled = |_bytes: usize| -> DbResult<()> {
            calls.fetch_add(1, Ordering::Relaxed);
            Err(DbError::QueryExec("query cancelled by client request".into()))
        };
        let err = hot_join
            .try_probe_inner_partitioned(&hot_probe, threads, &cancelled)
            .expect_err("cancelled probe must fail");
        assert!(
            err.to_string().contains("query cancelled by client request"),
            "threads={threads}: {err}"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1, "threads={threads}");

        // (c) With no matches at all the probe still checks before every morsel, so a cancel
        // raised after the entry check is seen.
        let miss_calls = AtomicUsize::new(0);
        let cancel_after_entry = |_bytes: usize| -> DbResult<()> {
            if miss_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(())
            } else {
                Err(DbError::QueryExec("query cancelled by client request".into()))
            }
        };
        let err = hot_join
            .try_probe_inner_partitioned(&miss_probe, threads, &cancel_after_entry)
            .expect_err("a cancel between morsels must stop a zero-match probe");
        assert!(
            err.to_string().contains("query cancelled by client request"),
            "threads={threads}: {err}"
        );

        // (d) Positive control: the same pairs as probe_inner, and every pair byte charged.
        let reserved = AtomicUsize::new(0);
        let unlimited = |bytes: usize| -> DbResult<()> {
            reserved.fetch_add(bytes, Ordering::Relaxed);
            Ok(())
        };
        let mut got: Vec<(u32, u32)> = skew_join
            .try_probe_inner_partitioned(&skew_probe, threads, &unlimited)
            .expect("unlimited probe")
            .into_iter()
            .flatten()
            .collect();
        got.sort_unstable();
        let want = skew_join.probe_inner_with_options(&skew_probe, threads, true);
        assert!(!want.is_empty(), "threads={threads}: control join matched nothing");
        assert_eq!(got, want, "threads={threads}: pair mismatch vs probe_inner");
        assert!(
            reserved.load(Ordering::Relaxed) >= want.len() * PROBE_PAIR_BYTES,
            "threads={threads}: pair buffers were not fully charged"
        );
    }
}
