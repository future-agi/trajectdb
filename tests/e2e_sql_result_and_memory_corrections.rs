//! Regression tests for low-severity SQL faults: results that differed between two execution
//! paths, clauses that were accepted and dropped, and memory that was charged twice or never
//! given back.
//!
//! The corrected results that can reach stored data are checked at apply level 3 too, where a
//! replicated log entry keeps the result of earlier builds.

use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_sql_corrections_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_with(tag: &str, tune: impl FnOnce(&mut DbConfig)) -> (TempDir, TrajectDb) {
    let dir = TempDir::new(tag);
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    tune(&mut cfg);
    let db = TrajectDb::open(cfg).unwrap();
    (dir, db)
}

fn open(tag: &str) -> (TempDir, TrajectDb) {
    open_with(tag, |_| {})
}

fn run(db: &TrajectDb, sql: &str) {
    if let Err(e) = db.query(sql) {
        panic!("{sql}: {e}");
    }
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    match db.query(sql) {
        Ok(r) => r.rows,
        Err(e) => panic!("{sql}: {e}"),
    }
}

fn cell(db: &TrajectDb, sql: &str) -> JsonValue {
    rows(db, sql)[0][0].clone()
}

fn three_rows(db: &TrajectDb) {
    run(db, "CREATE TABLE t (id Int64, x Int64) ENGINE=MergeTree ORDER BY id");
    run(db, "INSERT INTO t VALUES (1, 10), (2, 20), (3, 30)");
}

#[test]
fn not_empty_of_a_map_is_the_negation_of_empty() {
    let (_dir, db) = open("not_empty");
    run(
        &db,
        "CREATE TABLE tm (id Int64, m Map(String,String), a Array(Int64), s String) ENGINE=MergeTree ORDER BY id",
    );
    run(
        &db,
        "CREATE MATERIALIZED VIEW mv ENGINE=AggregatingMergeTree ORDER BY id AS SELECT id, sum(if(notEmpty(m), 1, 0)) AS n, sum(if(empty(m), 1, 0)) AS e FROM tm GROUP BY id",
    );
    run(&db, "INSERT INTO tm VALUES (1, map(), [], ''), (2, map('k','v'), [1], 'x')");
    let flags = "SELECT empty(m), notEmpty(m), empty(a), notEmpty(a), empty(s), notEmpty(s) FROM tm ORDER BY id";
    let alternating = |first: bool| -> Vec<JsonValue> {
        (0..6).map(|i| JsonValue::Bool((i % 2 == 0) == first)).collect()
    };
    assert_eq!(rows(&db, flags), vec![alternating(true), alternating(false)]);
    let counts: Vec<Vec<i64>> = rows(&db, "SELECT id, n, e FROM mv ORDER BY id")
        .iter()
        .map(|r| r.iter().map(|v| v.as_f64().unwrap() as i64).collect())
        .collect();
    assert_eq!(counts, [[1, 0, 1], [2, 1, 0]]);
    let _entry = ApplyLevelScope::enter(3);
    assert_eq!(cell(&db, "SELECT notEmpty(m) FROM tm WHERE id = 1"), JsonValue::Bool(true));
}

#[test]
fn rows_frame_accepts_any_offset() {
    let (_dir, db) = open("frame_offset");
    three_rows(&db);
    let sums = |frame: &str| {
        rows(&db, &format!("SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN {frame}) AS s FROM t ORDER BY id"))
    };
    let huge = i64::MAX;
    let following = format!("CURRENT ROW AND {huge} FOLLOWING");
    assert_eq!(sums(&following), sums("CURRENT ROW AND UNBOUNDED FOLLOWING"));
    assert_eq!(
        sums(&format!("{huge} PRECEDING AND CURRENT ROW")),
        sums("UNBOUNDED PRECEDING AND CURRENT ROW")
    );
    assert!(sums(&format!("{huge} FOLLOWING AND {huge} FOLLOWING")).iter().all(|r| r[1] == JsonValue::Null));
    let _entry = ApplyLevelScope::enter(3);
    let kept: Vec<JsonValue> = sums(&following).into_iter().map(|r| r[1].clone()).collect();
    assert_eq!(kept, [JsonValue::Int(60), JsonValue::Null, JsonValue::Null]);
}
