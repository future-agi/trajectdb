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

fn three_rows(db: &TrajectDb) {
    run(db, "CREATE TABLE t (id Int64, x Int64) ENGINE=MergeTree ORDER BY id");
    run(db, "INSERT INTO t VALUES (1, 10), (2, 20), (3, 30)");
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
