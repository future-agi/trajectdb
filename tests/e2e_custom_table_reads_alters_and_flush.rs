//! Custom tables: reads give the same answer before and after a flush, a schema change continues
//! after a restart, and a flush keeps every stored row.

use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::SpanId;
use trajectdb::{DbConfig, TrajectDb};

/// Temporary database directory, removed when the test ends.
struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_ct_reads_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create test directory");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// Open with the query cache off, so that a query repeated after `flush_table` reads the
    /// table again: a flush through the table store does not invalidate cached results.
    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(self.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).expect("open database")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `(id, step)` of one row; the JSON document has no path for a key that is `None`.
type JsonKeyRow = (Option<i64>, Option<i64>);

/// Table `jt` with one flushed segment per entry of `segments`; each entry lists its rows.
fn two_json_key_db(label: &str, segments: &[Vec<JsonKeyRow>]) -> (TestDir, TrajectDb) {
    let dir = TestDir::new(label);
    let db = dir.open();
    db.query("CREATE TABLE jt (k Int64, data JSON) ENGINE = MergeTree() ORDER BY k")
        .expect("create table");
    let mut k = 0i64;
    for segment in segments {
        let values: Vec<String> = segment
            .iter()
            .map(|&(id, step)| {
                let fields: Vec<String> = [("id", id), ("step", step)]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|v| format!(r#""{key}":{v}"#)))
                    .collect();
                let value = format!("({k}, '{{{}}}')", fields.join(","));
                k += 1;
                value
            })
            .collect();
        db.query(&format!("INSERT INTO jt VALUES {}", values.join(",")))
            .expect("insert rows");
        db.custom_tables().flush_table("jt").expect("flush table");
    }
    (dir, db)
}

/// Run the two-key count over `jt` with the two-pass engine lowered to 1,000 rows, and check that
/// a columnar engine answered it.
fn two_json_key_top_10(db: &TrajectDb) -> Vec<Vec<JsonValue>> {
    use trajectdb::storage::custom_tables::{
        columnar_accel_hits, with_ct_2pass_dup_min_rows_for_test,
    };

    let sql = "SELECT data.id, data.step, COUNT(*) AS c FROM jt GROUP BY 1, 2 \
               ORDER BY 3 DESC LIMIT 10";
    let hits_before = columnar_accel_hits();
    let rows = with_ct_2pass_dup_min_rows_for_test(1_000, || db.query(sql).expect("query").rows);
    assert!(columnar_accel_hits() > hits_before, "fast path must run");
    rows
}

#[test]
fn two_pass_topk_counts_group_across_segment_without_json_path() {
    let first: Vec<JsonKeyRow> = (0..1_000)
        .map(|k| (Some(k), (k < 990).then_some(k * 7)))
        .collect();
    let second: Vec<JsonKeyRow> = (990..1_000).map(|id| (Some(id), None)).collect();
    let (_dir, db) = two_json_key_db("two_pass_missing_path", &[first, second]);

    let mut rows = two_json_key_top_10(&db);
    let mut counts: Vec<JsonValue> = rows.iter().map(|row| row[2].clone()).collect();
    rows.sort_by_key(|row| row[0].as_i64());
    let expected: Vec<Vec<JsonValue>> = (990..1_000)
        .map(|id| vec![JsonValue::Int(id), JsonValue::Null, JsonValue::Int(2)])
        .collect();
    assert_eq!(rows, expected);

    let over_copy = db
        .query(
            "WITH j AS (SELECT * FROM jt) \
             SELECT data.id, data.step, COUNT(*) AS c FROM j GROUP BY 1, 2 \
             ORDER BY 3 DESC LIMIT 10",
        )
        .expect("query over a copy")
        .rows;
    let mut copy_counts: Vec<JsonValue> = over_copy.iter().map(|row| row[2].clone()).collect();
    counts.sort_by_key(JsonValue::as_i64);
    copy_counts.sort_by_key(JsonValue::as_i64);
    assert_eq!(counts, copy_counts);
}

#[test]
fn two_pass_topk_counts_group_across_segment_without_first_json_path() {
    // The last ten rows of the first segment have no id; the second segment repeats them.
    let first: Vec<JsonKeyRow> = (0..1_000)
        .map(|k| ((k < 990).then_some(k), Some(k * 7)))
        .collect();
    let second: Vec<JsonKeyRow> = (990..1_000).map(|k| (None, Some(k * 7))).collect();
    let (_dir, db) = two_json_key_db("two_pass_missing_first_path", &[first, second]);

    let mut rows = two_json_key_top_10(&db);
    rows.sort_by_key(|row| row[1].as_i64());
    let expected: Vec<Vec<JsonValue>> = (6_930..=6_993)
        .step_by(7)
        .map(|step| vec![JsonValue::Null, JsonValue::Int(step), JsonValue::Int(2)])
        .collect();
    assert_eq!(rows, expected);
}

#[test]
fn two_pass_topk_fill_does_not_repeat_group_from_segment_without_json_path() {
    let first: Vec<JsonKeyRow> = (0..1_000).chain([5]).map(|id| (Some(id), None)).collect();
    let second: Vec<JsonKeyRow> = (5_000..6_000).map(|id| (Some(id), Some(id * 7))).collect();
    let (_dir, db) = two_json_key_db("two_pass_missing_path_fill", &[first, second]);

    let rows = two_json_key_top_10(&db);
    assert_eq!(rows.len(), 10);
    assert_eq!(
        rows[0],
        vec![JsonValue::Int(5), JsonValue::Null, JsonValue::Int(2)]
    );
    for (i, row) in rows.iter().enumerate().skip(1) {
        assert_eq!(row[2], JsonValue::Int(1), "{row:?}");
        assert!(
            rows[..i].iter().all(|seen| seen[..2] != row[..2]),
            "group {row:?} is returned twice"
        );
    }
}
