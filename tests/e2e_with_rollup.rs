//! Regression tests:
//! `GROUP BY ... WITH ROLLUP` must emit every hierarchical subtotal level (k = n-1 down to 0)
//! with `NULL` in rolled-up grouping columns, handle alias / ordinal / expression keys without
//! leaking first-row values, evaluate `HAVING` on every level, and sort subtotal/total rows by
//! `NULL` in `ORDER BY`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra264_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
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

fn canonical_row_set(rows: &[Vec<JsonValue>]) -> BTreeSet<String> {
    rows.iter()
        .map(|r| {
            r.iter()
                .map(|v| match v {
                    JsonValue::Null => "NULL".to_string(),
                    JsonValue::Int(i) => i.to_string(),
                    JsonValue::Float(f) if f.fract() == 0.0 => (*f as i64).to_string(),
                    JsonValue::Float(f) => f.to_string(),
                    JsonValue::String(s) => format!("'{s}'"),
                    other => other.to_canonical_string(),
                })
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

#[test]
fn test_with_rollup_subtotals_aliases_ordinals_exprs_and_having() {
    let dir = TempDir::new("rollup");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE calls (provider String, model String, amt Int64) ENGINE = MergeTree ORDER BY provider")
        .unwrap();
    db.query("INSERT INTO calls VALUES ('anthropic','opus',4),('anthropic','sonnet',3),('openai','gpt-4.1',2),('openai','gpt-4o',1)")
        .unwrap();

    // Q1: 2-key ROLLUP -> 4 detail + 2 per-provider subtotals + 1 grand total = 7 rows
    let q1 = db
        .query("SELECT provider, model, SUM(amt) AS s FROM calls GROUP BY provider, model WITH ROLLUP")
        .unwrap();
    assert_eq!(q1.rows.len(), 7, "Q1 expected 7 rows, got {:?}", q1.rows);
    let expected_q1: BTreeSet<String> = [
        "'anthropic'|'opus'|4",
        "'anthropic'|'sonnet'|3",
        "'openai'|'gpt-4.1'|2",
        "'openai'|'gpt-4o'|1",
        "'anthropic'|NULL|7",
        "'openai'|NULL|3",
        "NULL|NULL|10",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(canonical_row_set(&q1.rows), expected_q1);

    // Q2: Alias key (`GROUP BY p WITH ROLLUP`) -> grand total must have NULL, not 'anthropic'
    let q2 = db
        .query("SELECT provider AS p, SUM(amt) AS s FROM calls GROUP BY p WITH ROLLUP")
        .unwrap();
    let expected_single: BTreeSet<String> = ["'anthropic'|7", "'openai'|3", "NULL|10"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(q2.rows.len(), 3, "Q2 got {:?}", q2.rows);
    assert_eq!(canonical_row_set(&q2.rows), expected_single);

    // Q3: Ordinal key (`GROUP BY 1 WITH ROLLUP`) -> grand total must have NULL
    let q3 = db
        .query("SELECT provider, SUM(amt) AS s FROM calls GROUP BY 1 WITH ROLLUP")
        .unwrap();
    assert_eq!(q3.rows.len(), 3, "Q3 got {:?}", q3.rows);
    assert_eq!(canonical_row_set(&q3.rows), expected_single);

    // Q4: Expression key (`GROUP BY lower(provider) WITH ROLLUP`) -> grand total must have NULL
    let q4 = db
        .query("SELECT lower(provider), SUM(amt) AS s FROM calls GROUP BY lower(provider) WITH ROLLUP")
        .unwrap();
    assert_eq!(q4.rows.len(), 3, "Q4 got {:?}", q4.rows);
    assert_eq!(canonical_row_set(&q4.rows), expected_single);

    // Q5: 2-key ROLLUP + HAVING SUM(amt) > 5 -> keeps subtotal ('anthropic', NULL, 7) and grand total (NULL, NULL, 10)
    let q5 = db
        .query("SELECT provider, model, SUM(amt) AS s FROM calls GROUP BY provider, model WITH ROLLUP HAVING SUM(amt) > 5")
        .unwrap();
    let expected_q5: BTreeSet<String> = ["'anthropic'|NULL|7", "NULL|NULL|10"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(q5.rows.len(), 2, "Q5 got {:?}", q5.rows);
    assert_eq!(canonical_row_set(&q5.rows), expected_q5);

    // Acceptance 4 positive controls
    let pc1 = db
        .query("SELECT provider, SUM(amt) AS s FROM calls GROUP BY provider WITH ROLLUP")
        .unwrap();
    assert_eq!(pc1.rows.len(), 3, "PC1 got {:?}", pc1.rows);
    assert_eq!(canonical_row_set(&pc1.rows), expected_single);

    let pc2 = db
        .query("SELECT provider, SUM(amt) AS s FROM calls GROUP BY provider")
        .unwrap();
    let expected_plain: BTreeSet<String> = ["'anthropic'|7", "'openai'|3"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(pc2.rows.len(), 2, "PC2 got {:?}", pc2.rows);
    assert_eq!(canonical_row_set(&pc2.rows), expected_plain);

    // Q6: 3-key ROLLUP (verifies general n-key loop, not special-cased 2-key)
    db.query("CREATE TABLE t3 (a String, b String, c String, v Int64) ENGINE = MergeTree ORDER BY a")
        .unwrap();
    db.query("INSERT INTO t3 VALUES ('x','p','1',10),('x','q','2',20),('y','r','3',30)")
        .unwrap();
    let q6 = db
        .query("SELECT a, b, c, SUM(v) FROM t3 GROUP BY a, b, c WITH ROLLUP")
        .unwrap();
    // 3 detail + 3 (a,b,NULL) + 2 (a,NULL,NULL) + 1 (NULL,NULL,NULL) = 9 rows
    assert_eq!(q6.rows.len(), 9, "3-key ROLLUP expected 9 rows, got {:?}", q6.rows);
    let q6_set = canonical_row_set(&q6.rows);
    assert!(q6_set.contains("'x'|'p'|NULL|10"));
    assert!(q6_set.contains("'x'|NULL|NULL|30"));
    assert!(q6_set.contains("'y'|NULL|NULL|30"));
    assert!(q6_set.contains("NULL|NULL|NULL|60"));
}

#[test]
fn test_rollup_expressions_over_retained_keys_keep_values() {
    let dir = TempDir::new("rollup_retained_expr");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE calls (provider String, model String, amt Int64) ENGINE = MergeTree ORDER BY provider")
        .unwrap();
    db.query("INSERT INTO calls VALUES ('anthropic','opus',4),('anthropic','sonnet',3),('openai','gpt-4.1',2),('openai','gpt-4o',1)")
        .unwrap();

    // A non-key expression over a retained key keeps its value in the subtotal row (as in
    // PostgreSQL); only the grand total, where `provider` is rolled up, shows NULL.
    let r = db
        .query("SELECT upper(provider), model, SUM(amt) AS s FROM calls GROUP BY provider, model WITH ROLLUP")
        .unwrap();
    let expected: BTreeSet<String> = [
        "'ANTHROPIC'|'opus'|4",
        "'ANTHROPIC'|'sonnet'|3",
        "'OPENAI'|'gpt-4.1'|2",
        "'OPENAI'|'gpt-4o'|1",
        "'ANTHROPIC'|NULL|7",
        "'OPENAI'|NULL|3",
        "NULL|NULL|10",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(r.rows.len(), 7, "got {:?}", r.rows);
    assert_eq!(canonical_row_set(&r.rows), expected);

    // Control: an expression over a rolled-up key stays NULL in subtotal and total rows.
    let r = db
        .query("SELECT provider, lower(model), SUM(amt) AS s FROM calls GROUP BY provider, model WITH ROLLUP")
        .unwrap();
    let expected: BTreeSet<String> = [
        "'anthropic'|'opus'|4",
        "'anthropic'|'sonnet'|3",
        "'openai'|'gpt-4.1'|2",
        "'openai'|'gpt-4o'|1",
        "'anthropic'|NULL|7",
        "'openai'|NULL|3",
        "NULL|NULL|10",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(r.rows.len(), 7, "got {:?}", r.rows);
    assert_eq!(canonical_row_set(&r.rows), expected);

    // ORDER BY an expression over a retained key sorts each subtotal with its provider. Rows
    // whose provider is NULL (the grand total) may sort first or last; the rest are fixed.
    let r = db
        .query("SELECT provider, model, SUM(amt) AS s FROM calls GROUP BY provider, model WITH ROLLUP ORDER BY upper(provider), s")
        .unwrap();
    assert_eq!(r.rows.len(), 7, "got {:?}", r.rows);
    let ordered: Vec<String> = r
        .rows
        .iter()
        .filter(|row| !matches!(row[0], JsonValue::Null))
        .map(|row| {
            canonical_row_set(std::slice::from_ref(row))
                .into_iter()
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(
        ordered,
        vec![
            "'anthropic'|'sonnet'|3",
            "'anthropic'|'opus'|4",
            "'anthropic'|NULL|7",
            "'openai'|'gpt-4o'|1",
            "'openai'|'gpt-4.1'|2",
            "'openai'|NULL|3",
        ],
        "full result {:?}",
        r.rows
    );
}
