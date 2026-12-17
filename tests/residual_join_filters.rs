//! Right-only `ON` terms that the right-hand scan cannot evaluate form one
//! residual filter. The executor rebuilds it from the flattened conjuncts as a
//! balanced tree, in the original order, so a long `ON` clause stays within the
//! evaluation depth limit (128). A shared predicate factored out of `OR`
//! branches must keep the same rows.

use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, SpanId, TrajectDb};

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with_table(run: impl FnOnce(&TrajectDb)) {
    let guard = DirGuard(std::env::temp_dir().join(format!(
        "trajectdb_join_filters_{}",
        SpanId::new_random().to_hex()
    )));
    // Declared after `guard`, so the database closes before its directory is removed.
    let db = TrajectDb::open(DbConfig::new(&guard.0)).unwrap();
    db.query("CREATE TABLE entries (id Int64, val Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO entries (id, val) VALUES (1, 1), (128, 128), (129, 129)")
        .unwrap();
    run(&db);
}

fn ids(db: &TrajectDb, sql: &str) -> Vec<i64> {
    db.query(sql)
        .unwrap()
        .rows
        .iter()
        .map(|row| row[0].as_i64().unwrap())
        .collect()
}

/// 127 filters on `b`. With the join key they form a 128-term `ON` clause.
/// The function calls must be evaluated after scanning the right-hand input.
/// Parentheses keep the parsed clause shallow. The executor flattens the
/// groups, so a left-deep rebuild of the residual would be 127 levels deep.
fn right_only_filters(last_value: &str) -> String {
    let mut filters = (1..127)
        .map(|n| format!("lower(toString(b.val)) <> 'z{n}'"))
        .collect::<Vec<_>>();
    filters.push(format!("lower(toString(b.val)) <> '{last_value}'"));
    filters
        .chunks(8)
        .map(|group| format!("({})", group.join(" AND ")))
        .collect::<Vec<_>>()
        .join(" AND ")
}

#[test]
fn inner_join_keeps_right_only_on_and_where_conditions() {
    with_table(|db| {
        let filters = right_only_filters("z127");
        // The filter on `a` makes it the smaller estimated input, so the join
        // planner keeps `b` on the right, where its filters form the residual.
        let join = format!(
            "SELECT a.id AS id FROM entries a INNER JOIN entries b \
             ON a.id = b.id AND {filters} WHERE a.id >= 1"
        );
        assert_eq!(ids(db, &format!("{join} ORDER BY id")), [1, 128, 129]);
        let filtered = format!("{join} AND lower(toString(b.val)) <> '1' ORDER BY id");
        assert_eq!(ids(db, &filtered), [128, 129]);
    });
}

#[test]
fn left_join_keeps_unmatched_rows_with_a_long_on_clause() {
    with_table(|db| {
        let filters = right_only_filters("128");
        let sql = format!(
            "SELECT a.id AS id, b.val AS matched FROM entries a LEFT JOIN entries b \
             ON a.id = b.id AND {filters} ORDER BY id"
        );
        assert_eq!(
            db.query(&sql).unwrap().rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(1)],
                vec![JsonValue::Int(128), JsonValue::Null],
                vec![JsonValue::Int(129), JsonValue::Int(129)],
            ]
        );
    });
}

#[test]
fn common_predicate_across_four_or_branches() {
    with_table(|db| {
        let branches = [1, 128, 129, 130].map(|n| format!("(id >= 128 AND val = {n})"));
        let sql = format!(
            "SELECT id FROM entries WHERE {} ORDER BY id",
            branches.join(" OR ")
        );
        assert_eq!(ids(db, &sql), [128, 129]);
    });
}
