//! Function names in computed column expressions and analytics command operands are checked
//! before a statement changes metadata, runs or is explained.
use std::path::PathBuf;

use trajectdb::{SpanId, TrajectDb};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb-stmt-check-{}",
            SpanId::new_random().to_hex()
        )))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn error_text(db: &TrajectDb, sql: &str) -> String {
    match db.query(sql) {
        Ok(result) => panic!("{sql} returned {result:?}"),
        Err(err) => err.to_string().to_ascii_lowercase(),
    }
}

fn unknown(db: &TrajectDb, sql: &str) {
    let msg = error_text(db, sql);
    assert!(
        msg.contains("unknown sql function missing_call"),
        "{sql} returned {msg}"
    );
}

#[test]
fn create_validates_each_column_expression_before_persisting() {
    let dir = Scratch::new();
    let db = TrajectDb::open_path(&dir.0).unwrap();
    for modifier in ["DEFAULT", "MATERIALIZED", "ALIAS"] {
        let table = format!("ddl_{}", modifier.to_ascii_lowercase());
        unknown(
            &db,
            &format!(
                "CREATE TABLE {table} (id UInt64, derived UInt64 {modifier} abs(missing_call(1))) ENGINE = MergeTree ORDER BY id"
            ),
        );
        // A rejected CREATE leaves the name free.
        db.query(&format!(
            "CREATE TABLE {table} (id UInt64, derived UInt64 {modifier} abs(1)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
    }
    unknown(
        &db,
        "CREATE DICTIONARY labels (id UInt64, label String DEFAULT missing_call('ok')) PRIMARY KEY id LAYOUT(HASHED())",
    );
    db.query(
        "CREATE DICTIONARY labels (id UInt64, label String DEFAULT 'ok') PRIMARY KEY id LAYOUT(HASHED())",
    )
    .unwrap();
}

#[test]
fn alter_preflights_all_expressions_before_the_first_action() {
    let dir = Scratch::new();
    let db = TrajectDb::open_path(&dir.0).unwrap();
    db.query("CREATE TABLE items (id UInt64, value String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let before = db.query("SHOW CREATE TABLE items").unwrap().rows;
    for action in ["ADD COLUMN derived", "MODIFY COLUMN value"] {
        for modifier in ["DEFAULT", "MATERIALIZED", "ALIAS"] {
            unknown(
                &db,
                &format!(
                    "ALTER TABLE items ADD COLUMN prefix String, {action} String {modifier} lower(missing_call('abc'))"
                ),
            );
            assert_eq!(db.query("SHOW CREATE TABLE items").unwrap().rows, before);
        }
    }
    db.query("ALTER TABLE items ADD COLUMN derived String MATERIALIZED upper(value)")
        .unwrap();
    db.query("ALTER TABLE items MODIFY COLUMN derived String ALIAS lower(value)")
        .unwrap();
    assert_ne!(db.query("SHOW CREATE TABLE items").unwrap().rows, before);
}

#[test]
fn replicated_apply_keeps_the_earlier_computed_column_rule() {
    let dir = Scratch::new();
    let db = TrajectDb::open_path(&dir.0).unwrap();
    // An entry an earlier build committed applies unchanged on every replica.
    db.query_as_role_replicated_apply(
        "CREATE TABLE logged (id UInt64, derived UInt64 MATERIALIZED abs(missing_call(id))) ENGINE = MergeTree ORDER BY id",
        None,
    )
    .unwrap();
    // A DEFAULT expression was already checked there.
    let msg = match db.query_as_role_replicated_apply(
        "CREATE TABLE logged_default (id UInt64, derived UInt64 DEFAULT missing_call(1)) ENGINE = MergeTree ORDER BY id",
        None,
    ) {
        Ok(result) => panic!("replicated DEFAULT check returned {result:?}"),
        Err(err) => err.to_string().to_ascii_lowercase(),
    };
    assert!(msg.contains("unknown sql function missing_call"), "{msg}");
    unknown(
        &db,
        "CREATE TABLE direct (id UInt64, derived UInt64 MATERIALIZED abs(missing_call(id))) ENGINE = MergeTree ORDER BY id",
    );
}

#[test]
fn explain_checks_analytics_values_split_order_and_sources() {
    let dir = Scratch::new();
    let db = TrajectDb::open_path(&dir.0).unwrap();
    // EXPLAIN does not run the SELECT these commands build.
    for sql in [
        "ANALYZE COHORT_RETENTION FROM spans (missing_call(user_id), start_ns)",
        "ANALYZE COHORT_RETENTION FROM spans (user_id, missing_call(start_ns))",
        "ANALYZE DRIFT FROM spans (missing_call(duration_ms), model = 'a' VS 'b')",
        "ANALYZE DRIFT FROM spans (duration_ms, missing_call(model) = 'a' VS 'b')",
        "DETECT CHANGEPOINTS FROM spans (missing_call(duration_ms))",
        "DETECT CHANGEPOINTS FROM spans (duration_ms) ORDER BY missing_call(start_ns)",
        "ANALYZE CORRELATION FROM spans (duration_ms, abs(missing_call(cost_usd)))",
        "ANALYZE CORRELATION FROM (SELECT missing_call(duration_ms) AS d, cost_usd FROM spans) (d, cost_usd)",
    ] {
        unknown(&db, &format!("EXPLAIN PLAN {sql}"));
    }
    db.query("EXPLAIN DETECT CHANGEPOINTS FROM spans (abs(duration_ms)) ORDER BY start_ns")
        .unwrap();
}

#[test]
fn analytics_filters_use_the_same_where_rules_as_select() {
    let dir = Scratch::new();
    let db = TrajectDb::open_path(&dir.0).unwrap();
    for sql in [
        "DIFF TRAJECTORY FAILURE_CLUSTER",
        "ANALYZE KV_CACHE",
        "DETECT AGENT_LOOPS",
        "ANALYZE COHORT_RETENTION FROM spans (user_id, start_ns)",
        "ANALYZE DRIFT FROM spans (duration_ms, model = 'a' VS 'b')",
        "DETECT CHANGEPOINTS FROM spans (duration_ms)",
        "ANALYZE CORRELATION FROM spans (duration_ms, cost_usd)",
    ] {
        unknown(&db, &format!("{sql} WHERE missing_call(1) = 1"));
        unknown(&db, &format!("EXPLAIN PLAN {sql} WHERE missing_call(1) = 1"));
        for value in ["count(*)", "row_number() OVER (ORDER BY start_ns)"] {
            let bad = format!("EXPLAIN PLAN {sql} WHERE {value} > 1");
            let msg = error_text(&db, &bad);
            assert!(
                msg.contains("is not allowed in where clause"),
                "{bad} returned {msg}"
            );
        }
        db.query(&format!("EXPLAIN PLAN {sql} WHERE project_id = 'p1'"))
            .unwrap();
    }
}
