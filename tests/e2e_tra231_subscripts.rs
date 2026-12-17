//! ClickHouse typed subscript defaults and the nullable span attributes exception.
use std::collections::BTreeMap;
use trajectdb::codec::json::JsonValue::{self, Bool, Float, Int, Null};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn with_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("subscripts-{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// Like [`with_db`], with the result cache off so a query repeated after a flush runs again.
fn with_uncached_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("subscripts-{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

fn string(s: &str) -> JsonValue {
    JsonValue::String(s.to_owned())
}

#[test]
fn tra231_computed_subscripts_follow_element_types() {
    with_db(|db| {
        assert_eq!(
            rows(
                db,
                "SELECT map('a','1')['b'],[10,20,30][5],[10,20,30][-5],['x','y'][3]"
            ),
            vec![vec![string(""), Int(0), Int(0), string("")]]
        );
        assert_eq!(
            rows(
                db,
                "SELECT [10,20,30][2], [10,20,30][-1], [1,NULL][5], [false][0], [1,2.5][7], [1,2][NULL], map('a',NULL)['missing']"
            ),
            vec![vec![
                Int(20),
                Int(30),
                Null,
                Bool(false),
                Float(0.),
                Null,
                Null
            ]]
        );
        assert_eq!(
            rows(
                db,
                "SELECT arrayElement(CAST([] AS Array(Int64)),5), CAST(map() AS Map(String, String))['k'], mapFromArrays(['a'],[10])['b']"
            ),
            vec![vec![Int(0), string(""), Int(0)]]
        );
    });
}

#[test]
fn tra231_empty_typed_collections_before_and_after_flush() {
    with_db(|db| {
        db.query("CREATE TABLE billing (id UInt64, meta Map(String,String), m Map(String, Int64), n Map(String, Nullable(String)), a Array(Bool), s Array(String), nums Array(Float64), nullable_arr Array(Nullable(Int64)), nested Array(Array(Int64)), objs Array(Map(String,String))) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing VALUES (1,map('tier','enterprise'),map('k',12),map('k','v'),[true],['str'],[0.5],[1],[[1]],[map('k','v')]),(2,map(),map(),map(),[],[],[],[],[[]],[map()])").unwrap();
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("billing").unwrap();
            }
            for filter in [
                "meta['tier'] != 'enterprise'",
                "meta['tier'] = ''",
                "meta['tier'] NOT IN ('enterprise')",
                "meta['tier'] = 'enterprise'",
                "m['k'] = 0",
                "n['k'] IS NULL",
                "a[1] = false",
            ] {
                let sql = format!("SELECT count() FROM billing WHERE {filter}");
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
            }
            assert_eq!(
                rows(
                    db,
                    "SELECT meta['tier'] AS tier, count() AS c FROM billing GROUP BY tier ORDER BY tier"
                ),
                vec![vec![string(""), Int(1)], vec![string("enterprise"), Int(1)]]
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT mapContains(meta,'tier') FROM billing ORDER BY id"
                ),
                vec![vec![Bool(true)], vec![Bool(false)]]
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT b.m['k'], b.n['k'], b.a[1], b.s[-1], b.nums[10], b.nullable_arr[1], b.nested[3], b.objs[4], b.nested[1][5], b.objs[1]['missing'] FROM billing AS b WHERE b.id=2"
                ),
                vec![vec![
                    Int(0),
                    Null,
                    Bool(false),
                    string(""),
                    Float(0.),
                    Null,
                    JsonValue::Array(vec![]),
                    JsonValue::Object(BTreeMap::new()),
                    Int(0),
                    string(""),
                ]]
            );
            assert_eq!(
                rows(db, "SELECT count() FROM billing WHERE NULL != 'a'"),
                vec![vec![Int(0)]]
            );
        }
        // Verify UPDATE and DELETE predicates also resolve declared map defaults.
        db.query("CREATE TABLE billing_dml (id UInt64, tag String, meta Map(String, String)) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing_dml VALUES (1, 'keep', map('tier', 'enterprise')), (2, 'old', map())").unwrap();
        db.query("UPDATE billing_dml SET tag = 'defaulted' WHERE meta['tier'] != 'enterprise'").unwrap();
        assert_eq!(
            rows(db, "SELECT id, tag FROM billing_dml ORDER BY id"),
            vec![
                vec![Int(1), string("keep")],
                vec![Int(2), string("defaulted")],
            ]
        );
        db.query("DELETE FROM billing_dml WHERE meta['tier'] = ''").unwrap();
        assert_eq!(
            rows(db, "SELECT id FROM billing_dml ORDER BY id"),
            vec![vec![Int(1)]]
        );
    });
}

#[test]
fn tra231_span_attributes_are_explicitly_nullable() {
    with_db(|db| {
        for table in ["spans", "traces"] {
            let description = rows(db, &format!("DESCRIBE TABLE {table}"));
            let attrs = description
                .iter()
                .find(|r| r[0].as_str() == Some("attributes"))
                .unwrap();
            assert_eq!(attrs[1], string("Map(String, Nullable(String))"));
        }
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "test".into(),
            start_ns: 1700000000000000000,
            end_ns: 1700000000000000001,
            ..Span::default()
        })
        .unwrap();
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            assert_eq!(
                rows(
                    db,
                    "SELECT attributes['absent_key'],attrs_string['absent_key'],attrs_number['absent_key'],attrs_bool['absent_key'] FROM spans"
                ),
                vec![vec![Null, Null, Null, Null]]
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM spans WHERE attributes['absent_key'] IS NULL"
                ),
                vec![vec![Int(1)]]
            );
        }
    });
}

#[test]
fn tra231_derived_table_cte_and_view_preserve_declared_subscript_types() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE billing (id UInt64, meta Map(String,String), n Map(String, Nullable(String))) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing VALUES (1, map('tier','enterprise'), map('k','v')), (2, map(), map('other','nonnull'))").unwrap();
        db.query("CREATE VIEW v_billing AS SELECT * FROM billing").unwrap();

        // Each query runs before and after the table is flushed.
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("billing").unwrap();
            }
            for sql in [
                "SELECT count() FROM (SELECT * FROM billing) WHERE meta['tier'] = ''",
                "WITH b AS (SELECT * FROM billing) SELECT count() FROM b WHERE meta['tier'] = ''",
                "SELECT count() FROM v_billing WHERE meta['tier'] = ''",
                "SELECT count() FROM (SELECT * FROM billing LIMIT 10) WHERE meta['tier'] = ''",
            ] {
                assert_eq!(rows(db, sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
            }

            // Map(String, Nullable(String)) missing key MUST return NULL (not '') even when the
            // row contains other non-null values in the same map, through derived table, CTE,
            // and view.
            for sql in [
                "SELECT n['missing'] FROM (SELECT * FROM billing) WHERE id = 2",
                "WITH b AS (SELECT * FROM billing) SELECT n['missing'] FROM b WHERE id = 2",
                "SELECT n['missing'] FROM v_billing WHERE id = 2",
            ] {
                assert_eq!(rows(db, sql), vec![vec![Null]], "{sql} flushed={flush}");
            }
        }
    });
}

/// The right side of a JOIN keeps its declared subscript types when it is a derived table, a
/// CTE or a view, and in RIGHT and FULL joins to a custom table. `accounts` has no `meta` or
/// `n` column, so the bare-name fallback cannot supply the type from the left side.
#[test]
fn tra231_join_right_side_preserves_declared_subscript_types() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE billing (id UInt64, meta Map(String,String), n Map(String, Nullable(String))) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query("INSERT INTO billing VALUES (1, map('tier','enterprise'), map('k','v')), (2, map(), map('other','nonnull'))").unwrap();
        db.query("CREATE TABLE accounts (id UInt64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO accounts VALUES (1, 'one'), (2, 'two')").unwrap();
        db.query("CREATE VIEW v_billing AS SELECT * FROM billing").unwrap();

        // (WITH clause, right side) pairs.
        let right_sides = [
            ("", "JOIN (SELECT * FROM billing) AS b ON a.id = b.id"),
            ("", "LEFT JOIN (SELECT * FROM billing) AS b ON a.id = b.id"),
            ("WITH bc AS (SELECT * FROM billing) ", "JOIN bc AS b ON a.id = b.id"),
            ("", "JOIN v_billing AS b ON a.id = b.id"),
            ("", "RIGHT JOIN billing AS b ON a.id = b.id"),
            ("", "FULL OUTER JOIN billing AS b ON a.id = b.id"),
        ];
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("billing").unwrap();
                db.custom_tables().flush_table("accounts").unwrap();
            }
            for (with, join) in right_sides {
                let sql = format!(
                    "{with}SELECT b.id, b.meta['tier'], b.n['missing'] FROM accounts AS a {join} ORDER BY b.id"
                );
                assert_eq!(
                    rows(db, &sql),
                    vec![
                        vec![Int(1), string("enterprise"), Null],
                        vec![Int(2), string(""), Null],
                    ],
                    "{sql} flushed={flush}"
                );
                let sql = format!(
                    "{with}SELECT count() FROM accounts AS a {join} WHERE b.meta['tier'] = ''"
                );
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
            }
        }
    });
}
