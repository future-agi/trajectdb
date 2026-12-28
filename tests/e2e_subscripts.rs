//! ClickHouse typed subscript defaults and the nullable span attributes exception.
use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use trajectdb::codec::json::JsonValue::{self, Bool, Float, Int, Null};
use trajectdb::{DbConfig, DbError, Span, SpanId, TraceId, TrajectDb};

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
fn computed_subscripts_follow_element_types() {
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
fn empty_typed_collections_before_and_after_flush() {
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
fn span_attributes_are_explicitly_nullable() {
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
fn derived_table_cte_and_view_preserve_declared_subscript_types() {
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
fn join_right_side_preserves_declared_subscript_types() {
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

/// Column names the parser also reads as the span `attributes` map.
const SPAN_MAP_NAMES: [&str; 5] = [
    "attributes",
    "attributes_extra",
    "attrs_string",
    "attrs_number",
    "attrs_bool",
];

/// Create `ms_<name>` with a `Map(String, String)` column and `mi_<name>` with a
/// `Map(String, Int64)` column named `name`. Unless `name` is `attributes`, both tables also
/// have an `attributes` column with other values for the same keys, so a subscript that reads
/// that column instead of its own gives a different result.
fn create_span_named_map_tables(db: &TrajectDb, name: &str) -> (String, String) {
    let other_col = if name == "attributes" {
        ""
    } else {
        ", attributes Map(String, String)"
    };
    let other = |value: &str| {
        if name == "attributes" {
            String::new()
        } else {
            format!(", {value}")
        }
    };
    let ms = format!("ms_{name}");
    let mi = format!("mi_{name}");
    db.query(&format!(
        "CREATE TABLE {ms} (id UInt64, tag String, {name} Map(String, String){other_col}) ENGINE = MergeTree ORDER BY id"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {ms} VALUES (1, 'keep', map('tier', 'gold'){}), (2, 'keep', map('other', 'x'){})",
        other("map('tier', 'other')"),
        other("map('tier', 'other')")
    ))
    .unwrap();
    db.query(&format!(
        "CREATE TABLE {mi} (id UInt64, tag String, {name} Map(String, Int64){other_col}) ENGINE = MergeTree ORDER BY id"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {mi} VALUES (1, 'keep', map('n', 5){}), (2, 'keep', map('m', 1){})",
        other("map('n', '9')"),
        other("map('n', '9')")
    ))
    .unwrap();
    (ms, mi)
}

/// A custom `Map` column named like a span attribute map reads its own values through a
/// subscript, and a missing key returns the declared value type's default (`''` or `0`), as for
/// any other `Map` column. This holds for `!=`, `NOT IN`, `= ''` and `GROUP BY`, through a
/// derived table, a CTE, a view and a qualified `JOIN` side, before and after a flush.
#[test]
fn span_named_custom_maps_read_their_own_column_with_declared_defaults() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE accounts (id UInt64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO accounts VALUES (1, 'one'), (2, 'two')").unwrap();
        for name in SPAN_MAP_NAMES {
            let (ms, mi) = create_span_named_map_tables(db, name);
            db.query(&format!("CREATE VIEW v_{ms} AS SELECT * FROM {ms}")).unwrap();
            db.query(&format!("CREATE VIEW v_{mi} AS SELECT * FROM {mi}")).unwrap();
            for flush in [false, true] {
                if flush {
                    db.custom_tables().flush_table(&ms).unwrap();
                    db.custom_tables().flush_table(&mi).unwrap();
                }
                let sql = format!("SELECT id, {name}['tier'] FROM {ms} ORDER BY id");
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![Int(1), string("gold")], vec![Int(2), string("")]],
                    "{sql} flushed={flush}"
                );
                // `mapContains` reads the column it names, as on any other `Map` column. The
                // sibling `attributes` column holds `tier` on both rows.
                for sql in [
                    format!("SELECT id, mapContains({name}, 'tier') FROM {ms} ORDER BY id"),
                    format!(
                        "SELECT id, mapContains({name}, 'tier') FROM (SELECT * FROM {ms}) ORDER BY id"
                    ),
                    format!(
                        "WITH b AS (SELECT * FROM {ms}) SELECT id, mapContains({name}, 'tier') FROM b ORDER BY id"
                    ),
                    format!("SELECT id, mapContains({name}, 'tier') FROM v_{ms} ORDER BY id"),
                    format!(
                        "SELECT b.id, mapContains(b.{name}, 'tier') FROM accounts AS a JOIN {ms} AS b ON a.id = b.id ORDER BY b.id"
                    ),
                ] {
                    assert_eq!(
                        rows(db, &sql),
                        vec![vec![Int(1), Bool(true)], vec![Int(2), Bool(false)]],
                        "{sql} flushed={flush}"
                    );
                }
                for sql in [
                    format!("SELECT count() FROM {ms} WHERE mapContains({name}, 'tier')"),
                    format!("SELECT count() FROM {ms} WHERE NOT mapContains({name}, 'tier')"),
                ] {
                    assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                }
                // The subscript is not `mapContains`: a missing key reads '', which is not NULL.
                let sql = format!("SELECT count() FROM {ms} WHERE {name}['tier'] IS NOT NULL");
                assert_eq!(rows(db, &sql), vec![vec![Int(2)]], "{sql} flushed={flush}");
                // `mapKeys` and `mapValues` read the column they name too.
                let sql =
                    format!("SELECT id, mapKeys({name}), mapValues({name}) FROM {ms} ORDER BY id");
                assert_eq!(
                    rows(db, &sql),
                    vec![
                        vec![
                            Int(1),
                            JsonValue::Array(vec![string("tier")]),
                            JsonValue::Array(vec![string("gold")])
                        ],
                        vec![
                            Int(2),
                            JsonValue::Array(vec![string("other")]),
                            JsonValue::Array(vec![string("x")])
                        ],
                    ],
                    "{sql} flushed={flush}"
                );
                for filter in [
                    format!("{name}['tier'] != 'gold'"),
                    format!("{name}['tier'] NOT IN ('gold')"),
                    format!("{name}['tier'] = ''"),
                ] {
                    for sql in [
                        format!("SELECT count() FROM {ms} WHERE {filter}"),
                        format!("SELECT count() FROM (SELECT * FROM {ms}) WHERE {filter}"),
                        format!("WITH b AS (SELECT * FROM {ms}) SELECT count() FROM b WHERE {filter}"),
                        format!("SELECT count() FROM v_{ms} WHERE {filter}"),
                    ] {
                        assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                    }
                }
                let sql = format!(
                    "SELECT {name}['tier'] AS tier, count() AS c FROM {ms} GROUP BY tier ORDER BY tier"
                );
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![string(""), Int(1)], vec![string("gold"), Int(1)]],
                    "{sql} flushed={flush}"
                );
                let sql = format!(
                    "SELECT b.id, b.{name}['tier'] FROM accounts AS a JOIN {ms} AS b ON a.id = b.id ORDER BY b.id"
                );
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![Int(1), string("gold")], vec![Int(2), string("")]],
                    "{sql} flushed={flush}"
                );
                let sql = format!("SELECT id, {name}['n'] FROM {mi} ORDER BY id");
                assert_eq!(
                    rows(db, &sql),
                    vec![vec![Int(1), Int(5)], vec![Int(2), Int(0)]],
                    "{sql} flushed={flush}"
                );
                let sql = format!("SELECT count() FROM {mi} WHERE {name}['n'] = 0");
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");

                // The full matrix for both value types: filters and GROUP BY through the table,
                // a derived table, a CTE and a view, and a JOIN whose right side is the table, a
                // derived table, a CTE or a view.
                for (table, key, present, default, lit_present, lit_default) in [
                    (&ms, "tier", string("gold"), string(""), "'gold'", "''"),
                    (&mi, "n", Int(5), Int(0), "5", "0"),
                ] {
                    for filter in [
                        format!("{name}['{key}'] != {lit_present}"),
                        format!("{name}['{key}'] NOT IN ({lit_present})"),
                        format!("{name}['{key}'] = {lit_default}"),
                    ] {
                        for sql in [
                            format!("SELECT count() FROM {table} WHERE {filter}"),
                            format!("SELECT count() FROM (SELECT * FROM {table}) WHERE {filter}"),
                            format!(
                                "WITH b AS (SELECT * FROM {table}) SELECT count() FROM b WHERE {filter}"
                            ),
                            format!("SELECT count() FROM v_{table} WHERE {filter}"),
                        ] {
                            assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                        }
                    }
                    for source in [
                        table.to_string(),
                        format!("(SELECT * FROM {table})"),
                        format!("v_{table}"),
                    ] {
                        let sql = format!(
                            "SELECT {name}['{key}'] AS v, count() AS c FROM {source} GROUP BY v ORDER BY v"
                        );
                        assert_eq!(
                            rows(db, &sql),
                            vec![
                                vec![default.clone(), Int(1)],
                                vec![present.clone(), Int(1)]
                            ],
                            "{sql} flushed={flush}"
                        );
                    }
                    for (with, join) in [
                        (String::new(), format!("JOIN {table} AS b ON a.id = b.id")),
                        (
                            String::new(),
                            format!("JOIN (SELECT * FROM {table}) AS b ON a.id = b.id"),
                        ),
                        (
                            format!("WITH bc AS (SELECT * FROM {table}) "),
                            "JOIN bc AS b ON a.id = b.id".to_string(),
                        ),
                        (String::new(), format!("JOIN v_{table} AS b ON a.id = b.id")),
                    ] {
                        let sql = format!(
                            "{with}SELECT b.id, b.{name}['{key}'] FROM accounts AS a {join} ORDER BY b.id"
                        );
                        assert_eq!(
                            rows(db, &sql),
                            vec![
                                vec![Int(1), present.clone()],
                                vec![Int(2), default.clone()]
                            ],
                            "{sql} flushed={flush}"
                        );
                    }
                }
            }
        }
    });
}

/// `mapContains` with a key that is not a string literal, here a column, on a custom `Map`
/// column named like a span attribute map reads that column too: in a projection, a filter, a
/// derived table, a qualified `JOIN` side and an `UPDATE` predicate, before and after a flush.
/// Unless the column is `attributes`, the table also has an `attributes` column that holds the
/// key on both rows, so a call that reads it instead gives a different result.
#[test]
fn span_named_custom_maps_bind_map_contains_with_a_column_key() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE accounts (id UInt64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO accounts VALUES (1, 'one'), (2, 'two')").unwrap();
        for name in SPAN_MAP_NAMES {
            let (other_col, other) = if name == "attributes" {
                ("", "")
            } else {
                (", attributes Map(String, String)", ", map('tier', 'other')")
            };
            let t = format!("mk_{name}");
            db.query(&format!(
                "CREATE TABLE {t} (id UInt64, k String, tag String, {name} Map(String, String){other_col}) ENGINE = MergeTree ORDER BY id"
            ))
            .unwrap();
            db.query(&format!(
                "INSERT INTO {t} VALUES (1, 'tier', 'keep', map('tier', 'gold'){other}), (2, 'tier', 'keep', map('other', 'x'){other})"
            ))
            .unwrap();
            for flush in [false, true] {
                if flush {
                    db.custom_tables().flush_table(&t).unwrap();
                }
                for sql in [
                    format!("SELECT id, mapContains({name}, k) FROM {t} ORDER BY id"),
                    format!(
                        "SELECT id, mapContains({name}, k) FROM (SELECT * FROM {t}) ORDER BY id"
                    ),
                    format!(
                        "SELECT b.id, mapContains(b.{name}, b.k) FROM accounts AS a JOIN {t} AS b ON a.id = b.id ORDER BY b.id"
                    ),
                ] {
                    assert_eq!(
                        rows(db, &sql),
                        vec![vec![Int(1), Bool(true)], vec![Int(2), Bool(false)]],
                        "{sql} flushed={flush}"
                    );
                }
                let sql = format!("SELECT id FROM {t} WHERE mapContains({name}, k)");
                assert_eq!(rows(db, &sql), vec![vec![Int(1)]], "{sql} flushed={flush}");
                let sql = format!("SELECT id FROM {t} WHERE NOT mapContains({name}, k)");
                assert_eq!(rows(db, &sql), vec![vec![Int(2)]], "{sql} flushed={flush}");
            }
            db.query(&format!("UPDATE {t} SET tag = 'missing' WHERE NOT mapContains({name}, k)"))
                .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id, tag FROM {t} ORDER BY id")),
                vec![vec![Int(1), string("keep")], vec![Int(2), string("missing")]],
                "{name}: UPDATE"
            );
        }
    });
}

/// A bound `mapContains`, `mapKeys` or `mapValues` call on a custom `Map` column named like a
/// span attribute map gets the same default column label as the same call on any other `Map`
/// column, not the executor's internal function name.
#[test]
fn span_named_custom_map_functions_keep_their_public_labels() {
    with_db(|db| {
        db.query(
            "CREATE TABLE lbl (id UInt64, k String, attrs_string Map(String, String), plain Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO lbl VALUES (1, 'tier', map('tier', 'gold'), map('tier', 'gold'))")
            .unwrap();
        let columns = |sql: &str| {
            db.query(sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .columns
        };
        for call in [
            "mapContains({m}, 'tier')",
            "mapContains({m}, k)",
            "mapKeys({m})",
            "mapValues({m})",
        ] {
            let labels = |m: &str| columns(&format!("SELECT {} FROM lbl", call.replace("{m}", m)));
            let bound = labels("attrs_string");
            let plain: Vec<String> = labels("plain")
                .iter()
                .map(|c| c.replace("plain", "attrs_string"))
                .collect();
            assert_eq!(bound, plain, "{call}");
            assert!(!bound.iter().any(|c| c.contains("_COLUMN")), "{call}: {bound:?}");
        }
    });
}

/// `UPDATE`, `DELETE`, `ALTER TABLE ... UPDATE` and `ALTER TABLE ... DELETE` predicates on a
/// custom `Map` column named like a span attribute map read that column, with the declared
/// default for a missing key. Each statement runs on unflushed rows and, in a second store, on
/// rows flushed to segments first.
#[test]
fn span_named_custom_maps_bind_in_update_and_delete_predicates() {
    for flush in [false, true] {
        with_uncached_db(|db| span_named_dml_predicates_bind(db, flush));
    }
}

fn span_named_dml_predicates_bind(db: &TrajectDb, flush: bool) {
    {
        for name in SPAN_MAP_NAMES {
            let (ms, mi) = create_span_named_map_tables(db, name);
            if flush {
                db.custom_tables().flush_table(&ms).unwrap();
                db.custom_tables().flush_table(&mi).unwrap();
            }
            db.query(&format!(
                "UPDATE {ms} SET tag = 'defaulted' WHERE {name}['tier'] = ''"
            ))
            .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id, tag FROM {ms} ORDER BY id")),
                vec![vec![Int(1), string("keep")], vec![Int(2), string("defaulted")]],
                "{name} flushed={flush}: UPDATE"
            );
            db.query(&format!("DELETE FROM {ms} WHERE {name}['tier'] != 'gold'"))
                .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id FROM {ms} ORDER BY id")),
                vec![vec![Int(1)]],
                "{name} flushed={flush}: DELETE"
            );
            db.query(&format!(
                "ALTER TABLE {mi} UPDATE tag = 'zero' WHERE {name}['n'] = 0"
            ))
            .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id, tag FROM {mi} ORDER BY id")),
                vec![vec![Int(1), string("keep")], vec![Int(2), string("zero")]],
                "{name} flushed={flush}: ALTER TABLE ... UPDATE"
            );
            db.query(&format!("ALTER TABLE {mi} DELETE WHERE {name}['n'] = 5"))
                .unwrap();
            assert_eq!(
                rows(db, &format!("SELECT id FROM {mi} ORDER BY id")),
                vec![vec![Int(2)]],
                "{name} flushed={flush}: ALTER TABLE ... DELETE"
            );
        }
    }
}

/// `ALTER TABLE ... UPDATE` and `ALTER TABLE ... DELETE` predicates on ordinary `Map` columns
/// (not named like a span attribute map) also return the declared value type's default for a
/// missing key, before and after a flush.
#[test]
fn ordinary_map_alter_predicates_use_declared_defaults() {
    for flush in [false, true] {
        with_uncached_db(|db| {
            db.query("CREATE TABLE billing_alter (id UInt64, tag String, meta Map(String, String), m Map(String, Int64)) ENGINE = MergeTree ORDER BY id").unwrap();
            db.query("INSERT INTO billing_alter VALUES (1, 'keep', map('k', 'v'), map('n', 5)), (2, 'keep', map(), map()), (3, 'keep', map('k', 'w'), map('n', 7))").unwrap();
            if flush {
                db.custom_tables().flush_table("billing_alter").unwrap();
            }
            db.query("ALTER TABLE billing_alter UPDATE tag = 'zero' WHERE m['n'] = 0")
                .unwrap();
            assert_eq!(
                rows(db, "SELECT id, tag FROM billing_alter ORDER BY id"),
                vec![
                    vec![Int(1), string("keep")],
                    vec![Int(2), string("zero")],
                    vec![Int(3), string("keep")],
                ],
                "flushed={flush}: ALTER TABLE ... UPDATE"
            );
            db.query("ALTER TABLE billing_alter DELETE WHERE meta['k'] = ''")
                .unwrap();
            assert_eq!(
                rows(db, "SELECT id FROM billing_alter ORDER BY id"),
                vec![vec![Int(1)], vec![Int(3)]],
                "flushed={flush}: ALTER TABLE ... DELETE"
            );
        });
    }
}

/// Statements run as schema migrations apply the way a replicated log entry does, so there a
/// subscript on a span-named custom `Map` column keeps the span lookup and reads the table's
/// `attributes` column. The same `UPDATE` sent as a query reads the column it names. This pins
/// the exception listed in the `Map` section of docs/reference/data-types.md.
#[test]
fn span_named_subscripts_in_migrations_keep_the_span_lookup() {
    with_uncached_db(|db| {
        let (ms, _) = create_span_named_map_tables(db, "attrs_string");
        let update =
            format!("UPDATE {ms} SET tag = 'changed' WHERE attrs_string['tier'] = 'other'");
        db.query(&update).unwrap();
        assert_eq!(
            rows(db, &format!("SELECT id, tag FROM {ms} ORDER BY id")),
            vec![vec![Int(1), string("keep")], vec![Int(2), string("keep")]],
            "a query reads attrs_string, where no row has tier = 'other'"
        );
        let mig_dir = std::env::temp_dir().join(format!(
            "subscripts-migrations-{}",
            SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&mig_dir).unwrap();
        std::fs::write(mig_dir.join("0001_update.sql"), format!("{update};\n")).unwrap();
        db.apply_migrations_dir(&mig_dir, None).unwrap();
        assert_eq!(
            rows(db, &format!("SELECT id, tag FROM {ms} ORDER BY id")),
            vec![vec![Int(1), string("changed")], vec![Int(2), string("changed")]],
            "a migration reads the attributes column, where every row has tier = 'other'"
        );
        let _ = std::fs::remove_dir_all(mig_dir);
    });
}

/// The span tables keep the span attribute lookup next to a custom table: an unqualified
/// subscript in a `spans` query still returns `NULL` for a missing key.
#[test]
fn span_named_subscripts_on_spans_stay_nullable_next_to_custom_maps() {
    with_uncached_db(|db| {
        db.query(
            "CREATE TABLE ms_spans_neighbour (id UInt64, attrs_string Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO ms_spans_neighbour VALUES (1, map('k', 'v'))").unwrap();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "test".into(),
            start_ns: 1700000000000000000,
            end_ns: 1700000000000000001,
            attributes: BTreeMap::from([("present_key".to_string(), string("v"))]),
            ..Span::default()
        })
        .unwrap();
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            // `mapContains` on `spans` stays the span attribute lookup.
            for (key, want) in [("absent_key", 0), ("present_key", 1)] {
                let sql =
                    format!("SELECT count() FROM spans WHERE mapContains(attrs_string, '{key}')");
                assert_eq!(rows(db, &sql), vec![vec![Int(want)]], "{sql} flushed={flush}");
            }
            assert_eq!(
                rows(
                    db,
                    "SELECT attributes['absent_key'], attrs_string['absent_key'] FROM spans"
                ),
                vec![vec![Null, Null]],
                "flushed={flush}"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM spans WHERE attrs_string['absent_key'] IS NULL"),
                vec![vec![Int(1)]],
                "flushed={flush}"
            );
        }
    });
}

#[test]
fn derived_table_json_path_and_dotted_column_merge_parity() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE ev_json_merge (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO ev_json_merge VALUES (1, '{"name":"outer","user":{"name":"ann"}}')"#,
        )
        .unwrap();

        // Case 1: JSON path over a derived column that is itself a JSON extract expression.
        let q1 = "SELECT u->'name' FROM (SELECT payload->'user' AS u FROM ev_json_merge) s";
        let q1_lim =
            "SELECT u->'name' FROM (SELECT payload->'user' AS u FROM ev_json_merge LIMIT 100) s";
        assert_eq!(rows(db, q1_lim), vec![vec![string("ann")]], "positive control q1");
        assert_eq!(rows(db, q1), vec![vec![string("ann")]], "q1 must match unmerged subquery");

        // Case 2: derived alias shadows physical column name.
        let q2 =
            "SELECT payload->'name' FROM (SELECT payload->'user' AS payload FROM ev_json_merge) s";
        let q2_lim = "SELECT payload->'name' FROM (SELECT payload->'user' AS payload FROM ev_json_merge LIMIT 100) s";
        assert_eq!(rows(db, q2_lim), vec![vec![string("ann")]], "positive control q2");
        assert_eq!(
            rows(db, q2),
            vec![vec![string("ann")]],
            "q2 must read inner payload->'user', not physical outer payload"
        );

        // Case 3: dotted access on renamed derived column.
        let q3 = "SELECT p.name FROM (SELECT payload AS p FROM ev_json_merge) s";
        let q3_lim = "SELECT p.name FROM (SELECT payload AS p FROM ev_json_merge LIMIT 100) s";
        assert_eq!(rows(db, q3_lim), vec![vec![string("outer")]], "positive control q3");
        assert_eq!(rows(db, q3), vec![vec![string("outer")]], "q3 dotted access must rewrite");

        // Case 4: outer WHERE and non-column expression (if()) on derived JSON column.
        let q4 = "SELECT u->'name' FROM (SELECT payload->'user' AS u FROM ev_json_merge) s WHERE u->'name' = 'ann'";
        assert_eq!(rows(db, q4), vec![vec![string("ann")]], "WHERE on derived JSON path");

        let q5 = "SELECT u->'name' FROM (SELECT if(id = 1, payload->'user', payload) AS u FROM ev_json_merge) s";
        assert_eq!(rows(db, q5), vec![vec![string("ann")]], "JSON path over if() derived column");

        // Case 5: plain column rename with -> keeps working (positive control for normal merge).
        let q_plain = "SELECT p->'name' FROM (SELECT payload AS p FROM ev_json_merge) s";
        assert_eq!(rows(db, q_plain), vec![vec![string("outer")]], "plain column rename ->");

        // Sibling: spans.attributes through a derived table.
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "json-derived".into(),
            start_ns: 1700000000000000000,
            end_ns: 1700000000000000001,
            attributes: BTreeMap::from([(
                "user".to_string(),
                JsonValue::Object(BTreeMap::from([("name".to_string(), string("ann"))])),
            )]),
            ..Span::default()
        })
        .unwrap();
        let q_span = "SELECT u->'name' FROM (SELECT attributes->'user' AS u FROM spans) s";
        assert_eq!(rows(db, q_span), vec![vec![string("ann")]], "spans derived JSON path");
    });
}

#[test]
fn custom_table_where_on_select_alias_with_default_extra_columns() {
    with_uncached_db(|db| {
        db.query("CREATE TABLE people_alias (first String, last String) ENGINE = MergeTree ORDER BY first")
            .unwrap();
        db.query("INSERT INTO people_alias VALUES ('Ann', 'Lee'), ('Bob', 'Ray')")
            .unwrap();

        // Positive control table with allow_extra_columns = 0.
        db.query(
            "CREATE TABLE people_strict (first String, last String) ENGINE = MergeTree ORDER BY first SETTINGS allow_extra_columns = 0",
        )
        .unwrap();
        db.query("INSERT INTO people_strict VALUES ('Ann', 'Lee'), ('Bob', 'Ray')")
            .unwrap();

        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("people_alias").unwrap();
                db.custom_tables().flush_table("people_strict").unwrap();
            }

            // Positive controls: '=' on default table and LIKE on strict table.
            assert_eq!(
                rows(
                    db,
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name = 'Ann Lee'"
                ),
                vec![vec![string("Ann Lee")]],
                "positive control '=' flushed={flush}"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT concat(first, ' ', last) AS full_name FROM people_strict WHERE full_name LIKE 'Ann%'"
                ),
                vec![vec![string("Ann Lee")]],
                "positive control strict LIKE flushed={flush}"
            );

            // Operators that must not push an undeclared SELECT alias as an extra column.
            for (label, sql, want) in [
                (
                    "LIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name LIKE 'Ann%'",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "ILIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name ILIKE 'ann%'",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "NOT LIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name NOT LIKE 'Bob%'",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "IS NOT NULL",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name IS NOT NULL ORDER BY full_name",
                    vec![vec![string("Ann Lee")], vec![string("Bob Ray")]],
                ),
                (
                    "NOT IN",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE full_name NOT IN ('Bob Ray')",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "startsWith",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE startsWith(full_name, 'Ann')",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "position(lower(...))",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE position(lower(full_name), 'ann') > 0",
                    vec![vec![string("Ann Lee")]],
                ),
                (
                    "GROUP BY with alias WHERE LIKE",
                    "SELECT concat(first, ' ', last) AS full_name, count() FROM people_alias WHERE full_name LIKE 'Ann%' GROUP BY full_name",
                    vec![vec![string("Ann Lee"), Int(1)]],
                ),
                (
                    "declared col AND alias LIKE",
                    "SELECT concat(first, ' ', last) AS full_name FROM people_alias WHERE first = 'Ann' AND full_name LIKE 'Ann%'",
                    vec![vec![string("Ann Lee")]],
                ),
            ] {
                assert_eq!(
                    rows(db, sql),
                    want,
                    "SELECT alias WHERE ({label}) failed on default table flushed={flush}"
                );
            }
        }
    });
}

#[test]
fn dotted_attr_queries_do_not_prune_by_builtin_column_hints() {
    with_uncached_db(|db| {
        let builtin_tid = TraceId::from_hex("000000000000000000000000000000a1").unwrap();
        let attr_tid = TraceId::from_hex("000000000000000000000000000000b2").unwrap();
        let mut sp = Span {
            trace_id: builtin_tid,
            span_id: SpanId::new_random(),
            name: "llm.call".into(),
            model: "gpt-4o".into(),
            cost_usd: 1.0,
            start_ns: 1_790_000_000_000_000_000,
            end_ns: 1_790_000_000_001_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("model".into(), JsonValue::String("claude-x".into()));
        sp.attributes.insert(
            "gen_ai.request.model".into(),
            JsonValue::String("claude-x".into()),
        );
        sp.attributes.insert("cost".into(), JsonValue::Int(9));
        sp.attributes
            .insert("trace_id".into(), JsonValue::String(attr_tid.to_hex()));
        db.ingest_spans(vec![sp]).unwrap();

        let tid_sql = format!(
            "SELECT count() FROM spans WHERE attrs_string.trace_id IN ('{}')",
            attr_tid.to_hex()
        );
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            for sql in [
                "SELECT count() FROM spans WHERE attrs_string.model = 'claude-x'",
                "SELECT count() FROM spans WHERE spans.attrs_string.model = 'claude-x'",
                "SELECT count() FROM spans WHERE attributes.model = 'claude-x'",
                "SELECT count() FROM spans WHERE attributes.gen_ai.request.model = 'claude-x'",
                "SELECT count() FROM spans WHERE attrs_number.cost > 5",
                "SELECT count() FROM spans WHERE attrs_string.model LIKE '%claude%'",
                tid_sql.as_str(),
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![Int(1)]],
                    "{sql} failed with flushed={flush}"
                );
            }
            // Positive controls: built-in columns still evaluate against built-in fields.
            assert_eq!(
                rows(db, "SELECT count() FROM spans WHERE model = 'gpt-4o'"),
                vec![vec![Int(1)]],
                "built-in model hit failed with flushed={flush}"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM spans WHERE model = 'claude-x'"),
                vec![vec![Int(0)]],
                "built-in model miss failed with flushed={flush}"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM spans WHERE cost > 5"),
                vec![vec![Int(0)]],
                "built-in cost miss failed with flushed={flush}"
            );
        }
    });
}

#[test]
fn dotted_attr_tenant_keys_preserve_segment_pruning() {
    with_uncached_db(|db| {
        for i in 0..5u64 {
            let mut sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("seg_{i}"),
                model: "gpt-4o".into(),
                start_ns: 1_790_000_000_000_000_000 + i * 1_000_000,
                end_ns: 1_790_000_000_000_500_000 + i * 1_000_000,
                ..Default::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(format!("proj_{i}")));
            sp.attributes
                .insert("org_id".into(), JsonValue::String(format!("org_{i}")));
            sp.attributes
                .insert("workspace_id".into(), JsonValue::String(format!("ws_{i}")));
            if i == 4 {
                sp.attributes.insert(
                    "gcp.project_id".into(),
                    JsonValue::String("proj_nested".into()),
                );
                sp.attributes
                    .insert("Project_ID".into(), JsonValue::String("proj_upper".into()));
            }
            db.ingest_spans(vec![sp]).unwrap();
            db.flush().unwrap();
        }

        // Exact `project_id`, `org_id`, and `workspace_id` dotted predicates must prune flushed segments.
        for sql in [
            "SELECT count() FROM spans WHERE attributes.project_id = 'proj_1'",
            "SELECT count() FROM spans WHERE attrs_string.project_id = 'proj_1'",
            "SELECT count() FROM spans WHERE spans.attributes.project_id = 'proj_1'",
            "SELECT count() FROM spans WHERE 'proj_1' = attributes.project_id",
            "SELECT count() FROM spans WHERE attributes.org_id = 'org_2'",
            "SELECT count() FROM spans WHERE attrs_string.org_id = 'org_2'",
            "SELECT count() FROM spans WHERE spans.attrs_string.org_id = 'org_2'",
            "SELECT count() FROM spans WHERE attributes.workspace_id = 'ws_3'",
            "SELECT count() FROM spans WHERE attrs_string.workspace_id = 'ws_3'",
            "SELECT count() FROM spans WHERE spans.attributes.workspace_id = 'ws_3'",
        ] {
            let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(res.rows, vec![vec![Int(1)]], "{sql}: unexpected row count");
            assert!(
                res.segments_pruned > 0,
                "{sql}: expected segments_pruned > 0 across 5 flushed segments, got {}",
                res.segments_pruned
            );
        }

        for (sql, expected_name) in [
            (
                "SELECT name FROM spans WHERE attributes.project_id = 'proj_1'",
                "seg_1",
            ),
            (
                "SELECT name FROM spans WHERE attributes.org_id = 'org_2'",
                "seg_2",
            ),
            (
                "SELECT name FROM spans WHERE attributes.workspace_id = 'ws_3'",
                "seg_3",
            ),
        ] {
            let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(res.rows, vec![vec![string(expected_name)]], "{sql}");
            assert!(
                res.segments_pruned > 0,
                "{sql}: expected segments_pruned > 0, got {}",
                res.segments_pruned
            );
        }

        // Nested and differently cased keys must NOT emit the tenant hint or falsely prune segment 4.
        for sql in [
            "SELECT count() FROM spans WHERE attributes.gcp.project_id = 'proj_nested'",
            "SELECT count() FROM spans WHERE attributes.Project_ID = 'proj_upper'",
        ] {
            let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(res.rows, vec![vec![Int(1)]], "{sql}: must not prune segment 4");
            assert_eq!(
                res.segments_pruned, 0,
                "{sql}: expected no tenant-index pruning"
            );
        }
    });
}

#[test]
fn derived_spans_alias_attribute_map_queries_merge_and_vectorize() {
    use trajectdb::model::span::SpanStatus;
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;

    let run_counted = |db: &TrajectDb, sql: &str| -> (Vec<String>, Vec<Vec<JsonValue>>, u64) {
        let qctx = db.default_query_ctx(None);
        let res = execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "", &qctx)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        (res.columns, res.rows, qctx.exec_stats.vectorized_span_aggs())
    };

    with_uncached_db(|db| {
        let make_span = |name: &str,
                         status: SpanStatus,
                         region: &str,
                         tier: &str,
                         attr_status: &str,
                         project_id: &str,
                         score: i64,
                         ok: bool,
                         tokens: u64,
                         ts: u64| {
            Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: name.into(),
                status,
                start_ns: ts,
                end_ns: ts + 1_000,
                input_tokens: tokens,
                output_tokens: 0,
                attributes: BTreeMap::from([
                    ("region".to_string(), string(region)),
                    ("tier".to_string(), string(tier)),
                    ("status".to_string(), string(attr_status)),
                    ("project_id".to_string(), string(project_id)),
                    ("score".to_string(), Int(score)),
                    ("ok".to_string(), Bool(ok)),
                ]),
                ..Span::default()
            }
        };

        db.ingest_span(make_span(
            "s1",
            SpanStatus::Ok,
            "eu",
            "gold",
            "attr_a",
            "proj_1",
            20,
            true,
            100,
            1_700_000_000_000_000_000,
        ))
        .unwrap();
        db.ingest_span(make_span(
            "s2",
            SpanStatus::Error,
            "eu",
            "gold",
            "attr_b",
            "proj_2",
            30,
            true,
            200,
            1_700_000_000_000_001_000,
        ))
        .unwrap();
        db.ingest_span(make_span(
            "s3",
            SpanStatus::Ok,
            "us",
            "silver",
            "attr_c",
            "proj_1",
            5,
            false,
            50,
            1_700_000_000_000_002_000,
        ))
        .unwrap();

        db.query(
            "CREATE TABLE ct_attr_ctrl (id Int64, name String, attributes Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "INSERT INTO ct_attr_ctrl VALUES (1, 's1', map('region', 'eu', 'tier', 'gold')), (2, 's2', map('region', 'eu', 'tier', 'gold')), (3, 's3', map('region', 'us', 'tier', 'silver'))",
        )
        .unwrap();

        db.query(
            "CREATE TABLE ct_json_map (id Int64, attrs_string JSON, attributes Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            r#"INSERT INTO ct_json_map VALUES (1, '{"tier":"platinum"}', map('tier', 'bronze'))"#,
        )
        .unwrap();

        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }

            // Aliased attribute-map subscripts and dotted lookups return 2 and take the vectorized span aggregation path.
            for (label, sql) in [
                (
                    "attrs_string subscript with alias",
                    "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'",
                ),
                (
                    "attrs_string dotted with alias",
                    "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string.region = 'eu'",
                ),
                (
                    "attributes subscript with alias (Query 4)",
                    "SELECT count() FROM (SELECT attributes, start_time FROM spans) AS s WHERE s.attributes['region'] = 'eu'",
                ),
                (
                    "attrs_string subscript nested two levels",
                    "SELECT count() FROM (SELECT attrs_string FROM (SELECT attrs_string FROM spans) AS s1) AS s2 WHERE s2.attrs_string['region'] = 'eu'",
                ),
                (
                    "attrs_string subscript nested two levels with inner alias",
                    "SELECT count() FROM (SELECT s1.attrs_string FROM (SELECT attrs_string FROM spans) AS s1) AS s2 WHERE s2.attrs_string['region'] = 'eu'",
                ),
                (
                    "attrs_string over spans.attrs_string",
                    "SELECT count() FROM (SELECT spans.attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'",
                ),
                (
                    "attrs_string AS attributes",
                    "SELECT count() FROM (SELECT attrs_string AS attributes FROM spans) AS s WHERE s.attributes['region'] = 'eu'",
                ),
                (
                    "count() AS attributes with attrs_string filter",
                    "SELECT count() AS attributes FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'",
                ),
                (
                    "attrs_number subscript",
                    "SELECT count() FROM (SELECT attrs_number FROM spans) AS s WHERE s.attrs_number['score'] > 10",
                ),
                (
                    "attrs_number dotted",
                    "SELECT count() FROM (SELECT attrs_number FROM spans) AS s WHERE s.attrs_number.score > 10",
                ),
                (
                    "attrs_bool dotted = 1",
                    "SELECT count() FROM (SELECT attrs_bool FROM spans) AS s WHERE s.attrs_bool.ok = 1",
                ),
                (
                    "attrs_bool subscript = true",
                    "SELECT count() FROM (SELECT attrs_bool FROM spans) AS s WHERE s.attrs_bool['ok'] = true",
                ),
                (
                    "attributes_extra subscript",
                    "SELECT count() FROM (SELECT attributes_extra FROM spans) AS s WHERE s.attributes_extra['region'] = 'eu'",
                ),
            ] {
                let (_, got, vec_aggs) = run_counted(db, sql);
                assert_eq!(got, vec![vec![Int(2)]], "{label} (flushed={flush})");
                assert_eq!(
                    vec_aggs, 1,
                    "{label} must use vectorized span aggregation (flushed={flush})"
                );
            }

            // Additional return-2 cases: inner alias, next to `upper(name) AS attributes`,
            // inner JOIN with `sp.attrs_string`, and `s.attributes->'tier' = 'gold'` with `sp.`.
            for (label, sql) in [
                (
                    "bare outer lookup over inner-aliased sp.attrs_string",
                    "SELECT count() FROM (SELECT sp.attrs_string FROM spans AS sp) AS s WHERE attrs_string['region'] = 'eu'",
                ),
                (
                    "s.attrs_string['region'] next to upper(name) AS attributes",
                    "SELECT count() FROM (SELECT upper(s.name) AS attributes FROM (SELECT name, attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu') AS t",
                ),
                (
                    "s.attrs_string['region'] over inner JOIN with sp.attrs_string",
                    "SELECT count() FROM (SELECT sp.attrs_string FROM spans AS sp JOIN ct_attr_ctrl AS ct ON sp.name = ct.name) AS s WHERE s.attrs_string['region'] = 'eu'",
                ),
                (
                    "s.attrs_string['region'] AND s.attributes->'tier' = 'gold' with sp. inside",
                    "SELECT count() FROM (SELECT sp.attrs_string, sp.attributes FROM spans AS sp) AS s WHERE s.attrs_string['region'] = 'eu' AND s.attributes->'tier' = 'gold'",
                ),
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![Int(2)]],
                    "{label} (flushed={flush})"
                );
            }

            // Also verify `upper(s.name) AS attributes` directly on the same SELECT level.
            assert_eq!(
                rows(
                    db,
                    "SELECT upper(s.name) AS attributes, count() FROM (SELECT name, attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu' GROUP BY upper(s.name) ORDER BY attributes",
                ),
                vec![
                    vec![string("S1"), Int(1)],
                    vec![string("S2"), Int(1)],
                ],
                "upper(s.name) AS attributes alongside s.attrs_string['region'] (flushed={flush})"
            );

            // Grouped queries with sum/ORDER BY/HAVING and `count() AS attributes`.
            assert_eq!(
                rows(
                    db,
                    "SELECT sum(s.total_tokens) AS total_tokens, s.attrs_string['region'] FROM (SELECT total_tokens, attrs_string FROM spans) AS s GROUP BY s.attrs_string['region'] ORDER BY sum(s.total_tokens) DESC",
                ),
                vec![
                    vec![JsonValue::Float(300.0), string("eu")],
                    vec![JsonValue::Float(50.0), string("us")],
                ],
                "sum(total_tokens) AS total_tokens GROUP BY s.attrs_string['region'] ORDER BY sum DESC (flushed={flush})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT sum(s.total_tokens) AS total_tokens, s.attrs_string['region'] FROM (SELECT total_tokens, attrs_string FROM spans) AS s GROUP BY s.attrs_string['region'] HAVING sum(s.total_tokens) > 100 ORDER BY sum(s.total_tokens) DESC",
                ),
                vec![vec![JsonValue::Float(300.0), string("eu")]],
                "sum(total_tokens) AS total_tokens GROUP BY s.attrs_string['region'] with HAVING (flushed={flush})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count() AS attributes, s.attrs_string['region'] AS region FROM (SELECT attrs_string FROM spans) AS s GROUP BY s.attrs_string['region'] ORDER BY s.attrs_string['region']",
                ),
                vec![
                    vec![Int(2), string("eu")],
                    vec![Int(1), string("us")],
                ],
                "count() AS attributes, s.attrs_string['region'] AS region ORDER BY s.attrs_string['region'] (flushed={flush})"
            );

            // `s.attrs_string['status']` and dotted `s.attrs_string.status` next to `s.status`
            // (including GROUP BY + HAVING s.status = 'OK' and non-vectorized ORDER BY s.start_ns).
            assert_eq!(
                rows(
                    db,
                    "SELECT s.attrs_string['status'], s.status FROM (SELECT attrs_string, status, start_ns FROM spans) AS s ORDER BY s.start_ns",
                ),
                vec![
                    vec![string("attr_a"), string("OK")],
                    vec![string("attr_b"), string("ERROR")],
                    vec![string("attr_c"), string("OK")],
                ],
                "s.attrs_string['status'] alongside s.status simple SELECT (flushed={flush})"
            );
            // Dotted `attrs_string.*` on whole span rows resolves via `span_attr_value`.
            assert_eq!(
                rows(
                    db,
                    "SELECT s.attrs_string.status, s.status FROM (SELECT attrs_string, status, start_ns FROM spans) AS s ORDER BY s.start_ns",
                ),
                vec![
                    vec![string("attr_a"), string("OK")],
                    vec![string("attr_b"), string("ERROR")],
                    vec![string("attr_c"), string("OK")],
                ],
                "s.attrs_string.status alongside s.status non-vectorized ORDER BY (flushed={flush})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT DISTINCT s.attrs_string.region FROM (SELECT attrs_string FROM spans) AS s ORDER BY s.attrs_string.region",
                ),
                vec![vec![string("eu")], vec![string("us")]],
                "SELECT DISTINCT s.attrs_string.region returns attribute values (flushed={flush})"
            );
            let (_, st_gb_rows, st_gb_vec) = run_counted(
                db,
                "SELECT s.attrs_string.status, s.status, count() FROM (SELECT attrs_string, status FROM spans) AS s GROUP BY s.attrs_string.status, s.status ORDER BY s.attrs_string.status",
            );
            assert_eq!(
                st_gb_rows,
                vec![
                    vec![string("attr_a"), string("OK"), Int(1)],
                    vec![string("attr_b"), string("ERROR"), Int(1)],
                    vec![string("attr_c"), string("OK"), Int(1)],
                ],
                "s.attrs_string.status alongside s.status GROUP BY (flushed={flush})"
            );
            assert_eq!(
                st_gb_vec, 1,
                "s.attrs_string.status alongside s.status GROUP BY must vectorize (flushed={flush})"
            );
            let (_, having_rows, having_vec) = run_counted(
                db,
                "SELECT s.attrs_string.status, s.status, count() FROM (SELECT attrs_string, status FROM spans) AS s GROUP BY s.attrs_string.status, s.status HAVING s.status = 'OK' ORDER BY s.attrs_string.status",
            );
            assert_eq!(
                having_rows,
                vec![
                    vec![string("OK"), string("OK"), Int(1)],
                    vec![string("OK"), string("OK"), Int(1)],
                ],
                "GROUP BY s.attrs_string.status, s.status HAVING s.status = 'OK' matches v1.13.2 (flushed={flush})"
            );
            assert_eq!(
                having_vec, 1,
                "GROUP BY s.attrs_string.status, s.status HAVING s.status = 'OK' must vectorize (flushed={flush})"
            );

            // GROUP BY and ORDER BY with dotted alias.
            let (_, gb_rows, gb_vec) = run_counted(
                db,
                "SELECT s.attrs_string.region, count() FROM (SELECT attrs_string FROM spans) AS s GROUP BY s.attrs_string.region ORDER BY s.attrs_string.region",
            );
            assert_eq!(
                gb_rows,
                vec![vec![string("eu"), Int(2)], vec![string("us"), Int(1)]],
                "GROUP BY / ORDER BY dotted alias (flushed={flush})"
            );
            assert_eq!(
                gb_vec, 1,
                "GROUP BY dotted alias must use vectorized span aggregation (flushed={flush})"
            );

            // As base behavior, not worse:
            // - `s.attributes_extra.model` returns 0 when no extension column exists.
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM (SELECT attributes_extra FROM spans) AS s WHERE s.attributes_extra.model = 'gpt-4'",
                ),
                vec![vec![Int(0)]],
                "s.attributes_extra.model without extension column returns 0 (flushed={flush})"
            );
            // - `SELECT s.attributes.status ... ORDER BY s.status` sorts by span status ('ERROR' < 'OK'),
            //   NOT by attribute status ('attr_a' < 'attr_b' < 'attr_c'), both directly and via `status AS st`.
            let ord_status = rows(
                db,
                "SELECT s.attributes.status, s.status FROM (SELECT attributes, status, start_ns FROM spans) AS s ORDER BY s.status, s.start_ns",
            );
            assert_eq!(
                ord_status,
                vec![
                    vec![string("attr_b"), string("ERROR")],
                    vec![string("attr_a"), string("OK")],
                    vec![string("attr_c"), string("OK")],
                ],
                "ORDER BY s.status must sort by span status, not attributes.status (flushed={flush})"
            );
            let ord_st = rows(
                db,
                "SELECT s.attributes.status, s.st FROM (SELECT attributes, status AS st, start_ns FROM spans) AS s ORDER BY s.st, s.start_ns",
            );
            assert_eq!(
                ord_st,
                vec![
                    vec![string("attr_b"), string("ERROR")],
                    vec![string("attr_a"), string("OK")],
                    vec![string("attr_c"), string("OK")],
                ],
                "ORDER BY s.st with inner status AS st must sort by span status (flushed={flush})"
            );
            // - `LIMIT 1 BY s.attributes.status` stays intact.
            assert_eq!(
                rows(
                    db,
                    "SELECT s.attributes.status, s.name FROM (SELECT attributes, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attributes.status",
                ),
                vec![
                    vec![string("attr_a"), string("s1")],
                    vec![string("attr_b"), string("s2")],
                    vec![string("attr_c"), string("s3")],
                ],
                "LIMIT 1 BY s.attributes.status (flushed={flush})"
            );
            // - `s.attrs_string['tier']` through two levels over custom table with JSON `attrs_string` next to `attributes`.
            assert_eq!(
                rows(
                    db,
                    "SELECT s2.attrs_string['tier'] FROM (SELECT attrs_string, attributes FROM (SELECT attrs_string, attributes FROM ct_json_map) s1) s2",
                ),
                vec![vec![string("platinum")]],
                "two-level custom table JSON attrs_string next to attributes (flushed={flush})"
            );
            // - Custom table in a JOIN with `s.attributes['missing'] = ''`.
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM (SELECT ct.attributes FROM spans AS sp JOIN ct_attr_ctrl AS ct ON sp.name = ct.name) AS s WHERE s.attributes['missing'] = ''",
                ),
                vec![vec![Int(3)]],
                "custom table in JOIN keeps Map missing-key empty string (flushed={flush})"
            );
            // - `count() AS attributes, s.attributes['tier']` over custom Map.
            assert_eq!(
                rows(
                    db,
                    "SELECT count() AS attributes, s.attributes['tier'] FROM (SELECT attributes FROM ct_attr_ctrl) AS s GROUP BY s.attributes['tier'] ORDER BY s.attributes['tier']",
                ),
                vec![
                    vec![Int(2), string("gold")],
                    vec![Int(1), string("silver")],
                ],
                "count() AS attributes alongside s.attributes['tier'] over custom Map (flushed={flush})"
            );
            // - Control: custom table `attributes Map(String, String)` keeps missing-key empty string.
            assert_eq!(
                rows(
                    db,
                    "SELECT s.attributes['missing'] FROM (SELECT attributes FROM ct_attr_ctrl WHERE id = 1) s",
                ),
                vec![vec![string("")]],
                "custom table attributes control (flushed={flush})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT s2.attributes['missing'] FROM (SELECT attributes FROM (SELECT attributes FROM ct_attr_ctrl WHERE id = 1) s1) s2",
                ),
                vec![vec![string("")]],
                "nested custom table attributes control (flushed={flush})"
            );

            // Column names: `concat(s.name, s.attrs_string['region'])` never leaks `__tdb_map_0`,
            // and `s.attrs_string.project_id` keeps full old text alone and `project_id` with GROUP BY.
            let (concat_cols, concat_rows, _) = run_counted(
                db,
                "SELECT concat(s.name, s.attrs_string['region']) FROM (SELECT name, attrs_string, start_ns FROM spans) AS s ORDER BY s.start_ns",
            );
            assert_eq!(
                concat_cols,
                vec!["CONCAT(name,s.attributes->region)".to_string()],
                "concat column name must match original expression and never leak placeholder (flushed={flush})"
            );
            assert_eq!(
                concat_rows,
                vec![
                    vec![string("s1eu")],
                    vec![string("s2eu")],
                    vec![string("s3us")],
                ],
                "concat values (flushed={flush})"
            );
            let (pid_cols, pid_rows, _) = run_counted(
                db,
                "SELECT s.attrs_string.project_id FROM (SELECT attrs_string FROM spans) AS s",
            );
            assert_eq!(
                pid_cols,
                vec!["project_id".to_string()],
                "non-grouped s.attrs_string.project_id is named project_id (flushed={flush})"
            );
            assert_eq!(pid_rows.len(), 3);
            let (pid_gb_cols, pid_gb_rows, _) = run_counted(
                db,
                "SELECT s.attrs_string.project_id, count() FROM (SELECT attrs_string FROM spans) AS s GROUP BY s.attrs_string.project_id ORDER BY s.attrs_string.project_id",
            );
            assert_eq!(
                pid_gb_cols[0], "project_id",
                "grouped s.attrs_string.project_id uses bare key name (flushed={flush})"
            );
            assert_eq!(
                pid_gb_rows,
                vec![
                    vec![string("proj_1"), Int(2)],
                    vec![string("proj_2"), Int(1)],
                ],
                "grouped s.attrs_string.project_id values (flushed={flush})"
            );
        }

        // Materialized view in a standalone migration on one server with `s.attrs_string.region`.
        let mig_dir = std::env::temp_dir().join(format!(
            "trajectdb_derived_alias_mv_mig_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&mig_dir).unwrap();
        std::fs::write(
            mig_dir.join("0001_mv_derived_alias.sql"),
            "CREATE MATERIALIZED VIEW mv_derived_alias_region AS SELECT count() AS c FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string.region = 'eu';\n",
        )
        .unwrap();
        let applied = db.apply_migrations_dir(&mig_dir, None).unwrap();
        let _ = std::fs::remove_dir_all(&mig_dir);
        assert_eq!(applied.len(), 1);
        assert_eq!(
            rows(db, "SELECT c FROM mv_derived_alias_region"),
            vec![vec![Int(2)]],
            "standalone migration MV with s.attrs_string.region must populate 2"
        );
    });

    // Name-clash tests with spans named 'a' and 'A' (both `region = 'eu'`):
    // 1. `GROUP BY s.attributes['region'], s.name` with outer alias `upper(s.name) AS name`.
    // 2. `WHERE s.attributes_extra['region'] = 'eu' GROUP BY s.name` when inner also selects `attributes`.
    with_uncached_db(|db| {
        for (idx, name) in ["a", "A"].iter().enumerate() {
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: (*name).into(),
                start_ns: 1_700_000_000_000_000_000 + (idx as u64) * 1_000,
                end_ns: 1_700_000_000_000_001_000 + (idx as u64) * 1_000,
                attributes: BTreeMap::from([("region".to_string(), string("eu"))]),
                ..Span::default()
            })
            .unwrap();
        }
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            let res1 = db
                .query("SELECT upper(s.name) AS name, s.attributes['region'], count() FROM (SELECT name, attributes FROM spans) AS s GROUP BY s.attributes['region'], s.name")
                .unwrap();
            assert_eq!(res1.columns[0], "name", "visible column name preserved (flushed={flush})");
            assert_eq!(
                res1.rows,
                vec![
                    vec![string("A"), string("eu"), Int(1)],
                    vec![string("A"), string("eu"), Int(1)],
                ],
                "GROUP BY s.attributes['region'], s.name separates distinct span names (flushed={flush})"
            );
            let res2 = db
                .query("SELECT upper(s.name) AS name, count() FROM (SELECT name, start_ns, attributes, attributes_extra FROM spans) AS s WHERE s.attributes_extra['region'] = 'eu' GROUP BY s.name")
                .unwrap();
            assert_eq!(res2.columns, vec!["name", "COUNT()"], "visible columns preserved (flushed={flush})");
            assert_eq!(
                res2.rows,
                vec![
                    vec![string("A"), Int(1)],
                    vec![string("A"), Int(1)],
                ],
                "attributes_extra lookup with inner attributes separates distinct span names (flushed={flush})"
            );
        }
    });

    // Extension column `attributes_extra` on `spans`: typed JSON path `.:String` and dotted
    // `s.attributes_extra.custom_key` both preserve reading the extension column.
    with_uncached_db(|db| {
        db.query("ALTER TABLE spans ADD COLUMN IF NOT EXISTS attributes_extra String DEFAULT '{}'")
            .unwrap();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "ext_span".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_001_000,
            attributes: BTreeMap::from([(
                "attributes_extra".to_string(),
                string(r#"{"gen_ai":{"request":{"model":"gpt-4o"}},"custom_key":"custom_val"}"#),
            )]),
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
                    "SELECT s.attributes_extra.gen_ai.request.model.:String FROM (SELECT attributes_extra FROM spans) AS s",
                ),
                vec![vec![string("gpt-4o")]],
                "s.attributes_extra.gen_ai.request.model.:String must read extension column (flushed={flush})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT s.attributes_extra.custom_key FROM (SELECT attributes_extra FROM spans) AS s",
                ),
                vec![vec![string("custom_val")]],
                "s.attributes_extra.custom_key must read extension column (flushed={flush})"
            );
        }
    });
}
#[test]
fn derived_exact_name_rewrite_matrix_flushed_and_unflushed() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::model::span::SpanStatus;

    with_uncached_db(|db| {
        let t1 = TraceId::from_hex("00000000000000000000000000000011").unwrap();
        let t2 = TraceId::from_hex("00000000000000000000000000000022").unwrap();
        let t3 = TraceId::from_hex("00000000000000000000000000000033").unwrap();

        let make_span = |tid: TraceId,
                         name: &str,
                         status: SpanStatus,
                         region: &str,
                         tier: &str,
                         project_id: &str,
                         env: &str,
                         attr_status: &str,
                         req_model: &str,
                         resp_model: &str,
                         ok: bool,
                         score: i64,
                         city: &str,
                         tags: Vec<String>,
                         ts: u64| {
            let mut attrs = BTreeMap::new();
            attrs.insert("region".to_string(), string(region));
            attrs.insert("tier".to_string(), string(tier));
            attrs.insert("project_id".to_string(), string(project_id));
            attrs.insert("environment".to_string(), string(env));
            attrs.insert("status".to_string(), string(attr_status));
            attrs.insert("model".to_string(), string("claude-x"));
            attrs.insert("gen_ai.request.model".to_string(), string(req_model));
            attrs.insert("gen_ai.response.model".to_string(), string(resp_model));
            attrs.insert("ok".to_string(), Bool(ok));
            attrs.insert("score".to_string(), Int(score));
            attrs.insert("user".to_string(), string(r#"{"name":"ann"}"#));
            Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: name.into(),
                status,
                model: "gpt-4o".into(),
                tool_args: format!(r#"{{"city":"{city}"}}"#),
                tags,
                start_ns: ts,
                end_ns: ts + 1_000,
                attributes: attrs,
                ..Span::default()
            }
        };

        db.ingest_span(make_span(
            t1,
            "s1",
            SpanStatus::Ok,
            "eu",
            "gold",
            "p1",
            "prod",
            "attr_a",
            "req_2",
            "resp_1",
            true,
            11,
            "Paris",
            vec!["eu".into(), "gold".into()],
            1_700_000_000_000_000_000,
        ))
        .unwrap();
        db.ingest_span(make_span(
            t2,
            "s2",
            SpanStatus::Error,
            "eu",
            "gold",
            "p1",
            "prod",
            "attr_b",
            "req_1",
            "resp_3",
            true,
            12,
            "Paris",
            vec!["eu".into(), "gold".into()],
            1_700_000_000_000_001_000,
        ))
        .unwrap();
        db.ingest_span(make_span(
            t3,
            "s3",
            SpanStatus::Ok,
            "us",
            "silver",
            "p2",
            "dev",
            "attr_c",
            "req_3",
            "resp_2",
            false,
            5,
            "Berlin",
            vec!["us".into(), "silver".into()],
            1_700_000_000_000_002_000,
        ))
        .unwrap();

        db.query(
            "CREATE TABLE ct_m (id Int64, name String, attributes Map(String, String), attrs_string Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "INSERT INTO ct_m VALUES (1, 's1', map('region', 'eu', 'tier', 'gold'), map('region', 'eu')), (2, 's2', map('region', 'eu', 'tier', 'gold'), map('region', 'eu')), (3, 's3', map('region', 'us', 'tier', 'silver'), map('region', 'us'))",
        )
        .unwrap();

        db.query(
            "CREATE TABLE ct_j (id Int64, name String, attrs_string JSON, attributes Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            r#"INSERT INTO ct_j VALUES (1, 's1', '{"region":"eu","tier":"platinum"}', map('region', 'us', 'tier', 'bronze'))"#,
        )
        .unwrap();

        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }

            // Group 1: exact lookups, renames, qualifiers, JOINs, tool_args, mapContains, promoted attrs, flushed model.
            for (label, sql) in [
                ("s.attrs_string['region']", "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("s.attrs_string.region", "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string.region = 'eu'"),
                ("s.attrs_string->'region'", "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string->'region' = 'eu'"),
                ("s.attributes['region']", "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes['region'] = 'eu'"),
                ("over sp.", "SELECT count() FROM (SELECT sp.attrs_string FROM spans AS sp) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("over SP. with alias sp", "SELECT count() FROM (SELECT SP.attrs_string FROM spans AS sp) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("over SP. with alias sp in JOIN", "SELECT count() FROM (SELECT SP.attrs_string FROM spans AS sp JOIN ct_m AS c ON sp.name = c.name) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("over spans.", "SELECT count() FROM (SELECT spans.attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("attrs_string AS attributes", "SELECT count() FROM (SELECT attrs_string AS attributes FROM spans) AS s WHERE s.attributes['region'] = 'eu'"),
                ("attributes AS attrs_string", "SELECT count() FROM (SELECT attributes AS attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("attrs_string AS m with s.m->'region'", "SELECT count() FROM (SELECT attrs_string AS m FROM spans) AS s WHERE s.m->'region' = 'eu'"),
                ("m AS attrs_string over two levels", "SELECT count() FROM (SELECT m AS attrs_string FROM (SELECT attrs_string AS m FROM spans) AS s1) AS s2 WHERE s2.attrs_string['region'] = 'eu'"),
                ("next to upper(name) AS attributes", "SELECT count() FROM (SELECT upper(name) AS attributes, attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("count() AS attributes", "SELECT count() AS attributes FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("inner JOIN", "SELECT count() FROM (SELECT sp.attrs_string FROM spans AS sp JOIN ct_m AS c ON sp.name = c.name) AS s WHERE s.attrs_string['region'] = 'eu'"),
                ("s.tool_args->'city' over sp. 1 level", "SELECT count() FROM (SELECT sp.tool_args FROM spans AS sp) AS s WHERE s.tool_args->'city' = 'Paris'"),
                ("s.tool_args->'city' over sp. 2 levels", "SELECT count() FROM (SELECT tool_args FROM (SELECT sp.tool_args FROM spans AS sp) AS s1) AS s2 WHERE s2.tool_args->'city' = 'Paris'"),
            ] {
                assert_eq!(rows(db, sql), vec![vec![Int(2)]], "{label} (flushed={flush}): {sql}");
            }
            assert_eq!(
                rows(db, "SELECT s.attributes FROM (SELECT upper(name) AS attributes, attrs_string, start_ns FROM spans) AS s WHERE s.attrs_string['region'] = 'eu' ORDER BY s.start_ns"),
                vec![vec![string("S1")], vec![string("S2")]],
                "SELECT s.attributes next to upper(name) AS attributes (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE mapContains(s.attrs_string, 'region')"),
                vec![vec![Int(3)]],
                "mapContains(s.attrs_string, 'region') (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE mapContains(s.attributes, 'region')"),
                vec![vec![Int(3)]],
                "mapContains(s.attributes, 'region') (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attributes_extra.project_id, count() FROM (SELECT attributes_extra FROM spans) AS s GROUP BY s.attributes_extra.project_id ORDER BY s.attributes_extra.project_id"),
                vec![vec![Null, Int(3)]],
                "s.attributes_extra.project_id in groups returns one NULL group (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.metadata.environment, count() FROM (SELECT metadata FROM spans) AS s GROUP BY s.metadata.environment ORDER BY s.metadata.environment"),
                vec![vec![Null, Int(3)]],
                "s.metadata.environment in groups returns one NULL group (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes.model = 'claude-x'"),
                vec![vec![Int(3)]],
                "s.attributes.model = 'claude-x' (flushed={flush})"
            );

            // Group 2: `s.attrs_string.status` in groups (with HAVING, second key, countIf, and ApplyLevelScope::enter(3)).
            let q_status_having = "SELECT s.attrs_string.status, s.status, count() FROM (SELECT attrs_string, status FROM spans) AS s GROUP BY s.attrs_string.status, s.status HAVING s.status = 'OK' ORDER BY s.attrs_string.status";
            assert_eq!(
                rows(db, q_status_having),
                vec![vec![string("OK"), string("OK"), Int(1)], vec![string("OK"), string("OK"), Int(1)]],
                "s.attrs_string.status HAVING s.status = 'OK' matches v1.13.2 (flushed={flush})"
            );
            {
                let _l3 = ApplyLevelScope::enter(3);
                assert_eq!(
                    rows(db, q_status_having),
                    vec![vec![string("OK"), string("OK"), Int(1)], vec![string("OK"), string("OK"), Int(1)]],
                    "s.attrs_string.status HAVING s.status = 'OK' under ApplyLevelScope::enter(3) (flushed={flush})"
                );
            }
            assert_eq!(
                rows(db, "SELECT s.attrs_string.status, s.status, count() FROM (SELECT attrs_string, status FROM spans) AS s GROUP BY s.attrs_string.status, s.status ORDER BY s.attrs_string.status"),
                vec![
                    vec![string("attr_a"), string("OK"), Int(1)],
                    vec![string("attr_b"), string("ERROR"), Int(1)],
                    vec![string("attr_c"), string("OK"), Int(1)],
                ],
                "s.attrs_string.status with s.status as second key (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attrs_string.status, countIf(s.status = 'ERROR') FROM (SELECT attrs_string, status FROM spans) AS s GROUP BY s.attrs_string.status ORDER BY s.attrs_string.status"),
                vec![
                    vec![string("attr_a"), Int(0)],
                    vec![string("attr_b"), Int(1)],
                    vec![string("attr_c"), Int(0)],
                ],
                "s.attrs_string.status with countIf(s.status = 'ERROR') (flushed={flush})"
            );

            // Group 3: Lists, groups, coalesce(..) AS region, groupArray, ORDER BY, HAVING, LIMIT 1 BY.
            assert_eq!(
                rows(db, "SELECT s.name, s.attributes.region FROM (SELECT name, attributes, start_ns FROM spans) AS s ORDER BY s.start_ns"),
                vec![vec![string("s1"), string("eu")], vec![string("s2"), string("eu")], vec![string("s3"), string("us")]],
                "plain list s.attributes.region (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.name, s.attributes['region'] FROM (SELECT name, attributes, start_ns FROM spans) AS s ORDER BY s.start_ns"),
                vec![vec![string("s1"), string("eu")], vec![string("s2"), string("eu")], vec![string("s3"), string("us")]],
                "plain list s.attributes['region'] (flushed={flush})"
            );
            for (label, sql) in [
                ("coalesce dotted", "SELECT coalesce(s.attributes.region, 'none') AS region, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.region ORDER BY region"),
                ("coalesce bracket", "SELECT coalesce(s.attributes['region'], 'none') AS region, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes['region'] ORDER BY region"),
                ("HAVING + ORDER BY dotted", "SELECT s.attributes.region, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.region HAVING s.attributes.region = 'eu' OR count() > 0 ORDER BY s.attributes.region"),
                ("HAVING + ORDER BY bracket", "SELECT s.attributes['region'], count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes['region'] HAVING s.attributes['region'] = 'eu' OR count() > 0 ORDER BY s.attributes['region']"),
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![string("eu"), Int(2)], vec![string("us"), Int(1)]],
                    "{label} (flushed={flush})"
                );
            }
            for (label, sql) in [
                ("groupArray dotted", "SELECT s.attributes.region, length(groupArray(s.name)) FROM (SELECT attributes, name FROM spans) AS s GROUP BY s.attributes.region ORDER BY s.attributes.region"),
                ("groupArray bracket", "SELECT s.attributes['region'], length(groupArray(s.name)) FROM (SELECT attributes, name FROM spans) AS s GROUP BY s.attributes['region'] ORDER BY s.attributes['region']"),
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![string("eu"), Int(2)], vec![string("us"), Int(1)]],
                    "{label} (flushed={flush})"
                );
            }
            // LIMIT 1 BY on lookup: without GROUP BY, with GROUP BY, with s.attributes in select list,
            // over spans.attributes, and over `attrs_string, name AS attributes`.
            assert_eq!(
                rows(db, "SELECT s.name FROM (SELECT attrs_string, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attrs_string['region']"),
                vec![vec![string("s1")], vec![string("s3")]],
                "LIMIT 1 BY s.attrs_string['region'] without GROUP BY (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attrs_string['region'], s.name, count() FROM (SELECT attrs_string, name FROM spans) AS s GROUP BY s.attrs_string['region'], s.name ORDER BY s.name LIMIT 1 BY s.attrs_string['region']"),
                vec![vec![string("eu"), string("s1"), Int(1)], vec![string("us"), string("s3"), Int(1)]],
                "LIMIT 1 BY s.attrs_string['region'] with GROUP BY (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attributes, s.name FROM (SELECT attributes, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attributes['region']").len(),
                2,
                "LIMIT 1 BY s.attributes['region'] with s.attributes in select list (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.name FROM (SELECT spans.attributes, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attributes['region']"),
                vec![vec![string("s1")], vec![string("s3")]],
                "LIMIT 1 BY over spans.attributes (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attributes, count() FROM (SELECT attrs_string, name AS attributes FROM spans) AS s GROUP BY s.attributes, s.attrs_string['region'] ORDER BY s.attributes LIMIT 1 BY s.attrs_string['region']"),
                vec![vec![string("s1"), Int(1)], vec![string("s3"), Int(1)]],
                "LIMIT 1 BY over attrs_string, name AS attributes with GROUP BY (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attributes FROM (SELECT attrs_string, name AS attributes, start_ns FROM spans) AS s WHERE s.attrs_string['region'] = 'eu' ORDER BY s.start_ns"),
                vec![vec![string("s1")], vec![string("s2")]],
                "WHERE over attrs_string, name AS attributes (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.name AS attributes FROM (SELECT attributes, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attributes['region']"),
                vec![vec![string("s1")], vec![string("s3")]],
                "LIMIT 1 BY without GROUP BY when outer aliases name AS attributes keeps right 2 rows (flushed={flush})"
            );

            // Group 4: As #306 today.
            // - s.u->'name' over computed u next to a lookup, one and two levels.
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes->'user' AS u, attributes FROM spans) AS s WHERE s.u->'name' = 'ann' AND s.attributes['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "computed u->'name' next to attributes['region'], 1 level (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT u, attributes FROM (SELECT attributes->'user' AS u, attributes FROM spans) AS s1) AS s2 WHERE s2.u->'name' = 'ann' AND s2.attributes['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "computed u->'name' next to attributes['region'], 2 levels (flushed={flush})"
            );
            // - s.tool_args.city
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT tool_args FROM spans) AS s WHERE s.tool_args.city = 'Paris'"),
                vec![vec![Int(2)]],
                "s.tool_args.city refuses merge and reads tool_args (flushed={flush})"
            );
            // - s.attributes.status, s.st over status AS st with ORDER BY s.st
            assert_eq!(
                rows(db, "SELECT s.attributes.status, s.st FROM (SELECT attributes, status AS st, start_ns FROM spans) AS s ORDER BY s.st, s.start_ns"),
                vec![
                    vec![string("attr_b"), string("ERROR")],
                    vec![string("attr_a"), string("OK")],
                    vec![string("attr_c"), string("OK")],
                ],
                "s.attributes.status, s.st ORDER BY s.st (flushed={flush})"
            );
            // - request.model next to response.model with ORDER BY 2
            assert_eq!(
                rows(db, "SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model ORDER BY 2"),
                vec![
                    vec![string("req_2"), string("resp_1"), Int(1)],
                    vec![string("req_3"), string("resp_2"), Int(1)],
                    vec![string("req_1"), string("resp_3"), Int(1)],
                ],
                "request.model next to response.model with ORDER BY 2 sorts by col 2 (flushed={flush})"
            );
            // - LIMIT 1 BY s.attributes.status (3 rows) and .region (2 rows)
            assert_eq!(
                rows(db, "SELECT s.attributes.status, s.name FROM (SELECT attributes, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attributes.status").len(),
                3,
                "LIMIT 1 BY s.attributes.status returns 3 rows (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attributes.region, s.name FROM (SELECT attributes, name, start_ns FROM spans) AS s ORDER BY s.start_ns LIMIT 1 BY s.attributes.region").len(),
                2,
                "LIMIT 1 BY s.attributes.region returns 2 rows (flushed={flush})"
            );
            // - Lambda in WHERE over sp.attributes and with s.attributes in the list
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT sp.attributes, sp.tags FROM spans AS sp) AS s WHERE arrayExists(x -> x = s.attributes['region'], s.tags)"),
                vec![vec![Int(3)]],
                "lambda in WHERE over sp.attributes (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attributes, s.name FROM (SELECT sp.attributes, sp.tags, sp.name FROM spans AS sp) AS s WHERE arrayExists(x -> x = s.attributes['region'], s.tags)").len(),
                3,
                "lambda in WHERE with s.attributes in select list (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() AS attributes FROM (SELECT sp.attributes, sp.tags FROM spans AS sp) AS s WHERE arrayExists(x -> x = s.attributes['region'], s.tags)"),
                vec![vec![Int(3)]],
                "lambda in WHERE with count() AS attributes keeps right 3 rows (flushed={flush})"
            );
            // - t.attributes.region over traces
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM traces) AS t WHERE t.attributes.region = 'eu'"),
                rows(db, "SELECT count() FROM (SELECT attributes FROM traces LIMIT 100) AS t WHERE t.attributes.region = 'eu'"),
                "t.attributes.region over traces matches unmerged #306 (flushed={flush})"
            );
            // - Self-join with a.attributes, b.attributes AS attrs_string (s1 eu joined to s3 us)
            assert_eq!(
                rows(db, "SELECT s.attributes['region'], s.attrs_string['region'] FROM (SELECT a.attributes, b.attributes AS attrs_string FROM spans AS a JOIN spans AS b ON a.name = 's1' AND b.name = 's3') AS s"),
                vec![vec![string("eu"), string("us")]],
                "self-join a.attributes, b.attributes AS attrs_string keeps distinct sources (flushed={flush})"
            );
            // - Unqualified attrs_string of a custom table in a JOIN
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attrs_string FROM ct_m AS c JOIN spans AS sp ON c.name = sp.name) AS s WHERE s.attrs_string['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "unqualified attrs_string of custom table in JOIN (flushed={flush})"
            );
            // - Custom tables: Map attributes, Map attrs_string, and JSON attrs_string in 1 and 2 levels
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM ct_m) AS s WHERE s.attributes['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "custom table Map attributes (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attrs_string FROM ct_m) AS s WHERE s.attrs_string['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "custom table Map attrs_string (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s.attrs_string['tier'] FROM (SELECT attrs_string, attributes FROM ct_j) AS s"),
                rows(db, "SELECT s.attrs_string['tier'] FROM (SELECT attrs_string, attributes FROM ct_j LIMIT 10) AS s"),
                "custom table JSON attrs_string 1 level matches unmerged #306 (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT s2.attrs_string['tier'] FROM (SELECT attrs_string, attributes FROM (SELECT attrs_string, attributes FROM ct_j) AS s1) AS s2"),
                vec![vec![string("platinum")]],
                "custom table JSON attrs_string 2 levels (flushed={flush})"
            );
            // - Typed path
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes.region.:String = 'eu'"),
                vec![vec![Int(2)]],
                "typed path s.attributes.region.:String (flushed={flush})"
            );
            // - UNION ALL, LIMIT, DISTINCT below
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM spans WHERE name = 's1' UNION ALL SELECT attributes FROM spans WHERE name = 's2') AS s WHERE s.attributes['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "UNION ALL below (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM spans LIMIT 10) AS s WHERE s.attributes['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "LIMIT below (flushed={flush})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT DISTINCT name, attributes FROM spans) AS s WHERE s.attributes['region'] = 'eu'"),
                vec![vec![Int(2)]],
                "DISTINCT below (flushed={flush})"
            );
            // - Levels 1 and 2 via ApplyLevelScope
            for level in [1u32, 2u32] {
                let _lvl = ApplyLevelScope::enter(level);
                assert_eq!(
                    rows(db, "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes['region'] = 'eu'"),
                    vec![vec![Int(2)]],
                    "level {level} s.attributes['region'] (flushed={flush})"
                );
            }
        }
    });

    // `metadata` as a real extension column on `spans` with `s.metadata.model`.
    with_uncached_db(|db| {
        db.query("ALTER TABLE spans ADD COLUMN IF NOT EXISTS metadata String DEFAULT '{}'")
            .unwrap();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "meta_span".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_001_000,
            attributes: BTreeMap::from([(
                "metadata".to_string(),
                string(r#"{"model":"real_meta_model"}"#),
            )]),
            ..Span::default()
        })
        .unwrap();
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            assert_eq!(
                rows(db, "SELECT s.metadata.model FROM (SELECT metadata FROM spans) AS s"),
                vec![vec![string("real_meta_model")]],
                "real extension column metadata with s.metadata.model (flushed={flush})"
            );
        }
    });
}

fn make_attr_span(name: &str, start_ns: u64, attrs: Vec<(&str, JsonValue)>) -> Span {
    let mut attributes = BTreeMap::new();
    for (k, v) in attrs {
        attributes.insert(k.to_string(), v);
    }
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        input_tokens: 100,
        attributes,
        ..Default::default()
    }
}

fn dataset_t() -> Vec<Span> {
    vec![
        make_attr_span(
            "s1",
            1_790_000_000_000_000_000,
            vec![
                ("region", string("eu")),
                ("ok", Bool(true)),
                ("score", Int(1)),
            ],
        ),
        make_attr_span(
            "s2",
            1_790_000_001_000_000_000,
            vec![
                ("region", string("eu")),
                ("ok", string("true")),
                ("score", Int(3)),
            ],
        ),
        make_attr_span(
            "s3",
            1_790_000_002_000_000_000,
            vec![("ok", Int(1)), ("score", Int(2))],
        ),
    ]
}

#[derive(Clone, Copy, Debug)]
enum SpanStorageMode {
    Unflushed,
    Flushed,
    DupUnflushed,
    DupFlushed,
}

const SPAN_STORAGE_MODES: [SpanStorageMode; 4] = [
    SpanStorageMode::Unflushed,
    SpanStorageMode::Flushed,
    SpanStorageMode::DupUnflushed,
    SpanStorageMode::DupFlushed,
];

fn ingest_mode(db: &TrajectDb, spans: &[Span], dup_idx: usize, mode: SpanStorageMode) {
    db.ingest_spans(spans.to_vec()).unwrap();
    match mode {
        SpanStorageMode::Unflushed => {}
        SpanStorageMode::Flushed => db.flush().unwrap(),
        SpanStorageMode::DupUnflushed => {
            db.ingest_spans(vec![spans[dup_idx].clone()]).unwrap();
        }
        SpanStorageMode::DupFlushed => {
            db.flush().unwrap();
            db.ingest_spans(vec![spans[dup_idx].clone()]).unwrap();
            db.flush().unwrap();
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum SelectCountCheck {
    /// Compare DELETE/ALTER against `SELECT count()` in all 4 storage modes.
    AllModes,
    /// Skip `SELECT count()` parity (DELETE-only control).
    None,
}

impl SelectCountCheck {
    fn applies(self, _mode: SpanStorageMode) -> bool {
        matches!(self, Self::AllModes)
    }
}

fn assert_delete_and_alter_checked(
    label: &str,
    build_spans: impl Fn() -> Vec<Span>,
    setup: impl Fn(&TrajectDb),
    where_sql: &str,
    expected: i64,
    dup_idx: usize,
    select_check: SelectCountCheck,
) {
    for mode in SPAN_STORAGE_MODES {
        for is_alter in [false, true] {
            with_uncached_db(|db| {
                setup(db);
                let spans = build_spans();
                ingest_mode(db, &spans, dup_idx, mode);
                let select_count = if select_check.applies(mode) {
                    let count_sql = format!("SELECT count() FROM spans WHERE {where_sql}");
                    let c = rows(db, &count_sql)[0][0]
                        .as_i64()
                        .unwrap_or_else(|| panic!("{label} ({count_sql}): missing count"));
                    assert_eq!(
                        c, expected,
                        "{label}: {count_sql} mode={mode:?} SELECT count() mismatch"
                    );
                    Some(c)
                } else {
                    None
                };
                let sql = if is_alter {
                    format!("ALTER TABLE spans DELETE WHERE {where_sql}")
                } else {
                    format!("DELETE FROM spans WHERE {where_sql}")
                };
                let res = db.query(&sql).unwrap_or_else(|e| {
                    panic!("{label} ({sql}, mode={mode:?}): unexpected error: {e}")
                });
                let affected = res.rows[0][1]
                    .as_i64()
                    .unwrap_or_else(|| panic!("{label} ({sql}): missing affected count"));
                assert_eq!(
                    affected, expected,
                    "{label}: {sql} mode={mode:?} affected mismatch"
                );
                if let Some(c) = select_count {
                    assert_eq!(
                        affected, c,
                        "{label}: {sql} mode={mode:?} DELETE/ALTER must equal SELECT count()"
                    );
                }
                let remaining = rows(db, "SELECT count() FROM spans")[0][0].as_i64().unwrap();
                assert_eq!(
                    remaining,
                    spans.len() as i64 - expected,
                    "{label}: {sql} mode={mode:?} remaining count mismatch"
                );
            });
        }
    }
}

fn assert_delete_and_alter(
    label: &str,
    build_spans: impl Fn() -> Vec<Span>,
    setup: impl Fn(&TrajectDb),
    where_sql: &str,
    expected: i64,
    dup_idx: usize,
) {
    assert_delete_and_alter_checked(
        label,
        build_spans,
        setup,
        where_sql,
        expected,
        dup_idx,
        SelectCountCheck::AllModes,
    );
}

fn assert_delete_and_alter_only(
    label: &str,
    build_spans: impl Fn() -> Vec<Span>,
    setup: impl Fn(&TrajectDb),
    where_sql: &str,
    expected: i64,
    dup_idx: usize,
) {
    assert_delete_and_alter_checked(
        label,
        build_spans,
        setup,
        where_sql,
        expected,
        dup_idx,
        SelectCountCheck::None,
    );
}

fn setup_ch_fixture_spans_v2(db: &TrajectDb) {
    let ddl = include_str!("fixtures/clickhouse_v2_schema_40/002_spans_v2.sql");
    for stmt in trajectdb::storage::migrations::split_sql_statements(ddl) {
        db.query_as_role_clickhouse_dialect(&stmt, None)
            .unwrap_or_else(|e| panic!("002_spans_v2.sql failed: {e}\nSQL: {stmt}"));
    }
    let exts = db.builtin_table_extensions("spans");
    for col in ["attrs_string", "attrs_number", "attrs_bool"] {
        assert!(
            exts.iter().any(|e| e.name.eq_ignore_ascii_case(col)),
            "fixture schema should register `{col}` as an added spans column"
        );
    }
}

fn run_attr_map_test1_numbers(setup_base: fn(&TrajectDb), tag: &str) {
    let noop = setup_base;

    // 1. IS NULL and Bool-vs-number lines on dataset T.
    for where_sql in [
        "attrs_string.region IS NULL",
        "spans.attributes.region IS NULL",
        "default.spans.attrs_string.region IS NULL",
        "attrs_bool.ok != 1",
        "attrs_bool.ok != (SELECT 1)",
        "attrs_bool.ok != CAST(1 AS UInt8)",
        "attrs_bool.ok NOT IN (SELECT 1)",
        "attrs_bool.ok NOT IN (0, 1)",
    ] {
        // Test with both a kept span (s1) and the deleted span (s3) duplicated.
        assert_delete_and_alter("T=1 (dup s1)", dataset_t, noop, where_sql, 1, 0);
        assert_delete_and_alter("T=1 (dup s3)", dataset_t, noop, where_sql, 1, 2);
    }
    for where_sql in [
        "attrs_string.region = 'eu'",
        "attrs_bool.ok = 1",
        "attrs_bool.ok = CAST(1 AS UInt8)",
        "attrs_bool.ok IN (0, 1)",
    ] {
        assert_delete_and_alter("T=2 (dup s1)", dataset_t, noop, where_sql, 2, 0);
        assert_delete_and_alter("T=2 (dup s3)", dataset_t, noop, where_sql, 2, 2);
    }

    // 2. Lines of test 1 whose expected number is 0.
    assert_delete_and_alter("T NOT ok", dataset_t, noop, "NOT attrs_bool.ok", 0, 0);

    let ok_cap_true = || {
        vec![make_attr_span(
            "ok_cap_true",
            1_790_000_010_000_000_000,
            vec![("ok", string("True"))],
        )]
    };
    for where_sql in [
        "attrs_string.ok != 'True'",
        "attrs_string.ok = 'true'",
        "attrs_string.ok NOT LIKE 'True'",
        "attrs_bool.ok NOT IN (true)",
        "attrs_string.ok NOT IN ('True', 'False')",
        "attrs_string.ok NOT IN (SELECT 'True')",
    ] {
        assert_delete_and_alter("ok='True'", ok_cap_true, noop, where_sql, 0, 0);
    }

    let ok_lower_true = || {
        vec![make_attr_span(
            "ok_lower_true",
            1_790_000_020_000_000_000,
            vec![("ok", string("true"))],
        )]
    };
    for where_sql in [
        "attrs_number.ok > 0",
        "attrs_number.ok >= 1",
        "attrs_number.ok < 2",
        "attrs_number.ok = 1.0",
        "attrs_number.ok BETWEEN 0 AND 1",
    ] {
        assert_delete_and_alter("ok='true'", ok_lower_true, noop, where_sql, 0, 0);
    }

    let ok_str_one = || {
        vec![make_attr_span(
            "ok_str_one",
            1_790_000_030_000_000_000,
            vec![("ok", string("1"))],
        )]
    };
    for where_sql in ["attrs_bool.ok = 1", "attrs_bool.ok IN (0, 1)"] {
        assert_delete_and_alter("ok='1'", ok_str_one, noop, where_sql, 0, 0);
    }

    let ok_bool_true = || {
        vec![make_attr_span(
            "ok_bool_true",
            1_790_000_040_000_000_000,
            vec![("ok", Bool(true))],
        )]
    };
    assert_delete_and_alter(
        "ok=true NOT IN (SELECT 'true')",
        ok_bool_true,
        noop,
        "attrs_bool.ok NOT IN (SELECT 'true')",
        0,
        0,
    );

    let created_at_span = || {
        vec![make_attr_span(
            "created",
            1_790_000_050_000_000_000,
            vec![("created_at", string("2026-01-01T00:00:00Z"))],
        )]
    };
    assert_delete_and_alter(
        "created_at string format",
        created_at_span,
        noop,
        "attrs_string.created_at = '2026-01-01 00:00:00'",
        0,
        0,
    );

    let timestamp_span = || {
        vec![make_attr_span(
            "ts",
            1_790_000_060_000_000_000,
            vec![("timestamp", string("1700000000000"))],
        )]
    };
    assert_delete_and_alter(
        "timestamp ms vs s",
        timestamp_span,
        noop,
        "attrs_number.timestamp = 1700000000",
        0,
        0,
    );

    let trace_attr_span = || {
        vec![make_attr_span(
            "tid",
            1_790_000_070_000_000_000,
            vec![("trace_id", string("0123456789abcdef0123456789abcdef"))],
        )]
    };
    assert_delete_and_alter(
        "attr trace_id dashed vs hex",
        trace_attr_span,
        noop,
        "attrs_string.trace_id = '01234567-89ab-cdef-0123-456789abcdef'",
        0,
        0,
    );

    let customer_text_span = || {
        vec![make_attr_span(
            "cust_str",
            1_790_000_080_000_000_000,
            vec![("customer", string(r#"{"tier":"gold"}"#))],
        )]
    };
    assert_delete_and_alter(
        "customer text not parsed",
        customer_text_span,
        noop,
        "attrs_string.customer.tier = 'gold'",
        0,
        0,
    );
    assert_delete_and_alter(
        "customer text IS NULL",
        customer_text_span,
        noop,
        "attrs_string.customer.tier IS NULL",
        1,
        0,
    );

    let customer_obj_span = || {
        let mut inner = BTreeMap::new();
        inner.insert("tier".to_string(), string("gold"));
        vec![make_attr_span(
            "cust_obj",
            1_790_000_085_000_000_000,
            vec![("customer", JsonValue::Object(inner))],
        )]
    };
    assert_delete_and_alter(
        "customer object IS NULL",
        customer_obj_span,
        noop,
        "attrs_string.customer.tier IS NULL",
        0,
        0,
    );
    assert_delete_and_alter(
        "customer object eq gold",
        customer_obj_span,
        noop,
        "attrs_string.customer.tier = 'gold'",
        1,
        0,
    );

    let size_obj_span = || {
        let mut inner = BTreeMap::new();
        inner.insert("w".to_string(), Int(1));
        vec![make_attr_span(
            "size_obj",
            1_790_000_090_000_000_000,
            vec![("size", JsonValue::Object(inner))],
        )]
    };
    for where_sql in ["attrs_number.size != 5", "attrs_number.size NOT IN (5)"] {
        assert_delete_and_alter("size object", size_obj_span, noop, where_sql, 0, 0);
    }

    let dollar_key_span = || {
        vec![make_attr_span(
            "dollar_key",
            1_790_000_100_000_000_000,
            vec![("$ai_model", string("gpt-4o"))],
        )]
    };
    assert_delete_and_alter(
        "$ai_model IS NULL",
        dollar_key_span,
        noop,
        r#"attrs_string."$ai_model" IS NULL"#,
        0,
        0,
    );

    let region_eu_span = || {
        vec![make_attr_span(
            "region_eu",
            1_790_000_110_000_000_000,
            vec![("region", string("eu"))],
        )]
    };
    assert_delete_and_alter(
        "$region does not strip $",
        region_eu_span,
        noop,
        r#"attrs_string."$region" = 'eu'"#,
        0,
        0,
    );

    let mixed_regions = || {
        vec![
            make_attr_span(
                "r_str",
                1_790_000_120_000_000_000,
                vec![("region", string("eu"))],
            ),
            make_attr_span(
                "r_num",
                1_790_000_121_000_000_000,
                vec![("region", Int(5))],
            ),
        ]
    };
    assert_delete_and_alter(
        "region > 'm'",
        mixed_regions,
        noop,
        "attrs_string.region > 'm'",
        0,
        0,
    );

    // Array path and dotted object key (including beside a 5,000-attribute span).
    let array_items_span = || {
        vec![make_attr_span(
            "items",
            1_790_000_125_000_000_000,
            vec![("items", JsonValue::Array(vec![string("x")]))],
        )]
    };
    assert_delete_and_alter(
        "items.0 IS NULL",
        array_items_span,
        noop,
        "attrs_string.items.0 IS NULL",
        0,
        0,
    );
    assert_delete_and_alter(
        "items.0 = 'x'",
        array_items_span,
        noop,
        "attrs_string.items.0 = 'x'",
        1,
        0,
    );

    let llm_usage_span = || {
        let mut usage = BTreeMap::new();
        usage.insert("total".to_string(), Int(5));
        vec![make_attr_span(
            "llm_usage",
            1_790_000_130_000_000_000,
            vec![("llm.usage", JsonValue::Object(usage))],
        )]
    };
    assert_delete_and_alter(
        "llm.usage.total IS NULL",
        llm_usage_span,
        noop,
        "attrs_number.llm.usage.total IS NULL",
        0,
        0,
    );
    assert_delete_and_alter(
        "llm.usage.total = 5",
        llm_usage_span,
        noop,
        "attrs_number.llm.usage.total = 5",
        1,
        0,
    );

    let llm_usage_beside_wide = || {
        let mut usage_a = BTreeMap::new();
        usage_a.insert("total".to_string(), Int(5));
        let mut usage_b = BTreeMap::new();
        usage_b.insert("total".to_string(), Int(9));
        let mut wide_attrs = BTreeMap::new();
        for i in 0..5_000usize {
            wide_attrs.insert(format!("k_{i:04}"), Int(i as i64));
        }
        wide_attrs.insert("llm.usage".to_string(), JsonValue::Object(usage_b));
        let wide_span = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "wide_5000".to_string(),
            start_ns: 1_790_000_131_000_000_000,
            end_ns: 1_790_000_131_001_000_000,
            attributes: wide_attrs,
            ..Default::default()
        };
        vec![
            make_attr_span(
                "llm_usage",
                1_790_000_130_000_000_000,
                vec![("llm.usage", JsonValue::Object(usage_a))],
            ),
            wide_span,
        ]
    };
    assert_delete_and_alter(
        "llm.usage.total IS NULL beside 5000-attr span",
        llm_usage_beside_wide,
        noop,
        "attrs_number.llm.usage.total IS NULL",
        0,
        0,
    );
    assert_delete_and_alter(
        "llm.usage.total = 5 beside 5000-attr span",
        llm_usage_beside_wide,
        noop,
        "attrs_number.llm.usage.total = 5",
        1,
        0,
    );

    // 3. `name='old' OR ...` lines (expected 1; b deleted, a kept).
    let ab_spans = || {
        vec![
            make_attr_span(
                "new",
                1_790_000_140_000_000_000,
                vec![
                    ("score", string("n/a")),
                    ("version", Int(3)),
                    ("max_score", Int(5)),
                ],
            ),
            make_attr_span("old", 1_790_000_141_000_000_000, vec![]),
        ]
    };
    for where_sql in [
        "name = 'old' OR attrs_string.version < 'v2'",
        "name = 'old' OR attrs_string.version < (SELECT 'v2')",
        "name = 'old' OR attrs_number.score < -1",
        "name = 'old' OR attrs_number.score < (SELECT 5)",
        "name = 'old' OR attrs_number.score < now()",
        "name = 'old' OR attrs_number.score > 2 + 3",
        "name = 'old' OR attrs_number.score > attrs_number.max_score",
        "name = 'old' OR coalesce(attrs_number.score, 0) > 5",
    ] {
        assert_delete_and_alter("name='old' OR ...", ab_spans, noop, where_sql, 1, 0);
    }

    // 4. DELETE-only lines.
    // 4a. ALTER TABLE observations DELETE WHERE observations.attributes.region IS NULL -> 1.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            noop(db);
            let spans = dataset_t();
            ingest_mode(db, &spans, 0, mode);
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM observations WHERE observations.attributes.region IS NULL"
                ),
                vec![vec![Int(1)]],
                "SELECT observations count mode={mode:?}"
            );
            let res = db
                .query("ALTER TABLE observations DELETE WHERE observations.attributes.region IS NULL")
                .unwrap();
            assert_eq!(
                res.rows[0][1].as_i64(),
                Some(1),
                "ALTER TABLE observations mode={mode:?}"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM spans"),
                vec![vec![Int(2)]],
                "ALTER TABLE observations remaining mode={mode:?}"
            );
        });
    }

    // 4b. Multi-action ALTER TABLE spans: fresh context per action -> 1 (s1 deleted).
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            noop(db);
            let spans = dataset_t();
            ingest_mode(db, &spans, 0, mode);
            let res = db
                .query(
                    "ALTER TABLE spans DELETE WHERE attrs_string.region = 'us', DELETE WHERE name = 's1'",
                )
                .unwrap();
            assert_eq!(
                res.rows[0][1].as_i64(),
                Some(1),
                "multi-action ALTER mode={mode:?}"
            );
            assert_eq!(
                rows(db, "SELECT name FROM spans ORDER BY name"),
                vec![vec![string("s2")], vec![string("s3")]],
                "multi-action ALTER remaining mode={mode:?}"
            );
        });
    }

    // Custom-table control: `ev (id Int64)` with `{"id":2,"attributes":{"region":"eu"}}`:
    // `DELETE FROM ev WHERE attrs_string.region = 'eu'` must still remove nothing.
    for flushed in [false, true] {
        with_uncached_db(|db| {
            db.query("CREATE TABLE ev (id Int64) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            let row = BTreeMap::from([
                ("id".to_string(), Int(2)),
                (
                    "attributes".to_string(),
                    JsonValue::Object(BTreeMap::from([("region".to_string(), string("eu"))])),
                ),
            ]);
            db.insert_custom_rows("ev", vec![row]).unwrap();
            if flushed {
                db.flush().unwrap();
            }
            let del = db
                .query("DELETE FROM ev WHERE attrs_string.region = 'eu'")
                .unwrap();
            assert_eq!(
                del.rows[0][1].as_i64(),
                Some(0),
                "custom table ev DELETE attrs_string.region='eu' must remove 0 (flushed={flushed})"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM ev"),
                vec![vec![Int(1)]],
                "custom table ev row must remain (flushed={flushed})"
            );
        });
    }

    // 4c. region IS NULL AND input_tokens IN (SELECT v FROM limits), v in ('100', 'n/a') -> 1.
    // The second conjunct holds no attr-map name, so it stays unchanged (unlike OR below).
    let setup_limits = |db: &TrajectDb| {
        noop(db);
        db.query("CREATE TABLE limits (v String) ENGINE = MergeTree ORDER BY v")
            .unwrap();
        db.query("INSERT INTO limits VALUES ('100'), ('n/a')")
            .unwrap();
    };
    assert_delete_and_alter_only(
        "region IS NULL AND input_tokens IN (SELECT v FROM limits)",
        dataset_t,
        setup_limits,
        "attrs_string.region IS NULL AND input_tokens IN (SELECT v FROM limits)",
        1,
        0,
    );

    // 4d. tool_args.attributes.city = 'Paris': JSON in one span, attribute in another -> 1.
    let tool_args_spans = || {
        let mut s_json = make_attr_span("json_span", 1_790_000_150_000_000_000, vec![]);
        s_json.tool_args = r#"{"attributes":{"city":"Paris"}}"#.to_string();
        let s_attr = make_attr_span(
            "attr_span",
            1_790_000_151_000_000_000,
            vec![("city", string("Paris")), ("region", string("eu"))],
        );
        vec![s_json, s_attr]
    };
    assert_delete_and_alter_only(
        "tool_args.attributes.city='Paris'",
        tool_args_spans,
        noop,
        "tool_args.attributes.city = 'Paris'",
        1,
        0,
    );
    assert_delete_and_alter_only(
        "region IS NULL AND tool_args.attributes.city='Paris'",
        tool_args_spans,
        noop,
        "attrs_string.region IS NULL AND tool_args.attributes.city = 'Paris'",
        1,
        0,
    );

    // 4e. Direct Rust span with session_id='c1', empty conversation_id, region='eu':
    // `conversation_id != 'c1' AND attrs_string.region = 'eu'` removes 0.
    let conv_fallback_span = || {
        let mut sp = make_attr_span(
            "conv_fallback",
            1_790_000_160_000_000_000,
            vec![("region", string("eu"))],
        );
        sp.session_id = "c1".to_string();
        sp.conversation_id.clear();
        vec![sp]
    };
    assert_delete_and_alter_only(
        "conversation_id != 'c1' AND attrs_string.region = 'eu'",
        conv_fallback_span,
        noop,
        "conversation_id != 'c1' AND attrs_string.region = 'eu'",
        0,
        0,
    );

    let _ = tag;
}

#[test]
fn attr_map_delete_equals_count_fixture_schema() {
    run_attr_map_test1_numbers(setup_ch_fixture_spans_v2, "fixture");
}

#[test]
fn attr_map_delete_equals_count() {
    let noop = |_: &TrajectDb| {};
    let setup_limits = |db: &TrajectDb| {
        db.query("CREATE TABLE limits (v String) ENGINE = MergeTree ORDER BY v")
            .unwrap();
        db.query("INSERT INTO limits VALUES ('100'), ('n/a')")
            .unwrap();
    };
    run_attr_map_test1_numbers(noop, "default");

    // 5. ClickHouse v2 fixture schema (`002_spans_v2.sql`) and `ALTER TABLE spans ADD COLUMN
    // attrs_string/attrs_number/attrs_bool` register the three names as added columns; span DELETE
    // must still keep spans rejected by the scan predicates and match `SELECT count()`.
    let setup_ch_fixture = setup_ch_fixture_spans_v2;
    let setup_alter_add_attr_maps = |db: &TrajectDb| {
        db.query("ALTER TABLE spans ADD COLUMN attrs_string String")
            .unwrap();
        db.query("ALTER TABLE spans ADD COLUMN attrs_number Float64")
            .unwrap();
        db.query("ALTER TABLE spans ADD COLUMN attrs_bool UInt8")
            .unwrap();
    };
    let dataset_missing_each_map = || {
        vec![
            make_attr_span(
                "m1",
                1_790_000_200_000_000_000,
                vec![("region", string("eu")), ("score", Int(1)), ("ok", Bool(true))],
            ),
            make_attr_span(
                "m2",
                1_790_000_201_000_000_000,
                vec![("region", string("us")), ("score", Int(2))],
            ),
            make_attr_span(
                "m3",
                1_790_000_202_000_000_000,
                vec![("ok", Bool(false))],
            ),
        ]
    };
    for (schema_label, setup_fn) in [
        ("ch_fixture_002_spans_v2", setup_ch_fixture as fn(&TrajectDb)),
        ("alter_add_attr_maps", setup_alter_add_attr_maps as fn(&TrajectDb)),
    ] {
        for (where_sql, expected) in [
            ("attrs_string.region IS NULL", 1),
            ("spans.attributes.region IS NULL", 1),
            ("attrs_number.score IS NULL", 1),
            ("attrs_bool.ok IS NULL", 1),
        ] {
            assert_delete_and_alter(
                &format!("{schema_label}: {where_sql}"),
                dataset_missing_each_map,
                setup_fn,
                where_sql,
                expected,
                0,
            );
        }
    }

    // 6. Fold whole WHERE -> `factor_common_or_conjuncts` -> split before compiling conjuncts.
    for where_sql in [
        "(attrs_string.region IS NULL AND lower(name) = 's1') OR (attrs_string.region IS NULL AND lower(name) = 's3')",
        "(attrs_string.region IS NULL AND 1 = 1 AND lower(name) = 's1') OR (attrs_string.region IS NULL AND lower(name) = 's3')",
    ] {
        assert_delete_and_alter(
            "factor common OR lower(name) (dup s1)",
            dataset_t,
            noop,
            where_sql,
            1,
            0,
        );
        assert_delete_and_alter(
            "factor common OR lower(name) (dup s3)",
            dataset_t,
            noop,
            where_sql,
            1,
            2,
        );
    }
    assert_delete_and_alter(
        "factor common OR name (dup s1)",
        dataset_t,
        noop,
        "(attrs_string.region IS NULL AND name = 's1') OR (attrs_string.region IS NULL AND name = 's3')",
        1,
        0,
    );

    // 7. Subquery numeric-coercion error in a conjunct holding an attr-map name: must return the
    // exact same error as `SELECT count()` before anything is deleted or logged.
    let subq_err_where = "attrs_string.region IS NULL OR input_tokens IN (SELECT v FROM limits)";
    for mode in SPAN_STORAGE_MODES {
        for is_alter in [false, true] {
            with_uncached_db(|db| {
                setup_limits(db);
                let spans = dataset_t();
                ingest_mode(db, &spans, 0, mode);
                let sel_err = db
                    .query(&format!("SELECT count() FROM spans WHERE {subq_err_where}"))
                    .expect_err("SELECT must refuse non-numeric subquery element 'n/a'");
                let sql = if is_alter {
                    format!("ALTER TABLE spans DELETE WHERE {subq_err_where}")
                } else {
                    format!("DELETE FROM spans WHERE {subq_err_where}")
                };
                let del_err = db
                    .query(&sql)
                    .expect_err("DELETE/ALTER must refuse non-numeric subquery element 'n/a'");
                assert_eq!(
                    del_err.to_string(),
                    sel_err.to_string(),
                    "mode={mode:?}, sql={sql}: error must match SELECT"
                );
                assert_eq!(
                    rows(db, "SELECT count() FROM spans"),
                    vec![vec![Int(3)]],
                    "mode={mode:?}, sql={sql}: failed DELETE must remove 0 spans"
                );
            });
        }
    }

    // 8. Regex predicate (`... IS NULL OR attrs_string.note !~ 'keep'`): normal execution equals
    // `SELECT count()`, while a tripped time limit (`max_query_ms`) or cancellation (`KILL QUERY`)
    // aborts before deciding/deleting spans.
    let note_spans = || {
        let keep_note = "please keep this";
        vec![
            make_attr_span(
                "n1",
                1_790_000_210_000_000_000,
                vec![("region", string("eu")), ("note", string(keep_note))],
            ),
            make_attr_span(
                "n2",
                1_790_000_211_000_000_000,
                vec![("region", string("eu")), ("note", string(keep_note))],
            ),
            make_attr_span(
                "n3",
                1_790_000_212_000_000_000,
                vec![("note", string(keep_note))],
            ),
        ]
    };
    let regex_where = "attrs_string.region IS NULL OR attrs_string.note !~ 'keep'";
    assert_delete_and_alter(
        "regex untripped (dup n1)",
        note_spans,
        noop,
        regex_where,
        1,
        0,
    );
    assert_delete_and_alter(
        "regex untripped (dup n3)",
        note_spans,
        noop,
        regex_where,
        1,
        2,
    );

    // Tripped time limit and cancel flag across DELETE and ALTER TABLE ... DELETE WHERE,
    // flushed/unflushed and with a duplicated span.
    let heavy_note_spans = || {
        let keep_note = format!("{}keep", "a".repeat(200_000));
        (0..24u64)
            .map(|i| {
                let mut attrs = vec![("note", string(&keep_note))];
                if i < 23 {
                    attrs.push(("region", string("eu")));
                }
                make_attr_span(&format!("h{i}"), 1_790_000_300_000_000_000 + i * 1_000_000, attrs)
            })
            .collect::<Vec<_>>()
    };
    for mode in SPAN_STORAGE_MODES {
        for is_alter in [false, true] {
            for is_cancel in [false, true] {
                let dir = std::env::temp_dir().join(format!(
                    "subscripts-regex-limit-{}",
                    SpanId::new_random().to_hex()
                ));
                let mut cfg = DbConfig::new(&dir);
                cfg.enable_query_cache = false;
                if !is_cancel {
                    cfg.max_query_ms = Some(15);
                }
                let db = TrajectDb::open(cfg).unwrap();
                let spans = heavy_note_spans();
                ingest_mode(&db, &spans, 0, mode);
                let sql = if is_alter {
                    format!("ALTER TABLE spans DELETE WHERE {regex_where}")
                } else {
                    format!("DELETE FROM spans WHERE {regex_where}")
                };
                let err = if is_cancel {
                    let cancel = Arc::new(AtomicBool::new(false));
                    let cancel_bg = Arc::clone(&cancel);
                    let handle = std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(15));
                        cancel_bg.store(true, Ordering::SeqCst);
                    });
                    let res = db.query_with_cancel(&sql, None, "default", Some(cancel));
                    handle.join().unwrap();
                    res.expect_err("cancelled DELETE/ALTER must abort")
                } else {
                    db.query(&sql)
                        .expect_err("timed-out DELETE/ALTER must abort")
                };
                if is_cancel {
                    assert!(
                        matches!(err, DbError::QueryCancelled(_)),
                        "mode={mode:?}, sql={sql}: expected QueryCancelled, got {err:?}"
                    );
                } else {
                    assert!(
                        matches!(err, DbError::Timeout(_)),
                        "mode={mode:?}, sql={sql}: expected Timeout, got {err:?}"
                    );
                }
                drop(db);

                let mut cfg_check = DbConfig::new(&dir);
                cfg_check.enable_query_cache = false;
                let db_check = TrajectDb::open(cfg_check).unwrap();
                assert_eq!(
                    rows(&db_check, "SELECT count() FROM spans"),
                    vec![vec![Int(spans.len() as i64)]],
                    "mode={mode:?}, is_cancel={is_cancel}, sql={sql}: aborted DELETE must remove 0 spans"
                );
                drop(db_check);
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}

#[test]
fn attr_map_output() {
    // 1. ORDER BY score DESC LIMIT 1 -> s2; also with added column attrs_number,
    //    nested key `llm.usage.total`, and leading-`$` key `"$score"`.
    for mode in SPAN_STORAGE_MODES {
        for with_added_col in [false, true] {
            with_uncached_db(|db| {
                if with_added_col {
                    db.query("ALTER TABLE spans ADD COLUMN attrs_number Map(String, Float64)")
                        .unwrap();
                }
                let spans = dataset_t();
                ingest_mode(db, &spans, 0, mode);
                assert_eq!(
                    rows(db, "SELECT name FROM spans ORDER BY attrs_number.score DESC LIMIT 1"),
                    vec![vec![string("s2")]],
                    "ORDER BY score DESC LIMIT 1 (mode={mode:?}, added_col={with_added_col})"
                );
            });
        }

        // Nested dotted key `llm.usage.total` and leading-`$` key `"$score"`.
        with_uncached_db(|db| {
            let mk = |name: &str, ts: u64, val: i64| {
                let mut usage = BTreeMap::new();
                usage.insert("total".to_string(), Int(val));
                make_attr_span(
                    name,
                    ts,
                    vec![
                        ("llm.usage", JsonValue::Object(usage)),
                        ("$score", Int(val)),
                    ],
                )
            };
            let spans = vec![
                mk("s1", 1_790_000_000_000_000_000, 1),
                mk("s2", 1_790_000_001_000_000_000, 3),
                mk("s3", 1_790_000_002_000_000_000, 2),
            ];
            ingest_mode(db, &spans, 0, mode);
            assert_eq!(
                rows(
                    db,
                    "SELECT name FROM spans ORDER BY attrs_number.llm.usage.total DESC LIMIT 1"
                ),
                vec![vec![string("s2")]],
                "ORDER BY llm.usage.total DESC LIMIT 1 (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    r#"SELECT name FROM spans ORDER BY attrs_number."$score" DESC LIMIT 1"#
                ),
                vec![vec![string("s2")]],
                "ORDER BY \"$score\" DESC LIMIT 1 (mode={mode:?})"
            );
        });
    }

    // 2. CASE WHEN ok = 1 grouped (s1 first AND s2 first; normal AND spill threshold 1):
    //    good 2, bad 1.
    for mode in SPAN_STORAGE_MODES {
        for s2_first in [false, true] {
            for spill_one in [false, true] {
                let dir = std::env::temp_dir().join(format!(
                    "subscripts-case-spill-{}",
                    SpanId::new_random().to_hex()
                ));
                let mut cfg = DbConfig::new(&dir);
                cfg.enable_query_cache = false;
                if spill_one {
                    cfg.query_spill_threshold_bytes = Some(1);
                }
                let db = TrajectDb::open(cfg).unwrap();
                let mut spans = dataset_t();
                if s2_first {
                    spans.swap(0, 1);
                }
                ingest_mode(&db, &spans, 0, mode);
                let out = rows(
                    &db,
                    "SELECT CASE WHEN attrs_bool.ok = 1 THEN 'good' ELSE 'bad' END AS g, count() \
                     FROM spans \
                     GROUP BY CASE WHEN attrs_bool.ok = 1 THEN 'good' ELSE 'bad' END \
                     ORDER BY g",
                );
                assert_eq!(
                    out,
                    vec![vec![string("bad"), Int(1)], vec![string("good"), Int(2)]],
                    "CASE WHEN ok=1 grouped (mode={mode:?}, s2_first={s2_first}, spill={spill_one})"
                );
                drop(db);
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    // 3. Two spans `{"ok":1}`, GROUP BY ok HAVING ok=1: (1,2); !=1: none.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            let spans = vec![
                make_attr_span("a", 1_790_000_000_000_000_000, vec![("ok", Int(1))]),
                make_attr_span("b", 1_790_000_001_000_000_000, vec![("ok", Int(1))]),
            ];
            ingest_mode(db, &spans, 0, mode);
            assert_eq!(
                rows(
                    db,
                    "SELECT attrs_bool.ok, count() FROM spans GROUP BY attrs_bool.ok HAVING attrs_bool.ok = 1"
                ),
                vec![vec![Int(1), Int(2)]],
                "GROUP BY ok HAVING ok=1 (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT attrs_bool.ok, count() FROM spans GROUP BY attrs_bool.ok HAVING attrs_bool.ok != 1"
                ),
                Vec::<Vec<JsonValue>>::new(),
                "GROUP BY ok HAVING ok!=1 (mode={mode:?})"
            );
        });
    }

    // 4. row_number() OVER(PARTITION BY region ORDER BY score): 1, 2, 1.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            let spans = dataset_t();
            ingest_mode(db, &spans, 0, mode);
            let out = rows(
                db,
                "SELECT name, row_number() OVER (PARTITION BY attrs_string.region ORDER BY attrs_number.score) \
                 FROM spans ORDER BY name",
            );
            assert_eq!(
                out,
                vec![
                    vec![string("s1"), Int(1)],
                    vec![string("s2"), Int(2)],
                    vec![string("s3"), Int(1)],
                ],
                "row_number() OVER(PARTITION BY region ORDER BY score) (mode={mode:?})"
            );
        });
    }

    // 5. WITH ROLLUP + HAVING over a non-column grouped expression: an OK span first must NOT
    //    leak `status || 'x'` from the first span into the grand total row.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            let mut s_ok = make_attr_span("ok_first", 1_790_000_000_000_000_000, vec![]);
            s_ok.status = trajectdb::model::span::SpanStatus::Ok;
            let mut s_err = make_attr_span("err_second", 1_790_000_001_000_000_000, vec![]);
            s_err.status = trajectdb::model::span::SpanStatus::Error;
            let spans = vec![s_ok, s_err];
            ingest_mode(db, &spans, 0, mode);
            let out = rows(
                db,
                "SELECT status, status || 'x', count() \
                 FROM spans \
                 GROUP BY status, status || 'x' WITH ROLLUP \
                 HAVING status || 'x' = 'OKx'",
            );
            assert!(
                !out.iter().any(|r| matches!(r[0], Null)),
                "WITH ROLLUP HAVING status || 'x' = 'OKx' must not emit a grand total row (mode={mode:?}): {out:?}"
            );
            assert!(
                out.contains(&vec![string("OK"), string("OKx"), Int(1)]),
                "expected detail group ('OK', 'OKx', 1) (mode={mode:?}): {out:?}"
            );
        });
    }
}

#[test]
fn attr_map_fixture_schema_http_ingest() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use trajectdb::server::http::spawn_server;

    fn http_post_spans(addr: &str, rows_json: &[String]) {
        let body = format!("[{}]", rows_json.join(","));
        let mut stream = TcpStream::connect(addr).expect("tcp connect");
        let req = format!(
            "POST /api/v1/spans HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).expect("http write");
        stream.flush().expect("http flush");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("http read");
        let text = String::from_utf8_lossy(&raw);
        let status: u16 = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        assert!(
            status == 200 || status == 201,
            "POST /api/v1/spans failed: status={status} resp={text}"
        );
    }

    fn apply_fixture_schema(db: &TrajectDb) {
        let ddl = include_str!("fixtures/clickhouse_v2_schema_40/002_spans_v2.sql");
        for stmt in trajectdb::storage::migrations::split_sql_statements(ddl) {
            db.query_as_role_clickhouse_dialect(&stmt, None)
                .unwrap_or_else(|e| panic!("002_spans_v2.sql failed: {e}\nSQL: {stmt}"));
        }
    }

    let trace = "4a5b6c7d8e9f40a1b2c3d4e5f6a7b8c9";
    for flushed in [false, true] {
        // 1. Spans sent with `attributes`: coalesce(attrs_string.region, '') = '' as DELETE,
        //    ALTER DELETE, and SELECT gives 1 on T, also as `s.attrs_string.region` over `spans AS s`.
        for is_alter in [false, true] {
            for dedup in [false, true] {
                with_uncached_db(|db| {
                    apply_fixture_schema(db);
                    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                    let t_rows = vec![
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60001","name":"s1","start_ns":1790000000000000000,"end_ns":1790000000001000000,"attributes":{{"region":"eu","ok":true,"score":1}}}}"#
                        ),
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60002","name":"s2","start_ns":1790000001000000000,"end_ns":1790000001001000000,"attributes":{{"region":"eu","ok":"true","score":3}}}}"#
                        ),
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60003","name":"s3","start_ns":1790000002000000000,"end_ns":1790000002001000000,"attributes":{{"ok":1,"score":2}}}}"#
                        ),
                    ];
                    http_post_spans(&http.addr, &t_rows);
                    if dedup {
                        if flushed {
                            db.flush().unwrap();
                        }
                        http_post_spans(&http.addr, &t_rows[..1]);
                    }
                    if flushed {
                        db.flush().unwrap();
                    }
                    assert_eq!(
                        rows(
                            db,
                            "SELECT count() FROM spans WHERE coalesce(attrs_string.region, '') = ''"
                        ),
                        vec![vec![Int(1)]],
                        "fixture coalesce SELECT (flushed={flushed}, dedup={dedup})"
                    );
                    assert_eq!(
                        rows(
                            db,
                            "SELECT count() FROM spans AS s WHERE coalesce(s.attrs_string.region, '') = ''"
                        ),
                        vec![vec![Int(1)]],
                        "fixture coalesce SELECT spans AS s (flushed={flushed}, dedup={dedup})"
                    );
                    let del_sql = if is_alter {
                        "ALTER TABLE spans DELETE WHERE coalesce(attrs_string.region, '') = ''"
                    } else {
                        "DELETE FROM spans WHERE coalesce(attrs_string.region, '') = ''"
                    };
                    let affected = db.query(del_sql).unwrap().rows[0][1].as_i64().unwrap();
                    assert_eq!(
                        affected, 1,
                        "fixture coalesce {del_sql} (flushed={flushed}, dedup={dedup})"
                    );
                    assert_eq!(
                        rows(db, "SELECT name FROM spans ORDER BY name"),
                        vec![vec![string("s1")], vec![string("s2")]],
                        "fixture coalesce remaining (flushed={flushed}, dedup={dedup})"
                    );
                    http.stop();
                });
            }
        }

        // 2. Spans sent with `attrs_bool`: `SELECT name ... WHERE attrs_bool.ok = 1` still finds them.
        for dedup in [false, true] {
            with_uncached_db(|db| {
                apply_fixture_schema(db);
                let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                let bool_rows = vec![
                    format!(
                        r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60011","name":"b_true","start_ns":1790000010000000000,"end_ns":1790000010001000000,"attrs_bool":{{"ok":true}}}}"#
                    ),
                    format!(
                        r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60012","name":"b_one","start_ns":1790000011000000000,"end_ns":1790000011001000000,"attrs_bool":{{"ok":1}}}}"#
                    ),
                    format!(
                        r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60013","name":"b_false","start_ns":1790000012000000000,"end_ns":1790000012001000000,"attrs_bool":{{"ok":false}}}}"#
                    ),
                    format!(
                        r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60014","name":"b_zero","start_ns":1790000013000000000,"end_ns":1790000013001000000,"attrs_bool":{{"ok":0}}}}"#
                    ),
                ];
                http_post_spans(&http.addr, &bool_rows);
                if dedup {
                    if flushed {
                        db.flush().unwrap();
                    }
                    http_post_spans(&http.addr, &bool_rows[..1]);
                }
                if flushed {
                    db.flush().unwrap();
                }
                assert_eq!(
                    rows(db, "SELECT name FROM spans WHERE attrs_bool.ok = 1 ORDER BY name"),
                    vec![vec![string("b_one")], vec![string("b_true")]],
                    "fixture attrs_bool.ok = 1 (flushed={flushed}, dedup={dedup})"
                );
                http.stop();
            });
        }

        fn apply_string_attrs_schema(db: &TrajectDb) {
            db.query("ALTER TABLE spans ADD COLUMN attrs_string String")
                .unwrap();
        }

        // 3. Added `attrs_string` column over HTTP (both fixture Map schema and `attrs_string String`),
        //    DELETE and ALTER, flushed and unflushed:
        //    - `$`-prefixed key preservation (`$region`, `$ai_model`, 3,000-char `$ai_input`)
        //    - 3,000-char `note` under qualified, mixed-case, and `observations` spellings
        let long_note = "a".repeat(3_000);
        let note_eq_where = format!("attrs_string.note = '{long_note}'");
        type SchemaSetup = fn(&TrajectDb);
        let schemas: &[(&str, SchemaSetup)] = &[
            ("fixture_map", apply_fixture_schema),
            ("alter_string", apply_string_attrs_schema),
        ];
        for &(schema_tag, apply_schema) in schemas {
            let cases: &[(&str, &str, &str, i64, i64)] = &[
                (
                    r#""attrs_string":{"region":"eu"}"#,
                    "spans",
                    r#"attrs_string."$region" = 'eu'"#,
                    0,
                    1,
                ),
                (
                    r#""attrs_string":{"ai_model":"x"}"#,
                    "spans",
                    r#"attrs_string."$ai_model" IS NULL"#,
                    1,
                    0,
                ),
            ];
            let long_dollar_payload = format!(r#""attrs_string":{{"$ai_input":"{long_note}"}}"#);
            let long_note_payload = format!(r#""attrs_string":{{"note":"{long_note}"}}"#);
            let long_cases: Vec<(&str, &str, &str, i64, i64)> = vec![
                (
                    long_dollar_payload.as_str(),
                    "spans",
                    r#"attrs_string."$ai_input" IS NULL"#,
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    "coalesce(attrs_string.note, '') = ''",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    "attrs_string.note IS NULL",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    "attrs_string.note IS NULL AND lower(name) = 'long_note'",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    "spans.attrs_string.note IS NULL",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    "default.spans.attrs_string.note IS NULL",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    "Attrs_String.note IS NULL",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "observations",
                    "observations.attrs_string.note IS NULL",
                    0,
                    1,
                ),
                (
                    long_note_payload.as_str(),
                    "spans",
                    note_eq_where.as_str(),
                    1,
                    0,
                ),
            ];
            for &(payload_field, table_name, where_sql, expected_del, expected_rem) in
                cases.iter().chain(long_cases.iter())
            {
                let alter_modes: &[bool] = if table_name == "observations" {
                    &[true]
                } else {
                    &[false, true]
                };
                for &is_alter in alter_modes {
                    with_uncached_db(|db| {
                        apply_schema(db);
                        let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                        let note_rows = vec![format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60021","name":"long_note","start_ns":1790000020000000000,"end_ns":1790000020001000000,{payload_field}}}"#
                        )];
                        http_post_spans(&http.addr, &note_rows);
                        if flushed {
                            db.flush().unwrap();
                        }
                        let del_sql = if is_alter {
                            format!("ALTER TABLE {table_name} DELETE WHERE {where_sql}")
                        } else {
                            format!("DELETE FROM {table_name} WHERE {where_sql}")
                        };
                        let affected = db.query(&del_sql).unwrap().rows[0][1].as_i64().unwrap();
                        assert_eq!(
                            affected, expected_del,
                            "{schema_tag} {del_sql} affected (flushed={flushed})"
                        );
                        assert_eq!(
                            rows(db, "SELECT count() FROM spans"),
                            vec![vec![Int(expected_rem)]],
                            "{schema_tag} {del_sql} remaining (flushed={flushed})"
                        );
                        http.stop();
                    });
                }
            }
        }

        // 4. ORDER BY attrs_string.note and Attrs_String.note ASC/DESC LIMIT 1 and 2 over three
        //    3,000-char notes ('a', 'b', 'c') and one short note, flushed and not, with and
        //    without dedup (for both fixture Map schema and `attrs_string String`):
        //    must match the same query without LIMIT.
        for &(schema_tag, apply_schema) in schemas {
            for dedup in [false, true] {
                with_uncached_db(|db| {
                    apply_schema(db);
                    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
                    let note_a = "a".repeat(3_000);
                    let note_b = "b".repeat(3_000);
                    let note_c = "c".repeat(3_000);
                    let note_short = "bz";
                    // Deliberately insert in unsorted order (nb, na, nc, ns) so first-span-read fails.
                    let note_rows = vec![
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60031","name":"nb","start_ns":1790000030000000000,"end_ns":1790000030001000000,"attrs_string":{{"note":"{note_b}"}}}}"#
                        ),
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60032","name":"na","start_ns":1790000031000000000,"end_ns":1790000031001000000,"attrs_string":{{"note":"{note_a}"}}}}"#
                        ),
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60033","name":"nc","start_ns":1790000032000000000,"end_ns":1790000032001000000,"attrs_string":{{"note":"{note_c}"}}}}"#
                        ),
                        format!(
                            r#"{{"trace_id":"{trace}","span_id":"a1b2c3d4e5f60034","name":"ns","start_ns":1790000033000000000,"end_ns":1790000033001000000,"attrs_string":{{"note":"{note_short}"}}}}"#
                        ),
                    ];
                    http_post_spans(&http.addr, &note_rows);
                    if dedup {
                        if flushed {
                            db.flush().unwrap();
                        }
                        http_post_spans(&http.addr, &note_rows[..1]);
                    }
                    if flushed {
                        db.flush().unwrap();
                    }
                    for col_expr in ["attrs_string.note", "Attrs_String.note"] {
                        for (dir, expected_all) in [
                            (
                                "ASC",
                                vec![
                                    vec![string("na")],
                                    vec![string("nb")],
                                    vec![string("ns")],
                                    vec![string("nc")],
                                ],
                            ),
                            (
                                "DESC",
                                vec![
                                    vec![string("nc")],
                                    vec![string("ns")],
                                    vec![string("nb")],
                                    vec![string("na")],
                                ],
                            ),
                        ] {
                            let full_sql =
                                format!("SELECT name FROM spans ORDER BY {col_expr} {dir}");
                            let full = rows(db, &full_sql);
                            assert_eq!(
                                full, expected_all,
                                "{schema_tag} full ORDER BY {col_expr} {dir} (flushed={flushed}, dedup={dedup})"
                            );
                            for lim in [1usize, 2usize] {
                                let lim_sql = format!(
                                    "SELECT name FROM spans ORDER BY {col_expr} {dir} LIMIT {lim}"
                                );
                                let limited = rows(db, &lim_sql);
                                assert_eq!(
                                    limited,
                                    full[..lim].to_vec(),
                                    "{schema_tag} ORDER BY {col_expr} {dir} LIMIT {lim} must match without LIMIT (flushed={flushed}, dedup={dedup})"
                                );
                            }
                        }
                    }
                    http.stop();
                });
            }
        }
    }
}

#[test]
fn attr_map_added_col_default_between_and_rollup_having() {
    // 1. DEFAULT on an added virtual attribute map column does not synthesize attribute keys for
    //    keyed span DELETE / ALTER DELETE predicates (matching `SELECT count()`).
    for mode in SPAN_STORAGE_MODES {
        for is_alter in [false, true] {
            with_uncached_db(|db| {
                db.query_as_role_clickhouse_dialect(
                    "ALTER TABLE spans ADD COLUMN attrs_string Map(String, String) DEFAULT map('region', 'eu')",
                    None,
                )
                .unwrap();
                let sp = make_attr_span("no_attrs", 1_790_000_000_000_000_000, vec![]);
                ingest_mode(db, &[sp], 0, mode);
                // Keyed reads (`attrs_string.region`, `s.attrs_string.region`) see ONLY stored span
                // values across all 4 storage modes (including whole-row aliased SELECT and Dup*),
                // while bare `attrs_string` keeps its DEFAULT `{'region':'eu'}`.
                assert_eq!(
                    rows(db, "SELECT count() FROM spans WHERE attrs_string.region = 'eu'"),
                    vec![vec![Int(0)]],
                    "count() with DEFAULT map('region','eu') on empty span (mode={mode:?})"
                );
                assert_eq!(
                    rows(db, "SELECT name FROM spans AS s WHERE s.attrs_string.region IS NULL"),
                    vec![vec![JsonValue::String("no_attrs".into())]],
                    "aliased whole-row SELECT s.attrs_string.region IS NULL must return the row (mode={mode:?})"
                );
                assert_eq!(
                    rows(
                        db,
                        "SELECT name FROM spans AS s WHERE s.attrs_string.region IS NULL AND s.attrs_string IS NOT NULL",
                    ),
                    vec![vec![JsonValue::String("no_attrs".into())]],
                    "bare s.attrs_string keeps DEFAULT while keyed s.attrs_string.region stays NULL (mode={mode:?})"
                );
                assert_eq!(
                    rows(
                        db,
                        "SELECT count() FROM spans AS s WHERE s.attrs_string.region = 'eu' AND s.attrs_string IS NOT NULL",
                    ),
                    vec![vec![Int(0)]],
                    "keyed = 'eu' with bare DEFAULT must match 0 rows (mode={mode:?})"
                );
                let del_bare_sql = if is_alter {
                    "ALTER TABLE spans DELETE WHERE attrs_string.region = 'eu' AND attrs_string IS NOT NULL"
                } else {
                    "DELETE FROM spans WHERE attrs_string.region = 'eu' AND attrs_string IS NOT NULL"
                };
                let affected_bare = db.query(del_bare_sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(
                    affected_bare, 0,
                    "{del_bare_sql} must remove 0 spans (mode={mode:?})"
                );
                // Reserved internal row key must stay out of text search and `SELECT *`.
                assert_eq!(
                    rows(db, "SELECT count() FROM spans AS s WHERE SEARCH_TEXT('raw_attr_map')"),
                    vec![vec![Int(0)]],
                    "SEARCH_TEXT must skip reserved raw map key (mode={mode:?})"
                );
                assert_eq!(
                    rows(db, "SELECT count() FROM spans AS s WHERE PHRASE_SEARCH('raw_attr_map')"),
                    vec![vec![Int(0)]],
                    "PHRASE_SEARCH must skip reserved raw map key (mode={mode:?})"
                );
                assert_eq!(
                    rows(db, "SELECT count() FROM spans AS s WHERE FUZZY_SEARCH('raw_attr_map')"),
                    vec![vec![Int(0)]],
                    "FUZZY_SEARCH must skip reserved raw map key (mode={mode:?})"
                );
                let star = db.query("SELECT * FROM spans AS s").unwrap();
                assert!(
                    star.columns.iter().all(|c| !c.starts_with("__tdb_")),
                    "SELECT * must never expose internal keys: {:?}",
                    star.columns
                );
                let del_combo_sql = if is_alter {
                    "ALTER TABLE spans DELETE WHERE attrs_string.region = 'eu' AND length(mapKeys(attrs_string)) > 0"
                } else {
                    "DELETE FROM spans WHERE attrs_string.region = 'eu' AND length(mapKeys(attrs_string)) > 0"
                };
                let affected_combo = db.query(del_combo_sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(
                    affected_combo, 0,
                    "{del_combo_sql} must remove 0 spans (mode={mode:?})"
                );
                let del_sql = if is_alter {
                    "ALTER TABLE spans DELETE WHERE attrs_string.region = 'eu'"
                } else {
                    "DELETE FROM spans WHERE attrs_string.region = 'eu'"
                };
                let affected = db.query(del_sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(
                    affected, 0,
                    "{del_sql} with DEFAULT map('region','eu') must remove 0 spans (mode={mode:?})"
                );
                assert_eq!(
                    rows(db, "SELECT count() FROM spans"),
                    vec![vec![Int(1)]],
                    "span without attributes must remain after {del_sql} (mode={mode:?})"
                );
            });
        }
    }

    // 2. Added JSON column `payload` with `{"attributes":{"count":"n/a"}}`:
    //    `payload.attributes.count BETWEEN input_tokens AND output_tokens` must report the same
    //    invalid comparison error as `>=`, not silently suppress it.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            db.query("ALTER TABLE spans ADD COLUMN payload JSON")
                .unwrap();
            let payload_val =
                trajectdb::codec::json::parse(r#"{"attributes":{"count":"n/a"}}"#).unwrap();
            let mut sp = make_attr_span(
                "s_payload",
                1_790_000_000_000_000_000,
                vec![("payload", payload_val)],
            );
            sp.input_tokens = 10;
            sp.output_tokens = 20;
            ingest_mode(db, &[sp], 0, mode);
            assert!(
                db.query(
                    "SELECT name FROM spans WHERE payload.attributes.count >= input_tokens"
                )
                .is_err(),
                "payload.attributes.count >= input_tokens must report invalid comparison (mode={mode:?})"
            );
            assert!(
                db.query(
                    "SELECT name FROM spans WHERE payload.attributes.count BETWEEN input_tokens AND output_tokens"
                )
                .is_err(),
                "payload.attributes.count BETWEEN input_tokens AND output_tokens must report invalid comparison (mode={mode:?})"
            );
        });
    }

    // 3. WITH ROLLUP + HAVING on an attribute map key (and with `attrs_string.region || 'x'` as
    //    second key): first span 'eu', then 'eu' and 'us' must NOT emit the grand total row.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            let spans = vec![
                make_attr_span(
                    "eu_1",
                    1_790_000_000_000_000_000,
                    vec![("region", string("eu"))],
                ),
                make_attr_span(
                    "eu_2",
                    1_790_000_001_000_000_000,
                    vec![("region", string("eu"))],
                ),
                make_attr_span(
                    "us_1",
                    1_790_000_002_000_000_000,
                    vec![("region", string("us"))],
                ),
            ];
            ingest_mode(db, &spans, 0, mode);

            let single = rows(
                db,
                "SELECT attrs_string.region, count()                  FROM spans                  GROUP BY attrs_string.region WITH ROLLUP                  HAVING attrs_string.region = 'eu'",
            );
            assert_eq!(
                single,
                vec![vec![string("eu"), Int(2)]],
                "WITH ROLLUP HAVING attrs_string.region = 'eu' must exclude grand total (mode={mode:?})"
            );

            let with_expr_having_concat = rows(
                db,
                "SELECT attrs_string.region, attrs_string.region || 'x', count()                  FROM spans                  GROUP BY attrs_string.region, attrs_string.region || 'x' WITH ROLLUP                  HAVING attrs_string.region || 'x' = 'eux'",
            );
            assert!(
                !with_expr_having_concat.iter().any(|r| matches!(r[0], Null)),
                "WITH ROLLUP HAVING attrs_string.region || 'x' = 'eux' must exclude grand total (mode={mode:?}): {with_expr_having_concat:?}"
            );
            assert!(
                with_expr_having_concat.contains(&vec![string("eu"), string("eux"), Int(2)]),
                "expected detail row ('eu', 'eux', 2) (mode={mode:?}): {with_expr_having_concat:?}"
            );

            let with_expr_having_key = rows(
                db,
                "SELECT attrs_string.region, attrs_string.region || 'x', count()                  FROM spans                  GROUP BY attrs_string.region, attrs_string.region || 'x' WITH ROLLUP                  HAVING attrs_string.region = 'eu'",
            );
            assert!(
                !with_expr_having_key.iter().any(|r| matches!(r[0], Null)),
                "WITH ROLLUP HAVING attrs_string.region = 'eu' with second key must exclude grand total (mode={mode:?}): {with_expr_having_key:?}"
            );
            assert!(
                with_expr_having_key.contains(&vec![string("eu"), string("eux"), Int(2)]),
                "expected detail row ('eu', 'eux', 2) with HAVING region = 'eu' (mode={mode:?}): {with_expr_having_key:?}"
            );
        });
    }
}

#[test]
fn derived_exact_name_rewrite_memory_budget_2k_spans() {
    let dir = std::env::temp_dir().join(format!(
        "subscripts-mem-{}",
        SpanId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 500 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    for i in 0..2_000usize {
        let matched = i < 10;
        let region = if matched { "eu" } else { "us" };
        let req_m = if matched { "req_a" } else { "req_b" };
        let resp_m = if matched { "resp_a" } else { "resp_b" };
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("span_{i}"),
            status: if matched {
                trajectdb::model::span::SpanStatus::Ok
            } else {
                trajectdb::model::span::SpanStatus::Error
            },
            start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000,
            end_ns: 1_700_000_000_000_001_000 + (i as u64) * 1_000,
            model: if matched { "span_m1" } else { "span_m2" }.into(),
            output_text: "x".repeat(512),
            attributes: BTreeMap::from([
                ("region".to_string(), string(region)),
                ("status".to_string(), string(if matched { "a" } else { "b" })),
                ("model".to_string(), string(if matched { "attr_m1" } else { "attr_m2" })),
                ("gen_ai.request.model".to_string(), string(req_m)),
                ("gen_ai.response.model".to_string(), string(resp_m)),
                (
                    "llm.input_messages.0.message.role".to_string(),
                    string(if matched { "user" } else { "assistant" }),
                ),
            ]),
            ..Span::default()
        })
        .unwrap();
    }
    db.flush().unwrap();

    db.query(
        "CREATE TABLE ct_mem_2k (id Int64, region String, pad String, attributes Map(String, String)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let pad_str = "p".repeat(1024);
    for chunk_start in (0..2_000usize).step_by(200) {
        let mut vals = Vec::with_capacity(200);
        for i in chunk_start..(chunk_start + 200) {
            let (region, tier) = if i < 10 {
                ("eu", "gold")
            } else {
                ("us", "silver")
            };
            vals.push(format!("({i}, '{region}', '{pad_str}', map('tier', '{tier}'))"));
        }
        db.query(&format!("INSERT INTO ct_mem_2k VALUES {}", vals.join(", ")))
            .unwrap();
    }
    db.flush().unwrap();



    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.region, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.region ORDER BY s.attributes.region",
        ),
        vec![vec![string("eu"), Int(10)], vec![string("us"), Int(1990)]],
        "s.attributes.region in groups under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.region AS region, count() FROM (SELECT attributes FROM spans) AS s GROUP BY region ORDER BY region",
        ),
        vec![vec![string("eu"), Int(10)], vec![string("us"), Int(1990)]],
        "s.attributes.region AS region in groups under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model",
        )
        .len(),
        2,
        "request.model with response.model in groups under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes['region'] = 'eu'",
        ),
        vec![vec![Int(10)]],
        "count() with s.attributes['region'] under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string['region'] = 'eu'",
        ),
        vec![vec![Int(10)]],
        "count() with s.attrs_string['region'] under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT count() FROM (SELECT region, pad, attributes FROM ct_mem_2k) AS s WHERE s.region = 'eu' AND s.attributes['tier'] = 'gold'",
        ),
        vec![vec![Int(10)]],
        "count() over 2k-row custom table with s.attributes['tier'] (pushed region + pruned pad) under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT name, attributes.status FROM (SELECT name, status, attributes, start_ns FROM spans) AS s ORDER BY start_ns DESC LIMIT 50",
        )
        .len(),
        50,
        "bare attributes.status list under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT attributes.model, count() FROM (SELECT attributes, model FROM spans) AS s GROUP BY attributes.model ORDER BY 2 DESC",
        ),
        vec![
            vec![string("attr_m2"), Int(1990)],
            vec![string("attr_m1"), Int(10)],
        ],
        "bare attributes.model grouped ORDER BY 2 DESC under 500 KB budget"
    );

    // Dotted attribute next to built-in column (queries 1 & 2, A 2-level / HAVING, all of C)
    // and flat array-position key with/without `s.` under the 500 KB budget.
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.gen_ai.request.model, s.model, count() FROM (SELECT attributes, model FROM spans) AS s GROUP BY 1, 2 ORDER BY 1, 2",
        ),
        vec![
            vec![string("req_a"), string("span_m1"), Int(10)],
            vec![string("req_b"), string("span_m2"), Int(1990)],
        ],
        "query 1 (request.model next to s.model) under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.status, count() FROM (SELECT attributes, status FROM spans) AS s GROUP BY s.attributes.status, s.status HAVING s.status = 'OK'",
        ),
        vec![vec![string("a"), Int(10)]],
        "query 2 (attributes.status with HAVING s.status = OK) under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s2.attributes.status, s2.status, count() FROM (SELECT attributes, status FROM (SELECT attributes, status FROM spans) AS s1) AS s2 GROUP BY s2.attributes.status, s2.status ORDER BY 1, 2",
        ),
        vec![
            vec![string("a"), string("OK"), Int(10)],
            vec![string("b"), string("ERROR"), Int(1990)],
        ],
        "A with two nested levels under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.status, s.status, count() FROM (SELECT attributes, status FROM spans) AS s GROUP BY s.attributes.status, s.status HAVING s.status = 'OK'",
        ),
        vec![vec![string("a"), string("OK"), Int(10)]],
        "A with HAVING s.status = OK under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM spans) AS s GROUP BY 1, 2 ORDER BY 1",
        ),
        vec![
            vec![string("req_a"), string("resp_a"), Int(10)],
            vec![string("req_b"), string("resp_b"), Int(1990)],
        ],
        "C basic under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM spans) AS s GROUP BY 1, 2 ORDER BY 2",
        ),
        vec![
            vec![string("req_a"), string("resp_a"), Int(10)],
            vec![string("req_b"), string("resp_b"), Int(1990)],
        ],
        "C ORDER BY 2 under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM spans) AS s GROUP BY 1, 2 HAVING count() > 0 ORDER BY 1",
        ),
        vec![
            vec![string("req_a"), string("resp_a"), Int(10)],
            vec![string("req_b"), string("resp_b"), Int(1990)],
        ],
        "C HAVING count() > 0 under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count(), round(avg(s.duration_ms), 1) FROM (SELECT attributes, duration_ms FROM spans) AS s GROUP BY 1, 2 ORDER BY 1",
        ),
        vec![
            vec![string("req_a"), string("resp_a"), Int(10), Float(0.0)],
            vec![string("req_b"), string("resp_b"), Int(1990), Float(0.0)],
        ],
        "C round(avg(duration_ms), 1) under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes.llm.input_messages.0.message.role = 'user'",
        ),
        vec![vec![Int(10)]],
        "flat array-position key with s. under 500 KB budget"
    );
    assert_eq!(
        rows(
            &db,
            "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE attributes.llm.input_messages.0.message.role = 'user'",
        ),
        vec![vec![Int(10)]],
        "flat array-position key without s. under 500 KB budget"
    );

    // Negative controls: unmerged derived subqueries exceed the 500 KB budget, confirming
    // the budget has teeth and the passing queries above merged cleanly.
    assert!(
        db.query("SELECT count() FROM (SELECT attributes FROM spans LIMIT 10000) AS s WHERE s.attributes['region'] = 'eu'").is_err(),
        "unmerged 2k-span derived subquery must exceed 500 KB budget"
    );
    assert!(
        db.query("SELECT count() FROM (SELECT region, pad, attributes FROM ct_mem_2k LIMIT 10000) AS s WHERE s.region = 'eu' AND s.attributes['tier'] = 'gold'").is_err(),
        "unmerged custom-table derived subquery with pad must exceed 500 KB budget"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn derived_dotted_and_lookup_matrix_flushed_and_unflushed() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::model::span::SpanStatus;

    const I: &str = "FROM (SELECT trace_id, name, status, model, duration_ms, start_ns, attributes FROM spans) AS s";
    const IP: &str = "FROM (SELECT trace_id, name, status, model, duration_ms, start_ns, attributes FROM spans AS sp) AS s";
    const L2A: &str = "FROM (SELECT name, status, attributes FROM (SELECT name, status, attributes FROM spans) AS s1) AS s2";
    const L2N: &str = "FROM (SELECT name, status, attributes FROM (SELECT name, status, attributes FROM spans)) AS s";

    fn sorted_rows(mut r: Vec<Vec<JsonValue>>) -> Vec<Vec<JsonValue>> {
        r.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
        r
    }

    with_uncached_db(|db| {
        let t1 = TraceId::from_hex("00000000000000000000000000000001").unwrap();
        let t2 = TraceId::from_hex("00000000000000000000000000000002").unwrap();
        let t3 = TraceId::from_hex("00000000000000000000000000000003").unwrap();
        let base_ns: u64 = 1_700_000_000_000_000_000;

        let specs = [
            (t1, "n1", SpanStatus::Ok, "m1", 10u64, "eu", "a", "req_a", "resp_a", "prod", "p1", "am_a", "sess1", base_ns),
            (t2, "n2", SpanStatus::Error, "m2", 20u64, "eu", "b", "req_a", "resp_a", "prod", "p1", "am_a", "sess2", base_ns + 1_000_000_000),
            (t3, "n3", SpanStatus::Ok, "m3", 30u64, "us", "c", "req_b", "resp_b", "dev", "p2", "am_b", "sess3", base_ns + 2_000_000_000),
        ];
        for (tid, name, status, model, dur_ms, region, attr_status, req_m, resp_m, env, pid, attr_model, sess, start_ns) in specs {
            db.ingest_span(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: name.into(),
                status,
                model: model.into(),
                start_ns,
                end_ns: start_ns + dur_ms * 1_000_000,
                attributes: BTreeMap::from([
                    ("region".into(), string(region)),
                    ("status".into(), string(attr_status)),
                    ("gen_ai.request.model".into(), string(req_m)),
                    ("gen_ai.response.model".into(), string(resp_m)),
                    ("environment".into(), string(env)),
                    ("project_id".into(), string(pid)),
                    ("model".into(), string(attr_model)),
                    ("session.id".into(), string(sess)),
                ]),
                ..Span::default()
            })
            .unwrap();
        }

        db.query("CREATE TABLE ct_derived (id Int64, name String, status String, payload JSON) ENGINE = MergeTree ORDER BY id").unwrap();
        db.query(r#"INSERT INTO ct_derived VALUES (1, 'n1', 'OK', '{"status":"a"}'), (2, 'n2', 'ERROR', '{"status":"b"}'), (3, 'n3', 'OK', '{"status":"c"}')"#).unwrap();

        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
                db.custom_tables().flush_table("ct_derived").unwrap();
            }

            let eu_us = vec![vec![string("eu"), Int(2)], vec![string("us"), Int(1)]];

            // 1-7
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region"))), eu_us, "case 1 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY 1"))), eu_us, "case 2 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region ORDER BY s.attributes.region")), eu_us, "case 3 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region ORDER BY 2 DESC LIMIT 10")), eu_us, "case 4 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region ORDER BY region")), eu_us, "case 5 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY 1 ORDER BY 1")), eu_us, "case 6 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region ORDER BY count() DESC LIMIT 10")), eu_us, "case 7 (flushed={flush})");
            // 8 (as v1.13.2: one group)
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY region")).len(), 1, "case 8 (flushed={flush})");
            // 9-18
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region HAVING s.attributes.region = 'eu'")), vec![vec![string("eu"), Int(2)]], "case 9 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region HAVING region = 'eu'")), vec![vec![string("eu"), Int(2)]], "case 10 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region HAVING count() > 1")), vec![vec![string("eu"), Int(2)]], "case 11 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region AS region, count() {I} GROUP BY region ORDER BY region")), eu_us, "case 12 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT coalesce(s.attributes.region, 'x') AS region, count() {I} GROUP BY region"))), eu_us, "case 13 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT upper(s.attributes.region), count() {I} GROUP BY upper(s.attributes.region)"))), vec![vec![string("EU"), Int(2)], vec![string("US"), Int(1)]], "case 14 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT uniq(s.attributes.region) {I}")), vec![vec![Int(2)]], "case 15 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT countIf(s.attributes.region = 'eu') {I}")), vec![vec![Int(2)]], "case 16 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, length(groupArray(s.name)) {I} GROUP BY s.attributes.region ORDER BY s.attributes.region")), eu_us, "case 17 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT DISTINCT s.attributes.region {I}"))), vec![vec![string("eu")], vec![string("us")]], "case 18 (flushed={flush})");
            // 19 (sorted by item, as in base)
            assert_eq!(rows(db, &format!("SELECT DISTINCT s.attributes.region {I} ORDER BY region")), vec![vec![string("eu")], vec![string("us")]], "case 19 (flushed={flush})");
            // 20-26
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} GROUP BY s.attributes.region WITH ROLLUP")).len(), 3, "case 20 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, count() {I} WHERE s.attributes.region = 'eu' GROUP BY s.attributes.region")), vec![vec![string("eu"), Int(2)]], "case 21 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT count() {I} WHERE s.attributes.status = 'a' AND s.status = 'OK'")), vec![vec![Int(1)]], "case 22 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.region {I} ORDER BY s.start_ns DESC LIMIT 10")), vec![vec![string("n3"), string("us")], vec![string("n2"), string("eu")], vec![string("n1"), string("eu")]], "case 23 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {I} ORDER BY s.start_ns LIMIT 10")), vec![vec![string("n1"), string("a")], vec![string("n2"), string("b")], vec![string("n3"), string("c")]], "case 24 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT name, attributes.status {I} ORDER BY start_ns DESC LIMIT 50")), vec![vec![string("n3"), string("c")], vec![string("n2"), string("b")], vec![string("n1"), string("a")]], "case 25 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {I} WHERE s.status = 'ERROR' ORDER BY s.start_ns LIMIT 10")), vec![vec![string("n2"), string("b")]], "case 26 (flushed={flush})");
            // 27-37
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {I} ORDER BY s.status, s.start_ns")), vec![vec![string("n2"), string("b")], vec![string("n1"), string("a")], vec![string("n3"), string("c")]], "case 27 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.attributes.status, s.st FROM (SELECT attributes, status AS st, start_ns FROM spans) AS s ORDER BY s.st, s.start_ns"), vec![vec![string("b"), string("ERROR")], vec![string("a"), string("OK")], vec![string("c"), string("OK")]], "case 28 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.status, s.status, s.name {I} ORDER BY s.start_ns LIMIT 10")), vec![vec![string("a"), string("OK"), string("n1")], vec![string("b"), string("ERROR"), string("n2")], vec![string("c"), string("OK"), string("n3")]], "case 29 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {I} ORDER BY 2")), vec![vec![string("n1"), string("a")], vec![string("n2"), string("b")], vec![string("n3"), string("c")]], "case 31 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {I} ORDER BY s.attributes.status")), vec![vec![string("n1"), string("a")], vec![string("n2"), string("b")], vec![string("n3"), string("c")]], "case 32 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {I} ORDER BY status")), vec![vec![string("n1"), string("a")], vec![string("n2"), string("b")], vec![string("n3"), string("c")]], "case 33 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.status, s.name {I} ORDER BY s.start_ns LIMIT 1 BY s.attributes.status")).len(), 3, "case 34 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name {I} ORDER BY s.start_ns LIMIT 1 BY s.attributes.status")).len(), 3, "case 35 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT concat(s.attributes.status, s.status), count() {I} GROUP BY s.attributes.status, s.status"))), vec![vec![string("aOK"), Int(1)], vec![string("bERROR"), Int(1)], vec![string("cOK"), Int(1)]], "case 36 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status AS x, s.status, count() {I} GROUP BY s.attributes.status, s.status"))), vec![vec![string("a"), string("OK"), Int(1)], vec![string("b"), string("ERROR"), Int(1)], vec![string("c"), string("OK"), Int(1)]], "case 37 (flushed={flush})");

            // 38-55
            let st_groups = vec![
                vec![string("a"), string("OK"), Int(1)],
                vec![string("b"), string("ERROR"), Int(1)],
                vec![string("c"), string("OK"), Int(1)],
            ];
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, s.status, count() {I} GROUP BY s.attributes.status, s.status"))), st_groups, "case 38 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, s.status, count() {I} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10"))), st_groups, "case 39 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, s.status, count() {I} GROUP BY s.attributes.status, s.status ORDER BY count() DESC LIMIT 10"))), st_groups, "case 40 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, s.status, count() {IP} GROUP BY s.attributes.status, s.status"))), st_groups, "case 41 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, count() {I} GROUP BY s.attributes.status, s.status"))), vec![vec![string("a"), Int(1)], vec![string("b"), Int(1)], vec![string("c"), Int(1)]], "case 42 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, count() {I} GROUP BY s.attributes.status, s.status HAVING s.status = 'OK'"))), vec![vec![string("a"), Int(1)], vec![string("c"), Int(1)]], "case 43 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, countIf(s.status = 'ERROR') {I} GROUP BY s.attributes.status"))), vec![vec![string("a"), Int(0)], vec![string("b"), Int(1)], vec![string("c"), Int(0)]], "case 44 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, count() {I} WHERE s.status = 'OK' GROUP BY s.attributes.status"))), vec![vec![string("a"), Int(1)], vec![string("c"), Int(1)]], "case 45 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, sum(CASE WHEN s.status = 'ERROR' THEN 1 ELSE 0 END) {I} GROUP BY s.attributes.status"))), vec![vec![string("a"), Int(0)], vec![string("b"), Int(1)], vec![string("c"), Int(0)]], "case 46 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, s.status, sum(CASE WHEN s.status = 'ERROR' THEN 1 ELSE 0 END) {I} GROUP BY s.attributes.status, s.status"))), vec![vec![string("a"), string("OK"), Int(0)], vec![string("b"), string("ERROR"), Int(1)], vec![string("c"), string("OK"), Int(0)]], "case 47 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, status, count() {I} GROUP BY s.attributes.status, status"))), st_groups, "case 48 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, count() AS n {I} GROUP BY s.attributes.status, status HAVING status = 'OK'"))), vec![vec![string("a"), Int(1)], vec![string("c"), Int(1)]], "case 49 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, any(s.status) {I} GROUP BY s.attributes.status"))), vec![vec![string("a"), string("OK")], vec![string("b"), string("ERROR")], vec![string("c"), string("OK")]], "case 50 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, uniq(s.status), max(s.duration_ms) {I} GROUP BY s.attributes.status"))), vec![vec![string("a"), Int(1), Float(10.0)], vec![string("b"), Int(1), Float(20.0)], vec![string("c"), Int(1), Float(30.0)]], "case 51 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.status, s.attributes.status, count() {I} GROUP BY s.status, s.attributes.status"))), vec![vec![string("ERROR"), string("b"), Int(1)], vec![string("OK"), string("a"), Int(1)], vec![string("OK"), string("c"), Int(1)]], "case 52 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT attributes.status, status, count() {I} GROUP BY attributes.status, status"))), st_groups, "case 53 (flushed={flush})");
            // 54: as v1.13.2
            let _ = rows(db, &format!("SELECT attributes.status, status, count() {IP} GROUP BY attributes.status, status"));
            // 55: 2 rows
            assert_eq!(rows(db, &format!("SELECT s.attributes.status, s.status, count() {I} GROUP BY s.attributes.status, s.status LIMIT 1 BY s.status")).len(), 2, "case 55 (flushed={flush})");

            // 56-65
            let qp_groups = vec![
                vec![string("req_a"), string("resp_a"), Int(2)],
                vec![string("req_b"), string("resp_b"), Int(1)],
            ];
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() {I} GROUP BY 1, 2"))), qp_groups, "case 56 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() {I} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10")), qp_groups, "case 57 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() {I} GROUP BY 1, 2 ORDER BY 2")), qp_groups, "case 58 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() {I} GROUP BY 1, 2 HAVING count() > 0"))), qp_groups, "case 59 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count(), round(avg(s.duration_ms), 1) {I} GROUP BY 1, 2"))), vec![vec![string("req_a"), string("resp_a"), Int(2), Float(15.0)], vec![string("req_b"), string("resp_b"), Int(1), Float(30.0)]], "case 60 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() {I} GROUP BY 1, 2 HAVING s.attributes.gen_ai.response.model = 'resp_a'")), vec![vec![string("req_a"), string("resp_a"), Int(2)]], "case 61 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, count() {I} GROUP BY s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model HAVING s.attributes.gen_ai.response.model = 'resp_a'")), vec![vec![string("req_a"), Int(2)]], "case 62 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model {I} ORDER BY s.start_ns LIMIT 10")), vec![vec![string("req_a"), string("resp_a")], vec![string("req_a"), string("resp_a")], vec![string("req_b"), string("resp_b")]], "case 63 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.model, count() {I} GROUP BY 1, 2"))), vec![vec![string("req_a"), string("m1"), Int(1)], vec![string("req_a"), string("m2"), Int(1)], vec![string("req_b"), string("m3"), Int(1)]], "case 64 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() {IP} GROUP BY 1, 2 HAVING count() > 0"))), qp_groups, "case 65 (flushed={flush})");

            // 66-73
            assert_eq!(sorted_rows(rows(db, "SELECT s.attrs_string.status, s.status, count() FROM (SELECT attrs_string, status FROM spans) AS s GROUP BY s.attrs_string.status, s.status")), st_groups, "case 66 (flushed={flush})");
            // 67-68: as v1.13.2
            let _ = rows(db, "SELECT s.attrs_string.status, s.status, count() FROM (SELECT attrs_string, status FROM spans AS sp) AS s GROUP BY s.attrs_string.status, s.status");
            let _ = rows(db, "SELECT s.name, s.attrs_string.status FROM (SELECT name, attrs_string, status FROM spans) AS s ORDER BY s.status");
            assert_eq!(rows(db, "SELECT count() FROM (SELECT attrs_string FROM spans) AS s WHERE s.attrs_string.region = 'eu'"), vec![vec![Int(2)]], "case 69 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.metadata.environment, count() FROM (SELECT metadata FROM spans) AS s GROUP BY 1"), vec![vec![Null, Int(3)]], "case 70 as base (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, "SELECT s.metadata.environment, s.environment, count() FROM (SELECT metadata, environment FROM spans AS sp) AS s GROUP BY 1, 2")), vec![vec![Null, string("dev"), Int(1)], vec![Null, string("prod"), Int(2)]], "case 71 as base (flushed={flush})");
            assert_eq!(rows(db, "SELECT count() FROM (SELECT attributes_extra FROM spans) AS s WHERE s.attributes_extra.project_id = 'p1'"), vec![vec![Int(0)]], "case 73 as base (flushed={flush})");

            // 74-77
            assert_eq!(rows(db, &format!("SELECT s.attributes.status AS status, s.name {I} ORDER BY s.status, s.start_ns")), vec![vec![string("b"), string("n2")], vec![string("a"), string("n1")], vec![string("c"), string("n3")]], "case 74 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.model AS model, count() {I} GROUP BY s.attributes.model, s.model"))), vec![vec![string("am_a"), Int(1)], vec![string("am_a"), Int(1)], vec![string("am_b"), Int(1)]], "case 75 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, "SELECT attributes.status, s.status, count() FROM (SELECT sp.attributes, status FROM spans AS sp) AS s GROUP BY attributes.status, s.status")), st_groups, "case 76 (flushed={flush})");
            assert_eq!(rows(db, "SELECT attributes.status, name FROM (SELECT sp.attributes, name, status, start_ns FROM spans AS sp) AS s ORDER BY s.status, start_ns"), vec![vec![string("b"), string("n2")], vec![string("a"), string("n1")], vec![string("c"), string("n3")]], "case 77 (flushed={flush})");

            // 78-90
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s2.attributes.region, count() {L2A} GROUP BY 1"))), eu_us, "case 78 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s2.name, s2.attributes.status {L2A} ORDER BY s2.status LIMIT 1")), vec![vec![string("n2"), string("b")]], "case 79 (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.name, s.attributes.status {L2N} ORDER BY s.status LIMIT 1")), vec![vec![string("n2"), string("b")]], "case 80 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s2.attributes.status, s2.status, count() {L2A} GROUP BY s2.attributes.status, s2.status"))), st_groups, "case 81 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s2.attributes.status, count() {L2A} GROUP BY s2.attributes.status, s2.status HAVING s2.status = 'OK'"))), vec![vec![string("a"), Int(1)], vec![string("c"), Int(1)]], "case 82 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, s.status, count() {L2N} GROUP BY s.attributes.status, s.status"))), st_groups, "case 83 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s2.payload.status, s2.id FROM (SELECT id, status, payload FROM (SELECT id, status, payload FROM ct_derived) AS s1) AS s2 ORDER BY s2.status LIMIT 1"), vec![vec![string("b"), Int(2)]], "case 84 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.payload.status, s.id FROM (SELECT id, status, payload FROM (SELECT id, status, payload FROM ct_derived)) AS s ORDER BY s.status LIMIT 1"), vec![vec![string("b"), Int(2)]], "case 85 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.a.status, s.name FROM (SELECT a, name, status, start_ns FROM (SELECT attributes AS a, name, status, start_ns FROM spans) AS s1) AS s ORDER BY s.status, s.start_ns"), vec![vec![string("b"), string("n2")], vec![string("a"), string("n1")], vec![string("c"), string("n3")]], "case 86 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.a.status, s.name FROM (SELECT a, name, status, start_ns FROM (SELECT attributes AS a, name, status, start_ns FROM spans)) AS s ORDER BY s.status, s.start_ns"), vec![vec![string("b"), string("n2")], vec![string("a"), string("n1")], vec![string("c"), string("n3")]], "case 86 no inner alias (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.attributes.status, s.name FROM (SELECT attributes, name, st, start_ns FROM (SELECT attributes, name, status AS st, start_ns FROM spans)) AS s ORDER BY s.st, s.start_ns"), vec![vec![string("b"), string("n2")], vec![string("a"), string("n1")], vec![string("c"), string("n3")]], "case 87 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, "SELECT s3.attributes.status, s3.status, count() FROM (SELECT name, status, attributes FROM (SELECT name, status, attributes FROM (SELECT name, status, attributes FROM spans) AS s1) AS s2) AS s3 GROUP BY s3.attributes.status, s3.status")), st_groups, "case 88 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s2.name, s2.attributes.status FROM (SELECT s1.name, s1.status, s1.attributes FROM (SELECT name, status, attributes FROM spans) AS s1) AS s2 ORDER BY s2.status LIMIT 1"), vec![vec![string("n2"), string("b")]], "case 89 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, "SELECT s2.attributes.status, s2.status, count() FROM (SELECT name, status, attributes FROM (SELECT name, status, attributes FROM spans LIMIT 1000) AS s1) AS s2 GROUP BY s2.attributes.status, s2.status")), st_groups, "case 90 (flushed={flush})");

            // 91-96
            assert_eq!(sorted_rows(rows(db, "SELECT s.attributes.region, count() FROM (SELECT sp.attributes FROM spans AS sp JOIN ct_derived AS c ON sp.name = c.name) AS s GROUP BY s.attributes.region")), eu_us, "case 91 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.payload.status FROM (SELECT id, payload FROM ct_derived) AS s ORDER BY s.id"), vec![vec![string("a")], vec![string("b")], vec![string("c")]], "case 92 (flushed={flush})");
            assert_eq!(rows(db, "SELECT count() FROM (SELECT attributes FROM traces) AS t WHERE t.attributes.region = 'eu'"), rows(db, "SELECT count() FROM (SELECT attributes FROM traces LIMIT 100) AS t WHERE t.attributes.region = 'eu'"), "case 93 as base (flushed={flush})");
            assert_eq!(rows(db, "SELECT * FROM (SELECT s.attributes.status AS status FROM (SELECT attributes FROM spans) AS s UNION ALL SELECT s.status AS status FROM (SELECT status FROM spans) AS s) ORDER BY status"), vec![vec![string("ERROR")], vec![string("OK")], vec![string("OK")], vec![string("a")], vec![string("b")], vec![string("c")]], "case 94 as base (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT s.attributes.status, row_number() OVER (PARTITION BY s.status ORDER BY s.start_ns) {I}"))), vec![vec![string("a"), Int(1)], vec![string("b"), Int(1)], vec![string("c"), Int(2)]], "case 95 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, &format!("SELECT DISTINCT s.attributes.status, s.status {I}"))), vec![vec![string("a"), string("OK")], vec![string("b"), string("ERROR")], vec![string("c"), string("OK")]], "case 96 (flushed={flush})");

            // 97-99, 101-103
            let r97_expected = vec![
                vec![string("n1"), string("eu")],
                vec![string("n2"), string("eu")],
                vec![string("n3"), string("us")],
            ];
            assert_eq!(rows(db, "SELECT s.name, s.attrs_string->'region' FROM (SELECT name, attrs_string, start_ns FROM spans) AS s ORDER BY s.start_ns"), r97_expected, "case 97 arrow (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.name, attrs_string.region.:String FROM (SELECT name, attrs_string, start_ns FROM spans) AS s ORDER BY s.start_ns"), r97_expected, "case 97 attrs_string typed path (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.name, s.attributes.region.:String FROM (SELECT name, attrs_string, start_ns FROM spans) AS s ORDER BY s.start_ns"), r97_expected, "case 97 aliased attributes typed path over attrs_string (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.name, s.m->'region' FROM (SELECT name, attrs_string AS m, start_ns FROM spans) AS s ORDER BY s.start_ns"), r97_expected, "case 97 attrs_string AS m arrow (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.name, m.region.:String FROM (SELECT name, attrs_string AS m, start_ns FROM spans) AS s ORDER BY s.start_ns"), r97_expected, "case 97 attrs_string AS m typed path (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.attributes, s.attrs_string['region'] FROM (SELECT sp.attributes, attrs_string FROM spans AS sp) AS s WHERE s.attrs_string['region'] = 'eu'").len(), 2, "case 98 (flushed={flush})");
            assert_eq!(rows(db, "SELECT count() FROM (SELECT attrs_string FROM (SELECT attrs_string, name AS attributes FROM spans) AS s1) AS s2 WHERE s2.attrs_string->'region' = 'eu'"), vec![vec![Int(2)]], "case 99 (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, "SELECT s.attributes.status, s.status, count() FROM (SELECT attributes, attrs_string, status FROM spans) AS s WHERE s.attrs_string['region'] = 'eu' GROUP BY 1, 2")), vec![vec![string("a"), string("OK"), Int(1)], vec![string("b"), string("ERROR"), Int(1)]], "case 101 (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.attributes.model AS model, count() AS n FROM (SELECT attributes, model FROM spans) AS s GROUP BY model ORDER BY n DESC LIMIT 10"), vec![vec![string("am_a"), Int(2)], vec![string("am_b"), Int(1)]], "case 102a (flushed={flush})");
            assert_eq!(sorted_rows(rows(db, "SELECT s.name, uniq(s.attributes.session.id) AS sessions FROM (SELECT name, attributes FROM spans) AS s GROUP BY s.name ORDER BY sessions DESC LIMIT 10")), vec![vec![string("n1"), Int(1)], vec![string("n2"), Int(1)], vec![string("n3"), Int(1)]], "case 102b (flushed={flush})");
            assert_eq!(rows(db, &format!("SELECT s.attributes.region, countIf(s.status IN ('ERROR')), countIf(s.status IN ('OK')), round(avg(s.duration_ms), 1) {I} GROUP BY 1 ORDER BY 1")), vec![vec![string("eu"), Int(1), Int(1), Float(15.0)], vec![string("us"), Int(0), Int(1), Float(30.0)]], "case 103 (flushed={flush})");
        }
    });

    // Case 72: s.metadata.deployment.environment with added metadata column
    with_uncached_db(|db| {
        db.query("ALTER TABLE spans ADD COLUMN IF NOT EXISTS metadata String DEFAULT '{}'").unwrap();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "n1".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_001_000_000,
            attributes: BTreeMap::from([("metadata".into(), string(r#"{"deployment":{"environment":"staging"}}"#))]),
            ..Span::default()
        })
        .unwrap();
        for flush in [false, true] {
            if flush { db.flush().unwrap(); }
            assert_eq!(rows(db, "SELECT s.metadata.deployment.environment FROM (SELECT metadata FROM spans) AS s"), vec![vec![string("staging")]], "case 72 (flushed={flush})");
        }
    });

    // Case 100: WHERE array-index dotted path (with and without alias, flushed and unflushed)
    with_uncached_db(|db| {
        let sp = Span::from_json(&trajectdb::codec::json::parse(
            r#"{"trace_id":"00000000000000000000000000000099","span_id":"0000000000000099","name":"m1","start_ns":1700000000000000000,"end_ns":1700000000001000000,"attributes":{"region":"eu","messages":[{"role":"user"}]}}"#,
        ).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
        for flush in [false, true] {
            if flush { db.flush().unwrap(); }
            assert_eq!(rows(db, "SELECT s.attributes.region FROM (SELECT attributes FROM spans) AS s WHERE s.attributes.messages.0.role = 'user'"), vec![vec![string("eu")]], "case 100 with alias (flushed={flush})");
            assert_eq!(rows(db, "SELECT s.attributes.region FROM (SELECT attributes FROM spans) AS s WHERE attributes.messages.0.role = 'user'"), vec![vec![string("eu")]], "case 100 without alias (flushed={flush})");
        }
    });

    // Cases 30 and 104: store with UUID trace ids
    with_uncached_db(|db| {
        for (idx, (tid, status, attr_status, region)) in [
            ("550e8400-e29b-41d4-a716-446655440001", "OK", "a", "eu"),
            ("550e8400-e29b-41d4-a716-446655440002", "ERROR", "b", "eu"),
            ("550e8400-e29b-41d4-a716-446655440003", "OK", "c", "us"),
        ].into_iter().enumerate() {
            let start_ns = 1_700_000_000_000_000_000u64 + (idx as u64) * 1_000_000_000;
            let sp = Span::from_json(&trajectdb::codec::json::parse(&format!(
                r#"{{"trace_id":"{tid}","span_id":"000000000000000{idx}","name":"u{idx}","status":"{status}","start_ns":{start_ns},"end_ns":{},"attributes":{{"status":"{attr_status}","region":"{region}"}}}}"#,
                start_ns + 1_000_000,
            )).unwrap()).unwrap();
            db.ingest_span(sp).unwrap();
        }
        for flush in [false, true] {
            if flush { db.flush().unwrap(); }
            assert_eq!(
                rows(db, "SELECT s.trace_id, s.attributes.status, s.status FROM (SELECT trace_id, status, start_ns, attributes FROM spans) AS s ORDER BY s.start_ns DESC LIMIT 10"),
                vec![
                    vec![string("550e8400-e29b-41d4-a716-446655440003"), string("c"), string("OK")],
                    vec![string("550e8400-e29b-41d4-a716-446655440002"), string("b"), string("ERROR")],
                    vec![string("550e8400-e29b-41d4-a716-446655440001"), string("a"), string("OK")],
                ],
                "case 30 UUID trace ids (flushed={flush})"
            );
            let res104 = db.query("SELECT s.trace_id, s.attributes.region FROM (SELECT trace_id, start_ns, attributes FROM spans) AS s ORDER BY s.start_ns LIMIT 10").unwrap();
            assert_eq!(res104.columns, vec!["trace_id".to_string(), "region".to_string()], "case 104 column name must be region (flushed={flush})");
            assert_eq!(res104.rows.len(), 3, "case 104 row count (flushed={flush})");
        }
    });

    // Case 105: MV grouped by attributes['user.name'], span with nested user = {"name":"ann"}
    with_uncached_db(|db| {
        db.query("CREATE MATERIALIZED VIEW mv_user_name_105 AS SELECT attributes['user.name'] AS uname, count() AS c FROM spans GROUP BY attributes['user.name']").unwrap();
        let sp = Span::from_json(&trajectdb::codec::json::parse(
            r#"{"trace_id":"00000000000000000000000000000105","span_id":"0000000000000105","name":"u1","start_ns":1700000000000000000,"end_ns":1700000000001000000,"attributes":{"user":{"name":"ann"}}}"#,
        ).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
        for flush in [false, true] {
            if flush { db.flush().unwrap(); }
            assert_eq!(
                rows(db, "SELECT count() FROM (SELECT attributes FROM spans) AS s WHERE s.attributes.user.name = 'ann'"),
                vec![vec![Int(1)]],
                "case 105 nested dotted key must not hit flat MV (flushed={flush})"
            );
        }
    });

    // Case 107: level-3 log entry over metadata.environment on two servers (one flushed, one not)
    with_uncached_db(|db_unflushed| {
        with_uncached_db(|db_flushed| {
            for db in [db_unflushed, db_flushed] {
                for (idx, env) in ["prod", "prod", "dev"].into_iter().enumerate() {
                    db.ingest_span(Span {
                        trace_id: TraceId::from_hex(&format!("{:032x}", idx + 1)).unwrap(),
                        span_id: SpanId::from_hex(&format!("{:016x}", idx + 1)).unwrap(),
                        name: format!("s{idx}"),
                        start_ns: 1_700_000_000_000_000_000 + (idx as u64) * 1_000,
                        end_ns: 1_700_000_000_000_001_000 + (idx as u64) * 1_000,
                        attributes: BTreeMap::from([("environment".into(), string(env))]),
                        ..Span::default()
                    })
                    .unwrap();
                }
            }
            db_flushed.flush().unwrap();
            let log_entry_sql = "CREATE MATERIALIZED VIEW mv_meta_env_107 AS SELECT s.metadata.environment AS env, count() AS c FROM (SELECT metadata FROM spans) AS s GROUP BY 1";
            {
                let _l3 = ApplyLevelScope::enter(3);
                db_unflushed.query(log_entry_sql).unwrap();
                db_flushed.query(log_entry_sql).unwrap();
            }
            let r_unflushed = rows(db_unflushed, "SELECT env, c FROM mv_meta_env_107");
            let r_flushed = rows(db_flushed, "SELECT env, c FROM mv_meta_env_107");
            assert_eq!(r_unflushed, r_flushed, "case 107 flushed vs unflushed level-3 log entry must match");
            assert_eq!(r_flushed, vec![vec![Null, Int(3)]], "case 107 expected NULL group with count 3");
        });
    });
}

#[test]
fn test_delete_metadata_resource_attrs_attributes_extra_matrix() {
    let make_json_span = |tid: TraceId, name: &str, start_ns: u64, extra: &str| -> Span {
        let sid = SpanId::new_random();
        let body = if extra.is_empty() {
            format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{}}}"#,
                tid.to_hex(),
                sid.to_hex(),
                start_ns + 1_000,
            )
        } else {
            format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{},{extra}}}"#,
                tid.to_hex(),
                sid.to_hex(),
                start_ns + 1_000,
            )
        };
        Span::from_json(&trajectdb::codec::json::parse(&body).unwrap()).unwrap()
    };

    let make_three_for_map = |extra_on_first: &str, first_last: bool| -> Vec<Span> {
        let tid = TraceId::new_random();
        let s1 = make_json_span(tid, "s1", 1_791_000_001_000_000_000, extra_on_first);
        let s2 = make_json_span(tid, "s2", 1_791_000_002_000_000_000, "");
        let s3 = make_json_span(tid, "s3", 1_791_000_003_000_000_000, "");
        if first_last {
            vec![s2, s3, s1]
        } else {
            vec![s1, s2, s3]
        }
    };

    let run_delete_case = |label: &str,
                           setup: &dyn Fn(&TrajectDb),
                           spans: Vec<Span>,
                           where_sql: &str,
                           flushed: bool,
                           is_alter: bool,
                           expected_removed: i64| {
        with_uncached_db(|db| {
            setup(db);
            let total = spans.len() as i64;
            db.ingest_spans(spans).unwrap();
            if flushed {
                db.flush().unwrap();
            }
            let sql = if is_alter {
                format!("ALTER TABLE spans DELETE WHERE {where_sql}")
            } else {
                format!("DELETE FROM spans WHERE {where_sql}")
            };
            let res = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("{label} (flushed={flushed}, sql={sql}): {e:?}"));
            let deleted = res.rows[0][1].as_i64().unwrap();
            assert_eq!(
                deleted, expected_removed,
                "{label} (flushed={flushed}, sql={sql}): deleted count mismatch"
            );
            assert_eq!(
                rows(db, "SELECT count() FROM spans"),
                vec![vec![Int(total - expected_removed)]],
                "{label} (flushed={flushed}, sql={sql}): remaining count mismatch"
            );
        });
    };

    let noop = |_: &TrajectDb| {};

    for flushed in [false, true] {
        for is_alter in [false, true] {
            // 1. metadata map: dotted, arrow, subscript, mapContains, uppercase, qualified,
            //    plus JSONHas / JSONExtractString / mapKeys / mapValues.
            let meta_extra = r#""metadata":{"environment":"prod","region":"eu"}"#;
            for where_sql in [
                "metadata.region IS NULL",
                "metadata.environment IS NULL",
                "metadata->'region' IS NULL",
                "metadata['region'] IS NULL",
                "NOT mapContains(metadata, 'region')",
                "METADATA.region IS NULL",
                "spans.metadata.region IS NULL",
                "NOT JSONHas(metadata, 'region')",
                "JSONExtractString(metadata, 'region') IS NULL",
                "empty(mapKeys(metadata))",
                "empty(mapValues(metadata))",
            ] {
                run_delete_case(
                    "metadata_map",
                    &noop,
                    make_three_for_map(meta_extra, false),
                    where_sql,
                    flushed,
                    is_alter,
                    2,
                );
            }

            // 2. resource_attrs map: region in all forms -> 2.
            let res_extra = r#""resource_attrs":{"region":"eu"}"#;
            for where_sql in [
                "resource_attrs.region IS NULL",
                "resource_attrs->'region' IS NULL",
                "resource_attrs['region'] IS NULL",
                "NOT mapContains(resource_attrs, 'region')",
                "RESOURCE_ATTRS.region IS NULL",
                "spans.resource_attrs.region IS NULL",
            ] {
                run_delete_case(
                    "resource_attrs_map",
                    &noop,
                    make_three_for_map(res_extra, false),
                    where_sql,
                    flushed,
                    is_alter,
                    2,
                );
            }

            // 3. attributes_extra map: region in all forms -> 2.
            let ae_extra = r#""attributes_extra":{"region":"eu"}"#;
            for where_sql in [
                "attributes_extra.region IS NULL",
                "attributes_extra->'region' IS NULL",
                "attributes_extra['region'] IS NULL",
                "NOT mapContains(attributes_extra, 'region')",
                "ATTRIBUTES_EXTRA.region IS NULL",
                "spans.attributes_extra.region IS NULL",
            ] {
                run_delete_case(
                    "attributes_extra_map",
                    &noop,
                    make_three_for_map(ae_extra, false),
                    where_sql,
                    flushed,
                    is_alter,
                    2,
                );
            }

            // 4. Scalar subquery with 2 rows in `t`: span with region sent first AND sent last -> 2.
            let setup_two_row_t = |db: &TrajectDb| {
                db.query("CREATE TABLE t (v String) ENGINE = MergeTree ORDER BY v")
                    .unwrap();
                db.query("INSERT INTO t (v) VALUES ('a'), ('b')").unwrap();
            };
            for region_last in [false, true] {
                run_delete_case(
                    if region_last {
                        "scalar_subq_region_last"
                    } else {
                        "scalar_subq_region_first"
                    },
                    &setup_two_row_t,
                    make_three_for_map(meta_extra, region_last),
                    "metadata.region IS NULL OR name = (SELECT v FROM t)",
                    flushed,
                    is_alter,
                    2,
                );
            }

            // 5. `name = 's1' OR metadata.region = 'us'` -> 1; `metadata.region = 'eu'` -> 0.
            run_delete_case(
                "or_name_eq_s1",
                &noop,
                make_three_for_map(meta_extra, false),
                "name = 's1' OR metadata.region = 'us'",
                flushed,
                is_alter,
                1,
            );
            run_delete_case(
                "metadata_eq_eu_keeps_all",
                &noop,
                make_three_for_map(meta_extra, false),
                "metadata.region = 'eu'",
                flushed,
                is_alter,
                0,
            );

            // 6. Nested path `tool_args.metadata.region = 'eu'` must NOT be rewritten -> 1.
            let tool_args_extra = r#""tool_args":{"metadata":{"region":"eu"}}"#;
            run_delete_case(
                "tool_args_nested_metadata",
                &noop,
                make_three_for_map(tool_args_extra, false),
                "tool_args.metadata.region = 'eu'",
                flushed,
                is_alter,
                1,
            );
        }
    }
}

#[test]
fn derived_dotted_next_to_column_l3_done_when() {
    use trajectdb::model::span::SpanStatus;
    use trajectdb::query::executor::execute_statement_with_ctx;
    use trajectdb::query::parser::parse_query;

    fn sorted_rows(mut r: Vec<Vec<JsonValue>>) -> Vec<Vec<JsonValue>> {
        r.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
        r
    }

    let run_counted = |db: &TrajectDb, sql: &str| -> (Vec<String>, Vec<Vec<JsonValue>>, u64) {
        let qctx = db.default_query_ctx(None);
        let res = execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "", &qctx)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        (res.columns, res.rows, qctx.exec_stats.vectorized_span_aggs())
    };

    for with_dup_n1 in [false, true] {
        with_uncached_db(|db| {
            let t1 = TraceId::from_hex("00000000000000000000000000000101").unwrap();
            let t2 = TraceId::from_hex("00000000000000000000000000000102").unwrap();
            let t3 = TraceId::from_hex("00000000000000000000000000000103").unwrap();
            let s1 = SpanId::from_hex("0000000000000101").unwrap();
            let s2 = SpanId::from_hex("0000000000000102").unwrap();
            let s3 = SpanId::from_hex("0000000000000103").unwrap();
            let base_ns: u64 = 1_700_000_000_000_000_000;

            let make_span = |tid: TraceId,
                             sid: SpanId,
                             name: &str,
                             status: SpanStatus,
                             dur_ms: u64,
                             attr_status: &str,
                             region: &str,
                             req_m: &str,
                             resp_m: &str,
                             ts: u64| {
                Span {
                    trace_id: tid,
                    span_id: sid,
                    name: name.into(),
                    status,
                    start_ns: ts,
                    end_ns: ts + dur_ms * 1_000_000,
                    attributes: BTreeMap::from([
                        ("status".into(), string(attr_status)),
                        ("region".into(), string(region)),
                        ("gen_ai.request.model".into(), string(req_m)),
                        ("gen_ai.response.model".into(), string(resp_m)),
                    ]),
                    ..Span::default()
                }
            };

            let n1 = make_span(t1, s1, "n1", SpanStatus::Ok, 10, "a", "eu", "q1", "p1", base_ns);
            db.ingest_span(n1.clone()).unwrap();
            db.ingest_span(make_span(
                t2,
                s2,
                "n2",
                SpanStatus::Error,
                20,
                "b",
                "eu",
                "q1",
                "p1",
                base_ns + 1_000_000_000,
            ))
            .unwrap();
            db.ingest_span(make_span(
                t3,
                s3,
                "n3",
                SpanStatus::Ok,
                30,
                "c",
                "us",
                "q2",
                "p2",
                base_ns + 2_000_000_000,
            ))
            .unwrap();
            if with_dup_n1 {
                db.ingest_span(n1).unwrap();
            }

            let expected_a = vec![
                vec![string("a"), string("OK"), Int(1)],
                vec![string("b"), string("ERROR"), Int(1)],
                vec![string("c"), string("OK"), Int(1)],
            ];
            let expected_a_swapped = vec![
                vec![string("ERROR"), string("b"), Int(1)],
                vec![string("OK"), string("a"), Int(1)],
                vec![string("OK"), string("c"), Int(1)],
            ];
            let expected_b = vec![vec![string("a"), Int(1)], vec![string("c"), Int(1)]];
            let expected_c = vec![
                vec![string("q1"), string("p1"), Int(2)],
                vec![string("q2"), string("p2"), Int(1)],
            ];
            let expected_c_avg = vec![
                vec![string("q1"), string("p1"), Int(2), Float(15.0)],
                vec![string("q2"), string("p2"), Int(1), Float(30.0)],
            ];

            for flush in [false, true] {
                if flush {
                    db.flush().unwrap();
                }

                for use_sp in [false, true] {
                    let src = if use_sp { "spans AS sp" } else { "spans" };
                    let expect_vec = !use_sp && !with_dup_n1;
                    let tag = format!("flushed={flush}, sp={use_sp}, dup_n1={with_dup_n1}");

                    // A: s.attributes.status, s.status, count() (normal, bare status, ORDER BY 3, 2 levels, 3 levels)
                    for (label, sql) in [
                        (
                            "A basic",
                            format!("SELECT s.attributes.status, s.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.attributes.status, s.status"),
                        ),
                        (
                            "A bare status",
                            format!("SELECT s.attributes.status, status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.attributes.status, status"),
                        ),
                        (
                            "A ORDER BY 3",
                            format!("SELECT s.attributes.status, s.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.attributes.status, s.status ORDER BY 3"),
                        ),
                        (
                            "A two levels",
                            format!("SELECT s2.attributes.status, s2.status, count() FROM (SELECT attributes, status FROM (SELECT attributes, status FROM {src}) AS s1) AS s2 GROUP BY s2.attributes.status, s2.status"),
                        ),
                        (
                            "A three levels",
                            format!("SELECT s3.attributes.status, s3.status, count() FROM (SELECT attributes, status FROM (SELECT attributes, status FROM (SELECT attributes, status FROM {src}) AS s1) AS s2) AS s3 GROUP BY s3.attributes.status, s3.status"),
                        ),
                    ] {
                        let (cols, got, vec_aggs) = run_counted(db, &sql);
                        assert_eq!(cols, vec!["status", "status", "COUNT()"], "{label} cols ({tag})");
                        assert_eq!(sorted_rows(got), expected_a, "{label} rows ({tag})");
                        if expect_vec {
                            assert_eq!(vec_aggs, 1, "{label} must vectorize ({tag})");
                        }
                    }

                    // A swapped (normal & bare status)
                    for (label, sql) in [
                        (
                            "A swapped",
                            format!("SELECT s.status, s.attributes.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.status, s.attributes.status"),
                        ),
                        (
                            "A swapped bare status",
                            format!("SELECT status, s.attributes.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY status, s.attributes.status"),
                        ),
                    ] {
                        let (cols, got, vec_aggs) = run_counted(db, &sql);
                        assert_eq!(cols, vec!["status", "status", "COUNT()"], "{label} cols ({tag})");
                        assert_eq!(sorted_rows(got), expected_a_swapped, "{label} rows ({tag})");
                        if expect_vec {
                            assert_eq!(vec_aggs, 1, "{label} must vectorize ({tag})");
                        }
                    }

                    // B: query 2, also with a bare status
                    for (label, sql) in [
                        (
                            "B query 2",
                            format!("SELECT s.attributes.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.attributes.status, s.status HAVING s.status = 'OK'"),
                        ),
                        (
                            "B bare status",
                            format!("SELECT s.attributes.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.attributes.status, status HAVING status = 'OK'"),
                        ),
                    ] {
                        let (cols, got, vec_aggs) = run_counted(db, &sql);
                        assert_eq!(cols, vec!["status", "COUNT()"], "{label} cols ({tag})");
                        assert_eq!(sorted_rows(got), expected_b, "{label} rows ({tag})");
                        if expect_vec {
                            assert_eq!(vec_aggs, 1, "{label} must vectorize ({tag})");
                        }
                    }

                    // C: request.model, response.model, count() (basic, ORDER BY 2, HAVING count() > 0, round(avg(duration_ms), 1))
                    for (label, sql, check_order) in [
                        (
                            "C basic",
                            format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM {src}) AS s GROUP BY 1, 2"),
                            false,
                        ),
                        (
                            "C ORDER BY 2",
                            format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM {src}) AS s GROUP BY 1, 2 ORDER BY 2"),
                            true,
                        ),
                        (
                            "C HAVING count() > 0",
                            format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count() FROM (SELECT attributes FROM {src}) AS s GROUP BY 1, 2 HAVING count() > 0"),
                            false,
                        ),
                    ] {
                        let (cols, got, vec_aggs) = run_counted(db, &sql);
                        assert_eq!(cols, vec!["model", "model", "COUNT()"], "{label} cols ({tag})");
                        if check_order {
                            assert_eq!(got, expected_c, "{label} ordered rows ({tag})");
                        } else {
                            assert_eq!(sorted_rows(got), expected_c, "{label} rows ({tag})");
                        }
                        if expect_vec {
                            assert_eq!(vec_aggs, 1, "{label} must vectorize ({tag})");
                        }
                    }
                    {
                        let sql = format!("SELECT s.attributes.gen_ai.request.model, s.attributes.gen_ai.response.model, count(), round(avg(s.duration_ms), 1) FROM (SELECT attributes, duration_ms FROM {src}) AS s GROUP BY 1, 2");
                        let (cols, got, vec_aggs) = run_counted(db, &sql);
                        assert_eq!(&cols[..3], &["model", "model", "COUNT()"], "C avg cols ({tag})");
                        assert!(
                            !cols[3].starts_with('\x1f'),
                            "C avg col 3 must not leak internal alias ({tag}): {:?}",
                            cols[3]
                        );
                        assert_eq!(sorted_rows(got), expected_c_avg, "C avg rows ({tag})");
                        if expect_vec {
                            assert_eq!(vec_aggs, 1, "C avg must vectorize ({tag})");
                        }
                    }

                    // As in dev: A with LIMIT 1 BY status (3 rows)
                    {
                        let sql = format!("SELECT s.attributes.status, s.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY s.attributes.status, s.status LIMIT 1 BY status");
                        let (cols, got, _) = run_counted(db, &sql);
                        assert_eq!(cols, vec!["status", "status", "COUNT()"], "A LIMIT 1 BY status cols ({tag})");
                        assert_eq!(got.len(), 3, "A LIMIT 1 BY status must return 3 rows ({tag})");
                    }

                    // As in dev: s.attributes.status, count() GROUP BY 1 HAVING status = 'a' -> (a, 1)
                    {
                        let sql = format!("SELECT s.attributes.status, count() FROM (SELECT attributes, status FROM {src}) AS s GROUP BY 1 HAVING status = 'a'");
                        let (cols, got, _) = run_counted(db, &sql);
                        assert_eq!(cols, vec!["status", "COUNT()"], "bare HAVING status = a cols ({tag})");
                        assert_eq!(got, vec![vec![string("a"), Int(1)]], "bare HAVING status = a rows ({tag})");
                    }
                }

                // Step 0 & as in dev: two levels over `traces` (region & A) match innermost LIMIT 100
                {
                    let q_tr_reg = "SELECT s.attributes.region, count() FROM (SELECT attributes FROM (SELECT attributes FROM traces) AS t1) AS s GROUP BY 1";
                    let q_tr_reg_lim = "SELECT s.attributes.region, count() FROM (SELECT attributes FROM (SELECT attributes FROM traces LIMIT 100) AS t1) AS s GROUP BY 1";
                    let (cols, got, _) = run_counted(db, q_tr_reg);
                    let (cols_lim, got_lim, _) = run_counted(db, q_tr_reg_lim);
                    assert_eq!(cols, cols_lim, "traces 2-level region cols (flushed={flush}, dup_n1={with_dup_n1})");
                    assert_eq!(
                        sorted_rows(got),
                        sorted_rows(got_lim),
                        "traces 2-level region rows must match LIMIT 100 (flushed={flush}, dup_n1={with_dup_n1})"
                    );
                }
                {
                    let q_tr_a = "SELECT s2.attributes.status, s2.status, count() FROM (SELECT attributes, status FROM (SELECT attributes, status FROM traces) AS t1) AS s2 GROUP BY s2.attributes.status, s2.status";
                    let q_tr_a_lim = "SELECT s2.attributes.status, s2.status, count() FROM (SELECT attributes, status FROM (SELECT attributes, status FROM traces LIMIT 100) AS t1) AS s2 GROUP BY s2.attributes.status, s2.status";
                    let (cols, got, _) = run_counted(db, q_tr_a);
                    let (cols_lim, got_lim, _) = run_counted(db, q_tr_a_lim);
                    assert_eq!(cols, cols_lim, "traces 2-level A cols (flushed={flush}, dup_n1={with_dup_n1})");
                    assert_eq!(
                        sorted_rows(got),
                        sorted_rows(got_lim),
                        "traces 2-level A rows must match LIMIT 100 (flushed={flush}, dup_n1={with_dup_n1})"
                    );
                }
            }
        });
    }
}

#[test]
fn attr_map_join() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    let build_fixture = || {
        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let t3 = TraceId::new_random();
        let sid1 = SpanId::new_random();

        let mut s1 = Span {
            trace_id: t1,
            span_id: sid1,
            name: "s1".into(),
            model: "gpt-4o".into(),
            start_ns: 1_790_200_000_000_000_000,
            end_ns: 1_790_200_000_001_000_000,
            ..Default::default()
        };
        s1.attributes.insert("region".into(), string("eu"));
        s1.attributes.insert("project_id".into(), string("p1"));
        s1.attributes.insert("ok".into(), Bool(true));
        s1.attributes.insert("model".into(), string("claude-x"));

        let mut s2 = Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            parent_span_id: Some(sid1),
            name: "s2".into(),
            start_ns: 1_790_200_001_000_000_000,
            end_ns: 1_790_200_001_001_000_000,
            ..Default::default()
        };
        s2.attributes.insert("region".into(), string("eu"));

        let mut s3 = Span {
            trace_id: t3,
            span_id: SpanId::new_random(),
            name: "s3".into(),
            start_ns: 1_790_200_002_000_000_000,
            end_ns: 1_790_200_002_001_000_000,
            ..Default::default()
        };
        s3.attributes.insert("project_id".into(), string("p1"));

        let scores = [t1, t2, t3]
            .into_iter()
            .enumerate()
            .map(|(i, tid)| EvalScore {
                score_id: format!("sc-e2e-join-{i}"),
                trace_id: tid,
                span_id: None,
                name: "quality".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                rationale: String::new(),
                created_ns: 1_790_200_000_000_000_000 + i as u64 * 1_000,
                version_ns: 0,
            })
            .collect::<Vec<_>>();

        (vec![s1, s2, s3], scores, t1)
    };

    for flushed in [false, true] {
        // Queries 1, 4, 5, LEFT JOIN, custom table `r`, and custom table `ev` (right & left).
        with_uncached_db(|db| {
            let (spans, scores, t1) = build_fixture();
            db.ingest_spans(spans).unwrap();
            db.put_scores(scores).unwrap();
            db.query("CREATE TABLE r (region String) ENGINE = MergeTree ORDER BY region")
                .unwrap();
            db.query("INSERT INTO r VALUES ('eu')").unwrap();
            db.query(
                "CREATE TABLE ev (trace_id String, attributes JSON) ENGINE = MergeTree ORDER BY trace_id",
            )
            .unwrap();
            db.insert_custom_rows(
                "ev",
                vec![BTreeMap::from([
                    ("trace_id".to_string(), string(&t1.to_hex())),
                    (
                        "attributes".to_string(),
                        JsonValue::Object(BTreeMap::from([("region".to_string(), string("eu"))])),
                    ),
                ])],
            )
            .unwrap();
            if flushed {
                db.flush().unwrap();
            }

            // Query 1: spans left and right, with count() and count(*).
            for sql in [
                "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attrs_string.region = 'eu'",
                "SELECT count(*) FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attrs_string.region = 'eu'",
                "SELECT count() FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.attrs_string.region = 'eu'",
                "SELECT count(*) FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.attrs_string.region = 'eu'",
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![Int(2)]],
                    "query 1 (flushed={flushed}): {sql}"
                );
            }

            // Query 4: self-join on parent_span_id = span_id.
            assert_eq!(
                rows(
                    db,
                    "SELECT c.attrs_string.region FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.attrs_string.region = 'eu'"
                ),
                vec![vec![string("eu")]],
                "query 4 (flushed={flushed})"
            );

            // Query 5: built-in sp.model vs attribute model (attrs_string.model and attributes.model),
            // with spans both left and right.
            for sql in [
                "SELECT sp.model, sp.attrs_string.model FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.name = 's1'",
                "SELECT sp.model, sp.attrs_string.model FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.name = 's1'",
                "SELECT sp.model, sp.attributes.model FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.name = 's1'",
                "SELECT sp.model, sp.attributes.model FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.name = 's1'",
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![string("gpt-4o"), string("claude-x")]],
                    "query 5 (flushed={flushed}): {sql}"
                );
            }

            // LEFT JOIN with right-only ON attr-map predicates: region='eu' -> (3, 2), ok=1 -> (3, 1).
            assert_eq!(
                rows(
                    db,
                    "SELECT count(*), count(sp.trace_id) FROM scores AS s LEFT JOIN spans AS sp ON sp.trace_id = s.trace_id AND sp.attrs_string.region = 'eu'"
                ),
                vec![vec![Int(3), Int(2)]],
                "LEFT JOIN region='eu' (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count(*), count(sp.trace_id) FROM scores AS s LEFT JOIN spans AS sp ON sp.trace_id = s.trace_id AND sp.attrs_bool.ok = 1"
                ),
                vec![vec![Int(3), Int(1)]],
                "LEFT JOIN ok=1 (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count(), count(sp.trace_id) FROM scores AS s LEFT JOIN spans AS sp ON sp.trace_id = s.trace_id AND sp.attrs_bool.ok = 1"
                ),
                vec![vec![Int(3), Int(1)]],
                "LEFT JOIN ok=1 pushed cols (flushed={flushed})"
            );

            // Custom table `r` JOIN spans AS sp ON sp.attrs_string.region = r.region -> 2.
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM r JOIN spans AS sp ON sp.attrs_string.region = r.region"
                ),
                vec![vec![Int(2)]],
                "custom table r ON sp.attrs_string.region = r.region (flushed={flushed})"
            );

            // Joined custom table `ev` (with its own column `attributes`) gives NULL for
            // `ev.attrs_string.region` both when `ev` is on the right AND when `ev` is on the left.
            assert_eq!(
                rows(
                    db,
                    "SELECT ev.attrs_string.region FROM spans AS sp JOIN ev ON ev.trace_id = sp.trace_id"
                ),
                vec![vec![Null]],
                "ev on right SELECT ev.attrs_string.region (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM spans AS sp JOIN ev ON ev.trace_id = sp.trace_id WHERE ev.attrs_string.region = 'eu'"
                ),
                vec![vec![Int(0)]],
                "ev on right WHERE ev.attrs_string.region = 'eu' (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT ev.attrs_string.region FROM ev JOIN spans AS sp ON sp.trace_id = ev.trace_id"
                ),
                vec![vec![Null]],
                "ev on left SELECT ev.attrs_string.region (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT e.attrs_string.region, sp.attrs_string.region FROM ev AS e JOIN spans AS sp ON sp.trace_id = e.trace_id"
                ),
                vec![vec![Null, string("eu")]],
                "ev on left aliased SELECT e/sp attrs_string.region (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT count() FROM ev AS e JOIN spans AS sp ON sp.trace_id = e.trace_id WHERE e.attrs_string.region = 'eu'"
                ),
                vec![vec![Int(0)]],
                "ev on left prefilter WHERE e.attrs_string.region = 'eu' (flushed={flushed})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT attrs_string.region FROM ev JOIN spans AS sp ON sp.trace_id = ev.trace_id"
                ),
                vec![vec![Null]],
                "ev on left bare attrs_string.region must stay NULL (flushed={flushed})"
            );
        });

        // Query 2: DELETE with JOIN subquery removes only s3 (before and after flush).
        with_uncached_db(|db| {
            let (spans, scores, _) = build_fixture();
            db.ingest_spans(spans).unwrap();
            db.put_scores(scores).unwrap();
            if flushed {
                db.flush().unwrap();
            }
            let deleted = db
                .query(
                    "DELETE FROM spans WHERE trace_id IN (SELECT sp.trace_id FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attrs_string.region IS NULL)",
                )
                .unwrap()
                .rows[0][1]
                .as_i64()
                .unwrap();
            assert_eq!(deleted, 1, "query 2 deleted count (flushed={flushed})");
            assert_eq!(
                rows(db, "SELECT name FROM spans ORDER BY name"),
                vec![vec![string("s1")], vec![string("s2")]],
                "query 2 remaining spans (flushed={flushed})"
            );
        });

        // Case-sensitive attributes `userId` = 'a' and `userid` = 'b' in one JOIN (spans right and left).
        with_uncached_db(|db| {
            let tid = TraceId::new_random();
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "cs1".into(),
                start_ns: 1_790_200_010_000_000_000,
                end_ns: 1_790_200_010_001_000_000,
                ..Default::default()
            };
            sp.attributes.insert("userId".into(), string("a"));
            sp.attributes.insert("userid".into(), string("b"));
            db.ingest_span(sp).unwrap();
            db.put_scores(vec![EvalScore {
                score_id: "sc-cs-1".into(),
                trace_id: tid,
                span_id: None,
                name: "quality".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                rationale: String::new(),
                created_ns: 1_790_200_010_000_000_000,
                version_ns: 0,
            }])
            .unwrap();
            if flushed {
                db.flush().unwrap();
            }
            for sql in [
                "SELECT sp.attrs_string.userId, sp.attrs_string.userid FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id",
                "SELECT sp.attrs_string.userId, sp.attrs_string.userid FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id",
            ] {
                assert_eq!(
                    rows(db, sql),
                    vec![vec![string("a"), string("b")]],
                    "case-sensitive userId/userid (flushed={flushed}): {sql}"
                );
            }
        });
    }
}

#[test]
fn attr_map_join_extended_matrix() {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_DOTTED_ATTR_ROW_PATH};
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    let open_db = |spill: bool| {
        let dir = std::env::temp_dir().join(format!(
            "subscripts-join-ext-{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        if spill {
            cfg.query_spill_threshold_bytes = Some(1);
        }
        let db = TrajectDb::open(cfg).unwrap();
        (dir, db)
    };

    let make_score = |id: &str, tid: TraceId, created_ns: u64| EvalScore {
        score_id: id.into(),
        trace_id: tid,
        span_id: None,
        name: "quality".into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        rationale: String::new(),
        created_ns,
        version_ns: 0,
    };

    for flushed in [false, true] {
        // 1 & 4. Bare virtual map names + uppercase alias across flushed/unflushed & dedup off/on.
        let mut bare_cnts = Vec::new();
        let mut bare_ins_cnts = Vec::new();
        let mut bare_view_cnts = Vec::new();
        let mut upper_left_cnt = Vec::new();
        let mut upper_left_star = Vec::new();
        let mut upper_right_cnt = Vec::new();
        let mut upper_right_star = Vec::new();

        for (dedup, spill) in [(false, false), (true, false), (false, true)] {
            let (dir, db) = open_db(spill);
            let t1 = TraceId::new_random();
            let t2 = TraceId::new_random();
            let t3 = TraceId::new_random();
            let t_unmatched = TraceId::new_random();

            let mut s1 = Span {
                trace_id: t1,
                span_id: SpanId::new_random(),
                name: "s1".into(),
                start_ns: 1_790_400_000_000_000_000,
                end_ns: 1_790_400_000_001_000_000,
                ..Default::default()
            };
            s1.attributes.insert("region".into(), string("eu"));
            s1.attributes.insert("project_id".into(), string("p1"));

            let mut s2 = Span {
                trace_id: t2,
                span_id: SpanId::new_random(),
                name: "s2".into(),
                start_ns: 1_790_400_001_000_000_000,
                end_ns: 1_790_400_001_001_000_000,
                ..Default::default()
            };
            s2.attributes.insert("region".into(), string("eu"));

            let mut s3 = Span {
                trace_id: t3,
                span_id: SpanId::new_random(),
                name: "s3".into(),
                start_ns: 1_790_400_002_000_000_000,
                end_ns: 1_790_400_002_001_000_000,
                ..Default::default()
            };
            s3.attributes.insert("project_id".into(), string("p1"));

            db.ingest_spans(vec![s1.clone(), s2, s3]).unwrap();
            db.put_scores(vec![
                make_score("sc-1", t1, 1_790_400_000_000_000_000),
                make_score("sc-2", t2, 1_790_400_001_000_000_000),
                make_score("sc-3", t3, 1_790_400_002_000_000_000),
            ])
            .unwrap();
            db.query("CREATE TABLE dst (id Int64, c Int64) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            db.query("INSERT INTO dst VALUES (1, -1)").unwrap();
            db.query("CREATE TABLE dst_ins (id Int64, c Int64) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            db.query(
                "CREATE TABLE r (region String, pid String) ENGINE = MergeTree ORDER BY region",
            )
            .unwrap();
            db.query("INSERT INTO r VALUES ('eu', 'p1')").unwrap();
            db.query(
                "CREATE TABLE ev (trace_id String, attributes JSON) ENGINE = MergeTree ORDER BY trace_id",
            )
            .unwrap();
            db.insert_custom_rows(
                "ev",
                vec![
                    BTreeMap::from([
                        ("trace_id".to_string(), string(&t1.to_hex())),
                        (
                            "attributes".to_string(),
                            JsonValue::Object(BTreeMap::from([("region".to_string(), string("us"))])),
                        ),
                    ]),
                    BTreeMap::from([
                        ("trace_id".to_string(), string(&t2.to_hex())),
                        (
                            "attributes".to_string(),
                            JsonValue::Object(BTreeMap::from([("region".to_string(), string("eu"))])),
                        ),
                    ]),
                    BTreeMap::from([
                        ("trace_id".to_string(), string(&t_unmatched.to_hex())),
                        (
                            "attributes".to_string(),
                            JsonValue::Object(BTreeMap::from([("region".to_string(), string("eu"))])),
                        ),
                    ]),
                ],
            )
            .unwrap();
            if dedup {
                if flushed {
                    db.flush().unwrap();
                }
                db.ingest_spans(vec![s1]).unwrap();
            }
            if flushed {
                db.flush().unwrap();
                db.custom_tables().flush_table("ev").unwrap();
                db.custom_tables().flush_table("r").unwrap();
            }

            // Attribute map keys as equi-join keys.
            for (attr_key, r_col) in [("region", "region"), ("project_id", "pid")] {
                for map_name in ["attributes", "attrs_string"] {
                    let ctx_lbl = format!(
                        "flushed={flushed}, dedup={dedup}, spill={spill}, map={map_name}, key={attr_key}"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count() FROM spans AS c JOIN spans AS p ON c.{map_name}.{attr_key} = p.{map_name}.{attr_key}"
                            ),
                        ),
                        vec![vec![Int(4)]],
                        "self-join count() ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(*) FROM spans AS c JOIN spans AS p ON c.{map_name}.{attr_key} = p.{map_name}.{attr_key}"
                            ),
                        ),
                        vec![vec![Int(4)]],
                        "self-join count(*) ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count() FROM spans AS c JOIN spans AS p ON p.{map_name}.{attr_key} = c.{map_name}.{attr_key}"
                            ),
                        ),
                        vec![vec![Int(4)]],
                        "self-join swapped count() ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(*) FROM spans AS c JOIN spans AS p ON p.{map_name}.{attr_key} = c.{map_name}.{attr_key}"
                            ),
                        ),
                        vec![vec![Int(4)]],
                        "self-join swapped count(*) ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(), count(p.span_id) FROM spans AS c LEFT JOIN spans AS p ON c.{map_name}.{attr_key} = p.{map_name}.{attr_key}"
                            ),
                        ),
                        vec![vec![Int(5), Int(4)]],
                        "self LEFT JOIN ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count() FROM spans AS sp JOIN r ON sp.{map_name}.{attr_key} = r.{r_col}"
                            ),
                        ),
                        vec![vec![Int(2)]],
                        "spans JOIN r count() ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(*) FROM spans AS sp JOIN r ON sp.{map_name}.{attr_key} = r.{r_col}"
                            ),
                        ),
                        vec![vec![Int(2)]],
                        "spans JOIN r count(*) ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(), count(r.region) FROM spans AS sp LEFT JOIN r ON sp.{map_name}.{attr_key} = r.{r_col}"
                            ),
                        ),
                        vec![vec![Int(3), Int(2)]],
                        "spans LEFT JOIN r ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count() FROM r JOIN spans AS sp ON sp.{map_name}.{attr_key} = r.{r_col}"
                            ),
                        ),
                        vec![vec![Int(2)]],
                        "r JOIN spans count() ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(*) FROM r JOIN spans AS sp ON sp.{map_name}.{attr_key} = r.{r_col}"
                            ),
                        ),
                        vec![vec![Int(2)]],
                        "r JOIN spans count(*) ({ctx_lbl})"
                    );
                    assert_eq!(
                        rows(
                            &db,
                            &format!(
                                "SELECT count(), count(sp.span_id) FROM r LEFT JOIN spans AS sp ON sp.{map_name}.{attr_key} = r.{r_col}"
                            ),
                        ),
                        vec![vec![Int(2), Int(2)]],
                        "r LEFT JOIN spans ({ctx_lbl})"
                    );
                }
            }
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS c JOIN spans AS p ON attributes.region = p.attributes.region",
                ),
                vec![vec![Int(4)]],
                "bare attributes.region join key (flushed={flushed}, dedup={dedup}, spill={spill})"
            );
            let star_res = db
                .query("SELECT * FROM spans AS c JOIN spans AS p ON c.attributes.region = p.attributes.region")
                .unwrap();
            assert_eq!(
                star_res.rows.len(),
                4,
                "SELECT * on attribute join key row count (flushed={flushed}, dedup={dedup}, spill={spill})"
            );
            assert!(
                star_res
                    .columns
                    .iter()
                    .all(|col| !col.contains("attributes.region")),
                "SELECT * must not expose synthesized attribute join keys: {:?} (flushed={flushed}, dedup={dedup}, spill={spill})",
                star_res.columns
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN ev ON ev.trace_id = sp.trace_id JOIN r ON ev.attributes.region = r.region",
                ),
                vec![vec![Int(0)]],
                "custom-table ev.attributes.region join key remains unchanged (flushed={flushed}, dedup={dedup}, spill={spill})"
            );

            // Bare attributes.<key> in WHERE on JOIN: direct SELECT and level-3 UPDATE.
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE attributes.region = 'eu'",
                ),
                vec![vec![Int(2)]],
                "plain SELECT bare attributes.region in JOIN (flushed={flushed}, dedup={dedup}, spill={spill})"
            );
            {
                let _l3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
                db.query(
                    "UPDATE dst SET c = (SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE attributes.region = 'eu') WHERE id = 1",
                )
                .unwrap();
                assert_eq!(
                    rows(&db, "SELECT c FROM dst WHERE id = 1"),
                    vec![vec![Int(2)]],
                    "level-3 UPDATE bare attributes.region in JOIN (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                db.query(
                    "UPDATE dst SET c = (SELECT count() FROM spans AS c JOIN spans AS p ON c.attributes.project_id = p.attributes.project_id) WHERE id = 1",
                )
                .unwrap();
                assert_eq!(
                    rows(&db, "SELECT c FROM dst WHERE id = 1"),
                    vec![vec![Int(4)]],
                    "level-3 UPDATE attribute join key (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
            }
            {
                let _l2 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH - 1);
                db.query(
                    "UPDATE dst SET c = (SELECT count() FROM spans AS c JOIN spans AS p ON c.attributes.project_id = p.attributes.project_id) WHERE id = 1",
                )
                .unwrap();
                let l2_stored = rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                    .as_i64()
                    .unwrap();
                assert_eq!(
                    l2_stored, 0,
                    "level-2 UPDATE attribute join key (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
            }
            db.query("UPDATE dst SET c = -1 WHERE id = 1").unwrap();

            // JOIN ... USING (trace_id) retains the USING key across narrow/full scan paths.
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s USING (trace_id) WHERE sp.attrs_string.project_id = 'p1'",
                ),
                vec![vec![Int(2)]],
                "JOIN USING with promoted attr filter (flushed={flushed}, dedup={dedup}, spill={spill})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT sp.name FROM spans AS sp JOIN scores AS s USING (trace_id) ORDER BY sp.name",
                ),
                vec![vec![string("s1")], vec![string("s2")], vec![string("s3")]],
                "JOIN USING selecting sp.name (flushed={flushed}, dedup={dedup}, spill={spill})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT sp.trace_id, sp.name FROM spans AS sp JOIN scores AS s USING (trace_id) ORDER BY sp.name",
                ),
                vec![
                    vec![string(&t1.to_hex()), string("s1")],
                    vec![string(&t2.to_hex()), string("s2")],
                    vec![string(&t3.to_hex()), string("s3")],
                ],
                "JOIN USING selecting sp.trace_id and sp.name (flushed={flushed}, dedup={dedup}, spill={spill})"
            );

            // RIGHT ANTI / RIGHT SEMI JOIN with custom table having `attributes` -> NULL for bare span attrs_string.
            assert_eq!(
                rows(
                    &db,
                    "SELECT trace_id, attrs_string.region FROM spans AS sp RIGHT ANTI JOIN ev USING (trace_id)",
                ),
                vec![vec![string(&t_unmatched.to_hex()), Null]],
                "RIGHT ANTI JOIN ev bare attrs_string.region must be NULL (flushed={flushed}, dedup={dedup}, spill={spill})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT trace_id, attrs_string.region FROM spans AS sp RIGHT SEMI JOIN ev USING (trace_id) ORDER BY trace_id",
                )
                .into_iter()
                .map(|r| r[1].clone())
                .collect::<Vec<_>>(),
                vec![Null, Null],
                "RIGHT SEMI JOIN ev bare attrs_string.region must be NULL (flushed={flushed}, dedup={dedup}, spill={spill})"
            );

            if spill {
                drop(db);
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            }

            // Point 1: bare attrs_string.region in SELECT, promoted key, INSERT ... SELECT, view in UPDATE
            bare_cnts.push(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE attrs_string.region = 'eu'",
                )[0][0]
                    .as_i64()
                    .unwrap(),
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE ATTRS_STRING.project_id = 'p1'",
                ),
                vec![vec![Int(2)]],
                "bare promoted key (flushed={flushed}, dedup={dedup})"
            );
            // Bare virtual map name in ON, GROUP BY, HAVING, ORDER BY, and window PARTITION BY
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id AND attrs_string.region = 'eu'",
                ),
                vec![vec![Int(2)]],
                "bare attrs_string in ON (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT attrs_string.region, count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id GROUP BY attrs_string.region HAVING attrs_string.region = 'eu' ORDER BY attrs_string.region",
                ),
                vec![vec![string("eu"), Int(2)]],
                "bare attrs_string in GROUP BY/HAVING/ORDER BY (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() OVER (PARTITION BY attrs_string.region) FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id ORDER BY sp.name LIMIT 1",
                ),
                vec![vec![Int(2)]],
                "bare attrs_string in window PARTITION BY (flushed={flushed}, dedup={dedup})"
            );
            db.query(
                "CREATE MATERIALIZED VIEW mv_bare_e2e AS SELECT count() AS c FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE attrs_string.region = 'eu'",
            )
            .unwrap();
            bare_ins_cnts.push(
                rows(&db, "SELECT c FROM mv_bare_e2e")[0][0]
                    .as_i64()
                    .unwrap(),
            );
            db.query(
                "CREATE VIEW v_bare_e2e AS SELECT count() AS c FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE attrs_string.region = 'eu'",
            )
            .unwrap();
            db.query("UPDATE dst SET c = (SELECT v.c FROM v_bare_e2e AS v) WHERE id = 1")
                .unwrap();
            bare_view_cnts.push(
                rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                    .as_i64()
                    .unwrap(),
            );
            assert!(
                db.query(
                    "UPDATE dst SET c = (SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE attrs_string.region = 'eu') WHERE id = 1",
                )
                .is_err()
            );

            // Point 1: RIGHT JOIN ev USING (trace_id) with unmatched ev row having `attributes` -> NULL
            assert_eq!(
                rows(
                    &db,
                    &format!(
                        "SELECT attrs_string.region FROM spans AS sp RIGHT JOIN ev USING (trace_id) WHERE ev.trace_id = '{}'",
                        t_unmatched.to_hex()
                    ),
                ),
                vec![vec![Null]],
                "RIGHT JOIN unmatched ev must give NULL (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    &format!(
                        "SELECT attrs_string.region FROM spans AS sp RIGHT JOIN ev USING (trace_id) WHERE ev.trace_id = '{}'",
                        t1.to_hex()
                    ),
                ),
                vec![vec![string("eu")]],
                "RIGHT JOIN matched row reads sp.attributes (flushed={flushed}, dedup={dedup})"
            );

            // Point 4: uppercase alias SP.attrs_string.project_id = 'p1', left and right, count() and count(*)
            upper_left_cnt.push(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE SP.attrs_string.project_id = 'p1'",
                )[0][0]
                    .as_i64()
                    .unwrap(),
            );
            upper_left_star.push(
                rows(
                    &db,
                    "SELECT count(*) FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE SP.attrs_string.project_id = 'p1'",
                )[0][0]
                    .as_i64()
                    .unwrap(),
            );
            upper_right_cnt.push(
                rows(
                    &db,
                    "SELECT count() FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE SP.attrs_string.project_id = 'p1'",
                )[0][0]
                    .as_i64()
                    .unwrap(),
            );
            upper_right_star.push(
                rows(
                    &db,
                    "SELECT count(*) FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE SP.attrs_string.project_id = 'p1'",
                )[0][0]
                    .as_i64()
                    .unwrap(),
            );
            // GROUP BY and ORDER BY with uppercase alias, plus case-sensitive attribute key check
            assert_eq!(
                rows(
                    &db,
                    "SELECT SP.attrs_string.project_id, count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE SP.attrs_string.project_id = 'p1' GROUP BY SP.attrs_string.project_id ORDER BY SP.attrs_string.project_id",
                ),
                vec![vec![string("p1"), Int(2)]],
                "GROUP BY / ORDER BY uppercase alias (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE SP.attrs_string.Project_Id IS NULL",
                ),
                vec![vec![Int(3)]],
                "uppercase alias preserves exact attribute key casing (flushed={flushed}, dedup={dedup})"
            );

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        assert_eq!(bare_cnts, vec![2, 2], "bare count (flushed={flushed})");
        assert_eq!(bare_ins_cnts, vec![2, 2], "bare insert (flushed={flushed})");
        assert_eq!(bare_view_cnts, vec![2, 2], "bare view update (flushed={flushed})");
        assert_eq!(upper_left_cnt, vec![2, 2], "upper left count() (flushed={flushed})");
        assert_eq!(upper_left_star, vec![2, 2], "upper left count(*) (flushed={flushed})");
        assert_eq!(upper_right_cnt, vec![2, 2], "upper right count() (flushed={flushed})");
        assert_eq!(upper_right_star, vec![2, 2], "upper right count(*) (flushed={flushed})");

        // 2. Right-side spans dotted attribute columns must never shadow left-side attributes:
        // INNER JOIN, LEFT JOIN, spill join, and custom table `ev` on the left (plus custom
        // table on right with real column named `attributes.x`).
        for spill in [false, true] {
            for dedup in [false, true] {
                let (dir, db) = open_db(spill);
                let tp = TraceId::new_random();
                let tc2 = TraceId::new_random();
                let psid = SpanId::new_random();

                let mut parent = Span {
                    trace_id: tp,
                    span_id: psid,
                    name: "p".into(),
                    start_ns: 1_790_410_000_000_000_000,
                    end_ns: 1_790_410_000_001_000_000,
                    ..Default::default()
                };
                parent.attributes.insert("region".into(), string("eu"));

                let mut child = Span {
                    trace_id: tp,
                    span_id: SpanId::new_random(),
                    parent_span_id: Some(psid),
                    name: "c".into(),
                    start_ns: 1_790_410_001_000_000_000,
                    end_ns: 1_790_410_001_001_000_000,
                    ..Default::default()
                };
                child.attributes.insert("region".into(), string("us"));

                let mut orphan = Span {
                    trace_id: tc2,
                    span_id: SpanId::new_random(),
                    parent_span_id: Some(SpanId::new_random()),
                    name: "o".into(),
                    start_ns: 1_790_410_002_000_000_000,
                    end_ns: 1_790_410_002_001_000_000,
                    ..Default::default()
                };
                orphan.attributes.insert("region".into(), string("ap"));

                db.ingest_spans(vec![parent.clone(), child, orphan]).unwrap();
                db.query(
                    "CREATE TABLE ev (trace_id String, attributes JSON) ENGINE = MergeTree ORDER BY trace_id",
                )
                .unwrap();
                db.insert_custom_rows(
                    "ev",
                    vec![
                        BTreeMap::from([
                            ("trace_id".to_string(), string(&tp.to_hex())),
                            (
                                "attributes".to_string(),
                                JsonValue::Object(BTreeMap::from([("region".to_string(), string("us"))])),
                            ),
                        ]),
                        BTreeMap::from([
                            ("trace_id".to_string(), string("ffffffffffffffffffffffffffffffff")),
                            (
                                "attributes".to_string(),
                                JsonValue::Object(BTreeMap::from([("region".to_string(), string("ap"))])),
                            ),
                        ]),
                    ],
                )
                .unwrap();
                db.query(
                    "CREATE TABLE ct_dot (trace_id String, \"attributes.x\" String) ENGINE = MergeTree ORDER BY trace_id",
                )
                .unwrap();
                db.query(&format!(
                    "INSERT INTO ct_dot VALUES ('{}', 'real_col')",
                    tp.to_hex()
                ))
                .unwrap();

                if dedup {
                    if flushed {
                        db.flush().unwrap();
                    }
                    db.ingest_spans(vec![parent]).unwrap();
                }
                if flushed {
                    db.flush().unwrap();
                    db.custom_tables().flush_table("ev").unwrap();
                    db.custom_tables().flush_table("ct_dot").unwrap();
                }

                // INNER self-join: child 'us', parent 'eu'
                assert_eq!(
                    rows(
                        &db,
                        "SELECT attributes.region, p.attributes.region FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id",
                    ),
                    vec![vec![string("us"), string("eu")]],
                    "INNER self-join (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                // LEFT self-join: matched ('us', 'eu') and unmatched ('ap', NULL), ('eu', NULL)
                assert_eq!(
                    rows(
                        &db,
                        "SELECT c.name, attributes.region, p.attributes.region FROM spans AS c LEFT JOIN spans AS p ON c.parent_span_id = p.span_id ORDER BY c.name",
                    ),
                    vec![
                        vec![string("c"), string("us"), string("eu")],
                        vec![string("o"), string("ap"), Null],
                        vec![string("p"), string("eu"), Null],
                    ],
                    "LEFT self-join (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                // Custom table `ev` on left: INNER JOIN and LEFT JOIN
                assert_eq!(
                    rows(
                        &db,
                        "SELECT attributes.region, p.attributes.region FROM ev JOIN spans AS p ON p.trace_id = ev.trace_id AND p.name = 'p'",
                    ),
                    vec![vec![string("us"), string("eu")]],
                    "ev LEFT INNER JOIN spans (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                assert_eq!(
                    rows(
                        &db,
                        "SELECT attributes.region, p.attributes.region FROM ev LEFT JOIN spans AS p ON p.trace_id = ev.trace_id AND p.name = 'p' ORDER BY attributes.region",
                    ),
                    vec![
                        vec![string("ap"), Null],
                        vec![string("us"), string("eu")],
                    ],
                    "ev LEFT OUTER JOIN spans (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                // Custom table on right with a real column named `attributes.x` is unchanged.
                assert_eq!(
                    rows(
                        &db,
                        "SELECT attributes.x, ct_dot.\"attributes.x\" FROM spans AS sp JOIN ct_dot ON ct_dot.trace_id = sp.trace_id WHERE sp.name = 'p'",
                    ),
                    vec![vec![string("real_col"), string("real_col")]],
                    "custom table real column attributes.x (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                // Bare `attributes.region = 'us'` in ON stays classified on the left side.
                assert_eq!(
                    rows(
                        &db,
                        "SELECT c.name, p.attributes.region FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id AND attributes.region = 'us'",
                    ),
                    vec![vec![string("c"), string("eu")]],
                    "INNER self-join ON bare attributes.region (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                assert_eq!(
                    rows(
                        &db,
                        "SELECT c.name, p.attributes.region FROM spans AS c LEFT JOIN spans AS p ON c.parent_span_id = p.span_id AND attributes.region = 'us' ORDER BY c.name",
                    ),
                    vec![
                        vec![string("c"), string("eu")],
                        vec![string("o"), Null],
                        vec![string("p"), Null],
                    ],
                    "LEFT self-join ON bare attributes.region (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                assert_eq!(
                    rows(
                        &db,
                        "SELECT ev.trace_id, p.attributes.region FROM ev JOIN spans AS p ON p.trace_id = ev.trace_id AND p.name = 'p' AND attributes.region = 'us'",
                    ),
                    vec![vec![string(&tp.to_hex()), string("eu")]],
                    "ev INNER JOIN spans ON bare attributes.region (flushed={flushed}, dedup={dedup}, spill={spill})"
                );
                assert_eq!(
                    rows(
                        &db,
                        "SELECT attributes.region, p.attributes.region FROM ev LEFT JOIN spans AS p ON p.trace_id = ev.trace_id AND p.name = 'p' AND attributes.region = 'us' ORDER BY attributes.region",
                    ),
                    vec![
                        vec![string("ap"), Null],
                        vec![string("us"), string("eu")],
                    ],
                    "ev LEFT JOIN spans ON bare attributes.region (flushed={flushed}, dedup={dedup}, spill={spill})"
                );

                drop(db);
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        // 3. LEFT SEMI / LEFT ANTI JOIN + ASOF JOIN on custom table / CTE / spans.
        for dedup in [false, true] {
            let (dir, db) = open_db(false);
            let t1 = TraceId::new_random();
            let t2 = TraceId::new_random();
            let mut s1 = Span {
                trace_id: t1,
                span_id: SpanId::new_random(),
                name: "s1".into(),
                start_ns: 1_790_420_000_000_000_000,
                end_ns: 1_790_420_000_001_000_000,
                ..Default::default()
            };
            s1.attributes.insert("region".into(), string("eu"));
            s1.attributes.insert("ts".into(), Int(10));

            let s2 = Span {
                trace_id: t2,
                span_id: SpanId::new_random(),
                name: "s2".into(),
                start_ns: 1_790_420_001_000_000_000,
                end_ns: 1_790_420_001_001_000_000,
                ..Default::default()
            };
            db.ingest_spans(vec![s1.clone(), s2]).unwrap();
            db.query(
                "CREATE TABLE ev (trace_id String, attrs_string Map(String, String), attrs_number Map(String, Int64)) ENGINE = MergeTree ORDER BY trace_id",
            )
            .unwrap();
            db.query(&format!(
                "INSERT INTO ev VALUES ('{}', map('region', 'eu'), map('ts', 5))",
                t1.to_hex()
            ))
            .unwrap();
            db.query(
                "CREATE TABLE ev_attrs (trace_id String, ts Int64, attributes JSON) ENGINE = MergeTree ORDER BY trace_id",
            )
            .unwrap();
            db.insert_custom_rows(
                "ev_attrs",
                vec![BTreeMap::from([
                    ("trace_id".to_string(), string(&t1.to_hex())),
                    ("ts".to_string(), Int(20)),
                    (
                        "attributes".to_string(),
                        JsonValue::Object(BTreeMap::from([
                            ("region".to_string(), string("eu")),
                            ("ts".to_string(), Int(5)),
                        ])),
                    ),
                ])],
            )
            .unwrap();
            if dedup {
                if flushed {
                    db.flush().unwrap();
                }
                db.ingest_spans(vec![s1]).unwrap();
            }
            if flushed {
                db.flush().unwrap();
                db.custom_tables().flush_table("ev").unwrap();
                db.custom_tables().flush_table("ev_attrs").unwrap();
            }

            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM spans AS sp LEFT SEMI JOIN ev ON ev.trace_id = sp.trace_id AND ev.attrs_string.region = 'eu'",
                ),
                vec![vec![Int(1)]],
                "LEFT SEMI ev (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM spans AS sp LEFT ANTI JOIN ev ON ev.trace_id = sp.trace_id AND ev.attrs_string.region = 'eu'",
                ),
                vec![vec![Int(1)]],
                "LEFT ANTI ev (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "WITH d AS (SELECT trace_id, attributes FROM ev_attrs) SELECT count(*) FROM spans AS sp LEFT SEMI JOIN d ON d.trace_id = sp.trace_id AND d.attrs_string.region = 'eu'",
                ),
                vec![vec![Int(0)]],
                "LEFT SEMI CTE attributes (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM spans AS sp LEFT ANTI JOIN (SELECT trace_id, attributes FROM ev_attrs) AS d ON d.trace_id = sp.trace_id AND d.attrs_string.region = 'eu'",
                ),
                vec![vec![Int(2)]],
                "LEFT ANTI derived attributes (flushed={flushed}, dedup={dedup})"
            );
            // ASOF JOIN with custom table (attributes must not be read as attrs_number) and with spans on right
            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM spans AS sp ASOF JOIN ev ON ev.trace_id = sp.trace_id AND sp.attrs_number.ts >= ev.attrs_number.ts",
                ),
                vec![vec![Int(1)]],
                "ASOF JOIN ev attrs_number (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM spans AS sp ASOF JOIN ev_attrs AS ea ON ea.trace_id = sp.trace_id AND sp.attrs_number.ts >= ea.attrs_number.ts",
                ),
                vec![vec![Int(0)]],
                "ASOF JOIN ev_attrs must not read ea.attributes as attrs_number (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM ev_attrs AS ea ASOF JOIN spans AS sp ON sp.trace_id = ea.trace_id AND ea.ts >= sp.attrs_number.ts",
                ),
                vec![vec![Int(1)]],
                "ASOF JOIN spans on right (flushed={flushed}, dedup={dedup})"
            );
            db.query(
                "CREATE TABLE ev_asof (trace_id String, attributes JSON) ENGINE = MergeTree ORDER BY trace_id",
            )
            .unwrap();
            db.insert_custom_rows(
                "ev_asof",
                vec![BTreeMap::from([
                    ("trace_id".to_string(), string(&t1.to_hex())),
                    (
                        "attributes".to_string(),
                        JsonValue::Object(BTreeMap::from([("ts".to_string(), Int(20))])),
                    ),
                ])],
            )
            .unwrap();
            if flushed {
                db.custom_tables().flush_table("ev_asof").unwrap();
            }
            assert_eq!(
                rows(
                    &db,
                    "SELECT ev_asof.trace_id, p.name FROM ev_asof ASOF LEFT JOIN spans AS p ON p.trace_id = ev_asof.trace_id AND attributes.ts >= p.attributes.ts",
                ),
                vec![vec![string(&t1.to_hex()), string("s1")]],
                "ev ASOF LEFT JOIN spans with bare attributes.ts >= p.attributes.ts (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count(*) FROM ev_attrs ASOF LEFT JOIN spans AS p ON p.trace_id = ev_attrs.trace_id AND attributes.ts >= p.attributes.ts",
                ),
                vec![vec![Int(1)]],
                "ev_attrs ASOF LEFT JOIN spans with bare attributes.ts >= p.attributes.ts (flushed={flushed}, dedup={dedup})"
            );

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 5 & Small 1. sp.attributes.llm.usage.total = 5, sp.attributes."$ai_model", and
        // fast self-join array element `c.attributes.messages.0.role`.
        let mut p5_results = Vec::new();
        let mut arr_results = Vec::new();
        for dedup in [false, true] {
            let (dir, db) = open_db(false);
            let tid = TraceId::new_random();
            let mut sp_p5 = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "p5".into(),
                start_ns: 1_790_430_000_000_000_000,
                end_ns: 1_790_430_000_001_000_000,
                ..Default::default()
            };
            sp_p5.attributes.insert(
                "llm.usage".into(),
                JsonValue::Object(BTreeMap::from([("total".into(), Int(5))])),
            );
            sp_p5
                .attributes
                .insert("$ai_model".into(), string("gpt-4o"));

            let tid_arr = TraceId::new_random();
            let psid = SpanId::new_random();
            let parent_arr = Span {
                trace_id: tid_arr,
                span_id: psid,
                name: "p".into(),
                start_ns: 1_790_430_000_500_000_000,
                end_ns: 1_790_430_000_600_000_000,
                ..Default::default()
            };
            let mut child = Span {
                trace_id: tid_arr,
                span_id: SpanId::new_random(),
                parent_span_id: Some(psid),
                name: "c".into(),
                start_ns: 1_790_430_001_000_000_000,
                end_ns: 1_790_430_001_001_000_000,
                ..Default::default()
            };
            child.attributes.insert(
                "messages".into(),
                JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([(
                    "role".into(),
                    string("user"),
                )]))]),
            );

            db.ingest_spans(vec![sp_p5.clone(), parent_arr, child]).unwrap();
            db.put_scores(vec![make_score("sc-5", tid, 1_790_430_000_000_000_000)])
                .unwrap();
            db.query("CREATE TABLE dst (id Int64, c Int64) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            db.query("INSERT INTO dst VALUES (1, -1)").unwrap();

            if dedup {
                if flushed {
                    db.flush().unwrap();
                }
                db.ingest_spans(vec![sp_p5]).unwrap();
            }
            if flushed {
                db.flush().unwrap();
            }

            // Right side pushdown in UPDATE
            db.query(
                "UPDATE dst SET c = (SELECT count() FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.attributes.llm.usage.total = 5) WHERE id = 1",
            )
            .unwrap();
            let upd_right = rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                .as_i64()
                .unwrap();

            // Spans on left: `= 5` gives 1, `IS NULL` gives 0
            let left_eq = rows(
                &db,
                "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes.llm.usage.total = 5",
            )[0][0]
                .as_i64()
                .unwrap();
            let left_null = rows(
                &db,
                "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes.llm.usage.total IS NULL",
            )[0][0]
                .as_i64()
                .unwrap();
            let right_dollar = rows(
                &db,
                r#"SELECT count() FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.attributes."$ai_model" = 'gpt-4o'"#,
            )[0][0]
                .as_i64()
                .unwrap();
            let left_dollar = rows(
                &db,
                r#"SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes."$ai_model" = 'gpt-4o'"#,
            )[0][0]
                .as_i64()
                .unwrap();
            let left_dollar_null = rows(
                &db,
                r#"SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes."$ai_model" IS NULL"#,
            )[0][0]
                .as_i64()
                .unwrap();

            p5_results.push((
                upd_right,
                left_eq,
                left_null,
                right_dollar,
                left_dollar,
                left_dollar_null,
            ));

            // Small 1: fast self-join of spans on real array element `c.attributes.messages.0.role`
            let arr_cnt = rows(
                &db,
                "SELECT count() FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.attributes.messages.0.role = 'user'",
            )[0][0]
                .as_i64()
                .unwrap();
            let arr_grp = rows(
                &db,
                "SELECT p.name, count() FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.attributes.messages.0.role = 'user' GROUP BY p.name",
            );
            assert_eq!(
                arr_grp,
                vec![vec![string("p"), Int(1)]],
                "self-join grouped messages.0.role (flushed={flushed}, dedup={dedup})"
            );
            arr_results.push(arr_cnt);

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        assert_eq!(
            p5_results,
            vec![(1, 1, 0, 1, 1, 0), (1, 1, 0, 1, 1, 0)],
            "sp.attributes pushdown matrix (flushed={flushed})"
        );
        assert_eq!(
            arr_results,
            vec![1, 1],
            "self-join messages.0.role count (flushed={flushed})"
        );

        // Arrow JSON extraction on `sp.attributes.<key>->'...'` (single-table, JOIN left/right,
        // DELETE NOT IN).
        for dedup in [false, true] {
            let (dir, db) = open_db(false);
            let t_gold = TraceId::new_random();
            let t_other = TraceId::new_random();
            let mut sp_gold = Span {
                trace_id: t_gold,
                span_id: SpanId::new_random(),
                name: "gold_span".into(),
                start_ns: 1_790_440_000_000_000_000,
                end_ns: 1_790_440_000_001_000_000,
                ..Default::default()
            };
            sp_gold.attributes.insert(
                "meta".into(),
                JsonValue::Object(BTreeMap::from([("tier".into(), string("gold"))])),
            );
            let mut sp_other = Span {
                trace_id: t_other,
                span_id: SpanId::new_random(),
                name: "silver_span".into(),
                start_ns: 1_790_440_001_000_000_000,
                end_ns: 1_790_440_001_001_000_000,
                ..Default::default()
            };
            sp_other.attributes.insert(
                "meta".into(),
                JsonValue::Object(BTreeMap::from([("tier".into(), string("silver"))])),
            );

            db.ingest_spans(vec![sp_gold.clone(), sp_other]).unwrap();
            db.put_scores(vec![
                make_score("sc-gold", t_gold, 1_790_440_000_000_000_000),
                make_score("sc-other", t_other, 1_790_440_001_000_000_000),
            ])
            .unwrap();
            if dedup {
                if flushed {
                    db.flush().unwrap();
                }
                db.ingest_spans(vec![sp_gold]).unwrap();
            }
            if flushed {
                db.flush().unwrap();
            }

            assert_eq!(
                rows(
                    &db,
                    "SELECT name FROM spans AS sp WHERE sp.attributes.meta->'tier' = 'gold'",
                ),
                vec![vec![string("gold_span")]],
                "aliased arrow extract SELECT (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT name FROM spans WHERE spans.attributes.meta->'tier' = 'gold'",
                ),
                vec![vec![string("gold_span")]],
                "unaliased spans.attributes arrow extract SELECT (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes.meta->'tier' = 'gold'",
                ),
                vec![vec![Int(1)]],
                "JOIN left spans arrow extract (flushed={flushed}, dedup={dedup})"
            );
            assert_eq!(
                rows(
                    &db,
                    "SELECT count() FROM scores AS s JOIN spans AS sp ON sp.trace_id = s.trace_id WHERE sp.attributes.meta->'tier' = 'gold'",
                ),
                vec![vec![Int(1)]],
                "JOIN right spans arrow extract (flushed={flushed}, dedup={dedup})"
            );
            db.query(
                "DELETE FROM spans WHERE trace_id NOT IN (SELECT sp.trace_id FROM spans AS sp WHERE sp.attributes.meta->'tier' = 'gold')",
            )
            .unwrap();
            assert_eq!(
                rows(&db, "SELECT name FROM spans"),
                vec![vec![string("gold_span")]],
                "DELETE NOT IN arrow extract keeps gold span (flushed={flushed}, dedup={dedup})"
            );

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}


#[test]
fn attr_map_default_all_three_maps_stored_vs_missing_and_join() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    // Cover all three virtual attribute map columns (`attrs_string`, `attrs_number`, `attrs_bool`)
    // with DEFAULTs across all four storage modes:
    // - Missing span: keyed lookups are NULL on whole-row SELECT, JOIN, GROUP BY, ORDER BY, and
    //   DELETE (even when the same condition also reads the bare column with its DEFAULT).
    // - Stored span: keyed lookups see the stored value, while bare column also sees it.
    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            db.query_as_role_clickhouse_dialect(
                "ALTER TABLE spans ADD COLUMN attrs_string Map(String, String) DEFAULT map('region', 'eu')",
                None,
            )
            .unwrap();
            db.query_as_role_clickhouse_dialect(
                "ALTER TABLE spans ADD COLUMN attrs_number Map(String, Float64) DEFAULT map('score', 9.5)",
                None,
            )
            .unwrap();
            db.query_as_role_clickhouse_dialect(
                "ALTER TABLE spans ADD COLUMN attrs_bool Map(String, Bool) DEFAULT map('ok', true)",
                None,
            )
            .unwrap();

            let sp_empty = make_attr_span(
                "empty_span",
                1_790_000_000_000_000_000,
                vec![
                    ("other_str", JsonValue::String("hello".into())),
                    ("other_num", JsonValue::Float(1.0)),
                    ("other_bool", JsonValue::Bool(true)),
                ],
            );
            let stored_str = trajectdb::codec::json::parse(r#"{"region":"us"}"#).unwrap();
            let stored_num = trajectdb::codec::json::parse(r#"{"score":4.25}"#).unwrap();
            let stored_bool = trajectdb::codec::json::parse(r#"{"ok":false}"#).unwrap();
            let sp_stored = make_attr_span(
                "stored_span",
                1_790_000_001_000_000_000,
                vec![
                    ("other_str", JsonValue::String("world".into())),
                    ("attrs_string", stored_str),
                    ("attrs_number", stored_num),
                    ("attrs_bool", stored_bool),
                ],
            );
            let empty_sid = sp_empty.span_id;
            let empty_tid = sp_empty.trace_id;
            ingest_mode(db, &[sp_empty, sp_stored], 0, mode);

            // Bare column keeps its DEFAULT on `empty_span` while keyed lookup stays NULL.
            let bare_default = rows(
                db,
                "SELECT s.attrs_string FROM spans AS s WHERE name = 'empty_span'",
            );
            assert_eq!(
                bare_default,
                vec![vec![
                    trajectdb::codec::json::parse(r#"{"region":"eu"}"#).unwrap()
                ]],
                "bare s.attrs_string keeps DEFAULT map('region','eu') (mode={mode:?})"
            );
            // Whole-row aliased SELECT for all three maps: keyed lookup sees NULL on `empty_span`
            // and stored value on `stored_span`, while bare column and mapKeys stay active.
            assert_eq!(
                rows(
                    db,
                    "SELECT name FROM spans AS s WHERE s.attrs_string.region IS NULL AND length(mapKeys(s.attrs_string)) > 0",
                ),
                vec![vec![JsonValue::String("empty_span".into())]],
                "attrs_string keyed NULL + mapKeys > 0 (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT name FROM spans AS s WHERE s.attrs_number.score IS NULL AND length(mapKeys(s.attrs_number)) > 0",
                ),
                vec![vec![JsonValue::String("empty_span".into())]],
                "attrs_number keyed NULL + bare DEFAULT (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT name FROM spans AS s WHERE s.attrs_bool.ok IS NULL AND length(mapKeys(s.attrs_bool)) > 0",
                ),
                vec![vec![JsonValue::String("empty_span".into())]],
                "attrs_bool keyed NULL + bare DEFAULT (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT name, s.attrs_string.region, s.attrs_number.score, s.attrs_bool.ok FROM spans AS s ORDER BY start_time ASC",
                ),
                vec![
                    vec![
                        JsonValue::String("empty_span".into()),
                        JsonValue::Null,
                        JsonValue::Null,
                        JsonValue::Null,
                    ],
                    vec![
                        JsonValue::String("stored_span".into()),
                        JsonValue::String("us".into()),
                        JsonValue::Float(4.25),
                        JsonValue::Bool(false),
                    ],
                ],
                "projection of keyed lookups on all three maps (mode={mode:?})"
            );

            // JOIN on `spans AS s` also reads only stored values for `s.attrs_string.region`.
            db.put_score(EvalScore {
                score_id: "sc-attr-map-1".into(),
                trace_id: empty_tid,
                span_id: Some(empty_sid),
                name: "q".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_790_000_002_000_000_000,
                version_ns: 1_790_000_002_000_000_000,
            })
            .unwrap();
            assert_eq!(
                rows(
                    db,
                    "SELECT s.name FROM spans AS s INNER JOIN scores sc ON s.span_id = sc.span_id WHERE s.attrs_string.region IS NULL AND length(mapKeys(s.attrs_string)) > 0",
                ),
                vec![vec![JsonValue::String("empty_span".into())]],
                "JOIN keyed NULL + bare DEFAULT (mode={mode:?})"
            );

            // DELETE matching DEFAULT values alongside bare column removes 0 across all 3 maps!
            for del_sql in [
                "DELETE FROM spans WHERE attrs_string.region = 'eu' AND length(mapKeys(attrs_string)) > 0",
                "ALTER TABLE spans DELETE WHERE attrs_string.region = 'eu' AND length(mapKeys(attrs_string)) > 0",
                "DELETE FROM spans WHERE attrs_string.region = 'eu' AND attrs_string IS NOT NULL",
                "DELETE FROM spans WHERE attrs_number.score = 9.5 AND length(mapKeys(attrs_number)) > 0",
                "DELETE FROM spans WHERE attrs_bool.ok = true AND length(mapKeys(attrs_bool)) > 0",
                "DELETE FROM spans WHERE SEARCH_TEXT('eu') AND attrs_string.region IS NULL",
            ] {
                let affected = db.query(del_sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(affected, 0, "{del_sql} must remove 0 (mode={mode:?})");
            }
            // DELETE matching the stored map value removes ONLY `stored_span`.
            let del_stored = db
                .query("DELETE FROM spans WHERE attrs_string.region = 'us' AND length(mapKeys(attrs_string)) > 0")
                .unwrap()
                .rows[0][1]
                .as_i64()
                .unwrap();
            assert_eq!(del_stored, 1, "DELETE on stored attrs_string.region='us' removes 1 (mode={mode:?})");
            assert_eq!(
                rows(db, "SELECT name FROM spans AS s"),
                vec![vec![JsonValue::String("empty_span".into())]],
                "only empty_span remains (mode={mode:?})"
            );
        });
    }
}

#[test]
fn attr_map_default_bare_column_no_alias_vs_alias_and_delete() {
    for mode in SPAN_STORAGE_MODES {
        for (col, ddl, keyed_pred) in [
            (
                "attrs_string",
                "ALTER TABLE spans ADD COLUMN attrs_string Map(String, String) DEFAULT map('region','eu')",
                "attrs_string.region = 'eu'",
            ),
            (
                "attrs_number",
                "ALTER TABLE spans ADD COLUMN attrs_number Map(String, Float64) DEFAULT map('score', 9.5)",
                "attrs_number.score = 9.5",
            ),
            (
                "attrs_bool",
                "ALTER TABLE spans ADD COLUMN attrs_bool Map(String, Bool) DEFAULT map('ok', true)",
                "attrs_bool.ok = true",
            ),
        ] {
            with_uncached_db(|db| {
                db.query_as_role_clickhouse_dialect(ddl, None).unwrap();
                let sp = make_attr_span("no_map", 1_790_000_000_000_000_000, vec![]);
                ingest_mode(db, &[sp], 0, mode);

                assert_eq!(
                    rows(db, &format!("SELECT count() FROM spans WHERE {col} IS NOT NULL")),
                    vec![vec![Int(1)]],
                    "no-alias count() for bare {col} IS NOT NULL (mode={mode:?})"
                );
                assert_eq!(
                    rows(
                        db,
                        &format!("SELECT count() FROM spans AS s WHERE s.{col} IS NOT NULL"),
                    ),
                    vec![vec![Int(1)]],
                    "aliased count() for bare {col} IS NOT NULL (mode={mode:?})"
                );
                assert_eq!(
                    rows(db, &format!("SELECT count() FROM spans WHERE {keyed_pred}")),
                    vec![vec![Int(0)]],
                    "keyed read {keyed_pred} must remain 0 (mode={mode:?})"
                );

                let del = db
                    .query(&format!("DELETE FROM spans WHERE {col} IS NOT NULL"))
                    .unwrap()
                    .rows[0][1]
                    .as_i64()
                    .unwrap();
                assert_eq!(del, 1, "DELETE for bare {col} IS NOT NULL (mode={mode:?})");
                assert_eq!(
                    rows(db, "SELECT count() FROM spans"),
                    vec![vec![Int(0)]],
                    "span must be deleted (mode={mode:?})"
                );
            });
        }
    }
}

#[test]
fn right_side_spans_join_defaulted_attr_map_uses_stored_raw_key() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    for mode in SPAN_STORAGE_MODES {
        with_uncached_db(|db| {
            db.query_as_role_clickhouse_dialect(
                "ALTER TABLE spans ADD COLUMN attrs_string Map(String, String) DEFAULT map('region', 'eu')",
                None,
            )
            .unwrap();

            let tid_missing = TraceId::new_random();
            let sid_missing = SpanId::new_random();
            let tid_stored = TraceId::new_random();
            let sid_stored = SpanId::new_random();

            let sp_missing = Span {
                trace_id: tid_missing,
                span_id: sid_missing,
                name: "s_missing".into(),
                start_ns: 1_790_500_000_000_000_000,
                end_ns: 1_790_500_000_001_000_000,
                ..Default::default()
            };
            let mut sp_stored = Span {
                trace_id: tid_stored,
                span_id: sid_stored,
                name: "s_stored".into(),
                start_ns: 1_790_500_001_000_000_000,
                end_ns: 1_790_500_001_001_000_000,
                ..Default::default()
            };
            sp_stored.attributes.insert(
                "attrs_string".into(),
                JsonValue::Object(BTreeMap::from([("region".into(), string("us"))])),
            );

            ingest_mode(db, &[sp_missing, sp_stored], 0, mode);
            db.put_scores(vec![
                EvalScore {
                    score_id: "sc-rm-1".into(),
                    trace_id: tid_missing,
                    span_id: Some(sid_missing),
                    name: "quality".into(),
                    value_num: Some(1.0),
                    value_bool: None,
                    value_cat: None,
                    source: ScoreSource::Heuristic,
                    evaluator_version: String::new(),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    rationale: String::new(),
                    created_ns: 1_790_500_000_000_000_000,
                    version_ns: 0,
                },
                EvalScore {
                    score_id: "sc-rm-2".into(),
                    trace_id: tid_stored,
                    span_id: Some(sid_stored),
                    name: "quality".into(),
                    value_num: Some(1.0),
                    value_bool: None,
                    value_cat: None,
                    source: ScoreSource::Heuristic,
                    evaluator_version: String::new(),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    rationale: String::new(),
                    created_ns: 1_790_500_001_000_000_000,
                    version_ns: 0,
                },
            ])
            .unwrap();

            assert_eq!(
                rows(
                    db,
                    "SELECT s.name FROM scores sc INNER JOIN spans s ON s.span_id = sc.span_id WHERE s.attrs_string.region IS NULL AND s.attrs_string IS NOT NULL",
                ),
                vec![vec![string("s_missing")]],
                "INNER JOIN right spans defaulted map (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT s.name FROM scores sc LEFT JOIN spans s ON s.span_id = sc.span_id WHERE s.attrs_string.region IS NULL AND s.attrs_string IS NOT NULL",
                ),
                vec![vec![string("s_missing")]],
                "LEFT JOIN right spans defaulted map (mode={mode:?})"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT s.name FROM scores sc INNER JOIN spans s USING (span_id) WHERE s.attrs_string.region IS NULL AND s.attrs_string IS NOT NULL",
                ),
                vec![vec![string("s_missing")]],
                "USING right spans defaulted map (mode={mode:?})"
            );
            let star = db
                .query(
                    "SELECT * FROM scores sc INNER JOIN spans s ON s.span_id = sc.span_id WHERE s.attrs_string.region IS NULL AND s.attrs_string IS NOT NULL",
                )
                .unwrap();
            assert_eq!(star.rows.len(), 1, "SELECT * row count (mode={mode:?})");
            assert!(
                star.columns.iter().all(|c| !c.contains("__tdb_\0raw_attr_map:")),
                "SELECT * must not expose reserved raw map column: {:?} (mode={mode:?})",
                star.columns
            );
        });
    }
}

#[test]
fn tool_args_json_path_unheld_ext_col_does_not_alias_added_column() {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_SPAN_SELECT_ADDED_COLUMNS};

    let open_seeded = |tag: &str, flushed: bool| {
        let dir = std::env::temp_dir().join(format!(
            "subscripts-tool-args-ext-{tag}-{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();

        db.query("ALTER TABLE spans ADD COLUMN organization_id String")
            .unwrap();
        db.query("ALTER TABLE spans ADD COLUMN parent_id String")
            .unwrap();

        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let t3 = TraceId::new_random();
        let sid1 = SpanId::new_random();
        let sid2 = SpanId::new_random();
        let sid3 = SpanId::new_random();

        let mut s1 = Span {
            trace_id: t1,
            span_id: sid1,
            name: "s_match".into(),
            tool_args: r#"{"organization_id":"a","parent_id":"p_a","user":{"organization_id":"ua"}}"#
                .into(),
            start_ns: 1_790_600_000_000_000_000,
            end_ns: 1_790_600_000_001_000_000,
            ..Default::default()
        };
        s1.attributes
            .insert("organization_id".into(), string("col_org_1"));
        s1.attributes
            .insert("parent_id".into(), string("col_par_1"));

        let mut s2 = Span {
            trace_id: t2,
            span_id: sid2,
            parent_span_id: Some(sid1),
            name: "s_other".into(),
            tool_args: r#"{"organization_id":"b","parent_id":"p_b","user":{"organization_id":"ub"}}"#
                .into(),
            start_ns: 1_790_600_001_000_000_000,
            end_ns: 1_790_600_001_001_000_000,
            ..Default::default()
        };
        s2.attributes
            .insert("organization_id".into(), string("col_org_2"));
        s2.attributes
            .insert("parent_id".into(), string("col_par_2"));

        let mut s3 = Span {
            trace_id: t3,
            span_id: sid3,
            name: "s_null_path".into(),
            tool_args: r#"{"other":"z"}"#.into(),
            start_ns: 1_790_600_002_000_000_000,
            end_ns: 1_790_600_002_001_000_000,
            ..Default::default()
        };
        s3.attributes
            .insert("organization_id".into(), string("col_org_3"));
        s3.attributes
            .insert("parent_id".into(), string("col_par_3"));

        db.ingest_spans(vec![s1, s2, s3]).unwrap();
        db.query("CREATE TABLE dst (id Int64, c Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO dst VALUES (1, -1)").unwrap();

        if flushed {
            db.flush().unwrap();
            db.custom_tables().flush_table("dst").unwrap();
        }
        (dir, db, t3)
    };

    // 1. Direct SELECT queries before and after FLUSH.
    for flushed in [false, true] {
        let (dir, db, t3) = open_seeded("select", flushed);
        let t3_hex = t3.to_hex();

        // Equality (=)
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE tool_args.organization_id = 'a'"),
            vec![vec![Int(1)]],
            "tool_args.organization_id = 'a' (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE tool_args.parent_id = 'p_a'"),
            vec![vec![Int(1)]],
            "tool_args.parent_id = 'p_a' (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE tool_args.user.organization_id = 'ua'"),
            vec![vec![Int(1)]],
            "tool_args.user.organization_id = 'ua' (flushed={flushed})"
        );

        // LIKE
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE tool_args.organization_id LIKE '%a%'"),
            vec![vec![Int(1)]],
            "tool_args.organization_id LIKE (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE tool_args.parent_id LIKE '%p_a%'"),
            vec![vec![Int(1)]],
            "tool_args.parent_id LIKE (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE tool_args.user.organization_id LIKE '%ua%'"),
            vec![vec![Int(1)]],
            "tool_args.user.organization_id LIKE (flushed={flushed})"
        );

        // GROUP BY
        assert_eq!(
            rows(
                &db,
                "SELECT tool_args.organization_id, count() FROM spans WHERE tool_args.organization_id IS NOT NULL GROUP BY tool_args.organization_id ORDER BY tool_args.organization_id",
            ),
            vec![
                vec![string("a"), Int(1)],
                vec![string("b"), Int(1)],
            ],
            "GROUP BY tool_args.organization_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT tool_args.parent_id, count() FROM spans WHERE tool_args.parent_id IS NOT NULL GROUP BY tool_args.parent_id ORDER BY tool_args.parent_id",
            ),
            vec![
                vec![string("p_a"), Int(1)],
                vec![string("p_b"), Int(1)],
            ],
            "GROUP BY tool_args.parent_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT tool_args.user.organization_id, count() FROM spans WHERE tool_args.user.organization_id IS NOT NULL GROUP BY tool_args.user.organization_id ORDER BY tool_args.user.organization_id",
            ),
            vec![
                vec![string("ua"), Int(1)],
                vec![string("ub"), Int(1)],
            ],
            "GROUP BY tool_args.user.organization_id (flushed={flushed})"
        );

        // IS NULL ... GROUP BY trace_id
        assert_eq!(
            rows(
                &db,
                "SELECT trace_id, count() FROM spans WHERE tool_args.organization_id IS NULL GROUP BY trace_id",
            ),
            vec![vec![string(&t3_hex), Int(1)]],
            "tool_args.organization_id IS NULL GROUP BY trace_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT trace_id, count() FROM spans WHERE tool_args.parent_id IS NULL GROUP BY trace_id",
            ),
            vec![vec![string(&t3_hex), Int(1)]],
            "tool_args.parent_id IS NULL GROUP BY trace_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT trace_id, count() FROM spans WHERE tool_args.user.organization_id IS NULL GROUP BY trace_id",
            ),
            vec![vec![string(&t3_hex), Int(1)]],
            "tool_args.user.organization_id IS NULL GROUP BY trace_id (flushed={flushed})"
        );

        // Self-join with aliased JSON path
        assert_eq!(
            rows(
                &db,
                "SELECT c.name FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.tool_args.organization_id = 'b'",
            ),
            vec![vec![string("s_other")]],
            "self-join c.tool_args.organization_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT c.name FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.tool_args.parent_id = 'p_b'",
            ),
            vec![vec![string("s_other")]],
            "self-join c.tool_args.parent_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT c.name FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.tool_args.user.organization_id = 'ub'",
            ),
            vec![vec![string("s_other")]],
            "self-join c.tool_args.user.organization_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT count() FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.tool_args.organization_id = 'col_org_2'",
            ),
            vec![vec![Int(0)]],
            "self-join c.tool_args.organization_id must not read added column (flushed={flushed})"
        );

        // Bare and table-qualified added columns still read the added column
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE organization_id = 'col_org_1'"),
            vec![vec![Int(1)]],
            "bare organization_id reads added column (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE spans.organization_id = 'col_org_1'"),
            vec![vec![Int(1)]],
            "spans.organization_id reads added column (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE default.spans.organization_id = 'col_org_1'"),
            vec![vec![Int(1)]],
            "default.spans.organization_id reads added column (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE organization_id = 'a'"),
            vec![vec![Int(0)]],
            "bare organization_id must not match tool_args JSON value (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE parent_id = 'col_par_1'"),
            vec![vec![Int(1)]],
            "bare parent_id reads added column (flushed={flushed})"
        );
        assert_eq!(
            rows(&db, "SELECT count() FROM spans WHERE spans.parent_id = 'col_par_1'"),
            vec![vec![Int(1)]],
            "spans.parent_id reads added column (flushed={flushed})"
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2. Apply level 3 DELETE parity between one unflushed and one flushed store.
    // Includes direct DELETE predicates, table/alias-qualified subqueries, and view-backed
    // subqueries exercising bare `tool_args.*` paths (including LIKE and IS NULL ... GROUP BY).
    let delete_cases: &[(&str, Option<&str>, &str, &[&str])] = &[
        (
            "direct_org_eq",
            None,
            "DELETE FROM spans WHERE tool_args.organization_id = 'a'",
            &["s_null_path", "s_other"],
        ),
        (
            "direct_org_like",
            None,
            "DELETE FROM spans WHERE tool_args.organization_id LIKE '%a%'",
            &["s_null_path", "s_other"],
        ),
        (
            "subq_spans_org_like",
            None,
            "DELETE FROM spans WHERE span_id IN (SELECT spans.span_id FROM spans WHERE spans.tool_args.organization_id LIKE '%a%')",
            &["s_null_path", "s_other"],
        ),
        (
            "view_org_like",
            Some("CREATE VIEW v_del AS SELECT span_id FROM spans WHERE tool_args.organization_id LIKE '%a%'"),
            "DELETE FROM spans WHERE span_id IN (SELECT v.span_id FROM v_del AS v)",
            &["s_null_path", "s_other"],
        ),
        (
            "view_org_is_null_group",
            Some("CREATE VIEW v_del AS SELECT trace_id FROM spans WHERE tool_args.organization_id IS NULL GROUP BY trace_id"),
            "DELETE FROM spans WHERE trace_id IN (SELECT v.trace_id FROM v_del AS v)",
            &["s_match", "s_other"],
        ),
        (
            "direct_parent_like",
            None,
            "DELETE FROM spans WHERE tool_args.parent_id LIKE '%p_a%'",
            &["s_null_path", "s_other"],
        ),
        (
            "view_parent_is_null_group",
            Some("CREATE VIEW v_del AS SELECT trace_id FROM spans WHERE tool_args.parent_id IS NULL GROUP BY trace_id"),
            "DELETE FROM spans WHERE trace_id IN (SELECT v.trace_id FROM v_del AS v)",
            &["s_match", "s_other"],
        ),
        (
            "self_join_org",
            None,
            "DELETE FROM spans WHERE span_id IN (SELECT c.span_id FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.tool_args.organization_id = 'b')",
            &["s_match", "s_null_path"],
        ),
        (
            "direct_nested_user_org",
            None,
            "DELETE FROM spans WHERE tool_args.user.organization_id = 'ua'",
            &["s_null_path", "s_other"],
        ),
        (
            "view_nested_user_org",
            Some("CREATE VIEW v_del AS SELECT span_id FROM spans WHERE tool_args.user.organization_id = 'ua'"),
            "DELETE FROM spans WHERE span_id IN (SELECT v.span_id FROM v_del AS v)",
            &["s_null_path", "s_other"],
        ),
        (
            "added_col_bare",
            None,
            "DELETE FROM spans WHERE span_id IN (SELECT span_id FROM spans WHERE organization_id = 'col_org_1')",
            &["s_null_path", "s_other"],
        ),
        (
            "added_col_table_qual",
            None,
            "DELETE FROM spans WHERE span_id IN (SELECT span_id FROM spans WHERE spans.organization_id = 'col_org_1')",
            &["s_null_path", "s_other"],
        ),
    ];

    for &(label, view_sql, del_sql, expected_remaining) in delete_cases {
        let run_del = |flushed: bool| -> Vec<Vec<JsonValue>> {
            let (dir, db, _) = open_seeded(label, flushed);
            {
                let _l3 = ApplyLevelScope::enter(LEVEL_SPAN_SELECT_ADDED_COLUMNS);
                if let Some(vsql) = view_sql {
                    db.query(vsql).unwrap();
                }
                db.query(del_sql).unwrap();
            }
            let rem = rows(&db, "SELECT name FROM spans ORDER BY name");
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
            rem
        };
        let rem_mem = run_del(false);
        let rem_fl = run_del(true);
        let expected: Vec<Vec<JsonValue>> = expected_remaining
            .iter()
            .map(|n| vec![string(n)])
            .collect();
        assert_eq!(rem_mem, expected, "level-3 DELETE {label} unflushed");
        assert_eq!(rem_fl, expected, "level-3 DELETE {label} flushed");
        assert_eq!(rem_mem, rem_fl, "level-3 DELETE {label} parity");
    }

    // 3. Apply level 3 UPDATE parity between one unflushed and one flushed store.
    let update_queries: &[(&str, Option<&str>, &str, i64)] = &[
        (
            "upd_org_group",
            Some("CREATE VIEW v_upd AS SELECT count() AS c FROM (SELECT tool_args.organization_id FROM spans WHERE tool_args.organization_id IS NOT NULL GROUP BY tool_args.organization_id)"),
            "UPDATE dst SET c = (SELECT v.c FROM v_upd AS v) WHERE id = 1",
            2,
        ),
        (
            "upd_parent_group",
            Some("CREATE VIEW v_upd AS SELECT count() AS c FROM (SELECT tool_args.parent_id FROM spans WHERE tool_args.parent_id IS NOT NULL GROUP BY tool_args.parent_id)"),
            "UPDATE dst SET c = (SELECT v.c FROM v_upd AS v) WHERE id = 1",
            2,
        ),
        (
            "upd_user_org_like",
            Some("CREATE VIEW v_upd AS SELECT count() AS c FROM spans WHERE tool_args.user.organization_id LIKE '%ua%'"),
            "UPDATE dst SET c = (SELECT v.c FROM v_upd AS v) WHERE id = 1",
            1,
        ),
        (
            "upd_bare_org_col",
            None,
            "UPDATE dst SET c = (SELECT count() FROM spans WHERE organization_id = 'col_org_1') WHERE id = 1",
            1,
        ),
        (
            "upd_self_join_parent",
            None,
            "UPDATE dst SET c = (SELECT count() FROM spans AS c JOIN spans AS p ON c.parent_span_id = p.span_id WHERE c.tool_args.parent_id = 'p_b') WHERE id = 1",
            1,
        ),
    ];

    for &(label, view_sql, upd_sql, expected_c) in update_queries {
        let run_upd = |flushed: bool| -> i64 {
            let (dir, db, _) = open_seeded(label, flushed);
            {
                let _l3 = ApplyLevelScope::enter(LEVEL_SPAN_SELECT_ADDED_COLUMNS);
                if let Some(vsql) = view_sql {
                    db.query(vsql).unwrap();
                }
                db.query(upd_sql).unwrap();
            }
            let val = rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                .as_i64()
                .unwrap();
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
            val
        };
        let v_mem = run_upd(false);
        let v_fl = run_upd(true);
        assert_eq!(v_mem, expected_c, "level-3 UPDATE {label} unflushed");
        assert_eq!(v_fl, expected_c, "level-3 UPDATE {label} flushed");
        assert_eq!(v_mem, v_fl, "level-3 UPDATE {label} parity");
    }
}

#[test]
fn right_side_spans_raw_map_preserves_left_attrs_and_column_aliases() {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_DOTTED_ATTR_ROW_PATH};

    let open_seeded = |tag: &str, flushed: bool, spill: bool, with_version_span: bool| {
        let dir = std::env::temp_dir().join(format!(
            "subscripts-right-raw-map-{tag}-{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        if spill {
            cfg.query_spill_threshold_bytes = Some(1);
        }
        let db = TrajectDb::open(cfg).unwrap();

        db.query_as_role_clickhouse_dialect(
            "ALTER TABLE spans ADD COLUMN attrs_string Map(String, String) DEFAULT map('region', 'x')",
            None,
        )
        .unwrap();

        let tid_missing = TraceId::new_random();
        let tid_stored = TraceId::new_random();
        let tid_unmatched = TraceId::new_random();

        let sp_missing = Span {
            trace_id: tid_missing,
            span_id: SpanId::new_random(),
            name: "s_missing".into(),
            start_ns: 1_790_700_000_000_000_000,
            end_ns: 1_790_700_000_001_000_000,
            ..Default::default()
        };
        let mut sp_stored = Span {
            trace_id: tid_stored,
            span_id: SpanId::new_random(),
            name: "s_stored".into(),
            start_ns: 1_790_700_001_000_000_000,
            end_ns: 1_790_700_001_001_000_000,
            ..Default::default()
        };
        sp_stored.attributes.insert(
            "attrs_string".into(),
            JsonValue::Object(BTreeMap::from([("region".into(), string("us"))])),
        );

        let mut spans_to_ingest = vec![sp_missing, sp_stored];
        if with_version_span {
            let mut sp_ver = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "s_ver".into(),
                start_ns: 1_790_700_002_000_000_000,
                end_ns: 1_790_700_002_001_000_000,
                ..Default::default()
            };
            sp_ver.attributes.insert("_version".into(), Int(1));
            spans_to_ingest.push(sp_ver);
        }
        db.ingest_spans(spans_to_ingest).unwrap();

        db.query(
            "CREATE TABLE ev (trace_id String, label String, attrs_string Map(String, String)) ENGINE = MergeTree ORDER BY trace_id",
        )
        .unwrap();
        db.query(&format!(
            "INSERT INTO ev VALUES ('{}', 'a_missing', map('region', 'eu')), ('{}', 'b_stored', map('region', 'eu')), ('{}', 'c_unmatched', map('region', 'eu'))",
            tid_missing.to_hex(),
            tid_stored.to_hex(),
            tid_unmatched.to_hex()
        ))
        .unwrap();

        db.query(
            "CREATE TABLE ev_plain (trace_id String, label String) ENGINE = MergeTree ORDER BY trace_id",
        )
        .unwrap();
        db.query(&format!(
            "INSERT INTO ev_plain VALUES ('{}', 'a_missing'), ('{}', 'b_stored'), ('{}', 'c_unmatched')",
            tid_missing.to_hex(),
            tid_stored.to_hex(),
            tid_unmatched.to_hex()
        ))
        .unwrap();

        db.query("CREATE TABLE dst (id Int64, val String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO dst VALUES (1, 'init')").unwrap();

        if flushed {
            db.flush().unwrap();
            db.custom_tables().flush_table("ev").unwrap();
            db.custom_tables().flush_table("ev_plain").unwrap();
            db.custom_tables().flush_table("dst").unwrap();
        }
        (dir, db, tid_missing, tid_stored, tid_unmatched)
    };

    // 1. Point 2a: Left table `ev` has its own `attrs_string` (`region = 'eu'`).
    // Exercise both hash-join/nested-loop (`spill = false`) and grace hash join (`spill = true`).
    for spill in [false, true] {
        for flushed in [false, true] {
            let (dir, db, tid_missing, tid_stored, tid_unmatched) =
                open_seeded("ev_left_map", flushed, spill, false);
            let m_hex = tid_missing.to_hex();
            let s_hex = tid_stored.to_hex();
            let u_hex = tid_unmatched.to_hex();

            assert_eq!(
                rows(
                    &db,
                    "SELECT ev.label, attrs_string.region FROM ev INNER JOIN spans AS sp ON sp.trace_id = ev.trace_id ORDER BY ev.label",
                ),
                vec![
                    vec![string("a_missing"), string("eu")],
                    vec![string("b_stored"), string("eu")],
                ],
                "INNER JOIN ev.attrs_string.region (flushed={flushed}, spill={spill})"
            );
            assert_eq!(
                rows(
                    &db,
                    &format!(
                        "SELECT attrs_string.region FROM ev LEFT JOIN spans AS sp ON sp.trace_id = ev.trace_id WHERE ev.trace_id = '{m_hex}'"
                    ),
                ),
                vec![vec![string("eu")]],
                "LEFT JOIN with match missing right attrs_string (flushed={flushed}, spill={spill})"
            );
            assert_eq!(
                rows(
                    &db,
                    &format!(
                        "SELECT attrs_string.region FROM ev LEFT JOIN spans AS sp ON sp.trace_id = ev.trace_id WHERE ev.trace_id = '{s_hex}'"
                    ),
                ),
                vec![vec![string("eu")]],
                "LEFT JOIN with match stored right attrs_string (flushed={flushed}, spill={spill})"
            );
            assert_eq!(
                rows(
                    &db,
                    &format!(
                        "SELECT attrs_string.region FROM ev LEFT JOIN spans AS sp ON sp.trace_id = ev.trace_id WHERE ev.trace_id = '{u_hex}'"
                    ),
                ),
                vec![vec![string("eu")]],
                "LEFT JOIN without match (flushed={flushed}, spill={spill})"
            );

            // Right-side qualified sp.attrs_string.region still reads sp's raw stored value.
            assert_eq!(
                rows(
                    &db,
                    "SELECT ev.label, sp.attrs_string.region FROM ev INNER JOIN spans AS sp ON sp.trace_id = ev.trace_id ORDER BY ev.label",
                ),
                vec![
                    vec![string("a_missing"), JsonValue::Null],
                    vec![string("b_stored"), string("us")],
                ],
                "qualified sp.attrs_string.region (flushed={flushed}, spill={spill})"
            );

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Level-3 UPDATE and DELETE parity across unflushed vs flushed stores for Point 2a.
        let run_l3_ev = |flushed: bool| -> (String, String, Vec<Vec<JsonValue>>) {
            let (dir, db, tid_missing, _, tid_unmatched) =
                open_seeded("l3_ev", flushed, spill, false);
            let m_hex = tid_missing.to_hex();
            let u_hex = tid_unmatched.to_hex();
            let (upd_inner, upd_left_unmatched, rem) = {
                let _l3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
                db.query(&format!(
                    "CREATE VIEW v_ev_inner AS SELECT attrs_string.region AS reg FROM ev INNER JOIN spans AS sp ON sp.trace_id = ev.trace_id WHERE ev.trace_id = '{m_hex}'"
                ))
                .unwrap();
                db.query("UPDATE dst SET val = (SELECT v.reg FROM v_ev_inner AS v) WHERE id = 1")
                    .unwrap();
                let v1 = rows(&db, "SELECT val FROM dst WHERE id = 1")[0][0]
                    .as_str()
                    .unwrap()
                    .to_string();

                db.query(&format!(
                    "CREATE VIEW v_ev_left_unmatched AS SELECT attrs_string.region AS reg FROM ev LEFT JOIN spans AS sp ON sp.trace_id = ev.trace_id WHERE ev.trace_id = '{u_hex}'"
                ))
                .unwrap();
                db.query(
                    "UPDATE dst SET val = (SELECT v.reg FROM v_ev_left_unmatched AS v) WHERE id = 1",
                )
                .unwrap();
                let v2 = rows(&db, "SELECT val FROM dst WHERE id = 1")[0][0]
                    .as_str()
                    .unwrap()
                    .to_string();

                db.query(
                    "CREATE VIEW v_ev_del AS SELECT ev.trace_id AS tid FROM ev LEFT JOIN spans AS sp ON sp.trace_id = ev.trace_id WHERE attrs_string.region = 'eu'",
                )
                .unwrap();
                db.query("DELETE FROM ev WHERE trace_id IN (SELECT v.tid FROM v_ev_del AS v)")
                    .unwrap();
                let rem = rows(&db, "SELECT label FROM ev ORDER BY label");
                (v1, v2, rem)
            };
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
            (upd_inner, upd_left_unmatched, rem)
        };
        let (in_mem, un_mem, rem_mem) = run_l3_ev(false);
        let (in_fl, un_fl, rem_fl) = run_l3_ev(true);
        assert_eq!(in_mem, "eu", "level-3 UPDATE INNER JOIN unflushed (spill={spill})");
        assert_eq!(in_fl, "eu", "level-3 UPDATE INNER JOIN flushed (spill={spill})");
        assert_eq!(un_mem, "eu", "level-3 UPDATE LEFT JOIN unmatched unflushed (spill={spill})");
        assert_eq!(un_fl, "eu", "level-3 UPDATE LEFT JOIN unmatched flushed (spill={spill})");
        assert!(rem_mem.is_empty(), "level-3 DELETE ev unflushed (spill={spill})");
        assert_eq!(rem_mem, rem_fl, "level-3 DELETE ev parity (spill={spill})");
    }

    // 2. Point 2b: Left table without `attrs_string`: identical answers before and after a span
    // with `_version` arrives, before and after FLUSH, and at level 3 inside UPDATE/DELETE.
    for spill in [false, true] {
        let mut baseline_inner: Option<Vec<Vec<JsonValue>>> = None;
        let mut baseline_left: Option<Vec<Vec<JsonValue>>> = None;
        let mut baseline_l3 = None;
        for with_ver in [false, true] {
            for flushed in [false, true] {
                let (dir, db, _, _, _) =
                    open_seeded("ev_plain_ver", flushed, spill, with_ver);
                let inner_res = rows(
                    &db,
                    "SELECT ev_plain.label, attrs_string.region FROM ev_plain INNER JOIN spans AS sp ON sp.trace_id = ev_plain.trace_id ORDER BY ev_plain.label",
                );
                let left_res = rows(
                    &db,
                    "SELECT ev_plain.label, attrs_string.region FROM ev_plain LEFT JOIN spans AS sp ON sp.trace_id = ev_plain.trace_id ORDER BY ev_plain.label",
                );
                let inner_with_sp_map = rows(
                    &db,
                    "SELECT ev_plain.label, attrs_string.region FROM ev_plain INNER JOIN spans AS sp ON sp.trace_id = ev_plain.trace_id WHERE sp.attrs_string IS NOT NULL ORDER BY ev_plain.label",
                );
                assert_eq!(
                    inner_with_sp_map,
                    vec![
                        vec![string("a_missing"), string("x")],
                        vec![string("b_stored"), string("us")],
                    ],
                    "ev_plain INNER JOIN with sp.attrs_string projected (with_ver={with_ver}, flushed={flushed}, spill={spill})"
                );
                if let Some(ref base) = baseline_inner {
                    assert_eq!(
                        &inner_res, base,
                        "ev_plain INNER JOIN attrs_string.region must match before/after _version and flush (with_ver={with_ver}, flushed={flushed}, spill={spill})"
                    );
                } else {
                    baseline_inner = Some(inner_res);
                }
                if let Some(ref base) = baseline_left {
                    assert_eq!(
                        &left_res, base,
                        "ev_plain LEFT JOIN attrs_string.region must match before/after _version and flush (with_ver={with_ver}, flushed={flushed}, spill={spill})"
                    );
                } else {
                    baseline_left = Some(left_res);
                }
                drop(db);
                let _ = std::fs::remove_dir_all(&dir);
            }

            // Level-3 UPDATE & DELETE parity on unflushed vs flushed stores.
            let run_l3_plain = |flushed: bool| {
                let (dir, db, _, _, _) =
                    open_seeded("l3_plain_ver", flushed, spill, with_ver);
                let (upd_rows, rem_rows) = {
                    let _l3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
                    db.query(
                        "CREATE VIEW v_plain_cnt AS SELECT count() AS cnt FROM ev_plain INNER JOIN spans AS sp ON sp.trace_id = ev_plain.trace_id WHERE attrs_string.region IS NOT NULL",
                    )
                    .unwrap();
                    db.query(
                        "UPDATE dst SET val = CAST((SELECT v.cnt FROM v_plain_cnt AS v) AS String) WHERE id = 1",
                    )
                    .unwrap();
                    let u = rows(&db, "SELECT val FROM dst WHERE id = 1");

                    db.query(
                        "CREATE VIEW v_plain_del AS SELECT ev_plain.trace_id AS tid FROM ev_plain INNER JOIN spans AS sp ON sp.trace_id = ev_plain.trace_id WHERE attrs_string.region IS NOT NULL",
                    )
                    .unwrap();
                    db.query(
                        "DELETE FROM ev_plain WHERE trace_id IN (SELECT v.tid FROM v_plain_del AS v)",
                    )
                    .unwrap();
                    let r = rows(&db, "SELECT label FROM ev_plain ORDER BY label");
                    (u, r)
                };
                drop(db);
                let _ = std::fs::remove_dir_all(&dir);
                (upd_rows, rem_rows)
            };
            let (u_mem, r_mem) = run_l3_plain(false);
            let (u_fl, r_fl) = run_l3_plain(true);
            assert_eq!(
                u_mem, u_fl,
                "level-3 UPDATE ev_plain parity (with_ver={with_ver}, spill={spill})"
            );
            assert_eq!(
                r_mem, r_fl,
                "level-3 DELETE ev_plain parity (with_ver={with_ver}, spill={spill})"
            );
            if let Some(ref base) = baseline_l3 {
                assert_eq!(
                    &(u_fl, r_fl), base,
                    "level-3 ev_plain DML must match before/after _version (with_ver={with_ver}, spill={spill})"
                );
            } else {
                baseline_l3 = Some((u_fl, r_fl));
            }
        }
    }

    // 3. Point 3: `JOIN spans AS s(<a name for every column>)` must preserve stored map values.
    let run_col_aliases = |flushed: bool| {
        let (dir, db, _, _, _) = open_seeded("col_aliases", flushed, false, false);
        let span_cols = db.query("SELECT * FROM spans LIMIT 0").unwrap().columns;
        let alias_list = span_cols
            .iter()
            .enumerate()
            .map(|(idx, col)| match col.as_str() {
                "trace_id" => "t_id".to_string(),
                "name" => "s_name".to_string(),
                "attrs_string" => "attrs_string".to_string(),
                _ => format!("c_{idx}"),
            })
            .collect::<Vec<_>>()
            .join(", ");

        let sel_sql = format!(
            "SELECT s.s_name, s.attrs_string.region FROM ev_plain INNER JOIN spans AS s({alias_list}) ON s.t_id = ev_plain.trace_id WHERE s.attrs_string IS NOT NULL ORDER BY s.s_name"
        );
        let sel_res = rows(&db, &sel_sql);

        // Standalone DML outside cluster apply (where added-column fallback is enabled).
        db.query(&format!(
            "UPDATE dst SET val = (SELECT s.attrs_string.region FROM ev_plain INNER JOIN spans AS s({alias_list}) ON s.t_id = ev_plain.trace_id WHERE ev_plain.label = 'b_stored' AND s.attrs_string IS NOT NULL) WHERE id = 1"
        ))
        .unwrap();
        let direct_upd = rows(&db, "SELECT val FROM dst WHERE id = 1");

        // Level-3 apply DML parity between unflushed and flushed stores:
        // - reading the preserved aliased `s.attrs_string` map via `toString(s.attrs_string)`
        //   and `arrayElement(s.attrs_string, 'region')` returns stored `{"region":"us"}` and
        //   `'us'` on both stores,
        // - dotted `s.attrs_string.region` evaluates to NULL on both stores inside a cluster
        //   apply scope (where `allow_added_col_fallback` is disabled).
        let (l3_map_upd, l3_elem_upd, l3_dot_upd, l3_del_rem) = {
            let _l3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
            db.query("UPDATE dst SET val = 'reset' WHERE id = 1")
                .unwrap();
            db.query(&format!(
                "UPDATE dst SET val = (SELECT toString(s.attrs_string) FROM ev_plain INNER JOIN spans AS s({alias_list}) ON s.t_id = ev_plain.trace_id WHERE ev_plain.label = 'b_stored' AND s.attrs_string IS NOT NULL) WHERE id = 1"
            ))
            .unwrap();
            let map_u = rows(&db, "SELECT val FROM dst WHERE id = 1");

            db.query("UPDATE dst SET val = 'reset' WHERE id = 1")
                .unwrap();
            db.query(&format!(
                "UPDATE dst SET val = (SELECT arrayElement(s.attrs_string, 'region') FROM ev_plain INNER JOIN spans AS s({alias_list}) ON s.t_id = ev_plain.trace_id WHERE ev_plain.label = 'b_stored' AND s.attrs_string IS NOT NULL) WHERE id = 1"
            ))
            .unwrap();
            let elem_u = rows(&db, "SELECT val FROM dst WHERE id = 1");

            db.query("UPDATE dst SET val = 'reset' WHERE id = 1")
                .unwrap();
            db.query(&format!(
                "UPDATE dst SET val = (SELECT s.attrs_string.region FROM ev_plain INNER JOIN spans AS s({alias_list}) ON s.t_id = ev_plain.trace_id WHERE ev_plain.label = 'b_stored' AND s.attrs_string IS NOT NULL) WHERE id = 1"
            ))
            .unwrap();
            let dot_u = rows(&db, "SELECT val FROM dst WHERE id = 1");

            db.query(&format!(
                "DELETE FROM ev_plain WHERE trace_id IN (SELECT ev_plain.trace_id FROM ev_plain INNER JOIN spans AS s({alias_list}) ON s.t_id = ev_plain.trace_id WHERE s.attrs_string IS NOT NULL AND toString(s.attrs_string) LIKE '%us%')"
            ))
            .unwrap();
            let r = rows(&db, "SELECT label FROM ev_plain ORDER BY label");
            (map_u, elem_u, dot_u, r)
        };

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        (sel_res, direct_upd, l3_map_upd, l3_elem_upd, l3_dot_upd, l3_del_rem)
    };

    let (sel_mem, dupd_mem, l3_map_mem, l3_elem_mem, l3_dot_mem, rem_mem) = run_col_aliases(false);
    let (sel_fl, dupd_fl, l3_map_fl, l3_elem_fl, l3_dot_fl, rem_fl) = run_col_aliases(true);
    assert_eq!(sel_mem, sel_fl, "column-alias JOIN SELECT parity");
    assert_eq!(
        sel_fl,
        vec![
            vec![string("s_missing"), string("x")],
            vec![string("s_stored"), string("us")],
        ],
        "column-alias JOIN must not turn stored attrs_string value into NULL"
    );
    assert_eq!(dupd_mem, vec![vec![string("us")]], "standalone UPDATE column-alias JOIN unflushed");
    assert_eq!(dupd_fl, vec![vec![string("us")]], "standalone UPDATE column-alias JOIN flushed");
    assert_eq!(l3_map_mem, vec![vec![string(r#"{"region":"us"}"#)]], "level-3 UPDATE map column-alias JOIN unflushed");
    assert_eq!(l3_map_fl, vec![vec![string(r#"{"region":"us"}"#)]], "level-3 UPDATE map column-alias JOIN flushed");
    assert_eq!(l3_elem_mem, vec![vec![string("us")]], "level-3 UPDATE arrayElement column-alias JOIN unflushed");
    assert_eq!(l3_elem_fl, vec![vec![string("us")]], "level-3 UPDATE arrayElement column-alias JOIN flushed");
    assert_eq!(l3_dot_mem, vec![vec![JsonValue::Null]], "level-3 UPDATE dotted column-alias JOIN unflushed");
    assert_eq!(l3_dot_fl, vec![vec![JsonValue::Null]], "level-3 UPDATE dotted column-alias JOIN flushed");
    assert_eq!(
        rem_mem,
        vec![vec![string("a_missing")], vec![string("c_unmatched")]],
        "level-3 DELETE column-alias JOIN unflushed"
    );
    assert_eq!(rem_mem, rem_fl, "level-3 DELETE column-alias JOIN parity");
}

#[test]
fn left_side_spans_join_dotted_attr_does_not_receive_added_column_default() {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_DOTTED_ATTR_ROW_PATH};
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    let open_seeded = |tag: &str, flushed: bool| {
        let dir = std::env::temp_dir().join(format!(
            "subscripts-left-join-added-def-{tag}-{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();

        db.query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
            .unwrap();

        let tid_missing = TraceId::new_random();
        let tid_p2 = TraceId::new_random();

        let sp_missing = Span {
            trace_id: tid_missing,
            span_id: SpanId::new_random(),
            name: "s_missing".into(),
            start_ns: 1_790_800_000_000_000_000,
            end_ns: 1_790_800_000_001_000_000,
            ..Default::default()
        };
        let mut sp_p2 = Span {
            trace_id: tid_p2,
            span_id: SpanId::new_random(),
            name: "s_p2".into(),
            start_ns: 1_790_800_001_000_000_000,
            end_ns: 1_790_800_001_001_000_000,
            ..Default::default()
        };
        sp_p2.attributes.insert("project_id".into(), string("p2"));

        db.ingest_spans(vec![sp_missing, sp_p2]).unwrap();
        db.put_scores(vec![
            EvalScore {
                score_id: "sc-lj-1".into(),
                trace_id: tid_missing,
                span_id: None,
                name: "quality".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                rationale: String::new(),
                created_ns: 1_790_800_000_000_000_000,
                version_ns: 0,
            },
            EvalScore {
                score_id: "sc-lj-2".into(),
                trace_id: tid_p2,
                span_id: None,
                name: "quality".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                rationale: String::new(),
                created_ns: 1_790_800_001_000_000_000,
                version_ns: 0,
            },
        ])
        .unwrap();

        db.query("CREATE TABLE dst (id Int64, c Int64, val Nullable(String)) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO dst VALUES (1, -1, 'init')").unwrap();

        if flushed {
            db.flush().unwrap();
            db.custom_tables().flush_table("dst").unwrap();
        }
        (dir, db)
    };

    // 1. Direct SELECT queries before and after FLUSH.
    for flushed in [false, true] {
        let (dir, db) = open_seeded("select", flushed);

        // IS NULL on sp.attributes.project_id and sp.attrs_string.project_id
        assert_eq!(
            rows(
                &db,
                "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes.project_id IS NULL",
            ),
            vec![vec![Int(1)]],
            "sp.attributes.project_id IS NULL (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attrs_string.project_id IS NULL",
            ),
            vec![vec![Int(1)]],
            "sp.attrs_string.project_id IS NULL (flushed={flushed})"
        );

        // Projection: dotted attr is NULL for s_missing while added column sp.project_id gets 'p1'
        assert_eq!(
            rows(
                &db,
                "SELECT sp.name, sp.attributes.project_id, sp.attrs_string.project_id, sp.project_id FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id ORDER BY sp.name",
            ),
            vec![
                vec![string("s_missing"), JsonValue::Null, JsonValue::Null, string("p1")],
                vec![string("s_p2"), string("p2"), string("p2"), string("p2")],
            ],
            "projection of dotted attr vs added column (flushed={flushed})"
        );

        // Join key: only (s_p2, s_p2) matches -> 1, not 2
        assert_eq!(
            rows(
                &db,
                "SELECT count() FROM spans AS c JOIN spans AS p ON c.attributes.project_id = p.attributes.project_id",
            ),
            vec![vec![Int(1)]],
            "self-join on c.attributes.project_id = p.attributes.project_id (flushed={flushed})"
        );
        assert_eq!(
            rows(
                &db,
                "SELECT count() FROM spans AS c JOIN spans AS p ON c.attrs_string.project_id = p.attrs_string.project_id",
            ),
            vec![vec![Int(1)]],
            "self-join on c.attrs_string.project_id = p.attrs_string.project_id (flushed={flushed})"
        );

        // Added column sp.project_id = 'p1' still finds s_missing
        assert_eq!(
            rows(
                &db,
                "SELECT sp.name FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.project_id = 'p1'",
            ),
            vec![vec![string("s_missing")]],
            "sp.project_id = 'p1' still finds defaulted span (flushed={flushed})"
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2. Apply level 3 DELETE and UPDATE parity between one unflushed and one flushed store.
    let delete_cases: &[(&str, &str, &[&str])] = &[
        (
            "del_attrs_is_null",
            "DELETE FROM spans WHERE span_id IN (SELECT sp.span_id FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attributes.project_id IS NULL)",
            &["s_p2"],
        ),
        (
            "del_attrs_str_is_null",
            "DELETE FROM spans WHERE span_id IN (SELECT sp.span_id FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.attrs_string.project_id IS NULL)",
            &["s_p2"],
        ),
        (
            "del_added_col_default",
            "DELETE FROM spans WHERE span_id IN (SELECT sp.span_id FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.project_id = 'p1')",
            &["s_p2"],
        ),
    ];

    for &(label, del_sql, expected_remaining) in delete_cases {
        let run_del = |flushed: bool| -> Vec<Vec<JsonValue>> {
            let (dir, db) = open_seeded(label, flushed);
            {
                let _l3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
                db.query(del_sql).unwrap();
            }
            let rem = rows(&db, "SELECT name FROM spans ORDER BY name");
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
            rem
        };
        let rem_mem = run_del(false);
        let rem_fl = run_del(true);
        let expected: Vec<Vec<JsonValue>> = expected_remaining
            .iter()
            .map(|n| vec![string(n)])
            .collect();
        assert_eq!(rem_mem, expected, "level-3 DELETE {label} unflushed");
        assert_eq!(rem_fl, expected, "level-3 DELETE {label} flushed");
        assert_eq!(rem_mem, rem_fl, "level-3 DELETE {label} parity");
    }

    let run_upd = |flushed: bool| -> (i64, i64, JsonValue, i64) {
        let (dir, db) = open_seeded("l3_upd", flushed);
        let res = {
            let _l3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
            db.query(
                "UPDATE dst SET c = (SELECT count() FROM spans AS c JOIN spans AS p ON c.attributes.project_id = p.attributes.project_id) WHERE id = 1",
            )
            .unwrap();
            let join_attr = rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                .as_i64()
                .unwrap();

            db.query(
                "UPDATE dst SET c = (SELECT count() FROM spans AS c JOIN spans AS p ON c.attrs_string.project_id = p.attrs_string.project_id) WHERE id = 1",
            )
            .unwrap();
            let join_str = rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                .as_i64()
                .unwrap();

            db.query(
                "UPDATE dst SET val = (SELECT sp.attributes.project_id FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.name = 's_missing') WHERE id = 1",
            )
            .unwrap();
            let proj_val = rows(&db, "SELECT val FROM dst WHERE id = 1")[0][0].clone();

            db.query(
                "UPDATE dst SET c = (SELECT count() FROM spans AS sp JOIN scores AS s ON s.trace_id = sp.trace_id WHERE sp.project_id = 'p1') WHERE id = 1",
            )
            .unwrap();
            let added_cnt = rows(&db, "SELECT c FROM dst WHERE id = 1")[0][0]
                .as_i64()
                .unwrap();

            (join_attr, join_str, proj_val, added_cnt)
        };
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        res
    };

    let res_mem = run_upd(false);
    let res_fl = run_upd(true);
    assert_eq!(res_mem, (1, 1, JsonValue::Null, 1), "level-3 UPDATE unflushed");
    assert_eq!(res_fl, (1, 1, JsonValue::Null, 1), "level-3 UPDATE flushed");
    assert_eq!(res_mem, res_fl, "level-3 UPDATE parity");
}
