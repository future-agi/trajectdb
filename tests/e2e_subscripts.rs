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
    /// Compare in Unflushed, Flushed, and DupFlushed (`DupUnflushed` hits whole-row
    /// `lww_count.rs` before whole-row `SELECT` support lands in the follow-up PR).
    ExceptDupUnflushed,
    /// Compare in Flushed and DupFlushed (unflushed scan still uses `json_path` before PR 2).
    FlushedModesOnly,
    /// Compare in Flushed (segment prefilter runs columnar scan before row fallback).
    FlushedOnly,
    /// Compare in Unflushed (flushed `attr_store` skips array paths before PR 2).
    UnflushedOnly,
    /// Skip `SELECT count()` parity (DELETE-only control or pre-PR-2 SELECT divergence).
    None,
}

impl SelectCountCheck {
    fn applies(self, mode: SpanStorageMode) -> bool {
        match self {
            Self::AllModes => true,
            Self::ExceptDupUnflushed => !matches!(mode, SpanStorageMode::DupUnflushed),
            Self::FlushedModesOnly => {
                matches!(mode, SpanStorageMode::Flushed | SpanStorageMode::DupFlushed)
            }
            Self::FlushedOnly => matches!(mode, SpanStorageMode::Flushed),
            Self::UnflushedOnly => matches!(mode, SpanStorageMode::Unflushed),
            Self::None => false,
        }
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

#[test]
fn attr_map_delete_equals_count() {
    let noop = |_: &TrajectDb| {};

    // 1. IS NULL lines on dataset T (expected 1; s3 removed, s1 & s2 kept).
    for where_sql in [
        "attrs_string.region IS NULL",
        "spans.attributes.region IS NULL",
        "default.spans.attrs_string.region IS NULL",
    ] {
        // Test with both a kept span (s1) and the deleted span (s3) duplicated.
        assert_delete_and_alter_checked(
            "T IS NULL (dup s1)",
            dataset_t,
            noop,
            where_sql,
            1,
            0,
            SelectCountCheck::ExceptDupUnflushed,
        );
        assert_delete_and_alter_checked(
            "T IS NULL (dup s3)",
            dataset_t,
            noop,
            where_sql,
            1,
            2,
            SelectCountCheck::ExceptDupUnflushed,
        );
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
    assert_delete_and_alter_checked(
        "customer object IS NULL",
        customer_obj_span,
        noop,
        "attrs_string.customer.tier IS NULL",
        0,
        0,
        SelectCountCheck::ExceptDupUnflushed,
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
    assert_delete_and_alter_checked(
        "$ai_model IS NULL",
        dollar_key_span,
        noop,
        r#"attrs_string."$ai_model" IS NULL"#,
        0,
        0,
        SelectCountCheck::ExceptDupUnflushed,
    );

    let region_eu_span = || {
        vec![make_attr_span(
            "region_eu",
            1_790_000_110_000_000_000,
            vec![("region", string("eu"))],
        )]
    };
    assert_delete_and_alter_checked(
        "$region does not strip $",
        region_eu_span,
        noop,
        r#"attrs_string."$region" = 'eu'"#,
        0,
        0,
        SelectCountCheck::FlushedModesOnly,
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
    assert_delete_and_alter_checked(
        "items.0 IS NULL",
        array_items_span,
        noop,
        "attrs_string.items.0 IS NULL",
        0,
        0,
        SelectCountCheck::UnflushedOnly,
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
    assert_delete_and_alter_checked(
        "llm.usage.total IS NULL",
        llm_usage_span,
        noop,
        "attrs_number.llm.usage.total IS NULL",
        0,
        0,
        SelectCountCheck::FlushedModesOnly,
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
    assert_delete_and_alter_only(
        "llm.usage.total IS NULL beside 5000-attr span",
        llm_usage_beside_wide,
        noop,
        "attrs_number.llm.usage.total IS NULL",
        0,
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
            let spans = dataset_t();
            ingest_mode(db, &spans, 0, mode);
            if !matches!(mode, SpanStorageMode::DupUnflushed) {
                assert_eq!(
                    rows(
                        db,
                        "SELECT count() FROM observations WHERE observations.attributes.region IS NULL"
                    ),
                    vec![vec![Int(1)]],
                    "SELECT observations count mode={mode:?}"
                );
            }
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

    // Positive attr-map equality still removes nothing in this first PR (only spans refused by
    // compiled scan predicates are kept before row evaluation), even though SELECT count() = 2.
    for mode in SPAN_STORAGE_MODES {
        for is_alter in [false, true] {
            with_uncached_db(|db| {
                let spans = dataset_t();
                ingest_mode(db, &spans, 0, mode);
                if !matches!(mode, SpanStorageMode::DupUnflushed) {
                    assert_eq!(
                        rows(db, "SELECT count() FROM spans WHERE attrs_string.region = 'eu'"),
                        vec![vec![Int(2)]],
                        "SELECT count region='eu' mode={mode:?}"
                    );
                }
                let sql = if is_alter {
                    "ALTER TABLE spans DELETE WHERE attrs_string.region = 'eu'"
                } else {
                    "DELETE FROM spans WHERE attrs_string.region = 'eu'"
                };
                assert_eq!(
                    db.query(sql).unwrap().rows[0][1].as_i64(),
                    Some(0),
                    "{sql} mode={mode:?} must still remove 0 in PR 1"
                );
                assert_eq!(rows(db, "SELECT count() FROM spans"), vec![vec![Int(3)]]);
            });
        }
    }

    // 4c. region IS NULL AND input_tokens IN (SELECT v FROM limits), v in ('100', 'n/a') -> 1.
    // The second conjunct holds no attr-map name, so it stays unchanged (unlike OR below).
    let setup_limits = |db: &TrajectDb| {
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

    // 5. ClickHouse v2 fixture schema (`002_spans_v2.sql`) and `ALTER TABLE spans ADD COLUMN
    // attrs_string/attrs_number/attrs_bool` register the three names as added columns; span DELETE
    // must still keep spans rejected by the scan predicates and match `SELECT count()`.
    let setup_ch_fixture = |db: &TrajectDb| {
        let ddl = include_str!("fixtures/clickhouse_v2_schema_40/002_spans_v2.sql");
        for stmt in trajectdb::storage::migrations::split_sql_statements(ddl) {
            db.query_as_role_clickhouse_dialect(&stmt, None)
                .unwrap_or_else(|e| panic!("002_spans_v2.sql failed: {e}
SQL: {stmt}"));
        }
        let exts = db.builtin_table_extensions("spans");
        for col in ["attrs_string", "attrs_number", "attrs_bool"] {
            assert!(
                exts.iter().any(|e| e.name.eq_ignore_ascii_case(col)),
                "fixture schema should register `{col}` as an added spans column"
            );
        }
    };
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
            assert_delete_and_alter_checked(
                &format!("{schema_label}: {where_sql}"),
                dataset_missing_each_map,
                setup_fn,
                where_sql,
                expected,
                0,
                SelectCountCheck::ExceptDupUnflushed,
            );
        }
    }

    // 6. Fold whole WHERE -> `factor_common_or_conjuncts` -> split before compiling conjuncts.
    for where_sql in [
        "(attrs_string.region IS NULL AND lower(name) = 's1') OR (attrs_string.region IS NULL AND lower(name) = 's3')",
        "(attrs_string.region IS NULL AND 1 = 1 AND lower(name) = 's1') OR (attrs_string.region IS NULL AND lower(name) = 's3')",
    ] {
        assert_delete_and_alter_checked(
            "factor common OR lower(name) (dup s1)",
            dataset_t,
            noop,
            where_sql,
            1,
            0,
            SelectCountCheck::FlushedOnly,
        );
        assert_delete_and_alter_checked(
            "factor common OR lower(name) (dup s3)",
            dataset_t,
            noop,
            where_sql,
            1,
            2,
            SelectCountCheck::FlushedOnly,
        );
    }
    assert_delete_and_alter_checked(
        "factor common OR name (dup s1)",
        dataset_t,
        noop,
        "(attrs_string.region IS NULL AND name = 's1') OR (attrs_string.region IS NULL AND name = 's3')",
        1,
        0,
        SelectCountCheck::ExceptDupUnflushed,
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
    assert_delete_and_alter_checked(
        "regex untripped (dup n1)",
        note_spans,
        noop,
        regex_where,
        1,
        0,
        SelectCountCheck::ExceptDupUnflushed,
    );
    assert_delete_and_alter_checked(
        "regex untripped (dup n3)",
        note_spans,
        noop,
        regex_where,
        1,
        2,
        SelectCountCheck::ExceptDupUnflushed,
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
