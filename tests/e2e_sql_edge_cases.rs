//! Exact results, stable column names and honest errors for less used SQL forms.
//!
//! Where a fix changes the value or text a statement can store, the test also runs the statement
//! as replicated apply and expects the earlier result, so replicas on different builds agree.
use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue::{self, Array, Bool, Float, Int, Null};
use trajectdb::{DbConfig, DbError, QueryResult, SpanId, TrajectDb};

fn with_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("low-sql-2-{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

fn run(db: &TrajectDb, sql: &str) {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

fn columns(db: &TrajectDb, sql: &str) -> Vec<String> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).columns
}

fn error(db: &TrajectDb, sql: &str) -> String {
    match db.query(sql) {
        Ok(r) => panic!("{sql}: expected an error, got {:?}", r.rows),
        Err(e) => e.to_string(),
    }
}

/// The result of `sql` run the way a replica applies it from the replicated log. The leader checks
/// a statement with only the apply level set before it proposes it, so that has to agree.
fn replicated(db: &TrajectDb, sql: &str) -> QueryResult {
    let applied = db
        .query_as_role_replicated_apply(sql, None)
        .unwrap_or_else(|e| panic!("replicated {sql}: {e}"));
    for level in 1..=3 {
        let _level = ApplyLevelScope::enter(level);
        let checked = db.query(sql).unwrap_or_else(|e| panic!("level {level} {sql}: {e}"));
        assert_eq!(
            (&checked.columns, &checked.rows),
            (&applied.columns, &applied.rows),
            "level {level}: {sql}"
        );
    }
    applied
}

fn string(s: &str) -> JsonValue {
    JsonValue::String(s.to_owned())
}

#[test]
fn lambda_functions_refuse_arrays_of_different_lengths() {
    with_db(|db| {
        for (sql, name, arg) in [
            ("arrayMap((x,y) -> x+y, [1,2,3], [10])", "arrayMap", 3),
            ("arrayFilter((x,y) -> y>0, ['a','b','c'], [1])", "arrayFilter", 3),
            ("arrayFold((acc,x,y) -> acc+x+y, [1,2,3], [10], 0)", "arrayFold", 3),
            ("arrayExists((x,y) -> x=y, [1,2], [])", "arrayExists", 3),
            ("arrayCount((x,y,z) -> x=z, [1,2], [1,2], [1])", "arrayCount", 4),
            ("arraySort((x,y) -> y, ['a','b'], [2])", "arraySort", 3),
        ] {
            let msg = error(db, &format!("SELECT {sql}"));
            assert!(
                msg.contains("SIZES_OF_ARRAYS_DONT_MATCH")
                    && msg.contains(&format!("argument {arg} of function {name} ")),
                "{sql}: {msg}"
            );
        }
        assert!(error(db, "SELECT arrayZip([1,2],[1])").contains(
            "SIZES_OF_ARRAYS_DONT_MATCH: The argument 2 of function arrayZip has different array size (1 != 2)"
        ));

        // Arrays of one length, a single array and a NULL argument work as before.
        assert_eq!(
            rows(
                db,
                "SELECT arrayMap((x,y) -> x+y, [1,2], [10,20]), arrayFold((acc,x,y) -> acc+x*y, [1,2], [3,4], 0), arrayMap(x -> x*2, [1,2,3]), arrayMap((x,y) -> x, [1,2], NULL)"
            ),
            vec![vec![
                Array(vec![Int(11), Int(22)]),
                Int(11),
                Array(vec![Int(2), Int(4), Int(6)]),
                Array(vec![]),
            ]]
        );

        assert_eq!(
            replicated(
                db,
                "SELECT arrayMap((x,y) -> x+y, [1,2,3], [10]), arrayFold((acc,x,y) -> acc+x+y, [1,2,3], [10], 0)"
            )
                .rows,
            vec![vec![Array(vec![Int(11)]), Int(11)]]
        );
    });
}

#[test]
fn case_insensitive_position_counts_in_the_original_text() {
    with_db(|db| {
        // `İ` is one character in two bytes; its lowercase form is two characters in three bytes.
        let sql = "SELECT positionCaseInsensitiveUTF8('İzmir hata','HATA'), positionCaseInsensitive('İzmir hata','HATA'), positionUTF8('İzmir hata','hata'), position('İzmir hata','hata')";
        assert_eq!(rows(db, sql), vec![vec![Int(7), Int(8), Int(7), Int(8)]]);
        assert_eq!(replicated(db, sql).rows, vec![vec![Int(8), Int(9), Int(7), Int(8)]]);
        // A match on the character itself, a final sigma, an empty needle and no match.
        assert_eq!(
            rows(
                db,
                "SELECT positionCaseInsensitiveUTF8('aİb','i'), positionCaseInsensitiveUTF8('ΟΔΟΣ x','Σ X'), positionCaseInsensitiveUTF8('abc',''), positionCaseInsensitive('',''), positionCaseInsensitive('abc','z'), positionCaseInsensitive('xxABC','abc')"
            ),
            vec![vec![Int(2), Int(0), Int(1), Int(1), Int(0), Int(3)]]
        );
        // ASCII text before and after the first other character.
        assert_eq!(
            rows(
                db,
                "SELECT positionCaseInsensitive('abc İ xyz','XYZ'), positionCaseInsensitiveUTF8('abc İ xyz','XYZ'), positionCaseInsensitive('abc İ xyz','BC'), positionCaseInsensitiveUTF8('é É','É')"
            ),
            vec![vec![Int(8), Int(7), Int(2), Int(1)]]
        );
    });
}

#[test]
fn parse_date_time_best_effort_returns_whole_seconds() {
    const WHOLE: i64 = 1_780_315_200_000_000_000;
    const EXACT: i64 = 1_780_315_200_789_000_000;
    with_db(|db| {
        let sql = "SELECT parseDateTimeBestEffort('2026-06-01 12:00:00.789'), parseDateTimeBestEffortOrNull('2026-06-01 12:00:00.789'), parseDateTimeBestEffort('2026-06-01 12:00:00.789', 'UTC'), parseDateTime64BestEffort('2026-06-01 12:00:00.789'), parseDateTime64BestEffortOrNull('2026-06-01 12:00:00.789', 1)";
        let expect = |a: i64| vec![vec![Int(a), Int(a), Int(a), Int(EXACT), Int(WHOLE + 700_000_000)]];
        assert_eq!(rows(db, sql), expect(WHOLE));
        assert_eq!(replicated(db, sql).rows, expect(EXACT));
        assert_eq!(
            rows(
                db,
                "SELECT parseDateTimeBestEffort('2026-06-01 12:00:00.789') = toDateTime('2026-06-01 12:00:00.789'), parseDateTimeBestEffortOrNull('no date')"
            ),
            vec![vec![Bool(true), Null]]
        );

        // The same over stored text, before and after a flush, and as a filter bound.
        run(db, "CREATE TABLE ev (id Int64, at String, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO ev VALUES (1,'2026-06-01 12:00:00.789','2026-06-01 12:00:00.500'),(2,'1969-12-31 23:59:59.5','2026-06-01 11:59:59.900')");
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("ev").unwrap();
            }
            assert_eq!(
                rows(db, "SELECT parseDateTimeBestEffort(at) FROM ev ORDER BY id"),
                vec![vec![Int(WHOLE)], vec![Int(-1_000_000_000)]],
                "flushed: {flush}"
            );
            assert_eq!(
                rows(
                    db,
                    "SELECT id FROM ev WHERE ts >= parseDateTimeBestEffort('2026-06-01 12:00:00.789')"
                ),
                vec![vec![Int(1)]],
                "flushed: {flush}"
            );
        }
    });
}

#[test]
fn as_of_is_refused_on_tables_without_snapshots() {
    const ONLY_ICEBERG: &str = "only supported on Apache Iceberg v2 external tables";
    with_db(|db| {
        run(db, "CREATE TABLE docs (id Int64, body String) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO docs VALUES (1,'disk error'),(2,'all fine')");
        run(db, "CREATE ROLE stranger");
        run(db, "CREATE ROLE maker WRITE");
        run(db, "CREATE ROLE reader");
        run(db, "GRANT ALL ON * TO maker");
        run(db, "GRANT SELECT ON * TO reader");
        db.query_as_role("CREATE TABLE owned (id Int64) ENGINE = MergeTree ORDER BY id", Some("maker"))
            .unwrap();
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("docs").unwrap();
            }
            for sql in [
                "SELECT id FROM docs AS OF TIMESTAMP 1000 ORDER BY BM25_SCORE(body,'error') DESC LIMIT 10",
                "SELECT id, BM25_SCORE(body,'error') AS sc FROM docs AS OF TIMESTAMP 1000 ORDER BY sc DESC LIMIT 1",
                "SELECT id FROM docs AS OF TIMESTAMP 1000",
                "SELECT SUBSTRING(body,1,2), count() FROM docs AS OF TIMESTAMP 1000 GROUP BY SUBSTRING(body,1,2)",
                "SELECT count() FROM docs AS OF VERSION main",
                "SELECT id FROM docs AS OF SNAPSHOT 5 WHERE id > (SELECT min(d.id) FROM docs d WHERE d.body = docs.body)",
                "SELECT trace_id FROM spans AS OF TIMESTAMP 1000",
                "SELECT name, count() FROM spans AS OF TIMESTAMP 1000 GROUP BY name",
                "SELECT trace_id FROM traces AS OF TIMESTAMP 1000",
                "SELECT score FROM scores AS OF TIMESTAMP 1000",
            ] {
                let msg = error(db, sql);
                assert!(msg.contains(ONLY_ICEBERG), "{sql}: {msg}");
            }
            // The grant is checked first, so the message says nothing about a hidden table.
            let msg = db
                .query_as_role("SELECT id FROM docs AS OF TIMESTAMP 1000", Some("stranger"))
                .unwrap_err()
                .to_string();
            assert!(msg.contains("permission denied") && !msg.contains(ONLY_ICEBERG), "{msg}");
            // So is the owner of the table, whose refusal is a denial and not a syntax problem.
            for sql in ["SELECT id FROM owned", "SELECT id FROM owned AS OF TIMESTAMP 1000"] {
                let err = db.query_as_role(sql, Some("reader")).unwrap_err();
                assert!(matches!(err, DbError::PermissionDenied(_)), "{sql}: {err}");
            }
            assert_eq!(
                rows(db, "SELECT id FROM docs ORDER BY BM25_SCORE(body,'error') DESC LIMIT 1"),
                vec![vec![Int(1)]]
            );
            assert_eq!(
                replicated(
                    db,
                    "SELECT id FROM docs AS OF TIMESTAMP 1000 ORDER BY BM25_SCORE(body,'error') DESC LIMIT 1"
                )
                .rows,
                vec![vec![Int(1)]]
            );
        }
    });
}

#[test]
fn abs_and_modulo_are_exact_for_the_smallest_int64() {
    const MAGNITUDE: JsonValue = Float(9_223_372_036_854_775_808.0);
    with_db(|db| {
        run(db, "CREATE TABLE n (id Int64, x Int64) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO n VALUES (0, -9223372036854775808), (1, -7), (2, NULL)");
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("n").unwrap();
            }
            let sql = "SELECT abs(x), x % -1, modulo(x, -1), abs(abs(x)), x % 0 FROM n WHERE id < 2 ORDER BY id";
            let small = vec![Int(7), Int(0), Int(0), Int(7), Null];
            assert_eq!(
                rows(db, sql),
                vec![vec![MAGNITUDE, Int(0), Int(0), MAGNITUDE, Null], small.clone()],
                "flushed: {flush}"
            );
            assert_eq!(
                replicated(db, sql).rows,
                vec![vec![Int(i64::MAX), Null, Null, Int(i64::MAX), Null], small],
                "flushed: {flush}"
            );
            assert_eq!(rows(db, "SELECT abs(min(x)), min(x) % -1 FROM n"), vec![vec![MAGNITUDE, Int(0)]]);
            // Conversions and aggregates take the magnitude like any other number.
            assert_eq!(
                rows(db, "SELECT toFloat64(abs(x)), abs(x)::Float64, max(abs(x)) OVER () FROM n WHERE id = 0"),
                vec![vec![MAGNITUDE, MAGNITUDE, MAGNITUDE]]
            );
            assert_eq!(rows(db, "SELECT count() FROM n WHERE toFloat64(abs(x)) > 100"), vec![vec![Int(1)]]);
        }

        // On the PostgreSQL protocol `abs()` of an integer is a `bigint`, as in PostgreSQL.
        let pg = |sql: &str| {
            db.execute_sql_in_database_as_role_with_pg_dialect(sql, None, None, None, "pg", true)
        };
        let err = pg("SELECT max(abs(x)) FROM n").unwrap_err().to_string();
        assert!(err.contains("bigint out of range"), "{err}");
        assert_eq!(
            pg("SELECT abs(x), x % -1 FROM n WHERE id = 1").unwrap().rows,
            vec![vec![Int(7), Int(0)]]
        );

        // Filters over 256 or more rows run in the expression VM, whose registers hold Int64 only.
        run(db, "CREATE TABLE many (id Int64, x Int64) ENGINE = MergeTree ORDER BY id");
        let values: Vec<String> = (0..2000i64)
            .map(|i| format!("({i},{})", if i == 1500 { i64::MIN } else { i }))
            .collect();
        run(db, &format!("INSERT INTO many VALUES {}", values.join(",")));
        let big = "SELECT id FROM (SELECT id, x FROM many LIMIT 5000) q WHERE abs(x) > 9223372036854775807";
        assert_eq!(rows(db, big), vec![vec![Int(1500)]]);
        assert_eq!(
            rows(db, "SELECT count() FROM (SELECT id, x FROM many LIMIT 5000) q WHERE abs(x) >= 1990"),
            vec![vec![Int(11)]]
        );
        assert_eq!(
            rows(db, "SELECT count() FROM (SELECT id, x FROM many LIMIT 5000) q WHERE x % -1 = 0"),
            vec![vec![Int(2000)]]
        );
        assert_eq!(
            replicated(db, "SELECT count() FROM (SELECT id, x FROM many LIMIT 5000) q WHERE x % -1 = 0").rows,
            vec![vec![Int(1999)]]
        );

        // One such value must not change how a replica compares the other rows.
        run(db, "CREATE TABLE pairs (id Int64, x Int64, y Float64) ENGINE = MergeTree ORDER BY id");
        let mut values = vec![
            format!("(1,{},9223372036854775808.0)", i64::MIN),
            "(2,9007199254740993,9007199254740992.0)".to_string(),
        ];
        values.extend((3..=402).map(|i| format!("({i},{i},5.5)")));
        run(db, &format!("INSERT INTO pairs VALUES {}", values.join(",")));
        let above = "SELECT id FROM pairs WHERE abs(x) > y ORDER BY id LIMIT 3";
        assert_eq!(rows(db, above), vec![vec![Int(2)], vec![Int(6)], vec![Int(7)]]);
        assert_eq!(replicated(db, above).rows, vec![vec![Int(6)], vec![Int(7)], vec![Int(8)]]);
    });
}

#[test]
fn hash_join_matches_arrays_that_compare_equal() {
    with_db(|db| {
        run(db, "CREATE TABLE a (k Array(Int64), n Array(Array(Int64)), t String) ENGINE = MergeTree ORDER BY t");
        run(db, "CREATE TABLE b (k Array(Float64), n Array(Array(Float64)), t String) ENGINE = MergeTree ORDER BY t");
        run(db, "INSERT INTO a VALUES ([1,2],[[1],[2,3]],'a'),([0],[[0]],'z'),([7],[[7]],'a7')");
        run(db, "INSERT INTO b VALUES ([1.0,2.0],[[1.0],[2.0,3.0]],'b'),([-0.0],[[-0.0]],'y'),([7.5],[[7.5]],'b7')");
        let matched = vec![vec![string("a"), string("b")], vec![string("z"), string("y")]];
        for flush in [false, true] {
            if flush {
                db.custom_tables().flush_table("a").unwrap();
                db.custom_tables().flush_table("b").unwrap();
            }
            for sql in [
                "SELECT a.t, b.t FROM a JOIN b ON a.k = b.k ORDER BY a.t",
                "SELECT a.t, b.t FROM a JOIN b ON a.n = b.n ORDER BY a.t",
                "SELECT a.t, b.t FROM a CROSS JOIN b WHERE a.k = b.k ORDER BY a.t",
            ] {
                assert_eq!(rows(db, sql), matched, "flushed: {flush}: {sql}");
            }
            assert_eq!(
                rows(db, "SELECT a.t, b.t FROM a LEFT JOIN b ON a.k = b.k WHERE a.t = 'a7'"),
                vec![vec![string("a7"), Null]],
                "flushed: {flush}"
            );
            assert_eq!(
                replicated(db, "SELECT count() FROM a JOIN b ON a.k = b.k").rows,
                vec![vec![Int(0)]],
                "flushed: {flush}"
            );
        }
        // Text equals an array only when it is the array's own text, as with `=`.
        run(db, "CREATE TABLE s (k String, t String) ENGINE = MergeTree ORDER BY t");
        run(db, "INSERT INTO s VALUES ('[1.0,2.0]','own'),('[1,2]','other')");
        for sql in [
            "SELECT s.t, b.t FROM s JOIN b ON s.k = b.k ORDER BY s.t",
            "SELECT s.t, b.t FROM s CROSS JOIN b WHERE s.k = b.k ORDER BY s.t",
        ] {
            assert_eq!(rows(db, sql), vec![vec![string("own"), string("b")]], "{sql}");
        }
        // The stored arrays are shown as they are, only the key is normalized.
        assert_eq!(
            rows(db, "SELECT b.k FROM a JOIN b ON a.k = b.k WHERE a.t = 'a'"),
            vec![vec![Array(vec![Float(1.0), Float(2.0)])]]
        );
    });
}

#[test]
fn folded_projections_keep_their_written_name() {
    with_db(|db| {
        run(db, "CREATE TABLE t (id Int64, label String) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO t VALUES (1,'a'),(2,'b')");
        for sql in ["SELECT now() FROM t LIMIT 1", "SELECT now64(3)", "SELECT id - now() FROM t LIMIT 1"] {
            assert_eq!(columns(db, sql), columns(db, sql), "{sql}");
        }
        assert_eq!(columns(db, "SELECT now() FROM t LIMIT 1"), ["NOW()"]);
        assert_eq!(
            columns(db, "SELECT 1+1, CAST('7' AS Int64), toDate('2026-01-05'), count() * (1+1) FROM t"),
            ["1 + 1", "CAST('7' AS INT64)", "TODATE('2026-01-05')", "COUNT() * 1 + 1"]
        );
        // Written names, aliases and plain literals stay as they are.
        assert_eq!(
            columns(db, "SELECT -5, 'x', id, 1+1 AS two, 1+1, 1+1 FROM t"),
            ["-5", "'x'", "id", "two", "1 + 1", "1 + 1"]
        );
        // Columns after a wildcard are named too, and one label for two expressions gets a number.
        assert_eq!(
            columns(db, "SELECT 1+1, *, now() > 0, 2*(1+3), 2*1+3 FROM t"),
            ["1 + 1", "id", "label", "NOW() > 0", "2 * 1 + 3", "2 * 1 + 3_2"]
        );
        // The label is for the result only: nothing in the statement can refer to it.
        assert_eq!(
            rows(db, "SELECT label, sum(id) * (1-3) FROM t GROUP BY label ORDER BY sum(id) * 1 - 3"),
            vec![vec![string("a"), Int(-2)], vec![string("b"), Int(-4)]]
        );
        // Positions and values are unchanged.
        assert_eq!(rows(db, "SELECT id, 1+1 FROM t ORDER BY 2, 1 DESC LIMIT 1"), vec![vec![Int(2), Int(2)]]);
        assert_eq!(columns(db, "SELECT 1+1 UNION ALL SELECT 3"), ["1 + 1"]);
        let union = "SELECT id, 2*5 FROM t UNION ALL SELECT id, id FROM t";
        assert_eq!(columns(db, union), ["id", "2 * 5"]);
        // Inside the statement the column still has its earlier name.
        assert_eq!(
            rows(db, &format!("{union} ORDER BY `10`, id LIMIT 3")),
            vec![vec![Int(1), Int(1)], vec![Int(2), Int(2)], vec![Int(1), Int(10)]]
        );
        // A created table or view stores its column names, so replicas keep the earlier ones.
        assert_eq!(
            replicated(db, "SELECT 1+1 FROM t").columns,
            ["2"]
        );
    });
}

/// Other statements use the column names of a view, so a view body keeps the names it had: a
/// folded column is named after its value, and two joined views keep all their columns.
#[test]
fn view_columns_keep_the_names_that_statements_use() {
    let dir = std::env::temp_dir().join(format!("low-sql-2-{}", SpanId::new_random().to_hex()));
    // With the result cache on, the body has also run as a statement of its own before.
    let db = &TrajectDb::open(DbConfig::new(&dir)).unwrap();
    run(db, "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id");
    run(db, "INSERT INTO t VALUES (1),(2)");
    let (low, high) = ("SELECT id, 1+1 FROM t", "SELECT id, 1+2 FROM t");
    for sql in [low, low, high, high] {
        assert_ne!(columns(db, sql), ["id", "2"], "{sql}");
    }
    for (kind, a, b) in [("VIEW", "live_a", "live_b"), ("MATERIALIZED VIEW", "snap_a", "snap_b")] {
        run(db, &format!("CREATE {kind} {a} AS {low}"));
        run(db, &format!("CREATE {kind} {b} AS {high}"));
        assert_eq!(columns(db, &format!("SELECT * FROM {a}")), ["id", "2"], "{kind}");
        let joined = format!("SELECT * FROM {a} x JOIN {b} y ON x.id = y.id ORDER BY 1");
        assert_eq!(rows(db, &joined)[0], vec![Int(1), Int(2), Int(3)], "{kind}");
    }
    run(db, "REFRESH MATERIALIZED VIEW snap_a");
    assert_eq!(columns(db, "SELECT * FROM snap_a"), ["id", "2"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn unaliased_scalar_subquery_name_does_not_follow_the_data() {
    with_db(|db| {
        run(db, "CREATE TABLE t (id Int64, x Int64) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO t VALUES (1,10),(2,5)");
        let sql = "SELECT id, (SELECT max(id) FROM t), id + (SELECT max(id) FROM t) FROM t ORDER BY id";
        let names = columns(db, sql);
        assert_eq!(names, ["id", "subquery", "id + subquery"]);
        assert_eq!(rows(db, sql)[0], vec![Int(1), Int(2), Int(3)]);
        run(db, "INSERT INTO t VALUES (9,1)");
        assert_eq!(columns(db, sql), names);
        assert_eq!(rows(db, sql)[0], vec![Int(1), Int(9), Int(10)]);

        // Two different subqueries get two names, whatever their values are.
        run(db, "INSERT INTO t VALUES (10,10)");
        assert_eq!(
            columns(db, "SELECT (SELECT max(x) FROM t), (SELECT max(id) FROM t), (SELECT max(x) FROM t) FROM t"),
            ["subquery", "subquery_2", "subquery"]
        );
        // The name is for the result only. It hides no column of that name, and two query levels
        // keep both of their columns.
        run(db, "CREATE TABLE s (id Int64, subquery Int64) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO s VALUES (1,10),(2,20),(3,30)");
        assert_eq!(
            rows(db, "SELECT (SELECT max(id) FROM s), sum(id) FROM s GROUP BY subquery HAVING subquery > 10 ORDER BY subquery DESC"),
            vec![vec![Int(3), Int(3)], vec![Int(3), Int(2)]]
        );
        assert_eq!(
            columns(db, "SELECT subquery, (SELECT max(id) FROM s) FROM s"),
            ["subquery", "subquery_2"]
        );
        let nested = db
            .query("SELECT *, (SELECT min(id) FROM s) FROM (SELECT id, (SELECT max(id) FROM s) FROM s) q ORDER BY id LIMIT 1")
            .unwrap();
        assert_eq!(nested.rows, vec![vec![Int(1), Int(3), Int(1)]]);
        assert_eq!(
            replicated(db, "SELECT (SELECT max(id) FROM t) FROM t LIMIT 1").columns,
            ["10"]
        );
    });
}

#[test]
fn system_compact_refuses_an_unknown_table() {
    with_db(|db| {
        run(db, "CREATE TABLE ct (id Int64) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO ct VALUES (1)");
        run(db, "CREATE TABLE rel (id INTEGER, b TEXT)");
        run(db, "CREATE VIEW v AS SELECT id FROM ct");
        let not_found = |sql: &str| match db.query(sql) {
            Err(DbError::NotFound(msg)) => assert!(msg.contains("no_such_table"), "{sql}: {msg}"),
            other => panic!("{sql}: expected NotFound, got {other:?}"),
        };
        not_found("SYSTEM COMPACT no_such_table");
        not_found("SYSTEM COMPACT default.no_such_table");
        not_found("OPTIMIZE TABLE no_such_table");
        for name in ["ct", "default.ct", "spans", "default.spans", "scores", "traces", "rel", "v"] {
            run(db, &format!("SYSTEM COMPACT {name}"));
        }
        run(db, "SYSTEM COMPACT");
        assert_eq!(replicated(db, "SYSTEM COMPACT no_such_table").rows[0][0], string("SYSTEM COMPACT"));
    });
}

#[test]
fn explain_needs_the_same_grant_as_select() {
    with_db(|db| {
        run(db, "CREATE TABLE shared (id Int64, v Int64) ENGINE = MergeTree ORDER BY id");
        run(db, "INSERT INTO shared VALUES (1,1)");
        run(db, "CREATE TABLE empty_left (id Int64) ENGINE = MergeTree ORDER BY id");
        run(db, "CREATE ROLE reader");
        run(db, "CREATE ROLE stranger");
        run(db, "GRANT SELECT ON shared TO reader");
        run(db, "GRANT SELECT ON empty_left TO reader");
        let select = "SELECT id FROM shared WHERE v = 1";
        for prefix in ["", "EXPLAIN ", "EXPLAIN ANALYZE ", "EXPLAIN ESTIMATE "] {
            let sql = format!("{prefix}{select}");
            db.query_as_role(&sql, Some("reader")).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let msg = db.query_as_role(&sql, Some("stranger")).unwrap_err().to_string();
            assert!(msg.contains("permission denied"), "{sql}: {msg}");
        }
        // A replicated entry can hold EXPLAIN, and every build has to answer it alike.
        assert!(
            db.query_as_role_replicated_apply(&format!("EXPLAIN {select}"), Some("reader")).is_err()
        );
        // An inner join whose left side is empty checks its right table the same way.
        assert_eq!(
            db.query_as_role(
                "SELECT s.id FROM empty_left e JOIN shared s ON s.id = e.id",
                Some("reader")
            )
            .unwrap()
            .rows,
            Vec::<Vec<JsonValue>>::new()
        );
    });
}

#[test]
fn show_create_table_prints_column_expressions_that_parse_back() {
    with_db(|db| {
        let cols = "id Int64, level String, \
            m UInt8 MATERIALIZED if(level LIKE 'err%', 1, 0), \
            a UInt8 ALIAS if(level IN ('a','it''s'), 1, 0), \
            b UInt8 ALIAS if(NOT (level = 'a' OR level = 'b'), 1, 0), \
            c UInt8 ALIAS if(level NOT IN ('x','y'), 1, 0), \
            d UInt8 ALIAS if(id NOT BETWEEN 1 AND 3, 1, 0), \
            e UInt8 ALIAS if((id + 1) IS NOT NULL, 1, 0), \
            f UInt8 ALIAS if(level IS NULL, 1, 0), \
            g Array(Int64) ALIAS arrayMap(x -> x + id, [1,2]), \
            h Array(Int64) ALIAS arrayMap((x, y) -> x * y, [1,2], [3,4]), \
            i UInt8 ALIAS (level IS NULL) = (id IS NOT NULL), \
            j UInt8 ALIAS (level IS NULL) IN (0, 1)";
        run(db, &format!("CREATE TABLE logs ({cols}) ENGINE = MergeTree ORDER BY id"));
        let ddl = |name: &str| match &rows(db, &format!("SHOW CREATE TABLE {name}"))[0][0] {
            JsonValue::String(s) => s.clone(),
            other => panic!("unexpected {other:?}"),
        };
        let first = ddl("logs");
        for part in [
            "if((level LIKE 'err%'), 1, 0)",
            "if((level IN ('a', 'it''s')), 1, 0)",
            "if((NOT ((level = 'a') OR (level = 'b'))), 1, 0)",
            "if((level NOT IN ('x', 'y')), 1, 0)",
            "if((id NOT BETWEEN 1 AND 3), 1, 0)",
            "if(((id + 1) IS NOT NULL), 1, 0)",
            "if(level IS NULL, 1, 0)",
            "arraymap(x -> (x + id), array(1, 2))",
            "arraymap((x, y) -> (x * y), array(1, 2), array(3, 4))",
            "((level IS NULL) = (id IS NOT NULL))",
            "((level IS NULL) IN (0, 1))",
        ] {
            assert!(first.contains(part), "missing `{part}` in:\n{first}");
        }
        // The printed statement creates the same table again.
        run(db, &first.replacen("default.logs", "logs2", 1));
        assert_eq!(ddl("logs2").replacen("default.logs2", "default.logs", 1), first);

        // Every replica stores the same text, so replicated apply keeps the earlier one.
        db.query_as_role_replicated_apply(
            &format!("CREATE TABLE logs3 ({cols}) ENGINE = MergeTree ORDER BY id"),
            None,
        )
        .unwrap();
        assert!(ddl("logs3").contains("`a` UInt8 ALIAS if(expr, 1, 0)"), "{}", ddl("logs3"));
        for level in 1..=3 {
            let name = format!("level{level}");
            {
                let _level = ApplyLevelScope::enter(level);
                run(db, &format!("CREATE TABLE {name} ({cols}) ENGINE = MergeTree ORDER BY id"));
            }
            assert!(ddl(&name).contains("`a` UInt8 ALIAS if(expr, 1, 0)"), "{}", ddl(&name));
        }
    });
}

/// Key, compliance and residency audit records name the caller that the `sql.query` record names.
mod security_audit_callers {
    use std::collections::{BTreeMap, HashMap};
    use std::time::{SystemTime, UNIX_EPOCH};
    use trajectdb::codec::json::JsonValue;
    use trajectdb::security::{OidcConfig, sign_jwt_hs256};
    use trajectdb::server::http::{HttpRequest, HttpResponse};
    use trajectdb::server::routes::handle_request;
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;
    use trajectdb::{DbConfig, KeyRing, Span, SpanId, TraceId, TrajectDb};

    const OIDC_SECRET: &str = "tdb-oidc-hs256-secret-32-bytes!";
    const INGEST_KEY: &str = "k-ingestor-w7";

    fn with_db(configure: impl FnOnce(&mut DbConfig), test: impl FnOnce(&TrajectDb)) {
        let dir =
            std::env::temp_dir().join(format!("audit-callers-{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["k-boot-w7".into()];
        configure(&mut cfg);
        let db = TrajectDb::open(cfg).unwrap();
        test(&db);
        assert!(db.audit_logger().verify_chain().unwrap().valid);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn post(db: &TrajectDb, bearer: &str, path: &str, body: &str) -> HttpResponse {
        let mut headers = HashMap::new();
        headers.insert("authorization".into(), format!("Bearer {bearer}"));
        headers.insert("content-type".into(), "application/json".into());
        handle_request(
            db,
            &HttpRequest {
                method: "POST".into(),
                path: path.into(),
                query: String::new(),
                headers,
                body: body.as_bytes().to_vec(),
            },
        )
    }

    fn sql(db: &TrajectDb, bearer: &str, sql: &str) {
        let resp = post(db, bearer, "/api/v1/query", &format!(r#"{{"query":"{sql}"}}"#));
        assert_eq!(resp.status, 200, "{sql}: {}", String::from_utf8_lossy(&resp.body));
    }

    /// `(actor, role, tenant, outcome)` of every record whose action is exactly `action`.
    fn records(db: &TrajectDb, action: &str) -> Vec<(String, String, String, String)> {
        db.audit_logger()
            .query_logs(10_000, Some(action))
            .unwrap()
            .into_iter()
            .filter(|e| e.action == action)
            .map(|e| (e.actor, e.role, e.tenant, e.outcome))
            .collect()
    }

    fn rec(actor: &str, role: &str, tenant: &str, outcome: &str) -> (String, String, String, String) {
        (actor.into(), role.into(), tenant.into(), outcome.into())
    }

    fn oidc_admin_token(db: &TrajectDb, subject: &str) -> String {
        let mut oidc = OidcConfig::new("https://idp.tdb.example", "trajectdb-api");
        oidc.hs256_secret = Some(OIDC_SECRET.into());
        oidc.admin_roles = vec!["platform_admin".into()];
        db.configure_oidc(oidc).unwrap();
        let exp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 3600;
        let mut claims: BTreeMap<String, JsonValue> = BTreeMap::new();
        claims.insert("iss".into(), JsonValue::String("https://idp.tdb.example".into()));
        claims.insert("aud".into(), JsonValue::String("trajectdb-api".into()));
        claims.insert("sub".into(), JsonValue::String(subject.into()));
        claims.insert("role".into(), JsonValue::String("platform_admin".into()));
        claims.insert("exp".into(), JsonValue::Int(exp as i64));
        sign_jwt_hs256(None, &claims, OIDC_SECRET.as_bytes())
    }

    /// A node in `us-east-1`, a tenant pinned to `eu-west-1` and a writer role with an API key.
    fn with_residency_db(test: impl FnOnce(&TrajectDb)) {
        with_db(
            |cfg| cfg.region_id = Some("us-east-1".into()),
            |db| {
                for stmt in [
                    "SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' MODE STRICT",
                    &format!("CREATE ROLE ingestor WRITE API_KEY '{INGEST_KEY}'"),
                    "GRANT WRITE ON * TO ingestor",
                    "CREATE TABLE notes (tenant_id String, body String) ENGINE = MergeTree ORDER BY tenant_id",
                ] {
                    db.query(stmt).unwrap_or_else(|e| panic!("{stmt}: {e}"));
                }
                test(db);
            },
        );
    }

    const REFUSED_INSERT: &str = "INSERT INTO notes (tenant_id, body) VALUES ('eu_bank', 'x')";

    #[test]
    fn key_and_compliance_records_name_the_oidc_admin() {
        with_db(
            |cfg| cfg.key_ring = Some(KeyRing::new(1, [0x17; 32])),
            |db| {
                let token = oidc_admin_token(db, "alice@corp");
                for stmt in [
                    "CREATE ENCRYPTION KEY 'k1'",
                    "ROTATE ENCRYPTION KEY 'k1'",
                    "SHRED ENCRYPTION KEY 'k1'",
                    "VERIFY COMPLIANCE",
                ] {
                    sql(db, &token, stmt);
                }
                for (action, outcome) in [
                    ("kms.create_key", "success"),
                    ("kms.rotate_key", "success"),
                    ("kms.shred_key", "success"),
                    ("compliance.verify", "allow"),
                ] {
                    assert_eq!(
                        records(db, action),
                        vec![rec("alice@corp", "admin", "*", outcome)],
                        "{action}"
                    );
                }
            },
        );
    }

    #[test]
    fn compliance_report_outside_any_request_names_system() {
        with_db(
            |_| {},
            |db| {
                db.verify_compliance().unwrap();
                assert_eq!(
                    records(db, "compliance.verify"),
                    vec![rec("system", "superuser", "*", "allow")]
                );
                // Neither has an embedded statement without a role a caller to name.
                let nobody = rec("system", "superuser", "*", "allow");
                db.query("VERIFY COMPLIANCE").unwrap();
                assert_eq!(records(db, "compliance.verify"), vec![nobody.clone(), nobody]);
                // The SQL statement names its caller, as its `sql.query` record does.
                db.query("CREATE ROLE auditor SUPERUSER").unwrap();
                db.query_as_role("VERIFY COMPLIANCE", Some("auditor")).unwrap();
                assert_eq!(
                    records(db, "compliance.verify")[2..],
                    [rec("auditor", "auditor", "*", "allow")]
                );
            },
        );
    }

    #[test]
    fn residency_denial_names_the_caller_and_keeps_the_refused_tenant() {
        with_residency_db(|db| {
            let body = r#"{"trace_id":"00000000000000000000000000000001","name":"x","attributes":{"tenant_id":"eu_bank"}}"#;
            let resp = post(db, INGEST_KEY, "/api/v1/spans", body);
            assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));
            let denied = rec("ingestor", "ingestor", "eu_bank", "deny");
            let over_http = records(db, "geo.residency.write");
            assert!(!over_http.is_empty());
            assert!(over_http.iter().all(|r| *r == denied), "{over_http:?}");

            // Embedded SQL and PGwire carry no request labels: the statement's role is the caller.
            db.query_as_role(REFUSED_INSERT, Some("ingestor")).unwrap_err();
            let with_sql = records(db, "geo.residency.write");
            assert!(with_sql.len() > over_http.len());
            assert!(with_sql.iter().all(|r| *r == denied), "{with_sql:?}");

            // A write that no caller started keeps the generic writer.
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "x".into(),
                attributes: BTreeMap::from([(
                    "tenant_id".to_string(),
                    JsonValue::String("eu_bank".into()),
                )]),
                ..Span::default()
            })
            .unwrap_err();
            let direct = records(db, "geo.residency.write");
            assert!(direct.len() > with_sql.len());
            assert!(
                direct[with_sql.len()..]
                    .iter()
                    .all(|r| *r == rec("ingest", "writer", "eu_bank", "deny")),
                "{direct:?}"
            );
        });
    }

    #[test]
    fn residency_denial_in_a_replicated_apply_keeps_the_generic_writer() {
        with_residency_db(|db| {
            db.query_as_role(REFUSED_INSERT, Some("ingestor")).unwrap_err();
            let outside = records(db, "geo.residency.write");
            assert_eq!(outside.last(), Some(&rec("ingestor", "ingestor", "eu_bank", "deny")));

            // Neither the statement's role nor the labels of a replayed request reach the record.
            db.query_as_role_replicated_apply(REFUSED_INSERT, Some("ingestor"))
                .unwrap_err();
            with_ct_int_expr_legacy_for_test(true, || {
                let resp = post(
                    db,
                    INGEST_KEY,
                    "/api/v1/query",
                    &format!(r#"{{"query":"{REFUSED_INSERT}"}}"#),
                );
                assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));
            });
            let applied = records(db, "geo.residency.write")[outside.len()..].to_vec();
            assert!(applied.len() >= 2, "{applied:?}");
            assert!(
                applied
                    .iter()
                    .all(|r| *r == rec("ingest", "writer", "eu_bank", "deny")),
                "{applied:?}"
            );
        });
    }
}

/// `ANALYZE COHORT_RETENTION | DRIFT | CORRELATION` and `DETECT CHANGEPOINTS` over `spans` hold 8
/// to 16 bytes per value, so they run in a budget that has no room for one result row per span.
mod analytics_statement_memory {
    use std::collections::{BTreeMap, HashSet};
    use trajectdb::codec::json::JsonValue;
    use trajectdb::query::analytics::detect_cusum_changepoints;
    use trajectdb::query::executor::{
        QueryExecutionContext, execute_statement_with_ctx, global_plan_feedback,
    };
    use trajectdb::query::parser::parse_query;
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;
    use trajectdb::{
        DbConfig, DbError, QueryResult, RlsPolicy, RoleDef, Span, SpanId, TraceId, TrajectDb,
    };

    const SPANS: usize = 3_000;
    const FLUSHED: usize = 2_600;
    /// Below 256 bytes for each of the 3,000 spans, the least the statements charged before.
    const SMALL: usize = 512 * 1024;
    const ROOMY: usize = 256 * 1024 * 1024;

    /// Later spans start earlier, so the stored order is not the start order. `share` spans in a
    /// row have the same start time and different durations.
    fn span(i: usize, share: usize) -> Span {
        let ms = (10 + i % 7 + if i >= SPANS / 2 { 200 } else { 0 }) as u64;
        let start_ns = 1_700_000_000_000_000_000 + (SPANS - i / share) as u64 * 1_000_000;
        let project = if i.is_multiple_of(4) { "globex" } else { "acme" };
        let mut attributes =
            BTreeMap::from([("project_id".to_string(), JsonValue::String(project.into()))]);
        if !i.is_multiple_of(3) {
            attributes.insert("score".to_string(), JsonValue::Int((i % 13) as i64));
        }
        Span {
            trace_id: TraceId((i as u128 + 1).to_be_bytes()),
            span_id: SpanId((i as u64 + 1).to_be_bytes()),
            name: "step".into(),
            model: if i.is_multiple_of(2) { "a" } else { "b" }.into(),
            user_id: format!("u{}", i % 50),
            start_ns,
            end_ns: start_ns + ms * 1_000_000,
            input_tokens: (i % 100) as u64,
            step_index: (i % 5) as u32,
            cost_usd: ms as f64 / 1_000.0,
            attributes,
            ..Span::default()
        }
    }

    /// One flushed segment plus unflushed spans.
    fn with_spans(share: usize, test: impl FnOnce(&TrajectDb, &[Span])) {
        let dir = std::env::temp_dir()
            .join(format!("analytics-memory-{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        let spans: Vec<Span> = (0..SPANS).map(|i| span(i, share)).collect();
        db.ingest_spans(spans[..FLUSHED].to_vec()).unwrap();
        db.flush().unwrap();
        db.ingest_spans(spans[FLUSHED..].to_vec()).unwrap();
        test(&db, &spans);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn run(
        db: &TrajectDb,
        sql: &str,
        role: Option<&str>,
        budget: usize,
    ) -> Result<QueryResult, DbError> {
        let qctx = QueryExecutionContext::new(None, budget, None);
        let stmt = parse_query(sql).unwrap();
        execute_statement_with_ctx(db, stmt, role, "analytics-memory", &qctx)
    }

    fn run_small(db: &TrajectDb, sql: &str, role: Option<&str>) -> QueryResult {
        run(db, sql, role, SMALL).unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    /// The rows without the two column names `ANALYZE CORRELATION` puts first.
    fn numbers(res: &QueryResult) -> Vec<Vec<JsonValue>> {
        let skip = if res.columns[0] == "col_x" { 2 } else { 0 };
        res.rows.iter().map(|row| row[skip..].to_vec()).collect()
    }

    fn cusum(res: &QueryResult) -> JsonValue {
        let detail = res.extra_json.as_ref().unwrap();
        detail.get("cusum").unwrap().clone()
    }

    /// What `DETECT CHANGEPOINTS ... ORDER BY start_ns` must report for `value` of the kept spans.
    fn expected_cusum(
        spans: &[Span],
        keep: impl Fn(&Span) -> bool,
        value: impl Fn(&Span) -> f64,
    ) -> JsonValue {
        let mut kept: Vec<&Span> = spans.iter().filter(|s| keep(s)).collect();
        kept.sort_by_key(|s| s.start_ns);
        let values: Vec<f64> = kept.iter().map(|s| value(s)).collect();
        detect_cusum_changepoints(&values, 0.5, 5.0).to_json()
    }

    #[test]
    fn analytics_over_spans_fit_a_budget_too_small_for_whole_rows() {
        // Three spans share each start time, also across the flushed and unflushed spans.
        with_spans(3, |db, _| {
            // A computed argument reads whole rows, so it gives the reference for ties as well.
            for (sql, over_whole_rows) in [
                (
                    "DETECT CHANGEPOINTS FROM spans (duration_ms) ORDER BY start_ns MAD_WINDOW 9 MAD_Z 3",
                    "DETECT CHANGEPOINTS FROM spans (duration_ms + 0) ORDER BY start_ns MAD_WINDOW 9 MAD_Z 3",
                ),
                (
                    "DETECT CHANGEPOINTS FROM spans (input_tokens) ORDER BY cost_usd DESC",
                    "DETECT CHANGEPOINTS FROM spans (input_tokens + 0) ORDER BY cost_usd DESC",
                ),
                (
                    "DETECT CHANGEPOINTS FROM spans (duration_ms)",
                    "DETECT CHANGEPOINTS FROM spans (duration_ms + 0)",
                ),
                (
                    "ANALYZE DRIFT FROM spans (duration_ms, model = 'a' VS 'b')",
                    "ANALYZE DRIFT FROM spans (duration_ms + 0, model = 'a' VS 'b')",
                ),
                (
                    "ANALYZE DRIFT FROM spans (duration_ms, project_id = 'acme' VS 'globex')",
                    "ANALYZE DRIFT FROM spans (duration_ms + 0, project_id = 'acme' VS 'globex')",
                ),
                (
                    "ANALYZE CORRELATION FROM spans (duration_ms, cost_usd, input_tokens)",
                    "ANALYZE CORRELATION FROM spans (duration_ms + 0, cost_usd, input_tokens)",
                ),
                (
                    "ANALYZE COHORT_RETENTION FROM spans (user_id, step_index)",
                    "ANALYZE COHORT_RETENTION FROM spans (user_id, step_index + 0)",
                ),
            ] {
                let got = run_small(db, sql, None);
                let whole = run(db, over_whole_rows, None, ROOMY).unwrap();
                assert!(!got.rows.is_empty(), "{sql}");
                assert_eq!(numbers(&got), numbers(&whole), "{sql}");
            }

            // The planner learns how many rows a filter keeps. Rows that are not returned count.
            run_small(
                db,
                "ANALYZE DRIFT FROM spans (duration_ms, model = 'a' VS 'b') \
                 WHERE cache_read_tokens < 987654321",
                None,
            );
            let learned = global_plan_feedback().snapshot();
            let (_, kept, _) = learned
                .iter()
                .find(|(key, _, _)| key.contains("987654321"))
                .expect("the filter's selectivity is recorded");
            assert!(*kept > 0.99, "all spans pass the filter, recorded {kept}");
        });
    }

    #[test]
    fn ordered_changepoints_follow_start_time_filters_and_deletes_in_a_small_budget() {
        with_spans(1, |db, spans| {
            let sql = "DETECT CHANGEPOINTS FROM spans (duration_ms) ORDER BY start_ns";
            let got = run_small(db, sql, None);
            assert_eq!(cusum(&got), expected_cusum(spans, |_| true, Span::duration_ms));

            let filtered = run_small(db, &format!("{sql} WHERE user_id != 'u3'"), None);
            assert_eq!(
                cusum(&filtered),
                expected_cusum(spans, |s| s.user_id != "u3", Span::duration_ms)
            );

            // A value some spans lack is skipped, not read as zero.
            let score = |s: &Span| s.attributes.get("score").and_then(JsonValue::as_f64);
            let partial = run(
                db,
                "DETECT CHANGEPOINTS FROM spans (attributes.score) ORDER BY start_ns",
                None,
                ROOMY,
            )
            .unwrap();
            assert_eq!(
                cusum(&partial),
                expected_cusum(spans, |_| true, |s| score(s).unwrap_or(f64::NAN))
            );

            db.query("DELETE FROM spans WHERE model = 'a' AND step_index = 1")
                .unwrap();
            let left = run_small(db, sql, None);
            assert_eq!(
                cusum(&left),
                expected_cusum(
                    spans,
                    |s| !(s.model == "a" && s.step_index == 1),
                    Span::duration_ms
                )
            );
        });
    }

    #[test]
    fn small_budget_changepoints_keep_row_security_and_the_limit() {
        with_spans(1, |db, spans| {
            db.create_role(RoleDef {
                role_name: "acme_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["*".to_string()]),
                api_key: None,
                created_ns: 1,
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: "acme_only".into(),
                table_name: "spans".into(),
                role_name: "acme_reader".into(),
                filter_column: "project_id".into(),
                filter_value: "acme".into(),
                created_ns: 1,
            })
            .unwrap();
            let sql = "DETECT CHANGEPOINTS FROM spans (duration_ms) ORDER BY start_ns";
            let role = Some("acme_reader");
            let got = run_small(db, sql, role);
            let acme = JsonValue::String("acme".into());
            assert_eq!(
                cusum(&got),
                expected_cusum(
                    spans,
                    |s| s.attributes.get("project_id") == Some(&acme),
                    Span::duration_ms
                )
            );

            // The numbers are still charged. A role with a policy does not learn how many.
            match run(db, sql, role, 8 * 1024) {
                Err(DbError::ResourceExhausted(msg)) => {
                    assert_eq!(msg, "query exceeded max_query_memory_bytes budget");
                }
                other => panic!("2,250 spans do not fit in 8 KiB: {other:?}"),
            }
        });
    }

    /// A replicated log entry (`EXECUTE` of a prepared statement) charges whole rows as before,
    /// so replicas of different builds accept or refuse it alike.
    #[test]
    fn replicated_analytics_statements_keep_the_whole_row_charge() {
        with_spans(1, |db, _| {
            for sql in [
                "DETECT CHANGEPOINTS FROM spans (duration_ms) ORDER BY start_ns",
                "ANALYZE DRIFT FROM spans (duration_ms, model = 'a' VS 'b')",
            ] {
                let direct = run_small(db, sql, None);
                with_ct_int_expr_legacy_for_test(true, || {
                    assert!(
                        matches!(run(db, sql, None, SMALL), Err(DbError::ResourceExhausted(_))),
                        "{sql}"
                    );
                    let applied = run(db, sql, None, ROOMY).unwrap();
                    assert_eq!(applied.rows, direct.rows, "{sql}");
                });
            }
        });
    }

    /// A time filter reads a small start time as epoch seconds, with or without ORDER BY.
    #[test]
    fn ordered_changepoints_keep_spans_that_start_in_epoch_seconds() {
        let dir = std::env::temp_dir().join(format!("changepoints-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for (i, (start_ns, tokens)) in [
            (1_780_300_800, 10),
            (1_780_300_800_000, 20),
            (1_780_300_801_000_000_000, 40),
            (1_780_300_803_000_000_000, 80),
        ]
        .into_iter()
        .enumerate()
        {
            db.ingest_span(Span {
                trace_id: TraceId((i as u128 + 1).to_be_bytes()),
                span_id: SpanId((i as u64 + 1).to_be_bytes()),
                start_ns,
                end_ns: start_ns + 1,
                input_tokens: tokens,
                ..Span::default()
            })
            .unwrap();
        }
        for flushed in [false, true] {
            if flushed {
                db.flush().unwrap();
            }
            let points = |value: &str, filter: &str| {
                let sql = format!("DETECT CHANGEPOINTS FROM spans ({value}) ORDER BY start_ns DRIFT 0 THRESHOLD 0.0001 WHERE {filter} >= '2026-06-01'");
                db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
            };
            for filter in ["start_time", "end_time"] {
                let found = points("input_tokens", filter);
                assert_eq!(found.len(), 3, "{filter}, flushed: {flushed}");
                // The same statement with a computed argument takes the row path.
                assert_eq!(found, points("input_tokens + 0", filter), "{filter}, flushed: {flushed}");
            }
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// `rollup('<name>')` for admin roles and `rollup('<name>', '<tenant>')`.
mod rollup_owner_tenant {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use trajectdb::codec::json::JsonValue;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    use trajectdb::{DbConfig, DbError, RlsPolicy, RoleDef, Span, SpanId, TraceId, TrajectDb};

    const OLD_PARSE_ERROR: &str = "expected ')' closing rollup('<name>') table function";

    fn create_role(db: &TrajectDb, name: &str, can_admin: bool, policies: &[(&str, &str)]) {
        db.create_role(RoleDef {
            role_name: name.into(),
            is_superuser: false,
            can_write: true,
            can_admin,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        for (column, value) in policies {
            db.create_policy(RlsPolicy {
                policy_name: format!("{name}_{column}"),
                table_name: "spans".into(),
                role_name: name.into(),
                filter_column: (*column).into(),
                filter_value: (*value).into(),
                created_ns: now_unix_nanos(),
            })
            .unwrap();
        }
    }

    /// One span each for `acme` and `globex`, a view `shared` of both tenants, a view `only_acme`,
    /// and `ops`, an admin role that is not a superuser and has no row policy.
    fn with_db(test: impl FnOnce(&TrajectDb)) {
        let dir =
            std::env::temp_dir().join(format!("rollup-owner-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for tenant in ["acme", "globex"] {
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "x".into(),
                model: format!("{tenant}-model"),
                start_ns: 1_797_019_200_000_000_000,
                end_ns: 1_797_019_200_001_000_000,
                attributes: BTreeMap::from([(
                    "tenant_id".to_string(),
                    JsonValue::String(tenant.into()),
                )]),
                ..Span::default()
            })
            .unwrap();
        }
        for (view, tenant) in [("shared", "acme"), ("shared", "globex"), ("only_acme", "acme")] {
            db.query(&format!(
                "CREATE ROLLUP VIEW {view} TENANT '{tenant}' BUCKET 60s GROUP BY tenant_id, model METRICS COUNT"
            ))
            .unwrap();
        }
        create_role(&db, "ops", true, &[]);
        test(&db);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `(tenant_id, model, count)` of the one row that `sql` returns.
    fn row(db: &TrajectDb, sql: &str, role: Option<&str>) -> (String, String, i64) {
        let res = db
            .query_as_role(sql, role)
            .unwrap_or_else(|e| panic!("{sql} as {role:?}: {e}"));
        assert_eq!(res.rows.len(), 1, "{sql} as {role:?}: {:?}", res.rows);
        let cell = |name: &str| {
            let at = res.columns.iter().position(|c| c == name).unwrap();
            &res.rows[0][at]
        };
        (
            cell("tenant_id").as_str().unwrap().to_string(),
            cell("model").as_str().unwrap().to_string(),
            cell("count").as_i64().unwrap(),
        )
    }

    fn acme() -> (String, String, i64) {
        ("acme".into(), "acme-model".into(), 1)
    }

    fn assert_denied(db: &TrajectDb, sql: &str, role: &str) {
        let err = db.query_as_role(sql, Some(role)).unwrap_err();
        assert!(matches!(err, DbError::PermissionDenied(_)), "{sql} as {role}: {err:?}");
    }

    #[test]
    fn unscoped_admin_role_reads_a_tenant_rollup_by_name() {
        with_db(|db| {
            let sql = "SELECT * FROM rollup('only_acme')";
            assert_eq!(row(db, sql, None), acme());
            assert_eq!(row(db, sql, Some("ops")), acme());

            let shared = db
                .query_as_role("SELECT * FROM rollup('shared')", Some("ops"))
                .unwrap_err();
            assert!(
                matches!(&shared, DbError::InvalidArgument(m) if m.contains("specify tenant explicitly")),
                "{shared:?}"
            );

            // Row policies that name no tenant do not make an admin role unscoped.
            create_role(db, "bound_ops", true, &[("region", "eu"), ("team", "x")]);
            assert_denied(db, sql, "bound_ops");
        });
    }

    #[test]
    fn rollup_tenant_argument_selects_the_owner() {
        with_db(|db| {
            for role in [None, Some("ops")] {
                assert_eq!(row(db, "SELECT * FROM rollup('shared', 'acme')", role), acme());
                assert_eq!(
                    row(db, "SELECT * FROM (SELECT * FROM rollup('shared', 'globex')) t", role),
                    ("globex".into(), "globex-model".into(), 1)
                );
            }
            let joined = db
                .query(
                    "SELECT a.model AS x, b.model AS y FROM rollup('shared', 'acme') a JOIN rollup('shared', 'globex') b ON a.time_bucket_ns = b.time_bucket_ns",
                )
                .unwrap();
            assert_eq!(
                joined.rows,
                vec![vec![
                    JsonValue::String("acme-model".into()),
                    JsonValue::String("globex-model".into())
                ]]
            );
            let empty = db.query("SELECT * FROM rollup('shared', '')").unwrap_err();
            assert!(matches!(empty, DbError::InvalidArgument(_)), "{empty:?}");
        });
    }

    #[test]
    fn tenant_role_cannot_name_another_tenant_in_rollup() {
        with_db(|db| {
            create_role(db, "acme_reader", false, &[("tenant_id", "acme")]);
            create_role(db, "acme_admin", true, &[("tenant_id", "acme")]);
            create_role(db, "bound_ops", true, &[("region", "eu"), ("team", "x")]);
            create_role(db, "no_policy", false, &[]);
            for role in ["acme_reader", "acme_admin"] {
                assert_eq!(row(db, "SELECT * FROM rollup('shared')", Some(role)), acme());
                assert_eq!(
                    row(db, "SELECT * FROM rollup('shared', 'acme')", Some(role)),
                    acme()
                );
                assert_denied(db, "SELECT * FROM rollup('shared', 'globex')", role);
            }
            for role in ["bound_ops", "no_policy"] {
                assert_denied(db, "SELECT * FROM rollup('shared', 'acme')", role);
                assert_denied(db, "SELECT * FROM rollup('only_acme', 'acme')", role);
            }
        });
    }

    #[test]
    fn replicated_apply_keeps_the_one_argument_rollup() {
        with_db(|db| {
            let by_name = "SELECT * FROM rollup('only_acme')";
            assert_eq!(row(db, by_name, Some("ops")), acme());
            let refused = db
                .query_as_role_replicated_apply(by_name, Some("ops"))
                .unwrap_err();
            assert!(
                matches!(&refused, DbError::PermissionDenied(m) if m.contains("tenant ''")),
                "{refused:?}"
            );

            db.query("CREATE TABLE t (id Int64, n Int64) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            db.query("INSERT INTO t VALUES (1, 100)").unwrap();
            let left = || db.query("SELECT count() FROM t").unwrap().rows[0][0].as_i64();
            let delete = "DELETE FROM t WHERE n > (SELECT count FROM rollup('shared', 'acme'))";
            let refused = db.query_as_role_replicated_apply(delete, None).unwrap_err();
            assert!(
                matches!(&refused, DbError::QueryParse(m) if m.contains(OLD_PARSE_ERROR)),
                "{refused:?}"
            );
            assert_eq!(left(), Some(1));
            db.query(delete).unwrap();
            assert_eq!(left(), Some(0));
        });
    }

    /// A migration runs by the rules of replicated apply. A statement that these refuse has to be
    /// found before the first statement runs, or the migration stays half applied.
    #[test]
    fn migration_with_two_argument_rollup_is_refused_as_a_whole() {
        with_db(|db| {
            db.query("CREATE TABLE ct (id Int64) ENGINE = MergeTree ORDER BY id").unwrap();
            db.query("INSERT INTO ct VALUES (1),(2)").unwrap();
            let bad = "DELETE FROM ct WHERE id IN (SELECT count FROM rollup('shared', 'acme'))";
            for body in [
                format!(r#"{{"version":"n1","name":"a","statements":["DELETE FROM ct WHERE id = 1","{bad}"]}}"#),
                format!(r#"{{"version":"n2","name":"a","statements":["DELETE FROM ct WHERE id = 1"],"down":["{bad}"]}}"#),
            ] {
                let resp = handle_request(
                    db,
                    &HttpRequest {
                        method: "POST".into(),
                        path: "/api/v1/admin/migrations/record".into(),
                        query: String::new(),
                        headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
                        body: body.clone().into_bytes(),
                    },
                );
                let text = String::from_utf8_lossy(&resp.body).into_owned();
                assert_eq!(resp.status, 400, "{body}: {text}");
                assert!(text.contains("parse failed"), "{body}: {text}");
                let ids = db.query("SELECT id FROM ct ORDER BY id").unwrap().rows;
                assert_eq!(ids, vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]], "{body}");
            }
        });
    }
}

/// A filter that casts or truncates `start_time` (`toDate(start_time) = '2026-06-01'`) skips the
/// same span segments as a filter on the bare column, and never a row that matches.
mod truncated_time_filters {
    use trajectdb::codec::json::JsonValue;
    use trajectdb::query::ast::Statement;
    use trajectdb::query::parser::parse_query;
    use trajectdb::query::planner::{PushdownHints, extract_pushdown_hints};
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;
    use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

    const SEC: u64 = 1_000_000_000;
    const DAY: u64 = 86_400 * SEC;
    /// 2026-06-01 00:00:00 UTC.
    const JUNE_1: u64 = 1_780_272_000 * SEC;

    fn with_db(test: impl FnOnce(&TrajectDb)) {
        let dir =
            std::env::temp_dir().join(format!("truncated-time-{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        test(&db);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn count(db: &TrajectDb, from: &str, filter: &str) -> i64 {
        let sql = format!("SELECT count() FROM {from} WHERE {filter}");
        let res = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        match res.rows[0][0] {
            JsonValue::Int(n) => n,
            ref other => panic!("{sql}: {other:?}"),
        }
    }

    /// Segments the plan skips for `filter`.
    fn pruned(db: &TrajectDb, from: &str, filter: &str) -> usize {
        let sql = format!("EXPLAIN SELECT count() FROM {from} WHERE {filter}");
        let res = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        let JsonValue::String(plan) = &res.rows[0][0] else {
            panic!("{sql}: {:?}", res.rows);
        };
        let (_, tail) = plan
            .split_once("pruned_by_zonemap_or_bloom=")
            .unwrap_or_else(|| panic!("{sql}: {plan}"));
        let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().unwrap()
    }

    /// Store one span per start time in one flushed segment.
    fn span_segment(db: &TrajectDb, starts: &[u64]) {
        let spans = starts
            .iter()
            .map(|&start_ns| Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "step".into(),
                start_ns,
                end_ns: start_ns + 1,
                ..Default::default()
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    fn start_hints(filter: &str) -> PushdownHints {
        let sql = format!("SELECT count() FROM spans WHERE {filter}");
        let Statement::Select(stmt) = parse_query(&sql).unwrap() else {
            panic!("{sql}: not a SELECT");
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(stmt.where_clause.as_ref().unwrap(), &mut hints);
        hints
    }

    #[test]
    fn truncated_start_time_skips_span_segments() {
        with_db(|db| {
            // One segment per day from 1 to 6 June: midnight, noon and the last nanosecond.
            for day in 0..6 {
                let midnight = JUNE_1 + day * DAY;
                span_segment(db, &[midnight, midnight + DAY / 2, midnight + DAY - 1]);
            }
            for (filter, matching, skipped) in [
                ("toDate(start_time) = '2026-06-04'", 3, 5),
                ("toDate(start_time) >= '2026-06-04'", 9, 3),
                ("toDateTime64(start_time, 3) >= '2026-06-04 00:00:00'", 9, 3),
                // The midnight span of 4 June could still truncate to a smaller value.
                ("toDateTime(start_time) < '2026-06-04'", 9, 2),
                ("start_time::date <= '2026-06-03'", 9, 3),
                (
                    "CAST(start_ns AS DateTime) BETWEEN '2026-06-02' AND '2026-06-03'",
                    4,
                    4,
                ),
                ("'2026-06-03' < toStartOfDay(start_time)", 9, 2),
                (
                    "toStartOfHour(toDateTime(start_time, 'UTC')) = '2026-06-05 12:00:00'",
                    1,
                    5,
                ),
                (
                    "date_trunc('day', start_time) = toDate('2026-06-05 09:00:00')",
                    3,
                    5,
                ),
                (
                    "toDate(start_time) = '2026-06-01' OR toDate(start_time) = '2026-06-06'",
                    6,
                    4,
                ),
                ("toStartOfMonth(start_time) = '2026-06-01'", 18, 0),
                ("toStartOfMonth(start_time) = '2026-04-01'", 0, 6),
                // These do not bound the time from the side the zone map could use.
                ("toDate(start_time) != '2026-06-04'", 15, 0),
                ("NOT (toDate(start_time) = '2026-06-04')", 15, 0),
            ] {
                assert_eq!(count(db, "spans", filter), matching, "{filter}");
                assert_eq!(pruned(db, "spans", filter), skipped, "{filter}");
                // A statement from the replicated log keeps the plan it always had.
                with_ct_int_expr_legacy_for_test(true, || {
                    assert_eq!(count(db, "spans", filter), matching, "replicated {filter}");
                    assert_eq!(pruned(db, "spans", filter), 0, "replicated {filter}");
                });
            }

            let sql = "SELECT count() FROM spans WHERE toDateTime64(start_time, 3) >= '2026-06-04'";
            assert_eq!(db.query(sql).unwrap().segments_pruned, 3);
            let applied = db.query_as_role_replicated_apply(sql, None).unwrap();
            assert_eq!(applied.rows, vec![vec![JsonValue::Int(9)]]);
            assert_eq!(applied.segments_pruned, 0);
        });
    }

    #[test]
    fn small_start_times_read_as_epoch_seconds_are_not_skipped() {
        with_db(|db| {
            // `toDateTime(start_time)` reads the first value as seconds, which is 1 June 2026.
            span_segment(db, &[JUNE_1 / SEC]);
            span_segment(db, &[JUNE_1 + DAY / 2]);
            span_segment(db, &[JUNE_1 - 30 * DAY]);
            let filter = "toDateTime(start_time) >= '2026-06-01'";
            assert_eq!(count(db, "spans", filter), 2);
            assert_eq!(pruned(db, "spans", filter), 1);
        });
    }

    #[test]
    fn constant_calls_do_not_skip_matching_early_start_times() {
        with_db(|db| {
            span_segment(db, &[10_500_000_000]);
            span_segment(db, &[10_950_000_000]);
            for (filter, matching, replicated) in [
                // The fraction of the constant is dropped, so both spans match.
                ("start_ns >= toDateTime('1970-01-01 00:00:10.9')", 2, 1),
                ("start_ns = toDateTime('1970-01-01 00:00:10.9')", 0, 0),
                // 20 seconds, not 20 nanoseconds.
                ("start_ns <= toDateTime(20)", 2, 0),
                (
                    "start_ns BETWEEN toDateTime('1970-01-01 00:00:10.9') AND toDateTime(20)",
                    2,
                    0,
                ),
            ] {
                assert_eq!(count(db, "spans", filter), matching, "{filter}");
                with_ct_int_expr_legacy_for_test(true, || {
                    assert_eq!(count(db, "spans", filter), replicated, "replicated {filter}");
                });
            }
        });

        // The plan does not depend on which of these functions drop the fraction.
        for call in ["toDateTime", "parseDateTimeBestEffort", "parseDateTime64BestEffort"] {
            for op in [">=", "<=", "="] {
                let filter = format!("start_time {op} {call}('1970-01-01 00:00:10.9')");
                let hints = start_hints(&filter);
                assert_eq!(
                    (hints.min_start_ns, hints.max_start_ns),
                    (None, None),
                    "{filter}"
                );
            }
        }
        // A plain literal is still a bound.
        let hints = start_hints("start_time >= '2026-06-01'");
        assert_eq!(hints.min_start_ns, Some(JUNE_1));
    }
}

// For tests/e2e_sql_edge_cases.rs; uses its helpers `run` and `rows` and its imports.
//
// This test guards the result when the probe gives up. It passes on the base as well, because
// the early stop changes only how much is read. The tests that fail on the base are unit tests
// inside the patch: the worker count and the row cap can only be pinned from inside the crate.

/// More rows match the outer filter than the key probe of a correlated subquery may collect
/// (400,000), so the probe stops early on every worker. The statement must neither fail with a
/// stop signal nor lose rows, also those that are not flushed yet.
#[test]
fn correlated_subquery_is_exact_when_the_outer_key_probe_gives_up() {
    use trajectdb::storage::custom_tables::BulkColumnInput;
    const SEGMENTS: i64 = 12;
    const ROWS: i64 = 40_000;
    let dir = std::env::temp_dir().join(format!("probe-stop-{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 4 << 30;
    let db = TrajectDb::open(cfg).unwrap();
    run(&db, "CREATE TABLE o (k Int64, f Int64, v Int64) ENGINE = MergeTree() ORDER BY k");
    run(&db, "CREATE TABLE i (k Int64, v Int64) ENGINE = MergeTree() ORDER BY k");
    run(&db, "INSERT INTO i VALUES (0,90),(0,110),(1,100),(2,100),(3,100)");
    let column = |seg: i64, value: fn(i64) -> i64| BulkColumnInput::Int64 {
        values: (seg * ROWS..(seg + 1) * ROWS).map(value).collect(),
        null_bm: None,
    };
    for seg in 0..SEGMENTS {
        db.custom_tables()
            .ingest_columnar_segment_no_wal(
                "o",
                ROWS as usize,
                vec![
                    ("k".into(), column(seg, |n| n % 5)),
                    ("f".into(), column(seg, |n| n % 7)),
                    ("v".into(), column(seg, |n| n % 201)),
                ],
            )
            .unwrap();
    }
    // Not flushed: one row above the average of its key, one below.
    run(&db, "INSERT INTO o VALUES (1,0,500),(2,0,1)");
    // Every key of `i` has the average 100. Key 4 has no row in `i`, so it never matches.
    let expected = (0..SEGMENTS * ROWS).filter(|n| n % 5 != 4 && n % 201 > 100).count() as i64 + 1;
    assert_eq!(
        rows(
            &db,
            "SELECT count(*) FROM o WHERE o.f >= 0 AND o.v > (SELECT avg(i.v) FROM i WHERE i.k = o.k)"
        ),
        vec![vec![Int(expected)]]
    );
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

// For tests/e2e_sql_edge_cases.rs; uses its helper `run` and its imports.
//
// These two tests pin the exact output of both statements. They pass on the base as well: the
// fix changes how the rows are counted, not what is printed. The tests that fail on the base are
// unit tests inside the patch, because reading or cloning rows is not visible from outside.

/// The user objects a listing shows to `role`, one `a|b|c` line per row, without the built-in
/// tables of `SHOW TABLES` and without the timestamp column of `SHOW VIEWS`.
fn listing(db: &TrajectDb, sql: &str, role: Option<&str>) -> Vec<String> {
    let res = match role {
        None => db.query(sql),
        Some(_) => db.query_as_role(sql, role),
    }
    .unwrap_or_else(|e| panic!("{sql} as {role:?}: {e}"));
    let stamp = res.columns.iter().position(|c| c == "last_refreshed_ns");
    res.rows
        .iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .enumerate()
                .filter(|(i, _)| Some(*i) != stamp)
                .map(|(_, v)| match v {
                    JsonValue::String(s) => s.clone(),
                    JsonValue::Int(n) => n.to_string(),
                    other => panic!("{sql}: unexpected cell {other:?}"),
                })
                .collect();
            cells.join("|")
        })
        .filter(|line| !line.contains("|NATIVE_"))
        .collect()
}

#[test]
fn listings_count_rows_in_memory_on_disk_after_reopen_and_in_a_transaction() {
    let dir = std::env::temp_dir().join(format!("listing-{}", SpanId::new_random().to_hex()));
    let open = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    let db = open();
    for sql in [
        "CREATE TABLE b_notes (id INT PRIMARY KEY, body TEXT)",
        "INSERT INTO b_notes (id, body) VALUES (1,'a'),(2,'b\"}],\"rows\":[{'),(3,'c')",
        "CREATE TABLE A_empty (id INT)",
        "CREATE TABLE m (id Int64, v Float64) ENGINE = MergeTree() ORDER BY id",
        "CREATE MATERIALIZED VIEW snap AS SELECT id, body FROM b_notes",
        "CREATE VIEW live AS SELECT id FROM b_notes",
        "CREATE MATERIALIZED VIEW per_id ENGINE = AggregatingMergeTree() ORDER BY id AS SELECT id, countState() AS n FROM m GROUP BY id",
        "INSERT INTO m VALUES (1,1.0),(1,2.0),(2,2.0),(3,3.0)",
    ] {
        run(&db, sql);
    }
    let shared = [
        "m|MergeTree|2 cols, ORDER BY (id)",
        "per_id|MATERIALIZED_VIEW|FROM m (AggregatingMergeTree)",
        "live|MATERIALIZED_VIEW|/*__VIEW__*/SELECT id FROM b_notes",
        "snap|MATERIALIZED_VIEW|SELECT id, body FROM b_notes",
    ];
    let tables = |user_tables: &[&'static str]| [&shared[..], user_tables].concat();
    let committed = tables(&["a_empty|USER_TABLE|1 cols, 0 rows", "b_notes|USER_TABLE|2 cols, 3 rows"]);
    let views = [
        "live|0|SELECT id FROM b_notes",
        "snap|3|SELECT id, body FROM b_notes",
        "per_id|3|AggregatingMergeTree FROM m (1 aggs)",
    ];
    let system = "SELECT name, total_rows FROM system.tables \
                  WHERE engine IN ('MaterializedView', 'View') ORDER BY name";
    let check = |db: &TrajectDb, state: &str| {
        assert_eq!(listing(db, "SHOW TABLES", None), committed, "{state}");
        assert_eq!(listing(db, "SHOW VIEWS", None), views, "{state}");
        assert_eq!(listing(db, system, None), ["live|0", "per_id|3", "snap|3"], "{state}");
    };
    check(&db, "in memory");

    for sql in [
        "BEGIN",
        "INSERT INTO b_notes (id, body) VALUES (4,'d'),(5,'e')",
        "DELETE FROM b_notes WHERE id = 1",
        "UPDATE b_notes SET body = 'z' WHERE id = 2",
        "ALTER TABLE b_notes ADD COLUMN extra TEXT",
        "DROP TABLE a_empty",
        "CREATE TABLE c_new (x INT, y INT)",
        "INSERT INTO c_new (x, y) VALUES (1,2)",
    ] {
        run(&db, sql);
    }
    assert_eq!(
        listing(&db, "SHOW TABLES", None),
        tables(&["b_notes|USER_TABLE|3 cols, 4 rows", "c_new|USER_TABLE|2 cols, 1 rows"]),
        "in the transaction"
    );
    run(&db, "ROLLBACK");
    check(&db, "rolled back");

    db.flush().unwrap();
    check(&db, "flushed");
    drop(db);
    let db = open();
    check(&db, "reopened");
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn listings_show_a_role_its_objects_and_a_tenant_its_groups() {
    with_db(|db| {
        for sql in [
            "CREATE TABLE b_notes (id INT PRIMARY KEY, body TEXT)",
            "INSERT INTO b_notes (id, body) VALUES (1,'a'),(2,'b'),(3,'c')",
            "CREATE TABLE a_empty (id INT)",
            "CREATE TABLE m (project_id String, id Int64) ENGINE = MergeTree() ORDER BY id",
            "CREATE MATERIALIZED VIEW snap AS SELECT id, body FROM b_notes",
            "CREATE MATERIALIZED VIEW hidden AS SELECT id FROM b_notes",
            "CREATE MATERIALIZED VIEW per_project ENGINE = AggregatingMergeTree() ORDER BY project_id AS SELECT project_id, countState() AS n FROM m GROUP BY project_id",
            "CREATE MATERIALIZED VIEW per_id ENGINE = AggregatingMergeTree() ORDER BY id AS SELECT id, countState() AS n FROM m GROUP BY id",
            "INSERT INTO m VALUES ('p1',1),('p1',2),('p2',3)",
            "CREATE ROLE viewer",
            "GRANT SELECT ON snap TO viewer",
            "GRANT SELECT ON b_notes TO viewer",
            "GRANT SELECT ON per_project TO viewer",
            "GRANT SELECT ON per_id TO viewer",
            "CREATE ROLE scoped",
            "CREATE POLICY only_p1 ON spans FOR scoped USING (project_id = 'p1')",
            "GRANT SELECT ON snap TO scoped",
            "GRANT SELECT ON per_project TO scoped",
            "GRANT SELECT ON per_id TO scoped",
        ] {
            run(db, sql);
        }
        let granted = [
            "per_id|MATERIALIZED_VIEW|FROM m (AggregatingMergeTree)",
            "per_project|MATERIALIZED_VIEW|FROM m (AggregatingMergeTree)",
            "snap|MATERIALIZED_VIEW|SELECT id, body FROM b_notes",
        ];
        assert_eq!(
            listing(db, "SHOW TABLES", Some("viewer")),
            [&granted[..], &["b_notes|USER_TABLE|2 cols, 3 rows"]].concat()
        );
        assert_eq!(listing(db, "SHOW TABLES", Some("scoped")), granted);
        // (role, groups of `per_id`, groups of `per_project`): the tenant role sees only the
        // groups that name its tenant.
        for (role, per_id, per_project) in [("viewer", 3, 2), ("scoped", 0, 1)] {
            assert_eq!(
                listing(db, "SHOW VIEWS", Some(role)),
                [
                    "snap|3|SELECT id, body FROM b_notes".to_string(),
                    format!("per_id|{per_id}|AggregatingMergeTree FROM m (1 aggs)"),
                    format!("per_project|{per_project}|AggregatingMergeTree FROM m (1 aggs)"),
                ],
                "{role}"
            );
        }
    });
}

// Views that read their own name. The unit test `wire_type_lookup_decodes_only_the_views_it_reads`
// covers how many views one query decodes.
mod wire_types_of_cyclic_snapshot_views {
    use trajectdb::{DbConfig, SpanId, TrajectDb};

    #[test]
    fn typed_query_on_snapshot_views_in_a_cycle_answers() {
        let dir = std::env::temp_dir().join(format!("sql-edge-cyclic-views-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for ddl in [
            "CREATE MATERIALIZED VIEW own AS SELECT 1 AS x",
            // Reads the rows stored so far, then stores a body that names the view itself.
            "CREATE MATERIALIZED VIEW own AS SELECT x FROM own",
            "CREATE MATERIALIZED VIEW a AS SELECT 'one' AS x",
            "CREATE MATERIALIZED VIEW b AS SELECT x FROM a",
            "CREATE MATERIALIZED VIEW a AS SELECT x FROM b",
        ] {
            db.query(ddl).unwrap_or_else(|e| panic!("{ddl}: {e}"));
        }
        for (sql, expected) in [
            ("SELECT x FROM own", "Int64"),
            ("SELECT x FROM a", "String"),
            ("SELECT * FROM b", "String"),
        ] {
            let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(res.rows.len(), 1, "{sql}");
            assert_eq!(res.clickhouse_column_types_with_db(&db, Some(sql)), [expected], "{sql}");
            assert_eq!(res.declared_arrow_type_hints_with_db(&db, Some(sql)), [None::<String>], "{sql}");
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }
}

mod wire_types_of_renamed_columns {
    use trajectdb::codec::json::JsonValue;
    use trajectdb::query::executor::QueryResult;
    use trajectdb::{DbConfig, SpanId, TrajectDb};

    fn with_db(test: impl FnOnce(&TrajectDb)) {
        let dir = std::env::temp_dir().join(format!("sql-edge-renamed-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for sql in [
            "CREATE TABLE t (id Int64, label String, f Float64) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO t VALUES (1, 'one', 1.5), (2, 'two', 2.5)",
            "CREATE TABLE orders (id Int64, amount Float64) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO orders VALUES (1, 2.75), (2, 3.5)",
            "CREATE VIEW v (id, label) AS SELECT label, id FROM t",
        ] {
            db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        test(&db);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn check(db: &TrajectDb, sql: &str, expected: &[&str]) -> QueryResult {
        let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert_eq!(res.clickhouse_column_types_with_db(db, Some(sql)), expected, "{sql}");
        res
    }

    fn text(s: &str) -> JsonValue {
        JsonValue::String(s.to_owned())
    }

    #[test]
    fn view_column_list_types_follow_positions() {
        with_db(|db| {
            // `v.id` holds the text of `t.label`; `Int64` would write 0 for it.
            let res = check(db, "SELECT id FROM v ORDER BY id", &["String"]);
            assert_eq!(res.rows, vec![vec![text("one")], vec![text("two")]]);
            check(db, "SELECT * FROM v ORDER BY id", &["String", "Int64"]);
            check(db, "SELECT x.id FROM v AS x", &["String"]);
            check(db, "SELECT v.id FROM orders JOIN v ON orders.id = v.label", &["String"]);
            // Without rows only the declared types can answer.
            check(db, "SELECT id, label FROM v WHERE 1 = 0", &["String", "Int64"]);
            check(db, "SELECT * FROM v WHERE 1 = 0", &["String", "Int64"]);

            // Arrow, Parquet and Flight SQL use the same lookup.
            let sql = "SELECT id, label FROM v";
            assert_eq!(
                db.query(sql).unwrap().declared_arrow_type_hints_with_db(db, Some(sql)),
                [Some("String".to_owned()), Some("Int64".to_owned())]
            );
        });
    }

    #[test]
    fn view_on_view_renames_types_at_each_level() {
        with_db(|db| {
            for ddl in [
                "CREATE VIEW again (label, id) AS SELECT label, id FROM v",
                "CREATE VIEW fresh (n, name) AS SELECT label, id FROM again",
                "CREATE MATERIALIZED VIEW snap AS SELECT * FROM again",
                "CREATE VIEW both (id, label) AS SELECT label, id FROM t UNION ALL SELECT 'x', 9",
            ] {
                db.query(ddl).unwrap_or_else(|e| panic!("{ddl}: {e}"));
            }
            for filter in ["", " WHERE 1 = 0"] {
                check(db, &format!("SELECT label, id FROM again{filter}"), &["Int64", "String"]);
                check(db, &format!("SELECT * FROM fresh{filter}"), &["Int64", "String"]);
                check(db, &format!("SELECT * FROM snap{filter}"), &["Int64", "String"]);
                check(db, &format!("SELECT * FROM both{filter}"), &["String", "Int64"]);
            }
        });
    }

    #[test]
    fn types_survive_eight_nested_views() {
        with_db(|db| {
            for ddl in [
                "CREATE TABLE typed (u UInt64, d Decimal(18, 4), w Int128, n Nullable(UInt32), \
                 t DateTime64(3)) ENGINE = MergeTree ORDER BY u",
                "INSERT INTO typed VALUES (18446744073709551615, 1.25, 7, 3, '2026-01-02 03:04:05.678')",
            ] {
                db.query(ddl).unwrap_or_else(|e| panic!("{ddl}: {e}"));
            }
            let types = ["UInt64", "Decimal(18, 4)", "Int128", "Nullable(UInt32)", "DateTime64(3)"];
            let mut source = "typed".to_owned();
            for level in 1..=8 {
                // Every second body has a derived table, which counts as a nested query of its own.
                let from = if level % 2 == 0 { format!("(SELECT * FROM {source}) AS q") } else { source };
                source = format!("nested_{level}");
                let ddl = format!("CREATE VIEW {source} AS SELECT u, d, w, n, t FROM {from}");
                db.query(&ddl).unwrap_or_else(|e| panic!("{ddl}: {e}"));
                for filter in ["", " WHERE u = 0"] {
                    check(db, &format!("SELECT u, d, w, n, t FROM {source}{filter}"), &types);
                    check(db, &format!("SELECT * FROM {source}{filter}"), &types);
                }
            }
        });
    }

    #[test]
    fn view_column_list_over_join_star_uses_returned_values() {
        with_db(|db| {
            // The body returns f, t.id, t.label, orders.amount. Only the first position is known
            // before the query runs, and no type may stay under its name in the body.
            db.query(
                "CREATE VIEW joined (id, label, f, amount) AS \
                 SELECT f, * FROM t JOIN orders ON t.id = orders.id",
            )
            .unwrap();
            let res = check(
                db,
                "SELECT * FROM joined ORDER BY id",
                &["Float64", "Int64", "String", "Float64"],
            );
            assert_eq!(res.rows[0][2], text("one"));
            check(db, "SELECT f FROM joined", &["String"]);

            // The later of two equal names is the one that a query reads.
            db.query("CREATE VIEW twice (a, a) AS SELECT id, label FROM t").unwrap();
            check(db, "SELECT a FROM twice", &["String"]);
        });
    }

    #[test]
    fn alias_column_list_types_follow_positions() {
        with_db(|db| {
            let star = "SELECT * FROM t AS x (label, id, f) ORDER BY f";
            let res = check(db, star, &["Int64", "String", "Float64"]);
            assert_eq!(res.rows[0][1], text("one"));
            for sql in [
                "SELECT id FROM (SELECT label, id FROM t) AS x (id, label)",
                "WITH c AS (SELECT label, id FROM t) SELECT id FROM c AS x (id, label)",
                "SELECT x.id FROM orders AS o JOIN (SELECT label, id FROM t) AS x (id, label) \
                 ON o.id = x.label",
                "WITH c AS (SELECT label, id FROM t) SELECT x.id FROM orders AS o \
                 JOIN c AS x (id, label) ON o.id = x.label",
            ] {
                let res = check(db, sql, &["String"]);
                assert_eq!(res.rows.len(), 2, "{sql}");
            }

            // The coordinator reads the table's types from a shard and applies the same list.
            let schema: Vec<(String, String)> = [("id", "Int64"), ("label", "String"), ("f", "Float64")]
                .map(|(name, ty)| (name.to_owned(), ty.to_owned()))
                .to_vec();
            assert_eq!(
                res.clickhouse_column_types_with_table_schema(Some(star), "t", &schema),
                ["Int64", "String", "Float64"]
            );
        });
    }
}

mod wire_types_of_qualified_tables {
    use trajectdb::codec::json::JsonValue::Float;
    use trajectdb::query::executor::QueryResult;
    use trajectdb::{DbConfig, SpanId, TrajectDb};

    const CTE: &str = "WITH orders AS (SELECT count(*) AS amount FROM t)";

    fn with_db(test: impl FnOnce(&TrajectDb)) {
        let dir = std::env::temp_dir().join(format!("sql-edge-qualified-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for sql in [
            "CREATE TABLE t (id Int64, label String) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO t VALUES (1, 'one'), (2, 'two')",
            "CREATE TABLE orders (id Int64, amount Float64) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO orders VALUES (1, 2.75), (2, 3.5)",
            "CREATE VIEW totals AS SELECT amount FROM orders",
        ] {
            db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        test(&db);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn check(db: &TrajectDb, sql: &str, expected: &[&str]) -> QueryResult {
        let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert_eq!(res.clickhouse_column_types_with_db(db, Some(sql)), expected, "{sql}");
        res
    }

    #[test]
    fn qualified_table_keeps_its_types_next_to_a_cte_of_the_same_name() {
        with_db(|db| {
            // `UInt64`, the type of the CTE's count, would write 2 for 2.75.
            let sql = format!("{CTE} SELECT amount FROM default.orders ORDER BY amount");
            let res = check(db, &sql, &["Float64"]);
            assert_eq!(res.rows, vec![vec![Float(2.75)], vec![Float(3.5)]]);
            assert_eq!(
                res.declared_arrow_type_hints_with_db(db, Some(&sql)),
                [Some("Float64".to_owned())]
            );
            // The coordinator reads the table's types from a shard.
            let schema: Vec<(String, String)> = [("id", "Int64"), ("amount", "Float64")]
                .map(|(name, ty)| (name.to_owned(), ty.to_owned()))
                .to_vec();
            assert_eq!(
                res.clickhouse_column_types_with_table_schema(Some(&sql), "orders", &schema),
                ["Float64"]
            );

            check(db, &format!("{CTE} SELECT * FROM default.orders"), &["Int64", "Float64"]);
            check(db, &format!("{CTE} SELECT orders.amount AS x FROM default.orders"), &["Float64"]);
            // A stored view has the same rule as a table.
            check(
                db,
                "WITH totals AS (SELECT count(*) AS amount FROM t) SELECT amount FROM default.totals",
                &["Float64"],
            );
            // A bare name still reads the CTE.
            check(db, &format!("{CTE} SELECT amount FROM orders"), &["UInt64"]);
        });
    }

    #[test]
    fn joined_table_and_cte_of_the_same_name_keep_their_own_types() {
        with_db(|db| {
            for from in [
                "SELECT d.amount AS stored, c.amount AS counted \
                 FROM orders AS c JOIN default.orders AS d ON 1 = 1",
                "SELECT d.amount AS stored, orders.amount AS counted \
                 FROM orders JOIN default.orders AS d ON 1 = 1",
                "SELECT d.amount AS stored, orders.amount AS counted \
                 FROM default.orders AS d JOIN orders ON 1 = 1",
            ] {
                check(db, &format!("{CTE} {from}"), &["Float64", "UInt64"]);
            }
            // With no alias on either side the joined relation answers to the shared name.
            for (from, expected) in [
                ("default.orders JOIN orders", "UInt64"),
                ("orders JOIN default.orders", "Float64"),
            ] {
                let sql = format!("{CTE} SELECT orders.amount AS x FROM {from} ON 1 = 1");
                check(db, &sql, &[expected]);
            }
        });
    }
}

mod json_functions_on_custom_columns {
    use std::collections::BTreeMap;
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::codec::json::JsonValue::{self, Bool, Int, Null};
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;
    use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

    /// A store with the result cache off, so that a query repeated after a flush runs again.
    fn with_db(test: impl FnOnce(&TrajectDb)) {
        let dir = std::env::temp_dir().join(format!("json-doc-{}", SpanId::new_random().to_hex()));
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

    /// The same statement on the twin table, whose columns have names of their own.
    fn twin(sql: &str) -> String {
        sql.replace("attrs_string", "m_string")
            .replace("attrs_number", "m_number")
            .replace("attrs_bool", "m_bool")
            .replace("attributes_extra", "m_extra")
            .replace("named", "plain")
    }

    /// Creates `named`, whose columns are named like the span attribute maps, and its twin
    /// `plain`. Both have an `attributes` column that holds other values for the same keys.
    fn create_tables(db: &TrajectDb) {
        for sql in [
            "CREATE TABLE named (id UInt64, seen UInt64, attributes Map(String, String), \
             attrs_string Map(String, String), attrs_number Map(String, Float64), \
             attrs_bool Map(String, Bool), attributes_extra String) \
             ENGINE = MergeTree ORDER BY id",
            "INSERT INTO named VALUES \
             (1, 0, map('tier', 'span-side', 'n', '99', 'flag', '0'), map('tier', 'gold'), \
              map('n', 1.5), map('flag', true), '{\"tier\":\"extra\",\"l\":[1,2]}'), \
             (2, 0, map('tier', 'span-side', 'n', '99', 'flag', '1'), map(), map(), map(), '{}')",
            "CREATE VIEW v_named AS SELECT * FROM named",
            "CREATE TABLE json_named (id UInt64, attributes JSON, attributes_extra JSON, \
             attrs_string Nullable(String)) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO json_named VALUES \
             (1, '{\"tier\":\"span-side\"}', '{\"tier\":\"extra\",\"n\":5}', '{\"tier\":\"gold\"}'), \
             (2, '{\"tier\":\"span-side\"}', '{}', NULL)",
        ] {
            rows(db, sql);
            rows(db, &twin(sql));
        }
        rows(
            db,
            "CREATE TABLE accounts (id UInt64, attributes Map(String, String)) \
             ENGINE = MergeTree ORDER BY id",
        );
        rows(
            db,
            "INSERT INTO accounts VALUES (1, map('tier', 'account')), (3, map('tier', 'account'))",
        );
    }

    /// Every JSON function on a custom column named like a span attribute map gives what it
    /// gives on a column with any other name, under the same label, whatever else the statement
    /// reads.
    #[test]
    fn json_functions_read_a_custom_tables_own_span_named_column() {
        let tier = "JSONExtractString(attrs_string, 'tier')";
        let mut statements: Vec<String> = [
            "JSONHas(attrs_string, 'tier')",
            "JSONLength(attrs_string)",
            "JSONType(attrs_string, 'tier')",
            "JSONExtract(attrs_string, 'tier', 'String')",
            "JSONExtractString(attrs_string, 'tier')",
            "JSONExtractRaw(attrs_string, 'tier')",
            "JSONExtractKeys(attrs_string)",
            "JSONExtractKeysAndValues(attrs_string, 'String')",
            "JSONExtractKeysAndValuesRaw(attrs_string)",
            "JSONExtractFloat(attrs_number, 'n')",
            "JSONExtractInt(attrs_number, 'n')",
            "JSONExtractUInt(attrs_number, 'n')",
            "JSONExtractBool(attrs_bool, 'flag')",
            "JSONExtractString(attributes_extra, 'tier')",
            "JSONExtractArrayRaw(attributes_extra, 'l')",
            "simpleJSONHas(attrs_string, 'tier')",
            "simpleJSONExtractString(attributes_extra, 'tier')",
            "simpleJSONExtractRaw(attributes_extra, 'tier')",
            "simpleJSONExtractInt(attrs_number, 'n')",
            "simpleJSONExtractFloat(attrs_number, 'n')",
            "simpleJSONExtractBool(attrs_bool, 'flag')",
        ]
        .iter()
        .map(|call| format!("SELECT id, attributes['tier'], {call} FROM named ORDER BY id"))
        .collect();
        statements.extend([
            format!("SELECT attributes, {tier} FROM named ORDER BY id"),
            "SELECT t.attributes, JSONExtractString(t.attrs_string, 'tier') \
             FROM named AS t ORDER BY t.id"
                .to_string(),
            format!("SELECT id FROM named WHERE attributes['tier'] = 'span-side' AND {tier} = 'gold'"),
            format!(
                "SELECT {tier} AS k, any(attributes['tier']), count() FROM named GROUP BY k ORDER BY k"
            ),
            format!(
                "SELECT {tier}, any(attributes['tier']), count() FROM named \
                 GROUP BY {tier} HAVING {tier} = 'gold' ORDER BY {tier}"
            ),
            format!(
                "SELECT attributes['tier'], count(DISTINCT {tier}), \
                 max(JSONExtractFloat(attrs_number, 'n')) FROM named GROUP BY attributes['tier']"
            ),
            format!("SELECT DISTINCT attributes['tier'], {tier} FROM named ORDER BY 2"),
            format!(
                "SELECT id, attributes['tier'] FROM named ORDER BY {tier} DESC LIMIT 1 BY {tier}"
            ),
            format!("SELECT id, attributes['tier'], max({tier}) OVER (ORDER BY id) FROM named ORDER BY id"),
            format!(
                "SELECT id, attributes['tier'], {tier} || '!' FROM named WHERE id = 1 \
                 UNION ALL SELECT id, attributes['tier'], {tier} FROM named WHERE id = 2 ORDER BY id"
            ),
            // Sources that stay derived: a LIMIT keeps the inner level from being merged.
            format!(
                "SELECT id, attributes['tier'], {tier} \
                 FROM (SELECT * FROM named ORDER BY id LIMIT 10) AS d ORDER BY id"
            ),
            "SELECT id, d.attributes, JSONExtractString(d.attributes_extra, 'tier') FROM \
             (SELECT id, attributes, attributes_extra FROM named ORDER BY id LIMIT 10) AS d ORDER BY id"
                .to_string(),
            format!("WITH c AS (SELECT * FROM named) SELECT id, attributes, {tier} FROM c ORDER BY id"),
            format!("SELECT id, attributes, {tier} FROM v_named ORDER BY id"),
            // Joins, with an `attributes` column on both sides.
            format!(
                "SELECT a.id, a.attributes, {tier} FROM accounts AS a \
                 LEFT JOIN named AS b ON a.id = b.id ORDER BY a.id"
            ),
            "SELECT b.id, b.attributes FROM accounts AS a JOIN named AS b ON a.id = b.id \
             WHERE JSONExtractString(b.attrs_string, 'tier') = 'gold'"
                .to_string(),
            // `JSON` and `Nullable(String)` columns, with an empty and a NULL document.
            "SELECT id, attributes, JSONExtractString(attributes_extra, 'tier'), \
             JSONExtractInt(attributes_extra, 'n'), JSONExtractString(attrs_string, 'tier') \
             FROM json_named ORDER BY id"
                .to_string(),
            "SELECT count() FROM json_named WHERE JSONExtractString(attributes, 'tier') = 'span-side' \
             AND JSONExtractString(attributes_extra, 'tier') IS NULL"
                .to_string(),
        ]);
        with_db(|db| {
            create_tables(db);
            for flushed in [false, true] {
                if flushed {
                    for table in ["named", "plain", "json_named", "json_plain"] {
                        db.custom_tables().flush_table(table).unwrap();
                    }
                }
                assert_eq!(
                    rows(db, &format!("SELECT attributes['tier'], {tier} FROM named ORDER BY id")),
                    vec![vec![string("span-side"), string("gold")], vec![string("span-side"), Null]],
                    "flushed={flushed}"
                );
                for sql in &statements {
                    let run = |sql: &str| db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                    let (named, plain) = (run(sql), run(&twin(sql)));
                    assert_eq!(named.rows, plain.rows, "{sql} flushed={flushed}");
                    let labels: Vec<String> = named.columns.iter().map(|c| twin(c)).collect();
                    assert_eq!(labels, plain.columns, "{sql} flushed={flushed}");
                }
            }
        });
    }

    /// `spans` keeps the span attribute lookup by these names: read directly, through a derived
    /// table, a CTE or a view, and next to a custom table that has such columns itself.
    #[test]
    fn json_functions_on_spans_keep_the_attribute_lookup_next_to_a_custom_table() {
        with_db(|db| {
            create_tables(db);
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "s".into(),
                start_ns: 1_790_000_000_000_000_000,
                end_ns: 1_790_000_000_001_000_000,
                attributes: BTreeMap::from([("tier".to_string(), string("sp"))]),
                ..Default::default()
            })
            .unwrap();
            rows(db, "CREATE VIEW v_spans AS SELECT name, attributes, attrs_string FROM spans");
            for flushed in [false, true] {
                if flushed {
                    db.flush().unwrap();
                    db.custom_tables().flush_table("named").unwrap();
                }
                let from_spans = "SELECT JSONExtractString(attrs_string, 'tier'), \
                                  JSONHas(attributes_extra, 'tier') FROM";
                for source in [
                    "spans",
                    "(SELECT attributes, attrs_string, attributes_extra FROM spans LIMIT 5) AS x",
                ] {
                    let sql = format!("{from_spans} {source}");
                    assert_eq!(
                        rows(db, &sql),
                        vec![vec![string("sp"), Bool(true)]],
                        "{sql} flushed={flushed}"
                    );
                }
                for sql in [
                    "WITH x AS (SELECT attributes, attrs_string FROM spans) \
                     SELECT JSONExtractString(attrs_string, 'tier') FROM x",
                    "SELECT JSONExtractString(v.attrs_string, 'tier') FROM v_spans AS v",
                ] {
                    assert_eq!(rows(db, sql), vec![vec![string("sp")]], "{sql} flushed={flushed}");
                }
                let sql = "SELECT s.attributes, c.id, JSONExtractString(s.attrs_string, 'tier'), \
                           JSONExtractString(attrs_string, 'tier'), \
                           JSONExtractString(c.attrs_string, 'tier'), \
                           JSONHas(c.attributes_extra, 'tier') \
                           FROM spans AS s CROSS JOIN named AS c ORDER BY c.id";
                let joined: Vec<Vec<JsonValue>> =
                    rows(db, sql).into_iter().map(|r| r[1..].to_vec()).collect();
                assert_eq!(
                    joined,
                    vec![
                        vec![Int(1), string("sp"), string("sp"), string("gold"), Bool(true)],
                        vec![Int(2), string("sp"), string("sp"), Null, Bool(false)],
                    ],
                    "flushed={flushed}"
                );
            }
        });
    }

    /// `UPDATE`, `DELETE` and their `ALTER TABLE` forms read the custom column too. A statement
    /// applied from a replicated log keeps reading `attributes` at every apply level.
    #[test]
    fn json_predicates_bind_in_direct_writes_and_not_in_replicated_apply() {
        for flush in [false, true] {
            with_db(|db| {
                create_tables(db);
                if flush {
                    db.custom_tables().flush_table("named").unwrap();
                }
                let seen = || rows(db, "SELECT id, seen FROM named ORDER BY id");
                let tier = "JSONExtractString(attrs_string, 'tier')";
                let read = format!("SELECT attributes['tier'], {tier} FROM named ORDER BY id");
                let by_name = vec![vec![string("span-side"), string("span-side")]; 2];

                for level in 1..=3u32 {
                    let _level = ApplyLevelScope::enter(level);
                    let apply = |sql: &str| {
                        db.query_as_role_replicated_apply(sql, None)
                            .unwrap_or_else(|e| panic!("level {level}: {sql}: {e}"))
                            .rows
                    };
                    apply(&format!("UPDATE named SET seen = {level} WHERE {tier} = 'span-side'"));
                    apply(&format!("UPDATE named SET seen = 99 WHERE {tier} = 'gold'"));
                    apply(&format!("ALTER TABLE named DELETE WHERE {tier} = 'gold'"));
                    apply(&format!("DELETE FROM named WHERE {tier} = 'gold'"));
                    let level_seen = Int(i64::from(level));
                    assert_eq!(
                        apply("SELECT id, seen FROM named ORDER BY id"),
                        vec![vec![Int(1), level_seen.clone()], vec![Int(2), level_seen]],
                        "level {level} flush={flush}"
                    );
                    // Only the JSON call is compared: how `attributes['tier']` itself applies is
                    // not part of this test.
                    let applied: Vec<JsonValue> =
                        apply(&read).into_iter().map(|r| r[1].clone()).collect();
                    assert_eq!(applied, vec![string("span-side"); 2], "level {level} flush={flush}");
                }
                assert_eq!(
                    with_ct_int_expr_legacy_for_test(true, || rows(db, &read)),
                    by_name,
                    "a pool worker of a replicated apply, flush={flush}"
                );

                rows(db, &format!("UPDATE named SET seen = 10 WHERE {tier} = 'gold'"));
                assert_eq!(seen(), vec![vec![Int(1), Int(10)], vec![Int(2), Int(3)]], "UPDATE");
                rows(db, &format!("ALTER TABLE named UPDATE seen = 11 WHERE {tier} IS NULL"));
                assert_eq!(seen(), vec![vec![Int(1), Int(10)], vec![Int(2), Int(11)]], "ALTER UPDATE");
                rows(db, &format!("DELETE FROM named WHERE {tier} = 'span-side'"));
                assert_eq!(seen().len(), 2, "DELETE by the value in attributes matches nothing");
                rows(db, &format!("DELETE FROM named WHERE {tier} = 'gold'"));
                assert_eq!(seen(), vec![vec![Int(2), Int(11)]], "DELETE");
                rows(db, &format!("ALTER TABLE named DELETE WHERE {tier} IS NULL"));
                assert_eq!(seen(), Vec::<Vec<JsonValue>>::new(), "ALTER DELETE");
            });
        }
    }
}

mod expression_depth_across_derived_tables {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::codec::json::JsonValue::{self, Int, Null};
    use trajectdb::{DbConfig, DbError, Span, SpanId, TraceId, TrajectDb};

    /// A store with the result cache off, a custom table `deep` and one span, both with a `name`.
    fn with_db(test: impl FnOnce(&TrajectDb)) {
        let dir = std::env::temp_dir().join(format!("depth-{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        for sql in [
            "CREATE TABLE deep (id UInt64, name String, n Int64, attrs_string Map(String, String)) \
             ENGINE = MergeTree ORDER BY id",
            "INSERT INTO deep VALUES (1, 'x', 1, map('k', 'x')), (2, 'y', 2, map('k', 'y'))",
        ] {
            rows(&db, sql);
        }
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "x".into(),
            start_ns: 1_790_000_000_000_000_000,
            end_ns: 1_790_000_000_001_000_000,
            ..Default::default()
        })
        .unwrap();
        test(&db);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
        db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
    }

    /// `column || 'c' || 'c' ...` with `n` operators, one nesting level each.
    fn chain(column: &str, letter: char, n: usize) -> String {
        format!("{column}{}", format!(" || '{letter}'").repeat(n))
    }

    /// The value of the chains `parts` one after the other on the name `name`.
    fn value(name: &str, parts: &[(char, usize)]) -> JsonValue {
        let tail: String = parts.iter().map(|(c, n)| c.to_string().repeat(*n)).collect();
        JsonValue::String(format!("{name}{tail}"))
    }

    /// Two or three `SELECT` levels, each within the nesting limit, give the right result when
    /// their expressions put together are deeper than it: in the projection, the filter, the
    /// grouping and the ordering, on a custom table and on `spans`, before and after a flush.
    #[test]
    fn derived_table_expressions_deeper_than_the_limit_together_give_the_right_result() {
        let inner = chain("name", 'a', 70);
        let outer = chain("v", 'b', 70);
        let ab = [('a', 70), ('b', 70)];
        with_db(|db| {
            for flushed in [false, true] {
                if flushed {
                    db.custom_tables().flush_table("deep").unwrap();
                    db.flush().unwrap();
                }
                let check = |sql: String, expected: Vec<Vec<JsonValue>>| {
                    assert_eq!(rows(db, &sql), expected, "{sql} flushed={flushed}");
                };
                check(
                    format!("SELECT {outer} AS w FROM (SELECT {inner} AS v FROM deep) t ORDER BY w"),
                    vec![vec![value("x", &ab)], vec![value("y", &ab)]],
                );
                check(
                    format!("SELECT {outer} AS w FROM (SELECT {inner} AS v FROM spans) t"),
                    vec![vec![value("x", &ab)]],
                );
                // Both sides of the limit: 128 levels in all still merge, 129 do not.
                for n in [57, 58] {
                    check(
                        format!(
                            "SELECT {} AS w FROM (SELECT {inner} AS v FROM deep) t ORDER BY w",
                            chain("v", 'b', n)
                        ),
                        vec![
                            vec![value("x", &[('a', 70), ('b', n)])],
                            vec![value("y", &[('a', 70), ('b', n)])],
                        ],
                    );
                }
                check(
                    format!(
                        "SELECT {} AS w FROM (SELECT {} AS u FROM (SELECT {} AS v FROM deep) t) t2 ORDER BY w",
                        chain("u", 'c', 60),
                        chain("v", 'b', 60),
                        chain("name", 'a', 60)
                    ),
                    vec![
                        vec![value("x", &[('a', 60), ('b', 60), ('c', 60)])],
                        vec![value("y", &[('a', 60), ('b', 60), ('c', 60)])],
                    ],
                );
                let ones = " + 1".repeat(70);
                check(
                    format!("SELECT v{ones} AS w FROM (SELECT n{ones} AS v FROM deep) t ORDER BY w"),
                    vec![vec![Int(141)], vec![Int(142)]],
                );
                let JsonValue::String(y) = value("y", &ab) else {
                    unreachable!();
                };
                check(
                    format!("SELECT id FROM (SELECT id, {inner} AS v FROM deep) t WHERE {outer} = '{y}'"),
                    vec![vec![Int(2)]],
                );
                check(
                    format!(
                        "SELECT {outer} AS w, count() FROM (SELECT {inner} AS v FROM deep) t \
                         GROUP BY {outer} ORDER BY w"
                    ),
                    vec![vec![value("x", &ab), Int(1)], vec![value("y", &ab), Int(1)]],
                );
                check(
                    format!("SELECT id FROM (SELECT id, {inner} AS v FROM deep) t ORDER BY {outer} DESC"),
                    vec![vec![Int(2)], vec![Int(1)]],
                );
                // The `AND` between the two filters is the level that goes over the limit.
                check(
                    format!(
                        "SELECT count() FROM (SELECT id, name FROM deep \
                         WHERE {} != 'x' AND id > 0) t WHERE id > 0",
                        chain("name", 'a', 125)
                    ),
                    vec![vec![Int(2)]],
                );
                // Inside an outer expression there is less room than at the top.
                let zs = [('a', 66), ('b', 60), ('z', 4)];
                check(
                    format!(
                        "SELECT {} AS w FROM deep AS o ORDER BY o.id",
                        chain(
                            &format!(
                                "(SELECT max({}) FROM (SELECT {} AS v, i.id AS id FROM deep AS i) t \
                                 WHERE t.id = o.id)",
                                chain("v", 'b', 60),
                                chain("i.name", 'a', 66)
                            ),
                            'z',
                            4
                        )
                    ),
                    vec![vec![value("x", &zs)], vec![value("y", &zs)]],
                );
            }
        });
    }

    /// An expression that still ends up deeper than the limit, because an alias or a map
    /// subscript in it is replaced by a taller expression, fails the statement. It is not NULL.
    #[test]
    fn an_expression_over_the_depth_limit_is_an_error_and_not_null() {
        with_db(|db| {
            for flushed in [false, true] {
                if flushed {
                    db.custom_tables().flush_table("deep").unwrap();
                }
                for (fits, too_deep) in [
                    (
                        format!(
                            "SELECT count() FROM deep WHERE {} != 'x'",
                            chain("attrs_string['k']", 'a', 125)
                        ),
                        format!(
                            "SELECT count() FROM deep WHERE {} != 'x'",
                            chain("attrs_string['k']", 'a', 126)
                        ),
                    ),
                    (
                        format!(
                            "SELECT {} AS v FROM deep WHERE v || 'b' || 'b' || 'b' LIKE 'x%'",
                            chain("name", 'a', 120)
                        ),
                        format!(
                            "SELECT {} AS v FROM deep WHERE v || 'b' || 'b' || 'b' LIKE 'x%'",
                            chain("name", 'a', 126)
                        ),
                    ),
                ] {
                    assert_eq!(rows(db, &fits).len(), 1, "{fits} flushed={flushed}");
                    let err = db.query(&too_deep).expect_err("NULL must not stand for a result");
                    assert!(
                        matches!(&err, DbError::InvalidArgument(msg)
                            if msg.contains("maximum evaluation depth")),
                        "{too_deep} flushed={flushed}: {err}"
                    );
                }
            }
        });
    }

    /// A statement applied from a replicated log keeps the merge and its `NULL` at every apply
    /// level, so it changes the same rows on every replica. The direct statement finds the row.
    #[test]
    fn replicated_apply_keeps_the_null_of_an_expression_over_the_depth_limit() {
        with_db(|db| {
            let deep = format!(
                "SELECT {} AS w FROM (SELECT {} AS v FROM deep) t",
                chain("v", 'b', 70),
                chain("name", 'a', 70)
            );
            let JsonValue::String(x) = value("x", &[('a', 70), ('b', 70)]) else {
                unreachable!();
            };
            rows(db, "CREATE TABLE targets (id UInt64, w String) ENGINE = MergeTree ORDER BY id");
            rows(db, &format!("INSERT INTO targets VALUES (1, '{x}'), (2, 'other')"));
            let delete = format!("DELETE FROM targets WHERE w IN ({deep})");
            for level in 1..=3u32 {
                let _level = ApplyLevelScope::enter(level);
                let applied = db
                    .query_as_role_replicated_apply(&deep, None)
                    .unwrap_or_else(|e| panic!("level {level}: {e}"));
                assert_eq!(applied.rows, vec![vec![Null], vec![Null]], "level {level}");
                db.query_as_role_replicated_apply(&delete, None)
                    .unwrap_or_else(|e| panic!("level {level}: {e}"));
            }
            let ids = || rows(db, "SELECT id FROM targets ORDER BY id");
            assert_eq!(ids(), vec![vec![Int(1)], vec![Int(2)]], "replicated DELETE matches nothing");
            rows(db, &delete);
            assert_eq!(ids(), vec![vec![Int(2)]], "direct DELETE");
        });
    }
}
