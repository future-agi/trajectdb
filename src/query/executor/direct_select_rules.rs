//! `SELECT` rules that apply to direct statements only. Every rule is checked twice: a direct
//! statement gives the documented result, and a statement inside a replicated log entry at apply
//! levels 1, 2 and 3 keeps the earlier result, so replicas of every build store the same rows.
use super::*;
use crate::cluster::apply_level::ApplyLevelScope;
use crate::cluster::multi_raft::with_raft_apply_entry_for_test;
use crate::engine::DbConfig;
use crate::model::span::{SpanKind, SpanStatus};
use crate::query::parser::parse_query;
use crate::storage::external_lake::{ExternalAccessPolicy, ExternalPredicate};
use arrow_array::{ArrayRef, Float64Array, Int64Array, RecordBatch, StringArray, StructArray};
use arrow_schema::{DataType, Field, Fields, Schema};
use parquet::arrow::ArrowWriter;

const LEVELS: [u32; 3] = [1, 2, 3];

struct TestDb {
    db: TrajectDb,
    dir: std::path::PathBuf,
}

impl std::ops::Deref for TestDb {
    type Target = TrajectDb;
    fn deref(&self) -> &TrajectDb {
        &self.db
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn open(tag: &str) -> TestDb {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_direct_select_{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, AtomicOrdering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.max_query_ms = None;
    cfg.external_access_policy = Some(ExternalAccessPolicy::with_local_root(&dir));
    TestDb {
        db: TrajectDb::open(cfg).unwrap(),
        dir,
    }
}

/// Run `f` as a direct statement (`None`) or inside a replicated log entry at `level`.
fn at_level<R>(level: Option<u32>, f: impl FnOnce() -> R) -> R {
    match level {
        None => f(),
        Some(level) => with_raft_apply_entry_for_test(0, 900 + u64::from(level), || {
            let _scope = ApplyLevelScope::enter(level);
            f()
        }),
    }
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

/// First column of every row as text, sorted.
fn firsts(rows: &[Vec<JsonValue>]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .iter()
        .map(|r| match &r[0] {
            JsonValue::String(s) => s.clone(),
            other => other.to_canonical_string(),
        })
        .collect();
    out.sort();
    out
}

fn check(db: &TrajectDb, sql: &str, direct: &[&str], replicated: &[&str]) {
    assert_eq!(firsts(&rows(db, sql)), direct, "direct: {sql}");
    for level in LEVELS {
        let got = at_level(Some(level), || rows(db, sql));
        assert_eq!(firsts(&got), replicated, "level {level}: {sql}");
    }
}

fn col(name: &str, ty: DataType) -> Field {
    Field::new(name, ty, true)
}

/// Write one Parquet file under the database's lake root and return its quoted SQL URI.
fn parquet_file(db: &TestDb, name: &str, fields: Vec<Field>, cols: Vec<ArrayRef>) -> String {
    let schema = Arc::new(Schema::new(fields));
    let batch = RecordBatch::try_new(schema.clone(), cols).unwrap();
    let path = db.dir.join(format!("{name}.parquet"));
    let mut w = ArrowWriter::try_new(std::fs::File::create(&path).unwrap(), schema, None).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();
    crate::storage::iceberg::local_file_uri(&path).replace('\'', "''")
}

fn ints(v: &[i64]) -> ArrayRef {
    Arc::new(Int64Array::from(v.to_vec()))
}

fn floats(v: &[f64]) -> ArrayRef {
    Arc::new(Float64Array::from(v.to_vec()))
}

fn texts(v: &[&str]) -> ArrayRef {
    Arc::new(StringArray::from(v.to_vec()))
}

fn select(sql: &str) -> SelectStmt {
    match parse_query(sql).unwrap() {
        Statement::Select(s) => s,
        _ => panic!("expected SELECT: {sql}"),
    }
}

fn scope<'a>(alias: Option<&'a str>, table: Option<&'a str>) -> ExternalColScope<'a> {
    ExternalColScope {
        alias,
        table,
        direct: true,
        source_cols: None,
    }
}

#[test]
fn direct_rules_are_off_in_every_replicated_context() {
    assert!(direct_sql_rules_active());
    for level in LEVELS {
        assert!(!at_level(Some(level), direct_sql_rules_active));
        let _scope = ApplyLevelScope::enter(level);
        assert!(!direct_sql_rules_active(), "level {level} without an entry");
    }
    assert!(!with_raft_apply_entry_for_test(
        0,
        7,
        direct_sql_rules_active
    ));
    let on_worker = at_level(Some(3), || {
        crate::query::morsel::run_scoped_map(2, 2, |_| direct_sql_rules_active())
    });
    assert_eq!(on_worker, vec![false, false]);
    assert!(direct_sql_rules_active());
}

#[test]
fn struct_field_filter_reads_the_struct_not_a_same_named_column() {
    let db = open("struct_path");
    let city: Fields = vec![col("city", DataType::Utf8)].into();
    let address: ArrayRef = Arc::new(StructArray::new(
        city.clone(),
        vec![texts(&["Paris", "Rome", "Paris"])],
        None,
    ));
    let uri = parquet_file(
        &db,
        "people",
        vec![
            col("id", DataType::Int64),
            col("address", DataType::Struct(city)),
            col("city", DataType::Utf8),
        ],
        vec![ints(&[1, 2, 3]), address, texts(&["Oslo", "Paris", "Oslo"])],
    );
    // The earlier rule filters on the unrelated top-level `city` column.
    check(
        &db,
        &format!("SELECT id FROM parquet('{uri}') WHERE address.city = 'Paris'"),
        &["1", "3"],
        &["2"],
    );
    let nested = rows(
        &db,
        &format!("SELECT address.city FROM parquet('{uri}') WHERE id = 1"),
    );
    assert_eq!(firsts(&nested), ["Paris"]);

    // A registered table's own name is still a qualifier, so its filter is pushed.
    db.query(&format!(
        "CREATE EXTERNAL TABLE lake_people FORMAT PARQUET LOCATION '{uri}'"
    ))
    .unwrap();
    assert_eq!(
        firsts(&rows(
            &db,
            "SELECT lake_people.id FROM lake_people WHERE lake_people.city = 'Paris'"
        )),
        ["2"]
    );
    let own = scope(None, Some("lake_people"));
    assert_eq!(
        strip_external_col_alias("LAKE_people.city", own).as_deref(),
        Some("city")
    );
    assert_eq!(strip_external_col_alias("address.city", own), None);
    assert_eq!(
        strip_external_col_alias("lake_people.address.city", own),
        None
    );
}

#[test]
fn limit_by_reads_its_key_from_an_external_table() {
    let db = open("limit_by");
    let uri = parquet_file(
        &db,
        "scores",
        vec![
            col("id", DataType::Int64),
            col("score", DataType::Int64),
            col("region", DataType::Utf8),
        ],
        vec![
            ints(&[1, 2, 3, 4]),
            ints(&[10, 20, 30, 40]),
            texts(&["eu", "us", "ap", "eu"]),
        ],
    );
    // The earlier plan does not read `region`, so every row falls into one NULL group.
    check(
        &db,
        &format!("SELECT id, score FROM parquet('{uri}') ORDER BY score DESC LIMIT 1 BY region"),
        &["2", "3", "4"],
        &["4"],
    );
    check(
        &db,
        &format!("SELECT id FROM parquet('{uri}') ORDER BY id LIMIT 1 BY upper(region)"),
        &["1", "2", "3"],
        &["1"],
    );
}

fn alias_file(db: &TestDb) -> String {
    parquet_file(
        db,
        "alias",
        vec![
            col("id", DataType::Int64),
            col("score", DataType::Float64),
            col("region", DataType::Utf8),
            col("raw", DataType::Float64),
        ],
        vec![
            ints(&[1, 2, 3]),
            floats(&[50.0, 85.0, 95.0]),
            texts(&["eu", "us", "eu"]),
            floats(&[0.5, 0.85, 0.95]),
        ],
    )
}

#[test]
fn where_on_a_projection_alias_of_an_external_table() {
    let db = open("alias");
    let uri = alias_file(&db);
    // A true alias: the earlier plan pushes `pct` as a file column that does not exist.
    check(
        &db,
        &format!("SELECT id, raw * 100 AS pct FROM parquet('{uri}') WHERE pct > 80"),
        &["2", "3"],
        &[],
    );
    // An alias with the column's own name keeps the rows and now also the value.
    let same = format!("SELECT id, score AS score FROM parquet('{uri}') WHERE score > 80");
    assert_eq!(
        rows(&db, &same),
        vec![
            vec![JsonValue::Int(2), JsonValue::Float(85.0)],
            vec![JsonValue::Int(3), JsonValue::Float(95.0)],
        ]
    );
    // An expression that shadows a column: the source column decides the filter.
    let shadow =
        format!("SELECT id, upper(region) AS region FROM parquet('{uri}') WHERE region = 'eu'");
    assert_eq!(
        rows(&db, &shadow),
        vec![
            vec![JsonValue::Int(1), JsonValue::String("EU".into())],
            vec![JsonValue::Int(3), JsonValue::String("EU".into())],
        ]
    );
    // An unprojected physical column with the alias's name also wins over the alias.
    let hidden = format!("SELECT id, raw * 100 AS score FROM parquet('{uri}') WHERE score < 60");
    assert_eq!(firsts(&rows(&db, &hidden)), ["1"]);
    // Replicated entries keep the earlier rows and the earlier NULL value.
    for level in LEVELS {
        let got = at_level(Some(level), || rows(&db, &same));
        assert_eq!(
            got,
            vec![
                vec![JsonValue::Int(2), JsonValue::Null],
                vec![JsonValue::Int(3), JsonValue::Null],
            ],
            "level {level}"
        );
    }
    // The registered table takes the same path.
    db.query(&format!(
        "CREATE EXTERNAL TABLE lake_alias FORMAT PARQUET LOCATION '{uri}'"
    ))
    .unwrap();
    check(
        &db,
        "SELECT id, raw * 100 AS pct FROM lake_alias WHERE pct > 80 AND id < 3",
        &["2"],
        &[],
    );
}

#[test]
fn only_conjuncts_on_a_true_alias_stay_out_of_the_scan() {
    let mut stmt = select(
        "SELECT id, raw * 100 AS pct, upper(region) AS region FROM t \
         WHERE pct > 80 AND region = 'eu' AND id < 9",
    );
    let schema = || {
        Ok(vec![
            "id".to_string(),
            "raw".to_string(),
            "Region".to_string(),
        ])
    };
    let (proj, pred) = plan_external_scan(&mut stmt, scope(None, None), true, &schema).unwrap();
    assert_eq!(proj.unwrap(), ["id", "raw", "region"]);
    assert_eq!(
        pred.unwrap(),
        ExternalPredicate::And(vec![
            ExternalPredicate::eq("region", JsonValue::String("eu".into())),
            ExternalPredicate::lt("id", JsonValue::Int(9)),
        ])
    );
    assert_eq!(
        stmt.where_clause,
        select("SELECT 1 FROM t WHERE pct > 80").where_clause
    );

    // No name is ambiguous here, so the schema is not looked up.
    let mut plain = select("SELECT id, count() AS n FROM t WHERE id > 1 GROUP BY id ORDER BY n");
    let no_lookup = || -> Result<Vec<String>> { panic!("schema lookup") };
    plan_external_scan(&mut plain, scope(None, None), true, &no_lookup).unwrap();
    assert_eq!(plain.where_clause, None);
}

#[test]
fn column_alias_list_on_an_external_table() {
    let db = open("col_aliases");
    let uri = parquet_file(
        &db,
        "xy",
        vec![col("x", DataType::Int64), col("y", DataType::Int64)],
        vec![ints(&[1, 2]), ints(&[10, 20])],
    );
    let one = |sql: &str| rows(&db, sql).swap_remove(0);
    // The earlier plan pushes `a` as a file column, so no row passes.
    check(
        &db,
        &format!("SELECT * FROM parquet('{uri}') AS t(a, b) WHERE a = 1"),
        &["1"],
        &[],
    );
    // `y` is now the first file column. The earlier plan returned the columns swapped.
    let swapped = format!("SELECT y, x FROM parquet('{uri}') AS t(y, x) ORDER BY y LIMIT 1");
    assert_eq!(one(&swapped), [JsonValue::Int(1), JsonValue::Int(10)]);
    for level in LEVELS {
        let got = at_level(Some(level), || one(&swapped));
        assert_eq!(
            got,
            [JsonValue::Int(10), JsonValue::Int(1)],
            "level {level}"
        );
    }
    // Fewer selected columns than aliases failed the count check.
    let partial = format!("SELECT b FROM parquet('{uri}') AS t(a, b) WHERE a = 2");
    assert_eq!(one(&partial), [JsonValue::Int(20)]);
    for level in LEVELS {
        assert!(
            at_level(Some(level), || db.query(&partial)).is_err(),
            "level {level}"
        );
    }
}

const TRACE_HEX: &str = "550e8400e29b41d4a716446655440000";
const TRACE_DASHED: &str = "550e8400-e29b-41d4-a716-446655440000";

fn trace_span(trace_id: TraceId, n: u64) -> Span {
    Span {
        trace_id,
        span_id: SpanId((n + 1).to_be_bytes()),
        name: format!("step_{n}"),
        start_ns: 1_700_000_000_000_000_000 + n * 1_000_000,
        end_ns: 1_700_000_000_000_500_000 + n * 1_000_000,
        ..Span::default()
    }
}

#[test]
fn external_join_on_trace_id_accepts_every_spelling() {
    let db = open("trace_join");
    db.ingest_span(trace_span(TraceId::from_hex(TRACE_HEX).unwrap(), 0))
        .unwrap();
    let upper = TRACE_DASHED.to_ascii_uppercase();
    let ids = [
        TRACE_HEX,
        TRACE_DASHED,
        &upper,
        // Mixed case, dashes in unusual places, and surrounding spaces.
        "550E8400e29B41d4A716446655440000",
        "550e-8400e29b41d4-a7164466-55440000",
        " 550e8400-E29B-41d4-A716-446655440000 ",
        "aaaaaaaa-e29b-41d4-a716-446655440000",
    ];
    let uri = parquet_file(
        &db,
        "traces",
        vec![
            col("trace_id", DataType::Utf8),
            col("tid", DataType::Utf8),
            col("num", DataType::Int64),
            col("score", DataType::Int64),
        ],
        vec![
            texts(&ids),
            texts(&ids),
            ints(&[1, 2, 3, 4, 5, 6, 7]),
            ints(&[1, 2, 3, 4, 5, 6, 7]),
        ],
    );
    let join = |key: &str| {
        format!("SELECT e.score FROM spans AS s JOIN parquet('{uri}') AS e ON s.trace_id = e.{key}")
    };
    // The earlier filter keeps only the exact text, whichever side is called `trace_id`.
    let all = ["1", "2", "3", "4", "5", "6"];
    for key in ["trace_id", "tid"] {
        check(&db, &join(key), &all, &["1"]);
        // The file's own filter still narrows the scan.
        check(
            &db,
            &format!("{} WHERE e.score > 3", join(key)),
            &["4", "5", "6"],
            &[],
        );
    }
    // A trace ID matches no number.
    assert!(rows(&db, &join("num")).is_empty());
    for level in LEVELS {
        let err = at_level(Some(level), || db.query(&join("num"))).unwrap_err();
        assert!(err.to_string().contains("22P02"), "level {level}: {err}");
    }
    // Two tables that are not trace stores compare the text exactly.
    db.query("CREATE TABLE hot (trace_id String, n Int64) ENGINE = MergeTree ORDER BY n")
        .unwrap();
    db.query(&format!("INSERT INTO hot VALUES ('{TRACE_HEX}', 1)"))
        .unwrap();
    check(
        &db,
        &format!(
            "SELECT e.score FROM hot AS h JOIN parquet('{uri}') AS e ON h.trace_id = e.trace_id"
        ),
        &["1"],
        &["1"],
    );
    // More distinct keys than one scan accepts: no build filters the scan.
    let more = (1..=4_200u64)
        .map(|n| trace_span(TraceId((u128::from(n) | (0xabc << 96)).to_be_bytes()), n))
        .collect();
    db.ingest_spans(more).unwrap();
    check(&db, &join("trace_id"), &all, &all);
}

#[test]
fn external_join_pushes_only_keys_the_scan_can_compare() {
    let db = open("join_keys");
    let uri = parquet_file(
        &db,
        "t",
        vec![col("trace_id", DataType::Utf8)],
        vec![texts(&["a"])],
    );
    let sql = format!(
        "SELECT e.trace_id FROM spans AS s JOIN parquet('{uri}') AS e ON s.trace_id = e.trace_id"
    );
    let stmt = select(&sql);
    // The number of keys pushed into the scan, or `None` when it reads the whole file.
    let pushed = |normalizes_trace_ids: bool, keys: &[String]| {
        let mut left: Vec<RowMap> = keys
            .iter()
            .map(|k| RowMap::from([("s.trace_id".to_string(), JsonValue::String(k.clone()))]))
            .collect();
        let mut filters = Vec::new();
        try_push_v111_external_semi_join(
            &db,
            &stmt.joins[0],
            normalizes_trace_ids,
            &mut left,
            &mut Vec::new(),
            &mut filters,
            &mut false,
        );
        assert!(filters.len() <= 1);
        filters.pop().map(|f| match f {
            Expr::InList { list, .. } => list.len(),
            other => panic!("{other:?}"),
        })
    };
    let orders = |n: usize| (0..n).map(|i| format!("order-{i}")).collect::<Vec<_>>();
    assert_eq!(pushed(true, &[TRACE_HEX.to_string()]), None);
    assert_eq!(pushed(false, &[TRACE_HEX.to_string()]), Some(1));
    // Text that is no trace ID is compared exactly, so it still narrows the scan.
    assert_eq!(pushed(true, &orders(4_096)), Some(4_096));
    assert_eq!(pushed(true, &orders(4_097)), None);
    // One trace ID among other keys is enough to need every row.
    let mut mixed = orders(3);
    mixed.push(TRACE_DASHED.to_string());
    assert_eq!(pushed(true, &mixed), None);
}

#[test]
fn external_join_keys_of_another_type_match_nothing() {
    let db = open("typed_join");
    db.query("CREATE TABLE hot (k String, n Int64) ENGINE = MergeTree ORDER BY n")
        .unwrap();
    db.query("INSERT INTO hot VALUES ('abc', 1), ('def', 2)")
        .unwrap();
    let uri = parquet_file(
        &db,
        "nums",
        vec![col("k", DataType::Int64), col("n", DataType::Int64)],
        vec![ints(&[7, 8]), ints(&[1, 5])],
    );
    let on_text = format!("SELECT h.n FROM hot AS h JOIN parquet('{uri}') AS e ON h.k = e.k");
    assert!(rows(&db, &on_text).is_empty());
    for level in LEVELS {
        let err = at_level(Some(level), || db.query(&on_text)).unwrap_err();
        assert!(err.to_string().contains("22P02"), "level {level}: {err}");
    }
    // Keys of the column's own type still narrow the scan and match.
    check(
        &db,
        &format!("SELECT h.n FROM hot AS h JOIN parquet('{uri}') AS e ON h.n = e.n"),
        &["1"],
        &["1"],
    );
    // An invalid bound the user wrote is still an error.
    let own =
        format!("SELECT h.n FROM hot AS h JOIN parquet('{uri}') AS e ON h.k = e.k WHERE e.n = 'x'");
    assert!(db.query(&own).unwrap_err().to_string().contains("22P02"));
}

fn tagged_span(name: &str, tags: &[&str], n: u64) -> Span {
    let mut span = trace_span(TraceId([n as u8 + 1; 16]), n);
    span.name = name.into();
    let tags = tags
        .iter()
        .map(|t| JsonValue::String((*t).into()))
        .collect();
    span.attributes
        .insert("tags".into(), JsonValue::Array(tags));
    span
}

#[test]
fn lambda_body_reads_the_aliased_span() {
    let db = open("lambda_alias");
    db.ingest_spans(vec![
        tagged_span("checkout", &["checkout", "web"], 0),
        tagged_span("search", &["web"], 1),
    ])
    .unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        // A normal parameter, one with the column's name, a nested lambda that reuses the column's
        // name, and one with the alias's name (which hides the alias, so nothing matches).
        for (predicate, direct) in [
            (
                "arrayExists(t -> t = s.name, s.attributes.tags)",
                &["checkout"][..],
            ),
            (
                "arrayExists(name -> name = s.name, s.attributes.tags)",
                &["checkout"][..],
            ),
            (
                "arrayExists(t -> arrayExists(name -> name = t AND name = s.name, s.attributes.tags), \
                 s.attributes.tags)",
                &["checkout"][..],
            ),
            (
                "arrayExists(s -> s = 'web', s.attributes.tags)",
                &["checkout", "search"][..],
            ),
            ("arrayExists(s -> s = s.name, s.attributes.tags)", &[][..]),
        ] {
            let sql = format!("SELECT s.name FROM spans s WHERE {predicate} LIMIT 10");
            assert_eq!(firsts(&rows(&db, &sql)), direct, "flushed={flushed}: {sql}");
        }
        // Replicated entries keep the earlier rule, which finds no `s.name` on the scanned row.
        let sql = "SELECT s.name FROM spans s \
                   WHERE arrayExists(t -> t = s.name, s.attributes.tags) LIMIT 10";
        for level in LEVELS {
            let got = at_level(Some(level), || rows(&db, sql));
            assert!(got.is_empty(), "flushed={flushed} level {level}: {got:?}");
        }
    }
}

#[test]
fn alias_stripping_never_captures_a_lambda_parameter() {
    let strip = |predicate: &str| {
        let stmt = select(&format!("SELECT 1 FROM spans s WHERE {predicate}"));
        strip_alias_prefix_expr(&stmt.where_clause.unwrap(), "s")
    };
    let expect = |sql: &str| {
        select(&format!("SELECT 1 FROM spans WHERE {sql}"))
            .where_clause
            .unwrap()
    };
    assert_eq!(
        strip("arrayExists(name -> name = s.name, s.tags)"),
        expect("arrayExists(__lambda_name -> __lambda_name = name, tags)")
    );
    // Both levels use the column's name; each parameter still binds its own body.
    assert_eq!(
        strip(
            "arrayExists(name -> name = s.name AND arrayExists(name -> name = s.name, s.tags), s.tags)"
        ),
        expect(
            "arrayExists(__lambda_name -> __lambda_name = name AND \
             arrayExists(__lambda_name -> __lambda_name = name, tags), tags)",
        )
    );
    assert_eq!(
        strip("arrayExists(s -> s = 'web', s.tags)"),
        expect("arrayExists(s -> s = 'web', tags)")
    );
    assert_eq!(strip("s.name IN (SELECT 1)"), expect("name IN (SELECT 1)"));
}

#[test]
fn exists_over_an_aggregate_is_always_true() {
    let db = open("exists_agg");
    db.query("CREATE TABLE o (k Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE i (k Int64, v Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO o VALUES (1), (2), (3)").unwrap();
    db.query("INSERT INTO i VALUES (1, 1)").unwrap();
    let exists = |not: &str, agg: &str, tail: &str| {
        format!(
            "SELECT count() FROM o WHERE {not} EXISTS (SELECT {agg} FROM i WHERE i.k = o.k{tail})"
        )
    };
    // The earlier rewrite keeps only the outer rows with a match.
    check(&db, &exists("", "count()", ""), &["3"], &["1"]);
    check(&db, &exists("NOT", "count()", ""), &["0"], &["2"]);
    check(&db, &exists("", "max(i.v) + 1", ""), &["3"], &["1"]);
    // Clauses that can remove the aggregate's row are still evaluated per outer row.
    assert_eq!(
        firsts(&rows(&db, &exists("", "count()", " HAVING count() > 0"))),
        ["1"]
    );
    assert_eq!(
        firsts(&rows(&db, &exists("", "count()", " GROUP BY i.k"))),
        ["1"]
    );
    assert_eq!(
        firsts(&rows(&db, &exists("", "count()", " LIMIT 0"))),
        ["0"]
    );
    // Without an aggregate nothing changes.
    check(&db, &exists("", "1", ""), &["1"], &["1"]);
    check(&db, &exists("NOT", "1", ""), &["2"], &["2"]);

    let role = |name: &str, tables: &[&str]| crate::security::RoleDef {
        role_name: name.into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: tables.iter().map(|t| t.to_string()).collect(),
        api_key: None,
        created_ns: 1,
    };
    db.create_role(role("both", &["o", "i"])).unwrap();
    db.create_role(role("outer_only", &["o"])).unwrap();
    let as_role = |r: &str, sql: &str| db.query_as_role(sql, Some(r));
    assert_eq!(
        firsts(&as_role("both", &exists("", "count()", "")).unwrap().rows),
        ["3"]
    );
    assert_eq!(
        firsts(&as_role("both", &exists("NOT", "count()", "")).unwrap().rows),
        ["0"]
    );
    let denied = as_role("outer_only", &exists("", "count()", "")).unwrap_err();
    assert!(denied.to_string().contains("permission denied"), "{denied}");
}

#[test]
fn span_joins_read_the_stored_text_of_an_added_column() {
    let db = open("span_join_ext");
    db.query("ALTER TABLE spans ADD COLUMN observation_type String")
        .unwrap();
    db.query("CREATE TABLE ct (name String, status String) ENGINE = MergeTree ORDER BY name")
        .unwrap();
    db.query("INSERT INTO ct VALUES ('step_0', 'x')").unwrap();
    let parent = trace_span(TraceId([9; 16]), 0);
    let mut child = trace_span(TraceId([9; 16]), 1);
    child.parent_span_id = Some(parent.span_id);
    let mut spans = vec![parent, child];
    for span in &mut spans {
        span.kind = SpanKind::Llm;
        span.attributes.insert(
            "observation_type".into(),
            JsonValue::String("my_step".into()),
        );
    }
    db.ingest_spans(spans).unwrap();
    let exts = db.builtin_table_extensions("spans");
    // Added, lossy, and neither renamed nor cleared: the older level-3 check does not see it.
    assert!(!exts.iter().any(is_renamed_or_cleared_span_ext));

    let left = "SELECT s.observation_type FROM spans s JOIN ct c ON s.name = c.name";
    let filtered = format!("{left} WHERE s.observation_type = 'my_step'");
    let paired = "SELECT p.observation_type, count() FROM spans p \
                  JOIN spans k ON k.parent_span_id = p.span_id GROUP BY p.observation_type";
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for sql in [left, &filtered, paired] {
            assert_eq!(
                firsts(&rows(&db, sql)),
                ["my_step"],
                "flushed={flushed}: {sql}"
            );
        }
        // Replicated entries at every level still store the core `kind` text.
        for level in LEVELS {
            let got = at_level(Some(level), || rows(&db, left));
            assert_ne!(firsts(&got), ["my_step"], "flushed={flushed} level {level}");
            assert_eq!(got.len(), 1);
        }
    }

    let reads = |sql: &str, direct| {
        direct_span_join_reads_non_native_ext(&select(sql), &exts, false, direct)
    };
    let on = "FROM spans s JOIN ct c ON s.name = c.name";
    assert!(reads(&format!("SELECT s.observation_type {on}"), true));
    assert!(reads(
        &format!("SELECT s.name {on} WHERE observation_type = 'a'"),
        true
    ));
    assert!(!reads(&format!("SELECT s.observation_type {on}"), false));
    assert!(!reads(&format!("SELECT s.name {on}"), true));
    // The same column name on the other table keeps the fast join.
    assert!(!reads(&format!("SELECT c.observation_type {on}"), true));
}

/// Bytes still charged when the `GROUP BY` of `sql` ends. A direct statement gives them back at
/// that point, a replicated entry only when the statement ends.
fn charged(db: &TrajectDb, sql: &str, level: Option<u32>) -> usize {
    let qctx = QueryExecutionContext::new(None, 1 << 30, None);
    let stmt = parse_query(sql).unwrap();
    LAST_OPERATOR_BYTES.set(0);
    let res = at_level(level, || {
        execute_statement_with_ctx(db, stmt, None, "", &qctx)
    });
    assert!(!res.unwrap().rows.is_empty(), "{sql}");
    qctx.used_bytes.load(AtomicOrdering::Relaxed) + LAST_OPERATOR_BYTES.get()
}

/// Assert that the charge of a direct `sql` does not grow with the number of segments `segment`
/// has filled and still covers its `groups`, and that replicated entries keep the earlier charge,
/// at least `scratch_bytes` for each segment.
fn check_charge(
    tag: &str,
    sqls: &[&str],
    groups: usize,
    scratch_bytes: usize,
    segment: impl Fn(u64) -> Vec<Span>,
) -> TestDb {
    let db = open(tag);
    let mut few = Vec::new();
    for n in 0..40 {
        db.ingest_spans(segment(n)).unwrap();
        db.flush().unwrap();
        if n == 9 {
            for sql in sqls {
                few.push((
                    charged(&db, sql, None),
                    LEVELS.map(|l| charged(&db, sql, Some(l))),
                ));
            }
        }
    }
    for (sql, (direct_10, levels_10)) in sqls.iter().zip(few) {
        // The charge varies a little with how the segments fall to the workers. Half of what 30
        // more segments leaked before separates the two rules.
        let leak = 15 * scratch_bytes;
        let direct_40 = charged(&db, sql, None);
        assert!(
            direct_40 <= direct_10 + leak,
            "{sql}: {direct_10} bytes after 10 segments, {direct_40} after 40"
        );
        assert!(
            direct_40 >= groups * 128,
            "{sql}: {direct_40} bytes do not cover {groups} groups"
        );
        for (level, before) in LEVELS.into_iter().zip(levels_10) {
            let after = charged(&db, sql, Some(level));
            assert!(
                after > before + leak,
                "level {level} {sql}: {before} bytes after 10 segments, {after} after 40"
            );
        }
    }
    db
}

#[test]
fn time_bucket_group_by_releases_its_segment_scratch() {
    let minutes = |n: u64| {
        (0..60)
            .map(|m| {
                let mut span = trace_span(TraceId([1; 16]), n * 60 + m);
                span.start_ns = 1_700_000_040_000_000_000 + m * 60_000_000_000;
                span.end_ns = span.start_ns + 1;
                span
            })
            .collect()
    };
    let bucket =
        "SELECT toStartOfInterval(start_time, INTERVAL 1 MINUTE) AS m, uniq(name) FROM spans";
    check_charge(
        "bucket_scratch",
        &[
            &format!("{bucket} GROUP BY m"),
            &format!("{bucket} WHERE name != 'none' GROUP BY m"),
        ],
        60,
        60 * 8_192,
        minutes,
    );
}

#[test]
fn flat_time_bucket_group_by_releases_its_segment_scratch() {
    // A fixed step and more than 256 rows in a segment select the flat bucket array.
    let minutes = |n: u64| {
        (0..300)
            .map(|i| {
                let mut span = trace_span(TraceId([1; 16]), n * 300 + i);
                span.start_ns = 1_700_000_040_000_000_000 + (i % 60) * 60_000_000_000;
                span.end_ns = span.start_ns + 1;
                span
            })
            .collect()
    };
    let bucket = "SELECT DATE_TRUNC('minute', start_time) AS m, uniq(name) FROM spans";
    let db = check_charge(
        "flat_bucket_scratch",
        &[
            &format!("{bucket} GROUP BY m"),
            &format!("{bucket} WHERE name != 'none' GROUP BY m"),
        ],
        60,
        60 * 64,
        minutes,
    );
    let counts = rows(
        &db,
        "SELECT DATE_TRUNC('minute', start_time) AS m, count(), countIf(name != 'none') \
         FROM spans GROUP BY m",
    );
    assert_eq!(counts.len(), 60);
    assert!(counts.iter().all(|r| r[1..] == [JsonValue::Int(200), JsonValue::Int(200)]));
}

#[test]
fn trace_id_group_by_releases_merged_slots_and_keeps_its_groups_charged() {
    // Every segment holds the same 40 traces.
    let traces = |n: u64| {
        (0..200)
            .map(|i| trace_span(TraceId([(i / 5) as u8 + 1; 16]), n * 200 + i))
            .collect()
    };
    let uniq = "SELECT trace_id, uniq(name) FROM spans";
    let sqls = [
        format!("{uniq} GROUP BY trace_id"),
        format!("{uniq} WHERE name != 'none' GROUP BY trace_id"),
    ];
    let sqls: Vec<&str> = sqls.iter().map(String::as_str).collect();
    let db = check_charge("trace_scratch", &sqls, 40, 40 * 8_192, traces);
    // Each group holds a sketch of 8 KiB, and the slot was its only charge.
    for sql in &sqls {
        let direct = charged(&db, sql, None);
        assert!(direct >= 40 * 8_192, "{sql}: {direct}");
        assert_eq!(rows(&db, sql).len(), 40);
    }
}

#[test]
fn dictionary_group_by_releases_its_segment_scratch() {
    // `run` spans in a row share a user, so `run > 1` gives a run-length encoded column.
    let users = |run: u64| {
        move |n: u64| {
            (0..2_000)
                .map(|i| {
                    let mut span = trace_span(TraceId([1; 16]), n * 2_000 + i);
                    span.user_id = format!("user_{:03}", (i / run) % 200);
                    span.input_tokens = 5;
                    span
                })
                .collect::<Vec<_>>()
        }
    };
    let general = "SELECT user_id, uniq(name) FROM spans";
    let count_only = "SELECT user_id, countIf(status = 'ERROR') FROM spans";
    let simple = "SELECT user_id, count(), sum(input_tokens) FROM spans";
    let mut sqls = Vec::new();
    for select in [general, count_only, simple] {
        sqls.push(format!("{select} GROUP BY user_id"));
        sqls.push(format!("{select} WHERE name != 'step_7' GROUP BY user_id"));
    }
    let sqls: Vec<&str> = sqls.iter().map(String::as_str).collect();
    check_charge("dict_scratch", &sqls, 200, 200 * 16, users(1));
    check_charge("dict_rle_scratch", &sqls, 200, 200 * 16, users(10));
}

#[test]
fn enum_and_width_bucket_group_by_release_their_segment_scratch() {
    let spans = |n: u64| {
        (0..220)
            .map(|i| {
                let mut span = trace_span(TraceId([1; 16]), n * 220 + i);
                span.kind = SpanKind::from_u8((i % 4) as u8);
                span.status = SpanStatus::from_u8((i % 2) as u8);
                let score = JsonValue::Float((i % 110) as f64 + 0.5);
                span.attributes.insert("score".into(), score);
                span
            })
            .collect::<Vec<_>>()
    };
    let bucket = "WIDTH_BUCKET(attributes->'score', 0, 100, 10)";
    // One slot takes at least 56 bytes: 3 statuses, 12 kinds, and 10 buckets with 3 more slots
    // for the values outside them.
    for (tag, key, groups, slots) in [
        ("status_scratch", "status", 2, 3),
        ("kind_scratch", "kind", 4, 12),
        ("width_scratch", bucket, 11, 13),
    ] {
        let mut sqls = Vec::new();
        for agg in ["uniq(name)", "countIf(name != 'step_7')"] {
            sqls.push(format!("SELECT {key} AS k, {agg} FROM spans GROUP BY k"));
            sqls.push(format!(
                "SELECT {key} AS k, {agg} FROM spans WHERE name != 'none' GROUP BY k"
            ));
        }
        let sqls: Vec<&str> = sqls.iter().map(String::as_str).collect();
        let db = check_charge(tag, &sqls, groups, slots * 56, spans);
        let counts = rows(
            &db,
            &format!("SELECT {key} AS k, countIf(name != 'none') FROM spans GROUP BY k"),
        );
        assert_eq!(counts.len(), groups, "{tag}");
        let total: i64 = counts.iter().filter_map(|r| r[1].as_i64()).sum();
        assert_eq!(total, 40 * 220, "{tag}");
    }
}

/// Run `sql` under `budget` bytes and the default spill threshold, half the budget.
fn run_with_spill(
    db: &TestDb,
    sql: &str,
    budget: usize,
    level: Option<u32>,
) -> Result<QueryResult> {
    let mut qctx = QueryExecutionContext::new(None, budget, None);
    qctx.spill_dir = Some(db.dir.clone());
    qctx.spill_threshold_bytes = Some(budget / 2);
    let stmt = parse_query(sql).unwrap();
    at_level(level, || {
        execute_statement_with_ctx(db, stmt, None, "", &qctx)
    })
}

#[test]
fn group_by_trace_id_spills_instead_of_failing() {
    let db = open("trace_spill");
    let spans = (0..6_000u64)
        .map(|n| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(n / 2).to_be_bytes());
            trace_span(TraceId(id), n)
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    // 3,000 traces at more than 8 KiB each need three times this budget.
    let sql = "SELECT trace_id, uniq(name) AS u FROM spans GROUP BY trace_id";
    let sorted = |budget: usize| {
        let mut rows = run_with_spill(&db, sql, budget, None).unwrap().rows;
        rows.sort_by_key(|r| r[0].to_canonical_string());
        rows
    };
    let spilled = sorted(8 << 20);
    assert!(spilled.len() >= 3_000);
    // The all-zero trace ID included, spilling returns the rows of an unlimited run.
    assert_eq!(spilled, sorted(1 << 30));
    for level in LEVELS {
        let err = run_with_spill(&db, sql, 8 << 20, Some(level)).unwrap_err();
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "level {level}: {err}"
        );
    }
}

#[test]
fn group_by_attribute_dictionary_spills_across_workers() {
    for (tag, run) in [("attr_dict_spill", 1u64), ("attr_dict_rle_spill", 5)] {
        let db = open(tag);
        for seg in 0..8u64 {
            let spans = (0..2_000u64)
                .map(|i| {
                    let mut span = trace_span(TraceId([1; 16]), seg * 2_000 + i);
                    let team = format!("team_{seg}_{:03}", (i / run) % 400);
                    span.attributes
                        .insert("team".into(), JsonValue::String(team));
                    span
                })
                .collect();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }
        // No single segment reaches the 8 MiB threshold, but the eight workers together need
        // about 27 MB.
        let sql =
            "SELECT attributes.team AS team, uniq(name) AS u FROM spans GROUP BY attributes.team";
        let res = run_with_spill(&db, sql, 16 << 20, None).unwrap();
        assert_eq!(res.rows.len(), 3_200, "{tag}");
        assert!(res.rows.iter().all(|r| r[1].as_i64() == Some(5)), "{tag}");
        for level in LEVELS {
            let err = run_with_spill(&db, sql, 16 << 20, Some(level)).unwrap_err();
            assert!(
                matches!(err, DbError::ResourceExhausted(_)),
                "{tag} level {level}: {err}"
            );
        }
    }
}

/// The sorted rows of `sql` and how often its workers spilled.
fn rows_and_spills(
    db: &TestDb,
    sql: &str,
    budget: usize,
    threshold: usize,
) -> (Vec<Vec<JsonValue>>, u64) {
    let mut qctx = QueryExecutionContext::new(None, budget, None);
    qctx.spill_dir = Some(db.dir.clone());
    qctx.spill_threshold_bytes = Some(threshold);
    let stmt = parse_query(sql).unwrap();
    let mut rows = execute_statement_with_ctx(db, stmt, None, "", &qctx)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows;
    rows.sort_by_key(|r| {
        r.iter()
            .map(JsonValue::to_canonical_string)
            .collect::<Vec<_>>()
    });
    (rows, qctx.exec_stats.agg_spill_flushes())
}

#[test]
fn group_by_across_workers_returns_the_same_rows_when_it_spills() {
    const MIB: usize = 1 << 20;
    // Eight segments, so up to eight workers, and 400 groups of more than 8 KiB in each: 3.3 MB
    // for a segment and 26 MB in all.
    let shared = (16 * MIB, 8 * MIB);
    // Another key spills only when one worker reaches the whole threshold.
    let whole = (64 * MIB, 2 * MIB);
    for (tag, key, run, (budget, threshold)) in [
        ("spill_trace", "trace_id", 5u64, shared),
        ("spill_dict", "attributes.team", 1, shared),
        ("spill_dict_rle", "attributes.team", 5, shared),
        ("spill_core", "user_id", 1, whole),
        ("spill_two_keys", "user_id, status", 1, whole),
    ] {
        let db = open(tag);
        for seg in 0..8u64 {
            let spans = (0..2_000u64)
                .map(|i| {
                    let group = seg * 1_000 + (i / run) % 400;
                    let id = u128::from(if key == "trace_id" { group + 1 } else { 1 });
                    let mut span = trace_span(TraceId(id.to_be_bytes()), seg * 2_000 + i);
                    span.user_id = format!("user_{group}");
                    span.input_tokens = i;
                    span.attributes
                        .insert("team".into(), JsonValue::String(format!("team_{group}")));
                    span
                })
                .collect();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }
        let sql = format!(
            "SELECT {key}, uniq(name), count(), sum(input_tokens) FROM spans GROUP BY {key}"
        );
        let (expected, spills) = rows_and_spills(&db, &sql, 1 << 30, 1 << 30);
        assert_eq!((expected.len(), spills), (3_200, 0), "{tag}");
        for _ in 0..3 {
            let (got, spills) = rows_and_spills(&db, &sql, budget, threshold);
            assert!(spills > 0, "{tag}");
            assert_eq!(got, expected, "{tag}");
        }
    }
}

#[test]
fn dotted_attribute_path_is_not_read_as_a_core_column() {
    let policy = |name: &str| {
        let fields = std::collections::BTreeMap::from([(
            "name".to_string(),
            JsonValue::String(name.into()),
        )]);
        JsonValue::Object(fields)
    };
    let sql = "SELECT trace_id, guardrail_policy.name FROM spans LIMIT 10";
    // A dashed trace ID keeps its raw text, which selects the raw-ID scan.
    for (tag, trace_id) in [("path_raw", TRACE_DASHED), ("path_hex", TRACE_HEX)] {
        let db = open(tag);
        let (id, raw) = TraceId::parse_lossless(trace_id);
        let mut span = trace_span(id, 0);
        span.name = "llm_step".into();
        span.attributes
            .insert("guardrail_policy".into(), policy("block_pii"));
        if let Some(raw) = raw {
            span.attributes
                .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw));
        }
        db.ingest_span(span).unwrap();
        for flushed in [false, true] {
            if flushed {
                db.flush().unwrap();
            }
            let policy_name = |level| {
                at_level(level, || rows(&db, sql))
                    .swap_remove(0)
                    .swap_remove(1)
            };
            assert_eq!(
                policy_name(None).as_str(),
                Some("block_pii"),
                "{tag} flushed={flushed}"
            );
            assert_eq!(
                firsts(&rows(&db, "SELECT spans.name FROM spans LIMIT 10")),
                ["llm_step"]
            );
            for level in LEVELS {
                // With a plain ID, levels 2 and 3 already read the attribute.
                let earlier = if tag == "path_raw" || level == 1 {
                    "llm_step"
                } else {
                    "block_pii"
                };
                assert_eq!(
                    policy_name(Some(level)).as_str(),
                    Some(earlier),
                    "{tag} flushed={flushed} level {level}"
                );
            }
        }
    }
}
