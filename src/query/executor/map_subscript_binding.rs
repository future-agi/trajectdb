//! Map subscripts written with a span attribute map name (`attributes`, `attributes_extra`,
//! `attrs_string`, `attrs_number`, `attrs_bool`) on custom tables, inside and outside a
//! replicated log apply.
use super::*;
use crate::engine::DbConfig;

fn open_db(tag: &str) -> (std::path::PathBuf, TrajectDb) {
    let dir = std::env::temp_dir().join(format!(
        "tdb-map-subscript-{tag}-{}-{}",
        std::process::id(),
        crate::model::ids::now_unix_nanos()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    (dir, db)
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows
}

fn s(v: &str) -> JsonValue {
    JsonValue::String(v.to_string())
}

/// Outside a replicated apply, a subscript on a custom `Map` column named like a span
/// attribute map reads that column and returns the declared default for a missing key. While a
/// replicated log entry is applied, the subscript keeps the span attribute lookup that earlier
/// versions applied (it reads the table's `attributes` column and returns `NULL` for a missing
/// key), so a committed entry applies the same way on every replica and binary version.
#[test]
fn span_named_map_subscripts_bind_to_custom_columns_except_in_replicated_apply() {
    let (dir, db) = open_db("apply");
    db.query(
        "CREATE TABLE ct_named_maps (id UInt64, attributes Map(String, String), \
         attrs_string Map(String, String), attrs_number Map(String, Int64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO ct_named_maps VALUES \
         (1, map('tier', 'span-side'), map('tier', 'gold'), map('n', 7)), \
         (2, map(), map(), map())",
    )
    .unwrap();
    let select = "SELECT id, attributes['tier'] AS a, attrs_string['tier'] AS s, \
                  attrs_number['n'] AS n FROM ct_named_maps ORDER BY id";
    let count = "SELECT count() FROM ct_named_maps WHERE attrs_string['tier'] = ''";

    assert_eq!(
        rows(&db, select),
        vec![
            vec![JsonValue::Int(1), s("span-side"), s("gold"), JsonValue::Int(7)],
            vec![JsonValue::Int(2), s(""), s(""), JsonValue::Int(0)],
        ],
        "each subscript reads its own column with the declared defaults"
    );
    assert_eq!(rows(&db, count), vec![vec![JsonValue::Int(1)]]);

    {
        let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
        assert_eq!(
            rows(&db, select),
            vec![
                vec![JsonValue::Int(1), s("span-side"), s("span-side"), JsonValue::Null],
                vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Null, JsonValue::Null],
            ],
            "a replicated apply keeps the span attribute lookup"
        );
        assert_eq!(rows(&db, count), vec![vec![JsonValue::Int(0)]]);
    }

    assert_eq!(
        rows(&db, count),
        vec![vec![JsonValue::Int(1)]],
        "leaving the apply binds the subscript to the custom column again"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `mapContains`, `mapKeys` and `mapValues` on a custom `Map` column named like a span attribute
/// map read that column, not the table's `attributes` column, as on any other `Map` column.
/// While a replicated log entry is applied they keep the span attribute lookup, as subscripts do.
#[test]
fn span_named_map_functions_bind_to_custom_columns_except_in_replicated_apply() {
    let (dir, db) = open_db("functions");
    db.query(
        "CREATE TABLE ct_named_fns (id UInt64, attributes Map(String, String), \
         attrs_string Map(String, String)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO ct_named_fns VALUES \
         (1, map('tier', 'span-side'), map('tier', 'gold')), \
         (2, map('tier', 'span-side'), map('other', 'x'))",
    )
    .unwrap();
    let select = "SELECT id, mapContains(attrs_string, 'tier'), mapKeys(attrs_string), \
                  mapValues(attrs_string) FROM ct_named_fns ORDER BY id";
    let count = "SELECT count() FROM ct_named_fns WHERE mapContains(attrs_string, 'tier')";
    let arr = |v: &[&str]| JsonValue::Array(v.iter().copied().map(s).collect());
    use JsonValue::{Bool, Int};

    assert_eq!(
        rows(&db, select),
        vec![
            vec![Int(1), Bool(true), arr(&["tier"]), arr(&["gold"])],
            vec![Int(2), Bool(false), arr(&["other"]), arr(&["x"])],
        ],
        "each call reads its own column"
    );
    assert_eq!(rows(&db, count), vec![vec![Int(1)]]);

    {
        let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
        assert_eq!(
            rows(&db, select),
            vec![
                vec![Int(1), Bool(true), arr(&["tier"]), arr(&["span-side"])],
                vec![Int(2), Bool(true), arr(&["tier"]), arr(&["span-side"])],
            ],
            "a replicated apply keeps the span attribute lookup"
        );
        assert_eq!(rows(&db, count), vec![vec![Int(2)]]);
    }

    assert_eq!(
        rows(&db, count),
        vec![vec![Int(1)]],
        "leaving the apply binds mapContains to the custom column again"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A subscript whose key is a column (which the parser reads as `arrayElement`, not as a span
/// attribute lookup) types like one with a literal key. Next to `spans`, an unqualified
/// `attributes` keeps the span attribute map type, so a missing key returns `NULL` even when the
/// joined custom table has an `attributes Map(String, String)` column. A name qualified with the
/// custom table, or a statement with no built-in source, reads that column's declared default.
#[test]
fn column_key_subscript_next_to_spans_keeps_the_span_type() {
    let (dir, db) = open_db("spans_join");
    db.query(
        "CREATE TABLE ct_join_maps (model String, k String, attributes Map(String, String)) \
         ENGINE = MergeTree ORDER BY model",
    )
    .unwrap();
    db.query("INSERT INTO ct_join_maps VALUES ('m-join', 'absent', map('tier', 'gold'))")
        .unwrap();
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "op".into(),
        model: "m-join".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_001,
        ..Span::default()
    })
    .unwrap();

    assert_eq!(
        rows(
            &db,
            "SELECT attributes[b.k], b.attributes[b.k], attributes['absent'] \
             FROM spans AS s JOIN ct_join_maps AS b ON s.model = b.model"
        ),
        vec![vec![JsonValue::Null, s(""), JsonValue::Null]],
        "an unqualified subscript next to spans returns NULL for a column key as for a literal \
         key; the qualified custom column returns its declared default"
    );
    assert_eq!(
        rows(&db, "SELECT attributes[k], attributes['absent'] FROM ct_join_maps"),
        vec![vec![s(""), s("")]],
        "with no built-in source the custom column's declared default applies to both key forms"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The binding never applies to a built-in source: an unqualified subscript next to `spans`
/// stays a span attribute lookup, and the parser records the written name only for the
/// subscript and `mapContains` forms.
#[test]
fn span_named_map_subscripts_stay_span_lookups_for_builtin_sources() {
    let spans_only: [MapSubscriptSource; 1] = [(vec!["spans".into()], None, false)];
    assert_eq!(resolve_map_subscript_column(&spans_only, None, "attrs_string"), None);
    assert_eq!(resolve_map_subscript_column(&spans_only, None, "attributes"), None);
    assert!(!json_doc_column_is_custom(&spans_only, "attrs_string"));

    let mut custom = HashMap::new();
    custom.insert(
        "attrs_string".to_string(),
        CustomColType::Map(Box::new(CustomColType::String), Box::new(CustomColType::String)),
    );
    custom.insert(
        "attributes".to_string(),
        CustomColType::Map(
            Box::new(CustomColType::String),
            Box::new(CustomColType::Nullable(Box::new(CustomColType::String))),
        ),
    );
    let mixed: [MapSubscriptSource; 2] = [
        (vec!["s".into(), "spans".into()], None, false),
        (vec!["b".into()], Some(custom.clone()), true),
    ];
    // Unqualified next to `spans`: unchanged. Qualified with the custom source: bound.
    assert_eq!(resolve_map_subscript_column(&mixed, None, "attrs_string"), None);
    assert_eq!(
        resolve_map_subscript_column(&mixed, Some("b"), "attrs_string"),
        Some("b.attrs_string".to_string())
    );
    assert_eq!(resolve_map_subscript_column(&mixed, Some("s"), "attrs_string"), None);
    // The document column of a JSON function follows the same rule.
    assert!(!json_doc_column_is_custom(&mixed, "attrs_string"));
    assert!(json_doc_column_is_custom(&mixed, "B.attrs_string"));
    assert!(!json_doc_column_is_custom(&mixed, "s.attrs_string"));
    assert!(!json_doc_column_is_custom(&mixed, "b.attrs_number"));
    // A nullable `attributes` map (the shape a source over `spans` reports) stays on the span
    // lookup, which already returns NULL for a missing key.
    let only_custom: [MapSubscriptSource; 1] = [(vec!["b".into()], Some(custom), true)];
    assert_eq!(resolve_map_subscript_column(&only_custom, None, "attributes"), None);
    assert_eq!(
        resolve_map_subscript_column(&only_custom, None, "attrs_string"),
        Some("attrs_string".to_string())
    );

    let parsed = |sql: &str| match crate::query::parser::parse_query(sql).unwrap() {
        Statement::Select(sel) => match sel.projections.into_iter().next() {
            Some(SelectItem::Expr { expr, .. }) => expr,
            other => panic!("{sql}: unexpected projection {other:?}"),
        },
        other => panic!("{sql}: expected SELECT, got {other:?}"),
    };
    match parsed("SELECT b.attrs_bool['k'] FROM t AS b") {
        Expr::JsonExtract {
            column,
            path,
            source_column,
        } => {
            assert_eq!(column, "b.attributes");
            assert_eq!(path, "k");
            assert_eq!(source_column.0.as_deref(), Some("attrs_bool"));
            assert_eq!(
                source_column.written_column(&column).as_deref(),
                Some("b.attrs_bool")
            );
        }
        other => panic!("expected a span attribute lookup, got {other:?}"),
    }
    match parsed("SELECT attributes->'k' FROM spans") {
        Expr::JsonExtract { source_column, .. } => assert_eq!(source_column.0, None),
        other => panic!("expected a span attribute lookup, got {other:?}"),
    }
    // `attributes_extra->'k'` records its written name as `SubscriptForm::Arrow` for span
    // DELETE rewrites only: `written_column` stays `None` and custom-table binding ignores it.
    let mut ae_arrow = parsed("SELECT b.ATTRIBUTES_EXTRA->'note' FROM t AS b");
    match &ae_arrow {
        Expr::JsonExtract {
            column,
            path,
            source_column,
        } => {
            assert_eq!(column, "b.attributes");
            assert_eq!(path, "note");
            assert_eq!(source_column.0.as_deref(), Some("ATTRIBUTES_EXTRA"));
            assert_eq!(source_column.1, SubscriptForm::Arrow);
            assert_eq!(source_column.written_column(column), None);
        }
        other => panic!("expected a span attribute lookup, got {other:?}"),
    }
    assert!(!expr_has_written_map_subscript(&ae_arrow));
    let mut custom_ae: HashMap<String, CustomColType> = HashMap::new();
    custom_ae.insert(
        "attributes_extra".into(),
        CustomColType::Map(Box::new(CustomColType::String), Box::new(CustomColType::String)),
    );
    let custom_ae_sources: [MapSubscriptSource; 1] = [(vec!["b".into()], Some(custom_ae), true)];
    assert!(!bind_map_subscripts_in_expr(&mut ae_arrow, &custom_ae_sources));
    assert_eq!(
        parsed("SELECT attributes_extra->'note' FROM spans"),
        parsed("SELECT attributes->'note' FROM spans")
    );

    // The written name is a hint only: both spellings remain the same expression.
    assert_eq!(
        parsed("SELECT attrs_string['k'] FROM spans"),
        parsed("SELECT attributes['k'] FROM spans")
    );
}
