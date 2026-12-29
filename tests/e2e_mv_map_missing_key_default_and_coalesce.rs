//! End-to-end tests for incremental Materialized View Map-column missing-key defaults and
//! `coalesce` / `if` handling over missing attribute/Map keys.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::materialized_views::{
    MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
    eval_mv_expr_on_span,
};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_mv_map_default_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn e2e_mv_map_missing_key_matches_base_query_for_string_and_int64() {
    let dir = make_temp_dir("map_missing_default");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Map(String, String): missing key must group under "" (empty string), matching base query.
    db.query("CREATE TABLE ev_str (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_str");
    db.query(
        "CREATE MATERIALIZED VIEW mv_str ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_str GROUP BY r",
    )
    .expect("create mv_str");
    db.query(
        "CREATE MATERIALIZED VIEW mv_str_flt ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_str WHERE metadata['key'] = '' GROUP BY r",
    )
    .expect("create mv_str_flt");

    db.query(r#"INSERT INTO ev_str VALUES (1, '{"key":"eu"}'), (2, '{}')"#)
        .expect("insert ev_str");

    let base_str = db
        .query("SELECT metadata['key'] AS r, count() AS c FROM ev_str GROUP BY r ORDER BY r ASC")
        .expect("base_str");
    let mv_str = db
        .query("SELECT r, countMerge(c) AS c FROM mv_str GROUP BY r ORDER BY r ASC")
        .expect("mv_str");
    assert_eq!(
        mv_str.rows, base_str.rows,
        "Map(String, String) MV must group missing key under empty string identically to base query"
    );
    assert_eq!(
        mv_str.rows,
        vec![
            vec![JsonValue::String(String::new()), JsonValue::Int(1)],
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
        ]
    );

    let mv_str_flt = db
        .query("SELECT r, countMerge(c) AS c FROM mv_str_flt GROUP BY r")
        .expect("mv_str_flt");
    assert_eq!(
        mv_str_flt.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(1)]],
        "MV filter metadata['key'] = '' must match rows without 'key'"
    );

    // 2. Map(String, Int64): missing key must group under 0, matching base query.
    db.query("CREATE TABLE ev_int (id Int64, metadata Map(String, Int64)) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_int");
    db.query(
        "CREATE MATERIALIZED VIEW mv_int ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_int GROUP BY r",
    )
    .expect("create mv_int");
    db.query(r#"INSERT INTO ev_int VALUES (1, '{"key":42}'), (2, '{}')"#)
        .expect("insert ev_int");

    let base_int = db
        .query("SELECT metadata['key'] AS r, count() AS c FROM ev_int GROUP BY r ORDER BY r ASC")
        .expect("base_int");
    let mv_int = db
        .query("SELECT r, countMerge(c) AS c FROM mv_int GROUP BY r ORDER BY r ASC")
        .expect("mv_int");
    assert_eq!(
        mv_int.rows, base_int.rows,
        "Map(String, Int64) MV must group missing key under 0 identically to base query"
    );
    assert_eq!(
        mv_int.rows,
        vec![
            vec![JsonValue::Int(0), JsonValue::Int(1)],
            vec![JsonValue::Int(42), JsonValue::Int(1)],
        ]
    );

    // 3. Positive control: POPULATE on pre-existing rows also matches base query.
    db.query(
        "CREATE MATERIALIZED VIEW mv_str_pop ENGINE = AggregatingMergeTree ORDER BY r POPULATE AS \
         SELECT metadata['key'] AS r, countState() AS c FROM ev_str GROUP BY r",
    )
    .expect("create mv_str_pop");
    let mv_str_pop = db
        .query("SELECT r, countMerge(c) AS c FROM mv_str_pop GROUP BY r ORDER BY r ASC")
        .expect("mv_str_pop");
    assert_eq!(mv_str_pop.rows, base_str.rows);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_mv_coalesce_and_if_treat_missing_map_key_as_missing_not_unsupported() {
    let dir = make_temp_dir("mv_coalesce_if");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Direct per-row evaluator check on Span without and with the attribute key.
    let mut sp_missing = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "no-key".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_001_000_000_000,
        ..Default::default()
    };
    let mut sp_present = sp_missing.clone();
    sp_present.span_id = SpanId::new_random();
    sp_present.name = "with-key".into();
    let mut attrs = BTreeMap::new();
    attrs.insert("region".into(), JsonValue::String("eu".into()));
    sp_present.attributes = attrs;

    assert_eq!(
        eval_mv_expr_on_span("coalesce(attributes['region'], 'none')", &sp_missing),
        Some(JsonValue::String("none".into())),
        "coalesce(attributes['region'], 'none') on missing key must fall through to 'none'"
    );
    assert_eq!(
        eval_mv_expr_on_span("coalesce(attributes['region'], 'none')", &sp_present),
        Some(JsonValue::String("eu".into())),
        "coalesce(attributes['region'], 'none') on present key must return 'eu'"
    );
    assert_eq!(
        eval_mv_expr_on_span(
            "if(attributes['region'] IS NOT NULL, attributes['region'], 'fallback')",
            &sp_missing
        ),
        Some(JsonValue::String("fallback".into())),
        "if(attributes['region'] IS NOT NULL, ...) on missing key must take else branch"
    );
    assert_eq!(
        eval_mv_expr_on_span(
            "if(attributes['region'] = 'eu', 'europe', 'other')",
            &sp_missing
        ),
        Some(JsonValue::String("other".into())),
        "if(attributes['region'] = 'eu', ...) on missing key must take else branch"
    );
    assert_eq!(
        eval_mv_expr_on_span(
            "if(attributes['region'] = 'eu', 'europe', 'other')",
            &sp_present
        ),
        Some(JsonValue::String("europe".into()))
    );

    // 2. Full SQL CREATE MATERIALIZED VIEW with coalesce(attributes['region'], 'none') and if(...).
    db.query(
        "CREATE MATERIALIZED VIEW mv_span_coal ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT coalesce(attributes['region'], 'none') AS r, countState() AS c FROM spans GROUP BY r",
    )
    .expect("create mv_span_coal");
    db.query(
        "CREATE MATERIALIZED VIEW mv_span_if ENGINE = AggregatingMergeTree ORDER BY r AS \
         SELECT if(attributes['region'] = 'eu', 'europe', 'other') AS r, countState() AS c FROM spans GROUP BY r",
    )
    .expect("create mv_span_if");

    sp_missing.span_id = SpanId::new_random();
    db.ingest_spans(vec![sp_missing, sp_present])
        .expect("ingest spans");

    let mv_coal = db
        .query("SELECT r, countMerge(c) AS c FROM mv_span_coal GROUP BY r ORDER BY r ASC")
        .expect("query mv_span_coal");
    let base_coal = db
        .query("SELECT coalesce(attributes['region'], 'none') AS r, count() AS c FROM spans GROUP BY r ORDER BY r ASC")
        .expect("query base_coal");
    assert_eq!(
        mv_coal.rows, base_coal.rows,
        "MV coalesce(attributes['region'], 'none') must match base query"
    );
    assert_eq!(
        mv_coal.rows,
        vec![
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
            vec![JsonValue::String("none".into()), JsonValue::Int(1)],
        ]
    );

    let mv_if = db
        .query("SELECT r, countMerge(c) AS c FROM mv_span_if GROUP BY r ORDER BY r ASC")
        .expect("query mv_span_if");
    assert_eq!(
        mv_if.rows,
        vec![
            vec![JsonValue::String("europe".into()), JsonValue::Int(1)],
            vec![JsonValue::String("other".into()), JsonValue::Int(1)],
        ]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_mv_v1132_old_views_keep_groups_across_upgrade_and_rebuild() {
    let dir = make_temp_dir("old_views_v1132_compat");

    // 1. Create source table and all views by SQL inside apply level 2 (v1.13.2 semantics) and
    //    insert rows 1 and 2.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db at level 2");
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query(
                "CREATE TABLE ev (id Int64, labels Map(String, String), metadata Map(String, String)) \
                 ENGINE = MergeTree ORDER BY id",
            )
            .expect("create ev");
            db.query(
                "CREATE MATERIALIZED VIEW v1 TO t1 AS \
                 SELECT toString(labels['env']) AS env, countState() AS c FROM ev GROUP BY env",
            )
            .expect("create v1");
            db.query(
                "CREATE MATERIALIZED VIEW v2 TO t2 AS \
                 SELECT metadata['env'] AS env, countState() AS c FROM ev GROUP BY env",
            )
            .expect("create v2");
            db.query(
                "CREATE MATERIALIZED VIEW v_alias TO t_alias AS \
                 SELECT toString(e.labels['env']) AS env, countState() AS c FROM ev AS e GROUP BY env",
            )
            .expect("create v_alias");
            db.query(
                "CREATE MATERIALIZED VIEW v_where TO t_where AS \
                 SELECT toString(labels['env']) AS env, countState() AS c FROM ev \
                 WHERE toString(labels['env']) = '' GROUP BY env",
            )
            .expect("create v_where");
            db.query(
                "CREATE MATERIALIZED VIEW v_plain TO t_plain AS \
                 SELECT labels['env'] AS env, countState() AS c FROM ev GROUP BY env",
            )
            .expect("create v_plain");
            db.query(
                "CREATE MATERIALIZED VIEW v_case TO t_case AS \
                 SELECT toString(Labels['env']) AS env, countState() AS c FROM ev GROUP BY env",
            )
            .expect("create v_case");

            db.query(
                r#"INSERT INTO ev VALUES (1, '{}', '{}'), (2, '{"env":"prod"}', '{"env":"prod"}')"#,
            )
            .expect("insert rows 1 and 2");
        }
        for view_name in ["v1", "v2", "v_alias", "v_where", "v_plain"] {
            let def = db
                .mv_catalog()
                .get_mv(view_name)
                .expect("get mv")
                .expect("mv exists");
            assert!(
                def.map_col_defaults.is_none(),
                "{view_name} created at apply level 2 must persist map_col_defaults = None"
            );
        }
        db.flush().expect("flush before reopen");
    }

    // 2. Reopen outside ApplyLevelScope (level 3 / current release) and insert rows 3 and 4.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db at level 3");
    for view_name in ["v1", "v2", "v_alias", "v_where", "v_plain"] {
        let def = db
            .mv_catalog()
            .get_mv(view_name)
            .expect("get mv after reopen")
            .expect("mv exists after reopen");
        assert!(
            def.map_col_defaults.is_none(),
            "{view_name} must still have map_col_defaults = None after reopen"
        );
    }

    db.query(r#"INSERT INTO ev VALUES (3, '{}', '{}'), (4, '{"env":"prod"}', '{"env":"prod"}')"#)
        .expect("insert rows 3 and 4");

    let q_t1 = db
        .query("SELECT env, countMerge(c) AS c FROM t1 GROUP BY env ORDER BY env ASC")
        .expect("query t1");
    assert_eq!(
        q_t1.rows,
        vec![
            vec![JsonValue::String(String::new()), JsonValue::Int(2)],
            vec![JsonValue::String("prod".into()), JsonValue::Int(2)],
        ],
        "old v1 (toString(labels['env'])) must keep '' 2 and prod 2"
    );

    let q_t2 = db
        .query("SELECT env, countMerge(c) AS c FROM t2 GROUP BY env ORDER BY env ASC")
        .expect("query t2");
    assert_eq!(
        q_t2.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(4)]],
        "old v2 (metadata['env']) must keep '' 4"
    );

    let q_alias = db
        .query("SELECT env, countMerge(c) AS c FROM t_alias GROUP BY env ORDER BY env ASC")
        .expect("query t_alias");
    assert_eq!(
        q_alias.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(4)]],
        "old v_alias (toString(e.labels['env'])) must keep '' 4"
    );

    let q_where = db
        .query("SELECT env, countMerge(c) AS c FROM t_where GROUP BY env ORDER BY env ASC")
        .expect("query t_where");
    assert_eq!(
        q_where.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(2)]],
        "old v_where (WHERE toString(labels['env']) = '') must count 2"
    );

    let q_plain = db
        .query("SELECT env, countMerge(c) AS c FROM t_plain GROUP BY env")
        .expect("query t_plain");
    let mut plain_null_cnt = None;
    let mut plain_prod_cnt = None;
    for row in &q_plain.rows {
        match &row[0] {
            JsonValue::Null => plain_null_cnt = row[1].as_i64(),
            JsonValue::String(s) if s == "prod" => plain_prod_cnt = row[1].as_i64(),
            other => {
                panic!(
                    "unexpected group key in t_plain: {other:?} (rows={:?})",
                    q_plain.rows
                )
            }
        }
    }
    assert_eq!(
        q_plain.rows.len(),
        2,
        "old v_plain (labels['env']) must have exactly 2 groups (NULL and prod), got {:?}",
        q_plain.rows
    );
    assert_eq!(plain_null_cnt, Some(2), "old v_plain NULL count must be 2");
    assert_eq!(plain_prod_cnt, Some(2), "old v_plain prod count must be 2");

    let q_case = db
        .query("SELECT env, countMerge(c) AS c FROM t_case GROUP BY env ORDER BY env ASC")
        .expect("query t_case");
    assert_eq!(
        q_case.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(4)]],
        "old v_case (toString(Labels['env'])) must keep exact-case '' 4"
    );

    // 3. Rebuild v2 outside the scope with CREATE OR REPLACE ... POPULATE.
    db.query(
        "CREATE OR REPLACE MATERIALIZED VIEW v2 TO t2 POPULATE AS \
         SELECT metadata['env'] AS env, countState() AS c FROM ev GROUP BY env",
    )
    .expect("rebuild v2 with POPULATE");
    let rebuilt_def = db
        .mv_catalog()
        .get_mv("v2")
        .expect("get rebuilt v2")
        .expect("rebuilt v2 exists");
    assert!(
        rebuilt_def.map_col_defaults.is_some(),
        "rebuilt v2 must record Some(map_col_defaults)"
    );

    let q_t2_rebuilt = db
        .query("SELECT env, countMerge(c) AS c FROM t2 GROUP BY env ORDER BY env ASC")
        .expect("query rebuilt t2");
    let base_t2 = db
        .query("SELECT metadata['env'] AS env, count() AS c FROM ev GROUP BY env ORDER BY env ASC")
        .expect("query base ev metadata");
    assert_eq!(
        q_t2_rebuilt.rows, base_t2.rows,
        "rebuilt t2 must match base query"
    );
    assert_eq!(
        q_t2_rebuilt.rows,
        vec![
            vec![JsonValue::String(String::new()), JsonValue::Int(2)],
            vec![JsonValue::String("prod".into()), JsonValue::Int(2)],
        ],
        "rebuilt t2 must give '' 2 and prod 2"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_mv_new_views_nullable_map_and_json_match_base_across_reopen() {
    let dir = make_temp_dir("new_views_nullable_map_json");

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        db.query(
            "CREATE TABLE ev_null_map (id Int64, labels Map(String, Nullable(String))) \
             ENGINE = MergeTree ORDER BY id",
        )
        .expect("create ev_null_map");
        db.query(
            "CREATE MATERIALIZED VIEW mv_null_map TO t_null_map AS \
             SELECT toString(labels['env']) AS env, countState() AS c FROM ev_null_map GROUP BY env",
        )
        .expect("create mv_null_map");

        db.query("CREATE TABLE ev_json (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
            .expect("create ev_json");
        db.query(
            "CREATE MATERIALIZED VIEW mv_json TO t_json AS \
             SELECT toString(payload['env']) AS env, countState() AS c FROM ev_json GROUP BY env",
        )
        .expect("create mv_json");

        for view_name in ["mv_null_map", "mv_json"] {
            let def = db
                .mv_catalog()
                .get_mv(view_name)
                .expect("get mv")
                .expect("mv exists");
            assert_eq!(
                def.map_col_defaults,
                Some(BTreeMap::new()),
                "new view {view_name} without non-null map defaults must store Some({{}})"
            );
        }

        db.query(r#"INSERT INTO ev_null_map VALUES (1, '{}')"#)
            .expect("insert ev_null_map row 1");
        db.query(r#"INSERT INTO ev_json VALUES (1, '{}')"#)
            .expect("insert ev_json row 1");
        db.flush().expect("flush before reopen");
    }

    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
    for view_name in ["mv_null_map", "mv_json"] {
        let def = db
            .mv_catalog()
            .get_mv(view_name)
            .expect("get mv after reopen")
            .expect("mv exists after reopen");
        assert_eq!(
            def.map_col_defaults,
            Some(BTreeMap::new()),
            "new view {view_name} must preserve Some({{}}) across reopen"
        );
    }

    db.query(r#"INSERT INTO ev_null_map VALUES (2, '{}')"#)
        .expect("insert ev_null_map row 2");
    db.query(r#"INSERT INTO ev_json VALUES (2, '{}')"#)
        .expect("insert ev_json row 2");

    let mv_null_map = db
        .query("SELECT env, countMerge(c) AS c FROM t_null_map GROUP BY env")
        .expect("query t_null_map");
    let base_null_map = db
        .query("SELECT toString(labels['env']) AS env, count() AS c FROM ev_null_map GROUP BY env")
        .expect("query base ev_null_map");
    assert_eq!(
        mv_null_map.rows, base_null_map.rows,
        "Map(String, Nullable(String)) MV must match base query"
    );
    assert_eq!(
        mv_null_map.rows,
        vec![vec![JsonValue::Null, JsonValue::Int(2)]],
        "Map(String, Nullable(String)) MV must give NULL 2"
    );

    let mv_json = db
        .query("SELECT env, countMerge(c) AS c FROM t_json GROUP BY env")
        .expect("query t_json");
    let base_json = db
        .query("SELECT toString(payload['env']) AS env, count() AS c FROM ev_json GROUP BY env")
        .expect("query base ev_json");
    assert_eq!(
        mv_json.rows, base_json.rows,
        "JSON column MV must match base query"
    );
    assert_eq!(
        mv_json.rows,
        vec![vec![JsonValue::Null, JsonValue::Int(2)]],
        "JSON column MV must give NULL 2"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mv_def_json_roundtrip_distinguishes_none_empty_and_filled_map_col_defaults() {
    let base = || {
        MaterializedViewDef::new(
            "mv_json_rt",
            MvSourceTable::Custom("ev".into()),
            Some("mv_json_rt_t".into()),
            vec![MvGroupKey::Expr {
                expr: "arrayElement(labels, 'env')".into(),
                alias: "env".into(),
            }],
            None,
            vec![MvAggregateSpec {
                alias: "c".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        )
    };

    // 1. None (v1.13.2 / apply level 1-2 view): field omitted on serialize, None on deserialize.
    let def_none = base();
    assert!(def_none.map_col_defaults.is_none());
    let json_none = def_none.to_json();
    assert!(
        json_none.get("map_col_defaults").is_none(),
        "None map_col_defaults must omit the JSON field"
    );
    let rt_none = MaterializedViewDef::from_json(&json_none).expect("from_json none");
    assert_eq!(rt_none.map_col_defaults, None);

    // 2. Some(empty) (level 3+ view with no non-null Map defaults): empty object preserved.
    let def_empty = base().with_map_col_defaults(BTreeMap::new());
    assert_eq!(def_empty.map_col_defaults, Some(BTreeMap::new()));
    let json_empty = def_empty.to_json();
    assert_eq!(
        json_empty.get("map_col_defaults"),
        Some(&JsonValue::Object(BTreeMap::new())),
        "Some(empty) map_col_defaults must write an empty JSON object"
    );
    let rt_empty = MaterializedViewDef::from_json(&json_empty).expect("from_json empty");
    assert_eq!(rt_empty.map_col_defaults, Some(BTreeMap::new()));

    // 3. Some(filled): populated entries preserved with lowercased column keys.
    let mut filled = BTreeMap::new();
    filled.insert("Metadata".to_string(), JsonValue::String(String::new()));
    filled.insert("counts".to_string(), JsonValue::Int(0));
    let def_filled = base().with_map_col_defaults(filled);
    let json_filled = def_filled.to_json();
    let rt_filled = MaterializedViewDef::from_json(&json_filled).expect("from_json filled");
    let mut expected = BTreeMap::new();
    expected.insert("metadata".to_string(), JsonValue::String(String::new()));
    expected.insert("counts".to_string(), JsonValue::Int(0));
    assert_eq!(rt_filled.map_col_defaults, Some(expected));
}
