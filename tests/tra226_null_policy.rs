//! TRA-226: an RLS policy value of NULL (any case) must never match a span
//! whose attribute is missing, JSON null, or literal `"null"`, on any read path
//! (fast path, vectorized aggregation, entity rollup, row path, or linked tables).
//! It also checks ordering for a restricted role: the RLS filter runs before the
//! user predicate, so a hidden row whose value cannot be compared never errors
//! (span scan, custom and user table DML, and a registered lake table).

use std::collections::BTreeMap;
use std::path::PathBuf;
use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::external_lake::{ExternalAccessPolicy, ExternalTableFormat};
use trajectdb::{DbConfig, EvalScore, ScoreSource, Span, SpanId, TraceId, TrajectDb};

struct Temp(PathBuf);
impl Temp {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tra226-null-{tag}-{}",
            SpanId::new_random().to_hex()
        )))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn span(n: u8, project: Option<JsonValue>) -> Span {
    let start_ns = 1_700_000_000_000_000_000 + u64::from(n);
    let mut s = Span {
        trace_id: TraceId([n; 16]),
        span_id: SpanId([n; 8]),
        start_ns,
        end_ns: start_ns + 1,
        name: format!("span-{n}"),
        user_id: format!("user-{n}"),
        ..Default::default()
    };
    if let Some(v) = project {
        s.attributes.insert("project_id".into(), v);
    }
    s
}

fn score(n: u8) -> EvalScore {
    EvalScore {
        score_id: format!("score-{n}"),
        trace_id: TraceId([n; 16]),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.5),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: u64::from(n),
        version_ns: u64::from(n),
    }
}

fn count(db: &TrajectDb, sql: &str, role: Option<&str>) -> JsonValue {
    db.query_as_role(sql, role).unwrap().rows[0][0].clone()
}

#[test]
fn null_policy_value_never_matches_missing_or_null_attributes() {
    for literal in ["NULL", "null", "Null"] {
        let dir = Temp::new(literal);
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE ROLE nullrole").unwrap();
        db.query("GRANT SELECT ON spans TO nullrole").unwrap();
        db.query("GRANT SELECT ON scores TO nullrole").unwrap();
        db.query("GRANT SELECT ON users TO nullrole").unwrap();
        db.query(&format!(
            "CREATE POLICY null_pol ON spans FOR nullrole USING (project_id = '{literal}')"
        ))
        .unwrap();

        // Missing attribute, JSON null, literal "null" text, and a real value.
        db.ingest_spans(vec![
            span(1, None),
            span(2, Some(JsonValue::Null)),
            span(3, Some(JsonValue::String("null".into()))),
            span(4, Some(JsonValue::String("alpha".into()))),
        ])
        .unwrap();
        for n in 1..=4 {
            db.put_score(score(n)).unwrap();
        }

        let check = |db: &TrajectDb, stage: &str| {
            assert_eq!(
                count(db, "SELECT count() FROM spans", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: count() over spans"
            );
            assert!(
                db.query_as_role("SELECT * FROM spans", Some("nullrole"))
                    .unwrap()
                    .rows
                    .is_empty(),
                "{literal} {stage}: SELECT * over spans"
            );
            assert_eq!(
                count(db, "SELECT count() FROM users", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: vectorized users rollup"
            );
            assert_eq!(
                count(db, "SELECT count() FROM scores", Some("nullrole")),
                JsonValue::Int(0),
                "{literal} {stage}: linked scores"
            );
            // Positive control: unscoped reader sees all 4 spans.
            assert_eq!(count(db, "SELECT count() FROM spans", None), JsonValue::Int(4));
        };
        check(&db, "memtable");
        db.flush().unwrap();
        check(&db, "after flush");
    }
}

#[test]
fn hidden_non_numeric_value_does_not_error_for_restricted_role() {
    let dir = Temp::new("ordering");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE ROLE scoped").unwrap();
    db.query("GRANT SELECT ON spans TO scoped").unwrap();
    db.query("CREATE POLICY scoped_pol ON spans FOR scoped USING (project_id = 'alpha')")
        .unwrap();

    let mut a = span(1, Some(JsonValue::String("alpha".into())));
    a.model = "7".into();
    let mut b = span(2, Some(JsonValue::String("beta".into())));
    b.model = "gpt-4o".into();
    db.ingest_spans(vec![a, b]).unwrap();

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            count(db, "SELECT count() FROM spans WHERE model > 5", Some("scoped")),
            JsonValue::Int(1),
            "{stage}: restricted count() must skip the hidden non-numeric row"
        );
        assert_eq!(
            db.query_as_role("SELECT name FROM spans WHERE model > 5", Some("scoped"))
                .unwrap()
                .rows
                .len(),
            1,
            "{stage}: restricted SELECT must skip the hidden non-numeric row"
        );
        // Control: the same predicate errors when the non-numeric row is visible.
        let err = db
            .query_as_role("SELECT count() FROM spans WHERE model > 5", None)
            .expect_err("visible non-numeric model compared to a number must error");
        assert!(
            err.to_string().contains("22P02"),
            "{stage}: expected 22P02, got {err}"
        );
    };
    check(&db, "memtable");
    db.flush().unwrap();
    check(&db, "after flush");
}

fn text(v: &str) -> JsonValue {
    JsonValue::String(v.into())
}

fn restricted_role(name: &str, can_write: bool, tables: &[&str]) -> RoleDef {
    RoleDef {
        role_name: name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: tables.iter().map(|t| (*t).to_string()).collect(),
        api_key: None,
        created_ns: now_unix_nanos(),
    }
}

fn first_column(db: &TrajectDb, sql: &str) -> Vec<JsonValue> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows
        .into_iter()
        .map(|row| row[0].clone())
        .collect()
}

fn affected_as(db: &TrajectDb, sql: &str, role: &str) -> JsonValue {
    db.query_as_role(sql, Some(role))
        .unwrap_or_else(|e| panic!("{sql} as {role}: {e}"))
        .rows[0][1]
        .clone()
}

#[test]
fn hidden_non_numeric_value_does_not_error_for_restricted_custom_and_user_table_dml() {
    let dir = Temp::new("dml");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_role(restricted_role("dml_scoped", true, &["*"]))
        .unwrap();
    // UPDATE and DELETE on a custom table require the caller to own it.
    db.query_as_role(
        "CREATE TABLE custom_labels (id String, tenant String, label String, note String) \
         ENGINE = MergeTree ORDER BY id",
        Some("dml_scoped"),
    )
    .unwrap();
    db.query("CREATE TABLE user_labels (id TEXT, tenant TEXT, label TEXT, note TEXT)")
        .unwrap();

    for (table, deleted_above_two) in [("custom_labels", 1), ("user_labels", 2)] {
        db.query(&format!(
            "INSERT INTO {table} VALUES ('a1', 'acme', '7', 'n'), ('a2', 'acme', '3', 'n'), \
             ('b1', 'beta', 'abc', 'n')"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE POLICY {table}_pol ON {table} FOR dml_scoped USING (tenant = 'acme')"
        ))
        .unwrap();

        // b1 is hidden from the role and its label cannot be compared with a number.
        assert_eq!(
            affected_as(
                &db,
                &format!("UPDATE {table} SET note = 'hit' WHERE label > 5"),
                "dml_scoped"
            ),
            JsonValue::Int(1),
            "{table}: restricted UPDATE"
        );
        assert_eq!(
            first_column(&db, &format!("SELECT id FROM {table} WHERE note = 'hit'")),
            [text("a1")],
            "{table}"
        );
        if table == "custom_labels" {
            assert_eq!(
                affected_as(
                    &db,
                    &format!("ALTER TABLE {table} DELETE WHERE label > 5"),
                    "dml_scoped"
                ),
                JsonValue::Int(1),
                "{table}: restricted ALTER TABLE DELETE"
            );
            assert_eq!(
                first_column(&db, &format!("SELECT id FROM {table} ORDER BY id")),
                [text("a2"), text("b1")],
                "{table}"
            );
        }
        assert_eq!(
            affected_as(
                &db,
                &format!("DELETE FROM {table} WHERE label > 2"),
                "dml_scoped"
            ),
            JsonValue::Int(deleted_above_two),
            "{table}: restricted DELETE"
        );
        assert_eq!(
            first_column(&db, &format!("SELECT id FROM {table} ORDER BY id")),
            [text("b1")],
            "{table}: the hidden row must survive"
        );

        // Control: the same predicate errors when the non-numeric row is visible.
        let err = db
            .query(&format!("DELETE FROM {table} WHERE label > 5"))
            .expect_err("visible non-numeric label compared to a number must error");
        assert!(
            err.to_string().contains("22P02"),
            "{table}: expected 22P02, got {err}"
        );
    }
}

#[test]
fn hidden_non_numeric_lake_value_does_not_error_for_restricted_role() {
    let dir = Temp::new("lake");
    let lake_root = dir.0.join("lake");
    let db_dir = dir.0.join("db");
    std::fs::create_dir_all(&lake_root).unwrap();
    std::fs::create_dir_all(&db_dir).unwrap();
    let pq_path = lake_root.join("labels.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["tenant_id".to_string(), "label".to_string()],
        &[
            vec![text("acme"), text("7")],
            vec![text("beta"), text("abc")],
        ],
    )
    .unwrap();

    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    db.register_external_lake_table(
        "acme",
        "lake_labels",
        ExternalTableFormat::Parquet,
        &format!("file://{}", pq_path.display()),
        false,
        BTreeMap::new(),
    )
    .unwrap();
    db.create_role(restricted_role("lake_scoped", false, &["lake_labels"]))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "lake_pol".into(),
        table_name: "lake_labels".into(),
        role_name: "lake_scoped".into(),
        filter_column: "tenant_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // The policy column is selected so the loaded rows carry it for the RLS filter.
    let sql = "SELECT tenant_id, label FROM lake_labels WHERE label > 5";
    let res = db
        .query_as_role(sql, Some("lake_scoped"))
        .unwrap_or_else(|e| panic!("restricted lake query must skip the hidden row: {e}"));
    assert_eq!(res.rows, vec![vec![text("acme"), text("7")]]);

    // Control: an unrestricted caller sees the non-numeric row, and the same predicate errors.
    let err = db
        .query(sql)
        .expect_err("visible non-numeric label compared to a number must error");
    assert!(
        err.to_string().contains("22P02"),
        "expected 22P02, got {err}"
    );
}
