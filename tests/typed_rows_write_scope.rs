//! Positive and negative tests of typed-row write-scope conversion and validation.
use std::fs;
use trajectdb::{
    codec::json::JsonValue, model::ids::SpanId, security::RlsPolicy,
    storage::custom_tables::CustomRow, DbConfig, TrajectDb,
};

fn with_table(ty: &str, extras: bool, allowed: &[&str], run: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("typed_rows_{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(&format!(
        "CREATE TABLE readings (id UInt64, Sample_Value {ty}) ENGINE = MergeTree ORDER BY id SETTINGS allow_extra_columns = {}",
        u8::from(extras)
    ))
    .unwrap();
    db.query("CREATE ROLE producer WRITE").unwrap();
    db.query("GRANT ALL ON readings TO producer").unwrap();
    for (i, value) in allowed.iter().enumerate() {
        db.create_policy(RlsPolicy {
            policy_name: format!("sample_{i}"),
            table_name: "readings".into(),
            role_name: "producer".into(),
            filter_column: "Sample_Value".into(),
            filter_value: (*value).into(),
            created_ns: 0,
        })
        .unwrap();
    }
    run(&db);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

fn row(id: i64, name: &str, value: JsonValue) -> CustomRow {
    [("id".into(), JsonValue::Int(id)), (name.into(), value)].into()
}

#[test]
fn resolve_mixed_case_before_converting_a_declared_column() {
    with_table("UInt64", false, &["7", "8"], |db| {
        let mut rows = [
            row(1, "SAMPLE_VALUE", JsonValue::String("007".into())),
            row(2, "Sample_value", JsonValue::Float(8.0)),
        ];
        db.validate_custom_row_write_scope("readings", &mut rows, Some("producer"))
            .unwrap();
        assert_eq!(rows[0]["Sample_Value"], JsonValue::Int(7));
        assert_eq!(rows[1]["Sample_Value"], JsonValue::Int(8));
        db.insert_custom_rows_as_role("readings", rows.to_vec(), Some("producer"))
            .unwrap();
        let stored = db.custom_tables().scan_rows("readings", false).unwrap();
        assert_eq!(
            stored,
            vec![
                row(1, "Sample_Value", JsonValue::Int(7)),
                row(2, "Sample_Value", JsonValue::Int(8))
            ]
        );
    });
}

#[test]
fn declared_spelling_wins_and_retained_fields_keep_their_type() {
    with_table("UInt64", true, &["7", "8"], |db| {
        let mut rows = [
            row(1, "SAMPLE_VALUE", JsonValue::String("7".into())),
            row(2, "Sample_Value", JsonValue::Int(8)),
        ];
        rows[0].insert("Sample_Value".into(), JsonValue::Null);
        rows[1].insert("SAMPLE_VALUE".into(), JsonValue::String("7".into()));
        db.validate_custom_row_write_scope("readings", &mut rows, Some("producer"))
            .unwrap();
        assert_eq!(rows[0]["Sample_Value"], JsonValue::Int(7));
        assert_eq!(rows[1]["Sample_Value"], JsonValue::Int(8));
        db.insert_custom_rows_as_role("readings", rows.to_vec(), Some("producer"))
            .unwrap();
        let stored = db.custom_tables().scan_rows("readings", false).unwrap();
        assert_eq!(stored, rows);
        for row in stored {
            assert_eq!(row["SAMPLE_VALUE"], JsonValue::String("7".into()));
        }
    });
}

#[test]
fn precise_float_cells_use_the_same_form_as_select() {
    with_table("Float64", false, &["7.00001"], |db| {
        let rows = vec![
            row(1, "Sample_Value", JsonValue::Float(7.00001)),
            row(2, "Sample_Value", JsonValue::String("7.00001".into())),
            row(3, "Sample_Value", JsonValue::Null),
        ];
        db.insert_custom_rows_as_role("readings", rows, Some("producer"))
            .unwrap();
        let stored = db
            .query_as_role(
                "SELECT Sample_Value FROM readings ORDER BY id",
                Some("producer"),
            )
            .unwrap();
        assert_eq!(stored.rows, vec![vec![JsonValue::Float(7.00001)]; 3]);
    });
}

#[test]
fn multi_value_fields_must_be_present_and_consistent_with_the_declared_type() {
    with_table("UInt64", true, &["7", "8"], |db| {
        for raw in [JsonValue::Null, JsonValue::Int(7)] {
            let mut invalid = row(9, "Sample_Value", raw);
            invalid.insert("Sample_value".into(), JsonValue::String("9".into()));
            let mut incoming = [row(8, "Sample_Value", JsonValue::String("7".into())), invalid];
            let original = incoming.clone();
            assert!(matches!(
                db.validate_custom_row_write_scope("readings", &mut incoming, Some("producer")),
                Err(trajectdb::DbError::PermissionDenied(_))
            ));
            assert_eq!(incoming, original);
        }
        let mut missing = [row(10, "Sample_Value", JsonValue::Null)];
        assert!(matches!(
            db.validate_custom_row_write_scope("readings", &mut missing, Some("producer")),
            Err(trajectdb::DbError::PermissionDenied(message)) if message.contains("missing required")
        ));
        let mut ok = [row(11, "Sample_Value", JsonValue::Null)];
        ok[0].insert("Sample_value".into(), JsonValue::String("8".into()));
        db.validate_custom_row_write_scope("readings", &mut ok, Some("producer"))
            .unwrap();
        assert_eq!(ok[0]["Sample_Value"], JsonValue::Int(8));
        assert_eq!(ok[0]["Sample_value"], JsonValue::String("8".into()));
    });
}
