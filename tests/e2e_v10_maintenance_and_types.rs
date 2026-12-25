//! End-to-end tests for v1.0 Complete ClickHouse Data Types, Table Engines,
//! DDL Metadata & Maintenance Primitives (`CHECK TABLE`, `system.parts`,
//! `SHOW CREATE TABLE`), and the Built-In SQL Schema Migration Store.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomIndexDef, CustomProjectionDef, CustomRow,
    CustomScanPredicate, CustomTableEngine, CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::migrations::{
    MigrationRecord, MigrationStore, blake3_hex, discover_migrations, split_sql_statements,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_v10_maint_{prefix}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn test_all_clickhouse_data_types_parse_roundtrip_coerce_and_disk_persistence() {
    let dir = temp_test_dir("all_types");

    // 1. Exact parse -> to_ch_type_str round-trips across all 28+ ClickHouse data types
    let roundtrip_cases = [
        ("Int8", CustomColType::Int8),
        ("Int16", CustomColType::Int16),
        ("Int32", CustomColType::Int32),
        ("Int64", CustomColType::Int64),
        ("Int128", CustomColType::Int128),
        ("UInt8", CustomColType::UInt8),
        ("UInt16", CustomColType::UInt16),
        ("UInt32", CustomColType::UInt32),
        ("UInt64", CustomColType::UInt64),
        ("UInt128", CustomColType::UInt128),
        ("Float32", CustomColType::Float32),
        ("Float64", CustomColType::Float64),
        (
            "Decimal(18, 6)",
            CustomColType::Decimal {
                precision: 18,
                scale: 6,
            },
        ),
        ("Bool", CustomColType::Bool),
        ("String", CustomColType::String),
        ("FixedString(16)", CustomColType::FixedString(16)),
        ("UUID", CustomColType::Uuid),
        ("Date", CustomColType::Date),
        ("Date32", CustomColType::Date32),
        ("DateTime", CustomColType::DateTime(None)),
        ("DateTime('UTC')", CustomColType::DateTime(Some("UTC".into()))),
        ("DateTime64(3)", CustomColType::DateTime64(3)),
        (
            "DateTime64(6, 'UTC')",
            CustomColType::DateTime64Tz(6, "UTC".into()),
        ),
        ("IPv4", CustomColType::IPv4),
        ("IPv6", CustomColType::IPv6),
        (
            "Enum8('a' = 1, 'b' = -2)",
            CustomColType::Enum8(vec![("a".into(), 1), ("b".into(), -2)]),
        ),
        (
            "Enum16('ok' = 1, 'err' = 500)",
            CustomColType::Enum16(vec![("ok".into(), 1), ("err".into(), 500)]),
        ),
        (
            "LowCardinality(String)",
            CustomColType::LowCardinality(Box::new(CustomColType::String)),
        ),
        (
            "Nullable(UUID)",
            CustomColType::Nullable(Box::new(CustomColType::Uuid)),
        ),
        (
            "Array(Int32)",
            CustomColType::Array(Box::new(CustomColType::Int32)),
        ),
        (
            "Map(LowCardinality(String), Float64)",
            CustomColType::Map(
                Box::new(CustomColType::LowCardinality(Box::new(
                    CustomColType::String,
                ))),
                Box::new(CustomColType::Float64),
            ),
        ),
        (
            "Tuple(Int64, String, Float32)",
            CustomColType::Tuple(vec![
                CustomColType::Int64,
                CustomColType::String,
                CustomColType::Float32,
            ]),
        ),
        ("JSON", CustomColType::Json),
        ("Dynamic", CustomColType::Dynamic),
        (
            "Variant(String, Int64, Float64)",
            CustomColType::Variant(vec![
                CustomColType::String,
                CustomColType::Int64,
                CustomColType::Float64,
            ]),
        ),
        (
            "AggregateFunction(quantilesTDigest(0.5, 0.95), Int32)",
            CustomColType::AggregateFunction("quantilesTDigest(0.5, 0.95), Int32".into()),
        ),
        (
            "SimpleAggregateFunction(max, DateTime64(6))",
            CustomColType::SimpleAggregateFunction("max, DateTime64(6)".into()),
        ),
        ("Vector(1536)", CustomColType::Vector(1536)),
    ];

    for (ddl, expected) in &roundtrip_cases {
        let parsed = CustomColType::parse_ch_type(ddl)
            .unwrap_or_else(|e| panic!("failed to parse '{ddl}': {e}"));
        assert_eq!(&parsed, expected, "AST mismatch for '{ddl}'");
        assert_eq!(&parsed.to_ch_type_str(), ddl, "DDL roundtrip mismatch for '{ddl}'");
    }

    // Decimal shorthand aliases & named tuples & Object('json')
    assert_eq!(
        CustomColType::parse_ch_type("Decimal32(4)").unwrap(),
        CustomColType::Decimal {
            precision: 9,
            scale: 4
        }
    );
    assert_eq!(
        CustomColType::parse_ch_type("Decimal64(2)").unwrap(),
        CustomColType::Decimal {
            precision: 18,
            scale: 2
        }
    );
    assert_eq!(
        CustomColType::parse_ch_type("Decimal128(12)").unwrap(),
        CustomColType::Decimal {
            precision: 38,
            scale: 12
        }
    );
    assert_eq!(
        CustomColType::parse_ch_type("Tuple(user_id UInt64, tag String)").unwrap(),
        CustomColType::Tuple(vec![CustomColType::UInt64, CustomColType::String])
    );
    assert_eq!(
        CustomColType::parse_ch_type("Object('json')").unwrap(),
        CustomColType::Json
    );
    assert_eq!(
        CustomColType::datetime64(6, Some("UTC".into())),
        CustomColType::DateTime64Tz(6, "UTC".into())
    );
    assert_eq!(
        CustomColType::datetime64(3, None),
        CustomColType::DateTime64(3)
    );

    // Invalid types rejected cleanly
    for bad in [
        "",
        "FixedString(0)",
        "FixedString(99999)",
        "Decimal(0, 0)",
        "Decimal(40, 2)",
        "Decimal(5, 8)",
        "DateTime64(10)",
        "Enum8('overflow' = 200)",
        "Enum8()",
        "Tuple()",
        "Variant()",
        "Vector(0)",
        "Vector(100000)",
        "NotARealType",
    ] {
        assert!(
            CustomColType::parse_ch_type(bad).is_err(),
            "expected invalid type '{bad}' to be rejected"
        );
    }

    // 2. Value coercion across types
    assert_eq!(
        CustomColType::Int8.coerce_value(&JsonValue::Int(500)),
        JsonValue::Int(127)
    );
    assert_eq!(
        CustomColType::UInt8.coerce_value(&JsonValue::Int(-5)),
        JsonValue::Int(0)
    );
    assert_eq!(
        CustomColType::Int128.coerce_value(&JsonValue::String(
            "170141183460469231731687303715884105727".into()
        )),
        JsonValue::String("170141183460469231731687303715884105727".into())
    );
    assert_eq!(
        CustomColType::UInt128.coerce_value(&JsonValue::String(
            "340282366920938463463374607431768211455".into()
        )),
        JsonValue::String("340282366920938463463374607431768211455".into())
    );
    assert_eq!(
        CustomColType::Decimal {
            precision: 18,
            scale: 2
        }
        .coerce_value(&JsonValue::String("12.3456".into())),
        JsonValue::Float(12.35)
    );
    assert_eq!(
        CustomColType::FixedString(4).coerce_value(&JsonValue::String("abcdef".into())),
        JsonValue::String("abcd".into())
    );
    assert_eq!(
        CustomColType::IPv4.coerce_value(&JsonValue::String(" 10.0.0.1 ".into())),
        JsonValue::String("10.0.0.1".into())
    );
    assert_eq!(
        CustomColType::IPv6.coerce_value(&JsonValue::String("2001:0db8::0001".into())),
        JsonValue::String("2001:db8::1".into())
    );
    let e8 = CustomColType::Enum8(vec![("alpha".into(), 1), ("beta".into(), 2)]);
    assert_eq!(e8.coerce_value(&JsonValue::Int(2)), JsonValue::String("beta".into()));
    let e16 = CustomColType::Enum16(vec![("ok".into(), 200), ("err".into(), 500)]);
    assert_eq!(
        e16.coerce_value(&JsonValue::Int(500)),
        JsonValue::String("err".into())
    );
    assert_eq!(
        CustomColType::Vector(3).coerce_value(&JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::Float(0.5),
            JsonValue::String("2.25".into())
        ])),
        JsonValue::Array(vec![
            JsonValue::Float(1.0),
            JsonValue::Float(0.5),
            JsonValue::Float(2.25)
        ])
    );
    // JSON text for Array, Tuple and Map columns decodes like the parsed value.
    for (ty, text) in [
        (CustomColType::Array(Box::new(CustomColType::Int32)), "[1,2]"),
        (
            CustomColType::Tuple(vec![CustomColType::Int64, CustomColType::String]),
            r#"[7,"x"]"#,
        ),
        (
            CustomColType::Map(
                Box::new(CustomColType::String),
                Box::new(CustomColType::Float64),
            ),
            r#"{"a":1}"#,
        ),
    ] {
        let decoded = ty.coerce_value(&JsonValue::String(text.into()));
        let parsed = trajectdb::codec::json::parse(text).expect("valid JSON");
        assert_eq!(decoded, ty.coerce_value(&parsed), "{text}");
        assert!(
            matches!(decoded, JsonValue::Array(_) | JsonValue::Object(_)),
            "{text} stayed a string"
        );
        assert_eq!(
            ty.undecodable_container_text(&JsonValue::String(text.into())),
            None,
            "{text} is decodable JSON text"
        );
        // Text that `coerce_value` would keep as a plain string is reported, so inserts and
        // updates can reject it.
        for bad in ["abc", "[1,2", "['a','b']", "", "(7, 'x')"] {
            assert!(
                ty.undecodable_container_text(&JsonValue::String(bad.into()))
                    .is_some(),
                "{ty:?} must report undecodable text {bad:?}"
            );
            assert!(
                matches!(
                    ty.coerce_value(&JsonValue::String(bad.into())),
                    JsonValue::String(_)
                ),
                "{bad:?} is the text that would otherwise be stored as a string"
            );
        }
    }

    // 3. Full disk `.ctseg` write + restart reload with all exotic types
    {
        let store = CustomTableStore::open(&dir).expect("open store");
        let schema = CustomTableSchema::new(
            "all_types_tbl",
            vec![
                CustomColDef::new("i8", CustomColType::Int8),
                CustomColDef::new("i16", CustomColType::Int16),
                CustomColDef::new("i32", CustomColType::Int32),
                CustomColDef::new("i64", CustomColType::Int64),
                CustomColDef::new("i128", CustomColType::Int128),
                CustomColDef::new("u8", CustomColType::UInt8),
                CustomColDef::new("u16", CustomColType::UInt16),
                CustomColDef::new("u32", CustomColType::UInt32),
                CustomColDef::new("u64", CustomColType::UInt64),
                CustomColDef::new("u128", CustomColType::UInt128),
                CustomColDef::new("f32", CustomColType::Float32),
                CustomColDef::new("f64", CustomColType::Float64),
                CustomColDef::new(
                    "price",
                    CustomColType::Decimal {
                        precision: 18,
                        scale: 6,
                    },
                ),
                CustomColDef::new("flag", CustomColType::Bool),
                CustomColDef::new("fixed", CustomColType::FixedString(16)),
                CustomColDef::new("dt_utc", CustomColType::DateTime64Tz(6, "UTC".into())),
                CustomColDef::new("ip4", CustomColType::IPv4),
                CustomColDef::new("ip6", CustomColType::IPv6),
                CustomColDef::new(
                    "status",
                    CustomColType::Enum8(vec![("ok".into(), 1), ("err".into(), 2)]),
                ),
                CustomColDef::new(
                    "pair",
                    CustomColType::Tuple(vec![CustomColType::Int64, CustomColType::String]),
                ),
                CustomColDef::new(
                    "var_col",
                    CustomColType::Variant(vec![CustomColType::String, CustomColType::Int64]),
                ),
                CustomColDef::new("emb", CustomColType::Vector(4)),
            ],
            CustomTableEngine::MergeTree,
            vec!["i64".into()],
        );
        store.create_table(schema, false).expect("create all_types_tbl");

        let mut row = CustomRow::new();
        row.insert("i8".into(), JsonValue::Int(-120));
        row.insert("i16".into(), JsonValue::Int(30_000));
        row.insert("i32".into(), JsonValue::Int(1_000_000));
        row.insert("i64".into(), JsonValue::Int(42));
        row.insert(
            "i128".into(),
            JsonValue::String("99999999999999999999999999".into()),
        );
        row.insert("u8".into(), JsonValue::Int(250));
        row.insert("u16".into(), JsonValue::Int(65_000));
        row.insert("u32".into(), JsonValue::Int(4_000_000_000));
        row.insert("u64".into(), JsonValue::Int(99));
        row.insert(
            "u128".into(),
            JsonValue::String("340282366920938463463374607431768211455".into()),
        );
        row.insert("f32".into(), JsonValue::Float(1.5));
        row.insert("f64".into(), JsonValue::Float(std::f64::consts::PI));
        row.insert("price".into(), JsonValue::Float(19.995));
        row.insert("flag".into(), JsonValue::Bool(true));
        row.insert("fixed".into(), JsonValue::String("0123456789abcdef".into()));
        row.insert("dt_utc".into(), JsonValue::Int(1_700_000_000_000_000));
        row.insert("ip4".into(), JsonValue::String("192.168.1.42".into()));
        row.insert("ip6".into(), JsonValue::String("2001:0db8::0001".into()));
        row.insert("status".into(), JsonValue::Int(1));
        row.insert(
            "pair".into(),
            JsonValue::Array(vec![JsonValue::Int(7), JsonValue::String("seven".into())]),
        );
        row.insert("var_col".into(), JsonValue::String("hello".into()));
        row.insert(
            "emb".into(),
            JsonValue::Array(vec![
                JsonValue::Float(0.1),
                JsonValue::Float(0.2),
                JsonValue::Float(0.3),
                JsonValue::Float(0.4),
            ]),
        );

        store.insert_rows("all_types_tbl", vec![row]).unwrap();
        store.flush_table("all_types_tbl").unwrap();
    }

    // Reopen from disk and verify schema + values intact
    let store2 = CustomTableStore::open(&dir).expect("reopen store");
    let desc = store2.describe_table("all_types_tbl").unwrap();
    assert_eq!(desc.columns.len(), 22);
    assert_eq!(
        desc.columns
            .iter()
            .find(|c| c.name == "dt_utc")
            .unwrap()
            .col_type,
        CustomColType::DateTime64Tz(6, "UTC".into())
    );
    assert_eq!(
        desc.columns
            .iter()
            .find(|c| c.name == "emb")
            .unwrap()
            .col_type,
        CustomColType::Vector(4)
    );
    let rows = store2.scan_rows("all_types_tbl", true).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("status"), Some(&JsonValue::String("ok".into())));
    assert_eq!(rows[0].get("ip6"), Some(&JsonValue::String("2001:db8::1".into())));
    assert_eq!(
        rows[0].get("u128"),
        Some(&JsonValue::String(
            "340282366920938463463374607431768211455".into()
        ))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_summing_collapsing_and_versioned_collapsing_engines() {
    let dir = temp_test_dir("engines");

    {
        let store = CustomTableStore::open(&dir).unwrap();

        // 1. SummingMergeTree
        let sum_schema = CustomTableSchema::new(
            "token_rollup",
            vec![
                CustomColDef::new("project", CustomColType::String),
                CustomColDef::new("tokens", CustomColType::Int64),
                CustomColDef::new("cost", CustomColType::Float64),
            ],
            CustomTableEngine::SummingMergeTree {
                cols: vec!["tokens".into(), "cost".into()],
            },
            vec!["project".into()],
        );
        store.create_table(sum_schema, false).unwrap();

        let mk_sum = |proj: &str, tok: i64, cost: f64| {
            let mut r = CustomRow::new();
            r.insert("project".into(), JsonValue::String(proj.into()));
            r.insert("tokens".into(), JsonValue::Int(tok));
            r.insert("cost".into(), JsonValue::Float(cost));
            r
        };
        store
            .insert_rows(
                "token_rollup",
                vec![
                    mk_sum("p1", 100, 0.25),
                    mk_sum("p1", 250, 0.75),
                    mk_sum("p_zero", 50, 0.0),
                    mk_sum("p_zero", -50, 0.0),
                ],
            )
            .unwrap();
        store.flush_table("token_rollup").unwrap();

        let final_rows = store.scan_rows("token_rollup", true).unwrap();
        assert_eq!(final_rows.len(), 1, "zero-sum group must be dropped on FINAL");
        assert_eq!(final_rows[0].get("project"), Some(&JsonValue::String("p1".into())));
        assert_eq!(final_rows[0].get("tokens"), Some(&JsonValue::Int(350)));
        assert_eq!(final_rows[0].get("cost"), Some(&JsonValue::Float(1.0)));

        let report = store.compact_table("token_rollup").unwrap();
        assert_eq!(report.rows_before, 4);
        assert_eq!(report.rows_after, 1);

        // 2. CollapsingMergeTree
        let col_schema = CustomTableSchema::new(
            "session_state",
            vec![
                CustomColDef::new("session_id", CustomColType::String),
                CustomColDef::new("turns", CustomColType::Int32),
                CustomColDef::new("sign", CustomColType::Int8),
            ],
            CustomTableEngine::CollapsingMergeTree {
                sign_col: "sign".into(),
            },
            vec!["session_id".into()],
        );
        store.create_table(col_schema, false).unwrap();

        let mk_col = |sid: &str, turns: i64, sign: i64| {
            let mut r = CustomRow::new();
            r.insert("session_id".into(), JsonValue::String(sid.into()));
            r.insert("turns".into(), JsonValue::Int(turns));
            r.insert("sign".into(), JsonValue::Int(sign));
            r
        };
        store
            .insert_rows(
                "session_state",
                vec![
                    mk_col("s1", 3, 1),
                    mk_col("s1", 3, -1), // cancels s1 completely
                    mk_col("s2", 1, 1),
                    mk_col("s2", 1, -1),
                    mk_col("s2", 5, 1), // updated live state
                ],
            )
            .unwrap();
        let live = store.scan_rows("session_state", true).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].get("session_id"), Some(&JsonValue::String("s2".into())));
        assert_eq!(live[0].get("turns"), Some(&JsonValue::Int(5)));

        // 3. VersionedCollapsingMergeTree (out-of-order cancel for v1, keep v2)
        let vcol_schema = CustomTableSchema::new(
            "v_session_state",
            vec![
                CustomColDef::new("session_id", CustomColType::String),
                CustomColDef::new("turns", CustomColType::Int32),
                CustomColDef::new("sign", CustomColType::Int8),
                CustomColDef::new("ver", CustomColType::UInt64),
            ],
            CustomTableEngine::VersionedCollapsingMergeTree {
                sign_col: "sign".into(),
                version_col: "ver".into(),
            },
            vec!["session_id".into()],
        );
        store.create_table(vcol_schema, false).unwrap();

        let mk_vcol = |sid: &str, turns: i64, sign: i64, ver: i64| {
            let mut r = CustomRow::new();
            r.insert("session_id".into(), JsonValue::String(sid.into()));
            r.insert("turns".into(), JsonValue::Int(turns));
            r.insert("sign".into(), JsonValue::Int(sign));
            r.insert("ver".into(), JsonValue::Int(ver));
            r
        };
        store
            .insert_rows(
                "v_session_state",
                vec![
                    mk_vcol("s1", 2, -1, 1), // cancel arrives BEFORE insert!
                    mk_vcol("s1", 2, 1, 1),
                    mk_vcol("s1", 9, 1, 2),
                ],
            )
            .unwrap();
        let vlive = store.scan_rows("v_session_state", true).unwrap();
        assert_eq!(vlive.len(), 1);
        assert_eq!(vlive[0].get("turns"), Some(&JsonValue::Int(9)));
        assert_eq!(vlive[0].get("ver"), Some(&JsonValue::Int(2)));

        // Cannot drop control columns
        assert!(
            store
                .drop_column("session_state", "sign", false, None, true, None)
                .is_err()
        );
        assert!(
            store
                .drop_column("v_session_state", "ver", false, None, true, None)
                .is_err()
        );
    }

    // Reopen and verify engine definitions persisted in catalog.json
    let store2 = CustomTableStore::open(&dir).unwrap();
    assert_eq!(
        store2.describe_table("token_rollup").unwrap().engine,
        CustomTableEngine::SummingMergeTree {
            cols: vec!["tokens".into(), "cost".into()]
        }
    );
    assert_eq!(
        store2.describe_table("session_state").unwrap().engine,
        CustomTableEngine::CollapsingMergeTree {
            sign_col: "sign".into()
        }
    );
    assert_eq!(
        store2.describe_table("v_session_state").unwrap().engine,
        CustomTableEngine::VersionedCollapsingMergeTree {
            sign_col: "sign".into(),
            version_col: "ver".into()
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_indexes_projections_ttl_settings_show_create_and_list_parts() {
    let dir = temp_test_dir("ddl_metadata");

    {
        let store = CustomTableStore::open(&dir).unwrap();
        let mut settings = BTreeMap::new();
        settings.insert("index_granularity".into(), "8192".into());

        let schema = CustomTableSchema::new(
            "trajectory_items",
            vec![
                CustomColDef::new("project_id", CustomColType::Uuid),
                CustomColDef::new("item_hash", CustomColType::FixedString(32))
                    .with_comment("SHA-256 prefix"),
                CustomColDef::new("content", CustomColType::String)
                    .with_default(JsonValue::String(String::new()))
                    .with_codec("ZSTD(3)"),
                CustomColDef::new("content_bytes", CustomColType::UInt32)
                    .with_materialized_expr("length(content)"),
                CustomColDef::new("first_seen_at", CustomColType::DateTime64Tz(6, "UTC".into()))
                    .with_default_expr("now64(6, 'UTC')"),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("first_seen_at".into()),
                is_deleted_col: None,
            },
            vec!["project_id".into(), "item_hash".into()],
        )
        .with_database("analytics")
        .with_partition_by(Some("toYYYYMM(first_seen_at)".into()))
        .with_primary_key(vec!["project_id".into(), "item_hash".into()])
        .with_ttl(Some("first_seen_at + INTERVAL 90 DAY".into()))
        .with_settings(settings)
        .with_comment(Some("Content-addressed trajectory items".into()))
        .with_owner_role(Some("team_a".into()));

        store.create_table(schema, false).unwrap();

        // Ownership check: wrong role denied!
        let idx = CustomIndexDef::new("idx_hash", "item_hash", "bloom_filter(0.01)", 1);
        assert!(
            store
                .add_index(
                    "trajectory_items",
                    idx.clone(),
                    false,
                    Some("team_b"),
                    false,
                    None
                )
                .is_err()
        );

        // Owner role succeeds
        store
            .add_index(
                "trajectory_items",
                idx.clone(),
                false,
                Some("team_a"),
                false,
                None,
            )
            .unwrap();
        // Idempotent IF NOT EXISTS
        store
            .add_index("trajectory_items", idx, true, Some("team_a"), false, None)
            .unwrap();
        store
            .materialize_index("trajectory_items", "idx_hash", false, Some("team_a"), false, None)
            .unwrap();

        let proj = CustomProjectionDef::new(
            "proj_by_project",
            "SELECT project_id, count() GROUP BY project_id",
        );
        store
            .add_projection("trajectory_items", proj, false, None, true, None)
            .unwrap();
        store
            .materialize_projection("trajectory_items", "proj_by_project", false, None, true, None)
            .unwrap();

        // Modify TTL, then remove TTL
        store
            .modify_ttl(
                "trajectory_items",
                "first_seen_at + INTERVAL 30 DAY",
                None,
                true,
                None,
            )
            .unwrap();
        assert_eq!(
            store.describe_table("trajectory_items").unwrap().ttl.as_deref(),
            Some("first_seen_at + INTERVAL 30 DAY")
        );
        store
            .remove_ttl("trajectory_items", None, true, None)
            .unwrap();
        assert_eq!(store.describe_table("trajectory_items").unwrap().ttl, None);

        store
            .modify_setting("trajectory_items", "ttl_only_drop_parts", "1", None, true, None)
            .unwrap();

        // Insert rows: 2 flushed to .ctseg + 1 in memtable
        let mk_row = |h: &str| {
            let mut r = CustomRow::new();
            r.insert(
                "project_id".into(),
                JsonValue::String("550e8400-e29b-41d4-a716-446655440000".into()),
            );
            r.insert("item_hash".into(), JsonValue::String(h.into()));
            r.insert("content".into(), JsonValue::String("hello world".into()));
            r
        };
        store
            .insert_rows("trajectory_items", vec![mk_row("aaa"), mk_row("bbb")])
            .unwrap();
        store.flush_table("trajectory_items").unwrap();
        store
            .insert_rows("trajectory_items", vec![mk_row("ccc")])
            .unwrap();

        // Verify list_parts reports both disk .ctseg part AND active memtable part
        let parts = store.list_parts(Some("trajectory_items"));
        assert_eq!(parts.len(), 2);
        let seg_part = parts.iter().find(|p| p.name.ends_with(".ctseg")).unwrap();
        assert_eq!(seg_part.database, "analytics");
        assert_eq!(seg_part.table, "trajectory_items");
        assert!(seg_part.active);
        assert_eq!(seg_part.rows, 2);
        assert!(seg_part.bytes_on_disk > 0);
        assert_eq!(seg_part.compression_codec, "ZSTD");
        let mem_part = parts.iter().find(|p| p.name == "memtable").unwrap();
        assert_eq!(mem_part.rows, 1);

        // Verify SHOW CREATE TABLE contains all clauses accurately
        let ddl = store.show_create_table("trajectory_items").unwrap();
        assert!(ddl.contains("CREATE TABLE analytics.trajectory_items"), "{ddl}");
        assert!(ddl.contains("`item_hash` FixedString(32) COMMENT 'SHA-256 prefix'"), "{ddl}");
        assert!(ddl.contains("`content` String DEFAULT '' CODEC(ZSTD(3))"), "{ddl}");
        assert!(ddl.contains("`content_bytes` UInt32 MATERIALIZED length(content)"), "{ddl}");
        assert!(ddl.contains("`first_seen_at` DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC')"), "{ddl}");
        assert!(ddl.contains("INDEX idx_hash item_hash TYPE bloom_filter(0.01) GRANULARITY 1"), "{ddl}");
        assert!(ddl.contains("PROJECTION proj_by_project (SELECT project_id, count() GROUP BY project_id)"), "{ddl}");
        assert!(ddl.contains("ENGINE = ReplacingMergeTree(first_seen_at)"), "{ddl}");
        assert!(ddl.contains("PARTITION BY toYYYYMM(first_seen_at)"), "{ddl}");
        assert!(ddl.contains("PRIMARY KEY (project_id, item_hash)"), "{ddl}");
        assert!(ddl.contains("ORDER BY (project_id, item_hash)"), "{ddl}");
        assert!(!ddl.contains("\nTTL "), "TTL was removed: {ddl}");
        assert!(ddl.contains("index_granularity = 8192"), "{ddl}");
        assert!(ddl.contains("ttl_only_drop_parts = 1"), "{ddl}");
        assert!(ddl.contains("COMMENT 'Content-addressed trajectory items'"), "{ddl}");
    }

    // Reopen and verify drop_index / drop_projection persist
    let store2 = CustomTableStore::open(&dir).unwrap();
    let desc = store2.describe_table("trajectory_items").unwrap();
    assert_eq!(desc.indexes.len(), 1);
    assert_eq!(desc.projections.len(), 1);
    store2
        .drop_index("trajectory_items", "idx_hash", false, None, true, None)
        .unwrap();
    store2
        .drop_projection("trajectory_items", "proj_by_project", false, None, true, None)
        .unwrap();
    let desc_after = store2.describe_table("trajectory_items").unwrap();
    assert!(desc_after.indexes.is_empty());
    assert!(desc_after.projections.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_check_table_healthy_and_detects_ctseg_wal_manifest_corruption() {
    let dir = temp_test_dir("check_table");
    let store = CustomTableStore::open(&dir).unwrap();

    let schema = CustomTableSchema::new(
        "audit_events",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("msg", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    let mk = |id: i64, msg: &str| {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("msg".into(), JsonValue::String(msg.into()));
        r
    };
    store
        .insert_rows("audit_events", vec![mk(1, "alpha"), mk(2, "beta")])
        .unwrap();
    store.flush_table("audit_events").unwrap();
    // Leave 1 buffered WAL row as well
    store
        .insert_rows("audit_events", vec![mk(3, "gamma")])
        .unwrap();

    // 1. Healthy table: manifest.json + seg_000001.ctseg + audit_events.wal all pass!
    let healthy = store.check_table("audit_events").unwrap();
    assert!(
        healthy.len() >= 3,
        "expected manifest + segment + wal reports, got: {healthy:?}"
    );
    for part in &healthy {
        assert!(part.passed, "expected healthy part '{}': {:?}", part.part_name, part);
    }

    // 2. Intentionally flip 1 bit inside `seg_000001.ctseg` payload -> MUST detect CRC32C mismatch!
    let seg_path = dir
        .join("custom_tables")
        .join("audit_events")
        .join("seg_000001.ctseg");
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&seg_path).unwrap();
        let len = f.metadata().unwrap().len();
        // Flip a byte right inside the compressed column block region (before 8-byte footer)
        let target_offset = len.saturating_sub(16);
        f.seek(SeekFrom::Start(target_offset)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        f.seek(SeekFrom::Start(target_offset)).unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }

    let after_seg_flip = store.check_table("audit_events").unwrap();
    let seg_rep = after_seg_flip
        .iter()
        .find(|p| p.part_name == "seg_000001.ctseg")
        .expect("segment report present");
    assert!(
        !seg_rep.passed,
        "bit-flipped .ctseg MUST fail CHECK TABLE: {seg_rep:?}"
    );
    assert!(
        seg_rep.message.contains("CRC32C"),
        "expected CRC32C diagnostic in message: {}",
        seg_rep.message
    );

    // 3. Also corrupt the WAL payload -> CHECK TABLE detects WAL CRC32C failure too!
    let wal_path = dir.join("custom_tables").join("audit_events.wal");
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&wal_path).unwrap();
        let len = f.metadata().unwrap().len();
        f.seek(SeekFrom::Start(len - 2)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x55;
        f.seek(SeekFrom::Start(len - 2)).unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }
    let after_wal_flip = store.check_table("audit_events").unwrap();
    let wal_rep = after_wal_flip
        .iter()
        .find(|p| p.part_name == "audit_events.wal")
        .expect("wal report present");
    assert!(!wal_rep.passed, "bit-flipped WAL MUST fail CHECK TABLE");
    assert!(wal_rep.message.contains("CRC32C"), "{}", wal_rep.message);

    // 4. Corrupt manifest.json -> CHECK TABLE reports manifest failure
    let manifest_path = dir
        .join("custom_tables")
        .join("audit_events")
        .join("manifest.json");
    fs::write(&manifest_path, b"{not-valid-json").unwrap();
    let after_manifest_corrupt = store.check_table("audit_events").unwrap();
    let man_rep = after_manifest_corrupt
        .iter()
        .find(|p| p.part_name == "manifest.json")
        .expect("manifest report present");
    assert!(!man_rep.passed, "corrupt manifest.json MUST fail CHECK TABLE");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_migration_store_discover_plan_drift_restart_and_sql_splitter() {
    let dir = temp_test_dir("migrations");
    let data_dir = dir.join("data");
    let mig_dir = dir.join("sql");
    fs::create_dir_all(&mig_dir).unwrap();

    // 1. Create migration files including duplicate numeric prefix `021_*`
    let sql_002 = r#"
-- Leading comment with ; semicolon inside!
/* Multi-line block comment
   containing ; and 'quotes'
*/
CREATE TABLE IF NOT EXISTS events (
    id UUID,
    note String DEFAULT 'hello; -- not a comment /* still string */ ''quoted''',
    tag String DEFAULT 'ok'
) ENGINE = MergeTree ORDER BY id;

-- Trailing comment only after semicolon
"#;
    let sql_021_a = "CREATE TABLE IF NOT EXISTS dashboard_attr_rollup (id UInt64) ENGINE = AggregatingMergeTree ORDER BY id;\n\
                     CREATE MATERIALIZED VIEW IF NOT EXISTS dashboard_attr_rollup_mv TO dashboard_attr_rollup AS SELECT id FROM events;";
    let sql_021_b = "ALTER TABLE events ADD PROJECTION IF NOT EXISTS p_tag (SELECT tag, count() GROUP BY tag);";
    let sql_022 = "ALTER TABLE events ADD INDEX IF NOT EXISTS idx_tag tag TYPE bloom_filter(0.01) GRANULARITY 1;";

    fs::write(mig_dir.join("002_events.sql"), sql_002).unwrap();
    fs::write(mig_dir.join("021_dashboard_attr_rollup.sql"), sql_021_a).unwrap();
    fs::write(mig_dir.join("021_session_and_user_projections.sql"), sql_021_b).unwrap();
    fs::write(mig_dir.join("022_bloom_index.sql"), sql_022).unwrap();
    // Non-SQL file should be ignored
    fs::write(mig_dir.join("README.md"), "# ignore me").unwrap();

    // 2. Test SQL splitter with comments, quotes, escaped quotes, empty statements
    let stmts_002 = split_sql_statements(sql_002);
    assert_eq!(stmts_002.len(), 1, "must strip comment-only tail: {stmts_002:?}");
    assert!(stmts_002[0].starts_with("CREATE TABLE IF NOT EXISTS events"));
    assert!(stmts_002[0].contains("hello; -- not a comment /* still string */ ''quoted''"));

    let stmts_021_a = split_sql_statements(sql_021_a);
    assert_eq!(stmts_021_a.len(), 2);
    assert!(stmts_021_a[0].starts_with("CREATE TABLE"));
    assert!(stmts_021_a[1].starts_with("CREATE MATERIALIZED VIEW"));

    let stmts_edge = split_sql_statements(
        " ; ;; -- only comment\n/* block */ \n SELECT `col;name`, \"a;b\", 'x\\'y;z' FROM t -- eof comment",
    );
    assert_eq!(stmts_edge.len(), 1);
    assert!(stmts_edge[0].contains("'x\\'y;z'"));

    // 3. Discover migrations: deterministic sort + unique full-stem version keys + BLAKE3 hex
    let discovered = discover_migrations(&mig_dir).unwrap();
    let versions: Vec<&str> = discovered.iter().map(|m| m.version.as_str()).collect();
    assert_eq!(
        versions,
        vec![
            "002_events",
            "021_dashboard_attr_rollup",
            "021_session_and_user_projections",
            "022_bloom_index",
        ]
    );
    assert_eq!(discovered[0].version_prefix(), "002");
    assert_eq!(discovered[0].name, "events");
    assert_eq!(discovered[1].version_prefix(), "021");
    assert_eq!(discovered[2].version_prefix(), "021");
    assert_eq!(discovered[0].checksum.len(), 64);
    assert_eq!(discovered[0].checksum, blake3_hex(sql_002.as_bytes()));

    // 4. Plan -> record_applied -> crash/restart persistence -> drift detection -> export/import
    {
        let store = MigrationStore::open(&data_dir).unwrap();
        let p0 = store.plan(&mig_dir).unwrap();
        assert!(p0.applied.is_empty());
        assert_eq!(p0.pending.len(), 4);
        assert!(p0.drifted.is_empty());

        // Apply first 3 migrations
        for m in &discovered[0..3] {
            let stmts = split_sql_statements(&m.sql);
            store
                .record_applied(MigrationRecord {
                    version: m.version.clone(),
                    name: m.name.clone(),
                    checksum: m.checksum.clone(),
                    applied_at_ns: 1_700_000_000_000_000_000,
                    execution_ms: 4,
                    statements_count: stmts.len(),
                    status: "applied".into(),
                })
                .unwrap();
        }
        assert!(store.is_applied("021_dashboard_attr_rollup").unwrap());
        assert!(store.is_applied("021_session_and_user_projections").unwrap());
        assert!(!store.is_applied("022_bloom_index").unwrap());
    }

    // Reopen after restart
    let store2 = MigrationStore::open(&data_dir).unwrap();
    let p1 = store2.plan(&mig_dir).unwrap();
    assert_eq!(p1.applied.len(), 3);
    assert_eq!(p1.pending.len(), 1);
    assert_eq!(p1.pending[0].version, "022_bloom_index");
    assert!(p1.drifted.is_empty());
    assert!(store2.validate(&mig_dir).unwrap().is_empty());

    // Edit an already-applied migration -> drift MUST be detected!
    fs::write(
        mig_dir.join("021_dashboard_attr_rollup.sql"),
        format!("{sql_021_a}\n-- TAMPERED"),
    )
    .unwrap();
    let drifts = store2.validate(&mig_dir).unwrap();
    assert_eq!(drifts.len(), 1);
    assert_eq!(drifts[0].version, "021_dashboard_attr_rollup");
    assert_eq!(drifts[0].expected_checksum, discovered[1].checksum);
    assert_ne!(drifts[0].actual_checksum, drifts[0].expected_checksum);

    // Export / import round-trip into a fresh in-memory store
    let exported = store2.export_state_bytes().unwrap();
    let mem = MigrationStore::in_memory();
    mem.import_state_bytes(&exported).unwrap();
    assert_eq!(mem.list_applied().unwrap(), store2.list_applied().unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_r4_p0_update_where_preserves_unflushed_memtable_rows_across_restart() {
    let dir = temp_test_dir("r4_p0_update_memtable");

    {
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "orders",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("status", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let mk = |id: i64, st: &str| {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("status".into(), JsonValue::String(st.into()));
            r
        };

        // Flush rows 1 & 2 into a disk `.ctseg` segment
        store
            .insert_rows("orders", vec![mk(1, "pending"), mk(2, "pending")])
            .unwrap();
        store.flush_table("orders").unwrap();

        // Insert rows 3 & 4 into memtable (UNFLUSHED WAL rows!)
        store
            .insert_rows("orders", vec![mk(3, "new"), mk(4, "new")])
            .unwrap();
        assert_eq!(store.table_disk_stats("orders").unwrap().memtable_rows, 2);

        // Update ONLY row 1 (on disk) — rows 3 & 4 in memtable do NOT match predicate!
        let updated = store
            .update_where(
                "orders",
                |row| row.get("id") == Some(&JsonValue::Int(1)),
                |row| {
                    row.insert("status".into(), JsonValue::String("shipped".into()));
                    Ok(())
                },
                None,
                true,
                None,
            )
            .unwrap();
        assert_eq!(updated, 1);
    }

    // Reopen from disk — ALL 4 rows (including unflushed rows 3 & 4!) MUST survive!
    let store2 = CustomTableStore::open(&dir).unwrap();
    let mut rows = store2.scan_rows("orders", false).unwrap();
    rows.sort_by_key(|r| r.get("id").and_then(|v| v.as_i64()).unwrap_or(0));
    assert_eq!(rows.len(), 4, "unflushed memtable rows must NEVER be lost on restart");
    assert_eq!(rows[0].get("id"), Some(&JsonValue::Int(1)));
    assert_eq!(rows[0].get("status"), Some(&JsonValue::String("shipped".into())));
    assert_eq!(rows[1].get("id"), Some(&JsonValue::Int(2)));
    assert_eq!(rows[1].get("status"), Some(&JsonValue::String("pending".into())));
    assert_eq!(rows[2].get("id"), Some(&JsonValue::Int(3)));
    assert_eq!(rows[2].get("status"), Some(&JsonValue::String("new".into())));
    assert_eq!(rows[3].get("id"), Some(&JsonValue::Int(4)));
    assert_eq!(rows[3].get("status"), Some(&JsonValue::String("new".into())));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_r4_p1_utf8_type_parsing_narrowing_zonemap_catalog_and_snapshot_lock() {
    let dir = temp_test_dir("r4_p1_hardening");

    // 1. UTF-8 multi-byte chars in type names & Enum labels NEVER panic!
    let parsed_enum = CustomColType::parse_ch_type("Enum8('…é' = 1, '日本語' = -2)").unwrap();
    assert_eq!(
        parsed_enum,
        CustomColType::Enum8(vec![("…é".into(), 1), ("日本語".into(), -2)])
    );
    assert_eq!(
        parsed_enum.to_ch_type_str(),
        "Enum8('…é' = 1, '日本語' = -2)"
    );
    for bad_utf8_type in [
        "éééééééééééééééééé",
        "……(123)",
        "🚀(String)",
        "日本語Type(1, 2)",
    ] {
        assert!(
            CustomColType::parse_ch_type(bad_utf8_type).is_err(),
            "non-ASCII bogus type '{bad_utf8_type}' must return Err without panicking"
        );
    }

    // 2. Narrowing MODIFY COLUMN (Int64 -> Int8) must NOT falsely prune via stale zone map!
    let store = CustomTableStore::open(&dir).unwrap();
    let schema = CustomTableSchema::new(
        "narrow_tbl",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("val", CustomColType::Int64),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    let mut r = CustomRow::new();
    r.insert("id".into(), JsonValue::Int(1));
    r.insert("val".into(), JsonValue::Int(500));
    store.insert_rows("narrow_tbl", vec![r]).unwrap();
    store.flush_table("narrow_tbl").unwrap();

    store
        .modify_column(
            "narrow_tbl",
            "val",
            CustomColType::Int8,
            None,
            None,
            false,
            None,
            true,
            None,
        )
        .unwrap();

    // 500 clamped to Int8 becomes 127; stale Int64 zone map [500, 500] MUST NOT prune it!
    let matched = store
        .scan_rows_filtered(
            "narrow_tbl",
            false,
            &[CustomScanPredicate::eq("val", JsonValue::Int(127))],
            None,
        )
        .unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].get("val"), Some(&JsonValue::Int(127)));

    // 3. SummingMergeTree rejects non-existent sum columns on create_table
    let bad_sum = CustomTableSchema::new(
        "bad_sum_tbl",
        vec![CustomColDef::new("id", CustomColType::Int64)],
        CustomTableEngine::SummingMergeTree {
            cols: vec!["missing_col".into()],
        },
        vec!["id".into()],
    );
    assert!(store.create_table(bad_sum, false).is_err());

    // 4. Leftover stale files in table dir are cleared before create_table
    let stale_dir = dir.join("custom_tables").join("clean_tbl");
    fs::create_dir_all(&stale_dir).unwrap();
    let stale_file = stale_dir.join("seg_000099.ctseg");
    fs::write(&stale_file, b"stale garbage").unwrap();
    let clean_schema = CustomTableSchema::new(
        "clean_tbl",
        vec![CustomColDef::new("id", CustomColType::Int64)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(clean_schema, false).unwrap();
    assert!(
        !stale_file.exists(),
        "create_table must clear leftover files in table directory"
    );

    // 5. with_consistent_snapshot_lock flushes buffered memtables and holds lock cleanly
    let mut r2 = CustomRow::new();
    r2.insert("id".into(), JsonValue::Int(99));
    store.insert_rows("clean_tbl", vec![r2]).unwrap();
    let snap_ok = store
        .with_consistent_snapshot_lock(|| Ok(true))
        .expect("snapshot lock succeeds");
    assert!(snap_ok);
    assert_eq!(store.table_disk_stats("clean_tbl").unwrap().memtable_rows, 0);
    assert_eq!(store.table_disk_stats("clean_tbl").unwrap().disk_rows, 1);

    drop(store);

    // 6. Single corrupt entry in catalog.json is skipped without hiding healthy tables!
    let catalog_path = dir.join("custom_tables").join("catalog.json");
    let raw_cat = fs::read_to_string(&catalog_path).unwrap();
    let mut parsed = trajectdb::codec::json::parse(&raw_cat).unwrap();
    if let JsonValue::Object(ref mut root) = parsed
        && let Some(JsonValue::Array(tables)) = root.get_mut("tables")
    {
        let mut corrupt_entry = BTreeMap::new();
        corrupt_entry.insert("name".into(), JsonValue::String("corrupt_tbl".into()));
        let mut bad_col = BTreeMap::new();
        bad_col.insert("name".into(), JsonValue::String("x".into()));
        bad_col.insert("type".into(), JsonValue::String("TotallyInvalidType".into()));
        corrupt_entry.insert(
            "columns".into(),
            JsonValue::Array(vec![JsonValue::Object(bad_col)]),
        );
        tables.push(JsonValue::Object(corrupt_entry));
    }
    fs::write(&catalog_path, parsed.to_canonical_string()).unwrap();

    let store2 = CustomTableStore::open(&dir).unwrap();
    let loaded_names: Vec<String> = store2
        .list_tables()
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert!(loaded_names.contains(&"narrow_tbl".to_string()));
    assert!(loaded_names.contains(&"clean_tbl".to_string()));
    assert!(!loaded_names.contains(&"corrupt_tbl".to_string()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_r4_p1_numeric_migration_sorting() {
    let dir = temp_test_dir("r4_p1_mig_sort");
    let mig_dir = dir.join("sql");
    let data_dir = dir.join("data");
    fs::create_dir_all(&mig_dir).unwrap();

    for fname in [
        "10_beta.sql",
        "9_alpha.sql",
        "1_init.sql",
        "100_final.sql",
        "021_b_proj.sql",
        "021_a_rollup.sql",
        "2_spans.sql",
        "z_unnumbered.sql",
    ] {
        fs::write(mig_dir.join(fname), "SELECT 1;").unwrap();
    }

    let discovered = discover_migrations(&mig_dir).unwrap();
    let versions: Vec<&str> = discovered.iter().map(|m| m.version.as_str()).collect();
    assert_eq!(
        versions,
        vec![
            "1_init",
            "2_spans",
            "9_alpha",
            "10_beta",
            "021_a_rollup",
            "021_b_proj",
            "100_final",
            "z_unnumbered",
        ],
        "migrations must sort numerically (9 before 10) and tie-break lexicographically"
    );

    // MigrationStore::list_applied() also preserves numeric sort order
    let store = MigrationStore::open(&data_dir).unwrap();
    for m in discovered.iter().rev() {
        store
            .record_applied(MigrationRecord {
                version: m.version.clone(),
                name: m.name.clone(),
                checksum: m.checksum.clone(),
                applied_at_ns: 1,
                execution_ms: 1,
                statements_count: 1,
                status: "applied".into(),
            })
            .unwrap();
    }
    let applied_versions: Vec<String> = store
        .list_applied()
        .unwrap()
        .into_iter()
        .map(|r| r.version)
        .collect();
    assert_eq!(
        applied_versions,
        vec![
            "1_init",
            "2_spans",
            "9_alpha",
            "10_beta",
            "021_a_rollup",
            "021_b_proj",
            "100_final",
            "z_unnumbered",
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

fn open_migration_db(data_dir: &std::path::Path) -> trajectdb::TrajectDb {
    trajectdb::TrajectDb::open(trajectdb::DbConfig::new(data_dir)).unwrap()
}

fn table_count(db: &trajectdb::TrajectDb, table: &str) -> i64 {
    db.query(&format!("SELECT count() FROM {table}")).unwrap().rows[0][0]
        .as_i64()
        .unwrap()
}

/// A local migrations directory (`TrajectDb::apply_migrations_dir`, used by `trajectdb migrate
/// up` without `--url`) resumes a migration that failed partway after the statements that stayed
/// applied: an edited statement that already ran is refused before anything runs, and the fixed
/// file, run after a reopen, inserts the backfill once.
#[test]
fn test_apply_migrations_dir_resumes_after_statements_that_stayed_applied() {
    let dir = temp_test_dir("mig_dir_resume");
    let mig_dir = dir.join("sql");
    let data_dir = dir.join("data");
    fs::create_dir_all(&mig_dir).unwrap();
    let file = mig_dir.join("0001_backfill.sql");
    {
        let db = open_migration_db(&data_dir);
        db.query("CREATE TABLE backfill_t (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        fs::write(
            &file,
            "INSERT INTO backfill_t VALUES (1), (2);\nINSERT INTO no_such_table_mig_resume VALUES (3);\n",
        )
        .unwrap();
        let err = db
            .apply_migrations_dir(&mig_dir, None)
            .expect_err("statement 2 must fail");
        assert!(err.to_string().contains("statement 2/2"), "{err}");
        assert_eq!(table_count(&db, "backfill_t"), 2);
        assert_eq!(db.migrations().progress("0001_backfill").unwrap().len(), 1);

        // A different first statement is refused before anything runs.
        fs::write(
            &file,
            "INSERT INTO backfill_t VALUES (1), (2), (9);\nINSERT INTO backfill_t VALUES (3);\n",
        )
        .unwrap();
        let conflict = db
            .apply_migrations_dir(&mig_dir, None)
            .expect_err("an edited statement that already ran must be refused");
        assert!(
            matches!(conflict, trajectdb::error::DbError::Conflict(_)),
            "{conflict}"
        );
        assert!(conflict.to_string().contains("statement 1/2"), "{conflict}");
        assert_eq!(table_count(&db, "backfill_t"), 2, "a refused run must run nothing");
    }

    // The fixed file after a reopen: statement 1 is skipped, so the backfill appears once.
    fs::write(
        &file,
        "INSERT INTO backfill_t VALUES (1), (2);\nINSERT INTO backfill_t VALUES (3);\n",
    )
    .unwrap();
    let db = open_migration_db(&data_dir);
    let applied = db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert_eq!(applied.len(), 1);
    assert_eq!(table_count(&db, "backfill_t"), 3, "the backfill must not run a second time");
    assert!(db.migrations().progress("0001_backfill").unwrap().is_empty());
    assert!(db.migrations().is_applied("0001_backfill").unwrap());
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

const MIGRATION_CRASH_CHILD_DIR_ENV: &str = "TRAJECTDB_TEST_MIGRATION_CRASH_DIR";

/// Child process of [`test_apply_migrations_dir_resumes_after_a_crash_between_statements`]:
/// applies the migrations directory with one crash point armed. Run directly by the test
/// harness, it does nothing.
#[test]
fn migration_dir_crash_child() {
    let Some(dir) = std::env::var_os(MIGRATION_CRASH_CHILD_DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let db = open_migration_db(&dir.join("data"));
    let result = db.apply_migrations_dir(&dir.join("sql"), None);
    panic!("the armed crash point was not reached: {:?}", result.map(|v| v.len()));
}

/// A process that stops between two statements of a migration, with no statement failing,
/// resumes after the statement that finished: the backfill of statement 1 is not inserted a
/// second time.
#[test]
fn test_apply_migrations_dir_resumes_after_a_crash_between_statements() {
    let dir = temp_test_dir("mig_dir_crash");
    let mig_dir = dir.join("sql");
    let data_dir = dir.join("data");
    fs::create_dir_all(&mig_dir).unwrap();
    {
        let db = open_migration_db(&data_dir);
        db.query("CREATE TABLE crash_backfill_t (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
    }
    fs::write(
        mig_dir.join("0001_two_backfills.sql"),
        "INSERT INTO crash_backfill_t VALUES (1), (2);\nINSERT INTO crash_backfill_t VALUES (3);\n",
    )
    .unwrap();

    let point = "migration_after_statement_recorded";
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::migration_dir_crash_child"),
        None => "migration_dir_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(MIGRATION_CRASH_CHILD_DIR_ENV, &dir)
        .env(trajectdb::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "the child must abort at '{point}'; status {:?}, stderr: {stderr}",
        out.status
    );

    let db = open_migration_db(&data_dir);
    assert_eq!(table_count(&db, "crash_backfill_t"), 2, "the child stopped after statement 1");
    assert!(!db.migrations().is_applied("0001_two_backfills").unwrap());
    assert_eq!(db.migrations().progress("0001_two_backfills").unwrap().len(), 1);
    db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert_eq!(
        table_count(&db, "crash_backfill_t"),
        3,
        "the backfill must not run a second time"
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
