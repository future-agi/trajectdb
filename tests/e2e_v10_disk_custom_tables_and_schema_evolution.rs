//! End-to-end tests for v0.10 disk-backed columnar `.ctseg` custom tables,
//! bounded memtable auto-flush, min/max zone-map pruning, column projection,
//! zero-rewrite online schema evolution (`ADD`/`DROP`/`MODIFY`/`RENAME`/`CLEAR
//! COLUMN`, `UPDATE WHERE`, `RENAME TABLE`, `TRUNCATE TABLE`), semi-structured
//! `JSON`/`Dynamic`/extra-column promotion, owner/tenant RBAC isolation,
//! legacy v0.9 `.snap` migration, crash/corruption recovery, and
//! `export_state_bytes`/`import_state_bytes` roundtrip.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::storage::custom_tables::{
    AddColumnPosition, CustomColDef, CustomColType, CustomRow, CustomScanPredicate,
    CustomTableEngine, CustomTableSchema, CustomTableStore,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v10_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_ctseg_multi_segment_flush_zone_map_pruning_projection_and_recovery() {
    let dir = temp_test_dir("ctseg_zonemap");

    let schema = CustomTableSchema::new(
        "app_logs",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("ts", CustomColType::DateTime64(9)),
            CustomColDef::new("score", CustomColType::Float64),
            CustomColDef::new("region", CustomColType::String),
            CustomColDef::new("ok", CustomColType::Bool),
            CustomColDef::new("bytes", CustomColType::UInt64),
            CustomColDef::new(
                "note",
                CustomColType::Nullable(Box::new(CustomColType::String)),
            ),
            CustomColDef::new(
                "tags",
                CustomColType::Array(Box::new(CustomColType::String)),
            ),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );

    {
        let store = CustomTableStore::open(&dir)
            .unwrap()
            .with_memtable_max_rows(50);
        store.create_table(schema.clone(), false).unwrap();

        // Insert 500 rows -> must auto-flush into 10 immutable `.ctseg` segments of 50 rows each!
        let mut batch = Vec::with_capacity(500);
        for i in 0..500i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("ts".into(), JsonValue::Int(1_700_000_000_000 + i * 1_000));
            r.insert("score".into(), JsonValue::Float(i as f64 * 0.5));
            r.insert(
                "region".into(),
                JsonValue::String(format!("reg-{:02}", i / 50)),
            );
            r.insert("ok".into(), JsonValue::Bool(i % 2 == 0));
            r.insert("bytes".into(), JsonValue::Int(1024 + i * 10));
            if i % 5 == 0 {
                r.insert("note".into(), JsonValue::String(format!("n-{i}")));
            }
            r.insert(
                "tags".into(),
                JsonValue::Array(vec![JsonValue::String(format!("t-{}", i % 3))]),
            );
            batch.push(r);
        }
        assert_eq!(store.insert_rows("app_logs", batch).unwrap(), 500);

        let stats = store.table_disk_stats("app_logs").unwrap();
        assert_eq!(stats.segment_count, 10, "500 rows / 50 max = 10 segments");
        assert_eq!(stats.disk_rows, 500);
        assert_eq!(stats.memtable_rows, 0, "memtable must be 0 after auto-flush");
        assert!(stats.disk_bytes > 0);
        assert_eq!(stats.schema_version, 1);

        // Verify physical `.ctseg` files exist with CTSG magic!
        let seg1 = dir
            .join("custom_tables")
            .join("app_logs")
            .join("seg_000001.ctseg");
        assert!(seg1.exists());
        let raw_seg = fs::read(&seg1).unwrap();
        assert_eq!(&raw_seg[0..4], b"CTSG");

        // 1. Int64 equality predicate -> skips 9 of 10 segments via zone map!
        let hits = store
            .scan_rows_filtered(
                "app_logs",
                false,
                &[CustomScanPredicate::eq("id", JsonValue::Int(275))],
                None,
            )
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["id"], JsonValue::Int(275));
        assert_eq!(hits[0]["region"], JsonValue::String("reg-05".into()));
        let stats_after_eq = store.table_disk_stats("app_logs").unwrap();
        assert_eq!(stats_after_eq.last_scan_segments_total, 10);
        assert_eq!(
            stats_after_eq.last_scan_segments_pruned, 9,
            "9 out of 10 segments must be pruned by Int64 zone map"
        );

        // 2. DateTime64 range predicate + column projection (filtering on non-projected `ts`)
        let lo_ts = 1_700_000_000_000 + 140 * 1_000;
        let hi_ts = 1_700_000_000_000 + 169 * 1_000;
        let proj = vec!["id".to_string(), "region".to_string()];
        let range_hits = store
            .scan_rows_filtered(
                "app_logs",
                false,
                &[CustomScanPredicate::range(
                    "ts",
                    Some(JsonValue::Int(lo_ts)),
                    Some(JsonValue::Int(hi_ts)),
                )],
                Some(&proj),
            )
            .unwrap();
        assert_eq!(range_hits.len(), 30);
        for row in &range_hits {
            assert_eq!(row.len(), 2, "projection must return ONLY requested columns");
            assert!(row.contains_key("id"));
            assert!(row.contains_key("region"));
            assert!(!row.contains_key("ts"));
            assert!(!row.contains_key("score"));
        }
        let stats_after_range = store.table_disk_stats("app_logs").unwrap();
        assert_eq!(
            stats_after_range.last_scan_segments_pruned, 8,
            "range spans seg 3 (100..149) and seg 4 (150..199) -> 8 segments pruned"
        );

        // 3. String equality predicate -> skips 9 of 10 segments!
        let str_hits = store
            .scan_rows_filtered(
                "app_logs",
                false,
                &[CustomScanPredicate::eq(
                    "region",
                    JsonValue::String("reg-04".into()),
                )],
                None,
            )
            .unwrap();
        assert_eq!(str_hits.len(), 50);
        assert_eq!(
            store
                .table_disk_stats("app_logs")
                .unwrap()
                .last_scan_segments_pruned,
            9
        );

        // 4. Float64 range predicate -> skips 9 of 10 segments!
        let float_hits = store
            .scan_rows_filtered(
                "app_logs",
                false,
                &[CustomScanPredicate::range(
                    "score",
                    Some(JsonValue::Float(200.0)),
                    Some(JsonValue::Float(210.0)),
                )],
                None,
            )
            .unwrap();
        assert_eq!(float_hits.len(), 21);
        assert_eq!(
            store
                .table_disk_stats("app_logs")
                .unwrap()
                .last_scan_segments_pruned,
            9
        );

        // 5. Insert 15 rows into memtable, verify scan merges disk + memtable, then flush_all()
        let mut extra = Vec::new();
        for i in 500..515i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("ts".into(), JsonValue::Int(1_700_000_000_000 + i * 1_000));
            r.insert("score".into(), JsonValue::Float(i as f64 * 0.5));
            r.insert("region".into(), JsonValue::String("reg-10".into()));
            r.insert("ok".into(), JsonValue::Bool(true));
            r.insert("bytes".into(), JsonValue::Int(1024 + i * 10));
            r.insert("tags".into(), JsonValue::Array(vec![]));
            extra.push(r);
        }
        store.insert_rows("app_logs", extra).unwrap();
        assert_eq!(
            store.table_disk_stats("app_logs").unwrap().memtable_rows,
            15
        );
        assert_eq!(store.scan_rows("app_logs", false).unwrap().len(), 515);

        store.flush_all().unwrap();
        let flushed = store.table_disk_stats("app_logs").unwrap();
        assert_eq!(flushed.memtable_rows, 0);
        assert_eq!(flushed.segment_count, 11);
        assert_eq!(flushed.disk_rows, 515);
    }

    // Reopen from disk: all 11 segments & 515 rows survive with memtable_rows == 0!
    {
        let reopened = CustomTableStore::open(&dir).unwrap();
        let st = reopened.table_disk_stats("app_logs").unwrap();
        assert_eq!(st.segment_count, 11);
        assert_eq!(st.disk_rows, 515);
        assert_eq!(st.memtable_rows, 0);
        assert_eq!(reopened.scan_rows("app_logs", false).unwrap().len(), 515);

        // Insert 5 un-flushed WAL rows, simulate torn WAL tail, and verify crash recovery!
        let mut wal_batch = Vec::new();
        for i in 515..520i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("ts".into(), JsonValue::Int(1_700_000_000_000 + i * 1_000));
            r.insert("score".into(), JsonValue::Float(i as f64 * 0.5));
            r.insert("region".into(), JsonValue::String("reg-10".into()));
            r.insert("ok".into(), JsonValue::Bool(true));
            r.insert("bytes".into(), JsonValue::Int(1024 + i * 10));
            r.insert("tags".into(), JsonValue::Array(vec![]));
            wal_batch.push(r);
        }
        reopened.insert_rows("app_logs", wal_batch).unwrap();
    }

    // Append torn crash bytes to WAL tail
    {
        let wal_path = dir.join("custom_tables").join("app_logs.wal");
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[1u8, 0x80, 0x00, 0x00, 0x00, 0xBA, 0xAD])
            .unwrap();
        f.sync_data().unwrap();
    }

    {
        let recovered = CustomTableStore::open(&dir).unwrap();
        assert_eq!(recovered.scan_rows("app_logs", false).unwrap().len(), 520);
        assert_eq!(
            recovered.table_disk_stats("app_logs").unwrap().memtable_rows,
            5
        );
    }

    // Corrupt a single `.ctseg` segment header: open MUST fail closed instead of
    // silently quarantining the segment and returning partial (470 of 520) rows!
    {
        let seg1 = dir
            .join("custom_tables")
            .join("app_logs")
            .join("seg_000001.ctseg");
        let bad_bytes = b"BROKEN_CTSEG_DATA_0000000000000000000000000000000000000000000000000000000000000000000000000000";
        fs::write(&seg1, bad_bytes).unwrap();
        let res = CustomTableStore::open(&dir);
        assert!(
            res.is_err(),
            "corrupt .ctseg segment must fail closed on open rather than dropping rows"
        );
        assert_eq!(
            fs::read(&seg1).unwrap().as_slice(),
            bad_bytes,
            "corrupt .ctseg segment must remain untouched on disk (not silently quarantined)"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_online_schema_evolution_zero_rewrite_and_compaction_reclamation() {
    let dir = temp_test_dir("schema_evolution");

    let store = CustomTableStore::open(&dir)
        .unwrap()
        .with_memtable_max_rows(20);

    let schema = CustomTableSchema::new(
        "eval_runs",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("label", CustomColType::String),
            CustomColDef::new("score", CustomColType::Int64),
            CustomColDef::new("code", CustomColType::Int64),
            CustomColDef::new("notes", CustomColType::String)
                .with_default(JsonValue::String("cleared_default".into())),
            CustomColDef::new("legacy_blob", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    // Insert 60 historical rows -> 3 `.ctseg` segments on disk
    let mut rows = Vec::new();
    let big_blob = "X".repeat(256);
    for i in 0..60i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("label".into(), JsonValue::String(format!("run-{i}")));
        r.insert("score".into(), JsonValue::Int(i * 10));
        r.insert("code".into(), JsonValue::Int(200 + (i % 5)));
        r.insert("notes".into(), JsonValue::String(format!("old-note-{i}")));
        r.insert(
            "legacy_blob".into(),
            JsonValue::String(format!("{big_blob}-{i}")),
        );
        rows.push(r);
    }
    store.insert_rows("eval_runs", rows).unwrap();

    let seg1_path = dir
        .join("custom_tables")
        .join("eval_runs")
        .join("seg_000001.ctseg");
    let seg1_bytes_before = fs::read(&seg1_path).unwrap();
    assert_eq!(store.table_disk_stats("eval_runs").unwrap().segment_count, 3);

    // 1. ADD COLUMN: FIRST, AFTER, LAST (with static default + default_expr)
    store
        .add_column(
            "eval_runs",
            CustomColDef::new("tenant", CustomColType::String)
                .with_default(JsonValue::String("default-tenant".into())),
            AddColumnPosition::First,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    store
        .add_column(
            "eval_runs",
            CustomColDef::new("priority", CustomColType::Int64).with_default_expr("42"),
            AddColumnPosition::After("id".into()),
            false,
            None,
            true,
            None,
        )
        .unwrap();
    store
        .add_column(
            "eval_runs",
            CustomColDef::new("added_ts", CustomColType::DateTime64(9))
                .with_default_expr("now64(9, 'UTC')"),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();

    // IF NOT EXISTS idempotency & duplicate rejection
    store
        .add_column(
            "eval_runs",
            CustomColDef::new("priority", CustomColType::Int64),
            AddColumnPosition::Last,
            true,
            None,
            true,
            None,
        )
        .unwrap();
    assert!(store
        .add_column(
            "eval_runs",
            CustomColDef::new("priority", CustomColType::Int64),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .is_err());

    let desc = store.describe_table("eval_runs").unwrap();
    let col_names: Vec<&str> = desc.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec![
            "tenant",
            "id",
            "priority",
            "label",
            "score",
            "code",
            "notes",
            "legacy_blob",
            "added_ts"
        ]
    );
    assert_eq!(desc.schema_version, 4);

    // 2. MODIFY COLUMN: score Int64 -> Float64, code Int64 -> String
    store
        .modify_column(
            "eval_runs",
            "score",
            CustomColType::Float64,
            Some(JsonValue::Float(0.5)),
            None,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    store
        .modify_column(
            "eval_runs",
            "code",
            CustomColType::String,
            None,
            None,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    // IF EXISTS on missing col succeeds; false errors
    store
        .modify_column(
            "eval_runs",
            "no_such_col",
            CustomColType::String,
            None,
            None,
            true,
            None,
            true,
            None,
        )
        .unwrap();
    assert!(store
        .modify_column(
            "eval_runs",
            "no_such_col",
            CustomColType::String,
            None,
            None,
            false,
            None,
            true,
            None,
        )
        .is_err());

    // 3. RENAME COLUMN: label -> title (preserves col_id!)
    let label_col_id = store
        .describe_table("eval_runs")
        .unwrap()
        .columns
        .iter()
        .find(|c| c.name == "label")
        .unwrap()
        .col_id;
    store
        .rename_column("eval_runs", "label", "title", false, None, true, None)
        .unwrap();
    let title_col_id = store
        .describe_table("eval_runs")
        .unwrap()
        .columns
        .iter()
        .find(|c| c.name == "title")
        .unwrap()
        .col_id;
    assert_eq!(label_col_id, title_col_id, "RENAME COLUMN must preserve col_id");

    // 4. CLEAR COLUMN on `notes`, then insert 5 new rows with fresh notes!
    store
        .clear_column("eval_runs", "notes", false, None, true, None)
        .unwrap();
    let mut fresh = Vec::new();
    for i in 60..65i64 {
        let mut r = CustomRow::new();
        r.insert("tenant".into(), JsonValue::String("acme".into()));
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("priority".into(), JsonValue::Int(99));
        r.insert("title".into(), JsonValue::String(format!("fresh-{i}")));
        r.insert("score".into(), JsonValue::Float(99.5));
        r.insert("code".into(), JsonValue::String("201".into()));
        r.insert("notes".into(), JsonValue::String(format!("fresh-note-{i}")));
        r.insert("legacy_blob".into(), JsonValue::String("small".into()));
        fresh.push(r);
    }
    store.insert_rows("eval_runs", fresh).unwrap();

    // 5. DROP COLUMN `legacy_blob` (rejects dropping ORDER BY key `id`!)
    assert!(store
        .drop_column("eval_runs", "id", false, None, true, None)
        .is_err());
    store
        .drop_column("eval_runs", "legacy_blob", false, None, true, None)
        .unwrap();

    // PROVE ZERO HISTORICAL SEGMENT REWRITE across all 5 DDL operations!
    assert_eq!(
        fs::read(&seg1_path).unwrap(),
        seg1_bytes_before,
        "historical .ctseg segment must NOT be rewritten by ADD/MODIFY/RENAME/CLEAR/DROP COLUMN"
    );

    // Verify schema-on-read across all 65 rows (60 historical + 5 post-evolution)
    let all_rows = store.scan_rows("eval_runs", false).unwrap();
    assert_eq!(all_rows.len(), 65);
    let r5 = all_rows
        .iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(5)))
        .unwrap();
    assert_eq!(r5["tenant"], JsonValue::String("default-tenant".into()));
    assert_eq!(r5["priority"], JsonValue::Int(42));
    assert_eq!(r5["title"], JsonValue::String("run-5".into()));
    assert!(!r5.contains_key("label"));
    assert_eq!(r5["score"], JsonValue::Float(50.0));
    assert_eq!(r5["code"], JsonValue::String("200".into()));
    assert_eq!(r5["notes"], JsonValue::String("cleared_default".into()));
    assert!(!r5.contains_key("legacy_blob"));
    assert!(r5["added_ts"].as_u64().unwrap_or(0) > 1_700_000_000_000_000_000);

    let r62 = all_rows
        .iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(62)))
        .unwrap();
    assert_eq!(r62["tenant"], JsonValue::String("acme".into()));
    assert_eq!(r62["title"], JsonValue::String("fresh-62".into()));
    assert_eq!(r62["score"], JsonValue::Float(99.5));
    assert_eq!(r62["notes"], JsonValue::String("fresh-note-62".into()));
    assert!(!r62.contains_key("legacy_blob"));

    // Re-adding a dropped column name gets a brand new col_id -> old dropped data NEVER resurrects!
    store
        .add_column(
            "eval_runs",
            CustomColDef::new("legacy_blob", CustomColType::String)
                .with_default(JsonValue::String("brand_new".into())),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    let after_readd = store.scan_rows("eval_runs", false).unwrap();
    let r5_readd = after_readd
        .iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(5)))
        .unwrap();
    assert_eq!(
        r5_readd["legacy_blob"],
        JsonValue::String("brand_new".into())
    );

    // Drop again and compact: verify physical disk bytes are reclaimed!
    store
        .drop_column("eval_runs", "legacy_blob", false, None, true, None)
        .unwrap();
    let bytes_before_compact = store.table_disk_stats("eval_runs").unwrap().disk_bytes;
    let report = store.compact_table("eval_runs").unwrap();
    assert_eq!(report.rows_before, 65);
    assert_eq!(report.rows_after, 65);
    let stats_after_compact = store.table_disk_stats("eval_runs").unwrap();
    assert_eq!(stats_after_compact.segment_count, 1);
    assert!(
        stats_after_compact.disk_bytes < bytes_before_compact,
        "compaction must physically reclaim dropped column bytes ({} < {})",
        stats_after_compact.disk_bytes,
        bytes_before_compact
    );

    // Restart persistence check for evolved schema & cleared cutoffs
    drop(store);
    let reopened = CustomTableStore::open(&dir).unwrap();
    let r5_reopen = reopened
        .scan_rows("eval_runs", false)
        .unwrap()
        .into_iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(5)))
        .unwrap();
    assert_eq!(r5_reopen["title"], JsonValue::String("run-5".into()));
    assert_eq!(
        r5_reopen["notes"],
        JsonValue::String("cleared_default".into())
    );
    let r62_reopen = reopened
        .scan_rows("eval_runs", false)
        .unwrap()
        .into_iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(62)))
        .unwrap();
    assert_eq!(r62_reopen["notes"], JsonValue::String("fresh-note-62".into()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_update_where_rename_table_truncate_table_and_replacing_merge_tree() {
    let dir = temp_test_dir("mutations_rename_truncate");

    {
        let store = CustomTableStore::open(&dir)
            .unwrap()
            .with_memtable_max_rows(10);

        // 1. MergeTree table with 2 disk segments + memtable rows
        let mt_schema = CustomTableSchema::new(
            "billing_events",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("status", CustomColType::String),
                CustomColDef::new("amount", CustomColType::Float64),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(mt_schema, false).unwrap();

        let mut rows = Vec::new();
        for i in 0..25i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert(
                "status".into(),
                JsonValue::String(if i % 5 == 0 { "pending" } else { "paid" }.into()),
            );
            r.insert("amount".into(), JsonValue::Float(10.0 + i as f64));
            rows.push(r);
        }
        store.insert_rows("billing_events", rows).unwrap();
        // Auto-flush splits 25 rows into 3 segments (10, 10, 5); add 3 memtable rows too
        let mut mem_rows = Vec::new();
        for i in 25..28i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("status".into(), JsonValue::String("pending".into()));
            r.insert("amount".into(), JsonValue::Float(50.0));
            mem_rows.push(r);
        }
        store.insert_rows("billing_events", mem_rows).unwrap();
        assert_eq!(
            store
                .table_disk_stats("billing_events")
                .unwrap()
                .memtable_rows,
            3
        );

        // Mutator error must roll back cleanly (0 mutations applied!)
        let err = store.update_where(
            "billing_events",
            |r| r.get("status") == Some(&JsonValue::String("pending".into())),
            |_| Err(DbError::InvalidArgument("boom".into())),
            None,
            true,
            None,
        );
        assert!(err.is_err());

        // Successful UPDATE WHERE across both disk `.ctseg` segments AND memtable!
        let updated = store
            .update_where(
                "billing_events",
                |r| r.get("status") == Some(&JsonValue::String("pending".into())),
                |r| {
                    r.insert("status".into(), JsonValue::String("settled".into()));
                    r.insert("amount".into(), JsonValue::Float(999.0));
                    Ok(())
                },
                None,
                true,
                None,
            )
            .unwrap();
        // Pending ids: 0, 5, 10, 15, 20 (5 on disk) + 25, 26, 27 (3 in memtable) = 8
        assert_eq!(updated, 8);

        // 2. ReplacingMergeTree UPDATE WHERE (must not resurrect stale versions!)
        let rmt_schema = CustomTableSchema::new(
            "feature_flags",
            vec![
                CustomColDef::new("flag", CustomColType::String),
                CustomColDef::new("enabled", CustomColType::Bool),
                CustomColDef::new("_version", CustomColType::UInt64),
                CustomColDef::new("is_deleted", CustomColType::UInt64)
                    .with_default(JsonValue::Int(0)),
            ],
            CustomTableEngine::ReplacingMergeTree {
                version_col: Some("_version".into()),
                is_deleted_col: Some("is_deleted".into()),
            },
            vec!["flag".into()],
        );
        store.create_table(rmt_schema, false).unwrap();

        let mk_flag = |flag: &str, enabled: bool, ver: i64| {
            let mut r = CustomRow::new();
            r.insert("flag".into(), JsonValue::String(flag.into()));
            r.insert("enabled".into(), JsonValue::Bool(enabled));
            r.insert("_version".into(), JsonValue::Int(ver));
            r
        };
        store
            .insert_rows(
                "feature_flags",
                vec![mk_flag("dark_mode", false, 1), mk_flag("beta_ui", true, 1)],
            )
            .unwrap();
        store.flush_table("feature_flags").unwrap();
        store
            .insert_rows("feature_flags", vec![mk_flag("dark_mode", true, 2)])
            .unwrap();

        let rmt_updated = store
            .update_where(
                "feature_flags",
                |r| r.get("flag") == Some(&JsonValue::String("dark_mode".into())),
                |r| {
                    r.insert("enabled".into(), JsonValue::Bool(false));
                    Ok(())
                },
                None,
                true,
                None,
            )
            .unwrap();
        assert_eq!(rmt_updated, 1);

        // 3. RENAME TABLE: rejects reserved & existing names, succeeds cleanly
        assert!(store
            .rename_table("billing_events", "spans", None, true, None)
            .is_err());
        assert!(store
            .rename_table("billing_events", "feature_flags", None, true, None)
            .is_err());
        store
            .rename_table("billing_events", "billing_ledger", None, true, None)
            .unwrap();
        assert!(store.describe_table("billing_events").is_err());
        assert_eq!(
            store.describe_table("billing_ledger").unwrap().name,
            "billing_ledger"
        );
    }

    // Reopen and verify updates + rename survived restart!
    let store = CustomTableStore::open(&dir).unwrap();
    let ledger_rows = store.scan_rows("billing_ledger", false).unwrap();
    assert_eq!(ledger_rows.len(), 28);
    let settled_cnt = ledger_rows
        .iter()
        .filter(|r| {
            r.get("status") == Some(&JsonValue::String("settled".into()))
                && r.get("amount") == Some(&JsonValue::Float(999.0))
        })
        .count();
    assert_eq!(settled_cnt, 8);

    let flag_rows = store.scan_rows("feature_flags", true).unwrap();
    assert_eq!(flag_rows.len(), 2);
    let dm = flag_rows
        .iter()
        .find(|r| r["flag"] == JsonValue::String("dark_mode".into()))
        .unwrap();
    assert_eq!(dm["enabled"], JsonValue::Bool(false));

    // 4. TRUNCATE TABLE: clears all rows & segments while keeping schema, survives restart!
    store
        .truncate_table("nonexistent", true, None, true, None)
        .unwrap();
    assert!(store
        .truncate_table("nonexistent", false, None, true, None)
        .is_err());
    store
        .truncate_table("billing_ledger", false, None, true, None)
        .unwrap();
    let st = store.table_disk_stats("billing_ledger").unwrap();
    assert_eq!(st.segment_count, 0);
    assert_eq!(st.memtable_rows, 0);
    assert_eq!(store.scan_rows("billing_ledger", false).unwrap().len(), 0);

    drop(store);
    let after_trunc_reopen = CustomTableStore::open(&dir).unwrap();
    assert_eq!(
        after_trunc_reopen
            .scan_rows("billing_ledger", false)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        after_trunc_reopen
            .describe_table("billing_ledger")
            .unwrap()
            .columns
            .len(),
        3
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_json_dynamic_types_and_extra_column_promotion() {
    let dir = temp_test_dir("json_dynamic_extra");

    // 1. Type parsing round-trips
    assert_eq!(
        CustomColType::parse_type("JSON").unwrap(),
        CustomColType::Json
    );
    assert_eq!(
        CustomColType::parse_ch_type("JSON(max_dynamic_paths=256)").unwrap(),
        CustomColType::Json
    );
    assert_eq!(
        CustomColType::parse_ch_type("Object('json')").unwrap(),
        CustomColType::Json
    );
    assert_eq!(
        CustomColType::parse_ch_type("Dynamic").unwrap(),
        CustomColType::Dynamic
    );
    assert_eq!(
        CustomColType::parse_ch_type("Variant(String, Int64, Float64)").unwrap(),
        CustomColType::Variant(vec![
            CustomColType::String,
            CustomColType::Int64,
            CustomColType::Float64,
        ])
    );
    assert_eq!(CustomColType::Json.to_ch_type_str(), "JSON");
    assert_eq!(CustomColType::Dynamic.to_ch_type_str(), "Dynamic");

    {
        let store = CustomTableStore::open(&dir).unwrap();

        // Flexible table (allow_extra_columns = true by default)
        let flex_schema = CustomTableSchema::new(
            "rag_chunks",
            vec![
                CustomColDef::new("chunk_id", CustomColType::String),
                CustomColDef::new("meta", CustomColType::Json),
                CustomColDef::new("dyn_val", CustomColType::Dynamic),
            ],
            CustomTableEngine::MergeTree,
            vec!["chunk_id".into()],
        );
        assert!(flex_schema.allow_extra_columns);
        store.create_table(flex_schema, false).unwrap();

        let mut r1 = CustomRow::new();
        r1.insert("chunk_id".into(), JsonValue::String("c1".into()));
        // Insert JSON as serialized string -> coerced into structured JsonValue::Object!
        r1.insert(
            "meta".into(),
            JsonValue::String(r#"{"source":"wiki","nested":{"rank":1}}"#.into()),
        );
        r1.insert("dyn_val".into(), JsonValue::Int(42));
        // Undeclared extra columns!
        r1.insert("extra_region".into(), JsonValue::String("ap-south-1".into()));
        r1.insert("extra_latency_ms".into(), JsonValue::String("128".into()));

        let mut r2 = CustomRow::new();
        r2.insert("chunk_id".into(), JsonValue::String("c2".into()));
        let mut obj = BTreeMap::new();
        obj.insert("source".into(), JsonValue::String("pdf".into()));
        r2.insert("meta".into(), JsonValue::Object(obj));
        r2.insert(
            "dyn_val".into(),
            JsonValue::Array(vec![JsonValue::String("mixed".into()), JsonValue::Bool(true)]),
        );
        // No extra_latency_ms on r2 -> should materialize default after promotion!

        store.insert_rows("rag_chunks", vec![r1, r2]).unwrap();
        store.flush_table("rag_chunks").unwrap();

        // Strict table (allow_extra_columns = false) drops undeclared keys!
        let strict_schema = CustomTableSchema::new(
            "strict_tbl",
            vec![CustomColDef::new("id", CustomColType::Int64)],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        )
        .with_allow_extra_columns(false);
        store.create_table(strict_schema, false).unwrap();
        let mut sr = CustomRow::new();
        sr.insert("id".into(), JsonValue::Int(1));
        sr.insert("rogue_key".into(), JsonValue::String("drop_me".into()));
        store.insert_rows("strict_tbl", vec![sr]).unwrap();
        let strict_rows = store.scan_rows("strict_tbl", false).unwrap();
        assert!(!strict_rows[0].contains_key("rogue_key"));
    }

    // Reopen, check JSON/Dynamic/extra columns survived `.ctseg` flush, then PROMOTE extra column!
    let store = CustomTableStore::open(&dir).unwrap();
    let rows_before = store.scan_rows("rag_chunks", false).unwrap();
    assert_eq!(rows_before.len(), 2);
    let c1 = rows_before
        .iter()
        .find(|r| r["chunk_id"] == JsonValue::String("c1".into()))
        .unwrap();
    assert_eq!(
        c1["meta"].json_path("nested.rank"),
        Some(&JsonValue::Int(1))
    );
    assert_eq!(c1["dyn_val"], JsonValue::Int(42));
    assert_eq!(c1["extra_region"], JsonValue::String("ap-south-1".into()));
    assert_eq!(c1["extra_latency_ms"], JsonValue::String("128".into()));

    // Query undeclared extra column with projection!
    let proj = vec!["chunk_id".into(), "extra_region".into()];
    let extra_hits = store
        .scan_rows_filtered(
            "rag_chunks",
            false,
            &[CustomScanPredicate::eq(
                "extra_region",
                JsonValue::String("ap-south-1".into()),
            )],
            Some(&proj),
        )
        .unwrap();
    assert_eq!(extra_hits.len(), 1);
    assert_eq!(extra_hits[0]["chunk_id"], JsonValue::String("c1".into()));

    // Promote `extra_latency_ms` into a typed Int64 column with default 0!
    store
        .add_column(
            "rag_chunks",
            CustomColDef::new("extra_latency_ms", CustomColType::Int64)
                .with_default(JsonValue::Int(0)),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();

    let rows_after = store.scan_rows("rag_chunks", false).unwrap();
    let c1_after = rows_after
        .iter()
        .find(|r| r["chunk_id"] == JsonValue::String("c1".into()))
        .unwrap();
    let c2_after = rows_after
        .iter()
        .find(|r| r["chunk_id"] == JsonValue::String("c2".into()))
        .unwrap();
    assert_eq!(
        c1_after["extra_latency_ms"],
        JsonValue::Int(128),
        "historical extra value '128' must promote & coerce to Int64(128)!"
    );
    assert_eq!(
        c2_after["extra_latency_ms"],
        JsonValue::Int(0),
        "historical row lacking extra key must materialize default 0!"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_owner_tenant_rbac_isolation_on_all_schema_evolution_ops() {
    let dir = temp_test_dir("rbac_schema_ops");
    let store = CustomTableStore::open(&dir).unwrap();

    let schema = CustomTableSchema::new(
        "tenant_a_metrics",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("val", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_owner_role(Some("role_a".into()))
    .with_tenant_scope(Some("tenant_a".into()));
    store.create_table(schema, false).unwrap();

    let mut r = CustomRow::new();
    r.insert("id".into(), JsonValue::Int(1));
    r.insert("val".into(), JsonValue::String("v1".into()));
    store.insert_rows("tenant_a_metrics", vec![r]).unwrap();

    // Non-owner callers MUST be rejected with PermissionDenied on EVERY evolution/mutation op!
    for (role, tenant) in [
        (Some("role_b"), Some("tenant_b")),
        (Some("role_a"), Some("tenant_b")),
        (Some("role_b"), Some("tenant_a")),
    ] {
        assert!(matches!(
            store.add_column(
                "tenant_a_metrics",
                CustomColDef::new("x", CustomColType::Int64),
                AddColumnPosition::Last,
                false,
                role,
                false,
                tenant,
            ),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.drop_column("tenant_a_metrics", "val", false, role, false, tenant),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.modify_column(
                "tenant_a_metrics",
                "val",
                CustomColType::Int64,
                None,
                None,
                false,
                role,
                false,
                tenant,
            ),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.rename_column(
                "tenant_a_metrics",
                "val",
                "val2",
                false,
                role,
                false,
                tenant,
            ),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.clear_column("tenant_a_metrics", "val", false, role, false, tenant),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.update_where(
                "tenant_a_metrics",
                |_| true,
                |row| {
                    row.insert("val".into(), JsonValue::String("pwn".into()));
                    Ok(())
                },
                role,
                false,
                tenant,
            ),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.rename_table("tenant_a_metrics", "stolen", role, false, tenant),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.truncate_table("tenant_a_metrics", false, role, false, tenant),
            Err(DbError::PermissionDenied(_))
        ));
    }

    // Matching owner (role_a, tenant_a) succeeds across ALL operations!
    store
        .add_column(
            "tenant_a_metrics",
            CustomColDef::new("extra_c", CustomColType::Int64).with_default(JsonValue::Int(7)),
            AddColumnPosition::Last,
            false,
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();
    store
        .modify_column(
            "tenant_a_metrics",
            "extra_c",
            CustomColType::Float64,
            None,
            None,
            false,
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();
    store
        .rename_column(
            "tenant_a_metrics",
            "extra_c",
            "metric_f",
            false,
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();
    store
        .clear_column(
            "tenant_a_metrics",
            "metric_f",
            false,
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(
        store
            .update_where(
                "tenant_a_metrics",
                |_| true,
                |row| {
                    row.insert("val".into(), JsonValue::String("v2".into()));
                    Ok(())
                },
                Some("role_a"),
                false,
                Some("tenant_a"),
            )
            .unwrap(),
        1
    );
    store
        .drop_column(
            "tenant_a_metrics",
            "metric_f",
            false,
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();
    store
        .rename_table(
            "tenant_a_metrics",
            "tenant_a_metrics_v2",
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();
    store
        .truncate_table(
            "tenant_a_metrics_v2",
            false,
            Some("role_a"),
            false,
            Some("tenant_a"),
        )
        .unwrap();

    // Admin also succeeds regardless of tenant/role!
    assert!(store
        .drop_table_checked("tenant_a_metrics_v2", Some("superadmin"), true, None)
        .unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_legacy_v09_snap_backward_compat_and_export_import_state_bytes() {
    let dir = temp_test_dir("v09_compat_export_import");
    let ct_dir = dir.join("custom_tables");
    fs::create_dir_all(&ct_dir).unwrap();

    // 1. Hand-craft a genuine v0.9 catalog.json (NO col_id / schema_version / allow_extra_columns)
    //    + v0.9 CTSN v2 `.snap` + `.wal` with 1 stale seq (< next_seq) and 1 fresh seq (>= next_seq)!
    let v09_catalog = r#"{"tables":[{"columns":[{"name":"id","type":"Int64"},{"name":"msg","type":"String"}],"created_ns":1700000000,"engine":{"kind":"MergeTree"},"name":"legacy_logs","order_by":["id"]}],"version":1}"#;
    fs::write(ct_dir.join("catalog.json"), v09_catalog.as_bytes()).unwrap();

    let snap_payload = br#"{"next_seq":3,"rows":[{"data":{"id":1,"msg":"from_snap_1"},"seq":1},{"data":{"id":2,"msg":"from_snap_2"},"seq":2}]}"#;
    let snap_crc = crc32c(snap_payload);
    let mut snap_bytes = Vec::new();
    snap_bytes.extend_from_slice(b"CTSN");
    snap_bytes.extend_from_slice(&2u32.to_le_bytes()); // v2
    snap_bytes.extend_from_slice(&3u64.to_le_bytes()); // next_write_seq = 3
    snap_bytes.extend_from_slice(&(snap_payload.len() as u64).to_le_bytes());
    snap_bytes.extend_from_slice(&snap_crc.to_le_bytes());
    snap_bytes.extend_from_slice(snap_payload);
    fs::write(ct_dir.join("legacy_logs.snap"), &snap_bytes).unwrap();

    let wal_payload = br#"[{"data":{"id":2,"msg":"stale_dup"},"seq":2},{"data":{"id":3,"msg":"fresh_wal_3"},"seq":3}]"#;
    let wal_crc = crc32c(wal_payload);
    let mut wal_bytes = Vec::new();
    wal_bytes.extend_from_slice(b"CTWL");
    wal_bytes.extend_from_slice(&1u32.to_le_bytes());
    wal_bytes.push(1u8); // WAL_OP_INSERT_BATCH
    wal_bytes.extend_from_slice(&(wal_payload.len() as u32).to_le_bytes());
    wal_bytes.extend_from_slice(&wal_crc.to_le_bytes());
    wal_bytes.extend_from_slice(wal_payload);
    fs::write(ct_dir.join("legacy_logs.wal"), &wal_bytes).unwrap();

    // Open with v0.10 CustomTableStore: migrates `.snap` -> `.ctseg`, skips stale seq=2, keeps fresh seq=3!
    let store = CustomTableStore::open(&dir).unwrap();
    assert!(!ct_dir.join("legacy_logs.snap").exists());
    let rows = store.scan_rows("legacy_logs", false).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["msg"], JsonValue::String("from_snap_1".into()));
    assert_eq!(rows[1]["msg"], JsonValue::String("from_snap_2".into()));
    assert_eq!(rows[2]["msg"], JsonValue::String("fresh_wal_3".into()));

    // Evolve migrated table, flush, and test export_state_bytes -> import_state_bytes roundtrip!
    store
        .add_column(
            "legacy_logs",
            CustomColDef::new("env", CustomColType::String)
                .with_default(JsonValue::String("prod".into())),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    store
        .rename_column("legacy_logs", "msg", "message", false, None, true, None)
        .unwrap();
    store
        .clear_column("legacy_logs", "env", false, None, true, None)
        .unwrap();
    let mut r4 = CustomRow::new();
    r4.insert("id".into(), JsonValue::Int(4));
    r4.insert("message".into(), JsonValue::String("post_clear_4".into()));
    r4.insert("env".into(), JsonValue::String("staging".into()));
    r4.insert("extra_k".into(), JsonValue::String("extra_v".into()));
    store.insert_rows("legacy_logs", vec![r4]).unwrap();
    store.flush_all().unwrap();

    let exported = store.export_state_bytes().unwrap();

    let dir2 = temp_test_dir("v10_import_target");
    {
        let target = CustomTableStore::open(&dir2).unwrap();
        target.import_state_bytes(&exported).unwrap();
        let st = target.table_disk_stats("legacy_logs").unwrap();
        assert_eq!(st.segment_count, 1);
        assert_eq!(st.disk_rows, 4);
        assert_eq!(st.memtable_rows, 0);
    }

    // Reopen imported store from disk to verify full durability!
    let reopened = CustomTableStore::open(&dir2).unwrap();
    let imported_schema = reopened.describe_table("legacy_logs").unwrap();
    assert_eq!(imported_schema.schema_version, 4);
    assert!(imported_schema.allow_extra_columns);
    let imported_rows = reopened.scan_rows("legacy_logs", false).unwrap();
    assert_eq!(imported_rows.len(), 4);
    let row1 = imported_rows
        .iter()
        .find(|r| r["id"] == JsonValue::Int(1))
        .unwrap();
    assert_eq!(row1["message"], JsonValue::String("from_snap_1".into()));
    assert_eq!(row1["env"], JsonValue::String("prod".into()));
    let row4 = imported_rows
        .iter()
        .find(|r| r["id"] == JsonValue::Int(4))
        .unwrap();
    assert_eq!(row4["env"], JsonValue::String("staging".into()));
    assert_eq!(row4["extra_k"], JsonValue::String("extra_v".into()));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}


#[test]
fn test_json_modify_column_preserves_shredded_fields_across_restart_optimize_and_update() {
    use trajectdb::{DbConfig, TrajectDb};

    let expected_row1 = r#"{"a":{"b":"x"},"list":[1,2],"n":1}"#;
    let expected_row2 = r#"{"n":2}"#;

    let assert_string_rows = |db: &TrajectDb, tbl: &str, stage: &str| {
        let rows = db
            .query(&format!("SELECT id, j FROM {tbl} ORDER BY id"))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 2, "{stage}: row count");
        assert_eq!(rows[0][0], JsonValue::Int(1), "{stage}: row 1 id");
        assert_eq!(
            rows[0][1],
            JsonValue::String(expected_row1.into()),
            "{stage}: row 1 j"
        );
        assert_eq!(rows[1][0], JsonValue::Int(2), "{stage}: row 2 id");
        assert_eq!(
            rows[1][1],
            JsonValue::String(expected_row2.into()),
            "{stage}: row 2 j"
        );
        let cnt = db
            .query(&format!("SELECT count() FROM {tbl} WHERE j LIKE '%\"n\"%'"))
            .unwrap()
            .rows;
        assert_eq!(cnt, vec![vec![JsonValue::Int(2)]], "{stage}: LIKE count");
        let b_ids = db
            .query(&format!(
                "SELECT id FROM {tbl} WHERE j LIKE '%\"b\"%' ORDER BY id"
            ))
            .unwrap()
            .rows;
        assert_eq!(
            b_ids,
            vec![vec![JsonValue::Int(1)]],
            "{stage}: LIKE nested key"
        );
    };

    let assert_dynamic_rows = |db: &TrajectDb, tbl: &str, stage: &str| {
        let rows = db
            .query(&format!("SELECT id, j FROM {tbl} ORDER BY id"))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 2, "{stage}: row count");
        assert_eq!(
            rows[0][1].to_canonical_string(),
            expected_row1,
            "{stage}: Dynamic row 1"
        );
        assert_eq!(
            rows[1][1].to_canonical_string(),
            expected_row2,
            "{stage}: Dynamic row 2"
        );
    };

    // 1. Single-segment, two-segment, Nullable(String), Nullable(JSON)->Nullable(String),
    //    and Dynamic cases across ALTER, restart, and OPTIMIZE TABLE ... FINAL.
    let dir = temp_test_dir("json_modify_column_preserve");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        // Single-segment String example
        db.query("CREATE TABLE t (id Int64, j JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO t VALUES (1, '{"n":1,"a":{"b":"x"},"list":[1,2]}'), (2, '{"n":2}')"#,
        )
        .unwrap();
        db.query("ALTER TABLE t MODIFY COLUMN j String").unwrap();
        assert_string_rows(&db, "t", "single-seg after ALTER");

        // Two-segment String case
        db.query("CREATE TABLE t_two (id Int64, j JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(r#"INSERT INTO t_two VALUES (1, '{"n":1,"a":{"b":"x"},"list":[1,2]}')"#)
            .unwrap();
        db.custom_tables().flush_table("t_two").unwrap();
        db.query(r#"INSERT INTO t_two VALUES (2, '{"n":2}')"#)
            .unwrap();
        db.custom_tables().flush_table("t_two").unwrap();
        assert_eq!(
            db.custom_tables()
                .table_disk_stats("t_two")
                .unwrap()
                .segment_count,
            2,
            "t_two must have two flushed segment files"
        );
        db.query("ALTER TABLE t_two MODIFY COLUMN j String").unwrap();
        assert_string_rows(&db, "t_two", "two-seg after ALTER");

        // JSON -> Nullable(String)
        db.query("CREATE TABLE t_nstr (id Int64, j JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO t_nstr VALUES (1, '{"n":1,"a":{"b":"x"},"list":[1,2]}'), (2, '{"n":2}')"#,
        )
        .unwrap();
        db.query("ALTER TABLE t_nstr MODIFY COLUMN j Nullable(String)")
            .unwrap();
        assert_string_rows(&db, "t_nstr", "Nullable(String) after ALTER");

        // Nullable(JSON) -> Nullable(String) with NULL row
        db.query(
            "CREATE TABLE t_njson (id Int64, j Nullable(JSON)) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            r#"INSERT INTO t_njson VALUES (1, '{"n":1,"a":{"b":"x"},"list":[1,2]}'), (2, '{"n":2}'), (3, NULL)"#,
        )
        .unwrap();
        db.query("ALTER TABLE t_njson MODIFY COLUMN j Nullable(String)")
            .unwrap();
        let nj_rows = db
            .query("SELECT id, j FROM t_njson ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(nj_rows.len(), 3);
        assert_eq!(nj_rows[0][1], JsonValue::String(expected_row1.into()));
        assert_eq!(nj_rows[1][1], JsonValue::String(expected_row2.into()));
        assert_eq!(nj_rows[2][1], JsonValue::Null);
        assert_eq!(
            db.query(r#"SELECT count() FROM t_njson WHERE j LIKE '%"n"%'"#)
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(2)]]
        );

        // JSON -> Dynamic
        db.query("CREATE TABLE t_dyn (id Int64, j JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO t_dyn VALUES (1, '{"n":1,"a":{"b":"x"},"list":[1,2]}'), (2, '{"n":2}')"#,
        )
        .unwrap();
        db.query("ALTER TABLE t_dyn MODIFY COLUMN j Dynamic").unwrap();
        assert_dynamic_rows(&db, "t_dyn", "Dynamic after ALTER");

        // Separate table for UPDATE before OPTIMIZE
        db.query("CREATE TABLE t_upd (id Int64, j JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO t_upd VALUES (1, '{"n":1,"a":{"b":"x"},"list":[1,2]}'), (2, '{"n":2}')"#,
        )
        .unwrap();
        db.query("ALTER TABLE t_upd MODIFY COLUMN j String").unwrap();
    }

    // Restart check before OPTIMIZE
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_string_rows(&db, "t", "single-seg after restart");
        assert_string_rows(&db, "t_two", "two-seg after restart");
        assert_string_rows(&db, "t_nstr", "Nullable(String) after restart");
        assert_dynamic_rows(&db, "t_dyn", "Dynamic after restart");

        let nj_rows = db
            .query("SELECT id, j FROM t_njson ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(nj_rows.len(), 3);
        assert_eq!(nj_rows[0][1], JsonValue::String(expected_row1.into()));
        assert_eq!(nj_rows[1][1], JsonValue::String(expected_row2.into()));
        assert_eq!(nj_rows[2][1], JsonValue::Null);

        // UPDATE on t_upd while its segment still carries shredded sub-columns
        db.query("UPDATE t_upd SET j = '' WHERE id = 2").unwrap();
        let upd_rows = db
            .query("SELECT id, j FROM t_upd ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(upd_rows.len(), 2);
        assert_eq!(upd_rows[0][1], JsonValue::String(expected_row1.into()));
        assert_eq!(upd_rows[1][1], JsonValue::String(String::new()));
        assert_eq!(
            db.query(r#"SELECT count() FROM t_upd WHERE j LIKE '%"n"%'"#)
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]]
        );

        // OPTIMIZE TABLE ... FINAL on all tables
        for tbl in ["t", "t_two", "t_nstr", "t_njson", "t_dyn"] {
            db.query(&format!("OPTIMIZE TABLE {tbl} FINAL")).unwrap();
        }
        assert_string_rows(&db, "t", "single-seg after OPTIMIZE");
        assert_string_rows(&db, "t_two", "two-seg after OPTIMIZE");
        assert_string_rows(&db, "t_nstr", "Nullable(String) after OPTIMIZE");
        assert_dynamic_rows(&db, "t_dyn", "Dynamic after OPTIMIZE");
        let nj_rows = db
            .query("SELECT id, j FROM t_njson ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(nj_rows.len(), 3);
        assert_eq!(nj_rows[0][1], JsonValue::String(expected_row1.into()));
        assert_eq!(nj_rows[1][1], JsonValue::String(expected_row2.into()));
        assert_eq!(nj_rows[2][1], JsonValue::Null);
    }

    // Restart after OPTIMIZE and UPDATE
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_string_rows(&db, "t", "single-seg after OPTIMIZE+restart");
        assert_string_rows(&db, "t_two", "two-seg after OPTIMIZE+restart");
        assert_string_rows(&db, "t_nstr", "Nullable(String) after OPTIMIZE+restart");
        assert_dynamic_rows(&db, "t_dyn", "Dynamic after OPTIMIZE+restart");
        let upd_rows = db
            .query("SELECT id, j FROM t_upd ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(upd_rows.len(), 2);
        assert_eq!(upd_rows[0][1], JsonValue::String(expected_row1.into()));
        assert_eq!(upd_rows[1][1], JsonValue::String(String::new()));
    }

    let _ = fs::remove_dir_all(&dir);
}
