//! End-to-end tests for P0-6 zero-`RowMap` `.ctseg` columnar filter + projection +
//! limit pushdown (`CustomTableStore::read_rows_filtered`) and zero-`RowMap` filtered
//! columnar aggregation (`CustomTableStore::aggregate_columnar_fast_filtered`).
//!
//! Covers:
//! - 20,000-row `trajectory_items` table (`ReplacingMergeTree` + `OPTIMIZE TABLE ... FINAL`)
//!   with heavy payload columns skipped during filter + projection + `LIMIT`, verifying 100%
//!   exactness vs full `scan_rows` AND `< 5ms` latency.
//! - 20,000-row `usage_apicalllog` table with `aggregate_columnar_fast_filtered` (ungrouped
//!   and `GROUP BY`, `COUNT(*)`, `COUNT(col)`, `UNIQ`, `SUM`, `AVG`, `MIN`, `MAX`), verifying
//!   100% exactness vs full `scan_rows` AND `< 5ms` latency.
//! - Uncompacted `ReplacingMergeTree` (`clean_deduped == false`) LWW exactness across
//!   multiple `.ctseg` segments + memtable updates/tombstones (verifying safe pre-LWW PK
//!   pushdown with zero zombie resurrection and clean `Ok(None)` fallback on fast agg).
//! - `MergeTree` multi-segment + in-memory `memtable` filtering & zone-map segment pruning
//!   (including string `DateTime64` and numeric range pruning).
//! - Online schema evolution (`ADD COLUMN`, `MODIFY COLUMN`, `CLEAR COLUMN`, `__extra`
//!   promotion) exactness under `read_rows_filtered`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use trajectdb::{DbConfig, TrajectDb};
use trajectdb::codec::json::JsonValue;
use trajectdb::storage::custom_tables::{
    AddColumnPosition, CtColPred, CustomColDef, CustomColType, CustomFastAgg, CustomRow,
    CustomTableEngine, CustomTableSchema, CustomTableStore,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v104_ctseg_pushdown_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn project_row(row: &CustomRow, cols: &[String]) -> CustomRow {
    let mut out = CustomRow::new();
    for c in cols {
        if let Some(v) = row.get(c) {
            out.insert(c.clone(), v.clone());
        }
    }
    out
}

fn assert_f64_close(actual: f64, expected: f64, label: &str) {
    let diff = (actual - expected).abs();
    let tol = 1e-6 * expected.abs().max(1.0);
    assert!(
        diff <= tol,
        "{label}: expected {expected}, got {actual} (diff={diff}, tol={tol})"
    );
}

#[test]
fn test_trajectory_items_20k_filtered_pushdown_exactness_and_speed() {
    let dir = temp_test_dir("traj_20k");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Create a 20,000-row `trajectory_items` table with a heavy `content` payload column.
    let schema = CustomTableSchema::new(
        "trajectory_items",
        vec![
            CustomColDef::new("project_id", CustomColType::Uuid),
            CustomColDef::new("scope_id", CustomColType::String),
            CustomColDef::new("item_hash", CustomColType::String),
            CustomColDef::new(
                "item_type",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new(
                "role",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("content", CustomColType::String),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
            CustomColDef::new("token_count", CustomColType::Int64),
            CustomColDef::new("cost_usd", CustomColType::Float64),
            CustomColDef::new(
                "optional_tag",
                CustomColType::Nullable(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("_version", CustomColType::UInt64).with_default(JsonValue::Int(1)),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_version".into()),
            is_deleted_col: None,
        },
        vec!["project_id".into(), "scope_id".into(), "item_hash".into()],
    );
    db.custom_tables().create_table(schema, false).unwrap();

    // Insert 20,000 synthetic rows across 40 projects with ~1.5 KiB `content` payload each (~30 MiB).
    let payload_pad = "x".repeat(1500);
    let mut rows = Vec::with_capacity(20_000);
    for i in 0..20_000usize {
        let proj = format!("00000000-0000-4000-8000-{:012}", i % 40);
        let scope = format!("scope_{:04}", i % 500);
        let hash = format!("{i:032x}");
        let day = 1 + (i % 28);
        let hour = (i / 28) % 24;
        let min = (i / 672) % 60;
        let created_at = format!("2026-11-{day:02} {hour:02}:{min:02}:00.000000");
        let token_count = (i % 2000) as i64;
        let cost_usd = ((i % 1000) as f64) * 0.001;
        let mut r = CustomRow::new();
        r.insert("project_id".into(), JsonValue::String(proj));
        r.insert("scope_id".into(), JsonValue::String(scope));
        r.insert("item_hash".into(), JsonValue::String(hash));
        r.insert(
            "item_type".into(),
            JsonValue::String(if i % 2 == 0 { "message" } else { "tool_call" }.into()),
        );
        r.insert(
            "role".into(),
            JsonValue::String(if i % 3 == 0 { "assistant" } else { "user" }.into()),
        );
        r.insert(
            "content".into(),
            JsonValue::String(format!("synthetic_item_{i}_{payload_pad}")),
        );
        r.insert("created_at".into(), JsonValue::String(created_at));
        r.insert("token_count".into(), JsonValue::Int(token_count));
        r.insert("cost_usd".into(), JsonValue::Float(cost_usd));
        r.insert(
            "optional_tag".into(),
            if i % 5 == 0 {
                JsonValue::String(format!("tag_{}", i % 10))
            } else {
                JsonValue::Null
            },
        );
        r.insert("_version".into(), JsonValue::Int(1));
        rows.push(r);
    }
    db.custom_tables()
        .insert_rows("trajectory_items", rows)
        .unwrap();

    // Run `OPTIMIZE TABLE trajectory_items FINAL` so `clean_deduped == true`!
    db.query("OPTIMIZE TABLE trajectory_items FINAL").unwrap();

    // Ground truth via full `scan_rows`.
    let full_rows = db
        .custom_tables()
        .scan_rows("trajectory_items", true)
        .unwrap();
    assert_eq!(full_rows.len(), 20_000);

    let target_proj = "00000000-0000-4000-8000-000000000007".to_string();
    let cutoff_ts = "2026-11-15 00:00:00.000000".to_string();
    let needed = vec![
        "project_id".to_string(),
        "scope_id".to_string(),
        "item_hash".to_string(),
        "created_at".to_string(),
        "token_count".to_string(),
    ];

    let preds = vec![
        CtColPred::EqStr("project_id".into(), target_proj.clone()),
        CtColPred::GteStr("created_at".into(), cutoff_ts.clone()),
    ];

    // 1. Exactness without LIMIT (must match full scan 100% row-for-row).
    let filtered_all = db
        .custom_tables()
        .read_rows_filtered("trajectory_items", &preds, Some(&needed), None)
        .unwrap();
    let expected_all: Vec<CustomRow> = full_rows
        .iter()
        .filter(|r| {
            r.get("project_id").and_then(|v| v.as_str()) == Some(target_proj.as_str())
                && r.get("created_at").and_then(|v| v.as_str()) >= Some(cutoff_ts.as_str())
        })
        .map(|r| project_row(r, &needed))
        .collect();
    assert!(!expected_all.is_empty());
    assert_eq!(filtered_all, expected_all);
    // Verify heavy `content` column was never materialized!
    assert!(filtered_all.iter().all(|r| !r.contains_key("content")));

    // 2. Exactness + latency WITH `limit` + `needed_cols` (warm pass < 5ms!).
    let _warm = db
        .custom_tables()
        .read_rows_filtered("trajectory_items", &preds, Some(&needed), Some(20))
        .unwrap();
    let t0 = Instant::now();
    let filtered_lim = db
        .custom_tables()
        .read_rows_filtered("trajectory_items", &preds, Some(&needed), Some(20))
        .unwrap();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[bench] trajectory_items 20k read_rows_filtered (EqStr+GteStr+limit+proj): {elapsed_ms:.3}ms"
    );
    assert_eq!(filtered_lim.len(), 20);
    assert_eq!(filtered_lim, expected_all[..20]);
    let budget_ms = if cfg!(debug_assertions) { 100.0 } else { 5.0 };
    assert!(
        elapsed_ms < budget_ms,
        "read_rows_filtered (20k rows, EqStr+GteStr+limit+projection) took {elapsed_ms:.3}ms, expected < {budget_ms:.1}ms"
    );

    // 3. Test ALL remaining `CtColPred` variants: InStr (small <= 8 & large > 8),
    //    GtStr, LteStr, LtStr, EqNum, GteNum, LteNum, GtNum, LtNum, IsNotNull.
    let small_in: Vec<String> = (1..=3)
        .map(|p| format!("00000000-0000-4000-8000-{p:012}"))
        .collect();
    let large_in: Vec<String> = (0..12)
        .map(|p| format!("00000000-0000-4000-8000-{p:012}"))
        .collect();
    let rich_preds = vec![
        CtColPred::InStr("project_id".into(), large_in.clone()),
        CtColPred::GtStr("created_at".into(), "2026-11-10 00:00:00.000000".into()),
        CtColPred::LtStr("created_at".into(), "2026-11-20 00:00:00.000000".into()),
        CtColPred::GteNum("token_count".into(), 200.0),
        CtColPred::LteNum("token_count".into(), 900.0),
        CtColPred::GtNum("cost_usd".into(), 0.15),
        CtColPred::LtNum("cost_usd".into(), 0.75),
        CtColPred::IsNotNull("optional_tag".into()),
    ];
    let rich_got = db
        .custom_tables()
        .read_rows_filtered("trajectory_items", &rich_preds, Some(&needed), None)
        .unwrap();
    let rich_expected: Vec<CustomRow> = full_rows
        .iter()
        .filter(|r| {
            let pid = r.get("project_id").and_then(|v| v.as_str()).unwrap_or("");
            let ts = r.get("created_at").and_then(|v| v.as_str()).unwrap_or("");
            let tc = r.get("token_count").and_then(|v| v.as_f64()).unwrap_or(-1.0);
            let cost = r.get("cost_usd").and_then(|v| v.as_f64()).unwrap_or(-1.0);
            let tag_ok = !matches!(r.get("optional_tag"), None | Some(JsonValue::Null));
            large_in.iter().any(|x| x == pid)
                && ts > "2026-11-10 00:00:00.000000"
                && ts < "2026-11-20 00:00:00.000000"
                && (200.0..=900.0).contains(&tc)
                && cost > 0.15
                && cost < 0.75
                && tag_ok
        })
        .map(|r| project_row(r, &needed))
        .collect();
    assert!(!rich_expected.is_empty());
    assert_eq!(rich_got, rich_expected);

    // Small `InStr` + `EqNum` + case-insensitive column name resolution.
    let small_preds = vec![
        CtColPred::InStr("PROJECT_ID".into(), small_in.clone()),
        CtColPred::EqNum("TOKEN_COUNT".into(), 401.0),
    ];
    let small_got = db
        .custom_tables()
        .read_rows_filtered("trajectory_items", &small_preds, Some(&needed), None)
        .unwrap();
    let small_expected: Vec<CustomRow> = full_rows
        .iter()
        .filter(|r| {
            let pid = r.get("project_id").and_then(|v| v.as_str()).unwrap_or("");
            let tc = r.get("token_count").and_then(|v| v.as_f64()).unwrap_or(-1.0);
            small_in.iter().any(|x| x == pid) && tc == 401.0
        })
        .map(|r| project_row(r, &needed))
        .collect();
    assert!(!small_expected.is_empty());
    assert_eq!(small_got, small_expected);

    // Edge cases: empty `InStr`, zero-match predicate, `limit: Some(0)`, empty projection.
    assert!(
        db.custom_tables()
            .read_rows_filtered(
                "trajectory_items",
                &[CtColPred::InStr("project_id".into(), vec![])],
                Some(&needed),
                None,
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        db.custom_tables()
            .read_rows_filtered(
                "trajectory_items",
                &[CtColPred::EqStr("project_id".into(), "no-such-proj".into())],
                Some(&needed),
                Some(10),
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        db.custom_tables()
            .read_rows_filtered("trajectory_items", &preds, Some(&needed), Some(0))
            .unwrap()
            .is_empty()
    );
    let empty_proj = db
        .custom_tables()
        .read_rows_filtered("trajectory_items", &preds, Some(&[]), Some(5))
        .unwrap();
    assert_eq!(empty_proj.len(), 5);
    assert!(empty_proj.iter().all(|r| r.is_empty()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_usage_apicalllog_20k_filtered_columnar_agg_exactness_and_speed() {
    let dir = temp_test_dir("usage_agg_20k");
    let store = CustomTableStore::open(&dir).unwrap();

    let schema = CustomTableSchema::new(
        "usage_apicalllog",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("project_id", CustomColType::Uuid),
            CustomColDef::new("organization_id", CustomColType::Uuid),
            CustomColDef::new("status", CustomColType::String),
            CustomColDef::new("cost", CustomColType::Float64),
            CustomColDef::new(
                "input_token_count",
                CustomColType::Nullable(Box::new(CustomColType::UInt32)),
            ),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
            CustomColDef::new("config", CustomColType::String),
            CustomColDef::new("_peerdb_version", CustomColType::Int64)
                .with_default(JsonValue::Int(1)),
            CustomColDef::new("_peerdb_is_deleted", CustomColType::UInt8)
                .with_default(JsonValue::Int(0)),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_peerdb_version".into()),
            is_deleted_col: Some("_peerdb_is_deleted".into()),
        },
        vec!["organization_id".into(), "created_at".into(), "id".into()],
    );
    store.create_table(schema, false).unwrap();

    let statuses = ["completed", "failed", "pending", "refunded"];
    let big_cfg = format!("{{\"blob\":\"{}\"}}", "c".repeat(1200));
    let mut rows = Vec::with_capacity(20_000);
    for i in 0..20_000usize {
        let proj = format!("proj-{:03}", i % 25);
        let org = format!("org-{:03}", i % 10);
        let st = statuses[i % statuses.len()];
        let day = 1 + (i % 28);
        let created_at = format!("2026-11-{day:02} 12:00:00.000000");
        let cost = ((i % 250) as f64) * 0.05 + 0.01;
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(i as i64));
        r.insert("project_id".into(), JsonValue::String(proj));
        r.insert("organization_id".into(), JsonValue::String(org));
        r.insert("status".into(), JsonValue::String(st.into()));
        r.insert("cost".into(), JsonValue::Float(cost));
        r.insert(
            "input_token_count".into(),
            if i % 4 == 0 {
                JsonValue::Null
            } else {
                JsonValue::Int((100 + (i % 500)) as i64)
            },
        );
        r.insert("created_at".into(), JsonValue::String(created_at));
        r.insert("config".into(), JsonValue::String(big_cfg.clone()));
        r.insert("_peerdb_version".into(), JsonValue::Int(1));
        r.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
        rows.push(r);
    }
    store.insert_rows("usage_apicalllog", rows).unwrap();
    store.compact_table("usage_apicalllog").unwrap();

    let full_rows = store.scan_rows("usage_apicalllog", true).unwrap();
    assert_eq!(full_rows.len(), 20_000);

    // 1. Ungrouped filtered columnar aggregation: COUNT(*), COUNT(col), SUM, AVG, MIN, MAX.
    let preds = vec![
        CtColPred::EqStr("project_id".into(), "proj-003".into()),
        CtColPred::GteStr("created_at".into(), "2026-11-10 00:00:00.000000".into()),
    ];
    let aggs = vec![
        CustomFastAgg::CountStar,
        CustomFastAgg::CountCol("input_token_count".into()),
        CustomFastAgg::SumCol("cost".into()),
        CustomFastAgg::AvgCol("cost".into()),
        CustomFastAgg::MinCol("cost".into()),
        CustomFastAgg::MaxCol("cost".into()),
    ];

    // Warm once, then benchmark `< 5ms`!
    let _warm = store
        .aggregate_columnar_fast_filtered("usage_apicalllog", true, &preds, None, &aggs)
        .unwrap();
    let t0 = Instant::now();
    let fast = store
        .aggregate_columnar_fast_filtered("usage_apicalllog", true, &preds, None, &aggs)
        .unwrap()
        .expect("compacted table must use zero-RowMap columnar fast agg");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[bench] usage_apicalllog 20k aggregate_columnar_fast_filtered: {elapsed_ms:.3}ms"
    );
    let budget_ms = if cfg!(debug_assertions) { 100.0 } else { 5.0 };
    assert!(
        elapsed_ms < budget_ms,
        "aggregate_columnar_fast_filtered (20k rows) took {elapsed_ms:.3}ms, expected < {budget_ms:.1}ms"
    );

    let matched: Vec<&CustomRow> = full_rows
        .iter()
        .filter(|r| {
            r.get("project_id").and_then(|v| v.as_str()) == Some("proj-003")
                && r.get("created_at").and_then(|v| v.as_str())
                    >= Some("2026-11-10 00:00:00.000000")
        })
        .collect();
    assert!(!matched.is_empty());
    let exp_cnt = matched.len() as i64;
    let exp_non_null_tok = matched
        .iter()
        .filter(|r| !matches!(r.get("input_token_count"), None | Some(JsonValue::Null)))
        .count() as i64;
    let costs: Vec<f64> = matched
        .iter()
        .map(|r| r.get("cost").and_then(|v| v.as_f64()).unwrap())
        .collect();
    let exp_sum: f64 = costs.iter().sum();
    let exp_avg = exp_sum / (costs.len() as f64);
    let exp_min = costs.iter().copied().fold(f64::INFINITY, f64::min);
    let exp_max = costs.iter().copied().fold(f64::NEG_INFINITY, f64::max);

    assert_eq!(fast.len(), 1);
    assert_eq!(fast[0].0, None);
    assert_eq!(fast[0].1[0], JsonValue::Int(exp_cnt));
    assert_eq!(fast[0].1[1], JsonValue::Int(exp_non_null_tok));
    assert_f64_close(fast[0].1[2].as_f64().unwrap(), exp_sum, "ungrouped SUM");
    assert_f64_close(fast[0].1[3].as_f64().unwrap(), exp_avg, "ungrouped AVG");
    assert_f64_close(fast[0].1[4].as_f64().unwrap(), exp_min, "ungrouped MIN");
    assert_f64_close(fast[0].1[5].as_f64().unwrap(), exp_max, "ungrouped MAX");

    // 2. Filtered `GROUP BY status` with `InStr` + `GteNum` + `IsNotNull`.
    let gb_preds = vec![
        CtColPred::InStr("project_id".into(), vec!["proj-001".into(), "proj-002".into()]),
        CtColPred::GteNum("cost".into(), 2.0),
        CtColPred::IsNotNull("input_token_count".into()),
    ];
    let gb_aggs = vec![
        CustomFastAgg::CountStar,
        CustomFastAgg::SumCol("cost".into()),
        CustomFastAgg::AvgCol("cost".into()),
        CustomFastAgg::UniqCol("organization_id".into()),
    ];
    let gb_fast = store
        .aggregate_columnar_fast_filtered(
            "usage_apicalllog",
            true,
            &gb_preds,
            Some("status"),
            &gb_aggs,
        )
        .unwrap()
        .expect("grouped filtered agg must stay zero-RowMap");

    let mut exp_by_status: HashMap<String, (i64, f64)> = HashMap::new();
    for r in &full_rows {
        let pid = r.get("project_id").and_then(|v| v.as_str()).unwrap_or("");
        let cost = r.get("cost").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let tok_ok = !matches!(r.get("input_token_count"), None | Some(JsonValue::Null));
        if (pid == "proj-001" || pid == "proj-002") && cost >= 2.0 && tok_ok {
            let st = r.get("status").and_then(|v| v.as_str()).unwrap().to_string();
            let entry = exp_by_status.entry(st).or_insert((0, 0.0));
            entry.0 += 1;
            entry.1 += cost;
        }
    }
    assert_eq!(gb_fast.len(), exp_by_status.len());
    for (gk, vals) in gb_fast {
        let st = gk.and_then(|v| v.as_str().map(str::to_string)).unwrap();
        let (ec, es) = exp_by_status[&st];
        assert_eq!(vals[0], JsonValue::Int(ec));
        assert_f64_close(vals[1].as_f64().unwrap(), es, "grouped SUM");
        assert_f64_close(vals[2].as_f64().unwrap(), es / (ec as f64), "grouped AVG");
        assert!(vals[3].as_i64().unwrap() >= 1);
    }

    // 3. Zero-match filtered agg: ungrouped returns COUNT=0, SUM=Null; grouped returns empty.
    let zero_preds = vec![CtColPred::EqStr("project_id".into(), "proj-999".into())];
    let z_ungrouped = store
        .aggregate_columnar_fast_filtered("usage_apicalllog", true, &zero_preds, None, &aggs)
        .unwrap()
        .unwrap();
    assert_eq!(z_ungrouped.len(), 1);
    assert_eq!(z_ungrouped[0].1[0], JsonValue::Int(0));
    assert_eq!(z_ungrouped[0].1[2], JsonValue::Null);
    let z_grouped = store
        .aggregate_columnar_fast_filtered(
            "usage_apicalllog",
            true,
            &zero_preds,
            Some("status"),
            &aggs,
        )
        .unwrap()
        .unwrap();
    assert!(z_grouped.is_empty());

    // 4. Filtered `COUNT(*)` shortcut!
    let cnt_only = store
        .aggregate_columnar_fast_filtered(
            "usage_apicalllog",
            true,
            &preds,
            None,
            &[CustomFastAgg::CountStar],
        )
        .unwrap()
        .unwrap();
    assert_eq!(cnt_only[0].1[0], JsonValue::Int(exp_cnt));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_uncompacted_replacing_mergetree_lww_exactness_and_pre_pk_filter() {
    let dir = temp_test_dir("uncompacted_lww");
    let store = CustomTableStore::open(&dir).unwrap();

    let schema = CustomTableSchema::new(
        "items_lww",
        vec![
            CustomColDef::new("project_id", CustomColType::String),
            CustomColDef::new("item_id", CustomColType::String),
            CustomColDef::new("status", CustomColType::String),
            CustomColDef::new("amount", CustomColType::Float64),
            CustomColDef::new("_version", CustomColType::UInt64),
            CustomColDef::new("is_deleted", CustomColType::UInt8),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_version".into()),
            is_deleted_col: Some("is_deleted".into()),
        },
        vec!["project_id".into(), "item_id".into()],
    );
    store.create_table(schema, false).unwrap();

    let mk = |p: &str, id: &str, st: &str, amt: f64, ver: i64, del: i64| -> CustomRow {
        let mut r = CustomRow::new();
        r.insert("project_id".into(), JsonValue::String(p.into()));
        r.insert("item_id".into(), JsonValue::String(id.into()));
        r.insert("status".into(), JsonValue::String(st.into()));
        r.insert("amount".into(), JsonValue::Float(amt));
        r.insert("_version".into(), JsonValue::Int(ver));
        r.insert("is_deleted".into(), JsonValue::Int(del));
        r
    };

    // Segment 1: v1 rows across p1 and p2.
    store
        .insert_rows(
            "items_lww",
            vec![
                mk("p1", "a", "open", 10.0, 1, 0),
                mk("p1", "b", "open", 20.0, 1, 0),
                mk("p1", "c", "open", 30.0, 1, 0),
                mk("p2", "x", "open", 40.0, 1, 0),
            ],
        )
        .unwrap();
    store.flush_table("items_lww").unwrap();

    // Segment 2: v2 updates `p1/a` from "open" -> "closed" (non-PK change!) and tombstones `p1/b`.
    store
        .insert_rows(
            "items_lww",
            vec![
                mk("p1", "a", "closed", 15.0, 2, 0),
                mk("p1", "b", "open", 20.0, 2, 1),
            ],
        )
        .unwrap();
    store.flush_table("items_lww").unwrap();

    // Memtable (unflushed!): v3 updates `p1/c` amount to 35.0 and adds `p1/d`.
    store
        .insert_rows(
            "items_lww",
            vec![
                mk("p1", "c", "open", 35.0, 3, 0),
                mk("p1", "d", "open", 50.0, 1, 0),
            ],
        )
        .unwrap();

    // Uncompacted ReplacingMergeTree MUST return Ok(None) from `aggregate_columnar_fast_filtered`
    // so LWW exactness is NEVER compromised!
    let fast_none = store
        .aggregate_columnar_fast_filtered(
            "items_lww",
            true,
            &[CtColPred::EqStr("project_id".into(), "p1".into())],
            None,
            &[CustomFastAgg::SumCol("amount".into())],
        )
        .unwrap();
    assert!(fast_none.is_none());

    // Filtering by PK (`project_id = 'p1'`) + non-PK (`status = 'open'`) MUST NOT resurrect
    // `p1/a` (whose v1 was "open" but v2 changed it to "closed") OR `p1/b` (tombstoned in v2)!
    let needed = vec!["item_id".into(), "status".into(), "amount".into()];
    let got = store
        .read_rows_filtered(
            "items_lww",
            &[
                CtColPred::EqStr("project_id".into(), "p1".into()),
                CtColPred::EqStr("status".into(), "open".into()),
            ],
            Some(&needed),
            None,
        )
        .unwrap();
    let expected: Vec<CustomRow> = store
        .scan_rows("items_lww", true)
        .unwrap()
        .into_iter()
        .filter(|r| {
            r.get("project_id").and_then(|v| v.as_str()) == Some("p1")
                && r.get("status").and_then(|v| v.as_str()) == Some("open")
        })
        .map(|r| project_row(&r, &needed))
        .collect();
    assert_eq!(got, expected);
    assert_eq!(got.len(), 2); // only `p1/c` (35.0) and `p1/d` (50.0)
    assert_eq!(got[0].get("item_id"), Some(&JsonValue::String("c".into())));
    assert_eq!(got[0].get("amount"), Some(&JsonValue::Float(35.0)));
    assert_eq!(got[1].get("item_id"), Some(&JsonValue::String("d".into())));
    assert_eq!(got[1].get("amount"), Some(&JsonValue::Float(50.0)));

    // After `compact_table`, `clean_deduped == true` -> fast agg MUST now succeed with exact sum!
    store.compact_table("items_lww").unwrap();
    let fast_ok = store
        .aggregate_columnar_fast_filtered(
            "items_lww",
            true,
            &[
                CtColPred::EqStr("project_id".into(), "p1".into()),
                CtColPred::EqStr("status".into(), "open".into()),
            ],
            None,
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("amount".into()),
            ],
        )
        .unwrap()
        .expect("compacted table must use fast filtered agg");
    assert_eq!(fast_ok[0].1[0], JsonValue::Int(2));
    assert_f64_close(fast_ok[0].1[1].as_f64().unwrap(), 85.0, "post-compact SUM");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mergetree_segments_plus_memtable_and_zonemap_pruning() {
    let dir = temp_test_dir("mt_memtable_zm");
    let store = CustomTableStore::open(&dir)
        .unwrap()
        .with_memtable_max_rows(200);

    let schema = CustomTableSchema::new(
        "events_mt",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("tenant", CustomColType::String),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
            CustomColDef::new("latency_ms", CustomColType::Float64),
        ],
        CustomTableEngine::MergeTree,
        vec!["tenant".into(), "created_at".into()],
    );
    store.create_table(schema, false).unwrap();

    // Flush 4 disjoint segments of 200 rows each (days 01..04), then leave 50 rows in memtable (day 05).
    for seg_day in 1..=4usize {
        let mut batch = Vec::with_capacity(200);
        for j in 0..200usize {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int((seg_day * 1000 + j) as i64));
            r.insert(
                "tenant".into(),
                JsonValue::String(format!("t_{:02}", seg_day)),
            );
            r.insert(
                "created_at".into(),
                JsonValue::String(format!("2026-11-{seg_day:02} 00:{:02}:00.000000", j % 60)),
            );
            r.insert("latency_ms".into(), JsonValue::Float((seg_day * 100 + j) as f64));
            batch.push(r);
        }
        store.insert_rows("events_mt", batch).unwrap();
    }
    // 50 unflushed rows in memtable (day 05, tenant t_04 & t_05).
    let mut mem_batch = Vec::with_capacity(50);
    for j in 0..50usize {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int((5000 + j) as i64));
        r.insert(
            "tenant".into(),
            JsonValue::String(if j < 20 { "t_04" } else { "t_05" }.into()),
        );
        r.insert(
            "created_at".into(),
            JsonValue::String(format!("2026-11-05 00:{:02}:00.000000", j % 60)),
        );
        r.insert("latency_ms".into(), JsonValue::Float((500 + j) as f64));
        mem_batch.push(r);
    }
    store.insert_rows("events_mt", mem_batch).unwrap();

    let stats_before = store.table_disk_stats("events_mt").unwrap();
    assert_eq!(stats_before.segment_count, 4);
    assert_eq!(stats_before.memtable_rows, 50);

    // Query day >= 2026-11-04: MUST zone-map prune segments 1, 2, 3 (3 of 4 segments!) AND include memtable!
    let preds = vec![CtColPred::GteStr(
        "created_at".into(),
        "2026-11-04 00:00:00.000000".into(),
    )];
    let got = store
        .read_rows_filtered("events_mt", &preds, None, None)
        .unwrap();
    assert_eq!(got.len(), 250); // 200 from seg 4 + 50 from memtable
    let stats_after = store.table_disk_stats("events_mt").unwrap();
    assert_eq!(
        stats_after.last_scan_segments_pruned, 3,
        "DateTime64 string zone map must prune 3 out of 4 segments!"
    );

    // Filtered columnar agg over segments + memtable simultaneously!
    let agg_preds = vec![CtColPred::EqStr("tenant".into(), "t_04".into())];
    let agg_res = store
        .aggregate_columnar_fast_filtered(
            "events_mt",
            true,
            &agg_preds,
            None,
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::MinCol("latency_ms".into()),
                CustomFastAgg::MaxCol("latency_ms".into()),
            ],
        )
        .unwrap()
        .expect("MergeTree supports fast filtered agg even with active memtable");
    assert_eq!(agg_res[0].1[0], JsonValue::Int(220)); // 200 disk + 20 memtable
    assert_f64_close(agg_res[0].1[1].as_f64().unwrap(), 400.0, "mt MIN");
    assert_f64_close(agg_res[0].1[2].as_f64().unwrap(), 599.0, "mt MAX");
    assert_eq!(
        store.table_disk_stats("events_mt").unwrap().last_scan_segments_pruned,
        3
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_schema_evolution_add_modify_clear_and_extra_cols_filtered() {
    let dir = temp_test_dir("schema_evo");
    let store = CustomTableStore::open(&dir).unwrap();

    let schema = CustomTableSchema::new(
        "evo_tbl",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("code", CustomColType::Int64),
            CustomColDef::new("note", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_allow_extra_columns(true);
    store.create_table(schema, false).unwrap();

    // Segment 1: includes undeclared extra column `region` and `secret_extra`.
    let mut seg1 = Vec::new();
    for i in 0..20i64 {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("code".into(), JsonValue::Int(100 + i));
        r.insert("note".into(), JsonValue::String(format!("old_{i}")));
        r.insert(
            "region".into(),
            JsonValue::String(if i % 2 == 0 { "us" } else { "eu" }.into()),
        );
        r.insert("secret_extra".into(), JsonValue::String(format!("ex_{i}")));
        seg1.push(r);
    }
    store.insert_rows("evo_tbl", seg1).unwrap();
    store.flush_table("evo_tbl").unwrap();

    // Online schema evolution (zero historical rewrite!):
    // 1. ADD COLUMN `region` (promotes `__extra.region`!)
    store
        .add_column(
            "evo_tbl",
            CustomColDef::new("region", CustomColType::String)
                .with_default(JsonValue::String("unknown".into())),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    // 2. ADD COLUMN `tier` with static default `"free"`
    store
        .add_column(
            "evo_tbl",
            CustomColDef::new("tier", CustomColType::String)
                .with_default(JsonValue::String("free".into())),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    // 3. MODIFY COLUMN `code` from `Int64` -> `String`
    store
        .modify_column(
            "evo_tbl",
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
    // 4. CLEAR COLUMN `note` (old segment rows read as default `""`!)
    store
        .clear_column("evo_tbl", "note", false, None, true, None)
        .unwrap();

    // Segment 2: post-evolution rows.
    let mut seg2 = Vec::new();
    for i in 20..30i64 {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("code".into(), JsonValue::String(format!("{}", 100 + i)));
        r.insert("note".into(), JsonValue::String(format!("new_{i}")));
        r.insert("region".into(), JsonValue::String("us".into()));
        r.insert("tier".into(), JsonValue::String("pro".into()));
        r.insert("secret_extra".into(), JsonValue::String(format!("ex_{i}")));
        seg2.push(r);
    }
    store.insert_rows("evo_tbl", seg2).unwrap();
    store.flush_table("evo_tbl").unwrap();

    let full = store.scan_rows("evo_tbl", true).unwrap();
    assert_eq!(full.len(), 30);

    // Filter on promoted `__extra` column `region = 'us'` + static default `tier = 'free'`!
    let got_promoted = store
        .read_rows_filtered(
            "evo_tbl",
            &[
                CtColPred::EqStr("region".into(), "us".into()),
                CtColPred::EqStr("tier".into(), "free".into()),
            ],
            None,
            None,
        )
        .unwrap();
    let exp_promoted: Vec<CustomRow> = full
        .iter()
        .filter(|r| {
            r.get("region").and_then(|v| v.as_str()) == Some("us")
                && r.get("tier").and_then(|v| v.as_str()) == Some("free")
        })
        .cloned()
        .collect();
    assert_eq!(got_promoted.len(), 10);
    assert_eq!(got_promoted, exp_promoted);

    // Filter on `MODIFY COLUMN` (`code = '104'` in old Int64 segment + `'124'` in new String segment)!
    let got_mod = store
        .read_rows_filtered(
            "evo_tbl",
            &[CtColPred::InStr("code".into(), vec!["104".into(), "124".into()])],
            None,
            None,
        )
        .unwrap();
    assert_eq!(got_mod.len(), 2);

    // Filter on `CLEAR COLUMN` (`note = 'old_5'` MUST return 0 rows, `note = 'new_25'` returns 1 row)!
    let got_cleared_old = store
        .read_rows_filtered(
            "evo_tbl",
            &[CtColPred::EqStr("note".into(), "old_5".into())],
            None,
            None,
        )
        .unwrap();
    assert!(got_cleared_old.is_empty());
    let got_cleared_new = store
        .read_rows_filtered(
            "evo_tbl",
            &[CtColPred::EqStr("note".into(), "new_25".into())],
            None,
            None,
        )
        .unwrap();
    assert_eq!(got_cleared_new.len(), 1);

    // Filter on undeclared `__extra` column `secret_extra = 'ex_7'`!
    let got_extra = store
        .read_rows_filtered(
            "evo_tbl",
            &[CtColPred::EqStr("secret_extra".into(), "ex_7".into())],
            None,
            None,
        )
        .unwrap();
    assert_eq!(got_extra.len(), 1);
    assert_eq!(got_extra[0].get("id"), Some(&JsonValue::Int(7)));

    let _ = fs::remove_dir_all(&dir);
}
