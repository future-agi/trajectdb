//! End-to-end tests for wide-integer (`UInt64`, `Int128`, `UInt128`) Top-K ordering after
//! `OPTIMIZE TABLE FINAL`, across segments written by earlier releases, and in `GROUP BY`
//! queries with `ORDER BY ... LIMIT`.

use std::fs;
use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_wide_int_followup_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cell_as_text(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::UInt(u) => u.to_string(),
        other => other.to_canonical_string(),
    }
}

#[test]
fn e2e_wide_int_optimize_all_wide_asc_desc_and_pinned() {
    let dir = make_temp_dir("optimize_all_wide");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. All-wide UInt128 primary sort key after OPTIMIZE TABLE FINAL (ASC and DESC).
    db.query("CREATE TABLE t_u128 (h UInt128) ENGINE = MergeTree ORDER BY h")
        .expect("create t_u128");
    db.query(
        "INSERT INTO t_u128 VALUES ('20000000000000000000'), ('100000000000000000000'), ('30000000000000000000')",
    )
    .expect("insert t_u128");
    db.query("OPTIMIZE TABLE t_u128 FINAL")
        .expect("optimize t_u128");

    let full_desc = db
        .query("SELECT h FROM t_u128 ORDER BY h DESC")
        .expect("full desc");
    let lim_desc = db
        .query("SELECT h FROM t_u128 ORDER BY h DESC LIMIT 1")
        .expect("limit desc");
    let lim_asc = db
        .query("SELECT h FROM t_u128 ORDER BY h ASC LIMIT 1")
        .expect("limit asc");
    assert_eq!(cell_as_text(&full_desc.rows[0][0]), "100000000000000000000");
    assert_eq!(
        cell_as_text(&lim_desc.rows[0][0]),
        "100000000000000000000",
        "UInt128 ORDER BY h DESC LIMIT 1 after OPTIMIZE must return numerically largest value"
    );
    assert_eq!(
        cell_as_text(&lim_asc.rows[0][0]),
        "20000000000000000000",
        "UInt128 ORDER BY h ASC LIMIT 1 after OPTIMIZE must return numerically smallest value"
    );

    // 2. Quoted all-wide UInt64 values (> i64::MAX) after OPTIMIZE.
    db.query("CREATE TABLE t_u64 (h UInt64) ENGINE = MergeTree ORDER BY h")
        .expect("create t_u64");
    db.query("INSERT INTO t_u64 VALUES ('9500000000000000000'), ('10000000000000000000')")
        .expect("insert t_u64");
    db.query("OPTIMIZE TABLE t_u64 FINAL")
        .expect("optimize t_u64");
    let u64_desc = db
        .query("SELECT h FROM t_u64 ORDER BY h DESC LIMIT 1")
        .expect("u64 desc");
    let u64_asc = db
        .query("SELECT h FROM t_u64 ORDER BY h ASC LIMIT 1")
        .expect("u64 asc");
    assert_eq!(
        cell_as_text(&u64_desc.rows[0][0]),
        "10000000000000000000",
        "quoted all-wide UInt64 DESC LIMIT 1 after OPTIMIZE must compare numerically"
    );
    assert_eq!(
        cell_as_text(&u64_asc.rows[0][0]),
        "9500000000000000000",
        "quoted all-wide UInt64 ASC LIMIT 1 after OPTIMIZE must compare numerically"
    );

    // 3. All-negative wide Int128 values after OPTIMIZE (same and different digit counts).
    db.query("CREATE TABLE t_i128 (v Int128) ENGINE = MergeTree ORDER BY v")
        .expect("create t_i128");
    db.query(
        "INSERT INTO t_i128 VALUES ('-20000000000000000000'), ('-30000000000000000000'), ('-100000000000000000000')",
    )
    .expect("insert t_i128");
    db.query("OPTIMIZE TABLE t_i128 FINAL")
        .expect("optimize t_i128");
    let i128_asc = db
        .query("SELECT v FROM t_i128 ORDER BY v ASC LIMIT 1")
        .expect("i128 asc");
    let i128_desc = db
        .query("SELECT v FROM t_i128 ORDER BY v DESC LIMIT 1")
        .expect("i128 desc");
    assert_eq!(
        cell_as_text(&i128_asc.rows[0][0]),
        "-100000000000000000000",
        "all-negative Int128 ASC LIMIT 1 after OPTIMIZE must return most negative value"
    );
    assert_eq!(
        cell_as_text(&i128_desc.rows[0][0]),
        "-20000000000000000000",
        "all-negative Int128 DESC LIMIT 1 after OPTIMIZE must return least negative value"
    );

    // 4. Two-column pinned sorted-tail form: ORDER BY (tenant, h) with WHERE tenant = 'x'.
    db.query("CREATE TABLE t_pin (tenant String, h UInt128) ENGINE = MergeTree ORDER BY (tenant, h)")
        .expect("create t_pin");
    db.query(
        "INSERT INTO t_pin VALUES ('x', '20000000000000000000'), ('x', '100000000000000000000'), ('y', '500000000000000000000')",
    )
    .expect("insert t_pin");
    db.query("OPTIMIZE TABLE t_pin FINAL")
        .expect("optimize t_pin");
    let pin_desc = db
        .query("SELECT h FROM t_pin WHERE tenant = 'x' ORDER BY h DESC LIMIT 1")
        .expect("pin desc");
    let pin_asc = db
        .query("SELECT h FROM t_pin WHERE tenant = 'x' ORDER BY h ASC LIMIT 1")
        .expect("pin asc");
    assert_eq!(
        cell_as_text(&pin_desc.rows[0][0]),
        "100000000000000000000",
        "two-column pinned UInt128 DESC LIMIT 1 after OPTIMIZE must return numerically largest"
    );
    assert_eq!(
        cell_as_text(&pin_asc.rows[0][0]),
        "20000000000000000000",
        "two-column pinned UInt128 ASC LIMIT 1 after OPTIMIZE must return numerically smallest"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_legacy_optimized_segment_order_safe_on_read() {
    let dir = make_temp_dir("legacy_optimized");

    // Reproduce the exact on-disk state written by v1.13.2 when OPTIMIZE ran on
    // `CREATE TABLE t_leg (id Int64, v Int128) ENGINE=MergeTree ORDER BY v` with rows
    // `(2, 1)` and `(1, '-99999999999999999999')`: v1.13.2 ordered wide strings above integers,
    // writing `[1, -99999999999999999999]` with `clean_deduped = true` in manifest.json.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open build db");
        db.query("CREATE TABLE t_leg (id Int64, v Int128) ENGINE = MergeTree ORDER BY id")
            .expect("create t_leg");
        // Insert out-of-order by `id` so OPTIMIZE re-sorts to [(1, 1), (2, '-99999999999999999999')]
        // and persists `"clean_deduped":true` in manifest.json.
        db.query("INSERT INTO t_leg VALUES (2, '-99999999999999999999'), (1, 1)")
            .expect("insert t_leg");
        db.query("OPTIMIZE TABLE t_leg FINAL")
            .expect("optimize t_leg");
        db.flush().expect("flush t_leg");
    }

    // Rewrite persisted `order_by` in custom_tables catalog metadata (including any pending
    // `catalog_deltas/*.ddl` files and `catalog.json`) from `["id"]` to `["v"]`, leaving the
    // segment rows in legacy `[1, -99999999999999999999]` order with `clean_deduped: true`.
    let ct_root = dir.join("custom_tables");
    let mut dirs_to_scan = vec![ct_root.clone(), ct_root.join("catalog_deltas")];
    let mut patched_any = false;
    while let Some(d) = dirs_to_scan.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for entry in rd {
            let path = entry.expect("dir entry").path();
            if path.is_file()
                && let Ok(raw) = fs::read_to_string(&path)
                && raw.contains(r#""order_by":["id"]"#)
            {
                let patched = raw.replace(r#""order_by":["id"]"#, r#""order_by":["v"]"#);
                fs::write(&path, patched).expect("write patched catalog file");
                patched_any = true;
            }
        }
    }
    assert!(
        patched_any,
        "custom_tables catalog must contain order_by:[\"id\"] for t_leg"
    );
    // Confirm manifest persisted clean_deduped=true (matching v1.13.2 OPTIMIZE output).
    let manifest_raw = fs::read_to_string(ct_root.join("t_leg").join("manifest.json"))
        .expect("read t_leg manifest.json");
    assert!(
        manifest_raw.contains(r#""clean_deduped":true"#),
        "t_leg manifest must have clean_deduped=true, got: {manifest_raw}"
    );

    // Reopen and query WITHOUT running OPTIMIZE again.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen upgraded db");
    let asc1 = db
        .query("SELECT v FROM t_leg ORDER BY v ASC LIMIT 1")
        .expect("asc limit 1");
    let desc1 = db
        .query("SELECT v FROM t_leg ORDER BY v DESC LIMIT 1")
        .expect("desc limit 1");
    assert_eq!(
        cell_as_text(&asc1.rows[0][0]),
        "-99999999999999999999",
        "upgraded table optimized by an earlier release must return -99999999999999999999 for ASC LIMIT 1"
    );
    assert_eq!(
        cell_as_text(&desc1.rows[0][0]),
        "1",
        "positive control: DESC LIMIT 1 must return 1"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_groupby_order_limit_single_and_multi_segment() {
    let dir = make_temp_dir("groupby_wide");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    db.query("CREATE TABLE t_gb (id Int64, h UInt128) ENGINE = MergeTree ORDER BY id")
        .expect("create t_gb");
    db.query("INSERT INTO t_gb VALUES (1, '20000000000000000000'), (2, '100000000000000000000')")
        .expect("insert seg 1");
    db.flush().expect("flush seg 1");

    // 1. Single flushed segment (1StrArenaHash Top-K path).
    let seg1_desc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h DESC LIMIT 1")
        .expect("seg1 gb desc");
    let seg1_asc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h ASC LIMIT 1")
        .expect("seg1 gb asc");
    assert_eq!(
        cell_as_text(&seg1_desc.rows[0][0]),
        "100000000000000000000",
        "single-segment GROUP BY wide UInt128 ORDER BY h DESC LIMIT 1 must compare numerically"
    );
    assert_eq!(
        cell_as_text(&seg1_asc.rows[0][0]),
        "20000000000000000000",
        "single-segment GROUP BY wide UInt128 ORDER BY h ASC LIMIT 1 must compare numerically"
    );

    // 2. Multiple flushed segments (`finalize_general_32_shards` -> `apply_final_rows_topk`).
    db.query("INSERT INTO t_gb VALUES (3, '30000000000000000000'), (4, '150000000000000000000')")
        .expect("insert seg 2");
    db.flush().expect("flush seg 2");

    let multi_desc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h DESC LIMIT 1")
        .expect("multi gb desc");
    let multi_asc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h ASC LIMIT 1")
        .expect("multi gb asc");
    assert_eq!(
        cell_as_text(&multi_desc.rows[0][0]),
        "150000000000000000000",
        "multi-segment GROUP BY wide UInt128 ORDER BY h DESC LIMIT 1 must compare numerically"
    );
    assert_eq!(
        cell_as_text(&multi_asc.rows[0][0]),
        "20000000000000000000",
        "multi-segment GROUP BY wide UInt128 ORDER BY h ASC LIMIT 1 must compare numerically"
    );

    // 3. Positive control: apply level 2 preserves v1.13.2 replicated apply behavior while level 3
    //    uses numeric wide-integer ordering.
    {
        let _l3 = ApplyLevelScope::enter(3);
        let l3_desc = db
            .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h DESC LIMIT 1")
            .expect("l3 gb desc");
        assert_eq!(cell_as_text(&l3_desc.rows[0][0]), "150000000000000000000");
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_tde_encrypted_multi_col_topk_large_uint128_no_false_corruption() {
    let dir = make_temp_dir("tde_multicol_u128");
    let mut cfg = DbConfig::new(&dir);
    cfg.encryption_key = Some([0x42u8; 32]);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open TDE db");

    db.query("CREATE TABLE t_tde_u128 (ts Int64, id UInt128) ENGINE = MergeTree ORDER BY ts")
        .expect("create t_tde_u128");

    // Populate 70,000 rows (> 2 full `CT_TILE_ROWS = 32,768` tiles -> 3 tiles!) into a single
    // flushed TDE segment where ONLY tile 2 holds the maximum `ts` (999_999) rows with large
    // UInt128 `id` values (> u64::MAX). That forces Phase 2b to load `id` with a partial
    // `tie_active = [false, false, true]` tile mask before falling back to full-column row
    // decoding on the non-Int64 UInt128 block.
    const TOTAL_ROWS: usize = 70_000;
    const TOP_TIE_START: usize = TOTAL_ROWS - 100;
    for base in (0..TOTAL_ROWS).step_by(5_000) {
        let mut batch = Vec::with_capacity(5_000);
        for idx in base..(base + 5_000).min(TOTAL_ROWS) {
            let (ts, id_str) = if idx < TOP_TIE_START {
                (
                    idx as i64,
                    format!("{}", 10_000_000_000_000_000_000u128 + idx as u128),
                )
            } else {
                let k = (idx - TOP_TIE_START) as u128;
                // Mix 20-digit and 21-digit UInt128 values to prove true numeric tie-break ordering.
                let v = if k.is_multiple_of(2) {
                    100_000_000_000_000_000_000u128 + k
                } else {
                    20_000_000_000_000_000_000u128 + k
                };
                (999_999i64, v.to_string())
            };
            let mut row = std::collections::BTreeMap::new();
            row.insert("ts".into(), JsonValue::Int(ts));
            row.insert("id".into(), JsonValue::String(id_str));
            batch.push(row);
        }
        db.custom_tables()
            .insert_rows("t_tde_u128", batch)
            .expect("insert tde batch");
    }
    db.flush().expect("flush single multi-tile TDE segment");

    let qr = db
        .query("SELECT ts, id FROM t_tde_u128 ORDER BY ts DESC, id DESC LIMIT 50")
        .expect("encrypted ORDER BY ts DESC, id DESC LIMIT 50 must not throw false corruption");
    assert_eq!(qr.rows.len(), 50);
    // Top 50 ties at ts=999_999 must be all 50 even 21-digit values in strict descending numeric order!
    for (pos, row) in qr.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::Int(999_999));
        let expected = 100_000_000_000_000_000_000u128 + (98 - 2 * pos as u128);
        assert_eq!(
            cell_as_text(&row[1]),
            expected.to_string(),
            "position {pos} numeric UInt128 DESC mismatch"
        );
    }

    // Replicated-style DELETE using the exact same subquery must also succeed cleanly under TDE.
    db.query(
        "DELETE FROM t_tde_u128 WHERE id IN (SELECT id FROM t_tde_u128 ORDER BY ts DESC, id DESC LIMIT 50)",
    )
    .expect("DELETE with encrypted multi-col UInt128 Top-K subquery must succeed");
    let after = db
        .query("SELECT count() FROM t_tde_u128")
        .expect("count after delete");
    assert_eq!(after.rows, vec![vec![JsonValue::Int((TOTAL_ROWS - 50) as i64)]]);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_optimize_level2_preserves_v1132_sort_order() {
    // Test BOTH row-based OPTIMIZE (`ReplacingMergeTree`) and columnar OPTIMIZE (`MergeTree`),
    // each in its own fresh store because `set_shard_apply_level` is monotonic per shard.
    for (tbl, eng) in [
        ("ev_rmt", "ReplacingMergeTree"),
        ("ev_mt", "MergeTree"),
    ] {
        let dir = make_temp_dir(&format!("opt_level2_{tbl}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, v UInt128) ENGINE = {eng} ORDER BY v"
        ))
        .expect("create table");
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, '20000000000000000000'), (2, '100000000000000000000')"
        ))
        .expect("insert batch 1");
        db.flush().expect("flush 1");
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (3, '30000000000000000000')"
        ))
        .expect("insert batch 2");
        db.flush().expect("flush 2");

        // Simulate a Multi-Raft shard currently at apply level 2: node-local OPTIMIZE must keep
        // v1.13.2 text order ("10000..." < "20000..." < "30000..."), NOT numeric order!
        db.custom_tables().set_multi_raft_member(true);
        db.custom_tables().set_shard_apply_level(0, 2);
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("node-local OPTIMIZE on level-2 shard");

        // Replicated level-2 DELETE ... WHERE v IN (SELECT v FROM ev ORDER BY v LIMIT 1) must
        // remove the exact same row as v1.13.2 ("100000000000000000000", id=2)!
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query(&format!(
                "DELETE FROM {tbl} WHERE v IN (SELECT v FROM {tbl} ORDER BY v LIMIT 1)"
            ))
            .expect("level-2 delete");
        }
        let rem_l2 = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY id ASC"))
            .expect("remaining after l2 delete");
        assert_eq!(
            rem_l2.rows,
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(3)]],
            "{tbl}: after level-2 OPTIMIZE, level-2 DELETE ORDER BY v LIMIT 1 must match v1.13.2 (delete id=2)"
        );

        // Positive control: once shard adopts level 3, OPTIMIZE + level-3 DELETE removes numeric min (id=1).
        db.custom_tables().set_shard_apply_level(0, 3);
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (4, '100000000000000000000')"
        ))
        .expect("re-insert large u128");
        db.flush().expect("flush 3");
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("level-3 OPTIMIZE");
        {
            let _l3 = ApplyLevelScope::enter(3);
            db.query(&format!(
                "DELETE FROM {tbl} WHERE v IN (SELECT v FROM {tbl} ORDER BY v LIMIT 1)"
            ))
            .expect("level-3 delete");
        }
        let rem_l3 = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY id ASC"))
            .expect("remaining after l3 delete");
        assert_eq!(
            rem_l3.rows,
            vec![vec![JsonValue::Int(3)], vec![JsonValue::Int(4)]],
            "{tbl}: after level-3 OPTIMIZE, level-3 DELETE ORDER BY v LIMIT 1 must delete numeric min (id=1)"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn e2e_uint64_above_i64_max_level2_zone_map_pruning_and_optimize_parity() {
    for (tbl, eng, is_mt) in [
        ("u64_rmt", "ReplacingMergeTree", false),
        ("u64_mt", "MergeTree", true),
    ] {
        let dir = make_temp_dir(&format!("u64_l2_zm_opt_{tbl}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, v UInt64) ENGINE = {eng} ORDER BY v"
        ))
        .expect("create u64 table");
        // Insert unquoted `UInt64 > i64::MAX` values in two separate flushed segments so
        // multi-segment `ZoneMapRange::UInt` pruning is exercised on `ORDER BY v DESC LIMIT 1`.
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, 10000000000000000000)"
        ))
        .expect("insert seg 1");
        db.custom_tables()
            .flush_table(tbl)
            .expect("flush custom table seg 1");
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (2, 9999999999999999999)"
        ))
        .expect("insert seg 2");
        db.custom_tables()
            .flush_table(tbl)
            .expect("flush custom table seg 2");

        // 1. Before OPTIMIZE:
        //    - On `MergeTree`, v1.13.2 `from_zone_map_bound` turned `ZoneMapRange::UInt` into
        //      `TopKKey::UInt` (tag rank 2), while `from_json` turned `JsonValue::UInt` into
        //      `TopKKey::Str` (tag rank 4). Visiting seg 1 first (`10000000000000000000`) sets a
        //      tag-rank-4 threshold that prunes seg 2 (`9999999999999999999`), returning id=1.
        //    - On `ReplacingMergeTree` (no MergeTree zone-map Top-K pruning), v1.13.2 compares
        //      all rows via `from_json` string order ("9999..." > "1000..."), returning id=2.
        {
            let _l2 = ApplyLevelScope::enter(2);
            let l2_desc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v DESC LIMIT 1"))
                .expect("l2 u64 desc");
            let expected_l2_desc = if is_mt { 1 } else { 2 };
            assert_eq!(
                l2_desc.rows[0][0],
                JsonValue::Int(expected_l2_desc),
                "{tbl}: at apply level 2, 2-segment UInt64 DESC LIMIT 1 must match v1.13.2 (id={expected_l2_desc}), got {:?}",
                l2_desc.rows
            );
        }
        {
            let _l3 = ApplyLevelScope::enter(3);
            let l3_desc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v DESC LIMIT 1"))
                .expect("l3 u64 desc");
            assert_eq!(
                l3_desc.rows[0][0],
                JsonValue::Int(1),
                "{tbl}: at apply level 3, 2-segment UInt64 DESC LIMIT 1 must return numeric max id=1, got {:?}",
                l3_desc.rows
            );
        }

        // 2. Node-local OPTIMIZE on a level-2 shard matching `v1.13.2`:
        //    - On `ReplacingMergeTree` (row-based compaction), `from_json_layout` turns
        //      `JsonValue::UInt` into `TopKKey::UInt`, sorting unquoted UInt64 numerically on disk
        //      (`id=2` before `id=1`) and setting `clean_deduped = true`; level-2 `ASC LIMIT 1`
        //      takes `sorted_tail_ok` -> `id=2`.
        //    - On `MergeTree` (columnar compaction), `TAG_JSON_LINES` blocks above `i64::MAX`
        //      leave `all_keys_supported = false` (`all_order_keys_sorted = false`), preserving
        //      concatenation order (`id=1`, `id=2`); level-2 `ASC LIMIT 1` compares via `from_json`
        //      string order ("1000..." < "9999...") -> `id=1`.
        db.custom_tables().set_multi_raft_member(true);
        db.custom_tables().set_shard_apply_level(0, 2);
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("level-2 OPTIMIZE u64");
        let stored_order = db
            .query(&format!("SELECT id FROM {tbl}"))
            .expect("read stored order after level-2 optimize");
        let expected_stored_order = if is_mt {
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
        } else {
            vec![vec![JsonValue::Int(2)], vec![JsonValue::Int(1)]]
        };
        assert_eq!(
            stored_order.rows, expected_stored_order,
            "{tbl}: level-2 OPTIMIZE on-disk order must match v1.13.2"
        );
        {
            let _l2 = ApplyLevelScope::enter(2);
            let l2_asc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v ASC LIMIT 1"))
                .expect("l2 u64 asc after optimize");
            let expected_l2_asc = if is_mt { 1 } else { 2 };
            assert_eq!(
                l2_asc.rows[0][0],
                JsonValue::Int(expected_l2_asc),
                "{tbl}: after level-2 OPTIMIZE on unquoted UInt64, level-2 ASC LIMIT 1 must match v1.13.2 (id={expected_l2_asc}), got {:?}",
                l2_asc.rows
            );
        }

        // Positive control at level 3: OPTIMIZE + ASC LIMIT 1 returns numeric min id=2 and
        // DESC LIMIT 1 returns numeric max id=1 on BOTH engines.
        db.custom_tables().set_shard_apply_level(0, 3);
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("level-3 OPTIMIZE u64");
        {
            let _l3 = ApplyLevelScope::enter(3);
            let l3_asc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v ASC LIMIT 1"))
                .expect("l3 u64 asc after optimize");
            assert_eq!(
                l3_asc.rows[0][0],
                JsonValue::Int(2),
                "{tbl}: after level-3 OPTIMIZE, level-3 UInt64 ASC LIMIT 1 must return numeric min id=2, got {:?}",
                l3_asc.rows
            );
            let l3_desc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v DESC LIMIT 1"))
                .expect("l3 u64 desc after optimize");
            assert_eq!(
                l3_desc.rows[0][0],
                JsonValue::Int(1),
                "{tbl}: after level-3 OPTIMIZE, level-3 UInt64 DESC LIMIT 1 must return numeric max id=1, got {:?}",
                l3_desc.rows
            );
        }

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn e2e_wide_int_single_key_groupby_topk_200k_within_memory_limit() {
    let dir = make_temp_dir("groupby_200k_8mib");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 8 * 1024 * 1024;
    let db = TrajectDb::open(cfg).expect("open db");

    // 200,000 distinct ids below 2^63 plus extra hits on top ids (including count ties broken by
    // user_id ASC) so the exact top 10 rows are deterministic and identical across all 5 types.
    const DISTINCT_IDS: usize = 200_000;
    let boosted: &[(i64, usize)] = &[
        (9_000, 6),
        (2_000, 5),
        (5_000, 5),
        (1_500, 4),
        (4_500, 4),
        (7_500, 4),
        (300, 3),
        (600, 3),
        (1_200, 3),
        (1_800, 3),
        (2_400, 3),
        (3_600, 3),
    ];
    let expected: Vec<(String, i64)> = vec![
        ("9000".into(), 7),
        ("2000".into(), 6),
        ("5000".into(), 6),
        ("1500".into(), 5),
        ("4500".into(), 5),
        ("7500".into(), 5),
        ("300".into(), 4),
        ("600".into(), 4),
        ("1200".into(), 4),
        ("1800".into(), 4),
    ];

    let mut reference_rows: Option<Vec<(String, i64)>> = None;
    for (tag, col_type) in [
        ("u64", "UInt64"),
        ("i128", "Int128"),
        ("u128", "UInt128"),
        ("null_u64", "Nullable(UInt64)"),
        ("i64", "Int64"),
    ] {
        let tbl = format!("hits_200k_{tag}");
        db.query(&format!(
            "CREATE TABLE {tbl} (user_id {col_type}, ts Int64) ENGINE = MergeTree ORDER BY ts"
        ))
        .expect("create table");

        for base in (0..DISTINCT_IDS).step_by(10_000) {
            let mut batch = Vec::with_capacity(10_000);
            for i in base..(base + 10_000).min(DISTINCT_IDS) {
                let mut row = std::collections::BTreeMap::new();
                row.insert("user_id".into(), JsonValue::Int((i + 1) as i64));
                row.insert("ts".into(), JsonValue::Int(i as i64));
                batch.push(row);
            }
            db.custom_tables()
                .insert_rows(&tbl, batch)
                .expect("insert base batch");
        }
        let mut extra_batch = Vec::new();
        let mut ts = DISTINCT_IDS as i64;
        for &(uid, extra_hits) in boosted {
            for _ in 0..extra_hits {
                let mut row = std::collections::BTreeMap::new();
                row.insert("user_id".into(), JsonValue::Int(uid));
                row.insert("ts".into(), JsonValue::Int(ts));
                extra_batch.push(row);
                ts += 1;
            }
        }
        db.custom_tables()
            .insert_rows(&tbl, extra_batch)
            .expect("insert boosted batch");
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("optimize table");

        let qr = db
            .query(&format!(
                "SELECT user_id, count() FROM {tbl} GROUP BY user_id ORDER BY count() DESC, user_id LIMIT 10"
            ))
            .unwrap_or_else(|e| panic!("{tbl} ({col_type}) must succeed under 8 MiB limit: {e}"));
        let got: Vec<(String, i64)> = qr
            .rows
            .iter()
            .map(|r| {
                let c = match r[1] {
                    JsonValue::Int(v) => v,
                    ref other => panic!("unexpected count value {other:?}"),
                };
                (cell_as_text(&r[0]), c)
            })
            .collect();
        assert_eq!(got, expected, "{tbl} ({col_type}) top-10 mismatch");
        if let Some(ref ref_rows) = reference_rows {
            assert_eq!(&got, ref_rows, "{tbl} ({col_type}) differs from reference");
        } else {
            reference_rows = Some(got);
        }
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_single_key_groupby_topk_1m_single_file_within_memory_limit() {
    let dir = make_temp_dir("groupby_1m_u64");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    // Full group materialization for 1,000,000 distinct groups (~128 MiB) exceeds 8 MiB.
    cfg.max_query_memory_bytes = 8 * 1024 * 1024;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE TABLE hits_u64_1m (user_id UInt64, ts Int64) ENGINE = MergeTree ORDER BY ts")
        .expect("create hits_u64_1m");

    const DISTINCT_IDS: usize = 1_000_000;
    for base in (0..DISTINCT_IDS).step_by(25_000) {
        let mut batch = Vec::with_capacity(25_000);
        for i in base..(base + 25_000).min(DISTINCT_IDS) {
            let mut row = std::collections::BTreeMap::new();
            row.insert("user_id".into(), JsonValue::Int((i + 1) as i64));
            row.insert("ts".into(), JsonValue::Int(i as i64));
            batch.push(row);
        }
        db.custom_tables()
            .insert_rows("hits_u64_1m", batch)
            .expect("insert 1m batch");
    }
    let boosted: &[(i64, usize)] = &[
        (500_000, 6),
        (100_000, 5),
        (900_000, 5),
        (250_000, 4),
        (750_000, 4),
        (50_000, 3),
        (150_000, 3),
        (350_000, 3),
        (650_000, 3),
        (850_000, 3),
        (950_000, 3),
    ];
    let mut extra_batch = Vec::new();
    let mut ts = DISTINCT_IDS as i64;
    for &(uid, extra_hits) in boosted {
        for _ in 0..extra_hits {
            let mut row = std::collections::BTreeMap::new();
            row.insert("user_id".into(), JsonValue::Int(uid));
            row.insert("ts".into(), JsonValue::Int(ts));
            extra_batch.push(row);
            ts += 1;
        }
    }
    db.custom_tables()
        .insert_rows("hits_u64_1m", extra_batch)
        .expect("insert 1m boosted");
    db.query("OPTIMIZE TABLE hits_u64_1m FINAL")
        .expect("optimize hits_u64_1m to one segment");
    let (seg_total, _, _) = db
        .custom_tables()
        .explain_segment_counts("hits_u64_1m", &[], false)
        .expect("segment counts for hits_u64_1m");
    assert_eq!(seg_total, 1, "hits_u64_1m must have exactly one segment");

    let qr = db
        .query("SELECT user_id, count() FROM hits_u64_1m GROUP BY user_id ORDER BY count() DESC, user_id LIMIT 10")
        .expect("1M-row single-segment UInt64 GROUP BY Top-K must succeed under 8 MiB limit");
    let got: Vec<(String, i64)> = qr
        .rows
        .iter()
        .map(|r| {
            let c = match r[1] {
                JsonValue::Int(v) => v,
                ref other => panic!("unexpected count value {other:?}"),
            };
            (cell_as_text(&r[0]), c)
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("500000".into(), 7),
            ("100000".into(), 6),
            ("900000".into(), 6),
            ("250000".into(), 5),
            ("750000".into(), 5),
            ("50000".into(), 4),
            ("150000".into(), 4),
            ("350000".into(), 4),
            ("650000".into(), 4),
            ("850000".into(), 4),
        ]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_nullable_uint128_single_key_groupby_topk_one_and_two_files_and_level2() {
    let dir = make_temp_dir("nullable_u128_gb");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE TABLE n_u128 (id Int64, h Nullable(UInt128)) ENGINE = MergeTree ORDER BY id")
        .expect("create n_u128");
    db.query(
        "INSERT INTO n_u128 VALUES (1, '20000000000000000000'), (2, '100000000000000000000'), (3, NULL)",
    )
    .expect("insert file 1");
    db.query("OPTIMIZE TABLE n_u128 FINAL")
        .expect("optimize to one file");

    let assert_state = |label: &str| {
        let desc1 = db
            .query("SELECT h, count() FROM n_u128 GROUP BY h ORDER BY h DESC LIMIT 1")
            .expect("desc limit 1");
        assert_eq!(
            cell_as_text(&desc1.rows[0][0]),
            "100000000000000000000",
            "{label}: Nullable(UInt128) DESC LIMIT 1 must compare numerically"
        );
        let asc1 = db
            .query("SELECT h, count() FROM n_u128 GROUP BY h ORDER BY h ASC LIMIT 1")
            .expect("asc limit 1");
        assert_eq!(
            asc1.rows[0][0],
            JsonValue::Null,
            "{label}: Nullable(UInt128) ASC LIMIT 1 must return NULL first"
        );
        {
            let _l2 = ApplyLevelScope::enter(2);
            let l2_desc = db
                .query("SELECT h, count() FROM n_u128 GROUP BY h ORDER BY h DESC LIMIT 1")
                .expect("level 2 desc limit 1");
            assert_eq!(
                cell_as_text(&l2_desc.rows[0][0]),
                "20000000000000000000",
                "{label}: level 2 DESC LIMIT 1 must preserve v1.13.2 text-order result"
            );
        }
        {
            let _l3 = ApplyLevelScope::enter(3);
            let l3_desc = db
                .query("SELECT h, count() FROM n_u128 GROUP BY h ORDER BY h DESC LIMIT 1")
                .expect("level 3 desc limit 1");
            assert_eq!(
                cell_as_text(&l3_desc.rows[0][0]),
                "100000000000000000000",
                "{label}: level 3 DESC LIMIT 1 must compare numerically"
            );
        }
    };

    // 1. One optimized segment.
    let (segs_1, _, _) = db
        .custom_tables()
        .explain_segment_counts("n_u128", &[], false)
        .expect("segment counts for one file");
    assert_eq!(segs_1, 1, "n_u128 must have one segment after OPTIMIZE");
    assert_state("one file");

    // 2. Two flushed segments.
    db.query("INSERT INTO n_u128 VALUES (4, '20000000000000000000')")
        .expect("insert file 2");
    db.custom_tables()
        .flush_table("n_u128")
        .expect("flush file 2");
    let (segs_2, _, _) = db
        .custom_tables()
        .explain_segment_counts("n_u128", &[], false)
        .expect("segment counts for two files");
    assert_eq!(
        segs_2, 2,
        "n_u128 must have two segments after second flush"
    );
    assert_state("two files");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_encrypted_single_file_quoted_uint64_above_i64_max_19_and_20_digits() {
    let dir = make_temp_dir("enc_quoted_u64_70k");
    let mut cfg = DbConfig::new(&dir);
    cfg.encryption_key = Some([0x5Au8; 32]);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open encrypted db");

    db.query("CREATE TABLE t_enc_u64 (id UInt64, tag Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create t_enc_u64");

    // 70,000 quoted UInt64 ids above 2^63 mixing 19-digit (9_500_000_000_000_000_000..) and
    // 20-digit (10_000_000_000_000_000_000..) values across >2 tiles in one encrypted segment.
    const TOTAL_ROWS: usize = 70_000;
    const BASE_19: u64 = 9_500_000_000_000_000_000;
    const BASE_20: u64 = 10_000_000_000_000_000_000;
    for base in (0..TOTAL_ROWS).step_by(5_000) {
        let mut batch = Vec::with_capacity(5_000);
        for i in base..(base + 5_000).min(TOTAL_ROWS) {
            let k = (i / 2) as u64;
            let val = if i % 2 == 0 { BASE_19 + k } else { BASE_20 + k };
            let mut row = std::collections::BTreeMap::new();
            row.insert("id".into(), JsonValue::String(val.to_string()));
            row.insert("tag".into(), JsonValue::Int(i as i64));
            batch.push(row);
        }
        db.custom_tables()
            .insert_rows("t_enc_u64", batch)
            .expect("insert encrypted batch");
    }
    db.query("OPTIMIZE TABLE t_enc_u64 FINAL")
        .expect("optimize encrypted table to one file");

    let expected_max = (BASE_20 + (TOTAL_ROWS / 2 - 1) as u64).to_string();
    let expected_min = BASE_19.to_string();

    let scan_desc = db
        .query("SELECT id FROM t_enc_u64 ORDER BY id DESC LIMIT 1")
        .expect("encrypted scan DESC LIMIT 1");
    let scan_asc = db
        .query("SELECT id FROM t_enc_u64 ORDER BY id ASC LIMIT 1")
        .expect("encrypted scan ASC LIMIT 1");
    assert_eq!(
        cell_as_text(&scan_desc.rows[0][0]),
        expected_max,
        "encrypted 70k quoted UInt64 ORDER BY id DESC LIMIT 1 must return numerically largest 20-digit id"
    );
    assert_eq!(
        cell_as_text(&scan_asc.rows[0][0]),
        expected_min,
        "encrypted 70k quoted UInt64 ORDER BY id ASC LIMIT 1 must return numerically smallest 19-digit id"
    );

    let gb_desc = db
        .query("SELECT id, count() FROM t_enc_u64 GROUP BY id ORDER BY id DESC LIMIT 1")
        .expect("encrypted groupby DESC LIMIT 1");
    let gb_asc = db
        .query("SELECT id, count() FROM t_enc_u64 GROUP BY id ORDER BY id ASC LIMIT 1")
        .expect("encrypted groupby ASC LIMIT 1");
    assert_eq!(
        cell_as_text(&gb_desc.rows[0][0]),
        expected_max,
        "encrypted 70k quoted UInt64 GROUP BY id ORDER BY id DESC LIMIT 1 must return numerically largest 20-digit id"
    );
    assert_eq!(
        cell_as_text(&gb_asc.rows[0][0]),
        expected_min,
        "encrypted 70k quoted UInt64 GROUP BY id ORDER BY id ASC LIMIT 1 must return numerically smallest 19-digit id"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
