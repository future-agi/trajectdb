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
