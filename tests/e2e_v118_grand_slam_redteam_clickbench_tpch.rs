//! Red-Team Breaker Agent 1 — Adversarial Systems & Math Audit Suite
//!
//! Targets the combined ClickBench V3/V4 + Project Lightyear Hyper-Join V2 stack:
//! - P0/P1 confirmed bug reproductions (asserting exact mathematical / SQL-3VL truth!)
//! - ClickBench V3/V4: `CtBlockCache`, TDE / `NamedKey`, `Q28` Zipfian radix + `>8,192` hot+tail
//!   spill, `Q16`/`Q18` RLE coalescer + `EXTRACT(MINUTE)`, `Q05` `seen_empty`, `Q27`
//!   `FusedStrLenPass` + NULLs, `ParsedFdbpIdsOnly` & `flags & 0x08` corrupt `.ctseg` fuzzing.
//! - Project Lightyear V2: `S2-D` disjoint-segment NULL groups, Q18 ALP `u32` reciprocal scaling,
//!   `HAVING` `> 2^53` pushdown precision, `DeferredDimFetch` dropped dimension predicates,
//!   `dict_bytes_year_lut` TZ/invalid dates, Q21 temporal `DictStr` / NULLs / duplicates,
//!   co-partitioned empty ungrouped `LIMIT 0` / `OFFSET`, `BitsetInt` / `DirectPKArray`,
//!   `ALP` `project_cmp_int_bounds` & Q01/Q06 overflow/exceptions, `DictRankMap`, and `simd_hal`.

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use trajectdb::codec::columnar::{parse_alp_f64_view, try_encode_alp_f64_raw};
use trajectdb::codec::json::{parse as parse_json_str, JsonValue};
use trajectdb::codec::simd_hal;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::query::simd::{bitmask_words, SimdCmpOp};
use trajectdb::storage::custom_tables::{
    ct_bitset_int_from_keys, dict_bytes_year_lut, is_disjoint_key_partitioned, CtAggHaving,
    CtAggOrderKey, CtAggTopK, CtColCmpOp, CtColPred, CtHavingCmpOp, CustomColDef, CustomColType,
    CustomFastAgg, CustomGroupKey, CustomRow, CustomTableEngine, CustomTableSchema,
    CustomTableStore,
};
use trajectdb::{DbConfig, TrajectDb};

static RT_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = RT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "trajectdb_rt_cb_tpch_{tag}_{}_{id}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn json_num_approx_eq(a: &JsonValue, b: &JsonValue, rel_tol: f64) -> bool {
    match (a, b) {
        (JsonValue::Float(af), JsonValue::Float(bf)) => {
            if af.is_nan() && bf.is_nan() {
                return true;
            }
            if af.is_infinite() || bf.is_infinite() {
                return af == bf;
            }
            (af - bf).abs() <= rel_tol * bf.abs().max(1.0)
        }
        (JsonValue::Int(ai), JsonValue::Float(bf)) => {
            (*ai as f64 - bf).abs() <= rel_tol * bf.abs().max(1.0)
        }
        (JsonValue::Float(af), JsonValue::Int(bi)) => {
            (af - *bi as f64).abs() <= rel_tol * (*bi as f64).abs().max(1.0)
        }
        _ => a == b,
    }
}

trait InsertNdjsonExt {
    fn insert_ndjson(&self, table: &str, body: &[u8]) -> trajectdb::error::Result<usize>;
}

impl InsertNdjsonExt for CustomTableStore {
    fn insert_ndjson(&self, table: &str, body: &[u8]) -> trajectdb::error::Result<usize> {
        if let Some(n) = self.insert_json_each_row_columnar(table, body)? {
            return Ok(n);
        }
        let s = std::str::from_utf8(body).expect("utf8 ndjson");
        let mut rows: Vec<CustomRow> = Vec::new();
        for line in s.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = parse_json_str(trimmed)?;
            let JsonValue::Object(map) = val else {
                panic!("expected JSON object line in test NDJSON: {trimmed}");
            };
            rows.push(map);
        }
        let n = rows.len();
        self.insert_rows(table, rows)?;
        Ok(n)
    }
}

fn assert_rows_parity(actual: &[Vec<JsonValue>], expected: &[Vec<JsonValue>], label: &str) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{label}: row count mismatch (actual={} vs expected={})\nactual={actual:?}\nexpected={expected:?}",
        actual.len(),
        expected.len()
    );
    for (ri, (ar, er)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(
            ar.len(),
            er.len(),
            "{label}: row {ri} column count mismatch"
        );
        for (ci, (av, ev)) in ar.iter().zip(er.iter()).enumerate() {
            assert!(
                json_num_approx_eq(av, ev, 1e-5),
                "{label}: row {ri} col {ci} mismatch (actual={av:?} vs expected={ev:?})\nactual_row={ar:?}\nexpected_row={er:?}"
            );
        }
    }
}

/// Force the general row-based SQL fallback by injecting `HAVING 1 = 1` (or appending `AND 1 = 1`
/// to an existing `HAVING` clause) before `ORDER BY` / `LIMIT` / `OFFSET`.
fn with_forced_row_fallback(sql: &str) -> String {
    let upper = sql.to_ascii_uppercase();
    let tail_pos = upper
        .find("ORDER BY")
        .or_else(|| upper.find("LIMIT"))
        .or_else(|| upper.find("OFFSET"))
        .unwrap_or(sql.len());
    let head = &sql[..tail_pos];
    let tail = &sql[tail_pos..];
    if head.to_ascii_uppercase().contains("HAVING") {
        format!("{head} AND 1 = 1 {tail}")
    } else {
        format!("{head} HAVING 1 = 1 {tail}")
    }
}

fn list_ctsegs_sorted(dir: &Path, table: &str) -> Vec<PathBuf> {
    let tdir = dir.join("custom_tables").join(table);
    let mut segs: Vec<PathBuf> = fs::read_dir(&tdir)
        .expect("read table dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    segs.sort();
    segs
}

/// Patch a column block inside a plaintext `.ctseg` file and recompute directory + file CRC32C
/// so block-level parsers (NOT CRC checks) are exercised on mutated/corrupt payloads.
fn patch_ctseg_column_block(
    seg_path: &Path,
    target_col: &str,
    mutator: impl FnOnce(&mut Vec<u8>, &mut u32),
) -> u8 {
    let orig = fs::read(seg_path).expect("read .ctseg");
    assert_eq!(&orig[0..4], b"CTSG");
    assert_eq!(&orig[orig.len() - 4..], b"CTSG");
    let dir_len = u32::from_le_bytes(orig[56..60].try_into().unwrap()) as usize;
    let dir_raw = &orig[64..64 + dir_len];
    let mut pos = 0usize;
    let num_cols = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;

    struct RawDirEnt {
        col_id: u32,
        name: String,
        type_bytes: Vec<u8>,
        non_null_count: u32,
        offset: u64,
        compressed_len: u32,
        uncompressed_len: u32,
        block_crc32c: u32,
        zm_bytes: Vec<u8>,
        block_bytes: Vec<u8>,
    }

    let mut entries = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let col_id = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let name_len = u16::from_le_bytes(dir_raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let name = String::from_utf8(dir_raw[pos..pos + name_len].to_vec()).unwrap();
        pos += name_len;
        let type_len = u16::from_le_bytes(dir_raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let type_bytes = dir_raw[pos..pos + type_len].to_vec();
        pos += type_len;
        let non_null_count = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let offset = u64::from_le_bytes(dir_raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let compressed_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let uncompressed_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let block_crc32c = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let zm_start = pos;
        let zm_tag = dir_raw[pos];
        pos += 1;
        match zm_tag {
            0 => {}
            1..=3 => pos += 16,
            4 => {
                let min_len =
                    u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_len;
                let max_len =
                    u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_len;
            }
            other => panic!("unexpected zm tag {other}"),
        }
        let zm_bytes = dir_raw[zm_start..pos].to_vec();
        let block_bytes =
            orig[offset as usize..(offset as usize + compressed_len as usize)].to_vec();
        entries.push(RawDirEnt {
            col_id,
            name,
            type_bytes,
            non_null_count,
            offset,
            compressed_len,
            uncompressed_len,
            block_crc32c,
            zm_bytes,
            block_bytes,
        });
    }

    let mut orig_codec = 255u8;
    for ent in &mut entries {
        if ent.name == target_col {
            orig_codec = ent.block_bytes[0];
            mutator(&mut ent.block_bytes, &mut ent.uncompressed_len);
            ent.compressed_len = ent.block_bytes.len() as u32;
            ent.block_crc32c = crc32c(&ent.block_bytes);
            break;
        }
    }
    assert_ne!(orig_codec, 255, "column '{target_col}' not found in .ctseg");

    let encode_dir = |ents: &[RawDirEnt]| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(ents.len() as u32).to_le_bytes());
        for e in ents {
            buf.extend_from_slice(&e.col_id.to_le_bytes());
            buf.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            buf.extend_from_slice(e.name.as_bytes());
            buf.extend_from_slice(&(e.type_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&e.type_bytes);
            buf.extend_from_slice(&e.non_null_count.to_le_bytes());
            buf.extend_from_slice(&e.offset.to_le_bytes());
            buf.extend_from_slice(&e.compressed_len.to_le_bytes());
            buf.extend_from_slice(&e.uncompressed_len.to_le_bytes());
            buf.extend_from_slice(&e.block_crc32c.to_le_bytes());
            buf.extend_from_slice(&e.zm_bytes);
        }
        buf
    };

    let new_dir_len = encode_dir(&entries).len();
    let mut cur_off = (64 + new_dir_len) as u64;
    for ent in &mut entries {
        ent.offset = cur_off;
        cur_off += ent.compressed_len as u64;
    }
    let dir_bytes = encode_dir(&entries);
    let mut header_prefix = orig[0..56].to_vec();
    header_prefix.extend_from_slice(&(new_dir_len as u32).to_le_bytes());
    let mut crc_in = header_prefix.clone();
    crc_in.extend_from_slice(&dir_bytes);
    let dir_crc = crc32c(&crc_in);

    let mut out = Vec::new();
    out.extend_from_slice(&header_prefix);
    out.extend_from_slice(&dir_crc.to_le_bytes());
    out.extend_from_slice(&dir_bytes);
    for ent in &entries {
        out.extend_from_slice(&ent.block_bytes);
    }
    let file_crc = crc32c(&out);
    out.extend_from_slice(&file_crc.to_le_bytes());
    out.extend_from_slice(b"CTSG");
    fs::write(seg_path, &out).expect("write patched .ctseg");
    orig_codec
}

// =============================================================================
// P0 BUG #1: S2-D Disjoint-Segment `GROUP BY SUM` Duplicate NULL Groups & Partial HAVING
// (`src/storage/custom_tables.rs:21256-21305` + `src/query/executor.rs:52034-52203`)
// =============================================================================

#[test]
fn rt_p0_s2d_disjoint_segment_null_group_dedup_and_having() {
    let tmp = TempDir::new("p0_s2d_null_group");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_supplier (
            s_suppkey Int64,
            s_nationkey Int64
        ) ENGINE = MergeTree() ORDER BY s_suppkey",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rt_partsupp (
            row_id Int64,
            ps_partkey Nullable(Int64),
            ps_suppkey Int64,
            ps_supplycost Float64
        ) ENGINE = MergeTree() ORDER BY row_id",
    )
    .unwrap();

    // Populate supplier
    let mut sup_ndjson = String::new();
    for s in 1..=10i64 {
        let _ = writeln!(sup_ndjson, "{{\"s_suppkey\":{s},\"s_nationkey\":1}}");
    }
    db.custom_tables()
        .insert_ndjson("rt_supplier", sup_ndjson.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_supplier").unwrap();

    // Segment 0: non-null ps_partkey in [1..=50] + 2 NULL rows summing to 200.0
    let mut seg0 = String::new();
    let mut rid = 1i64;
    for pk in 1..=50i64 {
        let _ = writeln!(
            seg0,
            "{{\"row_id\":{rid},\"ps_partkey\":{pk},\"ps_suppkey\":{},\"ps_supplycost\":10.0}}",
            (pk % 10) + 1
        );
        rid += 1;
    }
    for _ in 0..2 {
        let _ = writeln!(
            seg0,
            "{{\"row_id\":{rid},\"ps_partkey\":null,\"ps_suppkey\":1,\"ps_supplycost\":100.0}}"
        );
        rid += 1;
    }
    db.custom_tables()
        .insert_ndjson("rt_partsupp", seg0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_partsupp").unwrap();

    // Segment 1: strictly disjoint non-null ps_partkey in [51..=100] + 2 NULL rows summing to 200.0
    let mut seg1 = String::new();
    for pk in 51..=100i64 {
        let _ = writeln!(
            seg1,
            "{{\"row_id\":{rid},\"ps_partkey\":{pk},\"ps_suppkey\":{},\"ps_supplycost\":10.0}}",
            (pk % 10) + 1
        );
        rid += 1;
    }
    for _ in 0..2 {
        let _ = writeln!(
            seg1,
            "{{\"row_id\":{rid},\"ps_partkey\":null,\"ps_suppkey\":2,\"ps_supplycost\":100.0}}"
        );
        rid += 1;
    }
    db.custom_tables()
        .insert_ndjson("rt_partsupp", seg1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_partsupp").unwrap();
    assert_eq!(list_ctsegs_sorted(&tmp.0, "rt_partsupp").len(), 2);

    // 1. GROUP BY ps_partkey: MUST produce exactly ONE NULL group with total = 400.0!
    let res = db
        .query(
            "SELECT ps_partkey, SUM(ps_supplycost) AS total \
             FROM rt_partsupp JOIN rt_supplier ON ps_suppkey = s_suppkey \
             GROUP BY ps_partkey",
        )
        .unwrap();
    let null_rows: Vec<&Vec<JsonValue>> = res
        .rows
        .iter()
        .filter(|r| matches!(r[0], JsonValue::Null))
        .collect();
    assert_eq!(
        null_rows.len(),
        1,
        "S2-D emitted duplicate NULL groups across disjoint segments! rows={null_rows:?}"
    );
    assert!(
        json_num_approx_eq(&null_rows[0][1], &JsonValue::Float(400.0), 1e-6),
        "merged NULL group sum must be 400.0, got {:?}",
        null_rows[0][1]
    );

    // 2. HAVING SUM(ps_supplycost) > 250: each segment contributes 200.0 (< 250), merged sum is 400.0 (> 250).
    let res_having = db
        .query(
            "SELECT ps_partkey, SUM(ps_supplycost) AS total \
             FROM rt_partsupp JOIN rt_supplier ON ps_suppkey = s_suppkey \
             GROUP BY ps_partkey \
             HAVING SUM(ps_supplycost) > 250",
        )
        .unwrap();
    assert_eq!(
        res_having.rows.len(),
        1,
        "merged NULL group (400.0 > 250.0) was silently dropped by per-segment HAVING! got {:?}",
        res_having.rows
    );
    assert_eq!(res_having.rows[0][0], JsonValue::Null);
    assert!(json_num_approx_eq(
        &res_having.rows[0][1],
        &JsonValue::Float(400.0),
        1e-6
    ));
}

// =============================================================================
// P0 BUG #2: Binary-Inexact Reciprocal Scaling (`* 0.1` / `* 0.01`) in Q18 ALP `u32` Paths
// (`src/storage/custom_tables.rs:72872-72957` & `73267-73336`)
// =============================================================================

#[test]
fn rt_p0_q18_alp_u32_inv_scale_precision_having_disjoint_and_overlapping() {
    for &overlapping in &[false, true] {
        let tag = if overlapping { "overlap" } else { "disjoint" };
        let tmp = TempDir::new(&format!("p0_q18_alp_inv_{tag}"));
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

        // ORDER BY row_id (NOT k) so keys are non-monotonic within each segment, bypassing
        // sorted-run and landing directly in the disjoint/overlapping ALP u32 fast paths!
        db.query(
            "CREATE TABLE rt_alp_q18 (
                row_id Int64,
                k Int64,
                qty1 Float64,
                qty2 Float64
            ) ENGINE = MergeTree() ORDER BY row_id",
        )
        .unwrap();

        // Write 2 segments with >= 32 rows each so Float64 encodes as ALP (exp=1 for qty1, exp=2 for qty2).
        // Group k=10: 3 rows of 0.1 -> exact sum 0.3 (3.0 * 0.1 = 0.30000000000000004 > 0.3!)
        // Group k=11: 3 rows of 0.19 -> exact sum 0.57 (57.0 * 0.01 = 0.5700000000000001 > 0.57!)
        let build_seg = |seg_id: usize, start_rid: i64| -> String {
            let mut nd = String::new();
            let mut rid = start_rid;
            let k_offset = if overlapping || seg_id == 0 { 0 } else { 100 };
            // Non-monotonic key order: interleave high & low keys so sorted-run bails immediately.
            if seg_id == 0 {
                // Group 10: 0.1 + 0.1 + 0.1 = 0.3 (or split across segments if overlapping)
                let n10 = if overlapping { 1 } else { 3 };
                for _ in 0..n10 {
                    let _ = writeln!(
                        nd,
                        "{{\"row_id\":{rid},\"k\":10,\"qty1\":0.1,\"qty2\":0.01}}"
                    );
                    rid += 1;
                }
                let n11 = if overlapping { 1 } else { 3 };
                for _ in 0..n11 {
                    let _ = writeln!(
                        nd,
                        "{{\"row_id\":{rid},\"k\":11,\"qty1\":0.2,\"qty2\":0.19}}"
                    );
                    rid += 1;
                }
            } else if overlapping {
                for _ in 0..2 {
                    let _ = writeln!(
                        nd,
                        "{{\"row_id\":{rid},\"k\":10,\"qty1\":0.1,\"qty2\":0.01}}"
                    );
                    rid += 1;
                }
                for _ in 0..2 {
                    let _ = writeln!(
                        nd,
                        "{{\"row_id\":{rid},\"k\":11,\"qty1\":0.2,\"qty2\":0.19}}"
                    );
                    rid += 1;
                }
            }
            // Filler rows in reverse key order (forces non-monotonic keys & >= 64 rows so Float64
            // encodes as ALP with exp=1 / exp=2!)
            for j in (20..90i64).rev() {
                let k = j + k_offset;
                let _ = writeln!(
                    nd,
                    "{{\"row_id\":{rid},\"k\":{k},\"qty1\":0.1,\"qty2\":0.01}}"
                );
                rid += 1;
            }
            nd
        };

        let s0 = build_seg(0, 1);
        db.custom_tables()
            .insert_ndjson("rt_alp_q18", s0.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_alp_q18").unwrap();

        let s1 = build_seg(1, 10_000);
        db.custom_tables()
            .insert_ndjson("rt_alp_q18", s1.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_alp_q18").unwrap();
        assert_eq!(list_ctsegs_sorted(&tmp.0, "rt_alp_q18").len(), 2);

        // Exact mathematical sum for k=10 is 0.3; for k=11 is 0.6 (qty1) and 0.57 (qty2).
        let eq_03 = db
            .query("SELECT k, SUM(qty1) FROM rt_alp_q18 GROUP BY k HAVING SUM(qty1) = 0.3")
            .unwrap();
        assert_eq!(
            eq_03.rows.len(),
            1,
            "[{tag}] HAVING SUM(qty1) = 0.3 missed k=10 due to `* 0.1` rounding! got {:?}",
            eq_03.rows
        );
        assert_eq!(eq_03.rows[0][0], JsonValue::Int(10));

        let gt_03 = db
            .query("SELECT k, SUM(qty1) FROM rt_alp_q18 GROUP BY k HAVING SUM(qty1) > 0.3")
            .unwrap();
        assert!(
            gt_03.rows.iter().all(|r| r[0] != JsonValue::Int(10)),
            "[{tag}] HAVING SUM(qty1) > 0.3 FALSELY included k=10 (3.0 * 0.1 = 0.30000000000000004 > 0.3)! got {:?}",
            gt_03.rows
        );

        let le_03 = db
            .query("SELECT k, SUM(qty1) FROM rt_alp_q18 GROUP BY k HAVING SUM(qty1) <= 0.3")
            .unwrap();
        assert!(
            le_03.rows.iter().any(|r| r[0] == JsonValue::Int(10)),
            "[{tag}] HAVING SUM(qty1) <= 0.3 FALSELY excluded k=10! got {:?}",
            le_03.rows
        );

        let eq_057 = db
            .query("SELECT k, SUM(qty2) FROM rt_alp_q18 GROUP BY k HAVING SUM(qty2) = 0.57")
            .unwrap();
        assert_eq!(
            eq_057.rows.len(),
            1,
            "[{tag}] HAVING SUM(qty2) = 0.57 missed k=11 due to `* 0.01` rounding! got {:?}",
            eq_057.rows
        );
        assert_eq!(eq_057.rows[0][0], JsonValue::Int(11));
    }
}

// =============================================================================
// P0 BUG #3: `ct_having_opt` Rounds `> 2^53` Int64 Literals to `f64` & Skips Exact Re-Check
// (`src/query/executor.rs:43061-43095` & `43267-43289`)
// =============================================================================

#[test]
fn rt_p0_having_pushdown_int64_above_2pow53_precision() {
    let tmp = TempDir::new("p0_having_2pow53");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_big_sum (
            row_id Int64,
            g Int64,
            v Int64
        ) ENGINE = MergeTree() ORDER BY row_id",
    )
    .unwrap();

    // 2^53 = 9_007_199_254_740_992
    // g=1 -> 2^53, g=2 -> 2^53 + 1, g=3 -> 2^53 + 2 (split across 2 segments)
    let half = 4_503_599_627_370_496i64; // 2^52
    let mut seg0 = String::new();
    let _ = writeln!(seg0, "{{\"row_id\":1,\"g\":1,\"v\":{half}}}");
    let _ = writeln!(seg0, "{{\"row_id\":2,\"g\":2,\"v\":{half}}}");
    let _ = writeln!(seg0, "{{\"row_id\":3,\"g\":3,\"v\":{half}}}");
    db.custom_tables()
        .insert_ndjson("rt_big_sum", seg0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_big_sum").unwrap();

    let mut seg1 = String::new();
    let _ = writeln!(seg1, "{{\"row_id\":4,\"g\":1,\"v\":{half}}}");
    let _ = writeln!(seg1, "{{\"row_id\":5,\"g\":2,\"v\":{}}}", half + 1);
    let _ = writeln!(seg1, "{{\"row_id\":6,\"g\":3,\"v\":{}}}", half + 2);
    db.custom_tables()
        .insert_ndjson("rt_big_sum", seg1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_big_sum").unwrap();

    let eq_res = db
        .query("SELECT g, SUM(v) FROM rt_big_sum GROUP BY g HAVING SUM(v) = 9007199254740993")
        .unwrap();
    assert_eq!(
        eq_res.rows.len(),
        1,
        "HAVING SUM(v) = 2^53+1 must match ONLY g=2 (f64 rounding matched g=1 instead)! got {:?}",
        eq_res.rows
    );
    assert_eq!(eq_res.rows[0][0], JsonValue::Int(2));
    assert_eq!(eq_res.rows[0][1], JsonValue::Int(9_007_199_254_740_993));

    let gt_res = db
        .query(
            "SELECT g, SUM(v) FROM rt_big_sum GROUP BY g HAVING SUM(v) > 9007199254740992 ORDER BY g ASC",
        )
        .unwrap();
    let gt_keys: Vec<i64> = gt_res
        .rows
        .iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(
        gt_keys,
        vec![2, 3],
        "HAVING SUM(v) > 2^53 must include g=2 (2^53+1) and g=3 (2^53+2)! got {:?}",
        gt_res.rows
    );

    let lt_res = db
        .query("SELECT g, SUM(v) FROM rt_big_sum GROUP BY g HAVING SUM(v) < 9007199254740993")
        .unwrap();
    assert_eq!(
        lt_res.rows.len(),
        1,
        "HAVING SUM(v) < 2^53+1 must match ONLY g=1! got {:?}",
        lt_res.rows
    );
    assert_eq!(lt_res.rows[0][0], JsonValue::Int(1));
}

// =============================================================================
// P0 BUG #4: `DeferredDimFetch` (Q10 Late Materialization) Drops Dim `WHERE` Predicates
// (`src/query/executor.rs:48232-48275` & `54909-55023`)
// =============================================================================

#[test]
fn rt_p0_deferred_dim_fetch_respects_dim_where_predicates() {
    let tmp = TempDir::new("p0_deferred_dim");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // `customer` has >= 10,000 rows so `deferred_plan` activates (`rels[d].base_rows >= 10_000`)!
    // MergeTree allows duplicate PKs (e.g. SCD2 / append-only versioned rows); `c_custkey = 42`
    // has ONE 'ACTIVE' row (row_id=42) and ONE 'DELETED' row (row_id=10_050).
    // After `WHERE c_status = 'ACTIVE'`, `c_custkey` is UNIQUE, so `DeferredDimFetch` triggers
    // and reloads `c_address` by `InIntSet("c_custkey", [42, ...])` WITHOUT `c_status = 'ACTIVE'`,
    // overwriting 'ADDR_GOOD_ACTIVE' with 'ADDR_STALE_DELETED'!
    db.query(
        "CREATE TABLE rt_customer (
            row_id Int64,
            c_custkey Int64,
            c_status LowCardinality(String),
            c_address String
        ) ENGINE = MergeTree() ORDER BY row_id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rt_orders (
            o_orderkey Int64,
            o_custkey Int64
        ) ENGINE = MergeTree() ORDER BY o_orderkey",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rt_lineitem (
            l_orderkey Int64,
            l_extendedprice Float64,
            l_discount Float64
        ) ENGINE = MergeTree() ORDER BY l_orderkey",
    )
    .unwrap();

    let mut cust_nd = String::with_capacity(10_100 * 80);
    for ck in 1..=10_005i64 {
        let addr = if ck == 42 {
            "ADDR_GOOD_ACTIVE".to_string()
        } else {
            format!("addr_{ck}")
        };
        let _ = writeln!(
            cust_nd,
            "{{\"row_id\":{ck},\"c_custkey\":{ck},\"c_status\":\"ACTIVE\",\"c_address\":\"{addr}\"}}"
        );
    }
    // Append a filtered-out DELETED version of c_custkey = 42 with a higher row_id!
    let _ = writeln!(
        cust_nd,
        "{{\"row_id\":10050,\"c_custkey\":42,\"c_status\":\"DELETED\",\"c_address\":\"ADDR_STALE_DELETED\"}}"
    );
    db.custom_tables()
        .insert_ndjson("rt_customer", cust_nd.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_customer").unwrap();

    // 2 strictly disjoint co-partitioned segments for orders & lineitem: [1..=100] and [101..=200]
    for &(lo, hi) in &[(1i64, 100i64), (101i64, 200i64)] {
        let mut ord_nd = String::new();
        let mut li_nd = String::new();
        for ok in lo..=hi {
            let ck = if ok == 10 || ok == 150 { 42 } else { (ok % 50) + 1 };
            let price = if ck == 42 { 9999.0 } else { 10.0 };
            let _ = writeln!(ord_nd, "{{\"o_orderkey\":{ok},\"o_custkey\":{ck}}}");
            let _ = writeln!(
                li_nd,
                "{{\"l_orderkey\":{ok},\"l_extendedprice\":{price},\"l_discount\":0.0}}"
            );
        }
        db.custom_tables()
            .insert_ndjson("rt_orders", ord_nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_orders").unwrap();
        db.custom_tables()
            .insert_ndjson("rt_lineitem", li_nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_lineitem").unwrap();
    }

    let sql = "SELECT c_custkey, c_address, SUM(l_extendedprice * (1 - l_discount)) AS rev \
               FROM rt_lineitem \
               JOIN rt_orders ON l_orderkey = o_orderkey \
               JOIN rt_customer ON o_custkey = c_custkey \
               WHERE c_status = 'ACTIVE' \
               GROUP BY c_custkey, c_address \
               ORDER BY rev DESC \
               LIMIT 10";
    let res = db.query(sql).unwrap();
    assert!(!res.rows.is_empty());
    assert_eq!(res.rows[0][0], JsonValue::Int(42));
    assert_eq!(
        res.rows[0][1].as_str(),
        Some("ADDR_GOOD_ACTIVE"),
        "DeferredDimFetch dropped `WHERE c_status = 'ACTIVE'` and returned filtered-out row payload! row={:?}",
        res.rows[0]
    );
}

// =============================================================================
// P0 BUG #5: `dict_bytes_year_lut` Miscomputes `EXTRACT(YEAR)` on TZ Offsets & Invalid Dates
// (`src/storage/custom_tables.rs:32246-32264`, called in Mode C3 `executor.rs:49398`)
// =============================================================================

#[test]
fn rt_p0_dict_bytes_year_lut_and_copart_mode_c3_tz_invalid_dates() {
    // Part A: Direct unit check on `dict_bytes_year_lut`
    // 1. Timezone offset crossing year boundary: `2024-01-01T00:30:00+02:00` == `2023-12-31T22:30:00Z` (year 2023!)
    let tz_cross_back: &[&[u8]] = &[b"2024-01-01T00:30:00+02:00"];
    if let Some(yrs) = dict_bytes_year_lut(tz_cross_back) {
        assert_eq!(
            yrs[0], 2023,
            "dict_bytes_year_lut ignored +02:00 UTC offset and returned {} instead of 2023!",
            yrs[0]
        );
    }

    // 2. Timezone offset crossing forward into 2024: `2023-12-31T23:30:00-02:00` == `2024-01-01T01:30:00Z`
    let tz_cross_fwd: &[&[u8]] = &[b"2023-12-31T23:30:00-02:00"];
    if let Some(yrs) = dict_bytes_year_lut(tz_cross_fwd) {
        assert_eq!(
            yrs[0], 2024,
            "dict_bytes_year_lut ignored -02:00 UTC offset and returned {} instead of 2024!",
            yrs[0]
        );
    }

    // 3. Invalid calendar date `2024-99-99` MUST NOT produce Some([2024])!
    assert_eq!(
        dict_bytes_year_lut(&[b"2024-99-99"]),
        None,
        "dict_bytes_year_lut must reject invalid date '2024-99-99' instead of returning year 2024!"
    );

    // 4. Bare 4-digit string `2024` (epoch seconds = 1970-01-01T00:33:44Z, NOT year 2024!)
    if let Some(yrs) = dict_bytes_year_lut(&[b"2024"]) {
        assert_eq!(
            yrs[0], 1970,
            "dict_bytes_year_lut misread bare integer string '2024' as year {}!",
            yrs[0]
        );
    }

    // Part B: End-to-end Co-Partitioned Mode C3 SQL parity test
    let tmp = TempDir::new("p0_mode_c3_year_lut");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_c3_orders (
            o_orderkey Int64,
            o_orderdate LowCardinality(String)
        ) ENGINE = MergeTree() ORDER BY o_orderkey",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rt_c3_lineitem (
            l_orderkey Int64,
            l_extendedprice Float64
        ) ENGINE = MergeTree() ORDER BY l_orderkey",
    )
    .unwrap();

    let dates = [
        "2024-01-01T00:30:00+02:00", // UTC 2023
        "2023-12-31T23:30:00-02:00", // UTC 2024
        "2024-06-15",                // UTC 2024
        "2024-99-99",                // invalid -> NULL in SQL
    ];
    for &(lo, hi) in &[(1i64, 40i64), (41i64, 80i64)] {
        let mut ord_nd = String::new();
        let mut li_nd = String::new();
        for ok in lo..=hi {
            let dt = dates[(ok as usize) % dates.len()];
            let _ = writeln!(ord_nd, "{{\"o_orderkey\":{ok},\"o_orderdate\":\"{dt}\"}}");
            let _ = writeln!(li_nd, "{{\"l_orderkey\":{ok},\"l_extendedprice\":10.0}}");
        }
        db.custom_tables()
            .insert_ndjson("rt_c3_orders", ord_nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_c3_orders").unwrap();
        db.custom_tables()
            .insert_ndjson("rt_c3_lineitem", li_nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_c3_lineitem").unwrap();
    }

    let sql = "SELECT EXTRACT(YEAR FROM o_orderdate) AS yr, SUM(l_extendedprice) AS s \
               FROM rt_c3_lineitem \
               JOIN rt_c3_orders ON l_orderkey = o_orderkey \
               GROUP BY EXTRACT(YEAR FROM o_orderdate) \
               ORDER BY yr ASC";
    let fast = db.query(sql).unwrap();
    let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
    assert_rows_parity(&fast.rows, &reference.rows, "copart_mode_c3_extract_year");
}

// =============================================================================
// P0 BUG #6: Q21 Co-Partitioned Self-Antimatch Raw-Byte Compare on Temporal `DictStr`
// + Q21 NULL `l_suppkey`, NULL Dates, and Duplicate `(orderkey, suppkey)` Rows
// (`src/query/executor.rs:16867-16915`, `18277`, `45752`)
// =============================================================================

#[test]
fn rt_p0_q21_copart_antimatch_temporal_mixed_formats_nulls_and_dups() {
    // Part A: Mixed ISO timezone formats on temporal columns (`start_time` / `end_time`)
    {
        let tmp = TempDir::new("p0_q21_temporal");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

        db.query(
            "CREATE TABLE q21_nation (
                n_nationkey Int64,
                n_name LowCardinality(String)
            ) ENGINE = MergeTree() ORDER BY n_nationkey",
        )
        .unwrap();
        db.query(
            "CREATE TABLE q21_supplier (
                s_suppkey Int64,
                s_name String,
                s_nationkey Int64
            ) ENGINE = MergeTree() ORDER BY s_suppkey",
        )
        .unwrap();
        db.query(
            "CREATE TABLE q21_orders (
                o_orderkey Int64,
                o_orderstatus LowCardinality(String)
            ) ENGINE = MergeTree() ORDER BY o_orderkey",
        )
        .unwrap();
        db.query(
            "CREATE TABLE q21_lineitem (
                l_orderkey Int64,
                l_suppkey Int64,
                start_time DateTime,
                end_time DateTime
            ) ENGINE = MergeTree() ORDER BY l_orderkey",
        )
        .unwrap();

        db.custom_tables()
            .insert_ndjson(
                "q21_nation",
                b"{\"n_nationkey\":1,\"n_name\":\"SAUDI ARABIA\"}\n\
                  {\"n_nationkey\":2,\"n_name\":\"OTHER\"}\n",
            )
            .unwrap();
        db.custom_tables().flush_table("q21_nation").unwrap();

        db.custom_tables()
            .insert_ndjson(
                "q21_supplier",
                b"{\"s_suppkey\":1,\"s_name\":\"Supp_SA_1\",\"s_nationkey\":1}\n\
                  {\"s_suppkey\":2,\"s_name\":\"Supp_Other_2\",\"s_nationkey\":2}\n",
            )
            .unwrap();
        db.custom_tables().flush_table("q21_supplier").unwrap();

        // `start_time = '1995-01-01T12:00:00+02:00'` == 10:00:00Z
        // `end_time   = '1995-01-01T11:00:00Z'`      == 11:00:00Z
        // Chronologically: `end_time > start_time` is TRUE (11:00Z > 10:00Z)!
        // Bytewise:        "1995-01-01T11:00:00Z" < "1995-01-01T12:00:00+02:00" -> FALSE!
        // Insert >= 20 rows per segment across 2 strictly disjoint segments so both columns encode as FDBP DictStr!
        for &(lo, hi) in &[(1i64, 25i64), (26i64, 50i64)] {
            let mut ord_nd = String::new();
            let mut li_nd = String::new();
            for ok in lo..=hi {
                let _ = writeln!(ord_nd, "{{\"o_orderkey\":{ok},\"o_orderstatus\":\"F\"}}");
                // Supplier 1 (SA): late chronologically (`11:00Z > 10:00Z`), NOT late bytewise!
                let _ = writeln!(
                    li_nd,
                    "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\
                      \"start_time\":\"1995-01-01T12:00:00+02:00\",\
                      \"end_time\":\"1995-01-01T11:00:00Z\"}}"
                );
                // Supplier 2 (Other): on-time (`09:00Z < 10:00Z`), provides EXISTS witness without triggering NOT EXISTS!
                let _ = writeln!(
                    li_nd,
                    "{{\"l_orderkey\":{ok},\"l_suppkey\":2,\
                      \"start_time\":\"1995-01-01T10:00:00Z\",\
                      \"end_time\":\"1995-01-01T09:00:00Z\"}}"
                );
            }
            db.custom_tables()
                .insert_ndjson("q21_orders", ord_nd.as_bytes())
                .unwrap();
            db.custom_tables().flush_table("q21_orders").unwrap();
            db.custom_tables()
                .insert_ndjson("q21_lineitem", li_nd.as_bytes())
                .unwrap();
            db.custom_tables().flush_table("q21_lineitem").unwrap();
        }

        let sql = "SELECT s_name, COUNT(*) AS numwait \
                   FROM q21_supplier, q21_lineitem l1, q21_orders, q21_nation \
                   WHERE s_suppkey = l1.l_suppkey \
                     AND o_orderkey = l1.l_orderkey \
                     AND o_orderstatus = 'F' \
                     AND l1.end_time > l1.start_time \
                     AND EXISTS (SELECT * FROM q21_lineitem l2 WHERE l2.l_orderkey = l1.l_orderkey AND l2.l_suppkey <> l1.l_suppkey) \
                     AND NOT EXISTS (SELECT * FROM q21_lineitem l3 WHERE l3.l_orderkey = l1.l_orderkey AND l3.l_suppkey <> l1.l_suppkey AND l3.end_time > l3.start_time) \
                     AND s_nationkey = n_nationkey \
                     AND n_name = 'SAUDI ARABIA' \
                   GROUP BY s_name \
                   ORDER BY numwait DESC, s_name ASC";
        let fast = db.query(sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
        assert_rows_parity(
            &fast.rows,
            &reference.rows,
            "q21_copart_temporal_mixed_tz_formats",
        );
        assert_eq!(
            fast.rows,
            vec![vec![JsonValue::String("Supp_SA_1".into()), JsonValue::Int(50)]],
            "Q21 must detect all 50 chronologically-late orders (11:00Z > 10:00Z)!"
        );
    }

    // Part B: Q21 edge cases — NULL `l_suppkey`, NULL dates, duplicate `(l_orderkey, l_suppkey)` rows
    {
        let tmp = TempDir::new("p0_q21_nulls_dups");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

        db.query(
            "CREATE TABLE q21b_nation (n_nationkey Int64, n_name LowCardinality(String)) \
             ENGINE = MergeTree() ORDER BY n_nationkey",
        )
        .unwrap();
        db.query(
            "CREATE TABLE q21b_supplier (s_suppkey Int64, s_name String, s_nationkey Int64) \
             ENGINE = MergeTree() ORDER BY s_suppkey",
        )
        .unwrap();
        db.query(
            "CREATE TABLE q21b_orders (o_orderkey Int64, o_orderstatus LowCardinality(String)) \
             ENGINE = MergeTree() ORDER BY o_orderkey",
        )
        .unwrap();
        db.query(
            "CREATE TABLE q21b_lineitem (
                l_orderkey Int64,
                l_suppkey Nullable(Int64),
                l_commitdate Nullable(String),
                l_receiptdate Nullable(String)
            ) ENGINE = MergeTree() ORDER BY l_orderkey",
        )
        .unwrap();

        db.custom_tables()
            .insert_ndjson(
                "q21b_nation",
                b"{\"n_nationkey\":1,\"n_name\":\"SAUDI ARABIA\"}\n",
            )
            .unwrap();
        db.custom_tables().flush_table("q21b_nation").unwrap();
        db.custom_tables()
            .insert_ndjson(
                "q21b_supplier",
                b"{\"s_suppkey\":1,\"s_name\":\"Supp_A\",\"s_nationkey\":1}\n\
                  {\"s_suppkey\":2,\"s_name\":\"Supp_B\",\"s_nationkey\":1}\n",
            )
            .unwrap();
        db.custom_tables().flush_table("q21b_supplier").unwrap();

        // Seg 0: orders [1..=20]; Seg 1: orders [21..=40]
        for &(lo, hi) in &[(1i64, 20i64), (21i64, 40i64)] {
            let mut ord_nd = String::new();
            let mut li_nd = String::new();
            for ok in lo..=hi {
                let _ = writeln!(ord_nd, "{{\"o_orderkey\":{ok},\"o_orderstatus\":\"F\"}}");
                match ok % 4 {
                    0 => {
                        // Duplicate (orderkey, suppkey=1) rows: BOTH late, plus suppkey=2 on-time -> counts 2!
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-05\"}}"
                        );
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\"l_commitdate\":\"1995-01-02\",\"l_receiptdate\":\"1995-01-06\"}}"
                        );
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":2,\"l_commitdate\":\"1995-01-05\",\"l_receiptdate\":\"1995-01-01\"}}"
                        );
                    }
                    1 => {
                        // NULL l_suppkey in another row -> SQL `NULL <> 1` is UNKNOWN (NOT TRUE), must NOT satisfy EXISTS!
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-05\"}}"
                        );
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":null,\"l_commitdate\":\"1995-01-05\",\"l_receiptdate\":\"1995-01-01\"}}"
                        );
                    }
                    2 => {
                        // NULL receiptdate/commitdate on l3 -> `NULL > commit` is UNKNOWN (NOT late), must NOT disqualify l1!
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-05\"}}"
                        );
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":2,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":null}}"
                        );
                    }
                    _ => {
                        // l1 itself has NULL commitdate -> must NOT qualify!
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\"l_commitdate\":null,\"l_receiptdate\":\"1995-01-05\"}}"
                        );
                        let _ = writeln!(
                            li_nd,
                            "{{\"l_orderkey\":{ok},\"l_suppkey\":2,\"l_commitdate\":\"1995-01-05\",\"l_receiptdate\":\"1995-01-01\"}}"
                        );
                    }
                }
            }
            db.custom_tables()
                .insert_ndjson("q21b_orders", ord_nd.as_bytes())
                .unwrap();
            db.custom_tables().flush_table("q21b_orders").unwrap();
            db.custom_tables()
                .insert_ndjson("q21b_lineitem", li_nd.as_bytes())
                .unwrap();
            db.custom_tables().flush_table("q21b_lineitem").unwrap();
        }

        let sql = "SELECT s_name, COUNT(*) AS numwait \
                   FROM q21b_supplier, q21b_lineitem l1, q21b_orders, q21b_nation \
                   WHERE s_suppkey = l1.l_suppkey \
                     AND o_orderkey = l1.l_orderkey \
                     AND o_orderstatus = 'F' \
                     AND l1.l_receiptdate > l1.l_commitdate \
                     AND EXISTS (SELECT * FROM q21b_lineitem l2 WHERE l2.l_orderkey = l1.l_orderkey AND l2.l_suppkey <> l1.l_suppkey) \
                     AND NOT EXISTS (SELECT * FROM q21b_lineitem l3 WHERE l3.l_orderkey = l1.l_orderkey AND l3.l_suppkey <> l1.l_suppkey AND l3.l_receiptdate > l3.l_commitdate) \
                     AND s_nationkey = n_nationkey \
                     AND n_name = 'SAUDI ARABIA' \
                   GROUP BY s_name \
                   ORDER BY numwait DESC, s_name ASC";
        let fast = db.query(sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, "q21_nulls_and_dups");
    }
}

// =============================================================================
// P0 BUG #7: Co-Partitioned Ungrouped Empty Join Ignores `LIMIT 0` and `OFFSET >= 1`
// (`src/query/executor.rs:48479-48483`, `48560-48564`, `50210-50212`, `55592-55602`)
// =============================================================================

#[test]
fn rt_p0_copart_ungrouped_empty_join_respects_limit_0_and_offset() {
    let tmp = TempDir::new("p0_copart_limit0");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_l0_supplier (s_suppkey Int64) ENGINE = MergeTree() ORDER BY s_suppkey",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rt_l0_orders (o_orderkey Int64) ENGINE = MergeTree() ORDER BY o_orderkey",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rt_l0_lineitem (l_orderkey Int64, l_suppkey Int64, l_extendedprice Float64) \
         ENGINE = MergeTree() ORDER BY l_orderkey",
    )
    .unwrap();

    db.custom_tables()
        .insert_ndjson("rt_l0_supplier", b"{\"s_suppkey\":1}\n")
        .unwrap();
    db.custom_tables().flush_table("rt_l0_supplier").unwrap();

    for &(lo, hi) in &[(1i64, 30i64), (31i64, 60i64)] {
        let mut ord_nd = String::new();
        let mut li_nd = String::new();
        for ok in lo..=hi {
            let _ = writeln!(ord_nd, "{{\"o_orderkey\":{ok}}}");
            let _ = writeln!(
                li_nd,
                "{{\"l_orderkey\":{ok},\"l_suppkey\":1,\"l_extendedprice\":5.0}}"
            );
        }
        db.custom_tables()
            .insert_ndjson("rt_l0_orders", ord_nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_l0_orders").unwrap();
        db.custom_tables()
            .insert_ndjson("rt_l0_lineitem", li_nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_l0_lineitem").unwrap();
    }

    // 1. Empty sibling dimension + LIMIT 0 -> MUST return 0 rows, NOT [[0]]!
    let r1 = db
        .query(
            "SELECT COUNT(*) FROM rt_l0_lineitem \
             JOIN rt_l0_orders ON l_orderkey = o_orderkey \
             JOIN rt_l0_supplier ON l_suppkey = s_suppkey \
             WHERE s_suppkey = -999 LIMIT 0",
        )
        .unwrap();
    assert!(
        r1.rows.is_empty(),
        "empty ungrouped co-partitioned join ignored LIMIT 0! got {:?}",
        r1.rows
    );

    // 2. Empty sibling dimension + OFFSET 1 -> MUST return 0 rows, NOT [[0]]!
    let r2 = db
        .query(
            "SELECT COUNT(*) FROM rt_l0_lineitem \
             JOIN rt_l0_orders ON l_orderkey = o_orderkey \
             JOIN rt_l0_supplier ON l_suppkey = s_suppkey \
             WHERE s_suppkey = -999 LIMIT 5 OFFSET 1",
        )
        .unwrap();
    assert!(
        r2.rows.is_empty(),
        "empty ungrouped co-partitioned join ignored OFFSET 1! got {:?}",
        r2.rows
    );

    // 3. Empty 2-way co-partitioned join + LIMIT 0 -> MUST return 0 rows!
    let r3 = db
        .query(
            "SELECT COUNT(*), SUM(l_extendedprice) FROM rt_l0_lineitem \
             JOIN rt_l0_orders ON l_orderkey = o_orderkey \
             WHERE o_orderkey = -999 LIMIT 0",
        )
        .unwrap();
    assert!(
        r3.rows.is_empty(),
        "empty 2-way ungrouped co-partitioned join ignored LIMIT 0! got {:?}",
        r3.rows
    );

    // 4. Non-empty ungrouped co-partitioned join + LIMIT 0 & OFFSET 1
    let r4 = db
        .query(
            "SELECT COUNT(*) FROM rt_l0_lineitem \
             JOIN rt_l0_orders ON l_orderkey = o_orderkey LIMIT 0",
        )
        .unwrap();
    assert!(
        r4.rows.is_empty(),
        "non-empty ungrouped co-partitioned join ignored LIMIT 0! got {:?}",
        r4.rows
    );
    let r5 = db
        .query(
            "SELECT COUNT(*) FROM rt_l0_lineitem \
             JOIN rt_l0_orders ON l_orderkey = o_orderkey LIMIT 1 OFFSET 1",
        )
        .unwrap();
    assert!(
        r5.rows.is_empty(),
        "non-empty ungrouped co-partitioned join ignored OFFSET 1! got {:?}",
        r5.rows
    );
}

// =============================================================================
// P1 BUG #8: `CtAggHaving::matches_f64` & Q17 `MIN`/`MAX` `NaN` Semantics Violations
// (`src/storage/custom_tables.rs:50777-50780` & `src/query/executor.rs:19199-19250`)
// =============================================================================

#[test]
fn rt_p1_ct_agg_having_and_q17_nan_semantics() {
    // Part A: `CtAggHaving::matches_f64(NaN)` consistency for `Ne` vs `CtHavingCmpOp::Ne`
    let ne_having = CtAggHaving {
        agg_idx: 0,
        op: CtHavingCmpOp::Ne,
        rhs: 1.0,
    };
    assert!(
        ne_having.matches_f64(f64::NAN),
        "CtAggHaving::matches_f64(NaN) for Ne returned false, contradicting SQL eval_agg_expr and CtHavingCmpOp::matches_f64!"
    );
    for op in [
        CtHavingCmpOp::Eq,
        CtHavingCmpOp::Lt,
        CtHavingCmpOp::Le,
        CtHavingCmpOp::Gt,
        CtHavingCmpOp::Ge,
    ] {
        let h = CtAggHaving {
            agg_idx: 0,
            op,
            rhs: 1.0,
        };
        assert!(!h.matches_f64(f64::NAN), "NaN {op:?} 1.0 must be false");
    }

    // Part B: Q17 fused self-correlated scalar aggregate (`MIN`/`MAX`) with all-NaN group
    let tmp = TempDir::new("p1_q17_nan");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    let part_schema = CustomTableSchema::new(
        "q17_part",
        vec![
            CustomColDef::new("p_partkey", CustomColType::Int64),
            CustomColDef::new("p_brand", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["p_partkey".into()],
    );
    let li_schema = CustomTableSchema::new(
        "q17_lineitem",
        vec![
            CustomColDef::new("l_partkey", CustomColType::Int64),
            CustomColDef::new("l_quantity", CustomColType::Float64),
            CustomColDef::new("l_extendedprice", CustomColType::Float64),
        ],
        CustomTableEngine::MergeTree,
        vec!["l_partkey".into()],
    );
    db.custom_tables().create_table(part_schema, false).unwrap();
    db.custom_tables().create_table(li_schema, false).unwrap();

    let mut p_rows: Vec<CustomRow> = Vec::new();
    for pk in 1..=20i64 {
        let mut r = BTreeMap::new();
        r.insert("p_partkey".into(), JsonValue::Int(pk));
        r.insert("p_brand".into(), JsonValue::String("Brand#1".into()));
        p_rows.push(r);
    }
    db.custom_tables().insert_rows("q17_part", p_rows).unwrap();
    db.custom_tables().flush_table("q17_part").unwrap();

    // Group p_partkey = 1 has ALL NaN quantities.
    // `MIN(l_quantity)` for all-NaN MUST NOT evaluate to +Infinity (which would falsely satisfy
    // `l_quantity < MIN(...)` if any finite row existed, or `5.0 < +Infinity`!).
    // Mix NaN + finite on p_partkey = 2, and all-NaN on p_partkey = 1 across 2 segments!
    let mut seg0: Vec<CustomRow> = Vec::new();
    for _ in 0..10 {
        let mut r = BTreeMap::new();
        r.insert("l_partkey".into(), JsonValue::Int(1));
        r.insert("l_quantity".into(), JsonValue::Float(f64::NAN));
        r.insert("l_extendedprice".into(), JsonValue::Float(100.0));
        seg0.push(r);
    }
    for pk in 2..=10i64 {
        let mut r = BTreeMap::new();
        r.insert("l_partkey".into(), JsonValue::Int(pk));
        r.insert("l_quantity".into(), JsonValue::Float(10.0));
        r.insert("l_extendedprice".into(), JsonValue::Float(70.0));
        seg0.push(r);
        if pk == 2 {
            // Mix NaN + finite on p_partkey = 2 so MIN(l_quantity) = 10.0 while row has NaN!
            let mut r_nan = BTreeMap::new();
            r_nan.insert("l_partkey".into(), JsonValue::Int(pk));
            r_nan.insert("l_quantity".into(), JsonValue::Float(f64::NAN));
            r_nan.insert("l_extendedprice".into(), JsonValue::Float(70.0));
            seg0.push(r_nan);
        }
    }
    db.custom_tables()
        .insert_rows("q17_lineitem", seg0)
        .unwrap();
    db.custom_tables().flush_table("q17_lineitem").unwrap();

    let mut seg1: Vec<CustomRow> = Vec::new();
    for pk in 11..=20i64 {
        let mut r = BTreeMap::new();
        r.insert("l_partkey".into(), JsonValue::Int(pk));
        r.insert("l_quantity".into(), JsonValue::Float(5.0));
        r.insert("l_extendedprice".into(), JsonValue::Float(35.0));
        seg1.push(r);
    }
    db.custom_tables()
        .insert_rows("q17_lineitem", seg1)
        .unwrap();
    db.custom_tables().flush_table("q17_lineitem").unwrap();

    // Check both `< 0.2 * MIN` (all-NaN group had `agg_ext = +Inf`) and `<> MIN` (mixed [10.0, NaN]
    // where Q17 line 19248 `partial_cmp` drops NaN while general SQL `eval_agg_expr` treats NaN <> 10.0 as true!)
    let sql_lt = "SELECT SUM(l_extendedprice) / 7.0 AS avg_yearly \
                  FROM q17_lineitem, q17_part \
                  WHERE p_partkey = l_partkey \
                    AND p_brand = 'Brand#1' \
                    AND l_quantity < (SELECT 0.2 * MIN(l_quantity) FROM q17_lineitem WHERE l_partkey = p_partkey)";
    let fast_lt = db.query(sql_lt).unwrap();
    let ref_lt = db.query(&with_forced_row_fallback(sql_lt)).unwrap();
    assert_rows_parity(&fast_lt.rows, &ref_lt.rows, "q17_min_all_nan_lt_parity");

    let sql_neq = "SELECT SUM(l_extendedprice) / 7.0 AS avg_yearly \
                   FROM q17_lineitem, q17_part \
                   WHERE p_partkey = l_partkey \
                     AND p_brand = 'Brand#1' \
                     AND l_quantity <> (SELECT MIN(l_quantity) FROM q17_lineitem WHERE l_partkey = p_partkey)";
    let fast_neq = db.query(sql_neq).unwrap();
    let ref_neq = db.query(&with_forced_row_fallback(sql_neq)).unwrap();
    assert_rows_parity(&fast_neq.rows, &ref_neq.rows, "q17_min_nan_neq_parity");
}

/// `REGEXP_REPLACE` GROUP BY keys must stay on the columnar path before and after `flush_table`
/// for `\N`, `$N` and `${N}` references to groups 0, 1, 2 and 9 and for an unanchored match
/// (`TRA-67`), and must give the exact expected keys and counts.
#[test]
fn regexp_replace_group_keys_before_and_after_flush() -> trajectdb::error::Result<()> {
    let tmp = TempDir::new("regexp_replace_group_keys");
    let mut cfg = DbConfig::new(&tmp.0);
    // The same SQL runs before and after the flush; a cached result would skip the segment path.
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg)?;
    db.query(
        "CREATE TABLE rr (id Int64, Referer Nullable(String)) ENGINE = MergeTree() ORDER BY id",
    )?;
    db.custom_tables().insert_ndjson(
        "rr",
        br#"{"id":1,"Referer":"https://www.example.com/a"}
{"id":2,"Referer":"https://example.com/b"}
{"id":3,"Referer":"http://www.x.org/c"}
"#,
    )?;

    let row = |key: &str, count| vec![JsonValue::String(key.into()), JsonValue::Int(count)];
    let hosts: &[Vec<JsonValue>] = &[
        row("example.com", 1),
        row("www.example.com", 1),
        row("www.x.org", 1),
    ];
    let domains: &[Vec<JsonValue>] = &[row("example.com", 2), row("x.org", 1)];
    let originals: &[Vec<JsonValue>] = &[
        row("http://www.x.org/c", 1),
        row("https://example.com/b", 1),
        row("https://www.example.com/a", 1),
    ];
    let urls: &[Vec<JsonValue>] = &[
        row("http://x.org/c", 1),
        row("https://example.com/a", 1),
        row("https://example.com/b", 1),
    ];
    let q28 = r"^https?://(?:www\.)?([^/]+)/.*$";
    let two_groups = r"^(https?)://([^/]+)/.*$";
    let nine_groups = r"^(h)(t)(t)(p)(s?)(:)(/)(/)([^/]+)/.*$";
    let cases = [
        (two_groups, r"\2", hosts),
        (two_groups, "$2", hosts),
        (two_groups, "${2}", hosts),
        (q28, "${1}", domains),
        (r"^https?://(?:www\.)?([^/]+)/.*", r"\1", domains),
        (r"^(?:https?)://(?:www\.)?([^/]+)/.*$", r"\1", domains),
        (nine_groups, r"\9", hosts),
        (nine_groups, "$9", hosts),
        (nine_groups, "${9}", hosts),
        (two_groups, r"\0", originals),
        (two_groups, "$0", originals),
        (two_groups, "${0}", originals),
        // An unanchored match must preserve both the scheme and the path.
        (r"(://)(?:www\.)?([^/]+)(/)", r"\1${2}$3", urls),
        (q28, r"\1", domains),
        (q28, "$1", domains),
    ];
    let direct_count = |pattern: &str, replacement: &str| {
        db.custom_tables().aggregate_columnar_fast_keys_topk(
            "rr",
            true,
            &[],
            &[CustomGroupKey::RegexpReplace {
                col: "Referer".into(),
                pattern: pattern.into(),
                replacement: replacement.into(),
            }],
            &[CustomFastAgg::CountStar],
            None,
        )
    };
    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("rr")?;
        }
        assert_eq!(list_ctsegs_sorted(&tmp.0, "rr").len(), usize::from(flushed));
        for (pattern, replacement, expected) in cases {
            let sql = format!(
                "SELECT REGEXP_REPLACE(Referer, '{pattern}', '{replacement}') AS k, \
                 COUNT(*) AS c FROM rr GROUP BY k ORDER BY k"
            );
            assert_eq!(db.query(&sql)?.rows.as_slice(), expected, "{sql}, flushed={flushed}");

            // Every compilable literal pattern has a columnar evaluator; none may fall back.
            let Some(mut groups) = direct_count(pattern, replacement)? else {
                panic!("{sql}: no columnar result, flushed={flushed}");
            };
            groups.sort_by(|(a, _), (b, _)| a[0].as_str().cmp(&b[0].as_str()));
            assert_eq!(groups.len(), expected.len(), "{sql}, flushed={flushed}");
            for ((key, counts), want) in groups.iter().zip(expected) {
                assert_eq!(key.as_slice(), &want[..1], "{sql}, flushed={flushed}");
                assert_eq!(counts.as_slice(), &want[1..], "{sql}, flushed={flushed}");
            }
        }
        // Empty and invalid patterns are declined, so the row evaluator handles them.
        for pattern in ["", "("] {
            assert!(
                direct_count(pattern, r"\1")?.is_none(),
                "pattern {pattern:?} must decline, flushed={flushed}"
            );
        }
    }
    Ok(())
}

/// A `REGEXP_REPLACE` result as a map key (`None` for SQL NULL).
fn regexp_key(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Null => None,
        other => panic!("unexpected REGEXP_REPLACE result {other:?}"),
    }
}

/// The columnar `REGEXP_REPLACE` group key must group rows exactly as the row evaluator does: on
/// memtable rows, on dictionary-encoded (`Referer`, where each distinct entry is replaced once)
/// and plain (`Url`) segment blocks, on one and on two segments, and with segments plus memtable
/// rows.
#[test]
fn regexp_replace_group_keys_columnar_matches_row_evaluator() -> trajectdb::error::Result<()> {
    let tmp = TempDir::new("regexp_replace_columnar_vs_row");
    let mut cfg = DbConfig::new(&tmp.0);
    // Each phase re-runs the same SQL; a cached result would skip the new segment layout.
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg)?;
    db.query(
        "CREATE TABLE rp (id Int64, flag Int64, Referer Nullable(String), Url Nullable(String)) \
         ENGINE = MergeTree() ORDER BY id",
    )?;
    const BASES: [&str; 10] = [
        "https://www.example.com/a",
        "https://example.com/b",
        "http://www.x.org/c",
        "http://www./x",
        "https://www.example.com",
        "ftp://a/b",
        "",
        "https://www.ünï.org/p/q",
        "http://x.org/c/d/e",
        "https://sub.www.example.com/z",
    ];
    // `Referer` repeats 10 values (a dictionary block once flushed); `Url` is unique per row.
    let batch = |lo: usize, hi: usize| -> String {
        let mut body = String::new();
        for i in lo..hi {
            let base = BASES[i % BASES.len()];
            let referer = if i % 11 == 10 {
                "null".to_string()
            } else {
                format!("\"{base}\"")
            };
            let url = if i % 13 == 12 {
                "null".to_string()
            } else {
                format!("\"{base}?n={i}\"")
            };
            let _ = writeln!(
                body,
                r#"{{"id":{i},"flag":{},"Referer":{referer},"Url":{url}}}"#,
                i % 3
            );
        }
        body
    };
    let q28 = r"^https?://(?:www\.)?([^/]+)/.*$";
    let cases = [
        (q28, r"\1"),
        (q28, "${1}"),
        (r"^https?://([^/]+)/.*$", r"\1"),
        (r"^(https?)://([^/]+)/.*$", r"\2"),
        (r"^https?://(?:www\.)?([^/.]+)\..*$", r"\1"),
        (r"(://)(?:www\.)?([^/]+)(/)", r"\1${2}$3"),
        (r"^(h)(t)(t)(p)(s?)(:)(/)(/)([^/]+)/.*$", "$9-$5"),
        (r"(\w+)$", "[$1]"),
        (r"^(.*)/(.*)$", r"\2|\1"),
        (r"x|(y)", r"<\1>"),
        (r"zzz(\d)", r"\1"),
    ];
    for phase in 0..4 {
        match phase {
            0 => {
                db.custom_tables().insert_ndjson("rp", batch(0, 40).as_bytes())?;
            }
            2 => {
                db.custom_tables().insert_ndjson("rp", batch(40, 80).as_bytes())?;
            }
            _ => db.custom_tables().flush_table("rp")?,
        }
        let segs = [0, 1, 1, 2][phase];
        assert_eq!(list_ctsegs_sorted(&tmp.0, "rp").len(), segs, "phase {phase}");
        let rows: usize = if phase < 2 { 40 } else { 80 };
        let mut by_case: Vec<BTreeMap<Option<String>, i64>> = Vec::new();
        for (pattern, replacement) in cases {
            let label = format!("phase {phase}, {pattern:?} -> {replacement:?}");
            for col in ["Referer", "Url"] {
                let expr = format!("REGEXP_REPLACE({col}, '{pattern}', '{replacement}')");
                // Row evaluator: one projected value per row, counted here.
                let projected = db.query(&format!("SELECT {expr} AS k FROM rp"))?;
                assert_eq!(projected.rows.len(), rows, "{label}, {col}");
                let mut want: BTreeMap<Option<String>, i64> = BTreeMap::new();
                for r in &projected.rows {
                    *want.entry(regexp_key(&r[0])).or_insert(0) += 1;
                }

                // Columnar evaluator, called directly so a fallback cannot hide.
                let direct = db.custom_tables().aggregate_columnar_fast_keys_topk(
                    "rp",
                    true,
                    &[],
                    &[CustomGroupKey::RegexpReplace {
                        col: col.into(),
                        pattern: pattern.into(),
                        replacement: replacement.into(),
                    }],
                    &[CustomFastAgg::CountStar],
                    None,
                )?;
                match direct {
                    Some(groups) => {
                        let mut got: BTreeMap<Option<String>, i64> = BTreeMap::new();
                        for (key, counts) in &groups {
                            let JsonValue::Int(n) = counts[0] else {
                                panic!("{label}, {col}: count {:?}", counts[0]);
                            };
                            *got.entry(regexp_key(&key[0])).or_insert(0) += n;
                        }
                        assert_eq!(got, want, "{label}, {col}");
                    }
                    // Segments plus memtable rows may take another route; the SQL checks
                    // below still compare it with the row evaluator.
                    None => assert_eq!(phase, 2, "{label}, {col}: no columnar result"),
                }
                if col == "Referer" {
                    by_case.push(want);
                }

                for sql in [
                    format!("SELECT {expr} AS k, COUNT(*) AS c FROM rp GROUP BY k ORDER BY k"),
                    format!(
                        "SELECT {expr} AS k, AVG(length({col})) AS l, COUNT(*) AS c, \
                         MIN({col}) AS m FROM rp WHERE {col} <> '' GROUP BY k ORDER BY k"
                    ),
                    format!(
                        "SELECT {expr} AS k, flag, COUNT(*) AS c FROM rp \
                         GROUP BY k, flag ORDER BY k, flag"
                    ),
                ] {
                    let fast = db.query(&sql)?;
                    let reference = db.query(&with_forced_row_fallback(&sql))?;
                    assert!(!fast.rows.is_empty(), "{sql}");
                    assert_rows_parity(&fast.rows, &reference.rows, &format!("{label}: {sql}"));
                }
            }
            // Two string keys: each key keeps its own buffer.
            let sql = format!(
                "SELECT REGEXP_REPLACE(Referer, '{pattern}', '{replacement}') AS k1, \
                 REGEXP_REPLACE(Url, '{pattern}', '{replacement}') AS k2, COUNT(*) AS c \
                 FROM rp GROUP BY k1, k2 ORDER BY k1, k2"
            );
            let fast = db.query(&sql)?;
            let reference = db.query(&with_forced_row_fallback(&sql))?;
            assert_rows_parity(&fast.rows, &reference.rows, &format!("{label}: {sql}"));
        }
        // Positive controls on the reference itself: `\2` really extracts the host (only
        // non-NULL rows of the first base URL give `www.example.com`), and a pattern that never
        // matches leaves every input as its own key.
        let www = (0..rows)
            .filter(|i| i.is_multiple_of(10) && i % 11 != 10)
            .count();
        assert_eq!(
            by_case[3].get(&Some("www.example.com".to_string())),
            Some(&(www as i64)),
            "phase {phase}: hosts {:?}",
            by_case[3]
        );
        let untouched = by_case[10].keys().flatten().filter(|k| BASES.contains(&k.as_str()));
        assert_eq!(untouched.count(), BASES.len(), "phase {phase}: {:?}", by_case[10]);
    }
    Ok(())
}

// =============================================================================
// P1 BUG #9 + ClickBench Q28 Zipfian L2 + 256-Way Radix + Zero-Copy `MinStr` Boundaries
// (`src/storage/custom_tables.rs:75391-75999`)
// =============================================================================

#[test]
fn rt_p1_q28_zipfian_radix_over_8192_domains_having_nulls_utf8_newlines_and_topk() {
    let tmp = TempDir::new("p1_q28_zipfian_radix");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_q28_hits (
            id Int64,
            Referer Nullable(String)
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // Build 2 segments with > 9,000 DISTINCT domains so Q28's 8,192-slot L2 `HotStrAggMap`
    // MUST freeze and spill into 256-way radix `tail_parts`, WITH overlapping domains appearing
    // in BOTH the hot map (seg 0) AND tail spill (seg 1)!
    let mut seg0 = String::with_capacity(14_000 * 64);
    let mut id = 1i64;
    // 500 NULL rows (so NULL has the highest COUNT(*) for the Bug #9 Top-K eviction check!)
    for _ in 0..500 {
        let _ = writeln!(seg0, "{{\"id\":{id},\"Referer\":null}}");
        id += 1;
    }
    // 50 empty strings `""`
    for _ in 0..50 {
        let _ = writeln!(seg0, "{{\"id\":{id},\"Referer\":\"\"}}");
        id += 1;
    }
    // Special edge Referers: len < 8, embedded \n, multi-byte UTF-8, http vs https + www.
    let edge_refs = [
        "x",
        "a/b",
        "http://a",
        "https://short.io/z",
        "https://short.io/a",
        "https://www.newline.test/path\\nwith\\nbreaks/z",
        "https://newline.test/path\\nwith\\nbreaks/a",
        "https://café-日本語.example.org/🚀/z_long_suffix_for_avg_byte_len_over_fifty_chars",
        "https://www.café-日本語.example.org/🚀/a_long_suffix_for_avg_byte_len_over_fifty_chars",
    ];
    for rep in 0..10 {
        for &r in &edge_refs {
            let _ = writeln!(seg0, "{{\"id\":{id},\"Referer\":\"{r}\"}}");
            id += 1;
        }
        let _ = rep;
    }
    // Domains d0..d8500 in seg 0 (exceeds 8,192 hot slots -> spills d8192..d8500 into tail!)
    for d in 0..8_500usize {
        let url = format!("https://dom{d:05}.example.com/path/seg0/z_{d}");
        let _ = writeln!(seg0, "{{\"id\":{id},\"Referer\":\"{url}\"}}");
        id += 1;
    }
    db.custom_tables()
        .insert_ndjson("rt_q28_hits", seg0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_q28_hits").unwrap();

    // Seg 1: introduce d8500..d9200 FIRST (fills hot map differently), then re-emit d0..d300
    // AND d8200..d8500 with lexicographically SMALLER Referers so hot+tail merge AND zero-copy
    // MinStr update across hot/tail are both exercised!
    let mut seg1 = String::with_capacity(12_000 * 64);
    for d in 8_500..9_200usize {
        let url = format!("https://dom{d:05}.example.com/p/{d}");
        let _ = writeln!(seg1, "{{\"id\":{id},\"Referer\":\"{url}\"}}");
        id += 1;
    }
    // Fill seg 1's hot map past 8,192 distinct domains BEFORE emitting overlaps with seg 0!
    for d in 9_200..17_600usize {
        let url = format!("https://tail{d:05}.example.net/p/{d}");
        let _ = writeln!(seg1, "{{\"id\":{id},\"Referer\":\"{url}\"}}");
        id += 1;
    }
    // Now these land in seg 1's TAIL spill while d0..d200 were in seg 0's HOT map!
    for d in 0..200usize {
        let url = format!("https://www.dom{d:05}.example.com/a_smaller_min/{d}");
        let _ = writeln!(seg1, "{{\"id\":{id},\"Referer\":\"{url}\"}}");
        id += 1;
    }
    for d in 8_200..8_500usize {
        let url = format!("https://dom{d:05}.example.com/a_smaller_tail_min/{d}");
        let _ = writeln!(seg1, "{{\"id\":{id},\"Referer\":\"{url}\"}}");
        id += 1;
    }
    db.custom_tables()
        .insert_ndjson("rt_q28_hits", seg1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_q28_hits").unwrap();
    assert_eq!(list_ctsegs_sorted(&tmp.0, "rt_q28_hits").len(), 2);

    // 1. All domains fail `HAVING COUNT(*) > 100000` -> 0 rows!
    let q_none = db
        .query(
            "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                    AVG(length(Referer)) AS l, COUNT(*) AS c, MIN(Referer) AS m \
             FROM rt_q28_hits WHERE Referer <> '' \
             GROUP BY k HAVING COUNT(*) > 100000 ORDER BY l DESC LIMIT 10",
        )
        .unwrap();
    assert!(q_none.rows.is_empty(), "expected 0 rows, got {:?}", q_none.rows);

    // 2. Parity checks across `HAVING COUNT(*) < 5`, `>= 1`, `AVG(length(Referer)) > 50`,
    //    and unfiltered (including `""` and `NULL`).
    let sql_cases = [
        (
            "q28_having_lt_5",
            "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                    COUNT(*) AS c, MIN(Referer) AS m \
             FROM rt_q28_hits WHERE Referer <> '' \
             GROUP BY k HAVING COUNT(*) < 5 ORDER BY c DESC, k ASC LIMIT 25",
        ),
        (
            "q28_having_ge_1_top_edge",
            "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                    AVG(length(Referer)) AS l, COUNT(*) AS c, MIN(Referer) AS m \
             FROM rt_q28_hits WHERE Referer <> '' \
             GROUP BY k HAVING COUNT(*) >= 1 ORDER BY c DESC, k ASC LIMIT 15",
        ),
        (
            "q28_having_avg_gt_50",
            "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                    AVG(length(Referer)) AS l, COUNT(*) AS c, MIN(Referer) AS m \
             FROM rt_q28_hits WHERE Referer <> '' \
             GROUP BY k HAVING AVG(length(Referer)) > 50 ORDER BY l DESC, k ASC LIMIT 15",
        ),
        (
            "q28_unfiltered_null_and_empty",
            "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                    COUNT(*) AS c, MIN(Referer) AS m \
             FROM rt_q28_hits \
             GROUP BY k ORDER BY c DESC, k ASC LIMIT 15",
        ),
    ];
    for (label, sql) in sql_cases {
        let fast = db.query(sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }

    // 3. Bug #9 direct repro: unfiltered `aggregate_columnar_fast_keys_topk_with_having` with
    //    `having_hint` on `AvgByteLen` (`> 10.0`) + `top_k(limit = 3, ORDER BY COUNT(*) DESC)`.
    //    NULL has COUNT(*) = 500 (highest!), but its AVG(length(Referer)) is NULL (fails `> 10.0`).
    //    Bug #9 forces `keep_null = true` before `apply_final_rows_topk`, allowing NULL to steal
    //    a Top-3 slot and evict the 3rd qualifying domain!
    let group_keys = vec![CustomGroupKey::RegexpReplace {
        col: "Referer".into(),
        pattern: r"^https?://(?:www\.)?([^/]+)/.*$".into(),
        replacement: r"\1".into(),
    }];
    let aggs = vec![
        CustomFastAgg::CountStar,
        CustomFastAgg::AvgByteLen("Referer".into()),
        CustomFastAgg::MinCol("Referer".into()),
    ];
    let top_k = CtAggTopK {
        limit: 3,
        order_by: vec![CtAggOrderKey {
            is_group_key: false,
            index: 0, // COUNT(*) DESC
            desc: true,
        }],
    };
    let having = CtAggHaving {
        agg_idx: 1, // AvgByteLen > 10.0
        op: CtHavingCmpOp::Gt,
        rhs: 10.0,
    };
    let top3 = db
        .custom_tables()
        .aggregate_columnar_fast_keys_topk_with_having(
            "rt_q28_hits",
            true,
            &[],
            &group_keys,
            &aggs,
            Some(&top_k),
            Some(&having),
        )
        .unwrap()
        .expect("Q28 radix engine should handle this shape");
    assert_eq!(top3.len(), 3, "expected 3 qualifying non-null domains, got {top3:?}");
    assert!(
        top3.iter().all(|(ks, _)| !matches!(ks[0], JsonValue::Null)),
        "BUG #9: NULL group stole a Top-K slot despite failing HAVING AvgByteLen > 10.0! got {top3:?}"
    );
}

// =============================================================================
// P1 BUG #10 + `CtBlockCache` Lifecycle, DROP+CREATE Collision, TDE `NamedKey`, Wrong-Key Open
// (`src/storage/custom_tables.rs:1831-2350`, `10297-10316`)
// =============================================================================

#[test]
fn rt_p1_ct_block_cache_lifecycle_tde_wrong_key_drop_create_and_concurrent_clear() {
    // Part A: DROP + CREATE TABLE with the SAME name MUST NEVER serve stale cached strings/dicts!
    {
        let tmp = TempDir::new("p1_cache_drop_create");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

        for round in 0..3usize {
            let _ = db.query("DROP TABLE IF EXISTS rt_reuse");
            db.query(
                "CREATE TABLE rt_reuse (
                    id Int64,
                    tag LowCardinality(String),
                    payload String
                ) ENGINE = MergeTree() ORDER BY id",
            )
            .unwrap();
            let mut nd = String::new();
            for i in 0..64usize {
                let _ = writeln!(
                    nd,
                    "{{\"id\":{i},\"tag\":\"round{round}_tag_{}\",\"payload\":\"round{round}_secret_{i}\"}}",
                    i % 4
                );
            }
            db.custom_tables()
                .insert_ndjson("rt_reuse", nd.as_bytes())
                .unwrap();
            db.custom_tables().flush_table("rt_reuse").unwrap();

            // Warm both decoded string-tile cache and parsed FDBP shard cache
            let r1 = db
                .query("SELECT tag, COUNT(*) FROM rt_reuse GROUP BY tag ORDER BY tag ASC")
                .unwrap();
            assert_eq!(r1.rows.len(), 4);
            for (ti, row) in r1.rows.iter().enumerate() {
                assert_eq!(
                    row[0].as_str(),
                    Some(format!("round{round}_tag_{ti}").as_str()),
                    "stale cache leak across DROP+CREATE round {round}!"
                );
            }
            let r2 = db
                .query("SELECT MIN(payload), MAX(payload) FROM rt_reuse")
                .unwrap();
            assert!(r2.rows[0][0]
                .as_str()
                .unwrap()
                .starts_with(&format!("round{round}_secret_")));
        }

        // Test `set_block_cache_bytes(0)` + `clear_block_cache()` + re-enable
        db.custom_tables().set_block_cache_bytes(0);
        let (_, _, used0, entries0) = db.custom_tables().block_cache_stats();
        assert_eq!(used0, 0);
        assert_eq!(entries0, 0);
        let r_uncached = db
            .query("SELECT COUNT(*) FROM rt_reuse WHERE tag = 'round2_tag_1'")
            .unwrap();
        assert_eq!(r_uncached.rows[0][0], JsonValue::Int(16));

        db.custom_tables().set_block_cache_bytes(8 * 1024 * 1024);
        let _ = db
            .query("SELECT COUNT(*) FROM rt_reuse WHERE tag = 'round2_tag_1'")
            .unwrap();
        db.custom_tables().clear_block_cache();
        let (_, _, used_after, entries_after) = db.custom_tables().block_cache_stats();
        assert_eq!(used_after, 0);
        assert_eq!(entries_after, 0);
    }

    // Part B: NamedKey column encryption + SHRED must NEVER serve cached plaintext!
    {
        let tmp = TempDir::new("p1_cache_named_key");
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("rt-p1-master-2026")));
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE ENCRYPTION KEY 'rt_kms' FROM SECRET 'rt-secret-2026'")
            .unwrap();
        db.query(
            "CREATE TABLE rt_pii (
                id Int64,
                secret LowCardinality(String) ENCRYPTED WITH KEY 'rt_kms'
            ) ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        let mut nd = String::new();
        for i in 0..40usize {
            let _ = writeln!(nd, "{{\"id\":{i},\"secret\":\"PII_CANARY_{}\"}}", i % 5);
        }
        db.custom_tables()
            .insert_ndjson("rt_pii", nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_pii").unwrap();

        // Read twice to attempt warming cache
        let ok = db
            .query("SELECT COUNT(*) FROM rt_pii WHERE secret = 'PII_CANARY_0'")
            .unwrap();
        assert_eq!(ok.rows[0][0], JsonValue::Int(8));
        let ok2 = db
            .query("SELECT secret, COUNT(*) FROM rt_pii GROUP BY secret")
            .unwrap();
        assert_eq!(ok2.rows.len(), 5);

        // Shred key -> MUST fail closed immediately, NEVER serve cached plaintext!
        db.query("SHRED ENCRYPTION KEY 'rt_kms'").unwrap();
        let after_shred = db.query("SELECT COUNT(*) FROM rt_pii WHERE secret = 'PII_CANARY_0'");
        assert!(
            after_shred.is_err(),
            "NamedKey column served cached plaintext after SHRED! got {after_shred:?}"
        );
    }

    // Part C: Whole-DB TDE wrong-key open MUST fail closed
    {
        let tmp = TempDir::new("p1_tde_wrong_key");
        let k_good = derive_key_from_secret("rt-good-master-key");
        let k_bad = derive_key_from_secret("rt-wrong-master-key");
        {
            let mut cfg = DbConfig::new(&tmp.0);
            cfg.key_ring = Some(KeyRing::new(1, k_good));
            let db = TrajectDb::open(cfg).unwrap();
            db.query("CREATE TABLE rt_tde (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
                .unwrap();
            db.custom_tables()
                .insert_ndjson("rt_tde", b"{\"id\":1,\"s\":\"TOP_SECRET\"}\n")
                .unwrap();
            db.custom_tables().flush_table("rt_tde").unwrap();
            let _ = db.query("SELECT s FROM rt_tde").unwrap();
        }
        assert!(CustomTableStore::open_with_keyring(&tmp.0, None).is_err());
        assert!(CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, k_bad))).is_err());
    }

    // Part D: Bug #10 concurrent `clear_block_cache()` + query + `drop_table()` orphan leak check
    {
        let tmp = TempDir::new("p1_cache_concurrent_orphan");
        let db = Arc::new(TrajectDb::open(DbConfig::new(&tmp.0)).unwrap());
        db.query(
            "CREATE TABLE rt_race (
                id Int64,
                cat LowCardinality(String),
                txt String
            ) ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        let mut nd = String::new();
        for i in 0..4_000usize {
            let _ = writeln!(
                nd,
                "{{\"id\":{i},\"cat\":\"c_{}\",\"txt\":\"payload_text_{i:06}\"}}",
                i % 32
            );
        }
        db.custom_tables()
            .insert_ndjson("rt_race", nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_race").unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let db_q = Arc::clone(&db);
        let stop_q = Arc::clone(&stop);
        let q_thread = std::thread::spawn(move || {
            while !stop_q.load(Ordering::Relaxed) {
                let _ = db_q.query("SELECT cat, COUNT(*), MIN(txt) FROM rt_race GROUP BY cat");
            }
        });
        for _ in 0..40 {
            db.custom_tables().clear_block_cache();
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        q_thread.join().unwrap();

        // Now drop the table; `invalidate_table("rt_race")` should purge ALL cached state for it!
        db.custom_tables().drop_table("rt_race").unwrap();
        let (_, _, used_after_drop, entries_after_drop) = db.custom_tables().block_cache_stats();
        assert_eq!(
            used_after_drop, 0,
            "BUG #10: orphaned table_id leaked {used_after_drop} bytes ({entries_after_drop} entries) in CtBlockCache after DROP TABLE!"
        );
    }
}

// =============================================================================
// ClickBench Q16/Q18 RLE Coalescer + `EXTRACT(MINUTE FROM EventTime)` Extremes
// =============================================================================

#[test]
fn rt_clickbench_q16_q18_rle_extract_minute_extremes() {
    let tmp = TempDir::new("cb_q16_q18_rle_minute");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_cb_q18 (
            UserID Int64,
            SearchPhrase Nullable(String),
            EventTime Int64
        ) ENGINE = MergeTree() ORDER BY UserID",
    )
    .unwrap();

    // Seg 0: seconds + negative pre-1970 timestamps + repeated (UserID, "") and (UserID, NULL) runs
    let mut seg0: Vec<CustomRow> = Vec::new();
    let ts_seg0 = [
        -1i64,
        -60,
        -61,
        -3_599,
        -86_400,
        -2_208_988_800, // 1900-01-01
        0,
        59,
        60,
        1_700_000_120, // seconds (minute = (1700000120 / 60) % 60 = 2)
    ];
    for (idx, &ts) in ts_seg0.iter().enumerate() {
        for rep in 0..5 {
            let mut r = BTreeMap::new();
            r.insert("UserID".into(), JsonValue::Int((idx as i64) + 1));
            r.insert(
                "SearchPhrase".into(),
                if rep % 2 == 0 {
                    JsonValue::String(String::new())
                } else {
                    JsonValue::Null
                },
            );
            r.insert("EventTime".into(), JsonValue::Int(ts));
            seg0.push(r);
        }
    }
    db.custom_tables().insert_rows("rt_cb_q18", seg0).unwrap();
    db.custom_tables().flush_table("rt_cb_q18").unwrap();

    // Seg 1: mixed ms / us / ns + extreme i64::MIN / i64::MAX
    let mut seg1: Vec<CustomRow> = Vec::new();
    let ts_seg1 = [
        1_700_000_120_000i64,         // milliseconds
        1_700_000_120_000_000i64,     // microseconds
        1_700_000_120_000_000_000i64, // nanoseconds
        i64::MIN,
        i64::MAX,
    ];
    for (idx, &ts) in ts_seg1.iter().enumerate() {
        for rep in 0..4 {
            let mut r = BTreeMap::new();
            r.insert("UserID".into(), JsonValue::Int((idx as i64) + 1));
            r.insert(
                "SearchPhrase".into(),
                if rep == 0 {
                    JsonValue::String("query".into())
                } else {
                    JsonValue::String(String::new())
                },
            );
            r.insert("EventTime".into(), JsonValue::Int(ts));
            seg1.push(r);
        }
    }
    db.custom_tables().insert_rows("rt_cb_q18", seg1).unwrap();
    db.custom_tables().flush_table("rt_cb_q18").unwrap();

    // Q16 shape: GROUP BY UserID, SearchPhrase
    let q16 = "SELECT UserID, SearchPhrase, COUNT(*) AS c \
               FROM rt_cb_q18 GROUP BY UserID, SearchPhrase ORDER BY c DESC, UserID ASC, SearchPhrase ASC";
    let fast16 = db.query(q16).unwrap();
    let ref16 = db.query(&with_forced_row_fallback(q16)).unwrap();
    assert_rows_parity(&fast16.rows, &ref16.rows, "q16_rle_empty_and_null");

    // Q18 shape: GROUP BY UserID, EXTRACT(MINUTE FROM EventTime), SearchPhrase
    let q18 = "SELECT UserID, EXTRACT(MINUTE FROM EventTime) AS m, SearchPhrase, COUNT(*) AS c \
               FROM rt_cb_q18 \
               GROUP BY UserID, EXTRACT(MINUTE FROM EventTime), SearchPhrase \
               ORDER BY c DESC, UserID ASC, m ASC, SearchPhrase ASC";
    let fast18 = db.query(q18).unwrap();
    for row in &fast18.rows {
        if let JsonValue::Int(min_val) = row[1] {
            assert!(
                (0..=59).contains(&min_val),
                "EXTRACT(MINUTE) out of 0..=59 range: {min_val} in row {row:?}"
            );
        }
    }
    let ref18 = db.query(&with_forced_row_fallback(q18)).unwrap();
    assert_rows_parity(&fast18.rows, &ref18.rows, "q18_extract_minute_extremes");
}

// =============================================================================
// ClickBench Q05 `seen_empty: AtomicBool` — All NULLs, All Empty, Filtered Exclusion
// =============================================================================

#[test]
fn rt_clickbench_q05_seen_empty_all_nulls_all_empty_and_filtered() {
    let tmp = TempDir::new("cb_q05_seen_empty");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // 1. All NULLs across 2 segments -> COUNT(DISTINCT SearchPhrase) MUST be 0!
    db.query(
        "CREATE TABLE q05_nulls (id Int64, SearchPhrase Nullable(String)) \
         ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    for seg in 0..2 {
        let mut nd = String::new();
        for i in 0..64 {
            let _ = writeln!(
                nd,
                "{{\"id\":{},\"SearchPhrase\":null}}",
                seg * 100 + i
            );
        }
        db.custom_tables()
            .insert_ndjson("q05_nulls", nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("q05_nulls").unwrap();
    }
    let r_null = db
        .query("SELECT COUNT(DISTINCT SearchPhrase) FROM q05_nulls")
        .unwrap();
    assert_eq!(r_null.rows[0][0], JsonValue::Int(0));

    // 2. All empty strings across 2 segments -> COUNT(DISTINCT SearchPhrase) == 1
    db.query(
        "CREATE TABLE q05_empty (id Int64, SearchPhrase Nullable(String)) \
         ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    for seg in 0..2 {
        let mut nd = String::new();
        for i in 0..64 {
            let _ = writeln!(nd, "{{\"id\":{},\"SearchPhrase\":\"\"}}", seg * 100 + i);
        }
        db.custom_tables()
            .insert_ndjson("q05_empty", nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("q05_empty").unwrap();
    }
    let r_empty = db
        .query("SELECT COUNT(DISTINCT SearchPhrase) FROM q05_empty")
        .unwrap();
    assert_eq!(r_empty.rows[0][0], JsonValue::Int(1));
    let r_empty_excl = db
        .query("SELECT COUNT(DISTINCT SearchPhrase) FROM q05_empty WHERE SearchPhrase <> ''")
        .unwrap();
    assert_eq!(
        r_empty_excl.rows[0][0],
        JsonValue::Int(0),
        "seen_empty leaked on `WHERE SearchPhrase <> ''`!"
    );

    // 3. Empty strings ONLY in filtered-out rows (`id <= 50`) -> must NOT leak when `WHERE id > 50`!
    db.query(
        "CREATE TABLE q05_mixed (id Int64, SearchPhrase Nullable(String)) \
         ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    let mut seg0 = String::new();
    for i in 1..=50 {
        let _ = writeln!(seg0, "{{\"id\":{i},\"SearchPhrase\":\"\"}}");
    }
    for i in 51..=100 {
        let _ = writeln!(
            seg0,
            "{{\"id\":{i},\"SearchPhrase\":\"phrase_{}\"}}",
            i % 7
        );
    }
    db.custom_tables()
        .insert_ndjson("q05_mixed", seg0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("q05_mixed").unwrap();

    let mut seg1 = String::new();
    for i in 101..=150 {
        let _ = writeln!(
            seg1,
            "{{\"id\":{i},\"SearchPhrase\":\"phrase_{}\"}}",
            i % 7
        );
    }
    let _ = writeln!(seg1, "{{\"id\":151,\"SearchPhrase\":null}}");
    db.custom_tables()
        .insert_ndjson("q05_mixed", seg1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("q05_mixed").unwrap();

    let r_all = db
        .query("SELECT COUNT(DISTINCT SearchPhrase) FROM q05_mixed")
        .unwrap();
    assert_eq!(r_all.rows[0][0], JsonValue::Int(8)); // "" + 7 distinct phrases

    let r_no_empty = db
        .query("SELECT COUNT(DISTINCT SearchPhrase) FROM q05_mixed WHERE SearchPhrase <> ''")
        .unwrap();
    assert_eq!(r_no_empty.rows[0][0], JsonValue::Int(7));

    let r_id_filt = db
        .query("SELECT COUNT(DISTINCT SearchPhrase) FROM q05_mixed WHERE id > 50")
        .unwrap();
    assert_eq!(
        r_id_filt.rows[0][0],
        JsonValue::Int(7),
        "seen_empty leaked from rows with id <= 50!"
    );
}

// =============================================================================
// ClickBench Q27 `FusedStrLenPass::{Contiguous, Fdbp}` — Zone-Map Pruned `URL <> ''` + NULLs
// =============================================================================

#[test]
fn rt_clickbench_q27_fused_strlen_pass_nulls_and_zone_map_pruned_empty() {
    let tmp = TempDir::new("cb_q27_fused_strlen");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_q27_urls (
            id Int64,
            url_fdbp Nullable(String),
            url_high Nullable(String)
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // Segment 0: ALL non-null strings are strictly > "" (min_str > ""), PLUS NULL rows!
    // Zone map ignores NULLs, so `BoundTilePlan` prunes `url <> ''` -> `skip_empty = false`.
    // FusedStrLenPass MUST STILL skip NULL rows accurately!
    let mut seg0 = String::new();
    for i in 0..300usize {
        let u_fdbp = if i % 5 == 0 {
            "null".to_string()
        } else {
            format!("\"https://dom{}.example.com/p\"", i % 4)
        };
        let u_high = if i % 5 == 0 {
            "null".to_string()
        } else {
            format!("\"https://unique-{i:04}.example.org/café/path/{i}\"")
        };
        let _ = writeln!(
            seg0,
            "{{\"id\":{i},\"url_fdbp\":{u_fdbp},\"url_high\":{u_high}}}"
        );
    }
    db.custom_tables()
        .insert_ndjson("rt_q27_urls", seg0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_q27_urls").unwrap();

    // Segment 1: mix of `""`, `NULL`, and non-empty strings
    let mut seg1 = String::new();
    for i in 300..600usize {
        let u_fdbp = match i % 6 {
            0 => "null".to_string(),
            1 => "\"\"".to_string(),
            _ => format!("\"https://dom{}.example.com/q\"", i % 4),
        };
        let u_high = match i % 6 {
            0 => "null".to_string(),
            1 => "\"\"".to_string(),
            _ => format!("\"https://unique-{i:04}.example.org/path/{i}\""),
        };
        let _ = writeln!(
            seg1,
            "{{\"id\":{i},\"url_fdbp\":{u_fdbp},\"url_high\":{u_high}}}"
        );
    }
    db.custom_tables()
        .insert_ndjson("rt_q27_urls", seg1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_q27_urls").unwrap();

    for col in ["url_fdbp", "url_high"] {
        let q_filt = format!(
            "SELECT AVG(length({col})), SUM(length({col})), COUNT({col}), COUNT(*) \
             FROM rt_q27_urls WHERE {col} <> ''"
        );
        let fast = db.query(&q_filt).unwrap();
        let reference = db.query(&with_forced_row_fallback(&q_filt)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, &format!("q27_filt_{col}"));

        let q_unfilt = format!(
            "SELECT AVG(length({col})), SUM(length({col})), COUNT({col}), COUNT(*) FROM rt_q27_urls"
        );
        let fast_u = db.query(&q_unfilt).unwrap();
        let ref_u = db.query(&with_forced_row_fallback(&q_unfilt)).unwrap();
        assert_rows_parity(&fast_u.rows, &ref_u.rows, &format!("q27_unfilt_{col}"));
    }
}

// =============================================================================
// `ParsedFdbpIdsOnly` & `flags & 0x08`: Legacy Mixed Segments, `dict_len == 0`, & Corrupt Fuzzing
// =============================================================================

#[test]
fn rt_fdbp_flags_0x08_corrupt_truncated_and_legacy_mixed_segments() {
    // Helper: upgrade a canonical V1 FDBP block (`flags & !0x03 == 0`) to the `dev` `flags | 0x08`
    // layout by computing the exact `dict_bytes_len` and inserting it at `block[7..11]`.
    fn upgrade_v1_fdbp_to_flags_0x08(block: &mut Vec<u8>, uncomp_len: &mut u32) {
        assert_eq!(block[0], 2, "expected CTSEG_CODEC_RAW");
        assert_eq!(block[1], 12, "expected COL_ENC_DICT_STR_FDBP");
        assert_eq!(block[2] & !0x03, 0, "expected canonical V1 flags");
        let dict_len = u32::from_le_bytes(block[3..7].try_into().unwrap()) as usize;
        let mut pos = 7usize;
        for _ in 0..dict_len {
            let slen = u32::from_le_bytes(block[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4 + slen;
        }
        let dict_bytes_len = (pos - 7) as u32;
        block[2] |= 0x08;
        block.splice(7..7, dict_bytes_len.to_le_bytes());
        *uncomp_len = block.len() as u32 - 1;
    }

    // Subtest A: Legacy `flags = 0x03` (without `dict_bytes_len`) mixed with `dev` `flags = 0x0b`
    // (`dict_bytes_len`) AND modern Compact V2 (`flags & 0x10 != 0`) in the same table!
    {
        let tmp = TempDir::new("fdbp_legacy_mixed");
        {
            let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            db.query(
                "CREATE TABLE rt_fdbp_mix (id Int64, s Nullable(String)) \
                 ENGINE = MergeTree() ORDER BY id",
            )
            .unwrap();
            for seg in 0..3usize {
                let mut nd = String::new();
                for i in 0..128usize {
                    let s = match i % 5 {
                        0 => "null",
                        1 => "\"\"",
                        2 => "\"alpha\"",
                        3 => "\"beta\"",
                        _ => "\"gamma\"",
                    };
                    let _ = writeln!(nd, "{{\"id\":{},\"s\":{s}}}", seg * 200 + i);
                }
                if seg < 2 {
                    trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test(true, || {
                        db.custom_tables()
                            .insert_ndjson("rt_fdbp_mix", nd.as_bytes())
                            .unwrap();
                        db.custom_tables().flush_table("rt_fdbp_mix").unwrap();
                    });
                } else {
                    db.custom_tables()
                        .insert_ndjson("rt_fdbp_mix", nd.as_bytes())
                        .unwrap();
                    db.custom_tables().flush_table("rt_fdbp_mix").unwrap();
                }
            }
        }
        let segs = list_ctsegs_sorted(&tmp.0, "rt_fdbp_mix");
        assert_eq!(segs.len(), 3);

        // Seg 0: canonical legacy V1 (`flags = 0x03`, no `0x08`/`0x10`).
        patch_ctseg_column_block(&segs[0], "s", |block, _uncomp_len| {
            assert_eq!(block[0], 2, "expected CTSEG_CODEC_RAW");
            assert_eq!(block[1], 12, "expected COL_ENC_DICT_STR_FDBP");
            assert_eq!(block[2] & !0x03, 0, "expected legacy V1 flags on seg 0");
        });
        // Seg 1: `dev` `flags = 0x0b` (`dict_bytes_len` at `block[7..11]`).
        patch_ctseg_column_block(&segs[1], "s", |block, uncomp_len| {
            upgrade_v1_fdbp_to_flags_0x08(block, uncomp_len);
            assert_ne!(block[2] & 0x08, 0, "expected flags & 0x08 on seg 1");
            assert_eq!(block[2] & 0x10, 0, "expected non-V2 flags on seg 1");
        });
        // Seg 2: modern Compact V2 (`flags & 0x10 != 0`).
        patch_ctseg_column_block(&segs[2], "s", |block, _uncomp_len| {
            assert_eq!(block[0], 2, "expected CTSEG_CODEC_RAW");
            assert_eq!(block[1], 12, "expected COL_ENC_DICT_STR_FDBP");
            assert_ne!(block[2] & 0x10, 0, "expected modern Compact V2 flags on seg 2");
        });

        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let fast = db
            .query("SELECT COUNT(*) FROM rt_fdbp_mix WHERE s <> ''")
            .unwrap();
        let reference = db
            .query(&with_forced_row_fallback(
                "SELECT COUNT(*) FROM rt_fdbp_mix WHERE s <> ''",
            ))
            .unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, "fdbp_legacy_mixed_not_empty");
    }

    // Subtest B: `dict_len == 0` (all NULLs with `has_nulls == true`) vs `dict == [""]` with NULLs
    {
        let tmp = TempDir::new("fdbp_dict_len_0");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query(
            "CREATE TABLE rt_fdbp_zero (id Int64, s Nullable(String)) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        // Seg 0: 64 NULL rows (`dict_len == 0`, `has_nulls == true`)
        let mut s0 = String::new();
        for i in 0..64 {
            let _ = writeln!(s0, "{{\"id\":{i},\"s\":null}}");
        }
        db.custom_tables()
            .insert_ndjson("rt_fdbp_zero", s0.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_fdbp_zero").unwrap();

        // Seg 1: 32 NULL rows + 32 `""` rows (`dict_len == 1`, code 0 is `""`, `has_nulls == true`)
        let mut s1 = String::new();
        for i in 64..128 {
            let v = if i % 2 == 0 { "null" } else { "\"\"" };
            let _ = writeln!(s1, "{{\"id\":{i},\"s\":{v}}}");
        }
        db.custom_tables()
            .insert_ndjson("rt_fdbp_zero", s1.as_bytes())
            .unwrap();
        db.custom_tables().flush_table("rt_fdbp_zero").unwrap();

        assert_eq!(
            db.query("SELECT COUNT(*) FROM rt_fdbp_zero WHERE s <> ''")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(0)
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM rt_fdbp_zero WHERE s = ''")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(32)
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM rt_fdbp_zero WHERE s IS NULL")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(96)
        );
    }

    // Subtest C: Corrupt `dict_bytes_len` fuzzing -> MUST return `Err(DbError::Corruption)` NEVER panic!
    for &(label, mode) in &[
        ("u32_max", 0u8),
        ("zero_len", 1u8),
        ("truncated_mid_entry", 2u8),
        ("oversized_mismatch", 3u8),
        ("truncated_header", 4u8),
    ] {
        let tmp = TempDir::new(&format!("fdbp_corrupt_{label}"));
        {
            let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            db.query(
                "CREATE TABLE rt_corr_fdbp (id Int64, s Nullable(String)) \
                 ENGINE = MergeTree() ORDER BY id",
            )
            .unwrap();
            let mut nd = String::new();
            for i in 0..128usize {
                let s = match i % 4 {
                    0 => "null",
                    1 => "\"\"",
                    2 => "\"alpha_val\"",
                    _ => "\"beta_val\"",
                };
                let _ = writeln!(nd, "{{\"id\":{i},\"s\":{s}}}");
            }
            trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test(true, || {
                db.custom_tables()
                    .insert_ndjson("rt_corr_fdbp", nd.as_bytes())
                    .unwrap();
                db.custom_tables().flush_table("rt_corr_fdbp").unwrap();
            });
        }
        let seg = list_ctsegs_sorted(&tmp.0, "rt_corr_fdbp")[0].clone();
        patch_ctseg_column_block(&seg, "s", |block, uncomp_len| {
            upgrade_v1_fdbp_to_flags_0x08(block, uncomp_len);
            assert_eq!(block[0], 2);
            assert_eq!(block[1], 12);
            assert_ne!(block[2] & 0x08, 0);
            assert_eq!(block[2] & 0x10, 0);
            let orig_dbl = u32::from_le_bytes(block[7..11].try_into().unwrap());
            match mode {
                0 => block[7..11].copy_from_slice(&u32::MAX.to_le_bytes()),
                1 => block[7..11].copy_from_slice(&0u32.to_le_bytes()),
                2 => block[7..11].copy_from_slice(&orig_dbl.saturating_sub(3).to_le_bytes()),
                3 => block[7..11].copy_from_slice(&(orig_dbl + 4).to_le_bytes()),
                _ => {
                    block.truncate(8); // truncates right inside dict_bytes_len!
                    *uncomp_len = block.len() as u32 - 1;
                }
            }
        });

        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        // Exercise `ParsedFdbpIdsOnly::parse` (`WHERE s <> ''`)
        let r_ids = db.query("SELECT COUNT(*) FROM rt_corr_fdbp WHERE s <> ''");
        assert!(
            matches!(r_ids, Err(DbError::Corruption(_))),
            "[{label}] ParsedFdbpIdsOnly must return Corruption, got {r_ids:?}"
        );
        // Exercise `ParsedDictStrFdbp::parse` (`WHERE s = 'alpha_val'`)
        let r_full = db.query("SELECT COUNT(*) FROM rt_corr_fdbp WHERE s = 'alpha_val'");
        assert!(
            matches!(r_full, Err(DbError::Corruption(_))),
            "[{label}] ParsedDictStrFdbp must return Corruption, got {r_full:?}"
        );
    }
}

// =============================================================================
// `CtColPred::BitsetInt` & `DirectPKArray` Signed/Unsigned Extremes & L1 Prefetch Bounds
// =============================================================================

#[test]
fn rt_bitset_int_and_direct_pk_array_extremes() {
    // 1. Unit tests on `ct_bitset_int_from_keys`
    assert!(ct_bitset_int_from_keys("k".into(), &[], 1_000).is_none());
    // Full i64 range span = u64::MAX > max_span -> None (no overflow panic!)
    assert!(ct_bitset_int_from_keys("k".into(), &[i64::MIN, i64::MAX], 1_000_000).is_none());

    // Near i64::MIN
    let bs_min =
        ct_bitset_int_from_keys("k".into(), &[i64::MIN, i64::MIN + 63, i64::MIN + 100], 1_000)
            .expect("bitset near i64::MIN");
    // Near i64::MAX
    let bs_max =
        ct_bitset_int_from_keys("k".into(), &[i64::MAX - 100, i64::MAX - 1, i64::MAX], 1_000)
            .expect("bitset near i64::MAX");
    // Negative-to-positive crossing 0
    let bs_neg = ct_bitset_int_from_keys("k".into(), &[-500, -1, 0, 1, 500], 2_000)
        .expect("bitset crossing 0");
    // Large span > 1_048_576 bits (> 16,384 u64 words -> triggers 8-ahead `prefetch_read_l1` loop!)
    let bs_prefetch =
        ct_bitset_int_from_keys("k".into(), &[-10_000, 0, 1_200_000], 2_000_000)
            .expect("large bitset triggering prefetch");

    // 2. Execute all 4 BitsetInt predicates through `CustomTableStore::read_rows_filtered`
    //    against rows including i64::MIN, i64::MAX, out-of-range `v < min` & `v > max`, and NULLs!
    let tmp = TempDir::new("bitset_int_extremes");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let schema = CustomTableSchema::new(
        "rt_bs_tbl",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("k", CustomColType::Nullable(Box::new(CustomColType::Int64))),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    db.custom_tables().create_table(schema, false).unwrap();

    let test_vals: Vec<Option<i64>> = vec![
        None,
        Some(i64::MIN),
        Some(i64::MIN + 1),
        Some(i64::MIN + 63),
        Some(i64::MIN + 100),
        Some(i64::MIN + 101),
        Some(-10_001),
        Some(-10_000),
        Some(-501),
        Some(-500),
        Some(-1),
        Some(0),
        Some(1),
        Some(500),
        Some(501),
        Some(1_200_000),
        Some(1_200_001),
        Some(i64::MAX - 101),
        Some(i64::MAX - 100),
        Some(i64::MAX - 1),
        Some(i64::MAX),
    ];
    let mut rows = Vec::new();
    for (idx, &kv) in test_vals.iter().enumerate() {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(idx as i64));
        r.insert(
            "k".into(),
            kv.map(JsonValue::Int).unwrap_or(JsonValue::Null),
        );
        rows.push(r);
    }
    db.custom_tables().insert_rows("rt_bs_tbl", rows).unwrap();
    db.custom_tables().flush_table("rt_bs_tbl").unwrap();

    let check_bs = |pred: CtColPred, expected: &[i64], label: &str| {
        let matched = db
            .custom_tables()
            .read_rows_filtered("rt_bs_tbl", &[pred], None, None)
            .unwrap();
        let mut got: Vec<i64> = matched
            .iter()
            .map(|r| r.get("k").unwrap().as_i64().unwrap())
            .collect();
        got.sort_unstable();
        let mut exp = expected.to_vec();
        exp.sort_unstable();
        assert_eq!(got, exp, "{label}: BitsetInt mismatch");
    };

    check_bs(bs_min, &[i64::MIN, i64::MIN + 63, i64::MIN + 100], "bs_min");
    check_bs(bs_max, &[i64::MAX - 100, i64::MAX - 1, i64::MAX], "bs_max");
    check_bs(bs_neg, &[-500, -1, 0, 1, 500], "bs_neg");
    check_bs(bs_prefetch, &[-10_000, 0, 1_200_000], "bs_prefetch");
}

// =============================================================================
// Co-Partitioned Boundaries: Strict `<`, Non-Empty Memtable, 0 Segs, Out-of-Range, Q04/Q18
// =============================================================================

#[test]
fn rt_copart_boundaries_memtable_exact_overlap_out_of_range_and_zero_segs() {
    // 1. Unit tests on `is_disjoint_key_partitioned`
    assert!(!is_disjoint_key_partitioned(&[]));
    assert!(!is_disjoint_key_partitioned(&[(0, 1, 100)]));
    // Exact boundary overlap [1..=100] and [100..=200] MUST be false (strict `<`)!
    assert!(!is_disjoint_key_partitioned(&[(0, 1, 100), (1, 100, 200)]));
    assert!(is_disjoint_key_partitioned(&[(0, 1, 100), (1, 101, 200)]));
    assert!(is_disjoint_key_partitioned(&[(1, 101, 200), (0, 1, 100)]));
    assert!(is_disjoint_key_partitioned(&[
        (0, i64::MIN, -1),
        (1, 0, i64::MAX)
    ]));

    let tmp = TempDir::new("copart_boundaries");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE cb_orders (
            o_orderkey Int64,
            o_orderpriority LowCardinality(String)
        ) ENGINE = MergeTree() ORDER BY o_orderkey",
    )
    .unwrap();
    db.query(
        "CREATE TABLE cb_lineitem (
            l_orderkey Nullable(Int64),
            l_quantity Float64,
            l_commitdate Nullable(String),
            l_receiptdate Nullable(String)
        ) ENGINE = MergeTree() ORDER BY l_orderkey",
    )
    .unwrap();

    // Case A: `cb_orders` has 0 segments -> join & Q04 return 0 rows cleanly!
    let mut li0 = String::new();
    for k in 1..=20i64 {
        let _ = writeln!(
            li0,
            "{{\"l_orderkey\":{k},\"l_quantity\":-5.0,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-05\"}}"
        );
    }
    db.custom_tables()
        .insert_ndjson("cb_lineitem", li0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("cb_lineitem").unwrap();

    let zero_seg_res = db
        .query("SELECT COUNT(*) FROM cb_lineitem JOIN cb_orders ON l_orderkey = o_orderkey")
        .unwrap();
    assert_eq!(zero_seg_res.rows[0][0], JsonValue::Int(0));

    // Case B: Populate 2 segments sharing exact boundary `100` on orders (`[1..=100]`, `[100..=200]`),
    // PLUS lineitem keys strictly outside orders (`-50`, `999`), NULL `l_orderkey`, and negative quantities!
    let mut o0 = String::new();
    for k in 1..=100i64 {
        let _ = writeln!(o0, "{{\"o_orderkey\":{k},\"o_orderpriority\":\"1-URGENT\"}}");
    }
    db.custom_tables()
        .insert_ndjson("cb_orders", o0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("cb_orders").unwrap();

    let mut o1 = String::new();
    for k in 100..=200i64 {
        let _ = writeln!(o1, "{{\"o_orderkey\":{k},\"o_orderpriority\":\"2-HIGH\"}}");
    }
    db.custom_tables()
        .insert_ndjson("cb_orders", o1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("cb_orders").unwrap();

    let mut li1 = String::new();
    for k in [100i64, 150, -50, 999] {
        let _ = writeln!(
            li1,
            "{{\"l_orderkey\":{k},\"l_quantity\":10.0,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-05\"}}"
        );
    }
    let _ = writeln!(
        li1,
        "{{\"l_orderkey\":null,\"l_quantity\":50.0,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-05\"}}"
    );
    db.custom_tables()
        .insert_ndjson("cb_lineitem", li1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("cb_lineitem").unwrap();

    // Case C: Leave NON-EMPTY unflushed memtable rows on BOTH tables!
    db.custom_tables()
        .insert_ndjson(
            "cb_orders",
            b"{\"o_orderkey\":250,\"o_orderpriority\":\"3-MEM\"}\n",
        )
        .unwrap();
    db.custom_tables()
        .insert_ndjson(
            "cb_lineitem",
            b"{\"l_orderkey\":250,\"l_quantity\":-2.5,\"l_commitdate\":\"1995-01-01\",\"l_receiptdate\":\"1995-01-09\"}\n",
        )
        .unwrap();

    let queries = [
        (
            "copart_join_boundary_memtable",
            "SELECT o_orderpriority, COUNT(*) AS c, SUM(l_quantity) AS s \
             FROM cb_lineitem JOIN cb_orders ON l_orderkey = o_orderkey \
             GROUP BY o_orderpriority ORDER BY o_orderpriority ASC",
        ),
        (
            "q04_exists_boundary_memtable",
            "SELECT o_orderpriority, COUNT(*) AS order_count \
             FROM cb_orders \
             WHERE EXISTS (SELECT * FROM cb_lineitem WHERE l_orderkey = o_orderkey AND l_commitdate < l_receiptdate) \
             GROUP BY o_orderpriority ORDER BY o_orderpriority ASC",
        ),
        (
            "q18_neg_having_lt",
            "SELECT l_orderkey, SUM(l_quantity) AS sq FROM cb_lineitem \
             GROUP BY l_orderkey HAVING SUM(l_quantity) < 0 ORDER BY l_orderkey ASC",
        ),
        (
            "q18_having_eq",
            "SELECT l_orderkey, SUM(l_quantity) AS sq FROM cb_lineitem \
             GROUP BY l_orderkey HAVING SUM(l_quantity) = 10 ORDER BY l_orderkey ASC",
        ),
        (
            "q18_having_le",
            "SELECT l_orderkey, SUM(l_quantity) AS sq FROM cb_lineitem \
             GROUP BY l_orderkey HAVING SUM(l_quantity) <= 10 ORDER BY l_orderkey ASC",
        ),
        (
            "q18_having_neq",
            "SELECT l_orderkey, SUM(l_quantity) AS sq FROM cb_lineitem \
             GROUP BY l_orderkey HAVING SUM(l_quantity) <> 10 ORDER BY l_orderkey ASC",
        ),
    ];
    for (label, sql) in queries {
        let fast = db.query(sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }
}

// =============================================================================
// ALP `project_cmp_int_bounds` & Q01/Q06 Extreme Arithmetic / Overflow / Exceptions
// =============================================================================

#[test]
fn rt_alp_project_cmp_int_bounds_and_q01_q06_extremes() {
    // Part A: Direct ALP encoder + `project_cmp_int_bounds` + `eval_cmp_mask` bit-exact parity
    // Mix clean 2-decimal values with nasty exceptions: NaN, +Inf, -Inf, -0.0, subnormal, f64::MAX!
    let mut vals: Vec<f64> = Vec::with_capacity(260);
    for i in 0..240usize {
        let base = ((i as i64 % 21) - 10) as f64 * 0.01; // -0.10 .. +0.10 including 0.05, 0.07, 0.00
        vals.push(base);
    }
    // Append exceptions (< 12.5% of total so ALP succeeds WITH exceptions!)
    vals.extend_from_slice(&[
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0,
        f64::MIN_POSITIVE / 2.0, // subnormal
        f64::MAX,
        0.06999999999999999,
        f64::from_bits(0.05_f64.to_bits() + 1),
    ]);
    let raw = try_encode_alp_f64_raw(&vals).expect("ALP should encode decimal + <12.5% exceptions");
    let view = parse_alp_f64_view(&raw).expect("parse ALP view");
    assert!(!view.exceptions.is_empty(), "expected ALP exceptions");
    let decoded = view.to_dense();
    assert_eq!(decoded.len(), vals.len());
    for (i, (&d, &orig)) in decoded.iter().zip(vals.iter()).enumerate() {
        assert_eq!(d.to_bits(), orig.to_bits(), "ALP bit-exact mismatch at row {i}");
    }

    let thresholds = [
        -0.10,
        -0.0,
        0.0,
        0.05,
        f64::from_bits(0.05_f64.to_bits() + 1),
        0.06999999999999999,
        0.07,
        f64::MIN_POSITIVE / 2.0,
        f64::MAX,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
    ];
    let ops = [
        SimdCmpOp::Lt,
        SimdCmpOp::Le,
        SimdCmpOp::Gt,
        SimdCmpOp::Ge,
        SimdCmpOp::Eq,
        SimdCmpOp::Neq,
    ];
    let words = bitmask_words(vals.len());
    let mut mask = vec![0u64; words];
    for &op in &ops {
        for &th in &thresholds {
            let _bounds = view.project_cmp_int_bounds(op, th);
            mask.fill(0);
            view.eval_cmp_mask(op, th, &mut mask);
            for (r, &v) in vals.iter().enumerate() {
                let got = ((mask[r >> 6] >> (r & 63)) & 1) != 0;
                let exp = match op {
                    SimdCmpOp::Lt => v < th,
                    SimdCmpOp::Le => v <= th,
                    SimdCmpOp::Gt => v > th,
                    SimdCmpOp::Ge => v >= th,
                    SimdCmpOp::Eq => v == th,
                    SimdCmpOp::Neq => v != th,
                };
                assert_eq!(
                    got, exp,
                    "ALP eval_cmp_mask mismatch: row={r} val={v:?} op={op:?} th={th:?}"
                );
            }
        }
    }

    // Part B: End-to-end TPC-H Q01 & Q06 SQL with huge prices (`1e15`), negative discounts/prices,
    // and boundary rounding values `0.05` / `0.07` / `0.06999999999999999`!
    let tmp = TempDir::new("alp_q01_q06_extremes");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    db.query(
        "CREATE TABLE rt_li_q01 (
            l_shipdate LowCardinality(String),
            l_returnflag LowCardinality(String),
            l_linestatus LowCardinality(String),
            l_quantity Float64,
            l_extendedprice Float64,
            l_discount Float64,
            l_tax Float64
        ) ENGINE = MergeTree() ORDER BY l_shipdate",
    )
    .unwrap();

    let mut rows: Vec<CustomRow> = Vec::new();
    let discounts = [
        -0.05,
        0.049999999999999996,
        0.05,
        0.06,
        0.06999999999999999,
        0.07,
        f64::from_bits(0.07_f64.to_bits() + 1),
    ];
    for i in 0..80usize {
        let mut r = BTreeMap::new();
        r.insert("l_shipdate".into(), JsonValue::String("1994-06-01".into()));
        r.insert(
            "l_returnflag".into(),
            JsonValue::String(if i % 2 == 0 { "A" } else { "N" }.into()),
        );
        r.insert("l_linestatus".into(), JsonValue::String("F".into()));
        r.insert("l_quantity".into(), JsonValue::Float((i % 30) as f64));
        let ep = match i {
            0 => 1e15,
            1 => -1e15,
            2 => -500.25,
            _ => 1000.0 + (i as f64) * 0.25,
        };
        r.insert("l_extendedprice".into(), JsonValue::Float(ep));
        r.insert(
            "l_discount".into(),
            JsonValue::Float(discounts[i % discounts.len()]),
        );
        r.insert("l_tax".into(), JsonValue::Float(0.04));
        rows.push(r);
    }
    db.custom_tables().insert_rows("rt_li_q01", rows).unwrap();
    db.custom_tables().flush_table("rt_li_q01").unwrap();

    let q06 = "SELECT SUM(l_extendedprice * l_discount) AS rev \
               FROM rt_li_q01 \
               WHERE l_shipdate >= '1994-01-01' AND l_shipdate < '1995-01-01' \
                 AND l_discount BETWEEN 0.05 AND 0.07 AND l_quantity < 24";
    let fast6 = db.query(q06).unwrap();
    let ref6 = db.query(&with_forced_row_fallback(q06)).unwrap();
    assert_rows_parity(&fast6.rows, &ref6.rows, "q06_alp_extremes");

    let q01 = "SELECT l_returnflag, l_linestatus, \
                      SUM(l_quantity) AS sq, \
                      SUM(l_extendedprice) AS sbp, \
                      SUM(l_extendedprice * (1 - l_discount)) AS sdp, \
                      SUM(l_extendedprice * (1 - l_discount) * (1 + l_tax)) AS schg, \
                      COUNT(*) AS cnt \
               FROM rt_li_q01 \
               WHERE l_shipdate <= '1998-09-02' \
               GROUP BY l_returnflag, l_linestatus \
               ORDER BY l_returnflag ASC, l_linestatus ASC";
    let fast1 = db.query(q01).unwrap();
    let ref1 = db.query(&with_forced_row_fallback(q01)).unwrap();
    assert_rows_parity(&fast1.rows, &ref1.rows, "q01_alp_huge_and_negative");
}

// =============================================================================
// `DictRankMap` (`ColCmp` on two `DictStrFdbp` Columns) Boundaries
// =============================================================================

#[test]
fn rt_dict_rank_map_col_cmp_boundaries() {
    let tmp = TempDir::new("dict_rank_map");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE rt_drm (
            id Int64,
            a Nullable(String),
            b Nullable(String),
            empty_col Nullable(String),
            ts_a Nullable(DateTime),
            ts_b Nullable(DateTime)
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // Seg 0: all strings in `a` strictly greater than all strings in `b` (`first_ge == d2.len()`),
    // `empty_col` is all-NULL (`dict.is_empty()`), plus mixed temporal formats in `ts_a`/`ts_b`!
    let mut seg0 = String::new();
    for i in 0..64usize {
        let a = if i % 8 == 0 {
            "null"
        } else if i % 2 == 0 {
            "\"z_high_1\""
        } else {
            "\"z_high_2\""
        };
        let b = if i % 7 == 0 {
            "null"
        } else if i % 2 == 0 {
            "\"a_low_1\""
        } else {
            "\"a_low_2\""
        };
        // `ts_a = '2024-01-01'` == `ts_b = '2024-01-01 00:00:00'` chronologically (equal!)
        // and `ts_a = '2024-01-01T12:00:00+02:00'` (10:00Z) < `ts_b = '2024-01-01T11:00:00Z'` (11:00Z)!
        let (ta, tb) = match i % 4 {
            0 => ("\"2024-01-01\"", "\"2024-01-01 00:00:00\""),
            1 => ("\"2024-01-01T12:00:00+02:00\"", "\"2024-01-01T11:00:00Z\""),
            2 => ("null", "\"2024-01-01T11:00:00Z\""),
            _ => ("\"2024-01-02\"", "\"2024-01-01\""),
        };
        let _ = writeln!(
            seg0,
            "{{\"id\":{i},\"a\":{a},\"b\":{b},\"empty_col\":null,\"ts_a\":{ta},\"ts_b\":{tb}}}"
        );
    }
    db.custom_tables()
        .insert_ndjson("rt_drm", seg0.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("rt_drm").unwrap();

    // Test all 6 ops on `a op b` (`d1 > all d2`) and `a op empty_col` (one empty dict)
    for (sym, op) in [
        ("<", CtColCmpOp::Lt),
        ("<=", CtColCmpOp::Le),
        (">", CtColCmpOp::Gt),
        (">=", CtColCmpOp::Ge),
        ("=", CtColCmpOp::Eq),
        ("<>", CtColCmpOp::Neq),
    ] {
        let sql = format!("SELECT COUNT(*) FROM rt_drm WHERE a {sym} b");
        let fast = db.query(&sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(&sql)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, &format!("drm_a_b_{sym}"));

        // Comparing against all-NULL column (`empty_col`) MUST yield 0 rows for ALL 6 ops!
        let r_empty = db
            .custom_tables()
            .read_rows_filtered(
                "rt_drm",
                &[CtColPred::ColCmp {
                    left_col: "a".into(),
                    op,
                    right_col: "empty_col".into(),
                }],
                None,
                None,
            )
            .unwrap();
        assert!(
            r_empty.is_empty(),
            "ColCmp against all-NULL column must return 0 rows for {op:?}, got {}",
            r_empty.len()
        );
    }

    // Verify temporal `ColCmp` on mixed formats (`is_temporal == true` forces DictRankMap to bail
    // to `parse_timestamp_str_to_ns` so `2024-01-01 == 2024-01-01 00:00:00` and `10:00Z < 11:00Z`!)
    let eq_ts = db
        .custom_tables()
        .read_rows_filtered(
            "rt_drm",
            &[CtColPred::ColCmp {
                left_col: "ts_a".into(),
                op: CtColCmpOp::Eq,
                right_col: "ts_b".into(),
            }],
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        eq_ts.len(),
        16,
        "temporal ColCmp Eq must match all 16 rows where '2024-01-01' == '2024-01-01 00:00:00'"
    );

    let lt_ts = db
        .custom_tables()
        .read_rows_filtered(
            "rt_drm",
            &[CtColPred::ColCmp {
                left_col: "ts_a".into(),
                op: CtColCmpOp::Lt,
                right_col: "ts_b".into(),
            }],
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        lt_ts.len(),
        16,
        "temporal ColCmp Lt must match all 16 rows where 10:00Z < 11:00Z"
    );
}

// =============================================================================
// `simd_hal.rs` Exhaustive Tails, Bounds (`lo > hi`, `0..=255`), Wrapping, & `dot_u4_i8`
// =============================================================================

#[test]
fn rt_simd_hal_exhaustive_tails_bounds_and_dot_u4_i8() {
    assert!(!simd_hal::active_simd_hal_isa().is_empty());

    let edge_lens = [
        0usize, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257,
    ];

    // 1. `prefetch_l1` on valid & unaligned pointers
    let buf = [0xABu8; 256];
    for &off in &[0usize, 1, 7, 15, 16, 63, 64, 127] {
        simd_hal::prefetch_l1(buf.as_ptr().wrapping_add(off));
    }

    // 2. `lut64_u8_16` & `lut64_u8_slice` including out-of-range indices >= 64 (must map to 0!)
    let mut table = [0u8; 64];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = ((i * 7 + 13) & 0xFF) as u8;
    }
    let idx16: [u8; 16] = [0, 1, 15, 16, 31, 32, 47, 48, 63, 64, 65, 127, 128, 200, 254, 255];
    let got16 = simd_hal::lut64_u8_16(&table, idx16);
    for j in 0..16 {
        let exp = if idx16[j] < 64 {
            table[idx16[j] as usize]
        } else {
            0
        };
        assert_eq!(got16[j], exp, "lut64_u8_16 mismatch at lane {j}");
    }
    for &len in &edge_lens {
        let idx: Vec<u8> = (0..len).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
        let mut out = vec![0xEEu8; len];
        simd_hal::lut64_u8_slice(&table, &idx, &mut out);
        for i in 0..len {
            let exp = if idx[i] < 64 {
                table[idx[i] as usize]
            } else {
                0
            };
            assert_eq!(out[i], exp, "lut64_u8_slice len={len} i={i}");
        }
    }

    // 3. `filter_u8_range_128` & `filter_u8_eq_128`: `lo > hi`, `0..=255`, signed/unsigned 127/128
    let mut vals128 = [0u8; 128];
    for (i, slot) in vals128.iter_mut().enumerate() {
        *slot = ((i * 2) & 0xFF) as u8;
    }
    vals128[0] = 0;
    vals128[1] = 127;
    vals128[2] = 128;
    vals128[127] = 255;

    assert_eq!(
        simd_hal::filter_u8_range_128(&vals128, 200, 100),
        [0, 0],
        "lo > hi must return empty mask"
    );
    assert_eq!(
        simd_hal::filter_u8_range_128(&vals128, 0, 255),
        [u64::MAX, u64::MAX],
        "0..=255 must match all 128 lanes"
    );
    for &(lo, hi) in &[(0u8, 0u8), (255, 255), (127, 128), (128, 255), (0, 127), (10, 5)] {
        let got = simd_hal::filter_u8_range_128(&vals128, lo, hi);
        let mut exp = [0u64; 2];
        for i in 0..128 {
            if vals128[i] >= lo && vals128[i] <= hi {
                exp[i >> 6] |= 1u64 << (i & 63);
            }
        }
        assert_eq!(got, exp, "filter_u8_range_128({lo}, {hi}) mismatch");
    }
    for &t in &[0u8, 1, 127, 128, 255] {
        let got = simd_hal::filter_u8_eq_128(&vals128, t);
        let mut exp = [0u64; 2];
        for i in 0..128 {
            if vals128[i] == t {
                exp[i >> 6] |= 1u64 << (i & 63);
            }
        }
        assert_eq!(got, exp, "filter_u8_eq_128({t}) mismatch");
    }

    // 4. `find_byte`: all edge lengths + SWAR borrow boundary bytes (`0x00`, `0x01`, `0x7F`, `0x80`, `0xFF`)
    for &needle in &[0x00u8, 0x01, 0x7F, 0x80, 0xFF] {
        let fill = needle.wrapping_add(1);
        for &len in &edge_lens {
            let mut hay = vec![fill; len];
            assert_eq!(simd_hal::find_byte(&hay, needle), None);
            if len > 0 {
                for &pos in &[0, len / 2, len - 1] {
                    hay[pos] = needle;
                    assert_eq!(
                        simd_hal::find_byte(&hay, needle),
                        Some(pos),
                        "find_byte len={len} pos={pos} needle={needle:#x}"
                    );
                    hay[pos] = fill;
                }
            }
        }
    }

    // 5. `sum_i64_128` wrapping extremes
    for arr in [
        [i64::MAX; 128],
        [i64::MIN; 128],
        std::array::from_fn(|i| if i % 2 == 0 { i64::MAX } else { i64::MIN }),
    ] {
        let exp = arr.iter().copied().fold(0i64, i64::wrapping_add);
        assert_eq!(simd_hal::sum_i64_128(&arr), exp);
    }

    // 6. `dot_u4_i8`: max `15 * 127 * dim`, min `15 * -128 * dim`, all edge dims, and mismatched slices
    let dot_ref = |packed: &[u8], q: &[i8]| -> i32 {
        let pairs = packed.len().min(q.len() / 2);
        let mut acc = 0i32;
        for k in 0..pairs {
            acc = acc
                .wrapping_add(i32::from(packed[k] & 0x0F).wrapping_mul(i32::from(q[k * 2])))
                .wrapping_add(i32::from(packed[k] >> 4).wrapping_mul(i32::from(q[k * 2 + 1])));
        }
        if q.len() > pairs * 2 && packed.len() > pairs {
            acc = acc.wrapping_add(
                i32::from(packed[pairs] & 0x0F).wrapping_mul(i32::from(q[pairs * 2])),
            );
        }
        acc
    };

    for &dim in &[
        0usize, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1024, 4096,
    ] {
        let packed_len = dim.div_ceil(2);
        // Max positive saturation: all nibbles = 15 (0xFF), all q = 127
        let p_max = vec![0xFFu8; packed_len];
        let q_max = vec![127i8; dim];
        assert_eq!(
            simd_hal::dot_u4_i8(&p_max, &q_max),
            dot_ref(&p_max, &q_max),
            "dot_u4_i8 max pos dim={dim}"
        );
        // Max negative saturation: all nibbles = 15 (0xFF), all q = -128
        let q_min = vec![-128i8; dim];
        assert_eq!(
            simd_hal::dot_u4_i8(&p_max, &q_min),
            dot_ref(&p_max, &q_min),
            "dot_u4_i8 max neg dim={dim}"
        );
        // Pseudo-random nibbles & signed weights
        let p_mix: Vec<u8> = (0..packed_len).map(|i| ((i * 53 + 17) & 0xFF) as u8).collect();
        let q_mix: Vec<i8> = (0..dim).map(|i| (((i * 97 + 11) % 256) as i32 - 128) as i8).collect();
        assert_eq!(
            simd_hal::dot_u4_i8(&p_mix, &q_mix),
            dot_ref(&p_mix, &q_mix),
            "dot_u4_i8 mixed dim={dim}"
        );
    }
    // Mismatched lengths (shorter packed than q, and shorter q than packed)
    assert_eq!(
        simd_hal::dot_u4_i8(&[0xFF; 3], &[10i8; 20]),
        dot_ref(&[0xFF; 3], &[10i8; 20])
    );
    assert_eq!(
        simd_hal::dot_u4_i8(&[0xFF; 20], &[10i8; 5]),
        dot_ref(&[0xFF; 20], &[10i8; 5])
    );
}
