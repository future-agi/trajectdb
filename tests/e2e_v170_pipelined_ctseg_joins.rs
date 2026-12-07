//! End-to-end tests for TrajectDB v1.7.0:
//! 1. `COL_ENC_STRING_TILED_ZSTD = 8` (64-bit trigram Bloom tile skipping + parallel tile Zstd)
//!    and `CTSEG_CODEC_TILED_ZSTD = 3` (parallel multi-frame Zstd for large numeric blocks).
//! 2. Rare-byte AVX2/NEON/SWAR SIMD `CompiledLike` (`Contains`, `Prefix`, `Suffix`, `Exact`,
//!    `LIKE`/`ILIKE`/`NOT LIKE`/`NOT ILIKE`, UTF-8, NULL 3VL).
//! 3. Flat radix hash aggregation, Disjoint-Key Partitioned `COUNT(DISTINCT Int64)`, and
//!    pushed-down Top-K (`CtAggTopK`).
//! 4. True Zero-`RowMap` Pipelined Vectorized Columnar Multi-Way Joins (Yannakakis+ semi-join
//!    reduction + Dimension-to-Group-Slot Folding + `DictCodeLut` + 1-to-many CSR + RBAC/RLS).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::custom_tables::{
    AddColumnPosition, CustomColDef, CustomColType, CustomRow, CustomTableEngine,
    CustomTableSchema,
};
use trajectdb::{DbConfig, TrajectDb};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v170_ctseg_join_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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
        assert_eq!(ar.len(), er.len(), "{label}: row {ri} column count mismatch");
        for (ci, (av, ev)) in ar.iter().zip(er.iter()).enumerate() {
            match (av, ev) {
                (JsonValue::Float(af), JsonValue::Float(ef)) => {
                    let diff = (af - ef).abs();
                    let tol = 1e-5 * ef.abs().max(1.0);
                    assert!(
                        diff <= tol,
                        "{label}: row {ri} col {ci} float mismatch: actual={af} expected={ef} (diff={diff})"
                    );
                }
                (JsonValue::Int(ai), JsonValue::Float(ef)) => {
                    let diff = (*ai as f64 - ef).abs();
                    let tol = 1e-5 * ef.abs().max(1.0);
                    assert!(
                        diff <= tol,
                        "{label}: row {ri} col {ci} int/float mismatch: actual={ai} expected={ef}"
                    );
                }
                (JsonValue::Float(af), JsonValue::Int(ei)) => {
                    let diff = (af - *ei as f64).abs();
                    let tol = 1e-5 * (*ei as f64).abs().max(1.0);
                    assert!(
                        diff <= tol,
                        "{label}: row {ri} col {ci} float/int mismatch: actual={af} expected={ei}"
                    );
                }
                _ => {
                    assert_eq!(
                        av, ev,
                        "{label}: row {ri} col {ci} value mismatch (actual={av:?} vs expected={ev:?})"
                    );
                }
            }
        }
    }
}

/// Inject `HAVING 1 = 1` before `ORDER BY`/`LIMIT` (or at end) to force the general row-based
/// SQL executor so we verify 100% SQL parity between fast vectorized paths and reference execution.
fn with_forced_row_fallback(sql: &str) -> String {
    let upper = sql.to_ascii_uppercase();
    if let Some(pos) = upper.find("ORDER BY") {
        format!("{} HAVING 1 = 1 {}", &sql[..pos], &sql[pos..])
    } else if let Some(pos) = upper.find("LIMIT") {
        format!("{} HAVING 1 = 1 {}", &sql[..pos], &sql[pos..])
    } else {
        format!("{sql} HAVING 1 = 1")
    }
}

fn find_first_ctseg(dir: &Path, table: &str) -> PathBuf {
    let tdir = dir.join("custom_tables").join(table);
    for entry in fs::read_dir(&tdir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "ctseg") {
            return p;
        }
    }
    panic!("no .ctseg found under {}", tdir.display());
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn test_v170_tiled_zstd_string_codec_trigram_bloom_and_simd_like_parity() {
    let dir = temp_test_dir("tiled_zstd_simd_like");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE web_hits (
            id Int64,
            phrase String,
            url Nullable(String)
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // 70,000 rows => 3 tiles (`32_768`, `32_768`, `4_464`), AND `70_000 * 8 = 560 KiB >= 512 KiB`
    // so `id` triggers `CTSEG_CODEC_TILED_ZSTD = 3` and high-cardinality `url` triggers
    // `COL_ENC_STRING_TILED_ZSTD = 8`!
    let phrases = ["", "", "rust", "database", "cloud", "analytics"];
    let total_rows = 70_000usize;
    let mut ndjson = String::with_capacity(total_rows * 96);
    for i in 0..total_rows {
        let ph = phrases[i % phrases.len()];
        let url_json = if i < 32_768 {
            // Tile 0: ZERO occurrences of 'google', 'exact-hit', 'prefix-hit', or 'suffix-hit'
            // (exercises O(1) 64-bit trigram Bloom tile skipping!).
            format!("\"https://tile0.example.org/item/{i}/alpha/beta\"")
        } else if i % 100 == 0 {
            "null".to_string()
        } else if i == 33_001 {
            "\"exact-hit\"".to_string()
        } else if i == 33_002 {
            "\"prefix-hit-0123456789abcdef0123456789abcdef\"".to_string()
        } else if i == 33_003 {
            "\"0123456789abcdef0123456789abcdef-suffix-hit\"".to_string()
        } else if i == 33_004 {
            // 32+ byte boundary & UTF-8 multibyte needle test
            "\"https://0123456789abcdef0123456789abcdef/café-google-🚀\"".to_string()
        } else if i == 33_005 {
            "\"\"".to_string()
        } else if i == 33_006 {
            "\"go\"".to_string()
        } else if i % 7 == 0 {
            // Lowercase google match spanning tiles 1 & 2 at varying offsets (16B/32B/33B boundaries).
            let pad = "x".repeat(i % 40);
            format!("\"https://{pad}.google.com/search?id={i}\"")
        } else if i % 11 == 0 {
            // Uppercase GOOGLE match (matches ILIKE, NOT case-sensitive LIKE).
            format!("\"https://NEWS.GOOGLE.COM/story/{i}\"")
        } else {
            format!("\"https://other.example.net/page/{i}\"")
        };
        ndjson.push_str(&format!(
            "{{\"id\":{i},\"phrase\":\"{ph}\",\"url\":{url_json}}}\n"
        ));
    }
    let inserted = db
        .custom_tables()
        .insert_json_each_row_columnar("web_hits", ndjson.as_bytes())
        .unwrap();
    assert_eq!(inserted, Some(total_rows));
    db.custom_tables().flush_table("web_hits").unwrap();
    drop(db);

    // Reopen from disk to exercise full cold .ctseg load + CHECK TABLE integrity!
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let chk = db.query("CHECK TABLE web_hits").unwrap();
    assert!(!chk.rows.is_empty());

    let queries = [
        (
            "contains_cs",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url LIKE '%google%'",
        ),
        (
            "contains_ci",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url ILIKE '%google%'",
        ),
        (
            "not_like_cs",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url NOT LIKE '%google%'",
        ),
        (
            "prefix_cs",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url LIKE 'prefix-hit%'",
        ),
        (
            "suffix_cs",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url LIKE '%-suffix-hit'",
        ),
        (
            "exact_cs",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url LIKE 'exact-hit'",
        ),
        (
            "wildcard_underscore",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url LIKE '%g_ogle%'",
        ),
        (
            "utf8_contains_cs",
            "SELECT COUNT(*) AS c FROM web_hits WHERE url LIKE '%café-google%'",
        ),
        (
            "q17_grouped_min_url",
            "SELECT phrase, COUNT(*) AS c, MIN(url) AS murl, MAX(url) AS xurl \
             FROM web_hits WHERE url LIKE '%google%' AND phrase <> '' \
             GROUP BY phrase ORDER BY c DESC, phrase ASC",
        ),
        (
            "id_sum_tiled_codec",
            "SELECT SUM(id), MIN(id), MAX(id), COUNT(DISTINCT id) FROM web_hits",
        ),
    ];

    for (label, sql) in queries {
        let fast = db.query(sql).unwrap();
        let fallback_sql = with_forced_row_fallback(sql);
        let reference = db.query(&fallback_sql).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }

    let _ = fs::remove_dir_all(&dir);
}

fn patch_ctseg_column_block(
    seg_path: &Path,
    target_col: &str,
    mutator: impl FnOnce(&mut Vec<u8>, &mut u32),
) -> u8 {
    let orig = fs::read(seg_path).unwrap();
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
                let min_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_len;
                let max_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_len;
            }
            other => panic!("unexpected zm tag {other}"),
        }
        let zm_bytes = dir_raw[zm_start..pos].to_vec();
        let block_bytes = orig[offset as usize..(offset as usize + compressed_len as usize)].to_vec();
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
    fs::write(seg_path, &out).unwrap();
    orig_codec
}

#[test]
fn test_v170_corrupt_tiled_zstd_str_and_tiled_zstd_frames_rejected() {
    let dir = temp_test_dir("corrupt_tiled");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE corr_t (
            id Int64,
            url String
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // 70,000 rows => `id` uses `CTSEG_CODEC_TILED_ZSTD = 3`, `url` uses `CTSEG_CODEC_RAW = 2`
    // wrapping `COL_ENC_STRING_TILED_ZSTD = 8`.
    let total_rows = 70_000usize;
    let mut ndjson = String::with_capacity(total_rows * 64);
    for i in 0..total_rows {
        ndjson.push_str(&format!(
            "{{\"id\":{i},\"url\":\"https://host-{i}.google.example/p/{i}\"}}\n"
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("corr_t", ndjson.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("corr_t").unwrap();
    drop(db);

    // Case 1: Flip a byte inside `url` tile payload (recomputing outer block+file CRCs so ONLY
    // the inner `COL_ENC_STRING_TILED_ZSTD = 8` per-tile CRC32C catches it!).
    {
        let cdir = temp_test_dir("corrupt_tiled_str_tile_crc");
        copy_dir_recursive(&dir, &cdir);
        let cseg = find_first_ctseg(&cdir, "corr_t");
        let codec = patch_ctseg_column_block(&cseg, "url", |blk, _| {
            assert_eq!(blk[0], 2, "expected CTSEG_CODEC_RAW=2 for tiled-Zstd string");
            assert_eq!(blk[1], 8, "expected COL_ENC_STRING_TILED_ZSTD=8");
            let last = blk.len() - 4;
            blk[last] ^= 0xFF;
        });
        assert_eq!(codec, 2);

        let cdb = TrajectDb::open(DbConfig::new(&cdir)).unwrap();
        for sql in [
            "SELECT COUNT(*) FROM corr_t WHERE url LIKE '%google%'",
            "SELECT MIN(url) FROM corr_t",
            "SELECT COUNT(DISTINCT url) FROM corr_t",
            "SELECT id, url FROM corr_t WHERE id = 68000",
        ] {
            let err = cdb
                .query(sql)
                .expect_err(&format!("tile CRC corruption must reject `{sql}`"));
            assert!(
                matches!(err, DbError::Corruption(_)),
                "expected Corruption for `{sql}`, got {err:?}"
            );
        }
        assert!(matches!(
            cdb.custom_tables().scan_rows("corr_t", false),
            Err(DbError::Corruption(_))
        ));
        let _ = fs::remove_dir_all(&cdir);
    }

    // Case 2: Inflate `COL_ENC_STRING_TILED_ZSTD = 8` tile 0 `raw_len` > 256 MiB (must reject
    // cleanly with `DbError::Corruption` without OOM!).
    {
        let cdir = temp_test_dir("corrupt_tiled_str_256mib");
        copy_dir_recursive(&dir, &cdir);
        let cseg = find_first_ctseg(&cdir, "corr_t");
        patch_ctseg_column_block(&cseg, "url", |blk, _| {
            // blk[0] = codec(2), blk[1] = enc(8), blk[2..11] = header(9B), blk[11..15] = tile 0 raw_len!
            let huge: u32 = 300 * 1024 * 1024;
            blk[11..15].copy_from_slice(&huge.to_le_bytes());
        });
        let cdb = TrajectDb::open(DbConfig::new(&cdir)).unwrap();
        assert!(matches!(
            cdb.query("SELECT COUNT(*) FROM corr_t WHERE url LIKE '%google%'"),
            Err(DbError::Corruption(_))
        ));
        assert!(matches!(
            cdb.custom_tables().scan_rows("corr_t", false),
            Err(DbError::Corruption(_))
        ));
        let _ = fs::remove_dir_all(&cdir);
    }

    // Case 3: Flip a byte inside `id` `CTSEG_CODEC_TILED_ZSTD = 3` frame payload (recomputing
    // outer block+file CRCs so ONLY the inner frame Zstd decoder catches it!).
    {
        let cdir = temp_test_dir("corrupt_tiled_frames_zstd");
        copy_dir_recursive(&dir, &cdir);
        let cseg = find_first_ctseg(&cdir, "corr_t");
        let codec = patch_ctseg_column_block(&cseg, "id", |blk, _| {
            assert_eq!(blk[0], 3, "expected CTSEG_CODEC_TILED_ZSTD=3 for 70k Int64");
            let last = blk.len() - 4;
            blk[last] ^= 0xFF;
        });
        assert_eq!(codec, 3);

        let cdb = TrajectDb::open(DbConfig::new(&cdir)).unwrap();
        for sql in [
            "SELECT COUNT(DISTINCT id) FROM corr_t",
            "SELECT SUM(id) FROM corr_t",
            "SELECT id FROM corr_t WHERE id = 40000",
        ] {
            let err = cdb
                .query(sql)
                .expect_err(&format!("frame corruption must reject `{sql}`"));
            assert!(
                matches!(err, DbError::Corruption(_)),
                "expected Corruption for `{sql}`, got {err:?}"
            );
        }
        assert!(matches!(
            cdb.custom_tables().scan_rows("corr_t", false),
            Err(DbError::Corruption(_))
        ));
        let _ = fs::remove_dir_all(&cdir);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v170_flat_radix_agg_disjoint_distinct_and_topk_pushdown_parity() {
    let dir = temp_test_dir("radix_distinct_topk");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE events (
            uid Nullable(Int64),
            region Int64,
            os Int64,
            ua Int64,
            phrase Nullable(String),
            val Float64
        ) ENGINE = MergeTree() ORDER BY region",
    )
    .unwrap();

    // 70,000 rows (> 2 tiles -> triggers parallel workers + radix partitioning + disjoint distinct!)
    let phrases = ["", "rust", "clickhouse", "duckdb", "vector", "sql", "parquet", "iceberg"];
    let two53: i64 = 1i64 << 53;
    let total_rows = 70_000usize;
    let mut ndjson = String::with_capacity(total_rows * 96);
    for i in 0..total_rows {
        let uid_json = match i % 500 {
            0 => "null".to_string(),
            1 => i64::MIN.to_string(),
            2 => i64::MAX.to_string(),
            3 => two53.to_string(),
            4 => (two53 + 1).to_string(),
            _ => {
                // Zipf-like skew so top-K counts are well-separated.
                let bucket = if i % 5 == 0 {
                    100 + (i % 15)
                } else {
                    1_000 + ((i * 37) % 12_000)
                };
                bucket.to_string()
            }
        };
        let region = (i % 12) as i64;
        let os = (i % 8) as i64;
        let ua = (i % 10) as i64;
        let ph_json = if i % 97 == 0 {
            "null".to_string()
        } else {
            format!("\"{}\"", phrases[i % phrases.len()])
        };
        let val = ((i % 100) as f64) * 1.25;
        ndjson.push_str(&format!(
            "{{\"uid\":{uid_json},\"region\":{region},\"os\":{os},\"ua\":{ua},\"phrase\":{ph_json},\"val\":{val}}}\n"
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("events", ndjson.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("events").unwrap();

    let queries = [
        // Q04: Ungrouped COUNT(DISTINCT Int64) including i64::MIN, i64::MAX, 2^53+1, NULL
        ("q04_distinct_all", "SELECT COUNT(DISTINCT uid) AS d FROM events"),
        (
            "q04_distinct_filtered",
            "SELECT COUNT(DISTINCT uid) AS d FROM events WHERE region >= 3",
        ),
        // Q08/Q09/Q10/Q12: Flat 1D GROUP BY + Disjoint-Key Partitioned COUNT(DISTINCT uid)
        (
            "q08_flat1d_distinct",
            "SELECT region, COUNT(*) AS c, COUNT(DISTINCT uid) AS u, SUM(val) AS s \
             FROM events GROUP BY region ORDER BY region ASC",
        ),
        // Q19: Flat 2D GROUP BY + Disjoint-Key Partitioned COUNT(DISTINCT uid)
        (
            "q19_flat2d_distinct",
            "SELECT os, ua, COUNT(*) AS c, COUNT(DISTINCT uid) AS u \
             FROM events GROUP BY os, ua ORDER BY c DESC, os ASC, ua ASC LIMIT 15",
        ),
        // Q14: Mode 1IntHash linear-scatter + FlatIntCountMap + pushed-down Top-K (DESC, ASC, OFFSET!)
        (
            "q14_topk_desc",
            "SELECT uid, COUNT(*) AS c FROM events GROUP BY uid ORDER BY c DESC, uid ASC LIMIT 10",
        ),
        (
            "q14_topk_asc_offset",
            "SELECT uid, COUNT(*) AS c FROM events GROUP BY uid ORDER BY uid ASC LIMIT 8 OFFSET 2",
        ),
        // Q15: Mode 2PackedHash `(Int64, DictStr)` + FlatIntDictCountMap + Top-K (including NULLs!)
        (
            "q15_topk_desc",
            "SELECT uid, phrase, COUNT(*) AS c FROM events \
             WHERE phrase <> '' GROUP BY uid, phrase ORDER BY c DESC, uid ASC, phrase ASC LIMIT 10",
        ),
        (
            "q15_swapped_col_order",
            "SELECT phrase, uid, COUNT(*) AS c FROM events \
             GROUP BY phrase, uid ORDER BY c DESC, phrase ASC, uid ASC LIMIT 12",
        ),
    ];

    for (label, sql) in queries {
        let fast = db.query(sql).unwrap();
        let ref_sql = with_forced_row_fallback(sql);
        let reference = db.query(&ref_sql).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }

    // Add un-flushed memtable rows and re-verify multi-source merge parity!
    let extra = concat!(
        "{\"uid\":100,\"region\":0,\"os\":0,\"ua\":0,\"phrase\":\"rust\",\"val\":50.0}\n",
        "{\"uid\":9999999,\"region\":0,\"os\":0,\"ua\":0,\"phrase\":null,\"val\":10.0}\n",
        "{\"uid\":null,\"region\":1,\"os\":1,\"ua\":1,\"phrase\":\"sql\",\"val\":5.0}\n",
    );
    db.custom_tables()
        .insert_json_each_row_columnar("events", extra.as_bytes())
        .unwrap();
    for (label, sql) in queries {
        let fast = db.query(sql).unwrap();
        let ref_sql = with_forced_row_fallback(sql);
        let reference = db.query(&ref_sql).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, &format!("{label}_with_memtable"));
    }

    // Also test bounded-span Int64 COUNT(DISTINCT) (exercises Zone-Map L1/L2 Bitset path
    // for both Q04 ungrouped and Q08/Q19 grouped distinct!).
    db.query(
        "CREATE TABLE bounded_events (
            uid Nullable(Int64),
            region Int64,
            os Int64
        ) ENGINE = MergeTree() ORDER BY region",
    )
    .unwrap();
    let mut b_nd = String::with_capacity(70_000 * 48);
    for i in 0..70_000usize {
        let uid_json = if i % 113 == 0 {
            "null".to_string()
        } else {
            (100_000 + ((i * 29) % 25_000)).to_string()
        };
        b_nd.push_str(&format!(
            "{{\"uid\":{uid_json},\"region\":{},\"os\":{}}}\n",
            i % 10,
            i % 6
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("bounded_events", b_nd.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("bounded_events").unwrap();
    for (label, sql) in [
        ("bounded_q04_all", "SELECT COUNT(DISTINCT uid) AS d FROM bounded_events"),
        (
            "bounded_q04_filt",
            "SELECT COUNT(DISTINCT uid) AS d FROM bounded_events WHERE region >= 4",
        ),
        (
            "bounded_q08_grp",
            "SELECT region, COUNT(*) AS c, COUNT(DISTINCT uid) AS u FROM bounded_events GROUP BY region ORDER BY region ASC",
        ),
        (
            "bounded_q19_2d",
            "SELECT region, os, COUNT(*) AS c, COUNT(DISTINCT uid) AS u FROM bounded_events GROUP BY region, os ORDER BY region ASC, os ASC",
        ),
    ] {
        let fast = db.query(sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v170_pipelined_vectorized_joins_tpch_all_6_queries_exact_parity() {
    let dir = temp_test_dir("tpch_joins_parity");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    for ddl in [
        "CREATE TABLE region (r_regionkey Int64, r_name String) ENGINE = MergeTree() ORDER BY r_regionkey",
        "CREATE TABLE nation (n_nationkey Int64, n_name String, n_regionkey Int64) ENGINE = MergeTree() ORDER BY n_nationkey",
        "CREATE TABLE supplier (s_suppkey Int64, s_name String, s_nationkey Int64) ENGINE = MergeTree() ORDER BY s_suppkey",
        "CREATE TABLE part (p_partkey Int64, p_brand String, p_type String, p_size Int64, p_container String) ENGINE = MergeTree() ORDER BY p_partkey",
        "CREATE TABLE customer (c_custkey Int64, c_name String, c_nationkey Int64, c_mktsegment String) ENGINE = MergeTree() ORDER BY c_custkey",
        "CREATE TABLE orders (o_orderkey Int64, o_custkey Int64, o_orderdate String, o_orderpriority String, o_shippriority Int64) ENGINE = MergeTree() ORDER BY o_orderkey",
        "CREATE TABLE lineitem (l_orderkey Int64, l_partkey Int64, l_suppkey Int64, l_quantity Int64, l_extendedprice Float64, l_discount Float64, l_returnflag String, l_linestatus String, l_shipdate String, l_commitdate String, l_receiptdate String, l_shipmode String) ENGINE = MergeTree() ORDER BY (l_shipdate, l_orderkey)",
    ] {
        db.query(ddl).unwrap();
    }

    // Populate miniature deterministic TPC-H dataset (40k lineitem rows -> triggers multi-tile parallel probing!).
    let regions = ["AFRICA", "AMERICA", "ASIA", "EUROPE", "MIDDLE EAST"];
    let mut r_nd = String::new();
    for (i, r) in regions.iter().enumerate() {
        r_nd.push_str(&format!("{{\"r_regionkey\":{i},\"r_name\":\"{r}\"}}\n"));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("region", r_nd.as_bytes())
        .unwrap();

    let nations = [
        (0, "ALGERIA", 0),
        (1, "BRAZIL", 1),
        (2, "CHINA", 2),
        (3, "INDIA", 2),
        (4, "JAPAN", 2),
        (5, "VIETNAM", 2),
        (6, "GERMANY", 3),
        (7, "FRANCE", 3),
        (8, "EGYPT", 4),
    ];
    let mut n_nd = String::new();
    for (nk, nm, rk) in nations {
        n_nd.push_str(&format!(
            "{{\"n_nationkey\":{nk},\"n_name\":\"{nm}\",\"n_regionkey\":{rk}}}\n"
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("nation", n_nd.as_bytes())
        .unwrap();

    let mut s_nd = String::new();
    for sk in 1..=200usize {
        let nk = sk % nations.len();
        s_nd.push_str(&format!(
            "{{\"s_suppkey\":{sk},\"s_name\":\"Supplier#{sk:04}\",\"s_nationkey\":{nk}}}\n"
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("supplier", s_nd.as_bytes())
        .unwrap();

    let brands = ["Brand#12", "Brand#23", "Brand#34", "Brand#45"];
    let ptypes = [
        "PROMO ANODIZED TIN",
        "PROMO BURNISHED BRASS",
        "STANDARD POLISHED STEEL",
        "SMALL PLATED COPPER",
        "ECONOMY BRUSHED NICKEL",
    ];
    let mut p_nd = String::new();
    for pk in 1..=1_000usize {
        let br = brands[pk % brands.len()];
        let pt = ptypes[pk % ptypes.len()];
        let sz = 1 + (pk % 20);
        p_nd.push_str(&format!(
            "{{\"p_partkey\":{pk},\"p_brand\":\"{br}\",\"p_type\":\"{pt}\",\"p_size\":{sz},\"p_container\":\"SM CASE\"}}\n"
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("part", p_nd.as_bytes())
        .unwrap();

    let segments = ["AUTOMOBILE", "BUILDING", "FURNITURE", "HOUSEHOLD", "MACHINERY"];
    let mut c_nd = String::new();
    for ck in 1..=1_500usize {
        let nk = (ck * 5 + 1) % nations.len();
        let seg = segments[ck % segments.len()];
        c_nd.push_str(&format!(
            "{{\"c_custkey\":{ck},\"c_name\":\"Customer#{ck:05}\",\"c_nationkey\":{nk},\"c_mktsegment\":\"{seg}\"}}\n"
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("customer", c_nd.as_bytes())
        .unwrap();

    let priorities = ["1-URGENT", "2-HIGH", "3-MEDIUM", "4-NOT SPECIFIED", "5-LOW"];
    let modes = ["AIR", "REG AIR", "MAIL", "SHIP", "TRUCK", "RAIL"];
    let flags = ["A", "N", "R"];
    let fmt_day = |d: usize| -> String {
        let year = 1993 + (d / 360);
        let rem = d % 360;
        let month = 1 + (rem / 30);
        let day = 1 + (rem % 28);
        format!("{year:04}-{month:02}-{day:02}")
    };

    let mut o_nd = String::with_capacity(10_000 * 90);
    let mut l_nd = String::with_capacity(40_000 * 160);
    for ok in 1..=10_000usize {
        let ck = 1 + ((ok * 13) % 1_500);
        let oday = (ok * 17) % 1_080; // 1993..1995
        let odate = fmt_day(oday);
        let prio = priorities[ok % priorities.len()];
        o_nd.push_str(&format!(
            "{{\"o_orderkey\":{ok},\"o_custkey\":{ck},\"o_orderdate\":\"{odate}\",\"o_orderpriority\":\"{prio}\",\"o_shippriority\":{}}}\n",
            ok % 3
        ));
        for li in 0..4usize {
            let pk = 1 + ((ok * 7 + li * 31) % 1_000);
            let sk = 1 + ((ok * 11 + li * 19) % 200);
            let qty = 1 + ((ok + li * 5) % 25);
            let price = ((qty * 1000) as f64) + ((ok % 97) as f64) * 0.5;
            let disc = ((ok + li) % 10) as f64 * 0.01;
            let rf = flags[(ok + li) % flags.len()];
            let sday = oday + 10 + (li * 15);
            let cday = oday + 25 + (li * 10);
            let rday = sday + 20 + ((ok + li) % 15);
            let sm = modes[(ok + li) % modes.len()];
            l_nd.push_str(&format!(
                "{{\"l_orderkey\":{ok},\"l_partkey\":{pk},\"l_suppkey\":{sk},\"l_quantity\":{qty},\"l_extendedprice\":{price:.2},\"l_discount\":{disc:.2},\"l_returnflag\":\"{rf}\",\"l_linestatus\":\"F\",\"l_shipdate\":\"{}\",\"l_commitdate\":\"{}\",\"l_receiptdate\":\"{}\",\"l_shipmode\":\"{sm}\"}}\n",
                fmt_day(sday),
                fmt_day(cday),
                fmt_day(rday),
            ));
        }
    }
    db.custom_tables()
        .insert_json_each_row_columnar("orders", o_nd.as_bytes())
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("lineitem", l_nd.as_bytes())
        .unwrap();

    for t in [
        "region", "nation", "supplier", "part", "customer", "orders", "lineitem",
    ] {
        db.custom_tables().flush_table(t).unwrap();
    }

    let tpch_join_queries = [
        (
            "Q03",
            "SELECT l.l_orderkey AS orderkey, SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue, \
             o.o_orderdate AS orderdate, o.o_shippriority AS shippriority \
             FROM customer AS c \
             JOIN orders AS o ON c.c_custkey = o.o_custkey \
             JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey \
             WHERE c.c_mktsegment = 'BUILDING' AND o.o_orderdate < '1995-03-15' AND l.l_shipdate > '1995-03-15' \
             GROUP BY l.l_orderkey, o.o_orderdate, o.o_shippriority \
             ORDER BY revenue DESC, o.o_orderdate ASC, l.l_orderkey ASC LIMIT 10",
        ),
        (
            "Q05",
            "SELECT n.n_name AS nation, SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue \
             FROM customer AS c \
             JOIN orders AS o ON c.c_custkey = o.o_custkey \
             JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey \
             JOIN supplier AS s ON l.l_suppkey = s.s_suppkey \
             JOIN nation AS n ON s.s_nationkey = n.n_nationkey \
             JOIN region AS r ON n.n_regionkey = r.r_regionkey \
             WHERE c.c_nationkey = s.s_nationkey AND r.r_name = 'ASIA' \
               AND o.o_orderdate >= '1994-01-01' AND o.o_orderdate < '1995-01-01' \
             GROUP BY n.n_name ORDER BY revenue DESC, n.n_name ASC",
        ),
        (
            "Q10",
            "SELECT c.c_custkey AS custkey, c.c_name AS cname, \
             SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue, n.n_name AS nation \
             FROM customer AS c \
             JOIN orders AS o ON c.c_custkey = o.o_custkey \
             JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey \
             JOIN nation AS n ON c.c_nationkey = n.n_nationkey \
             WHERE o.o_orderdate >= '1993-10-01' AND o.o_orderdate < '1994-01-01' AND l.l_returnflag = 'R' \
             GROUP BY c.c_custkey, c.c_name, n.n_name \
             ORDER BY revenue DESC, c.c_custkey ASC LIMIT 20",
        ),
        (
            "Q12",
            "SELECT l.l_shipmode AS shipmode, \
             SUM(CASE WHEN o.o_orderpriority = '1-URGENT' OR o.o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS high_line_count, \
             SUM(CASE WHEN o.o_orderpriority <> '1-URGENT' AND o.o_orderpriority <> '2-HIGH' THEN 1 ELSE 0 END) AS low_line_count \
             FROM orders AS o JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey \
             WHERE (l.l_shipmode = 'MAIL' OR l.l_shipmode = 'SHIP') \
               AND l.l_commitdate < l.l_receiptdate AND l.l_shipdate < l.l_commitdate \
               AND l.l_receiptdate >= '1994-01-01' AND l.l_receiptdate < '1995-01-01' \
             GROUP BY l.l_shipmode ORDER BY l.l_shipmode ASC",
        ),
        (
            "Q14",
            "SELECT \
             SUM(CASE WHEN p.p_type LIKE 'PROMO%' THEN l.l_extendedprice * (1.0 - l.l_discount) ELSE 0.0 END) AS promo_rev, \
             SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS total_rev \
             FROM lineitem AS l JOIN part AS p ON l.l_partkey = p.p_partkey \
             WHERE l.l_shipdate >= '1995-09-01' AND l.l_shipdate < '1995-10-01'",
        ),
        (
            "Q14_post_agg_pct",
            "SELECT \
             100.0 * SUM(CASE WHEN p.p_type LIKE 'PROMO%' THEN l.l_extendedprice * (1.0 - l.l_discount) ELSE 0.0 END) \
             / SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS promo_pct \
             FROM lineitem AS l JOIN part AS p ON l.l_partkey = p.p_partkey \
             WHERE l.l_shipdate >= '1995-09-01' AND l.l_shipdate < '1995-10-01'",
        ),
        (
            "Q19",
            "SELECT SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue \
             FROM lineitem AS l JOIN part AS p ON p.p_partkey = l.l_partkey \
             WHERE (p.p_brand = 'Brand#12' AND l.l_quantity >= 1 AND l.l_quantity <= 11 \
                    AND p.p_size >= 1 AND p.p_size <= 5 AND (l.l_shipmode = 'AIR' OR l.l_shipmode = 'REG AIR')) \
                OR (p.p_brand = 'Brand#23' AND l.l_quantity >= 10 AND l.l_quantity <= 20 \
                    AND p.p_size >= 1 AND p.p_size <= 10 AND (l.l_shipmode = 'AIR' OR l.l_shipmode = 'REG AIR'))",
        ),
    ];

    for (label, sql) in tpch_join_queries {
        let fast = db.query(sql).unwrap();
        assert!(!fast.rows.is_empty(), "{label} should produce non-empty rows");
        let ref_sql = with_forced_row_fallback(sql);
        let reference = db.query(&ref_sql).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }

    // Also add un-flushed memtable rows to `orders` and `lineitem` and re-check parity!
    let extra_o = "{\"o_orderkey\":10001,\"o_custkey\":2,\"o_orderdate\":\"1994-06-15\",\"o_orderpriority\":\"1-URGENT\",\"o_shippriority\":0}\n";
    let extra_l = "{\"l_orderkey\":10001,\"l_partkey\":1,\"l_suppkey\":2,\"l_quantity\":5,\"l_extendedprice\":9999.50,\"l_discount\":0.05,\"l_returnflag\":\"R\",\"l_linestatus\":\"F\",\"l_shipdate\":\"1995-09-10\",\"l_commitdate\":\"1994-07-01\",\"l_receiptdate\":\"1994-08-01\",\"l_shipmode\":\"MAIL\"}\n";
    db.custom_tables()
        .insert_json_each_row_columnar("orders", extra_o.as_bytes())
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("lineitem", extra_l.as_bytes())
        .unwrap();

    for (label, sql) in tpch_join_queries {
        let fast = db.query(sql).unwrap();
        let ref_sql = with_forced_row_fallback(sql);
        let reference = db.query(&ref_sql).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, &format!("{label}_memtable"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v170_pipelined_joins_edge_cases_1_to_many_nulls_empty_lww_and_schema_evo() {
    let dir = temp_test_dir("join_edges");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. 1-to-many duplicate keys on build side + NULL join keys (`NULL != NULL`) + String join keys + i64 > 2^53!
    db.query(
        "CREATE TABLE dim_dup (k Nullable(Int64), sk Nullable(String), tag String, big Int64) \
         ENGINE = MergeTree() ORDER BY tag",
    )
    .unwrap();
    db.query(
        "CREATE TABLE fact_dup (k Nullable(Int64), sk Nullable(String), amt Float64) \
         ENGINE = MergeTree() ORDER BY amt",
    )
    .unwrap();

    let two53p1: i64 = (1i64 << 53) + 1;
    let dim_nd = format!(
        "{{\"k\":1,\"sk\":\"a\",\"tag\":\"t1\",\"big\":{two53p1}}}\n\
         {{\"k\":1,\"sk\":\"a\",\"tag\":\"t2\",\"big\":{}}}\n\
         {{\"k\":2,\"sk\":\"b\",\"tag\":\"t3\",\"big\":10}}\n\
         {{\"k\":null,\"sk\":null,\"tag\":\"null_row\",\"big\":999}}\n",
        two53p1 + 1
    );
    let fact_nd = concat!(
        "{\"k\":1,\"sk\":\"a\",\"amt\":10.0}\n",
        "{\"k\":1,\"sk\":\"a\",\"amt\":20.0}\n",
        "{\"k\":2,\"sk\":\"b\",\"amt\":30.0}\n",
        "{\"k\":null,\"sk\":null,\"amt\":9999.0}\n",
        "{\"k\":99,\"sk\":\"missing\",\"amt\":500.0}\n",
    );
    db.custom_tables()
        .insert_json_each_row_columnar("dim_dup", dim_nd.as_bytes())
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("fact_dup", fact_nd.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("dim_dup").unwrap();
    db.custom_tables().flush_table("fact_dup").unwrap();

    for (label, sql) in [
        (
            "many_to_many_int_grouped",
            "SELECT d.tag, COUNT(*) AS c, SUM(f.amt) AS s, MIN(d.big) AS mb, MAX(d.big) AS xb \
             FROM fact_dup AS f JOIN dim_dup AS d ON f.k = d.k \
             GROUP BY d.tag ORDER BY d.tag ASC",
        ),
        (
            "many_to_many_str_key",
            "SELECT d.tag, COUNT(*) AS c, SUM(f.amt) AS s \
             FROM fact_dup AS f JOIN dim_dup AS d ON f.sk = d.sk \
             GROUP BY d.tag ORDER BY d.tag ASC",
        ),
        (
            "empty_match_ungrouped",
            "SELECT COUNT(*) AS c, SUM(f.amt) AS s, AVG(f.amt) AS a \
             FROM fact_dup AS f JOIN dim_dup AS d ON f.k = d.k WHERE d.tag = 'nonexistent'",
        ),
        (
            "empty_match_grouped",
            "SELECT d.tag, COUNT(*) AS c \
             FROM fact_dup AS f JOIN dim_dup AS d ON f.k = d.k WHERE d.tag = 'nonexistent' \
             GROUP BY d.tag",
        ),
        (
            "empty_match_ungrouped_limit0",
            "SELECT COUNT(*) AS c, SUM(f.amt) AS s \
             FROM fact_dup AS f JOIN dim_dup AS d ON f.k = d.k WHERE d.tag = 'nonexistent' LIMIT 0",
        ),
    ] {
        let fast = db.query(sql).unwrap();
        let reference = db.query(&with_forced_row_fallback(sql)).unwrap();
        assert_rows_parity(&fast.rows, &reference.rows, label);
    }

    // 2. ReplacingMergeTree FINAL with un-deduped rows MUST fall back and return deduplicated LWW!
    db.query(
        "CREATE TABLE rmt_dim (id Int64, v Int64, label String) \
         ENGINE = ReplacingMergeTree(v) ORDER BY id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE rmt_fact (id Int64, amt Float64) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar(
            "rmt_dim",
            b"{\"id\":1,\"v\":1,\"label\":\"old\"}\n{\"id\":1,\"v\":2,\"label\":\"new\"}\n",
        )
        .unwrap();
    db.custom_tables().flush_table("rmt_dim").unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("rmt_fact", b"{\"id\":1,\"amt\":42.0}\n")
        .unwrap();
    db.custom_tables().flush_table("rmt_fact").unwrap();

    let rmt_res = db
        .query(
            "SELECT d.label, SUM(f.amt) AS s \
             FROM rmt_fact AS f JOIN rmt_dim AS d ON f.id = d.id \
             GROUP BY d.label ORDER BY d.label ASC",
        )
        .unwrap();
    assert_eq!(
        rmt_res.rows,
        vec![vec![JsonValue::String("new".into()), JsonValue::Float(42.0)]],
        "ReplacingMergeTree must preserve LWW FINAL deduplication in joins"
    );

    // 3. Schema evolution (ADD COLUMN with default) must preserve exact values in joins!
    db.custom_tables()
        .add_column(
            "dim_dup",
            CustomColDef::new("tier", CustomColType::String)
                .with_default(JsonValue::String("gold".into())),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    let evo_sql = "SELECT d.tier, SUM(f.amt) AS s \
                   FROM fact_dup AS f JOIN dim_dup AS d ON f.k = d.k \
                   GROUP BY d.tier ORDER BY d.tier ASC";
    let evo_fast = db.query(evo_sql).unwrap();
    let evo_ref = db.query(&with_forced_row_fallback(evo_sql)).unwrap();
    assert_rows_parity(&evo_fast.rows, &evo_ref.rows, "schema_evolution_add_col_join");
    assert_eq!(evo_fast.rows[0][0], JsonValue::String("gold".into()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v170_pipelined_joins_rbac_rls_and_tenant_scope_enforcement() {
    let dir = temp_test_dir("join_rbac_rls");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Create two roles:
    // 1. `limited_reader`: only allowed `pub_dim`, NOT `secret_fact`!
    let mut allowed = HashSet::new();
    allowed.insert("pub_dim".to_string());
    db.create_role(RoleDef {
        role_name: "limited_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: allowed,
        api_key: None,
        created_ns: 1,
    })
    .unwrap();

    // 2. `ops_admin`: non-superuser WITH `can_admin = true` (must STILL have table RLS enforced!)
    db.create_role(RoleDef {
        role_name: "ops_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();

    // 3. `tenant_a_user`: non-admin tenant user with RLS on tenant = 'tenant_a'
    db.create_role(RoleDef {
        role_name: "tenant_a_user".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::new(),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();

    db.query("CREATE TABLE pub_dim (id Int64, tenant String, grp String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE secret_fact (id Int64, tenant String, amt Float64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    // Tenant-scoped table belonging to `tenant_b`!
    let mut scoped_schema = CustomTableSchema::new(
        "tenant_b_fact",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("amt", CustomColType::Float64),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    scoped_schema.tenant_scope = Some("tenant_b".into());
    db.custom_tables().create_table(scoped_schema, false).unwrap();

    // Extra-column table for RLS on `__extra`!
    let extra_schema = CustomTableSchema::new(
        "extra_fact",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("amt", CustomColType::Float64),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_allow_extra_columns(true);
    db.custom_tables().create_table(extra_schema, false).unwrap();

    let mut d_rows = Vec::new();
    let mut f_rows = Vec::new();
    let mut b_rows = Vec::new();
    let mut e_rows = Vec::new();
    for (id, d_ten, f_ten, grp, amt) in [
        (1i64, "t1", "t1", "g1", 100.0f64),
        (2i64, "t1", "t2", "g1", 200.0f64), // filtered by secret_fact RLS!
        (3i64, "t2", "t1", "g2", 300.0f64), // filtered by pub_dim RLS!
    ] {
        let mut dr = CustomRow::new();
        dr.insert("id".into(), JsonValue::Int(id));
        dr.insert("tenant".into(), JsonValue::String(d_ten.into()));
        dr.insert("grp".into(), JsonValue::String(grp.into()));
        d_rows.push(dr);

        let mut fr = CustomRow::new();
        fr.insert("id".into(), JsonValue::Int(id));
        fr.insert("tenant".into(), JsonValue::String(f_ten.into()));
        fr.insert("amt".into(), JsonValue::Float(amt));
        f_rows.push(fr);

        let mut br = CustomRow::new();
        br.insert("id".into(), JsonValue::Int(id));
        br.insert("amt".into(), JsonValue::Float(amt));
        b_rows.push(br);

        let mut er = CustomRow::new();
        er.insert("id".into(), JsonValue::Int(id));
        er.insert("amt".into(), JsonValue::Float(amt));
        er.insert("ext_tenant".into(), JsonValue::String(f_ten.into()));
        e_rows.push(er);
    }
    db.custom_tables().insert_rows("pub_dim", d_rows).unwrap();
    db.custom_tables().insert_rows("secret_fact", f_rows).unwrap();
    db.custom_tables().insert_rows("tenant_b_fact", b_rows).unwrap();
    db.custom_tables().insert_rows("extra_fact", e_rows).unwrap();
    for t in ["pub_dim", "secret_fact", "tenant_b_fact", "extra_fact"] {
        db.custom_tables().flush_table(t).unwrap();
    }

    for (pname, tbl, role, col, val) in [
        ("p_dim", "pub_dim", "ops_admin", "tenant", "t1"),
        ("p_fact", "secret_fact", "ops_admin", "tenant", "t1"),
        ("p_extra", "extra_fact", "ops_admin", "ext_tenant", "t1"),
        ("p_ten_a", "spans", "tenant_a_user", "tenant_id", "tenant_a"),
    ] {
        db.create_policy(RlsPolicy {
            policy_name: pname.into(),
            table_name: tbl.into(),
            role_name: role.into(),
            filter_column: col.into(),
            filter_value: val.into(),
            created_ns: 1,
        })
        .unwrap();
    }

    // 1. RBAC: `limited_reader` joining `pub_dim` with forbidden `secret_fact` MUST be denied!
    let denied = db
        .query_as_role(
            "SELECT d.grp, SUM(f.amt) FROM pub_dim AS d JOIN secret_fact AS f ON d.id = f.id GROUP BY d.grp",
            Some("limited_reader"),
        )
        .expect_err("limited_reader must be denied access to secret_fact");
    assert!(
        matches!(denied, DbError::InvalidArgument(ref m) if m.contains("permission denied")),
        "expected permission denied error, got {denied:?}"
    );

    // 2. RLS on declared columns for non-superuser `ops_admin`: must see ONLY id=1 (amt=100.0)!
    let rls_res = db
        .query_as_role(
            "SELECT d.grp, SUM(f.amt) AS s FROM pub_dim AS d JOIN secret_fact AS f ON d.id = f.id GROUP BY d.grp",
            Some("ops_admin"),
        )
        .unwrap();
    assert_eq!(
        rls_res.rows,
        vec![vec![JsonValue::String("g1".into()), JsonValue::Float(100.0)]],
        "ops_admin must see ONLY rows passing BOTH pub_dim and secret_fact RLS"
    );

    // 3. RLS on `__extra` column: must fall back cleanly and filter out id=2 (ext_tenant=t2)!
    let extra_res = db
        .query_as_role(
            "SELECT d.grp, SUM(e.amt) AS s FROM pub_dim AS d JOIN extra_fact AS e ON d.id = e.id GROUP BY d.grp",
            Some("ops_admin"),
        )
        .unwrap();
    assert_eq!(
        extra_res.rows,
        vec![vec![JsonValue::String("g1".into()), JsonValue::Float(100.0)]],
        "ops_admin must see ONLY id=1 when RLS column lives in __extra"
    );

    // 4. Cross-tenant table join: `tenant_a_user` joining `tenant_b_fact` MUST return PermissionDenied!
    let cross_ten = db
        .query_as_role(
            "SELECT d.grp, SUM(b.amt) FROM pub_dim AS d JOIN tenant_b_fact AS b ON d.id = b.id GROUP BY d.grp",
            Some("tenant_a_user"),
        )
        .expect_err("cross-tenant join must return PermissionDenied");
    assert!(
        matches!(cross_ten, DbError::PermissionDenied(_)),
        "expected PermissionDenied for cross-tenant join, got {cross_ten:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
