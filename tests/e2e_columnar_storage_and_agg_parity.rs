//! Strict end-to-end SQL parity, durability, and replicated-apply stand-down coverage for
//! columnar storage encoding (`DictStrFdbp` V2 superblocks/char-lens, `CTS1` segment integer
//! stats, `.ctb` split-block bloom filters), WAL-backed streaming `COPY ... FORMAT PARQUET`,
//! and vectorized multi-segment aggregation/Top-K fast paths.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arrow_array::{Int64Array, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::storage::custom_tables::{
    CustomTableStore, columnar_accel_hits, with_ct_2pass_dup_min_rows_for_test,
    with_ct_int_expr_legacy_for_test,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_col_agg_parity_{tag}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

/// Strict JSON equality: `JsonValue::Int(n)` NEVER equals `JsonValue::Float(n as f64)`.
/// Floating-point cells compare within `1e-9` relative/absolute tolerance; all other variants
/// compare strictly equal.
fn assert_json_exact(label: &str, fast: &[Vec<JsonValue>], generic: &[Vec<JsonValue>]) {
    assert_eq!(
        fast.len(),
        generic.len(),
        "[{label}] row count mismatch: fast={} vs generic={}\nfast={fast:?}\ngeneric={generic:?}",
        fast.len(),
        generic.len()
    );
    for (ri, (fr, gr)) in fast.iter().zip(generic.iter()).enumerate() {
        assert_eq!(
            fr.len(),
            gr.len(),
            "[{label}] row {ri} column count mismatch: fast={fr:?} vs generic={gr:?}"
        );
        for (ci, (fv, gv)) in fr.iter().zip(gr.iter()).enumerate() {
            match (fv, gv) {
                (JsonValue::Float(a), JsonValue::Float(b)) => {
                    if a.is_nan() && b.is_nan() {
                        continue;
                    }
                    let tol = 1e-9_f64.max(a.abs().max(b.abs()) * 1e-9);
                    assert!(
                        (a - b).abs() <= tol,
                        "[{label}] row {ri} col {ci} float mismatch: fast={a} vs generic={b}"
                    );
                }
                _ => {
                    assert_eq!(
                        fv, gv,
                        "[{label}] row {ri} col {ci} exact typed mismatch: fast={fv:?} vs generic={gv:?}"
                    );
                }
            }
        }
    }
}

fn build_multi_segment_table(db: &TrajectDb, table: &str, with_memtable_tail: bool) {
    db.query(&format!(
        "CREATE TABLE {table} (\
            seg_k Int64, \
            grp_i Int64, \
            uid Int64, \
            val Int64, \
            opt_i Nullable(Int64), \
            phrase String, \
            url String, \
            referer String, \
            opt_s Nullable(String)\
        ) ENGINE = MergeTree() ORDER BY (seg_k, grp_i)"
    ))
    .unwrap();

    // Seed 5 flushed segments with >= 280 distinct URLs per segment (exceeding the 256-entry
    // superblock & char-lens threshold!), 4-byte UTF-8 emoji, skewed + flat + tied keys,
    // negative ints, NULLs, empty strings, UTF-8 multibyte strings (`char_len != byte_len`),
    // and embedded newlines (both inside host `http://a\nb/x` and after slash) so every
    // DictStrFdbp V2, CTS1, CTB1, and vectorized agg fast path exercises real multi-segment state.
    let mut seq = 0i64;
    for seg in 0..5usize {
        let mut values = Vec::with_capacity(640);
        for i in 0..640usize {
            seq += 1;
            let seg_k = (seg as i64) * 10 + (i % 7) as i64;
            let grp_i = match i % 25 {
                0..=5 => 100,
                6..=9 => -42,
                10..=11 => 200, // intentional tie candidate
                12..=13 => 201, // intentional tie candidate
                other => (other as i64) * 3 - 20,
            };
            let uid = if i % 40 == 0 {
                9_000_000_000_000_i64 + (i % 7) as i64
            } else {
                ((seg * 97 + i * 13) % 180) as i64 - 50
            };
            let val = if i % 11 == 0 {
                -(seq * 7)
            } else {
                (seq * 3) + 17
            };
            let opt_i = if i % 9 == 0 {
                "NULL".to_string()
            } else {
                format!("{}", (i as i64) * 5 - 300)
            };
            let phrase = match i % 16 {
                0..=2 => "".to_string(),
                3 | 4 => "café needle alpha".to_string(),
                5 => "東京検索 needle 🚀".to_string(),
                6 => "beta_only".to_string(),
                7 => "gamma needle".to_string(),
                other => format!("phrase_{seg}_{other}_{}", i % 40),
            };
            let url = if i < 290 {
                // Guarantee >= 280 distinct dictionary entries per segment so V2 superblocks
                // (0x04) and char-lens (0x08) actually engage on every segment!
                match i % 6 {
                    0 => format!("https://www.café{i:03}.example/über/🚀?q=needle"),
                    1 => format!("https://unique{seg}.example/item/{i:03}?k=needle"),
                    _ => format!("https://site{:03}.example/page/{i:03}", i % 290),
                }
            } else {
                match i % 14 {
                    0 | 1 => "".to_string(),
                    2 | 3 => "https://www.café.example/über/search?q=needle".to_string(),
                    4 => "https://example.org/docs/path".to_string(),
                    5 => format!("https://unique{seg}.example/item/{}?k=needle", i % 60),
                    6 => "http://news.example/line1\nline2".to_string(),
                    other => format!("https://site{}.example/page/{}", other % 5, i % 12),
                }
            };
            let referer = match i % 12 {
                0 | 1 => "".to_string(),
                2 | 3 => "https://www.alpha.example/home/ref".to_string(),
                4 => "http://alpha.example/other/page".to_string(),
                5 => "https://café.example/path/über".to_string(),
                6 => "https://nl.example/a\nb".to_string(),
                7 => "http://host_nl\npart/x".to_string(), // newline inside host before slash!
                other => format!("https://dom{other}.example/p/{}", i % 6),
            };
            let opt_s = if i % 8 == 0 {
                "NULL".to_string()
            } else if i % 8 == 1 {
                "''".to_string()
            } else {
                format!("'opt_{}'", i % 11)
            };
            let esc = |s: &str| s.replace('\'', "''");
            values.push(format!(
                "({seg_k}, {grp_i}, {uid}, {val}, {opt_i}, '{}', '{}', '{}', {opt_s})",
                esc(&phrase),
                esc(&url),
                esc(&referer)
            ));
        }
        db.query(&format!("INSERT INTO {table} VALUES {}", values.join(",")))
            .unwrap();
        db.custom_tables().flush_table(table).unwrap();
    }

    if with_memtable_tail {
        db.query(&format!(
            "INSERT INTO {table} VALUES \
            (99, 100, 777, 500, NULL, 'café needle alpha', 'https://www.café.example/über/search?q=needle', 'https://www.alpha.example/tail', NULL),\
            (99, -42, -999, -250, -10, '', 'https://tail.example/x', '', 'opt_1')"
        ))
        .unwrap();
    }
}

#[test]
fn columnar_strict_cte_parity_engagement_and_replicated_stand_down() {
    let dir = temp_dir("strict_cte_parity");
    let cfg = DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    };
    let db = TrajectDb::open(cfg).unwrap();
    build_multi_segment_table(&db, "events_col", false);

    // Every query exercises one or more new optimized columnar fast paths (`expect_engaged = true`
    // for ALL 18/18 cases!) and is verified against:
    // 1. Generic CTE fallback (`WITH x AS (SELECT * FROM events_col) ...`),
    // 2. Replicated-apply stand-down (`with_ct_int_expr_legacy_for_test(true)` + `ApplyLevelScope(1)`),
    // 3. Strict typed JSON equality (`Int != Float`).
    let cases: &[(&str, &str, &str, bool)] = &[
        (
            "cts1_ungrouped_meta",
            "SELECT COUNT(*), SUM(val), AVG(val), MIN(val), MAX(val), SUM(grp_i + 7), COUNT(opt_i) FROM events_col",
            "WITH x AS (SELECT * FROM events_col) SELECT COUNT(*), SUM(val), AVG(val), MIN(val), MAX(val), SUM(grp_i + 7), COUNT(opt_i) FROM x",
            true,
        ),
        (
            "v2_char_len_utf8_having",
            "SELECT grp_i, AVG(STRLEN(url)) AS l, COUNT(*) AS c FROM events_col WHERE url <> '' GROUP BY grp_i HAVING COUNT(*) > 5 ORDER BY l DESC, grp_i ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT grp_i, AVG(STRLEN(url)) AS l, COUNT(*) AS c FROM x WHERE url <> '' GROUP BY grp_i HAVING COUNT(*) > 5 ORDER BY l DESC, grp_i ASC LIMIT 10",
            true,
        ),
        (
            "count_distinct_int_ungrouped_uid",
            "SELECT COUNT(DISTINCT uid) FROM events_col",
            "WITH x AS (SELECT * FROM events_col) SELECT COUNT(DISTINCT uid) FROM x",
            true,
        ),
        (
            "count_distinct_int_ungrouped_nullable",
            "SELECT COUNT(DISTINCT opt_i) FROM events_col",
            "WITH x AS (SELECT * FROM events_col) SELECT COUNT(DISTINCT opt_i) FROM x",
            true,
        ),
        (
            "count_distinct_str_ungrouped",
            "SELECT COUNT(DISTINCT url) FROM events_col",
            "WITH x AS (SELECT * FROM events_col) SELECT COUNT(DISTINCT url) FROM x",
            true,
        ),
        (
            "1int_count_distinct_int_topk",
            "SELECT grp_i, COUNT(DISTINCT uid) AS u FROM events_col GROUP BY grp_i ORDER BY u DESC, grp_i ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_col) SELECT grp_i, COUNT(DISTINCT uid) AS u FROM x GROUP BY grp_i ORDER BY u DESC, grp_i ASC LIMIT 8",
            true,
        ),
        (
            "1int_count_distinct_int_non_dist_order",
            "SELECT grp_i, SUM(val) AS s, COUNT(*) AS c, COUNT(DISTINCT uid) AS u FROM events_col GROUP BY grp_i ORDER BY c DESC, grp_i ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_col) SELECT grp_i, SUM(val) AS s, COUNT(*) AS c, COUNT(DISTINCT uid) AS u FROM x GROUP BY grp_i ORDER BY c DESC, grp_i ASC LIMIT 8",
            true,
        ),
        (
            "1str_count_distinct_int_pigeonhole",
            "SELECT phrase, COUNT(DISTINCT uid) AS u FROM events_col WHERE phrase <> '' GROUP BY phrase ORDER BY u DESC, phrase ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_col) SELECT phrase, COUNT(DISTINCT uid) AS u FROM x WHERE phrase <> '' GROUP BY phrase ORDER BY u DESC, phrase ASC LIMIT 8",
            true,
        ),
        (
            "1str_topk_pigeonhole_and_const_key",
            "SELECT 1, url, COUNT(*) AS c FROM events_col GROUP BY 1, url ORDER BY c DESC, url ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT 1, url, COUNT(*) AS c FROM x GROUP BY 1, url ORDER BY c DESC, url ASC LIMIT 10",
            true,
        ),
        (
            "dict_counts_like_utf8_and_not_like",
            "SELECT COUNT(*) FROM events_col WHERE phrase LIKE '%café%'",
            "WITH x AS (SELECT * FROM events_col) SELECT COUNT(*) FROM x WHERE phrase LIKE '%café%'",
            true,
        ),
        (
            "dict_counts_not_like_needle",
            "SELECT COUNT(*) FROM events_col WHERE url NOT LIKE '%needle%'",
            "WITH x AS (SELECT * FROM events_col) SELECT COUNT(*) FROM x WHERE url NOT LIKE '%needle%'",
            true,
        ),
        (
            "1str_like_agg_utf8",
            "SELECT phrase, COUNT(*) AS c, SUM(val) AS s FROM events_col WHERE phrase LIKE '%needle%' GROUP BY phrase ORDER BY c DESC, phrase ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_col) SELECT phrase, COUNT(*) AS c, SUM(val) AS s FROM x WHERE phrase LIKE '%needle%' GROUP BY phrase ORDER BY c DESC, phrase ASC LIMIT 8",
            true,
        ),
        (
            "1int_1str_not_empty_topk",
            "SELECT grp_i, phrase, COUNT(*) AS c FROM events_col WHERE phrase <> '' GROUP BY grp_i, phrase ORDER BY c DESC, grp_i ASC, phrase ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT grp_i, phrase, COUNT(*) AS c FROM x WHERE phrase <> '' GROUP BY grp_i, phrase ORDER BY c DESC, grp_i ASC, phrase ASC LIMIT 10",
            true,
        ),
        (
            "shape_d_3key_with_empty_strings",
            "SELECT uid, phrase, grp_i, COUNT(*) AS c FROM events_col GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT uid, phrase, grp_i, COUNT(*) AS c FROM x GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            true,
        ),
        (
            "2int_high_card_topk_2pass_dup",
            "SELECT uid, grp_i, COUNT(*) AS c, SUM(val) AS s FROM events_col GROUP BY uid, grp_i ORDER BY c DESC, uid ASC, grp_i ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT uid, grp_i, COUNT(*) AS c, SUM(val) AS s FROM x GROUP BY uid, grp_i ORDER BY c DESC, uid ASC, grp_i ASC LIMIT 10",
            true,
        ),
        (
            "regexp_replace_having_with_newlines_and_utf8",
            "SELECT REGEXP_REPLACE(referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, AVG(STRLEN(referer)) AS l, COUNT(*) AS c, MIN(referer) FROM events_col WHERE referer <> '' GROUP BY k HAVING COUNT(*) > 10 ORDER BY l DESC, k ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT REGEXP_REPLACE(referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, AVG(STRLEN(referer)) AS l, COUNT(*) AS c, MIN(referer) FROM x WHERE referer <> '' GROUP BY k HAVING COUNT(*) > 10 ORDER BY l DESC, k ASC LIMIT 10",
            true,
        ),
        (
            "fd_group_by_key_elimination",
            "SELECT grp_i, grp_i - 1, grp_i - 2, COUNT(*) AS c FROM events_col GROUP BY grp_i, grp_i - 1, grp_i - 2 ORDER BY c DESC, grp_i ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_col) SELECT grp_i, grp_i - 1, grp_i - 2, COUNT(*) AS c FROM x GROUP BY grp_i, grp_i - 1, grp_i - 2 ORDER BY c DESC, grp_i ASC LIMIT 8",
            true,
        ),
        (
            "nullable_str_group_by_and_count_distinct",
            "SELECT opt_s, COUNT(*) AS c, COUNT(DISTINCT opt_i) AS d FROM events_col GROUP BY opt_s ORDER BY c DESC, opt_s ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_col) SELECT opt_s, COUNT(*) AS c, COUNT(DISTINCT opt_i) AS d FROM x GROUP BY opt_s ORDER BY c DESC, opt_s ASC LIMIT 10",
            true,
        ),
    ];

    let mut total_engaged = 0u64;
    for &(label, fast_sql, cte_sql, expect_engaged) in cases {
        // Clear block cache before each case so cold V2 partial-pread paths (`V2_CHAR_LENS`,
        // `V2_SUPERBLOCKS`, etc.) are not shadowed by the prior iteration's `SELECT *` CTE scan!
        db.custom_tables().clear_block_cache();
        let hits_before = columnar_accel_hits();
        let fast_res = with_ct_2pass_dup_min_rows_for_test(1000, || db.query(fast_sql).unwrap());
        let hits_after = columnar_accel_hits();
        if expect_engaged {
            assert!(
                hits_after > hits_before,
                "[{label}] expected columnar fast path to engage (non-vacuous check), hits stayed at {hits_before}"
            );
        }
        total_engaged += hits_after - hits_before;

        let cte_res = db.query(cte_sql).unwrap();
        assert_json_exact(label, &fast_res.rows, &cte_res.rows);

        // Replicated-apply stand-down check: under ApplyLevelScope(1) + legacy replicated apply,
        // ZERO optimized columnar fast paths may engage and output MUST match bit-for-bit!
        let repl_before = columnar_accel_hits();
        let repl_res = with_ct_2pass_dup_min_rows_for_test(1000, || {
            with_ct_int_expr_legacy_for_test(true, || {
                let _lvl = ApplyLevelScope::enter(1);
                db.query(fast_sql).unwrap()
            })
        });
        let repl_after = columnar_accel_hits();
        assert_eq!(
            repl_after, repl_before,
            "[{label}] columnar fast path must stand down during replicated apply"
        );
        assert_json_exact(&format!("{label}_replicated"), &repl_res.rows, &cte_res.rows);
    }
    assert!(
        total_engaged >= cases.len() as u64,
        "expected >= {} distinct columnar fast-path engagements, got {total_engaged}",
        cases.len()
    );

    // Close and reopen: verify DictStrFdbp V2 (superblocks + char-lens), CTS1, and .ctb persist
    // cleanly across restart and produce identical exact results on cold reads.
    drop(db);
    let reopened = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    })
    .unwrap();
    for &(label, fast_sql, cte_sql, _) in cases {
        let r_fast = reopened.query(fast_sql).unwrap();
        let r_cte = reopened.query(cte_sql).unwrap();
        assert_json_exact(&format!("{label}_reopen"), &r_fast.rows, &r_cte.rows);
    }

    // Add live memtable tail rows and verify mixed flushed + memtable parity!
    reopened
        .query(
            "INSERT INTO events_col VALUES \
            (99, 100, 777, 500, NULL, 'café needle alpha', 'https://www.café.example/über/search?q=needle', 'https://www.alpha.example/tail', NULL),\
            (99, -42, -999, -250, -10, '', 'https://tail.example/x', '', 'opt_1')",
        )
        .unwrap();
    for &(label, fast_sql, cte_sql, _) in cases {
        let m_fast = reopened.query(fast_sql).unwrap();
        let m_cte = reopened.query(cte_sql).unwrap();
        assert_json_exact(&format!("{label}_with_memtable"), &m_fast.rows, &m_cte.rows);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn copy_from_parquet_wal_durability_cte_parity_and_sandbox() {
    let dir = temp_dir("parquet_copy_e2e");
    let copy_dir = dir.join("imports");
    fs::create_dir_all(&copy_dir).unwrap();
    let pq_path = copy_dir.join("sample.parquet");

    // Write a multi-row-group Parquet file containing negative ints, empty strings, UTF-8, and ties.
    let schema = Arc::new(Schema::new(vec![
        Field::new("region", DataType::Int64, false),
        Field::new("uid", DataType::Int64, false),
        Field::new("amount", DataType::Int64, false),
        Field::new("url", DataType::Utf8, false),
    ]));
    {
        let file = fs::File::create(&pq_path).unwrap();
        let mut writer = ArrowWriter::try_new(file, Arc::clone(&schema), None).unwrap();
        for rg in 0..3i64 {
            let n = 250usize;
            let regions: Vec<i64> = (0..n).map(|i| (i % 9) as i64 - 2).collect();
            let uids: Vec<i64> = (0..n).map(|i| rg * 100 + (i % 60) as i64).collect();
            let amounts: Vec<i64> = (0..n)
                .map(|i| if i % 5 == 0 { -(i as i64) } else { (i as i64) * 11 })
                .collect();
            let urls: Vec<String> = (0..n)
                .map(|i| match i % 6 {
                    0 => String::new(),
                    1 => "https://café.example/über/needle".to_string(),
                    2 => "https://www.alpha.example/page".to_string(),
                    other => format!("https://host{other}.example/rg{rg}/{i}"),
                })
                .collect();
            let batch = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(Int64Array::from(regions)),
                    Arc::new(Int64Array::from(uids)),
                    Arc::new(Int64Array::from(amounts)),
                    Arc::new(StringArray::from(urls)),
                ],
            )
            .unwrap();
            writer.write(&batch).unwrap();
            writer.flush().unwrap();
        }
        writer.close().unwrap();
    }

    let make_cfg = || DbConfig {
        copy_allowed_dir: Some(copy_dir.clone()),
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    };

    let db = TrajectDb::open(make_cfg()).unwrap();
    db.query(
        "CREATE TABLE pq_hits (region Int64, uid Int64, amount Int64, url String) \
         ENGINE = MergeTree() ORDER BY (region, uid)",
    )
    .unwrap();

    // Path outside copy_allowed_dir must be rejected.
    let outside = dir.join("outside.parquet");
    fs::copy(&pq_path, &outside).unwrap();
    let bad = db.query(&format!(
        "COPY pq_hits FROM '{}' FORMAT PARQUET",
        outside.display()
    ));
    assert!(
        bad.is_err(),
        "COPY FROM PARQUET outside copy_allowed_dir must fail closed"
    );

    // Valid streaming COPY ... FORMAT PARQUET imports all 750 rows.
    let res = db
        .query(&format!(
            "COPY pq_hits FROM '{}' FORMAT PARQUET",
            pq_path.display()
        ))
        .unwrap();
    assert_eq!(res.rows[0][2], JsonValue::Int(750));

    let verify_queries = [
        (
            "pq_cts1_agg",
            "SELECT COUNT(*), SUM(amount), AVG(amount), MIN(region), MAX(region) FROM pq_hits",
            "WITH x AS (SELECT * FROM pq_hits) SELECT COUNT(*), SUM(amount), AVG(amount), MIN(region), MAX(region) FROM x",
        ),
        (
            "pq_like_utf8",
            "SELECT COUNT(*) FROM pq_hits WHERE url LIKE '%café%'",
            "WITH x AS (SELECT * FROM pq_hits) SELECT COUNT(*) FROM x WHERE url LIKE '%café%'",
        ),
        (
            "pq_group_distinct",
            "SELECT region, COUNT(DISTINCT uid) AS u, SUM(amount) AS s FROM pq_hits GROUP BY region ORDER BY u DESC, region ASC LIMIT 5",
            "WITH x AS (SELECT * FROM pq_hits) SELECT region, COUNT(DISTINCT uid) AS u, SUM(amount) AS s FROM x GROUP BY region ORDER BY u DESC, region ASC LIMIT 5",
        ),
    ];
    for &(label, fast_sql, cte_sql) in &verify_queries {
        let fast = db.query(fast_sql).unwrap();
        let cte = db.query(cte_sql).unwrap();
        assert_json_exact(label, &fast.rows, &cte.rows);
    }

    // Close and reopen without extra flush to verify WAL-backed segment durability!
    drop(db);
    let reopened = TrajectDb::open(make_cfg()).unwrap();
    for &(label, fast_sql, cte_sql) in &verify_queries {
        let fast = reopened.query(fast_sql).unwrap();
        let cte = reopened.query(cte_sql).unwrap();
        assert_json_exact(&format!("{label}_reopen"), &fast.rows, &cte.rows);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn non_ascii_ilike_kelvin_sign_parity_cold_and_warm() {
    let dir = temp_dir("ilike_kelvin");
    let make_cfg = || DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    };
    {
        let db = TrajectDb::open(make_cfg()).unwrap();
        db.query("CREATE TABLE k_tbl (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        let mut vals = Vec::with_capacity(600);
        for i in 0..600usize {
            let s = if i == 42 || i == 317 {
                "\u{212A}IEV city".to_string()
            } else {
                format!("ascii_entry_{:03}", i % 280)
            };
            vals.push(format!("({i}, '{s}')"));
        }
        db.query(&format!("INSERT INTO k_tbl VALUES {}", vals.join(",")))
            .unwrap();
        db.custom_tables().flush_table("k_tbl").unwrap();
    }
    // Cold reopen: must NEVER falsely prune the segment on `ILIKE '%kiev%'`!
    let db = TrajectDb::open(make_cfg()).unwrap();
    for &(label, fast_sql, cte_sql) in &[
        (
            "ilike_kelvin_count",
            "SELECT COUNT(*) FROM k_tbl WHERE s ILIKE '%kiev%' AND id >= 0",
            "WITH x AS (SELECT * FROM k_tbl) SELECT COUNT(*) FROM x WHERE s ILIKE '%kiev%' AND id >= 0",
        ),
        (
            "not_ilike_kelvin_count",
            "SELECT COUNT(*) FROM k_tbl WHERE s NOT ILIKE '%kiev%' AND id >= 0",
            "WITH x AS (SELECT * FROM k_tbl) SELECT COUNT(*) FROM x WHERE s NOT ILIKE '%kiev%' AND id >= 0",
        ),
        (
            "ilike_kelvin_group",
            "SELECT s, COUNT(*) FROM k_tbl WHERE s ILIKE '%kiev%' GROUP BY s",
            "WITH x AS (SELECT * FROM k_tbl) SELECT s, COUNT(*) FROM x WHERE s ILIKE '%kiev%' GROUP BY s",
        ),
    ] {
        let fast = db.query(fast_sql).unwrap();
        let cte = db.query(cte_sql).unwrap();
        assert_json_exact(label, &fast.rows, &cte.rows);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v2_storage_edge_values_and_optimize_compaction() {
    let dir = temp_dir("v2_edge_optimize");
    let make_cfg = || DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    };
    let big_str = "A".repeat(70_000); // > 64 KiB value
    {
        let db = TrajectDb::open(make_cfg()).unwrap();
        db.query(
            "CREATE TABLE edge_t (id Int64, s String, same_s String) ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        // Seg 1: single-row segment with > 64 KiB string
        db.query(&format!(
            "INSERT INTO edge_t VALUES (1, '{big_str}', 'constant')"
        ))
        .unwrap();
        db.custom_tables().flush_table("edge_t").unwrap();
        // Seg 2: >= 280 distinct entries including 4-byte emoji + all-identical `same_s`
        let mut vals = Vec::with_capacity(600);
        for i in 0..600usize {
            let s = match i % 290 {
                0 => "🚀✨emoji_key".to_string(),
                1 => "".to_string(),
                k => format!("v2_item_{k:03}_🎉"),
            };
            vals.push(format!("({}, '{s}', 'constant')", 10 + i));
        }
        db.query(&format!("INSERT INTO edge_t VALUES {}", vals.join(",")))
            .unwrap();
        db.custom_tables().flush_table("edge_t").unwrap();

        // Compact via OPTIMIZE TABLE FINAL
        db.query("OPTIMIZE TABLE edge_t FINAL").unwrap();
    }
    let db = TrajectDb::open(make_cfg()).unwrap();
    for &(label, fast_sql, cte_sql) in &[
        (
            "edge_counts_and_lens",
            "SELECT COUNT(*), SUM(STRLEN(s)), SUM(CHAR_LENGTH(s)), COUNT(DISTINCT same_s) FROM edge_t",
            "WITH x AS (SELECT * FROM edge_t) SELECT COUNT(*), SUM(STRLEN(s)), SUM(CHAR_LENGTH(s)), COUNT(DISTINCT same_s) FROM x",
        ),
        (
            "edge_emoji_like",
            "SELECT COUNT(*) FROM edge_t WHERE s LIKE '%🚀%'",
            "WITH x AS (SELECT * FROM edge_t) SELECT COUNT(*) FROM x WHERE s LIKE '%🚀%'",
        ),
        (
            "edge_single_big_row",
            "SELECT STRLEN(s) FROM edge_t WHERE id = 1",
            "WITH x AS (SELECT * FROM edge_t) SELECT STRLEN(s) FROM x WHERE id = 1",
        ),
    ] {
        let fast = db.query(fast_sql).unwrap();
        let cte = db.query(cte_sql).unwrap();
        assert_json_exact(label, &fast.rows, &cte.rows);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cts1_int64_wrap_and_derived_eval_error_parity() {
    let dir = temp_dir("cts1_wrap_and_derived_err");
    let db = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    })
    .unwrap();
    db.query("CREATE TABLE wrap_t (k Int64, x Int64) ENGINE = MergeTree() ORDER BY k")
        .unwrap();
    let mut vals = Vec::with_capacity(128);
    vals.push(format!("(0, {})", i64::MAX));
    for i in 1..128i64 {
        vals.push(format!("({}, 0)", if i < 100 { 1 } else { 2 }));
    }
    db.query(&format!("INSERT INTO wrap_t VALUES {}", vals.join(",")))
        .unwrap();
    db.custom_tables().flush_table("wrap_t").unwrap();

    // 1. CTS1 SUM(x + 1) MUST fall back on Int64 overflow and match exact wrapping semantics!
    let fast_wrap = db.query("SELECT SUM(x + 1) FROM wrap_t").unwrap();
    let cte_wrap = db
        .query("WITH t AS (SELECT * FROM wrap_t) SELECT SUM(x + 1) FROM t")
        .unwrap();
    assert_json_exact("cts1_sum_int64_wrap", &fast_wrap.rows, &cte_wrap.rows);
    assert_eq!(fast_wrap.rows[0][0], JsonValue::Int(i64::MIN + 127));

    // 2. Fallible DerivedExpr (`TIME_BUCKET(k, 0)`) on group `k = 0` outside `LIMIT 1` MUST still error!
    let err = db.query(
        "SELECT k, COUNT(*) AS c, TIME_BUCKET(k, 0) AS b FROM wrap_t GROUP BY k ORDER BY c DESC NULLS LAST LIMIT 1",
    );
    assert!(
        err.is_err(),
        "fallible DerivedExpr outside LIMIT must still return evaluation error"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tight_memory_budget_and_ctb_layout_independence() {
    let dir = temp_dir("mem_and_ctb_layout");
    let make_cfg = |max_mem: usize| DbConfig {
        enable_query_cache: false,
        max_query_memory_bytes: max_mem,
        ..DbConfig::new(&dir)
    };
    {
        let db = TrajectDb::open(make_cfg(0)).unwrap();
        build_multi_segment_table(&db, "mem_t", false);
    }

    // 1. Real working-set `max_query_memory_bytes` enforcement (NOT just a 1 KiB nominal check!):
    // Build a 4-segment × 6,000-row (24,000 rows) high-cardinality table and verify that a
    // mid-sized 128 KiB budget (well above all nominal 8–16 KiB reservations, well below the real
    // working set of `PartitionedDupFilter` / Shape-D CMS / `FlatSlabPartChunks`) cleanly fails
    // with a memory-budget error, while an adequate budget succeeds with exact CTE parity!
    {
        let db = TrajectDb::open(make_cfg(0)).unwrap();
        db.query(
            "CREATE TABLE big_mem_t (uid Int64, grp_i Int64, val Int64, phrase String) \
             ENGINE = MergeTree() ORDER BY (uid, grp_i)",
        )
        .unwrap();
        for seg in 0..4usize {
            let mut vals = Vec::with_capacity(6000);
            for i in 0..6000usize {
                let uid = if i % 20 == 0 {
                    (i / 20) as i64
                } else {
                    (seg as i64) * 100_000 + i as i64
                };
                let grp_i = (i % 1000) as i64;
                let phrase = if i % 4 != 0 {
                    String::new()
                } else {
                    format!("p_{}", i % 500)
                };
                vals.push(format!("({uid}, {grp_i}, {i}, '{phrase}')"));
            }
            db.query(&format!("INSERT INTO big_mem_t VALUES {}", vals.join(",")))
                .unwrap();
            db.custom_tables().flush_table("big_mem_t").unwrap();
        }
    }
    {
        let mid_db = TrajectDb::open(make_cfg(128 * 1024)).unwrap();
        let err_2pass = with_ct_2pass_dup_min_rows_for_test(1000, || {
            mid_db.query(
                "SELECT uid, grp_i, COUNT(*) AS c, SUM(val) AS s \
                 FROM big_mem_t GROUP BY uid, grp_i ORDER BY c DESC LIMIT 10",
            )
        });
        assert!(
            err_2pass.is_err(),
            "mid-sized 128 KiB memory budget must reject real PartitionedDupFilter working set"
        );
        let err_shaped = mid_db.query(
            "SELECT uid, phrase, grp_i, COUNT(*) AS c \
             FROM big_mem_t GROUP BY uid, phrase, grp_i ORDER BY c DESC LIMIT 10",
        );
        assert!(
            err_shaped.is_err(),
            "mid-sized 128 KiB memory budget must reject real Shape-D CMS / radix working set"
        );
    }
    {
        let ok_db = TrajectDb::open(make_cfg(64 * 1024 * 1024)).unwrap();
        let hits_before = columnar_accel_hits();
        let r_shaped = ok_db
            .query(
                "SELECT uid, phrase, grp_i, COUNT(*) AS c \
                 FROM big_mem_t GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            )
            .unwrap();
        assert!(
            columnar_accel_hits() > hits_before,
            "Shape-D CMS/radix fast path must engage on 24,000-row table"
        );
        let r_cte = ok_db
            .query(
                "WITH x AS (SELECT * FROM big_mem_t) \
                 SELECT uid, phrase, grp_i, COUNT(*) AS c \
                 FROM x GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            )
            .unwrap();
        assert_json_exact("big_mem_shaped_parity", &r_shaped.rows, &r_cte.rows);
    }

    // 2. Unordered `GROUP BY ... LIMIT 5` must return identical groups with and without `.ctb`!
    let q_unord = "SELECT uid, phrase, COUNT(*) FROM mem_t GROUP BY uid, phrase LIMIT 5";
    let with_ctb = {
        let db = TrajectDb::open(make_cfg(0)).unwrap();
        db.query(q_unord).unwrap().rows
    };
    let table_dir = dir.join("custom_tables").join("mem_t");
    for ent in fs::read_dir(&table_dir).unwrap().flatten() {
        if ent.path().extension().and_then(|e| e.to_str()) == Some("ctb") {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    let without_ctb = {
        let db = TrajectDb::open(make_cfg(0)).unwrap();
        db.query(q_unord).unwrap().rows
    };
    assert_json_exact("unordered_limit_ctb_invariance", &with_ctb, &without_ctb);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn background_flush_and_compaction_respect_shard_level1_v1_gate() {
    let dir = temp_dir("shard_level1_v1_gate");
    let db = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    })
    .unwrap();
    db.query(
        "CREATE TABLE mr_v1_t (id Int64, s String) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // Simulate a Multi-Raft shard at apply level 1 OUTSIDE any apply thread!
    db.custom_tables().set_shard_compact_v2_level1_blocked(0, true);
    for seg in 0..2usize {
        let mut vals = Vec::with_capacity(400);
        for i in 0..400usize {
            vals.push(format!("({}, 'entry_{:03}')", seg * 500 + i, i % 300));
        }
        db.query(&format!("INSERT INTO mr_v1_t VALUES {}", vals.join(",")))
            .unwrap();
        // Background `flush_all()` outside any apply thread MUST emit canonical V1 without CTS1!
        db.custom_tables().flush_all().unwrap();
    }
    // Background `compact_table()` outside any apply thread MUST ALSO emit canonical V1 without CTS1!
    db.custom_tables().compact_table("mr_v1_t").unwrap();

    // Inspect EVERY `COL_ENC_DICT_STR_FDBP` column (including `__jshred:*` promoted JSON
    // sub-columns!) and return `(saw_v2_str, has_cts1, saw_fdbp_jshred)`.
    let inspect_seg_v1_and_no_cts1 = |seg_path: &std::path::Path| -> (bool, bool, bool) {
        let bytes = fs::read(seg_path).unwrap();
        let dir_len = u32::from_le_bytes(bytes[56..60].try_into().unwrap()) as usize;
        let dir_bytes = &bytes[64..64 + dir_len];
        let has_cts1 = dir_bytes.windows(4).any(|w| w == b"CTS1");
        let mut pos = 0usize;
        let col_count = u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let mut saw_v2_str = false;
        let mut saw_fdbp_jshred = false;
        for _ in 0..col_count {
            pos += 4; // col_id
            let nlen = u16::from_le_bytes(dir_bytes[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            let cname = std::str::from_utf8(&dir_bytes[pos..pos + nlen]).unwrap();
            pos += nlen;
            let tlen = u16::from_le_bytes(dir_bytes[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2 + tlen; // col_type string
            pos += 4; // non_null_count
            let offset = u64::from_le_bytes(dir_bytes[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8 + 4 + 4 + 4; // offset, comp_len, uncomp_len, crc
            let zm_tag = dir_bytes[pos];
            pos += 1;
            match zm_tag {
                0 => {}
                1..=3 => pos += 16,
                4 => {
                    let l1 = u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4 + l1;
                    let l2 = u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4 + l2;
                }
                _ => panic!("unknown zm tag {zm_tag}"),
            }
            if bytes[offset] == 2 && bytes[offset + 1] == 12 {
                if cname.starts_with("__jshred:") {
                    saw_fdbp_jshred = true;
                }
                if (bytes[offset + 2] & 0x10) != 0 {
                    saw_v2_str = true;
                }
            }
        }
        (saw_v2_str, has_cts1, saw_fdbp_jshred)
    };

    let tdir = dir.join("custom_tables").join("mr_v1_t");
    let segs_l1: Vec<PathBuf> = fs::read_dir(&tdir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert!(!segs_l1.is_empty());
    for p in &segs_l1 {
        let (saw_v2, has_cts1, _) = inspect_seg_v1_and_no_cts1(p);
        assert!(!saw_v2, "level-1 shard flush/compaction MUST write V1, not Compact V2: {p:?}");
        assert!(!has_cts1, "level-1 shard flush/compaction MUST omit CTS1 trailer: {p:?}");
    }

    // NDJSON shredded JSON ingest (`ingest_ndjson_json_column_no_wal`) with >= 1,024 rows
    // (exercising parallel `run_scoped_map`) while shard 0 is blocked at level 1 MUST emit
    // canonical V1 for promoted `__jshred:*` FDBP sub-columns!
    db.query("CREATE TABLE mr_json_t (payload JSON) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    let json_lines: Vec<String> = (0..1_200usize)
        .map(|i| format!(r#"{{"tag":"val_{:03}","n":{i}}}"#, i % 64))
        .collect();
    let json_refs: Vec<&[u8]> = json_lines.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("mr_json_t", "payload", &json_refs)
        .unwrap();
    let jdir = dir.join("custom_tables").join("mr_json_t");
    let jsegs_l1: Vec<PathBuf> = fs::read_dir(&jdir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert!(!jsegs_l1.is_empty());
    let mut saw_jshred_fdbp_l1 = false;
    for p in &jsegs_l1 {
        let (saw_v2, has_cts1, saw_fdbp_jshred) = inspect_seg_v1_and_no_cts1(p);
        saw_jshred_fdbp_l1 |= saw_fdbp_jshred;
        assert!(!saw_v2, "level-1 shard NDJSON JSON ingest MUST write V1, not Compact V2: {p:?}");
        assert!(!has_cts1, "level-1 shard NDJSON JSON ingest MUST omit CTS1 trailer: {p:?}");
    }
    assert!(
        saw_jshred_fdbp_l1,
        "NDJSON level-1 segment must actually contain a promoted __jshred:* FDBP sub-column"
    );

    // Once shard 0 advances to apply level 2, BOTH compaction AND NDJSON ingest emit Compact V2!
    db.custom_tables().set_shard_compact_v2_level1_blocked(0, false);
    db.query("INSERT INTO mr_v1_t VALUES (9999, 'entry_001')").unwrap();
    db.custom_tables().flush_all().unwrap();
    db.custom_tables().compact_table("mr_v1_t").unwrap();
    let segs_l2: Vec<PathBuf> = fs::read_dir(&tdir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert!(segs_l2.iter().any(|p| {
        let (saw_v2, has_cts1, _) = inspect_seg_v1_and_no_cts1(p);
        saw_v2 && has_cts1
    }));

    // Positive control on `mr_json_t` at level 2: promoted `__jshred:*` sub-column now emits V2 (`0x10`)!
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("mr_json_t", "payload", &json_refs)
        .unwrap();
    let jsegs_l2: Vec<PathBuf> = fs::read_dir(&jdir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert!(
        jsegs_l2.iter().any(|p| {
            let (saw_v2, _, saw_fdbp_jshred) = inspect_seg_v1_and_no_cts1(p);
            saw_fdbp_jshred && saw_v2
        }),
        "level-2 NDJSON ingest must emit Compact V2 (0x10) on promoted __jshred:* FDBP sub-columns"
    );
    drop(db);

    // Multi-shard reopen seeding test (`detect_multi_raft_level1_shards`):
    // Persist two shard dirs (`shard_0` and `shard_1`) with absent `apply_level.state` (= level 1).
    // On reopen, advancing ONLY `shard_0` to level 2 MUST keep V1 because `shard_1` was seeded!
    fs::create_dir_all(dir.join("multi_raft").join("shard_0")).unwrap();
    fs::create_dir_all(dir.join("multi_raft").join("shard_1")).unwrap();
    let db_reopen = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    })
    .unwrap();
    db_reopen
        .query("CREATE TABLE mr_reopen_t (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db_reopen
        .custom_tables()
        .set_shard_compact_v2_level1_blocked(0, false);
    let mut rvals = Vec::with_capacity(400);
    for i in 0..400usize {
        rvals.push(format!("({i}, 'reopen_{:03}')", i % 200));
    }
    db_reopen
        .query(&format!("INSERT INTO mr_reopen_t VALUES {}", rvals.join(",")))
        .unwrap();
    db_reopen.custom_tables().flush_all().unwrap();
    let rdir = dir.join("custom_tables").join("mr_reopen_t");
    let rsegs_partial: Vec<PathBuf> = fs::read_dir(&rdir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert!(!rsegs_partial.is_empty());
    for p in &rsegs_partial {
        let (saw_v2, has_cts1, _) = inspect_seg_v1_and_no_cts1(p);
        assert!(
            !saw_v2 && !has_cts1,
            "seeded shard_1 at level 1 must keep writes on V1 even after shard_0 reaches level 2: {p:?}"
        );
    }
    // Once shard_1 also reaches level 2, compaction resumes Compact V2 + CTS1!
    db_reopen
        .custom_tables()
        .set_shard_compact_v2_level1_blocked(1, false);
    db_reopen
        .query("INSERT INTO mr_reopen_t VALUES (9999, 'reopen_001')")
        .unwrap();
    db_reopen.custom_tables().flush_all().unwrap();
    db_reopen.custom_tables().compact_table("mr_reopen_t").unwrap();
    let rsegs_l2: Vec<PathBuf> = fs::read_dir(&rdir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert!(rsegs_l2.iter().any(|p| {
        let (saw_v2, has_cts1, _) = inspect_seg_v1_and_no_cts1(p);
        saw_v2 && has_cts1
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v2_superblock_boundary_backup_restore_and_bloom_coercion_parity() {
    let dir = temp_dir("sb_boundary_backup_bloom");
    let db = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    })
    .unwrap();
    // `entity_id` is non-`ORDER BY`, non-monotonic, high-cardinality, wide-span (> u32::MAX)
    // so every segment genuinely builds a `.ctb` split-block Bloom sidecar alongside V2 + CTS1.
    db.query(
        "CREATE TABLE sb_t (id Int64, entity_id Int64, u UInt64, f Float64, s String) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    let target_entity_id: i64 = 12_345_678_901_234i64;
    // Segment 1: exact superblock boundary dict.len() == 256; Segment 2: dict.len() == 257!
    for (seg, distinct_n) in [(0usize, 256usize), (1usize, 257usize)] {
        let mut vals = Vec::with_capacity(distinct_n * 2);
        for i in 0..(distinct_n * 2) {
            let k = i % distinct_n;
            let id = (seg as i64) * 10_000 + i as i64;
            let entity_id = if seg == 0 && i == 100 {
                target_entity_id
            } else {
                // Deterministic pseudo-random non-monotonic 64-bit value with span >> u32::MAX.
                let mixed = ((i as u64).wrapping_mul(6364136223846793005).wrapping_add(
                    (seg as u64).wrapping_mul(1442695040888963407).wrapping_add(1),
                ) >> 12) as i64;
                if i % 2 == 0 { mixed } else { -mixed }
            };
            let u_lit = if i == 0 {
                "'18446744073709551615'".to_string()
            } else {
                format!("{}", (i as u64) * 7)
            };
            let f = if i == 1 { 100.0 } else { (i as f64) * 0.5 };
            let s = if k == 0 || k == distinct_n - 1 {
                format!("sb_{seg}_boundary_{k:04}_needle")
            } else {
                format!("sb_{seg}_entry_{k:04}")
            };
            vals.push(format!("({id}, {entity_id}, {u_lit}, {f}, '{s}')"));
        }
        db.query(&format!("INSERT INTO sb_t VALUES {}", vals.join(",")))
            .unwrap();
        db.custom_tables().flush_table("sb_t").unwrap();
    }

    let count_ext = |table_dir: &std::path::Path, ext: &str| -> usize {
        fs::read_dir(table_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some(ext))
            .count()
    };
    let inspect_has_v2_and_cts1 = |table_dir: &std::path::Path| -> (bool, bool) {
        let mut saw_v2 = false;
        let mut saw_cts1 = false;
        for ent in fs::read_dir(table_dir).unwrap().flatten() {
            let p = ent.path();
            if p.extension().and_then(|x| x.to_str()) != Some("ctseg") {
                continue;
            }
            let bytes = fs::read(&p).unwrap();
            let dir_len = u32::from_le_bytes(bytes[56..60].try_into().unwrap()) as usize;
            let dir_bytes = &bytes[64..64 + dir_len];
            if dir_bytes.windows(4).any(|w| w == b"CTS1") {
                saw_cts1 = true;
            }
            let mut pos = 0usize;
            let col_count =
                u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            for _ in 0..col_count {
                pos += 4;
                let nlen =
                    u16::from_le_bytes(dir_bytes[pos..pos + 2].try_into().unwrap()) as usize;
                pos += 2 + nlen;
                let tlen =
                    u16::from_le_bytes(dir_bytes[pos..pos + 2].try_into().unwrap()) as usize;
                pos += 2 + tlen + 4;
                let offset =
                    u64::from_le_bytes(dir_bytes[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8 + 4 + 4 + 4;
                let zm_tag = dir_bytes[pos];
                pos += 1;
                match zm_tag {
                    0 => {}
                    1..=3 => pos += 16,
                    4 => {
                        let l1 = u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap())
                            as usize;
                        pos += 4 + l1;
                        let l2 = u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap())
                            as usize;
                        pos += 4 + l2;
                    }
                    _ => panic!("unknown zm tag {zm_tag}"),
                }
                if bytes[offset] == 2 && bytes[offset + 1] == 12 && (bytes[offset + 2] & 0x10) != 0
                {
                    saw_v2 = true;
                }
            }
        }
        (saw_v2, saw_cts1)
    };

    // Verify `.ctb`, Compact V2 (`0x10`), and `CTS1` actually exist on disk on `db`!
    let orig_tdir = dir.join("custom_tables").join("sb_t");
    assert_eq!(
        count_ext(&orig_tdir, "ctb"),
        2,
        "both sb_t segments must emit local .ctb split-block Bloom sidecars for entity_id"
    );
    assert_eq!(
        inspect_has_v2_and_cts1(&orig_tdir),
        (true, true),
        "sb_t segments must carry Compact V2 (0x10) and CTS1 directory trailers"
    );

    // Superblock boundary LIKE + `.ctb` entity_id bloom coercion edge cases vs CTE generic fallback!
    let q_ent_exact_f = format!("SELECT id, entity_id FROM sb_t WHERE entity_id = {target_entity_id}.0");
    let q_ent_exact_f_cte = format!(
        "WITH x AS (SELECT * FROM sb_t) SELECT id, entity_id FROM x WHERE entity_id = {target_entity_id}.0"
    );
    let q_ent_half_f = format!("SELECT id FROM sb_t WHERE entity_id = {target_entity_id}.5");
    let q_ent_half_f_cte =
        format!("WITH x AS (SELECT * FROM sb_t) SELECT id FROM x WHERE entity_id = {target_entity_id}.5");
    let q_ent_str = format!("SELECT id FROM sb_t WHERE entity_id = '{target_entity_id}'");
    let q_ent_str_cte =
        format!("WITH x AS (SELECT * FROM sb_t) SELECT id FROM x WHERE entity_id = '{target_entity_id}'");
    let q_ent_str_f = format!("SELECT id FROM sb_t WHERE entity_id = '{target_entity_id}.0'");
    let q_ent_str_f_cte =
        format!("WITH x AS (SELECT * FROM sb_t) SELECT id FROM x WHERE entity_id = '{target_entity_id}.0'");

    for (label, fast_sql, cte_sql) in [
        (
            "sb_boundary_like",
            "SELECT COUNT(*) FROM sb_t WHERE s LIKE '%needle%'",
            "WITH x AS (SELECT * FROM sb_t) SELECT COUNT(*) FROM x WHERE s LIKE '%needle%'",
        ),
        (
            "bloom_ctb_entity_float_exact",
            q_ent_exact_f.as_str(),
            q_ent_exact_f_cte.as_str(),
        ),
        (
            "bloom_ctb_entity_float_non_int",
            q_ent_half_f.as_str(),
            q_ent_half_f_cte.as_str(),
        ),
        (
            "bloom_ctb_entity_str_literal",
            q_ent_str.as_str(),
            q_ent_str_cte.as_str(),
        ),
        (
            "bloom_ctb_entity_str_float_literal",
            q_ent_str_f.as_str(),
            q_ent_str_f_cte.as_str(),
        ),
        (
            "bloom_ctb_entity_nan",
            "SELECT COUNT(*) FROM sb_t WHERE entity_id = (0.0 / 0.0)",
            "WITH x AS (SELECT * FROM sb_t) SELECT COUNT(*) FROM x WHERE entity_id = (0.0 / 0.0)",
        ),
        (
            "bloom_u64_eq_exact",
            "SELECT COUNT(*) FROM sb_t WHERE u = 7",
            "WITH x AS (SELECT * FROM sb_t) SELECT COUNT(*) FROM x WHERE u = 7",
        ),
        (
            "bloom_u64_eq_i64_max",
            "SELECT COUNT(*) FROM sb_t WHERE u = 9223372036854775807",
            "WITH x AS (SELECT * FROM sb_t) SELECT COUNT(*) FROM x WHERE u = 9223372036854775807",
        ),
        (
            "bloom_u64_eq_neg_one",
            "SELECT COUNT(*) FROM sb_t WHERE u = -1",
            "WITH x AS (SELECT * FROM sb_t) SELECT COUNT(*) FROM x WHERE u = -1",
        ),
    ] {
        db.custom_tables().clear_block_cache();
        let fast = db.query(fast_sql).unwrap();
        let cte = db.query(cte_sql).unwrap();
        assert_json_exact(label, &fast.rows, &cte.rows);
    }

    // 1. Export & restore into a fresh DB (backup round-trip of V2/CTS1/.ctb segments).
    let exported = db.custom_tables().export_state_bytes().unwrap();
    let restore_dir = temp_dir("sb_boundary_restore");
    let db2 = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&restore_dir)
    })
    .unwrap();
    db2.custom_tables()
        .import_state_bytes_with_id_remap(&exported)
        .unwrap();
    let restore_tdir = restore_dir.join("custom_tables").join("sb_t");
    assert!(
        count_ext(&restore_tdir, "ctb") >= 1,
        "backup/restore must preserve/rebuild local .ctb sidecars on restored segments"
    );
    let q_verify_like = "SELECT COUNT(*), SUM(STRLEN(s)) FROM sb_t WHERE s LIKE '%needle%'";
    let q_verify_agg = "SELECT COUNT(*), SUM(id), MIN(entity_id), MAX(entity_id) FROM sb_t";
    let q_verify_pt = format!("SELECT id, entity_id, s FROM sb_t WHERE entity_id = {target_entity_id}");
    let r_orig_like = db.query(q_verify_like).unwrap();
    let r_orig_agg = db.query(q_verify_agg).unwrap();
    let r_orig_pt = db.query(&q_verify_pt).unwrap();
    assert_eq!(r_orig_pt.rows.len(), 1);
    assert_json_exact(
        "v2_backup_restore_roundtrip",
        &db2.query(q_verify_like).unwrap().rows,
        &r_orig_like.rows,
    );
    assert_json_exact(
        "v2_backup_restore_ctb_point",
        &db2.query(&q_verify_pt).unwrap().rows,
        &r_orig_pt.rows,
    );

    // 2. Chunked snapshot-install round-trip (`stream_snapshot_chunks` -> `import_snapshot_chunk_bytes`).
    let mut chunks: Vec<String> = Vec::new();
    db.custom_tables()
        .stream_snapshot_chunks(256 * 1024, |c| {
            chunks.push(c);
            Ok(())
        })
        .unwrap();
    assert!(!chunks.is_empty());
    let snap_dir = temp_dir("sb_boundary_snapshot_install");
    let db_snap = TrajectDb::open(DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&snap_dir)
    })
    .unwrap();
    for chunk in &chunks {
        db_snap
            .custom_tables()
            .import_snapshot_chunk_bytes(chunk.as_bytes())
            .unwrap();
    }
    let snap_tdir = snap_dir.join("custom_tables").join("sb_t");
    assert!(
        count_ext(&snap_tdir, "ctb") >= 1,
        "chunked snapshot install must materialize local .ctb sidecars"
    );
    assert_eq!(
        inspect_has_v2_and_cts1(&snap_tdir),
        (true, true),
        "chunked snapshot install must preserve Compact V2 (0x10) and CTS1"
    );
    assert_json_exact(
        "v2_snapshot_install_like",
        &db_snap.query(q_verify_like).unwrap().rows,
        &r_orig_like.rows,
    );
    assert_json_exact(
        "v2_snapshot_install_cts1_agg",
        &db_snap.query(q_verify_agg).unwrap().rows,
        &r_orig_agg.rows,
    );
    assert_json_exact(
        "v2_snapshot_install_ctb_point",
        &db_snap.query(&q_verify_pt).unwrap().rows,
        &r_orig_pt.rows,
    );

    // 3. Object-store publish + `CustomTableStore::mount_from_object_store` + stateless read-only
    // `TrajectDb` replica reading published Compact V2 + `CTS1` segments directly from
    // `InMemoryObjectStore` (`.ctb` is a local-only optional sidecar and is not uploaded to S3;
    // remote replicas evaluate point filters cleanly against the remote V2 + CTS1 segments).
    let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let ct_prefix = "v2_ct_publish_test";
    let mkey = db
        .custom_tables()
        .publish_to_object_store(obj_store.as_ref(), ct_prefix, 1)
        .unwrap();
    let mounted = CustomTableStore::mount_from_object_store(
        Arc::clone(&obj_store),
        ct_prefix,
        Some(&mkey),
    )
    .unwrap();
    let remote_rows = mounted.scan_rows("sb_t", false).unwrap();
    assert_eq!(remote_rows.len(), (256 + 257) * 2);

    let s3_writer_dir = temp_dir("sb_v2_stateless_writer");
    let s3_reader_dir = temp_dir("sb_v2_stateless_reader");
    let s3_prefix = "v2_stateless_s3_cluster";
    let mut w_cfg = DbConfig::new(&s3_writer_dir);
    w_cfg.enable_query_cache = false;
    w_cfg.cold_store = Some(Arc::clone(&obj_store));
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = s3_prefix.to_string();
    let s3_writer = TrajectDb::open(w_cfg).unwrap();
    s3_writer
        .custom_tables()
        .import_state_bytes_with_id_remap(&exported)
        .unwrap();
    s3_writer.flush().unwrap();

    let mut r_cfg = DbConfig::new(&s3_reader_dir).with_read_only(true);
    r_cfg.enable_query_cache = false;
    r_cfg.cold_store = Some(Arc::clone(&obj_store));
    r_cfg.object_store_prefix = s3_prefix.to_string();
    let s3_reader = TrajectDb::open(r_cfg).unwrap();
    assert!(s3_reader.is_read_only());
    // Confirm the published objects on `obj_store` carry Compact V2 + `CTS1` (and no `.ctb`).
    let published_keys = obj_store.list(s3_prefix).unwrap();
    let remote_ctsegs: Vec<&String> = published_keys
        .iter()
        .filter(|k| k.ends_with(".ctseg"))
        .collect();
    assert!(!remote_ctsegs.is_empty());
    assert!(
        published_keys.iter().all(|k| !k.ends_with(".ctb")),
        ".ctb is a local-only sidecar and must not be uploaded to object storage"
    );
    let mut saw_remote_v2 = false;
    let mut saw_remote_cts1 = false;
    for k in remote_ctsegs {
        let bytes = obj_store.get(k).unwrap();
        let dir_len = u32::from_le_bytes(bytes[56..60].try_into().unwrap()) as usize;
        let dir_bytes = &bytes[64..64 + dir_len];
        if dir_bytes.windows(4).any(|w| w == b"CTS1") {
            saw_remote_cts1 = true;
        }
        let mut pos = 0usize;
        let col_count = u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        for _ in 0..col_count {
            pos += 4;
            let nlen = u16::from_le_bytes(dir_bytes[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2 + nlen;
            let tlen = u16::from_le_bytes(dir_bytes[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2 + tlen + 4;
            let offset = u64::from_le_bytes(dir_bytes[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8 + 4 + 4 + 4;
            let zm_tag = dir_bytes[pos];
            pos += 1;
            match zm_tag {
                0 => {}
                1..=3 => pos += 16,
                4 => {
                    let l1 =
                        u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4 + l1;
                    let l2 =
                        u32::from_le_bytes(dir_bytes[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4 + l2;
                }
                _ => panic!("unknown zm tag {zm_tag}"),
            }
            if bytes[offset] == 2 && bytes[offset + 1] == 12 && (bytes[offset + 2] & 0x10) != 0 {
                saw_remote_v2 = true;
            }
        }
    }
    assert!(
        saw_remote_v2 && saw_remote_cts1,
        "published S3 segments must carry Compact V2 (0x10) and CTS1"
    );
    assert_json_exact(
        "v2_stateless_s3_like",
        &s3_reader.query(q_verify_like).unwrap().rows,
        &r_orig_like.rows,
    );
    assert_json_exact(
        "v2_stateless_s3_cts1_agg",
        &s3_reader.query(q_verify_agg).unwrap().rows,
        &r_orig_agg.rows,
    );
    assert_json_exact(
        "v2_stateless_s3_entity_point",
        &s3_reader.query(&q_verify_pt).unwrap().rows,
        &r_orig_pt.rows,
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&restore_dir);
    let _ = fs::remove_dir_all(&snap_dir);
    let _ = fs::remove_dir_all(&s3_writer_dir);
    let _ = fs::remove_dir_all(&s3_reader_dir);
}


#[test]
fn span_bool_attr_sum_avg_and_median_parity() {
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::{Span, SpanKind, SpanStatus};

    let make_span = |seed: u8, model: &str, cost_usd: f64, cache_hit: Option<bool>| {
        let mut sp = Span {
            trace_id: TraceId([seed; 16]),
            span_id: SpanId([seed, 1, 0, 0, 0, 0, 0, 1]),
            name: format!("span_{seed}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: model.to_string(),
            cost_usd,
            start_ns: 1_700_000_000_000_000_000 + u64::from(seed) * 1_000,
            end_ns: 1_700_000_000_000_000_500 + u64::from(seed) * 1_000,
            ..Default::default()
        };
        if let Some(hit) = cache_hit {
            sp.attributes
                .insert("cache_hit".to_string(), JsonValue::Bool(hit));
        }
        sp
    };

    let assert_f64_near = |label: &str, v: &JsonValue, expected: f64| {
        let got = v
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: expected numeric value near {expected}, got {v:?}"));
        assert!(
            (got - expected).abs() < 1e-6,
            "{label}: expected {expected}, got {got} (raw={v:?})"
        );
    };

    // Part A: 3 spans (true, true, false) -> sum=2, avg~0.667, sumIf=2, avgIf~0.667, median=NULL,
    // before and after flush, both unmasked and masked WHERE.
    let dir_a = temp_dir("span_bool_3rows");
    let db_a = TrajectDb::open(DbConfig::new(&dir_a)).expect("open db_a");
    db_a.ingest_spans(vec![
        make_span(1, "m1", 0.10, Some(true)),
        make_span(2, "m1", 0.20, Some(true)),
        make_span(3, "m1", 0.30, Some(false)),
    ])
    .expect("ingest 3 spans");

    for phase in ["unflushed", "flushed"] {
        if phase == "flushed" {
            db_a.flush().expect("flush db_a");
        }
        let qr = db_a
            .query(
                "SELECT sum(cache_hit), avg(cache_hit), \
                        sumIf(cache_hit, cost_usd >= 0), avgIf(cache_hit, cost_usd >= 0), \
                        median(cache_hit), stddev(cache_hit), sum(cache_hit * cache_hit) \
                 FROM spans",
            )
            .expect("query 3-span bool aggs");
        assert_eq!(qr.rows.len(), 1, "{phase}: expected 1 row");
        assert_f64_near(&format!("{phase} sum(cache_hit)"), &qr.rows[0][0], 2.0);
        assert_f64_near(&format!("{phase} avg(cache_hit)"), &qr.rows[0][1], 2.0 / 3.0);
        assert_f64_near(&format!("{phase} sumIf(cache_hit)"), &qr.rows[0][2], 2.0);
        assert_f64_near(&format!("{phase} avgIf(cache_hit)"), &qr.rows[0][3], 2.0 / 3.0);
        assert_eq!(
            qr.rows[0][4],
            JsonValue::Null,
            "{phase}: median(cache_hit) must remain NULL"
        );
        assert_eq!(
            qr.rows[0][5],
            JsonValue::Null,
            "{phase}: stddev(cache_hit) must remain NULL"
        );
        assert_eq!(
            qr.rows[0][6],
            JsonValue::Null,
            "{phase}: sum(cache_hit * cache_hit) must remain NULL"
        );

        let qr_masked = db_a
            .query(
                "SELECT sum(cache_hit), avg(cache_hit), median(cache_hit) \
                 FROM spans WHERE cost_usd >= 0.15",
            )
            .expect("query masked bool aggs");
        assert_eq!(qr_masked.rows.len(), 1);
        assert_f64_near(&format!("{phase} masked sum"), &qr_masked.rows[0][0], 1.0);
        assert_f64_near(&format!("{phase} masked avg"), &qr_masked.rows[0][1], 0.5);
        assert_eq!(
            qr_masked.rows[0][2],
            JsonValue::Null,
            "{phase}: masked median(cache_hit) must remain NULL"
        );
    }

    // Part B: GROUP BY + NULLs + conditional filters before and after flush.
    let dir_b = temp_dir("span_bool_groupby_nulls");
    let db_b = TrajectDb::open(DbConfig::new(&dir_b)).expect("open db_b");
    db_b.ingest_spans(vec![
        make_span(10, "g1", 0.01, Some(true)),
        make_span(11, "g1", 0.10, Some(true)),
        make_span(12, "g1", 0.20, Some(false)),
        make_span(13, "g1", 0.30, None),
        make_span(14, "g2", 0.10, Some(false)),
        make_span(15, "g2", 0.20, None),
        make_span(16, "g3", 0.10, None),
    ])
    .expect("ingest grouped spans");

    for phase in ["unflushed", "flushed"] {
        if phase == "flushed" {
            db_b.flush().expect("flush db_b");
        }
        let qr = db_b
            .query(
                "SELECT model, sum(cache_hit), avg(cache_hit), \
                        sumIf(cache_hit, cost_usd >= 0.05), avgIf(cache_hit, cost_usd >= 0.05), \
                        median(cache_hit) \
                 FROM spans GROUP BY model ORDER BY model ASC",
            )
            .expect("query grouped bool aggs");
        assert_eq!(qr.rows.len(), 3, "{phase}: expected 3 groups");

        // g1: (true @ 0.01, true @ 0.10, false @ 0.20, NULL @ 0.30)
        assert_eq!(qr.rows[0][0], JsonValue::String("g1".into()));
        assert_f64_near(&format!("{phase} g1 sum"), &qr.rows[0][1], 2.0);
        assert_f64_near(&format!("{phase} g1 avg"), &qr.rows[0][2], 2.0 / 3.0);
        assert_f64_near(&format!("{phase} g1 sumIf"), &qr.rows[0][3], 1.0);
        assert_f64_near(&format!("{phase} g1 avgIf"), &qr.rows[0][4], 0.5);
        assert_eq!(qr.rows[0][5], JsonValue::Null);

        // g2: (false @ 0.10, NULL @ 0.20)
        assert_eq!(qr.rows[1][0], JsonValue::String("g2".into()));
        assert_f64_near(&format!("{phase} g2 sum"), &qr.rows[1][1], 0.0);
        assert_f64_near(&format!("{phase} g2 avg"), &qr.rows[1][2], 0.0);
        assert_f64_near(&format!("{phase} g2 sumIf"), &qr.rows[1][3], 0.0);
        assert_f64_near(&format!("{phase} g2 avgIf"), &qr.rows[1][4], 0.0);
        assert_eq!(qr.rows[1][5], JsonValue::Null);

        // g3: (NULL @ 0.10)
        assert_eq!(qr.rows[2][0], JsonValue::String("g3".into()));
        assert_eq!(qr.rows[2][1], JsonValue::Null);
        assert_eq!(qr.rows[2][2], JsonValue::Null);
        assert_f64_near(&format!("{phase} g3 sumIf"), &qr.rows[2][3], 0.0);
        assert_eq!(qr.rows[2][4], JsonValue::Null);
        assert_eq!(qr.rows[2][5], JsonValue::Null);
    }

    // Part C: Mixed-type attribute column (DecodedAttrColRepr::Map) with Bool + Int values.
    let dir_c = temp_dir("span_bool_mixed_map");
    let db_c = TrajectDb::open(DbConfig::new(&dir_c)).expect("open db_c");
    let mut mixed_1 = make_span(20, "mix", 0.10, None);
    mixed_1
        .attributes
        .insert("flag_mix".to_string(), JsonValue::Bool(true));
    let mut mixed_2 = make_span(21, "mix", 0.20, None);
    mixed_2
        .attributes
        .insert("flag_mix".to_string(), JsonValue::Bool(false));
    let mut mixed_3 = make_span(22, "mix", 0.30, None);
    mixed_3
        .attributes
        .insert("flag_mix".to_string(), JsonValue::Int(2));
    db_c.ingest_spans(vec![mixed_1, mixed_2, mixed_3])
        .expect("ingest mixed spans");
    for phase in ["unflushed", "flushed"] {
        if phase == "flushed" {
            db_c.flush().expect("flush db_c");
        }
        let qr = db_c
            .query(
                "SELECT sum(attributes.flag_mix), avg(attributes.flag_mix), \
                        median(attributes.flag_mix) FROM spans",
            )
            .expect("query mixed map bool aggs");
        assert_eq!(qr.rows.len(), 1);
        assert_f64_near(&format!("{phase} mixed sum"), &qr.rows[0][0], 3.0);
        assert_f64_near(&format!("{phase} mixed avg"), &qr.rows[0][1], 1.0);
        // median ignores Bool and sees only Int(2).
        assert_f64_near(&format!("{phase} mixed median"), &qr.rows[0][2], 2.0);
    }

    drop(db_a);
    drop(db_b);
    drop(db_c);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
}

#[test]
fn custom_table_json_and_final_bool_sum_avg_parity() {
    let assert_f64_near = |label: &str, v: &JsonValue, expected: f64| {
        let got = v
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: expected numeric value near {expected}, got {v:?}"));
        assert!(
            (got - expected).abs() < 1e-6,
            "{label}: expected {expected}, got {got} (raw={v:?})"
        );
    };

    let dir = temp_dir("ct_json_final_bool_sum_avg");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Plain MergeTree table `t (id Int64, ok Bool)` + grouped Nullable(Bool) table.
    db.query("CREATE TABLE t (id Int64, ok Bool) ENGINE = MergeTree ORDER BY id")
        .expect("create t");
    db.query("INSERT INTO t VALUES (1, true), (2, true), (3, false)")
        .expect("insert t");

    db.query(
        "CREATE TABLE t_grp (id Int64, g Int64, ok Nullable(Bool)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .expect("create t_grp");
    db.query(
        "INSERT INTO t_grp VALUES \
         (1, 1, true), (2, 1, true), (3, 1, false), (4, 1, NULL), \
         (5, 2, false), (6, 2, NULL), \
         (7, 3, NULL)",
    )
    .expect("insert t_grp");

    // 2. JSON column table `j (id Int64, data JSON)` + grouped JSON table with NULLs/missing paths.
    db.query("CREATE TABLE j (id Int64, data JSON) ENGINE = MergeTree ORDER BY id")
        .expect("create j");
    db.query(
        "INSERT INTO j VALUES \
         (1, '{\"ok\": true}'), \
         (2, '{\"ok\": true}'), \
         (3, '{\"ok\": false}')",
    )
    .expect("insert j");

    db.query("CREATE TABLE j_grp (id Int64, g String, data JSON) ENGINE = MergeTree ORDER BY id")
        .expect("create j_grp");
    db.query(
        "INSERT INTO j_grp VALUES \
         (1, 'g1', '{\"ok\": true}'), \
         (2, 'g1', '{\"ok\": true}'), \
         (3, 'g1', '{\"ok\": false}'), \
         (4, 'g1', '{}'), \
         (5, 'g2', '{\"ok\": false}'), \
         (6, 'g2', '{\"ok\": null}'), \
         (7, 'g3', '{}')",
    )
    .expect("insert j_grp");

    // 3. ReplacingMergeTree table `m (id Int64, ok Bool)` + grouped ReplacingMergeTree.
    db.query("CREATE TABLE m (id Int64, ok Bool) ENGINE = ReplacingMergeTree ORDER BY id")
        .expect("create m");
    db.query("INSERT INTO m VALUES (1, true), (2, true), (3, true)")
        .expect("insert m initial");
    db.query("INSERT INTO m VALUES (3, false)")
        .expect("insert m replacement");

    db.query(
        "CREATE TABLE m_grp (id Int64, g String, ok Nullable(Bool)) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    )
    .expect("create m_grp");
    db.query(
        "INSERT INTO m_grp VALUES \
         (1, 'g1', true), (2, 'g1', true), (3, 'g1', true), (4, 'g1', NULL), \
         (5, 'g2', false), (6, 'g2', NULL), \
         (7, 'g3', NULL)",
    )
    .expect("insert m_grp initial");
    db.query("INSERT INTO m_grp VALUES (3, 'g1', false)")
        .expect("insert m_grp replacement");

    // 4. Text-indexed table to exercise `execute_segment_ctidx_agg`.
    db.query(
        "CREATE TABLE t_idx (\
            id Int64, body String, ok Bool, \
            INDEX idx_body body TYPE text(tokenizer = 'splitByNonAlpha') GRANULARITY 1\
         ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create t_idx");
    db.query(
        "INSERT INTO t_idx VALUES \
         (1, 'alpha cache hit', true), \
         (2, 'beta cache hit', true), \
         (3, 'gamma cache hit', false), \
         (4, 'unrelated miss', true)",
    )
    .expect("insert t_idx");

    let check_all = |phase: &str| {
        let qr_t = db
            .query("SELECT sum(ok), avg(ok), median(ok), stddev(ok) FROM t")
            .expect("query t");
        assert_eq!(qr_t.rows.len(), 1, "{phase}: t rows");
        assert_eq!(qr_t.rows[0][0], JsonValue::Int(2), "{phase}: t sum(ok)");
        assert_f64_near(&format!("{phase}: t avg(ok)"), &qr_t.rows[0][1], 2.0 / 3.0);
        assert_eq!(qr_t.rows[0][2], JsonValue::Null, "{phase}: t median(ok)");
        assert_eq!(qr_t.rows[0][3], JsonValue::Null, "{phase}: t stddev(ok)");

        let qr_tg = db
            .query(
                "SELECT g, sum(ok), avg(ok), median(ok), stddev(ok) \
                 FROM t_grp GROUP BY g ORDER BY g ASC",
            )
            .expect("query t_grp");
        assert_eq!(qr_tg.rows.len(), 3, "{phase}: t_grp groups");
        assert_eq!(qr_tg.rows[0][0], JsonValue::Int(1));
        assert_eq!(qr_tg.rows[0][1], JsonValue::Int(2));
        assert_f64_near(&format!("{phase}: t_grp g=1 avg"), &qr_tg.rows[0][2], 2.0 / 3.0);
        assert_eq!(qr_tg.rows[0][3], JsonValue::Null);
        assert_eq!(qr_tg.rows[0][4], JsonValue::Null);
        assert_eq!(qr_tg.rows[1][0], JsonValue::Int(2));
        assert_eq!(qr_tg.rows[1][1], JsonValue::Int(0));
        assert_f64_near(&format!("{phase}: t_grp g=2 avg"), &qr_tg.rows[1][2], 0.0);
        assert_eq!(qr_tg.rows[1][3], JsonValue::Null);
        assert_eq!(qr_tg.rows[1][4], JsonValue::Null);
        assert_eq!(qr_tg.rows[2][0], JsonValue::Int(3));
        assert_eq!(qr_tg.rows[2][1], JsonValue::Null);
        assert_eq!(qr_tg.rows[2][2], JsonValue::Null);
        assert_eq!(qr_tg.rows[2][3], JsonValue::Null);
        assert_eq!(qr_tg.rows[2][4], JsonValue::Null);

        let qr_j = db
            .query("SELECT sum(data.ok), avg(data.ok), median(data.ok), stddev(data.ok) FROM j")
            .expect("query j");
        assert_eq!(qr_j.rows.len(), 1, "{phase}: j rows");
        assert_f64_near(&format!("{phase}: j sum(data.ok)"), &qr_j.rows[0][0], 2.0);
        assert_f64_near(&format!("{phase}: j avg(data.ok)"), &qr_j.rows[0][1], 2.0 / 3.0);
        assert_eq!(qr_j.rows[0][2], JsonValue::Null, "{phase}: j median(data.ok)");
        assert_eq!(qr_j.rows[0][3], JsonValue::Null, "{phase}: j stddev(data.ok)");

        let qr_jg = db
            .query(
                "SELECT g, sum(data.ok), avg(data.ok), median(data.ok), stddev(data.ok) \
                 FROM j_grp GROUP BY g ORDER BY g ASC",
            )
            .expect("query j_grp");
        assert_eq!(qr_jg.rows.len(), 3, "{phase}: j_grp groups");
        assert_eq!(qr_jg.rows[0][0], JsonValue::String("g1".into()));
        assert_f64_near(&format!("{phase}: j_grp g1 sum"), &qr_jg.rows[0][1], 2.0);
        assert_f64_near(&format!("{phase}: j_grp g1 avg"), &qr_jg.rows[0][2], 2.0 / 3.0);
        assert_eq!(qr_jg.rows[0][3], JsonValue::Null);
        assert_eq!(qr_jg.rows[0][4], JsonValue::Null);
        assert_eq!(qr_jg.rows[1][0], JsonValue::String("g2".into()));
        assert_f64_near(&format!("{phase}: j_grp g2 sum"), &qr_jg.rows[1][1], 0.0);
        assert_f64_near(&format!("{phase}: j_grp g2 avg"), &qr_jg.rows[1][2], 0.0);
        assert_eq!(qr_jg.rows[1][3], JsonValue::Null);
        assert_eq!(qr_jg.rows[1][4], JsonValue::Null);
        assert_eq!(qr_jg.rows[2][0], JsonValue::String("g3".into()));
        assert_eq!(qr_jg.rows[2][1], JsonValue::Null);
        assert_eq!(qr_jg.rows[2][2], JsonValue::Null);
        assert_eq!(qr_jg.rows[2][3], JsonValue::Null);
        assert_eq!(qr_jg.rows[2][4], JsonValue::Null);

        let qr_m = db
            .query("SELECT sum(ok), avg(ok), median(ok), stddev(ok) FROM m FINAL")
            .expect("query m FINAL");
        assert_eq!(qr_m.rows.len(), 1, "{phase}: m FINAL rows");
        assert_eq!(qr_m.rows[0][0], JsonValue::Int(2), "{phase}: m FINAL sum(ok)");
        assert_f64_near(&format!("{phase}: m FINAL avg(ok)"), &qr_m.rows[0][1], 2.0 / 3.0);
        assert_eq!(qr_m.rows[0][2], JsonValue::Null, "{phase}: m FINAL median(ok)");
        assert_eq!(qr_m.rows[0][3], JsonValue::Null, "{phase}: m FINAL stddev(ok)");

        let qr_mg = db
            .query(
                "SELECT g, sum(ok), avg(ok), median(ok), stddev(ok) \
                 FROM m_grp FINAL GROUP BY g ORDER BY g ASC",
            )
            .expect("query m_grp FINAL");
        assert_eq!(qr_mg.rows.len(), 3, "{phase}: m_grp FINAL groups");
        assert_eq!(qr_mg.rows[0][0], JsonValue::String("g1".into()));
        assert_eq!(qr_mg.rows[0][1], JsonValue::Int(2));
        assert_f64_near(&format!("{phase}: m_grp g1 avg"), &qr_mg.rows[0][2], 2.0 / 3.0);
        assert_eq!(qr_mg.rows[0][3], JsonValue::Null);
        assert_eq!(qr_mg.rows[0][4], JsonValue::Null);
        assert_eq!(qr_mg.rows[1][0], JsonValue::String("g2".into()));
        assert_eq!(qr_mg.rows[1][1], JsonValue::Int(0));
        assert_f64_near(&format!("{phase}: m_grp g2 avg"), &qr_mg.rows[1][2], 0.0);
        assert_eq!(qr_mg.rows[1][3], JsonValue::Null);
        assert_eq!(qr_mg.rows[1][4], JsonValue::Null);
        assert_eq!(qr_mg.rows[2][0], JsonValue::String("g3".into()));
        assert_eq!(qr_mg.rows[2][1], JsonValue::Null);
        assert_eq!(qr_mg.rows[2][2], JsonValue::Null);
        assert_eq!(qr_mg.rows[2][3], JsonValue::Null);
        assert_eq!(qr_mg.rows[2][4], JsonValue::Null);

        let qr_idx = db
            .query(
                "SELECT sum(ok), avg(ok), median(ok), stddev(ok) \
                 FROM t_idx WHERE hasToken(body, 'cache')",
            )
            .expect("query t_idx");
        assert_eq!(qr_idx.rows.len(), 1, "{phase}: t_idx rows");
        assert_eq!(qr_idx.rows[0][0], JsonValue::Int(2), "{phase}: t_idx sum(ok)");
        assert_f64_near(&format!("{phase}: t_idx avg(ok)"), &qr_idx.rows[0][1], 2.0 / 3.0);
        assert_eq!(qr_idx.rows[0][2], JsonValue::Null, "{phase}: t_idx median(ok)");
        assert_eq!(qr_idx.rows[0][3], JsonValue::Null, "{phase}: t_idx stddev(ok)");
    };

    check_all("before_flush");
    db.custom_tables().flush_all().expect("flush all custom tables");
    assert!(
        db.custom_tables()
            .resolve_json_subcol("j", "data", "ok")
            .is_some(),
        "j.data.ok must be promoted to a shredded JSON sub-column after flush"
    );
    assert!(
        db.custom_tables()
            .resolve_json_subcol("j_grp", "data", "ok")
            .is_some(),
        "j_grp.data.ok must be promoted to a shredded JSON sub-column after flush"
    );
    check_all("after_flush");

    // Add a second segment to `t_grp` and `j_grp` (sparse segment for `j_grp` with no `ok` key),
    // flush, and test multi-segment unordered `LIMIT` (exercises 2-phase probe decline) plus
    // `OPTIMIZE TABLE ... FINAL`.
    db.query("INSERT INTO t_grp VALUES (8, 4, true), (9, 4, false)")
        .expect("insert t_grp seg 2");
    db.query("INSERT INTO j_grp VALUES (8, 'g4', '{\"other\": 1}')")
        .expect("insert j_grp sparse seg 2");
    db.custom_tables().flush_all().expect("flush second segments");
    assert!(
        db.custom_tables()
            .resolve_json_subcol("j_grp", "data", "ok")
            .is_some(),
        "j_grp.data.ok must stay promoted across sparse second segment"
    );

    let qr_lim = db
        .query("SELECT g, sum(ok), avg(ok) FROM t_grp GROUP BY g LIMIT 2")
        .expect("query t_grp multi-seg unordered LIMIT 2");
    assert_eq!(qr_lim.rows.len(), 2);
    for row in &qr_lim.rows {
        let JsonValue::Int(gid) = row[0] else {
            panic!("expected int g, got {:?}", row[0]);
        };
        match gid {
            1 => {
                assert_eq!(row[1], JsonValue::Int(2));
                assert_f64_near("lim g=1 avg", &row[2], 2.0 / 3.0);
            }
            2 => {
                assert_eq!(row[1], JsonValue::Int(0));
                assert_f64_near("lim g=2 avg", &row[2], 0.0);
            }
            3 => {
                assert_eq!(row[1], JsonValue::Null);
                assert_eq!(row[2], JsonValue::Null);
            }
            4 => {
                assert_eq!(row[1], JsonValue::Int(1));
                assert_f64_near("lim g=4 avg", &row[2], 0.5);
            }
            other => panic!("unexpected group {other}"),
        }
    }

    let qr_jg_sparse = db
        .query("SELECT g, sum(data.ok), avg(data.ok) FROM j_grp WHERE g = 'g4' GROUP BY g")
        .expect("query j_grp sparse seg");
    assert_eq!(qr_jg_sparse.rows.len(), 1);
    assert_eq!(qr_jg_sparse.rows[0][1], JsonValue::Null);
    assert_eq!(qr_jg_sparse.rows[0][2], JsonValue::Null);

    db.query("OPTIMIZE TABLE m FINAL").expect("optimize m FINAL");
    db.query("OPTIMIZE TABLE m_grp FINAL")
        .expect("optimize m_grp FINAL");
    let qr_m_opt = db
        .query("SELECT sum(ok), avg(ok), median(ok), stddev(ok) FROM m FINAL")
        .expect("query m FINAL after optimize");
    assert_eq!(qr_m_opt.rows[0][0], JsonValue::Int(2));
    assert_f64_near("after_optimize m FINAL avg", &qr_m_opt.rows[0][1], 2.0 / 3.0);
    assert_eq!(qr_m_opt.rows[0][2], JsonValue::Null);
    assert_eq!(qr_m_opt.rows[0][3], JsonValue::Null);

    let qr_mg_opt = db
        .query(
            "SELECT g, sum(ok), avg(ok), median(ok), stddev(ok) \
             FROM m_grp FINAL GROUP BY g ORDER BY g ASC",
        )
        .expect("query m_grp FINAL after optimize");
    assert_eq!(qr_mg_opt.rows.len(), 3);
    assert_eq!(qr_mg_opt.rows[0][1], JsonValue::Int(2));
    assert_f64_near("after_optimize m_grp g1 avg", &qr_mg_opt.rows[0][2], 2.0 / 3.0);
    assert_eq!(qr_mg_opt.rows[0][3], JsonValue::Null);
    assert_eq!(qr_mg_opt.rows[0][4], JsonValue::Null);
    assert_eq!(qr_mg_opt.rows[1][1], JsonValue::Int(0));
    assert_f64_near("after_optimize m_grp g2 avg", &qr_mg_opt.rows[1][2], 0.0);
    assert_eq!(qr_mg_opt.rows[2][1], JsonValue::Null);
    assert_eq!(qr_mg_opt.rows[2][2], JsonValue::Null);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
