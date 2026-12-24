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
    CustomTableStore, ct_sota_fast_path_hits, with_ct_2pass_dup_min_rows_for_test,
    with_ct_int_expr_legacy_for_test,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_col_sota_parity_{tag}_{}_{id}",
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
fn columnar_sota_strict_cte_parity_engagement_and_replicated_stand_down() {
    let dir = temp_dir("strict_cte_parity");
    let cfg = DbConfig {
        enable_query_cache: false,
        ..DbConfig::new(&dir)
    };
    let db = TrajectDb::open(cfg).unwrap();
    build_multi_segment_table(&db, "events_sota", false);

    // Every query exercises one or more new columnar SOTA fast paths (`expect_engaged = true`
    // for ALL 18/18 cases!) and is verified against:
    // 1. Generic CTE fallback (`WITH x AS (SELECT * FROM events_sota) ...`),
    // 2. Replicated-apply stand-down (`with_ct_int_expr_legacy_for_test(true)` + `ApplyLevelScope(1)`),
    // 3. Strict typed JSON equality (`Int != Float`).
    let cases: &[(&str, &str, &str, bool)] = &[
        (
            "cts1_ungrouped_meta",
            "SELECT COUNT(*), SUM(val), AVG(val), MIN(val), MAX(val), SUM(grp_i + 7), COUNT(opt_i) FROM events_sota",
            "WITH x AS (SELECT * FROM events_sota) SELECT COUNT(*), SUM(val), AVG(val), MIN(val), MAX(val), SUM(grp_i + 7), COUNT(opt_i) FROM x",
            true,
        ),
        (
            "v2_char_len_utf8_having",
            "SELECT grp_i, AVG(STRLEN(url)) AS l, COUNT(*) AS c FROM events_sota WHERE url <> '' GROUP BY grp_i HAVING COUNT(*) > 5 ORDER BY l DESC, grp_i ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT grp_i, AVG(STRLEN(url)) AS l, COUNT(*) AS c FROM x WHERE url <> '' GROUP BY grp_i HAVING COUNT(*) > 5 ORDER BY l DESC, grp_i ASC LIMIT 10",
            true,
        ),
        (
            "count_distinct_int_ungrouped_uid",
            "SELECT COUNT(DISTINCT uid) FROM events_sota",
            "WITH x AS (SELECT * FROM events_sota) SELECT COUNT(DISTINCT uid) FROM x",
            true,
        ),
        (
            "count_distinct_int_ungrouped_nullable",
            "SELECT COUNT(DISTINCT opt_i) FROM events_sota",
            "WITH x AS (SELECT * FROM events_sota) SELECT COUNT(DISTINCT opt_i) FROM x",
            true,
        ),
        (
            "count_distinct_str_ungrouped",
            "SELECT COUNT(DISTINCT url) FROM events_sota",
            "WITH x AS (SELECT * FROM events_sota) SELECT COUNT(DISTINCT url) FROM x",
            true,
        ),
        (
            "1int_count_distinct_int_topk",
            "SELECT grp_i, COUNT(DISTINCT uid) AS u FROM events_sota GROUP BY grp_i ORDER BY u DESC, grp_i ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_sota) SELECT grp_i, COUNT(DISTINCT uid) AS u FROM x GROUP BY grp_i ORDER BY u DESC, grp_i ASC LIMIT 8",
            true,
        ),
        (
            "1int_count_distinct_int_non_dist_order",
            "SELECT grp_i, SUM(val) AS s, COUNT(*) AS c, COUNT(DISTINCT uid) AS u FROM events_sota GROUP BY grp_i ORDER BY c DESC, grp_i ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_sota) SELECT grp_i, SUM(val) AS s, COUNT(*) AS c, COUNT(DISTINCT uid) AS u FROM x GROUP BY grp_i ORDER BY c DESC, grp_i ASC LIMIT 8",
            true,
        ),
        (
            "1str_count_distinct_int_pigeonhole",
            "SELECT phrase, COUNT(DISTINCT uid) AS u FROM events_sota WHERE phrase <> '' GROUP BY phrase ORDER BY u DESC, phrase ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_sota) SELECT phrase, COUNT(DISTINCT uid) AS u FROM x WHERE phrase <> '' GROUP BY phrase ORDER BY u DESC, phrase ASC LIMIT 8",
            true,
        ),
        (
            "1str_topk_pigeonhole_and_const_key",
            "SELECT 1, url, COUNT(*) AS c FROM events_sota GROUP BY 1, url ORDER BY c DESC, url ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT 1, url, COUNT(*) AS c FROM x GROUP BY 1, url ORDER BY c DESC, url ASC LIMIT 10",
            true,
        ),
        (
            "dict_counts_like_utf8_and_not_like",
            "SELECT COUNT(*) FROM events_sota WHERE phrase LIKE '%café%'",
            "WITH x AS (SELECT * FROM events_sota) SELECT COUNT(*) FROM x WHERE phrase LIKE '%café%'",
            true,
        ),
        (
            "dict_counts_not_like_needle",
            "SELECT COUNT(*) FROM events_sota WHERE url NOT LIKE '%needle%'",
            "WITH x AS (SELECT * FROM events_sota) SELECT COUNT(*) FROM x WHERE url NOT LIKE '%needle%'",
            true,
        ),
        (
            "1str_like_agg_utf8",
            "SELECT phrase, COUNT(*) AS c, SUM(val) AS s FROM events_sota WHERE phrase LIKE '%needle%' GROUP BY phrase ORDER BY c DESC, phrase ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_sota) SELECT phrase, COUNT(*) AS c, SUM(val) AS s FROM x WHERE phrase LIKE '%needle%' GROUP BY phrase ORDER BY c DESC, phrase ASC LIMIT 8",
            true,
        ),
        (
            "1int_1str_not_empty_topk",
            "SELECT grp_i, phrase, COUNT(*) AS c FROM events_sota WHERE phrase <> '' GROUP BY grp_i, phrase ORDER BY c DESC, grp_i ASC, phrase ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT grp_i, phrase, COUNT(*) AS c FROM x WHERE phrase <> '' GROUP BY grp_i, phrase ORDER BY c DESC, grp_i ASC, phrase ASC LIMIT 10",
            true,
        ),
        (
            "shape_d_3key_with_empty_strings",
            "SELECT uid, phrase, grp_i, COUNT(*) AS c FROM events_sota GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT uid, phrase, grp_i, COUNT(*) AS c FROM x GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            true,
        ),
        (
            "2int_high_card_topk_2pass_dup",
            "SELECT uid, grp_i, COUNT(*) AS c, SUM(val) AS s FROM events_sota GROUP BY uid, grp_i ORDER BY c DESC, uid ASC, grp_i ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT uid, grp_i, COUNT(*) AS c, SUM(val) AS s FROM x GROUP BY uid, grp_i ORDER BY c DESC, uid ASC, grp_i ASC LIMIT 10",
            true,
        ),
        (
            "regexp_replace_having_with_newlines_and_utf8",
            "SELECT REGEXP_REPLACE(referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, AVG(STRLEN(referer)) AS l, COUNT(*) AS c, MIN(referer) FROM events_sota WHERE referer <> '' GROUP BY k HAVING COUNT(*) > 10 ORDER BY l DESC, k ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT REGEXP_REPLACE(referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, AVG(STRLEN(referer)) AS l, COUNT(*) AS c, MIN(referer) FROM x WHERE referer <> '' GROUP BY k HAVING COUNT(*) > 10 ORDER BY l DESC, k ASC LIMIT 10",
            true,
        ),
        (
            "fd_group_by_key_elimination",
            "SELECT grp_i, grp_i - 1, grp_i - 2, COUNT(*) AS c FROM events_sota GROUP BY grp_i, grp_i - 1, grp_i - 2 ORDER BY c DESC, grp_i ASC LIMIT 8",
            "WITH x AS (SELECT * FROM events_sota) SELECT grp_i, grp_i - 1, grp_i - 2, COUNT(*) AS c FROM x GROUP BY grp_i, grp_i - 1, grp_i - 2 ORDER BY c DESC, grp_i ASC LIMIT 8",
            true,
        ),
        (
            "nullable_str_group_by_and_count_distinct",
            "SELECT opt_s, COUNT(*) AS c, COUNT(DISTINCT opt_i) AS d FROM events_sota GROUP BY opt_s ORDER BY c DESC, opt_s ASC LIMIT 10",
            "WITH x AS (SELECT * FROM events_sota) SELECT opt_s, COUNT(*) AS c, COUNT(DISTINCT opt_i) AS d FROM x GROUP BY opt_s ORDER BY c DESC, opt_s ASC LIMIT 10",
            true,
        ),
    ];

    let mut total_engaged = 0u64;
    for &(label, fast_sql, cte_sql, expect_engaged) in cases {
        // Clear block cache before each case so cold V2 partial-pread paths (`V2_CHAR_LENS`,
        // `V2_SUPERBLOCKS`, etc.) are not shadowed by the prior iteration's `SELECT *` CTE scan!
        db.custom_tables().clear_block_cache();
        let hits_before = ct_sota_fast_path_hits();
        let fast_res = with_ct_2pass_dup_min_rows_for_test(1000, || db.query(fast_sql).unwrap());
        let hits_after = ct_sota_fast_path_hits();
        if expect_engaged {
            assert!(
                hits_after > hits_before,
                "[{label}] expected SOTA fast path to engage (non-vacuous check), hits stayed at {hits_before}"
            );
        }
        total_engaged += hits_after - hits_before;

        let cte_res = db.query(cte_sql).unwrap();
        assert_json_exact(label, &fast_res.rows, &cte_res.rows);

        // Replicated-apply stand-down check: under ApplyLevelScope(1) + legacy replicated apply,
        // ZERO SOTA fast paths may engage and output MUST match bit-for-bit!
        let repl_before = ct_sota_fast_path_hits();
        let repl_res = with_ct_2pass_dup_min_rows_for_test(1000, || {
            with_ct_int_expr_legacy_for_test(true, || {
                let _lvl = ApplyLevelScope::enter(1);
                db.query(fast_sql).unwrap()
            })
        });
        let repl_after = ct_sota_fast_path_hits();
        assert_eq!(
            repl_after, repl_before,
            "[{label}] SOTA fast path must stand down during replicated apply"
        );
        assert_json_exact(&format!("{label}_replicated"), &repl_res.rows, &cte_res.rows);
    }
    assert!(
        total_engaged >= cases.len() as u64,
        "expected >= {} distinct SOTA fast-path engagements, got {total_engaged}",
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
            "INSERT INTO events_sota VALUES \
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
        let hits_before = ct_sota_fast_path_hits();
        let r_shaped = ok_db
            .query(
                "SELECT uid, phrase, grp_i, COUNT(*) AS c \
                 FROM big_mem_t GROUP BY uid, phrase, grp_i ORDER BY c DESC, uid ASC, phrase ASC, grp_i ASC LIMIT 10",
            )
            .unwrap();
        assert!(
            ct_sota_fast_path_hits() > hits_before,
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
fn custom_table_from_column_alias_where_projection_and_topk() {
    let dir = temp_dir("from_col_alias");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE t_alias (a Int64, b Int64) ENGINE = MergeTree ORDER BY a")
        .unwrap();
    db.query("INSERT INTO t_alias VALUES (10, 20), (5, 1)")
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("t_alias").unwrap();
        }
        // Positive control without column aliases.
        let ctrl = db
            .query("SELECT a, b FROM t_alias ORDER BY a")
            .unwrap()
            .rows;
        assert_eq!(
            ctrl,
            vec![
                vec![JsonValue::Int(5), JsonValue::Int(1)],
                vec![JsonValue::Int(10), JsonValue::Int(20)],
            ],
            "{phase}: positive control without column alias list"
        );

        // Projection pruning must not drop physical column `a` when selecting alias `b`.
        let proj = db
            .query("SELECT b FROM t_alias AS x(b, a) ORDER BY b")
            .unwrap()
            .rows;
        assert_eq!(
            proj,
            vec![vec![JsonValue::Int(5)], vec![JsonValue::Int(10)]],
            "{phase}: SELECT b FROM t_alias AS x(b, a)"
        );

        // WHERE predicate on aliased column `b` must filter physical column `a`, not `b`.
        let filtered = db
            .query("SELECT a FROM t_alias AS x(b, a) WHERE b = 10")
            .unwrap()
            .rows;
        assert_eq!(
            filtered,
            vec![vec![JsonValue::Int(20)]],
            "{phase}: SELECT a FROM t_alias AS x(b, a) WHERE b = 10"
        );

        // Qualified alias WHERE predicate.
        let qual_filtered = db
            .query("SELECT x.a FROM t_alias AS x(b, a) WHERE x.b = 10")
            .unwrap()
            .rows;
        assert_eq!(
            qual_filtered,
            vec![vec![JsonValue::Int(20)]],
            "{phase}: SELECT x.a FROM t_alias AS x(b, a) WHERE x.b = 10"
        );

        // Top-K ORDER BY + LIMIT must sort by aliased column `b` (physical `a`).
        let topk = db
            .query("SELECT b, a FROM t_alias AS x(b, a) ORDER BY b LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            topk,
            vec![vec![JsonValue::Int(5), JsonValue::Int(1)]],
            "{phase}: ORDER BY b LIMIT 1 with swapped column aliases"
        );

        // Fast aggregate must also respect column alias list.
        let agg = db
            .query("SELECT SUM(b) FROM t_alias AS x(b, a)")
            .unwrap()
            .rows;
        assert_eq!(
            agg,
            vec![vec![JsonValue::Int(15)]],
            "{phase}: SUM(b) with swapped column aliases"
        );
    }

    // Type-swapped schema (`prepare_numeric_predicates`), JOIN column aliases, BM25 Top-K,
    // and live SQL VIEW semi-join pushdown must all respect FROM/JOIN column aliases.
    db.query("CREATE TABLE t_swp (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_swp VALUES (1, 'alpha'), (2, 'beta')")
        .unwrap();
    db.query("CREATE TABLE t_rhs (k Int64, v Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO t_rhs VALUES (10, 100), (20, 200)")
        .unwrap();
    db.custom_tables().flush_table("t_swp").unwrap();
    db.custom_tables().flush_table("t_rhs").unwrap();

    // Swapping `(id Int64, label String)` to `(label, id)` must filter string `'alpha'` on alias
    // `id` (physical `label`) and numeric `2` on alias `label` (physical `id`).
    let swp_rows = db
        .query("SELECT label, id FROM t_swp AS s(label, id) WHERE label = 2")
        .unwrap()
        .rows;
    assert_eq!(
        swp_rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("beta".into())]]
    );

    // INNER JOIN + aggregation with swapped left column aliases and swapped right column aliases.
    let ij_rows = db
        .query(
            "SELECT x.b, SUM(r.k) FROM t_alias AS x(b, a) \
             INNER JOIN t_rhs AS r(v, k) ON x.b = r.v \
             GROUP BY x.b ORDER BY x.b",
        )
        .unwrap()
        .rows;
    assert_eq!(ij_rows, vec![vec![JsonValue::Int(10), JsonValue::Int(100)]]);

    // LEFT JOIN + COUNT with swapped right column aliases.
    let lj_rows = db
        .query(
            "SELECT x.b, COUNT(r.k) FROM t_alias AS x(b, a) \
             LEFT JOIN t_rhs AS r(v, k) ON x.b = r.v \
             GROUP BY x.b ORDER BY x.b",
        )
        .unwrap()
        .rows;
    assert_eq!(
        lj_rows,
        vec![
            vec![JsonValue::Int(5), JsonValue::Int(0)],
            vec![JsonValue::Int(10), JsonValue::Int(1)],
        ]
    );

    // COUNT(DISTINCT ...) semi-join with swapped column aliases.
    let dj_rows = db
        .query(
            "SELECT COUNT(DISTINCT x.b) FROM t_alias AS x(b, a) \
             INNER JOIN t_rhs AS r(v, k) ON x.b = r.v",
        )
        .unwrap()
        .rows;
    assert_eq!(dj_rows, vec![vec![JsonValue::Int(1)]]);

    // BM25 Top-K fast path with swapped `(id, label)` aliases must score aliased `id` (physical
    // `label`), not physical `id`.
    let bm25_rows = db
        .query(
            "SELECT label, id FROM t_swp AS s(label, id) \
             ORDER BY BM25_SCORE(id, 'alpha') DESC LIMIT 1",
        )
        .unwrap()
        .rows;
    assert_eq!(
        bm25_rows,
        vec![vec![JsonValue::Int(1), JsonValue::String("alpha".into())]]
    );

    // Live SQL VIEW semi-join pushdown must not push physical column `b` when FROM aliases swap
    // `(a, b)` to `(b, a)`.
    db.query("CREATE VIEW v_rhs_live AS SELECT k AS r_key, v AS r_val FROM t_rhs")
        .unwrap();
    let lv_rows = db
        .query(
            "SELECT x.b, x.a, v.r_val FROM t_alias AS x(b, a) \
             INNER JOIN v_rhs_live AS v ON x.b = v.r_key \
             WHERE v.r_val = 100",
        )
        .unwrap()
        .rows;
    assert_eq!(
        lv_rows,
        vec![vec![
            JsonValue::Int(10),
            JsonValue::Int(20),
            JsonValue::Int(100),
        ]]
    );

    // Level-2 vs level-3 determinism check for FROM column aliases.
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let l2_proj = db
            .query("SELECT b FROM t_alias AS x(b, a) ORDER BY b")
            .unwrap()
            .rows;
        assert_eq!(
            l2_proj,
            vec![vec![JsonValue::Null], vec![JsonValue::Null]],
            "level-2 apply must preserve pre-level-3 projection behavior"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let l3_proj = db
            .query("SELECT b FROM t_alias AS x(b, a) ORDER BY b")
            .unwrap()
            .rows;
        assert_eq!(
            l3_proj,
            vec![vec![JsonValue::Int(5)], vec![JsonValue::Int(10)]],
            "level-3 apply must match direct query for swapped FROM column aliases"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn variant_column_selects_exact_fit_member_before_first_kind() {
    let dir = temp_dir("variant_exact_fit");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query(
        "CREATE TABLE v_fit (\
            id Int64, \
            x Variant(UInt8, Int64), \
            y Variant(UInt64, Int64), \
            z Variant(Array(UInt8), Array(Int64)), \
            f Variant(Float32, Float64), \
            s Variant(FixedString(4), String), \
            m Variant(Map(Int64, UInt8), Map(Int64, Int64)), \
            mb Variant(Map(Bool, UInt8), Map(Bool, Int64))\
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO v_fit VALUES \
         (1, 300, -5, [300], 1.1, 'hello world', map('1', 300), map('true', 300)), \
         (2, 42, 7, [10], 1.5, 'ok', map('1', 10), map('false', 7))",
    )
    .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("v_fit").unwrap();
        }
        let rows = db
            .query("SELECT id, x, y, z, f, s, m, mb FROM v_fit ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 2, "{phase}: row count");

        // Row 1 requires the wider second member of each Variant to store without loss.
        assert_eq!(rows[0][1], JsonValue::Int(300), "{phase}: x Variant(UInt8, Int64)");
        assert_eq!(rows[0][2], JsonValue::Int(-5), "{phase}: y Variant(UInt64, Int64)");
        assert_eq!(
            rows[0][3],
            JsonValue::Array(vec![JsonValue::Int(300)]),
            "{phase}: z Variant(Array(UInt8), Array(Int64))"
        );
        assert_eq!(rows[0][4], JsonValue::Float(1.1), "{phase}: f Variant(Float32, Float64)");
        assert_eq!(
            rows[0][5],
            JsonValue::String("hello world".into()),
            "{phase}: s Variant(FixedString(4), String)"
        );
        let mut exp_m1 = std::collections::BTreeMap::new();
        exp_m1.insert("1".to_string(), JsonValue::Int(300));
        assert_eq!(
            rows[0][6],
            JsonValue::Object(exp_m1),
            "{phase}: m Variant(Map(Int64, UInt8), Map(Int64, Int64))"
        );
        let mut exp_mb1 = std::collections::BTreeMap::new();
        exp_mb1.insert("true".to_string(), JsonValue::Int(300));
        assert_eq!(
            rows[0][7],
            JsonValue::Object(exp_mb1),
            "{phase}: mb Variant(Map(Bool, UInt8), Map(Bool, Int64))"
        );

        // Positive control: Row 2 fits the first member of every Variant cleanly.
        assert_eq!(rows[1][1], JsonValue::Int(42), "{phase}: control x");
        assert_eq!(rows[1][2], JsonValue::Int(7), "{phase}: control y");
        assert_eq!(
            rows[1][3],
            JsonValue::Array(vec![JsonValue::Int(10)]),
            "{phase}: control z"
        );
        assert_eq!(rows[1][4], JsonValue::Float(1.5), "{phase}: control f");
        assert_eq!(rows[1][5], JsonValue::String("ok".into()), "{phase}: control s");
    }

    // Level-2 vs level-3 determinism check: level 2 keeps prior-release declared-order clamping,
    // while level 3 selects exact-fit members losslessly.
    db.query(
        "CREATE TABLE v_fit_lvl (id Int64, x Variant(UInt8, Int64), y Variant(UInt64, Int64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        db.query("INSERT INTO v_fit_lvl VALUES (1, 300, -5)").unwrap();
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        db.query("INSERT INTO v_fit_lvl VALUES (2, 300, -5)").unwrap();
    }
    let lvl_rows = db
        .query("SELECT id, x, y FROM v_fit_lvl ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        lvl_rows[0],
        vec![JsonValue::Int(1), JsonValue::Int(255), JsonValue::Int(0)],
        "level-2 apply must preserve prior-release declared-order clamping"
    );
    assert_eq!(
        lvl_rows[1],
        vec![JsonValue::Int(2), JsonValue::Int(300), JsonValue::Int(-5)],
        "level-3 apply must preserve exact-fit Variant dispatch"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn variant_level2_snapshot_export_and_node_local_rewrites_preserve_declared_order() {
    let dir = temp_dir("variant_l2_snap_and_rewrites");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Snapshot export (`stream_snapshot_chunks_at_level` + `export_state_bytes_with_internal_floats`)
    //    on an evolved segment (`Int64` -> `Variant(UInt8, Int64)`): level 2 must coerce `300`
    //    using declared-order `UInt8` clamping (`255`), while level 3 selects exact-fit `Int64`
    //    (`300`).
    db.query("CREATE TABLE v_ev_exp (id Int64, x Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO v_ev_exp VALUES (1, 300)").unwrap();
    db.custom_tables().flush_table("v_ev_exp").unwrap();
    db.query("ALTER TABLE v_ev_exp MODIFY COLUMN x Variant(UInt8, Int64)")
        .unwrap();

    let extract_exported_x = |chunks: &[String]| -> i64 {
        for c in chunks {
            let v = trajectdb::codec::json::parse(c).unwrap();
            if v.get("table").and_then(|t| t.as_str()) == Some("v_ev_exp")
                && let Some(rows) = v.get("rows").and_then(|r| r.as_array())
                && let Some(first) = rows.first()
            {
                return first
                    .get("data")
                    .and_then(|d| d.get("x"))
                    .and_then(|x| x.as_i64())
                    .expect("exported x must be Int");
            }
        }
        panic!("v_ev_exp row chunk not found in {chunks:?}");
    };

    let mut l2_chunks = Vec::new();
    db.custom_tables()
        .stream_snapshot_chunks_at_level(64 * 1024, 2, |c| {
            l2_chunks.push(c);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        extract_exported_x(&l2_chunks),
        255,
        "level-2 snapshot export must preserve declared-order Variant clamping"
    );

    let mut l3_chunks = Vec::new();
    db.custom_tables()
        .stream_snapshot_chunks_at_level(64 * 1024, 3, |c| {
            l3_chunks.push(c);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        extract_exported_x(&l3_chunks),
        300,
        "level-3 snapshot export must use exact-fit Variant dispatch"
    );

    let state_bytes = db
        .custom_tables()
        .export_state_bytes_with_internal_floats(false)
        .unwrap();
    let state_json =
        trajectdb::codec::json::parse(std::str::from_utf8(&state_bytes).unwrap()).unwrap();
    let exported_state_x = state_json
        .get("tables")
        .and_then(|t| t.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|e| e.get("schema").and_then(|s| s.get("name")).and_then(|n| n.as_str()) == Some("v_ev_exp"))
        })
        .and_then(|e| e.get("rows"))
        .and_then(|r| r.as_array())
        .and_then(|rows| rows.first())
        .and_then(|r| r.get("data"))
        .and_then(|d| d.get("x"))
        .and_then(|x| x.as_i64())
        .expect("exported state x must be Int");
    assert_eq!(
        exported_state_x, 255,
        "legacy export_state_bytes_with_internal_floats must preserve declared-order Variant clamping"
    );

    // 2. Node-local `compact_table`, `upgrade_to_tde_key_ring`, and encrypted `RENAME TABLE`
    //    outside `ApplyLevelScope` on a shard at apply level 2 must preserve level-2 Variant
    //    clamping during segment-evolution rewrites.
    db.custom_tables().set_shard_apply_level(0, 2);

    db.query("CREATE TABLE v_ev_cmp (id Int64, x Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO v_ev_cmp VALUES (1, 300)").unwrap();
    db.custom_tables().flush_table("v_ev_cmp").unwrap();
    db.query("ALTER TABLE v_ev_cmp MODIFY COLUMN x Variant(UInt8, Int64)")
        .unwrap();
    db.query("INSERT INTO v_ev_cmp VALUES (2, 42)").unwrap();
    db.custom_tables().flush_table("v_ev_cmp").unwrap();
    db.custom_tables().compact_table("v_ev_cmp").unwrap();
    let cmp_rows = db
        .query("SELECT id, x FROM v_ev_cmp ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        cmp_rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(255)],
            vec![JsonValue::Int(2), JsonValue::Int(42)],
        ],
        "node-local compact_table on level-2 shard must preserve declared-order Variant clamping"
    );

    db.query("CREATE TABLE v_ev_tde (id Int64, x Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO v_ev_tde VALUES (1, 300)").unwrap();
    db.custom_tables().flush_table("v_ev_tde").unwrap();
    db.query("ALTER TABLE v_ev_tde MODIFY COLUMN x Variant(UInt8, Int64)")
        .unwrap();
    db.custom_tables()
        .upgrade_to_tde_key_ring(|| {
            Ok(trajectdb::crypto::aead::KeyRing::new(
                1,
                trajectdb::crypto::aead::derive_key_from_secret("variant-l2-tde-test"),
            ))
        })
        .unwrap();
    let tde_rows = db
        .query("SELECT id, x FROM v_ev_tde ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        tde_rows,
        vec![vec![JsonValue::Int(1), JsonValue::Int(255)]],
        "node-local upgrade_to_tde_key_ring on level-2 shard must preserve declared-order Variant clamping"
    );

    db.query("CREATE TABLE v_ev_ren (id Int64, x Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO v_ev_ren VALUES (1, 300)").unwrap();
    db.custom_tables().flush_table("v_ev_ren").unwrap();
    db.query("ALTER TABLE v_ev_ren MODIFY COLUMN x Variant(UInt8, Int64)")
        .unwrap();
    db.query("RENAME TABLE v_ev_ren TO v_ev_ren2").unwrap();
    let ren_rows = db
        .query("SELECT id, x FROM v_ev_ren2 ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        ren_rows,
        vec![vec![JsonValue::Int(1), JsonValue::Int(255)]],
        "encrypted RENAME TABLE on level-2 shard must preserve declared-order Variant clamping"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn variant_out_of_range_mixed_list_and_single_node_migration_parity() {
    let dir = temp_dir("variant_oob_mig_list");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Out-of-range fallback must NOT clamp values that prior releases preserved unchanged:
    //    - Variant(UInt128, String) with -5 keeps -5 (not 0).
    //    - Variant(Int64, String) with u64::MAX keeps 18446744073709551615 (not i64::MAX).
    db.query(
        "CREATE TABLE v_oob (id Int64, u128_v Variant(UInt128, String), i64_v Variant(Int64, String)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO v_oob VALUES (1, -5, 18446744073709551615)")
        .unwrap();
    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("v_oob").unwrap();
        }
        let rows = db
            .query("SELECT id, u128_v, i64_v FROM v_oob ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(
            rows,
            vec![vec![
                JsonValue::Int(1),
                JsonValue::Int(-5),
                JsonValue::UInt(u64::MAX),
            ]],
            "[{phase}] Variant fallback must not clamp -5 on UInt128 or u64::MAX on Int64"
        );
    }

    // 2. Mixed int/float lists and lists containing NULL must select a lossless Variant member.
    db.query(
        "CREATE TABLE v_lists (            id Int64,             mix Variant(Array(Int64), Array(Float64)),             prefer_int Variant(Array(Float64), Array(Int64)),             with_null Variant(Array(Int8), Array(Int64)),             mix_null Variant(Array(Int8), Array(Float64))        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO v_lists VALUES (1, [1, 2.5], [1, 2], [1000, NULL], [1, 2.5, NULL])",
    )
    .unwrap();
    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("v_lists").unwrap();
        }
        let rows = db
            .query("SELECT mix, prefer_int, with_null, mix_null FROM v_lists WHERE id = 1")
            .unwrap()
            .rows;
        assert_eq!(
            rows[0][0],
            JsonValue::Array(vec![JsonValue::Float(1.0), JsonValue::Float(2.5)]),
            "[{phase}] Variant(Array(Int64), Array(Float64)) must preserve [1, 2.5] without truncating 2.5"
        );
        assert_eq!(
            rows[0][1],
            JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2)]),
            "[{phase}] Variant(Array(Float64), Array(Int64)) must keep all-int [1, 2] as integers"
        );
        assert_eq!(
            rows[0][2],
            JsonValue::Array(vec![JsonValue::Int(1000), JsonValue::Null]),
            "[{phase}] Variant(Array(Int8), Array(Int64)) must preserve [1000, NULL] without clamping 1000 to 127"
        );
        assert_eq!(
            rows[0][3],
            JsonValue::Array(vec![
                JsonValue::Float(1.0),
                JsonValue::Float(2.5),
                JsonValue::Null
            ]),
            "[{phase}] Variant(Array(Int8), Array(Float64)) must preserve [1, 2.5, NULL]"
        );
    }

    // 3. Single-server migrations (query_in_session_replicated_apply outside Multi-Raft) must use
    //    level-3 exact-fit Variant dispatch, never clamping values that normal INSERT stored.
    db.query(
        "CREATE TABLE v_mig (id Int64, v Variant(Int8, Int64), tag String) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO v_mig VALUES (1, 1000, 'init')")
        .unwrap();
    db.custom_tables().flush_table("v_mig").unwrap();

    // Migration UPDATE touching an unrelated column must NOT clamp `v = 1000` to 127.
    db.query_in_session_replicated_apply(
        "UPDATE v_mig SET tag = 'migrated' WHERE id = 1",
        None,
        "mig_s1",
    )
    .unwrap();
    // Migration UPDATE modifying `v` and migration INSERT must also keep exact-fit values.
    db.query_in_session_replicated_apply(
        "INSERT INTO v_mig VALUES (2, 2000, 'mig_ins')",
        None,
        "mig_s2",
    )
    .unwrap();
    db.query_in_session_replicated_apply(
        "UPDATE v_mig SET v = 3000 WHERE id = 2",
        None,
        "mig_s3",
    )
    .unwrap();
    let mig_rows = db
        .query("SELECT id, v, tag FROM v_mig ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        mig_rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::Int(1000),
                JsonValue::String("migrated".into()),
            ],
            vec![
                JsonValue::Int(2),
                JsonValue::Int(3000),
                JsonValue::String("mig_ins".into()),
            ],
        ],
        "single-server migrations must preserve exact-fit Variant values on INSERT and UPDATE"
    );

    // Multi-Raft apply at level 2 must STILL keep legacy declared-order clamping (1000 -> 127),
    // while level 3 keeps exact-fit (1000).
    {
        let _l2 = ApplyLevelScope::enter(2);
        db.query("INSERT INTO v_mig VALUES (3, 1000, 'l2')")
            .unwrap();
    }
    {
        let _l3 = ApplyLevelScope::enter(3);
        db.query("INSERT INTO v_mig VALUES (4, 1000, 'l3')")
            .unwrap();
    }
    let raft_rows = db
        .query("SELECT id, v FROM v_mig WHERE id >= 3 ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        raft_rows,
        vec![
            vec![JsonValue::Int(3), JsonValue::Int(127)],
            vec![JsonValue::Int(4), JsonValue::Int(1000)],
        ],
        "Multi-Raft level 2 must preserve legacy clamping while level 3 uses exact-fit"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn from_column_aliases_extra_columns_preserves_span_row_level_filter() {
    let dir = temp_dir("from_col_aliases_extra_span_rls");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE t_extra_rls (a Int64, b String) ENGINE = MergeTree ORDER BY a")
        .unwrap();
    db.query("CREATE ROLE reader_a").unwrap();
    db.query("GRANT SELECT ON t_extra_rls TO reader_a").unwrap();
    db.query("CREATE POLICY pol_a ON spans FOR reader_a USING (project_id = 'tenant_a')")
        .unwrap();

    let mk_row = |a: i64, b: &str, tenant: &str| {
        let mut m = std::collections::BTreeMap::new();
        m.insert("a".to_string(), JsonValue::Int(a));
        m.insert("b".to_string(), JsonValue::String(b.to_string()));
        m.insert("project_id".to_string(), JsonValue::String(tenant.to_string()));
        m
    };
    db.custom_tables()
        .insert_rows(
            "t_extra_rls",
            vec![
                mk_row(1, "a1", "tenant_a"),
                mk_row(2, "b1", "tenant_b"),
                mk_row(3, "a2", "tenant_a"),
                mk_row(4, "b2", "tenant_b"),
            ],
        )
        .unwrap();

    let expected = vec![
        vec![JsonValue::Int(1), JsonValue::String("a1".into())],
        vec![JsonValue::Int(3), JsonValue::String("a2".into())],
    ];
    for phase in ["memtable", "flushed"] {
        let res = db
            .query_as_role(
                "SELECT x, y FROM t_extra_rls AS u(x, y) ORDER BY x",
                Some("reader_a"),
            )
            .unwrap();
        assert_eq!(
            res.rows, expected,
            "{phase}: aliased select must apply span row-level filter on undeclared extra column"
        );

        let lim = db
            .query_as_role(
                "SELECT x, y FROM t_extra_rls AS u(x, y) ORDER BY x LIMIT 10",
                Some("reader_a"),
            )
            .unwrap();
        assert_eq!(
            lim.rows, expected,
            "{phase}: aliased LIMIT select must apply span row-level filter on undeclared extra column"
        );

        let cnt = db
            .query_as_role(
                "SELECT count() FROM t_extra_rls AS u(x, y)",
                Some("reader_a"),
            )
            .unwrap();
        assert_eq!(
            cnt.rows,
            vec![vec![JsonValue::Int(2)]],
            "{phase}: aliased COUNT(*) must count only rows matching span row-level filter"
        );

        if phase == "memtable" {
            db.custom_tables().flush_table("t_extra_rls").unwrap();
        }
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn from_column_aliases_extra_columns_limit_and_count_star_parity() {
    use trajectdb::storage::custom_tables::{
        CustomColDef, CustomColType, CustomRow, CustomTableEngine, CustomTableSchema,
    };

    let dir = temp_dir("from_aliases_extra_lim_cnt");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Table with allow_extra_columns=true holding an undeclared extra column.
    let mut extra_schema = CustomTableSchema::new(
        "t_extra_alias",
        vec![
            CustomColDef::new("a", CustomColType::Int64),
            CustomColDef::new("b", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["a".into()],
    );
    extra_schema.allow_extra_columns = true;
    db.custom_tables()
        .create_table(extra_schema, false)
        .unwrap();
    let mut r1 = CustomRow::new();
    r1.insert("a".into(), JsonValue::Int(10));
    r1.insert("b".into(), JsonValue::String("alpha".into()));
    r1.insert("extra_c".into(), JsonValue::Int(999));
    let mut r2 = CustomRow::new();
    r2.insert("a".into(), JsonValue::Int(20));
    r2.insert("b".into(), JsonValue::String("beta".into()));
    r2.insert("extra_c".into(), JsonValue::Int(888));
    db.custom_tables()
        .insert_rows("t_extra_alias", vec![r1, r2])
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("t_extra_alias").unwrap();
        }
        // 2 aliases matching the 2 declared columns succeed even when extra_c exists.
        let res = db
            .query("SELECT x, y FROM t_extra_alias AS u(x, y) WHERE y = 'beta'")
            .unwrap();
        assert_eq!(
            res.rows,
            vec![vec![JsonValue::Int(20), JsonValue::String("beta".into())]],
            "[{phase}] 2-alias SELECT on table with extra column must succeed"
        );
        let star = db
            .query("SELECT * FROM t_extra_alias AS u(x, y) ORDER BY x")
            .unwrap();
        assert_eq!(star.columns, vec!["x".to_string(), "y".to_string()]);
        assert_eq!(star.rows.len(), 2, "[{phase}] SELECT * with 2 aliases");

        // 3 aliases covering (a, b, extra_c) also succeed.
        let res3 = db
            .query("SELECT x, y, z FROM t_extra_alias AS u(x, y, z) ORDER BY x")
            .unwrap();
        assert_eq!(
            res3.rows,
            vec![
                vec![
                    JsonValue::Int(10),
                    JsonValue::String("alpha".into()),
                    JsonValue::Int(999),
                ],
                vec![
                    JsonValue::Int(20),
                    JsonValue::String("beta".into()),
                    JsonValue::Int(888),
                ],
            ],
            "[{phase}] 3-alias SELECT including undeclared column must succeed"
        );

        // Wrong arity (1 alias) must still be rejected.
        let bad = db.query("SELECT x FROM t_extra_alias AS u(x)");
        assert!(
            bad.is_err(),
            "[{phase}] wrong alias arity must fail, got {bad:?}"
        );
    }

    // 2. LIMIT and COUNT(*) on a large table with column aliases must NOT load the whole table
    //    into memory (enforced via tight max_query_memory_bytes budget!).
    db.query("CREATE TABLE t_big_alias (k Int64, payload String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    let pad = "p".repeat(512);
    let mut batch = Vec::with_capacity(4_000);
    for i in 0..4_000i64 {
        let mut r = CustomRow::new();
        r.insert("k".into(), JsonValue::Int(i));
        r.insert("payload".into(), JsonValue::String(format!("{pad}_{i}")));
        batch.push(r);
    }
    db.custom_tables().insert_rows("t_big_alias", batch).unwrap();
    db.custom_tables().flush_table("t_big_alias").unwrap();
    drop(db);

    // Reopen with a tight 512 KiB memory budget (full 4,000 * 512B table is > 2 MiB!).
    let mut tight = DbConfig::new(&dir);
    tight.enable_query_cache = false;
    tight.max_query_memory_bytes = 512 * 1024;
    let db_tight = TrajectDb::open(tight).unwrap();

    let cnt = db_tight
        .query("SELECT COUNT(*) FROM t_big_alias AS u(id, body)")
        .expect("COUNT(*) with column aliases must use metadata/fast-agg without loading whole table");
    assert_eq!(cnt.rows, vec![vec![JsonValue::Int(4_000)]]);

    let lim = db_tight
        .query("SELECT id, body FROM t_big_alias AS u(id, body) LIMIT 5")
        .expect("LIMIT with column aliases must push limit without loading whole table");
    assert_eq!(lim.rows.len(), 5);

    drop(db_tight);
    let _ = fs::remove_dir_all(&dir);
}
