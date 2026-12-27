//! Hardening SQL, JSONBench `.ctseg` Shredding, and Vector/Hybrid
//! Security Integration Test Suite (`feat/vectordbbench-1m-king`).
//!
//! Ready-to-compile integration test targeting EVERY confirmed bug and boundary condition across:
//! 1. SQL Parser, Calendar Dates, Decimal Folding, Views, Derived-Table Merge, CNF 3VL,
//!    Comma-to-Inner Auto-Qualification, LEFT JOIN ON Pushdown, and Correlated Subquery
//!    Decorrelator (Patterns 1/2/3, Q17 fusion, Q11 HAVING total-sum fusion).
//! 2. JSONBench 100M Recursive `.ctseg` Shredding & Q1–Q5 (`\x1e` key escaping/collision,
//!    empty key `""`, NDJSON duplicate keys, polymorphic type overflow, `simpleJSONExtract*`
//!    fast-agg NULL vs default divergence, deep nesting stack-overflow guard, zero-AST NDJSON
//!    byte scanner edge cases, lexer `$`, sparse 256-bit residual Bloom, `DATE_DIFF` &
//!    `toHour`/`EXTRACT(HOUR)` pre-1970/near-epoch parity, Q2 `>63` & `>4096` group cardinality).
//! 3. VectorDBBench 1M & SQL Hybrid Security (corrupt `.tivf` Block-256 FWHT headers, cold
//!    `TV01_CODEC_RAW` `pread` CRC integrity & encrypted/compressed/truncated fail-closed checks,
//!    degenerate `0`/`NaN`/`Inf` vectors, `IdPrefilter::DenseBitmap` OOB/empty/0%-selectivity/
//!    `u64::MAX`, SQL CBO Hybrid RLS/tenant isolation, wrong-metric fallback, GDPR deletion,
//!    LWW tombstone resurrection across reopen, memtable-only fresh span visibility in `IndexFirst`,
//!    and `trust_ivf_exact` zero-vector divergence).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{parse as json_parse, JsonValue};
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomRow, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::ivf_vector::{
    IdPrefilter, IvfBuildConfig, IvfQuantBits, IvfVectorIndex, IvfVectorItem,
};
use trajectdb::storage::vector::{l2_normalize, DistanceMetric};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, RlsPolicy, RoleDef, TrajectDb};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v119_sql_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_test_db(dir: &Path, key_ring: Option<KeyRing>) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.wal_sync_mode = SyncMode::Buffered;
    cfg.key_ring = key_ring;
    TrajectDb::open(cfg).expect("open TrajectDb")
}

fn col(name: &str, ct: CustomColType) -> CustomColDef {
    CustomColDef::new(name, ct)
}

fn make_row(pairs: &[(&str, JsonValue)]) -> CustomRow {
    let mut m = BTreeMap::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), v.clone());
    }
    m
}

fn i64_of(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Int(x) => Some(*x),
        JsonValue::Float(f) if f.is_finite() && f.fract() == 0.0 => Some(*f as i64),
        _ => None,
    }
}

fn f64_of(v: &JsonValue) -> Option<f64> {
    match v {
        JsonValue::Float(f) => Some(*f),
        JsonValue::Int(x) => Some(*x as f64),
        _ => None,
    }
}

fn doc_id_to_ids(doc_id: u64) -> (TraceId, SpanId) {
    let mut tid = [0u8; 16];
    tid[0..8].copy_from_slice(&doc_id.to_le_bytes());
    tid[8..16].copy_from_slice(&0xDEAD_BEEF_0000_0002u64.to_le_bytes());
    let sid = SpanId(doc_id.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    (TraceId(tid), sid)
}

fn make_unit_corpus(n: usize, dim: usize, metric: DistanceMetric, seed: u64) -> Vec<IvfVectorItem> {
    let mut rng = Rng64::from_seed(seed);
    let normalize = metric == DistanceMetric::Cosine;
    let mut items = Vec::with_capacity(n);
    for i in 0..n {
        let mut v = vec![0.0f32; dim];
        for slot in &mut v {
            *slot = (rng.next_f64() as f32) * 2.0 - 1.0;
        }
        if normalize {
            l2_normalize(&mut v);
        }
        let (trace_id, span_id) = doc_id_to_ids(i as u64);
        items.push(IvfVectorItem {
            trace_id,
            span_id,
            tenant_id: format!("tenant_{:02}", i % 4),
            vector: v,
        });
    }
    items
}

fn fmt_vec_lit(v: &[f32]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|x| format!("{x:.6}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

// =============================================================================
// SECTION 1: SQL PARSER, CALENDAR DATES, DECIMALS, VIEWS, NORMALIZER & DECORRELATOR
// =============================================================================

#[test]
fn rt_sql_calendar_dates_leap_clamping_negative_and_overflow_bounds() {
    let dir = TempDirGuard::new("sql_dates_decimals");
    let db = open_test_db(dir.path(), None);

    // 1. Exact calendar date arithmetic: leap clamping, month-end clamping, negative & precision intervals.
    let res = db
        .query(
            "SELECT \
                DATE '2024-02-29' + INTERVAL '1' YEAR AS leap_clamp, \
                DATE '2023-01-31' + INTERVAL '1' MONTH AS jan31_nonleap, \
                DATE '2024-01-31' + INTERVAL '1' MONTH AS jan31_leap, \
                DATE '2024-03-31' + INTERVAL '-1' MONTH AS neg_month, \
                DATE '1998-12-01' - INTERVAL '90' DAY (3) AS tpch_q01_prec, \
                0.06 + 0.01 AS dec_add, \
                0.06 - 0.01 AS dec_sub",
        )
        .expect("calendar & decimal query must succeed");
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], JsonValue::String("2025-02-28".into()));
    assert_eq!(res.rows[0][1], JsonValue::String("2023-02-28".into()));
    assert_eq!(res.rows[0][2], JsonValue::String("2024-02-29".into()));
    assert_eq!(res.rows[0][3], JsonValue::String("2024-02-29".into()));
    assert_eq!(res.rows[0][4], JsonValue::String("1998-09-02".into()));
    assert_eq!(f64_of(&res.rows[0][5]), Some(0.07));
    assert_eq!(f64_of(&res.rows[0][6]), Some(0.05));

    // 2. [P0 BUG REPRO] `civil_from_days` unchecked `z + 719_468` overflow panic in debug /
    //    negative-year silent wraparound in release!
    //    `days_from_civil(2024, 1, 1) = 19_723`; `19_723 + 9_223_372_036_854_700_000` fits in i64
    //    but `z + 719_468` overflows `i64::MAX` inside `civil_from_days` (`executor.rs:33320`)!
    let huge_day = db.query("SELECT DATE '2024-01-01' + INTERVAL '9223372036854700000' DAY AS d");
    if let Ok(r) = huge_day
        && let Some(JsonValue::String(s)) = r.rows.first().and_then(|row| row.first())
    {
        assert!(
            !s.starts_with('-'),
            "BUG [P0]: civil_from_days overflow wrapped positive huge DAY interval to negative date '{s}'"
        );
    }

    // 3. Huge YEAR interval & extreme decimal folding / division by zero must never panic.
    let _ = db.query("SELECT DATE '2024-01-01' + INTERVAL '999999999999' YEAR AS huge_y");
    let _ = db.query("SELECT DATE '2024-01-01' + INTERVAL '9223372036854775807' YEAR AS max_y");
    let _ = db.query("SELECT DATE '2024-02-30' AS inv1, DATE 'not-a-date' AS inv2");
    let dec_edge = db
        .query(
            "SELECT \
                1e30 + 0.01 AS big1, \
                1e38 + 0.01 AS big2, \
                0.0000000000001 + 0.0000000000002 AS tiny, \
                1.0 / 0.0 AS div_zero",
        )
        .expect("extreme decimal & div-by-zero must not panic");
    assert_eq!(dec_edge.rows.len(), 1);
    assert!(
        (f64_of(&dec_edge.rows[0][2]).unwrap_or(0.0) - 3e-13).abs() < 1e-24,
        "tiny float addition mismatch"
    );
}

#[test]
fn rt_sql_views_arity_replace_drop_and_mutual_recursion() {
    let dir = TempDirGuard::new("sql_views");
    let db = open_test_db(dir.path(), None);

    // 1. Arity mismatch: 2 view column aliases for 1 projected expression must error on read.
    db.query("CREATE VIEW v_arity (a, b) AS SELECT 1")
        .expect("lazy CREATE VIEW stores definition");
    let err = db.query("SELECT * FROM v_arity");
    assert!(
        err.is_err(),
        "querying view with mismatched column arity (2 aliases vs 1 expr) must return Err"
    );

    // 2. CREATE OR REPLACE VIEW + DROP VIEW must never serve stale cached results.
    db.query("CREATE VIEW v_live (x) AS SELECT 10").unwrap();
    let r1 = db.query("SELECT x FROM v_live").unwrap();
    assert_eq!(i64_of(&r1.rows[0][0]), Some(10));

    db.query("CREATE OR REPLACE VIEW v_live (x) AS SELECT 99")
        .unwrap();
    let r2 = db.query("SELECT x FROM v_live").unwrap();
    assert_eq!(i64_of(&r2.rows[0][0]), Some(99));

    db.query("DROP VIEW v_live").unwrap();
    assert!(
        db.query("SELECT x FROM v_live").is_err(),
        "dropped view must not remain readable"
    );

    // 3. Mutual recursive views (`v_cyc1 -> v_cyc2 -> v_cyc1`) must return Err via LiveViewDepthGuard
    //    instead of stack-overflowing!
    db.query("CREATE VIEW v_cyc1 AS SELECT * FROM v_cyc2")
        .unwrap();
    db.query("CREATE VIEW v_cyc2 AS SELECT * FROM v_cyc1")
        .unwrap();
    let cyc_res = db.query("SELECT * FROM v_cyc1");
    assert!(
        cyc_res.is_err(),
        "mutual recursive views must fail cleanly with depth-limit Err"
    );
}

#[test]
fn rt_sql_derived_table_merge_double_subst_having_shadow_and_guards() {
    let dir = TempDirGuard::new("sql_derived_merge");
    let db = open_test_db(dir.path(), None);

    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "t_dt",
                vec![
                    col("a", CustomColType::Int64),
                    col("b", CustomColType::Int64),
                    col("c", CustomColType::Int64),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    // Rows where `b` has 2 distinct values (10, 20) while `c + 1` has 1 distinct value (100)!
    db.custom_tables()
        .insert_rows(
            "t_dt",
            vec![
                make_row(&[("a", JsonValue::Int(1)), ("b", JsonValue::Int(10)), ("c", JsonValue::Int(99))]),
                make_row(&[("a", JsonValue::Int(2)), ("b", JsonValue::Int(20)), ("c", JsonValue::Int(99))]),
                make_row(&[("a", JsonValue::Int(3)), ("b", JsonValue::Int(10)), ("c", JsonValue::Int(99))]),
            ],
        )
        .unwrap();
    db.custom_tables().flush_table("t_dt").unwrap();

    // [P1 BUG REPRO #8] `try_merge_derived_from_subquery` (`executor.rs:14961-14994`):
    // Loop 1 mutates `GROUP BY a` -> `b`; Loop 2 re-reads `stmt.group_by` and substitutes `b` -> `c + 1`!
    // Expected: grouped by `sub.a` (= `t_dt.b`), yielding 2 groups: (10, cnt=2) and (20, cnt=1).
    let gb_res = db
        .query(
            "SELECT a AS out_a, COUNT(*) AS cnt \
             FROM (SELECT b AS a, c + 1 AS b FROM t_dt) sub \
             GROUP BY a \
             ORDER BY out_a ASC",
        )
        .expect("derived table GROUP BY query");
    assert_eq!(
        gb_res.rows.len(),
        2,
        "BUG [P1]: try_merge_derived_from_subquery double-substituted GROUP BY a -> b -> c + 1! got {:?}",
        gb_res.rows
    );
    assert_eq!(i64_of(&gb_res.rows[0][0]), Some(10));
    assert_eq!(i64_of(&gb_res.rows[0][1]), Some(2));
    assert_eq!(i64_of(&gb_res.rows[1][0]), Some(20));
    assert_eq!(i64_of(&gb_res.rows[1][1]), Some(1));

    // [P1 BUG REPRO #9] `try_merge_derived_from_subquery` (`executor.rs:14998` & `14765`):
    // Outer alias `x` in `SELECT k, SUM(x) AS x` causes `substitute_expr_columns` to skip
    // substituting `x` inside `HAVING SUM(x) > 30`!
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "t_dt_h",
                vec![col("k", CustomColType::Int64), col("v", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "t_dt_h",
            vec![
                make_row(&[("k", JsonValue::Int(1)), ("v", JsonValue::Int(10))]),
                make_row(&[("k", JsonValue::Int(1)), ("v", JsonValue::Int(20))]),
                make_row(&[("k", JsonValue::Int(2)), ("v", JsonValue::Int(1))]),
            ],
        )
        .unwrap();
    db.custom_tables().flush_table("t_dt_h").unwrap();

    // Group k=1 has x = 20, 40 -> SUM(x) = 60 > 30; group k=2 has SUM(x) = 2 <= 30.
    let hv_res = db
        .query(
            "SELECT k, SUM(x) AS x \
             FROM (SELECT k, v * 2 AS x FROM t_dt_h) sub \
             GROUP BY k \
             HAVING SUM(x) > 30",
        )
        .expect("derived table HAVING with shadowed alias");
    assert_eq!(
        hv_res.rows.len(),
        1,
        "BUG [P1]: try_merge_derived_from_subquery skipped substituting x inside HAVING SUM(x) due to outer alias x! got {:?}",
        hv_res.rows
    );
    assert_eq!(i64_of(&hv_res.rows[0][0]), Some(1));
    assert_eq!(i64_of(&hv_res.rows[0][1]), Some(60));

    // Simultaneous alias swap in WHERE (`b AS a, a AS b` -> `WHERE a > 15` must filter `t_dt.b > 15`, i.e. row a=2,b=20).
    let swap_res = db
        .query("SELECT a, b FROM (SELECT b AS a, a AS b FROM t_dt) sub WHERE a > 15")
        .unwrap();
    assert_eq!(swap_res.rows.len(), 1);
    assert_eq!(i64_of(&swap_res.rows[0][0]), Some(20));
    assert_eq!(i64_of(&swap_res.rows[0][1]), Some(2));

    // Guards: inner DISTINCT / LIMIT must NOT be merged away!
    let lim_res = db
        .query("SELECT COUNT(*) FROM (SELECT a FROM t_dt LIMIT 1) sub")
        .unwrap();
    assert_eq!(i64_of(&lim_res.rows[0][0]), Some(1));
    let dist_res = db
        .query("SELECT COUNT(*) FROM (SELECT DISTINCT b FROM t_dt) sub")
        .unwrap();
    assert_eq!(i64_of(&dist_res.rows[0][0]), Some(2));
}

#[test]
fn rt_sql_cnf_3vl_comma_joins_and_left_join_on_pushdown() {
    let dir = TempDirGuard::new("sql_cnf_joins");
    let db = open_test_db(dir.path(), None);

    // 1. Exhaustive 27-row Kleene 3VL truth table for CNF common-conjunct factoring:
    //    `(A AND B) OR (A AND C)` MUST equal `A AND (B OR C)` AND `A OR (A AND B)` MUST equal `A`!
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "t_3vl",
                vec![
                    col("id", CustomColType::Int64),
                    col("a", CustomColType::Nullable(Box::new(CustomColType::Int64))),
                    col("b", CustomColType::Nullable(Box::new(CustomColType::Int64))),
                    col("c", CustomColType::Nullable(Box::new(CustomColType::Int64))),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    let vals = [JsonValue::Int(1), JsonValue::Int(0), JsonValue::Null];
    let mut rows = Vec::new();
    let mut id = 0i64;
    let mut expected_dist = Vec::new();
    let mut expected_abs = Vec::new();
    for av in &vals {
        for bv in &vals {
            for cv in &vals {
                id += 1;
                rows.push(make_row(&[
                    ("id", JsonValue::Int(id)),
                    ("a", av.clone()),
                    ("b", bv.clone()),
                    ("c", cv.clone()),
                ]));
                let a_t = matches!(av, JsonValue::Int(1));
                let b_t = matches!(bv, JsonValue::Int(1));
                let c_t = matches!(cv, JsonValue::Int(1));
                if a_t && (b_t || c_t) {
                    expected_dist.push(id);
                }
                if a_t {
                    expected_abs.push(id);
                }
            }
        }
    }
    db.custom_tables().insert_rows("t_3vl", rows).unwrap();
    db.custom_tables().flush_table("t_3vl").unwrap();

    let r_dist = db
        .query(
            "SELECT id FROM t_3vl \
             WHERE (a = 1 AND b = 1) OR (a = 1 AND c = 1) \
             ORDER BY id ASC",
        )
        .unwrap();
    let got_dist: Vec<i64> = r_dist
        .rows
        .iter()
        .map(|r| i64_of(&r[0]).unwrap())
        .collect();
    assert_eq!(got_dist, expected_dist, "CNF 3VL factoring mismatch");

    let r_abs = db
        .query("SELECT id FROM t_3vl WHERE a = 1 OR (a = 1 AND b = 1) ORDER BY id ASC")
        .unwrap();
    let got_abs: Vec<i64> = r_abs
        .rows
        .iter()
        .map(|r| i64_of(&r[0]).unwrap())
        .collect();
    assert_eq!(got_abs, expected_abs, "CNF 3VL absorption mismatch");

    // 2. Duplicate unaliased comma self-join (`FROM t_small, t_small`) must not panic and must
    //    produce exact Cartesian count (N * N).
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "t_small",
                vec![col("k", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "t_small",
            vec![
                make_row(&[("k", JsonValue::Int(1))]),
                make_row(&[("k", JsonValue::Int(2))]),
                make_row(&[("k", JsonValue::Int(3))]),
            ],
        )
        .unwrap();
    db.custom_tables().flush_table("t_small").unwrap();
    let self_cnt = db.query("SELECT COUNT(*) FROM t_small, t_small").unwrap();
    assert_eq!(i64_of(&self_cnt.rows[0][0]), Some(9));

    // 3. LEFT OUTER JOIN right-only ON pushdown:
    //    `ON a.k = b.k AND b.x IS NULL` MUST keep unmatched left rows while only joining b rows with x IS NULL.
    //    `ON a.k = b.k OR b.x = 1` MUST NOT push `b.x = 1` as an AND filter!
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "lj_a",
                vec![col("id", CustomColType::Int64), col("k", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "lj_b",
                vec![
                    col("k", CustomColType::Int64),
                    col("x", CustomColType::Nullable(Box::new(CustomColType::Int64))),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "lj_a",
            vec![
                make_row(&[("id", JsonValue::Int(1)), ("k", JsonValue::Int(10))]),
                make_row(&[("id", JsonValue::Int(2)), ("k", JsonValue::Int(20))]),
            ],
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "lj_b",
            vec![
                make_row(&[("k", JsonValue::Int(10)), ("x", JsonValue::Int(5))]),
                make_row(&[("k", JsonValue::Int(20)), ("x", JsonValue::Null)]),
                make_row(&[("k", JsonValue::Int(99)), ("x", JsonValue::Int(1))]),
            ],
        )
        .unwrap();
    db.custom_tables().flush_table("lj_a").unwrap();
    db.custom_tables().flush_table("lj_b").unwrap();

    let lj_and = db
        .query(
            "SELECT a.id, b.k FROM lj_a a \
             LEFT JOIN lj_b b ON a.k = b.k AND b.x IS NULL \
             ORDER BY a.id ASC",
        )
        .unwrap();
    assert_eq!(lj_and.rows.len(), 2);
    assert_eq!(lj_and.rows[0][1], JsonValue::Null); // id=1 unmatched because b.x=5 is not NULL
    assert_eq!(i64_of(&lj_and.rows[1][1]), Some(20)); // id=2 matched b=(20, NULL)

    let lj_or = db
        .query(
            "SELECT a.id, b.k FROM lj_a a \
             LEFT JOIN lj_b b ON a.k = b.k OR b.x = 1 \
             ORDER BY a.id ASC, b.k ASC",
        )
        .unwrap();
    // id=1 matches b=(10,5) and b=(99,1); id=2 matches b=(20,NULL) and b=(99,1) -> 4 rows!
    assert_eq!(
        lj_or.rows.len(),
        4,
        "LEFT JOIN with OR in ON must not falsely push right-only disjunct; got {:?}",
        lj_or.rows
    );
}

#[test]
fn rt_sql_decorrelator_pattern1_pattern2_pattern3_3vl_and_sentinels() {
    let dir = TempDirGuard::new("sql_decorr");
    let db = open_test_db(dir.path(), None);

    // Tables for Pattern 1/2/3 tests (plain SQL `Int64` — TrajectDB preserves NULLs in Int64!).
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "o_tab",
                vec![
                    col("id", CustomColType::Int64),
                    col("k", CustomColType::Int64),
                    col("x", CustomColType::Nullable(Box::new(CustomColType::Float64))),
                    col("v", CustomColType::Int64),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "i_tab",
                vec![
                    col("k", CustomColType::Int64),
                    col("y", CustomColType::Nullable(Box::new(CustomColType::Float64))),
                    col("v", CustomColType::Int64),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "i_empty",
                vec![
                    col("k", CustomColType::Int64),
                    col("y", CustomColType::Nullable(Box::new(CustomColType::Float64))),
                    col("v", CustomColType::Int64),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();

    db.custom_tables()
        .insert_rows(
            "o_tab",
            vec![
                make_row(&[("id", JsonValue::Int(1)), ("k", JsonValue::Int(10)), ("x", JsonValue::Float(5.0)), ("v", JsonValue::Int(1))]),
                make_row(&[("id", JsonValue::Int(2)), ("k", JsonValue::Null), ("x", JsonValue::Float(5.0)), ("v", JsonValue::Int(1))]),
                make_row(&[("id", JsonValue::Int(3)), ("k", JsonValue::Int(20)), ("x", JsonValue::Null), ("v", JsonValue::Null)]),
                make_row(&[("id", JsonValue::Int(4)), ("k", JsonValue::Int(30)), ("x", JsonValue::Float(5.0)), ("v", JsonValue::Int(7))]),
                make_row(&[("id", JsonValue::Int(5)), ("k", JsonValue::Int(40)), ("x", JsonValue::Float(5.0)), ("v", JsonValue::Int(1))]),
            ],
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "i_tab",
            vec![
                // k=10: y=10.0, v=1 (matches o_tab id=1 on k, same v)
                make_row(&[("k", JsonValue::Int(10)), ("y", JsonValue::Float(10.0)), ("v", JsonValue::Int(1))]),
                // k=20: all-NULL y and v
                make_row(&[("k", JsonValue::Int(20)), ("y", JsonValue::Null), ("v", JsonValue::Null)]),
                // k=30: one v equal to 7 + one NULL v (so `v <> 7` is FALSE/UNKNOWN -> EXISTS MUST BE FALSE!)
                make_row(&[("k", JsonValue::Int(30)), ("y", JsonValue::Float(2.0)), ("v", JsonValue::Int(7))]),
                make_row(&[("k", JsonValue::Int(30)), ("y", JsonValue::Float(2.0)), ("v", JsonValue::Null)]),
                // k=40: ONLY v = i64::MAX (tests Pattern 3 atomic min sentinel `i64::MAX`!)
                make_row(&[("k", JsonValue::Int(40)), ("y", JsonValue::Float(10.0)), ("v", JsonValue::Int(i64::MAX))]),
                // NULL k row in inner table
                make_row(&[("k", JsonValue::Null), ("y", JsonValue::Float(100.0)), ("v", JsonValue::Int(999))]),
            ],
        )
        .unwrap();
    db.custom_tables().flush_table("o_tab").unwrap();
    db.custom_tables().flush_table("i_tab").unwrap();
    db.custom_tables().flush_table("i_empty").unwrap();

    // --- Pattern 1: empty inner, all-NULL group, NULL outer key, NULL outer.x, COUNT(*) ---
    let p1_empty = db
        .query("SELECT id FROM o_tab WHERE x < (SELECT AVG(y) FROM i_empty WHERE i_empty.k = o_tab.k)")
        .unwrap();
    assert!(p1_empty.rows.is_empty(), "Pattern 1 on empty inner table must return 0 rows");

    let p1_avg = db
        .query("SELECT id FROM o_tab WHERE x < (SELECT AVG(y) FROM i_tab WHERE i_tab.k = o_tab.k) ORDER BY id")
        .unwrap();
    // id=1 (5 < 10 TRUE), id=2 (k=NULL -> NULL), id=3 (x=NULL, avg=NULL), id=4 (5 < 2 FALSE), id=5 (5 < 10 TRUE)
    let p1_ids: Vec<i64> = p1_avg.rows.iter().map(|r| i64_of(&r[0]).unwrap()).collect();
    assert_eq!(p1_ids, vec![1, 5]);

    // COUNT(*) on empty inner group MUST evaluate to 0 (NOT NULL!): so `0 = (SELECT COUNT(*) ...)` is TRUE!
    let p1_cnt = db
        .query(
            "SELECT id FROM o_tab \
             WHERE 0 = (SELECT COUNT(*) FROM i_empty WHERE i_empty.k = o_tab.k) \
             ORDER BY id",
        )
        .unwrap();
    assert_eq!(
        p1_cnt.rows.len(),
        5,
        "correlated COUNT(*) on empty inner table must yield 0 for every outer row"
    );

    // --- [P0 BUG REPRO #1] Pattern 2 (`NOT EXISTS` with NULL outer key!) ---
    // Row id=2 has `k = NULL` (`o_tab.k` is declared `Int64`, NOT `Nullable(Int64)`!).
    // In SQL 3VL: `i_tab.k = NULL` is UNKNOWN -> inner subquery returns 0 rows -> `NOT EXISTS` is TRUE!
    let p2_no_pred = db
        .query(
            "SELECT id FROM o_tab \
             WHERE NOT EXISTS (SELECT 1 FROM i_tab WHERE i_tab.k = o_tab.k) \
             ORDER BY id",
        )
        .unwrap();
    let p2_ids_1: Vec<i64> = p2_no_pred
        .rows
        .iter()
        .map(|r| i64_of(&r[0]).unwrap())
        .collect();
    assert_eq!(
        p2_ids_1,
        vec![2],
        "BUG [P0]: Pattern 2 NOT EXISTS dropped NULL outer_k row (id=2) because Int64 was treated as non-nullable!"
    );

    // Same with selective outer predicate (`id > 0`) triggering `positive_anti_override` (`executor.rs:20779`)!
    let p2_with_pred = db
        .query(
            "SELECT id FROM o_tab \
             WHERE id > 0 AND NOT EXISTS (SELECT 1 FROM i_tab WHERE i_tab.k = o_tab.k) \
             ORDER BY id",
        )
        .unwrap();
    let p2_ids_2: Vec<i64> = p2_with_pred
        .rows
        .iter()
        .map(|r| i64_of(&r[0]).unwrap())
        .collect();
    assert_eq!(
        p2_ids_2,
        vec![2],
        "BUG [P0]: Pattern 2 positive_anti_override dropped NULL outer_k row (id=2)!"
    );

    // Same via `LEFT JOIN` making non-nullable right column `b.k` NULL (`executor.rs:15999`)!
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "lj_left",
                vec![col("id", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "lj_right",
                vec![col("id", CustomColType::Int64), col("k", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "lj_left",
            vec![
                make_row(&[("id", JsonValue::Int(1))]),
                make_row(&[("id", JsonValue::Int(2))]),
            ],
        )
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "lj_right",
            vec![make_row(&[("id", JsonValue::Int(1)), ("k", JsonValue::Int(10))])],
        )
        .unwrap();
    db.custom_tables().flush_table("lj_left").unwrap();
    db.custom_tables().flush_table("lj_right").unwrap();

    let p2_lj = db
        .query(
            "SELECT a.id FROM lj_left a \
             LEFT JOIN lj_right b ON a.id = b.id \
             WHERE NOT EXISTS (SELECT 1 FROM i_tab WHERE i_tab.k = b.k) \
             ORDER BY a.id",
        )
        .unwrap();
    let p2_lj_ids: Vec<i64> = p2_lj.rows.iter().map(|r| i64_of(&r[0]).unwrap()).collect();
    assert_eq!(
        p2_lj_ids,
        vec![2],
        "BUG [P0]: Pattern 2 NOT EXISTS dropped LEFT JOIN NULL row (a.id=2)!"
    );

    // --- [P1 BUG REPRO #10] Pattern 3 (`EXISTS`/`NOT EXISTS` + `<>`) ---
    // For `o_tab` with `id > 0` (forces selective outer candidate atomic-slot path at `executor.rs:19973`!):
    // - id=1 (k=10, v=1): inner has only v=1 -> EXISTS FALSE
    // - id=2 (k=NULL, v=1): k=NULL -> EXISTS FALSE
    // - id=3 (k=20, v=NULL): v=NULL -> `inner.v <> NULL` is UNKNOWN -> EXISTS FALSE
    // - id=4 (k=30, v=7): inner has v=7 and v=NULL -> EXISTS FALSE
    // - id=5 (k=40, v=1): inner has v=i64::MAX (`i64::MAX <> 1` is TRUE!) -> EXISTS MUST BE TRUE!
    let p3_exists = db
        .query(
            "SELECT id FROM o_tab \
             WHERE id > 0 \
               AND EXISTS (SELECT 1 FROM i_tab WHERE i_tab.k = o_tab.k AND i_tab.v <> o_tab.v) \
             ORDER BY id",
        )
        .unwrap();
    let p3_ids: Vec<i64> = p3_exists
        .rows
        .iter()
        .map(|r| i64_of(&r[0]).unwrap())
        .collect();
    assert_eq!(
        p3_ids,
        vec![5],
        "BUG [P1]: Pattern 3 atomic min_v == i64::MAX sentinel dropped key k=40 (id=5)!"
    );

    let p3_not_exists = db
        .query(
            "SELECT id FROM o_tab \
             WHERE id > 0 \
               AND NOT EXISTS (SELECT 1 FROM i_tab WHERE i_tab.k = o_tab.k AND i_tab.v <> o_tab.v) \
             ORDER BY id",
        )
        .unwrap();
    let p3_ne_ids: Vec<i64> = p3_not_exists
        .rows
        .iter()
        .map(|r| i64_of(&r[0]).unwrap())
        .collect();
    assert_eq!(p3_ne_ids, vec![1, 2, 3, 4]);

    // --- Q17 (`try_execute_fused_self_corr_scalar_agg`) & Q11 (`try_execute_having_total_sum_fusion`) ---
    // Q17 with non-matching outer dim predicate must return 1 row `[NULL]`.
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "q17_dim",
                vec![col("pk", CustomColType::Int64), col("tag", CustomColType::String)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "q17_fact",
                vec![
                    col("fk", CustomColType::Int64),
                    col("qty", CustomColType::Nullable(Box::new(CustomColType::Float64))),
                    col("amt", CustomColType::Float64),
                ],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .insert_rows("q17_dim", vec![make_row(&[("pk", JsonValue::Int(1)), ("tag", JsonValue::String("A".into()))])])
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "q17_fact",
            vec![
                make_row(&[("fk", JsonValue::Int(1)), ("qty", JsonValue::Float(10.0)), ("amt", JsonValue::Float(100.0))]),
                make_row(&[("fk", JsonValue::Int(1)), ("qty", JsonValue::Null), ("amt", JsonValue::Float(500.0))]),
            ],
        )
        .unwrap();
    db.custom_tables().flush_table("q17_dim").unwrap();
    db.custom_tables().flush_table("q17_fact").unwrap();

    let q17_nomatch = db
        .query(
            "SELECT SUM(f.amt) / 7.0 AS avg_yearly \
             FROM q17_fact f, q17_dim d \
             WHERE f.fk = d.pk AND d.tag = 'NO_SUCH_TAG' \
               AND f.qty < 0.2 * (SELECT AVG(f2.qty) FROM q17_fact f2 WHERE f2.fk = d.pk)",
        )
        .unwrap();
    assert_eq!(q17_nomatch.rows.len(), 1);
    assert_eq!(q17_nomatch.rows[0][0], JsonValue::Null);

    // Q11 HAVING total-sum fusion with NULL group key & empty result check.
    let q11_null = db
        .query(
            "SELECT k, SUM(y) AS val \
             FROM i_tab \
             GROUP BY k \
             HAVING SUM(y) > 0.5 * (SELECT SUM(y) FROM i_tab) \
             ORDER BY val DESC",
        )
        .unwrap();
    // Total SUM(y) = 10 + 2 + 2 + 10 + 100 = 124; 0.5 * 124 = 62 -> ONLY NULL group (100) survives!
    assert_eq!(q11_null.rows.len(), 1);
    assert_eq!(q11_null.rows[0][0], JsonValue::Null);
    assert_eq!(f64_of(&q11_null.rows[0][1]), Some(100.0));

    let q11_empty = db
        .query(
            "SELECT k, SUM(y) AS val \
             FROM i_empty \
             GROUP BY k \
             HAVING SUM(y) > 0.1 * (SELECT SUM(y) FROM i_empty)",
        )
        .unwrap();
    assert!(q11_empty.rows.is_empty());
}

// =============================================================================
// SECTION 2: JSONBENCH 100M RECURSIVE `.ctseg` SHREDDING & Q1–Q5
// =============================================================================

#[test]
fn rt_json_shred_key_escaping_control_1e_empty_key_and_duplicate_keys() {
    let dir = TempDirGuard::new("json_escape_bugs");
    let db = open_test_db(dir.path(), None);

    db.query("CREATE TABLE j_esc (data JSON) ENGINE = MergeTree")
        .unwrap();

    // 1. Literal dot vs nested object + literal control char `\x1e` (0x1E) + collision + empty key `""`!
    // [P0 BUG REPRO #3a & #3b]:
    // - `{"a\u001eb": 42}`: `unescape_jshred_key_seg` turns `\x1e` -> `.`, corrupting key to `"a.b"`!
    // - `{"a.b": 1, "a\u001eb": 2}`: BOTH map to `"a\x1eb"`, colliding and losing one key!
    // - `{"": 123, "k": 1}`: promotes empty path `""` (`__jshred:<pid>:0:`), then `parse_jshred_col_name`
    //   rejects `path.is_empty()` on read -> silently loses `"": 123`!
    let ast_docs = [
        r#"{"a.b":1,"a":{"b":2}}"#,
        r#"{"a\u001eb":42}"#,
        r#"{"a.b":1,"a\u001eb":2}"#,
        r#"{"":123,"k":1}"#,
    ];
    let expected_ast: Vec<JsonValue> = ast_docs.iter().map(|s| json_parse(s).unwrap()).collect();
    let ast_rows: Vec<CustomRow> = expected_ast
        .iter()
        .map(|v| make_row(&[("data", v.clone())]))
        .collect();
    db.custom_tables().insert_rows("j_esc", ast_rows).unwrap();
    db.custom_tables().flush_table("j_esc").unwrap();

    let sel = db.query("SELECT data FROM j_esc").unwrap();
    assert_eq!(sel.rows.len(), expected_ast.len());
    for (idx, (row, exp)) in sel.rows.iter().zip(expected_ast.iter()).enumerate() {
        assert_eq!(
            &row[0], exp,
            "BUG [P0]: AST JSON shredding corrupted row {idx} (\\x1e escape collision or empty key loss)!"
        );
    }

    // 2. [P0 BUG REPRO #3c]: Zero-AST NDJSON streaming shredder with `\x1e`, empty key `""`, AND
    //    RFC 8259 duplicate keys (`{"a":1,"a":null}` and `{"a":1,"a":"override"}` -> last-key-wins!).
    db.query("CREATE TABLE j_ndjson_dup (data JSON) ENGINE = MergeTree")
        .unwrap();
    let ndjson_lines: Vec<&[u8]> = vec![
        br#"{"a":1,"a":null}"#,
        br#"{"a":1,"a":"override"}"#,
        br#"{"a\u001eb":77}"#,
        br#"{"":99,"z":1}"#,
    ];
    db.ingest_ndjson_json_column_no_wal("j_ndjson_dup", "data", &ndjson_lines)
        .unwrap();

    let expected_nd: Vec<JsonValue> = vec![
        json_parse(r#"{"a":null}"#).unwrap(),
        json_parse(r#"{"a":"override"}"#).unwrap(),
        json_parse(r#"{"a\u001eb":77}"#).unwrap(),
        json_parse(r#"{"":99,"z":1}"#).unwrap(),
    ];
    let nd_sel = db.query("SELECT data FROM j_ndjson_dup").unwrap();
    assert_eq!(nd_sel.rows.len(), expected_nd.len());
    for (idx, (row, exp)) in nd_sel.rows.iter().zip(expected_nd.iter()).enumerate() {
        assert_eq!(
            &row[0], exp,
            "BUG [P0]: NDJSON shredding corrupted row {idx} (duplicate key / \\x1e / empty key)!"
        );
    }
}

#[test]
fn rt_json_shred_polymorphic_chaos_and_simple_json_extract_null_semantics() {
    let dir = TempDirGuard::new("json_poly_simple");
    let db = open_test_db(dir.path(), None);

    // 1. 8-row polymorphic type chaos on identical path `p` (Int, Float, String, Bool, Object, Array, null, missing).
    db.query("CREATE TABLE j_poly (data JSON) ENGINE = MergeTree")
        .unwrap();
    let poly_lines: Vec<&[u8]> = vec![
        br#"{"id":0,"p":42}"#,
        br#"{"id":1,"p":3.5}"#,
        br#"{"id":2,"p":"hello"}"#,
        br#"{"id":3,"p":true}"#,
        br#"{"id":4,"p":{"nested":1}}"#,
        br#"{"id":5,"p":[1,2,3]}"#,
        br#"{"id":6,"p":null}"#,
        br#"{"id":7}"#,
    ];
    db.ingest_ndjson_json_column_no_wal("j_poly", "data", &poly_lines)
        .unwrap();

    // Must refuse fast-agg promotion on overflowed path `p`!
    assert!(
        db.custom_tables()
            .resolve_json_subcol("j_poly", "data", "p")
            .is_none(),
        "polymorphic overflow path 'p' MUST NOT resolve to a fast-agg sub-column!"
    );

    // Lossless round-trip check across all 8 rows.
    let exp_poly: Vec<JsonValue> = poly_lines
        .iter()
        .map(|b| json_parse(std::str::from_utf8(b).unwrap()).unwrap())
        .collect();
    let got_poly: Vec<JsonValue> = db
        .query("SELECT data FROM j_poly")
        .unwrap()
        .rows
        .into_iter()
        .map(|mut r| r.remove(0))
        .collect();
    assert_eq!(got_poly, exp_poly);

    // 2. [P0 BUG REPRO #4] `simpleJSONExtract{Int,String,Float}` fast-agg pushdown returns NULL
    //    instead of ClickHouse default (`0` / `""` / `0.0`) when promoted subcol has NULL/missing rows!
    //    `executor.rs:9973-9975` sets `expected.1 = false` instead of requiring `all_non_null`!
    db.query("CREATE TABLE j_simple (data JSON) ENGINE = MergeTree")
        .unwrap();
    let simple_lines: Vec<&[u8]> = vec![
        br#"{"x":10,"s":"hi"}"#,
        br#"{"x":0,"s":""}"#,
        br#"{"x":null,"s":null}"#,
        br#"{}"#,
    ];
    db.ingest_ndjson_json_column_no_wal("j_simple", "data", &simple_lines)
        .unwrap();
    // Confirm `x` and `s` ARE promoted (no type overflow, only NULL/missing!).
    assert!(db
        .custom_tables()
        .resolve_json_subcol("j_simple", "data", "x")
        .is_some());
    assert!(db
        .custom_tables()
        .resolve_json_subcol("j_simple", "data", "s")
        .is_some());

    // Scalar `simpleJSONExtractInt` returns `0` for missing/null -> `COUNT(simpleJSONExtractInt(data, 'x'))`
    // MUST equal 4 (NOT 2!) and `AVG(simpleJSONExtractInt(data, 'x'))` MUST equal (10+0+0+0)/4 = 2.5 (NOT 5.0!).
    let agg_res = db
        .query(
            "SELECT \
                COUNT(simpleJSONExtractInt(data, 'x')) AS cnt_x, \
                AVG(simpleJSONExtractInt(data, 'x')) AS avg_x, \
                COUNT(simpleJSONExtractString(data, 's')) AS cnt_s \
             FROM j_simple",
        )
        .unwrap();
    assert_eq!(
        i64_of(&agg_res.rows[0][0]),
        Some(4),
        "BUG [P0]: simpleJSONExtractInt fast-agg treated missing/null as NULL instead of 0! got {:?}",
        agg_res.rows[0]
    );
    assert!(
        (f64_of(&agg_res.rows[0][1]).unwrap_or(-1.0) - 2.5).abs() < 1e-9,
        "BUG [P0]: AVG(simpleJSONExtractInt) fast-agg diverged from scalar semantics! got {:?}",
        agg_res.rows[0]
    );
    assert_eq!(
        i64_of(&agg_res.rows[0][2]),
        Some(4),
        "BUG [P0]: simpleJSONExtractString fast-agg treated missing/null as NULL instead of ''! got {:?}",
        agg_res.rows[0]
    );
}

#[test]
fn rt_json_shred_deep_nesting_and_zero_ast_ndjson_scanner_fuzz() {
    let dir = TempDirGuard::new("json_scanner_fuzz");
    let db = open_test_db(dir.path(), None);

    db.query("CREATE TABLE j_scan (data JSON) ENGINE = MergeTree")
        .unwrap();

    // 1. Valid torture strings: escaped quotes, backslashes, `\u003c`, surrogate pair emoji `\uD83D\uDE00`,
    //    exponent float `1e-5`, huge integer > i64::MAX (`18446744073709551615`), and 128-level nesting.
    let mut deep128 = String::new();
    for _ in 0..128 {
        deep128.push_str(r#"{"n":"#);
    }
    deep128.push('1');
    for _ in 0..128 {
        deep128.push('}');
    }
    let valid_lines: Vec<String> = vec![
        r#"{"s":"a\"b\\c\u003c\uD83D\uDE00","f":1e-5,"big":18446744073709551615}"#.into(),
        deep128,
    ];
    let valid_slices: Vec<&[u8]> = valid_lines.iter().map(|s| s.as_bytes()).collect();
    db.ingest_ndjson_json_column_no_wal("j_scan", "data", &valid_slices)
        .expect("valid torture NDJSON must ingest cleanly");
    let got_rows = db.query("SELECT data FROM j_scan").unwrap();
    assert_eq!(got_rows.rows.len(), 2);
    // Verify emoji surrogate pair & `<` unescaped properly!
    if let JsonValue::Object(ref m) = got_rows.rows[0][0] {
        assert_eq!(m.get("s"), Some(&JsonValue::String("a\"b\\c<\u{1F600}".into())));
    } else {
        panic!("expected JSON object at row 0");
    }

    // 2. [P0 BUG REPRO #2] Unbounded recursion resource-limit check in `skip_json_value_and_bloom` (`ct_json_shred.rs:1307-1438`):
    //    Use 512 levels (safe on an 8 MiB test stack so the test runner won't SIGSEGV, while
    //    proving whether an explicit max recursion depth cap is enforced!).
    let mut deep512 = String::with_capacity(512 * 2 + 16);
    deep512.push_str(r#"{"a":"#);
    for _ in 0..512 {
        deep512.push('[');
    }
    deep512.push('1');
    for _ in 0..512 {
        deep512.push(']');
    }
    deep512.push('}');
    let deep_res =
        db.ingest_ndjson_json_column_no_wal("j_scan", "data", &[deep512.as_bytes()]);
    assert!(
        deep_res.is_err(),
        "BUG [P0]: skip_json_value_and_bloom accepted 512-level nesting with ZERO recursion depth cap (SIGSEGV DoS at ~10K+ depth)!"
    );

    // 3. Invalid NDJSON inputs MUST be rejected cleanly without panicking!
    let invalid_cases: &[(&str, &[u8])] = &[
        ("trailing_comma", br#"{"a":1,}"#),
        ("empty_line", b""),
        ("whitespace_only", b"   \t  "),
        ("truncated_utf8", b"{\"a\":\"\xF0\x9F\"}"),
        ("nan_literal", br#"{"a":NaN}"#),
        ("trailing_garbage", br#"{"a":1} trailing"#),
        ("unterminated_escape", br#"{"a":"abc\"#),
        // [P2 BUG REPRO #13] Invalid escape in unpromoted field accepted by `skip_json_value_and_bloom`!
        ("invalid_escape_unpromoted", br#"{"promoted":1,"bad":"\q\uZZZZ"}"#),
    ];
    for (label, payload) in invalid_cases {
        let res = db.ingest_ndjson_json_column_no_wal("j_scan", "data", &[*payload]);
        assert!(
            res.is_err(),
            "NDJSON scanner must reject malformed case '{label}', got Ok"
        );
    }
}

#[test]
fn rt_json_lexer_dollar_sparse_bloom_datediff_and_q2_group_cardinality() {
    let dir = TempDirGuard::new("json_bloom_q2_q3");
    let db = open_test_db(dir.path(), None);

    // 1. Lexer `$` regression checks: `$type` after dot works; standalone `$1` / `$$...$$` handled cleanly without panic.
    let _ = db.query("SELECT $1");
    let _ = db.query("SELECT $$hello$$");

    // 2. Multi-segment sparse 256-bit residual Bloom soundness:
    //    Segment 1 promotes `rare_key` (100% present); Segment 2 has 300 rows where `rare_key`
    //    appears ONCE (< 0.5% threshold -> stays in residual!). Bloom MUST return `may_contain = true`,
    //    forcing `resolve_json_subcol == None`, and `SELECT COUNT(data.rare_key)` MUST count BOTH segments!
    db.query("CREATE TABLE j_bloom (data JSON) ENGINE = MergeTree")
        .unwrap();
    let seg1: Vec<String> = (0..10)
        .map(|i| format!(r#"{{"common":"s1","rare_key":"hit_{i}"}}"#))
        .collect();
    let seg1_s: Vec<&[u8]> = seg1.iter().map(|s| s.as_bytes()).collect();
    db.ingest_ndjson_json_column_no_wal("j_bloom", "data", &seg1_s)
        .unwrap();

    let mut seg2: Vec<String> = (0..299)
        .map(|i| format!(r#"{{"common":"s2_{i}"}}"#))
        .collect();
    seg2.push(r#"{"common":"s2_rare","rare_key":"seg2_residual_hit"}"#.into());
    let seg2_s: Vec<&[u8]> = seg2.iter().map(|s| s.as_bytes()).collect();
    db.ingest_ndjson_json_column_no_wal("j_bloom", "data", &seg2_s)
        .unwrap();

    assert!(
        db.custom_tables()
            .resolve_json_subcol("j_bloom", "data", "rare_key")
            .is_none(),
        "residual Bloom must detect rare_key in Segment 2 residual (0% false negatives!)"
    );
    let bloom_cnt = db
        .query("SELECT COUNT(data.rare_key) FROM j_bloom")
        .unwrap();
    assert_eq!(
        i64_of(&bloom_cnt.rows[0][0]),
        Some(11),
        "must count 10 rows from seg1 + 1 residual row from seg2"
    );

    // 3. [P1 BUG REPRO #11] Pre-1970 negative & near-epoch `time_us` parity between Q3 fast-agg
    //    and scalar SQL `toHour(fromUnixTimestamp64Micro(...))` / `EXTRACT(HOUR FROM ...)`:
    //    - `-3_600_000_000` us = 1969-12-31 23:00:00 UTC -> hour MUST be 23!
    //    - `+3_600_000_000` us = 1970-01-01 01:00:00 UTC -> hour MUST be 1!
    //    Scalar path passes `fromUnixTimestamp64Micro` (ns) through `value_to_unix_ns_auto`,
    //    misclassifying `±3.6e12` ns as milliseconds and producing hours 16 & 8!
    db.query("CREATE TABLE j_time (data JSON) ENGINE = MergeTree")
        .unwrap();
    let time_lines: Vec<&[u8]> = vec![
        br#"{"grp":"pre1970","time_us":-3600000000,"did":"u1"}"#,
        br#"{"grp":"pre1970","time_us":-3599000100,"did":"u1"}"#,
        br#"{"grp":"post1970","time_us":3600000000,"did":"u2"}"#,
    ];
    db.ingest_ndjson_json_column_no_wal("j_time", "data", &time_lines)
        .unwrap();

    let scalar_hr = db
        .query(
            "SELECT \
                toHour(fromUnixTimestamp64Micro(-3600000000)) AS pre_h, \
                toHour(fromUnixTimestamp64Micro(3600000000)) AS post_h, \
                DATE_DIFF('millisecond', fromUnixTimestamp64Micro(-3600000000), fromUnixTimestamp64Micro(-3599000100)) AS pre_ms",
        )
        .unwrap();
    assert_eq!(
        i64_of(&scalar_hr.rows[0][0]),
        Some(23),
        "BUG [P1]: toHour(fromUnixTimestamp64Micro(-3600000000)) mis-scaled ns as ms! got {:?}",
        scalar_hr.rows[0][0]
    );
    assert_eq!(
        i64_of(&scalar_hr.rows[0][1]),
        Some(1),
        "BUG [P1]: toHour(fromUnixTimestamp64Micro(3600000000)) mis-scaled ns as ms! got {:?}",
        scalar_hr.rows[0][1]
    );
    // -3_600_000_000 us -> -3_600_000 ms; -3_599_000_100 us -> floor(-3_599_000.1) = -3_599_001 ms -> diff = 999 ms
    assert_eq!(i64_of(&scalar_hr.rows[0][2]), Some(999));

    let q3_fast = db
        .query(
            "SELECT data.grp, toHour(fromUnixTimestamp64Micro(data.time_us)) AS hr, count() AS c \
             FROM j_time \
             GROUP BY data.grp, hr \
             ORDER BY data.grp ASC",
        )
        .unwrap();
    assert_eq!(q3_fast.rows.len(), 2);
    assert_eq!(q3_fast.rows[0][0], JsonValue::String("post1970".into()));
    assert_eq!(i64_of(&q3_fast.rows[0][1]), Some(1));
    assert_eq!(q3_fast.rows[1][0], JsonValue::String("pre1970".into()));
    assert_eq!(i64_of(&q3_fast.rows[1][1]), Some(23));

    // 4. Q2 (`GROUP BY col + COUNT(*) + uniqExact(did)`) cardinality boundaries:
    //    - empty table -> 0 rows
    //    - 70 distinct groups (`64..=4096` general path)
    //    - 4,200 distinct groups (`> 4096` fallback path — must NOT truncate or panic!)
    db.query("CREATE TABLE j_q2_empty (data JSON) ENGINE = MergeTree")
        .unwrap();
    let empty_q2 = db
        .query("SELECT data.g, count(), uniqExact(data.did) FROM j_q2_empty GROUP BY data.g")
        .unwrap();
    assert!(empty_q2.rows.is_empty());

    for (tbl, n_groups) in [("j_q2_70", 70usize), ("j_q2_4200", 4_200usize)] {
        db.query(&format!("CREATE TABLE {tbl} (data JSON) ENGINE = MergeTree"))
            .unwrap();
        let mut lines = Vec::with_capacity(n_groups * 2);
        for g in 0..n_groups {
            lines.push(format!(r#"{{"g":"grp_{g:04}","did":"u_{}"}}"#, g % 17));
            lines.push(format!(r#"{{"g":"grp_{g:04}","did":"u_{}"}}"#, (g + 1) % 17));
        }
        let slices: Vec<&[u8]> = lines.iter().map(|s| s.as_bytes()).collect();
        db.ingest_ndjson_json_column_no_wal(tbl, "data", &slices)
            .unwrap();
        let res = db
            .query(&format!(
                "SELECT data.g, count() AS cnt, uniqExact(data.did) AS uniq_u \
                 FROM {tbl} \
                 GROUP BY data.g"
            ))
            .unwrap();
        assert_eq!(
            res.rows.len(),
            n_groups,
            "Q2 group count mismatch for {tbl} ({n_groups} groups)"
        );
        for row in &res.rows {
            assert_eq!(i64_of(&row[1]), Some(2));
            assert_eq!(i64_of(&row[2]), Some(2));
        }
    }
}

// =============================================================================
// SECTION 3: VECTORDBBENCH 1M & SQL HYBRID SECURITY
// =============================================================================

fn resign_tiv2_file(buf: &mut [u8]) {
    let post_off = u64::from_le_bytes(buf[48..56].try_into().unwrap()) as usize;
    let hcrc = crc32c(&buf[0..64]);
    buf[64..68].copy_from_slice(&hcrc.to_le_bytes());
    let mcrc = crc32c(&buf[0..post_off]);
    let blen = buf.len();
    buf[blen - 8..blen - 4].copy_from_slice(&mcrc.to_le_bytes());
}

#[test]
fn rt_ivf_corrupt_block256_headers_and_cold_tv01_integrity() {
    let dir = TempDirGuard::new("ivf_corrupt");

    // 1. Corrupt Block-256 FWHT flag (`0x04`) across forbidden dims: `dim = 0`, `128`, `512` (power-of-2!), `300`.
    for bad_dim in [128usize, 512, 300] {
        let items = make_unit_corpus(32, bad_dim, DistanceMetric::Cosine, 0xB256 + bad_dim as u64);
        let p = dir.path().join(format!("base_{bad_dim}.tivf"));
        let cfg = IvfBuildConfig {
            dim: bad_dim,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            kmeans_iters: 4,
            store_exact_f32: false,
            seed: 1,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 7,
            key_ring: None,
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
        assert!(!idx.uses_block256_fwht());

        let mut bytes = fs::read(&p).unwrap();
        bytes[13] |= 0x04; // TIV2_FLAG_BLOCK256_FWHT
        resign_tiv2_file(&mut bytes);
        let bad_p = dir.path().join(format!("bad_flag_{bad_dim}.tivf"));
        fs::write(&bad_p, &bytes).unwrap();
        assert!(
            matches!(IvfVectorIndex::open_local(&bad_p), Err(DbError::Corruption(_))),
            "crafted TIV2 with 0x04 flag and dim={bad_dim} MUST return Err(Corruption)"
        );
    }

    // Crafted dim = 0 with 0x04 flag.
    {
        let items = make_unit_corpus(16, 64, DistanceMetric::Cosine, 0xD000);
        let p = dir.path().join("base_dim0.tivf");
        let cfg = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 2,
            kmeans_iters: 2,
            store_exact_f32: false,
            seed: 1,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 7,
            key_ring: None,
        };
        IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
        let mut bytes = fs::read(&p).unwrap();
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        bytes[13] |= 0x04;
        let hcrc = crc32c(&bytes[0..64]);
        bytes[64..68].copy_from_slice(&hcrc.to_le_bytes());
        let bad_p = dir.path().join("bad_dim0.tivf");
        fs::write(&bad_p, &bytes).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&bad_p),
            Err(DbError::Corruption(_))
        ));
    }

    // Truncated code bytes in `TIV2` must fail cleanly with Err(Corruption).
    {
        let items = make_unit_corpus(32, 768, DistanceMetric::Cosine, 0x7680);
        let p = dir.path().join("trunc_src.tivf");
        let cfg = IvfBuildConfig {
            dim: 768,
            metric: DistanceMetric::Cosine,
            nlist: 2,
            kmeans_iters: 2,
            store_exact_f32: false,
            seed: 1,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 7,
            key_ring: None,
        };
        IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
        let bytes = fs::read(&p).unwrap();
        let trunc_p = dir.path().join("truncated.tivf");
        fs::write(&trunc_p, &bytes[..bytes.len() - 100]).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&trunc_p),
            Err(DbError::Corruption(_))
        ));
    }

    // 2. Cold `TV01` checks: encrypted (`TAE2`), compressed (`ZSTD` <= 500K floats), truncated mid-vector,
    //    and [P1 BUG REPRO #12] plaintext `TV01_CODEC_RAW` bit-flip tampering circumvention by `pread`!
    // 2a. Encrypted (`TAE2`) with cache=0: valid key works, wrong key fails closed!
    {
        let kr_ok = KeyRing::new(1, derive_key_from_secret("ivf-tde-ok"));
        let kr_bad = KeyRing::new(1, derive_key_from_secret("ivf-tde-bad"));
        let items = make_unit_corpus(64, 64, DistanceMetric::Cosine, 0xAEAD);
        let p = dir.path().join("enc.tivf");
        let cfg = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 2,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 3,
            key_ring: Some(kr_ok.clone()),
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
        idx.set_cache_capacity_bytes(0);
        let (hits, st) = idx.search_with_stats_rerank(&items[0].vector, 5, 4, 8, None).unwrap();
        assert_eq!(hits.len(), 5);
        assert!(st.used_exact_rerank);
        assert!(IvfVectorIndex::open_with_keyring(&p, Some(kr_bad)).is_err());
        assert!(IvfVectorIndex::open_local(&p).is_err());
    }

    // 2b. Compressed `TV01_CODEC_ZSTD` (small corpus <= 500K floats) with cache=0 works cleanly!
    {
        let items = make_unit_corpus(64, 64, DistanceMetric::Cosine, 0x257D);
        let p = dir.path().join("zstd_tv01.tivf");
        let cfg = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 5,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 9,
            key_ring: None,
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
        idx.set_cache_capacity_bytes(0);
        let (hits, st) = idx.search_with_stats_rerank(&items[0].vector, 5, 4, 8, None).unwrap();
        assert_eq!(hits.len(), 5);
        assert!(st.used_exact_rerank);
        assert_eq!(hits[0].trace_id, items[0].trace_id);
    }

    // 2c. [P1 BUG REPRO #12] Cold plaintext `TV01_CODEC_RAW` (`> 500K` floats, `cache = 0`,
    //     `<= 32` candidates) skips CRC32C verification in `eval_local_exact_cluster_streaming`
    //     (`ivf_vector.rs:4291-4375`)! Flipping float bytes inside the raw TV01 payload MUST
    //     fail closed with `Err(DbError::Corruption)` just like cached mode does!
    {
        // 700 x 768 = 537,600 floats > 500,000 -> guaranteed `TV01_CODEC_RAW`!
        let items = make_unit_corpus(700, 768, DistanceMetric::Cosine, 0xC01D_7680);
        let p = dir.path().join("raw_bitrot.tivf");
        let cfg = IvfBuildConfig {
            dim: 768,
            metric: DistanceMetric::Cosine,
            nlist: 2,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 11,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 13,
            key_ring: None,
        };
        IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();

        // Corrupt float payload inside the LAST exact TV01 block (right before the 8-byte trailer)
        // WITHOUT updating `exact_crc`!
        let mut raw_bytes = fs::read(&p).unwrap();
        let target_off = raw_bytes.len() - 64;
        // Flip every byte of one float to 0xFF (NaN!)
        for b in &mut raw_bytes[target_off..target_off + 16] {
            *b ^= 0xFF;
        }
        // Corrupt the first float of every TV01 block found via "TV01" magic scan too so whichever
        // candidate is reranked hits corrupted payload bytes!
        let mut i = 72usize;
        while i + 32 < raw_bytes.len() - 8 {
            if &raw_bytes[i..i + 4] == b"TV01" && raw_bytes[i + 5] == 0 {
                let payload_start = i + 14;
                // Corrupt first 32 floats of this cluster's raw TV01 block
                let end = (payload_start + 768 * 4 * 2).min(raw_bytes.len() - 8);
                for b in &mut raw_bytes[payload_start..end] {
                    *b ^= 0x55;
                }
                i = end;
            } else {
                i += 1;
            }
        }
        let corrupt_p = dir.path().join("raw_bitrot_tampered.tivf");
        fs::write(&corrupt_p, &raw_bytes).unwrap();

        let idx = IvfVectorIndex::open_local(&corrupt_p).unwrap();
        // Verify cached mode catches the corruption via CRC32C:
        idx.set_cache_capacity_bytes(64 * 1024 * 1024);
        assert!(
            matches!(
                idx.search_with_stats_rerank(&items[0].vector, 5, 2, 8, None),
                Err(DbError::Corruption(_))
            ),
            "cached mode must catch TV01 bit-rot via CRC32C"
        );
        // Cold streaming direct-pread mode MUST ALSO fail closed instead of silently returning corrupted distances!
        idx.set_cache_capacity_bytes(0);
        let cold_res = idx.search_with_stats_rerank(&items[0].vector, 5, 2, 8, None);
        assert!(
            matches!(cold_res, Err(DbError::Corruption(_))),
            "BUG [P1]: cold TV01_CODEC_RAW pread fast path bypassed CRC32C and silently returned corrupted vectors: {cold_res:?}"
        );
    }
}

#[test]
fn rt_ivf_degenerate_vectors_and_dense_bitmap_adversarial() {
    let dir = TempDirGuard::new("ivf_degen_bitmap");

    // 1. Degenerate vectors (`0`, `NaN`, `+Inf`, `-Inf`) in train & query across Cosine, L2, Dot.
    let dim = 16usize;
    for metric in [DistanceMetric::Cosine, DistanceMetric::L2, DistanceMetric::Dot] {
        // Non-finite training vectors must return Err(InvalidArgument).
        for bad_val in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut bad_items = make_unit_corpus(8, dim, metric, 42);
            bad_items[3].vector[0] = bad_val;
            let p = dir.path().join(format!("bad_train_{metric:?}_{}.tivf", bad_val.to_bits()));
            let cfg = IvfBuildConfig {
                dim,
                metric,
                nlist: 2,
                kmeans_iters: 2,
                store_exact_f32: true,
                seed: 1,
                rabitq_bits: IvfQuantBits::Bits4,
                rot_seed: 2,
                key_ring: None,
            };
            assert!(
                matches!(
                    IvfVectorIndex::build_and_save(&bad_items, &cfg, &p),
                    Err(DbError::InvalidArgument(_))
                ),
                "non-finite train vector ({bad_val}) under {metric:?} must fail cleanly"
            );
        }

        // All-zero training vector + all-zero query + non-finite queries.
        let mut items = make_unit_corpus(32, dim, metric, 100);
        items[0].vector = vec![0.0f32; dim];
        let p = dir.path().join(format!("zero_{metric:?}.tivf"));
        let cfg = IvfBuildConfig {
            dim,
            metric,
            nlist: 4,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 3,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 4,
            key_ring: None,
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();

        for bad_q in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut q = vec![0.0f32; dim];
            q[0] = bad_q;
            assert!(
                matches!(
                    idx.search_with_stats(&q, 5, 4, None),
                    Err(DbError::InvalidArgument(_))
                ),
                "non-finite query ({bad_q}) under {metric:?} must return Err(InvalidArgument)"
            );
        }

        let zero_q = vec![0.0f32; dim];
        let (zhits, _) = idx.search_with_stats(&zero_q, 5, 4, None).unwrap();
        if metric == DistanceMetric::Cosine {
            assert!(zhits.is_empty(), "zero-norm cosine query must return empty hits");
        } else {
            for h in &zhits {
                assert!(h.distance.is_finite(), "distance must remain finite for zero query under {metric:?}");
            }
        }
    }

    // 2. `IdPrefilter::DenseBitmap` hardening checks:
    //    - `doc_id = u64::MAX` (`trace_id = [0xFF; 16]`) -> zero overflow / zero OOB!
    //    - Bitmap shorter than max `doc_id` -> zero OOB!
    //    - Empty bitmap `&[]` -> terminates immediately with `clusters_probed == 0`!
    //    - Non-empty bitmap with > 2,048 bits set matching 0 indexed vectors -> adaptive nprobe terminates!
    let mut items = make_unit_corpus(128, 64, DistanceMetric::Cosine, 0xB17B);
    items[0].trace_id = TraceId([0xFF; 16]); // doc_id = u64::MAX!
    items[1].trace_id = TraceId({
        let mut t = [0u8; 16];
        t[0..8].copy_from_slice(&10_000u64.to_le_bytes());
        t
    });

    for bits in [IvfQuantBits::Bits2, IvfQuantBits::Bits4] {
        let p = dir.path().join(format!("bmp_adv_b{}.tivf", bits.bits()));
        let cfg = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 8,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 7,
            rabitq_bits: bits,
            rot_seed: 11,
            key_ring: None,
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();

        // Empty slice `&[]`: must terminate with 0 clusters probed and 0 hits.
        let (eh, es) = idx
            .search_with_id_prefilter_stats(&items[2].vector, 10, 4, 0, None, IdPrefilter::DenseBitmap(&[]))
            .unwrap();
        assert!(eh.is_empty());
        assert_eq!(es.clusters_probed, 0);

        // Short 1-word bitmap (`doc_id 0..64` only, while corpus contains `doc_id = 10_000` & `u64::MAX`).
        let short_bmp = [0b1100u64]; // allows only doc_ids 2 and 3
        let (sh, _) = idx
            .search_with_id_prefilter_stats(
                &items[2].vector,
                10,
                4,
                0,
                None,
                IdPrefilter::DenseBitmap(&short_bmp),
            )
            .unwrap();
        let allowed_traces: HashSet<TraceId> = [items[2].trace_id, items[3].trace_id].into();
        assert_eq!(sh.len(), 2);
        for h in &sh {
            assert!(allowed_traces.contains(&h.trace_id));
        }

        // > 2,048 bits set for doc_ids >= 100_000 (0% actual matches -> adaptive loop must expand & terminate!).
        let mut high_bmp = vec![0u64; 2_000];
        for w in high_bmp.iter_mut().skip(1_600) {
            *w = u64::MAX; // 400 * 64 = 25,600 bits set, all >= doc_id 102,400!
        }
        let (hh, hs) = idx
            .search_with_id_prefilter_stats(
                &items[2].vector,
                10,
                2,
                0,
                None,
                IdPrefilter::DenseBitmap(&high_bmp),
            )
            .unwrap();
        assert!(hh.is_empty());
        assert!(hs.clusters_probed <= 8);
    }
}

#[test]
fn rt_sql_hybrid_cbo_security_rls_lww_gdpr_metric_and_memtable() {
    let dir = TempDirGuard::new("sql_hybrid_sec");
    let dim = 32usize;

    let mut q_vec = vec![0.0f32; dim];
    q_vec[0] = 1.0;
    let q_lit = fmt_vec_lit(&q_vec);

    let (t_victim, s_victim) = doc_id_to_ids(9001);
    let (t_lww, s_lww) = doc_id_to_ids(9002);
    let (t_zero, s_zero) = doc_id_to_ids(9003);

    {
        let db = open_test_db(dir.path(), None);

        // Create two tenant roles with strict RLS policies on `project_id`.
        for (rname, proj) in [("role_alpha", "tenant_alpha"), ("role_beta", "tenant_beta")] {
            db.create_role(RoleDef {
                role_name: rname.into(),
                is_superuser: false,
                can_write: true,
                can_admin: false,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: None,
                created_ns: 1_700_000_000_000_000_000,
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("pol_{rname}"),
                table_name: "spans".into(),
                role_name: rname.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: 1_700_000_000_000_000_000,
            })
            .unwrap();
        }

        // Build 120 spans across `tenant_alpha` and `tenant_beta` (with varying norms for L2/Dot vs Cosine!).
        let mut spans = Vec::new();
        let mut ivf_items = Vec::new();
        let mut rng = Rng64::from_seed(0x5EC0_0032);
        for i in 0..120usize {
            let (tid, sid) = doc_id_to_ids(i as u64);
            let tenant = if i % 2 == 0 { "tenant_alpha" } else { "tenant_beta" };
            let mut v = vec![0.0f32; dim];
            for slot in &mut v {
                *slot = (rng.next_f64() as f32) * 2.0 - 1.0;
            }
            // Scale vectors by different magnitudes so L2/Dot rankings diverge sharply from Cosine!
            let scale = if i == 10 { 50.0 } else { 1.0 + (i % 5) as f32 };
            if i == 10 {
                // Vector nearly aligned with q_vec but magnitude 50 -> huge Dot, huge L2!
                v = vec![0.0f32; dim];
                v[0] = scale;
            } else {
                for slot in &mut v {
                    *slot *= scale;
                }
            }
            let text = format!("classified telemetry {tenant} doc_{i}");
            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                name: "llm.sec".into(),
                kind: SpanKind::Llm,
                user_id: format!("user_{}", i % 10),
                input_messages: vec![ChatMessage::new("user", &text)],
                output_text: text,
                embedding: Some(v.clone()),
                status: SpanStatus::Ok,
                start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1000,
                end_ns: 1_700_000_000_000_010_000 + (i as u64) * 1000,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(tenant.into()));
            spans.push(sp);
            ivf_items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                tenant_id: tenant.into(),
                vector: v,
            });
        }

        // Special span 1: GDPR victim user with exact query vector in `tenant_beta`.
        {
            let mut sp = Span {
                trace_id: t_victim,
                span_id: s_victim,
                name: "llm.victim".into(),
                kind: SpanKind::Llm,
                user_id: "gdpr_victim".into(),
                output_text: "classified telemetry secret victim".into(),
                embedding: Some(q_vec.clone()),
                status: SpanStatus::Ok,
                start_ns: 1_700_000_001_000_000_000,
                end_ns: 1_700_000_001_000_010_000,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("tenant_beta".into()));
            spans.push(sp);
            ivf_items.push(IvfVectorItem {
                trace_id: t_victim,
                span_id: s_victim,
                tenant_id: "tenant_beta".into(),
                vector: q_vec.clone(),
            });
        }

        // Special span 2: LWW target span with exact query vector (`_version = 100`).
        {
            let mut sp = Span {
                trace_id: t_lww,
                span_id: s_lww,
                name: "llm.lww".into(),
                kind: SpanKind::Llm,
                user_id: "lww_user".into(),
                output_text: "lww live vector".into(),
                embedding: Some(q_vec.clone()),
                status: SpanStatus::Ok,
                start_ns: 1_700_000_002_000_000_000,
                end_ns: 1_700_000_002_000_010_000,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("tenant_alpha".into()));
            sp.attributes.insert("_version".into(), JsonValue::Int(100));
            spans.push(sp);
            ivf_items.push(IvfVectorItem {
                trace_id: t_lww,
                span_id: s_lww,
                tenant_id: "tenant_alpha".into(),
                vector: q_vec.clone(),
            });
        }

        // Special span 3: All-zero embedding `[0.0; dim]`.
        {
            let zero_v = vec![0.0f32; dim];
            let mut sp = Span {
                trace_id: t_zero,
                span_id: s_zero,
                name: "llm.zero".into(),
                kind: SpanKind::Llm,
                user_id: "zero_user".into(),
                output_text: "zero embedding".into(),
                embedding: Some(zero_v.clone()),
                status: SpanStatus::Ok,
                start_ns: 1_700_000_003_000_000_000,
                end_ns: 1_700_000_003_000_010_000,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("tenant_alpha".into()));
            spans.push(sp);
            ivf_items.push(IvfVectorItem {
                trace_id: t_zero,
                span_id: s_zero,
                tenant_id: "tenant_alpha".into(),
                vector: zero_v,
            });
        }

        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();

        // Build Cosine `.tivf` with `store_exact_f32 = true`!
        let ivf_cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 8,
            kmeans_iters: 8,
            store_exact_f32: true,
            seed: 77,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 0x5EC0,
            key_ring: None,
        };
        db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();

        // 1. RLS isolation: `role_alpha` MUST NEVER see `tenant_beta` rows (even though `gdpr_victim`
        //    in `tenant_beta` has exact distance 0.0!).
        let rls_sql = format!(
            "SELECT span_id, project_id, COSINE_DISTANCE(embedding, {q_lit}) AS d \
             FROM spans ORDER BY d ASC LIMIT 10"
        );
        let alpha_res = db.query_as_role(&rls_sql, Some("role_alpha")).unwrap();
        assert!(!alpha_res.rows.is_empty());
        for row in &alpha_res.rows {
            assert_eq!(
                row[1].as_str(),
                Some("tenant_alpha"),
                "RLS LEAK: role_alpha received non-tenant_alpha row!"
            );
            assert_ne!(row[0].as_str(), Some(s_victim.to_hex().as_str()));
        }

        let rrf_rls_sql = format!(
            "SELECT span_id, project_id, RRF(BM25_SCORE('classified telemetry'), COSINE_DISTANCE(embedding, {q_lit})) AS rrf \
             FROM spans ORDER BY rrf DESC LIMIT 10"
        );
        let alpha_rrf = db.query_as_role(&rrf_rls_sql, Some("role_alpha")).unwrap();
        for row in &alpha_rrf.rows {
            assert_eq!(row[1].as_str(), Some("tenant_alpha"), "RLS RRF leak!");
        }

        // 2. Wrong-metric fallback: `DOT_PRODUCT` and `L2_DISTANCE` against a `Cosine` `.tivf`
        //    MUST fall back and return exact `Dot` / `L2` rankings (`doc 10` has dot=50.0!).
        let dot_sql = format!(
            "SELECT span_id, DOT_PRODUCT(embedding, {q_lit}) AS dp \
             FROM spans ORDER BY dp DESC LIMIT 3"
        );
        let dot_res = db.query(&dot_sql).unwrap();
        assert_eq!(dot_res.rows.len(), 3);
        let (_, sid10) = doc_id_to_ids(10);
        assert_eq!(
            dot_res.rows[0][0].as_str(),
            Some(sid10.to_hex().as_str()),
            "DOT_PRODUCT on Cosine IVF must fall back and rank magnitude-50 vector #1!"
        );
        assert!((f64_of(&dot_res.rows[0][1]).unwrap() - 50.0).abs() < 1e-4);

        let l2_sql = format!(
            "SELECT span_id, L2_DISTANCE(embedding, {q_lit}) AS d \
             FROM spans ORDER BY d ASC LIMIT 5"
        );
        let l2_res = db.query(&l2_sql).unwrap();
        assert_eq!(l2_res.rows.len(), 5);
        assert!(
            f64_of(&l2_res.rows[0][1]).unwrap() < 1e-5,
            "L2_DISTANCE on Cosine IVF must fall back and rank exact match (d=0) #1"
        );

        // 3. GDPR deletion removes `gdpr_victim` from BOTH SQL and `search_vector_ivf`!
        db.delete_user_data("gdpr_victim").unwrap();
        let (ivf_after_gdpr, _) = db.search_vector_ivf(&q_vec, 10, 8, None).unwrap();
        assert!(
            !ivf_after_gdpr.iter().any(|h| h.span_id == s_victim),
            "GDPR-deleted span leaked through search_vector_ivf!"
        );

        // 4. [P0 BUG REPRO #5a] Memtable-only fresh span visibility in `IndexFirst` (`executor.rs:84432-84659`)!
        //    Ingest a brand-new span into memtable AFTER `build_ivf_vector_index` with a unique query vector
        //    `q_fresh` orthogonal to all older vectors (exact distance 0.0!).
        let mut q_fresh = vec![0.0f32; dim];
        q_fresh[dim - 1] = 1.0;
        let q_fresh_lit = fmt_vec_lit(&q_fresh);
        let (t_fresh, s_fresh) = doc_id_to_ids(9999);
        let mut sp_fresh = Span {
            trace_id: t_fresh,
            span_id: s_fresh,
            name: "llm.fresh_memtable".into(),
            kind: SpanKind::Llm,
            user_id: "fresh_user".into(),
            output_text: "brand new memtable span".into(),
            embedding: Some(q_fresh.clone()),
            status: SpanStatus::Ok,
            start_ns: 1_700_000_009_000_000_000,
            end_ns: 1_700_000_009_000_010_000,
            ..Span::default()
        };
        sp_fresh
            .attributes
            .insert("project_id".into(), JsonValue::String("tenant_alpha".into()));
        db.ingest_span(sp_fresh).unwrap(); // Unflushed in memtable!

        let fresh_sql = format!(
            "SELECT span_id, COSINE_DISTANCE(embedding, {q_fresh_lit}) AS d \
             FROM spans ORDER BY d ASC LIMIT 3"
        );
        let fresh_res = db.query(&fresh_sql).unwrap();
        assert_eq!(
            fresh_res.rows[0][0].as_str(),
            Some(s_fresh.to_hex().as_str()),
            "BUG [P0]: CBO IndexFirst completely missed freshly ingested memtable span (distance 0.0)! got {:?}",
            fresh_res.rows
        );

        // 5. [P0 BUG REPRO #5b] `trust_ivf_exact` zero-vector divergence (`executor.rs:84531-84546`):
        //    In a dedicated 1-cluster Cosine `.tivf` (`store_exact_f32 = true`) where all real spans
        //    have antipodal vector `[-1, 0, ...]` (distance 2.0) and one span has `[0, 0, ...]`
        //    (undefined cosine -> SQL `COSINE_DISTANCE` returns `NULL`), `.tivf` scores `[0..]` as
        //    `dist = 1.0 < 2.0` and `trust_ivf_exact` ranks it #1 with projection `d = NULL`!
        {
            let zdir = TempDirGuard::new("sql_hybrid_zero_vec");
            let zdb = open_test_db(zdir.path(), None);
            let mut z_spans = Vec::new();
            let mut z_items = Vec::new();
            let mut anti_v = vec![0.0f32; dim];
            anti_v[0] = -1.0;
            for i in 0..10u64 {
                let (tid, sid) = doc_id_to_ids(50_000 + i);
                let sp = Span {
                    trace_id: tid,
                    span_id: sid,
                    name: "llm.anti".into(),
                    kind: SpanKind::Llm,
                    embedding: Some(anti_v.clone()),
                    status: SpanStatus::Ok,
                    start_ns: 1_700_000_000_000_000_000 + i * 1000,
                    end_ns: 1_700_000_000_000_010_000 + i * 1000,
                    ..Span::default()
                };
                z_spans.push(sp);
                z_items.push(IvfVectorItem {
                    trace_id: tid,
                    span_id: sid,
                    tenant_id: String::new(),
                    vector: anti_v.clone(),
                });
            }
            let zero_v = vec![0.0f32; dim];
            z_spans.push(Span {
                trace_id: t_zero,
                span_id: s_zero,
                name: "llm.zero_only".into(),
                kind: SpanKind::Llm,
                embedding: Some(zero_v.clone()),
                status: SpanStatus::Ok,
                start_ns: 1_700_000_000_001_000_000,
                end_ns: 1_700_000_000_001_010_000,
                ..Span::default()
            });
            z_items.push(IvfVectorItem {
                trace_id: t_zero,
                span_id: s_zero,
                tenant_id: String::new(),
                vector: zero_v,
            });
            zdb.ingest_spans(z_spans).unwrap();
            zdb.flush().unwrap();
            let zcfg = IvfBuildConfig {
                dim,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                kmeans_iters: 2,
                store_exact_f32: true,
                seed: 1,
                rabitq_bits: IvfQuantBits::Bits4,
                rot_seed: 2,
                key_ring: None,
            };
            zdb.build_ivf_vector_index(&z_items, &zcfg).unwrap();

            let zero_check_sql = format!(
                "SELECT span_id, COSINE_DISTANCE(embedding, {q_lit}) AS d \
                 FROM spans ORDER BY d ASC LIMIT 3"
            );
            let zero_res = zdb.query(&zero_check_sql).unwrap();
            assert_eq!(zero_res.rows.len(), 3);
            for row in &zero_res.rows {
                assert!(
                    row[0].as_str() != Some(s_zero.to_hex().as_str())
                        || !matches!(row[1], JsonValue::Null),
                    "BUG [P0]: trust_ivf_exact ranked all-zero embedding ahead of finite dist=2.0 vectors with phantom distance 1.0 while SQL projection is NULL! rows={:?}",
                    zero_res.rows
                );
            }
        }

        // 6. [P0 BUG REPRO #6] LWW tombstone deletion -> masked before reopen, MUST NOT resurrect after reopen!
        let mut tomb = Span {
            trace_id: t_lww,
            span_id: s_lww,
            name: "llm.lww".into(),
            kind: SpanKind::Llm,
            user_id: "lww_user".into(),
            status: SpanStatus::Ok,
            start_ns: 1_700_000_002_000_000_200,
            end_ns: 1_700_000_002_000_010_200,
            ..Span::default()
        };
        tomb.attributes
            .insert("project_id".into(), JsonValue::String("tenant_alpha".into()));
        tomb.attributes.insert("_version".into(), JsonValue::Int(200));
        tomb.attributes.insert("is_deleted".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![tomb]).unwrap();

        let (ivf_before_reopen, _) = db.search_vector_ivf(&q_vec, 10, 8, None).unwrap();
        assert!(
            !ivf_before_reopen.iter().any(|h| h.span_id == s_lww),
            "LWW tombstone must mask s_lww before reopen"
        );
    }

    // Reopen database: `lww_tombstones` MUST still mask `s_lww` in `search_vector_ivf`!
    {
        let db = open_test_db(dir.path(), None);
        let (ivf_after_reopen, _) = db.search_vector_ivf(&q_vec, 10, 8, None).unwrap();
        assert!(
            !ivf_after_reopen.iter().any(|h| h.span_id == s_lww),
            "BUG [P0]: LWW-deleted span s_lww RESURRECTED in search_vector_ivf after DB reopen (deleted_ids is in-memory only)!"
        );
        let (ivf_gdpr_reopen, _) = db.search_vector_ivf(&q_vec, 10, 8, None).unwrap();
        assert!(
            !ivf_gdpr_reopen.iter().any(|h| h.span_id == s_victim),
            "GDPR-deleted span must stay absent after DB reopen"
        );
    }
}

#[test]
fn derived_merge_alias_clash_preserves_columns_and_clause_bindings() {
    let dir = TempDirGuard::new("derived_merge_alias_clash");
    let db = open_test_db(dir.path(), None);

    for (idx, (name, model)) in [("a", "gpt"), ("A", "GPT")].into_iter().enumerate() {
        let mut attrs = BTreeMap::new();
        attrs.insert("k".to_string(), JsonValue::String("v".to_string()));
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: name.to_string(),
            model: model.to_string(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000 + (idx as u64) * 1_000,
            end_ns: 1_700_000_000_000_001_000 + (idx as u64) * 1_000,
            attributes: attrs,
            ..Span::default()
        })
        .expect("ingest span");
    }

    db.query("CREATE TABLE t (x Int64, y Int64) ENGINE = MergeTree ORDER BY x")
        .expect("create t");
    db.query("INSERT INTO t VALUES (1, 30), (1, 20), (2, 10)")
        .expect("insert t");

    db.query("CREATE TABLE t_ord (x Int64, y Int64) ENGINE = MergeTree ORDER BY x")
        .expect("create t_ord");
    db.query("INSERT INTO t_ord VALUES (1, 30), (2, 20), (3, 10)")
        .expect("insert t_ord");

    db.query("CREATE TABLE ev (k Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY k")
        .expect("create ev");
    // Text order ('07:30...' < '12:00...') differs from UTC time order (12:30Z > 12:00Z).
    db.query(
        "INSERT INTO ev VALUES (1, '2026-03-08T07:30:00-05:00'), (2, '2026-03-08T12:00:00Z')",
    )
    .expect("insert ev");

    db.query("CREATE TABLE orders (id Int64, customer_id Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create orders");
    db.query("INSERT INTO orders VALUES (101, 1), (102, 1), (103, 2)")
        .expect("insert orders");

    db.query("CREATE TABLE customers (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .expect("create customers");
    db.query("INSERT INTO customers VALUES (1, 'c1'), (2, 'c2')")
        .expect("insert customers");

    db.query("CREATE TABLE customers_same (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .expect("create customers_same");
    db.query("INSERT INTO customers_same VALUES (1, 'same'), (2, 'same')")
        .expect("insert customers_same");

    db.query("CREATE TABLE t_lam (x Int64, y Int64, arr Array(Int64)) ENGINE = MergeTree ORDER BY x")
        .expect("create t_lam");
    db.query("INSERT INTO t_lam VALUES (1, 30, [5, 200]), (2, 20, [1, 2]), (3, 10, [50, 150])")
        .expect("insert t_lam");

    db.query("CREATE TABLE t_json (k Int64, x String, doc JSON) ENGINE = MergeTree ORDER BY k")
        .expect("create t_json");
    db.query(
        "INSERT INTO t_json VALUES (1, 'a', '{\"v\": 2}'), (2, 'b', '{\"v\": 1}')",
    )
    .expect("insert t_json");

    db.query(
        "CREATE VIEW v_alias_clash AS SELECT upper(s.name) AS name, count() AS cnt FROM (SELECT name FROM spans) AS s GROUP BY s.name",
    )
    .expect("create view");

    let run_checks = |phase: &str| {
        // Query 1: LIMIT 1 BY rewritten bare column clashing with outer alias `x`.
        let r1 = db
            .query("SELECT a AS x FROM (SELECT y AS a, x AS b FROM t) AS s ORDER BY a LIMIT 1 BY b")
            .expect("query 1");
        assert_eq!(r1.columns, vec!["x"], "{phase}: query 1 columns");
        assert_eq!(
            r1.rows,
            vec![vec![JsonValue::Int(10)], vec![JsonValue::Int(20)]],
            "{phase}: query 1 rows"
        );

        // Query 2: LIMIT 1 BY qualified column whose last name part clashes with outer alias `x`.
        let r2 = db
            .query("SELECT s.y AS x FROM (SELECT q.x, q.y FROM t AS q) AS s ORDER BY s.y LIMIT 1 BY s.x")
            .expect("query 2");
        assert_eq!(r2.columns, vec!["x"], "{phase}: query 2 columns");
        assert_eq!(
            r2.rows,
            vec![vec![JsonValue::Int(10)], vec![JsonValue::Int(20)]],
            "{phase}: query 2 rows"
        );

        // Query 3: GROUP BY derived column clashing with outer alias `name`.
        let r3 = db
            .query("SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY s.name")
            .expect("query 3");
        assert_eq!(r3.columns, vec!["name", "COUNT()"], "{phase}: query 3 columns");
        assert_eq!(
            r3.rows,
            vec![
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
            ],
            "{phase}: query 3 rows"
        );

        // ORDER BY derived column clashing with outer alias `x`, matching unmerged DISTINCT.
        let r_ord = db
            .query("SELECT a AS x FROM (SELECT y AS a, x AS b FROM t_ord) s ORDER BY b")
            .expect("order by clash");
        let r_ord_ref = db
            .query("SELECT a AS x FROM (SELECT DISTINCT y AS a, x AS b FROM t_ord) s ORDER BY b")
            .expect("order by distinct reference");
        assert_eq!(r_ord.columns, vec!["x"], "{phase}: order by clash columns");
        assert_eq!(
            r_ord.rows,
            vec![
                vec![JsonValue::Int(30)],
                vec![JsonValue::Int(20)],
                vec![JsonValue::Int(10)],
            ],
            "{phase}: order by clash rows"
        );
        assert_eq!(r_ord.rows, r_ord_ref.rows, "{phase}: matches unmerged DISTINCT");

        // UNION ALL preserves values and visible column names.
        let r_u1 = db
            .query(
                "(SELECT a AS x FROM (SELECT y AS a, x AS b FROM t) AS s ORDER BY a LIMIT 1 BY b) UNION ALL (SELECT a AS x FROM (SELECT y AS a, x AS b FROM t) AS s ORDER BY a LIMIT 1 BY b)",
            )
            .expect("union all query 1");
        assert_eq!(r_u1.columns, vec!["x"], "{phase}: union all q1 columns");
        assert_eq!(
            r_u1.rows,
            vec![
                vec![JsonValue::Int(10)],
                vec![JsonValue::Int(20)],
                vec![JsonValue::Int(10)],
                vec![JsonValue::Int(20)],
            ],
            "{phase}: union all q1 rows"
        );

        let r_u3 = db
            .query(
                "SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY s.name UNION ALL SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY s.name",
            )
            .expect("union all query 3");
        assert_eq!(r_u3.columns, vec!["name", "COUNT()"], "{phase}: union all q3 columns");
        assert_eq!(
            r_u3.rows,
            vec![
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
            ],
            "{phase}: union all q3 rows"
        );

        let r_u_wrap = db
            .query(
                "SELECT u.x FROM ((SELECT a AS x FROM (SELECT y AS a, x AS b FROM t_ord) AS s ORDER BY b) UNION ALL (SELECT a AS x FROM (SELECT y AS a, x AS b FROM t_ord) AS s ORDER BY b)) AS u",
            )
            .expect("wrapped union all");
        assert_eq!(r_u_wrap.columns, vec!["x"], "{phase}: wrapped union all columns");
        assert_eq!(
            r_u_wrap.rows,
            vec![
                vec![JsonValue::Int(30)],
                vec![JsonValue::Int(20)],
                vec![JsonValue::Int(10)],
                vec![JsonValue::Int(30)],
                vec![JsonValue::Int(20)],
                vec![JsonValue::Int(10)],
            ],
            "{phase}: wrapped union all rows"
        );

        let r_u3_wrap = db
            .query(
                "SELECT u.name, u.c FROM (SELECT upper(s.name) AS name, count() AS c FROM (SELECT name FROM spans) AS s GROUP BY s.name UNION ALL SELECT upper(s.name) AS name, count() AS c FROM (SELECT name FROM spans) AS s GROUP BY s.name) AS u",
            )
            .expect("wrapped union all query 3");
        assert_eq!(r_u3_wrap.columns, vec!["name", "c"], "{phase}: wrapped union all q3 columns");
        assert_eq!(
            r_u3_wrap.rows,
            vec![
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
            ],
            "{phase}: wrapped union all q3 rows"
        );

        // One more nested level for queries 1-3 and ORDER BY clash.
        let r1_deep = db
            .query(
                "SELECT a AS x FROM (SELECT s1.a, s1.b FROM (SELECT y AS a, x AS b FROM t) AS s1) AS s2 ORDER BY a LIMIT 1 BY b",
            )
            .expect("nested query 1");
        assert_eq!(r1_deep.columns, vec!["x"], "{phase}: nested q1 columns");
        assert_eq!(
            r1_deep.rows,
            vec![vec![JsonValue::Int(10)], vec![JsonValue::Int(20)]],
            "{phase}: nested q1 rows"
        );

        let r2_deep = db
            .query(
                "SELECT s2.y AS x FROM (SELECT s1.x, s1.y FROM (SELECT q.x, q.y FROM t AS q) AS s1) AS s2 ORDER BY s2.y LIMIT 1 BY s2.x",
            )
            .expect("nested query 2");
        assert_eq!(r2_deep.columns, vec!["x"], "{phase}: nested q2 columns");
        assert_eq!(
            r2_deep.rows,
            vec![vec![JsonValue::Int(10)], vec![JsonValue::Int(20)]],
            "{phase}: nested q2 rows"
        );

        let r3_deep = db
            .query(
                "SELECT upper(s2.name) AS name, count() FROM (SELECT s1.name FROM (SELECT name FROM spans) AS s1) AS s2 GROUP BY s2.name",
            )
            .expect("nested query 3");
        assert_eq!(r3_deep.columns, vec!["name", "COUNT()"], "{phase}: nested q3 columns");
        assert_eq!(
            r3_deep.rows,
            vec![
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
            ],
            "{phase}: nested q3 rows"
        );

        let r_ord_deep = db
            .query(
                "SELECT a AS x FROM (SELECT s1.a, s1.b FROM (SELECT y AS a, x AS b FROM t_ord) AS s1) AS s2 ORDER BY b",
            )
            .expect("nested order by clash");
        assert_eq!(r_ord_deep.columns, vec!["x"], "{phase}: nested order by columns");
        assert_eq!(
            r_ord_deep.rows,
            vec![
                vec![JsonValue::Int(30)],
                vec![JsonValue::Int(20)],
                vec![JsonValue::Int(10)],
            ],
            "{phase}: nested order by rows"
        );

        // Query 3 with HAVING s.name = 'a'.
        let r3_hav = db
            .query(
                "SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY s.name HAVING s.name = 'a'",
            )
            .expect("query 3 having");
        assert_eq!(r3_hav.columns, vec!["name", "COUNT()"], "{phase}: q3 having columns");
        assert_eq!(
            r3_hav.rows,
            vec![vec![JsonValue::String("A".into()), JsonValue::Int(1)]],
            "{phase}: q3 having rows"
        );

        // Temporal HAVING on written alias `ts` alongside clashing GROUP BY `s.ts`.
        // Text comparison against '2026-03-08T12:15:00Z' would match neither row; UTC time keeps k = 1.
        let r_ev = db
            .query(
                "SELECT groupArray(s.k) AS g, max(s.ts) AS ts FROM (SELECT k, ts FROM ev) AS s GROUP BY s.k, s.ts HAVING ts > '2026-03-08T12:15:00Z'",
            )
            .expect("ev temporal having");
        assert_eq!(r_ev.columns, vec!["g", "ts"], "{phase}: ev columns");
        assert_eq!(r_ev.rows.len(), 1, "{phase}: ev row count (rows={:?})", r_ev.rows);
        assert_eq!(
            r_ev.rows[0][0],
            JsonValue::Array(vec![JsonValue::Int(1)]),
            "{phase}: ev must return only k = 1 (12:30Z > 12:15Z)"
        );

        // Temporal ORDER BY on written alias `ts` alongside clashing GROUP BY `s.ts`.
        // Text order DESC would put k = 2 first; UTC time DESC puts k = 1 (12:30Z) before k = 2 (12:00Z).
        let r_ev_ord = db
            .query(
                "SELECT groupArray(s.k) AS g, max(s.ts) AS ts FROM (SELECT k, ts FROM ev) AS s GROUP BY s.k, s.ts ORDER BY ts DESC",
            )
            .expect("ev temporal order by");
        assert_eq!(r_ev_ord.columns, vec!["g", "ts"], "{phase}: ev order columns");
        assert_eq!(r_ev_ord.rows.len(), 2, "{phase}: ev order row count");
        assert_eq!(r_ev_ord.rows[0][0], JsonValue::Array(vec![JsonValue::Int(1)]));
        assert_eq!(r_ev_ord.rows[1][0], JsonValue::Array(vec![JsonValue::Int(2)]));

        // Clash beside merged span attribute subscript lookup.
        let r_attr = db
            .query(
                "SELECT lower(s.model) AS model, count() FROM (SELECT model, attributes FROM spans) AS s WHERE s.attributes['k'] = 'v' GROUP BY s.model",
            )
            .expect("clash beside span attribute lookup");
        assert_eq!(r_attr.columns, vec!["model", "COUNT()"], "{phase}: attr clash columns");
        assert_eq!(
            r_attr.rows,
            vec![
                vec![JsonValue::String("gpt".into()), JsonValue::Int(1)],
                vec![JsonValue::String("gpt".into()), JsonValue::Int(1)],
            ],
            "{phase}: attr clash rows"
        );

        // Controls: GROUP BY written alias `name` keeps single group `(A, 2)`.
        let r_ctrl_gb = db
            .query("SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY name")
            .expect("control group by alias");
        assert_eq!(r_ctrl_gb.columns, vec!["name", "COUNT()"], "{phase}: ctrl gb columns");
        assert_eq!(
            r_ctrl_gb.rows,
            vec![vec![JsonValue::String("A".into()), JsonValue::Int(2)]],
            "{phase}: ctrl gb rows"
        );

        // Controls: JOIN LIMIT 1 BY s.id keeps one row per customer.
        let r_ctrl_join = db
            .query(
                "SELECT s.id FROM (SELECT c.id FROM orders AS o JOIN customers AS c ON o.customer_id = c.id) AS s LIMIT 1 BY s.id",
            )
            .expect("control join limit by");
        assert_eq!(r_ctrl_join.columns, vec!["id"], "{phase}: ctrl join columns");
        let mut ids: Vec<i64> = r_ctrl_join
            .rows
            .iter()
            .map(|r| r[0].as_i64().expect("customer id"))
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 2], "{phase}: ctrl join one row per customer");

        // Written alias + nested column both in GROUP BY.
        let r_both_gb = db
            .query("SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY name, s.name")
            .expect("both alias and nested col in group by");
        assert_eq!(r_both_gb.columns, vec!["name", "COUNT()"], "{phase}: both gb columns");
        assert_eq!(
            r_both_gb.rows,
            vec![
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
            ],
            "{phase}: both gb rows"
        );

        // Written alias in LIMIT BY alongside clashing nested column in ORDER BY.
        let r_lb_alias = db
            .query("SELECT a AS x FROM (SELECT y AS a, x AS b FROM t) AS s ORDER BY b LIMIT 1 BY x")
            .expect("limit by written alias");
        assert_eq!(r_lb_alias.columns, vec!["x"], "{phase}: limit by alias columns");
        assert_eq!(r_lb_alias.rows.len(), 3, "{phase}: limit by alias distinct y values");
        assert_eq!(
            r_lb_alias.rows[2],
            vec![JsonValue::Int(10)],
            "{phase}: ORDER BY b must place x=2 (y=10) last, got {:?}",
            r_lb_alias.rows
        );
        let mut first_two: Vec<i64> = r_lb_alias.rows[..2]
            .iter()
            .map(|r| r[0].as_i64().expect("int y"))
            .collect();
        first_two.sort_unstable();
        assert_eq!(first_two, vec![20, 30], "{phase}: first two rows have b=1");

        // Post-aggregate arrayJoin(groupArray(..)) AS x ORDER BY x beside clashing GROUP BY s.x.
        let r_aj = db
            .query(
                "SELECT arrayJoin(groupArray(s.y)) AS x FROM (SELECT x, y FROM t) AS s GROUP BY s.x ORDER BY x",
            )
            .expect("arrayJoin groupArray order by alias");
        assert_eq!(r_aj.columns, vec!["x"], "{phase}: arrayJoin columns");
        assert_eq!(
            r_aj.rows,
            vec![
                vec![JsonValue::Int(10)],
                vec![JsonValue::Int(20)],
                vec![JsonValue::Int(30)],
            ],
            "{phase}: arrayJoin expanded rows must sort by scalar x"
        );

        // LIMIT BY over a nested LEFT JOIN where s.id maps to right-table c.id.
        for (tbl, expected_labels) in [
            ("customers", vec!["c1", "c2"]),
            ("customers_same", vec!["same", "same"]),
        ] {
            let sql = format!(
                "SELECT s.oid, s.label AS id FROM (SELECT o.id AS oid, c.id, c.label FROM orders AS o LEFT JOIN {tbl} AS c ON o.customer_id = c.id) AS s LIMIT 1 BY s.id"
            );
            let r_lj = db.query(&sql).expect("nested left join limit by right id");
            assert_eq!(r_lj.columns, vec!["oid", "id"], "{phase}: {tbl} columns");
            assert_eq!(
                r_lj.rows.len(),
                2,
                "{phase}: {tbl} must keep 2 rows (one per c.id), got {:?}",
                r_lj.rows
            );
            let mut labels: Vec<String> = r_lj
                .rows
                .iter()
                .map(|r| r[1].as_str().expect("label").to_string())
                .collect();
            labels.sort();
            assert_eq!(labels, expected_labels, "{phase}: {tbl} labels");
        }
        // Direct LEFT JOIN LIMIT 1 BY c.id without a derived subquery.
        let r_direct_lj = db
            .query(
                "SELECT o.id AS oid, c.label AS id FROM orders AS o LEFT JOIN customers_same AS c ON o.customer_id = c.id LIMIT 1 BY c.id",
            )
            .expect("direct left join limit by right id");
        assert_eq!(r_direct_lj.columns, vec!["oid", "id"], "{phase}: direct lj columns");
        assert_eq!(
            r_direct_lj.rows.len(),
            2,
            "{phase}: direct lj must keep 2 rows (one per c.id), got {:?}",
            r_direct_lj.rows
        );

        // Exception 1: WITH ROLLUP skips internal renaming (subtotal row stays filtered by HAVING).
        let r_rollup = db
            .query(
                "SELECT lower(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY lower(s.name) WITH ROLLUP HAVING name = 'a'",
            )
            .expect("with rollup skips renaming");
        assert_eq!(r_rollup.columns, vec!["name", "COUNT()"], "{phase}: rollup columns");
        assert_eq!(
            r_rollup.rows,
            vec![vec![JsonValue::String("a".into()), JsonValue::Int(2)]],
            "{phase}: WITH ROLLUP HAVING name = 'a' must exclude subtotal row"
        );

        // Exception 2: Window functions (e.g. in ORDER BY, where derived merge runs) skip internal renaming.
        let r_win = db
            .query(
                "SELECT upper(s.name) AS name, count() FROM (SELECT name FROM spans) AS s GROUP BY s.name ORDER BY row_number() OVER (ORDER BY count())",
            )
            .expect("window skips renaming");
        assert_eq!(r_win.columns, vec!["name", "COUNT()"], "{phase}: window columns");
        assert_eq!(
            r_win.rows,
            vec![vec![JsonValue::String("A".into()), JsonValue::Int(2)]],
            "{phase}: window query skips internal renaming"
        );

        // Exception 3: Lookup directly on a shadowed alias skips internal renaming so `x->'v'`
        // keeps resolving the outer alias `x` (`doc`) rather than losing it to an internal name.
        let r_alias_lookup = db
            .query(
                "SELECT s.doc AS x, s.k FROM (SELECT k, x, doc FROM t_json) AS s ORDER BY x->'v', s.x",
            )
            .expect("lookup on alias skips renaming");
        assert_eq!(
            r_alias_lookup.columns,
            vec!["x", "k"],
            "{phase}: alias lookup columns"
        );
        let k_order: Vec<i64> = r_alias_lookup
            .rows
            .iter()
            .map(|r| r[1].as_i64().expect("k int"))
            .collect();
        assert_eq!(
            k_order,
            vec![2, 1],
            "{phase}: lookup on shadowed alias must order by doc->'v' (2 then 1), got {:?}",
            r_alias_lookup.rows
        );

        // Lambda parameter `x` hides outer alias `x`.
        let r_lam = db
            .query(
                "SELECT a AS x FROM (SELECT y AS a, x AS b, arr FROM t_lam) AS s ORDER BY arrayExists(x -> x > 100, s.arr) DESC, b ASC",
            )
            .expect("lambda param hides alias");
        assert_eq!(r_lam.columns, vec!["x"], "{phase}: lambda columns");
        assert_eq!(
            r_lam.rows,
            vec![
                vec![JsonValue::Int(30)],
                vec![JsonValue::Int(10)],
                vec![JsonValue::Int(20)],
            ],
            "{phase}: lambda rows"
        );

        // Ordinary view picks up the new behavior immediately.
        let r_view = db
            .query("SELECT name, cnt FROM v_alias_clash")
            .expect("ordinary view");
        assert_eq!(r_view.columns, vec!["name", "cnt"], "{phase}: view columns");
        assert_eq!(
            r_view.rows,
            vec![
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
                vec![JsonValue::String("A".into()), JsonValue::Int(1)],
            ],
            "{phase}: view rows"
        );
    };

    run_checks("unflushed");
    db.flush().expect("flush spans");
    db.custom_tables().flush_all().expect("flush custom tables");
    for tbl in ["t", "t_ord", "ev", "orders", "customers", "customers_same", "t_lam", "t_json"] {
        let stats = db
            .custom_tables()
            .table_disk_stats(tbl)
            .unwrap_or_else(|e| panic!("table_disk_stats({tbl}): {e}"));
        assert!(
            stats.segment_count > 0 && stats.disk_rows > 0,
            "custom table {tbl} must have flushed segments on disk, got {stats:?}"
        );
    }
    run_checks("flushed");
}

#[test]
fn derived_merge_alias_clash_order_by_alias_with_limit() {
    let dir = TempDirGuard::new("derived_merge_order_alias_limit");
    let db = open_test_db(dir.path(), None);

    // 10 older spans with alphabetically early names, 10 newer spans with late names.
    for i in 0..10u64 {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("a{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000 + i * 1_000,
            end_ns: 1_700_000_000_000_001_000 + i * 1_000,
            ..Span::default()
        })
        .expect("ingest older span");
    }
    for i in 0..10u64 {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("z{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_001_000_000_000 + i * 1_000,
            end_ns: 1_700_000_001_000_001_000 + i * 1_000,
            ..Span::default()
        })
        .expect("ingest newer span");
    }

    let sql = "SELECT s.start_ns AS ts, upper(s.name) AS name FROM (SELECT name, start_ns FROM spans) AS s ORDER BY ts DESC, s.name LIMIT 10";
    let expected: Vec<Vec<JsonValue>> = (0..10u64)
        .rev()
        .map(|i| {
            vec![
                JsonValue::Int((1_700_000_001_000_000_000 + i * 1_000) as i64),
                JsonValue::String(format!("Z{i}")),
            ]
        })
        .collect();

    for phase in ["unflushed", "flushed"] {
        if phase == "flushed" {
            db.flush().expect("flush spans");
        }
        let res = db.query(sql).expect("order by alias with limit");
        assert_eq!(res.columns, vec!["ts", "name"], "{phase}: columns");
        assert_eq!(res.rows, expected, "{phase}: must return the 10 newest spans");
    }
}

#[test]
fn derived_merge_group_by_alias_order_by_non_key_stays_on_column_scan() {
    let dir = TempDirGuard::new("derived_merge_group_by_col_scan");
    let base_hour = 1_700_000_400_000_000_000u64;
    let hour_ns = 3_600_000_000_000u64;
    {
        let db = open_test_db(dir.path(), None);
        for i in 0..1_000u64 {
            let start_ns = base_hour + (i % 4) * hour_ns + (i / 4) * 1_000;
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("span_{i}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns,
                end_ns: start_ns + 500,
                ..Span::default()
            })
            .expect("ingest span");
        }
        db.flush().expect("flush 1000 spans");
    }

    // Reopen with a tight max_query_memory_bytes that rejects row-materialization fallback
    // (1,000 RowMaps > 256 KiB) while the vectorized column scan succeeds easily.
    let mut cfg = DbConfig::new(dir.path());
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.wal_sync_mode = SyncMode::Buffered;
    cfg.max_query_memory_bytes = 256 * 1024;
    let db = TrajectDb::open(cfg).expect("reopen with tight query memory");

    let sql = "SELECT toStartOfHour(s.start_ns) AS start_ns, count() FROM (SELECT start_ns FROM spans) AS s GROUP BY start_ns ORDER BY s.start_ns";
    let res = db
        .query(sql)
        .expect("GROUP BY alias + ORDER BY non-key nested col must stay on column scan");
    assert_eq!(res.columns, vec!["start_ns", "COUNT()"]);
    assert_eq!(res.rows.len(), 4);
    for (idx, row) in res.rows.iter().enumerate() {
        assert_eq!(row[1], JsonValue::Int(250), "hour bucket {idx} count");
    }
    let bucket_vals: Vec<i64> = res
        .rows
        .iter()
        .map(|r| r[0].as_i64().expect("hour bucket int"))
        .collect();
    assert!(
        bucket_vals.windows(2).all(|w| w[0] < w[1]),
        "buckets must be strictly ascending: {bucket_vals:?}"
    );
}
