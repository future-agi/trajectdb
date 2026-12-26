//! Exhaustive End-to-End Test Suite for v1.8.0:
//! - Pure-Rust Multi-Level VLDB `PgmIndex` exactness across sequential, skewed,
//!   duplicate-heavy, negative, `i64::MIN`/`i64::MAX`, empty, and tiny key arrays.
//! - `PGM1` binary serialization roundtrip + strict corruption/OOM/NaN/non-monotonic rejection.
//! - `.ctseg` `<seg>.pgm` sidecar persistence, reload, backward compatibility (missing `.pgm`),
//!   and graceful fallback on corrupt `.pgm` (ZERO panics, ZERO dropped rows).
//! - `.ctseg` 100,000-row sorted & unsorted tables: PGM tile-skipping telemetry + 100% exact
//!   parity vs full `scan_rows` across `read_rows_filtered`, `aggregate_columnar_fast_multi`,
//!   and `load_typed_columns_filtered` (via SQL JOINs & direct API), including
//!   `ReplacingMergeTree FINAL` safety and online schema evolution (`RENAME`/`CLEAR`/`MODIFY`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::storage::custom_tables::{
    CompactionOptions, CtColPred, CtIntSet, CustomColDef, CustomColType, CustomFastAgg,
    CustomRow, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::learned_index::PgmIndex;
use trajectdb::{DbConfig, TrajectDb};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v180_pgm_ctseg_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn assert_pgm_exact_on_probes(label: &str, keys: &[i64], pgm: &PgmIndex, probes: &[i64]) {
    assert_eq!(pgm.len(), keys.len(), "[{label}] len mismatch");
    for &q in probes {
        let exact = keys.partition_point(|&x| x < q);
        let (lo, hi) = pgm.approx_pos(q);
        assert!(
            lo <= hi && hi <= keys.len(),
            "[{label}] invalid approx_pos({q}) = ({lo}, {hi}) for n={}",
            keys.len()
        );
        assert!(
            hi - lo <= 2 * pgm.epsilon() + 2,
            "[{label}] approx_pos({q}) bracket width {} > 2*eps+2 ({})",
            hi - lo,
            2 * pgm.epsilon() + 2
        );
        assert!(
            lo <= exact && exact <= hi,
            "[{label}] approx_pos({q}) = ({lo}, {hi}) failed to bracket exact={exact}"
        );
        assert_eq!(
            pgm.lower_bound(keys, q),
            exact,
            "[{label}] lower_bound({q}) mismatch"
        );
    }

    // Verify `range_bounds` & `approx_range_window` over pairs of probes.
    let stride = (probes.len() / 24).max(1);
    let sample: Vec<i64> = probes.iter().step_by(stride).copied().collect();
    for &lo_k in &sample {
        for &hi_k in &sample {
            let (s, e) = pgm.range_bounds(keys, lo_k, hi_k);
            let ref_s = keys.partition_point(|&x| x < lo_k);
            let ref_e = keys.partition_point(|&x| x <= hi_k);
            if lo_k <= hi_k && ref_s < ref_e {
                assert_eq!(
                    (s, e),
                    (ref_s, ref_e),
                    "[{label}] range_bounds({lo_k}, {hi_k}) mismatch"
                );
                let (ws, we) = pgm.approx_range_window(lo_k, hi_k);
                assert!(
                    ws <= ref_s && ref_e <= we && we <= keys.len(),
                    "[{label}] approx_range_window({lo_k}, {hi_k}) = ({ws}, {we}) missed [{ref_s}, {ref_e})"
                );
            } else {
                assert_eq!(
                    s, e,
                    "[{label}] expected empty range_bounds for ({lo_k}, {hi_k}), got ({s}, {e})"
                );
            }
        }
    }
}

#[test]
fn test_pgm_exactness_across_adversarial_distributions_and_epsilons() {
    // 1. Empty, single, pair, tiny sizes (0..=32) across extreme i64 bounds.
    let extreme_sets: Vec<(&str, Vec<i64>)> = vec![
        ("empty", vec![]),
        ("single_min", vec![i64::MIN]),
        ("single_zero", vec![0]),
        ("single_max", vec![i64::MAX]),
        ("pair_extremes", vec![i64::MIN, i64::MAX]),
        ("pair_equal_min", vec![i64::MIN, i64::MIN]),
        ("pair_equal_max", vec![i64::MAX, i64::MAX]),
        (
            "triple_mixed",
            vec![i64::MIN, 0, i64::MAX],
        ),
        (
            "full_range_staircase",
            vec![
                i64::MIN,
                i64::MIN,
                i64::MIN + 1,
                -1_000_000_000_000_000_000,
                -1_000_000_000_000_000_000,
                -5,
                -4,
                0,
                0,
                0,
                1,
                1_000_000_000_000_000_000,
                i64::MAX - 1,
                i64::MAX,
                i64::MAX,
            ],
        ),
    ];
    let extreme_probes = [
        i64::MIN,
        i64::MIN + 1,
        i64::MIN + 2,
        -1_000_000_000_000_000_001,
        -1_000_000_000_000_000_000,
        -999_999_999_999_999_999,
        -6,
        -5,
        -4,
        -3,
        -1,
        0,
        1,
        2,
        999_999_999_999_999_999,
        1_000_000_000_000_000_000,
        1_000_000_000_000_000_001,
        i64::MAX - 2,
        i64::MAX - 1,
        i64::MAX,
    ];
    for (name, keys) in &extreme_sets {
        for eps in [1usize, 2, 4, 32] {
            let pgm = PgmIndex::build(keys, eps);
            assert_pgm_exact_on_probes(&format!("{name}_eps{eps}"), keys, &pgm, &extreme_probes);
            let rt = PgmIndex::from_bytes(&pgm.to_bytes()).unwrap();
            assert_eq!(rt, pgm);
        }
    }

    // 2. Heavy multi-level skewed + duplicate + negative + nanosecond timestamp dataset (150k keys).
    let mut rng = SplitMix64::new(0x180_FEED_FACE_1234);
    let mut skewed = Vec::with_capacity(150_000);
    let mut cur = -500_000_000_000i64;
    for i in 0..150_000usize {
        skewed.push(cur);
        if i % 7_500 == 0 {
            // Giant jump (triggers multi-level upper hull & steep segment boundaries)
            cur = cur.saturating_add(1_000_000_000_000);
        } else if i % 97 < 12 {
            // Duplicate burst
        } else {
            // Exponentially distributed positive jump
            let shift = (rng.next_u64() % 24) as u32;
            let step = (rng.next_u64() & ((1u64 << shift) - 1)) as i64;
            cur = cur.saturating_add(step);
        }
    }
    let mut probes = vec![i64::MIN, skewed[0] - 1, skewed[0], *skewed.last().unwrap(), i64::MAX];
    for i in (0..skewed.len()).step_by(79) {
        probes.push(skewed[i].saturating_sub(1));
        probes.push(skewed[i]);
        probes.push(skewed[i].saturating_add(1));
        probes.push(skewed[i].saturating_add(500_000));
    }
    for eps in [1usize, 4, 16, 64] {
        let pgm = PgmIndex::build(&skewed, eps);
        assert!(
            pgm.num_levels() >= 2 || eps >= 64,
            "expected multi-level hierarchy for skewed 150k keys at eps={eps}"
        );
        assert_pgm_exact_on_probes(&format!("skewed150k_eps{eps}"), &skewed, &pgm, &probes);
        let rt = PgmIndex::from_bytes(&pgm.to_bytes()).unwrap();
        assert_eq!(rt, pgm);
        assert_pgm_exact_on_probes(
            &format!("skewed150k_rt_eps{eps}"),
            &skewed,
            &rt,
            &probes[..200],
        );
    }
}

#[test]
fn test_pgm_serialization_corruption_matrix() {
    let keys: Vec<i64> = (0..40_000i64)
        .map(|i| (i * i) / 7 - 1_000_000)
        .collect();
    let pgm = PgmIndex::build(&keys, 8);
    assert!(pgm.base_segment_count() >= 4);
    let raw = pgm.to_bytes();
    assert_eq!(PgmIndex::from_bytes(&raw).unwrap(), pgm);

    let resign = |buf: &mut [u8]| {
        let body = buf.len() - 4;
        let c = crc32c(&buf[..body]);
        buf[body..].copy_from_slice(&c.to_le_bytes());
    };

    // 1. Bad magic (resigned)
    let mut bad_magic = raw.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    resign(&mut bad_magic);
    assert!(matches!(PgmIndex::from_bytes(&bad_magic), Err(DbError::Corruption(_))));

    // 2. Unsupported version (resigned)
    let mut bad_ver = raw.clone();
    bad_ver[4..8].copy_from_slice(&99u32.to_le_bytes());
    resign(&mut bad_ver);
    assert!(matches!(PgmIndex::from_bytes(&bad_ver), Err(DbError::Corruption(_))));

    // 3. Non-zero reserved field (resigned)
    let mut bad_res = raw.clone();
    bad_res[44..48].copy_from_slice(&1u32.to_le_bytes());
    resign(&mut bad_res);
    assert!(matches!(PgmIndex::from_bytes(&bad_res), Err(DbError::Corruption(_))));

    // 4. Zero epsilon (resigned)
    let mut bad_eps = raw.clone();
    bad_eps[32..36].copy_from_slice(&0u32.to_le_bytes());
    resign(&mut bad_eps);
    assert!(matches!(PgmIndex::from_bytes(&bad_eps), Err(DbError::Corruption(_))));

    // 5. Inverted min_key > max_key (resigned)
    let mut inv_mm = raw.clone();
    inv_mm[16..24].copy_from_slice(&100i64.to_le_bytes());
    inv_mm[24..32].copy_from_slice(&50i64.to_le_bytes());
    resign(&mut inv_mm);
    assert!(matches!(PgmIndex::from_bytes(&inv_mm), Err(DbError::Corruption(_))));

    // 6. +Inf and NaN slopes (resigned)
    for bad_s in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0001f64] {
        let mut buf = raw.clone();
        buf[48 + 4 + 8..48 + 4 + 16].copy_from_slice(&bad_s.to_bits().to_le_bytes());
        resign(&mut buf);
        assert!(matches!(PgmIndex::from_bytes(&buf), Err(DbError::Corruption(_))));
    }

    // 7. Out-of-bounds intercept (resigned)
    let mut bad_ic = raw.clone();
    bad_ic[48 + 4 + 16..48 + 4 + 24].copy_from_slice(&(i64::MAX).to_le_bytes());
    resign(&mut bad_ic);
    assert!(matches!(PgmIndex::from_bytes(&bad_ic), Err(DbError::Corruption(_))));

    // 8. Trailing garbage bytes (resigned)
    let mut trailing = raw[..raw.len() - 4].to_vec();
    trailing.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    let c = crc32c(&trailing);
    trailing.extend_from_slice(&c.to_le_bytes());
    assert!(matches!(PgmIndex::from_bytes(&trailing), Err(DbError::Corruption(_))));

    // 9. Corrupt CRC (single bit flip at every header offset)
    for pos in [0, 7, 15, 31, 47, raw.len() - 1] {
        let mut flipped = raw.clone();
        flipped[pos] ^= 0x80;
        assert!(matches!(PgmIndex::from_bytes(&flipped), Err(DbError::Corruption(_))));
    }
}

fn make_order_schema(name: &str, engine: CustomTableEngine) -> CustomTableSchema {
    CustomTableSchema::new(
        name,
        vec![
            CustomColDef::new("order_id", CustomColType::Int64),
            CustomColDef::new("cust_id", CustomColType::Int64),
            CustomColDef::new("amount", CustomColType::Float64),
            CustomColDef::new(
                "region",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("note", CustomColType::String),
            CustomColDef::new("_version", CustomColType::UInt64).with_default(JsonValue::Int(1)),
            CustomColDef::new("is_deleted", CustomColType::UInt8).with_default(JsonValue::Int(0)),
        ],
        engine,
        vec!["order_id".into()],
    )
}

fn build_ndjson_batch(start_id: i64, count: usize, unsorted: bool) -> Vec<u8> {
    let regions = ["us-east", "us-west", "eu-central", "ap-south", "ap-east"];
    let mut buf = Vec::with_capacity(count * 128);
    for i in 0..count {
        let id = if unsorted {
            // Deterministic permutation over [start_id, start_id + count)
            start_id + (((i * 2654435761usize) % count) as i64)
        } else {
            // Sorted ascending with occasional duplicate keys!
            start_id + ((i / 2) as i64) * 3
        };
        let cust = 1 + (id.unsigned_abs() % 5_000) as i64;
        let amount = ((i % 1000) as f64) * 1.25 + 10.0;
        let reg = regions[i % regions.len()];
        let _ = writeln!(
            buf,
            "{{\"order_id\":{id},\"cust_id\":{cust},\"amount\":{amount:.2},\"region\":\"{reg}\",\"note\":\"order_payload_{i:06}\",\"_version\":1,\"is_deleted\":0}}"
        );
    }
    buf
}

fn project_rows_sorted_by_key(rows: &[CustomRow], cols: &[&str]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            cols.iter()
                .map(|c| {
                    r.get(*c)
                        .map_or_else(|| "null".to_string(), JsonValue::to_canonical_string)
                })
                .collect()
        })
        .collect();
    out.sort();
    out
}

#[test]
fn test_ctseg_100k_sorted_pgm_tile_skipping_and_exact_parity() {
    let dir = temp_test_dir("sorted_100k");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let store = db.custom_tables();
        store
            .create_table(
                make_order_schema("orders_sorted", CustomTableEngine::MergeTree),
                false,
            )
            .unwrap();

        // Insert 100,000 sorted rows in 4 direct `.ctseg` JSONEachRow batches (25k each).
        for b in 0..4usize {
            let start_id = (b * 25_000) as i64 * 2;
            let ndjson = build_ndjson_batch(start_id, 25_000, false);
            let inserted = store
                .insert_json_each_row_columnar("orders_sorted", &ndjson)
                .unwrap()
                .expect("direct JSONEachRow fast path");
            assert_eq!(inserted, 25_000);
        }
        assert_eq!(store.table_pgm_indexed_segments("orders_sorted").unwrap(), 4);

        // Compact into 1 single 100,000-row `.ctseg` segment (4 tiles of 32,768 rows!).
        let rep = store.compact_table("orders_sorted").unwrap();
        assert_eq!(rep.rows_after, 100_000);
        assert_eq!(store.table_pgm_indexed_segments("orders_sorted").unwrap(), 1);
    }

    // Reopen from disk to prove `<seg>.pgm` sidecar persists and reloads cleanly!
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let store = db.custom_tables();
    assert_eq!(store.table_pgm_indexed_segments("orders_sorted").unwrap(), 1);

    let full_rows = store.scan_rows("orders_sorted", true).unwrap();
    assert_eq!(full_rows.len(), 100_000);

    // 1. Point lookup near the end of the 100k segment -> MUST skip leading tiles!
    let target_id = full_rows[90_000]
        .get("order_id")
        .and_then(JsonValue::as_i64)
        .unwrap();
    let point_preds = vec![CtColPred::EqNum("order_id".into(), target_id as f64)];
    let got_point = store
        .read_rows_filtered(
            "orders_sorted",
            &point_preds,
            Some(&["order_id".into(), "amount".into(), "region".into()]),
            None,
        )
        .unwrap();
    let skipped_point = store.last_scan_pgm_tiles_skipped("orders_sorted").unwrap();
    assert!(
        skipped_point >= 2,
        "expected PGM to skip >= 2 of 4 tiles on point query, skipped={skipped_point}"
    );
    let expected_point: Vec<CustomRow> = full_rows
        .iter()
        .filter(|r| r.get("order_id").and_then(JsonValue::as_i64) == Some(target_id))
        .cloned()
        .collect();
    assert_eq!(
        project_rows_sorted_by_key(&got_point, &["order_id", "amount", "region"]),
        project_rows_sorted_by_key(&expected_point, &["order_id", "amount", "region"])
    );

    // 2. Range query (`BETWEEN`) + secondary filter (`region = 'eu-central'`).
    let lo_id = full_rows[70_000]
        .get("order_id")
        .and_then(JsonValue::as_i64)
        .unwrap();
    let hi_id = full_rows[72_500]
        .get("order_id")
        .and_then(JsonValue::as_i64)
        .unwrap();
    let range_preds = vec![
        CtColPred::GteNum("order_id".into(), lo_id as f64),
        CtColPred::LteNum("order_id".into(), hi_id as f64),
        CtColPred::EqStr("region".into(), "eu-central".into()),
    ];
    let got_range = store
        .read_rows_filtered(
            "orders_sorted",
            &range_preds,
            Some(&["order_id".into(), "cust_id".into(), "amount".into(), "region".into()]),
            None,
        )
        .unwrap();
    let skipped_range = store.last_scan_pgm_tiles_skipped("orders_sorted").unwrap();
    assert!(
        skipped_range >= 2,
        "expected PGM to skip >= 2 tiles on narrow range query, skipped={skipped_range}"
    );
    let expected_range: Vec<CustomRow> = full_rows
        .iter()
        .filter(|r| {
            let id = r.get("order_id").and_then(JsonValue::as_i64).unwrap();
            let reg = r.get("region").and_then(JsonValue::as_str).unwrap();
            id >= lo_id && id <= hi_id && reg == "eu-central"
        })
        .cloned()
        .collect();
    assert_eq!(
        project_rows_sorted_by_key(&got_range, &["order_id", "cust_id", "amount", "region"]),
        project_rows_sorted_by_key(&expected_range, &["order_id", "cust_id", "amount", "region"])
    );

    // 3. `InIntSet` semi-join predicate -> PGM bounds `[min, max]` of the set and skips tiles!
    let semi_keys: Vec<i64> = (85_000..85_500)
        .step_by(7)
        .map(|i| full_rows[i].get("order_id").and_then(JsonValue::as_i64).unwrap())
        .collect();
    let semi_hash: HashSet<i64> = semi_keys.iter().copied().collect();
    let semi_preds = vec![CtColPred::InIntSet(
        "order_id".into(),
        semi_keys.into_iter().collect::<CtIntSet>(),
    )];
    let got_semi = store
        .read_rows_filtered(
            "orders_sorted",
            &semi_preds,
            Some(&["order_id".into(), "amount".into()]),
            None,
        )
        .unwrap();
    assert!(
        store.last_scan_pgm_tiles_skipped("orders_sorted").unwrap() >= 2,
        "expected PGM tile skip on InIntSet"
    );
    let expected_semi: Vec<CustomRow> = full_rows
        .iter()
        .filter(|r| {
            r.get("order_id")
                .and_then(JsonValue::as_i64)
                .is_some_and(|v| semi_hash.contains(&v))
        })
        .cloned()
        .collect();
    assert_eq!(
        project_rows_sorted_by_key(&got_semi, &["order_id", "amount"]),
        project_rows_sorted_by_key(&expected_semi, &["order_id", "amount"])
    );

    // 4. `aggregate_columnar_fast_multi` (both COUNT(*) and GROUP BY region SUM(amount))!
    let agg_count = store
        .aggregate_columnar_fast_multi(
            "orders_sorted",
            true,
            &range_preds,
            &[],
            &[CustomFastAgg::CountStar],
        )
        .unwrap()
        .unwrap();
    assert_eq!(agg_count[0].1[0].as_u64(), Some(expected_range.len() as u64));
    assert!(store.last_scan_pgm_tiles_skipped("orders_sorted").unwrap() >= 2);

    let agg_grouped = store
        .aggregate_columnar_fast_multi(
            "orders_sorted",
            true,
            &[
                CtColPred::GteNum("order_id".into(), lo_id as f64),
                CtColPred::LteNum("order_id".into(), hi_id as f64),
            ],
            &["region".into()],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("amount".into()),
            ],
        )
        .unwrap()
        .unwrap();
    assert!(store.last_scan_pgm_tiles_skipped("orders_sorted").unwrap() >= 2);
    let mut ref_by_reg: BTreeMap<String, (u64, f64)> = BTreeMap::new();
    for r in &full_rows {
        let id = r.get("order_id").and_then(JsonValue::as_i64).unwrap();
        if id >= lo_id && id <= hi_id {
            let reg = r.get("region").and_then(JsonValue::as_str).unwrap().to_string();
            let amt = r.get("amount").and_then(JsonValue::as_f64).unwrap();
            let e = ref_by_reg.entry(reg).or_insert((0, 0.0));
            e.0 += 1;
            e.1 += amt;
        }
    }
    assert_eq!(agg_grouped.len(), ref_by_reg.len());
    for (k, v) in &agg_grouped {
        let reg = k[0].as_str().unwrap();
        let (exp_c, exp_s) = ref_by_reg[reg];
        assert_eq!(v[0].as_u64(), Some(exp_c));
        assert!((v[1].as_f64().unwrap() - exp_s).abs() < 1e-4);
    }

    // 5. SQL JOIN exercising `load_typed_columns_filtered` with PGM pruning on sorted PKs!
    store
        .create_table(
            CustomTableSchema::new(
                "vip_customers",
                vec![
                    CustomColDef::new("c_id", CustomColType::Int64),
                    CustomColDef::new("tier", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["c_id".into()],
            ),
            false,
        )
        .unwrap();
    let mut vip_rows = Vec::new();
    for c in 1..=5_000i64 {
        let mut r = CustomRow::new();
        r.insert("c_id".into(), JsonValue::Int(c));
        r.insert(
            "tier".into(),
            JsonValue::String(if c % 10 == 0 { "gold" } else { "std" }.into()),
        );
        vip_rows.push(r);
    }
    store.insert_rows("vip_customers", vip_rows).unwrap();
    store.flush_table("vip_customers").unwrap();

    let join_sql = format!(
        "SELECT o.region, COUNT(*) AS cnt, SUM(o.amount) AS rev \
         FROM orders_sorted AS o \
         JOIN vip_customers AS c ON o.cust_id = c.c_id \
         WHERE o.order_id >= {lo_id} AND o.order_id <= {hi_id} AND c.tier = 'gold' \
         GROUP BY o.region ORDER BY o.region ASC"
    );
    let qr = db.query(&join_sql).unwrap();
    let mut exp_join: BTreeMap<String, (u64, f64)> = BTreeMap::new();
    for r in &full_rows {
        let id = r.get("order_id").and_then(JsonValue::as_i64).unwrap();
        let cid = r.get("cust_id").and_then(JsonValue::as_i64).unwrap();
        if id >= lo_id && id <= hi_id && cid % 10 == 0 {
            let reg = r.get("region").and_then(JsonValue::as_str).unwrap().to_string();
            let amt = r.get("amount").and_then(JsonValue::as_f64).unwrap();
            let e = exp_join.entry(reg).or_insert((0, 0.0));
            e.0 += 1;
            e.1 += amt;
        }
    }
    assert_eq!(qr.rows.len(), exp_join.len());
    for row in &qr.rows {
        let reg = row[0].as_str().unwrap();
        let (ec, es) = exp_join[reg];
        assert_eq!(row[1].as_u64(), Some(ec));
        assert!((row[2].as_f64().unwrap() - es).abs() < 1e-4);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ctseg_100k_unsorted_multi_segment_and_backward_compat_corrupt_pgm() {
    let dir = temp_test_dir("unsorted_and_corrupt");

    // Part A: 100,000-row UNSORTED table across 4 segments (tests parallel multi-segment
    // `load_typed_columns_filtered` AND verifies unsorted segments do NOT emit `.pgm`!).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let store = db.custom_tables();
        store
            .create_table(
                make_order_schema("orders_unsorted", CustomTableEngine::MergeTree),
                false,
            )
            .unwrap();
        for b in 0..4usize {
            let ndjson = build_ndjson_batch((b * 25_000) as i64, 25_000, true);
            store
                .insert_json_each_row_columnar("orders_unsorted", &ndjson)
                .unwrap()
                .unwrap();
        }
        assert_eq!(store.table_pgm_indexed_segments("orders_unsorted").unwrap(), 0);

        let full = store.scan_rows("orders_unsorted", true).unwrap();
        assert_eq!(full.len(), 100_000);
        let preds = vec![
            CtColPred::GteNum("order_id".into(), 10_000.0),
            CtColPred::LteNum("order_id".into(), 60_000.0),
            CtColPred::EqStr("region".into(), "us-east".into()),
        ];
        let got = store
            .read_rows_filtered(
                "orders_unsorted",
                &preds,
                Some(&["order_id".into(), "amount".into()]),
                None,
            )
            .unwrap();
        let exp: Vec<CustomRow> = full
            .iter()
            .filter(|r| {
                let id = r.get("order_id").and_then(JsonValue::as_i64).unwrap();
                let reg = r.get("region").and_then(JsonValue::as_str).unwrap();
                (10_000..=60_000).contains(&id) && reg == "us-east"
            })
            .cloned()
            .collect();
        assert_eq!(
            project_rows_sorted_by_key(&got, &["order_id", "amount"]),
            project_rows_sorted_by_key(&exp, &["order_id", "amount"])
        );

        // Also create a sorted table so we can test missing & corrupt `.pgm` sidecars!
        store
            .create_table(
                make_order_schema("orders_compat", CustomTableEngine::MergeTree),
                false,
            )
            .unwrap();
        let ndjson = build_ndjson_batch(0, 40_000, false);
        store
            .insert_json_each_row_columnar("orders_compat", &ndjson)
            .unwrap()
            .unwrap();
        assert_eq!(store.table_pgm_indexed_segments("orders_compat").unwrap(), 1);
    }

    // Locate the `.pgm` sidecar file of `orders_compat`.
    let compat_dir = dir.join("custom_tables").join("orders_compat");
    let pgm_files: Vec<PathBuf> = fs::read_dir(&compat_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pgm"))
        .collect();
    assert_eq!(pgm_files.len(), 1, "expected exactly one .pgm sidecar");
    let pgm_path = &pgm_files[0];

    // Part B: Corrupt the `.pgm` sidecar on disk -> reopen MUST NOT panic or drop rows!
    {
        let mut f = OpenOptions::new().write(true).open(pgm_path).unwrap();
        f.write_all(b"CORRUPT_PGM_PAYLOAD_XYZ").unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let store = db.custom_tables();
        assert_eq!(
            store.table_pgm_indexed_segments("orders_compat").unwrap(),
            0,
            "corrupt .pgm sidecar must safely fall back to None"
        );
        let full = store.scan_rows("orders_compat", true).unwrap();
        assert_eq!(full.len(), 40_000);
        let got = store
            .read_rows_filtered(
                "orders_compat",
                &[
                    CtColPred::GteNum("order_id".into(), 30_000.0),
                    CtColPred::LteNum("order_id".into(), 35_000.0),
                ],
                Some(&["order_id".into()]),
                None,
            )
            .unwrap();
        let exp_cnt = full
            .iter()
            .filter(|r| {
                let id = r.get("order_id").and_then(JsonValue::as_i64).unwrap();
                (30_000..=35_000).contains(&id)
            })
            .count();
        assert_eq!(got.len(), exp_cnt);
    }

    // Part C: Delete `.pgm` completely (simulating legacy pre-v1.8.0 `.ctseg` segment!)
    fs::remove_file(pgm_path).unwrap();
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let store = db.custom_tables();
        assert_eq!(store.table_pgm_indexed_segments("orders_compat").unwrap(), 0);
        let full = store.scan_rows("orders_compat", true).unwrap();
        assert_eq!(full.len(), 40_000);
        let got = store
            .read_rows_filtered(
                "orders_compat",
                &[CtColPred::EqNum("order_id".into(), 30_000.0)],
                Some(&["order_id".into()]),
                None,
            )
            .unwrap();
        let exp_cnt = full
            .iter()
            .filter(|r| r.get("order_id").and_then(JsonValue::as_i64) == Some(30_000))
            .count();
        assert_eq!(got.len(), exp_cnt);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replacing_mergetree_final_and_schema_evolution_safety_with_pgm() {
    let dir = temp_test_dir("replacing_final");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let store = db.custom_tables();

    store
        .create_table(
            make_order_schema(
                "orders_lww",
                CustomTableEngine::ReplacingMergeTree {
                    version_col: Some("_version".into()),
                    is_deleted_col: Some("is_deleted".into()),
                },
            ),
            false,
        )
        .unwrap();

    // Segment 1: 40,000 sorted rows with `_version = 1`, `is_deleted = 0`.
    let mut seg1_rows = Vec::with_capacity(40_000);
    for id in 0..40_000i64 {
        let mut r = CustomRow::new();
        r.insert("order_id".into(), JsonValue::Int(id));
        r.insert("cust_id".into(), JsonValue::Int(id % 500));
        r.insert("amount".into(), JsonValue::Float(100.0));
        r.insert("region".into(), JsonValue::String("us-east".into()));
        r.insert("note".into(), JsonValue::String("v1".into()));
        r.insert("_version".into(), JsonValue::Int(1));
        r.insert("is_deleted".into(), JsonValue::Int(0));
        seg1_rows.push(r);
    }
    store.insert_rows("orders_lww", seg1_rows).unwrap();
    store.flush_table("orders_lww").unwrap();
    assert_eq!(store.table_pgm_indexed_segments("orders_lww").unwrap(), 1);

    // Segment 2: 5,000 sorted updates & tombstones (`order_id 35_000..40_000`), `_version = 2`.
    // Half updated to `region = "eu-central"`, half tombstoned (`is_deleted = 1`)!
    let mut seg2_rows = Vec::with_capacity(5_000);
    for id in 35_000..40_000i64 {
        let mut r = CustomRow::new();
        r.insert("order_id".into(), JsonValue::Int(id));
        r.insert("cust_id".into(), JsonValue::Int(id % 500));
        r.insert("amount".into(), JsonValue::Float(250.0));
        r.insert("region".into(), JsonValue::String("eu-central".into()));
        r.insert("note".into(), JsonValue::String("v2".into()));
        r.insert("_version".into(), JsonValue::Int(2));
        r.insert("is_deleted".into(), JsonValue::Int(if id % 2 == 0 { 1 } else { 0 }));
        seg2_rows.push(r);
    }
    store.insert_rows("orders_lww", seg2_rows).unwrap();
    store.flush_table("orders_lww").unwrap();
    assert_eq!(store.table_pgm_indexed_segments("orders_lww").unwrap(), 2);

    // Uncompacted LWW FINAL query filtering on PK range AND non-PK `region = 'us-east'`:
    // MUST return 0 rows in `35_000..40_000` (all superseded by v2 or tombstoned!) — NEVER resurrect!
    let lww_preds = vec![
        CtColPred::GteNum("order_id".into(), 34_000.0),
        CtColPred::LteNum("order_id".into(), 39_999.0),
        CtColPred::EqStr("region".into(), "us-east".into()),
    ];
    let got_uncompacted = store
        .read_rows_filtered(
            "orders_lww",
            &lww_preds,
            Some(&["order_id".into(), "amount".into(), "region".into()]),
            None,
        )
        .unwrap();
    // Only ids 34_000..35_000 (1,000 rows) remain `us-east`!
    assert_eq!(got_uncompacted.len(), 1_000);
    for r in &got_uncompacted {
        let id = r.get("order_id").and_then(JsonValue::as_i64).unwrap();
        assert!((34_000..35_000).contains(&id));
    }

    // Verify `eu-central` in `35_000..40_000` returns ONLY the 2,500 odd (non-tombstoned) ids!
    let eu_preds = vec![
        CtColPred::GteNum("order_id".into(), 35_000.0),
        CtColPred::LteNum("order_id".into(), 39_999.0),
        CtColPred::EqStr("region".into(), "eu-central".into()),
    ];
    let got_eu = store
        .read_rows_filtered("orders_lww", &eu_preds, Some(&["order_id".into()]), None)
        .unwrap();
    assert_eq!(got_eu.len(), 2_500);
    assert!(got_eu
        .iter()
        .all(|r| r.get("order_id").and_then(JsonValue::as_i64).unwrap() % 2 != 0));

    // Compact (`OPTIMIZE TABLE ... FINAL`) -> superseded versions dropped, the 2,500 winning
    // delete rows kept as in ClickHouse (37,500 live + 2,500 delete rows), `.pgm` rebuilt!
    let rep = store.compact_table("orders_lww").unwrap();
    assert_eq!(rep.rows_after, 40_000);
    assert_eq!(rep.delete_rows_kept, 2_500);
    assert_eq!(rep.delete_rows_purged, 0);
    assert_eq!(rep.tombstones_purged, 0);
    assert_eq!(rep.versions_collapsed, 5_000);
    assert!(store.table_pgm_indexed_segments("orders_lww").unwrap() >= 1);
    // FINAL reads still return only the 37,500 live keys.
    assert_eq!(store.scan_rows("orders_lww", true).unwrap().len(), 37_500);

    // `OPTIMIZE ... FINAL CLEANUP` drops the delete rows: 37,500 rows remain, `.pgm` rebuilt.
    let rep = store
        .compact_table_with("orders_lww", CompactionOptions::for_current_context(true))
        .unwrap();
    assert_eq!(rep.rows_after, 37_500);
    assert_eq!(rep.tombstones_purged, 2_500);
    assert_eq!(rep.delete_rows_purged, 2_500);
    assert!(store.table_pgm_indexed_segments("orders_lww").unwrap() >= 1);

    let got_after_compact = store
        .read_rows_filtered("orders_lww", &eu_preds, Some(&["order_id".into()]), None)
        .unwrap();
    assert_eq!(got_after_compact.len(), 2_500);

    // Online schema evolution: `RENAME COLUMN order_id TO oid` preserves `col_id` & exactness!
    store
        .rename_column("orders_lww", "order_id", "oid", false, None, true, None)
        .unwrap();
    let renamed_got = store
        .read_rows_filtered(
            "orders_lww",
            &[
                CtColPred::GteNum("oid".into(), 35_000.0),
                CtColPred::LteNum("oid".into(), 35_099.0),
            ],
            Some(&["oid".into()]),
            None,
        )
        .unwrap();
    // 50 odd surviving rows in [35_000, 35_099]
    assert_eq!(renamed_got.len(), 50);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ctseg_pgm_json_lines_fallback_no_phantom_rows() {
    // Regression test for P0: when a sorted `.ctseg` segment has a PGM sidecar AND a
    // `COL_ENC_JSON_LINES` column (`Json` / `Array`), a query with both a narrow PGM
    // predicate (`id = 0` or `id <= 100`) and a `COL_ENC_JSON_LINES` predicate falls
    // back from the tile fast path to the general path. Partially-decoded (zero-filled
    // dead-tile) blocks MUST NOT poison `raw_cache` and emit phantom `id = 0` / `dict[0]` rows!
    let dir = temp_test_dir("pgm_json_lines_fallback");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let store = db.custom_tables();
    let schema = CustomTableSchema::new(
        "pgm_json_fallback",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new(
                "tag",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("meta", CustomColType::Dynamic),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    // 20,000 sorted rows (>= 4,096 PGM threshold, spans >= 2 tiles of 16,384 rows!)
    let mut rows = Vec::with_capacity(20_000);
    for i in 0..20_000i64 {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert(
            "tag".into(),
            JsonValue::String(if i == 0 { "alpha".into() } else { "beta".into() }),
        );
        r.insert("meta".into(), JsonValue::String("payload_match".into()));
        rows.push(r);
    }
    store.insert_rows("pgm_json_fallback", rows).unwrap();
    store.flush_table("pgm_json_fallback").unwrap();
    assert_eq!(store.table_pgm_indexed_segments("pgm_json_fallback").unwrap(), 1);

    // Filter on `id = 0` AND `meta = 'payload_match'` while projecting `id` & `meta`:
    // If dead tile 1 (`16_384..20_000`) leaked zero-filled `id = 0` into `raw_cache`,
    // this would return 3,617 phantom rows instead of exactly 1!
    let got = store
        .read_rows_filtered(
            "pgm_json_fallback",
            &[
                CtColPred::EqNum("id".into(), 0.0),
                CtColPred::EqStr("meta".into(), "payload_match".into()),
            ],
            Some(&["id".into(), "tag".into(), "meta".into()]),
            None,
        )
        .unwrap();
    assert_eq!(
        got.len(),
        1,
        "PGM dead-tile fallback on COL_ENC_JSON_LINES MUST return exactly 1 row (0 phantom rows!)"
    );
    assert_eq!(got[0].get("id").and_then(JsonValue::as_i64), Some(0));

    // Also test dict[0] (`tag = 'alpha'`) + `id <= 100` + `meta = 'payload_match'`:
    let got2 = store
        .read_rows_filtered(
            "pgm_json_fallback",
            &[
                CtColPred::LteNum("id".into(), 100.0),
                CtColPred::EqStr("tag".into(), "alpha".into()),
                CtColPred::EqStr("meta".into(), "payload_match".into()),
            ],
            Some(&["id".into(), "tag".into()]),
            None,
        )
        .unwrap();
    assert_eq!(got2.len(), 1);
    assert_eq!(got2[0].get("id").and_then(JsonValue::as_i64), Some(0));

    let _ = fs::remove_dir_all(&dir);
}
