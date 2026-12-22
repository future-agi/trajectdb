//! Unit tests for the vectorized join kernels: join lookup sizing, the `Positional` lookup and
//! the in-place build from a whole key column, packed group keys for dimension group slots,
//! and precomputed sort keys. They use no database.
use super::*;
use crate::storage::custom_tables::{CtJoinTileBatch, CtJoinTileCol, CtTypedCol, CtTypedColumnarTable};
use std::collections::HashMap;

/// SplitMix64, so the tests need no extra crate and are deterministic.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            v.swap(i, j);
        }
    }
}

fn variant(l: &CtJoinLookup) -> &'static str {
    match l {
        CtJoinLookup::DirectBitset { .. } => "DirectBitset",
        CtJoinLookup::DirectU8 { .. } => "DirectU8",
        CtJoinLookup::DirectU16 { .. } => "DirectU16",
        CtJoinLookup::DenseUnique { .. } => "DenseUnique",
        CtJoinLookup::DenseMulti { .. } => "DenseMulti",
        CtJoinLookup::HashUnique { .. } => "HashUnique",
        CtJoinLookup::HashUniquePartitioned { .. } => "HashUniquePartitioned",
        CtJoinLookup::HashMulti { .. } => "HashMulti",
        CtJoinLookup::DensePairUnique { .. } => "DensePairUnique",
        CtJoinLookup::HashPairUnique { .. } => "HashPairUnique",
        CtJoinLookup::HashPairMulti { .. } => "HashPairMulti",
        CtJoinLookup::StrMulti { .. } => "StrMulti",
        CtJoinLookup::Positional { .. } => "Positional",
    }
}

/// `(probe_unique_int, probe_slice_int)` for one key; the slice keeps match order.
fn probe(l: &CtJoinLookup, k: i64) -> (Option<usize>, Vec<u32>) {
    let mut buf = [0u32; 1];
    (l.probe_unique_int(k), l.probe_slice_int(k, &mut buf).to_vec())
}

/// Every key in `[min - 2, max + 2]` when that range is small; otherwise each key and its
/// neighbours within 2, the range ends, both i64 extremes and pseudo-random keys. The range is
/// computed in i128 so the ends cannot wrap.
fn probe_keys(keys: &[i64], rng: &mut Rng) -> Vec<i64> {
    let clamp = |v: i128| v.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let (lo, hi) = match (keys.iter().min(), keys.iter().max()) {
        (Some(&lo), Some(&hi)) => (lo as i128 - 2, hi as i128 + 2),
        _ => (-3, 3),
    };
    let mut out: Vec<i64> = vec![i64::MIN, i64::MAX, 0, clamp(lo), clamp(hi)];
    if hi - lo <= 200_000 {
        out.extend((lo..=hi).map(clamp));
        return out;
    }
    for &k in keys {
        for d in -2i128..=2 {
            out.push(clamp(k as i128 + d));
        }
    }
    for _ in 0..2_000 {
        out.push(rng.next() as i64);
    }
    out
}

fn assert_same_probes(a: &CtJoinLookup, b: &CtJoinLookup, keys: &[i64], label: &str) {
    assert_eq!(a.is_unique(), b.is_unique(), "{label}: is_unique");
    for &k in keys {
        assert_eq!(probe(a, k), probe(b, k), "{label}: probe {k}");
    }
}

fn key_sets(rng: &mut Rng) -> Vec<(&'static str, Vec<i64>)> {
    let mut shuffled_dense: Vec<i64> = (1_000..1_600).collect();
    rng.shuffle(&mut shuffled_dense);
    let mut dense_dups: Vec<i64> = (0..400).flat_map(|k| [k, k, k + 1]).collect();
    rng.shuffle(&mut dense_dups);
    let mut sparse_dups: Vec<i64> = (0..1_000i64).flat_map(|i| [i * 512, i * 512]).collect();
    rng.shuffle(&mut sparse_dups);
    let wide: Vec<i64> = (0..500).map(|_| rng.next() as i64).collect();
    vec![
        ("empty", Vec::new()),
        ("single", vec![42]),
        ("single at i64::MIN", vec![i64::MIN]),
        ("single at i64::MAX", vec![i64::MAX]),
        ("dense", (1_000..1_500).collect()),
        ("shuffled dense", shuffled_dense),
        ("dense duplicates", dense_dups),
        // A thin subset of a wide range, as in one partition of a range-partitioned table.
        ("sparse partition", (0..3_000i64).map(|i| 5_000_000 + i * 312).collect()),
        ("sparse duplicates", sparse_dups),
        ("negative", (0..1_000i64).map(|i| -500_000 + i * 7).collect()),
        ("near i64::MAX", (0..=333i64).map(|i| i64::MAX - 3 * i).collect()),
        ("near i64::MIN", (0..=200i64).map(|i| i64::MIN + 5 * i).collect()),
        ("both extremes", vec![i64::MIN, 0, i64::MAX]),
        ("wide random", wide),
        ("large sparse", (0..40_000i64).map(|i| i * 37 - 700_000).collect()),
    ]
}

/// Payload patterns: all zero (bitset path), below 255 (one-byte path), row index, and above
/// `u16::MAX` (four-byte path). All stay below `u32::MAX`, which no builder accepts as a payload.
fn payload_sets(n: usize) -> Vec<(&'static str, Vec<u32>)> {
    vec![
        ("zero", vec![0; n]),
        ("small", (0..n).map(|i| (i % 200) as u32).collect()),
        ("index", (0..n).map(|i| i as u32).collect()),
        ("large", (0..n).map(|i| 70_000 + i as u32).collect()),
    ]
}

#[test]
fn per_partition_sizing_returns_the_same_probe_results_as_the_default_rule() {
    let mut rng = Rng(0x5eed);
    for (set_label, keys) in key_sets(&mut rng) {
        let probes = probe_keys(&keys, &mut rng);
        for (pay_label, payloads) in payload_sets(keys.len()) {
            let pairs: Vec<(i64, u32)> = keys.iter().copied().zip(payloads).collect();
            for allow_parallel in [false, true] {
                let label = format!("{set_label}/{pay_label}/parallel={allow_parallel}");
                let old = CtJoinLookup::build_int_pairs_opts(&pairs, allow_parallel);
                let new = CtJoinLookup::build_int_pairs_sized(&pairs, allow_parallel, true);
                assert_same_probes(&old, &new, &probes, &label);
                // The flag off is exactly today's builder.
                let off = CtJoinLookup::build_int_pairs_sized(&pairs, allow_parallel, false);
                assert_eq!(variant(&off), variant(&old), "{label}");
                assert_same_probes(&old, &off, &probes, &label);
            }
        }
    }
}

#[test]
fn per_partition_sizing_uses_a_hash_table_for_a_thin_key_subset() {
    let pairs: Vec<(i64, u32)> = (0..3_000i64).map(|i| (5_000_000 + i * 312, i as u32)).collect();
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_opts(&pairs, false)), "DirectU16");
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&pairs, false, true)), "HashUnique");
    // Dense keys keep the direct array under both rules.
    let dense: Vec<(i64, u32)> = (0..3_000i64).map(|i| (5_000_000 + i, i as u32)).collect();
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&dense, false, true)), "DirectU16");
}

#[test]
fn per_partition_sizing_footprint_boundary_is_inclusive() {
    let lo = 1_000i64;
    // DirectU16: payloads 300 and 301 skip the one-byte array and fit in two bytes.
    let span_u16 = (CtJoinLookup::PER_PARTITION_DIRECT_MAX_BYTES * 8
        / CtJoinLookup::DIRECT_U16_BITS_PER_SLOT) as i64;
    let at = vec![(lo, 300u32), (lo + span_u16 - 1, 301)];
    let over = vec![(lo, 300u32), (lo + span_u16, 301)];
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&at, false, true)), "DirectU16");
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&over, false, true)), "HashUnique");
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_opts(&over, false)), "DirectU16");

    // DirectBitset: payload 0 everywhere, one bit per slot.
    let span_bits = (CtJoinLookup::PER_PARTITION_DIRECT_MAX_BYTES * 8
        / CtJoinLookup::DIRECT_BITSET_BITS_PER_SLOT) as i64;
    let at_bits = vec![(lo, 0u32), (lo + span_bits - 1, 0)];
    let over_bits = vec![(lo, 0u32), (lo + span_bits, 0)];
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&at_bits, false, true)), "DirectBitset");
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&over_bits, false, true)), "HashUnique");
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_opts(&over_bits, false)), "DirectBitset");

    let mut rng = Rng(3);
    for pairs in [&at, &over, &at_bits, &over_bits] {
        let keys: Vec<i64> = pairs.iter().map(|p| p.0).collect();
        let probes = probe_keys(&keys, &mut rng);
        assert_same_probes(
            &CtJoinLookup::build_int_pairs_opts(pairs, false),
            &CtJoinLookup::build_int_pairs_sized(pairs, false, true),
            &probes,
            "footprint boundary",
        );
    }
}

#[test]
fn per_partition_sizing_density_boundary_is_inclusive() {
    let n: i64 = 10_000;
    let density = CtJoinLookup::PER_PARTITION_DIRECT_MIN_DENSITY as i64;
    // `n` keys: 0, 16, 32, ... and the last one at `span - 1`, so the span is exact.
    let make = |span: i64| -> Vec<(i64, u32)> {
        let mut v: Vec<(i64, u32)> = (0..n - 1).map(|i| (i * density, 300 + i as u32)).collect();
        v.push((span - 1, 300 + (n - 1) as u32));
        v
    };
    let span = density * n;
    // Above the footprint limit, so only the density part of the rule can allow it.
    assert!((span as i128) * CtJoinLookup::DIRECT_U16_BITS_PER_SLOT / 8 > CtJoinLookup::PER_PARTITION_DIRECT_MAX_BYTES);
    let at = make(span);
    let over = make(span + 1);
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&at, false, true)), "DirectU16");
    assert_eq!(variant(&CtJoinLookup::build_int_pairs_sized(&over, false, true)), "HashUnique");
    let mut rng = Rng(4);
    for pairs in [&at, &over] {
        let keys: Vec<i64> = pairs.iter().map(|p| p.0).collect();
        let probes = probe_keys(&keys, &mut rng);
        assert_same_probes(
            &CtJoinLookup::build_int_pairs_opts(pairs, false),
            &CtJoinLookup::build_int_pairs_sized(pairs, false, true),
            &probes,
            "density boundary",
        );
    }
}

#[test]
fn per_partition_sizing_sends_sparse_duplicate_keys_to_hash_multi() {
    let mut pairs = Vec::new();
    for i in 0..2_000i64 {
        let k = 5_000_000 + i * 400;
        pairs.push((k, i as u32));
        pairs.push((k, (i + 2_000) as u32));
    }
    let old = CtJoinLookup::build_int_pairs_opts(&pairs, false);
    let new = CtJoinLookup::build_int_pairs_sized(&pairs, false, true);
    assert_eq!(variant(&old), "DenseMulti");
    assert_eq!(variant(&new), "HashMulti");
    let keys: Vec<i64> = pairs.iter().map(|p| p.0).collect();
    let mut rng = Rng(5);
    assert_same_probes(&old, &new, &probe_keys(&keys, &mut rng), "sparse duplicates");
}

#[test]
fn per_partition_sizing_keeps_match_order_so_float_sums_are_bit_identical() {
    // Duplicate build keys thinly spread over a wide range: the default rule builds DenseMulti
    // and the per-partition rule HashMulti. Both must return the matches of a key in insertion
    // order, so a float sum accumulated over the matches has the same bits.
    let mut rng = Rng(6);
    let weights: Vec<f64> = (0..4_096)
        .map(|i| match i % 4 {
            0 => 1e16,
            1 => 1.0,
            2 => -1e16,
            _ => 0.1 * i as f64,
        })
        .collect();
    let mut pairs = Vec::new();
    for d in 0..1_024i64 {
        for _ in 0..4 {
            pairs.push((10_000 + d * 640, rng.below(4_096) as u32));
        }
    }
    rng.shuffle(&mut pairs);
    let old = CtJoinLookup::build_int_pairs_opts(&pairs, false);
    let new = CtJoinLookup::build_int_pairs_sized(&pairs, false, true);
    assert_eq!(variant(&old), "DenseMulti");
    assert_eq!(variant(&new), "HashMulti");
    let (mut total_old, mut total_new) = (0.0f64, 0.0f64);
    let (mut buf_a, mut buf_b) = ([0u32; 1], [0u32; 1]);
    for _ in 0..20_000 {
        let k = 10_000 + rng.below(1_024 * 640 + 10) as i64;
        let ma = old.probe_slice_int(k, &mut buf_a);
        let mb = new.probe_slice_int(k, &mut buf_b);
        assert_eq!(ma, mb, "matches for {k}");
        let (mut sa, mut sb) = (0.0f64, 0.0f64);
        for &p in ma {
            sa += weights[p as usize];
        }
        for &p in mb {
            sb += weights[p as usize];
        }
        assert_eq!(sa.to_bits(), sb.to_bits(), "sum for {k}");
        total_old += sa;
        total_new += sb;
    }
    assert_eq!(total_old.to_bits(), total_new.to_bits());
}

fn int_col(vals: Vec<i64>, nulls: Option<Vec<u8>>) -> CtTypedCol {
    CtTypedCol::Int64 { vals, nulls }
}

fn all_rows(n: usize) -> Vec<u32> {
    (0..n as u32).collect()
}

fn pairs_of(col: &CtTypedCol, rows: &[u32]) -> Vec<(i64, u32)> {
    rows.iter()
        .filter_map(|&r| col.int_at(r as usize).map(|k| (k, r)))
        .collect()
}

#[test]
fn positional_lookup_for_dense_ascending_keys_matches_the_general_build() {
    let mut rng = Rng(7);
    for (lo, n) in [
        (1i64, 2usize),
        (1, 1_000),
        (-500, 777),
        (i64::MAX - 9, 10),
        (i64::MIN, 10),
        (0, 70_000),
    ] {
        let vals: Vec<i64> = (0..n as i64).map(|i| lo + i).collect();
        let col = int_col(vals.clone(), None);
        let rows = all_rows(n);
        let probes = probe_keys(&vals, &mut rng);
        for allow_parallel in [false, true] {
            let label = format!("lo={lo} n={n} parallel={allow_parallel}");
            let got = CtJoinLookup::build_from_col_opts(&col, &rows, allow_parallel).unwrap();
            assert_eq!(variant(&got), "Positional", "{label}");
            assert!(got.is_unique(), "{label}");
            let reference = CtJoinLookup::build_int_pairs_opts(&pairs_of(&col, &rows), allow_parallel);
            assert_same_probes(&got, &reference, &probes, &label);
        }
    }
}

#[test]
fn positional_lookup_has_no_overflow_at_the_i64_extremes() {
    let top = CtJoinLookup::build_from_col_opts(
        &int_col(vec![i64::MAX - 2, i64::MAX - 1, i64::MAX], None),
        &all_rows(3),
        false,
    )
    .unwrap();
    assert_eq!(variant(&top), "Positional");
    assert_eq!(top.probe_unique_int(i64::MAX), Some(2));
    assert_eq!(top.probe_unique_int(i64::MAX - 3), None);
    assert_eq!(top.probe_unique_int(i64::MIN), None);
    assert_eq!(top.probe_unique_int(0), None);
    let bottom = CtJoinLookup::build_from_col_opts(
        &int_col(vec![i64::MIN, i64::MIN + 1, i64::MIN + 2], None),
        &all_rows(3),
        false,
    )
    .unwrap();
    assert_eq!(variant(&bottom), "Positional");
    assert_eq!(bottom.probe_unique_int(i64::MIN), Some(0));
    assert_eq!(bottom.probe_unique_int(i64::MIN + 3), None);
    assert_eq!(bottom.probe_unique_int(i64::MAX), None);
    assert_eq!(bottom.probe_unique_int(-1), None);
}

#[test]
fn positional_lookup_falls_back_unless_every_row_is_a_dense_ascending_key() {
    type Case = (&'static str, Vec<i64>, Option<Vec<u8>>, Vec<u32>);
    let cases: Vec<Case> = vec![
        ("gap", vec![1, 2, 4, 5], None, all_rows(4)),
        ("duplicate", vec![1, 2, 2, 3], None, all_rows(4)),
        ("descending", vec![4, 3, 2, 1], None, all_rows(4)),
        ("single row", vec![7], None, all_rows(1)),
        ("empty table", Vec::new(), None, Vec::new()),
        ("NULL key", vec![1, 2, 3, 4], Some(vec![0b0000_0100]), all_rows(4)),
        ("null bitmap with no NULL set", vec![1, 2, 3, 4], Some(vec![0]), all_rows(4)),
        ("filtered rows", vec![1, 2, 3, 4], None, vec![0, 1, 3]),
        ("rows out of order", vec![1, 2, 3, 4], None, vec![1, 0, 2, 3]),
        ("would wrap past i64::MAX", vec![i64::MAX, i64::MIN], None, all_rows(2)),
        ("stored out of key order", vec![2, 1, 3, 4], None, all_rows(4)),
    ];
    let mut rng = Rng(8);
    for (label, vals, nulls, rows) in cases {
        let col = int_col(vals.clone(), nulls);
        let got = CtJoinLookup::build_from_col_opts(&col, &rows, false).unwrap();
        assert_ne!(variant(&got), "Positional", "{label}");
        let reference = CtJoinLookup::build_int_pairs_opts(&pairs_of(&col, &rows), false);
        assert_eq!(variant(&got), variant(&reference), "{label}");
        assert_same_probes(&got, &reference, &probe_keys(&vals, &mut rng), label);
    }
}

#[test]
fn positional_check_in_parallel_finds_a_late_gap() {
    let n = 2 * CtJoinLookup::PARALLEL_BUILD_THRESHOLD + 5;
    let mut vals: Vec<i64> = (0..n as i64).map(|i| 1 + i).collect();
    let col = int_col(vals.clone(), None);
    let l = CtJoinLookup::build_from_col_opts(&col, &all_rows(n), true).unwrap();
    assert_eq!(variant(&l), "Positional");
    *vals.last_mut().unwrap() += 1;
    let col = int_col(vals.clone(), None);
    let l = CtJoinLookup::build_from_col_opts(&col, &all_rows(n), true).unwrap();
    assert_ne!(variant(&l), "Positional");
    let mut rng = Rng(9);
    assert_same_probes(
        &l,
        &CtJoinLookup::build_int_pairs_opts(&pairs_of(&col, &all_rows(n)), true),
        &probe_keys(&vals, &mut rng),
        "late gap",
    );
}

#[test]
fn whole_column_build_picks_the_same_variant_and_payloads_as_the_pairs_build() {
    let mut rng = Rng(10);
    let mut shuffled: Vec<i64> = (0..3_000).collect();
    rng.shuffle(&mut shuffled);
    let wide: Vec<i64> = (0..200).map(|_| rng.next() as i64).collect();
    let sets: Vec<(&str, Vec<i64>)> = vec![
        ("sparse", (0..5_000i64).map(|i| i * 8 + 1).collect()),
        ("shuffled dense", shuffled),
        ("duplicates", (0..3_000i64).map(|i| i / 3).collect()),
        ("descending", (0..300i64).rev().collect()),
        ("two rows", vec![5, 9]),
        ("wide random", wide),
        ("large sparse", (0..40_000i64).map(|i| i * 3).collect()),
        ("large duplicates", (0..40_000i64).map(|i| i / 2).collect()),
    ];
    for (label, vals) in sets {
        let col = int_col(vals.clone(), None);
        let rows = all_rows(vals.len());
        let probes = probe_keys(&vals, &mut rng);
        for allow_parallel in [false, true] {
            let got = CtJoinLookup::build_from_col_opts(&col, &rows, allow_parallel).unwrap();
            let reference = CtJoinLookup::build_int_pairs_opts(&pairs_of(&col, &rows), allow_parallel);
            assert_eq!(variant(&got), variant(&reference), "{label}");
            assert_same_probes(&got, &reference, &probes, label);
        }
    }
}

#[test]
fn positional_lookup_answers_every_probe_entry_point() {
    let vals: Vec<i64> = (100..110).collect();
    let l = CtJoinLookup::build_from_col_opts(&int_col(vals, None), &all_rows(10), false).unwrap();
    assert_eq!(variant(&l), "Positional");
    assert!(l.is_unique());
    // Probe rows; row 3 is NULL and its stored value (104) would match if NULL were ignored.
    let probe_vals: Vec<i64> = vec![99, 100, 105, 104, 109, 110, 111];
    let probe_nulls: Vec<u8> = vec![0b0000_1000];
    let expected: Vec<Option<usize>> = vec![None, Some(0), Some(5), None, Some(9), None, None];
    let tbl = CtTypedColumnarTable {
        row_count: probe_vals.len(),
        cols: vec![int_col(probe_vals.clone(), Some(probe_nulls.clone()))],
    };
    let tile_cols = [CtJoinTileCol::Int64 {
        vals: probe_vals.as_slice(),
        nulls: Some(probe_nulls.as_slice()),
    }];
    let tile = CtJoinTileBatch {
        row_count: probe_vals.len(),
        cols: &tile_cols,
        seg_order: 0,
        tile_idx: 0,
    };
    let key = VjJoinKey::Single(VjColRef { rel: 0, col: 0 });
    for (row, want) in expected.iter().enumerate() {
        l.prefetch_int(probe_vals[row]);
        l.prefetch_tile_key(&tile, key, row);
        assert_eq!(l.probe_unique_key(&tbl, key, row), *want, "probe_unique_key row {row}");
        assert_eq!(l.probe_unique_tile_key(&tile, key, row), *want, "probe_unique_tile_key row {row}");
        assert_eq!(l.probe_unique_col(&tbl.cols[0], row), *want, "probe_unique_col row {row}");
        let mut buf = [0u32; 1];
        let slice: Vec<usize> = l
            .probe_slice_key(&tbl, key, row, &mut buf)
            .iter()
            .map(|&r| r as usize)
            .collect();
        assert_eq!(slice, want.iter().copied().collect::<Vec<_>>(), "probe_slice_key row {row}");
        assert_eq!(l.contains_key(&tbl, key, row), want.is_some(), "contains_key row {row}");
        if row != 3 {
            assert_eq!(l.probe_unique_int(probe_vals[row]), *want, "probe_unique_int row {row}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Packed group keys
// ---------------------------------------------------------------------------------------------

fn dict_col(dict: &[&str], codes: Vec<u32>) -> CtTypedCol {
    CtTypedCol::DictStr {
        dict: dict.iter().map(|s| s.to_string()).collect(),
        codes,
    }
}

/// Slots from the plain `Vec<i64>` map in first-seen order: the reference.
fn reference_slots(cols: &[&CtTypedCol], rows: &[Vec<usize>]) -> Vec<u32> {
    let mut map: HashMap<Vec<i64>, u32> = HashMap::new();
    rows.iter()
        .map(|r| {
            let key: Vec<i64> = cols
                .iter()
                .zip(r)
                .map(|(c, &row)| vj_compact_gkey_component(c, row))
                .collect();
            let next = map.len() as u32;
            *map.entry(key).or_insert(next)
        })
        .collect()
}

/// Slots from `VjCompactSlotAssigner`, driven the way the dimension group-by drives it. Each
/// entry of `rows` holds one row index per column, so columns may come from different tables.
fn assigner_slots(cols: &[&CtTypedCol], rows: &[Vec<usize>]) -> (Vec<u32>, bool) {
    let mut a = VjCompactSlotAssigner::new(cols, rows.len());
    let packed_at_start = a.packed.is_some();
    let comps_of = |r: &[usize]| -> Vec<i64> {
        cols.iter()
            .zip(r)
            .map(|(c, &row)| vj_compact_gkey_component(c, row))
            .collect()
    };
    let mut reps: Vec<Vec<usize>> = Vec::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let comps = comps_of(r);
        let next = reps.len() as u32;
        let reps_ref = &reps;
        let (s, is_new) = a.assign(&comps, next, |old| comps_of(&reps_ref[old as usize]));
        if is_new {
            assert_eq!(s, next);
            reps.push(r.clone());
        }
        out.push(s);
    }
    (out, packed_at_start)
}

fn random_rows(rng: &mut Rng, lens: &[usize], n: usize) -> Vec<Vec<usize>> {
    (0..n)
        .map(|_| lens.iter().map(|&len| rng.below(len as u64) as usize).collect())
        .collect()
}

#[test]
fn packed_group_keys_assign_the_same_slots_as_the_vec_map() {
    let mut rng = Rng(11);
    // DictStr with a duplicate string under two codes, an empty string and NULL codes.
    let d1 = dict_col(
        &["b", "a", "", "a", "é"],
        (0..300).map(|i| if i % 13 == 0 { u32::MAX } else { (i % 5) as u32 }).collect(),
    );
    // Int64 with negatives, NULLs and the value i64::MIN (which shares NULL's component).
    let ivals: Vec<i64> = (0..200i64)
        .map(|i| if i % 17 == 0 { i64::MIN } else { (i % 23) - 11 })
        .collect();
    let mut inulls = vec![0u8; 200usize.div_ceil(8)];
    for r in (0..200).step_by(9) {
        inulls[r >> 3] |= 1 << (r & 7);
    }
    let i1 = int_col(ivals, Some(inulls));
    // A second dimension's DictStr: a group column on another table of the subtree.
    let d2 = dict_col(&["x", "y", "z"], (0..50).map(|i| (i % 3) as u32).collect());
    // Span 0: one value everywhere.
    let s0 = int_col(vec![5; 40], None);
    let cases: Vec<(&str, Vec<&CtTypedCol>)> = vec![
        ("dict", vec![&d1]),
        ("int with NULL and i64::MIN", vec![&i1]),
        ("dict, int, dict", vec![&d1, &i1, &d2]),
        ("span 0", vec![&s0, &d2]),
    ];
    for (label, cols) in cases {
        let lens: Vec<usize> = cols
            .iter()
            .map(|c| match c {
                CtTypedCol::Int64 { vals, .. } => vals.len(),
                CtTypedCol::DictStr { codes, .. } => codes.len(),
                _ => unreachable!(),
            })
            .collect();
        let rows = random_rows(&mut rng, &lens, 2_000);
        let (got, packed) = assigner_slots(&cols, &rows);
        assert!(packed, "{label}: packed keys apply");
        assert_eq!(got, reference_slots(&cols, &rows), "{label}");
    }
}

#[test]
fn packed_group_keys_merge_null_with_i64_min_like_the_vec_map() {
    let col = int_col(vec![i64::MIN, 0, 3, 3], Some(vec![0b0000_0010]));
    let rows: Vec<Vec<usize>> = vec![vec![0], vec![1], vec![2], vec![3], vec![1], vec![0]];
    let (got, _) = assigner_slots(&[&col], &rows);
    assert_eq!(got, vec![0, 0, 1, 1, 0, 0]);
    assert_eq!(got, reference_slots(&[&col], &rows));
}

#[test]
fn packed_group_keys_choose_flat_or_map_table_by_radix_product() {
    let small = int_col((0..100).collect(), None);
    let p = VjPackedGroupKeys::new(&[&small], 100).unwrap();
    assert!(matches!(p.slots, VjPackedSlots::Flat(_)));
    // Product 101 exceeds 4 slots per active row with 10 active rows.
    let p = VjPackedGroupKeys::new(&[&small], 10).unwrap();
    assert!(matches!(p.slots, VjPackedSlots::Map(_)));
    let wide = int_col(vec![-1_000_000_000, 1_000_000_000], None);
    let p = VjPackedGroupKeys::new(&[&wide], 1 << 30).unwrap();
    assert!(matches!(p.slots, VjPackedSlots::Map(_)));
    let mut rng = Rng(12);
    let rows = random_rows(&mut rng, &[2], 50);
    let (got, packed) = assigner_slots(&[&wide], &rows);
    assert!(packed);
    assert_eq!(got, reference_slots(&[&wide], &rows));
}

#[test]
fn packed_group_keys_fall_back_on_u64_overflow() {
    // One radix past u64: values span the whole i64 range apart from i64::MIN.
    let full = int_col(vec![i64::MIN + 1, i64::MAX, 0], None);
    assert!(VjPackedGroupKeys::new(&[&full], 3).is_none());
    // Each radix fits, the product does not.
    let half = int_col(vec![0, i64::MAX], None);
    assert!(VjPackedGroupKeys::new(&[&half], 2).is_some());
    assert!(VjPackedGroupKeys::new(&[&half, &half], 2).is_none());
    let mut rng = Rng(13);
    let rows = random_rows(&mut rng, &[3, 2], 100);
    let (got, packed) = assigner_slots(&[&full, &half], &rows);
    assert!(!packed);
    assert_eq!(got, reference_slots(&[&full, &half], &rows));
    // A column type other than Int64 or DictStr is never packed.
    let f = CtTypedCol::Float64 { vals: vec![1.0], nulls: None };
    assert!(VjPackedGroupKeys::new(&[&f], 1).is_none());
}

#[test]
fn packed_group_keys_move_to_the_vec_map_on_an_out_of_range_code() {
    // Code 7 is past the two-entry dictionary: packing stops there, and the slots assigned so
    // far move into the `Vec<i64>` map without renumbering.
    let d = dict_col(&["p", "q"], vec![0, 1, u32::MAX, 7, 1, 7, 0]);
    let i = int_col((0..7).map(|v| v % 2).collect(), None);
    let rows: Vec<Vec<usize>> = (0..7).chain(0..7).map(|r| vec![r, r]).collect();
    let (got, packed_at_start) = assigner_slots(&[&d, &i], &rows);
    assert!(packed_at_start);
    assert_eq!(got, reference_slots(&[&d, &i], &rows));
}

// ---------------------------------------------------------------------------------------------
// Precomputed sort keys
// ---------------------------------------------------------------------------------------------

fn sort_test_columns() -> Vec<(&'static str, CtTypedCol)> {
    let dict_codes: Vec<u32> = (0..60u32)
        .map(|i| if i % 11 == 0 { u32::MAX } else { i % 7 })
        .collect();
    let floats = vec![
        0.0,
        -0.0,
        1.5,
        -1.5,
        f64::NAN,
        -f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MIN_POSITIVE,
        -f64::MIN_POSITIVE,
        f64::MAX,
        f64::MIN,
        1.5,
        0.0,
    ];
    vec![
        (
            "dict",
            dict_col(&["beta", "", "alpha", "beta", "Zed", "éclair", "alpha "], dict_codes),
        ),
        (
            "int",
            int_col(
                vec![i64::MIN, -1, 0, 1, i64::MAX, 0, -1, 7, i64::MIN, 3],
                Some(vec![0b0010_0000, 0b0000_0010]),
            ),
        ),
        ("float", CtTypedCol::Float64 { vals: floats, nulls: Some(vec![0b1000_0000, 0]) }),
        ("float no nulls", CtTypedCol::Float64 { vals: vec![-0.0, 0.0, f64::NAN, 2.0], nulls: None }),
        (
            "bool",
            CtTypedCol::Bool {
                vals: vec![0b0101_0110],
                nulls: Some(vec![0b0000_0001]),
            },
        ),
    ]
}

fn col_len(col: &CtTypedCol) -> usize {
    match col {
        CtTypedCol::Int64 { vals, .. } => vals.len(),
        CtTypedCol::Float64 { vals, .. } => vals.len(),
        CtTypedCol::Bool { .. } => 8,
        CtTypedCol::DictStr { codes, .. } => codes.len(),
        CtTypedCol::PlainStr { offsets, .. } => offsets.len() - 1,
    }
}

#[test]
fn slot_sort_keys_compare_exactly_like_typed_cells() {
    for (label, col) in sort_test_columns() {
        let n = col_len(&col);
        // Identity slots, and a permuted subset with several slots on the same row.
        let maps: Vec<Vec<usize>> = vec![
            (0..n).collect(),
            (0..n).map(|s| (s * 7 + 3) % n).collect(),
        ];
        for slot_rows in maps {
            let active: Vec<usize> = (0..n).filter(|s| s % 3 != 1).collect();
            let keys =
                vj_slot_sort_keys(&col, n, active.iter().copied(), |s| slot_rows[s]).unwrap();
            for &a in &active {
                for &b in &active {
                    assert_eq!(
                        keys[a].cmp(&keys[b]),
                        vj_compare_typed_cell(&col, slot_rows[a], slot_rows[b]),
                        "{label}: slots {a} and {b}"
                    );
                }
            }
        }
    }
    let plain = CtTypedCol::PlainStr {
        data: b"ab".to_vec(),
        offsets: vec![0, 1, 2],
        nulls: None,
    };
    assert!(vj_slot_sort_keys(&plain, 2, 0..2, |s| s).is_none());
}

#[test]
fn float_order_key_matches_total_cmp_after_normalising_zero() {
    let vals = [
        0.0,
        -0.0,
        f64::NAN,
        -f64::NAN,
        f64::from_bits(0x7ff0_0000_0000_0001),
        f64::from_bits(0xfff0_0000_0000_0001),
        f64::INFINITY,
        f64::NEG_INFINITY,
        1.0,
        -1.0,
        f64::MIN_POSITIVE / 2.0,
        -f64::MIN_POSITIVE / 2.0,
    ];
    for &a in &vals {
        for &b in &vals {
            assert_eq!(
                vj_f64_order_key(a).cmp(&vj_f64_order_key(b)),
                norm_f64(a).total_cmp(&norm_f64(b)),
                "{a:?} vs {b:?}"
            );
        }
    }
}

/// The direct-sort comparator, as in the dimension group-by: `Agg(0)` compares the count, a
/// group key compares through `keys` when present and through `compare_col` otherwise.
#[allow(clippy::too_many_arguments)]
fn direct_cmp(
    order: &[(usize, bool, Option<bool>)],
    out_exprs: &[VjPostAggExpr],
    gexprs: &[VjGroupExpr],
    dims: &[Option<&CtTypedColumnarTable>],
    rep: &[u32],
    keys: &[Option<Vec<Option<u64>>>],
    a: &(usize, u64),
    b: &(usize, u64),
) -> Ordering {
    for (oi, &(pos, desc, _)) in order.iter().enumerate() {
        let ord = match out_exprs[pos] {
            VjPostAggExpr::Agg(0) => a.1.cmp(&b.1),
            VjPostAggExpr::GroupKey(gi) => {
                if let Some(Some(k)) = keys.get(oi) {
                    k[a.0].cmp(&k[b.0])
                } else {
                    let ge = gexprs[gi];
                    let gc = ge.col_ref();
                    ge.compare_col(
                        &dims[gc.rel].as_ref().unwrap().cols[gc.col],
                        rep[a.0] as usize,
                        rep[b.0] as usize,
                    )
                }
            }
            _ => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return if desc { ord.reverse() } else { ord };
        }
    }
    Ordering::Equal
}

#[test]
fn precomputed_sort_keys_give_the_same_permutation() {
    let mut rng = Rng(14);
    let n_rows = 400usize;
    let tbl = CtTypedColumnarTable {
        row_count: n_rows,
        cols: vec![
            dict_col(
                &["MED BOX", "SM CASE", "", "MED BOX", "jumbo", "ÄÖ"],
                (0..n_rows)
                    .map(|_| if rng.below(10) == 0 { u32::MAX } else { rng.below(6) as u32 })
                    .collect(),
            ),
            int_col((0..n_rows).map(|_| rng.below(5) as i64 - 2).collect(), None),
            CtTypedCol::Float64 {
                vals: (0..n_rows)
                    .map(|_| [0.0, -0.0, 1.25, f64::NAN][rng.below(4) as usize])
                    .collect(),
                nulls: None,
            },
        ],
    };
    let dims: Vec<Option<&CtTypedColumnarTable>> = vec![Some(&tbl)];
    let gexprs = [
        VjGroupExpr::Col(VjColRef { rel: 0, col: 0 }),
        VjGroupExpr::Col(VjColRef { rel: 0, col: 1 }),
        VjGroupExpr::Col(VjColRef { rel: 0, col: 2 }),
    ];
    let out_exprs = vec![
        VjPostAggExpr::GroupKey(0),
        VjPostAggExpr::GroupKey(1),
        VjPostAggExpr::GroupKey(2),
        VjPostAggExpr::Agg(0),
    ];
    // Slot s is represented by row `rep[s]`; distinct slots often share every key, so the
    // permutation also depends on how ties between distinct slots are left.
    let num_slots = 600usize;
    let rep: Vec<u32> = (0..num_slots).map(|_| rng.below(n_rows as u64) as u32).collect();
    let orders: Vec<Vec<(usize, bool, Option<bool>)>> = vec![
        vec![(3, true, None), (0, false, None), (1, false, None), (2, false, None)],
        vec![(0, true, None), (2, false, None)],
        vec![(1, false, None), (3, false, None), (0, true, None)],
    ];
    for order in &orders {
        let active: Vec<(usize, u64)> = (0..num_slots)
            .filter(|s| s % 5 != 0)
            .map(|s| (s, rng.below(4)))
            .collect();
        let keys = vj_order_slot_sort_keys(
            order,
            &out_exprs,
            &gexprs,
            &dims,
            &rep,
            1,
            num_slots,
            active.iter().map(|e| e.0),
        );
        assert!(keys.iter().any(Option::is_some));
        let none: Vec<Option<Vec<Option<u64>>>> = Vec::new();
        let old = |a: &(usize, u64), b: &(usize, u64)| {
            direct_cmp(order, &out_exprs, &gexprs, &dims, &rep, &none, a, b)
        };
        let new = |a: &(usize, u64), b: &(usize, u64)| {
            direct_cmp(order, &out_exprs, &gexprs, &dims, &rep, &keys, a, b)
        };
        for a in &active {
            for b in &active {
                assert_eq!(old(a, b), new(a, b));
            }
        }
        // Unstable full sort (as the distinct-count site), stable full sort (as the sum site),
        // and the top-k path: select, truncate, sort.
        let (mut x, mut y) = (active.clone(), active.clone());
        x.sort_unstable_by(old);
        y.sort_unstable_by(new);
        assert_eq!(x, y);
        let (mut x, mut y) = (active.clone(), active.clone());
        x.sort_by(old);
        y.sort_by(new);
        assert_eq!(x, y);
        for k in [1usize, 7, 50] {
            let (mut x, mut y) = (active.clone(), active.clone());
            x.select_nth_unstable_by(k - 1, old);
            x.truncate(k);
            x.sort_unstable_by(old);
            y.select_nth_unstable_by(k - 1, new);
            y.truncate(k);
            y.sort_unstable_by(new);
            assert_eq!(x, y, "top {k}");
            let (mut x, mut y) = (active.clone(), active.clone());
            x.select_nth_unstable_by(k - 1, old);
            x.truncate(k);
            x.sort_by(old);
            y.select_nth_unstable_by(k - 1, new);
            y.truncate(k);
            y.sort_by(new);
            assert_eq!(x, y, "top {k}, stable");
        }
    }
}

#[test]
fn direct_sort_builds_keys_only_where_they_pay_off() {
    let min = VJ_SORT_KEYS_MIN_ACTIVE;
    // Full sort: keys whenever there are enough rows and slots are not much sparser.
    assert!(vj_direct_sort_wants_keys(false, min, min, None, 0));
    assert!(!vj_direct_sort_wants_keys(true, min - 1, min - 1, None, 0));
    assert!(!vj_direct_sort_wants_keys(
        true,
        min,
        min * VJ_SORT_KEYS_MAX_SLOTS_PER_ACTIVE + 1,
        None,
        0
    ));
    // Top-k over many rows: only when the first item is a group column.
    assert!(vj_direct_sort_wants_keys(true, 10_000, 10_000, Some(10), 0));
    assert!(!vj_direct_sort_wants_keys(false, 10_000, 10_000, Some(10), 0));
    // LIMIT that keeps most rows behaves like a full sort; LIMIT 0 sorts nothing.
    assert!(vj_direct_sort_wants_keys(false, 100, 100, Some(60), 0));
    assert!(!vj_direct_sort_wants_keys(true, 100, 100, Some(0), 0));
}
