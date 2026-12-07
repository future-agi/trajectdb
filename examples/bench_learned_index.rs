//! Reproducible 10,000,000-Key Learned Index Benchmark:
//! Pure-Rust VLDB `PgmIndex` vs `std::collections::BTreeMap` vs Binary Search (`partition_point`).
//!
//! Usage:
//!   cargo run --locked --release --example bench_learned_index -- \
//!     --keys 10000000 --queries 1000000 --epsilon 32

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use trajectdb::storage::learned_index::PgmIndex;

struct Rng64(u64);

impl Rng64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_f64_01(&mut self) -> f64 {
        // Uniform in (0, 1]
        ((self.next_u64() >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0)
    }
}

fn gen_uniform_sequential(n: usize) -> Vec<i64> {
    let mut rng = Rng64::new(0x1111_2222_3333_4444);
    let mut out = Vec::with_capacity(n);
    let mut cur = 1i64;
    for _ in 0..n {
        out.push(cur);
        // Sequential orderkey-like IDs with small 1..=7 uniform gaps.
        cur += 1 + (rng.next_u64() % 7) as i64;
    }
    out
}

fn gen_clustered_timestamps(n: usize) -> Vec<i64> {
    let mut rng = Rng64::new(0x5555_6666_7777_8888);
    let mut out = Vec::with_capacity(n);
    let mut ts = 1_733_450_000_000_000_000i64; // ~2024-12-06 epoch ns
    for i in 0..n {
        out.push(ts);
        let delta = if i % 4_096 == 0 {
            // Periodic 1..=5 second idle gap between bursts
            1_000_000_000 + (rng.next_u64() % 4_000_000_000) as i64
        } else {
            // Tightly clustered microsecond bursts (including occasional ties)
            (rng.next_u64() % 1_500) as i64
        };
        ts = ts.saturating_add(delta);
    }
    out
}

fn gen_lognormal_skewed(n: usize) -> Vec<i64> {
    let mut rng = Rng64::new(0x9999_AAAA_BBBB_CCCC);
    let mut out = Vec::with_capacity(n);
    let mut cur = -1_000_000_000i64;
    for _ in 0..n {
        out.push(cur);
        // Box-Muller normal -> lognormal inter-key gap (heavy right tail + occasional ties).
        let u1 = rng.next_f64_01();
        let u2 = rng.next_f64_01();
        let z = (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos();
        let step = (2.2 + 1.35 * z).exp();
        let inc = if step < 1.0 {
            0i64
        } else if step > 1e7 {
            10_000_000i64
        } else {
            step as i64
        };
        cur = cur.saturating_add(inc);
    }
    out
}

fn gen_queries(keys: &[i64], n_queries: usize, seed: u64) -> Vec<i64> {
    let mut rng = Rng64::new(seed);
    let n = keys.len();
    let mut qs = Vec::with_capacity(n_queries);
    for i in 0..n_queries {
        let idx = (rng.next_u64() as usize) % n;
        let base = keys[idx];
        // Mix exact hits (50%), near misses (45%), and boundary probes (5%).
        let q = match i % 20 {
            0 => base.saturating_sub(1),
            1 => base.saturating_add(1),
            2..=10 => base,
            11..=18 => base.saturating_add(((rng.next_u64() % 11) as i64) - 5),
            _ => {
                if (rng.next_u64() & 1) == 0 {
                    keys[0].saturating_sub(100)
                } else {
                    keys[n - 1].saturating_add(100)
                }
            }
        };
        qs.push(q);
    }
    qs
}

/// Conservative lower-bound memory footprint of `std::collections::BTreeMap<i64, usize>`
/// in Rust's stdlib (`B = 6`, leaf node has 11 `(K, V)` slots = `11 * 16 + 32 ≈ 208 B`
/// at ~70% average occupancy => `~27 B` per unique entry, plus ~10% internal nodes).
fn estimate_btreemap_bytes(unique_entries: usize) -> usize {
    // Leaf nodes hold 11 keys + 11 vals (176 B) + len/parent header (24 B) ≈ 208 B.
    // Sorted sequential insertion fills leaves near capacity (~10-11 items/leaf),
    // giving ~21 B/entry; random order ~27 B/entry. Use conservative 21 B/entry.
    unique_entries.saturating_mul(21)
}

fn bench_distribution(name: &str, keys: &[i64], queries: &[i64], epsilon: usize) {
    let n = keys.len();
    let qn = queries.len();

    // 1. Build PgmIndex
    let t_pgm_build = Instant::now();
    let pgm = PgmIndex::build(keys, epsilon);
    let pgm_build_s = t_pgm_build.elapsed().as_secs_f64();
    let pgm_bytes = pgm.size_in_bytes();
    let pgm_disk_bytes = pgm.to_bytes().len();

    // 2. Verify 100.000% exact lookup parity across ALL queries BEFORE timing!
    let mut mismatch = 0usize;
    for &q in queries {
        let got = pgm.lower_bound(keys, q);
        let expected = keys.partition_point(|&x| x < q);
        if got != expected {
            mismatch += 1;
            if mismatch <= 3 {
                eprintln!(
                    "MISMATCH [{name}] q={q}: pgm={got} vs exact={expected}, approx={:?}",
                    pgm.approx_pos(q)
                );
            }
        }
    }
    assert_eq!(mismatch, 0, "[{name}] PGM-Index had {mismatch} lookup mismatches!");

    // 3. Time PgmIndex::lower_bound
    let t_pgm = Instant::now();
    let mut acc_pgm = 0usize;
    for &q in queries {
        acc_pgm = acc_pgm.wrapping_add(pgm.lower_bound(keys, black_box(q)));
    }
    let pgm_ns = t_pgm.elapsed().as_nanos() as f64 / (qn as f64);
    black_box(acc_pgm);

    // 4. Time PgmIndex::approx_range_window (ZERO key-array touches!)
    let t_win = Instant::now();
    let mut acc_win = 0usize;
    for &q in queries {
        let (lo, hi) = pgm.approx_range_window(black_box(q), black_box(q.saturating_add(100)));
        acc_win = acc_win.wrapping_add(hi - lo);
    }
    let win_ns = t_win.elapsed().as_nanos() as f64 / (qn as f64);
    black_box(acc_win);

    // 5. Time raw binary search (`partition_point`)
    let t_bs = Instant::now();
    let mut acc_bs = 0usize;
    for &q in queries {
        acc_bs = acc_bs.wrapping_add(keys.partition_point(|&x| x < black_box(q)));
    }
    let bs_ns = t_bs.elapsed().as_nanos() as f64 / (qn as f64);
    black_box(acc_bs);
    assert_eq!(acc_pgm, acc_bs, "[{name}] checksum mismatch pgm vs binary_search!");

    // 6. Build & time `std::collections::BTreeMap<i64, usize>` (first occurrence per distinct key)
    let t_bt_build = Instant::now();
    let mut btree: BTreeMap<i64, usize> = BTreeMap::new();
    let mut prev: Option<i64> = None;
    for (idx, &k) in keys.iter().enumerate() {
        if prev != Some(k) {
            btree.insert(k, idx);
            prev = Some(k);
        }
    }
    let bt_build_s = t_bt_build.elapsed().as_secs_f64();
    let bt_bytes = estimate_btreemap_bytes(btree.len());

    let t_bt = Instant::now();
    let mut acc_bt = 0usize;
    for &q in queries {
        let pos = btree
            .range(black_box(q)..)
            .next()
            .map_or(n, |(_, &pos)| pos);
        acc_bt = acc_bt.wrapping_add(pos);
    }
    let bt_ns = t_bt.elapsed().as_nanos() as f64 / (qn as f64);
    black_box(acc_bt);
    assert_eq!(acc_pgm, acc_bt, "[{name}] checksum mismatch pgm vs BTreeMap!");

    let size_ratio = (bt_bytes as f64) / (pgm_bytes.max(1) as f64);
    let mkeys_per_sec = (n as f64) / 1e6 / pgm_build_s.max(1e-9);
    let bt_mkeys_per_sec = (n as f64) / 1e6 / bt_build_s.max(1e-9);

    println!("\n[{name}] (N = {n}, queries = {qn}, epsilon = {epsilon}, parity = 100.000% PASS)");
    println!(
        "  PgmIndex    : levels={}, segs={} (base={}), mem={:.2} KiB (disk={:.2} KiB), build={:.3}s ({:.1} M keys/s)",
        pgm.num_levels(),
        pgm.segment_count(),
        pgm.base_segment_count(),
        pgm_bytes as f64 / 1024.0,
        pgm_disk_bytes as f64 / 1024.0,
        pgm_build_s,
        mkeys_per_sec
    );
    println!(
        "  BTreeMap    : entries={}, est_mem={:.2} MiB, build={:.3}s ({:.1} M keys/s)",
        btree.len(),
        bt_bytes as f64 / (1024.0 * 1024.0),
        bt_build_s,
        bt_mkeys_per_sec
    );
    println!("  Footprint   : PgmIndex is {:.1}x smaller than BTreeMap!", size_ratio);
    println!(
        "  Latency     : PgmIndex={:.1} ns/q | BTreeMap={:.1} ns/q ({:.2}x) | BinarySearch={:.1} ns/q ({:.2}x) | approx_range_window={:.1} ns/q",
        pgm_ns,
        bt_ns,
        bt_ns / pgm_ns.max(0.1),
        bs_ns,
        bs_ns / pgm_ns.max(0.1),
        win_ns
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut n_keys: usize = 10_000_000;
    let mut n_queries: usize = 1_000_000;
    let mut epsilon: usize = 32;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--keys" if i + 1 < args.len() => {
                n_keys = args[i + 1].parse().expect("invalid --keys");
                i += 2;
            }
            "--queries" if i + 1 < args.len() => {
                n_queries = args[i + 1].parse().expect("invalid --queries");
                i += 2;
            }
            "--epsilon" if i + 1 < args.len() => {
                epsilon = args[i + 1].parse().expect("invalid --epsilon");
                i += 2;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                eprintln!("Usage: bench_learned_index [--keys N] [--queries Q] [--epsilon E]");
                std::process::exit(1);
            }
        }
    }

    println!(
        "=== TrajectDB Pure-Rust VLDB PGM-Index Benchmark (keys={n_keys}, queries={n_queries}, epsilon={epsilon}) ==="
    );

    let uniform = gen_uniform_sequential(n_keys);
    let q_uniform = gen_queries(&uniform, n_queries, 0xA1);
    bench_distribution("1. Uniform / Sequential IDs (o_orderkey)", &uniform, &q_uniform, epsilon);
    drop(uniform);
    drop(q_uniform);

    let timestamps = gen_clustered_timestamps(n_keys);
    let q_ts = gen_queries(&timestamps, n_queries, 0xB2);
    bench_distribution(
        "2. Clustered Nanosecond Timestamps (timestamp_ns)",
        &timestamps,
        &q_ts,
        epsilon,
    );
    drop(timestamps);
    drop(q_ts);

    let skewed = gen_lognormal_skewed(n_keys);
    let q_skew = gen_queries(&skewed, n_queries, 0xC3);
    bench_distribution(
        "3. Lognormal / Skewed Telemetry IDs",
        &skewed,
        &q_skew,
        epsilon,
    );
}
