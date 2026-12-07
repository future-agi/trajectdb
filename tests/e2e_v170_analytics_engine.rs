//! Exhaustive E2E Numerical Parity & Adversarial Edge-Case Test Suite for TrajectDB's
//! Unified Vectorized Analytics Engine (`src/query/analytics.rs`).
//!
//! Every analytical module is verified against an independent brute-force reference oracle across
//! edge cases (`NaN`, `±Inf`, `-0.0`, empty slices, boundary windows, ties, overflow boundaries)
//! and multi-threaded workloads.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::query::analytics::{
    AsofDirection, ShiftDirection, WindowFunnelConfig, asof_join_columnar, column_stats_simd,
    compute_cohort_retention_u64, compute_distribution_drift, compute_window_funnel,
    correlation_matrix_simd, detect_cusum_changepoints, detect_cusum_changepoints_with_baseline,
    detect_mad_anomalies, ewma_f64, ols_regression_simd, partitioned_rolling_windows,
    partitioned_window_rank, rolling_min_max_f64, rolling_sum_avg_std_f64, rolling_window_f64,
};

/// Deterministic SplitMix64 PRNG for reproducible tests.
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

fn approx_eq(a: f64, b: f64, rel_tol: f64) -> bool {
    if a.is_nan() && b.is_nan() {
        return true;
    }
    if a.is_infinite() && b.is_infinite() {
        return a.is_sign_positive() == b.is_sign_positive();
    }
    (a - b).abs() <= rel_tol * (1.0 + a.abs().max(b.abs()))
}

fn assert_json_roundtrip(val: &JsonValue) {
    let s = val.to_canonical_string();
    let parsed = json::parse(&s).expect("to_json must produce valid RFC 8259 JSON");
    assert!(!s.is_empty());
    assert!(parsed.as_object().is_some());
}

// ── Oracle Helpers ───────────────────────────────────────────────────────────────────────────────

struct OracleRollingOut {
    count: Vec<u32>,
    sum: Vec<f64>,
    avg: Vec<f64>,
    stddev: Vec<f64>,
    min: Vec<f64>,
    max: Vec<f64>,
}

fn oracle_rolling_window(values: &[f64], window: usize) -> OracleRollingOut {
    let n = values.len();
    let mut cnt = Vec::with_capacity(n);
    let mut sum = Vec::with_capacity(n);
    let mut avg = Vec::with_capacity(n);
    let mut std = Vec::with_capacity(n);
    let mut mn = Vec::with_capacity(n);
    let mut mx = Vec::with_capacity(n);

    if window == 0 {
        return OracleRollingOut {
            count: vec![0; n],
            sum: vec![0.0; n],
            avg: vec![f64::NAN; n],
            stddev: vec![f64::NAN; n],
            min: vec![f64::NAN; n],
            max: vec![f64::NAN; n],
        };
    }

    for i in 0..n {
        let s = (i + 1).saturating_sub(window);
        let slice = &values[s..=i];
        let mut finite = Vec::new();
        let mut pos_inf = 0u32;
        let mut neg_inf = 0u32;
        let mut min_v = f64::NAN;
        let mut max_v = f64::NAN;
        for &v in slice {
            if !v.is_nan() {
                min_v = if min_v.is_nan() { v } else { min_v.min(v) };
                max_v = if max_v.is_nan() { v } else { max_v.max(v) };
            }
            if v.is_finite() {
                finite.push(v);
            } else if v.is_infinite() {
                if v.is_sign_positive() {
                    pos_inf += 1;
                } else {
                    neg_inf += 1;
                }
            }
        }
        mn.push(min_v);
        mx.push(max_v);
        if pos_inf > 0 && neg_inf > 0 {
            cnt.push(finite.len() as u32 + pos_inf + neg_inf);
            sum.push(f64::NAN);
            avg.push(f64::NAN);
            std.push(f64::NAN);
        } else if pos_inf > 0 {
            cnt.push(finite.len() as u32 + pos_inf);
            sum.push(f64::INFINITY);
            avg.push(f64::INFINITY);
            std.push(f64::NAN);
        } else if neg_inf > 0 {
            cnt.push(finite.len() as u32 + neg_inf);
            sum.push(f64::NEG_INFINITY);
            avg.push(f64::NEG_INFINITY);
            std.push(f64::NAN);
        } else if finite.is_empty() {
            cnt.push(0);
            sum.push(0.0);
            avg.push(f64::NAN);
            std.push(f64::NAN);
        } else {
            let k = finite.len() as f64;
            let s_val: f64 = finite.iter().sum();
            let m_val = s_val / k;
            let var = finite.iter().map(|&v| (v - m_val).powi(2)).sum::<f64>() / k;
            cnt.push(finite.len() as u32);
            sum.push(s_val);
            avg.push(m_val);
            std.push(var.sqrt());
        }
    }
    OracleRollingOut {
        count: cnt,
        sum,
        avg,
        stddev: std,
        min: mn,
        max: mx,
    }
}

fn oracle_two_pass_stats(values: &[f64]) -> (u64, f64, f64, f64, f64, f64, f64, f64) {
    let mut finite = Vec::new();
    let mut pos_inf = 0u64;
    let mut neg_inf = 0u64;
    for &v in values {
        if v.is_finite() {
            finite.push(v);
        } else if v.is_infinite() {
            if v.is_sign_positive() {
                pos_inf += 1;
            } else {
                neg_inf += 1;
            }
        }
    }
    let total = finite.len() as u64 + pos_inf + neg_inf;
    if total == 0 {
        return (0, f64::NAN, f64::NAN, f64::NAN, f64::NAN, f64::NAN, f64::NAN, f64::NAN);
    }
    if pos_inf > 0 || neg_inf > 0 {
        let mean = if pos_inf > 0 && neg_inf > 0 {
            f64::NAN
        } else if pos_inf > 0 {
            f64::INFINITY
        } else {
            f64::NEG_INFINITY
        };
        let mn = if neg_inf > 0 {
            f64::NEG_INFINITY
        } else {
            finite.iter().copied().fold(f64::INFINITY, f64::min)
        };
        let mx = if pos_inf > 0 {
            f64::INFINITY
        } else {
            finite.iter().copied().fold(f64::NEG_INFINITY, f64::max)
        };
        return (total, mean, f64::NAN, f64::NAN, f64::NAN, f64::NAN, mn, mx);
    }
    let n = finite.len() as f64;
    let mean = finite.iter().sum::<f64>() / n;
    let mut m2 = 0.0;
    let mut m3 = 0.0;
    let mut m4 = 0.0;
    let mut mn = f64::INFINITY;
    let mut mx = f64::NEG_INFINITY;
    for &v in &finite {
        let d = v - mean;
        let d2 = d * d;
        m2 += d2;
        m3 += d2 * d;
        m4 += d2 * d2;
        mn = mn.min(v);
        mx = mx.max(v);
    }
    let var = m2 / n;
    let std = var.sqrt();
    let (skew, kurt) = if var == 0.0 {
        (0.0, 0.0)
    } else {
        ((m3 / n) / (var * std), (n * m4) / (m2 * m2) - 3.0)
    };
    (finite.len() as u64, mean, var, std, skew, kurt, mn, mx)
}

fn oracle_asof_join(
    lk: &[u64],
    lt: &[i64],
    rk: &[u64],
    rt: &[i64],
    dir: AsofDirection,
    tol: Option<i64>,
) -> Vec<Option<u32>> {
    if tol.is_some_and(|t| t < 0) {
        return vec![None; lk.len()];
    }
    let tol128 = tol.map(|t| t as i128);
    let mut out = Vec::with_capacity(lk.len());
    for i in 0..lk.len() {
        let k = lk[i];
        let t = lt[i] as i128;
        let mut best: Option<(u32, i128, i64)> = None;
        for j in 0..rk.len() {
            if rk[j] != k {
                continue;
            }
            let rj = rt[j] as i128;
            match dir {
                AsofDirection::Backward => {
                    if rj <= t {
                        let d = t - rj;
                        if tol128.is_none_or(|tl| d <= tl) {
                            let replace = match best {
                                None => true,
                                Some((bi, bd, _)) => d < bd || (d == bd && (j as u32) > bi),
                            };
                            if replace {
                                best = Some((j as u32, d, rt[j]));
                            }
                        }
                    }
                }
                AsofDirection::Forward => {
                    if rj >= t {
                        let d = rj - t;
                        if tol128.is_none_or(|tl| d <= tl) {
                            let replace = match best {
                                None => true,
                                Some((bi, bd, _)) => d < bd || (d == bd && (j as u32) < bi),
                            };
                            if replace {
                                best = Some((j as u32, d, rt[j]));
                            }
                        }
                    }
                }
                AsofDirection::Nearest => {
                    let d = (t - rj).abs();
                    if tol128.is_none_or(|tl| d <= tl) {
                        let is_back = rj <= t;
                        let replace = match best {
                            None => true,
                            Some((bi, bd, bt)) => {
                                if d < bd {
                                    true
                                } else if d > bd {
                                    false
                                } else {
                                    let best_is_back = (bt as i128) <= t;
                                    match (is_back, best_is_back) {
                                        (true, false) => true,
                                        (false, true) => false,
                                        (true, true) => (j as u32) > bi,
                                        (false, false) => (j as u32) < bi,
                                    }
                                }
                            }
                        };
                        if replace {
                            best = Some((j as u32, d, rt[j]));
                        }
                    }
                }
            }
        }
        out.push(best.map(|b| b.0));
    }
    out
}

// ── Test 1: Module 1 — Sliding Windows, EWMA & Partitioned Ranking ───────────────────────────────

#[test]
fn test_e2e_module1_rolling_windows_parity_and_edge_cases() {
    // 1. Empty and boundary windows (`window = 0, 1, N, N+10`).
    let empty_stats = rolling_sum_avg_std_f64(&[], 10);
    assert!(empty_stats.is_empty());
    assert_json_roundtrip(&empty_stats.to_json());

    let empty_mm = rolling_min_max_f64(&[], 10);
    assert!(empty_mm.is_empty());
    assert_json_roundtrip(&empty_mm.to_json());

    let mut rng = DetRng::new(0x000A_11CE_0001);
    let mut vals: Vec<f64> = (0..1200).map(|_| rng.next_normal() * 50.0 + 1e7).collect();
    // Inject NaNs, +Inf, -Inf, and massive transient spike.
    vals[0] = f64::NAN;
    vals[1] = f64::NAN;
    vals[15] = f64::INFINITY;
    vals[40] = f64::NEG_INFINITY;
    vals[42] = f64::INFINITY; // both +Inf and -Inf inside window simultaneously!
    vals[100] = 1e13; // extreme spike entering and exiting
    vals[300] = f64::NAN;
    vals[301] = -0.0;
    vals[302] = 0.0;

    for window in [0usize, 1, 2, 7, 32, 1200, 1500] {
        let res = rolling_window_f64(&vals, window);
        let oracle = oracle_rolling_window(&vals, window);
        assert_eq!(res.count, oracle.count, "count mismatch for window={window}");
        for i in 0..vals.len() {
            assert!(
                approx_eq(res.sum[i], oracle.sum[i], 1e-10),
                "sum mismatch w={window} i={i}: got {} vs {}",
                res.sum[i],
                oracle.sum[i]
            );
            assert!(
                approx_eq(res.avg[i], oracle.avg[i], 1e-11),
                "avg mismatch w={window} i={i}: got {} vs {}",
                res.avg[i],
                oracle.avg[i]
            );
            assert!(
                approx_eq(res.stddev[i], oracle.stddev[i], 1e-8),
                "stddev mismatch w={window} i={i}: got {} vs {}",
                res.stddev[i],
                oracle.stddev[i]
            );
            assert!(
                approx_eq(res.min[i], oracle.min[i], 0.0),
                "min mismatch w={window} i={i}: got {} vs {}",
                res.min[i],
                oracle.min[i]
            );
            assert!(
                approx_eq(res.max[i], oracle.max[i], 0.0),
                "max mismatch w={window} i={i}: got {} vs {}",
                res.max[i],
                oracle.max[i]
            );
        }
        if window == 7 {
            assert_json_roundtrip(&res.to_json());
        }
    }

    // 2. Multi-threaded parallel chunk boundary verification (`N = 200_000`, `W = 257`).
    let big: Vec<f64> = (0..200_000)
        .map(|i| {
            if i % 997 == 0 {
                f64::NAN
            } else {
                1e6 + rng.next_normal() * 12.5
            }
        })
        .collect();
    let par_res = rolling_window_f64(&big, 257);
    // Spot-check every 1000th index + exact chunk boundaries + resync boundaries.
    for i in (0..big.len()).step_by(999) {
        let s = (i + 1).saturating_sub(257);
        let slice = &big[s..=i];
        let finite: Vec<f64> = slice.iter().copied().filter(|v| v.is_finite()).collect();
        if finite.is_empty() {
            assert_eq!(par_res.count[i], 0);
            assert!(par_res.avg[i].is_nan());
            assert!(par_res.min[i].is_nan());
            assert!(par_res.max[i].is_nan());
            continue;
        }
        let sum: f64 = finite.iter().sum();
        let mean = sum / finite.len() as f64;
        let std = (finite.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / finite.len() as f64).sqrt();
        let mn = finite.iter().copied().fold(f64::INFINITY, f64::min);
        let mx = finite.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        assert_eq!(par_res.count[i], finite.len() as u32);
        assert!(approx_eq(par_res.sum[i], sum, 1e-10));
        assert!(approx_eq(par_res.avg[i], mean, 1e-11));
        assert!(approx_eq(par_res.stddev[i], std, 1e-8));
        assert_eq!(par_res.min[i], mn);
        assert_eq!(par_res.max[i], mx);
    }

    // 3. Large window (`window = 100_000` on `N = 150_000`) stays strictly O(N) and exact.
    let large_w = rolling_sum_avg_std_f64(&big[..150_000], 100_000);
    let idx = 149_999;
    let finite: Vec<f64> = big[50_000..=idx].iter().copied().filter(|v| v.is_finite()).collect();
    let exp_sum: f64 = finite.iter().sum();
    let exp_mean = exp_sum / finite.len() as f64;
    let exp_std = (finite.iter().map(|v| (v - exp_mean).powi(2)).sum::<f64>() / finite.len() as f64).sqrt();
    assert_eq!(large_w.count[idx], finite.len() as u32);
    assert!(approx_eq(large_w.sum[idx], exp_sum, 1e-10));
    assert!(approx_eq(large_w.stddev[idx], exp_std, 1e-8));
}

#[test]
fn test_e2e_module1_ewma_partitioned_windows_and_ranking_parity() {
    // 1. EWMA with leading NaNs, interior NaNs, Inf, invalid alphas.
    let series = vec![f64::NAN, f64::NAN, 10.0, 20.0, f64::NAN, 30.0, f64::INFINITY, 40.0];
    let ew = ewma_f64(&series, 0.25);
    assert!(ew.values[0].is_nan() && ew.values[1].is_nan());
    assert_eq!(ew.values[2], 10.0);
    assert!(approx_eq(ew.values[3], 0.25 * 20.0 + 0.75 * 10.0, 1e-14));
    assert!(approx_eq(ew.values[4], ew.values[3], 1e-14)); // NaN carries state forward
    let s5 = 0.25 * 30.0 + 0.75 * ew.values[3];
    assert!(approx_eq(ew.values[5], s5, 1e-14));
    assert!(ew.values[6].is_infinite());
    assert!(approx_eq(ew.values[7], 0.25 * 40.0 + 0.75 * s5, 1e-14));
    assert_json_roundtrip(&ew.to_json());

    let bad_alpha = ewma_f64(&[1.0, 2.0, 3.0], 1.5);
    assert!(bad_alpha.values.iter().all(|v| v.is_nan()));
    assert!(ewma_f64(&[], 0.5).is_empty());

    // 2. Partitioned rolling windows vs BTreeMap oracle.
    let mut rng = DetRng::new(0x1111_2222);
    let n = 40_000;
    let keys: Vec<u64> = (0..n).map(|_| rng.next_u64() % 37).collect();
    let vals: Vec<f64> = (0..n)
        .map(|i| {
            if i % 101 == 0 {
                f64::NAN
            } else {
                rng.next_normal() * 10.0 + 50.0
            }
        })
        .collect();
    let prw = partitioned_rolling_windows(&keys, &vals, 15);

    let mut by_key: BTreeMap<u64, Vec<(usize, f64)>> = BTreeMap::new();
    for i in 0..n {
        by_key.entry(keys[i]).or_default().push((i, vals[i]));
    }
    for rows in by_key.values() {
        let pvals: Vec<f64> = rows.iter().map(|&(_, v)| v).collect();
        let oracle = oracle_rolling_window(&pvals, 15);
        for (pos, &(orig_idx, _)) in rows.iter().enumerate() {
            assert_eq!(prw.count[orig_idx], oracle.count[pos]);
            assert!(approx_eq(prw.sum[orig_idx], oracle.sum[pos], 1e-10));
            assert!(approx_eq(prw.avg[orig_idx], oracle.avg[pos], 1e-11));
            assert!(approx_eq(prw.stddev[orig_idx], oracle.stddev[pos], 1e-8));
            assert!(approx_eq(prw.min[orig_idx], oracle.min[pos], 0.0));
            assert!(approx_eq(prw.max[orig_idx], oracle.max[pos], 0.0));
        }
    }

    // 3. Partitioned window rank (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`) with heavy ties & NaNs.
    let rank_vals: Vec<f64> = (0..n)
        .map(|i| match i % 13 {
            0 => f64::NAN,
            1 => -0.0,
            2 => 0.0,
            _ => ((rng.next_u64() % 20) as f64) - 5.0,
        })
        .collect();
    let res = partitioned_window_rank(&keys, &rank_vals);
    assert_eq!(res.len(), n);
    assert_json_roundtrip(&partitioned_window_rank(&keys[..50], &rank_vals[..50]).to_json());

    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, &k) in keys.iter().enumerate() {
        groups.entry(k).or_default().push(idx);
    }
    for idxs in groups.values_mut() {
        idxs.sort_by(|&a, &b| {
            let va = rank_vals[a];
            let vb = rank_vals[b];
            match (va.is_nan(), vb.is_nan()) {
                (true, true) => a.cmp(&b),
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                (false, false) => {
                    let na = if va == 0.0 { 0.0 } else { va };
                    let nb = if vb == 0.0 { 0.0 } else { vb };
                    na.total_cmp(&nb).then_with(|| a.cmp(&b))
                }
            }
        });
        let mut expected_rk = 1u32;
        let mut expected_drk = 1u32;
        for (pos, &orig) in idxs.iter().enumerate() {
            let rn = (pos + 1) as u32;
            if pos > 0 {
                let prev_v = rank_vals[idxs[pos - 1]];
                let cur_v = rank_vals[orig];
                let tied = (prev_v.is_nan() && cur_v.is_nan()) || (prev_v == cur_v);
                if !tied {
                    expected_rk = rn;
                    expected_drk += 1;
                }
            }
            assert_eq!(res.row_number[orig], rn);
            assert_eq!(res.rank[orig], expected_rk);
            assert_eq!(res.dense_rank[orig], expected_drk);
            let exp_lag = if pos == 0 { f64::NAN } else { rank_vals[idxs[pos - 1]] };
            let exp_lead = if pos + 1 == idxs.len() { f64::NAN } else { rank_vals[idxs[pos + 1]] };
            assert!(approx_eq(res.lag[orig], exp_lag, 0.0));
            assert!(approx_eq(res.lead[orig], exp_lead, 0.0));
        }
    }
}

// ── Test 2: Module 2 — Bit-Sliced 64-Bucket Cohort Retention Matrix ──────────────────────────────

#[test]
fn test_e2e_module2_cohort_retention_exact_parity() {
    assert_eq!(compute_cohort_retention_u64(&[], &[]).unique_entities, 0);

    let mut rng = DetRng::new(0xC040_2764);
    let n = 150_000;
    let mut eids = Vec::with_capacity(n);
    let mut buckets = Vec::with_capacity(n);
    for i in 0..n {
        let eid = match i % 2500 {
            0 => 0u64,
            1 => u64::MAX,
            _ => rng.next_u64() % 12_000,
        };
        let b = if i % 97 == 0 {
            64 + (rng.next_u64() % 100) as u8 // out-of-range
        } else {
            (rng.next_u64() % 64) as u8
        };
        eids.push(eid);
        buckets.push(b);
    }

    let got = compute_cohort_retention_u64(&eids, &buckets);
    assert_json_roundtrip(&got.to_json());

    // Reference brute-force oracle via HashMap<u64, BTreeSet<u8>>.
    let mut map: HashMap<u64, BTreeSet<u8>> = HashMap::new();
    let mut valid = 0u64;
    for (&id, &b) in eids.iter().zip(buckets.iter()) {
        if b < 64 {
            map.entry(id).or_default().insert(b);
            valid += 1;
        }
    }
    let mut exp_counts = [[0u64; 64]; 64];
    for set in map.values() {
        let birth = *set.iter().next().unwrap() as usize;
        for &b in set {
            exp_counts[birth][b as usize - birth] += 1;
        }
    }

    assert_eq!(got.total_events, n as u64);
    assert_eq!(got.valid_events, valid);
    assert_eq!(got.ignored_out_of_range_events, n as u64 - valid);
    assert_eq!(got.unique_entities, map.len() as u64);
    assert_eq!(got.counts, exp_counts);
    for (b, row) in exp_counts.iter().enumerate() {
        assert_eq!(got.cohort_sizes[b], row[0]);
        for (r, &cnt) in row.iter().enumerate() {
            let exp_rate = if row[0] > 0 {
                cnt as f64 / row[0] as f64
            } else {
                0.0
            };
            assert!(approx_eq(got.rates[b][r], exp_rate, 1e-14));
        }
    }
}

// ── Test 3: Module 3 — Parallel Multi-Step Time-Windowed Conversion Funnel ───────────────────────

#[test]
fn test_e2e_module3_window_funnel_parity_and_strict_modes() {
    // Edge cases: empty, 0 steps, negative window.
    let empty = compute_window_funnel(&[], &[], &[], WindowFunnelConfig::new(4, 1000));
    assert_eq!(empty.step_reached_counts, vec![0, 0, 0, 0]);
    assert_json_roundtrip(&empty.to_json());

    let neg = compute_window_funnel(&[1], &[10], &[1], WindowFunnelConfig::new(2, -5));
    assert_eq!(neg.step_reached_counts, vec![0, 0]);

    let zero_steps = compute_window_funnel(&[1], &[10], &[1], WindowFunnelConfig::new(0, 100));
    assert!(zero_steps.step_reached_counts.is_empty());

    // Exact i64 boundary timestamps without overflow.
    let r_boundary = compute_window_funnel(
        &[7, 7],
        &[i64::MIN, i64::MAX],
        &[1, 2],
        WindowFunnelConfig::new(2, 1000),
    );
    assert_eq!(r_boundary.step_reached_counts, vec![1, 0]);

    // Exhaustive multi-threaded parity on 80_000 unsorted events across 6 steps.
    let mut rng = DetRng::new(0xF022_E106);
    let n = 80_000;
    let num_steps = 6usize;
    let window_ms = 5_000i64;
    let mut eids = Vec::with_capacity(n);
    let mut ts = Vec::with_capacity(n);
    let mut masks = Vec::with_capacity(n);
    for _ in 0..n {
        let eid = rng.next_u64() % 4_000;
        let t = (rng.next_u64() % 20_000) as i64 - 5_000;
        let m = match rng.next_u64() % 10 {
            0 => 0u8, // irrelevant event
            1..=3 => 1u8 << (rng.next_u64() % (num_steps as u64)),
            4..=8 => 1u8 << (rng.next_u64() % 4),
            _ => (1u8 << (rng.next_u64() % (num_steps as u64)))
                | (1u8 << (rng.next_u64() % (num_steps as u64))),
        };
        eids.push(eid);
        ts.push(t);
        masks.push(m);
    }

    for &(strict_order, strict_dedup) in &[
        (false, false),
        (true, false),
        (false, true),
        (true, true),
    ] {
        let cfg = WindowFunnelConfig::new(num_steps, window_ms)
            .with_strict_order(strict_order)
            .with_strict_dedup(strict_dedup);
        let par = compute_window_funnel(&eids, &ts, &masks, cfg);
        assert_json_roundtrip(&par.to_json());

        // Single-entity sequential oracle via BTreeMap.
        let mut by_entity: BTreeMap<u64, Vec<(i64, usize, u8)>> = BTreeMap::new();
        let valid_mask = (1u8 << num_steps) - 1;
        for i in 0..n {
            let m = masks[i] & valid_mask;
            if m != 0 {
                by_entity.entry(eids[i]).or_default().push((ts[i], i, m));
            }
        }
        assert_eq!(par.unique_entities, by_entity.len() as u64);

        // Verify exact counts & monotonicity by comparing against calling single-entity runs.
        let mut exp_counts = vec![0u64; num_steps];
        let mut exp_deltas: Vec<Vec<i64>> = vec![Vec::new(); num_steps - 1];
        for (eid, mut evs) in by_entity {
            evs.sort_by_key(|&(t, idx, _)| (t, idx));
            let s_eids = vec![eid; evs.len()];
            let s_ts: Vec<i64> = evs.iter().map(|e| e.0).collect();
            let s_masks: Vec<u8> = evs.iter().map(|e| e.2).collect();
            let single = compute_window_funnel(&s_eids, &s_ts, &s_masks, cfg);
            for (dst, &src) in exp_counts.iter_mut().zip(single.step_reached_counts.iter()) {
                *dst += src;
            }
            for (s, dst_deltas) in exp_deltas.iter_mut().enumerate() {
                if single.step_reached_counts[s + 1] == 1 {
                    dst_deltas.push(single.median_inter_step_ms[s] as i64);
                }
            }
        }
        assert_eq!(
            par.step_reached_counts, exp_counts,
            "mismatch for strict_order={strict_order}, strict_dedup={strict_dedup}"
        );
        for s in 1..num_steps {
            assert!(par.step_reached_counts[s] <= par.step_reached_counts[s - 1]);
        }
        for (s, deltas) in exp_deltas.iter_mut().enumerate() {
            if deltas.is_empty() {
                assert!(par.median_inter_step_ms[s].is_nan());
                assert!(par.p95_inter_step_ms[s].is_nan());
            } else {
                deltas.sort_unstable();
                let m = deltas.len();
                let q = |p: f64| {
                    let pos = p * (m - 1) as f64;
                    let lo = pos.floor() as usize;
                    let hi = pos.ceil() as usize;
                    let frac = pos - lo as f64;
                    deltas[lo] as f64 + frac * (deltas[hi] - deltas[lo]) as f64
                };
                assert!(approx_eq(par.median_inter_step_ms[s], q(0.50), 1e-12));
                assert!(approx_eq(par.p95_inter_step_ms[s], q(0.95), 1e-12));
            }
        }
    }

    // Strict mode unit oracle verification on crafted sequences.
    // A(0) -> B(100) -> C(200) -> D(300) with window = 300 (exact boundary) vs 299 (just outside).
    let r_exact = compute_window_funnel(
        &[1, 1, 1, 1],
        &[0, 100, 200, 300],
        &[1, 2, 4, 8],
        WindowFunnelConfig::new(4, 300).with_strict_order(true).with_strict_dedup(true),
    );
    assert_eq!(r_exact.step_reached_counts, vec![1, 1, 1, 1]);
    assert_eq!(r_exact.overall_conversion_rate, 1.0);
    assert_eq!(r_exact.median_inter_step_ms, vec![100.0, 100.0, 100.0]);

    let r_tight = compute_window_funnel(
        &[1, 1, 1, 1],
        &[0, 100, 200, 300],
        &[1, 2, 4, 8],
        WindowFunnelConfig::new(4, 299).with_strict_order(true).with_strict_dedup(true),
    );
    assert_eq!(r_tight.step_reached_counts, vec![1, 1, 1, 0]);
}

// ── Test 4: Module 4 — Parallel Two-Pointer ASOF JOIN ────────────────────────────────────────────

#[test]
fn test_e2e_module4_asof_join_exhaustive_parity() {
    // Empty & negative tolerance edge cases.
    let e = asof_join_columnar(&[], &[], &[1], &[10], AsofDirection::Backward, None);
    assert!(e.matched_right_indices.is_empty());
    assert_json_roundtrip(&e.to_json());

    let neg = asof_join_columnar(&[1], &[10], &[1], &[10], AsofDirection::Backward, Some(-1));
    assert_eq!(neg.matched_count, 0);
    assert_eq!(neg.matched_right_indices, vec![None]);

    // i64::MIN / i64::MAX overflow immunity.
    let ext = asof_join_columnar(
        &[1, 1],
        &[i64::MAX, i64::MIN],
        &[1, 1],
        &[i64::MIN, i64::MAX],
        AsofDirection::Backward,
        Some(100),
    );
    // Row 0 (MAX) matches right row 1 (MAX, diff=0). Row 1 (MIN) matches right row 0 (MIN, diff=0).
    assert_eq!(ext.matched_right_indices, vec![Some(1), Some(0)]);

    // Exact parity vs O(N*M) brute-force oracle across all directions, tolerances, and duplicate ts!
    let mut rng = DetRng::new(0xA50F_7014);
    let n_left = 2_500;
    let n_right = 2_000;
    let lk: Vec<u64> = (0..n_left).map(|_| rng.next_u64() % 25).collect();
    let lt: Vec<i64> = (0..n_left).map(|_| (rng.next_u64() % 400) as i64 - 200).collect();
    let rk: Vec<u64> = (0..n_right).map(|_| rng.next_u64() % 25).collect();
    let rt: Vec<i64> = (0..n_right).map(|_| (rng.next_u64() % 400) as i64 - 200).collect();

    for dir in [AsofDirection::Backward, AsofDirection::Forward, AsofDirection::Nearest] {
        for tol in [None, Some(0), Some(1), Some(7), Some(50)] {
            let got = asof_join_columnar(&lk, &lt, &rk, &rt, dir, tol);
            let exp = oracle_asof_join(&lk, &lt, &rk, &rt, dir, tol);
            assert_eq!(
                got.matched_right_indices, exp,
                "ASOF parity failed for dir={dir:?}, tol={tol:?}"
            );
            let matched = exp.iter().filter(|x| x.is_some()).count() as u64;
            assert_eq!(got.matched_count, matched);
            assert_eq!(got.unmatched_count, n_left as u64 - matched);
            assert_json_roundtrip(&got.to_json());
        }
    }

    // Large multi-threaded unsorted shuffle parity check (100k left + 100k right).
    let big_n = 100_000;
    let big_lk: Vec<u64> = (0..big_n).map(|_| rng.next_u64() % 500).collect();
    let big_lt: Vec<i64> = (0..big_n).map(|_| (rng.next_u64() % 1_000_000) as i64).collect();
    let big_rk: Vec<u64> = (0..big_n).map(|_| rng.next_u64() % 500).collect();
    let big_rt: Vec<i64> = (0..big_n).map(|_| (rng.next_u64() % 1_000_000) as i64).collect();
    let res = asof_join_columnar(
        &big_lk,
        &big_lt,
        &big_rk,
        &big_rt,
        AsofDirection::Backward,
        Some(5_000),
    );
    assert_eq!(res.matched_right_indices.len(), big_n);
    // Spot-check 200 random rows directly against full right scan.
    for i in (0..big_n).step_by(500) {
        let one = oracle_asof_join(
            &[big_lk[i]],
            &[big_lt[i]],
            &big_rk,
            &big_rt,
            AsofDirection::Backward,
            Some(5_000),
        );
        assert_eq!(res.matched_right_indices[i], one[0]);
    }
}

// ── Test 5: Module 5 — Parallel SIMD Higher-Order Moments, K×K Correlation Matrix & OLS ──────────

#[test]
fn test_e2e_module5_pebay_moments_correlation_matrix_and_ols_parity() {
    // Edge cases: empty, all NaN, constant, single element, ±Inf.
    let st_empty = column_stats_simd(&[]);
    assert_eq!(st_empty.count, 0);
    assert!(st_empty.mean.is_nan() && st_empty.min.is_nan());
    assert_json_roundtrip(&st_empty.to_json());

    let st_nan = column_stats_simd(&[f64::NAN, f64::NAN]);
    assert_eq!(st_nan.count, 0);

    let st_const = column_stats_simd(&[42.0; 10_000]);
    assert_eq!(st_const.count, 10_000);
    assert_eq!(st_const.mean, 42.0);
    assert_eq!(st_const.variance, 0.0);
    assert_eq!(st_const.skewness, 0.0);
    assert_eq!(st_const.kurtosis, 0.0);

    let st_inf = column_stats_simd(&[1.0, 2.0, f64::INFINITY, f64::NAN]);
    assert_eq!(st_inf.count, 3);
    assert!(st_inf.mean.is_infinite() && st_inf.mean.is_sign_positive());
    assert_eq!(st_inf.min, 1.0);
    assert!(st_inf.max.is_infinite());

    // Skewed & heavy-tailed parallel multi-threaded parity vs exact two-pass oracle (200_000 rows).
    let mut rng = DetRng::new(0x57A7_5105);
    let mut vals: Vec<f64> = (0..200_000)
        .map(|i| {
            if i % 701 == 0 {
                f64::NAN
            } else {
                // Exponential-like skewed positive distribution with large shift 1e5.
                let u = rng.next_f64().max(1e-9);
                1e5 + (-u.ln()) * 7.5
            }
        })
        .collect();
    let got = column_stats_simd(&vals);
    let (ec, em, ev, esd, esk, eku, emn, emx) = oracle_two_pass_stats(&vals);
    assert_eq!(got.count, ec);
    assert!(approx_eq(got.mean, em, 1e-11));
    assert!(approx_eq(got.variance, ev, 1e-9));
    assert!(approx_eq(got.stddev, esd, 1e-9));
    assert!(approx_eq(got.skewness, esk, 1e-8));
    assert!(approx_eq(got.kurtosis, eku, 1e-7));
    assert_eq!(got.min, emn);
    assert_eq!(got.max, emx);
    assert!(approx_eq(got.raw_kurtosis(), eku + 3.0, 1e-7));
    assert!(approx_eq(
        got.sample_variance(),
        ev * (ec as f64) / ((ec - 1) as f64),
        1e-9
    ));

    // Also test all-finite fast SIMD path (200_000 rows, zero NaNs).
    vals.retain(|v| v.is_finite());
    let got_fin = column_stats_simd(&vals);
    let (ec2, em2, ev2, esd2, esk2, eku2, emn2, emx2) = oracle_two_pass_stats(&vals);
    assert_eq!(got_fin.count, ec2);
    assert!(approx_eq(got_fin.mean, em2, 1e-11));
    assert!(approx_eq(got_fin.variance, ev2, 1e-9));
    assert!(approx_eq(got_fin.stddev, esd2, 1e-9));
    assert!(approx_eq(got_fin.skewness, esk2, 1e-8));
    assert!(approx_eq(got_fin.kurtosis, eku2, 1e-7));
    assert_eq!(got_fin.min, emn2);
    assert_eq!(got_fin.max, emx2);

    // 16 x 16 Correlation Matrix & OLS Parity (all-finite tiled SIMD path at 80_000 rows).
    let rows = 80_000;
    let k = 16;
    let base: Vec<f64> = (0..rows).map(|_| rng.next_normal()).collect();
    let cols_owned: Vec<Vec<f64>> = (0..k)
        .map(|c| {
            let weight = (c as f64 - 7.5) * 0.35;
            let offset = (c as f64) * 10.0;
            (0..rows)
                .map(|i| offset + weight * base[i] + rng.next_normal() * 0.5)
                .collect()
        })
        .collect();
    let col_refs: Vec<&[f64]> = cols_owned.iter().map(|v| v.as_slice()).collect();
    let cm = correlation_matrix_simd(&col_refs);
    assert_eq!(cm.num_cols, k);
    assert_eq!(cm.num_rows, rows);
    assert_json_roundtrip(&cm.to_json());

    for a in 0..k {
        assert!(approx_eq(cm.pearson[a][a], 1.0, 1e-12));
        for b in (a + 1)..k {
            assert!(approx_eq(cm.pearson[a][b], cm.pearson[b][a], 1e-14));
            let ols = ols_regression_simd(col_refs[a], col_refs[b]);
            assert!(approx_eq(cm.pearson[a][b], ols.pearson_r, 1e-11));
            assert!(approx_eq(cm.ols[a][b].slope, ols.slope, 1e-11));
            assert!(approx_eq(cm.ols[a][b].intercept, ols.intercept, 1e-11));
            assert!(approx_eq(cm.ols[a][b].r_squared, ols.r_squared, 1e-11));
            if a == 0 && b == 1 {
                assert_json_roundtrip(&ols.to_json());
            }
        }
    }

    // Mixed NaN/Inf correlation matrix parity vs brute-force two-pass pairwise oracle.
    let mut mixed_cols: Vec<Vec<f64>> = cols_owned[..5].iter().map(|v| v[..2000].to_vec()).collect();
    for i in (0..2000).step_by(19) {
        mixed_cols[i % 5][i] = if i % 2 == 0 { f64::NAN } else { f64::INFINITY };
    }
    let mixed_refs: Vec<&[f64]> = mixed_cols.iter().map(|v| v.as_slice()).collect();
    let cm_mixed = correlation_matrix_simd(&mixed_refs);
    for a in 0..5 {
        for b in (a + 1)..5 {
            let mut pairs = Vec::new();
            for (&xa, &yb) in mixed_refs[a].iter().zip(mixed_refs[b].iter()) {
                if xa.is_finite() && yb.is_finite() {
                    pairs.push((xa, yb));
                }
            }
            let nf = pairs.len() as f64;
            let mx = pairs.iter().map(|p| p.0).sum::<f64>() / nf;
            let my = pairs.iter().map(|p| p.1).sum::<f64>() / nf;
            let sxx: f64 = pairs.iter().map(|p| (p.0 - mx).powi(2)).sum();
            let syy: f64 = pairs.iter().map(|p| (p.1 - my).powi(2)).sum();
            let sxy: f64 = pairs.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
            let exp_r = sxy / (sxx * syy).sqrt();
            let exp_slope = sxy / sxx;
            let exp_intercept = my - exp_slope * mx;
            assert_eq!(cm_mixed.ols[a][b].count, pairs.len() as u64);
            assert!(approx_eq(cm_mixed.pearson[a][b], exp_r, 1e-11));
            assert!(approx_eq(cm_mixed.ols[a][b].slope, exp_slope, 1e-11));
            assert!(approx_eq(cm_mixed.ols[a][b].intercept, exp_intercept, 1e-11));
        }
    }
}

// ── Test 6: Module 6 — CUSUM Changepoints, Rolling MAD Anomalies & Distribution Drift ────────────

#[test]
fn test_e2e_module6_cusum_mad_and_distribution_drift_parity() {
    // 1. CUSUM synthetic multi-regime detection + spike immunity + NaN/Inf resilience.
    let mut ts = Vec::with_capacity(1500);
    ts.extend(vec![10.0; 400]);
    ts[100] = f64::NAN;
    ts[101] = f64::INFINITY;
    ts[200] = 22.0; // Single transient spike: diff=12, k=2 -> +10 < threshold 25 -> must NOT alarm!
    ts.extend(vec![25.0; 400]); // Upward regime shift starting at index 400
    ts.extend(vec![5.0; 400]); // Downward regime shift starting at index 800

    let cusum = detect_cusum_changepoints(&ts, 2.0, 25.0);
    assert_json_roundtrip(&cusum.to_json());
    assert_eq!(cusum.skipped_non_finite, 2);
    assert_eq!(cusum.changepoints.len(), 2);
    assert_eq!(cusum.changepoints[0].direction, ShiftDirection::Upward);
    assert_eq!(cusum.changepoints[0].estimated_onset_index, 400);
    assert!(cusum.changepoints[0].index >= 400 && cusum.changepoints[0].index <= 403);
    assert_eq!(cusum.changepoints[1].direction, ShiftDirection::Downward);
    assert_eq!(cusum.changepoints[1].estimated_onset_index, 800);
    assert!(cusum.changepoints[1].index >= 800 && cusum.changepoints[1].index <= 803);

    // Tabular baseline CUSUM + invalid parameter guard.
    let base_cusum = detect_cusum_changepoints_with_baseline(&ts[..500], 10.0, 2.0, 25.0);
    assert!(!base_cusum.changepoints.is_empty());
    assert_eq!(base_cusum.changepoints[0].estimated_onset_index, 400);
    assert!(detect_cusum_changepoints(&ts, -1.0, 10.0).changepoints.is_empty());
    assert!(detect_cusum_changepoints(&ts, 1.0, 0.0).changepoints.is_empty());
    assert!(detect_cusum_changepoints(&[], 1.0, 10.0).changepoints.is_empty());

    // 2. Rolling MAD exact parity vs brute-force sort oracle (both small L1 path & multi-block W=300 path).
    let mut rng = DetRng::new(0x0AAD_7E57);
    let mut mad_vals: Vec<f64> = (0..1200).map(|_| 50.0 + rng.next_normal() * 2.0).collect();
    mad_vals[150] = 200.0;
    mad_vals[400] = -100.0;
    mad_vals[500] = f64::NAN;
    mad_vals[501] = f64::INFINITY;
    // Constant plateau with a single spike (tests mad == 0.0 -> ±Inf z-score handling).
    for v in &mut mad_vals[700..750] {
        *v = 12.0;
    }
    mad_vals[740] = 15.0;

    for window in [5usize, 16, 300] {
        let res = detect_mad_anomalies(&mad_vals, window, 3.5);
        assert_json_roundtrip(&res.to_json());
        let mut exp_anoms = Vec::new();
        for i in 0..mad_vals.len() {
            let s = (i + 1).saturating_sub(window);
            let mut win: Vec<f64> = mad_vals[s..=i]
                .iter()
                .copied()
                .filter(|v| v.is_finite())
                .collect();
            win.sort_by(f64::total_cmp);
            let (exp_med, exp_mad) = if win.is_empty() {
                (f64::NAN, f64::NAN)
            } else {
                let m = win.len();
                let med = if m % 2 == 1 {
                    win[m / 2]
                } else {
                    0.5 * (win[m / 2 - 1] + win[m / 2])
                };
                let mut devs: Vec<f64> = win.iter().map(|v| (v - med).abs()).collect();
                devs.sort_by(f64::total_cmp);
                let mad = if m % 2 == 1 {
                    devs[m / 2]
                } else {
                    0.5 * (devs[m / 2 - 1] + devs[m / 2])
                };
                (med, mad)
            };
            let x = mad_vals[i];
            let exp_z = if !x.is_finite() || exp_med.is_nan() {
                f64::NAN
            } else if exp_mad == 0.0 {
                if x == exp_med {
                    0.0
                } else if x > exp_med {
                    f64::INFINITY
                } else {
                    f64::NEG_INFINITY
                }
            } else {
                0.6745 * (x - exp_med) / exp_mad
            };
            if exp_z.abs() > 3.5 {
                exp_anoms.push(i);
            }
            assert!(
                approx_eq(res.medians[i], exp_med, 1e-12),
                "median mismatch w={window} i={i}: {} vs {}",
                res.medians[i],
                exp_med
            );
            assert!(
                approx_eq(res.mads[i], exp_mad, 1e-12),
                "mad mismatch w={window} i={i}: {} vs {}",
                res.mads[i],
                exp_mad
            );
            assert!(
                approx_eq(res.z_scores[i], exp_z, 1e-11),
                "z mismatch w={window} i={i}: {} vs {}",
                res.z_scores[i],
                exp_z
            );
        }
        assert_eq!(res.anomaly_indices, exp_anoms);
        assert!(res.anomaly_indices.contains(&150));
        assert!(res.anomaly_indices.contains(&400));
        if window <= 40 {
            assert!(res.anomaly_indices.contains(&740));
        }
    }

    // 2b. Multi-threaded MAD chunk boundary parity (`N = 45_000`, `W = 33`).
    let big_mad_vals: Vec<f64> = (0..45_000).map(|_| 100.0 + rng.next_normal() * 3.0).collect();
    let par_mad = detect_mad_anomalies(&big_mad_vals, 33, 3.5);
    for i in (0..big_mad_vals.len()).step_by(511) {
        let s = (i + 1).saturating_sub(33);
        let mut win = big_mad_vals[s..=i].to_vec();
        win.sort_by(f64::total_cmp);
        let m = win.len();
        let med = if m % 2 == 1 { win[m / 2] } else { 0.5 * (win[m / 2 - 1] + win[m / 2]) };
        let mut devs: Vec<f64> = win.iter().map(|v| (v - med).abs()).collect();
        devs.sort_by(f64::total_cmp);
        let mad = if m % 2 == 1 { devs[m / 2] } else { 0.5 * (devs[m / 2 - 1] + devs[m / 2]) };
        assert!(approx_eq(par_mad.medians[i], med, 1e-12), "par_mad median mismatch at {i}");
        assert!(approx_eq(par_mad.mads[i], mad, 1e-12), "par_mad mad mismatch at {i}");
    }

    // 3. Distribution drift (`PSI`, `JSD`, `Symmetric KL`, `KS`): identical, shifted, disjoint,
    //    symmetry, ties, NaN/Inf filtering, and multi-threaded sample-sort parity (150_000 rows).
    let d_empty = compute_distribution_drift(&[], &[1.0, 2.0], 10);
    assert!(d_empty.psi.is_nan() && d_empty.ks_statistic.is_nan());
    assert_json_roundtrip(&d_empty.to_json());

    let const_dist = vec![5.0; 100];
    let d_const = compute_distribution_drift(&const_dist, &const_dist, 10);
    assert_eq!(d_const.ks_statistic, 0.0);
    assert_eq!(d_const.jsd_bits, 0.0);
    assert_eq!(d_const.psi, 0.0);

    // Heavy ties KS check: identical discrete distributions must give KS == 0.0.
    let tied = vec![1.0, 1.0, 1.0, 2.0, 2.0, 3.0, f64::NAN, f64::INFINITY];
    let d_tied = compute_distribution_drift(&tied, &tied, 10);
    assert_eq!(d_tied.baseline_count, 6);
    assert_eq!(d_tied.baseline_ignored, 2);
    assert_eq!(d_tied.ks_statistic, 0.0);
    assert_eq!(d_tied.jsd_bits, 0.0);
    assert_eq!(d_tied.psi, 0.0);

    // Large multi-threaded sample-sort parity (150_000 samples each) + symmetry check.
    let base_dist: Vec<f64> = (0..150_000).map(|_| rng.next_normal()).collect();
    let shifted_dist: Vec<f64> = (0..150_000).map(|_| rng.next_normal() + 1.5).collect();
    let d_same = compute_distribution_drift(&base_dist, &base_dist, 32);
    assert_eq!(d_same.ks_statistic, 0.0);
    assert_eq!(d_same.jsd_bits, 0.0);
    assert_eq!(d_same.psi, 0.0);
    assert_eq!(d_same.symmetric_kl, 0.0);

    let d_ab = compute_distribution_drift(&base_dist, &shifted_dist, 32);
    let d_ba = compute_distribution_drift(&shifted_dist, &base_dist, 32);
    assert_json_roundtrip(&d_ab.to_json());
    assert!(approx_eq(d_ab.jsd_bits, d_ba.jsd_bits, 1e-12));
    assert!(approx_eq(d_ab.symmetric_kl, d_ba.symmetric_kl, 1e-12));
    assert!(approx_eq(d_ab.psi, d_ba.psi, 1e-12));
    assert!(approx_eq(d_ab.ks_statistic, d_ba.ks_statistic, 1e-12));
    // Theoretical KS between N(0,1) and N(1.5,1) is erf(1.5 / (2 * sqrt(2))) ≈ 0.5467.
    assert!(
        d_ab.ks_statistic > 0.52 && d_ab.ks_statistic < 0.58,
        "unexpected KS for N(0,1) vs N(1.5,1): {}",
        d_ab.ks_statistic
    );
    assert!(d_ab.jsd_bits > 0.2 && d_ab.jsd_bits < 0.6);
    assert!(d_ab.psi > 1.0);

    // Completely disjoint distributions -> KS = 1.0, JSD = 1.0 bit!
    let dis_a: Vec<f64> = (0..5_000).map(|i| (i as f64) * 0.001).collect();
    let dis_b: Vec<f64> = (0..5_000).map(|i| 100.0 + (i as f64) * 0.001).collect();
    let d_dis = compute_distribution_drift(&dis_a, &dis_b, 20);
    assert!(approx_eq(d_dis.ks_statistic, 1.0, 1e-12));
    assert!(approx_eq(d_dis.jsd_bits, 1.0, 1e-12));
    assert!(d_dis.psi > 10.0);
}
