//! Rigorous statistical primitives for AI Agent evaluations:
//! - Overflow-free unbiased `pass@k` estimator (Codex formula)
//! - `pass^k` consistency estimator
//! - McNemar's test (exact binomial + continuity-corrected chi-squared)
//! - Welch's t-test with exact two-tailed p-value via regularized incomplete beta function
//! - Paired & unpaired bootstrap confidence intervals
//! - Linear-interpolated percentiles (p50, p95, p99)

use crate::model::ids::Rng64;

/// Unbiased `pass@k` estimator: probability that at least 1 of k drawn samples passes,
/// given `n` total trials and `c` passing trials. Numerically stable for arbitrary n, k.
pub fn unbiased_pass_at_k(n: usize, c: usize, k: usize) -> f64 {
    if n == 0 || k == 0 || c == 0 {
        return 0.0;
    }
    if c >= n {
        return 1.0;
    }
    let k_eff = k.min(n);
    if n - c < k_eff {
        return 1.0;
    }
    // 1 - prod_{i=0..k_eff-1} (n - c - i) / (n - i)
    let mut fail_prob = 1.0f64;
    for i in 0..k_eff {
        fail_prob *= ((n - c - i) as f64) / ((n - i) as f64);
    }
    (1.0 - fail_prob).clamp(0.0, 1.0)
}

/// Unbiased `pass^k` reliability/consistency metric (tau-bench combinatorial estimator `C(c,k) / C(n,k)`):
/// probability that k drawn trials without replacement all succeed; falls back to `(c/n)^k` when `n < k`.
pub fn pass_pow_k(n: usize, c: usize, k: usize) -> f64 {
    if n == 0 || k == 0 {
        return 0.0;
    }
    let c_eff = c.min(n);
    if n < k {
        let p = (c_eff as f64) / (n as f64);
        return p.powf(k as f64).clamp(0.0, 1.0);
    }
    if c_eff < k {
        return 0.0;
    }
    let mut prob = 1.0f64;
    for i in 0..k {
        prob *= ((c_eff - i) as f64) / ((n - i) as f64);
    }
    prob.clamp(0.0, 1.0)
}

/// Compute percentile p in [0.0, 100.0] using linear interpolation (exact O(N) selection,
/// bit-for-bit identical to full `total_cmp` sort).
pub fn percentile(values: &[f64], p: f64) -> f64 {
    if values.len() <= 1 {
        return values.first().copied().unwrap_or(0.0);
    }
    percentile_in_place(&mut values.to_vec(), p)
}

/// [`percentile`] over the caller's buffer: selects the two neighboring ranks without
/// copying it. The buffer is permuted; its multiset is unchanged.
pub(crate) fn percentile_in_place(values: &mut [f64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let n = values.len();
    if n == 1 {
        return values[0];
    }
    let rank = (p.clamp(0.0, 100.0) / 100.0) * ((n - 1) as f64);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - (lo as f64);
    let (_, lo_val, after_lo) = values.select_nth_unstable_by(lo, f64::total_cmp);
    let v_lo = *lo_val;
    let v_hi = if hi == lo {
        v_lo
    } else {
        *after_lo
            .iter()
            .min_by(|a, b| a.total_cmp(b))
            .unwrap_or(&v_lo)
    };
    v_lo * (1.0 - frac) + v_hi * frac
}

/// Compute PostgreSQL discrete percentile `p` in `[0.0, 1.0]` over `values` sorted in
/// ascending (`desc == false`) or descending (`desc == true`) order:
/// returns `sorted_in_order_direction[max(ceil(p * n) - 1, 0)]`, guaranteed to be an
/// exact element of `values` with zero interpolation or sketch approximation (`TRA-57`).
pub fn percentile_disc(values: &[f64], p: f64, desc: bool) -> f64 {
    percentile_disc_in_place(&mut values.to_vec(), p, desc)
}

/// [`percentile_disc`] over the caller's buffer, without copying it. The buffer is
/// permuted; its multiset is unchanged.
pub(crate) fn percentile_disc_in_place(buf: &mut [f64], p: f64, desc: bool) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let n = buf.len();
    let idx = ((p.clamp(0.0, 1.0) * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let (_, elem, _) = if desc {
        buf.select_nth_unstable_by(idx, |a, b| b.total_cmp(a))
    } else {
        buf.select_nth_unstable_by(idx, |a, b| a.total_cmp(b))
    };
    *elem
}

/// The level that a ClickHouse-named exact quantile (`quantileExact`, `quantilesExact` and
/// their `-If` and `-Merge` forms) uses for a written level argument. A value at most `1.0` is
/// the level itself and is kept bit for bit. A larger value is read as a percentage and
/// divided by 100.
///
/// While a replicated or Multi-Raft log entry is applied, a level at most `1.0` keeps the
/// earlier percent round trip (`written * 100 / 100`), so a committed statement selects the
/// same element on every voter and on replay as it did on the build that committed it.
#[inline]
pub fn quantile_exact_ch_level(written: f64) -> f64 {
    if written > 1.0 {
        written / 100.0
    } else if crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
    {
        written * 100.0 / 100.0
    } else {
        written
    }
}

/// Compute ClickHouse `quantileExact` element selection over `values` at `level`
/// (normally in `[0.0, 1.0]`): the element at [`quantile_exact_ch_level_rank`] in ascending
/// `total_cmp` order. Guaranteed to return an exact element of `values`; `0.0` when empty.
pub fn quantile_exact_ch_at_level(values: &[f64], level: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let n = values.len();
    if n == 1 {
        return values[0];
    }
    let idx = quantile_exact_ch_level_rank(n, level);
    let mut buf = values.to_vec();
    let (_, elem, _) = buf.select_nth_unstable_by(idx, |a, b| a.total_cmp(b));
    *elem
}

/// Zero-based rank that [`quantile_exact_ch_at_level`] selects among `n` sorted values. It is
/// ClickHouse `QuantileExact::getImpl`: `level < 1 ? (size_t)(level * n) : n - 1`, computed on
/// the level as written so the product truncates exactly as ClickHouse does. The rank is
/// clamped to `[0, n - 1]` (`0` when `n == 0`); a negative or NaN level gives `0`. Shared with
/// the in-place multi-rank selection so every path picks the same element.
pub(crate) fn quantile_exact_ch_level_rank(n: usize, level: f64) -> usize {
    let last = n.saturating_sub(1);
    if level >= 1.0 {
        last
    } else {
        // `as usize` truncates toward zero and maps negative values and NaN to 0.
        ((level * (n as f64)) as usize).min(last)
    }
}

#[derive(Debug, Clone)]
pub struct McNemarResult {
    /// Both A and B passed
    pub both_pass: usize,
    /// Both A and B failed
    pub both_fail: usize,
    /// A passed, B failed (regression in B)
    pub a_only_pass: usize,
    /// A failed, B passed (improvement in B)
    pub b_only_pass: usize,
    pub chi2_statistic: f64,
    pub p_value: f64,
    pub significant_at_05: bool,
}

/// McNemar's test for paired binary outcomes on identical evaluation items.
pub fn mcnemar_test(a_pass: &[bool], b_pass: &[bool]) -> McNemarResult {
    let mut both_pass = 0usize;
    let mut both_fail = 0usize;
    let mut b = 0usize; // A pass, B fail
    let mut c = 0usize; // A fail, B pass

    for (&a, &bp) in a_pass.iter().zip(b_pass.iter()) {
        match (a, bp) {
            (true, true) => both_pass += 1,
            (false, false) => both_fail += 1,
            (true, false) => b += 1,
            (false, true) => c += 1,
        }
    }

    let disc = b + c;
    if disc == 0 {
        return McNemarResult {
            both_pass,
            both_fail,
            a_only_pass: b,
            b_only_pass: c,
            chi2_statistic: 0.0,
            p_value: 1.0,
            significant_at_05: false,
        };
    }

    let diff = (b as f64 - c as f64).abs();
    let chi2 = ((diff - 1.0).max(0.0)).powi(2) / (disc as f64);

    // Exact two-sided binomial test for small discordant counts; chi2(df=1) -> erfc for large
    let p_value = if disc <= 40 {
        exact_binomial_two_sided_half(disc, b.min(c))
    } else {
        erfc_approx((chi2 / 2.0).sqrt()).clamp(0.0, 1.0)
    };

    McNemarResult {
        both_pass,
        both_fail,
        a_only_pass: b,
        b_only_pass: c,
        chi2_statistic: chi2,
        p_value,
        significant_at_05: p_value < 0.05,
    }
}

#[derive(Debug, Clone)]
pub struct WelchTResult {
    pub mean_a: f64,
    pub mean_b: f64,
    pub delta_b_minus_a: f64,
    pub t_statistic: f64,
    pub degrees_of_freedom: f64,
    pub p_value: f64,
    pub significant_at_05: bool,
}

/// Welch's two-sample unequal-variance t-test with exact regularized incomplete beta p-value.
pub fn welch_t_test(a: &[f64], b: &[f64]) -> WelchTResult {
    if a.is_empty() || b.is_empty() {
        return WelchTResult {
            mean_a: if a.is_empty() { f64::NAN } else { mean(a) },
            mean_b: if b.is_empty() { f64::NAN } else { mean(b) },
            delta_b_minus_a: f64::NAN,
            t_statistic: 0.0,
            degrees_of_freedom: 0.0,
            p_value: 1.0,
            significant_at_05: false,
        };
    }
    let mean_a = mean(a);
    let mean_b = mean(b);
    let delta = mean_b - mean_a;
    if a.len() < 2 || b.len() < 2 {
        return WelchTResult {
            mean_a,
            mean_b,
            delta_b_minus_a: delta,
            t_statistic: 0.0,
            degrees_of_freedom: 0.0,
            p_value: 1.0,
            significant_at_05: false,
        };
    }
    let var_a = sample_variance(a, mean_a);
    let var_b = sample_variance(b, mean_b);
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let se_sq = var_a / na + var_b / nb;
    if se_sq <= 1e-18 {
        let (t_stat, p) = if delta.abs() <= 1e-12 {
            (0.0, 1.0)
        } else {
            (delta.signum() * 1e6, 0.0)
        };
        return WelchTResult {
            mean_a,
            mean_b,
            delta_b_minus_a: delta,
            t_statistic: t_stat,
            degrees_of_freedom: na + nb - 2.0,
            p_value: p,
            significant_at_05: p < 0.05,
        };
    }
    let t = delta / se_sq.sqrt();
    let num = se_sq * se_sq;
    let den = (var_a / na).powi(2) / (na - 1.0) + (var_b / nb).powi(2) / (nb - 1.0);
    let df = if den > 1e-18 { num / den } else { na + nb - 2.0 };

    // Two-tailed p-value = I_{df / (df + t^2)}(df/2, 1/2)
    let x = df / (df + t * t);
    let p_value = regularized_incomplete_beta(x, df / 2.0, 0.5).clamp(0.0, 1.0);

    WelchTResult {
        mean_a,
        mean_b,
        delta_b_minus_a: delta,
        t_statistic: t,
        degrees_of_freedom: df,
        p_value,
        significant_at_05: p_value < 0.05,
    }
}

/// Exact two-tailed paired Student's t-test on matched evaluation items (`d_i = b_i - a_i`).
pub fn paired_t_test(a: &[f64], b: &[f64]) -> WelchTResult {
    let n = a.len().min(b.len());
    let mean_a = mean(&a[..n]);
    let mean_b = mean(&b[..n]);
    let delta = mean_b - mean_a;
    if n < 2 {
        return WelchTResult {
            mean_a,
            mean_b,
            delta_b_minus_a: delta,
            t_statistic: 0.0,
            degrees_of_freedom: 0.0,
            p_value: 1.0,
            significant_at_05: false,
        };
    }
    let diffs: Vec<f64> = a[..n].iter().zip(&b[..n]).map(|(x, y)| y - x).collect();
    let d_mean = mean(&diffs);
    let d_var = sample_variance(&diffs, d_mean);
    let se = (d_var / (n as f64)).sqrt();
    let df = (n - 1) as f64;
    if se <= 1e-18 {
        // Avoid overclaiming p=0 on tiny n=2 identical diffs (two-sided sign test lower bound is 2^(1-n))
        let (t_stat, p) = if d_mean.abs() <= 1e-12 {
            (0.0, 1.0)
        } else if n < 3 {
            (d_mean.signum() * 1e3, 0.5)
        } else {
            (d_mean.signum() * 1e6, 2.0f64.powi(1 - n as i32))
        };
        return WelchTResult {
            mean_a,
            mean_b,
            delta_b_minus_a: d_mean,
            t_statistic: t_stat,
            degrees_of_freedom: df,
            p_value: p,
            significant_at_05: p < 0.05,
        };
    }
    let t = d_mean / se;
    let x = df / (df + t * t);
    let p_value = regularized_incomplete_beta(x, df / 2.0, 0.5).clamp(0.0, 1.0);
    WelchTResult {
        mean_a,
        mean_b,
        delta_b_minus_a: d_mean,
        t_statistic: t,
        degrees_of_freedom: df,
        p_value,
        significant_at_05: p_value < 0.05,
    }
}

/// Holm-Bonferroni step-down multiple-comparison p-value adjustment (controls family-wise error rate).
pub fn holm_bonferroni_adjust(p_values: &[f64]) -> Vec<f64> {
    let m = p_values.len();
    if m == 0 {
        return Vec::new();
    }
    let mut order: Vec<(usize, f64)> = p_values.iter().copied().enumerate().collect();
    order.sort_by(|a, b| a.1.total_cmp(&b.1));
    let mut adjusted = vec![1.0; m];
    let mut running_max = 0.0f64;
    for (rank, (orig_idx, p)) in order.into_iter().enumerate() {
        let mult = (m - rank) as f64;
        let adj = (p * mult).clamp(0.0, 1.0).max(running_max);
        running_max = adj;
        adjusted[orig_idx] = adj;
    }
    adjusted
}

#[derive(Debug, Clone)]
pub struct BootstrapCi {
    pub point_estimate: f64,
    pub ci_low_95: f64,
    pub ci_high_95: f64,
    pub iterations: usize,
    pub excludes_zero: bool,
}

/// Deterministic paired bootstrap 95% confidence interval for `mean(b - a)`.
pub fn paired_bootstrap_ci(a: &[f64], b: &[f64], iterations: usize, seed: u64) -> BootstrapCi {
    let n = a.len().min(b.len());
    if n == 0 {
        return BootstrapCi {
            point_estimate: 0.0,
            ci_low_95: 0.0,
            ci_high_95: 0.0,
            iterations: 0,
            excludes_zero: false,
        };
    }
    let diffs: Vec<f64> = a.iter().zip(b.iter()).map(|(x, y)| y - x).collect();
    let point = mean(&diffs);
    let iters = iterations.max(200);
    let mut rng = Rng64::from_seed(seed);
    let mut samples = Vec::with_capacity(iters);

    for _ in 0..iters {
        let mut sum = 0.0;
        for _ in 0..n {
            sum += diffs[rng.next_usize(n)];
        }
        samples.push(sum / (n as f64));
    }
    let lo = percentile(&samples, 2.5);
    let hi = percentile(&samples, 97.5);
    BootstrapCi {
        point_estimate: point,
        ci_low_95: lo,
        ci_high_95: hi,
        iterations: iters,
        excludes_zero: (lo > 0.0) || (hi < 0.0),
    }
}

pub fn mean(xs: &[f64]) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    xs.iter().sum::<f64>() / (xs.len() as f64)
}

fn sample_variance(xs: &[f64], m: f64) -> f64 {
    if xs.len() < 2 {
        return 0.0;
    }
    xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / ((xs.len() - 1) as f64)
}

fn exact_binomial_two_sided_half(n: usize, k: usize) -> f64 {
    // 2 * sum_{i=0..=k} C(n, i) * 0.5^n
    let mut sum = 0.0f64;
    let log_half_n = -(n as f64) * std::f64::consts::LN_2;
    for i in 0..=k {
        let log_c = ln_gamma((n + 1) as f64)
            - ln_gamma((i + 1) as f64)
            - ln_gamma((n - i + 1) as f64);
        sum += (log_c + log_half_n).exp();
    }
    (2.0 * sum).clamp(0.0, 1.0)
}

/// Complementary error function `erfc(x)` (Abramowitz & Stegun 7.1.26, max err < 1.5e-7).
fn erfc_approx(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * z);
    let poly = t
        * (0.254829592
            + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let r = poly * (-z * z).exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

/// Lanczos approximation for ln(Gamma(z)).
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.5203681218851,
        -1259.1392167224028,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507343278686905,
        -0.13857109526572012,
        9.984_369_578_019_572e-6,
        1.5056327351493116e-7,
    ];
    if z < 0.5 {
        std::f64::consts::PI.ln() - (std::f64::consts::PI * z).sin().ln() - ln_gamma(1.0 - z)
    } else {
        let zm = z - 1.0;
        let mut x = COEFFS[0];
        for (i, &c) in COEFFS.iter().enumerate().skip(1) {
            x += c / (zm + i as f64);
        }
        let t = zm + 7.5;
        0.5 * (2.0 * std::f64::consts::PI).ln() + (zm + 0.5) * t.ln() - t + x.ln()
    }
}

/// Regularized incomplete beta function I_x(a, b) via Lentz's continued fraction.
fn regularized_incomplete_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let bt = ln_bt.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * betacf(a, b, x) / a
    } else {
        1.0 - bt * betacf(b, a, 1.0 - x) / b
    }
}

fn betacf(a: f64, b: f64, x: f64) -> f64 {
    const MAX_IT: usize = 200;
    const EPS: f64 = 3e-12;
    const FPMIN: f64 = 1e-30;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;

    for m in 1..=MAX_IT {
        let m_f = m as f64;
        let m2 = 2.0 * m_f;
        let aa = m_f * (b - m_f) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;

        let aa = -(a + m_f) * (qab + m_f) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ClickHouse `QuantileExact::getImpl` picks `level < 1 ? (size_t)(level * n) : n - 1`.
    /// The rank must be that truncation of the product of the level as written, for every
    /// size and level, with no detour through a percentage.
    #[test]
    fn quantile_exact_ch_rank_is_clickhouse_level_times_n_truncated() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut levels = vec![
            0.0, 1.0, 0.07, 0.29, 0.57, 0.999, 0.5, 0.25, 0.75, 0.9, 0.95, 0.99, 0.01, 0.1, 0.3,
            0.7, 1.0 - f64::EPSILON / 2.0,
        ];
        while levels.len() < 10_000 {
            let r = next();
            levels.push(if r.is_multiple_of(4) {
                // Short decimal levels such as 0.123, which users write.
                (r >> 2) as f64 % 1000.0 / 1000.0
            } else {
                (r >> 11) as f64 / (1u64 << 53) as f64
            });
        }
        for n in [1usize, 2, 3, 10, 1000, 3001] {
            for &level in &levels {
                let expected = if level < 1.0 {
                    ((level * n as f64) as usize).min(n - 1)
                } else {
                    n - 1
                };
                assert_eq!(quantile_exact_ch_level_rank(n, level), expected, "n={n} level={level:?}");
            }
        }
        assert_eq!(quantile_exact_ch_level_rank(0, 0.5), 0);
        assert_eq!(quantile_exact_ch_level_rank(10, -0.5), 0);
        assert_eq!(quantile_exact_ch_level_rank(10, f64::NAN), 0);
        assert_eq!(quantile_exact_ch_level_rank(10, 2.0), 9);
    }

    #[test]
    fn quantile_exact_ch_selects_the_element_at_the_clickhouse_rank() {
        // 0..1000 shuffled: the element at rank r is r.
        let mut values: Vec<f64> = (0..1000).map(f64::from).collect();
        values.reverse();
        values.swap(3, 700);
        for level in [0.0, 0.07, 0.29, 0.57, 0.5, 0.999, 1.0] {
            let rank = if level < 1.0 { (level * 1000.0) as usize } else { 999 };
            assert_eq!(
                quantile_exact_ch_at_level(&values, level).to_bits(),
                (rank as f64).to_bits(),
                "level={level}"
            );
        }
        assert_eq!(quantile_exact_ch_at_level(&[], 0.5), 0.0);
        assert_eq!(quantile_exact_ch_at_level(&[4.5], 0.99), 4.5);
        // A written level above 1 is a percentage; at most 1 it is used unchanged.
        assert_eq!(quantile_exact_ch_level(0.57).to_bits(), 0.57f64.to_bits());
        assert_eq!(quantile_exact_ch_level(1.0), 1.0);
        assert_eq!(quantile_exact_ch_level(99.0), 0.99);
    }

    /// A level whose percent round trip (`level * 100 / 100`) moves `level * 1000` across an
    /// integer: a direct statement keeps the written bits and their rank, and a replicated apply
    /// keeps the round trip and the earlier rank. Short decimals such as `0.57` usually survive
    /// the round trip, so they cannot tell the two rules apart.
    #[test]
    fn quantile_exact_ch_level_keeps_written_bits_outside_replicated_apply() {
        let level = (1..1000u64)
            .flat_map(|k| {
                let centre = (k as f64 / 1000.0).to_bits();
                (centre - 4..=centre + 4).map(f64::from_bits)
            })
            .find(|&l| (l * 1000.0) as usize != (l * 100.0 / 100.0 * 1000.0) as usize)
            .expect("a level near k/1000 whose percent round trip changes its rank");
        let round_trip = level * 100.0 / 100.0;
        assert_eq!(quantile_exact_ch_level(level).to_bits(), level.to_bits());
        assert_ne!(
            quantile_exact_ch_level_rank(1000, quantile_exact_ch_level(level)),
            quantile_exact_ch_level_rank(1000, round_trip),
            "level={level:?}"
        );
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            assert_eq!(quantile_exact_ch_level(level).to_bits(), round_trip.to_bits());
        }
        assert_eq!(quantile_exact_ch_level(level).to_bits(), level.to_bits());
    }

    #[test]
    fn test_pass_at_k_and_stats() {
        // n=10, c=5, k=1 => 0.5; k=2 => 1 - (5*4)/(10*9) = 7/9
        assert!((unbiased_pass_at_k(10, 5, 1) - 0.5).abs() < 1e-9);
        assert!((unbiased_pass_at_k(10, 5, 2) - 7.0 / 9.0).abs() < 1e-9);
        // Unbiased pass^3 for n=10, c=8 => C(8,3)/C(10,3) = (8*7*6)/(10*9*8) = 7/15
        assert!((pass_pow_k(10, 8, 3) - 7.0 / 15.0).abs() < 1e-9);
        assert_eq!(pass_pow_k(3, 2, 3), 0.0);

        // Strong improvement in B: 15 items flip False->True, 1 item True->False
        let mut a = vec![true; 10];
        let mut b = vec![true; 10];
        a.extend(vec![false; 15]);
        b.extend(vec![true; 15]);
        a.push(true);
        b.push(false);
        let mc = mcnemar_test(&a, &b);
        assert_eq!(mc.b_only_pass, 15);
        assert_eq!(mc.a_only_pass, 1);
        assert!(mc.p_value < 0.001, "expected p<0.001, got {}", mc.p_value);
        assert!(mc.significant_at_05);

        // Welch's t-test on clearly separated samples
        let sa = vec![0.40, 0.42, 0.38, 0.45, 0.41, 0.39, 0.44, 0.43];
        let sb = vec![0.82, 0.85, 0.80, 0.88, 0.84, 0.81, 0.86, 0.83];
        let wt = welch_t_test(&sa, &sb);
        assert!(wt.p_value < 1e-6, "expected tiny p-value, got {}", wt.p_value);
        assert!(wt.significant_at_05);

        let ci = paired_bootstrap_ci(&sa, &sb, 1000, 42);
        assert!(ci.excludes_zero);
        assert!(ci.ci_low_95 > 0.35);
    }
}
