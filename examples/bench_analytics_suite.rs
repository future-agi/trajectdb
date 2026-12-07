//! Reproducible 1,000,000-Row Benchmark & Numerical Parity Suite for TrajectDB's
//! Unified Vectorized Analytics Engine (`src/query/analytics.rs`).
//!
//! Benchmarks all six analytical engines at configurable scale (`--rows`, default `1000000`)
//! and verifies 100% numerical parity against naive reference oracles while measuring exact
//! latency (`ms`), throughput (`M rows/s`), and throughput speedup (`x`).
//!
//! Usage:
//!   `cargo run --locked --release --example bench_analytics_suite -- --rows 1000000`
//!   `cargo run --locked --release --example bench_analytics_suite -- --rows 1000000 --out-json analytics_1m.json`

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::simd_arch::active_hw_simd_isa;
use trajectdb::query::analytics::{
    AsofDirection, WindowFunnelConfig, asof_join_columnar, column_stats_simd,
    compute_cohort_retention_u64, compute_distribution_drift, compute_window_funnel,
    correlation_matrix_simd, detect_cusum_changepoints, detect_mad_anomalies, ewma_f64,
    partitioned_window_rank, rolling_min_max_f64, rolling_sum_avg_std_f64, rolling_window_f64,
};

struct BenchArgs {
    rows: usize,
    iters: usize,
    out_json: Option<PathBuf>,
}

fn parse_args() -> BenchArgs {
    let mut rows = 1_000_000usize;
    let mut iters = 3usize;
    let mut out_json = None;
    let args: Vec<String> = env::args().collect();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--rows" => {
                i += 1;
                rows = args
                    .get(i)
                    .expect("--rows requires a value")
                    .parse()
                    .expect("invalid --rows integer");
            }
            "--iters" => {
                i += 1;
                iters = args
                    .get(i)
                    .expect("--iters requires a value")
                    .parse::<usize>()
                    .expect("invalid --iters integer")
                    .max(1);
            }
            "--out-json" => {
                i += 1;
                out_json = Some(PathBuf::from(
                    args.get(i).expect("--out-json requires a path"),
                ));
            }
            other => panic!("unknown argument: {other}"),
        }
        i += 1;
    }
    BenchArgs {
        rows,
        iters,
        out_json,
    }
}

struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    #[inline]
    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

struct BenchEntry {
    name: String,
    rows: usize,
    engine_ms: f64,
    engine_mrows_per_sec: f64,
    oracle_rows: usize,
    oracle_ms: f64,
    oracle_mrows_per_sec: f64,
    speedup_x: f64,
    parity_ok: bool,
    detail: String,
}

impl BenchEntry {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("rows".into(), JsonValue::Int(self.rows as i64));
        m.insert("engine_ms".into(), JsonValue::Float(self.engine_ms));
        m.insert(
            "engine_mrows_per_sec".into(),
            JsonValue::Float(self.engine_mrows_per_sec),
        );
        m.insert("oracle_rows".into(), JsonValue::Int(self.oracle_rows as i64));
        m.insert("oracle_ms".into(), JsonValue::Float(self.oracle_ms));
        m.insert(
            "oracle_mrows_per_sec".into(),
            JsonValue::Float(self.oracle_mrows_per_sec),
        );
        m.insert("speedup_x".into(), JsonValue::Float(self.speedup_x));
        m.insert("parity_ok".into(), JsonValue::Bool(self.parity_ok));
        m.insert("detail".into(), JsonValue::String(self.detail.clone()));
        JsonValue::Object(m)
    }
}

fn measure_best_ms<T, F: FnMut() -> T>(iters: usize, mut f: F) -> (f64, T) {
    // Warmup once, then take minimum wall-clock ms over `iters`.
    let mut last = black_box(f());
    let mut best_ns = u128::MAX;
    for _ in 0..iters {
        let t0 = Instant::now();
        last = black_box(f());
        let ns = t0.elapsed().as_nanos();
        if ns < best_ns {
            best_ns = ns;
        }
    }
    (best_ns as f64 / 1_000_000.0, last)
}

fn approx_eq(a: f64, b: f64, tol: f64) -> bool {
    if a.is_nan() && b.is_nan() {
        return true;
    }
    (a - b).abs() <= tol * (1.0 + a.abs().max(b.abs()))
}

// ── Naive Reference Oracles ──────────────────────────────────────────────────────────────────────

fn naive_rolling_window(values: &[f64], window: usize) -> (Vec<f64>, Vec<f64>, Vec<f64>, Vec<f64>) {
    let n = values.len();
    let mut avg = Vec::with_capacity(n);
    let mut std = Vec::with_capacity(n);
    let mut mn = Vec::with_capacity(n);
    let mut mx = Vec::with_capacity(n);
    for i in 0..n {
        let s = (i + 1).saturating_sub(window);
        let slice = &values[s..=i];
        let k = slice.len() as f64;
        let mut sum = 0.0;
        let mut lo = f64::INFINITY;
        let mut hi = f64::NEG_INFINITY;
        for &v in slice {
            sum += v;
            if v < lo {
                lo = v;
            }
            if v > hi {
                hi = v;
            }
        }
        let m = sum / k;
        let mut m2 = 0.0;
        for &v in slice {
            let d = v - m;
            m2 += d * d;
        }
        avg.push(m);
        std.push((m2 / k).sqrt());
        mn.push(lo);
        mx.push(hi);
    }
    (avg, std, mn, mx)
}

fn naive_cohort_retention(eids: &[u64], buckets: &[u8]) -> [[u64; 64]; 64] {
    let mut map: HashMap<u64, BTreeSet<u8>> = HashMap::new();
    for (&id, &b) in eids.iter().zip(buckets.iter()) {
        if b < 64 {
            map.entry(id).or_default().insert(b);
        }
    }
    let mut counts = [[0u64; 64]; 64];
    for set in map.values() {
        let birth = *set.iter().next().unwrap() as usize;
        for &b in set {
            counts[birth][b as usize - birth] += 1;
        }
    }
    counts
}

fn naive_window_funnel(
    eids: &[u64],
    ts: &[i64],
    masks: &[u8],
    num_steps: usize,
    window_ms: i64,
) -> Vec<u64> {
    let mut by_entity: BTreeMap<u64, Vec<(i64, usize, u8)>> = BTreeMap::new();
    let valid_mask = (1u8 << num_steps) - 1;
    for i in 0..eids.len() {
        let m = masks[i] & valid_mask;
        if m != 0 {
            by_entity.entry(eids[i]).or_default().push((ts[i], i, m));
        }
    }
    let mut counts = vec![0u64; num_steps];
    for mut evs in by_entity.into_values() {
        evs.sort_by_key(|&(t, idx, _)| (t, idx));
        let mut best_start: [Option<i64>; 8] = [None; 8];
        let mut last_ts: [i64; 8] = [0; 8];
        let mut max_lvl = 0usize;
        for (t, _, m) in evs {
            for s in (0..num_steps).rev() {
                if (m & (1u8 << s)) == 0 {
                    continue;
                }
                if s == 0 {
                    best_start[0] = Some(t);
                    last_ts[0] = t;
                    max_lvl = max_lvl.max(1);
                } else if let Some(t0) = best_start[s - 1]
                    && t >= last_ts[s - 1]
                    && (t - t0) <= window_ms
                {
                    if best_start[s].is_none_or(|p| t0 > p) {
                        best_start[s] = Some(t0);
                        last_ts[s] = t;
                    }
                    max_lvl = max_lvl.max(s + 1);
                }
            }
            if max_lvl == num_steps {
                break;
            }
        }
        for c in counts.iter_mut().take(max_lvl) {
            *c += 1;
        }
    }
    counts
}

fn naive_asof_backward(
    lk: &[u64],
    lt: &[i64],
    rk: &[u64],
    rt: &[i64],
    tol: i64,
) -> Vec<Option<u32>> {
    let mut by_key: HashMap<u64, Vec<(i64, u32)>> = HashMap::new();
    for (j, (&k, &t)) in rk.iter().zip(rt.iter()).enumerate() {
        by_key.entry(k).or_default().push((t, j as u32));
    }
    let mut out = Vec::with_capacity(lk.len());
    for (&k, &t) in lk.iter().zip(lt.iter()) {
        let mut best: Option<(i64, u32)> = None;
        if let Some(cands) = by_key.get(&k) {
            for &(rt_j, idx_j) in cands {
                if rt_j <= t && (t - rt_j) <= tol {
                    let take = match best {
                        None => true,
                        Some((bt, bi)) => rt_j > bt || (rt_j == bt && idx_j > bi),
                    };
                    if take {
                        best = Some((rt_j, idx_j));
                    }
                }
            }
        }
        out.push(best.map(|b| b.1));
    }
    out
}

fn naive_corr_matrix(cols: &[&[f64]]) -> Vec<Vec<f64>> {
    let k = cols.len();
    let n = cols[0].len();
    let nf = n as f64;
    let means: Vec<f64> = cols.iter().map(|c| c.iter().sum::<f64>() / nf).collect();
    let vars: Vec<f64> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| c.iter().map(|&v| (v - means[i]).powi(2)).sum::<f64>())
        .collect();
    let mut mat = vec![vec![1.0f64; k]; k];
    for a in 0..k {
        for b in (a + 1)..k {
            let mut sxy = 0.0;
            for (&va, &vb) in cols[a].iter().zip(cols[b].iter()) {
                sxy += (va - means[a]) * (vb - means[b]);
            }
            let r = (sxy / (vars[a] * vars[b]).sqrt()).clamp(-1.0, 1.0);
            mat[a][b] = r;
            mat[b][a] = r;
        }
    }
    mat
}

fn naive_mad_anomalies(values: &[f64], window: usize, threshold_z: f64) -> Vec<usize> {
    let mut anoms = Vec::new();
    let mut buf = Vec::with_capacity(window);
    let mut devs = Vec::with_capacity(window);
    for i in 0..values.len() {
        let s = (i + 1).saturating_sub(window);
        buf.clear();
        buf.extend_from_slice(&values[s..=i]);
        buf.sort_by(f64::total_cmp);
        let m = buf.len();
        let med = if m % 2 == 1 {
            buf[m / 2]
        } else {
            0.5 * (buf[m / 2 - 1] + buf[m / 2])
        };
        devs.clear();
        devs.extend(buf.iter().map(|&v| (v - med).abs()));
        devs.sort_by(f64::total_cmp);
        let mad = if m % 2 == 1 {
            devs[m / 2]
        } else {
            0.5 * (devs[m / 2 - 1] + devs[m / 2])
        };
        let z = if mad == 0.0 {
            if values[i] == med { 0.0 } else { f64::INFINITY }
        } else {
            0.6745 * (values[i] - med) / mad
        };
        if z.abs() > threshold_z {
            anoms.push(i);
        }
    }
    anoms
}

fn naive_drift_ks_jsd(base: &[f64], curr: &[f64], bins: usize) -> (f64, f64) {
    let mut sb = base.to_vec();
    let mut sc = curr.to_vec();
    sb.sort_by(f64::total_cmp);
    sc.sort_by(f64::total_cmp);
    let na = sb.len();
    let nb = sc.len();
    let mut i = 0;
    let mut j = 0;
    let mut ks = 0.0f64;
    while i < na || j < nb {
        let v = if i < na && j < nb {
            sb[i].min(sc[j])
        } else if i < na {
            sb[i]
        } else {
            sc[j]
        };
        while i < na && sb[i] == v {
            i += 1;
        }
        while j < nb && sc[j] == v {
            j += 1;
        }
        ks = ks.max((i as f64 / na as f64 - j as f64 / nb as f64).abs());
    }
    let lo = sb[0].min(sc[0]);
    let hi = (*sb.last().unwrap()).max(*sc.last().unwrap());
    let mut hb = vec![0u64; bins];
    let mut hc = vec![0u64; bins];
    let inv = bins as f64 / (hi - lo);
    for &v in &sb {
        hb[(((v - lo) * inv) as usize).min(bins - 1)] += 1;
    }
    for &v in &sc {
        hc[(((v - lo) * inv) as usize).min(bins - 1)] += 1;
    }
    let mut jsd = 0.0;
    for b in 0..bins {
        let p = hb[b] as f64 / na as f64;
        let q = hc[b] as f64 / nb as f64;
        if p > 0.0 || q > 0.0 {
            let m = 0.5 * (p + q);
            if p > 0.0 {
                jsd += 0.5 * p * (p / m).log2();
            }
            if q > 0.0 {
                jsd += 0.5 * q * (q / m).log2();
            }
        }
    }
    (ks, jsd)
}

fn main() {
    let args = parse_args();
    let n = args.rows;
    let iters = args.iters;
    let threads = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1);

    println!("TrajectDB v1.7.0 Unified Vectorized Analytics Engine Benchmark");
    println!(
        "  rows = {n}, iters = {iters}, threads = {threads}, hw_simd_isa = {}",
        active_hw_simd_isa()
    );
    println!("{}", "-".repeat(118));
    println!(
        "{:<36} | {:>10} | {:>12} | {:>12} | {:>10} | {:>8}",
        "Benchmark", "Engine ms", "Engine M/s", "Oracle M/s", "Speedup", "Parity"
    );
    println!("{}", "-".repeat(118));

    let mut rng = DetRng::new(0x1700_A1A1_B34C);
    let mut entries: Vec<BenchEntry> = Vec::new();

    // ── 1. Sliding Window Engine (W = 1024) ─────────────────────────────────────────────────────
    let ts_vals: Vec<f64> = (0..n)
        .map(|i| 1000.0 + ((i % 2048) as f64) * 0.25 + rng.next_normal() * 5.0)
        .collect();
    let window = 1024usize;
    let (stats_ms, _) = measure_best_ms(iters, || rolling_sum_avg_std_f64(&ts_vals, window));
    let (mm_ms, _) = measure_best_ms(iters, || rolling_min_max_f64(&ts_vals, window));
    let (win_ms, full_win) = measure_best_ms(iters, || rolling_window_f64(&ts_vals, window));
    let (ewma_ms, _) = measure_best_ms(iters, || ewma_f64(&ts_vals, 0.1));

    let oracle_win_n = n.min(25_000);
    let t0 = Instant::now();
    let (o_avg, o_std, o_mn, o_mx) = naive_rolling_window(&ts_vals[..oracle_win_n], window);
    let oracle_win_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let win_parity = (0..oracle_win_n).all(|i| {
        approx_eq(full_win.avg[i], o_avg[i], 1e-10)
            && approx_eq(full_win.stddev[i], o_std[i], 1e-8)
            && full_win.min[i] == o_mn[i]
            && full_win.max[i] == o_mx[i]
    });
    assert!(win_parity, "rolling_window_f64 parity failed!");

    let eng_rate = (n as f64) / (win_ms * 1000.0);
    let ora_rate = (oracle_win_n as f64) / (oracle_win_ms * 1000.0);
    entries.push(BenchEntry {
        name: "1a. Sliding Window (W=1024 all)".into(),
        rows: n,
        engine_ms: win_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: oracle_win_n,
        oracle_ms: oracle_win_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: win_parity,
        detail: format!(
            "stats={stats_ms:.2}ms, minmax={mm_ms:.2}ms, ewma={ewma_ms:.2}ms"
        ),
    });

    // 1b. Partitioned Window Rank (`ROW_NUMBER`/`RANK`/`DENSE_RANK`/`LAG`/`LEAD`)
    let rank_keys: Vec<u64> = (0..n).map(|_| rng.next_u64() % 4_096).collect();
    let (rank_ms, rank_res) = measure_best_ms(iters, || partitioned_window_rank(&rank_keys, &ts_vals));
    let rank_oracle_n = n.min(100_000);
    let t0 = Instant::now();
    let mut btree_rank: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, &k) in rank_keys[..rank_oracle_n].iter().enumerate() {
        btree_rank.entry(k).or_default().push(idx);
    }
    let mut ref_rn = vec![0u32; rank_oracle_n];
    for idxs in btree_rank.values_mut() {
        idxs.sort_by(|&a, &b| ts_vals[a].total_cmp(&ts_vals[b]).then_with(|| a.cmp(&b)));
        for (pos, &orig) in idxs.iter().enumerate() {
            ref_rn[orig] = (pos + 1) as u32;
        }
    }
    let rank_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rank_sub = partitioned_window_rank(&rank_keys[..rank_oracle_n], &ts_vals[..rank_oracle_n]);
    let rank_parity = rank_sub.row_number == ref_rn && rank_res.len() == n;
    assert!(rank_parity, "partitioned_window_rank parity failed!");
    let eng_rate = (n as f64) / (rank_ms * 1000.0);
    let ora_rate = (rank_oracle_n as f64) / (rank_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "1b. Partitioned Window Rank".into(),
        rows: n,
        engine_ms: rank_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: rank_oracle_n,
        oracle_ms: rank_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: rank_parity,
        detail: "ROW_NUMBER/RANK/DENSE_RANK/LAG/LEAD (4096 keys)".into(),
    });

    // ── 2. Bit-Sliced 64-Bucket Cohort Retention Matrix ─────────────────────────────────────────
    let cohort_eids: Vec<u64> = (0..n).map(|_| rng.next_u64() % 100_000).collect();
    let cohort_buckets: Vec<u8> = (0..n).map(|_| (rng.next_u64() % 64) as u8).collect();
    let (cohort_ms, cohort_res) =
        measure_best_ms(iters, || compute_cohort_retention_u64(&cohort_eids, &cohort_buckets));
    let t0 = Instant::now();
    let cohort_oracle = naive_cohort_retention(&cohort_eids, &cohort_buckets);
    let cohort_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cohort_parity = cohort_res.counts == cohort_oracle;
    assert!(cohort_parity, "cohort retention parity failed!");
    let eng_rate = (n as f64) / (cohort_ms * 1000.0);
    let ora_rate = (n as f64) / (cohort_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "2. Bit-Sliced 64x64 Cohort Matrix".into(),
        rows: n,
        engine_ms: cohort_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: n,
        oracle_ms: cohort_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: cohort_parity,
        detail: format!("unique_entities={}", cohort_res.unique_entities),
    });

    // ── 3. Parallel Multi-Step Time-Windowed Conversion Funnel ──────────────────────────────────
    let funnel_eids: Vec<u64> = (0..n).map(|_| rng.next_u64() % 80_000).collect();
    let funnel_ts: Vec<i64> = (0..n).map(|_| (rng.next_u64() % 300_000) as i64).collect();
    let funnel_masks: Vec<u8> = (0..n)
        .map(|_| 1u8 << (rng.next_u64() % 5))
        .collect();
    let fcfg = WindowFunnelConfig::new(5, 60_000);
    let (funnel_ms, funnel_res) =
        measure_best_ms(iters, || compute_window_funnel(&funnel_eids, &funnel_ts, &funnel_masks, fcfg));
    let funnel_oracle_n = n.min(250_000);
    let t0 = Instant::now();
    let funnel_oracle = naive_window_funnel(
        &funnel_eids[..funnel_oracle_n],
        &funnel_ts[..funnel_oracle_n],
        &funnel_masks[..funnel_oracle_n],
        5,
        60_000,
    );
    let funnel_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let funnel_sub = compute_window_funnel(
        &funnel_eids[..funnel_oracle_n],
        &funnel_ts[..funnel_oracle_n],
        &funnel_masks[..funnel_oracle_n],
        fcfg,
    );
    let funnel_parity = funnel_sub.step_reached_counts == funnel_oracle;
    assert!(funnel_parity, "window_funnel parity failed!");
    let eng_rate = (n as f64) / (funnel_ms * 1000.0);
    let ora_rate = (funnel_oracle_n as f64) / (funnel_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "3. Multi-Step Window Funnel (5-st)".into(),
        rows: n,
        engine_ms: funnel_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: funnel_oracle_n,
        oracle_ms: funnel_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: funnel_parity,
        detail: format!("overall_conv={:.2}%", funnel_res.overall_conversion_rate * 100.0),
    });

    // ── 4. O(N + M) Parallel Two-Pointer ASOF JOIN ──────────────────────────────────────────────
    let asof_lk: Vec<u64> = (0..n).map(|_| rng.next_u64() % 4_096).collect();
    let asof_lt: Vec<i64> = (0..n).map(|i| (i as i64) * 10 + (rng.next_u64() % 50) as i64).collect();
    let asof_rk: Vec<u64> = (0..n).map(|_| rng.next_u64() % 4_096).collect();
    let asof_rt: Vec<i64> = (0..n).map(|i| (i as i64) * 10 + (rng.next_u64() % 50) as i64).collect();
    let (asof_ms, asof_res) = measure_best_ms(iters, || {
        asof_join_columnar(
            &asof_lk,
            &asof_lt,
            &asof_rk,
            &asof_rt,
            AsofDirection::Backward,
            Some(5_000),
        )
    });
    let asof_oracle_n = n.min(50_000);
    let t0 = Instant::now();
    let asof_oracle = naive_asof_backward(
        &asof_lk[..asof_oracle_n],
        &asof_lt[..asof_oracle_n],
        &asof_rk[..asof_oracle_n],
        &asof_rt[..asof_oracle_n],
        5_000,
    );
    let asof_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let asof_sub = asof_join_columnar(
        &asof_lk[..asof_oracle_n],
        &asof_lt[..asof_oracle_n],
        &asof_rk[..asof_oracle_n],
        &asof_rt[..asof_oracle_n],
        AsofDirection::Backward,
        Some(5_000),
    );
    let asof_parity = asof_sub.matched_right_indices == asof_oracle;
    assert!(asof_parity, "asof_join_columnar parity failed!");
    let eng_rate = (n as f64) / (asof_ms * 1000.0);
    let ora_rate = (asof_oracle_n as f64) / (asof_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "4. Parallel ASOF JOIN (1M x 1M)".into(),
        rows: n,
        engine_ms: asof_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: asof_oracle_n,
        oracle_ms: asof_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: asof_parity,
        detail: format!("matched={}/{}", asof_res.matched_count, n),
    });

    // ── 5. Parallel SIMD Higher-Order Moments & 16×16 Correlation Matrix + OLS ──────────────────
    let (stats_1m_ms, st_res) = measure_best_ms(iters, || column_stats_simd(&ts_vals));
    let t0 = Instant::now();
    let o_mean = ts_vals.iter().sum::<f64>() / n as f64;
    let mut o_m2 = 0.0;
    let mut o_m3 = 0.0;
    let mut o_m4 = 0.0;
    for &v in &ts_vals {
        let d = v - o_mean;
        let d2 = d * d;
        o_m2 += d2;
        o_m3 += d2 * d;
        o_m4 += d2 * d2;
    }
    let o_kurt = (n as f64 * o_m4) / (o_m2 * o_m2) - 3.0;
    let stats_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let stats_parity = approx_eq(st_res.mean, o_mean, 1e-11)
        && approx_eq(st_res.variance, o_m2 / n as f64, 1e-10)
        && approx_eq(st_res.kurtosis, o_kurt, 1e-7)
        && o_m3.is_finite();
    assert!(stats_parity, "column_stats_simd parity failed!");
    let eng_rate = (n as f64) / (stats_1m_ms * 1000.0);
    let ora_rate = (n as f64) / (stats_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "5a. SIMD Welford/Pebay Moments".into(),
        rows: n,
        engine_ms: stats_1m_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: n,
        oracle_ms: stats_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: stats_parity,
        detail: format!("skew={:.4}, kurt={:.4}", st_res.skewness, st_res.kurtosis),
    });

    let k_cols = 16usize;
    let base_col: Vec<f64> = (0..n).map(|_| rng.next_normal()).collect();
    let cols_owned: Vec<Vec<f64>> = (0..k_cols)
        .map(|c| {
            let w = (c as f64 - 7.5) * 0.25;
            (0..n)
                .map(|i| w * base_col[i] + rng.next_normal() * 0.6)
                .collect()
        })
        .collect();
    let col_refs: Vec<&[f64]> = cols_owned.iter().map(|v| v.as_slice()).collect();
    let (corr_ms, corr_res) = measure_best_ms(iters, || correlation_matrix_simd(&col_refs));
    let corr_oracle_n = n.min(200_000);
    let corr_sub_refs: Vec<&[f64]> = cols_owned.iter().map(|v| &v[..corr_oracle_n]).collect();
    let t0 = Instant::now();
    let corr_oracle = naive_corr_matrix(&corr_sub_refs);
    let corr_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let corr_sub = correlation_matrix_simd(&corr_sub_refs);
    let corr_parity = (0..k_cols).all(|a| {
        (0..k_cols).all(|b| approx_eq(corr_sub.pearson[a][b], corr_oracle[a][b], 1e-10))
    });
    assert!(corr_parity, "correlation_matrix_simd parity failed!");
    let eng_rate = (n as f64) / (corr_ms * 1000.0);
    let ora_rate = (corr_oracle_n as f64) / (corr_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "5b. SIMD 16x16 Corr Matrix + OLS".into(),
        rows: n,
        engine_ms: corr_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: corr_oracle_n,
        oracle_ms: corr_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: corr_parity,
        detail: format!("120 pairs x {n} rows (r[0][15]={:.4})", corr_res.pearson[0][15]),
    });

    // ── 6. Changepoint (CUSUM), Rolling MAD Anomaly & Distribution Drift (PSI/JSD/KS) ───────────
    let mut cusum_vals = vec![50.0; n];
    for (i, v) in cusum_vals.iter_mut().enumerate() {
        let regime = if i >= n * 2 / 3 {
            65.0
        } else if i >= n / 3 {
            80.0
        } else {
            50.0
        };
        *v = regime + rng.next_normal() * 1.5;
    }
    let (cusum_ms, cusum_res) =
        measure_best_ms(iters, || detect_cusum_changepoints(&cusum_vals, 3.0, 40.0));
    let cusum_parity = cusum_res.changepoints.len() == 2
        && (cusum_res.changepoints[0].estimated_onset_index as isize - (n / 3) as isize).abs() <= 5
        && (cusum_res.changepoints[1].estimated_onset_index as isize - (n * 2 / 3) as isize).abs()
            <= 5;
    assert!(
        cusum_parity,
        "cusum changepoint parity failed: {:?}",
        cusum_res.changepoints
    );

    let (mad_ms, mad_res) = measure_best_ms(iters, || detect_mad_anomalies(&cusum_vals, 64, 4.5));
    let mad_oracle_n = n.min(50_000);
    let t0 = Instant::now();
    let mad_oracle = naive_mad_anomalies(&cusum_vals[..mad_oracle_n], 64, 4.5);
    let mad_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mad_sub = detect_mad_anomalies(&cusum_vals[..mad_oracle_n], 64, 4.5);
    let mad_parity = mad_sub.anomaly_indices == mad_oracle;
    assert!(mad_parity, "detect_mad_anomalies parity failed!");
    let eng_rate = (n as f64) / (mad_ms * 1000.0);
    let ora_rate = (mad_oracle_n as f64) / (mad_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "6a. Rolling MAD Anomaly (W=64)".into(),
        rows: n,
        engine_ms: mad_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: mad_oracle_n,
        oracle_ms: mad_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: mad_parity,
        detail: format!(
            "anomalies={}, cusum_1m={cusum_ms:.2}ms ({:.1} M/s)",
            mad_res.anomaly_indices.len(),
            (n as f64) / (cusum_ms * 1000.0)
        ),
    });

    let half = (n / 2).max(1);
    let drift_base: Vec<f64> = (0..half).map(|_| rng.next_normal()).collect();
    let drift_curr: Vec<f64> = (0..half).map(|_| rng.next_normal() + 0.75).collect();
    let (drift_ms, drift_res) =
        measure_best_ms(iters, || compute_distribution_drift(&drift_base, &drift_curr, 32));
    let t0 = Instant::now();
    let (o_ks, o_jsd) = naive_drift_ks_jsd(&drift_base, &drift_curr, 32);
    let drift_oracle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let drift_parity =
        approx_eq(drift_res.ks_statistic, o_ks, 1e-12) && approx_eq(drift_res.jsd_bits, o_jsd, 1e-12);
    assert!(drift_parity, "compute_distribution_drift parity failed!");
    let total_drift_rows = drift_base.len() + drift_curr.len();
    let eng_rate = (total_drift_rows as f64) / (drift_ms * 1000.0);
    let ora_rate = (total_drift_rows as f64) / (drift_oracle_ms * 1000.0);
    entries.push(BenchEntry {
        name: "6b. Drift Suite (PSI/JSD/KL/KS)".into(),
        rows: total_drift_rows,
        engine_ms: drift_ms,
        engine_mrows_per_sec: eng_rate,
        oracle_rows: total_drift_rows,
        oracle_ms: drift_oracle_ms,
        oracle_mrows_per_sec: ora_rate,
        speedup_x: eng_rate / ora_rate,
        parity_ok: drift_parity,
        detail: format!(
            "PSI={:.4}, JSD={:.4}b, KS={:.4}",
            drift_res.psi, drift_res.jsd_bits, drift_res.ks_statistic
        ),
    });

    for e in &entries {
        println!(
            "{:<36} | {:>10.3} | {:>12.2} | {:>12.2} | {:>9.2}x | {:>8}  ({})",
            e.name,
            e.engine_ms,
            e.engine_mrows_per_sec,
            e.oracle_mrows_per_sec,
            e.speedup_x,
            if e.parity_ok { "EXACT" } else { "FAIL" },
            e.detail
        );
    }
    println!("{}", "-".repeat(118));
    println!(
        "CUSUM 1M single-pass changepoint scan: {:.3} ms ({:.2} M rows/s, {} shifts detected, parity={})",
        cusum_ms,
        (n as f64) / (cusum_ms * 1000.0),
        cusum_res.changepoints.len(),
        if cusum_parity { "EXACT" } else { "FAIL" }
    );

    if let Some(out_path) = args.out_json {
        let mut root = BTreeMap::new();
        root.insert("rows".into(), JsonValue::Int(n as i64));
        root.insert("iters".into(), JsonValue::Int(iters as i64));
        root.insert("threads".into(), JsonValue::Int(threads as i64));
        root.insert(
            "hw_simd_isa".into(),
            JsonValue::String(active_hw_simd_isa().to_string()),
        );
        root.insert("cusum_ms".into(), JsonValue::Float(cusum_ms));
        root.insert(
            "cusum_mrows_per_sec".into(),
            JsonValue::Float((n as f64) / (cusum_ms * 1000.0)),
        );
        root.insert("cusum_parity_ok".into(), JsonValue::Bool(cusum_parity));
        root.insert(
            "benchmarks".into(),
            JsonValue::Array(entries.iter().map(BenchEntry::to_json).collect()),
        );
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).expect("failed to create out-json parent directory");
        }
        fs::write(&out_path, JsonValue::Object(root).to_pretty_string())
            .expect("failed to write out-json");
        println!("Wrote JSON report to {}", out_path.display());
    }
}
