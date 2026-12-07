//! End-to-End Test Suite for SIGMOD 2025 Extended Multi-Bit RaBitQ++ (`B = 1, 2, 4`, `TIV2`)
//! with 2-Round Seeded FWHT Rotation & Hardware SIMD (`AVX2` / `AArch64 NEON`) FastScan.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::Arc;

use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::storage::ivf_vector::{
    fwht_random_rotate, scalar_rabitq_b2_fastscan_16, scalar_rabitq_b4_dot_i8, simd_dot_f32,
    simd_l2_sq_f32, simd_rabitq_b2_fastscan_16, simd_rabitq_b4_dot_i8, simd_rabitq_b4_dot_i8_4,
    IvfBuildConfig, IvfQuantBits, IvfVectorIndex, IvfVectorItem, TIVF_MAGIC, TIVF_MAGIC_V2,
    TIVF_V2_HEADER_BYTES,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::vector::{l2_normalize, DistanceMetric};

fn next_gaussian(rng: &mut Rng64) -> f32 {
    let u1 = rng.next_f64().clamp(1e-12, 1.0 - 1e-12);
    let u2 = rng.next_f64();
    let r = (-2.0 * u1.ln()).sqrt();
    let theta = 2.0 * std::f64::consts::PI * u2;
    (r * theta.cos()) as f32
}

fn make_gaussian_clustered_corpus(
    n: usize,
    dim: usize,
    num_clusters: usize,
    num_tenants: usize,
    normalize: bool,
    seed: u64,
) -> (Vec<IvfVectorItem>, Vec<Vec<f32>>) {
    let mut rng = Rng64::from_seed(seed);
    let mut centers = Vec::with_capacity(num_clusters);
    for _ in 0..num_clusters {
        let mut c = vec![0.0f32; dim];
        for slot in &mut c {
            *slot = next_gaussian(&mut rng);
        }
        if normalize {
            l2_normalize(&mut c);
        }
        centers.push(c);
    }

    let noise_sigma = 0.55 / (dim as f32).sqrt().max(1.0);
    let mut items = Vec::with_capacity(n);
    for i in 0..n {
        let tidx = i % num_tenants;
        let cid = (tidx * 5 + (i / num_tenants) % 3) % num_clusters;
        let center = &centers[cid];
        let mut v = vec![0.0f32; dim];
        for d in 0..dim {
            v[d] = center[d] + noise_sigma * next_gaussian(&mut rng);
        }
        if normalize {
            l2_normalize(&mut v);
        }
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        tid[8..16].copy_from_slice(&seed.to_be_bytes());
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&(i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
        items.push(IvfVectorItem {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            tenant_id: format!("tenant_{tidx:03}"),
            vector: v,
        });
    }
    (items, centers)
}

fn exact_dist(a: &[f32], b: &[f32], metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Cosine => 1.0 - simd_dot_f32(a, b).clamp(-1.0, 1.0),
        DistanceMetric::Dot => -simd_dot_f32(a, b),
        DistanceMetric::L2 => simd_l2_sq_f32(a, b).max(0.0).sqrt(),
    }
}

fn recompute_tiv2_crcs(bytes: &mut [u8], postings_offset: usize) {
    let hcrc = crc32c(&bytes[0..64]);
    bytes[64..68].copy_from_slice(&hcrc.to_le_bytes());
    let meta_crc = crc32c(&bytes[0..postings_offset]);
    let len = bytes.len();
    bytes[len - 8..len - 4].copy_from_slice(&meta_crc.to_le_bytes());
    bytes[len - 4..len].copy_from_slice(TIVF_MAGIC_V2);
}

#[test]
fn test_fwht_2round_norm_inner_product_and_isotropic_spread() {
    let mut rng = Rng64::from_seed(0xF047_2025_0001_0384);
    for dim in [1usize, 7, 15, 64, 384, 768] {
        for &rot_seed in &[0u64, 1u64, 0xDEAD_BEEF_CAFE_BABEu64] {
            let mut q = vec![0.0f32; dim];
            let mut x = vec![0.0f32; dim];
            for d in 0..dim {
                q[d] = next_gaussian(&mut rng);
                x[d] = next_gaussian(&mut rng);
            }
            let rq = fwht_random_rotate(&q, rot_seed);
            let rx = fwht_random_rotate(&x, rot_seed);
            assert_eq!(rq.len(), dim.next_power_of_two());
            assert_eq!(rx.len(), dim.next_power_of_two());

            // Norm preservation: ||R(x)||_2 == ||x||_2 within 1e-5 (relative).
            let norm_x = simd_dot_f32(&x, &x).sqrt();
            let norm_rx = simd_dot_f32(&rx, &rx).sqrt();
            let norm_tol = 1e-5 * norm_x.max(1.0);
            assert!(
                (norm_rx - norm_x).abs() <= norm_tol,
                "dim={dim} seed={rot_seed:#x}: norm mismatch ||R(x)||={norm_rx} vs ||x||={norm_x}"
            );

            // Inner-product preservation: <R(q), R(x)> == <q, x> within 1e-5 (relative).
            let ip_orig = simd_dot_f32(&q, &x);
            let ip_rot = simd_dot_f32(&rq, &rx);
            let ip_tol = 1e-5 * (norm_x * simd_dot_f32(&q, &q).sqrt()).max(1.0);
            assert!(
                (ip_rot - ip_orig).abs() <= ip_tol,
                "dim={dim} seed={rot_seed:#x}: IP mismatch <R(q),R(x)>={ip_rot} vs <q,x>={ip_orig}"
            );

            // Deterministic: repeating with same seed produces bit-identical output.
            assert_eq!(rq, fwht_random_rotate(&q, rot_seed));
        }

        // Verify 2-round FWHT spreads an axis-aligned spike vector isotropically (`max |o_i| ~ O(sqrt(log D / D))`).
        if dim >= 64 {
            let mut spike = vec![0.0f32; dim];
            spike[0] = 1.0;
            let r_spike = fwht_random_rotate(&spike, 0x1234_5678_9ABC_DEF0);
            let max_abs = r_spike.iter().map(|v| v.abs()).fold(0.0f32, f32::max);
            let norm_r = simd_dot_f32(&r_spike, &r_spike).sqrt();
            assert!((norm_r - 1.0).abs() < 1e-5);
            assert!(
                max_abs < 0.45,
                "dim={dim}: 2-round FWHT failed to spread axis-aligned spike (max_abs={max_abs})"
            );
        }
    }
}

#[test]
fn test_simd_vs_scalar_multibit_rabitq_exact_parity_all_dims() {
    let mut rng = Rng64::from_seed(0x514D_B2B4_2025_0768);
    for dim in [1usize, 7, 15, 31, 64, 384, 768] {
        let pow2 = dim.next_power_of_two();

        // 1. B=2 16-vector FastScan LUT (`PSHUFB` / NEON `vqtbl1q_u8`) vs scalar parity.
        let b2_code_bytes = pow2.div_ceil(4).max(1);
        let transposed: Vec<u8> = (0..b2_code_bytes * 16)
            .map(|_| (rng.next_u64() & 0xFF) as u8)
            .collect();
        let lut_lo: Vec<[u8; 16]> = (0..b2_code_bytes)
            .map(|_| std::array::from_fn(|_| (rng.next_u64() % 255) as u8))
            .collect();
        let lut_hi: Vec<[u8; 16]> = (0..b2_code_bytes)
            .map(|_| std::array::from_fn(|_| (rng.next_u64() % 255) as u8))
            .collect();
        let simd_b2 = simd_rabitq_b2_fastscan_16(&transposed, &lut_lo, &lut_hi);
        let scalar_b2 = scalar_rabitq_b2_fastscan_16(&transposed, &lut_lo, &lut_hi);
        assert_eq!(
            simd_b2, scalar_b2,
            "dim={dim} (b2_code_bytes={b2_code_bytes}): B=2 SIMD vs scalar mismatch"
        );

        // 2. B=4 1-way & 4-way batched `u4 × i8` (`VPMADDUBSW` / NEON `vdotq_s32`) vs scalar parity.
        let b4_code_bytes = pow2.div_ceil(2).max(1);
        let codes: Vec<Vec<u8>> = (0..4)
            .map(|_| {
                (0..b4_code_bytes)
                    .map(|_| (rng.next_u64() & 0xFF) as u8)
                    .collect()
            })
            .collect();
        let q_lo: Vec<i8> = (0..b4_code_bytes)
            .map(|_| ((rng.next_u64() % 255) as i16 - 127) as i8)
            .collect();
        let q_hi: Vec<i8> = (0..b4_code_bytes)
            .map(|_| ((rng.next_u64() % 255) as i16 - 127) as i8)
            .collect();
        let simd_b4_4 = simd_rabitq_b4_dot_i8_4(
            &codes[0], &codes[1], &codes[2], &codes[3], &q_lo, &q_hi,
        );
        for k in 0..4 {
            let expected = scalar_rabitq_b4_dot_i8(&codes[k], &q_lo, &q_hi);
            let single = simd_rabitq_b4_dot_i8(&codes[k], &q_lo, &q_hi);
            assert_eq!(
                single, expected,
                "dim={dim} lane={k}: B=4 1-way SIMD vs scalar mismatch"
            );
            assert_eq!(
                simd_b4_4[k], expected,
                "dim={dim} lane={k}: B=4 4-way SIMD vs scalar mismatch"
            );
        }
    }
}

#[test]
fn test_multibit_rabitq_zero_rerank_recall_and_unbiased_accuracy_all_metrics() {
    let dir = std::env::temp_dir().join(format!(
        "tiv2_recall_acc_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();

    // 1. Cosine 384d (realistic embedding manifold: 32 macro-topics + 24-factor power-law semantic
    //    subspace + ambient noise, matching real MiniLM/BGE/OpenAI intrinsic dimensionality):
    //    verify B=4 zero-rerank achieves >= 0.985 Recall@10 with ZERO Stage-1.5/Stage-2 I/O,
    //    AND verify distance estimation RMSE improves > 4× from B=1 -> B=4!
    let dim = 384usize;
    let mut rng = Rng64::from_seed(0x2025_C051_0384);
    let num_macro = 32usize;
    let num_factors = 24usize;
    let mut macro_centers = Vec::with_capacity(num_macro);
    for _ in 0..num_macro {
        let mut c = vec![0.0f32; dim];
        for slot in &mut c {
            *slot = next_gaussian(&mut rng);
        }
        l2_normalize(&mut c);
        macro_centers.push(c);
    }
    // Orthonormal-like random semantic basis vectors with power-law singular value decay.
    let mut factors = Vec::with_capacity(num_factors);
    let mut factor_weights = Vec::with_capacity(num_factors);
    for f in 0..num_factors {
        let mut fv = vec![0.0f32; dim];
        for slot in &mut fv {
            *slot = next_gaussian(&mut rng);
        }
        l2_normalize(&mut fv);
        factors.push(fv);
        factor_weights.push(0.32 / ((1 + f) as f32).powf(0.55));
    }
    let ambient_sigma = 0.15 / (dim as f32).sqrt();
    let sample_semantic_vec = |cid: usize, r: &mut Rng64| -> Vec<f32> {
        let mut v = macro_centers[cid].clone();
        for (fv, &w) in factors.iter().zip(&factor_weights) {
            let coeff = w * next_gaussian(r);
            for d in 0..dim {
                v[d] += coeff * fv[d];
            }
        }
        for slot in &mut v {
            *slot += ambient_sigma * next_gaussian(r);
        }
        l2_normalize(&mut v);
        v
    };
    let mut items = Vec::with_capacity(4_000);
    for i in 0..4_000usize {
        let v = sample_semantic_vec(i % num_macro, &mut rng);
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        tid[8..16].copy_from_slice(&0x2025_C051_0384u64.to_be_bytes());
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&(i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
        items.push(IvfVectorItem {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            tenant_id: format!("tenant_{:03}", i % 16),
            vector: v,
        });
    }
    let mut q_rng = Rng64::from_seed(0x9988_7766_5544_3322);
    let mut queries = Vec::with_capacity(40);
    for qi in 0..40usize {
        queries.push(sample_semantic_vec(qi % num_macro, &mut q_rng));
    }

    let p_b2 = dir.join("cos_b2.tivf");
    let p_b4 = dir.join("cos_b4.tivf");
    let p_b4_exact = dir.join("cos_b4_exact.tivf");

    let cfg_b2 = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 64,
        kmeans_iters: 12,
        store_exact_f32: false,
        seed: 2025,
        ..IvfBuildConfig::default()
    }
    .with_rabitq_bits(2);
    let cfg_b4 = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 64,
        kmeans_iters: 12,
        store_exact_f32: false,
        seed: 2025,
        ..IvfBuildConfig::default()
    }
    .with_rabitq_bits(4);
    let cfg_b4_exact = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 64,
        kmeans_iters: 12,
        store_exact_f32: true,
        seed: 2025,
        ..IvfBuildConfig::default()
    }
    .with_rabitq_bits(4);

    let idx_b2 = IvfVectorIndex::build_and_save(&items, &cfg_b2, &p_b2).unwrap();
    let idx_b4 = IvfVectorIndex::build_and_save(&items, &cfg_b4, &p_b4).unwrap();
    let idx_b4_exact = IvfVectorIndex::build_and_save(&items, &cfg_b4_exact, &p_b4_exact).unwrap();

    // Verify magic is TIV2 and summary reports exact bit-width and no TV01 for zero-rerank indexes.
    assert_eq!(&fs::read(&p_b2).unwrap()[0..4], TIVF_MAGIC_V2);
    assert_eq!(&fs::read(&p_b4).unwrap()[0..4], TIVF_MAGIC_V2);
    assert_eq!(idx_b2.rabitq_bits(), IvfQuantBits::Bits2);
    assert_eq!(idx_b4.rabitq_bits(), IvfQuantBits::Bits4);
    assert!(!idx_b2.summary().has_exact_tv01);
    assert!(!idx_b4.summary().has_exact_tv01);
    assert!(idx_b4_exact.summary().has_exact_tv01);

    // Reopen from disk and verify identical search behavior.
    let idx_b2 = IvfVectorIndex::open_local(&p_b2).unwrap();
    let idx_b4 = IvfVectorIndex::open_local(&p_b4).unwrap();
    let idx_b4_exact = IvfVectorIndex::open_local(&p_b4_exact).unwrap();

    let vec_by_trace: HashMap<TraceId, &[f32]> = items
        .iter()
        .map(|it| (it.trace_id, it.vector.as_slice()))
        .collect();

    let mut b2_recall_hits = 0usize;
    let mut b4_recall_hits = 0usize;
    let mut b4_exact_recall_hits = 0usize;
    let mut b2_sq_err = 0.0f64;
    let mut b4_sq_err = 0.0f64;
    let mut b4_signed_err = 0.0f64;
    let mut b2_err_n = 0usize;
    let mut b4_err_n = 0usize;

    for q in &queries {
        let mut gt: Vec<(f32, TraceId)> = items
            .iter()
            .map(|it| (exact_dist(q, &it.vector, DistanceMetric::Cosine), it.trace_id))
            .collect();
        gt.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.0.cmp(&b.1.0)));
        let gt10: HashSet<TraceId> = gt.iter().take(10).map(|x| x.1).collect();

        let (h2, s2) = idx_b2.search_with_stats(q, 10, 24, None).unwrap();
        assert_eq!(h2.len(), 10);
        assert!(!s2.used_exact_rerank);
        assert_eq!(s2.sq8_clusters_fetched, 0);
        assert_eq!(s2.exact_clusters_fetched, 0);
        assert_eq!(s2.rerank_candidates, 0);
        for h in &h2 {
            if gt10.contains(&h.trace_id) {
                b2_recall_hits += 1;
            }
            let exact = exact_dist(q, vec_by_trace[&h.trace_id], DistanceMetric::Cosine);
            let err = (h.distance - exact) as f64;
            b2_sq_err += err * err;
            b2_err_n += 1;
        }

        let (h4, s4) = idx_b4.search_with_stats(q, 10, 24, None).unwrap();
        assert_eq!(h4.len(), 10);
        assert!(!s4.used_exact_rerank);
        assert_eq!(s4.sq8_clusters_fetched, 0);
        assert_eq!(s4.exact_clusters_fetched, 0);
        assert_eq!(s4.rerank_candidates, 0);
        for h in &h4 {
            if gt10.contains(&h.trace_id) {
                b4_recall_hits += 1;
            }
            let exact = exact_dist(q, vec_by_trace[&h.trace_id], DistanceMetric::Cosine);
            let err = (h.distance - exact) as f64;
            b4_sq_err += err * err;
            b4_signed_err += err;
            b4_err_n += 1;
        }

        let (h4e, s4e) = idx_b4_exact.search_with_stats(q, 10, 24, None).unwrap();
        assert_eq!(h4e.len(), 10);
        assert!(s4e.used_exact_rerank);
        assert_eq!(s4e.sq8_clusters_fetched, 0, "TIV2 exact rerank must skip SQ8!");
        assert!(
            s4e.rerank_candidates <= 20,
            "B=4 exact rerank should only pass top (2*k).max(16)=20 candidates, got {}",
            s4e.rerank_candidates
        );
        for h in &h4e {
            if gt10.contains(&h.trace_id) {
                b4_exact_recall_hits += 1;
            }
        }
    }

    let recall_b2 = b2_recall_hits as f64 / (queries.len() * 10) as f64;
    let recall_b4 = b4_recall_hits as f64 / (queries.len() * 10) as f64;
    let recall_b4_exact = b4_exact_recall_hits as f64 / (queries.len() * 10) as f64;
    let rmse_b2 = (b2_sq_err / b2_err_n as f64).sqrt();
    let rmse_b4 = (b4_sq_err / b4_err_n as f64).sqrt();
    let bias_b4 = (b4_signed_err / b4_err_n as f64).abs();

    assert!(
        recall_b4 >= 0.985,
        "B=4 zero-rerank Cosine Recall@10 {recall_b4:.4} below 0.985 target! (B=2={recall_b2:.4}, RMSE B=2={rmse_b2:.5}, B=4={rmse_b4:.5})"
    );
    assert!(
        recall_b2 >= 0.88,
        "B=2 zero-rerank Cosine Recall@10 {recall_b2:.4} unexpectedly low"
    );
    assert!(
        recall_b4_exact >= 0.99,
        "B=4 + sparse TV01 Recall@10 {recall_b4_exact:.4} below 0.99"
    );
    assert!(
        rmse_b4 * 3.0 < rmse_b2,
        "Expected B=4 RMSE ({rmse_b4:.6}) to be > 3× smaller than B=2 RMSE ({rmse_b2:.6})"
    );
    assert!(
        rmse_b4 < 0.005,
        "Expected B=4 Cosine distance RMSE < 0.005, got {rmse_b4:.6}"
    );
    assert!(
        bias_b4 < 0.003,
        "Expected unbiased B=4 distance estimator (|mean_err| < 0.003), got {bias_b4:.6}"
    );

    // 2. Compare B=4 vs B=1 single-stage estimation RMSE directly via single-cluster full scan!
    //    For B=1, build a 1-cluster index and compare exact cosine vs Stage-1 1-bit estimate
    //    vs B=4 estimate (`B=4` RMSE must be < 4× smaller than `B=1`!).
    let mut b1_sq_err = 0.0f64;
    let mut b1_n = 0usize;
    let centroid0 = {
        let mut c = vec![0.0f32; dim];
        for it in items.iter().take(256) {
            for (dst, &val) in c.iter_mut().zip(&it.vector) {
                *dst += val;
            }
        }
        l2_normalize(&mut c);
        c
    };
    let r_c0 = fwht_random_rotate(&centroid0, 0);
    let _ = r_c0;
    for q in queries.iter().take(10) {
        let dot_qc = simd_dot_f32(q, &centroid0);
        let q_perp: Vec<f32> = q
            .iter()
            .zip(&centroid0)
            .map(|(&qv, &cv)| qv - dot_qc * cv)
            .collect();
        let rq_perp = fwht_random_rotate(&q_perp, 0);
        for it in items.iter().take(256) {
            let res: Vec<f32> = it
                .vector
                .iter()
                .zip(&centroid0)
                .map(|(&vv, &cv)| vv - cv)
                .collect();
            let rn_sq = simd_dot_f32(&res, &res);
            let r_res = fwht_random_rotate(&res, 0);
            let mut l1 = 0.0f32;
            let mut raw_ip = 0.0f32;
            for (&rx, &rq) in r_res.iter().zip(&rq_perp) {
                if rx >= 0.0 {
                    l1 += rx;
                    raw_ip += rq;
                } else {
                    l1 -= rx;
                    raw_ip -= rq;
                }
            }
            let factor = if l1 > 1e-12 { rn_sq / l1 } else { 0.0 };
            let est_d1 = 1.0 - (dot_qc * (1.0 - 0.5 * rn_sq) + factor * raw_ip);
            let ex_d = exact_dist(q, &it.vector, DistanceMetric::Cosine);
            let e = (est_d1 - ex_d) as f64;
            b1_sq_err += e * e;
            b1_n += 1;
        }
    }
    let rmse_b1 = (b1_sq_err / b1_n as f64).sqrt();
    assert!(
        rmse_b4 * 4.0 < rmse_b1,
        "Expected B=4 RMSE ({rmse_b4:.6}) to be > 4× smaller than B=1 RMSE ({rmse_b1:.6})"
    );

    // 3. Test Dot and L2 metrics (including L2 with large translation offset exercising `l2_diff` path!).
    for metric in [DistanceMetric::Dot, DistanceMetric::L2] {
        let (mut m_items, m_centers) =
            make_gaussian_clustered_corpus(1_500, 128, 16, 8, false, 0xD071_2025 + metric as u64);
        if metric == DistanceMetric::L2 {
            // Shift all vectors by +50.0 on dim 0 so ||q|| >> ||q - c|| (exercises L2 close-centroid path!).
            for it in &mut m_items {
                it.vector[0] += 50.0;
            }
        }
        for bits in [2u8, 4u8] {
            let p = dir.join(format!("m_{}_b{bits}.tivf", metric as u8));
            let cfg = IvfBuildConfig {
                dim: 128,
                metric,
                nlist: 32,
                kmeans_iters: 10,
                store_exact_f32: false,
                seed: 777,
                ..IvfBuildConfig::default()
            }
            .with_rabitq_bits(bits);
            let idx = IvfVectorIndex::build_and_save(&m_items, &cfg, &p).unwrap();
            let reopened = IvfVectorIndex::open_local(&p).unwrap();

            let mut hits_ok = 0usize;
            for qi in 0..15 {
                let mut q = m_centers[qi % m_centers.len()].clone();
                if metric == DistanceMetric::L2 {
                    q[0] += 50.0;
                }
                let mut gt: Vec<(f32, TraceId)> = m_items
                    .iter()
                    .map(|it| (exact_dist(&q, &it.vector, metric), it.trace_id))
                    .collect();
                gt.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.0.cmp(&b.1.0)));
                let gt10: HashSet<TraceId> = gt.iter().take(10).map(|x| x.1).collect();

                let (h_mem, st) = idx.search_with_stats(&q, 10, 16, None).unwrap();
                let (h_disk, _) = reopened.search_with_stats(&q, 10, 16, None).unwrap();
                assert_eq!(h_mem.len(), 10);
                assert_eq!(h_disk.len(), 10);
                assert!(!st.used_exact_rerank);
                assert_eq!(st.sq8_clusters_fetched, 0);
                for (a, b) in h_mem.iter().zip(h_disk.iter()) {
                    assert_eq!(a.trace_id, b.trace_id);
                    assert!((a.distance - b.distance).abs() < 1e-6);
                }
                for h in &h_mem {
                    if gt10.contains(&h.trace_id) {
                        hits_ok += 1;
                    }
                }
            }
            let recall = hits_ok as f64 / 150.0;
            let min_recall = if bits == 4 { 0.96 } else { 0.82 };
            assert!(
                recall >= min_recall,
                "metric={metric:?} B={bits}: zero-rerank Recall@10 {recall:.4} < {min_recall}"
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_odd_unaligned_dimensions_end_to_end_and_tiv1_backward_compat() {
    let dir = std::env::temp_dir().join(format!(
        "tiv2_odd_dims_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();

    // Test odd/unaligned dimensions (`dim = 1, 7, 15, 64, 384`) for B=1 (TIV1), B=2 (TIV2), B=4 (TIV2).
    for dim in [1usize, 7, 15, 64, 384] {
        let (items, _) = make_gaussian_clustered_corpus(120, dim, 4, 4, true, 0x0DD0 + dim as u64);
        for bits in [1u8, 2, 4] {
            let p = dir.join(format!("d{dim}_b{bits}.tivf"));
            let cfg = IvfBuildConfig {
                dim,
                metric: DistanceMetric::Cosine,
                nlist: 8,
                kmeans_iters: 6,
                store_exact_f32: bits == 1,
                seed: 314,
                ..IvfBuildConfig::default()
            }
            .with_rabitq_bits(bits);
            let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
            let raw = fs::read(&p).unwrap();
            if bits == 1 {
                assert_eq!(&raw[0..4], TIVF_MAGIC, "B=1 must keep exact TIV1 magic");
                assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 1);
            } else {
                assert_eq!(&raw[0..4], TIVF_MAGIC_V2, "B={bits} must emit TIV2 magic");
                assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 2);
                assert_eq!(raw[14], bits);
            }

            let reopened = IvfVectorIndex::open_local(&p).unwrap();
            assert_eq!(reopened.rabitq_bits().bits(), bits);
            let (h1, _) = idx.search_with_stats(&items[3].vector, 5, 8, None).unwrap();
            let (h2, _) = reopened.search_with_stats(&items[3].vector, 5, 8, None).unwrap();
            assert_eq!(h1.len(), 5);
            assert_eq!(h2.len(), 5);
            for (a, b) in h1.iter().zip(h2.iter()) {
                assert_eq!(a.trace_id, b.trace_id);
                assert!((a.distance - b.distance).abs() < 1e-6);
            }
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tiv2_parallel_determinism_remote_parity_and_zero_leak_acorn_100_tenants() {
    let dir = std::env::temp_dir().join(format!(
        "tiv2_acorn_100t_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();

    // 4,000 vectors across 100 tenants PLUS 40 vectors with empty `tenant_id == ""` to test `Some("")`!
    let (mut items, _) = make_gaussian_clustered_corpus(4_000, 96, 24, 100, true, 0xAC04_1007);
    let mut rng = Rng64::from_seed(0xE497_0000);
    for i in 0..40usize {
        let mut v = vec![0.0f32; 96];
        for slot in &mut v {
            *slot = next_gaussian(&mut rng);
        }
        l2_normalize(&mut v);
        let mut tid = [0u8; 16];
        tid[0..8].copy_from_slice(&((10_000 + i) as u64).to_be_bytes());
        items.push(IvfVectorItem {
            trace_id: TraceId(tid),
            span_id: SpanId((i as u64).to_be_bytes()),
            tenant_id: String::new(),
            vector: v,
        });
    }
    let tenant_by_trace: HashMap<TraceId, String> = items
        .iter()
        .map(|it| (it.trace_id, it.tenant_id.clone()))
        .collect();

    for bits in [2u8, 4u8] {
        let p_a = dir.join(format!("det_a_b{bits}.tivf"));
        let p_b = dir.join(format!("det_b_b{bits}.tivf"));
        let cfg = IvfBuildConfig {
            dim: 96,
            metric: DistanceMetric::Cosine,
            nlist: 48,
            kmeans_iters: 8,
            store_exact_f32: false,
            seed: 4242,
            ..IvfBuildConfig::default()
        }
        .with_rabitq_bits(bits)
        .with_rot_seed(0x1357_9BDF_2468_ACE0);

        let idx_a = IvfVectorIndex::build_and_save(&items, &cfg, &p_a).unwrap();
        let _idx_b = IvfVectorIndex::build_and_save(&items, &cfg, &p_b).unwrap();
        assert_eq!(
            fs::read(&p_a).unwrap(),
            fs::read(&p_b).unwrap(),
            "TIV2 B={bits} parallel builds must be bit-identical!"
        );

        // 1. 100-tenant ACORN batch & sequential isolation (strict 0 leaks!).
        let tenant_names: Vec<String> = (0..100).map(|t| format!("tenant_{t:03}")).collect();
        let queries: Vec<(&[f32], Option<&str>)> = (0..100)
            .map(|t| (items[t].vector.as_slice(), Some(tenant_names[t].as_str())))
            .collect();
        let batch_out = idx_a.search_batch_with_stats(&queries, 10, 16, 0).unwrap();
        assert_eq!(batch_out.len(), 100);
        for (ti, (hits, stats)) in batch_out.iter().enumerate() {
            assert_eq!(hits.len(), 10, "B={bits} tenant {ti} must return 10 hits");
            assert!(stats.tenant_filtered_out > 0);
            let want = tenant_names[ti].as_str();
            for h in hits {
                assert_eq!(
                    tenant_by_trace.get(&h.trace_id).map(String::as_str),
                    Some(want),
                    "ACORN cross-tenant leak detected on B={bits}!"
                );
            }
            // Sequential parity.
            let (seq_hits, _) = idx_a
                .search_with_stats(items[ti].vector.as_slice(), 10, 16, Some(want))
                .unwrap();
            assert_eq!(seq_hits.len(), hits.len());
            for (bh, sh) in hits.iter().zip(seq_hits.iter()) {
                assert_eq!(bh.trace_id, sh.trace_id);
                assert!((bh.distance - sh.distance).abs() < 1e-6);
            }
        }

        // 2. `Some("")` must ONLY return vectors whose `tenant_id == ""` (NEVER degrade to unfiltered!).
        let (empty_hits, empty_stats) = idx_a
            .search_with_stats(&items[0].vector, 10, 16, Some(""))
            .unwrap();
        assert_eq!(empty_hits.len(), 10);
        assert!(empty_stats.tenant_filtered_out > 0);
        for h in &empty_hits {
            assert_eq!(
                tenant_by_trace.get(&h.trace_id).map(String::as_str),
                Some(""),
                "Some(\"\") leaked a non-empty tenant vector on B={bits}!"
            );
        }

        // 3. Nonexistent tenant must return 0 hits and scan 0 candidates.
        let (none_hits, none_stats) = idx_a
            .search_with_stats(&items[0].vector, 10, 16, Some("tenant_does_not_exist"))
            .unwrap();
        assert!(none_hits.is_empty());
        assert_eq!(none_stats.candidates_scanned, 0);
        assert_eq!(none_stats.tenant_filtered_out, items.len());

        // 4. Cold ObjectStore (`open_remote`) exact parity with local!
        let obj_dir = dir.join(format!("obj_b{bits}"));
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let remote_key = format!("vec_b{bits}.tivf");
        let file_len =
            IvfVectorIndex::publish_file_to_object_store(&p_a, store.as_ref(), &remote_key)
                .unwrap();
        let remote = IvfVectorIndex::open_remote(&remote_key, file_len, store).unwrap();
        assert!(remote.summary().is_remote);
        assert_eq!(remote.rabitq_bits().bits(), bits);
        let (loc_h, _) = idx_a
            .search_with_stats(&items[7].vector, 10, 12, Some("tenant_007"))
            .unwrap();
        let (rem_h, rem_st) = remote
            .search_with_stats(&items[7].vector, 10, 12, Some("tenant_007"))
            .unwrap();
        assert_eq!(loc_h.len(), rem_h.len());
        for (a, b) in loc_h.iter().zip(rem_h.iter()) {
            assert_eq!(a.trace_id, b.trace_id);
            assert!((a.distance - b.distance).abs() < 1e-6);
        }
        assert!(rem_st.bytes_fetched < file_len);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_corrupt_tiv2_header_directory_and_blocks_rejected() {
    let dir = std::env::temp_dir().join(format!(
        "tiv2_corrupt_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();

    let (items, _) = make_gaussian_clustered_corpus(128, 64, 4, 2, true, 0xBAD2_C0DE);
    let good_path = dir.join("good_v2.tivf");
    let cfg = IvfBuildConfig {
        dim: 64,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        kmeans_iters: 6,
        store_exact_f32: false,
        seed: 9,
        ..IvfBuildConfig::default()
    }
    .with_rabitq_bits(4);
    let _ = IvfVectorIndex::build_and_save(&items, &cfg, &good_path).unwrap();
    let good = fs::read(&good_path).unwrap();
    assert_eq!(&good[0..4], TIVF_MAGIC_V2);
    let dir_off = u64::from_le_bytes(good[40..48].try_into().unwrap()) as usize;
    let post_off = u64::from_le_bytes(good[48..56].try_into().unwrap()) as usize;
    assert_eq!(
        u64::from_le_bytes(good[32..40].try_into().unwrap()) as usize,
        TIVF_V2_HEADER_BYTES
    );

    let check_reject = |name: &str, bytes: &[u8]| {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        assert!(
            matches!(IvfVectorIndex::open_local(&p), Err(DbError::Corruption(_))),
            "corrupt TIV2 file '{name}' must return Err(DbError::Corruption)"
        );
    };

    // 1. Bad header CRC32C.
    let mut bad_hcrc = good.clone();
    bad_hcrc[64] ^= 0xFF;
    check_reject("bad_hcrc.tivf", &bad_hcrc);

    // 2. Bad version (`1` or `3` with `TIV2` magic).
    for bad_ver in [0u32, 1, 3, 99] {
        let mut b = good.clone();
        b[4..8].copy_from_slice(&bad_ver.to_le_bytes());
        recompute_tiv2_crcs(&mut b, post_off);
        check_reject(&format!("bad_ver_{bad_ver}.tivf"), &b);
    }

    // 3. Invalid `rabitq_bits` in TIV2 (`0, 1, 3, 8, 255`).
    for bad_bits in [0u8, 1, 3, 8, 255] {
        let mut b = good.clone();
        b[14] = bad_bits;
        recompute_tiv2_crcs(&mut b, post_off);
        check_reject(&format!("bad_bits_{bad_bits}.tivf"), &b);
    }

    // 4. Non-zero reserved byte (`head[15]`) and unknown flags (`head[13]`).
    let mut bad_res = good.clone();
    bad_res[15] = 1;
    recompute_tiv2_crcs(&mut bad_res, post_off);
    check_reject("bad_reserved.tivf", &bad_res);

    let mut bad_flags = good.clone();
    bad_flags[13] = 0x80;
    recompute_tiv2_crcs(&mut bad_flags, post_off);
    check_reject("bad_flags.tivf", &bad_flags);

    // 5. Mismatched `rabitq_code_bytes`.
    for bad_cb in [0u32, 1, 16, 1024] {
        let mut b = good.clone();
        b[28..32].copy_from_slice(&bad_cb.to_le_bytes());
        recompute_tiv2_crcs(&mut b, post_off);
        check_reject(&format!("bad_cb_{bad_cb}.tivf"), &b);
    }

    // 6. Oversized directory block length (`u32::MAX`) -> rejected before I/O/OOM!
    let mut bad_len = good.clone();
    bad_len[dir_off + 12..dir_off + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    recompute_tiv2_crcs(&mut bad_len, post_off);
    check_reject("bad_dir_len.tivf", &bad_len);

    // 7. Non-zero SQ8 metadata in TIV2 directory -> rejected!
    let mut bad_sq8 = good.clone();
    bad_sq8[dir_off + 24..dir_off + 28].copy_from_slice(&16u32.to_le_bytes());
    recompute_tiv2_crcs(&mut bad_sq8, post_off);
    check_reject("bad_sq8.tivf", &bad_sq8);

    // 8. Bad trailing magic (`TIV1` trailer on `TIV2` file).
    let mut bad_trailer = good.clone();
    let len = bad_trailer.len();
    bad_trailer[len - 4..len].copy_from_slice(TIVF_MAGIC);
    check_reject("bad_trailer.tivf", &bad_trailer);

    // 9. Truncated TIV2 header (< 80 bytes).
    check_reject("truncated_75b.tivf", &good[..75]);

    // 10. Tampered cluster payload fails CRC32C during search!
    let mut tampered = good.clone();
    tampered[post_off + 2] ^= 0x55;
    let tampered_path = dir.join("tampered_payload.tivf");
    fs::write(&tampered_path, &tampered).unwrap();
    let idx = IvfVectorIndex::open_local(&tampered_path).unwrap();
    assert!(matches!(
        idx.search(&items[0].vector, 5, 4, None),
        Err(DbError::Corruption(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}
