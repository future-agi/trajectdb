//! Reproducible 1M-Scale Multi-Tenant ANN Vector Benchmark for TrajectDB `.tivf` (`TIV1`).
//!
//! Generates a deterministic clustered multi-tenant unit-normalized embedding workload
//! (64 semantic Gaussian mixture cluster centers with realistic tenant topic affinity),
//! computes exact brute-force SIMD ground-truth Top-K (both unfiltered and per-tenant
//! filtered), builds a `.tivf` index, and measures:
//! - Build time & throughput (vectors/sec)
//! - Raw `f32` footprint vs `.tivf` disk size (compression ratio) vs resident RAM footprint
//! - Recall@K vs QPS Pareto curve (single-thread P50/P95/QPS + multi-thread batch QPS)
//! - ACORN inline tenant-filtered Recall@K, P50/P95/QPS, and verified `cross_tenant_leaks == 0`
//! - Exact SIMD brute-force baseline latency, QPS, and RAM comparison
//!
//! Example:
//!   `cargo run --locked --release --example bench_ann_1m -- --vectors 50000 --dim 384 --queries 100 --nprobes 8,16,32`
//!   `cargo run --locked --release --example bench_ann_1m -- --vectors 1000000 --dim 384 --queries 200 --nprobes 8,16,32,64 --out-json ann_1m.json`

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::simd_arch::active_hw_simd_isa;
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::storage::ivf_vector::{
    simd_dot_f32, IvfBuildConfig, IvfQuantBits, IvfVectorIndex, IvfVectorItem,
};
use trajectdb::storage::vector::{l2_normalize, DistanceMetric};

const NUM_SEMANTIC_CLUSTERS: usize = 64;
const TENANT_AFFINITY_CLUSTERS: usize = 4;
const DEFAULT_SEED: u64 = 0x5452_414A_4543_5401;

struct BenchConfig {
    vectors: usize,
    dim: usize,
    nlist: usize,
    tenants: usize,
    queries: usize,
    top_k: usize,
    nprobes: Vec<usize>,
    threads: usize,
    rerank_k: usize,
    kmeans_iters: usize,
    cache_mb: usize,
    store_exact_f32: bool,
    rabitq_bits: IvfQuantBits,
    seed: u64,
    out_json: Option<PathBuf>,
    export_dir: Option<PathBuf>,
}

fn auto_nlist(n: usize) -> usize {
    if n <= 16 {
        return n.max(1);
    }
    let exp = (n as f64).sqrt().log2().round().clamp(4.0, 12.0) as u32;
    (1usize << exp).min(n)
}

fn parse_args() -> BenchConfig {
    let default_threads = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4);

    let mut cfg = BenchConfig {
        vectors: 100_000,
        dim: 384,
        nlist: 0,
        tenants: 100,
        queries: 200,
        top_k: 10,
        nprobes: vec![8, 16, 32, 64],
        threads: default_threads,
        rerank_k: 0,
        kmeans_iters: 10,
        cache_mb: 256,
        store_exact_f32: true,
        rabitq_bits: IvfQuantBits::Bits1,
        seed: DEFAULT_SEED,
        out_json: None,
        export_dir: None,
    };

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--vectors" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.vectors = v.max(16);
                }
            }
            "--dim" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.dim = v.clamp(8, 4096);
                }
            }
            "--nlist" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.nlist = v;
                }
            }
            "--tenants" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.tenants = v.max(1);
                }
            }
            "--queries" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.queries = v.max(1);
                }
            }
            "--top-k" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.top_k = v.clamp(1, 200);
                }
            }
            "--nprobes" if i + 1 < args.len() => {
                i += 1;
                let parsed: Vec<usize> = args[i]
                    .split(',')
                    .filter_map(|s| s.trim().parse::<usize>().ok())
                    .filter(|&v| v > 0)
                    .collect();
                if !parsed.is_empty() {
                    cfg.nprobes = parsed;
                }
            }
            "--threads" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.threads = v.max(1);
                }
            }
            "--rerank-k" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.rerank_k = v;
                }
            }
            "--kmeans-iters" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.kmeans_iters = v.clamp(1, 40);
                }
            }
            "--cache-mb" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.cache_mb = v.max(4);
                }
            }
            "--exact-rerank" if i + 1 < args.len() => {
                i += 1;
                cfg.store_exact_f32 = matches!(
                    args[i].to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "exact"
                );
            }
            "--sq8-only" | "--no-rerank" => {
                cfg.store_exact_f32 = false;
            }
            "--rabitq-bits" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<u8>() {
                    cfg.rabitq_bits = IvfQuantBits::from_u8(v).unwrap_or_else(|e| {
                        eprintln!("Invalid --rabitq-bits: {e}");
                        std::process::exit(2);
                    });
                } else {
                    eprintln!("Invalid --rabitq-bits value '{}' (expected 1, 2, or 4)", args[i]);
                    std::process::exit(2);
                }
            }
            "--seed" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<u64>() {
                    cfg.seed = v;
                }
            }
            "--out-json" if i + 1 < args.len() => {
                i += 1;
                cfg.out_json = Some(PathBuf::from(&args[i]));
            }
            "--export-dir" if i + 1 < args.len() => {
                i += 1;
                cfg.export_dir = Some(PathBuf::from(&args[i]));
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: bench_ann_1m [--vectors N] [--dim D] [--nlist K] [--tenants T] \
                     [--queries Q] [--top-k K] [--nprobes 8,16,32,64] [--threads W] \
                     [--rerank-k R] [--kmeans-iters I] [--cache-mb M] [--exact-rerank true|false] \
                     [--sq8-only | --no-rerank] [--rabitq-bits 1|2|4] [--seed S] \
                     [--out-json PATH] [--export-dir DIR]"
                );
                std::process::exit(0);
            }
            _ => {}
        }
        i += 1;
    }

    if cfg.nlist == 0 {
        cfg.nlist = auto_nlist(cfg.vectors);
    } else {
        cfg.nlist = cfg.nlist.min(cfg.vectors);
    }
    cfg
}

#[inline]
fn next_gaussian(rng: &mut Rng64) -> f32 {
    let u1 = rng.next_f64().clamp(1e-12, 1.0 - 1e-12);
    let u2 = rng.next_f64();
    let r = (-2.0 * u1.ln()).sqrt();
    let theta = 2.0 * std::f64::consts::PI * u2;
    (r * theta.cos()) as f32
}

#[inline]
fn encode_vec_trace_id(vec_id: usize) -> TraceId {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&(vec_id as u64).to_be_bytes());
    b[8..16].copy_from_slice(&0x5449_5646_3136_3030u64.to_be_bytes());
    TraceId(b)
}

#[inline]
fn decode_vec_id(tid: TraceId) -> usize {
    u64::from_be_bytes(tid.0[0..8].try_into().unwrap()) as usize
}

#[inline]
fn encode_vec_span_id(vec_id: usize) -> SpanId {
    let mut z = (vec_id as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    SpanId(z.to_be_bytes())
}

#[inline]
fn tenant_cluster_id(tenant_idx: usize, slot: usize) -> usize {
    // Each tenant concentrates on `TENANT_AFFINITY_CLUSTERS` semantic macro-clusters while
    // every macro-cluster still serves many distinct tenants (realistic SaaS multi-tenancy).
    let base = (tenant_idx.wrapping_mul(7)) % NUM_SEMANTIC_CLUSTERS;
    (base + slot * 13) % NUM_SEMANTIC_CLUSTERS
}

fn generate_cluster_centers(dim: usize, seed: u64) -> Vec<Vec<f32>> {
    let mut rng = Rng64::from_seed(seed ^ 0xC105_7E45_0000_0064);
    let mut centers = Vec::with_capacity(NUM_SEMANTIC_CLUSTERS);
    for _ in 0..NUM_SEMANTIC_CLUSTERS {
        let mut c = vec![0.0f32; dim];
        for slot in &mut c {
            *slot = next_gaussian(&mut rng);
        }
        l2_normalize(&mut c);
        centers.push(c);
    }
    centers
}

fn generate_corpus_vector(
    vec_id: usize,
    dim: usize,
    tenants: usize,
    centers: &[Vec<f32>],
    noise_sigma: f32,
    seed: u64,
) -> (Vec<f32>, usize) {
    let vseed = seed
        ^ (vec_id as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut rng = Rng64::from_seed(vseed);
    let tenant_idx = vec_id % tenants;
    let slot = (rng.next_u64() as usize) % TENANT_AFFINITY_CLUSTERS;
    let cid = tenant_cluster_id(tenant_idx, slot);
    let center = &centers[cid];

    let mut v = vec![0.0f32; dim];
    for d in 0..dim {
        v[d] = center[d] + noise_sigma * next_gaussian(&mut rng);
    }
    l2_normalize(&mut v);
    (v, tenant_idx)
}

fn generate_dataset_parallel(
    cfg: &BenchConfig,
    centers: &[Vec<f32>],
    tenant_names: &[String],
) -> (Vec<IvfVectorItem>, Vec<u32>) {
    let noise_sigma = 0.65 / (cfg.dim as f32).sqrt();
    let workers = cfg.threads.min(cfg.vectors).max(1);
    let chunk = cfg.vectors.div_ceil(workers);

    let parts: Vec<(Vec<IvfVectorItem>, Vec<u32>)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers {
            let start = (w * chunk).min(cfg.vectors);
            let end = ((w + 1) * chunk).min(cfg.vectors);
            handles.push(s.spawn(move || {
                let mut local_items = Vec::with_capacity(end.saturating_sub(start));
                let mut local_tenants = Vec::with_capacity(end.saturating_sub(start));
                for vec_id in start..end {
                    let (v, tidx) = generate_corpus_vector(
                        vec_id,
                        cfg.dim,
                        cfg.tenants,
                        centers,
                        noise_sigma,
                        cfg.seed,
                    );
                    local_items.push(IvfVectorItem {
                        trace_id: encode_vec_trace_id(vec_id),
                        span_id: encode_vec_span_id(vec_id),
                        tenant_id: tenant_names[tidx].clone(),
                        vector: v,
                    });
                    local_tenants.push(tidx as u32);
                }
                (local_items, local_tenants)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("dataset generator worker panicked"))
            .collect()
    });

    let mut items = Vec::with_capacity(cfg.vectors);
    let mut vec_tenants = Vec::with_capacity(cfg.vectors);
    for (p_items, p_tenants) in parts {
        items.extend(p_items);
        vec_tenants.extend(p_tenants);
    }
    (items, vec_tenants)
}

fn generate_queries(cfg: &BenchConfig, centers: &[Vec<f32>]) -> (Vec<Vec<f32>>, Vec<u32>) {
    let noise_sigma = 0.65 / (cfg.dim as f32).sqrt();
    let mut queries = Vec::with_capacity(cfg.queries);
    let mut query_tenants = Vec::with_capacity(cfg.queries);
    for qi in 0..cfg.queries {
        let qseed = cfg.seed
            ^ 0xA5A5_5A5A_1357_2468
            ^ (qi as u64)
                .wrapping_add(1)
                .wrapping_mul(0xD1B5_4A32_D192_ED03);
        let mut rng = Rng64::from_seed(qseed);
        let tenant_idx = qi % cfg.tenants;
        let slot = (rng.next_u64() as usize) % TENANT_AFFINITY_CLUSTERS;
        let cid = tenant_cluster_id(tenant_idx, slot);
        let center = &centers[cid];

        let mut q = vec![0.0f32; cfg.dim];
        for d in 0..cfg.dim {
            q[d] = center[d] + noise_sigma * next_gaussian(&mut rng);
        }
        l2_normalize(&mut q);
        queries.push(q);
        query_tenants.push(tenant_idx as u32);
    }
    (queries, query_tenants)
}

fn exact_top_k_scan(
    query: &[f32],
    items: &[IvfVectorItem],
    vec_tenants: &[u32],
    filter_tenant: Option<u32>,
    top_k: usize,
) -> Vec<u32> {
    let mut top: Vec<(f32, u32)> = Vec::with_capacity(top_k + 1);
    let mut worst_dist = f32::INFINITY;

    for (idx, it) in items.iter().enumerate() {
        if let Some(ft) = filter_tenant
            && vec_tenants[idx] != ft
        {
            continue;
        }
        let d = 1.0 - simd_dot_f32(query, &it.vector).clamp(-1.0, 1.0);
        if top.len() < top_k {
            top.push((d, idx as u32));
            if top.len() == top_k {
                top.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                worst_dist = top[top_k - 1].0;
            }
        } else if d < worst_dist {
            let pos = top
                .binary_search_by(|x| x.0.total_cmp(&d).then_with(|| x.1.cmp(&(idx as u32))))
                .unwrap_or_else(|e| e);
            if pos < top_k {
                top.insert(pos, (d, idx as u32));
                top.truncate(top_k);
                worst_dist = top[top_k - 1].0;
            }
        }
    }
    top.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    top.truncate(top_k);
    top.into_iter().map(|(_, id)| id).collect()
}

struct BruteForceMetrics {
    gt_unfiltered: Vec<Vec<u32>>,
    gt_filtered: Vec<Vec<u32>>,
    st_p50_ms: f64,
    st_p95_ms: f64,
    st_qps: f64,
    mt_qps: f64,
    st_queries_timed: usize,
}

fn compute_exact_ground_truth_and_baseline(
    items: &[IvfVectorItem],
    vec_tenants: &[u32],
    queries: &[Vec<f32>],
    query_tenants: &[u32],
    top_k: usize,
    threads: usize,
) -> BruteForceMetrics {
    let qn = queries.len();

    // 1. Multi-thread unfiltered exact brute force (also produces exact unfiltered ground truth).
    let mt_start = Instant::now();
    let workers = threads.min(qn).max(1);
    let next_q = AtomicUsize::new(0);
    let gt_unfiltered_parts: Vec<Vec<(usize, Vec<u32>)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_ref = &next_q;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let qi = next_ref.fetch_add(1, Ordering::Relaxed);
                    if qi >= qn {
                        break;
                    }
                    let top = exact_top_k_scan(&queries[qi], items, vec_tenants, None, top_k);
                    local.push((qi, top));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("gt unfiltered worker panicked"))
            .collect()
    });
    let mt_elapsed = mt_start.elapsed().as_secs_f64();
    let mt_qps = qn as f64 / mt_elapsed.max(1e-9);

    let mut gt_unfiltered = vec![Vec::new(); qn];
    for part in gt_unfiltered_parts {
        for (qi, top) in part {
            gt_unfiltered[qi] = top;
        }
    }

    // 2. Multi-thread tenant-filtered exact ground truth.
    let next_q2 = AtomicUsize::new(0);
    let gt_filtered_parts: Vec<Vec<(usize, Vec<u32>)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_ref = &next_q2;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let qi = next_ref.fetch_add(1, Ordering::Relaxed);
                    if qi >= qn {
                        break;
                    }
                    let top = exact_top_k_scan(
                        &queries[qi],
                        items,
                        vec_tenants,
                        Some(query_tenants[qi]),
                        top_k,
                    );
                    local.push((qi, top));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("gt filtered worker panicked"))
            .collect()
    });
    let mut gt_filtered = vec![Vec::new(); qn];
    for part in gt_filtered_parts {
        for (qi, top) in part {
            gt_filtered[qi] = top;
        }
    }

    // 3. Single-thread exact brute-force latency baseline (capped at 32 queries on huge sets).
    let st_queries = qn.min(32);
    let mut st_lat_ms = Vec::with_capacity(st_queries);
    let st_total_start = Instant::now();
    for query in &queries[..st_queries] {
        let t0 = Instant::now();
        let res = exact_top_k_scan(query, items, vec_tenants, None, top_k);
        std::hint::black_box(&res);
        st_lat_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let st_total_secs = st_total_start.elapsed().as_secs_f64();
    let st_qps = st_queries as f64 / st_total_secs.max(1e-9);
    let (st_p50_ms, st_p95_ms) = percentiles_ms(&mut st_lat_ms);

    BruteForceMetrics {
        gt_unfiltered,
        gt_filtered,
        st_p50_ms,
        st_p95_ms,
        st_qps,
        mt_qps,
        st_queries_timed: st_queries,
    }
}

fn percentiles_ms(vals: &mut [f64]) -> (f64, f64) {
    if vals.is_empty() {
        return (0.0, 0.0);
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    let p50 = vals[((n - 1) as f64 * 0.50).round() as usize];
    let p95 = vals[((n - 1) as f64 * 0.95).round() as usize];
    (p50, p95)
}

fn export_dataset_files(
    dir: &Path,
    cfg: &BenchConfig,
    items: &[IvfVectorItem],
    vec_tenants: &[u32],
    queries: &[Vec<f32>],
    query_tenants: &[u32],
    bf: &BruteForceMetrics,
) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;

    {
        let mut w = BufWriter::new(File::create(dir.join("vectors.f32"))?);
        for it in items {
            for &x in &it.vector {
                w.write_all(&x.to_le_bytes())?;
            }
        }
        w.flush()?;
    }
    {
        let mut w = BufWriter::new(File::create(dir.join("tenants.u32"))?);
        for &t in vec_tenants {
            w.write_all(&t.to_le_bytes())?;
        }
        w.flush()?;
    }
    {
        let mut w = BufWriter::new(File::create(dir.join("queries.f32"))?);
        for q in queries {
            for &x in q {
                w.write_all(&x.to_le_bytes())?;
            }
        }
        w.flush()?;
    }
    {
        let mut w = BufWriter::new(File::create(dir.join("query_tenants.u32"))?);
        for &t in query_tenants {
            w.write_all(&t.to_le_bytes())?;
        }
        w.flush()?;
    }
    {
        let mut w = BufWriter::new(File::create(dir.join("gt_unfiltered.u32"))?);
        for gt in &bf.gt_unfiltered {
            for &id in gt {
                w.write_all(&id.to_le_bytes())?;
            }
        }
        w.flush()?;
    }
    {
        let mut w = BufWriter::new(File::create(dir.join("gt_filtered.u32"))?);
        for gt in &bf.gt_filtered {
            for &id in gt {
                w.write_all(&id.to_le_bytes())?;
            }
        }
        w.flush()?;
    }

    let mut meta = BTreeMap::new();
    meta.insert("vectors".into(), JsonValue::Int(cfg.vectors as i64));
    meta.insert("dim".into(), JsonValue::Int(cfg.dim as i64));
    meta.insert("tenants".into(), JsonValue::Int(cfg.tenants as i64));
    meta.insert("queries".into(), JsonValue::Int(cfg.queries as i64));
    meta.insert("top_k".into(), JsonValue::Int(cfg.top_k as i64));
    meta.insert("seed".into(), JsonValue::Int(cfg.seed as i64));
    fs::write(
        dir.join("meta.json"),
        JsonValue::Object(meta).to_pretty_string(),
    )?;
    Ok(())
}

struct ProbeModeResult {
    nprobe: usize,
    recall_at_k: f64,
    st_p50_ms: f64,
    st_p95_ms: f64,
    st_qps: f64,
    mt_qps: f64,
    cross_tenant_leaks: usize,
    avg_clusters_probed: f64,
    avg_candidates_scanned: f64,
    avg_tenant_filtered_out: f64,
    avg_rerank_candidates: f64,
    avg_bytes_fetched: f64,
    avg_cache_hits: f64,
    avg_stage0_ms: f64,
    avg_stage1_ms: f64,
    avg_stage15_sq8_ms: f64,
    avg_stage2_tv01_ms: f64,
    avg_sq8_clusters: f64,
    avg_exact_clusters: f64,
    avg_exact_evaluated: f64,
    avg_exact_pruned: f64,
}

#[allow(clippy::too_many_arguments)]
fn eval_probe_mode(
    idx: &IvfVectorIndex,
    queries: &[Vec<f32>],
    query_tenants: &[u32],
    tenant_names: &[String],
    vec_tenants: &[u32],
    ground_truth: &[Vec<u32>],
    top_k: usize,
    nprobe: usize,
    rerank_k: usize,
    threads: usize,
    filtered: bool,
) -> ProbeModeResult {
    let qn = queries.len();
    let batch_inputs: Vec<(&[f32], Option<&str>)> = queries
        .iter()
        .enumerate()
        .map(|(qi, q)| {
            let t = if filtered {
                Some(tenant_names[query_tenants[qi] as usize].as_str())
            } else {
                None
            };
            (q.as_slice(), t)
        })
        .collect();

    // Warm-up pass on a small slice so block cache reflects steady-state serving.
    let warmup_n = qn.min(16);
    let _ = idx
        .search_batch_with_stats_threads(&batch_inputs[..warmup_n], top_k, nprobe, rerank_k, threads)
        .expect("warmup search failed");

    // 1. Single-thread measurement (P50 / P95 / QPS + Recall@K + zero-leak check).
    let mut st_lat_ms = Vec::with_capacity(qn);
    let mut total_recall_hits = 0usize;
    let mut total_recall_denom = 0usize;
    let mut cross_tenant_leaks = 0usize;
    let mut sum_clusters = 0usize;
    let mut sum_scanned = 0usize;
    let mut sum_filtered = 0usize;
    let mut sum_rerank = 0usize;
    let mut sum_bytes = 0u64;
    let mut sum_cache_hits = 0usize;
    let mut sum_stage0_us = 0.0f64;
    let mut sum_stage1_us = 0.0f64;
    let mut sum_stage15_us = 0.0f64;
    let mut sum_stage2_us = 0.0f64;
    let mut sum_sq8_clusters = 0usize;
    let mut sum_exact_clusters = 0usize;
    let mut sum_exact_eval = 0usize;
    let mut sum_exact_pruned = 0usize;

    let st_start = Instant::now();
    for (qi, &(qv, tenant)) in batch_inputs.iter().enumerate() {
        let t0 = Instant::now();
        let (hits, stats) = idx
            .search_with_stats_rerank(qv, top_k, nprobe, rerank_k, tenant)
            .expect("search_with_stats_rerank failed");
        st_lat_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let gt_set: HashSet<u32> = ground_truth[qi].iter().copied().collect();
        total_recall_denom += gt_set.len();
        for h in &hits {
            let vid = decode_vec_id(h.trace_id);
            if gt_set.contains(&(vid as u32)) {
                total_recall_hits += 1;
            }
            if filtered && vec_tenants[vid] != query_tenants[qi] {
                cross_tenant_leaks += 1;
            }
        }
        sum_clusters += stats.clusters_probed;
        sum_scanned += stats.candidates_scanned;
        sum_filtered += stats.tenant_filtered_out;
        sum_rerank += stats.rerank_candidates;
        sum_bytes += stats.bytes_fetched;
        sum_cache_hits += stats.cache_hits;
        sum_stage0_us += stats.stage0_us;
        sum_stage1_us += stats.stage1_us;
        sum_stage15_us += stats.stage15_sq8_us;
        sum_stage2_us += stats.stage2_tv01_us;
        sum_sq8_clusters += stats.sq8_clusters_fetched;
        sum_exact_clusters += stats.exact_clusters_fetched;
        sum_exact_eval += stats.exact_candidates_evaluated;
        sum_exact_pruned += stats.exact_candidates_pruned;
    }
    let st_secs = st_start.elapsed().as_secs_f64();
    let st_qps = qn as f64 / st_secs.max(1e-9);
    let (st_p50_ms, st_p95_ms) = percentiles_ms(&mut st_lat_ms);
    let recall_at_k = if total_recall_denom > 0 {
        total_recall_hits as f64 / total_recall_denom as f64
    } else {
        1.0
    };

    // 2. Multi-thread batch QPS measurement (run multiple passes if fast for stable throughput!).
    let mut mt_queries_done = 0usize;
    let mt_start = Instant::now();
    loop {
        let batch_out = idx
            .search_batch_with_stats_threads(&batch_inputs, top_k, nprobe, rerank_k, threads)
            .expect("search_batch_with_stats_threads failed");
        if filtered {
            for (qi, (hits, _)) in batch_out.iter().enumerate() {
                for h in hits {
                    let vid = decode_vec_id(h.trace_id);
                    if vec_tenants[vid] != query_tenants[qi] {
                        cross_tenant_leaks += 1;
                    }
                }
            }
        }
        mt_queries_done += qn;
        if mt_start.elapsed().as_secs_f64() >= 0.35 || mt_queries_done >= qn * 8 {
            break;
        }
    }
    let mt_secs = mt_start.elapsed().as_secs_f64();
    let mt_qps = mt_queries_done as f64 / mt_secs.max(1e-9);

    ProbeModeResult {
        nprobe,
        recall_at_k,
        st_p50_ms,
        st_p95_ms,
        st_qps,
        mt_qps,
        cross_tenant_leaks,
        avg_clusters_probed: sum_clusters as f64 / qn as f64,
        avg_candidates_scanned: sum_scanned as f64 / qn as f64,
        avg_tenant_filtered_out: sum_filtered as f64 / qn as f64,
        avg_rerank_candidates: sum_rerank as f64 / qn as f64,
        avg_bytes_fetched: sum_bytes as f64 / qn as f64,
        avg_cache_hits: sum_cache_hits as f64 / qn as f64,
        avg_stage0_ms: (sum_stage0_us / qn as f64) / 1000.0,
        avg_stage1_ms: (sum_stage1_us / qn as f64) / 1000.0,
        avg_stage15_sq8_ms: (sum_stage15_us / qn as f64) / 1000.0,
        avg_stage2_tv01_ms: (sum_stage2_us / qn as f64) / 1000.0,
        avg_sq8_clusters: sum_sq8_clusters as f64 / qn as f64,
        avg_exact_clusters: sum_exact_clusters as f64 / qn as f64,
        avg_exact_evaluated: sum_exact_eval as f64 / qn as f64,
        avg_exact_pruned: sum_exact_pruned as f64 / qn as f64,
    }
}

fn probe_result_to_json(r: &ProbeModeResult) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("nprobe".into(), JsonValue::Int(r.nprobe as i64));
    m.insert("recall_at_k".into(), JsonValue::Float(r.recall_at_k));
    m.insert("single_thread_p50_ms".into(), JsonValue::Float(r.st_p50_ms));
    m.insert("single_thread_p95_ms".into(), JsonValue::Float(r.st_p95_ms));
    m.insert("single_thread_qps".into(), JsonValue::Float(r.st_qps));
    m.insert("multi_thread_qps".into(), JsonValue::Float(r.mt_qps));
    m.insert(
        "cross_tenant_leaks".into(),
        JsonValue::Int(r.cross_tenant_leaks as i64),
    );
    m.insert(
        "avg_clusters_probed".into(),
        JsonValue::Float(r.avg_clusters_probed),
    );
    m.insert(
        "avg_candidates_scanned".into(),
        JsonValue::Float(r.avg_candidates_scanned),
    );
    m.insert(
        "avg_tenant_filtered_out".into(),
        JsonValue::Float(r.avg_tenant_filtered_out),
    );
    m.insert(
        "avg_rerank_candidates".into(),
        JsonValue::Float(r.avg_rerank_candidates),
    );
    m.insert(
        "avg_bytes_fetched".into(),
        JsonValue::Float(r.avg_bytes_fetched),
    );
    m.insert("avg_cache_hits".into(), JsonValue::Float(r.avg_cache_hits));
    m.insert("stage0_ms".into(), JsonValue::Float(r.avg_stage0_ms));
    m.insert("stage1_ms".into(), JsonValue::Float(r.avg_stage1_ms));
    m.insert(
        "stage15_sq8_ms".into(),
        JsonValue::Float(r.avg_stage15_sq8_ms),
    );
    m.insert(
        "stage2_tv01_ms".into(),
        JsonValue::Float(r.avg_stage2_tv01_ms),
    );
    m.insert(
        "avg_sq8_clusters".into(),
        JsonValue::Float(r.avg_sq8_clusters),
    );
    m.insert(
        "avg_exact_clusters".into(),
        JsonValue::Float(r.avg_exact_clusters),
    );
    m.insert(
        "avg_exact_candidates_evaluated".into(),
        JsonValue::Float(r.avg_exact_evaluated),
    );
    m.insert(
        "avg_exact_candidates_pruned".into(),
        JsonValue::Float(r.avg_exact_pruned),
    );
    JsonValue::Object(m)
}

fn main() {
    let cfg = parse_args();
    let simd_isa = active_hw_simd_isa();

    println!("==================================================================================");
    println!("TrajectDB .tivf Multi-Tenant ANN Vector Benchmark");
    println!("==================================================================================");
    println!(
        "Config: vectors={} | dim={} | nlist={} | tenants={} | queries={} | top_k={} | threads={} | simd={} | rabitq_bits={} | exact_rerank={} | cache={} MiB",
        cfg.vectors,
        cfg.dim,
        cfg.nlist,
        cfg.tenants,
        cfg.queries,
        cfg.top_k,
        cfg.threads,
        simd_isa,
        cfg.rabitq_bits.bits(),
        cfg.store_exact_f32,
        cfg.cache_mb
    );

    let tenant_names: Vec<String> = (0..cfg.tenants)
        .map(|t| format!("tenant_{t:04}"))
        .collect();

    let gen_t0 = Instant::now();
    let centers = generate_cluster_centers(cfg.dim, cfg.seed);
    let (items, vec_tenants) = generate_dataset_parallel(&cfg, &centers, &tenant_names);
    let (queries, query_tenants) = generate_queries(&cfg, &centers);
    let gen_secs = gen_t0.elapsed().as_secs_f64();
    println!(
        "Generated {} unit-normalized {}d vectors ({} clusters, {} tenants) + {} queries in {:.2}s",
        cfg.vectors, cfg.dim, NUM_SEMANTIC_CLUSTERS, cfg.tenants, cfg.queries, gen_secs
    );

    // Compute exact brute-force ground truth (unfiltered & per-tenant filtered) + exact SIMD baseline.
    let gt_t0 = Instant::now();
    let bf = compute_exact_ground_truth_and_baseline(
        &items,
        &vec_tenants,
        &queries,
        &query_tenants,
        cfg.top_k,
        cfg.threads,
    );
    println!(
        "Exact SIMD brute-force ground truth computed in {:.2}s (1T P50={:.2} ms, P95={:.2} ms, 1T QPS={:.1}, {}T QPS={:.1})",
        gt_t0.elapsed().as_secs_f64(),
        bf.st_p50_ms,
        bf.st_p95_ms,
        bf.st_qps,
        cfg.threads,
        bf.mt_qps
    );

    if let Some(ref export_dir) = cfg.export_dir {
        export_dataset_files(
            export_dir,
            &cfg,
            &items,
            &vec_tenants,
            &queries,
            &query_tenants,
            &bf,
        )
        .expect("failed to export dataset files");
        println!("Exported binary dataset & ground truth to {}", export_dir.display());
    }

    // Build `.tivf` index on disk.
    let work_dir = std::env::temp_dir().join(format!(
        "trajectdb_bench_ann_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&work_dir).expect("failed to create temp benchmark dir");
    let tivf_path = work_dir.join("bench.tivf");

    let build_cfg = IvfBuildConfig {
        dim: cfg.dim,
        metric: DistanceMetric::Cosine,
        nlist: cfg.nlist,
        kmeans_iters: cfg.kmeans_iters,
        store_exact_f32: cfg.store_exact_f32,
        seed: cfg.seed,
        rabitq_bits: cfg.rabitq_bits,
        ..IvfBuildConfig::default()
    };
    let build_t0 = Instant::now();
    let idx = IvfVectorIndex::build_and_save(&items, &build_cfg, &tivf_path)
        .expect("IvfVectorIndex::build_and_save failed");
    let build_secs = build_t0.elapsed().as_secs_f64();
    let build_vps = cfg.vectors as f64 / build_secs.max(1e-9);

    // Drop the raw in-memory corpus vectors before running `.tivf` query benchmarks so only `.tivf`
    // resident state (centroids + directory + bounded block cache) stays in memory.
    drop(items);

    idx.set_cache_capacity_bytes(cfg.cache_mb * 1024 * 1024);
    let summary = idx.summary();
    let raw_mib = summary.raw_f32_bytes as f64 / (1024.0 * 1024.0);
    let disk_mib = summary.file_bytes as f64 / (1024.0 * 1024.0);
    let rabitq_mib = summary.rabitq_bytes_on_disk as f64 / (1024.0 * 1024.0);
    let ram_mib = summary.ram_bytes as f64 / (1024.0 * 1024.0);
    let disk_compression_ratio = summary.raw_f32_bytes as f64 / summary.file_bytes.max(1) as f64;
    let rabitq_compression_ratio =
        summary.raw_f32_bytes as f64 / summary.rabitq_bytes_on_disk.max(1) as f64;
    let ram_reduction_ratio = summary.raw_f32_bytes as f64 / summary.ram_bytes.max(1) as f64;

    println!();
    println!("Build & Footprint Summary:");
    println!(
        "  Build Time:          {:.2} s ({:.0} vectors/sec)",
        build_secs, build_vps
    );
    println!("  Raw f32 Vectors:     {:.2} MiB", raw_mib);
    println!(
        "  .tivf Disk File:     {:.2} MiB ({:.2}x ratio vs raw f32; Stage-1 RaBitQ = {:.2} MiB, {:.1}x compression)",
        disk_mib, disk_compression_ratio, rabitq_mib, rabitq_compression_ratio
    );
    println!(
        "  Index Resident RAM:  {:.3} MiB ({:.1}x RAM reduction vs raw f32)",
        ram_mib, ram_reduction_ratio
    );

    let mut unfiltered_results = Vec::with_capacity(cfg.nprobes.len());
    let mut filtered_results = Vec::with_capacity(cfg.nprobes.len());

    println!();
    println!(
        "{:<30} {:>10} {:>10} {:>10} {:>10} {:>11} {:>8}",
        "Mode", "Recall@K", "1T P50 ms", "1T P95 ms", "1T QPS", "MT QPS", "Leaks"
    );
    println!("{}", "-".repeat(95));
    println!(
        "{:<30} {:>10.4} {:>10.3} {:>10.3} {:>10.1} {:>11.1} {:>8}",
        "Exact Brute-Force (SIMD)",
        1.0,
        bf.st_p50_ms,
        bf.st_p95_ms,
        bf.st_qps,
        bf.mt_qps,
        0
    );

    for &np in &cfg.nprobes {
        let eff_np = np.min(summary.nlist);
        let u_res = eval_probe_mode(
            &idx,
            &queries,
            &query_tenants,
            &tenant_names,
            &vec_tenants,
            &bf.gt_unfiltered,
            cfg.top_k,
            eff_np,
            cfg.rerank_k,
            cfg.threads,
            false,
        );
        println!(
            "{:<30} {:>10.4} {:>10.3} {:>10.3} {:>10.1} {:>11.1} {:>8}",
            format!(".tivf Unfiltered (np={eff_np})"),
            u_res.recall_at_k,
            u_res.st_p50_ms,
            u_res.st_p95_ms,
            u_res.st_qps,
            u_res.mt_qps,
            u_res.cross_tenant_leaks
        );
        let u_prune_pct = if u_res.avg_exact_evaluated + u_res.avg_exact_pruned > 0.0 {
            100.0 * u_res.avg_exact_pruned / (u_res.avg_exact_evaluated + u_res.avg_exact_pruned)
        } else {
            0.0
        };
        println!(
            "  stages: s0={:.3}ms s1_rq={:.3}ms s1.5_sq8={:.3}ms ({:.1}c) s2_tv01={:.3}ms ({:.1}c, {:.1}% pruned, {:.1}KB/q)",
            u_res.avg_stage0_ms,
            u_res.avg_stage1_ms,
            u_res.avg_stage15_sq8_ms,
            u_res.avg_sq8_clusters,
            u_res.avg_stage2_tv01_ms,
            u_res.avg_exact_clusters,
            u_prune_pct,
            u_res.avg_bytes_fetched / 1024.0
        );
        unfiltered_results.push(u_res);

        let f_res = eval_probe_mode(
            &idx,
            &queries,
            &query_tenants,
            &tenant_names,
            &vec_tenants,
            &bf.gt_filtered,
            cfg.top_k,
            eff_np,
            cfg.rerank_k,
            cfg.threads,
            true,
        );
        println!(
            "{:<30} {:>10.4} {:>10.3} {:>10.3} {:>10.1} {:>11.1} {:>8}",
            format!(".tivf ACORN Tenant (np={eff_np})"),
            f_res.recall_at_k,
            f_res.st_p50_ms,
            f_res.st_p95_ms,
            f_res.st_qps,
            f_res.mt_qps,
            f_res.cross_tenant_leaks
        );
        let f_prune_pct = if f_res.avg_exact_evaluated + f_res.avg_exact_pruned > 0.0 {
            100.0 * f_res.avg_exact_pruned / (f_res.avg_exact_evaluated + f_res.avg_exact_pruned)
        } else {
            0.0
        };
        println!(
            "  stages: s0={:.3}ms s1_rq={:.3}ms s1.5_sq8={:.3}ms ({:.1}c) s2_tv01={:.3}ms ({:.1}c, {:.1}% pruned, {:.1}KB/q)",
            f_res.avg_stage0_ms,
            f_res.avg_stage1_ms,
            f_res.avg_stage15_sq8_ms,
            f_res.avg_sq8_clusters,
            f_res.avg_stage2_tv01_ms,
            f_res.avg_exact_clusters,
            f_prune_pct,
            f_res.avg_bytes_fetched / 1024.0
        );
        assert_eq!(
            f_res.cross_tenant_leaks, 0,
            "ACORN tenant isolation invariant violated: leaks={}",
            f_res.cross_tenant_leaks
        );
        filtered_results.push(f_res);
    }

    let working_cache_bytes = idx.cache_bytes_used();
    let working_ram_bytes = summary.ram_bytes + working_cache_bytes;
    let working_ram_mib = working_ram_bytes as f64 / (1024.0 * 1024.0);
    let working_ram_reduction = summary.raw_f32_bytes as f64 / working_ram_bytes.max(1) as f64;
    println!();
    println!(
        "Working-Set RAM (index + active block cache): {:.2} MiB ({:.2}x reduction vs raw f32)",
        working_ram_mib, working_ram_reduction
    );

    if let Some(ref out_json) = cfg.out_json {
        let mut root = BTreeMap::new();

        let mut cfg_obj = BTreeMap::new();
        cfg_obj.insert("vectors".into(), JsonValue::Int(cfg.vectors as i64));
        cfg_obj.insert("dim".into(), JsonValue::Int(cfg.dim as i64));
        cfg_obj.insert("nlist".into(), JsonValue::Int(summary.nlist as i64));
        cfg_obj.insert("tenants".into(), JsonValue::Int(cfg.tenants as i64));
        cfg_obj.insert("queries".into(), JsonValue::Int(cfg.queries as i64));
        cfg_obj.insert("top_k".into(), JsonValue::Int(cfg.top_k as i64));
        cfg_obj.insert("threads".into(), JsonValue::Int(cfg.threads as i64));
        cfg_obj.insert("simd_isa".into(), JsonValue::String(simd_isa.to_string()));
        cfg_obj.insert(
            "store_exact_f32".into(),
            JsonValue::Bool(cfg.store_exact_f32),
        );
        cfg_obj.insert(
            "rabitq_bits".into(),
            JsonValue::Int(cfg.rabitq_bits.bits() as i64),
        );
        cfg_obj.insert("cache_mb".into(), JsonValue::Int(cfg.cache_mb as i64));
        cfg_obj.insert("seed".into(), JsonValue::Int(cfg.seed as i64));
        cfg_obj.insert(
            "nprobes".into(),
            JsonValue::Array(
                cfg.nprobes
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        root.insert("config".into(), JsonValue::Object(cfg_obj));

        let mut build_obj = BTreeMap::new();
        build_obj.insert("build_secs".into(), JsonValue::Float(build_secs));
        build_obj.insert("build_vectors_per_sec".into(), JsonValue::Float(build_vps));
        root.insert("build".into(), JsonValue::Object(build_obj));

        let mut fp_obj = BTreeMap::new();
        fp_obj.insert(
            "raw_f32_bytes".into(),
            JsonValue::Int(summary.raw_f32_bytes as i64),
        );
        fp_obj.insert(
            "tivf_file_bytes".into(),
            JsonValue::Int(summary.file_bytes as i64),
        );
        fp_obj.insert(
            "rabitq_bytes_on_disk".into(),
            JsonValue::Int(summary.rabitq_bytes_on_disk as i64),
        );
        fp_obj.insert(
            "index_ram_bytes".into(),
            JsonValue::Int(summary.ram_bytes as i64),
        );
        fp_obj.insert(
            "cache_bytes_used".into(),
            JsonValue::Int(working_cache_bytes as i64),
        );
        fp_obj.insert(
            "working_ram_bytes".into(),
            JsonValue::Int(working_ram_bytes as i64),
        );
        fp_obj.insert(
            "disk_compression_ratio".into(),
            JsonValue::Float(disk_compression_ratio),
        );
        fp_obj.insert(
            "rabitq_compression_ratio".into(),
            JsonValue::Float(rabitq_compression_ratio),
        );
        fp_obj.insert(
            "ram_reduction_ratio".into(),
            JsonValue::Float(ram_reduction_ratio),
        );
        fp_obj.insert(
            "working_ram_reduction_ratio".into(),
            JsonValue::Float(working_ram_reduction),
        );
        root.insert("footprint".into(), JsonValue::Object(fp_obj));

        let mut bf_obj = BTreeMap::new();
        bf_obj.insert("single_thread_p50_ms".into(), JsonValue::Float(bf.st_p50_ms));
        bf_obj.insert("single_thread_p95_ms".into(), JsonValue::Float(bf.st_p95_ms));
        bf_obj.insert("single_thread_qps".into(), JsonValue::Float(bf.st_qps));
        bf_obj.insert("multi_thread_qps".into(), JsonValue::Float(bf.mt_qps));
        bf_obj.insert(
            "single_thread_queries_timed".into(),
            JsonValue::Int(bf.st_queries_timed as i64),
        );
        bf_obj.insert(
            "ram_bytes".into(),
            JsonValue::Int(summary.raw_f32_bytes as i64),
        );
        root.insert("bruteforce_baseline".into(), JsonValue::Object(bf_obj));

        root.insert(
            "unfiltered".into(),
            JsonValue::Array(unfiltered_results.iter().map(probe_result_to_json).collect()),
        );
        root.insert(
            "acorn_tenant_filtered".into(),
            JsonValue::Array(filtered_results.iter().map(probe_result_to_json).collect()),
        );

        if let Some(parent) = out_json.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).expect("failed to create out-json parent dir");
        }
        fs::write(out_json, JsonValue::Object(root).to_pretty_string())
            .expect("failed to write out-json");
        println!("Wrote structured JSON report to {}", out_json.display());
    }

    let _ = fs::remove_dir_all(&work_dir);
}
