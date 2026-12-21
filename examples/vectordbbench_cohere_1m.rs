//! Native VectorDBBench (`Cohere 1M 768d` + Filtered ACORN + Pure SQL Hybrid Vector+BM25)
//! Benchmark Runner for TrajectDB (`TIV2` RaBitQ++ `Bits4`/`Bits2` + Block-256 Orthogonal FWHT).
//!
//! Zero new external crates — built strictly on `std`, workspace `parquet` + `arrow-array`, and
//! `trajectdb`.
//!
//! Capabilities:
//! 1. **Official VectorDBBench Cohere 1M 768d Parquet Loader (`--dataset-dir <dir>`)**:
//!    - Loads `train.parquet` (or multi-shard `train*.parquet` / `shuffle_train*.parquet`),
//!      `test.parquet`, and `neighbors.parquet` handling `FixedSizeList<Float32/Float64>`,
//!      `List<Float32/Float64>`, `LargeList<Float32/Float64>`, and `id`/`emb`/`neighbors_id`.
//!    - OR generates deterministic synthetic `N × dim` clustered embeddings (`--synthetic-n 50000
//!      --dim 768`) with parallel exact SIMD brute-force Top-100 ground truth for fast smoke tests.
//! 2. **Multi-Mode `TIV2` Sweep**:
//!    - Sweeps `Bits4` (`store_exact_f32=true` and `false`) and `Bits2` across configurable
//!      `--nlist`, `--nprobe`, `--rerank-k`, `--cache-mb`, and concurrency `--threads 1,4,8,16,32`.
//!    - Reports Load/Build time, Index Footprint (MiB), Compression Ratio vs Raw f32, Peak RSS,
//!      exact Recall@10 & Recall@100, Serial P50/P95/P99 latency (ms), and Multi-Client QPS.
//! 3. **Filtered ACORN Vector (`1%`, `10%`, `99%` selectivity)**:
//!    - Uses 1-cycle `IdPrefilter::DenseBitmap(&[u64])` + `search_batch_with_prefilter_threads`
//!      reporting Recall@10, serial P50/P95/P99 latency, batch QPS, and bitmap misses across both passes.
//! 4. **End-to-End SQL Vector + Filtered Hybrid SQL (`WHERE ... ORDER BY RRF(BM25_SCORE(...), COSINE_DISTANCE(...)) LIMIT 10`)**:
//!    - Ingests a TrajectDB table with `.tseg` + `.bm25` + `.tivf`, strictly disables the SQL
//!      query cache (`enable_query_cache = false`, `query_cache_capacity = 0`), verifies
//!      `query_cache_hits == 0`, and reports P50/P95/P99 ms across Pure SQL Vector, Filtered SQL
//!      Vector, and Filtered Hybrid RRF SQL!

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use arrow_array::{
    Array, FixedSizeListArray, Float32Array, Float64Array, Int32Array, Int64Array, LargeListArray,
    ListArray, UInt32Array, UInt64Array,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::simd_arch::active_hw_simd_isa;
use trajectdb::codec::simd_hal::active_simd_hal_isa;
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::ivf_vector::{
    simd_dot_f32, simd_l2_sq_f32, IdPrefilter, IvfBuildConfig, IvfQuantBits, IvfVectorIndex,
    IvfVectorItem,
};
use trajectdb::storage::vector::{l2_normalize, DistanceMetric};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, TrajectDb};

const DEFAULT_SEED: u64 = 0xC04E_2E10_2026_0768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SweepMode {
    label: &'static str,
    bits: IvfQuantBits,
    store_exact_f32: bool,
}

const MODE_B4_EXACT: SweepMode = SweepMode {
    label: "tiv2_b4_exact",
    bits: IvfQuantBits::Bits4,
    store_exact_f32: true,
};
const MODE_B4_ZERO: SweepMode = SweepMode {
    label: "tiv2_b4_zero",
    bits: IvfQuantBits::Bits4,
    store_exact_f32: false,
};
const MODE_B2_ZERO: SweepMode = SweepMode {
    label: "tiv2_b2_zero",
    bits: IvfQuantBits::Bits2,
    store_exact_f32: false,
};
const MODE_B2_EXACT: SweepMode = SweepMode {
    label: "tiv2_b2_exact",
    bits: IvfQuantBits::Bits2,
    store_exact_f32: true,
};

#[derive(Debug, Clone)]
struct CliConfig {
    dataset_dir: Option<PathBuf>,
    train_parquet: Option<PathBuf>,
    test_parquet: Option<PathBuf>,
    neighbors_parquet: Option<PathBuf>,
    synthetic_n: usize,
    dim: usize,
    max_train: Option<usize>,
    max_queries: usize,
    metric: DistanceMetric,
    nlist: usize,
    nprobes: Vec<usize>,
    rerank_k: usize,
    kmeans_iters: usize,
    cache_mb: usize,
    threads: Vec<usize>,
    modes: Vec<SweepMode>,
    acorn_queries: usize,
    acorn_nprobe: usize,
    sql_rows: Option<usize>,
    sql_queries: usize,
    skip_sql: bool,
    work_dir: Option<PathBuf>,
    out_json: Option<PathBuf>,
    seed: u64,
}

fn parse_csv_usize(s: &str) -> Vec<usize> {
    s.split(',')
        .filter_map(|p| p.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .collect()
}

fn parse_modes(s: &str) -> Vec<SweepMode> {
    let mut out = Vec::new();
    for tok in s.split(',') {
        match tok.trim().to_ascii_lowercase().as_str() {
            "b4_exact" | "tiv2_b4_exact" | "bits4_exact" => out.push(MODE_B4_EXACT),
            "b4_zero" | "tiv2_b4_zero" | "bits4_zero" | "b4" => out.push(MODE_B4_ZERO),
            "b2_zero" | "tiv2_b2_zero" | "bits2_zero" | "b2" => out.push(MODE_B2_ZERO),
            "b2_exact" | "tiv2_b2_exact" | "bits2_exact" => out.push(MODE_B2_EXACT),
            _ => {}
        }
    }
    out
}

fn print_usage() {
    eprintln!(
        "Usage: vectordbbench_cohere_1m [options]\n\n\
         Dataset:\n\
           --dataset-dir <path>         Directory containing train*.parquet, test.parquet, neighbors.parquet\n\
           --train-parquet <path>       Explicit train Parquet file path\n\
           --test-parquet <path>        Explicit test Parquet file path\n\
           --neighbors-parquet <path>   Explicit ground-truth neighbors Parquet file path\n\
           --synthetic-n <N>            Generate deterministic synthetic N x dim corpus (default: 100000)\n\
           --dim <D>                    Synthetic embedding dimension (default: 768)\n\
           --max-train <N>              Optional cap on loaded train vectors\n\
           --queries <Q>                Number of test queries (default: 500 synthetic / all Parquet)\n\
           --metric <cosine|l2|dot>     Distance metric (default: cosine)\n\n\
         Index & Sweep:\n\
           --nlist <L>                  IVF clusters (0 = auto sqrt(N) power-of-2; default: 0)\n\
           --nprobe <csv>               Comma-separated nprobe values (default: 16,32,48,64,96)\n\
           --rerank-k <K>               Stage-2 exact rerank candidates (0 = auto; default: 0)\n\
           --kmeans-iters <I>           K-Means Lloyd iterations (default: 10)\n\
           --cache-mb <MB>              TIV2 block cache budget in MiB (default: 1024)\n\
           --threads <csv>              Concurrency sweep threads (default: 1,4,8,16,32)\n\
           --modes <csv>                Modes: b4_exact,b4_zero,b2_zero,b2_exact (default: b4_exact,b4_zero,b2_zero)\n\n\
         Filtered ACORN & Hybrid SQL:\n\
           --acorn-queries <Q>          Queries for 1%/10%/99% ACORN bitmap eval (default: 100)\n\
           --acorn-nprobe <P>           Base nprobe for ACORN filtered eval (default: 32)\n\
           --sql-rows <N>               Rows for SQL Vector + Hybrid RRF table (default: min(100000, N))\n\
           --sql-queries <Q>            Queries per SQL workload (default: 40)\n\
           --skip-sql                   Skip end-to-end SQL Vector + Hybrid RRF section\n\n\
         Output:\n\
           --work-dir <path>            Working directory for .tivf and SQL DB (temp dir if omitted)\n\
           --out-json <path>            Write full benchmark JSON report to file\n\
           --seed <u64>                 Deterministic RNG seed"
    );
}

fn parse_args() -> CliConfig {
    let mut cfg = CliConfig {
        dataset_dir: None,
        train_parquet: None,
        test_parquet: None,
        neighbors_parquet: None,
        synthetic_n: 100_000,
        dim: 768,
        max_train: None,
        max_queries: 500,
        metric: DistanceMetric::Cosine,
        nlist: 0,
        nprobes: vec![16, 32, 48, 64, 96],
        rerank_k: 0,
        kmeans_iters: 10,
        cache_mb: 1024,
        threads: vec![1, 4, 8, 16, 32],
        modes: vec![MODE_B4_EXACT, MODE_B4_ZERO, MODE_B2_ZERO],
        acorn_queries: 100,
        acorn_nprobe: 32,
        sql_rows: None,
        sql_queries: 40,
        skip_sql: false,
        work_dir: None,
        out_json: None,
        seed: DEFAULT_SEED,
    };

    let mut explicit_queries = false;
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            "--dataset-dir" if i + 1 < args.len() => {
                i += 1;
                cfg.dataset_dir = Some(PathBuf::from(&args[i]));
            }
            "--train-parquet" if i + 1 < args.len() => {
                i += 1;
                cfg.train_parquet = Some(PathBuf::from(&args[i]));
            }
            "--test-parquet" if i + 1 < args.len() => {
                i += 1;
                cfg.test_parquet = Some(PathBuf::from(&args[i]));
            }
            "--neighbors-parquet" if i + 1 < args.len() => {
                i += 1;
                cfg.neighbors_parquet = Some(PathBuf::from(&args[i]));
            }
            "--synthetic-n" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.synthetic_n = v.max(128);
                }
            }
            "--dim" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.dim = v.clamp(8, 8192);
                }
            }
            "--max-train" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.max_train = Some(v.max(128));
                }
            }
            "--queries" | "--max-queries" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.max_queries = v.max(1);
                    explicit_queries = true;
                }
            }
            "--metric" if i + 1 < args.len() => {
                i += 1;
                cfg.metric = match args[i].trim().to_ascii_lowercase().as_str() {
                    "l2" | "euclidean" => DistanceMetric::L2,
                    "dot" | "ip" | "inner_product" => DistanceMetric::Dot,
                    _ => DistanceMetric::Cosine,
                };
            }
            "--nlist" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.nlist = v;
                }
            }
            "--nprobe" | "--nprobes" if i + 1 < args.len() => {
                i += 1;
                let parsed = parse_csv_usize(&args[i]);
                if !parsed.is_empty() {
                    cfg.nprobes = parsed;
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
                    cfg.cache_mb = v;
                }
            }
            "--threads" if i + 1 < args.len() => {
                i += 1;
                let parsed = parse_csv_usize(&args[i]);
                if !parsed.is_empty() {
                    cfg.threads = parsed;
                }
            }
            "--modes" if i + 1 < args.len() => {
                i += 1;
                let parsed = parse_modes(&args[i]);
                if !parsed.is_empty() {
                    cfg.modes = parsed;
                }
            }
            "--acorn-queries" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.acorn_queries = v.max(1);
                }
            }
            "--acorn-nprobe" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.acorn_nprobe = v.max(1);
                }
            }
            "--sql-rows" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.sql_rows = Some(v.max(100));
                }
            }
            "--sql-queries" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    cfg.sql_queries = v.max(1);
                }
            }
            "--skip-sql" => {
                cfg.skip_sql = true;
            }
            "--work-dir" if i + 1 < args.len() => {
                i += 1;
                cfg.work_dir = Some(PathBuf::from(&args[i]));
            }
            "--out-json" if i + 1 < args.len() => {
                i += 1;
                cfg.out_json = Some(PathBuf::from(&args[i]));
            }
            "--seed" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<u64>() {
                    cfg.seed = v;
                }
            }
            other => {
                eprintln!("Unknown or incomplete argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if (cfg.dataset_dir.is_some() || cfg.train_parquet.is_some()) && !explicit_queries {
        // Use all queries from official test.parquet by default (Cohere 1M has 1,000 queries).
        cfg.max_queries = 10_000;
    }
    cfg
}

fn sample_rss_mib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:").or_else(|| line.strip_prefix("VmRSS:"))
                    && let Some(kib) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                {
                    return kib as f64 / 1024.0;
                }
            }
        }
    }
    let pid = std::process::id().to_string();
    let kib = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    kib as f64 / 1024.0
}

#[inline]
fn doc_id_to_ids(doc_id: u64) -> (TraceId, SpanId) {
    let mut tid = [0u8; 16];
    // Encode compact `doc_id` in `trace_id[0..8]` LE for 1-cycle `IdPrefilter::DenseBitmap`!
    tid[0..8].copy_from_slice(&doc_id.to_le_bytes());
    tid[8..16].copy_from_slice(&0x5644_4242_0000_0001u64.to_le_bytes());
    let sid = SpanId(doc_id.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    (TraceId(tid), sid)
}

#[inline]
fn trace_id_to_doc_id(tid: TraceId) -> u64 {
    u64::from_le_bytes(tid.0[0..8].try_into().unwrap())
}

fn auto_nlist(n: usize) -> usize {
    if n <= 64 {
        return n.max(1);
    }
    let exp = (n as f64).sqrt().log2().round().clamp(5.0, 12.0) as u32;
    (1usize << exp).min(n)
}

fn next_gaussian(rng: &mut Rng64) -> f32 {
    let u1 = rng.next_f64().clamp(1e-12, 1.0 - 1e-12);
    let u2 = rng.next_f64();
    let r = (-2.0 * u1.ln()).sqrt();
    let theta = 2.0 * std::f64::consts::PI * u2;
    (r * theta.cos()) as f32
}

#[inline]
fn exact_dist(a: &[f32], b: &[f32], metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Cosine => 1.0 - simd_dot_f32(a, b).clamp(-1.0, 1.0),
        DistanceMetric::Dot => -simd_dot_f32(a, b),
        DistanceMetric::L2 => simd_l2_sq_f32(a, b).max(0.0).sqrt(),
    }
}

fn percentile_ms(sorted_ms: &[f64], p: f64) -> f64 {
    if sorted_ms.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ms.len() - 1) as f64) * p).round() as usize;
    sorted_ms[idx.min(sorted_ms.len() - 1)]
}

struct Dataset {
    source_name: String,
    dim: usize,
    items: Vec<IvfVectorItem>,
    queries: Vec<Vec<f32>>,
    /// Ground-truth `doc_id`s per query, sorted nearest-first (length up to 100).
    neighbors: Vec<Vec<u64>>,
}

// =============================================================================
// Parquet Loader (Official VectorDBBench Cohere 1M 768d)
// =============================================================================

fn extract_u64_id_col(arr: &dyn Array, row: usize) -> Option<u64> {
    if arr.is_null(row) {
        return None;
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int64Array>() {
        return u64::try_from(a.value(row)).ok();
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int32Array>() {
        return u64::try_from(a.value(row)).ok();
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt64Array>() {
        return Some(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt32Array>() {
        return Some(a.value(row) as u64);
    }
    None
}

fn extract_f32_slice_from_values(values: &dyn Array, start: usize, len: usize) -> Result<Vec<f32>> {
    if let Some(f32_arr) = values.as_any().downcast_ref::<Float32Array>() {
        let slice = &f32_arr.values()[start..start + len];
        return Ok(slice.to_vec());
    }
    if let Some(f64_arr) = values.as_any().downcast_ref::<Float64Array>() {
        let slice = &f64_arr.values()[start..start + len];
        return Ok(slice.iter().map(|&v| v as f32).collect());
    }
    Err(DbError::Codec(format!(
        "unsupported vector element Arrow type {:?} (expected Float32 or Float64)",
        values.data_type()
    )))
}

fn extract_u64_slice_from_values(values: &dyn Array, start: usize, len: usize) -> Result<Vec<u64>> {
    if let Some(a) = values.as_any().downcast_ref::<Int64Array>() {
        return Ok(a.values()[start..start + len]
            .iter()
            .filter_map(|&v| u64::try_from(v).ok())
            .collect());
    }
    if let Some(a) = values.as_any().downcast_ref::<Int32Array>() {
        return Ok(a.values()[start..start + len]
            .iter()
            .filter_map(|&v| u64::try_from(v).ok())
            .collect());
    }
    if let Some(a) = values.as_any().downcast_ref::<UInt64Array>() {
        return Ok(a.values()[start..start + len].to_vec());
    }
    if let Some(a) = values.as_any().downcast_ref::<UInt32Array>() {
        return Ok(a.values()[start..start + len]
            .iter()
            .map(|&v| v as u64)
            .collect());
    }
    Err(DbError::Codec(format!(
        "unsupported neighbor ID Arrow type {:?} (expected Int32/Int64/UInt32/UInt64)",
        values.data_type()
    )))
}

fn read_vector_column_batch(col: &dyn Array, row_limit: usize) -> Result<Vec<Vec<f32>>> {
    let n = col.len().min(row_limit);
    let mut out = Vec::with_capacity(n);
    if let Some(fsl) = col.as_any().downcast_ref::<FixedSizeListArray>() {
        let dim = fsl.value_length() as usize;
        let vals = fsl.values();
        for row in 0..n {
            out.push(extract_f32_slice_from_values(vals.as_ref(), row * dim, dim)?);
        }
        return Ok(out);
    }
    if let Some(list) = col.as_any().downcast_ref::<ListArray>() {
        let offsets = list.value_offsets();
        let vals = list.values();
        for row in 0..n {
            let s = offsets[row] as usize;
            let e = offsets[row + 1] as usize;
            out.push(extract_f32_slice_from_values(vals.as_ref(), s, e - s)?);
        }
        return Ok(out);
    }
    if let Some(list) = col.as_any().downcast_ref::<LargeListArray>() {
        let offsets = list.value_offsets();
        let vals = list.values();
        for row in 0..n {
            let s = offsets[row] as usize;
            let e = offsets[row + 1] as usize;
            out.push(extract_f32_slice_from_values(vals.as_ref(), s, e - s)?);
        }
        return Ok(out);
    }
    Err(DbError::Codec(format!(
        "unsupported embedding column Arrow type {:?} (expected FixedSizeList / List / LargeList)",
        col.data_type()
    )))
}

fn read_neighbors_column_batch(col: &dyn Array, row_limit: usize) -> Result<Vec<Vec<u64>>> {
    let n = col.len().min(row_limit);
    let mut out = Vec::with_capacity(n);
    if let Some(fsl) = col.as_any().downcast_ref::<FixedSizeListArray>() {
        let k = fsl.value_length() as usize;
        let vals = fsl.values();
        for row in 0..n {
            out.push(extract_u64_slice_from_values(vals.as_ref(), row * k, k)?);
        }
        return Ok(out);
    }
    if let Some(list) = col.as_any().downcast_ref::<ListArray>() {
        let offsets = list.value_offsets();
        let vals = list.values();
        for row in 0..n {
            let s = offsets[row] as usize;
            let e = offsets[row + 1] as usize;
            out.push(extract_u64_slice_from_values(vals.as_ref(), s, e - s)?);
        }
        return Ok(out);
    }
    if let Some(list) = col.as_any().downcast_ref::<LargeListArray>() {
        let offsets = list.value_offsets();
        let vals = list.values();
        for row in 0..n {
            let s = offsets[row] as usize;
            let e = offsets[row + 1] as usize;
            out.push(extract_u64_slice_from_values(vals.as_ref(), s, e - s)?);
        }
        return Ok(out);
    }
    Err(DbError::Codec(format!(
        "unsupported neighbors column Arrow type {:?}",
        col.data_type()
    )))
}

fn find_col_index(schema: &arrow_schema::Schema, preferred: &[&str]) -> Option<usize> {
    for &name in preferred {
        if let Some((idx, _)) = schema
            .fields()
            .iter()
            .enumerate()
            .find(|(_, f)| f.name().eq_ignore_ascii_case(name))
        {
            return Some(idx);
        }
    }
    None
}

type LoadedVectors = (Vec<(u64, Vec<f32>)>, usize);

fn load_parquet_vectors(
    paths: &[PathBuf],
    max_rows: Option<usize>,
    normalize: bool,
) -> Result<LoadedVectors> {
    let cap = max_rows.unwrap_or(65_536);
    let mut out: Vec<(u64, Vec<f32>)> = Vec::with_capacity(cap.min(1_050_000));
    let mut detected_dim: Option<usize> = None;
    let mut seq_id = 0u64;

    for path in paths {
        let f = File::open(path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(f)
            .map_err(|e| DbError::Codec(format!("open parquet {}: {e}", path.display())))?;
        let schema = builder.schema().clone();
        let id_col_idx = find_col_index(&schema, &["id", "doc_id", "idx"]);
        let emb_col_idx = find_col_index(&schema, &["emb", "embedding", "vector", "vec"])
            .or_else(|| {
                schema.fields().iter().position(|fld| {
                    matches!(
                        fld.data_type(),
                        arrow_schema::DataType::FixedSizeList(_, _)
                            | arrow_schema::DataType::List(_)
                            | arrow_schema::DataType::LargeList(_)
                    )
                })
            })
            .ok_or_else(|| {
                DbError::Codec(format!(
                    "no embedding column found in {}",
                    path.display()
                ))
            })?;
        let reader = builder
            .with_batch_size(4096)
            .build()
            .map_err(|e| DbError::Codec(format!("build parquet reader {}: {e}", path.display())))?;

        for batch_res in reader {
            let batch = batch_res
                .map_err(|e| DbError::Codec(format!("read parquet batch {}: {e}", path.display())))?;
            let remaining = max_rows
                .map(|m| m.saturating_sub(out.len()))
                .unwrap_or(batch.num_rows());
            if remaining == 0 {
                break;
            }
            let take = batch.num_rows().min(remaining);
            let vecs = read_vector_column_batch(batch.column(emb_col_idx).as_ref(), take)?;
            let id_col = id_col_idx.map(|ci| batch.column(ci));
            for (r, mut v) in vecs.into_iter().enumerate() {
                if let Some(d) = detected_dim {
                    if v.len() != d {
                        return Err(DbError::Codec(format!(
                            "inconsistent vector dim {} (expected {d}) in {}",
                            v.len(),
                            path.display()
                        )));
                    }
                } else {
                    detected_dim = Some(v.len());
                }
                if normalize {
                    l2_normalize(&mut v);
                }
                let doc_id = id_col
                    .and_then(|c| extract_u64_id_col(c.as_ref(), r))
                    .unwrap_or(seq_id);
                seq_id += 1;
                out.push((doc_id, v));
            }
            if max_rows.is_some_and(|m| out.len() >= m) {
                break;
            }
        }
        if max_rows.is_some_and(|m| out.len() >= m) {
            break;
        }
    }

    let dim = detected_dim.ok_or_else(|| DbError::InvalidArgument("empty vector parquet".into()))?;
    Ok((out, dim))
}

fn load_parquet_neighbors(path: &Path, max_rows: usize) -> Result<Vec<Vec<u64>>> {
    let f = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(f)
        .map_err(|e| DbError::Codec(format!("open neighbors parquet {}: {e}", path.display())))?;
    let schema = builder.schema().clone();
    let nb_col_idx = find_col_index(&schema, &["neighbors_id", "neighbors", "ids", "gt"])
        .or_else(|| {
            schema.fields().iter().position(|fld| {
                matches!(
                    fld.data_type(),
                    arrow_schema::DataType::FixedSizeList(_, _)
                        | arrow_schema::DataType::List(_)
                        | arrow_schema::DataType::LargeList(_)
                )
            })
        })
        .ok_or_else(|| {
            DbError::Codec(format!(
                "no neighbors column found in {}",
                path.display()
            ))
        })?;
    let reader = builder
        .with_batch_size(1024)
        .build()
        .map_err(|e| DbError::Codec(format!("build neighbors reader {}: {e}", path.display())))?;
    let mut out = Vec::with_capacity(max_rows.min(10_000));
    for batch_res in reader {
        let batch = batch_res.map_err(|e| {
            DbError::Codec(format!("read neighbors batch {}: {e}", path.display()))
        })?;
        let rem = max_rows.saturating_sub(out.len());
        if rem == 0 {
            break;
        }
        let rows = read_neighbors_column_batch(batch.column(nb_col_idx).as_ref(), rem)?;
        out.extend(rows);
    }
    Ok(out)
}

fn discover_parquet_files(cfg: &CliConfig) -> Result<(Vec<PathBuf>, PathBuf, Option<PathBuf>)> {
    if let Some(ref tp) = cfg.train_parquet {
        let test_p = cfg.test_parquet.clone().ok_or_else(|| {
            DbError::InvalidArgument("--test-parquet required with --train-parquet".into())
        })?;
        return Ok((vec![tp.clone()], test_p, cfg.neighbors_parquet.clone()));
    }
    let dir = cfg
        .dataset_dir
        .as_ref()
        .ok_or_else(|| DbError::InvalidArgument("missing --dataset-dir".into()))?;
    let mut train_files = Vec::new();
    let direct_train = dir.join("train.parquet");
    let shuffle_train = dir.join("shuffle_train.parquet");
    if direct_train.exists() {
        train_files.push(direct_train);
    } else if shuffle_train.exists() {
        train_files.push(shuffle_train);
    } else {
        for entry in fs::read_dir(dir)? {
            let p = entry?.path();
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && name.ends_with(".parquet")
                && (name.starts_with("train") || name.starts_with("shuffle_train"))
            {
                train_files.push(p);
            }
        }
        train_files.sort();
    }
    if train_files.is_empty() {
        return Err(DbError::NotFound(format!(
            "no train*.parquet found in {}",
            dir.display()
        )));
    }
    let test_p = cfg
        .test_parquet
        .clone()
        .unwrap_or_else(|| dir.join("test.parquet"));
    if !test_p.exists() {
        return Err(DbError::NotFound(format!(
            "test parquet not found: {}",
            test_p.display()
        )));
    }
    let nb_p = cfg
        .neighbors_parquet
        .clone()
        .or_else(|| {
            let p = dir.join("neighbors.parquet");
            p.exists().then_some(p)
        });
    Ok((train_files, test_p, nb_p))
}

// =============================================================================
// Parallel Exact Brute-Force Ground Truth (for Synthetic or Subsampled Datasets)
// =============================================================================

fn compute_exact_ground_truth(
    items: &[IvfVectorItem],
    queries: &[Vec<f32>],
    top_k: usize,
    metric: DistanceMetric,
    bitmap: Option<&[u64]>,
) -> Vec<Vec<u64>> {
    let workers = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4)
        .min(queries.len().max(1));
    let next_q = AtomicUsize::new(0);
    let mut results: Vec<Vec<u64>> = vec![Vec::new(); queries.len()];

    let parts: Vec<Vec<(usize, Vec<u64>)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_ref = &next_q;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                let mut scored: Vec<(f32, u64)> = Vec::with_capacity(items.len());
                loop {
                    let qi = next_ref.fetch_add(1, Ordering::Relaxed);
                    if qi >= queries.len() {
                        break;
                    }
                    let q = &queries[qi];
                    scored.clear();
                    match bitmap {
                        Some(bits) => {
                            for it in items {
                                let doc_id = trace_id_to_doc_id(it.trace_id);
                                let w = (doc_id as usize) >> 6;
                                if w < bits.len() && ((bits[w] >> ((doc_id as usize) & 63)) & 1) != 0
                                {
                                    scored.push((exact_dist(q, &it.vector, metric), doc_id));
                                }
                            }
                        }
                        None => {
                            for it in items {
                                let doc_id = trace_id_to_doc_id(it.trace_id);
                                scored.push((exact_dist(q, &it.vector, metric), doc_id));
                            }
                        }
                    }
                    let take = top_k.min(scored.len());
                    if take > 0 {
                        if take < scored.len() {
                            scored.select_nth_unstable_by(take - 1, |a, b| {
                                a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1))
                            });
                            scored.truncate(take);
                        }
                        scored.sort_unstable_by(|a, b| {
                            a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1))
                        });
                    }
                    let gt_ids: Vec<u64> = scored.iter().map(|&(_, id)| id).collect();
                    local.push((qi, gt_ids));
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for part in parts {
        for (qi, gt) in part {
            results[qi] = gt;
        }
    }
    results
}

fn generate_synthetic_dataset(cfg: &CliConfig) -> Dataset {
    let n = cfg.synthetic_n;
    let dim = cfg.dim;
    let q_count = cfg.max_queries;
    let norm = cfg.metric == DistanceMetric::Cosine;

    // Realistic high-dimensional embedding manifold (64 macro clusters + 32-factor power-law
    // semantic subspace + ambient isotropic noise) mirroring Cohere/OpenAI 768d distributions.
    let mut rng = Rng64::from_seed(cfg.seed);
    let num_macro = 64usize;
    let num_factors = 32usize;

    let mut macro_centers = Vec::with_capacity(num_macro);
    for _ in 0..num_macro {
        let mut c = vec![0.0f32; dim];
        for slot in &mut c {
            *slot = next_gaussian(&mut rng);
        }
        if norm {
            l2_normalize(&mut c);
        }
        macro_centers.push(c);
    }

    let mut factors = Vec::with_capacity(num_factors);
    let mut weights = Vec::with_capacity(num_factors);
    for f in 0..num_factors {
        let mut fv = vec![0.0f32; dim];
        for slot in &mut fv {
            *slot = next_gaussian(&mut rng);
        }
        l2_normalize(&mut fv);
        factors.push(fv);
        weights.push(0.30 / ((1 + f) as f32).powf(0.55));
    }
    let ambient_sigma = 0.22 / (dim as f32).sqrt();

    let workers = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4)
        .min(16);
    let chunk_size = n.div_ceil(workers);
    let items: Vec<IvfVectorItem> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers {
            let start = w * chunk_size;
            let end = (start + chunk_size).min(n);
            if start >= end {
                continue;
            }
            let centers_ref = &macro_centers;
            let factors_ref = &factors;
            let weights_ref = &weights;
            let base_seed = cfg.seed;
            handles.push(s.spawn(move || {
                let mut local_rng = Rng64::from_seed(
                    base_seed ^ ((w as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                );
                let mut local = Vec::with_capacity(end - start);
                for i in start..end {
                    let cid = i % num_macro;
                    let mut v = centers_ref[cid].clone();
                    for (fv, &wt) in factors_ref.iter().zip(weights_ref.iter()) {
                        let coeff = wt * next_gaussian(&mut local_rng);
                        for (dst, &fval) in v.iter_mut().zip(fv.iter()) {
                            *dst += coeff * fval;
                        }
                    }
                    for slot in &mut v {
                        *slot += ambient_sigma * next_gaussian(&mut local_rng);
                    }
                    if norm {
                        l2_normalize(&mut v);
                    }
                    let (trace_id, span_id) = doc_id_to_ids(i as u64);
                    local.push(IvfVectorItem {
                        trace_id,
                        span_id,
                        tenant_id: format!("tenant_{:02}", i % 10),
                        vector: v,
                    });
                }
                local
            }));
        }
        let mut all = Vec::with_capacity(n);
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all
    });

    let mut q_rng = Rng64::from_seed(cfg.seed ^ 0xA5A5_5A5A_1234_5678);
    let mut queries = Vec::with_capacity(q_count);
    for qi in 0..q_count {
        let cid = qi % num_macro;
        let mut v = macro_centers[cid].clone();
        for (fv, &wt) in factors.iter().zip(weights.iter()) {
            let coeff = wt * next_gaussian(&mut q_rng);
            for (dst, &fval) in v.iter_mut().zip(fv.iter()) {
                *dst += coeff * fval;
            }
        }
        for slot in &mut v {
            *slot += ambient_sigma * next_gaussian(&mut q_rng);
        }
        if norm {
            l2_normalize(&mut v);
        }
        queries.push(v);
    }

    let gt_t0 = Instant::now();
    let neighbors = compute_exact_ground_truth(&items, &queries, 100, cfg.metric, None);
    println!(
        "[dataset] synthetic {n} x {dim}d generated + exact Top-100 ground truth for {q_count} queries in {:.2}s",
        gt_t0.elapsed().as_secs_f64()
    );

    Dataset {
        source_name: format!("synthetic_{n}x{dim}d"),
        dim,
        items,
        queries,
        neighbors,
    }
}

fn load_dataset(cfg: &CliConfig) -> Result<Dataset> {
    if cfg.dataset_dir.is_none() && cfg.train_parquet.is_none() {
        return Ok(generate_synthetic_dataset(cfg));
    }
    let t0 = Instant::now();
    let (train_paths, test_path, nb_path) = discover_parquet_files(cfg)?;
    let normalize = cfg.metric == DistanceMetric::Cosine;
    let (train_rows, dim) = load_parquet_vectors(&train_paths, cfg.max_train, normalize)?;
    let (test_rows, test_dim) = load_parquet_vectors(&[test_path], Some(cfg.max_queries), normalize)?;
    if test_dim != dim {
        return Err(DbError::InvalidArgument(format!(
            "test vector dim {test_dim} != train dim {dim}"
        )));
    }
    let items: Vec<IvfVectorItem> = train_rows
        .into_iter()
        .enumerate()
        .map(|(i, (doc_id, vector))| {
            let (trace_id, span_id) = doc_id_to_ids(doc_id);
            IvfVectorItem {
                trace_id,
                span_id,
                tenant_id: format!("tenant_{:02}", i % 10),
                vector,
            }
        })
        .collect();
    let queries: Vec<Vec<f32>> = test_rows.into_iter().map(|(_, v)| v).collect();

    let neighbors = if cfg.max_train.is_none()
        && let Some(ref p) = nb_path
    {
        load_parquet_neighbors(p, queries.len())?
    } else {
        println!(
            "[dataset] computing exact Top-100 ground truth for {} queries over {} train vectors...",
            queries.len(),
            items.len()
        );
        compute_exact_ground_truth(&items, &queries, 100, cfg.metric, None)
    };

    println!(
        "[dataset] loaded {} train x {dim}d + {} queries + {} gt rows from Parquet in {:.2}s",
        items.len(),
        queries.len(),
        neighbors.len(),
        t0.elapsed().as_secs_f64()
    );
    Ok(Dataset {
        source_name: cfg
            .dataset_dir
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("parquet_dataset")
            .to_string(),
        dim,
        items,
        queries,
        neighbors,
    })
}

fn bitmap_misses(hits: &[trajectdb::storage::vector::VectorHit], bits: &[u64]) -> usize {
    hits.iter()
        .filter(|hit| {
            let doc = trace_id_to_doc_id(hit.trace_id) as usize;
            bits.get(doc >> 6)
                .is_none_or(|word| word & (1 << (doc & 63)) == 0)
        })
        .count()
}

fn recall_at_k(hits: &[trajectdb::storage::vector::VectorHit], gt: &[u64], k: usize) -> f64 {
    let eff_k = k.min(gt.len());
    if eff_k == 0 {
        return 1.0;
    }
    let truth: HashSet<u64> = gt.iter().take(eff_k).copied().collect();
    let matched = hits
        .iter()
        .take(eff_k)
        .filter(|h| truth.contains(&trace_id_to_doc_id(h.trace_id)))
        .count();
    matched as f64 / eff_k as f64
}

fn build_selectivity_bitmap(max_doc_id: usize, pct: usize, seed: u64) -> Vec<u64> {
    let words = (max_doc_id + 1).div_ceil(64);
    let mut bits = vec![0u64; words];
    let threshold = ((pct as u128) * (u64::MAX as u128)) / 100u128;
    for doc_id in 0..=max_doc_id {
        let mut z = (doc_id as u64).wrapping_add(seed);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        if (z as u128) < threshold {
            bits[doc_id >> 6] |= 1u64 << (doc_id & 63);
        }
    }
    bits
}

fn run_sql_hybrid_benchmark(
    ds: &Dataset,
    sql_rows: usize,
    sql_queries: usize,
    work_dir: &Path,
    metric: DistanceMetric,
) -> Result<JsonValue> {
    let n = sql_rows.min(ds.items.len());
    let db_dir = work_dir.join("sql_hybrid_db");
    let _ = fs::remove_dir_all(&db_dir);

    let mut db_cfg = DbConfig::new(&db_dir);
    db_cfg.vector_dim = ds.dim;
    db_cfg.auto_sketch_embeddings = false;
    db_cfg.wal_sync_mode = SyncMode::Buffered;
    db_cfg.enable_query_cache = false;
    db_cfg.query_cache_capacity = 0;
    let db = TrajectDb::open(db_cfg)?;

    let topics = [
        "kubernetes cluster autoscaler latency spike timeout",
        "postgresql vacuum freeze transaction wraparound wal",
        "transformer attention kv cache quantization fp8",
        "distributed raft consensus leader election heartbeat",
        "object storage parquet columnar bloom filter pruning",
        "anthropic claude tool use streaming rate limit retry",
        "embedding retrieval rabitq hadamard simd dotprod",
        "observability opentelemetry merkle dag trace span",
    ];

    let t_ingest = Instant::now();
    let batch_size = 5_000usize;
    let mut offset = 0usize;
    while offset < n {
        let end = (offset + batch_size).min(n);
        let mut batch = Vec::with_capacity(end - offset);
        for i in offset..end {
            let it = &ds.items[i];
            let topic = topics[i % topics.len()];
            let tenant = format!("tenant_{:02}", i % 10);
            let mut sp = Span {
                trace_id: it.trace_id,
                span_id: it.span_id,
                name: "llm.retrieval".into(),
                kind: SpanKind::Llm,
                user_id: format!("user_{:04}", i % 1000),
                input_messages: vec![ChatMessage::new("user", format!("{topic} doc_{i}"))],
                output_text: format!("answer {topic} tenant={tenant}"),
                embedding: Some(it.vector.clone()),
                status: SpanStatus::Ok,
                start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000,
                end_ns: 1_700_000_000_000_050_000 + (i as u64) * 1_000,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(tenant));
            batch.push(sp);
        }
        db.ingest_spans(batch)?;
        offset = end;
    }
    db.flush()?;
    let ingest_s = t_ingest.elapsed().as_secs_f64();

    let t_ivf = Instant::now();
    let ivf_cfg = IvfBuildConfig {
        dim: ds.dim,
        metric,
        nlist: auto_nlist(n),
        kmeans_iters: 10,
        store_exact_f32: true,
        seed: DEFAULT_SEED,
        rabitq_bits: IvfQuantBits::Bits4,
        rot_seed: DEFAULT_SEED ^ 0x5241_4249_5451_0768,
        key_ring: None,
    };
    let ivf_summary = db.build_ivf_vector_index(&ds.items[..n], &ivf_cfg)?;
    let ivf_build_s = t_ivf.elapsed().as_secs_f64();

    let fn_name = match metric {
        DistanceMetric::Cosine => "COSINE_DISTANCE",
        DistanceMetric::L2 => "L2_DISTANCE",
        DistanceMetric::Dot => "DOT_PRODUCT",
    };
    let order_dir = match metric {
        DistanceMetric::Dot => "DESC",
        _ => "ASC",
    };

    let format_vec = |v: &[f32]| -> String {
        let mut s = String::with_capacity(v.len() * 10);
        s.push('[');
        for (idx, &val) in v.iter().enumerate() {
            if idx > 0 {
                s.push(',');
            }
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{val:.6}");
        }
        s.push(']');
        s
    };

    let nq = sql_queries.min(ds.queries.len());
    let vec_lits: Vec<String> = ds.queries[..nq].iter().map(|q| format_vec(q)).collect();

    // Warm up segment trace_index + TIV2 caches (with query cache strictly disabled!).
    let warm_sql = format!(
        "SELECT span_id, {fn_name}(embedding, {}) AS dist FROM spans ORDER BY dist {order_dir} LIMIT 10",
        vec_lits[0]
    );
    let _ = db.query(&warm_sql)?;

    let run_workload = |label: &str, make_sql: &dyn Fn(usize) -> String| -> Result<JsonValue> {
        let mut lat_ms = Vec::with_capacity(nq);
        let mut rows_returned = 0usize;
        for qi in 0..nq {
            let sql = make_sql(qi);
            let t0 = Instant::now();
            let res = db.query(&sql)?;
            lat_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            rows_returned += res.rows.len();
        }
        lat_ms.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile_ms(&lat_ms, 0.50);
        let p95 = percentile_ms(&lat_ms, 0.95);
        let p99 = percentile_ms(&lat_ms, 0.99);
        let mean = lat_ms.iter().sum::<f64>() / lat_ms.len().max(1) as f64;
        println!(
            "  [sql] {label:<28} | queries={nq:>3} | avg_rows={:>4.1} | P50={p50:>6.2}ms | P95={p95:>6.2}ms | P99={p99:>6.2}ms | mean={mean:>6.2}ms",
            rows_returned as f64 / nq as f64
        );
        let mut obj = BTreeMap::new();
        obj.insert("workload".into(), JsonValue::String(label.into()));
        obj.insert("queries".into(), JsonValue::Int(nq as i64));
        obj.insert(
            "avg_rows".into(),
            JsonValue::Float(rows_returned as f64 / nq as f64),
        );
        obj.insert("p50_ms".into(), JsonValue::Float(p50));
        obj.insert("p95_ms".into(), JsonValue::Float(p95));
        obj.insert("p99_ms".into(), JsonValue::Float(p99));
        obj.insert("mean_ms".into(), JsonValue::Float(mean));
        Ok(JsonValue::Object(obj))
    };

    println!(
        "\n=== End-to-End SQL Vector + Filtered Hybrid SQL ({n} spans x {}d, ingest={ingest_s:.2}s, ivf={ivf_build_s:.2}s) ===",
        ds.dim
    );
    let pure_sql = run_workload("pure_sql_vector", &|qi| {
        format!(
            "SELECT span_id, {fn_name}(embedding, {}) AS dist FROM spans ORDER BY dist {order_dir} LIMIT 10",
            vec_lits[qi]
        )
    })?;
    let filtered_sql = run_workload("filtered_sql_vector_10pct", &|qi| {
        let tenant = format!("tenant_{:02}", qi % 10);
        format!(
            "SELECT span_id, {fn_name}(embedding, {}) AS dist FROM spans WHERE project_id = '{tenant}' ORDER BY dist {order_dir} LIMIT 10",
            vec_lits[qi]
        )
    })?;
    let hybrid_sql = run_workload("filtered_hybrid_rrf_sql_10pct", &|qi| {
        let tenant = format!("tenant_{:02}", qi % 10);
        let qtext = match qi % 4 {
            0 => "kubernetes autoscaler latency",
            1 => "postgresql vacuum wal",
            2 => "transformer kv cache quantization",
            _ => "raft consensus leader election",
        };
        format!(
            "SELECT span_id, RRF(BM25_SCORE('{qtext}'), {fn_name}(embedding, {})) AS score FROM spans WHERE project_id = '{tenant}' ORDER BY score DESC LIMIT 10",
            vec_lits[qi]
        )
    })?;

    let stats = db.stats()?;
    if stats.query_cache_hits != 0 {
        return Err(DbError::InvalidArgument(format!(
            "expected query_cache_hits == 0, got {}",
            stats.query_cache_hits
        )));
    }
    println!(
        "  [sql] verified query_cache_hits == {} (query cache strictly disabled!)",
        stats.query_cache_hits
    );

    let _ = fs::remove_dir_all(&db_dir);

    let mut out = BTreeMap::new();
    out.insert("sql_rows".into(), JsonValue::Int(n as i64));
    out.insert("dim".into(), JsonValue::Int(ds.dim as i64));
    out.insert("ingest_s".into(), JsonValue::Float(ingest_s));
    out.insert("ivf_build_s".into(), JsonValue::Float(ivf_build_s));
    out.insert(
        "ivf_file_mib".into(),
        JsonValue::Float(ivf_summary.file_bytes as f64 / (1024.0 * 1024.0)),
    );
    out.insert(
        "query_cache_hits".into(),
        JsonValue::Int(stats.query_cache_hits as i64),
    );
    out.insert("pure_sql_vector".into(), pure_sql);
    out.insert("filtered_sql_vector".into(), filtered_sql);
    out.insert("filtered_hybrid_rrf_sql".into(), hybrid_sql);
    Ok(JsonValue::Object(out))
}

fn main() -> Result<()> {
    let cfg = parse_args();
    let cpus = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4);

    let auto_dir = cfg.work_dir.is_none();
    let work_dir = cfg.work_dir.clone().unwrap_or_else(|| {
        env::temp_dir().join(format!(
            "trajectdb_vdbbench_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ))
    });
    fs::create_dir_all(&work_dir)?;

    println!(
        "=== TrajectDB Benchmark #5: VectorDBBench (Cohere 1M 768d + Filtered ACORN + Hybrid SQL) ==="
    );
    println!(
        "CPU={cpus} | SIMD_ARCH={} | SIMD_HAL={} | metric={:?} | cache={} MiB",
        active_hw_simd_isa(),
        active_simd_hal_isa(),
        cfg.metric,
        cfg.cache_mb
    );

    let ds = load_dataset(&cfg)?;
    let n = ds.items.len();
    let dim = ds.dim;
    let nlist = if cfg.nlist > 0 {
        cfg.nlist.min(n)
    } else {
        auto_nlist(n)
    };
    let mut peak_rss_mib = sample_rss_mib();

    let mut mode_reports: Vec<JsonValue> = Vec::new();
    let mut primary_exact_idx: Option<IvfVectorIndex> = None;

    for &mode in &cfg.modes {
        let tivf_path = work_dir.join(format!("{}.tivf", mode.label));
        let build_cfg = IvfBuildConfig {
            dim,
            metric: cfg.metric,
            nlist,
            kmeans_iters: cfg.kmeans_iters,
            store_exact_f32: mode.store_exact_f32,
            seed: cfg.seed,
            rabitq_bits: mode.bits,
            rot_seed: cfg.seed ^ 0x5241_4249_5451_2026,
            key_ring: None,
        };

        let t_build = Instant::now();
        let idx = IvfVectorIndex::build_and_save(&ds.items, &build_cfg, &tivf_path)?;
        let build_s = t_build.elapsed().as_secs_f64();
        idx.set_cache_capacity_bytes(cfg.cache_mb * 1024 * 1024);

        let sum = idx.summary();
        let raw_mib = sum.raw_f32_bytes as f64 / (1024.0 * 1024.0);
        let file_mib = sum.file_bytes as f64 / (1024.0 * 1024.0);
        let stage1_mib = sum.rabitq_bytes_on_disk as f64 / (1024.0 * 1024.0);
        let ram_meta_mib = sum.ram_bytes as f64 / (1024.0 * 1024.0);
        let comp_ratio = sum.raw_f32_bytes as f64 / sum.file_bytes.max(1) as f64;
        let stage1_comp_ratio = sum.raw_f32_bytes as f64 / sum.rabitq_bytes_on_disk.max(1) as f64;
        peak_rss_mib = peak_rss_mib.max(sample_rss_mib());

        println!(
            "\n--- Mode: {} (B={}, exact_tv01={}, block256_fwht={}, code_bytes={}) ---",
            mode.label,
            mode.bits.bits(),
            mode.store_exact_f32,
            idx.uses_block256_fwht(),
            idx.rabitq_code_bytes()
        );
        println!(
            "  Build: {:.2}s ({:.0} vec/s) | File={file_mib:.1} MiB ({comp_ratio:.2}x vs {raw_mib:.1} MiB raw f32) | Stage1={stage1_mib:.1} MiB ({stage1_comp_ratio:.2}x) | Structural RAM={ram_meta_mib:.1} MiB + {} MiB cache budget | PeakRSS={peak_rss_mib:.1} MiB",
            build_s,
            n as f64 / build_s.max(1e-6),
            cfg.cache_mb
        );

        let query_refs: Vec<(&[f32], Option<&str>)> =
            ds.queries.iter().map(|q| (q.as_slice(), None)).collect();

        // Warm up block cache before timing sweep.
        if cfg.cache_mb > 0 {
            let max_np = cfg.nprobes.iter().copied().max().unwrap_or(32).min(nlist);
            let _ = idx.search_batch_with_stats_threads(
                &query_refs[..query_refs.len().min(64)],
                10,
                max_np,
                cfg.rerank_k,
                cpus,
            )?;
        }

        let mut nprobe_reports = Vec::new();
        for &np_raw in &cfg.nprobes {
            let np = np_raw.min(nlist).max(1);

            // 1. Serial Top-10 pass -> exact P50/P95/P99 ms, serial QPS, Recall@10.
            let mut lat_ms = Vec::with_capacity(ds.queries.len());
            let mut rec10_sum = 0.0f64;
            let t_ser = Instant::now();
            for (qi, q) in ds.queries.iter().enumerate() {
                let qt = Instant::now();
                let (hits, _) = idx.search_with_stats_rerank(q, 10, np, cfg.rerank_k, None)?;
                lat_ms.push(qt.elapsed().as_secs_f64() * 1_000.0);
                rec10_sum += recall_at_k(&hits, &ds.neighbors[qi], 10);
            }
            let ser_s = t_ser.elapsed().as_secs_f64();
            let ser_qps = ds.queries.len() as f64 / ser_s.max(1e-9);
            let recall10 = rec10_sum / ds.queries.len().max(1) as f64;
            lat_ms.sort_by(|a, b| a.total_cmp(b));
            let p50 = percentile_ms(&lat_ms, 0.50);
            let p95 = percentile_ms(&lat_ms, 0.95);
            let p99 = percentile_ms(&lat_ms, 0.99);

            // 2. Top-100 pass -> exact Recall@100.
            let batch100 = idx.search_batch_with_stats_threads(
                &query_refs,
                100,
                np,
                cfg.rerank_k,
                cpus,
            )?;
            let mut rec100_sum = 0.0f64;
            for (qi, (hits, _)) in batch100.iter().enumerate() {
                rec100_sum += recall_at_k(hits, &ds.neighbors[qi], 100);
            }
            let recall100 = rec100_sum / ds.queries.len().max(1) as f64;

            // 3. Multi-Client Concurrency QPS sweep across `--threads`.
            let mut qps_by_threads = BTreeMap::new();
            let mut max_qps = ser_qps;
            let mut max_qps_t = 1usize;
            let mut thread_parts = Vec::new();
            for &t in &cfg.threads {
                let t_batch = Instant::now();
                let res = idx.search_batch_with_stats_threads(
                    &query_refs,
                    10,
                    np,
                    cfg.rerank_k,
                    t,
                )?;
                let dt = t_batch.elapsed().as_secs_f64();
                let qps = res.len() as f64 / dt.max(1e-9);
                if qps > max_qps {
                    max_qps = qps;
                    max_qps_t = t;
                }
                qps_by_threads.insert(format!("t{t}"), JsonValue::Float(qps));
                thread_parts.push(format!("{t}T={qps:.0}"));
            }
            peak_rss_mib = peak_rss_mib.max(sample_rss_mib());

            println!(
                "  nprobe={np:>3} | R@10={recall10:.4} | R@100={recall100:.4} | P50={p50:>5.2}ms P95={p95:>5.2}ms P99={p99:>5.2}ms | 1T={ser_qps:>6.0} QPS | Peak={max_qps:>7.0} QPS ({max_qps_t}T) | [{}]",
                thread_parts.join(" ")
            );

            let mut np_obj = BTreeMap::new();
            np_obj.insert("nprobe".into(), JsonValue::Int(np as i64));
            np_obj.insert("recall_at_10".into(), JsonValue::Float(recall10));
            np_obj.insert("recall_at_100".into(), JsonValue::Float(recall100));
            np_obj.insert("serial_p50_ms".into(), JsonValue::Float(p50));
            np_obj.insert("serial_p95_ms".into(), JsonValue::Float(p95));
            np_obj.insert("serial_p99_ms".into(), JsonValue::Float(p99));
            np_obj.insert("serial_qps".into(), JsonValue::Float(ser_qps));
            np_obj.insert("peak_qps".into(), JsonValue::Float(max_qps));
            np_obj.insert("peak_qps_threads".into(), JsonValue::Int(max_qps_t as i64));
            np_obj.insert("qps_by_threads".into(), JsonValue::Object(qps_by_threads));
            nprobe_reports.push(JsonValue::Object(np_obj));
        }

        let mut mode_obj = BTreeMap::new();
        mode_obj.insert("mode".into(), JsonValue::String(mode.label.into()));
        mode_obj.insert("rabitq_bits".into(), JsonValue::Int(mode.bits.bits() as i64));
        mode_obj.insert(
            "store_exact_f32".into(),
            JsonValue::Bool(mode.store_exact_f32),
        );
        mode_obj.insert(
            "block256_fwht".into(),
            JsonValue::Bool(idx.uses_block256_fwht()),
        );
        mode_obj.insert(
            "rabitq_code_bytes".into(),
            JsonValue::Int(idx.rabitq_code_bytes() as i64),
        );
        mode_obj.insert("nlist".into(), JsonValue::Int(nlist as i64));
        mode_obj.insert("build_time_s".into(), JsonValue::Float(build_s));
        mode_obj.insert(
            "build_vecs_per_sec".into(),
            JsonValue::Float(n as f64 / build_s.max(1e-6)),
        );
        mode_obj.insert("index_footprint_mib".into(), JsonValue::Float(file_mib));
        mode_obj.insert("stage1_footprint_mib".into(), JsonValue::Float(stage1_mib));
        mode_obj.insert("cache_budget_mib".into(), JsonValue::Int(cfg.cache_mb as i64));
        let occupied = idx.cache_bytes_used();
        mode_obj.insert("post_sweep_cache_bytes".into(), JsonValue::Int(occupied as i64));
        mode_obj.insert(
            "post_sweep_working_bytes".into(),
            JsonValue::Int((sum.ram_bytes + occupied) as i64),
        );
        mode_obj.insert("ram_meta_mib".into(), JsonValue::Float(ram_meta_mib));
        mode_obj.insert("raw_f32_mib".into(), JsonValue::Float(raw_mib));
        mode_obj.insert("compression_ratio".into(), JsonValue::Float(comp_ratio));
        mode_obj.insert(
            "stage1_compression_ratio".into(),
            JsonValue::Float(stage1_comp_ratio),
        );
        mode_obj.insert("peak_rss_mib".into(), JsonValue::Float(peak_rss_mib));
        mode_obj.insert("sweep".into(), JsonValue::Array(nprobe_reports));
        mode_reports.push(JsonValue::Object(mode_obj));

        let prefer_primary = primary_exact_idx.is_none()
            || (mode.bits == IvfQuantBits::Bits4 && mode.store_exact_f32);
        if prefer_primary {
            primary_exact_idx = Some(idx);
        }
    }

    // =========================================================================
    // Filtered ACORN Vector (`1%`, `10%`, `99%` selectivity via DenseBitmap)
    // =========================================================================
    let mut acorn_reports = Vec::new();
    if let Some(ref idx) = primary_exact_idx {
        let max_doc_id = ds
            .items
            .iter()
            .map(|it| trace_id_to_doc_id(it.trace_id) as usize)
            .max()
            .unwrap_or(0);
        let aq = cfg.acorn_queries.min(ds.queries.len());
        let acorn_qs = &ds.queries[..aq];
        let base_np = cfg.acorn_nprobe.min(nlist).max(1);
        let bench_threads = cfg.threads.iter().copied().max().unwrap_or(cpus).min(cpus.max(4));

        println!(
            "\n=== Filtered ACORN Vector (1-cycle DenseBitmap, queries={aq}, base_nprobe={base_np}, threads={bench_threads}) ==="
        );
        for &pct in &[1usize, 10, 99] {
            let bits = build_selectivity_bitmap(
                max_doc_id,
                pct,
                cfg.seed ^ (pct as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
            );
            let gt_filtered =
                compute_exact_ground_truth(&ds.items, acorn_qs, 10, cfg.metric, Some(&bits));

            let mut lat_ms = Vec::with_capacity(aq);
            let mut rec10_sum = 0.0f64;
            let mut serial_misses = 0usize;
            for (qi, q) in acorn_qs.iter().enumerate() {
                let qt = Instant::now();
                let (hits, _) = idx.search_with_id_prefilter_stats(
                    q,
                    10,
                    base_np,
                    cfg.rerank_k,
                    None,
                    IdPrefilter::DenseBitmap(&bits),
                )?;
                lat_ms.push(qt.elapsed().as_secs_f64() * 1_000.0);
                serial_misses += bitmap_misses(&hits, &bits);
                rec10_sum += recall_at_k(&hits, &gt_filtered[qi], 10);
            }
            lat_ms.sort_by(|a, b| a.total_cmp(b));
            let p50 = percentile_ms(&lat_ms, 0.50);
            let p95 = percentile_ms(&lat_ms, 0.95);
            let p99 = percentile_ms(&lat_ms, 0.99);
            let recall10 = rec10_sum / aq.max(1) as f64;

            let batch_inputs: Vec<(&[f32], Option<&str>, IdPrefilter<'_>)> = acorn_qs
                .iter()
                .map(|q| (q.as_slice(), None, IdPrefilter::DenseBitmap(&bits)))
                .collect();
            let t_mt = Instant::now();
            let mt_res = idx.search_batch_with_prefilter_threads(
                &batch_inputs,
                10,
                base_np,
                cfg.rerank_k,
                bench_threads,
            )?;
            let mt_qps = mt_res.len() as f64 / t_mt.elapsed().as_secs_f64().max(1e-9);
            if mt_res.len() != batch_inputs.len() {
                return Err(DbError::Corruption("incomplete filtered batch".into()));
            }
            let batch_misses: usize = mt_res.iter().map(|(hits, _)| bitmap_misses(hits, &bits)).sum();
            let leaks = serial_misses + batch_misses;

            println!(
                "  selectivity={pct:>2}% | R@10={recall10:.4} | P50={p50:>5.2}ms P95={p95:>5.2}ms P99={p99:>5.2}ms | {bench_threads}T={mt_qps:>7.0} QPS | bitmap misses: serial={serial_misses} batch={batch_misses}"
            );
            if leaks != 0 {
                return Err(DbError::Corruption(format!(
                    "DenseBitmap ACORN filter returned {leaks} disallowed vectors at {pct}% selectivity"
                )));
            }

            let mut aobj = BTreeMap::new();
            aobj.insert("selectivity_pct".into(), JsonValue::Int(pct as i64));
            aobj.insert("recall_at_10".into(), JsonValue::Float(recall10));
            aobj.insert("p50_ms".into(), JsonValue::Float(p50));
            aobj.insert("p95_ms".into(), JsonValue::Float(p95));
            aobj.insert("p99_ms".into(), JsonValue::Float(p99));
            aobj.insert("threads".into(), JsonValue::Int(bench_threads as i64));
            aobj.insert("qps".into(), JsonValue::Float(mt_qps));
            aobj.insert("serial_bitmap_misses".into(), JsonValue::Int(serial_misses as i64));
            aobj.insert("batch_bitmap_misses".into(), JsonValue::Int(batch_misses as i64));
            aobj.insert("leaks".into(), JsonValue::Int(leaks as i64));
            acorn_reports.push(JsonValue::Object(aobj));
        }
    }

    // =========================================================================
    // End-to-End SQL Vector + Filtered Hybrid SQL
    // =========================================================================
    let sql_report = if cfg.skip_sql {
        JsonValue::Null
    } else {
        let sql_n = cfg.sql_rows.unwrap_or_else(|| n.min(100_000));
        run_sql_hybrid_benchmark(&ds, sql_n, cfg.sql_queries, &work_dir, cfg.metric)?
    };
    peak_rss_mib = peak_rss_mib.max(sample_rss_mib());

    // Assemble final JSON report.
    let mut root = BTreeMap::new();
    root.insert("benchmark".into(), JsonValue::String("vectordbbench_cohere_1m".into()));
    root.insert("dataset".into(), JsonValue::String(ds.source_name));
    root.insert("vectors".into(), JsonValue::Int(n as i64));
    root.insert("dim".into(), JsonValue::Int(dim as i64));
    root.insert("queries".into(), JsonValue::Int(ds.queries.len() as i64));
    root.insert("metric".into(), JsonValue::String(format!("{:?}", cfg.metric)));
    root.insert("cpus".into(), JsonValue::Int(cpus as i64));
    root.insert(
        "simd_arch".into(),
        JsonValue::String(active_hw_simd_isa().into()),
    );
    root.insert(
        "simd_hal".into(),
        JsonValue::String(active_simd_hal_isa().into()),
    );
    root.insert("peak_rss_mib".into(), JsonValue::Float(peak_rss_mib));
    root.insert("modes".into(), JsonValue::Array(mode_reports));
    root.insert("filtered_acorn".into(), JsonValue::Array(acorn_reports));
    root.insert("sql_hybrid".into(), sql_report);

    if let Some(ref out_path) = cfg.out_json {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut f = File::create(out_path)?;
        f.write_all(JsonValue::Object(root).to_pretty_string().as_bytes())?;
        f.write_all(b"\n")?;
        println!("\n[report] wrote JSON scorecard to {}", out_path.display());
    }

    if auto_dir {
        let _ = fs::remove_dir_all(&work_dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_checks_each_hit_and_rejects_ids_outside_the_map() {
        let hits = [0, 1, 64, 129].map(|id| {
            let (trace_id, span_id) = doc_id_to_ids(id);
            trajectdb::storage::vector::VectorHit {
                trace_id,
                span_id,
                raw_trace_id: None,
                raw_span_id: None,
                node_id: 0,
                distance: 0.0,
                similarity: 1.0,
            }
        });
        assert_eq!(bitmap_misses(&hits, &[0b11, 1, 0b10]), 0);
        assert_eq!(bitmap_misses(&hits, &[0b10, 1]), 2);
        assert_eq!(bitmap_misses(&hits, &[]), 4);
    }
}
