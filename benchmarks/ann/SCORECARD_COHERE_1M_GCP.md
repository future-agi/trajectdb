# TrajectDB — Live VectorDBBench Cohere 1M × 768d + Filtered Hybrid Scorecard (`c4a-standard-16`)

The archived Cohere Medium run uses one million 768-dimensional float32 vectors, 1,000 official queries and exact cosine ground truth from `neighbors.parquet`. Measurements ran on GCP `c4a-standard-16` hardware with 16 ARM64 Neoverse-V2 vCPUs, 64 GiB RAM and a balanced Hyperdisk. The separate end-to-end SQL measurements use 100,000 vectors.

- **Machine-readable artifact:** [`gcp_cohere_1m_c4a_standard_16.json`](gcp_cohere_1m_c4a_standard_16.json)
- **TrajectDB-only runner** [`examples/vectordbbench_cohere_1m.rs`](../../examples/vectordbbench_cohere_1m.rs) measures the embedded index and SQL. This scorecard reports TrajectDB only.
- **Reference engines:** the archived JSON also holds blocks for two other engines. Their harnesses are not committed, so those numbers cannot be reproduced from this repository. This scorecard does not publish them or compare against them.
- **Run mode:** the index measurements call the Rust library in process. TrajectDB SQL tests enforced `enable_query_cache = false` with `query_cache_hits == 0` verified.

---

## 1. Build Time & Index Footprint (1,000,000 × 768d, Raw f32 = 2,929.7 MiB)

| Mode | Reported Time | Reported Rate | Disk / Index Size | Compression vs Raw f32 | Index metadata and cache budget |
|---|---:|---:|---:|---:|---:|
| **TrajectDB `tiv2_b4_exact`** (`B=4`, Block-256 FWHT, `TV01` rerank, `nlist=2048`) | **19.22 s** | **52,036 vec/s** | 3,297.0 MiB (Stage-1: **361.2 MiB**) | 0.89x total (**8.11x Stage-1**) | **6.1 MiB** structural + 4 GiB cache budget |
| **TrajectDB `tiv2_b4_zero`** (`B=4`, Block-256 FWHT, zero exact f32) | **12.94 s** | **77,280 vec/s** | **367.3 MiB** | **7.98x** | **6.1 MiB** structural + 4 GiB cache budget |
| **TrajectDB `tiv2_b2_zero`** (`B=2`, Block-256 FWHT, zero exact f32) | **12.51 s** | **79,963 vec/s** | **210.4 MiB** | **13.92x** | **6.1 MiB** structural + 4 GiB cache budget |

- **Memory accounting.** Structural RAM counts only centroids and the cluster directory. The block cache is separate. Its budget is an upper limit on cached blocks, not a process RSS measurement. The search results below used a warmed index with the reported 4 GiB cache budget. The original JSON contains metadata size and peak RSS but omits actual cache occupancy.
- **Timer boundaries.** The build time covers `IvfVectorIndex::build_and_save` after all vectors are in memory.
- **Data retained.** `tiv2_b4_exact` retains the original vectors for reranking (3,297.0 MiB). Both zero-rerank modes discard original vectors. The best Recall@10 in the sweep was 0.9571 for `tiv2_b4_zero` (367.3 MiB) and 0.8887 for `tiv2_b2_zero` (210.4 MiB).

---

## 2. Unfiltered Vector Search Sweep (1,000 Official Cohere Queries, Cosine)

| Mode | Param | Recall@10 | Recall@100 | Serial P50 (ms) | Serial P99 (ms) | 16T QPS | Peak QPS |
|---|---|---:|---:|---:|---:|---:|---:|
| **TrajectDB `tiv2_b4_exact`** | `nprobe=24` | **0.9192** | 0.8594 | **0.90** | **1.48** | 16,487 | **16,814 (32T)** |
| **TrajectDB `tiv2_b4_exact`** | `nprobe=32` | **0.9365** | 0.8899 | **1.11** | **1.97** | **13,315** | **13,315 (16T)** |
| **TrajectDB `tiv2_b4_exact`** | `nprobe=48` | **0.9580** | 0.9234 | **1.57** | **2.60** | **9,738** | **9,738 (16T)** |
| **TrajectDB `tiv2_b4_exact`** | `nprobe=64` | **0.9703** | 0.9432 | **2.01** | **3.25** | **7,613** | **7,613 (16T)** |
| **TrajectDB `tiv2_b4_exact`** | `nprobe=96` | **0.9840** | 0.9646 | **2.87** | **4.31** | **5,236** | **5,236 (16T)** |
| **TrajectDB `tiv2_b4_zero`** | `nprobe=48` | 0.9355 | 0.9113 | 1.42 | 2.22 | **10,601** | **10,601 (16T)** |
| **TrajectDB `tiv2_b4_zero`** | `nprobe=96` | **0.9571** | 0.9448 | 2.70 | 3.87 | **5,710** | **5,710 (16T)** |
| **TrajectDB `tiv2_b2_zero`** | `nprobe=16` | 0.8240 | 0.7773 | **0.47** | **0.72** | **35,584** | **35,584 (16T)** |

These rows time direct calls to the embedded index (`IvfVectorIndex`), not SQL. Section 4 measures SQL separately.

---

## 3. Filtered vector search at 1%, 10% and 99% selectivity

These rows time direct Rust library calls with a precomputed `IdPrefilter::DenseBitmap`. Bitmap construction and exact ground truth are outside both timers. SQL, HTTP and FFI cannot reach this bitmap path. SQL uses an allowed-ID set, and the HTTP and FFI vector endpoints do not take this filter. Section 4 separately measures SQL.

The archived `leaks` field counts serial hits outside the supplied bitmap. It does not test tenant isolation or row-level security. Batch throughput is a separate measurement. The updated runner checks every serial and batch hit after timing and records both counts alongside their sum.

| Selectivity | Config | Recall@10 | Serial P50 (ms) | Serial P99 (ms) | 16T QPS | Reported misses |
|---:|---|---:|---:|---:|---:|---:|
| **1%** | **TrajectDB ACORN** (`DenseBitmap`, `nprobe=32`) | **1.0000** | 5.10 | 7.80 | 2,719 | 0 |
| **10%** | **TrajectDB ACORN** (`DenseBitmap`, `nprobe=32`) | **0.9930** | 3.73 | 5.51 | **4,064** | 0 |
| **99%** | **TrajectDB ACORN** (`DenseBitmap`, `nprobe=32`) | 0.9330 | **1.27** | **1.90** | **10,488** | 0 |

These rows measure a Rust index using an already prepared bitmap. They do not measure TrajectDB server throughput.

---

## 4. End-to-End Hybrid SQL (`100,000 × 768d`, `query_cache_hits == 0` Verified)

- **`ORDER BY COSINE_DISTANCE(...) LIMIT 10`:** P50 **5.19 ms** | P95 **6.75 ms** | P99 **7.36 ms**
- **`WHERE project_id = ... ORDER BY COSINE_DISTANCE(...) LIMIT 10` (10% selectivity):** P50 **25.76 ms** | P95 **27.84 ms** | P99 **28.00 ms**
- **`WHERE project_id = ... ORDER BY RRF(BM25_SCORE(...), COSINE_DISTANCE(...)) DESC LIMIT 10` (10% Hybrid RRF):** P50 **40.95 ms** | P95 **42.80 ms** | P99 **43.46 ms**
