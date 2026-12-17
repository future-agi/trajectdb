# 5-Benchmark Scorecards (`c4a-standard-16`)

The five benchmarks below were executed live on identical **16-vCPU ARM64 GCP `c4a-standard-16`** hardware (ARM Neoverse-V2, 64 GiB RAM, `hyperdisk-balanced`) with **`enable_query_cache = false`** (`query_cache_hits == 0` verified), per-query OS page-cache drops (`sync && echo 3 > /proc/sys/vm/drop_caches`) for cold measurements, and result-parity checks where the artifact records them (TPC-H `21 / 22` non-empty results PASS with `Q11` empty, JSONBench `5 / 5` exact, ClickBench sweep parity `UNVERIFIED`, SearchBench full-scale `NO_ORACLE`). The concurrent soak and cluster rows come from the committed `GCP n2d-standard-32` artifacts.

Figures are taken from the committed artifacts: [SearchBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md), [ClickBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/clickbench/gcp_100m_c4a_standard_16.json), [TPC-H](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/gcp_sf10_c4a_standard_16.json) ([scorecard](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/SCORECARD_SF10_GCP.md)), [JSONBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/jsonbench/gcp_100m_c4a_standard_16.json) ([scorecard](https://github.com/future-agi/trajectdb/blob/main/benchmarks/jsonbench/SCORECARD_100M_GCP.md)), [VectorDBBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/ann/gcp_cohere_1m_c4a_standard_16.json), [soak](https://github.com/future-agi/trajectdb/blob/main/benchmarks/soak/gcp_soak_64_n2d_standard_32.json) and [cluster](https://github.com/future-agi/trajectdb/blob/main/benchmarks/cluster/gcp_multinode_n2d_standard_32.json).

---

## 1. Unified Summary

| Benchmark | Scale | TrajectDB Verified Result | Reference Competitor | Verdict |
|---|---:|---|---|---|
| **SearchBench (Log / Text Search)** | **1B rows** | **57 / 57 shared queries won** (`.ctidx` + SIMD + FST) | Published Datadog BYOC 0.1.36 (AWS `m8gd.4xlarge` + S3) | **`57 / 57` Cold & Hot on the shared suite** (cold excludes the per-query metadata mount; full overlap `68 / 77` Cold, `72 / 77` Hot) |
| **ClickBench (OLAP Web Analytics)** | **100M rows** | **4.206 s Hot Sum / 43.43 s Cold** | DuckDB 2.0.1, same VM (`9.627 s` Hot / `67.95 s` Cold) | **`34 / 43` Hot · `36 / 43` Cold Wins** (parity `UNVERIFIED`) |
| **Official TPC-H (22Q Multi-Join)** | **SF10 (86.6M rows)** | **0.766 s Hot (`25.37 ms` geomean) / 16.08 s Cold** | DuckDB 2.0.1, same VM (`1.340 s` Hot / `22.41 s` Cold) | **`20 / 22` Hot Wins (`1.75x`) · `20 / 22` Cold Wins (`1.39x`)** |
| **JSONBench (Bluesky Firehose)** | **100M docs** | **0.716 s Hot / 5.25 s Cold** | DuckDB 2.0.1, same VM (`2.937 s` Hot / `43.23 s` Cold, shredded `STRUCT`); published ClickHouse 25.11 on AWS `m6i.8xlarge` (`0.810 s` Hot / `5.826 s` Cold) | **`5 / 5` vs same-VM DuckDB** · `3 / 5` Hot, `2 / 5` Cold vs published ClickHouse |
| **VectorDBBench (Cohere 768-d)** | **1M vectors** | **9,738 QPS @ 0.958 Recall@10** (`.tivf` Block-256 FWHT) | Dedicated Vector DBs (Qdrant, LanceDB; same VM) | **Embedded index; SQL vector / hybrid medians `5.19 ms` / `40.95 ms`** (100,000-row SQL sample) |
| **64-Client Live Concurrent Soak** (`n2d-standard-32`) | **64 readers + 2 writers + live compactor** | **9,745 uncached queries (`643.4 QPS`) + 280k rows + 3,850 128-d spans + 24 live compactions** | `query_cache = OFF`, exact consistency | **`0` Errors · Exact Consistency Verified** |
| **Multi-Process Cluster** (`n2d-standard-32`) | **2 shards + coordinator, 32 clients** | **`70,823.2 spans/s` ingest · `53,025` queries (`3,532.3 QPS`, P50 `8.827 ms`, P99 `13.589 ms`)** | Coordinator + 2 shards *(`coord_query_cache_hits_delta = 0`)* | **`0` Errors · Exact Scatter-Gather Parity (`50,000`)** |

---

## 2. Official TPC-H SF10 — `20 / 22` Hot and Cold Wins vs DuckDB 2.0.1

- **Dataset:** 86,586,082 total rows (`lineitem`: 59,986,052 rows) across all 8 official TPC-H tables (`dbgen sf=10`).
- **Storage:** TrajectDB Co-Part (`P=64`): **`2.01 GiB`** vs DuckDB 2.0.1 **`2.82 GiB`** (**28.7% smaller**).
- **Strict Comparison:** Even against DuckDB 2.0.1's strictest persistent-connection baseline (`1.340 s` Hot Sum / `49.27 ms` Hot Geomean — zero per-query connection overhead), TrajectDB wins **`20 / 22` Hot queries** (`0.766 s` Hot Sum = **1.75x faster**, `25.37 ms` Hot Geomean = **1.94x faster**) and **`20 / 22` Cold queries** (`16.075 s` vs `22.411 s` = **1.39x faster**).

| QID | Rows | DuckDB 2.0.1 Cold (ms) | TrajectDB Cold (ms) | Cold Ratio | DuckDB 2.0.1 Hot (ms) | TrajectDB Hot (ms) | Hot Ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| Q01 | 4 | 1096.09 | **572.43** | **1.91x** | 66.63 | **32.38** | **2.06x** |
| Q02 | 100 | 86.32 | **76.72** | **1.13x** | 18.56 | **15.39** | **1.21x** |
| Q03 | 10 | 1176.25 | **901.65** | **1.30x** | 52.66 | **16.21** | **3.25x** |
| Q04 | 5 | 844.97 | **649.66** | **1.30x** | 61.17 | **10.27** | **5.95x** |
| Q05 | 5 | 1298.21 | **1189.34** | **1.09x** | 53.26 | **26.47** | **2.01x** |
| Q06 | 1 | 1040.06 | **463.29** | **2.24x** | 18.86 | **2.48** | **7.61x** |
| Q07 | 4 | 1482.65 | **1196.62** | **1.24x** | 51.52 | **46.79** | **1.10x** |
| Q08 | 2 | 1696.04 | **1454.64** | **1.17x** | 52.99 | **31.31** | **1.69x** |
| Q09 | 175 | 1923.91 | **1558.58** | **1.23x** | 154.79 | **123.17** | **1.26x** |
| Q10 | 20 | 1337.48 | **981.56** | **1.36x** | 83.85 | **44.29** | **1.89x** |
| Q11 | 0 | 73.49 | **42.40** | **1.73x** | **10.38** | 19.55 | 0.53x |
| Q12 | 2 | 1063.55 | **731.43** | **1.45x** | 49.49 | **26.74** | **1.85x** |
| Q13 | 46 | 589.02 | **455.84** | **1.29x** | 166.42 | **94.62** | **1.76x** |
| Q14 | 1 | 1195.55 | **735.97** | **1.62x** | 37.60 | **10.80** | **3.48x** |
| Q15 | 1 | 1150.80 | **727.76** | **1.58x** | 30.30 | **22.41** | **1.35x** |
| Q16 | 27840 | **70.19** | 80.15 | 0.88x | **52.56** | 58.40 | 0.90x |
| Q17 | 1 | 1122.42 | **779.28** | **1.44x** | 43.05 | **12.04** | **3.57x** |
| Q18 | 100 | 756.45 | **715.02** | **1.06x** | 129.02 | **66.95** | **1.93x** |
| Q19 | 1 | 1665.67 | **933.86** | **1.78x** | 30.51 | **15.91** | **1.92x** |
| Q20 | 1804 | 1410.57 | **767.61** | **1.84x** | 45.84 | **15.04** | **3.05x** |
| Q21 | 100 | 1221.73 | **940.24** | **1.30x** | 100.17 | **44.34** | **2.26x** |
| Q22 | 7 | **109.55** | 120.94 | 0.91x | 30.49 | **30.21** | **1.01x** |
| **SUM** | — | 22,410.98 | **16,075.02** | **1.39x (`20/22`)** | 1,340.12 | **765.77** | **1.75x (`20/22`)** |
| **GEOMEAN** | — | 729.70 | **534.63** | **1.36x** | 49.27 | **25.37** | **1.94x** |

---

## 3. Live 64-Client Concurrent Mixed Read / Write / Compaction / Hybrid Vector Soak

Executed via `examples/concurrent_soak_bench.rs` on `n2d-standard-32` with **`enable_query_cache = false`** (every single query executes live columnar/search scans):

- **Concurrency:** 64 concurrent client reader threads (24 analytical `GROUP BY`, 24 filtered `COUNT(DISTINCT)` range scans, 16 hybrid `RRF(BM25_SCORE, COSINE_DISTANCE)` 128-d vector queries) + 2 continuous writers + 1 background `compact_table` compactor for `15.147 s`.
- **Throughput:** **`9,745` uncached queries (`643.4 QPS`)** + **`280,000` live columnar event rows** + **`3,850` live 128-d vector spans** + **`24` live table compactions**.
- **Correctness:** **`0` errors**, **monotonic row visibility verified**, and **exact final consistency verified** (`480,000` final rows and bit-exact `SUM(val)` with zero dropped or duplicated rows during live compaction).
- **Latencies (64 reader threads plus writers and compactor on 32 vCPUs, query cache OFF):**
  - Analytical `GROUP BY` (`6,719` queries): **P50 = `12.354 ms`** · P95 = `203.234 ms` · P99 = `283.868 ms`
  - Filtered Range `COUNT(DISTINCT)` (`1,878` queries): **P50 = `190.659 ms`** · P95 = `374.495 ms` · P99 = `635.117 ms`
  - Hybrid BM25 + 128-d Cosine Vector `RRF` (`1,148` queries): **P50 = `199.728 ms`** · P95 = `317.331 ms` · P99 = `584.559 ms`

---

## 4. Honest Caveats & Reproducibility

- **Cold Load Time:** DuckDB 2.0.1 loads SF10 Parquet faster (`13.71 s` vs TrajectDB Co-Part `20.67 s`) because TrajectDB runs full multi-codec `.ctseg` encoding (BP128 + ALP + lex-sorted FDBP + ZDF3 + PGM) during ingest to achieve `28.7%` smaller storage and `1.39x` faster Cold queries.
- **TPC-H Per-Query Gaps:** DuckDB 2.0.1 leads `Q11` Hot (`10.38 ms` vs `19.55 ms`), `Q16` Cold and Hot (`70.19 ms` vs `80.15 ms`, `52.56 ms` vs `58.40 ms`) and `Q22` Cold (`109.55 ms` vs `120.94 ms`), while TrajectDB wins Q22 Hot (`30.21 ms` vs `30.49 ms`). `Q11` returned 0 rows on both engines in this run.
- **Reproduce locally or on GCP** (the section 3 soak ran for about `15 s` on `n2d-standard-32`; results depend on hardware):
  <!-- illustrative -->
  ```bash
  RUSTFLAGS="-C target-cpu=native" cargo build --locked --release --example tpch_bench --example concurrent_soak_bench
  ./target/release/examples/concurrent_soak_bench --clients 64 --duration-secs 15 --init-rows 200000 --init-spans 4000
  ```
