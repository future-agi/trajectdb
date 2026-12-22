# 5-Benchmark Scorecards (`c4a-standard-16`)

The five benchmarks below were executed live on identical **16-vCPU ARM64 GCP `c4a-standard-16`** hardware (ARM Neoverse-V2, 64 GiB RAM, `hyperdisk-balanced`) with **`enable_query_cache = false`** (`query_cache_hits == 0` verified), per-query OS page-cache drops (`sync && echo 3 > /proc/sys/vm/drop_caches`) for cold measurements, and result-parity checks where the artifact records them (TPC-H `22 / 22` PASS with `Q11` `FRACTION = 0.0001 / SF` returning `8,685` rows, JSONBench `5 / 5` exact, ClickBench sweep parity `UNVERIFIED`, SearchBench full-scale `NO_ORACLE`). The concurrent soak and cluster rows come from the committed `GCP n2d-standard-32` artifacts.

Figures are taken from the committed artifacts: [SearchBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md), [ClickBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/clickbench/gcp_100m_c4a_standard_16.json), [TPC-H](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json) ([3-repeat & fair-protocol summary](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/runs/2026-12-15-c4a/README.md), [scorecard](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/SCORECARD_SF10_GCP.md)), [JSONBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/jsonbench/gcp_100m_c4a_standard_16.json) ([scorecard](https://github.com/future-agi/trajectdb/blob/main/benchmarks/jsonbench/SCORECARD_100M_GCP.md)), [VectorDBBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/ann/gcp_cohere_1m_c4a_standard_16.json), [soak](https://github.com/future-agi/trajectdb/blob/main/benchmarks/soak/gcp_soak_64_n2d_standard_32.json) and [cluster](https://github.com/future-agi/trajectdb/blob/main/benchmarks/cluster/gcp_multinode_n2d_standard_32.json).

---

## 1. Unified Summary

| Benchmark | Scale | TrajectDB Verified Result | Reference Competitor | Verdict |
|---|---:|---|---|---|
| **SearchBench (Log / Text Search)** | **1B rows** | **57 / 57 shared queries won** (`.ctidx` + SIMD + FST) | Published Datadog BYOC 0.1.36 (AWS `m8gd.4xlarge` + S3) | **`57 / 57` Cold & Hot on the shared suite** (historical run from an unrecorded earlier commit, not re-measured; cold excludes the per-query metadata mount; full overlap `68 / 77` Cold, `72 / 77` Hot) |
| **ClickBench (OLAP Web Analytics)** | **100M rows** | **4.206 s Hot Sum / 43.43 s Cold** | DuckDB 2.0.1, same VM (`9.627 s` Hot / `67.95 s` Cold) | **`34 / 43` Hot · `36 / 43` Cold Wins** (parity `UNVERIFIED`). The cold and hot sums and these counts include Q28, whose time comes from a build that keyed Q28's fast path on the exact benchmark regex string. |
| **[Derived from TPC-H (22Q Multi-Join)](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json)** | **SF10 (86.6M rows)** | **0.802 s Hot (`26.06 ms` geomean) / 15.651 s Cold** | DuckDB 2.0.1, same VM (`1.485 s` Hot / `22.338 s` Cold) | **`21 / 22` Hot Wins (`1.85x`) · `21 / 22` Cold Wins (`1.43x`)** across all 3 repeats (`22 / 22` PASS, `Q11 = 8,685` rows; DuckDB faster on `Q15` Hot and `Q22` Cold; documented protocol, not significance-tested) |
| **JSONBench (Bluesky Firehose)** | **100M docs** | **0.716 s Hot / 5.25 s Cold** | DuckDB 2.0.1, same VM (`2.937 s` Hot / `43.23 s` Cold, shredded `STRUCT`); published ClickHouse 25.11 on AWS `m6i.8xlarge` (`0.810 s` Hot / `5.826 s` Cold) | **`5 / 5` vs same-VM DuckDB** · `3 / 5` Hot, `2 / 5` Cold vs published ClickHouse |
| **VectorDBBench (Cohere 768-d)** | **1M vectors** | **9,738 QPS @ 0.958 Recall@10** (`.tivf` Block-256 FWHT, embedded in-process index) | None *(TrajectDB-only scorecard)* | **Embedded index; SQL vector / hybrid medians `5.19 ms` / `40.95 ms`** (100,000-row SQL sample) |
| **64-Client Live Concurrent Soak** (`n2d-standard-32`) | **64 readers + 2 writers + live compactor** | **9,745 queries (`643.4 QPS`) + 280k rows + 3,850 128-d spans + 24 live compactions** | None (standalone run; `query_cache: false`, no hit count recorded) | **`0` Errors** (the artifact records `exact_consistency_verified: true` but no code revision; see section 3) |
| **Multi-Process Cluster** (`n2d-standard-32`) | **2 shards + coordinator, 32 clients** | **`70,823.2 spans/s` ingest · `53,025` queries (`3,532.3 QPS`, P50 `8.827 ms`, P99 `13.589 ms`)** | Coordinator + 2 shards *(`coord_query_cache_hits_delta = 0`)* | **`0` Errors · Exact Scatter-Gather Parity (`50,000`)** |

The TPC-H row is derived from the TPC-H benchmark and is not comparable to published TPC-H results; see [Deviations from the TPC-H specification](tpch.md#deviations).

---

## 2. Derived from TPC-H SF10 vs DuckDB 2.0.1 — `21 / 22` Hot and `21 / 22` Cold Wins (15 December 2026, Repeat 1)

These results are derived from the TPC-H benchmark and are not comparable to published TPC-H results: the run does not follow the TPC-H specification and was not audited. See [Deviations from the TPC-H specification](tpch.md#deviations).

- **Dataset:** 86,586,082 total rows (`lineitem`: 59,986,052 rows) across all 8 TPC-H tables (`dbgen sf=10`).
- **Storage:** TrajectDB Co-Part (`P=64`): **`2.01 GiB`** (`2,158,235,432` bytes) vs DuckDB 2.0.1 **`2.61 GiB`** (`2,806,001,664` bytes, **23.1% smaller**).
- **Strict Comparison:** Against DuckDB 2.0.1's persistent-connection baseline (`1.485 s` Hot Sum / `56.02 ms` Hot Geomean — zero per-query connection overhead) in [`parity_rep1.json`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json), TrajectDB wins **`21 / 22` Hot queries** (`0.802 s` Hot Sum = **1.85x faster**, `26.06 ms` Hot Geomean = **2.15x faster**) and **`21 / 22` Cold queries** (`15.651 s` vs `22.338 s` = **1.43x faster**), with all 22 results matching (`Q11` uses `FRACTION = 0.0001 / SF` and returns `8,685` rows).

| QID | Rows | DuckDB 2.0.1 Cold (ms) | TrajectDB Cold (ms) | Cold Ratio | DuckDB 2.0.1 Hot (ms) | TrajectDB Hot (ms) | Hot Ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| Q01 | 4 | 1082.16 | **549.01** | **1.97x** | 63.92 | **31.24** | **2.05x** |
| Q02 | 100 | 98.03 | **83.21** | **1.18x** | 19.05 | **16.47** | **1.16x** |
| Q03 | 10 | 1148.30 | **878.66** | **1.31x** | 56.19 | **17.40** | **3.23x** |
| Q04 | 5 | 822.69 | **647.67** | **1.27x** | 69.84 | **10.66** | **6.55x** |
| Q05 | 5 | 1287.84 | **1171.13** | **1.10x** | 65.25 | **27.75** | **2.35x** |
| Q06 | 1 | 1036.80 | **430.04** | **2.41x** | 19.45 | **2.65** | **7.34x** |
| Q07 | 4 | 1464.96 | **1121.66** | **1.31x** | 57.01 | **51.37** | **1.11x** |
| Q08 | 2 | 1698.81 | **1434.61** | **1.18x** | 63.36 | **33.91** | **1.87x** |
| Q09 | 175 | 1906.88 | **1521.24** | **1.25x** | 165.73 | **133.13** | **1.24x** |
| Q10 | 20 | 1316.70 | **920.73** | **1.43x** | 94.82 | **50.55** | **1.88x** |
| Q11 | 8685 | 91.27 | **28.77** | **3.17x** | 25.57 | **6.05** | **4.23x** |
| Q12 | 2 | 1049.46 | **692.43** | **1.52x** | 52.89 | **27.62** | **1.91x** |
| Q13 | 46 | 597.45 | **459.38** | **1.30x** | 177.58 | **94.42** | **1.88x** |
| Q14 | 1 | 1187.30 | **712.54** | **1.67x** | 39.73 | **16.50** | **2.41x** |
| Q15 | 1 | 1156.98 | **715.22** | **1.62x** | **35.19** | 41.38 | 0.85x |
| Q16 | 27840 | 94.76 | **79.63** | **1.19x** | 74.09 | **48.14** | **1.54x** |
| Q17 | 1 | 1119.18 | **779.79** | **1.44x** | 44.92 | **12.46** | **3.61x** |
| Q18 | 100 | 757.81 | **720.96** | **1.05x** | 138.89 | **70.30** | **1.98x** |
| Q19 | 1 | 1664.40 | **862.73** | **1.93x** | 32.30 | **15.99** | **2.02x** |
| Q20 | 1804 | 1411.62 | **764.34** | **1.85x** | 48.25 | **16.16** | **2.99x** |
| Q21 | 100 | 1231.99 | **946.02** | **1.30x** | 109.45 | **47.38** | **2.31x** |
| Q22 | 7 | **112.82** | 131.63 | 0.86x | 31.89 | **30.87** | **1.03x** |
| **SUM** | — | 22,338.21 | **15,651.40** | **1.43x** (`21/22` wins) | 1,485.36 | **802.39** | **1.85x** (`21/22` wins) |
| **GEOMEAN** | — | 748.86 | **517.39** | **1.45x** | 56.02 | **26.06** | **2.15x** |

All 22 queries are valid in this run: `Q11` ran with `FRACTION = 0.0001 / SF` (`1e-05`) and returned `8,685` rows matching DuckDB 2.0.1. Across all three documented-protocol repeats ([`runs/2026-12-15-c4a/README.md`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/runs/2026-12-15-c4a/README.md)), TrajectDB was faster on `21 / 22` hot queries (slower on `Q15`) and `21 / 22` cold queries (slower on `Q22`). Under the 10-sample fair protocol in the same folder (comparing each query against the faster of dbgen-order and date-sorted DuckDB with a 95% bootstrap interval), TrajectDB wins `16 / 22` hot and `7` to `8` of `22` cold, and loses `5` hot and `14` cold. The documented-protocol counts are not significance-tested: `Q22` hot (`1.03x`) and `Q18` cold (`1.05x`) differ by a few percent. New runs classify each query as described in [Decide wins, ties and losses](tpch.md#verdicts).

---

## 3. Live 64-Client Concurrent Mixed Read / Write / Compaction / Hybrid Vector Soak

Executed via `examples/concurrent_soak_bench.rs` on `n2d-standard-32` with **`enable_query_cache = false`** (every single query executes live columnar/search scans):

- **Concurrency:** 64 concurrent client reader threads (24 analytical `GROUP BY`, 24 filtered `COUNT(DISTINCT)` range scans, 16 hybrid `RRF(BM25_SCORE, COSINE_DISTANCE)` 128-d vector queries) + 2 continuous writers + 1 background `compact_table` compactor for `15.147 s`.
- **Throughput:** **`9,745` uncached queries (`643.4 QPS`)** + **`280,000` live columnar event rows** + **`3,850` live 128-d vector spans** + **`24` live table compactions**.
- **Correctness:** **`0` errors**, and the artifact records `exact_consistency_verified: true` with `480,000` final event rows. The artifact records no code revision, so it does not show which version of the soak's checks ran. An older version compared the final `COUNT(*)` exactly but accepted the final `SUM(val)` within a `1e-9` relative tolerance, and checked concurrent reads only for result shape and a non-decreasing count in the first row. The current `examples/concurrent_soak_bench.rs` checks every aggregate read against per-tenant writer bounds and per-tenant non-decreasing counts, checks each range read for a tenant count and an average within bounds that follow from the generator, checks each hybrid read for span ids and scores that follow from the generator, and compares the final row count, `SUM(val)` (as a whole number of quarter units, with no tolerance), per-tenant totals and span count exactly. No committed artifact records that it came from the current version.
- **Latencies (64 reader threads plus writers and compactor on 32 vCPUs, query cache OFF):**
  - Analytical `GROUP BY` (`6,719` queries): **P50 = `12.354 ms`** · P95 = `203.234 ms` · P99 = `283.868 ms`
  - Filtered Range `COUNT(DISTINCT)` (`1,878` queries): **P50 = `190.659 ms`** · P95 = `374.495 ms` · P99 = `635.117 ms`
  - Hybrid BM25 + 128-d Cosine Vector `RRF` (`1,148` queries): **P50 = `199.728 ms`** · P95 = `317.331 ms` · P99 = `584.559 ms`

---

## 4. Honest Caveats & Reproducibility

- **Cold Load Time:** On the earlier measured `c4a-standard-16` load ([`gcp_sf10_c4a_standard_16.json`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/gcp_sf10_c4a_standard_16.json)), DuckDB 2.0.1 loaded SF10 Parquet faster (`13.71 s` vs TrajectDB Co-Part `20.67 s`) because TrajectDB runs full multi-codec `.ctseg` encoding (BP128 + ALP + lex-sorted FDBP + ZDF3 + PGM) during ingest to achieve smaller storage (`2.01 GiB` vs `2.61 GiB` in the 15 December run, `23.1%` smaller) and faster Cold queries (`1.43x`).
- **TPC-H Per-Query Gaps:** In [`parity_rep1.json`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json), DuckDB 2.0.1 leads `Q15` Hot (`35.19 ms` vs `41.38 ms`) and `Q22` Cold (`112.82 ms` vs `131.63 ms`). `Q22` Hot is within 3% (`30.87 ms` vs `31.89 ms`), which is below the 5% minimum difference that the [decision rule](tpch.md#verdicts) needs for a win. Under the 10-sample fair protocol against a date-sorted DuckDB copy, DuckDB leads `14` Cold and `5` Hot queries.
- **Reproduce locally or on GCP** (results depend on hardware): for the TPC-H SF10 run, follow [TPC-H reproduction](tpch.md#reproduction), which exports the SF10 Parquet tables, loads and queries them with `tpch_bench`, and checks the results against DuckDB with `benchmarks/tpch/check_tpch_parity.py`; section 4 of the [TPC-H scorecard](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/SCORECARD_SF10_GCP.md) lists the same steps with the `c4a-standard-16` settings (its export step is a reconstruction, and `Q11` uses `FRACTION = 0.0001 / SF` returning `8,685` rows). The block below reproduces only the section 3 soak, which ran for about `15 s` on `n2d-standard-32`:
  <!-- illustrative -->
  ```bash
  RUSTFLAGS="-C target-cpu=native" cargo build --locked --release --example concurrent_soak_bench
  ./target/release/examples/concurrent_soak_bench --clients 64 --duration-secs 15 --init-rows 200000 --init-spans 4000
  ```
