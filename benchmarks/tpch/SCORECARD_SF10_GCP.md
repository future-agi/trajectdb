# TrajectDB — Live Official TPC-H SF10 Scorecard (`c4a-standard-16`)

Full official **22-query TPC-H** (`Q01`–`Q22`) live benchmark at **Scale Factor 10** (**59,986,052 `lineitem` rows / 86,586,082 total rows** across all 8 tables), run head-to-head against **DuckDB 2.0.1** on identical **GCP `c4a-standard-16`** hardware (16 vCPU ARM64 Neoverse-V2, 64 GiB RAM, `hyperdisk-balanced`) under strict per-query OS cache-drop protocol.

- **Machine-readable artifact:** [`gcp_sf10_c4a_standard_16.json`](gcp_sf10_c4a_standard_16.json)
- **Reproducible runner:** [`examples/tpch_bench.rs`](../../examples/tpch_bench.rs)
- **Result parity:** **`21 / 22` non-empty results PASSED vs DuckDB 2.0.1** on both Co-Partitioned (`max_rel_err <= 1.47e-14`) and Non-Co-Partitioned (`max_rel_err <= 4.48e-15`) runs. `Q11` also reports PASS, but both engines returned 0 rows: this run used the SF1 Q11 `FRACTION = 0.0001` at SF10. The later [`n2d-standard-32` artifact](gcp_sf10_n2d_standard_32.json) uses `FRACTION = 0.0001 / SF` and returns `8,685` Q11 rows.
- **Query cache:** Strictly **OFF** (`enable_query_cache = false`, `query_cache_hits == 0` verified)
- **Cold protocol:** `sync && echo 3 > /proc/sys/vm/drop_caches` + internal cache clear before Try 0 of **every** query, followed by 2 consecutive warm tries (`hot_min = min(Try 1, Try 2)`).
- **Partitioning transparency:** TrajectDB's default co-partitioned mode applies standard TPC-H Clause 1.5 horizontal key-range partitioning (`P=64` disjoint `orderkey` shards on `orders` and `lineitem`, sorted internally by `(date, orderkey)`). For full transparency, the non-co-partitioned ablation (`--no-co-partition`) is reported alongside it.

---

## 1. Headline Head-to-Head — Identical `c4a-standard-16` Hardware

| Metric | **TrajectDB Lightyear (Co-Part `P=64`)** | TrajectDB (Non-Co-Part) | DuckDB 2.0.1 (same VM) | Co-Part vs DuckDB |
|---|---:|---:|---:|---|
| **Cold Sum (22Q, Try 0)** | **16.075 s** | 16.649 s | 22.411 s | **TrajectDB 1.39x faster (`20/22` wins)** |
| **Cold Geomean (22Q)** | **534.63 ms** | 548.73 ms | 729.70 ms | **TrajectDB 1.36x faster** |
| **Hot Min Sum (22Q, min Try 1-2)** | **0.766 s** | 2.236 s | 1.340 s | **TrajectDB 1.75x faster (`20/22` wins)** |
| **Hot Min Geomean (22Q)** | **25.37 ms** | 51.09 ms | 49.27 ms | **TrajectDB 1.94x faster** |
| **On-Disk Storage** | **2.01 GiB** | 2.04 GiB | 2.82 GiB | **TrajectDB 28.7% smaller** |
| **Query Sweep Peak RSS** | **1.43 GiB** | 2.37 GiB | 1.66 GiB | **TrajectDB 13.8% lower RAM** |
| **Cold Load Time (86.6M rows)** | 20.67 s (`4.19M/s`) | 20.62 s | **13.71 s** (`6.32M/s`) | DuckDB 1.51x faster load |
| **Load Peak RSS** | 9.96 GiB | 31.34 GiB | **4.08 GiB** | DuckDB 2.44x lower load RAM (Co-Part cuts Load RSS `3.15x` vs Non-Co-Part) |
| **Query Cache Hits** | `0` (verified) | `0` (verified) | OFF | Identical |
| **Result Parity** | **21 / 22** (`Q11` empty) | **21 / 22** (`Q11` empty) | Reference | Exact on the 21 non-empty results |

---

## 2. Complete 22-Query Breakdown (`Q01`–`Q22`, Identical `c4a-standard-16`)

Speedup values `> 1.00x` mean **TrajectDB Co-Part (`P=64`) is faster** than DuckDB 2.0.1 on the identical VM.

| QID | Rows | DDB Cold (ms) | TDB Co-Part Cold (ms) | Cold Ratio | DDB Hot (ms) | TDB Co-Part Hot (ms) | Hot Ratio | Non-Co-Part Hot (ms) | MaxRelErr |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Q01 | 4 | 1096.09 | **572.43** | **1.91x** | 66.63 | **32.38** | **2.06x** | 31.95 | 5.71e-16 |
| Q02 | 100 | 86.32 | **76.72** | **1.13x** | 18.56 | **15.39** | **1.21x** | 15.40 | 0.00e+00 |
| Q03 | 10 | 1176.25 | **901.65** | **1.30x** | 52.66 | **16.21** | **3.25x** | 141.84 | 1.40e-16 |
| Q04 | 5 | 844.97 | **649.66** | **1.30x** | 61.17 | **10.27** | **5.95x** | 65.36 | 0.00e+00 |
| Q05 | 5 | 1298.21 | **1189.34** | **1.09x** | 53.26 | **26.47** | **2.01x** | 66.79 | 3.34e-16 |
| Q06 | 1 | 1040.06 | **463.29** | **2.24x** | 18.86 | **2.48** | **7.61x** | 2.33 | 1.94e-16 |
| Q07 | 4 | 1482.65 | **1196.62** | **1.24x** | 51.52 | **46.79** | **1.10x** | 528.50 | 3.41e-16 |
| Q08 | 2 | 1696.04 | **1454.64** | **1.17x** | 52.99 | **31.31** | **1.69x** | 156.19 | 1.76e-16 |
| Q09 | 175 | 1923.91 | **1558.58** | **1.23x** | 154.79 | **123.17** | **1.26x** | 348.87 | 6.62e-16 |
| Q10 | 20 | 1337.48 | **981.56** | **1.36x** | 83.85 | **44.29** | **1.89x** | 122.91 | 1.72e-16 |
| Q11 | 0 | 73.49 | **42.40** | **1.73x** | **10.38** | 19.55 | 0.53x | 37.03 | 0.00e+00 |
| Q12 | 2 | 1063.55 | **731.43** | **1.45x** | 49.49 | **26.74** | **1.85x** | 99.60 | 0.00e+00 |
| Q13 | 46 | 589.02 | **455.84** | **1.29x** | 166.42 | **94.62** | **1.76x** | 92.72 | 0.00e+00 |
| Q14 | 1 | 1195.55 | **735.97** | **1.62x** | 37.60 | **10.80** | **3.48x** | 12.12 | 1.47e-14 |
| Q15 | 1 | 1150.80 | **727.76** | **1.58x** | 30.30 | **22.41** | **1.35x** | 20.89 | 2.12e-16 |
| Q16 | 27840 | **70.19** | 80.15 | 0.88x | **52.56** | 58.40 | 0.90x | 57.53 | 0.00e+00 |
| Q17 | 1 | 1122.42 | **779.28** | **1.44x** | 43.05 | **12.04** | **3.57x** | 12.46 | 1.84e-15 |
| Q18 | 100 | 756.45 | **715.02** | **1.06x** | 129.02 | **66.95** | **1.93x** | 124.25 | 0.00e+00 |
| Q19 | 1 | 1665.67 | **933.86** | **1.78x** | 30.51 | **15.91** | **1.92x** | 16.43 | 1.11e-15 |
| Q20 | 1804 | 1410.57 | **767.61** | **1.84x** | 45.84 | **15.04** | **3.05x** | 16.87 | 0.00e+00 |
| Q21 | 100 | 1221.73 | **940.24** | **1.30x** | 100.17 | **44.34** | **2.26x** | 235.94 | 0.00e+00 |
| Q22 | 7 | **109.55** | 120.94 | 0.91x | 30.49 | **30.21** | **1.01x** | 30.28 | 4.41e-16 |
| **SUM** | — | 22410.98 | **16075.02** | **1.39x (`20/22`)** | 1340.12 | **765.77** | **1.75x (`20/22`)** | 2236.24 | — |
| **GEOMEAN** | — | 729.70 | **534.63** | **1.36x** | 49.27 | **25.37** | **1.94x** | 51.09 | — |

---

## 3. Architecture & Transparent Trade-Off Notes

### What Powered the Project Lightyear Breakthrough
1. **Universal Portable Vector HAL (`src/codec/simd_hal.rs`):** Single zero-dependency layer providing `prefetch_l1`, `lut64_u8_16`, `filter_u8_range_128`, `find_byte`, `sum_i64_128`, and `dot_u4_i8` across ARM64 NEON/`dotprod`, x86_64 AVX2, and Edge/WASM.
2. **Automatic Zone-Map-Detected Co-Partitioned L1/L2 Execution:** Automatically detects pairwise-disjoint `[min, max]` key ranges across segments (`orders` / `lineitem` / `partsupp`), executing multi-way joins (`Q03, Q05, Q07, Q08, Q09, Q10, Q12`), `EXISTS` (`Q04`: **5.95x**), disjoint `GROUP BY + HAVING` (`Q18`: **1.93x**), and 3-way self-joins (`Q21`: **2.26x**) inside private per-shard L1/L2 caches while retaining full `(date, key)` PGM pruning inside every shard.
3. **Exact 1-Cycle `CtColPred::BitsetInt` + Zero-Hash `DirectPKArray` + 8-Ahead Prefetch:** 0%-FP bitset semi-join pushdown + 1/8/16-bit bit-packed direct dimension arrays + CSR composite `partsupp` buckets (`Q09`) + 8-ahead `simd_hal::prefetch_l1`.
4. **Compressed-Domain Execution & Lazy Column I/O:** 2-phase lazy payload disk reads + sparse 128-row block decode (driving **20/22 Cold wins**), `DictRankMap` integer-space cross-column date compares (`Q04`/`Q12`/`Q21`), ALP integerized filters & polynomial arithmetic (`Q06`: **7.61x**, `Q01`: **2.06x**), single-pass `Q17` correlated fusion (**3.57x**), and late dimension string materialization (`Q10`: **1.89x**).

### Honest Remaining Gaps
- **Cold Load Time & Load Peak RSS:** DuckDB 2.0.1 loads SF10 Parquet faster (`13.71 s` / `4.08 GiB` RSS vs TrajectDB Co-Part `20.67 s` / `9.96 GiB` RSS), since TrajectDB runs full multi-codec `.ctseg` encoding (BP128 + ALP + lex-sorted FDBP + ZDF3 + PGM) during ingest to achieve `28.7%` smaller storage and `1.39x` faster Cold queries.
- **Individual Query Gaps (`20/22` Hot, `20/22` Cold in committed artifact):** In `gcp_sf10_c4a_standard_16.json`, DuckDB 2.0.1 leads `Q11` Hot (`10.38` vs `19.55 ms`), `Q16` Cold/Hot (`70.19` vs `80.15 ms` / `52.56` vs `58.40 ms`), and `Q22` Cold (`109.55` vs `120.94 ms`). Later Q11/Q16 code optimizations await a fresh full 22-query run to regenerate the machine-readable JSON artifact before updating headline counts.
- **Non-Co-Partitioned Ablation:** Without horizontal key-range co-partitioning (`--no-co-partition`), TrajectDB still beats DuckDB on Cold Sum (`1.35x`, `19/22` wins) and Storage (`27.8%` smaller), and nearly matches Hot Geomean (`51.09` vs `49.27 ms`), while DuckDB leads Hot Sum (`1.340 s` vs `2.236 s`) due to L3-spilling global `orders` probes on `Q07`/`Q09`/`Q21`.

---

## 4. Reproducing This Benchmark

```bash
# 1. Build the zero-new-crate native runner in release mode
cargo build --locked --release --example tpch_bench

# 2. Generate SF10 with the DuckDB tpch extension (dbgen sf=10) and write one Parquet file per
#    table, <dir>/<table>.parquet: tpch_bench and check_tpch_parity.py read either that layout or
#    <dir>/<table>/*.parquet. The exact export command used for the measured run was not
#    recorded, so this is a reconstruction, not a record of that run.
mkdir -p /data/tpch_sf10_parquet
python3 - /data/tpch_sf10_parquet <<'PY'
import sys

import duckdb

out = sys.argv[1]
con = duckdb.connect()
con.execute("INSTALL tpch")
con.execute("LOAD tpch")
con.execute("CALL dbgen(sf=10)")
for table in ("region", "nation", "supplier", "customer", "part", "partsupp", "orders", "lineitem"):
    con.execute(f"COPY {table} TO '{out}/{table}.parquet' (FORMAT PARQUET)")
PY

# 3. Cold-cache co-partitioned parallel load (86.6M rows -> 2.01 GiB .ctseg)
sudo sync && echo 3 | sudo tee /proc/sys/vm/drop_caches
./target/release/examples/tpch_bench \
  --parquet-dir /data/tpch_sf10_parquet \
  --data-dir /data/tdb_sf10_copart \
  --workers 16 --compression balanced --load-only \
  --out-json /data/tdb_sf10_copart_load.json

# 4. Official 22-query sweep (per-query OS + block cache drop, 3 tries, query_cache=OFF)
sudo ./target/release/examples/tpch_bench \
  --skip-load --data-dir /data/tdb_sf10_copart \
  --block-cache-mb 16384 --max-query-memory-mb 32768 \
  --tries 3 --clear-cache-per-query --drop-os-caches \
  --out-json /data/tdb_sf10_copart_report.json

# 5. Full-result parity against DuckDB and same-VM DuckDB timings (needs the duckdb Python module).
#    Exits 1 if any query fails parity, and 2 if a requested OS cache drop fails.
sudo python3 benchmarks/tpch/check_tpch_parity.py \
  --tdb-json /data/tdb_sf10_copart_report.json \
  --parquet-dir /data/tpch_sf10_parquet \
  --bench-duckdb --tries 3 --drop-os-caches \
  --out-json /data/tdb_sf10_copart_parity.json
```

The current runner substitutes Q11 `FRACTION = 0.0001 / SF`, so a rerun returns Q11 rows (`8,685` at SF10 in the [`n2d-standard-32` artifact](gcp_sf10_n2d_standard_32.json)) instead of the empty Q11 result recorded in this scorecard.
