# TrajectDB — SF10 Scorecard Derived from TPC-H (`c4a-standard-16`)

> **Derived from TPC-H.** These results are derived from the TPC-H benchmark and are not comparable to published TPC-H results: the run does not follow the TPC-H specification and was not audited. The deviations are listed in [Deviations from the TPC-H specification](../../docs/benchmarks/tpch.md#deviations). TPC Benchmark and TPC-H are trademarks of the Transaction Processing Performance Council.

Results of a benchmark derived from TPC-H: all 22 TPC-H queries (`Q01`–`Q22`) at **Scale Factor 10** (**59,986,052 `lineitem` rows / 86,586,082 total rows** across all 8 tables), run head-to-head against **DuckDB 2.0.1** on identical **GCP `c4a-standard-16`** hardware (16 vCPU ARM64 Neoverse-V2, 62 GiB RAM, 250 GB `hyperdisk-balanced`, Ubuntu 24.04 kernel `7.0.0-1021-gcp`, `rustc 1.100.1`) under strict per-query OS cache-drop protocol on **15 December 2026**.

- **Machine-readable artifacts (15 December 2026, 3 documented-protocol repeats):** [`runs/2026-12-15-c4a/documented-protocol/parity_rep1.json`](runs/2026-12-15-c4a/documented-protocol/parity_rep1.json) (tables below), [`parity_rep2.json`](runs/2026-12-15-c4a/documented-protocol/parity_rep2.json), [`parity_rep3.json`](runs/2026-12-15-c4a/documented-protocol/parity_rep3.json), plus the 3-repeat & fair-protocol summary in [`runs/2026-12-15-c4a/README.md`](runs/2026-12-15-c4a/README.md).
- **Reproducible runner:** [`examples/tpch_bench.rs`](../../examples/tpch_bench.rs)
- **Result parity:** **`22 / 22` PASSED vs DuckDB 2.0.1** (`max_rel_err <= 7.00e-15` in repeat 1) across all 3 repeats. `Q11` uses the scale-factor-adjusted `FRACTION = 0.0001 / SF = 1e-05` and returns **`8,685` rows** (equal-value tie-groups normalized on col 1).
- **Query cache:** Strictly **OFF** (`enable_query_cache = false`, `query_cache_hits == 0` verified)
- **Cold protocol:** `sync && echo 3 > /proc/sys/vm/drop_caches` + internal cache clear before Try 0 of **every** query, followed by 2 consecutive warm tries (`hot_min = min(Try 1, Try 2)`).
- **Partitioning transparency:** TrajectDB's default co-partitioned mode applies standard TPC-H Clause 1.5 horizontal key-range partitioning (`P=64` disjoint `orderkey` shards on `orders` and `lineitem`, sorted internally by `(date, orderkey)`). For full transparency, the earlier [`gcp_sf10_c4a_standard_16.json`](gcp_sf10_c4a_standard_16.json) artifact records a non-co-partitioned ablation (`--no-co-partition`), cold load timing, and peak RSS on the same machine type (note: that earlier run used the SF1 Q11 `FRACTION = 0.0001` at SF10 and returned 0 rows on Q11).

---

## 1. Headline Head-to-Head — Identical `c4a-standard-16` Hardware (15 December 2026, Repeat 1)

| Metric | **TrajectDB (Co-Part `P=64`)** | DuckDB 2.0.1 (same VM) | TrajectDB vs DuckDB |
|---|---:|---:|---|
| **Cold Sum (22Q, Try 0)** | **15.651 s** | 22.338 s | **TrajectDB 1.43x faster (`21/22` wins)**; repeats 1–3: `15.651`–`15.655 s` vs `22.330`–`22.346 s` (`21/22` in every repeat) |
| **Cold Geomean (22Q)** | **517.39 ms** | 748.86 ms | **TrajectDB 1.45x faster** |
| **Hot Min Sum (22Q, min Try 1–2)** | **0.802 s** | 1.485 s | **TrajectDB 1.85x faster (`21/22` wins)**; repeats 1–3: `0.802`–`0.809 s` vs `1.478`–`1.485 s` (`21/22` in every repeat) |
| **Hot Min Geomean (22Q)** | **26.06 ms** | 56.02 ms | **TrajectDB 2.15x faster** |
| **On-Disk Storage** | **2.01 GiB** (`2,158,235,432` B) | 2.61 GiB (`2,806,001,664` B) | **TrajectDB 23.1% smaller** |
| **Query Cache Hits** | `0` (verified) | OFF | Identical |
| **Result Parity** | **22 / 22** (`Q11 = 8,685` rows) | Reference | Exact (`max_rel_err <= 7.00e-15`) |

- **Fair protocol (`runs/2026-12-15-c4a/README.md`):** Under the 10-cold / 10-hot fresh-process fair protocol compared against the faster of dbgen-order and date-sorted DuckDB (95% bootstrap CI), TrajectDB wins `16 / 22` Hot and `7 / 22` to `8 / 22` Cold, and loses `5 / 22` Hot and `14 / 22` Cold (against the dbgen-order DuckDB copy alone, TrajectDB is faster on `18 / 22` Cold and `19 / 22` Hot).
- **Load timing, peak RSS, and `--no-co-partition` ablation (earlier `c4a-standard-16` run, [`gcp_sf10_c4a_standard_16.json`](gcp_sf10_c4a_standard_16.json)):** Because the 15 December query sweeps ran `--skip-load`, TrajectDB load time and peak RSS were not re-recorded (`load_secs: null`; DuckDB loaded SF10 in `14.72 s` in repeat 1). On the earlier measured `c4a-standard-16` load (`gcp_sf10_c4a_standard_16.json`), DuckDB loaded faster (`13.71 s` / `4.08 GiB` load RSS vs TrajectDB Co-Part `20.67 s` / `9.96 GiB` load RSS; Non-Co-Part `20.62 s` / `31.34 GiB`), TrajectDB Co-Part used `1.43 GiB` query sweep peak RSS vs DuckDB `1.66 GiB` (Non-Co-Part `2.37 GiB`), and Non-Co-Part recorded `16.649 s` Cold / `2.236 s` Hot.

---

## 2. Complete 22-Query Breakdown (`Q01`–`Q22`, Identical `c4a-standard-16`, Repeat 1)

Speedup values `> 1.00x` mean **TrajectDB Co-Part (`P=64`) is faster** than DuckDB 2.0.1 on the identical VM. All figures below come from [`runs/2026-12-15-c4a/documented-protocol/parity_rep1.json`](runs/2026-12-15-c4a/documented-protocol/parity_rep1.json).

| QID | Rows | DDB Cold (ms) | TDB Cold (ms) | Cold Ratio | DDB Hot (ms) | TDB Hot (ms) | Hot Ratio | MaxRelErr |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q01 | 4 | 1082.16 | **549.01** | **1.97x** | 63.92 | **31.24** | **2.05x** | 4.00e-16 |
| Q02 | 100 | 98.03 | **83.21** | **1.18x** | 19.05 | **16.47** | **1.16x** | 0.00e+00 |
| Q03 | 10 | 1148.30 | **878.66** | **1.31x** | 56.19 | **17.40** | **3.23x** | 1.00e-16 |
| Q04 | 5 | 822.69 | **647.67** | **1.27x** | 69.84 | **10.66** | **6.55x** | 0.00e+00 |
| Q05 | 5 | 1287.84 | **1171.13** | **1.10x** | 65.25 | **27.75** | **2.35x** | 3.00e-16 |
| Q06 | 1 | 1036.80 | **430.04** | **2.41x** | 19.45 | **2.65** | **7.34x** | 2.00e-16 |
| Q07 | 4 | 1464.96 | **1121.66** | **1.31x** | 57.01 | **51.37** | **1.11x** | 3.00e-16 |
| Q08 | 2 | 1698.81 | **1434.61** | **1.18x** | 63.36 | **33.91** | **1.87x** | 2.00e-16 |
| Q09 | 175 | 1906.88 | **1521.24** | **1.25x** | 165.73 | **133.13** | **1.24x** | 7.00e-16 |
| Q10 | 20 | 1316.70 | **920.73** | **1.43x** | 94.82 | **50.55** | **1.88x** | 2.00e-16 |
| Q11 | 8685 | 91.27 | **28.77** | **3.17x** | 25.57 | **6.05** | **4.23x** | 2.00e-16 |
| Q12 | 2 | 1049.46 | **692.43** | **1.52x** | 52.89 | **27.62** | **1.91x** | 0.00e+00 |
| Q13 | 46 | 597.45 | **459.38** | **1.30x** | 177.58 | **94.42** | **1.88x** | 0.00e+00 |
| Q14 | 1 | 1187.30 | **712.54** | **1.67x** | 39.73 | **16.50** | **2.41x** | 7.00e-15 |
| Q15 | 1 | 1156.98 | **715.22** | **1.62x** | **35.19** | 41.38 | 0.85x | 0.00e+00 |
| Q16 | 27840 | 94.76 | **79.63** | **1.19x** | 74.09 | **48.14** | **1.54x** | 0.00e+00 |
| Q17 | 1 | 1119.18 | **779.79** | **1.44x** | 44.92 | **12.46** | **3.61x** | 7.00e-16 |
| Q18 | 100 | 757.81 | **720.96** | **1.05x** | 138.89 | **70.30** | **1.98x** | 0.00e+00 |
| Q19 | 1 | 1664.40 | **862.73** | **1.93x** | 32.30 | **15.99** | **2.02x** | 6.00e-16 |
| Q20 | 1804 | 1411.62 | **764.34** | **1.85x** | 48.25 | **16.16** | **2.99x** | 0.00e+00 |
| Q21 | 100 | 1231.99 | **946.02** | **1.30x** | 109.45 | **47.38** | **2.31x** | 0.00e+00 |
| Q22 | 7 | **112.82** | 131.63 | 0.86x | 31.89 | **30.87** | **1.03x** | 4.00e-16 |
| **SUM** | — | 22338.21 | **15651.40** | **1.43x** (`21/22` wins) | 1485.36 | **802.39** | **1.85x** (`21/22` wins) | — |
| **GEOMEAN** | — | 748.86 | **517.39** | **1.45x** | 56.02 | **26.06** | **2.15x** | — |

All 22 queries are valid in this run: `Q11` ran with `FRACTION = 0.0001 / SF = 1e-05` and returned `8,685` rows matching DuckDB (`max_rel_err = 2.00e-16`). Across all three documented-protocol repeats (`parity_rep1.json`, `parity_rep2.json`, `parity_rep3.json`), TrajectDB was faster on `21 / 22` queries hot (DuckDB faster on `Q15`) and `21 / 22` queries cold (DuckDB faster on `Q22`). The documented-protocol counts are not significance-tested; see [`runs/2026-12-15-c4a/README.md`](runs/2026-12-15-c4a/README.md) for the 10-sample bootstrap fair-protocol verdicts. `python3 scripts/gen_tpch_tables.py --json benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json` prints the per-query table and summary directly from the JSON.

---

## 3. Architecture & Transparent Trade-Off Notes

### Execution Engine Architecture
1. **Universal Portable Vector HAL (`src/codec/simd_hal.rs`):** Single zero-dependency layer providing `prefetch_l1`, `lut64_u8_16`, `filter_u8_range_128`, `find_byte`, `sum_i64_128`, and `dot_u4_i8` across ARM64 NEON/`dotprod`, x86_64 AVX2, and Edge/WASM.
2. **Automatic Zone-Map-Detected Co-Partitioned L1/L2 Execution:** Automatically detects pairwise-disjoint `[min, max]` key ranges across segments (`orders` / `lineitem` / `partsupp`), executing multi-way joins (`Q03, Q05, Q07, Q08, Q09, Q10, Q12`), `EXISTS` (`Q04`: **6.55x**), disjoint `GROUP BY + HAVING` (`Q18`: **1.98x**), and 3-way self-joins (`Q21`: **2.31x**) inside private per-shard L1/L2 caches while retaining full `(date, key)` PGM pruning inside every shard.
3. **Exact 1-Cycle `CtColPred::BitsetInt` + Zero-Hash `DirectPKArray` + 8-Ahead Prefetch:** 0%-FP bitset semi-join pushdown + 1/8/16-bit bit-packed direct dimension arrays + CSR composite `partsupp` buckets (`Q09`) + 8-ahead `simd_hal::prefetch_l1`.
4. **Compressed-Domain Execution & Lazy Column I/O:** 2-phase lazy payload disk reads + sparse 128-row block decode (driving **`21 / 22` Cold wins** across all 3 documented-protocol repeats), `DictRankMap` integer-space cross-column date compares (`Q04`/`Q12`/`Q21`), ALP integerized filters & polynomial arithmetic (`Q06`: **7.34x**, `Q01`: **2.05x**), single-pass `Q17` correlated fusion (**3.61x**), and late dimension string materialization (`Q10`: **1.88x**).

### Honest Remaining Gaps
- **Cold Load Time & Load Peak RSS:** On the earlier measured `c4a-standard-16` load (`gcp_sf10_c4a_standard_16.json`), DuckDB 2.0.1 loaded SF10 Parquet faster (`13.71 s` / `4.08 GiB` RSS vs TrajectDB Co-Part `20.67 s` / `9.96 GiB` RSS), since TrajectDB runs full multi-codec `.ctseg` encoding (BP128 + ALP + lex-sorted FDBP + ZDF3 + PGM) during ingest to achieve smaller storage (`2.01 GiB` vs `2.61 GiB` in the 15 December run, `23.1%` smaller) and faster Cold queries (`1.43x`).
- **Individual Query Gaps (`21/22` Hot, `21/22` Cold in all 3 documented-protocol repeats):** In `parity_rep1.json`, DuckDB 2.0.1 leads `Q15` Hot (`35.19` vs `41.38 ms`, `0.85x`) and `Q22` Cold (`112.82` vs `131.63 ms`, `0.86x`). `Q22` Hot (`30.87` vs `31.89 ms`, `1.03x`) is within 3%, below the 5% minimum difference required by the permutation-test rule. Under the 10-sample fair protocol against a date-sorted DuckDB copy (`runs/2026-12-15-c4a/README.md`), DuckDB wins `14 / 22` Cold and `5 / 22` Hot queries because date-sorted DuckDB skips row groups outside date filters while TrajectDB reads each column of a matching segment in full.
- **Non-Co-Partitioned Ablation (earlier run, `gcp_sf10_c4a_standard_16.json`):** Without horizontal key-range co-partitioning (`--no-co-partition`), TrajectDB still beat DuckDB on Cold Sum (`1.35x`, `18 / 21` valid cold wins; Q11 returned 0 rows in that earlier run) and Storage (`27.8%` smaller), and nearly matched Hot Geomean (`51.09` vs `49.27 ms`), while DuckDB led Hot Sum (`1.340 s` vs `2.236 s`) due to L3-spilling global `orders` probes on `Q07`/`Q09`/`Q21`.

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

# 4. 22-query sweep (per-query OS + block cache drop, 3 tries, query_cache=OFF)
sudo ./target/release/examples/tpch_bench \
  --skip-load --data-dir /data/tdb_sf10_copart \
  --block-cache-mb 16384 --max-query-memory-mb 16384 \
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

The runner substitutes `Q11 FRACTION = 0.0001 / SF` (`1e-05` at SF10), returning `8,685` rows matching DuckDB as recorded in [`runs/2026-12-15-c4a/documented-protocol/parity_rep1.json`](runs/2026-12-15-c4a/documented-protocol/parity_rep1.json).
