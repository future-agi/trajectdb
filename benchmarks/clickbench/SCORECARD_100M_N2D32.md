# ClickBench 100M Verified Same-VM Scorecard (GCP `n2d-standard-32`)

- **Artifact:** [`gcp_100m_n2d_standard_32.json`](gcp_100m_n2d_standard_32.json)
- **Hardware:** GCP `n2d-standard-32` (32 vCPU AMD EPYC 7B13, 125 GiB RAM, Local SSD). Not recorded in this artifact, which has no hardware field and names `n2d-standard-32` only in its file name; the only committed hardware record for these `n2d-standard-32` runs is `hardware_spec` in [`gcp_1m_hot_n2d_standard_32.json`](../prod_200x_suite/gcp_1m_hot_n2d_standard_32.json)
- **Dataset:** Official ClickBench 100M (`99,997,497` rows across 100 Parquet partitions)
- **Comparator:** Same-VM DuckDB `2.0.1` (`18.10 GiB` `.duckdb`, `79.76 s` load) vs TrajectDB (`10.03 GiB`, 100 `.ctseg` segments; `load_secs: null` — TrajectDB load time was not captured in this `--skip-load` query sweep)
- **Cache policy:** SQL query cache `OFF` (`query_cache_hits = 0`); Linux OS page caches dropped (`echo 3 > /proc/sys/vm/drop_caches`) before every cold trial (`tries = 3`)
- **Parity verdict:** **43 / 43 PASS** (`34 EXACT`, `8 TIE_BREAK_MATCH`, `1 UNORDERED_LIMIT_MATCH` on Q17, `0 MISMATCH`, `0 ERROR`, `0 UNVERIFIED`; DuckDB verifier maps ClickBench `length()` UTF-8 bytes to `strlen()`, matching official ClickBench `queries.sql`)
- **Win counts:** TrajectDB shorter on **38 / 43 cold** and **36 / 43 hot** queries

## Per-Query Results

| QID | TDB Cold (ms) | DDB Cold (ms) | Cold Ratio | TDB Hot (ms) | DDB Hot (ms) | Hot Ratio | Rows | Parity |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Q00 | 48.23 | 66.87 | **1.39x** | 0.04 | 1.29 | **28.78x** | 1 | EXACT |
| Q01 | 36.84 | 237.40 | **6.44x** | 2.06 | 4.21 | **2.04x** | 1 | EXACT |
| Q02 | 200.14 | 540.66 | **2.70x** | 9.33 | 12.94 | **1.39x** | 1 | EXACT |
| Q03 | 559.20 | 680.00 | **1.22x** | 11.84 | 19.68 | **1.66x** | 1 | EXACT |
| Q04 | 604.83 | 757.07 | **1.25x** | 73.95 | 144.70 | **1.96x** | 1 | EXACT |
| Q05 | 637.22 | 1162.02 | **1.82x** | 106.97 | 143.52 | **1.34x** | 1 | EXACT |
| Q06 | 8.15 | 94.91 | **11.64x** | 0.57 | 1.70 | **2.97x** | 1 | EXACT |
| Q07 | 15.02 | 246.57 | **16.42x** | 4.74 | 5.35 | **1.13x** | 18 | EXACT |
| Q08 | 825.72 | 1151.45 | **1.39x** | 137.17 | 174.26 | **1.27x** | 10 | EXACT |
| Q09 | 1093.24 | 1622.13 | **1.48x** | 196.38 | 247.91 | **1.26x** | 10 | EXACT |
| Q10 | 581.43 | 962.78 | **1.66x** | 33.41 | 47.78 | **1.43x** | 10 | EXACT |
| Q11 | 598.62 | 1149.51 | **1.92x** | 38.30 | 51.65 | **1.35x** | 10 | EXACT |
| Q12 | 637.49 | 1178.05 | **1.85x** | 120.91 | 158.78 | **1.31x** | 10 | EXACT |
| Q13 | 1428.95 | 1943.02 | **1.36x** | 349.17 | 296.90 | 0.85x | 10 | EXACT |
| Q14 | 751.92 | 1433.69 | **1.91x** | 209.42 | 184.26 | 0.88x | 10 | EXACT |
| Q15 | 607.03 | 785.22 | **1.29x** | 85.32 | 175.84 | **2.06x** | 10 | EXACT |
| Q16 | 1321.11 | 1894.97 | **1.43x** | 237.29 | 411.54 | **1.73x** | 10 | EXACT |
| Q17 | 532.46 | 1807.45 | **3.39x** | 2.49 | 310.24 | **124.80x** | 10 | UNORDERED_LIMIT_MATCH |
| Q18 | 2719.89 | 3274.07 | **1.20x** | 394.61 | 771.74 | **1.96x** | 10 | EXACT |
| Q19 | 527.35 | 471.36 | 0.89x | 1.62 | 3.86 | **2.37x** | 4 | EXACT |
| Q20 | 3580.10 | 6737.99 | **1.88x** | 133.71 | 279.03 | **2.09x** | 1 | EXACT |
| Q21 | 4134.36 | 7549.15 | **1.83x** | 181.19 | 299.06 | **1.65x** | 10 | EXACT |
| Q22 | 6618.65 | 7965.66 | **1.20x** | 366.50 | 361.60 | 0.99x | 10 | EXACT |
| Q23 | 2229.73 | 713.09 | 0.32x | 57.66 | 35.15 | 0.61x | 10 | EXACT |
| Q24 | 435.62 | 290.93 | 0.67x | 10.50 | 11.88 | **1.13x** | 10 | TIE_BREAK_MATCH |
| Q25 | 585.36 | 1103.30 | **1.88x** | 19.36 | 51.50 | **2.66x** | 10 | EXACT |
| Q26 | 431.37 | 292.93 | 0.68x | 12.43 | 13.14 | **1.06x** | 10 | EXACT |
| Q27 | 3510.78 | 6877.98 | **1.96x** | 159.68 | 232.62 | **1.46x** | 25 | EXACT |
| Q28 | 3205.94 | 5431.45 | **1.69x** | 495.37 | 3706.09 | **7.48x** | 25 | EXACT |
| Q29 | 203.08 | 373.91 | **1.84x** | 8.56 | 20.99 | **2.45x** | 1 | EXACT |
| Q30 | 1237.57 | 2363.29 | **1.91x** | 103.80 | 153.65 | **1.48x** | 10 | TIE_BREAK_MATCH |
| Q31 | 3023.30 | 4086.73 | **1.35x** | 134.12 | 203.10 | **1.51x** | 10 | TIE_BREAK_MATCH |
| Q32 | 3074.16 | 3545.58 | **1.15x** | 725.41 | 933.79 | **1.29x** | 10 | TIE_BREAK_MATCH |
| Q33 | 4086.86 | 7049.80 | **1.72x** | 737.28 | 901.11 | **1.22x** | 10 | EXACT |
| Q34 | 4121.66 | 7031.43 | **1.71x** | 717.53 | 927.57 | **1.29x** | 10 | EXACT |
| Q35 | 377.93 | 585.64 | **1.55x** | 71.22 | 156.38 | **2.20x** | 10 | EXACT |
| Q36 | 73.11 | 140.94 | **1.93x** | 18.57 | 27.31 | **1.47x** | 10 | EXACT |
| Q37 | 31.42 | 107.52 | **3.42x** | 12.68 | 10.29 | 0.81x | 10 | EXACT |
| Q38 | 122.73 | 137.05 | **1.12x** | 11.58 | 12.13 | **1.05x** | 10 | TIE_BREAK_MATCH |
| Q39 | 161.50 | 215.66 | **1.34x** | 54.09 | 54.82 | **1.01x** | 10 | TIE_BREAK_MATCH |
| Q40 | 131.17 | 124.17 | 0.95x | 6.35 | 5.17 | 0.81x | 10 | TIE_BREAK_MATCH |
| Q41 | 106.13 | 112.69 | **1.06x** | 7.12 | 5.81 | 0.81x | 10 | TIE_BREAK_MATCH |
| Q42 | 68.34 | 108.28 | **1.58x** | 2.81 | 6.26 | **2.23x** | 10 | EXACT |
| **SUM** | **55285.71** | 84404.38 | **1.53x** | **6063.11** | 11576.59 | **1.91x** | — | 43/43 |
| **GEOMEAN** | **507.49** | 848.75 | **1.67x** | **36.40** | 63.52 | **1.74x** | — | — |
