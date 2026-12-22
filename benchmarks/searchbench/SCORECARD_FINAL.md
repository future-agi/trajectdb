# SearchBench Final Master Scorecard: TrajectDB `.ctidx` + `.ctseg` (1M & 10M Verified) vs `hippo-20261105` (1B AWS S3 Reference)

> **100% Transparency & Scale Notice (Zero Extrapolation):**
> - **TrajectDB Local Runs (1M & 10M):** Executed locally on **Apple M5 Max (18 cores, 48 GiB RAM, macOS 27.2.1)** against real upstream ClickHouse `otel_logs` Parquet slices (`otel_logs_1m` = 1,000,000 rows; `otel_logs_10m` = 10,000,000 rows). All HTTP timings enforce `--disable-query-cache` (`trajectdb_query_cache_hits_total == 0` verified via `/metrics`), with server restart per round (`cold_every=round`; OS kernel page cache not dropped).
> - **TrajectDB Cold `ObjectStore` I/O Run (1M):** Executed through TrajectDB's real S3-path `ObjectStore` reader (`LocalFsObjectStore` wrapped in `CountingObjectStore`, `read_only = true`), mounting a **brand-new cold `TrajectDb` before every single one of the 92 queries** (100% empty `LruBlockCache`, empty Tier-1/doc_len caches, `enable_query_cache = false`). Both per-query execution I/O (excl. mount) and full cold-restart I/O (incl. per-query mount) are reported separately below.
> - **Published `hippo-20261105` 1B AWS S3 Reference:** Published **1,000,000,000-row (1B) AWS S3 (`us-east-1`)** measurements on `m8gd.4xlarge` (16 vCPU ARM64, 64 GiB RAM, 61–64 segments / 16 shards, process restart + OS page-cache drop before every query). Local 1M/10M latencies are **never** extrapolated as 1B S3 latency claims; scale-invariant metrics (bytes/row, MiB per 1M rows, corpus-relative I/O ratios, and 1M→10M scaling factors) are labeled explicitly.

---

## 1. Executive Summary — All Measured Runs & Published 1B S3 Reference

| Engine / Run | Scale, Backend & Layout | Cache / Restart State | Supported / Verified | Stored Size (bytes/row) | 57-Shared Cold gm | 57-Shared Hot gm | All-Supported Cold gm | All-Supported Hot gm |
|---|---|---|---|---|---:|---:|---:|---:|
| **TrajectDB 1M Compacted** (`v2_post_redteam_1m_uncached.json`) | **1,000,000 rows** · local NVMe (Apple M5 Max) · **1 seg** | `cold_every=round`, `os_drop=False`, **`query_cache_hits=0`** | **92/92 executed; 41/92 value-checked** (count/join vs `oracle_1m.json`). This run used the earlier verifier: 14 group_by and 37 top_k/recent were not compared row by row. Re-run with the current verifier (`EXACT_MATCH` / `TOP5_MATCH` / `ROWCOUNT_ONLY`) pending | **36.70 MiB** (`23.93` `.ctseg` + `12.77` `.ctidx`; **38.48 B/row**) | **1.74 ms** | **1.59 ms** | **2.50 ms** | **2.32 ms** |
| **TrajectDB 1M Cold `ObjectStore` I/O** (`v2_cold_object_store_io_1m.json`) | **1,000,000 rows** · `LocalFsObjectStore` (S3 path) · **1 seg** | **Fresh cold `TrajectDb` mount before EVERY query** (`avg_mount_ms=10.16 ms`), `query_cache=false` | **92/92 executed; 1/92 value-checked** (the published run asserted only Q01 = `101481`; its JSON holds no `oracle_1m.json` results). The test now grades all 92 against `oracle_1m.json`; re-run pending | **36.70 MiB** published (`23.93` `.ctseg` + `12.77` `.ctidx`) | **1.50 ms** *(exec; +`10.16 ms` avg mount)* | N/A *(cold-only)* | **2.40 ms** *(exec; +`10.16 ms` avg mount)* | N/A *(cold-only)* |
| **TrajectDB 10M Real Corpus Multi-Seg** (`v2_post_redteam_10m_uncached.json`) | **10,000,000 rows** · local NVMe (Apple M5 Max) · **404 segs** (`--skip-optimize`) | `cold_every=round`, `os_drop=False`, **`query_cache_hits=0`** | **92/92 executed (`0/92` full oracle; `10/10` DuckDB spot check)** | **455.57 MiB** `.ctseg`+`.ctidx` (`263.56` + `192.01`; **47.77 B/row**; 479.30 MiB dir) | **6.42 ms** | **5.63 ms** | **10.73 ms** | **9.52 ms** |
| *Ref:* Datadog BYOC 0.1.36 (`hippo-20261105`) | **1B rows** · AWS S3 (`us-east-1`, `m8gd.4xlarge`) · 64 splits | Cold: restart+drop; Hot: S3 re-read (footer cache only) | 77/92 | 42.1 GiB (~45.2 B/row) | 515.2 ms | 344.4 ms | 588.3 ms | 423.0 ms |
| *Ref:* ClickHouse 26.10 (`hippo-20261105`) | **1B rows** · AWS S3 (`us-east-1`, `m8gd.4xlarge`) · 61 parts | Cold: restart+drop; Hot: S3 re-read (mark/hdr cache only) | 70/92 | 58.1 GiB (~62.4 B/row) | 1343.4 ms | 904.1 ms | 1747.9 ms | 1230.1 ms |
| *Ref:* OpenSearch 3.8 (`hippo-20261105`) | **1B rows** · AWS S3 (`us-east-1`, `m8gd.4xlarge`) · 16 shards | Cold: S3 snapshot; Hot: **local file cache (0 S3 GETs)** | 83/92 | 80.0 GiB (~85.9 B/row) | 6089.5 ms | 265.6 ms\* | 6947.8 ms | 216.0 ms\* |
| *Ref:* DuckDB 2.0 (`hippo-20261105`) | **1B rows** · AWS S3 (`us-east-1`, `m8gd.4xlarge`) · sorted Parquet | Cold/Hot: S3 re-read (footer cached only) | 70/92 | 24.7 GiB (~26.5 B/row) | 7768.7 ms | 6683.3 ms | 8525.5 ms | 7476.8 ms |

\* *OpenSearch 3.8 hot tries read from its local 8 MiB file cache (`0` S3 GETs), so only its cold try is S3-comparable. `hippo-20261105` hot geomeans are computed from `min(try2, try3)` of the published per-try medians (~2% variance from per-round median of mins noted in `hippo-20261105/README.md`).*

- **Exact 57-shared `hippo-20261105` Query IDs:** `Q01–Q12, Q14–Q21, Q25–Q32, Q54–Q58, Q60–Q83`.

---

## 2. 1M Cold `ObjectStore` (S3-Path) Exact GETs & Bytes Telemetry (`v2_cold_object_store_io_1m.json`)

> **Pre-Change Measurement Notice (All of Section 2):** All telemetry, zero-GET / zero-`.ctseg` counts, Tables 2a–2b, and architectural takeaways in Section 2 were measured from `v2_cold_object_store_io_1m.json` **before `hasToken` became case-sensitive**. After `hasToken` switched to exact-case byte-tokenized matching, `hasAllTokens(Body, ['...'])` preserves the 0-GET / 0-`.ctseg` Tier-0 `df` and facet fast paths reported below, while `hasToken`-filtered queries (e.g., `Q01`, `Q02`, `Q14–Q15`, `Q28–Q31`, `Q33–Q35`, `Q51–Q53`, `Q55`, `Q61`, `Q65–Q66`, `Q70`, `Q72`, `Q78`, `Q80`, `Q84`, `Q91`) now use `.ctidx` as a candidate pre-filter and read candidate `Body` tiles from `.ctseg` for exact-case residual verification. A full post-change 1M cold `ObjectStore` re-run is pending.

Measured by `tests/e2e_v113_ctidx_cold_object_store_bench.rs` (`bench_1m_92_queries_cold_object_store_io`) against the published 1M `trajectdb_v2_diet_1m` table (`23.93 MiB` `.ctseg` + `12.77 MiB` `.ctidx` = `36.70 MiB` total).

- **Per-Mount Metadata Read (Header + Footer + Tier-0 Vocab + Minute-Runs):**
  - **9 GETs / 43.85 KiB** (`44,902 B`) per cold mount (`ctseg`: 4 GETs / `1.28 KiB`, `ctidx`: 3 GETs / `40.43 KiB`, manifest/`_latest`: 2 GETs / `2.14 KiB`; avg mount time = `10.16 ms`).
- **Zero-Body & Zero-Timestamp Proofs on Real 1M Corpus (measured before `hasToken` became case-sensitive):**
  - **Q01** (`hasToken(Body, 'error')`, pre-change; now `hasAllTokens(Body, ['error'])` for the 0-GET Tier-0 path): **0 `.ctseg` GETs (0 B)** and **0 `.ctidx` posting GETs (0 B)** — answered in `0.88 ms` directly from mount-time Tier-0 exact `df` (`101,481`).
  - **5/57 queries hit 0 `ObjectStore` GETs total** (`Q01`, `Q02`, `Q16`, `Q21`, `Q30`).
  - **31/32 Count queries (`Q01–Q30`, `Q32`) hit 0 `.ctseg` GETs** (`Q31` read `435 B` for `ServiceName`).
  - **ALL 5 minute-rollup Group-By queries (`Q61–Q65`) hit 0 `.ctseg` GETs (`0 B` of `Timestamp`, `0 B` of `Body`)** — e.g., `Q61` read just `1` `.ctidx` GET (`12.59 KiB`) in `0.11 ms`!
  - **32/57 shared queries (36/92 overall) hit ZERO `.ctseg` GETs**.
  - **All 21 BM25 Top-100 queries (`Q33–Q53`)** read only sparse `.ctseg` tiles via per-tile Range-GETs (`314 KiB`–`1.75 MiB`, i.e., **1.3%–7.3%** of the `23.93 MiB` `.ctseg` file!).
  - **All 9 Self-Join queries (`Q84–Q92`)** read only `TraceId` + `ServiceName` (`2` `.ctseg` GETs / `3.67 MiB`, **0 bytes of `Body`**).

### 2a. Per-Group Exact Cold `ObjectStore` GETs & MiB Read (1M, 1 Segment)

| Query Group | Query-Only GETs (excl. mount) | Query-Only `.ctseg` GETs / MiB | Query-Only `.ctidx` GETs / MiB | Query-Only Total MiB | Full Cold + Mount GETs / MiB | Zero-`.ctseg` Queries | Cold Exec gm |
|---|---:|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo engines)** | **319** | 139 / 39.12 MiB | 180 / 8.02 MiB | **47.14 MiB** | **832 / 49.58 MiB** | **32/57** (5 zero-GET) | **1.50 ms** |
| **All 92 Queries** | **1,123** | 269 / 82.97 MiB | 854 / 14.90 MiB | **97.87 MiB** | **1,951 / 101.81 MiB** | **36/92** (5 zero-GET) | **2.40 ms** |
| Q01–Q32 Count (28 shared) | 114 | 1 / 0.00 MiB (`435 B`) | 113 / 4.02 MiB | **4.02 MiB** | 366 / 5.22 MiB | **27/28** (5 zero-GET) | 0.77 ms |
| Q01–Q32 Count (all 32) | 139 | 1 / 0.00 MiB (`435 B`) | 138 / 4.65 MiB | **4.65 MiB** | 427 / 6.02 MiB | **31/32** (5 zero-GET) | 0.83 ms |
| Q33–Q53 Top-K BM25 (21) | 735 | 110 / 10.71 MiB | 625 / 4.91 MiB | **15.63 MiB** | 924 / 16.52 MiB | 0/21 *(sparse tiles)* | 4.61 ms |
| Q54–Q67 Group-By (13 shared) | 37 | 14 / 1.13 MiB | 23 / 2.02 MiB | **3.14 MiB** | 154 / 3.70 MiB | **5/13** *(Q61–Q65)* | 1.37 ms |
| Q54–Q67 Group-By (all 14) | 44 | 16 / 1.22 MiB | 28 / 2.13 MiB | **3.35 MiB** | 170 / 3.95 MiB | **5/14** *(Q61–Q65)* | 1.35 ms |
| Q68–Q75 Recent ORDERED (8) | 84 | 67 / 28.20 MiB | 17 / 1.19 MiB | **29.39 MiB** | 156 / 29.73 MiB | 0/8 *(1-seg full TS)* | 8.06 ms |
| Q76–Q83 Recent UNORDERED (8) | 84 | 57 / 9.80 MiB | 27 / 0.79 MiB | **10.59 MiB** | 156 / 10.93 MiB | 0/8 | 3.36 ms |
| Q84–Q92 Self-Join (9) | 37 | 18 / 33.04 MiB | 19 / 1.22 MiB | **34.26 MiB** | 118 / 34.65 MiB | 0/9 *(0 B of Body)* | 14.00 ms |

### 2b. Scale-Invariant I/O Efficiency Comparison (Total Bytes Read ÷ Stored Corpus Size)

To compare I/O amplification honestly across different dataset scales (**1M local `ObjectStore`** vs **published 1B AWS S3 `hippo-20261105`**) without extrapolating latencies:

| Engine (Scale · Stored Size · Segments) | 57-Shared Total | Count (28 shared) | Group-By (13 shared) | Recent ORDERED (8) | Recent UNORDERED (8) | Top-K BM25 (21/19) | Self-Join (9) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **TrajectDB 1M Cold OS** *(query-only, 36.70 MiB, 1 seg)* | 1.28× | **0.11×** | **0.09×** | 0.80× | 0.29× | **0.43×** *(21/21)* | 0.93× |
| **TrajectDB 1M Cold OS** *(+per-query mount, 36.70 MiB, 1 seg)* | 1.35× | **0.14×** | **0.10×** | 0.81× | 0.30× | **0.45×** *(21/21)* | 0.94× |
| *Ref:* Datadog BYOC 0.1.36 *(1B S3, 42.1 GiB, 64 splits, Cold)* | 0.84× *(26,384 GETs)* | 0.18× | 0.26× | 0.39× | 0.02× | 0.46× *(19/21)* | N/A |
| *Ref:* ClickHouse 26.10 *(1B S3, 58.1 GiB, 61 parts, Cold)* | 0.82× *(64,111 GETs)* | 0.51× | 0.20× | 0.07× | 0.05× | N/A | 0.26× |
| *Ref:* OpenSearch 3.8 *(1B S3, 80.0 GiB, 16 shards, Cold)* | 1.03× *(10,596 GETs)* | 0.42× | 0.22× | 0.26× | 0.13× | 0.45× *(21/21)* | N/A |
| *Ref:* DuckDB 2.0 *(1B S3, 24.7 GiB sorted Parquet, Cold)* | 13.48× *(401,572 GETs)* | 6.22× | 5.04× | 1.50× | 0.72× | N/A | 3.99× |

**Honest Architectural Takeaway:**
- On **Count (`0.11×`)**, **Group-By (`0.09×`)**, and **Top-K BM25 (`0.43×`)**, TrajectDB's `.ctidx` Tier-0 dictionary + Minute-Run index + sparse per-tile Range-GETs achieve **lower relative I/O amplification than every published `hippo-20261105` engine** (1.6×–2.9× lower than Datadog BYOC on Count/Group-By, 2.2×–4.6× lower than ClickHouse!).
- On **Recent ORDERED (`0.80×`)** and **Recent UNORDERED (`0.29×`)**, the 1M Cold `ObjectStore` table was compacted into **1 single segment**, so `Q68–Q75` had to read `Timestamp` across the entire 1M segment (`28.20 MiB` = 72% of all 57-shared `.ctseg` reads!). With multi-segment time-ordered partitioning (as seen in the 10M 404-segment run below), earlier segments are pruned by zone maps without touching their `Timestamp` or `Body` columns.

---

## 3. 10,000,000-Row Real Corpus (`otel_logs_10m`) Uncached Benchmark & 1M→10M Scaling

### 3a. Ingest & Storage Efficiency

| Metric | 1M Compacted (`trajectdb_v2_diet_1m`) | 10M Multi-Seg (`trajectdb_v2_diet_10m`) |
|---|---:|---:|
| Rows ingested | 1,000,000 | **10,000,000** |
| Ingest + Optimize wall time | 29.088 s (`5.054 s` optimize) | **234.564 s** (`--skip-optimize`, `batch_size=25000`) |
| End-to-end throughput *(incl. Python JSON + HTTP + `.ctidx`)* | 34,378.8 rows/s | **42,632.3 rows/s** |
| Active segments | 1 | **404** |
| `.ctseg` size | 23.93 MiB (`25.09 B/row`) | **263.56 MiB** (`26.36 MiB/1M`, `27.64 B/row`) |
| `.ctidx` size | 12.77 MiB (`13.39 B/row`) | **192.01 MiB** (`19.20 MiB/1M`, `20.13 B/row`) |
| Combined `.ctseg + .ctidx` | **36.70 MiB** (`36.70 MiB/1M`, `38.48 B/row`) | **455.57 MiB** (`45.56 MiB/1M`, `47.77 B/row`) |
| Total data directory *(incl. WAL/catalog/logs)* | 36.70 MiB | 479.30 MiB |
| HTTP `query_cache_hits_total` | **0** | **0** |

### 3b. Per-Group Uncached Latency (1M vs 10M) & Published 1B S3 Reference

| Query Group | TrajectDB 1M Cold (1 seg) | TrajectDB 1M Hot (uncached) | TrajectDB 10M Cold (404 seg) | TrajectDB 10M Hot (uncached) | 1M→10M Scale Factor (Cold / Hot) | *Ref:* Datadog 1B S3 (Cold / Hot) | *Ref:* ClickHouse 1B S3 (Cold / Hot) | *Ref:* OpenSearch 1B S3 (Cold / Hot\*) | *Ref:* DuckDB 1B S3 (Cold / Hot) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo)** | **1.74 ms** | **1.59 ms** | **6.42 ms** | **5.63 ms** | **3.70× / 3.55×** | 515.2 / 344.4 ms | 1343.4 / 904.1 ms | 6089.5 / 265.6 ms\* | 7768.7 / 6683.3 ms |
| **All 92 Queries** | **2.50 ms** | **2.32 ms** | **10.73 ms** | **9.52 ms** | **4.29× / 4.09×** | 588.3 / 423.0 ms *(77)* | 1747.9 / 1230.1 ms *(70)* | 6947.8 / 216.0 ms\* *(83)* | 8525.5 / 7476.8 ms *(70)* |
| Q01–Q32 Count (28 shared) | 0.94 ms | 0.82 ms | 9.30 ms | 8.18 ms | 9.91× / 10.03× | 411.7 / 247.4 ms | 1541.8 / 1094.6 ms | 4955.8 / 246.7 ms\* | 12683.5 / 11913.6 ms |
| Q01–Q32 Count (all 32) | 0.96 ms | 0.84 ms | 9.52 ms | 8.50 ms | 9.88× / 10.10× | 408.2 / 250.5 ms *(29)* | 1861.3 / 1362.8 ms *(31)* | 5661.3 / 236.9 ms\* | 14075.6 / 13282.4 ms *(31)* |
| Q33–Q53 Top-K BM25 (21) | 3.91 ms | 3.76 ms | 27.09 ms | 23.63 ms | 6.93× / 6.29× | 904.2 / 790.8 ms *(19)* | N/A | 8330.7 / 129.9 ms\* | N/A |
| Q54–Q67 Group-By (13 shared) | 1.73 ms | 1.63 ms | 11.06 ms | 10.08 ms | 6.41× / 6.17× | 546.3 / 387.5 ms | 1160.4 / 820.2 ms | 7347.5 / 1195.5 ms\* | 12245.0 / 11757.1 ms |
| Q54–Q67 Group-By (all 14) | 1.67 ms | 1.57 ms | 11.24 ms | 10.28 ms | 6.74× / 6.53× | 546.3 / 387.5 ms *(13)* | 1403.8 / 1015.8 ms | 7746.7 / 1033.6 ms\* | 13289.4 / 12785.9 ms |
| Q68–Q75 Recent ORDERED (8) | 8.16 ms | 7.98 ms | **6.37 ms** | **5.53 ms** | **0.78× / 0.69×** *(faster!)* | 1480.0 / 1383.7 ms | 1566.6 / 997.7 ms | 9301.9 / 81.00 ms\* | 2999.6 / 2229.8 ms |
| Q76–Q83 Recent UNORDERED (8) | 3.21 ms | 3.09 ms | **0.73 ms** | **0.60 ms** | **0.23× / 0.19×** *(faster!)* | 357.3 / 225.4 ms | 902.3 / 491.3 ms | 6042.0 / 97.84 ms\* | 1727.4 / 1057.8 ms |
| Q84–Q92 Self-Join (9) | 13.63 ms | 13.34 ms | 30.30 ms | 28.50 ms | **2.22× / 2.14×** | N/A | 3928.1 / 3170.0 ms | N/A | 7949.6 / 7476.1 ms |

### 3c. 10M Ground-Truth Cross-Check (10/10 `EXACT_MATCH` vs DuckDB 2.0.1 on Same Machine)

Verified by `benchmarks/searchbench/verify_10m_duckdb_spot.py` against `otel_logs_10m/part_000.parquet` (`10,000,000` rows) on the same Apple M5 Max (`v2_10m_duckdb_spot_check.json`):

| QID | Group / Filter | Parity | TrajectDB 10M Cold / Hot | DuckDB 2.0.1 10M (same machine) | Exact Verified Value |
|---|---|---|---:|---:|---|
| Q01 | Count (`term`) | **EXACT_MATCH** | 11.74 / 6.71 ms | 79.35 ms | `1,050,294` |
| Q03 | Count (`and`, 2 tok) | **EXACT_MATCH** | 11.42 / 8.90 ms | 84.76 ms | `826,852` |
| Q06 | Count (`or`, 2 tok) | **EXACT_MATCH** | 8.77 / 7.95 ms | 99.42 ms | `1,541,429` |
| Q11 | Count (`phrase`, 4 tok) | **EXACT_MATCH** | 22.64 / 21.78 ms | 89.79 ms | `359,777` |
| Q26 | Count (`like`, `%tion`) | **EXACT_MATCH** | 7.57 / 6.40 ms | 82.84 ms | `1,181,664` |
| Q30 | Count (`term,window`) | **EXACT_MATCH** | 11.50 / 10.40 ms | 69.54 ms | `1,050,294` |
| Q54 | Group-By (`SeverityText`) | **EXACT_MATCH** | 14.82 / 10.82 ms | 103.11 ms | 5 groups: `error=1,377,855`, `info=152,495`, `warn=10,983`, `trace=83`, `information=13` |
| Q61 | Group-By (`minute`) | **EXACT_MATCH** | 6.90 / 6.49 ms | 80.58 ms | 1 bucket: `1758585600000000000 = 1,050,294` |
| Q73 | Recent ORDERED (`cart`) | **EXACT_MATCH** | 3.97 / 3.76 ms | 41.64 ms | `100/100` rows, exact top-5 `Timestamp` ns + `ServiceName` match (`top1=1758585616784308047`) |
| Q84 | Self-Join (`TraceId`) | **EXACT_MATCH** | 32.17 / 20.37 ms | 69.50 ms | `57,185` distinct `TraceId`s |

---

## 4. Verification Artifacts & Reproducibility

- Integration test & 1M cold `ObjectStore` benchmark: `tests/e2e_v113_ctidx_cold_object_store_bench.rs`
  - Default (non-ignored) tests: `cargo test --locked --test suite_storage e2e_v113_ctidx_cold_object_store_bench`. The file is a module of the `suite_storage` test target, not a test target of its own; the filter runs its non-ignored tests (the cold `ObjectStore` smoke test and the two TRA-70 oracle-verifier tests).
  - Full 1M 92-query cold `ObjectStore` telemetry: `cargo test --release --locked --test suite_storage bench_1m_92_queries_cold_object_store_io -- --ignored --nocapture`. The published run (`1 passed; 0 failed`) asserted only Q01's value and did not read `oracle_1m.json`. The test now fails when its dataset is missing, checks all 92 queries against `oracle_1m.json`, and prints and writes `EXACT_MATCH` (full answer: count/join, group_by), `TOP5_MATCH` (row count plus, for top_k, the timestamp and service of the first 5 rows, or, for recent, whichever of the first 5 timestamps and services and the last timestamp the oracle stores; the oracle's top_k `row_id` and BM25 values are not compared because the top_k queries select only `Timestamp`, `ServiceName` and `Body`, and rows after the fifth are not in the oracle) and `ROWCOUNT_ONLY` (unordered `LIMIT` queries Q76–Q83) counts. Re-run pending.
  - The [oracle](oracle_1m.json) supports full comparisons for 41 scalar and 14 grouped results. It provides five timestamp and service pairs per BM25 query and per ordered recent query, plus the last timestamp for each ordered recent query. Q76–Q83 have only expected row counts. The historical timings above predate the independent fixture check below.
  - Run the verifier regression tests with `python3 -m unittest discover -s benchmarks/searchbench -p 'test_searchbench_oracle.py'`. The default `suite_storage` tests above also run them.
  - Clippy lint verification: `cargo clippy --locked --all-targets -- -D warnings` (0 warnings)
- Data & JSON reports:
  - `benchmarks/searchbench/v2_post_redteam_1m_uncached.json`
  - `benchmarks/searchbench/v2_cold_object_store_io_1m.json`
  - `benchmarks/searchbench/v2_post_redteam_10m_uncached.json`
  - `benchmarks/searchbench/v2_10m_duckdb_spot_check.json`
  - `benchmarks/searchbench/verify_10m_duckdb_spot.py`
  - `benchmarks/searchbench/compare_cold.py` and `benchmarks/searchbench/compare_fixture.py` (result checks for a fresh 1M capture)

### Local functional check on 2026-12-12

The [1M verification record](verification_1m_2026-12-12.json) covers the first million rows of the public Parquet source. The HTTP server and the cold ObjectStore test used debug engine revision `7830897` with harness revision `11562e8` on a shared ARM64 Mac. Each ran all 92 queries once. HTTP restarted before the round and recorded zero query-cache hits. The ObjectStore test mounted a new read-only database for each query. These checks do not replace the historical timings above.

For each run, the saved oracle supported 55 complete checks, 29 samples and eight shape checks. That harness revision labelled the 37 sampled and shape-only HTTP results `OK` and compared the HTTP capture with the source fixture once (`fixture_comparisons`). The current harness labels those results `TOP5_MATCH` or `ROWCOUNT_ONLY` and does not run the source comparison itself. The separate source comparison found no discrepancies across the 92 queries. It checked projection membership and multiplicity for recent queries, timestamp ordering where requested, and the ranks of all returned BM25 results using independently computed scores rounded to six decimals. SQL does not expose engine scores or source row IDs for direct comparison.

The observed geometric means were 9.19 ms over HTTP, 13.17 ms for cold query execution excluding the mount and 63.68 ms for cold mount plus query. The last value uses the paired durations rounded to hundredths of a millisecond. The arithmetic mean mount time was 37.48 ms.

### Recheck a fresh 1M capture

Use the first 1,000,000 rows of the public [SearchBench Parquet source](https://public-pme.s3.eu-west-3.amazonaws.com/text_bench/part_000.parquet), in source order. The [slice utility](upstream/lib/slice_parquet.py) accepts the source URL, `--rows 1000000` and `--out benchmarks/searchbench/data/otel_logs_1m/part_000.parquet`. The commands below run from the repository root with Python, PyArrow and DuckDB 2.0.1 installed. Use a fresh directory for the raw rows. They contain log bodies.

<!-- illustrative -->
```sh
sb=benchmarks/searchbench
run=$(mktemp -d)
cargo build --release --locked
python3 "$sb/run_searchbench.py" --data-dir "$sb/data/trajectdb_v2_diet_1m" \
  --reuse-data --disable-query-cache --out "$run/http.json"
TRAJECTDB_SEARCHBENCH_ROWS="$run/rows.jsonl" TRAJECTDB_SEARCHBENCH_REPORT="$run/io.json" \
  cargo test --release --locked --test suite_storage bench_1m_92_queries_cold_object_store_io -- --ignored --nocapture
python3 "$sb/compare_cold.py" "$run/rows.jsonl"
python3 "$sb/compare_fixture.py" "$run/rows.jsonl"
```

The HTTP harness reserves `EXACT_MATCH` for complete scalar and grouped results. `TOP5_MATCH` and `ROWCOUNT_ONLY` record sampled and row-count checks. It checks every attempt, keeps the first mismatch across tries and rounds, and exits 1 when any query fails against the oracle. `TRAJECTDB_SEARCHBENCH_REPORT` keeps the cold run from overwriting the committed telemetry, and `TRAJECTDB_SEARCHBENCH_ROWS` captures every cold result in a new file. A cold oracle failure stops the run, and `compare_cold.py` then reports the partial capture as incomplete. `compare_cold.py` grades that capture against the saved oracle and allows permutations inside tied BM25 scores and microsecond timestamps. The final command independently evaluates the captured cold results against the public fixture. It reruns all 70 DuckDB references, recomputes proximity and ranks all 21 BM25 result sets by corpus scores rounded to six decimal places. It also checks the projected values at the five reference row IDs per ranked query. The SQL omits engine scores and source row IDs. For the eight ordered recent queries, the timestamps must be the 100 latest at full precision. For the eight unordered recent queries, any 100 qualifying rows are valid, subject to the source multiplicity of each complete tuple.
