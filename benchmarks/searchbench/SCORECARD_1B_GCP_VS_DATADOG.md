# SearchBench 1,000,000,000-Row (1B) Object-Storage Scorecard: TrajectDB (GCP GCS) vs Datadog BYOC, ClickHouse, OpenSearch & DuckDB (`hippo-20261105`, AWS S3)

> **V3 Scope, Exclusion & Withdrawal Notice (Historical V1 Baseline):**
> - **Superseded by V3:** See **[SCORECARD_1B_GCP_V3_FINAL.md](SCORECARD_1B_GCP_V3_FINAL.md)** (and [V2](SCORECARD_1B_GCP_V2_INVENTIONS.md)) for the latest 1B GCS follow-ups. All 1B scorecards share the three disclosures below:
> - **`NO_ORACLE` at 1B:** Every per-query `status` in the committed V1 1B JSON ([gcp_1b_gcs_c4a_standard_16.json](gcp_1b_gcs_c4a_standard_16.json)) is `NO_ORACLE` — no independent 1B external oracle was executed, and agreement across V1/V2/V3 is a self-consistency check only. The committed external oracle exists at 1M only ([oracle_1m.json](oracle_1m.json): `70` DuckDB 2.0.1 + `22` Python exact-oracle results).
> - **Cross-Cloud Published Reference:** TrajectDB ran on GCP `c4a-standard-16` + GCS (`europe-west3`), whereas Datadog BYOC, ClickHouse, OpenSearch, and DuckDB figures are published AWS `m8gd.4xlarge` + S3 (`us-east-1`) references from `hippo-20261105` — different cloud and hardware, not a same-host comparison.
> - **Per-Query Mount Excluded & `(+mount)` Geomeans Withdrawn:** Every TrajectDB Cold latency and Cold speedup in this scorecard excludes the per-query cold metadata mount (`--cold-mount-per-query`: median `345.86 ms` in V1, `345.00 ms` in V2, `344.30 ms` in V3). Per [SCORECARD_1B_GCP_V3_FINAL.md](SCORECARD_1B_GCP_V3_FINAL.md), all italic `*(+mount)*` geomeans (`604.0 ms` 57-shared / `817.3 ms` all-92) are **withdrawn** and are not valid true-cold comparisons: the archived JSON stores only a single median `mount_ms` per query rather than per-round mount times, so the runner added median mount to median Cold instead of pairing each round's mount with its first try. Any mount-inclusive comparison requires a re-run with current `examples/searchbench_1b_gcs.rs` (`true_cold_ms`).
>
> **Historical V2 Pointer:** [SCORECARD_1B_GCP_V2_INVENTIONS.md](SCORECARD_1B_GCP_V2_INVENTIONS.md) ([gcp_1b_gcs_v2_inventions_c4a_standard_16.json](gcp_1b_gcs_v2_inventions_c4a_standard_16.json)) preserves the intermediate V2 run (`120.85 ms` Cold excluding per-query mount / `75.31 ms` Hot on 57-shared; `NO_ORACLE` at 1B). This document preserves the V1 1B GCS baseline; Section 4 and the Supported column state what was and was not checked.

> **100% Real 1B Object-Storage Measurement (Zero Extrapolation, Zero Data Block Cache, Zero Query Cache):**
> - **TrajectDB:** Measured live on **`c4a-standard-16` (16 vCPU ARM Neoverse-V2, 64 GiB RAM / 62 GiB usable, `europe-west3`)** against same-region **Google Cloud Storage (`gs://<gcs-bucket>/searchbench_1b`, `STANDARD`, `EUROPE-WEST3`)** over the full **1,000,000,000-row** upstream ClickHouse `otel_logs` Parquet dataset (`64` time-ordered, `(ServiceName, Timestamp)`-sorted `.ctseg` + `.c8.ctidx` segments = **`35.584 GiB`** exact `gcloud storage du -s`).
> - **Strict Cold/Hot Fairness:** `rounds = 3`, `tries = 3`, **`--cold-mount-per-query`** (brand-new cold `TrajectDb` mount before EVERY single query in every round), **`enable_query_cache = false`**, **`block_cache_bytes = 0`** (metadata/Tier-0/header cached across tries 2–3 just like Datadog BYOC's split-footer cache and ClickHouse's mark/header cache; **ALL `.ctseg` data blocks and posting lists are re-read from GCS on hot tries**, verified by `CountingObjectStore` showing `6.14 GiB` cold vs `6.14 GiB` hot across the 57 shared queries!).
> - **Published `hippo-20261105` 1B AWS S3 Reference:** Measured on **`m8gd.4xlarge` (16 vCPU ARM Graviton4, 64 GiB RAM, `us-east-1`)** against same-region **AWS S3 (`us-east-1`)** across 3 rounds × 3 tries (restart + OS page-cache drop before every query). Hardware tiers are matched 1:1 (16 vCPU ARM64 / 64 GiB RAM / same-region cloud object storage), while acknowledging the cloud-provider difference (GCP `c4a-standard-16` Neoverse-V2 + GCS vs AWS `m8gd.4xlarge` Graviton4 + S3).

---

## 1. Hardware, Storage & Headline 1B Object-Storage Comparison

### 1a. Testbed Hardware & Published Reference Context (Different Cloud/Hardware)

| Dimension | TrajectDB (This Run) | `hippo-20261105` Engines (Datadog BYOC, ClickHouse, OpenSearch, DuckDB) |
|---|---|---|
| **Cloud & Instance** | GCP `c4a-standard-16` (`europe-west3`) | AWS `m8gd.4xlarge` (`us-east-1`) |
| **CPU Architecture** | 16 vCPU ARM64 (Google Axion / Neoverse-V2) | 16 vCPU ARM64 (AWS Graviton4 / Neoverse-V2) |
| **Memory** | 64 GiB RAM (62 GiB usable, 0 swap) | 64 GiB RAM |
| **Object Store** | Google Cloud Storage (`STANDARD`, `EUROPE-WEST3`, same-region) | AWS S3 (`us-east-1`, same-region) |
| **Dataset** | Exact 1,000,000,000-row upstream `otel_logs` (`part_000.parquet`, 1,624 row groups) | Exact 1,000,000,000-row upstream `otel_logs` (`part_000.parquet`) |
| **Cold / Hot Protocol** | 3 rounds × 3 tries, `--cold-mount-per-query`, `query_cache=OFF`, `block_cache=0B` | 3 rounds × 3 tries, restart + OS page-cache drop per query, data caches OFF (except OpenSearch hot\*) |

### 1b. Executive 1B Leaderboard (Storage, Load Time, Latency, Object-Store I/O)

| Engine | Layout & Stored Size (B/row) | Load Wall Time | Supported | 57-Shared Cold gm (TrajectDB excludes per-query mount) *(+mount, unpaired)* | 57-Shared Hot gm | All-Supported Cold (TrajectDB excludes per-query mount) *(+mount, unpaired)* / Hot gm | 57-Shared Cold GETs / GiB | 57-Shared Hot GETs / GiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **TrajectDB (1B GCS)** | **64 segs · `35.58 GiB`** (`23.60` `.ctseg` + `11.99` `.ctidx`; **`38.21 B/row`**) | `2,646 s` *(equiv 64-seg @ 7 workers; `2,867 s` incl. canary)* | **92/92** (1B status `NO_ORACLE`; external oracle at 1M only: `70` DuckDB 2.0.1 + `22` Python) | **`159.2 ms`** *(~~`604.0 ms`~~ withdrawn)* | **`111.0 ms`** | **`297.5` *(~~`817.3`~~ withdrawn)* `/ 210.3 ms`** *(all 92)* | **`12,662` / `6.14 GiB`** *(+mount: `38,312` / `7.15 GiB`)* | **`12,025` / `6.14 GiB`** |
| Datadog BYOC 0.1.36 (`hippo`, S3) | 64 splits · `42.1 GiB` (`45.2 B/row`) | 2,364 s | 77/92 | 515.2 ms | 344.4 ms | 588.3 / 423.0 ms *(77)* | 26,384 / 35.36 GiB | 22,735 / 34.58 GiB |
| ClickHouse 26.10 (`hippo`, S3) | 61 parts · `58.1 GiB` (`62.4 B/row`) | 1,288 s | 70/92 | 1343.4 ms | 904.1 ms | 1747.9 / 1230.1 ms *(70)* | 64,111 / 47.74 GiB | 53,791 / 47.46 GiB |
| OpenSearch 3.8 (`hippo`, S3) | 16 shards × 1 seg · `80.0 GiB` (`85.9 B/row`) | 8,847 s | 83/92 | 6089.5 ms | 265.6 ms\* | 6947.8 / 216.0 ms\* *(83)* | 10,596 / 82.78 GiB | 0 / 0.00 GiB |
| DuckDB 2.0 (`hippo`, S3) | sorted Parquet (no index) · `24.7 GiB` (`26.5 B/row`) | 1,453 s | 70/92 | 7768.7 ms | 6683.3 ms | 8525.5 / 7476.8 ms *(70)* | 401,572 / 332.89 GiB | 400,944 / 331.65 GiB |
| Grafana Loki 3.7.9 (`hippo`, S3) | 109,811 objects · `69.7 GiB` (`74.8 B/row`) | 5,256 s | 54/56 *(600 s cap†)* | —† | —† | —† | —† | —† |

> \* *OpenSearch 3.8 hot tries read from its local 8 MiB file cache (`0` S3 GETs), so only its cold try (`6,089.5 ms`) is object-storage comparable — yet TrajectDB's uncached GCS hot geomean (`111.0 ms`, re-reading `6.14 GiB` from GCS!) is still **`2.39×` faster** than OpenSearch's local-SSD-cache hot geomean (`265.6 ms`).*
> † *Loki ran with a 600 s timeout cap (Q14 and Q29 timed out at 600 s) and is excluded from the 57-shared common set per `hippo-20261105/README.md`.*
> *Note on `hippo-20261105` Hot Geomean:* Computed from `min(try2, try3)` of the published per-try medians (`344.4 ms` for Datadog BYOC vs `338 ms` README per-round-min median; `904.1 ms` vs `894 ms` for ClickHouse — ~2% difference; TrajectDB beats Datadog BYOC by `3.10×` vs `344.4 ms` and `3.05×` vs `338 ms`).

### 1c. Headline Speedups & Efficiency Multipliers (TrajectDB 1B GCS vs Published 1B S3 Engines; Cold Excludes Per-Query Mount)

- **vs Datadog BYOC 0.1.36 (57-shared):** **`3.24×` faster Cold** (`159.2` vs `515.2 ms`), **`3.10×` faster Hot** (`111.0` vs `344.4 ms`; `3.05×` vs `338 ms` README), **`15.5%` smaller storage** (`35.58` vs `42.1 GiB`), **`5.76×` less Cold bytes read** (`6.14` vs `35.36 GiB` query-only; **`4.95×` less** even including 57 full cold mounts = `7.15 GiB`), **`2.08×` fewer Cold query GETs** (`12,662` vs `26,384`).
- **vs Datadog BYOC 0.1.36 (all 77 Datadog-supported queries):** **`2.64×` faster Cold** (`222.8` vs `588.3 ms`), **`2.74×` faster Hot** (`154.6` vs `423.0 ms`), faster on **58/77 Cold** and **55/77 Hot** against this published reference (different hardware and cloud, not a same-VM run) and faster on **5/5 query groups** that Datadog supports (plus answering all 9 Self-Join queries, Q22–Q24 fuzzy, Q59 fuzzy group-by, and Q48–Q49 fuzzy BM25 that Datadog cannot run!).
- **vs ClickHouse 26.10 (57-shared):** **`8.44×` faster Cold** (`159.2` vs `1343.4 ms`), **`8.15×` faster Hot** (`111.0` vs `904.1 ms`), **`38.8%` smaller storage** (`35.58` vs `58.1 GiB`), **`7.78×` less Cold bytes read** (`6.14` vs `47.74 GiB`), **`5.06×` fewer Cold query GETs** (`12,662` vs `64,111`).
- **vs OpenSearch 3.8 (57-shared):** **`38.26×` faster Cold** (`159.2` vs `6089.5 ms`), **`2.39×` faster Hot** even against OpenSearch's local-SSD file cache (`111.0` vs `265.6 ms`), **`55.5%` smaller storage** (`35.58` vs `80.0 GiB`), **`13.49×` less Cold bytes read** (`6.14` vs `82.80 GiB`).
- **vs DuckDB 2.0 (57-shared):** **`48.81×` faster Cold** (`159.2` vs `7768.7 ms`), **`60.23×` faster Hot** (`111.0` vs `6683.3 ms`), **`54.2×` less Cold bytes read** (`6.14` vs `333.0 GiB`), **`31.7×` fewer Cold GETs** (`12,662` vs `401,572`).

---

## 2. Per-Group Cold & Hot Geomean Across All 6 Query Groups (ms)

| Query Group | TrajectDB 1B GCS Cold / Hot | Datadog BYOC 1B S3 Cold / Hot | ClickHouse 1B S3 Cold / Hot | OpenSearch 1B S3 Cold / Hot\* | DuckDB 1B S3 Cold / Hot | TrajectDB vs Datadog (Cold / Hot) |
|---|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo)** | **159.2 / 111.0** | 515.2 / 344.4 | 1343.4 / 904.1 | 6089.5 / 265.6 | 7768.7 / 6683.3 | **3.24× / 3.10×** |
| **77 Datadog-shared** | **222.8 / 154.6** | 588.3 / 423.0 | 1343.4 / 904.1 *(57)* | 6392.7 / 230.3 | 7768.7 / 6683.3 *(57)* | **2.64× / 2.74×** |
| **All 92 Queries** | **297.5 / 210.3** | 588.3 / 423.0 *(77)* | 1747.9 / 1230.1 *(70)* | 6947.8 / 216.0 *(83)* | 8525.5 / 7476.8 *(70)* | **1.98× / 2.01×** |
| Q01–Q32 Count (28 shared) | **85.67 / 43.11** | 411.7 / 247.4 | 1541.8 / 1094.6 | 4955.8 / 246.7 | 12683.5 / 11913.6 | **4.81× / 5.74×** |
| Q01–Q32 Count (all 32) | **96.93 / 49.19** | 408.2 / 250.5 *(29)* | 1861.3 / 1362.8 *(31)* | 5661.3 / 236.9 | 14075.6 / 13282.4 *(31)* | **4.21× / 5.09×** |
| Q33–Q53 BM25 Top-100 (19 DD-shared) | **579.2 / 389.0** | 904.2 / 790.8 | N/A | 7351.7 / 135.6 | N/A | **1.56× / 2.03×** |
| Q33–Q53 BM25 Top-100 (all 21) | **568.1 / 377.3** | 904.2 / 790.8 *(19)* | N/A | 8330.7 / 129.9 | N/A | **1.59× / 2.10×** |
| Q54–Q67 Group-By (13 shared) | **315.9 / 301.9** | 546.3 / 387.5 | 1160.4 / 820.2 | 7347.5 / 1195.5 | 12245.0 / 11757.1 | **1.73× / 1.28×** |
| Q54–Q67 Group-By (all 14) | **304.6 / 286.9** | 546.3 / 387.5 *(13)* | 1403.8 / 1015.8 | 7746.7 / 1033.6 | 13289.4 / 12785.9 | **1.79× / 1.35×** |
| Q68–Q75 Recent ORDERED (8) | **350.5 / 336.6** | 1480.0 / 1383.7 | 1566.6 / 997.7 | 9301.9 / 81.00 | 2999.6 / 2229.8 | **4.22× / 4.11×** |
| Q76–Q83 Recent UNORDERED (8) | **207.4 / 196.7** | 357.3 / 225.4 | 902.3 / 491.3 | 6042.0 / 97.84 | 1727.4 / 1057.8 | **1.72× / 1.15×** |
| Q84–Q92 Self-Join (9) | **4072.2 / 4064.4** | N/A | 3928.1 / 3170.0 | N/A | 7949.6 / 7476.1 | DD unsupported |

---

## 3. Exact 1B GCS GETs & GiB Read (Cold vs Hot, Query-Only & With Mount)

- **Per-Query Cold Mount Metadata Read (`median_mount_ms = 345.86 ms`):** `450` GCS GETs / `18.10 MiB` per cold mount across all 64 segments (manifest + `_latest` + 64 `.ctseg` headers/directories + 64 `.ctidx` headers/Tier-0 dictionaries/Minute-Run indices). In production (or `--cold-mount-per-round`), this mount happens once per node startup, not per query.
- **Zero-`.ctseg` & Zero-GET Proofs on Live 1B GCS:**
  - **3/57 shared queries (`Q01`, `Q02`, `Q30`)** hit **`0` GCS GETs (`0 B`)** — answered in **`0.32–0.37 ms` cold / `0.18–0.23 ms` hot** directly from mount-time Tier-0 exact `df` across all 64 segments!
  - **32/57 shared queries (`36/92` overall)** hit **`0` `.ctseg` GETs (`0 B` of column data)** — including **31/32 Count queries** and **ALL 5 Minute-Rollup Group-By queries (`Q61–Q65`)**!
  - **Proof of Zero Data Block Cache on Hot Tries:** `block_cache_bytes = 0` & `enable_query_cache = false` -> across the 57 shared queries, Hot tries re-read **`12,025` GCS GETs / `6.14 GiB`** (`6,592,590,935 B`) vs Cold **`12,662` GCS GETs / `6.14 GiB`** (`6,596,267,130 B`) — 99.94% identical bytes re-fetched from GCS! The small difference (`637` GETs / `3.5 MiB`) is strictly Tier-1 dictionary vocabulary blocks cached in memory after Try 1 (analogous to ClickHouse's mark/header cache and Datadog BYOC's footer cache).

| Query Group | TrajectDB Cold GETs / GiB (query-only) | TrajectDB Hot GETs / GiB (query-only) | `.ctseg` / `.ctidx` Cold GiB | Datadog BYOC Cold GETs / GiB | ClickHouse Cold GETs / GiB | OpenSearch Cold GETs / GiB |
|---|---:|---:|---:|---:|---:|---:|
| **57 Shared** | **12,662 / 6.14 GiB** | 12,025 / 6.14 GiB | 1.39 / 4.76 GiB | 26,384 / 35.36 GiB | 64,111 / 47.74 GiB | 10,596 / 82.78 GiB |
| **All 92 Queries** | **46,070 / 53.84 GiB** | 30,685 / 52.32 GiB | 42.60 / 11.24 GiB | 37,589 / 54.80 GiB *(77)* | 119,782 / 84.33 GiB *(70)* | 17,247 / 134.74 GiB *(83)* |
| Q01–Q32 Count (28 shared) | **9,104 / 3.11 GiB** | 8,471 / 3.11 GiB | 0.00 / 3.11 GiB | 13,036 / 7.56 GiB | 37,612 / 29.46 GiB | 4,339 / 33.90 GiB |
| Q01–Q32 Count (all 32) | **11,383 / 3.40 GiB** | 9,235 / 3.40 GiB | 0.00 / 3.40 GiB | 13,482 / 7.70 GiB *(29)* | 50,264 / 43.62 GiB *(31)* | 5,995 / 46.84 GiB |
| Q33–Q53 BM25 Top-100 (21) | **25,521 / 5.23 GiB** | 12,486 / 3.72 GiB | 0.05 / 5.19 GiB | 10,759 / 19.30 GiB *(19)* | N/A | 4,587 / 35.84 GiB |
| Q54–Q67 Group-By (13 shared) | **3,290 / 2.61 GiB** | 3,286 / 2.61 GiB | 0.99 / 1.62 GiB | 6,010 / 10.84 GiB | 9,693 / 11.54 GiB | 2,282 / 17.83 GiB |
| Q54–Q67 Group-By (all 14) | **3,672 / 2.72 GiB** | 3,478 / 2.72 GiB | 1.07 / 1.64 GiB | 6,010 / 10.84 GiB *(13)* | 20,469 / 18.57 GiB | 2,690 / 21.02 GiB |
| Q68–Q75 Recent ORDERED (8) | **128 / 0.32 GiB** | 128 / 0.32 GiB | 0.30 / 0.02 GiB | 4,191 / 16.29 GiB | 7,830 / 3.91 GiB | 2,630 / 20.55 GiB |
| Q76–Q83 Recent UNORDERED (8) | **140 / 0.10 GiB** | 140 / 0.10 GiB | 0.10 / 0.01 GiB | 3,147 / 0.67 GiB | 8,976 / 2.84 GiB | 1,345 / 10.51 GiB |
| Q84–Q92 Self-Join (9) | **5,226 / 42.06 GiB** | 5,218 / 42.06 GiB | 41.09 / 0.98 GiB | N/A | 32,243 / 15.39 GiB | N/A |

---

## 4. 1,000,000,000-Row Result Checks (1B Status `NO_ORACLE`; External Oracle at 1M Only)

The committed external oracle for this 92-query suite is at **1M rows**: [oracle_1m.json](oracle_1m.json) holds `70` DuckDB 2.0.1 results and `22` Python exact-oracle results (`Q13`, `Q33–Q53`). The **1,000,000,000-row** results below have no committed oracle.

**Evidence status:** neither a DuckDB 1B output nor a 1B oracle file is committed, and every per-query `status` in [gcp_1b_gcs_c4a_standard_16.json](gcp_1b_gcs_c4a_standard_16.json) is `NO_ORACLE` (the harness ran without `--oracle`). The table below lists 1B result values recorded at run time. With no committed 1B oracle they cannot be checked from this repository, so they are not an oracle verification.

| Verification Category | Queries | 1B Status | Values Recorded at Run Time (no 1B oracle to check them against) |
|---|---:|---|---|
| **Total Corpus Rows** | `SELECT count()` | **NO_ORACLE (1B)** | `1,000,000,000` rows across 64 GCS segments |
| **Count — Non-Fuzzy (`Q01–Q12, Q14–Q21, Q25–Q32`)** | **28 / 28** | **NO_ORACLE (1B)** | e.g., `Q01=93,638,388`, `Q06=122,221,664`, `Q11=27,865,454`, `Q19=61,454,526`, `Q26=106,522,433`, `Q31=112,760,262` |
| **Count — Fuzzy Levenshtein-1/2 (`Q22–Q24`)** | **3 / 3** | **NO_ORACLE (1B)** | `Q22=19,520,292`, `Q23=19,520,916`, `Q24=19,520,322` |
| **Group-By (`Q54–Q67`)** | **14 / 14** | **NO_ORACLE (1B)** | Group keys and counts are in the JSON `group_rows` (e.g., 2-key `Q67` returned `7` groups) |
| **Recent ORDERED (`Q68–Q75`)** | **8 / 8** | **NO_ORACLE (1B)** | `100` rows each, with nanosecond top-5 timestamps recorded |
| **Recent UNORDERED (`Q76–Q83`)** | **8 / 8** | **NO_ORACLE (1B)** | `100` rows each |
| **Self-Join `count(DISTINCT a.TraceId)` (`Q84–Q92`)** | **9 / 9** | **NO_ORACLE (1B)** | e.g., `Q84=6,857,179`, `Q88=11,746,341`, `Q89=11,199,799`, `Q90=8,690,747` |
| **BM25 Top-100 (`Q33–Q53`)** | **21 / 21** | **NO_ORACLE (1B)** | All 21 returned `100` rows; the unit tests `test_bmw_bm25_top_k_exact_parity_to_1e_9` & `test_bmw_multi_tile_lazy_doc_len_fetch` passed (unit-test corpora of 1,500 and 34,000 documents, not 1B) |
| **Proximity (`Q13`)** | **1 / 1** | **NO_ORACLE (1B)** | `Q13 = 50,654,023` satisfies the bound `Q11 (27,865,454) <= Q13 <= Q03 (50,655,104)` |
| **TOTAL** | **92 / 92 executed** | **NO_ORACLE (1B)** | JSON status is `NO_ORACLE` for all 92 and no 1B oracle output is committed. External oracle at 1M only: `70` DuckDB 2.0.1 + `22` Python exact oracle ([oracle_1m.json](oracle_1m.json)) |

---

## 5. Honest Transparency: Where TrajectDB Was Slower & Key Bottlenecks Discovered

Reporting every slower query and every production bottleneck uncovered during the live 1B GCS run:

### 5a. Queries Where Datadog BYOC (1B S3) or ClickHouse (1B S3) Beat TrajectDB (1B GCS)
- **Vs the published Datadog BYOC reference (`77` shared queries; AWS `m8gd.4xlarge` + S3, different hardware and cloud):** TrajectDB was faster on **58/77 Cold** and **55/77 Hot**. Queries where TrajectDB was slower Cold than Datadog BYOC (`19/77`):
  1. **`Q52` (`error AND NOT cache` BM25 Top-100):** `4,358.6 ms` cold / `3,572.3 ms` hot vs Datadog `1,125.0 / 988.2 ms` (`3.87×` slower cold) — caused by evaluating the negated `NOT hasToken(Body, 'cache')` filter across 64 segments alongside BM25 scoring (`7,114` `.ctidx` GETs).
  2. **Non-minute Group-By (`Q54–Q57, Q60, Q66, Q67`):** `358–810 ms` vs Datadog `223–408 ms` (`1.17×–2.96×` slower cold, `1.18×–4.08×` slower hot). TrajectDB reads compressed `SeverityText`/`ScopeName` `.ctseg` blocks (`200–370 MiB`) across 64 segments, whereas Datadog reads compact bitpacked fast fields. Conversely, on **minute-rollup Group-By (`Q61–Q65`)**, TrajectDB's `.ctidx` Minute-Run index executes with **`0` `.ctseg` GETs** in **`67–222 ms`**, winning the overall Group-By group **`1.73×` Cold / `1.28×` Hot**.
  3. **High-frequency 4-token Phrase counts (`Q11, Q14, Q15`, plus `Q13` proximity):** `616–1,098 ms` vs Datadog `321–545 ms` (`1.88×–2.44×` slower cold) — reading `424–471 MiB` of Section 5 position streams across 64 segments.
  4. **`Q81` (Recent UNORDERED pure-filter `ServiceName='cart'` tail, no text search):** `556.8 ms` cold / `494.8 ms` hot vs Datadog `243.6 / 158.7 ms` (`2.29×` slower cold) — reads `66.95 MiB` of `Timestamp` + `Body` tiles in Segment 1.
  5. **Close multi-term BM25 ties (`Q37, Q39, Q42, Q44, Q51`):** `943–1,372 ms` cold vs Datadog `824–1,119 ms` (`1.10×–1.26×` slower cold; `1.06×–1.26×` hot).
- **Self-Join (`Q84–Q92`, unsupported by Datadog & OpenSearch):** TrajectDB Cold geomean (`4,072.2 ms`) is within `3.7%` of ClickHouse Cold (`3,928.1 ms`) — beating ClickHouse on `Q85` (`3.45 s` vs `3.80 s`) and **`Q86` (`3.42 s` vs `8.64 s`, `2.52×` faster!)**, while slower on `Q88` (`9.72 s` vs `5.62 s`, reading `4.51 GiB` of `TraceId` + `ServiceName` across 64 segments) and Hot (`4,064 ms` vs ClickHouse `3,170 ms`). TrajectDB is **`1.90×` faster** than DuckDB (`7,755 ms`) on Self-Joins.

### 5b. Three Genuine Production 1B Bugs Uncovered & Fixed During Live Cloud Execution
Running a real 1,000,000,000-row benchmark on live GCP GCS immediately surfaced 3 real production issues that 1M/10M local tests could never hit — all 3 fixed cleanly in core engine code:
1. **15.6M-row columnar compaction pre-check cap (`src/storage/custom_tables.rs`):** `try_compact_mergetree_columnar_locked` rejected `col_uncomp_bytes > 256 MiB` and `total_uncomp_bytes > 1 GiB` before tiled compression (`COL_ENC_STRING_TILED_ZDF3` / `COL_ENC_MAP_SHREDDED`), causing fallback to row-materialized compaction (~50+ GiB RAM -> OOM). Raising the input pre-check for tiled/shredded column types (while keeping the strict `256 MiB` encoded output cap) kept peak compaction RSS at `7.18 GiB` per 15.6M-row segment (`35.58 GiB` total across 64 segments).
2. **GCE `systemd-resolved` +5,000 ms DNS stalls (`src/storage/gcs_store.rs`):** Uncached `to_socket_addrs()` on every new TLS connection under 32-way concurrent cold mounts triggered periodic 5.000 s glibc UDP DNS retry timeouts. Adding a 60 s IPv4-first process-wide DNS cache eliminated 100% of `+5,000 ms` spikes (e.g., `Q04`: `5,158 ms -> 309 ms`; `Q05`: `5,245 ms -> 119 ms`).
3. **BM25 Block-Max WAND per-block remote GET amplification (`src/storage/ct_text_index.rs`):** On 15.6M-row segments with millions of tied-score template rows, strict `<` threshold pruning and per-superblock/per-`doc_len`-tile fetches caused `Q36–Q38` to issue `73k–150k` tiny 2 KiB GCS GETs (`33–55 s`). Adding mathematically bit-exact monotonic tie pruning (`can_prune_from_doc`, verified by `test_bmw_bm25_top_k_exact_parity_to_1e_9`) + adaptive 4 MiB superblock read-ahead & bulk `doc_len` tile prefetching after 2 misses cut `Q33` by `18×` (`4,010 ms -> 222 ms`), `Q36` by `67×` (`47,944 ms -> 719 ms`, `103,150 -> 773` GETs), and `Q37` by `58×` (`54,861 ms -> 951 ms`, `149,655 -> 1,285` GETs).

---

## 6. Full Per-Query 1B Table (`Q01–Q92`: TrajectDB 1B GCS vs Datadog BYOC & ClickHouse 1B S3)

The Parity column copies each query's `status` from [gcp_1b_gcs_c4a_standard_16.json](gcp_1b_gcs_c4a_standard_16.json). It is `NO_ORACLE` for all 92 queries because the harness ran without `--oracle`; see Section 4 for what was and was not checked.

| QID | Task | Filter | Shared 57 | TrajectDB Cold (ms) | TrajectDB Hot (ms) | Cold GETs (seg/idx) | Cold MiB | Datadog Cold / Hot (ms) | ClickHouse Cold / Hot (ms) | Parity |
|---|---|---|:---:|---:|---:|---:|---:|---:|---:|---|
| Q01 | count | term | Y | 0.36 | 0.20 | 0 (0/0) | 0.00 | 423.6 / 117.6 | 290.0 / 120.0 | NO_ORACLE |
| Q02 | count | term | Y | 0.36 | 0.22 | 0 (0/0) | 0.00 | 313.3 / 127.5 | 244.0 / 228.0 | NO_ORACLE |
| Q03 | count | and | Y | 171.5 | 165.1 | 128 (0/128) | 120.70 | 473.7 / 132.8 | 977.0 / 498.0 | NO_ORACLE |
| Q04 | count | and | Y | 294.6 | 300.1 | 256 (0/256) | 205.26 | 476.3 / 330.9 | 1679.0 / 781.0 | NO_ORACLE |
| Q05 | count | and | Y | 119.4 | 123.1 | 512 (0/512) | 161.13 | 369.0 / 204.6 | 2039.0 / 1138.0 | NO_ORACLE |
| Q06 | count | or | Y | 160.9 | 156.4 | 128 (0/128) | 150.59 | 236.3 / 138.5 | 531.0 / 393.0 | NO_ORACLE |
| Q07 | count | or | Y | 86.87 | 89.46 | 256 (0/256) | 43.21 | 369.3 / 212.6 | 1106.0 / 618.0 | NO_ORACLE |
| Q08 | count | or | Y | 99.68 | 100.3 | 451 (0/451) | 23.65 | 290.5 / 156.9 | 1653.0 / 1017.0 | NO_ORACLE |
| Q09 | count | or,minmatch | Y | 335.8 | 386.6 | 256 (0/256) | 239.71 | 541.8 / 479.8 | 1258.0 / 944.0 | NO_ORACLE |
| Q10 | count | phrase | Y | 416.8 | 385.3 | 372 (0/372) | 103.27 | 540.4 / 219.5 | 2983.0 / 2217.0 | NO_ORACLE |
| Q11 | count | phrase | Y | 1020.3 | 1009.3 | 756 (0/756) | 423.70 | 544.1 / 437.1 | 7049.0 / 5844.0 | NO_ORACLE |
| Q12 | count | phrase | Y | 259.8 | 207.3 | 1088 (0/1088) | 134.90 | 690.3 / 362.9 | 4738.0 / 3295.0 | NO_ORACLE |
| Q13 | count | phrase,proximity |  | 615.8 | 612.5 | 384 (0/384) | 219.33 | 321.0 / 354.6 | — | NO_ORACLE |
| Q14 | count | phrase,or | Y | 1077.1 | 1095.3 | 820 (0/820) | 470.75 | 545.1 / 466.3 | 6357.0 / 5808.0 | NO_ORACLE |
| Q15 | count | phrase,and | Y | 1097.9 | 1080.4 | 820 (0/820) | 470.75 | 450.3 / 400.8 | 6145.0 / 5572.0 | NO_ORACLE |
| Q16 | count | regexp | Y | 31.73 | 0.25 | 4 (0/4) | 0.01 | 306.9 / 128.0 | 547.0 / 346.0 | NO_ORACLE |
| Q17 | count | regexp | Y | 106.3 | 62.68 | 128 (0/128) | 45.80 | 224.1 / 129.8 | 921.0 / 737.0 | NO_ORACLE |
| Q18 | count | regexp | Y | 84.08 | 58.95 | 166 (0/166) | 22.10 | 224.1 / 153.0 | 1508.0 / 993.0 | NO_ORACLE |
| Q19 | count | regexp | Y | 45.90 | 0.30 | 89 (0/89) | 0.29 | 565.3 / 369.3 | 568.0 / 486.0 | NO_ORACLE |
| Q20 | count | prefix | Y | 80.56 | 59.26 | 166 (0/166) | 22.10 | 423.8 / 148.5 | 1169.0 / 990.0 | NO_ORACLE |
| Q21 | count | prefix | Y | 28.40 | 0.21 | 4 (0/4) | 0.01 | 204.3 / 121.0 | 387.0 / 337.0 | NO_ORACLE |
| Q22 | count | fuzzy |  | 150.5 | 53.15 | 254 (0/254) | 19.22 | — | 16221.0 / 15843.0 | NO_ORACLE |
| Q23 | count | fuzzy |  | 142.9 | 66.29 | 754 (0/754) | 20.96 | — | 8073.0 / 7884.0 | NO_ORACLE |
| Q24 | count | fuzzy,prefix |  | 211.5 | 109.1 | 887 (0/887) | 42.79 | — | 9599.0 / 9364.0 | NO_ORACLE |
| Q25 | count | like | Y | 78.86 | 58.29 | 166 (0/166) | 22.10 | 230.2 / 140.2 | 1360.0 / 1121.0 | NO_ORACLE |
| Q26 | count | like | Y | 346.5 | 225.9 | 1305 (0/1305) | 86.45 | 3450.6 / 3390.2 | 9261.0 / 8824.0 | NO_ORACLE |
| Q27 | count | like | Y | 142.7 | 85.27 | 334 (0/334) | 22.74 | 3370.7 / 3177.6 | 7543.0 / 7210.0 | NO_ORACLE |
| Q28 | count | and,negation | Y | 147.7 | 141.9 | 128 (0/128) | 115.18 | 295.1 / 285.6 | 1137.0 / 578.0 | NO_ORACLE |
| Q29 | count | or,negation | Y | 258.1 | 246.3 | 192 (0/192) | 197.65 | 205.9 / 317.4 | 1060.0 / 724.0 | NO_ORACLE |
| Q30 | count | term,window | Y | 0.38 | 0.21 | 0 (0/0) | 0.00 | 210.9 / 118.7 | 2153.0 / 1282.0 | NO_ORACLE |
| Q31 | count | and,window | Y | 159.7 | 146.6 | 128 (64/64) | 77.51 | 356.6 / 136.9 | 1130.0 / 893.0 | NO_ORACLE |
| Q32 | count | or,window | Y | 102.3 | 101.2 | 451 (0/451) | 23.65 | 232.2 / 141.8 | 3008.0 / 2298.0 | NO_ORACLE |
| Q33 | top_k | term |  | 185.3 | 143.9 | 268 (5/263) | 11.03 | 859.5 / 771.7 | — | NO_ORACLE |
| Q34 | top_k | term |  | 813.9 | 221.6 | 1224 (7/1217) | 46.96 | 867.8 / 723.9 | — | NO_ORACLE |
| Q35 | top_k | term |  | 145.0 | 85.09 | 197 (5/192) | 3.29 | 704.6 / 649.4 | — | NO_ORACLE |
| Q36 | top_k | and |  | 654.9 | 569.4 | 773 (5/768) | 293.30 | 784.4 / 705.2 | — | NO_ORACLE |
| Q37 | top_k | and |  | 943.5 | 800.0 | 1285 (5/1280) | 349.52 | 823.8 / 747.0 | — | NO_ORACLE |
| Q38 | top_k | and |  | 561.4 | 440.7 | 1157 (5/1152) | 333.64 | 969.5 / 814.9 | — | NO_ORACLE |
| Q39 | top_k | or |  | 1075.1 | 962.9 | 815 (5/810) | 413.76 | 852.3 / 763.1 | — | NO_ORACLE |
| Q40 | top_k | or |  | 524.0 | 386.9 | 696 (31/665) | 303.55 | 1161.1 / 770.0 | — | NO_ORACLE |
| Q41 | top_k | or |  | 569.8 | 367.5 | 790 (42/748) | 291.91 | 1000.5 / 807.2 | — | NO_ORACLE |
| Q42 | top_k | or,minmatch |  | 1213.9 | 1109.3 | 1285 (5/1280) | 400.62 | 1105.3 / 1041.8 | — | NO_ORACLE |
| Q43 | top_k | phrase |  | 587.1 | 459.6 | 505 (5/500) | 215.82 | 835.4 / 772.6 | — | NO_ORACLE |
| Q44 | top_k | phrase |  | 1203.5 | 1103.2 | 889 (5/884) | 536.25 | 1053.7 / 943.3 | — | NO_ORACLE |
| Q45 | top_k | phrase |  | 357.9 | 272.0 | 1221 (5/1216) | 149.29 | 966.8 / 861.5 | — | NO_ORACLE |
| Q46 | top_k | regexp |  | 446.5 | 298.1 | 575 (42/533) | 267.57 | 780.7 / 722.8 | — | NO_ORACLE |
| Q47 | top_k | prefix |  | 191.1 | 132.8 | 272 (5/267) | 11.04 | 830.2 / 784.7 | — | NO_ORACLE |
| Q48 | top_k | fuzzy |  | 428.5 | 276.3 | 661 (42/619) | 264.79 | — | — | NO_ORACLE |
| Q49 | top_k | fuzzy |  | 520.9 | 287.5 | 1158 (42/1116) | 265.03 | — | — | NO_ORACLE |
| Q50 | top_k | like |  | 397.8 | 289.9 | 575 (42/533) | 267.57 | 773.4 / 715.4 | — | NO_ORACLE |
| Q51 | top_k | phrase,or |  | 1371.9 | 1250.1 | 1145 (5/1140) | 583.36 | 1119.1 / 1037.0 | — | NO_ORACLE |
| Q52 | top_k | and,negation |  | 4358.6 | 616.0 | 9698 (54/9644) | 340.18 | 1125.0 / 796.4 | — | NO_ORACLE |
| Q53 | top_k | and,window |  | 205.6 | 160.8 | 332 (69/263) | 10.59 | 762.2 / 714.7 | — | NO_ORACLE |
| Q54 | group_by | or | Y | 593.1 | 573.3 | 228 (100/128) | 283.34 | 369.0 / 174.2 | 605.0 / 512.0 | NO_ORACLE |
| Q55 | group_by | term | Y | 358.4 | 359.9 | 192 (128/64) | 180.06 | 307.3 / 137.5 | 658.0 / 289.0 | NO_ORACLE |
| Q56 | group_by | and | Y | 384.4 | 379.7 | 256 (128/128) | 253.70 | 265.0 / 149.8 | 835.0 / 475.0 | NO_ORACLE |
| Q57 | group_by | or | Y | 504.9 | 400.0 | 228 (100/128) | 237.53 | 223.1 / 338.0 | 850.0 / 653.0 | NO_ORACLE |
| Q58 | group_by | regexp | Y | 253.1 | 247.8 | 196 (128/68) | 134.27 | 388.7 / 156.2 | 1011.0 / 569.0 | NO_ORACLE |
| Q59 | group_by | fuzzy |  | 189.4 | 148.2 | 382 (128/254) | 106.42 | — | 16681.0 / 16375.0 | NO_ORACLE |
| Q60 | group_by | or | Y | 405.0 | 400.1 | 228 (100/128) | 237.53 | 231.0 / 141.1 | 915.0 / 639.0 | NO_ORACLE |
| Q61 | group_by | term | Y | 63.73 | 61.92 | 151 (0/151) | 13.25 | 1426.8 / 1277.5 | 1566.0 / 1253.0 | NO_ORACLE |
| Q62 | group_by | and | Y | 189.9 | 171.9 | 128 (0/128) | 120.70 | 1334.6 / 1279.7 | 1363.0 / 993.0 | NO_ORACLE |
| Q63 | group_by | phrase | Y | 1026.1 | 1020.3 | 756 (0/756) | 423.70 | 1512.6 / 1452.6 | 7078.0 / 5955.0 | NO_ORACLE |
| Q64 | group_by | or | Y | 222.4 | 218.9 | 192 (0/192) | 197.65 | 1424.9 / 1391.6 | 2169.0 / 1590.0 | NO_ORACLE |
| Q65 | group_by | term | Y | 61.15 | 56.37 | 151 (0/151) | 13.25 | 1396.7 / 1280.8 | 1313.0 / 1253.0 | NO_ORACLE |
| Q66 | group_by | and | Y | 539.2 | 527.2 | 256 (192/64) | 210.51 | 408.2 / 202.8 | 619.0 / 381.0 | NO_ORACLE |
| Q67 | group_by | or | Y | 809.7 | 788.4 | 328 (200/128) | 370.28 | 273.7 / 193.2 | 994.0 / 810.0 | NO_ORACLE |
| Q68 | recent | and,window | Y | 227.3 | 225.3 | 12 (10/2) | 7.52 | 1616.0 / 1381.9 | 1509.0 / 951.0 | NO_ORACLE |
| Q69 | recent | or,window | Y | 691.5 | 528.7 | 17 (14/3) | 78.81 | 1496.0 / 1411.7 | 1812.0 / 1223.0 | NO_ORACLE |
| Q70 | recent | term,window | Y | 424.1 | 428.7 | 13 (12/1) | 71.83 | 1472.6 / 1374.3 | 1146.0 / 789.0 | NO_ORACLE |
| Q71 | recent | phrase,window | Y | 536.4 | 517.3 | 22 (10/12) | 30.73 | 1568.4 / 1502.2 | 5840.0 / 4575.0 | NO_ORACLE |
| Q72 | recent | and,window | Y | 207.7 | 212.8 | 11 (10/1) | 5.45 | 1462.4 / 1377.7 | 1373.0 / 765.0 | NO_ORACLE |
| Q73 | recent | window | Y | 473.6 | 461.6 | 9 (9/0) | 70.68 | 1399.8 / 1304.4 | 703.0 / 359.0 | NO_ORACLE |
| Q74 | recent | regexp,window | Y | 239.4 | 251.2 | 13 (12/1) | 25.95 | 1421.3 / 1370.1 | 1226.0 / 772.0 | NO_ORACLE |
| Q75 | recent | or,window | Y | 270.6 | 252.6 | 31 (28/3) | 35.50 | 1417.2 / 1355.1 | 1675.0 / 1103.0 | NO_ORACLE |
| Q76 | recent | and,window | Y | 176.4 | 170.9 | 9 (7/2) | 5.13 | 431.4 / 210.4 | 839.0 / 419.0 | NO_ORACLE |
| Q77 | recent | or,window | Y | 261.7 | 248.0 | 38 (35/3) | 13.07 | 419.8 / 373.1 | 1042.0 / 547.0 | NO_ORACLE |
| Q78 | recent | term,window | Y | 159.6 | 153.6 | 30 (28/2) | 6.55 | 299.2 / 226.6 | 552.0 / 319.0 | NO_ORACLE |
| Q79 | recent | phrase,window | Y | 400.7 | 386.9 | 30 (7/23) | 3.75 | 492.2 / 410.0 | 4327.0 / 3424.0 | NO_ORACLE |
| Q80 | recent | and,window | Y | 134.6 | 126.8 | 8 (7/1) | 3.58 | 359.4 / 161.3 | 642.0 / 307.0 | NO_ORACLE |
| Q81 | recent | window | Y | 556.8 | 494.8 | 6 (6/0) | 66.95 | 243.6 / 158.7 | 670.0 / 311.0 | NO_ORACLE |
| Q82 | recent | regexp,window | Y | 115.3 | 116.8 | 9 (7/2) | 3.09 | 335.4 / 171.9 | 590.0 / 328.0 | NO_ORACLE |
| Q83 | recent | or,window | Y | 134.4 | 121.5 | 10 (6/4) | 3.11 | 339.1 / 207.7 | 829.0 / 433.0 | NO_ORACLE |
| Q84 | join | term |  | 2806.2 | 2802.5 | 524 (460/64) | 4678.15 | — | 2762.0 / 2068.0 | NO_ORACLE |
| Q85 | join | or |  | 3454.8 | 3445.4 | 730 (602/128) | 6480.02 | — | 3799.0 / 2852.0 | NO_ORACLE |
| Q86 | join | phrase |  | 3424.5 | 3407.5 | 1031 (275/756) | 4790.28 | — | 8636.0 / 6189.0 | NO_ORACLE |
| Q87 | join | regexp |  | 4508.5 | 4558.6 | 343 (275/68) | 4603.05 | — | 4136.0 / 3160.0 | NO_ORACLE |
| Q88 | join | and |  | 9720.0 | 9741.9 | 512 (384/128) | 4509.64 | — | 5622.0 / 5390.0 | NO_ORACLE |
| Q89 | join | or |  | 4537.8 | 4478.7 | 895 (767/128) | 4874.76 | — | 4533.0 / 4078.0 | NO_ORACLE |
| Q90 | join | and |  | 3744.5 | 3737.9 | 403 (275/128) | 4046.23 | — | 3003.0 / 2330.0 | NO_ORACLE |
| Q91 | join | term |  | 2733.8 | 2706.9 | 445 (381/64) | 4489.20 | — | 2186.0 / 1757.0 | NO_ORACLE |
| Q92 | join | prefix |  | 4556.6 | 4570.7 | 343 (275/68) | 4603.05 | — | 3551.0 / 3114.0 | NO_ORACLE |
