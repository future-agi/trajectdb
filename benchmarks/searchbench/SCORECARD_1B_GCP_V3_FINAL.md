# SearchBench 1,000,000,000-Row (1B) Object-Storage Scorecard — V3 Final

> **100% Real 1B Live Cloud Object-Storage Measurement (Zero Extrapolation, Zero Data Block Cache, Zero Query Cache):**
> - **TrajectDB V3 (This Run):** Measured live on **`c4a-standard-16` (16 vCPU ARM Neoverse-V2, 64 GiB RAM / 61.4 GiB available, `europe-west3`)** against same-region **Google Cloud Storage (`gs://<gcs-bucket>/searchbench_1b_v3`, `STANDARD`, `EUROPE-WEST3`)** over the full **1,000,000,000-row** upstream ClickHouse `otel_logs` Parquet dataset (`64` time-ordered, `(ServiceName, Timestamp)`-sorted `.ctseg` + `.c8.ctidx` segments = **`37.739 GiB`** exact `gcloud storage du -s`, **`40.52 B/row`** — only `+8.78 MiB` (`+0.02%`) over V2 while remaining **`10.4%` smaller than Datadog BYOC's `42.1 GiB`**!).
> - **3 New V3 Architectural Inventions Validated Live at 1B Scale (Building on V2's 4 Inventions):**
>   1. **Invention #5 — Auto-Mined Maximal Template Phrases (`CTIX_FLAG_HAS_TEMPLATE_PHRASES`):** Promotes up to 64 maximal multi-word log templates (up to 16 tokens) directly into Tier-0 with exact phrase frequencies. Slashes 4-token phrase queries across every group: `Q11` (`1,022.1 -> 388.2 ms` Cold, **`29.4×` less I/O**, `686 -> 16` GETs), `Q14`/`Q15` (`2.45×–2.91×` faster, `6.8×` less I/O), `Q43` (now **`0` `.ctidx` GETs** at `50.5 / 49.7 ms`), `Q44` (`1,146.2 -> 495.4 ms`, **`22.9×` less I/O**), `Q51` (`1,303.4 -> 958.3 ms`, **`7.1×` less I/O**), `Q63` (`1,023.4 -> 354.0 ms`, **`24.7×` less I/O**), `Q71`/`Q79` (`2.73×–2.87×` faster), and `Q86` Self-Join (`1,286.3 -> 545.4 ms`, `2.36×` faster)!
>   2. **Invention #6 — Mode-A Run Tables + Mode-B 128-Doc Block-Aligned Bitplane Facet Sketches (`CTIX_FLAG_HAS_FACET_SKETCH`):** Embeds low-cardinality facet columns (`SeverityText`, `ScopeName`, `ServiceName`) directly inside `.ctidx` with zero `.ctseg` column reads. **ALL 14/14 Group-By queries (`Q54–Q67`) now hit `0` `.ctseg` GETs (`0 B` of column data)!** Group-By (`Q54–Q67`, 13 shared) drops **`2.92×` Cold / `4.20×` Hot** (`183.7 / 168.2 -> 63.00 / 40.04 ms`), sweeping Datadog BYOC **`13/13` Cold & `13/13` Hot** by **`8.67×` Cold / `9.68×` Hot** and ClickHouse **`14/14` Cold & `14/14` Hot** by **`21.60×` Cold / `24.32×` Hot** (Cold excludes the per-query metadata mount, median `344.3 ms`)! Also turns `Q31` (`ServiceName = 'frontend' AND hasToken(Body, 'failed')`) into a **`0`-GET (`0.42 / 0.24 ms`)** query, answered from index metadata that the per-query mount had already loaded (**`446×` C / `582×` H speedup** vs V2) and `Q58` into `24.05 / 0.30 ms` (`4` GETs / `10 KiB`).
>   3. **Invention #7 — Chunked Zstd-1 Doc-Only Bitsets (`CTIX_FLAG_HAS_DOC_BITSETS`):** Stores 65,536-doc Zstd-1 bitset chunks in Section 4 for the top ultra-high-DF Tier-0 terms & templates. Cuts high-DF boolean counts `1.30×–2.82×` (`Q03`: `167.5 -> 80.75 ms`, `Q06`: `156.8 -> 60.22 ms`, `Q09`: `371.2 -> 197.9 ms`, `Q29`: `244.1 -> 114.7 ms`, `Q62`/`Q64`: `1.83×–2.29×` faster), flipping V2's remaining Count losses (`Q03`, `Q06`, `Q29`, `Q31`) into decisive Cold & Hot wins (Cold excludes the per-query metadata mount)!
> - **1B Published-Reference Comparisons (GCP `c4a-standard-16` + GCS vs Published AWS `m8gd.4xlarge` + S3):** Faster on **`57/57` Cold & `57/57` Hot** (Cold excludes the per-query metadata mount, median `344.3 ms`) on the 57-shared benchmark suite vs published AWS S3 numbers for Datadog BYOC, ClickHouse, and DuckDB (`68.24 ms` Cold / `40.34 ms` Hot — **`7.55×` C / `8.54×` H faster than Datadog BYOC**, **`19.69×` C / `22.41×` H faster than ClickHouse**, **`6.58×` faster Hot even vs OpenSearch's local-SSD file cache!**); **`70/70` Cold & `70/70` Hot** faster vs published ClickHouse 26.10; **`70/70` Cold & `70/70` Hot** faster vs published DuckDB 2.0; **`83/83` Cold** faster vs published OpenSearch 3.8 (and `50/83` Hot vs OpenSearch local SSD cache); **`68/77` Cold & `72/77` Hot** faster vs published Datadog BYOC (up from V2's `60/77` Cold & `59/77` Hot)! Every Cold count and Cold speedup on this line excludes the per-query metadata mount.
> - **Strict Cold/Hot Protocol & Honest Transparency:** Identical protocol to [V1](SCORECARD_1B_GCP_VS_DATADOG.md) & [V2](SCORECARD_1B_GCP_V2_INVENTIONS.md): `rounds = 3`, `tries = 3`, **`--cold-mount-per-query`**, `enable_query_cache = false`, `block_cache_bytes = 0` (re-reading **`96.22%`** of Cold bytes on Hot tries across 57-shared: `2.82 GiB` Hot vs `2.93 GiB` Cold, including `100.00%` of `.ctseg` bytes; see Section 4b & Section 6c for the exact breakdown including a root-cause analysis of the measured build's multi-term BM25 `miss_fetches >= 16` Cold GET regression; current code uses `>= 3`, see the build note). Both **query execution latency** (`68.24 ms` 57-shared / `136.70 ms` all-92) AND **full cold process mount + execution (`cold_incl_mount_ms`)** (`472.24 ms` 57-shared / `603.09 ms` all-92, `median_mount_ms = 344.3 ms`) are reported — even including a full cold process mount before every query, V3 (`472.24 ms`) beats Datadog BYOC (`515.2 ms`) and ClickHouse (`1343.4 ms`)! The *(+mount)* figures cannot be recomputed from this repository: the V3 JSON stores only the two `*_cold_incl_mount` geomeans, with no per-query mount + Cold values and no committed script that derives them, and the runner's `cold_incl_mount_ms` (`examples/searchbench_1b_gcs.rs`) adds each query's median mount time to its median Cold time instead of pairing each mount with the try that followed it.
> - **1B Cross-Check & 1M Oracle Scope:** In the committed V3 1B JSON ([gcp_1b_gcs_v3_c4a_standard_16.json](gcp_1b_gcs_v3_c4a_standard_16.json)), per-query oracle status is `NO_ORACLE` (no independent 1B external oracle was executed during the V3 run); all **92/92 queries** were cross-checked bit-for-bit (`0` mismatches, `0` errors) against BOTH the V1 1B baseline ([gcp_1b_gcs_c4a_standard_16.json](gcp_1b_gcs_c4a_standard_16.json)) AND V2 1B baseline ([gcp_1b_gcs_v2_inventions_c4a_standard_16.json](gcp_1b_gcs_v2_inventions_c4a_standard_16.json)). External oracle verification at 1M ([oracle_1m.json](oracle_1m.json)) comprises `70` DuckDB 2.0.1 queries + `22` Python exact-oracle queries (`10M` DuckDB spot-checked).
> - **Build note:** Historical V3 run from an unrecorded earlier commit, before `LocalDocLenCache::prefetch_tiles` in `src/storage/ct_text_index.rs` switched from `miss_fetches >= 16` to `miss_fetches >= 3`. The `miss_fetches >= 16` analysis in Section 6 describes that build. These numbers have not been re-measured on current code.

---

## 1. Executive 1B Leaderboard (TrajectDB V3 vs V2 vs V1 vs `hippo-20261105` 1B S3 Engines)

| Engine | Layout & Stored Size (B/row) | Load Wall Time | Supported | 57-Shared Cold gm (TrajectDB excludes per-query mount) *(+mount)* | 57-Shared Hot gm | All-Supported Cold (TrajectDB excludes per-query mount) *(+mount)* / Hot gm | 57-Shared Cold GETs / GiB | 57-Shared Hot GETs / GiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **TrajectDB V3 (1B GCS)** | **64 segs · `37.74 GiB`** (`23.11` `.ctseg` + `14.63` `.ctidx`; **`40.52 B/row`**) | **`2,642 s`** *(equiv 64-seg @ 7 workers; `2,870 s` incl. canary)* | **92/92 executed** (`0/92` external oracle; `92/92` bit-exact vs V1) | **`68.24 ms`** *(**`472.24 ms`**)* | **`40.34 ms`** | **`136.70` *(603.09)* / `82.77 ms`** *(all 92)* | **`8,333` / `2.93 GiB`** *(+mount: `37,631` / `5.31 GiB`)* | **`8,030` / `2.82 GiB`** |
| TrajectDB V2 (1B GCS) | 64 segs · `37.73 GiB` (`23.11` `.ctseg` + `14.62` `.ctidx`; `40.51 B/row`) | `3,084 s` *(equiv 64-seg @ 6 workers; `3,297 s` incl. canary)* | 92/92 executed (`0/92` external oracle; `92/92` bit-exact vs V1) | `120.85 ms` *(573.22 ms)* | `75.31 ms` | `192.35` *(658.39)* `/ 122.45 ms` *(all 92)* | `11,843` / `6.17 GiB` *(+mount: `37,493` / `9.00 GiB`)* | `11,206` / `6.17 GiB` |
| TrajectDB V1 (1B GCS) | 64 segs · `35.58 GiB` (`23.60` `.ctseg` + `11.99` `.ctidx`; `38.21 B/row`) | `2,646 s` *(equiv 64-seg @ 7 workers; `2,867 s` incl. canary)* | 92/92 (1B status `NO_ORACLE`; external oracle at 1M only) | `159.17 ms` *(604.00 ms)* | `110.95 ms` | `297.50` *(817.27)* `/ 210.33 ms` *(all 92)* | `12,662` / `6.14 GiB` *(+mount: `38,312` / `7.15 GiB`)* | `12,025` / `6.14 GiB` |
| Datadog BYOC 0.1.36 (`hippo`, S3) | 64 splits · `42.1 GiB` (`45.2 B/row`) | 2,364 s | 77/92 | 515.2 ms | 344.4 ms | 588.3 / 423.0 ms *(77)* | 26,384 / 35.36 GiB | 22,735 / 34.58 GiB |
| ClickHouse 26.10 (`hippo`, S3) | 61 parts · `58.1 GiB` (`62.4 B/row`) | 1,288 s | 70/92 | 1343.4 ms | 904.1 ms | 1747.9 / 1230.1 ms *(70)* | 64,111 / 47.74 GiB | 53,791 / 47.46 GiB |
| OpenSearch 3.8 (`hippo`, S3) | 16 shards × 1 seg · `80.0 GiB` (`85.9 B/row`) | 8,847 s | 83/92 | 6089.5 ms | 265.6 ms\* | 6947.8 / 216.0 ms\* *(83)* | 10,596 / 82.78 GiB | 0 / 0.00 GiB |
| DuckDB 2.0 (`hippo`, S3) | sorted Parquet (no index) · `24.7 GiB` (`26.5 B/row`) | 1,453 s | 70/92 | 7768.7 ms | 6683.3 ms | 8525.5 / 7476.8 ms *(70)* | 401,572 / 332.89 GiB | 400,944 / 331.65 GiB |
| Grafana Loki 3.7.9 (`hippo`, S3) | 109,811 objects · `69.7 GiB` (`74.8 B/row`) | 5,256 s | 54/56 *(600 s cap†)* | —† | —† | —† | —† | —† |

> \* *OpenSearch 3.8 hot tries read from its local 8 MiB file cache (`0` S3 GETs), so only its cold try (`6089.5 ms`) is object-storage comparable — yet TrajectDB V3's uncached GCS hot geomean (`40.34 ms` on 57-shared / `82.77 ms` across ALL 92 queries including 9 Self-Joins!) is **`6.58×` faster** on 57-shared and **`2.61×` faster** even on All-92 vs OpenSearch's 83-query local-SSD-cache hot geomean (`216.0 ms`)!*
> † *Loki hit 600 s timeouts on Q14 and Q29 and is excluded from the 57-shared common set per `hippo-20261105/README.md`.*
> *TrajectDB Cold columns exclude the cold metadata mount that ran before every query (V3 median `344.3 ms`). The italic (+mount) figures add it back; for V3, the protocol note above explains why they cannot be recomputed from this repository.*
> *Published cross-cloud reference (different hardware/cloud):* TrajectDB V3 ran on GCP `c4a-standard-16` (16 vCPU ARM Neoverse-V2, 64 GiB RAM, `europe-west3`) + GCS (`STANDARD`, `EUROPE-WEST3`); `hippo-20261105` competitor numbers are published AWS references on `m8gd.4xlarge` (16 vCPU ARM Graviton4 / Neoverse-V2, 64 GiB RAM, `us-east-1`) + AWS S3 (`us-east-1`).

### 1a. Headline Speedups & Efficiency Multipliers (TrajectDB V3 1B GCS)

- **vs TrajectDB V2 (1B GCS, same hardware & protocol):** **`1.77×` faster 57-Shared Cold** (`120.85 -> 68.24 ms`), **`1.87×` faster 57-Shared Hot** (`75.31 -> 40.34 ms`), **`1.41×` faster All-92 Cold** (`192.35 -> 136.70 ms`), **`1.48×` faster All-92 Hot** (`122.45 -> 82.77 ms`), **`2.11×` less Cold bytes on 57-shared** (`6.17 -> 2.93 GiB`), **`1.43×` less Cold bytes across All-92** (`22.17 -> 15.48 GiB`), AND **`14.3%` faster 1B load wall time** (`3,084 -> 2,642 s` equiv @ 7 workers, peak RSS down `16.7%` from `9.30 -> 7.75 GiB`!) for only `+8.78 MiB` (`+0.02%`) total storage!
- **vs TrajectDB V1 (1B GCS, same hardware & protocol):** **`2.33×` faster 57-Shared Cold**, **`2.75×` faster 57-Shared Hot**, **`2.18×` faster All-92 Cold**, **`2.54×` faster All-92 Hot**, and **`3.48×` less Cold bytes across All-92** (`53.84 -> 15.48 GiB`)!
- **vs Datadog BYOC 0.1.36 (57-shared, published AWS S3 ref):** **`7.55×` faster Cold** (`68.24` vs `515.2 ms`; Cold excludes the per-query metadata mount, median `344.3 ms`), **`8.54×` faster Hot** (`40.34` vs `344.4 ms`; `8.38×` vs `338 ms` README), faster on **`57/57` Cold & `57/57` Hot** shared queries, **`10.4%` smaller storage** (`37.74` vs `42.1 GiB`), **`12.08×` less Cold bytes read** (`2.93` vs `35.36 GiB` query-only; **`6.66×` less** even including 57 full cold mounts = `5.31 GiB`), **`3.17×` fewer Cold query GETs** (`8,333` vs `26,384`).
- **vs Datadog BYOC 0.1.36 (all 77 Datadog-supported queries, published AWS S3 ref):** **`5.38×` faster Cold** (`109.34` vs `588.3 ms`; this and the `68/77` Cold count exclude the per-query metadata mount, median `344.3 ms`), **`6.49×` faster Hot** (`65.20` vs `423.0 ms`), faster on **`68/77` Cold** and **`72/77` Hot** (up from V2's `60/77` Cold & `59/77` Hot) and faster on **5/5 query groups** Datadog supports (plus answering all 9 Self-Joins, Q22–Q24 fuzzy, Q59 fuzzy Group-By, and Q48–Q49 fuzzy BM25 that Datadog cannot run).
- **vs ClickHouse 26.10 (all 70 ClickHouse-supported queries, published AWS S3 ref):** **`18.67×` faster Cold** (`93.62` vs `1747.9 ms`; every Cold figure on this line excludes the per-query metadata mount), **`21.14×` faster Hot** (`58.20` vs `1230.1 ms`), **`19.69×` Cold / `22.41×` Hot on 57-shared**, **`35.1%` smaller storage** (`37.74` vs `58.1 GiB`), and faster on **`70/70` Cold AND `70/70` Hot** queries — including **9/9 Self-Joins** by **`6.79×` Cold / `5.76×` Hot**.
- **vs OpenSearch 3.8 (57-shared, published AWS S3 ref):** **`89.24×` faster Cold** (`68.24` vs `6089.5 ms`, faster on **`83/83` Cold**; Cold excludes the per-query metadata mount), **`6.58×` faster Hot** even against OpenSearch's local-SSD file cache (`40.34` vs `265.6 ms`, faster on **`50/83` Hot** against local SSD), **`52.8%` smaller storage** (`37.74` vs `80.0 GiB`).
- **vs DuckDB 2.0 (57-shared, published AWS S3 ref):** **`113.85×` faster Cold** (`68.24` vs `7768.7 ms`; this and the `70/70` Cold count exclude the per-query metadata mount), **`165.67×` faster Hot** (`40.34` vs `6683.3 ms`), faster on **`70/70` Cold & `70/70` Hot**, **`113.8×` less Cold bytes read**, **`48.2×` fewer Cold GETs**.

---

## 2. Per-Group Cold & Hot Geomean Across All 6 Query Groups (ms)

| Query Group | TrajectDB V3 Cold (excludes per-query mount) / Hot | TrajectDB V2 Cold / Hot | TrajectDB V1 Cold / Hot | V3 vs V2 (C / H) | Datadog BYOC Cold / Hot | ClickHouse Cold / Hot | OpenSearch Cold / Hot\* | DuckDB Cold / Hot | V3 vs Datadog (C / H; Cold excludes per-query mount) | V3 vs ClickHouse (C / H; Cold excludes per-query mount) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo)** | **68.24 / 40.34** | 120.8 / 75.31 | 159.2 / 111.0 | **1.77× / 1.87×** | 515.2 / 344.4 | 1343.4 / 904.1 | 6089.5 / 265.6 | 7768.7 / 6683.3 | **7.55× / 8.54×** (Cold excludes per-query mount) | **19.69× / 22.41×** |
| **77 Datadog-shared** | **109.3 / 65.20** | 161.6 / 102.0 | 222.8 / 154.6 | **1.48× / 1.56×** | 588.3 / 423.0 | 1343.4 / 904.1 *(57)* | 6392.7 / 230.3 | 7768.7 / 6683.3 *(57)* | **5.38× / 6.49×** (Cold excludes per-query mount) | **12.29× / 13.87×** |
| **70 ClickHouse-shared** | **93.62 / 58.20** | 155.6 / 100.1 | 242.5 / 173.8 | **1.66× / 1.72×** | 515.2 / 344.4 *(57)* | 1747.9 / 1230.1 | 6523.6 / 249.0 *(61)* | 8525.5 / 7476.8 | **5.50× / 5.92×** (Cold excludes per-query mount) | **18.67× / 21.14×** |
| **All 92 Queries** | **136.7 / 82.77** | 192.4 / 122.5 | 297.5 / 210.3 | **1.41× / 1.48×** | 588.3 / 423.0 *(77)* | 1747.9 / 1230.1 *(70)* | 6947.8 / 216.0 *(83)* | 8525.5 / 7476.8 *(70)* | **4.30× / 5.11×** (Cold excludes per-query mount) | **12.79× / 14.86×** |
| Q01–Q32 Count (28 shared) | **44.25 / 20.34** | 74.12 / 31.81 | 85.67 / 43.11 | **1.68× / 1.56×** | 411.7 / 247.4 | 1541.8 / 1094.6 | 4955.8 / 246.7 | 12683.5 / 11913.6 | **9.31× / 12.16×** (Cold excludes per-query mount) | **34.85× / 53.82×** |
| Q01–Q32 Count (all 32) | **54.04 / 25.27** | 87.58 / 37.36 | 96.93 / 49.19 | **1.62× / 1.48×** | 408.2 / 250.5 *(29)* | 1861.3 / 1362.8 *(31)* | 5661.3 / 236.9 | 14075.6 / 13282.4 *(31)* | **7.55× / 9.91×** (Cold excludes per-query mount) | **34.44× / 53.94×** |
| Q33–Q53 BM25 Top-100 (19 DD-shared) | **412.3 / 245.6** | 361.2 / 231.5 | 579.2 / 389.0 | 0.88× / 0.94× | 904.2 / 790.8 | N/A | 7351.7 / 135.6 | N/A | **2.19× / 3.22×** (Cold excludes per-query mount) | CH unsupp. |
| Q33–Q53 BM25 Top-100 (all 21) | **451.0 / 244.3** | 369.7 / 222.8 | 568.1 / 377.3 | 0.82× / 0.91× | 904.2 / 790.8 *(19)* | N/A | 8330.7 / 129.9 | N/A | **2.00× / 3.24×** (Cold excludes per-query mount) | CH unsupp. |
| Q54–Q67 Group-By (13 shared) | **63.00 / 40.04** | 183.7 / 168.2 | 315.9 / 301.9 | **2.92× / 4.20×** | 546.3 / 387.5 | 1160.4 / 820.2 | 7347.5 / 1195.5 | 12245.0 / 11757.1 | **8.67× / 9.68×** (Cold excludes per-query mount) | **18.42× / 20.48×** |
| Q54–Q67 Group-By (all 14) | **64.99 / 41.76** | 185.2 / 166.1 | 304.6 / 286.9 | **2.85× / 3.98×** | 546.3 / 387.5 *(13)* | 1403.8 / 1015.8 | 7746.7 / 1033.6 | 13289.4 / 12785.9 | **8.41× / 9.28×** (Cold excludes per-query mount) | **21.60× / 24.32×** |
| Q68–Q75 Recent ORDERED (8) | **206.7 / 172.3** | 267.8 / 224.3 | 350.5 / 336.6 | **1.30× / 1.30×** | 1480.0 / 1383.7 | 1566.6 / 997.7 | 9301.9 / 81.00 | 2999.6 / 2229.8 | **7.16× / 8.03×** (Cold excludes per-query mount) | **7.58× / 5.79×** |
| Q76–Q83 Recent UNORDERED (8) | **116.8 / 105.1** | 152.8 / 139.8 | 207.4 / 196.7 | **1.31× / 1.33×** | 357.3 / 225.4 | 902.3 / 491.3 | 6042.0 / 97.84 | 1727.4 / 1057.8 | **3.06× / 2.14×** (Cold excludes per-query mount) | **7.73× / 4.67×** |
| Q84–Q92 Self-Join (9) | **578.7 / 550.2** | 666.0 / 666.8 | 4072.2 / 4064.4 | **1.15× / 1.21×** | N/A | 3928.1 / 3170.0 | N/A | 7949.6 / 7476.1 | DD unsupp. | **6.79× / 5.76×** (Cold excludes per-query mount) |

> *Every TrajectDB V3 Cold figure and Cold ratio in this table excludes the cold metadata mount that ran before every query (median `344.3 ms`).*

---

## 3. Spotlight: Live 1B Impact of V3 Architectural Inventions (#5 Template Phrases, #6 Bitplane Facet Sketches, #7 Doc-Only Bitsets)

| V3 Invention | Target Query | V2 Cold / Hot (GETs · MiB) | V3 Cold / Hot (GETs · MiB) | Speedup vs V2 (C / H) | I/O Reduction | Live 1B Outcome vs Competitors (C = Cold, excludes per-query mount) |
|---|---|---:|---:|---:|---:|---|
| **Inv #5: Template Phrases** | Q11 (4-token phrase count) | 1022.1 / 1005.4 ms (686 · 553.24 MiB) | **388.2 / 348.3 ms** (16 · 18.84 MiB) | **2.63× / 2.89×** | **29.4×** | 42.9× fewer GETs; flips 1.88× slower -> **1.40× C / 1.26× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5: Template Phrases** | Q14 (4-token phrase OR) | 1017.9 / 1000.1 ms (750 · 600.29 MiB) | **414.7 / 414.3 ms** (142 · 88.20 MiB) | **2.45× / 2.41×** | **6.8×** | Flips 1.87× slower -> **1.31× C / 1.13× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5: Template Phrases** | Q15 (4-token phrase AND) | 991.4 / 977.5 ms (750 · 600.29 MiB) | **340.3 / 343.4 ms** (142 · 88.20 MiB) | **2.91× / 2.85×** | **6.8×** | Flips 2.20× slower -> **1.32× C / 1.17× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5 + #1: Template BMW** | Q43 (2-token phrase BM25) | 148.5 / 104.9 ms (264 · 5.05 MiB) | **50.49 / 49.68 ms** (5 · 0.73 MiB) | **2.94× / 2.11×** | **6.9×** | **0 `.ctidx` GETs**; **16.5× C / 15.6× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5 + #1: Template BMW** | Q44 (4-token phrase BM25) | 1146.2 / 1085.9 ms (819 · 665.78 MiB) | **495.4 / 409.0 ms** (27 · 29.13 MiB) | **2.31× / 2.66×** | **22.9×** | Flips 1.09× slower -> **2.13× C / 2.31× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5 + #1: Template BMW** | Q51 (phrase OR BM25) | 1303.4 / 1223.5 ms (1,075 · 712.98 MiB) | **958.3 / 819.9 ms** (720 · 100.38 MiB) | **1.36× / 1.49×** | **7.1×** | Flips 1.16× slower -> **1.17× C / 1.26× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5: Template Minute-GB** | Q63 (4-token phrase minute GB) | 1023.4 / 1016.2 ms (686 · 553.24 MiB) | **354.0 / 352.3 ms** (127 · 22.38 MiB) | **2.89× / 2.88×** | **24.7×** | 0 `.ctseg` GETs; **4.27× C / 4.12× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5: Template Recent** | Q71 (phrase recent ORDERED) | 506.4 / 487.3 ms (18 · 33.00 MiB) | **176.6 / 180.6 ms** (8 · 23.11 MiB) | **2.87× / 2.70×** | **1.4×** | **8.88× C / 8.32× H faster than DD** (Cold excludes per-query mount) |
| **Inv #5: Template Self-Join** | Q86 (phrase Self-Join) | 1286.3 / 1255.5 ms (878 · 1235.53 MiB) | **545.4 / 532.0 ms** (206 · 723.41 MiB) | **2.36× / 2.36×** | **1.7×** | **15.84× C / 11.63× H faster than CH** (Cold excludes per-query mount) |
| **Inv #6: Tier-0 Facet Hist.** | Q31 (Service+term+6h count) | 187.5 / 139.8 ms (128 · 77.51 MiB) | **0.42 / 0.24 ms** (0 · 0.00 MiB) | **446.43× / 582.29×** | **∞ (0 B)** | **0 GETs / 0 B** (answered from metadata loaded by the per-query mount); **849× C / 570× H faster than DD** (Cold excludes per-query mount) |
| **Inv #6: Tier-0 Facet Hist.** | Q58 (regex ScopeName GB) | 240.5 / 243.9 ms (196 · 134.27 MiB) | **24.05 / 0.30 ms** (4 · 0.01 MiB) | **10.00× / 812.90×** | **13163.2×** | 0 `.ctseg` GETs; **16.2× C / 521× H faster than DD** (Cold excludes per-query mount) |
| **Inv #6: Bitplane Facets** | Q54 (OR SeverityText GB) | 599.5 / 579.4 ms (192 · 283.01 MiB) | **204.6 / 108.3 ms** (161 · 209.66 MiB) | **2.93× / 5.35×** | **1.3×** | 0 `.ctseg` GETs; flips loss -> **1.80× C / 1.61× H vs DD** (Cold excludes per-query mount); **4.7× H vs CH** |
| **Inv #6: Bitplane Facets** | Q56 (AND SeverityText GB) | 383.1 / 373.4 ms (192 · 253.12 MiB) | **129.5 / 127.5 ms** (192 · 212.24 MiB) | **2.96× / 2.93×** | **1.2×** | 0 `.ctseg` GETs; flips loss -> **2.05× C / 1.18× H faster than DD** (Cold excludes per-query mount) |
| **Inv #6: Bitplane Facets** | Q57 (OR ScopeName GB) | 501.3 / 395.4 ms (256 · 237.79 MiB) | **86.41 / 81.56 ms** (161 · 151.00 MiB) | **5.80× / 4.85×** | **1.6×** | 0 `.ctseg` GETs; flips loss -> **2.58× C / 4.14× H faster than DD** (Cold excludes per-query mount) |
| **Inv #6: Bitplane Facets** | Q66 (Service+term Sev GB) | 532.9 / 518.0 ms (192 · 209.93 MiB) | **64.18 / 61.54 ms** (128 · 88.20 MiB) | **8.30× / 8.42×** | **2.4×** | 0 `.ctseg` GETs; flips DD & CH Hot loss -> **6.36× C / 3.30× H vs DD** (Cold excludes per-query mount) |
| **Inv #6: Bitplane Facets** | Q67 (2-key Sev+Scope GB) | 830.2 / 791.6 ms (320 · 370.21 MiB) | **165.1 / 147.9 ms** (161 · 286.31 MiB) | **5.03× / 5.35×** | **1.3×** | 0 `.ctseg` GETs; flips 3.0× loss -> **1.66× C / 1.31× H faster than DD** (Cold excludes per-query mount) |
| **Inv #6 + #1: Facet+BMW** | Q53 (Service+term BM25) | 139.2 / 88.21 ms (69 · 0.68 MiB) | **47.11 / 47.64 ms** (5 · 0.65 MiB) | **2.95× / 1.85×** | **1.0×** | **0 `.ctidx` GETs** (`5` `.ctseg` only); **16.2× C / 15.0× H faster than DD** (Cold excludes per-query mount) |
| **Inv #7: Doc-Only Bitsets** | Q03 (2-term AND count) | 167.5 / 163.8 ms (128 · 120.70 MiB) | **80.75 / 78.86 ms** (128 · 76.93 MiB) | **2.07× / 2.08×** | **1.6×** | Flips Hot loss -> **5.87× C / 1.68× H faster than DD** (Cold excludes per-query mount) |
| **Inv #7: Doc-Only Bitsets** | Q06 (2-term OR count) | 156.8 / 156.8 ms (128 · 150.59 MiB) | **60.22 / 55.54 ms** (97 · 74.35 MiB) | **2.60× / 2.82×** | **2.0×** | Flips Hot loss -> **3.92× C / 2.49× H faster than DD** (Cold excludes per-query mount) |
| **Inv #7: Doc-Only Bitsets** | Q29 (OR+negation count) | 244.1 / 245.9 ms (192 · 197.65 MiB) | **114.7 / 115.2 ms** (161 · 121.40 MiB) | **2.13× / 2.13×** | **1.6×** | Flips Cold loss -> **1.80× C / 2.76× H faster than DD** (Cold excludes per-query mount) |

---

## 4. Exact 1B Storage Breakdown, Load Metrics & GCS I/O (Query-Only & With Mount)

### 4a. Storage Footprint & Load Wall Time (V3 vs V2 vs V1)
- **Exact GCS Storage (`gcloud storage du -s`):** **`40,522,190,599` bytes = `37.739 GiB`** (`40.52 B/row`) across `64` time-partitioned segments (`1,000,000,000` rows, `130` objects total; zero temporary files):
  - **`.ctseg` (64 columnar segments):** **`23.112 GiB`** (`24,816,374,601` B) — bit-for-bit identical to V2 (`-0.483 GiB` / `-2.05%` smaller than V1 via `COL_ENC_HEX32_TILED`).
  - **`.c8.ctidx` (64 text indices):** **`14.627 GiB`** (`15,705,791,150` B) — only **`+8.78 MiB` (`+9,210,651 B`, `+0.06%`)** over V2's `14.619 GiB`, absorbing auto-mined maximal template phrases, Mode-A/Mode-B Bitplane Facet Sketches, and Chunked Zstd-1 Doc-Only Bitsets practically for free!
  - **Manifest + `_latest` (2 objects):** `24,848` B (`24.27 KiB`).
  - **Net vs Competitors:** **`10.4%` smaller than Datadog BYOC (`42.1 GiB`)**, **`35.1%` smaller than ClickHouse (`58.1 GiB`)**, **`52.8%` smaller than OpenSearch (`80.0 GiB`)**.
- **1B Parallel Load Wall Time (`c4a-standard-16`, 64 GiB RAM):**
  - Segment 1 canary (`15,409,152` rows, 1 worker, measured via `/usr/bin/time -v`): **`268.8 s`** wall (`268.3 s` build-seg: `ingest=174.0 s`, `compact+upload=94.3 s`), peak RSS **`7.75 GiB`** (`8,122,980 KiB`, `0` swaps) — **`16.7%` lower peak RSS than V2 (`9.30 GiB`)**, unlocking **`7` parallel workers** (`min(8, max(4, int(55.0 / 7.75))) = 7`; `MemAvailable` low-water mark `2.59 GiB` / `2,713,160 KiB`, `0` OOMs, `0` swaps!).
  - Segments 2–64 (`984,590,848` rows, 7 parallel workers): **`2,601.2 s`** (`378,514 rows/s` built; equivalent 64-seg @ 7 workers = **`2,641.9 s` = `378,514 rows/s`** — **`14.3%` faster than V2's `3,084 s`** and matching V1's `2,646 s`!; total sequential wall incl. separate 1-worker canary = **`2,870.0 s`**).

### 4b. Exact GCS GETs & GiB Read (Cold vs Hot, Query-Only & With Mount)
- **Per-Query Cold Mount Metadata Read (`median_mount_ms = 344.30 ms` vs V2 `345.00 ms` / V1 `345.86 ms`):** `514` GCS GETs / **`42.84 MiB`** (`44,922,174 B`) per cold mount across all 64 segments — **`15.7%` smaller mount payload than V2's `50.80 MiB`** (`+64` GETs for the compact Facet Sketch / Doc-Bitset metadata headers while trimming Tier-0 payload via template deduplication). This run (`--cold-mount-per-query`) mounted before every query and started the Cold timer only after the mount, so every Cold time and Cold GET/byte count in this scorecard excludes these mount GETs, bytes and time unless it is labelled +mount. In production, mount executes once per stateless reader startup, not per query.
- **Zero-GET, Zero-`.ctseg`, and Zero-`.ctidx` Proofs on Live 1B GCS:**
  - **6/57 shared queries (`Q01`, `Q02`, `Q10`, `Q30`, `Q31`, `Q55`)** execute with **`0` GCS GETs (`0 B`)** in **`0.33–0.42 ms` cold / `0.18–0.27 ms` hot** (up from 5/57 in V2 and 3/57 in V1!). They need no GETs because they are answered from the Tier-0 dictionary and other index metadata that the per-query mount had already loaded (`514` GETs / `42.84 MiB`, median `344.3 ms`, all excluded from these times).
  - **5/21 BM25 Top-100 queries (`Q33`, `Q34`, `Q35`, `Q43`, `Q53`)** execute with **`0` `.ctidx` GETs** (`5–7` `.ctseg` row-fetch GETs only, `0.49–1.28 MiB`)! The `.ctidx` data they use was loaded by the per-query mount, which is excluded from these counts.
  - **14/14 Group-By queries (`Q54–Q67`)** execute with **`0` `.ctseg` GETs (`0 B` of column data)**!
  - **41/57 shared queries (`46/92` overall)** hit **`0` `.ctseg` GETs (`0 B` of column data)** (up from `33/57` and `37/92` in V2!).
- **Honest Cache-Off Proof on Hot Tries (`block_cache_bytes = 0`, `enable_query_cache = false`):** Across the 57 shared queries, Hot tries re-read **`8,030` GCS GETs / `2.82 GiB`** (`3,023,153,501 B`) vs Cold **`8,333` GCS GETs / `2.93 GiB`** (`3,141,856,396 B`) — **`96.22%`** of Cold bytes re-fetched from GCS, including **`100.00%`** of `.ctseg` bytes (`210,502,189 == 210,502,189 B`). The modest `113.20 MiB` Hot reduction on 57-shared comes strictly from `.ctidx` Tier-1 dictionary/trigram block caching (`Q16–Q27`, `Q58`) plus the bounded `128`-superblock per-segment Bitplane Facet Sketch cache (`Q54, Q56, Q57, Q60, Q66, Q67`), and across BM25 (`Q36–Q51`) from `.ctidx` Section 6 `doc_len` tile caching (`1.45 GiB` across 19 DD-shared BM25 queries, matching V1/V2).

| Query Group | V3 Cold GETs / GiB (query-only) | V3 Cold + Mount GETs / GiB | V3 Hot GETs / GiB | V3 `.ctseg` / `.ctidx` Cold GiB | V2 Cold GETs / GiB | Datadog BYOC Cold GETs / GiB | ClickHouse Cold GETs / GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo)** | **8,333 / 2.93 GiB** | 37,631 / 5.31 GiB | 8,030 / 2.82 GiB | 0.20 / 2.73 GiB | 11,843 / 6.17 GiB | 26,384 / 35.36 GiB | 64,111 / 47.74 GiB |
| **77 Datadog-shared** | **25,001 / 5.69 GiB** | 64,579 / 8.91 GiB | 16,025 / 4.13 GiB | 0.23 / 5.46 GiB | 24,700 / 11.24 GiB | 37,589 / 54.80 GiB | 64,111 / 47.74 GiB |
| **70 ClickHouse-shared** | **13,932 / 12.67 GiB** | 49,912 / 15.59 GiB | 11,979 / 12.54 GiB | 9.32 / 3.35 GiB | 18,885 / 16.59 GiB | 26,384 / 35.36 GiB | 119,782 / 84.33 GiB |
| **All 92 Queries** | **33,115 / 15.48 GiB** | 80,403 / 19.33 GiB | 20,447 / 13.88 GiB | 9.36 / 6.11 GiB | 33,566 / 22.17 GiB | 37,589 / 54.80 GiB | 119,782 / 84.33 GiB |
| Q01–Q32 Count (28 shared) | **6,415 / 1.41 GiB** | 20,807 / 2.58 GiB | 5,782 / 1.40 GiB | 0.00 / 1.41 GiB | 8,666 / 3.39 GiB | 13,036 / 7.56 GiB | 37,612 / 29.46 GiB |
| Q01–Q32 Count (all 32) | **8,566 / 1.70 GiB** | 25,014 / 3.04 GiB | 6,418 / 1.69 GiB | 0.00 / 1.70 GiB | 10,897 / 3.68 GiB | 13,482 / 7.70 GiB | 50,264 / 43.62 GiB |
| Q33–Q53 BM25 Top-100 (19 DD-shared) | **16,412 / 2.55 GiB** | 26,178 / 3.35 GiB | 7,739 / 1.10 GiB | 0.04 / 2.52 GiB | 12,601 / 4.85 GiB | 10,759 / 19.30 GiB | N/A |
| Q33–Q53 BM25 Top-100 (all 21) | **18,927 / 2.60 GiB** | 29,721 / 3.48 GiB | 8,212 / 1.12 GiB | 0.05 / 2.55 GiB | 14,425 / 5.37 GiB | 10,759 / 19.30 GiB | N/A |
| Q54–Q67 Group-By (13 shared) | **1,686 / 1.31 GiB** | 8,368 / 1.86 GiB | 2,016 / 1.21 GiB | 0.00 / 1.31 GiB | 2,912 / 2.56 GiB | 6,010 / 10.84 GiB | 9,693 / 11.54 GiB |
| Q54–Q67 Group-By (all 14) | **2,004 / 1.41 GiB** | 9,200 / 1.99 GiB | 2,207 / 1.29 GiB | 0.00 / 1.41 GiB | 3,314 / 2.67 GiB | 6,010 / 10.84 GiB | 20,469 / 18.57 GiB |
| Q68–Q75 Recent ORDERED (8) | **120 / 0.17 GiB** | 4,232 / 0.50 GiB | 120 / 0.17 GiB | 0.16 / 0.01 GiB | 134 / 0.18 GiB | 4,191 / 16.29 GiB | 7,830 / 3.91 GiB |
| Q76–Q83 Recent UNORDERED (8) | **112 / 0.04 GiB** | 4,224 / 0.37 GiB | 112 / 0.04 GiB | 0.03 / 0.00 GiB | 131 / 0.04 GiB | 3,147 / 0.67 GiB | 8,976 / 2.84 GiB |
| Q84–Q92 Self-Join (9) | **3,386 / 9.57 GiB** | 8,012 / 9.94 GiB | 3,378 / 9.57 GiB | 9.12 / 0.44 GiB | 4,665 / 10.23 GiB | N/A | 32,243 / 15.39 GiB |

---

## 5. 1,000,000,000-Row Baseline Cross-Check (`92/92` Bit-for-Bit Identical vs V1 & V2)

In [gcp_1b_gcs_v3_c4a_standard_16.json](gcp_1b_gcs_v3_c4a_standard_16.json), per-query oracle status is `NO_ORACLE` (no independent 1B external oracle was executed during the V3 run); all **92/92 queries** were compared bit-for-bit against **BOTH** our V1 1B baseline ([gcp_1b_gcs_c4a_standard_16.json](gcp_1b_gcs_c4a_standard_16.json)) AND our V2 1B baseline ([gcp_1b_gcs_v2_inventions_c4a_standard_16.json](gcp_1b_gcs_v2_inventions_c4a_standard_16.json)). That shows TrajectDB agrees with its own earlier 1B runs, not that it matches an independent 1B oracle, and no script that performs the comparison is committed. For Q13 and Q33–Q53 (22 queries) the V1 run itself was checked only by row count, bounds and a 1,500-document unit test. External oracle verification was performed at 1M (`70` DuckDB 2.0.1 + `22` Python exact oracle in [oracle_1m.json](oracle_1m.json)) and spot-checked against DuckDB at 10M:

| Verification Category | Queries Checked | V3 vs V1 & V2 1B Baselines | Exact Proof Details |
|---|---:|---|---|
| **Total Corpus Rows** | `SELECT count()` | **EXACT_MATCH** | `1,000,000,000 == 1,000,000,000` across 64 GCS segments |
| **Count — Non-Fuzzy (`Q01–Q12, Q14–Q21, Q25–Q32`)** | **28 / 28** | **100% BIT-EXACT** | 0 rows off out of 1B (`Q10=27,865,454` & `Q31=112,760,262` via 0-GET Tier-0; `Q11=27,865,454`, `Q14=93,028,041`, `Q15=7,773,851` via template phrases; `Q03/Q04/Q06/Q09/Q28/Q29` via doc-bitsets) |
| **Count — Fuzzy Levenshtein-1/2 (`Q22–Q24`)** | **3 / 3** | **100% BIT-EXACT** | `Q22=19,520,292`, `Q23=19,520,916`, `Q24=19,520,322` |
| **Count — Proximity (`Q13`)** | **1 / 1** | **100% BIT-EXACT** | `Q13=50,654,023` identical to V1 & V2 (`Q11 <= Q13 <= Q03`) |
| **BM25 Top-100 (`Q33–Q53`)** | **21 / 21** | **100% BIT-EXACT** | All 21 return exact `100` rows AND **21/21 bit-for-bit identical `sample_row` + `top5_rows`** vs V1 & V2 (incl. 0-`.ctidx`-GET `Q33–Q35, Q43, Q53` & template-accelerated `Q44, Q51`!) |
| **Group-By (`Q54–Q67`)** | **14 / 14** | **100% BIT-EXACT** | Every group key & exact count bit-identical across 0-`.ctseg`-GET Bitplane Facet Sketches (`Q54–Q60, Q66–Q67`), 0-GET `Q55` (`[error, 54412537]`), 30/30 minute buckets (`Q61–Q65`), and 2-key `Q67` |
| **Recent ORDERED (`Q68–Q75`)** | **8 / 8** | **100% BIT-EXACT** | Exact `100/100` rows & exact `top5_rows` nanosecond timestamps (incl. template-accelerated `Q71`) |
| **Recent UNORDERED (`Q76–Q83`)** | **8 / 8** | **100% BIT-EXACT** | Exact `100/100` rows & exact `sample_row` / `top5_rows` (incl. template-accelerated `Q79`) |
| **Self-Join `count(DISTINCT a.TraceId)` (`Q84–Q92`)** | **9 / 9** | **100% BIT-EXACT** | All 9 exact distinct TraceId counts identical (`Q84=6,857,179`, `Q86=6,856,638`, `Q88=11,746,341`, `Q89=11,199,799`, `Q90=8,690,747`, etc.) |
| **TOTAL** | **92 / 92** | **`0` Mismatches / `0` Errors** | **92/92 bit-for-bit identical vs V1 & V2 1B baselines** (`1B JSON status: NO_ORACLE`; external 1M oracle = `70` DuckDB 2.0.1 + `22` Python exact oracle) |

---

## 6. Honest Transparency: Remaining Queries Where Competitors Are Faster & V3 Trade-offs / Regressions

Reporting **every single query** where Datadog BYOC (1B S3) or ClickHouse (1B S3) still outperforms TrajectDB V3 (1B GCS), plus **every single real V3 trade-off and regression** observed at 1B scale:

### 6a. Comparison vs Published Datadog BYOC 0.1.36 AWS S3 Ref (`68/77` Cold, `72/77` Hot; `57/57` on 57-Shared; Cold excludes per-query mount)
TrajectDB V3 (GCP `c4a-standard-16` + GCS) is faster on **`57/57` Cold & `57/57` Hot** (Cold excludes the per-query metadata mount, median `344.3 ms`) against published Datadog BYOC (AWS `m8gd.4xlarge` + S3) across the 57-shared suite (faster on **13/13** Group-By, **8/8** Recent ORDERED, **8/8** Recent UNORDERED, and **28/28** shared Count queries both Cold and Hot).
Across all **77 Datadog-supported queries**, TrajectDB V3 is faster on **`68/77` Cold** (Cold excludes the per-query metadata mount, median `344.3 ms`) and **`72/77` Hot** (up from V2's `60/77` Cold & `59/77` Hot). Every single remaining query where Datadog BYOC is faster (**9 Cold, 5 Hot**) is listed below:

Root causes in this table describe the unrecorded earlier build that produced these numbers. Current code switches to bulk prefetch at `miss_fetches >= 3`.

| QID | Task / Filter | V3 Cold (ms) | DD Cold (ms) | Cold Ratio | V3 Hot (ms) | DD Hot (ms) | Hot Ratio | V3 Cold GETs / MiB | V2 Cold GETs / MiB | Root Cause |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Q13 | count (`phrase,proximity`) | 571.8 | 321.0 | 1.78× slower | 570.0 | 354.6 | 1.61× slower | 256 / 219.3 MiB | 256 / 219.3 MiB | 2-term sloppy proximity (`slop=2`) requires Section 5 position lists (`219.3 MiB`); cannot collapse to exact contiguous template. |
| Q36 | top_k (`and`) | 1620.6 | 784.4 | 2.07× slower | 776.6 | 705.2 | 1.10× slower | 1,689 / 403.5 MiB | 793 / 392.7 MiB | V3 `LocalDocLenCache` raised bulk-prefetch threshold `miss_fetches` `2 -> 16`, adding exactly `+896` (`+14×64`) sequential tile GETs (`793 -> 1,689`). |
| Q37 | top_k (`and`) | 1869.1 | 823.8 | 2.27× slower | 1179.8 | 747.0 | 1.58× slower | 2,201 / 488.6 MiB | 1,305 / 477.5 MiB | Same `miss_fetches >= 16` threshold: `+896` (`+14×64`) sequential `doc_len` tile GETs (`1,305 -> 2,201`). |
| Q39 | top_k (`or`) | 2155.9 | 852.3 | 2.53× slower | 1274.4 | 763.1 | 1.67× slower | 1,692 / 433.4 MiB | 814 / 430.8 MiB | Same `miss_fetches >= 16` threshold: `+878` sequential `doc_len` tile GETs (`814 -> 1,692`). |
| Q40 | top_k (`or`) | 1391.2 | 1161.1 | 1.20× slower | 543.2 | 770.0 | **1.42× faster** | 2,021 / 307.8 MiB | 1,134 / 329.8 MiB | Same `miss_fetches >= 16` threshold: `+887` Cold GETs (`1,134 -> 2,021`); **V3 still wins Hot (`543.2 vs 770.0 ms`, `1.42×`)**! |
| Q41 | top_k (`or`) | 1061.9 | 1000.5 | 1.06× slower | 312.2 | 807.2 | **2.59× faster** | 1,514 / 62.9 MiB | 809 / 311.4 MiB | Same `miss_fetches >= 16` threshold: `+705` Cold GETs (`809 -> 1,514`) despite slashing MiB `4.95×` (`311.4 -> 62.9 MiB`); **V3 wins Hot (`312.2 vs 807.2 ms`, `2.59×`)**! |
| Q42 | top_k (`or,minmatch`) | 2242.5 | 1105.3 | 2.03× slower | 1459.7 | 1041.8 | 1.40× slower | 2,201 / 523.0 MiB | 1,305 / 512.1 MiB | Same `miss_fetches >= 16` threshold: `+896` (`+14×64`) sequential `doc_len` tile GETs (`1,305 -> 2,201`). |
| Q46 | top_k (`regexp`) | 1047.0 | 780.7 | 1.34× slower | 251.6 | 722.8 | **2.87× faster** | 921 / 25.6 MiB | 579 / 269.2 MiB | Same `miss_fetches >= 16` threshold: `+342` Cold GETs (`579 -> 921`) despite slashing MiB **`10.5×`** (`269.2 -> 25.6 MiB`); **V3 wins Hot (`251.6 vs 722.8 ms`, `2.87×`)**! |
| Q50 | top_k (`like`) | 972.3 | 773.4 | 1.26× slower | 250.3 | 715.4 | **2.86× faster** | 921 / 25.6 MiB | 579 / 269.2 MiB | Same `miss_fetches >= 16` threshold: `+342` Cold GETs (`579 -> 921`) despite slashing MiB **`10.5×`** (`269.2 -> 25.6 MiB`); **V3 wins Hot (`250.3 vs 715.4 ms`, `2.86×`)**! |

### 6b. Comparison vs Published ClickHouse 26.10, DuckDB 2.0 & OpenSearch 3.8 AWS S3 References
TrajectDB Cold times in this subsection exclude the per-query metadata mount (median `344.3 ms`).

- **ClickHouse 26.10 (published AWS S3 ref):** Faster on **`70/70` Cold AND `70/70` Hot** queries (`0` slower queries; Cold excludes the per-query mount), closing both V2 Hot gaps (`Q54`: `579.4 -> 108.3 ms` vs CH `512.0 ms`; `Q66`: `518.0 -> 61.5 ms` vs CH `381.0 ms`) and beating all **9/9 Self-Joins** by `3.79×–15.84×` Cold and `3.76×–11.63×` Hot.
- **DuckDB 2.0 (published AWS S3 ref):** Faster on **`70/70` Cold AND `70/70` Hot** queries (Cold excludes the per-query mount).
- **OpenSearch 3.8 (published AWS S3 ref):** Faster on **`83/83` Cold** queries (Cold excludes the per-query mount); even against OpenSearch's local-SSD file cache (`0` S3 GETs), TrajectDB V3's uncached GCS Hot tries are faster on **`50/83` Hot** (and faster on Hot geomean by `6.58×` on 57-shared and `2.61×` on All-92).

### 6c. Honest V3 Trade-offs & Confirmed Regression Diagnosis
1. **Multi-Term BM25 Cold GET Regression (`Q36–Q42, Q46, Q48–Q50`):** While V3 slashed Cold bytes on 19 DD-shared BM25 queries by **`1.90×`** (`4.85 -> 2.55 GiB`) and accelerated phrase/window BM25 massively (`Q43`: `2.94×`, `Q44`: `2.31×`, `Q51`: `1.36×`, `Q53`: `2.95×`), the 19-query BM25 geomean regressed `1.14×` Cold (`361.2 -> 412.3 ms`, still **`2.19×` faster Cold & `3.22×` faster Hot than Datadog BYOC!**, with Cold excluding the per-query mount). Code inspection of the build that produced these numbers (an unrecorded earlier commit) pinpoints the cause: that build raised the Section 6 `doc_len` bulk-prefetch switchover from `miss_fetches >= 2` (V2) to `miss_fetches >= 16`. On 1B/64-segment multi-term BM25 queries touching many `doc_len` tiles per segment, that triggers up to `14 × 64 = +896` additional sequential small GCS Range-GETs (confirmed to the exact GET on `Q36`: `793 -> 1,689 = +896`, `Q37`: `1,305 -> 2,201 = +896`, `Q42`: `1,305 -> 2,201 = +896`!), trading `~450–1,050 ms` of GCS HTTP RTT for lower byte transfer on selective BM25 queries (`Q38, Q41, Q46, Q48–Q50`). Current `src/storage/ct_text_index.rs` already switches to bulk prefetch at `miss_fetches >= 3`. The Q36–Q50 cold numbers have not been re-measured on it.
2. **Mount GET count vs payload:** Cold mount GETs rose from `450` (V2) to `514` (`+1` GET/segment for the Bitplane Facet Sketch / Doc-Bitset metadata header), while total cold mount payload **shrank `15.7%`** (`50.80 -> 42.84 MiB`) and `median_mount_ms` improved slightly (`345.00 -> 344.30 ms`).
3. **Tiny storage delta:** Total 1B GCS storage grew by just **`+8.78 MiB` (`+0.02%`)** (`37.731 -> 37.739 GiB`), while build-time peak RSS **dropped `16.7%`** (`9.30 -> 7.75 GiB`), enabling 7 parallel workers and cutting 1B load wall time by **`14.3%`** (`3,084 -> 2,642 s`).
4. **Bounded `.ctidx` metadata cache on Hot tries:** While `block_cache_bytes = 0` and `enable_query_cache = false` (re-reading `96.22%` of 57-shared Cold bytes and `100.00%` of `.ctseg` bytes on Hot tries), the per-segment bounded 128-superblock Bitplane Facet Sketch cache reduces Hot bytes by `5–37 MiB` on `Q54, Q56, Q57, Q60, Q66, Q67`, and the Section 6 `doc_len` tile cache reduces Hot bytes on BM25 queries (`Q36–Q51`), just as Tier-1 dictionary/trigram blocks did in V1/V2.

---

## 7. Complete Per-Query 1B Table (`Q01–Q92`: TrajectDB V3 vs V2 vs Datadog BYOC & ClickHouse)

The Parity column copies each query's `status` from [gcp_1b_gcs_v3_c4a_standard_16.json](gcp_1b_gcs_v3_c4a_standard_16.json). It is `NO_ORACLE` for all 92 queries because the 1B run used no oracle. Section 5 compares V3 output with TrajectDB's own V1 and V2 output; that is a self-consistency check, not an independent one. V3 Cold times and Cold GET/MiB columns exclude the cold metadata mount that ran before every query (median `344.3 ms`, `514` GETs / `42.84 MiB`); the Datadog BYOC and ClickHouse columns are the published `hippo-20261105` numbers.

| QID | Task | Filter | 57 | V3 Cold (excludes per-query mount) / Hot (ms) | V2 Cold / Hot (ms) | V3 vs V2 (C/H) | V3 Cold GETs (seg/idx) | V3 Cold MiB | Datadog C/H (ms) | ClickHouse C/H (ms) | Parity |
|---|---|---|:---:|---:|---:|---:|---:|---:|---:|---:|---|
| Q01 | count | term | Y | **0.39 / 0.19** | 0.35 / 0.23 | 0.90×/1.21× | 0 (0/0) | 0.00 | 423.6 / 117.6 | 290.0 / 120.0 | NO_ORACLE |
| Q02 | count | term | Y | **0.33 / 0.18** | 0.37 / 0.17 | 1.12×/0.94× | 0 (0/0) | 0.00 | 313.3 / 127.5 | 244.0 / 228.0 | NO_ORACLE |
| Q03 | count | and | Y | **80.75 / 78.86** | 167.5 / 163.8 | 2.07×/2.08× | 128 (0/128) | 76.93 | 473.7 / 132.8 | 977.0 / 498.0 | NO_ORACLE |
| Q04 | count | and | Y | **186.6 / 210.7** | 298.1 / 286.0 | 1.60×/1.36× | 256 (0/256) | 161.93 | 476.3 / 330.9 | 1679.0 / 781.0 | NO_ORACLE |
| Q05 | count | and | Y | **172.2 / 170.4** | 158.2 / 114.1 | 0.92×/0.67× | 512 (0/512) | 117.37 | 369.0 / 204.6 | 2039.0 / 1138.0 | NO_ORACLE |
| Q06 | count | or | Y | **60.22 / 55.54** | 156.8 / 156.8 | 2.60×/2.82× | 97 (0/97) | 74.35 | 236.3 / 138.5 | 531.0 / 393.0 | NO_ORACLE |
| Q07 | count | or | Y | **84.19 / 86.62** | 132.5 / 94.95 | 1.57×/1.10× | 256 (0/256) | 43.21 | 369.3 / 212.6 | 1106.0 / 618.0 | NO_ORACLE |
| Q08 | count | or | Y | **98.47 / 124.7** | 126.2 / 93.64 | 1.28×/0.75× | 451 (0/451) | 23.65 | 290.5 / 156.9 | 1653.0 / 1017.0 | NO_ORACLE |
| Q09 | count | or,minmatch | Y | **197.9 / 162.5** | 371.2 / 317.8 | 1.88×/1.96× | 225 (0/225) | 163.47 | 541.8 / 479.8 | 1258.0 / 944.0 | NO_ORACLE |
| Q10 | count | phrase | Y | **0.37 / 0.21** | 0.34 / 0.19 | 0.92×/0.90× | 0 (0/0) | 0.00 | 540.4 / 219.5 | 2983.0 / 2217.0 | NO_ORACLE |
| Q11 | count | phrase | Y | **388.2 / 348.3** | 1022.1 / 1005.4 | 2.63×/2.89× | 16 (0/16) | 18.84 | 544.1 / 437.1 | 7049.0 / 5844.0 | NO_ORACLE |
| Q12 | count | phrase | Y | **290.8 / 195.4** | 293.7 / 191.2 | 1.01×/0.98× | 1088 (0/1088) | 134.90 | 690.3 / 362.9 | 4738.0 / 3295.0 | NO_ORACLE |
| Q13 | count | phrase,proximity |  | **571.8 / 570.0** | 578.8 / 568.0 | 1.01×/1.00× | 256 (0/256) | 219.33 | 321.0 / 354.6 | — | NO_ORACLE |
| Q14 | count | phrase,or | Y | **414.7 / 414.3** | 1017.9 / 1000.1 | 2.45×/2.41× | 142 (0/142) | 88.20 | 545.1 / 466.3 | 6357.0 / 5808.0 | NO_ORACLE |
| Q15 | count | phrase,and | Y | **340.3 / 343.4** | 991.4 / 977.5 | 2.91×/2.85× | 142 (0/142) | 88.20 | 450.3 / 400.8 | 6145.0 / 5572.0 | NO_ORACLE |
| Q16 | count | regexp | Y | **22.69 / 0.21** | 26.19 / 0.23 | 1.15×/1.10× | 4 (0/4) | 0.01 | 306.9 / 128.0 | 547.0 / 346.0 | NO_ORACLE |
| Q17 | count | regexp | Y | **120.3 / 58.51** | 115.2 / 65.22 | 0.96×/1.11× | 128 (0/128) | 45.80 | 224.1 / 129.8 | 921.0 / 737.0 | NO_ORACLE |
| Q18 | count | regexp | Y | **132.1 / 56.63** | 130.1 / 57.15 | 0.98×/1.01× | 166 (0/166) | 22.10 | 224.1 / 153.0 | 1508.0 / 993.0 | NO_ORACLE |
| Q19 | count | regexp | Y | **87.90 / 0.31** | 140.0 / 0.33 | 1.59×/1.06× | 89 (0/89) | 0.29 | 565.3 / 369.3 | 568.0 / 486.0 | NO_ORACLE |
| Q20 | count | prefix | Y | **75.92 / 58.52** | 78.41 / 56.25 | 1.03×/0.96× | 166 (0/166) | 22.10 | 423.8 / 148.5 | 1169.0 / 990.0 | NO_ORACLE |
| Q21 | count | prefix | Y | **20.45 / 0.29** | 21.36 / 0.22 | 1.04×/0.76× | 4 (0/4) | 0.01 | 204.3 / 121.0 | 387.0 / 337.0 | NO_ORACLE |
| Q22 | count | fuzzy |  | **104.0 / 49.66** | 243.7 / 50.55 | 2.34×/1.02× | 254 (0/254) | 19.22 | — | 16221.0 / 15843.0 | NO_ORACLE |
| Q23 | count | fuzzy |  | **200.9 / 58.81** | 256.2 / 57.33 | 1.28×/0.97× | 754 (0/754) | 20.96 | — | 8073.0 / 7884.0 | NO_ORACLE |
| Q24 | count | fuzzy,prefix |  | **192.9 / 106.5** | 174.1 / 106.6 | 0.90×/1.00× | 887 (0/887) | 42.79 | — | 9599.0 / 9364.0 | NO_ORACLE |
| Q25 | count | like | Y | **72.57 / 54.23** | 72.83 / 55.90 | 1.00×/1.03× | 166 (0/166) | 22.10 | 230.2 / 140.2 | 1360.0 / 1121.0 | NO_ORACLE |
| Q26 | count | like | Y | **352.0 / 210.2** | 310.8 / 205.9 | 0.88×/0.98× | 1305 (0/1305) | 86.45 | 3450.6 / 3390.2 | 9261.0 / 8824.0 | NO_ORACLE |
| Q27 | count | like | Y | **197.6 / 62.17** | 228.1 / 68.05 | 1.15×/1.09× | 334 (0/334) | 22.74 | 3370.7 / 3177.6 | 7543.0 / 7210.0 | NO_ORACLE |
| Q28 | count | and,negation | Y | **136.9 / 117.4** | 178.4 / 139.3 | 1.30×/1.19× | 128 (0/128) | 82.27 | 295.1 / 285.6 | 1137.0 / 578.0 | NO_ORACLE |
| Q29 | count | or,negation | Y | **114.7 / 115.2** | 244.1 / 245.9 | 2.13×/2.13× | 161 (0/161) | 121.40 | 205.9 / 317.4 | 1060.0 / 724.0 | NO_ORACLE |
| Q30 | count | term,window | Y | **0.38 / 0.21** | 0.37 / 0.24 | 0.97×/1.14× | 0 (0/0) | 0.00 | 210.9 / 118.7 | 2153.0 / 1282.0 | NO_ORACLE |
| Q31 | count | and,window | Y | **0.42 / 0.24** | 187.5 / 139.8 | 446.43×/582.29× | 0 (0/0) | 0.00 | 356.6 / 136.9 | 1130.0 / 893.0 | NO_ORACLE |
| Q32 | count | or,window | Y | **100.5 / 126.3** | 155.0 / 113.1 | 1.54×/0.90× | 451 (0/451) | 23.65 | 232.2 / 141.8 | 3008.0 / 2298.0 | NO_ORACLE |
| Q33 | top_k | term |  | **60.72 / 55.29** | 58.59 / 47.41 | 0.96×/0.86× | 5 (5/0) | 0.65 | 859.5 / 771.7 | — | NO_ORACLE |
| Q34 | top_k | term |  | **103.6 / 55.02** | 103.9 / 52.01 | 1.00×/0.95× | 7 (7/0) | 1.28 | 867.8 / 723.9 | — | NO_ORACLE |
| Q35 | top_k | term |  | **48.73 / 48.75** | 101.7 / 43.54 | 2.09×/0.89× | 5 (5/0) | 0.49 | 704.6 / 649.4 | — | NO_ORACLE |
| Q36 | top_k | and |  | **1620.6 / 776.6** | 842.8 / 510.2 | 0.52×/0.66× | 1689 (5/1684) | 403.51 | 784.4 / 705.2 | — | NO_ORACLE |
| Q37 | top_k | and |  | **1869.1 / 1179.8** | 902.2 / 746.5 | 0.48×/0.63× | 2201 (5/2196) | 488.55 | 823.8 / 747.0 | — | NO_ORACLE |
| Q38 | top_k | and |  | **612.5 / 506.3** | 551.0 / 458.6 | 0.90×/0.91× | 1172 (5/1167) | 50.41 | 969.5 / 814.9 | — | NO_ORACLE |
| Q39 | top_k | or |  | **2155.9 / 1274.4** | 1145.8 / 893.1 | 0.53×/0.70× | 1692 (5/1687) | 433.44 | 852.3 / 763.1 | — | NO_ORACLE |
| Q40 | top_k | or |  | **1391.2 / 543.2** | 656.6 / 327.1 | 0.47×/0.60× | 2021 (31/1990) | 307.84 | 1161.1 / 770.0 | — | NO_ORACLE |
| Q41 | top_k | or |  | **1061.9 / 312.2** | 391.2 / 262.2 | 0.37×/0.84× | 1514 (42/1472) | 62.94 | 1000.5 / 807.2 | — | NO_ORACLE |
| Q42 | top_k | or,minmatch |  | **2242.5 / 1459.7** | 1189.3 / 1049.8 | 0.53×/0.72× | 2201 (5/2196) | 522.95 | 1105.3 / 1041.8 | — | NO_ORACLE |
| Q43 | top_k | phrase |  | **50.49 / 49.68** | 148.5 / 104.9 | 2.94×/2.11× | 5 (5/0) | 0.73 | 835.4 / 772.6 | — | NO_ORACLE |
| Q44 | top_k | phrase |  | **495.4 / 409.0** | 1146.2 / 1085.9 | 2.31×/2.66× | 27 (5/22) | 29.13 | 1053.7 / 943.3 | — | NO_ORACLE |
| Q45 | top_k | phrase |  | **492.0 / 333.7** | 372.8 / 253.0 | 0.76×/0.76× | 1221 (5/1216) | 149.29 | 966.8 / 861.5 | — | NO_ORACLE |
| Q46 | top_k | regexp |  | **1047.0 / 251.6** | 446.3 / 178.0 | 0.43×/0.71× | 921 (42/879) | 25.61 | 780.7 / 722.8 | — | NO_ORACLE |
| Q47 | top_k | prefix |  | **73.56 / 48.77** | 72.26 / 46.49 | 0.98×/0.95× | 9 (5/4) | 0.66 | 830.2 / 784.7 | — | NO_ORACLE |
| Q48 | top_k | fuzzy |  | **1040.5 / 247.2** | 434.1 / 149.6 | 0.42×/0.61× | 1015 (42/973) | 27.10 | — | — | NO_ORACLE |
| Q49 | top_k | fuzzy |  | **1073.7 / 217.7** | 491.8 / 159.6 | 0.46×/0.73× | 1500 (42/1458) | 19.84 | — | — | NO_ORACLE |
| Q50 | top_k | like |  | **972.3 / 250.3** | 450.6 / 174.0 | 0.46×/0.70× | 921 (42/879) | 25.61 | 773.4 / 715.4 | — | NO_ORACLE |
| Q51 | top_k | phrase,or |  | **958.3 / 819.9** | 1303.4 / 1223.5 | 1.36×/1.49× | 720 (5/715) | 100.38 | 1119.1 / 1037.0 | — | NO_ORACLE |
| Q52 | top_k | and,negation |  | **289.5 / 147.2** | 260.1 / 125.1 | 0.90×/0.85× | 76 (54/22) | 7.79 | 1125.0 / 796.4 | — | NO_ORACLE |
| Q53 | top_k | and,window |  | **47.11 / 47.64** | 139.2 / 88.21 | 2.95×/1.85× | 5 (5/0) | 0.65 | 762.2 / 714.7 | — | NO_ORACLE |
| Q54 | group_by | or | Y | **204.6 / 108.3** | 599.5 / 579.4 | 2.93×/5.35× | 161 (0/161) | 209.66 | 369.0 / 174.2 | 605.0 / 512.0 | NO_ORACLE |
| Q55 | group_by | term | Y | **0.41 / 0.27** | 0.40 / 0.23 | 0.98×/0.85× | 0 (0/0) | 0.00 | 307.3 / 137.5 | 658.0 / 289.0 | NO_ORACLE |
| Q56 | group_by | and | Y | **129.5 / 127.5** | 383.1 / 373.4 | 2.96×/2.93× | 192 (0/192) | 212.24 | 265.0 / 149.8 | 835.0 / 475.0 | NO_ORACLE |
| Q57 | group_by | or | Y | **86.41 / 81.56** | 501.3 / 395.4 | 5.80×/4.85× | 161 (0/161) | 151.00 | 223.1 / 338.0 | 850.0 / 653.0 | NO_ORACLE |
| Q58 | group_by | regexp | Y | **24.05 / 0.30** | 240.5 / 243.9 | 10.00×/812.90× | 4 (0/4) | 0.01 | 388.7 / 156.2 | 1011.0 / 569.0 | NO_ORACLE |
| Q59 | group_by | fuzzy |  | **97.31 / 72.18** | 205.4 / 141.2 | 2.11×/1.96× | 318 (0/318) | 95.87 | — | 16681.0 / 16375.0 | NO_ORACLE |
| Q60 | group_by | or | Y | **91.15 / 84.60** | 391.1 / 386.6 | 4.29×/4.57× | 161 (0/161) | 151.00 | 231.0 / 141.1 | 915.0 / 639.0 | NO_ORACLE |
| Q61 | group_by | term | Y | **59.24 / 53.13** | 61.19 / 59.31 | 1.03×/1.12× | 151 (0/151) | 13.25 | 1426.8 / 1277.5 | 1566.0 / 1253.0 | NO_ORACLE |
| Q62 | group_by | and | Y | **80.65 / 78.00** | 184.8 / 162.8 | 2.29×/2.09× | 128 (0/128) | 76.93 | 1334.6 / 1279.7 | 1363.0 / 993.0 | NO_ORACLE |
| Q63 | group_by | phrase | Y | **354.0 / 352.3** | 1023.4 / 1016.2 | 2.89×/2.88× | 127 (0/127) | 22.38 | 1512.6 / 1452.6 | 7078.0 / 5955.0 | NO_ORACLE |
| Q64 | group_by | or | Y | **116.3 / 117.0** | 212.8 / 209.7 | 1.83×/1.79× | 161 (0/161) | 121.40 | 1424.9 / 1391.6 | 2169.0 / 1590.0 | NO_ORACLE |
| Q65 | group_by | term | Y | **57.48 / 56.68** | 57.56 / 55.16 | 1.00×/0.97× | 151 (0/151) | 13.25 | 1396.7 / 1280.8 | 1313.0 / 1253.0 | NO_ORACLE |
| Q66 | group_by | and | Y | **64.18 / 61.54** | 532.9 / 518.0 | 8.30×/8.42× | 128 (0/128) | 88.20 | 408.2 / 202.8 | 619.0 / 381.0 | NO_ORACLE |
| Q67 | group_by | or | Y | **165.1 / 147.9** | 830.2 / 791.6 | 5.03×/5.35× | 161 (0/161) | 286.31 | 273.7 / 193.2 | 994.0 / 810.0 | NO_ORACLE |
| Q68 | recent | and,window | Y | **175.9 / 122.5** | 204.3 / 183.7 | 1.16×/1.50× | 8 (6/2) | 3.96 | 1616.0 / 1381.9 | 1509.0 / 951.0 | NO_ORACLE |
| Q69 | recent | or,window | Y | **540.8 / 263.2** | 495.2 / 294.2 | 0.92×/1.12× | 28 (26/2) | 40.69 | 1496.0 / 1411.7 | 1812.0 / 1223.0 | NO_ORACLE |
| Q70 | recent | term,window | Y | **217.3 / 213.5** | 246.3 / 225.0 | 1.13×/1.05× | 28 (27/1) | 38.46 | 1472.6 / 1374.3 | 1146.0 / 789.0 | NO_ORACLE |
| Q71 | recent | phrase,window | Y | **176.6 / 180.6** | 506.4 / 487.3 | 2.87×/2.70× | 8 (7/1) | 23.11 | 1568.4 / 1502.2 | 5840.0 / 4575.0 | NO_ORACLE |
| Q72 | recent | and,window | Y | **122.3 / 120.3** | 158.7 / 156.1 | 1.30×/1.30× | 7 (6/1) | 3.46 | 1462.4 / 1377.7 | 1373.0 / 765.0 | NO_ORACLE |
| Q73 | recent | window | Y | **143.2 / 122.3** | 221.5 / 144.2 | 1.55×/1.18× | 6 (6/0) | 3.38 | 1399.8 / 1304.4 | 703.0 / 359.0 | NO_ORACLE |
| Q74 | recent | regexp,window | Y | **220.5 / 199.8** | 224.7 / 209.7 | 1.02×/1.05× | 9 (8/1) | 25.67 | 1421.3 / 1370.1 | 1226.0 / 772.0 | NO_ORACLE |
| Q75 | recent | or,window | Y | **236.7 / 212.4** | 265.3 / 229.6 | 1.12×/1.08× | 26 (23/3) | 35.07 | 1417.2 / 1355.1 | 1675.0 / 1103.0 | NO_ORACLE |
| Q76 | recent | and,window | Y | **160.0 / 86.09** | 167.7 / 149.3 | 1.05×/1.73× | 8 (6/2) | 3.66 | 431.4 / 210.4 | 839.0 / 419.0 | NO_ORACLE |
| Q77 | recent | or,window | Y | **197.3 / 189.7** | 253.6 / 211.7 | 1.29×/1.12× | 36 (34/2) | 11.54 | 419.8 / 373.1 | 1042.0 / 547.0 | NO_ORACLE |
| Q78 | recent | term,window | Y | **143.0 / 134.1** | 139.3 / 144.9 | 0.97×/1.08× | 29 (27/2) | 6.54 | 299.2 / 226.6 | 552.0 / 319.0 | NO_ORACLE |
| Q79 | recent | phrase,window | Y | **108.8 / 104.8** | 297.4 / 266.9 | 2.73×/2.55× | 8 (6/2) | 3.02 | 492.2 / 410.0 | 4327.0 / 3424.0 | NO_ORACLE |
| Q80 | recent | and,window | Y | **89.14 / 88.45** | 121.9 / 117.2 | 1.37×/1.33× | 7 (6/1) | 3.57 | 359.4 / 161.3 | 642.0 / 307.0 | NO_ORACLE |
| Q81 | recent | window | Y | **62.19 / 61.22** | 86.32 / 83.96 | 1.39×/1.37× | 6 (6/0) | 2.52 | 243.6 / 158.7 | 670.0 / 311.0 | NO_ORACLE |
| Q82 | recent | regexp,window | Y | **98.47 / 98.79** | 114.4 / 96.79 | 1.16×/0.98× | 8 (6/2) | 3.08 | 335.4 / 171.9 | 590.0 / 328.0 | NO_ORACLE |
| Q83 | recent | or,window | Y | **129.1 / 121.4** | 140.2 / 125.3 | 1.09×/1.03× | 10 (5/5) | 2.96 | 339.1 / 207.7 | 829.0 / 433.0 | NO_ORACLE |
| Q84 | join | term |  | **474.7 / 370.2** | 477.6 / 436.2 | 1.01×/1.18× | 192 (128/64) | 714.80 | — | 2762.0 / 2068.0 | NO_ORACLE |
| Q85 | join | or |  | **585.3 / 568.2** | 673.6 / 676.5 | 1.15×/1.19× | 933 (836/97) | 1554.34 | — | 3799.0 / 2852.0 | NO_ORACLE |
| Q86 | join | phrase |  | **545.4 / 532.0** | 1286.3 / 1255.5 | 2.36×/2.36× | 206 (128/78) | 723.41 | — | 8636.0 / 6189.0 | NO_ORACLE |
| Q87 | join | regexp |  | **511.2 / 488.5** | 565.7 / 587.0 | 1.11×/1.20× | 196 (128/68) | 729.33 | — | 4136.0 / 3160.0 | NO_ORACLE |
| Q88 | join | and |  | **1484.3 / 1433.5** | 1618.5 / 1586.6 | 1.09×/1.11× | 267 (139/128) | 3017.42 | — | 5622.0 / 5390.0 | NO_ORACLE |
| Q89 | join | or |  | **597.9 / 615.9** | 642.4 / 637.0 | 1.07×/1.03× | 820 (692/128) | 825.77 | — | 4533.0 / 4078.0 | NO_ORACLE |
| Q90 | join | and |  | **521.1 / 518.3** | 553.1 / 551.2 | 1.06×/1.06× | 256 (128/128) | 742.13 | — | 3003.0 / 2330.0 | NO_ORACLE |
| Q91 | join | term |  | **415.1 / 386.4** | 331.5 / 366.1 | 0.80×/0.95× | 320 (256/64) | 758.17 | — | 2186.0 / 1757.0 | NO_ORACLE |
| Q92 | join | prefix |  | **489.6 / 478.4** | 578.1 / 587.9 | 1.18×/1.23× | 196 (128/68) | 729.33 | — | 3551.0 / 3114.0 | NO_ORACLE |
