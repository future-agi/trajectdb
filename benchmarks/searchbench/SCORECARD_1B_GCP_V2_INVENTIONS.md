# SearchBench 1,000,000,000-Row (1B) Object-Storage Scorecard — V2 Inventions & Weak-Spot Closure

> **V3 Scope, Exclusion & Withdrawal Notice (Historical V2 Baseline):**
> - **Superseded by V3:** See **[SCORECARD_1B_GCP_V3_FINAL.md](SCORECARD_1B_GCP_V3_FINAL.md)** for the latest 1B GCS follow-up. All 1B scorecards share the three disclosures below:
> - **`NO_ORACLE` at 1B:** Every per-query `status` in the committed V2 1B JSON ([gcp_1b_gcs_v2_inventions_c4a_standard_16.json](gcp_1b_gcs_v2_inventions_c4a_standard_16.json)) is `NO_ORACLE` — no independent 1B external oracle was executed, and agreement with V1 is a self-consistency check only. The committed external oracle exists at 1M only ([oracle_1m.json](oracle_1m.json): `70` DuckDB 2.0.1 + `22` Python exact-oracle results).
> - **Cross-Cloud Published Reference:** TrajectDB V2 ran on GCP `c4a-standard-16` + GCS (`europe-west3`), whereas Datadog BYOC, ClickHouse, OpenSearch, and DuckDB figures are published AWS `m8gd.4xlarge` + S3 (`us-east-1`) references from `hippo-20261105` — different cloud and hardware, not a same-host comparison.
> - **Per-Query Mount Excluded & `(+mount)` Geomeans Withdrawn:** Every TrajectDB Cold latency and Cold speedup in this scorecard excludes the per-query cold metadata mount (`--cold-mount-per-query`: median `345.00 ms` in V2, `345.86 ms` in V1, `344.30 ms` in V3). Per [SCORECARD_1B_GCP_V3_FINAL.md](SCORECARD_1B_GCP_V3_FINAL.md), all italic `*(+mount)*` geomeans (`573.22 ms` 57-shared / `658.39 ms` all-92 in V2; `604.00 ms` / `817.27 ms` in V1) are **withdrawn** and are not valid true-cold comparisons: the archived JSONs store only a single median `mount_ms` per query rather than per-round mount times, so the runner added median mount to median Cold instead of pairing each round's mount with its first try. Any mount-inclusive comparison requires a re-run with current `examples/searchbench_1b_gcs.rs` (`true_cold_ms`).

> **100% Real 1B Live Cloud Object-Storage Measurement (Zero Extrapolation, Zero Data Block Cache, Zero Query Cache):**
> - **TrajectDB V2 (This Run):** Measured live on **`c4a-standard-16` (16 vCPU ARM Neoverse-V2, 64 GiB RAM / 61.4 GiB available, `europe-west3`)** against same-region **Google Cloud Storage (`gs://<gcs-bucket>/searchbench_1b_v2`, `STANDARD`, `EUROPE-WEST3`)** over the full **1,000,000,000-row** upstream ClickHouse `otel_logs` Parquet dataset (`64` time-ordered, `(ServiceName, Timestamp)`-sorted `.ctseg` + `.c8.ctidx` segments = **`37.731 GiB`** exact `gcloud storage du -s`, **`40.51 B/row`** — still **`10.4%` smaller than Datadog BYOC's `42.1 GiB`**).
> - **4 New Architectural Inventions + 5 Targeted Weak-Spot Fixes Validated Live at 1B Scale:**
>   1. **Invention #1 — Pareto BMW Impact Fast-Lane:** `Q33`, `Q34`, `Q35`, `Q53` BM25 Top-100 hit **`0` `.ctidx` GETs** (`58.6 / 47.4 ms`, `103.9 / 52.0 ms`, `101.7 / 43.5 ms`, `139.2 / 88.2 ms` — up to **`16.3×` faster than Datadog BYOC**!).
>   2. **Invention #2 — Auto-Mined Hot Bigrams + Unique-Interior-TF Theorem:** `Q10` (`"http get"` phrase count) drops from `416.8 / 385.3 ms` (`372` GETs / `103.3 MiB`) to **`0.34 / 0.19 ms` (`0` GETs / `0 B`)** — **`1,226×` Cold / `2,028×` Hot** speedup; `Q43` (phrase BM25) cuts I/O **`42.7×`** (`215.8 -> 5.05 MiB`, `4.0×–4.4×` faster).
>   3. **Invention #3 — Tier-0 Facet Histograms:** `Q55` (`SeverityText` Group-By) drops from `358.4 / 359.9 ms` (`192` GETs / `180.1 MiB`) to **`0.40 / 0.23 ms` (`0` GETs / `0 B`)** — **`896×` Cold / `1,565×` Hot** speedup.
>   4. **Invention #4 — `COL_ENC_HEX32_TILED` Binary `TraceId` Codec + Weak-Spot #5 (Single-Pass 16-Way Radix Parallel Self-Join):** Shrinks `.ctseg` across 1B rows (`23.60 -> 23.11 GiB`), cuts Self-Join GCS I/O **`4.11×`** (`42.06 -> 10.23 GiB`), and slashes Self-Join (`Q84–Q92`) geomean **`6.11×`** from `4,072.2 / 4,064.4 ms` to **`666.0 / 666.8 ms`** — sweeping ClickHouse **`9/9` Cold & `9/9` Hot** by **`5.90×` Cold / `4.75×` Hot**!
>   5. **Weak-Spot Fixes (`Q52` Lazy `AndNot` BMW, `Q73`/`Q81` Zero-`Timestamp` Pruning + Sorted Tail, `Q54–Q67` 1-GET Group-By, `Q11–Q15` Wave-2 Coalescing):** `Q52` drops **`16.76×` Cold** (`4,358.6 -> 260.1 ms`, `9,698 -> 259` GETs); `Q81` drops **`6.45×` Cold** (`556.8 -> 86.3 ms`, `66.95 -> 2.52 MiB`); `Q73` drops **`3.20×` Hot** (`461.6 -> 144.2 ms`, `70.68 -> 3.38 MiB`).
> - **Strict Cold/Hot Protocol Parity:** Identical protocol to [V1 Scorecard](SCORECARD_1B_GCP_VS_DATADOG.md): `rounds = 3`, `tries = 3`, **`--cold-mount-per-query`**, `enable_query_cache = false`, `block_cache_bytes = 0` (re-reading `6.17 GiB` Cold vs `6.17 GiB` Hot across the 57 shared queries from GCS — zero data block cache!). Query-only Cold geomean (excluding the `345.00 ms` median per-query cold mount) is `120.85 ms` (`192.35 ms` All-92); the unpaired mount-inclusive geomeans (~~`573.22 ms`~~ 57-shared / ~~`658.39 ms`~~ All-92) are **withdrawn** per the notice above and [SCORECARD_1B_GCP_V3_FINAL.md](SCORECARD_1B_GCP_V3_FINAL.md).
> - **1B Cross-Check & Oracle Scope:** All **92/92 queries** executed. Every per-query `status` in the V2 JSON is `NO_ORACLE`: no 1B oracle was run. The V2 output was compared with TrajectDB's own V1 1B run ([gcp_1b_gcs_c4a_standard_16.json](gcp_1b_gcs_c4a_standard_16.json)), whose statuses are also `NO_ORACLE` and whose DuckDB 2.0.1 output is not committed, so agreement with V1 is a self-consistency check, not an independent one (see Section 5). The committed external oracle is at 1M only: [oracle_1m.json](oracle_1m.json) holds `70` DuckDB 2.0.1 + `22` Python exact-oracle results.

---

## 1. Executive 1B Leaderboard (TrajectDB V2 vs V1 vs `hippo-20261105` 1B S3 Engines)

| Engine | Layout & Stored Size (B/row) | Load Wall Time | Supported | 57-Shared Cold gm (TrajectDB excludes per-query mount) *(+mount, unpaired)* | 57-Shared Hot gm | All-Supported Cold (TrajectDB excludes per-query mount) *(+mount, unpaired)* / Hot gm | 57-Shared Cold GETs / GiB | 57-Shared Hot GETs / GiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **TrajectDB V2 (1B GCS)** | **64 segs · `37.73 GiB`** (`23.11` `.ctseg` + `14.62` `.ctidx`; **`40.51 B/row`**) | `3,084 s` *(equiv 64-seg @ 6 workers; `3,297 s` incl. canary)* | **92/92 executed** (`0/92` external oracle; `92/92` same recorded output as V1, a self-check) | **`120.85 ms`** *(~~`573.22 ms`~~ withdrawn)* | **`75.31 ms`** | **`192.35` *(~~`658.39`~~ withdrawn)* / `122.45 ms`** *(all 92)* | **`11,843` / `6.17 GiB`** *(+mount: `37,493` / `9.00 GiB`)* | **`11,206` / `6.17 GiB`** |
| TrajectDB V1 (1B GCS) | 64 segs · `35.58 GiB` (`23.60` `.ctseg` + `11.99` `.ctidx`; `38.21 B/row`) | `2,646 s` *(equiv 64-seg @ 7 workers; `2,867 s` incl. canary)* | 92/92 (1B status `NO_ORACLE`, `0/92` external oracle; a DuckDB 2.0.1 comparison was recorded at run time, output not committed; external oracle at 1M only) | `159.17 ms` *(~~`604.00 ms`~~ withdrawn)* | `110.95 ms` | `297.50` *(~~`817.27`~~ withdrawn)* `/ 210.33 ms` *(all 92)* | `12,662` / `6.14 GiB` *(+mount: `38,312` / `7.15 GiB`)* | `12,025` / `6.14 GiB` |
| Datadog BYOC 0.1.36 (`hippo`, S3) | 64 splits · `42.1 GiB` (`45.2 B/row`) | 2,364 s | 77/92 | 515.2 ms | 344.4 ms | 588.3 / 423.0 ms *(77)* | 26,384 / 35.36 GiB | 22,735 / 34.58 GiB |
| ClickHouse 26.10 (`hippo`, S3) | 61 parts · `58.1 GiB` (`62.4 B/row`) | 1,288 s | 70/92 | 1343.4 ms | 904.1 ms | 1747.9 / 1230.1 ms *(70)* | 64,111 / 47.74 GiB | 53,791 / 47.46 GiB |
| OpenSearch 3.8 (`hippo`, S3) | 16 shards × 1 seg · `80.0 GiB` (`85.9 B/row`) | 8,847 s | 83/92 | 6089.5 ms | 265.6 ms\* | 6947.8 / 216.0 ms\* *(83)* | 10,596 / 82.78 GiB | 0 / 0.00 GiB |
| DuckDB 2.0 (`hippo`, S3) | sorted Parquet (no index) · `24.7 GiB` (`26.5 B/row`) | 1,453 s | 70/92 | 7768.7 ms | 6683.3 ms | 8525.5 / 7476.8 ms *(70)* | 401,572 / 332.89 GiB | 400,944 / 331.65 GiB |
| Grafana Loki 3.7.9 (`hippo`, S3) | 109,811 objects · `69.7 GiB` (`74.8 B/row`) | 5,256 s | 54/56 *(600 s cap†)* | —† | —† | —† | —† | —† |

> \* *OpenSearch 3.8 hot tries read from its local 8 MiB file cache (`0` S3 GETs), so only its cold try (`6,089.5 ms`) is object-storage comparable — yet TrajectDB V2's uncached GCS hot geomean (`75.31 ms` on 57-shared / `122.45 ms` across ALL 92 queries including 9 Self-Joins!) is **`3.53×` faster** on 57-shared and **`1.76×` faster** even on All-92 vs OpenSearch's 83-query local-SSD-cache hot geomean (`216.0 ms`)!*
> † *Loki hit 600 s timeouts on Q14 and Q29 and is excluded from the 57-shared common set per `hippo-20261105/README.md`.*
> *Published cross-cloud reference (different hardware/cloud):* TrajectDB V2 ran on GCP `c4a-standard-16` (16 vCPU ARM Neoverse-V2, 64 GiB RAM, `europe-west3`) + GCS (`STANDARD`, `EUROPE-WEST3`); `hippo-20261105` competitor numbers are published AWS references on `m8gd.4xlarge` (16 vCPU ARM Graviton4 / Neoverse-V2, 64 GiB RAM, `us-east-1`) + AWS S3 (`us-east-1`).

### 1a. Headline Speedups & Efficiency Multipliers (TrajectDB V2 1B GCS; Cold Excludes Per-Query Mount)

- **vs TrajectDB V1 (1B GCS, same hardware & protocol):** **`1.32×` faster 57-Shared Cold** (`159.17 -> 120.85 ms`), **`1.47×` faster 57-Shared Hot** (`110.95 -> 75.31 ms`), **`1.55×` faster All-92 Cold** (`297.50 -> 192.35 ms`), **`1.72×` faster All-92 Hot** (`210.33 -> 122.45 ms`), and **`2.43×` less Cold bytes read across all 92 queries** (`53.84 -> 22.17 GiB`, `46,070 -> 33,566` GETs).
- **vs Datadog BYOC 0.1.36 (57-shared):** **`4.26×` faster Cold** (`120.85` vs `515.2 ms`), **`4.57×` faster Hot** (`75.31` vs `344.4 ms`; `4.49×` vs `338 ms` README), **`10.4%` smaller storage** (`37.73` vs `42.1 GiB`), **`5.73×` less Cold bytes read** (`6.17` vs `35.36 GiB` query-only; **`3.93×` less** even including 57 full cold mounts = `9.00 GiB`), **`2.23×` fewer Cold query GETs** (`11,843` vs `26,384`).
- **vs Datadog BYOC 0.1.36 (all 77 Datadog-supported queries):** **`3.64×` faster Cold** (`161.59` vs `588.3 ms`), **`4.15×` faster Hot** (`101.99` vs `423.0 ms`), faster on **`60/77` Cold** and **`59/77` Hot** against this published AWS S3 reference (different hardware and cloud, not a same-VM run) and faster on **5/5 query groups** Datadog supports (plus answering all 9 Self-Joins, Q22–Q24 fuzzy, Q59 fuzzy group-by, and Q48–Q49 fuzzy BM25 that Datadog cannot run!).
- **vs ClickHouse 26.10 (all 70 ClickHouse-supported queries, published AWS S3 ref):** **`11.23×` faster Cold** (`155.64` vs `1747.9 ms`), **`12.29×` faster Hot** (`100.11` vs `1230.1 ms`), **`11.12×` Cold / `12.01×` Hot on 57-shared**, **`35.1%` smaller storage** (`37.73` vs `58.1 GiB`), and faster on **`70/70` Cold (`68/70` Hot)** — including **9/9 Self-Joins** by **`5.90×` Cold / `4.75×` Hot**.
- **vs OpenSearch 3.8 (57-shared):** **`50.39×` faster Cold** (`120.85` vs `6089.5 ms`), **`3.53×` faster Hot** even against OpenSearch's local-SSD file cache (`75.31` vs `265.6 ms`), **`52.8%` smaller storage** (`37.73` vs `80.0 GiB`).
- **vs DuckDB 2.0 (57-shared):** **`64.28×` faster Cold** (`120.85` vs `7768.7 ms`), **`88.75×` faster Hot** (`75.31` vs `6683.3 ms`), **`53.9×` less Cold bytes read**, **`33.9×` fewer Cold GETs**.

---

## 2. Per-Group Cold & Hot Geomean Across All 6 Query Groups (ms)

| Query Group | TrajectDB V2 Cold / Hot | TrajectDB V1 Cold / Hot | V2 vs V1 (C / H) | Datadog BYOC Cold / Hot | ClickHouse Cold / Hot | OpenSearch Cold / Hot\* | DuckDB Cold / Hot | V2 vs Datadog (C / H) | V2 vs ClickHouse (C / H) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo)** | **120.8 / 75.31** | 159.2 / 111.0 | **1.32× / 1.47×** | 515.2 / 344.4 | 1343.4 / 904.1 | 6089.5 / 265.6 | 7768.7 / 6683.3 | **4.26× / 4.57×** | **11.12× / 12.01×** |
| **77 Datadog-shared** | **161.6 / 102.0** | 222.8 / 154.6 | **1.38× / 1.52×** | 588.3 / 423.0 | 1343.4 / 904.1 *(57)* | 6392.7 / 230.3 | 7768.7 / 6683.3 *(57)* | **3.64× / 4.15×** | **8.31× / 8.86×** |
| **70 ClickHouse-shared** | **155.6 / 100.1** | 242.5 / 173.8 | **1.56× / 1.74×** | 515.2 / 344.4 *(57)* | 1747.9 / 1230.1 | 6523.6 / 249.0 *(61)* | 8525.5 / 7476.8 | **3.31× / 3.44×** | **11.23× / 12.29×** |
| **All 92 Queries** | **192.4 / 122.5** | 297.5 / 210.3 | **1.55× / 1.72×** | 588.3 / 423.0 *(77)* | 1747.9 / 1230.1 *(70)* | 6947.8 / 216.0 *(83)* | 8525.5 / 7476.8 *(70)* | **3.06× / 3.45×** | **9.09× / 10.05×** |
| Q01–Q32 Count (28 shared) | **74.12 / 31.81** | 85.67 / 43.11 | **1.16× / 1.36×** | 411.7 / 247.4 | 1541.8 / 1094.6 | 4955.8 / 246.7 | 12683.5 / 11913.6 | **5.56× / 7.78×** | **20.80× / 34.41×** |
| Q01–Q32 Count (all 32) | **87.58 / 37.36** | 96.93 / 49.19 | **1.11× / 1.32×** | 408.2 / 250.5 *(29)* | 1861.3 / 1362.8 *(31)* | 5661.3 / 236.9 | 14075.6 / 13282.4 *(31)* | **4.66× / 6.71×** | **21.25× / 36.48×** |
| Q33–Q53 BM25 Top-100 (19 DD-shared) | **361.2 / 231.5** | 579.2 / 389.0 | **1.60× / 1.68×** | 904.2 / 790.8 | N/A | 7351.7 / 135.6 | N/A | **2.50× / 3.42×** | CH unsupp. |
| Q33–Q53 BM25 Top-100 (all 21) | **369.7 / 222.8** | 568.1 / 377.3 | **1.54× / 1.69×** | 904.2 / 790.8 *(19)* | N/A | 8330.7 / 129.9 | N/A | **2.45× / 3.55×** | CH unsupp. |
| Q54–Q67 Group-By (13 shared) | **183.7 / 168.2** | 315.9 / 301.9 | **1.72× / 1.79×** | 546.3 / 387.5 | 1160.4 / 820.2 | 7347.5 / 1195.5 | 12245.0 / 11757.1 | **2.97× / 2.30×** | **6.32× / 4.88×** |
| Q54–Q67 Group-By (all 14) | **185.2 / 166.1** | 304.6 / 286.9 | **1.64× / 1.73×** | 546.3 / 387.5 *(13)* | 1403.8 / 1015.8 | 7746.7 / 1033.6 | 13289.4 / 12785.9 | **2.95× / 2.33×** | **7.58× / 6.11×** |
| Q68–Q75 Recent ORDERED (8) | **267.8 / 224.3** | 350.5 / 336.6 | **1.31× / 1.50×** | 1480.0 / 1383.7 | 1566.6 / 997.7 | 9301.9 / 81.00 | 2999.6 / 2229.8 | **5.53× / 6.17×** | **5.85× / 4.45×** |
| Q76–Q83 Recent UNORDERED (8) | **152.8 / 139.8** | 207.4 / 196.7 | **1.36× / 1.41×** | 357.3 / 225.4 | 902.3 / 491.3 | 6042.0 / 97.84 | 1727.4 / 1057.8 | **2.34× / 1.61×** | **5.90× / 3.51×** |
| Q84–Q92 Self-Join (9) | **666.0 / 666.8** | 4072.2 / 4064.4 | **6.11× / 6.10×** | N/A | 3928.1 / 3170.0 | N/A | 7949.6 / 7476.1 | DD unsupp. | **5.90× / 4.75×** |

---

## 3. Spotlight: Live 1B Impact of All 4 New Inventions & 5 Weak-Spot Fixes

| Innovation / Fix | Target Queries | V1 Cold / Hot (GETs · MiB) | V2 Cold / Hot (GETs · MiB) | Speedup (C / H) | I/O Reduction | Live 1B Outcome |
|---|---|---:|---:|---:|---:|---|
| **Inv #1: Pareto BMW Impact Fast-Lane** | Q33 (term BM25) | 185.3 / 143.9 ms (268 · 11.03 MiB) | **58.59 / 47.41 ms** (5 · 0.65 MiB) | **3.16× / 3.04×** | **17.0×** | 0 `.ctidx` GETs; **14.7× C / 16.3× H faster than DD** |
| **Inv #1: Pareto BMW Impact Fast-Lane** | Q34 (term BM25) | 813.9 / 221.6 ms (1,224 · 46.96 MiB) | **103.9 / 52.01 ms** (7 · 1.28 MiB) | **7.83× / 4.26×** | **36.6×** | 0 `.ctidx` GETs; **8.4× C / 13.9× H faster than DD** |
| **Inv #1: Pareto BMW Impact Fast-Lane** | Q35 (term BM25) | 145.0 / 85.09 ms (197 · 3.29 MiB) | **101.7 / 43.54 ms** (5 · 0.49 MiB) | **1.43× / 1.95×** | **6.7×** | 0 `.ctidx` GETs; **6.9× C / 14.9× H faster than DD** |
| **Inv #1: Pareto BMW Impact Fast-Lane** | Q47 (prefix BM25) | 191.1 / 132.8 ms (272 · 11.04 MiB) | **72.26 / 46.49 ms** (9 · 0.66 MiB) | **2.64× / 2.86×** | **16.7×** | 4 `.ctidx` GETs; **11.5× C / 16.9× H faster than DD** |
| **Inv #1: Pareto BMW Impact Fast-Lane** | Q53 (term+win BM25) | 205.6 / 160.8 ms (332 · 10.59 MiB) | **139.2 / 88.21 ms** (69 · 0.68 MiB) | **1.48× / 1.82×** | **15.6×** | 0 `.ctidx` GETs; **5.5× C / 8.1× H faster than DD** |
| **Inv #2: Auto-Mined Hot Bigrams** | Q10 (2-term phrase) | 416.8 / 385.3 ms (372 · 103.27 MiB) | **0.34 / 0.19 ms** (0 · 0.00 MiB) | **1225.82× / 2028.00×** | **∞ (0 B)** | **0 GETs / 0 B**; **1,589× C / 1,155× H faster than DD** |
| **Inv #2 + #1: Hot Bigram BM25** | Q43 (phrase BM25) | 587.1 / 459.6 ms (505 · 215.82 MiB) | **148.5 / 104.9 ms** (264 · 5.05 MiB) | **3.95× / 4.38×** | **42.7×** | 42.7× less I/O; **5.6× C / 7.4× H faster than DD** |
| **Inv #3: Tier-0 Facet Histograms** | Q55 (Severity Group-By) | 358.4 / 359.9 ms (192 · 180.06 MiB) | **0.40 / 0.23 ms** (0 · 0.00 MiB) | **896.02× / 1565.00×** | **∞ (0 B)** | **0 GETs / 0 B**; **768× C / 598× H faster than DD** |
| **Inv #4 + Fix #5: `HEX32` + 16-Way Radix** | Q84 (Self-Join term) | 2806.2 / 2802.5 ms (524 · 4678.15 MiB) | **477.6 / 436.2 ms** (320 · 759.81 MiB) | **5.88× / 6.42×** | **6.2×** | 6.16× less I/O; **5.78× C / 4.74× H faster than CH** |
| **Inv #4 + Fix #5: `HEX32` + 16-Way Radix** | Q88 (Self-Join heavy) | 9720.0 / 9741.9 ms (512 · 4509.64 MiB) | **1618.5 / 1586.6 ms** (331 · 3061.22 MiB) | **6.01× / 6.14×** | **1.5×** | Flips from 1.73× slower to **3.47× faster than CH** |
| **Inv #4 + Fix #5: `HEX32` + 16-Way Radix** | Q91 (Self-Join term) | 2733.8 / 2706.9 ms (445 · 4489.20 MiB) | **331.5 / 366.1 ms** (384 · 758.63 MiB) | **8.25× / 7.39×** | **5.9×** | 5.92× less I/O; **6.59× C / 4.80× H faster than CH** |
| **Fix #1: Lazy `AndNot` BMW** | Q52 (`error AND NOT cache`) | 4358.6 / 616.0 ms (9,698 · 340.18 MiB) | **260.1 / 125.1 ms** (259 · 18.93 MiB) | **16.76× / 4.92×** | **18.0×** | 37.4× fewer GETs; flips 3.87× slower -> **4.33× C / 6.36× H faster than DD** |
| **Fix #3: Zero-`Timestamp` Sorted Tail** | Q81 (Recent UNORD tail) | 556.8 / 494.8 ms (6 · 66.95 MiB) | **86.32 / 83.96 ms** (6 · 2.52 MiB) | **6.45× / 5.89×** | **26.5×** | 26.6× less I/O; flips 2.29× slower -> **2.82× C / 1.89× H faster than DD** |
| **Fix #3: Zero-`Timestamp` Sorted Tail** | Q73 (Recent ORD tail) | 473.6 / 461.6 ms (9 · 70.68 MiB) | **221.5 / 144.2 ms** (7 · 3.38 MiB) | **2.14× / 3.20×** | **20.9×** | 20.9× less I/O; **6.32× C / 9.05× H faster than DD** |

---

## 4. Exact 1B Storage Breakdown, Load Metrics & GCS I/O (Query-Only & With Mount)

### 4a. Storage Footprint & Load Wall Time (V2 vs V1)
- **Exact GCS Storage (`gcloud storage du -s`):** **`40,512,979,948` bytes = `37.731 GiB`** (`40.51 B/row`) across `64` time-partitioned segments (`1,000,000,000` rows):
  - **`.ctseg` (64 columnar segments):** **`23.112 GiB`** (`24,816,374,601` B) — **`-0.483 GiB` (`-2.05%`) smaller than V1 (`23.595 GiB`)** thanks to Invention #4 (`COL_ENC_HEX32_TILED` 16-byte raw binary `TraceId` encoding, zero zstd decode cost!).
  - **`.c8.ctidx` (64 text indices):** **`14.619 GiB`** (`15,696,580,499` B) vs V1 `11.989 GiB` (`+2.630 GiB` for Pareto BMW impact fast-lanes, auto-mined hot bigrams, and Tier-0 facet histograms).
  - **Manifest + `_latest`:** `24,848` B (`24.3 KiB`).
  - **Net vs Competitors:** **`10.4%` smaller than Datadog BYOC (`42.1 GiB`)**, **`35.1%` smaller than ClickHouse (`58.1 GiB`)**, **`52.8%` smaller than OpenSearch (`80.0 GiB`)**.
- **1B Parallel Load Wall Time (`c4a-standard-16`, 64 GiB RAM):**
  - Segment 1 canary (`15,409,152` rows, 1 worker, measured via `/usr/bin/time -v`): **`260.6 s`** (`ingest=168.3 s`, `compact+upload=92.3 s`), peak RSS **`9.30 GiB`** (`9,749,560 KiB`, `0` swaps) — safely sized to **`6` parallel workers** (`6 × 9.30 = 55.8 GiB < 61.4 GiB` available RAM; `MemAvailable` stayed `>= 14.5 GiB` throughout, `0` OOMs).
  - Segments 2–64 (`984,590,848` rows, 6 parallel workers): **`3,036.1 s`** (`324,295 rows/s` built; equivalent 64-seg @ 6 workers = **`3,084.3 s` = `324,224 rows/s`**; total sequential wall incl. separate 1-worker canary = **`3,296.7 s`**).

### 4b. Exact GCS GETs & GiB Read (Cold vs Hot, Query-Only & With Mount)
- **Per-Query Cold Mount Metadata Read (`median_mount_ms = 345.00 ms` vs V1 `345.86 ms`):** `450` GCS GETs / **`50.80 MiB`** per cold mount across all 64 segments (`53,263,791 B`: manifest + `_latest` + 64 `.ctseg` headers/directories + 64 `.ctidx` headers/Tier-0 dictionaries/Pareto fast-lanes/hot bigrams/facet histograms/Minute-Run indices). In production, this mount happens once per node startup, not per query.
- **Zero-GET, Zero-`.ctseg`, and Zero-`.ctidx` Proofs on Live 1B GCS:**
  - **5/57 shared queries (`Q01`, `Q02`, `Q10`, `Q30`, `Q55`)** execute with **`0` GCS GETs (`0 B`)** in **`0.34–0.40 ms` cold / `0.17–0.24 ms` hot** (up from 3/57 in V1!).
  - **4/21 BM25 Top-100 queries (`Q33`, `Q34`, `Q35`, `Q53`)** execute with **`0` `.ctidx` GETs** (`5–69` `.ctseg` row-fetch GETs only, `0.49–1.28 MiB`)!
  - **33/57 shared queries (`37/92` overall)** hit **`0` `.ctseg` GETs (`0 B` of column data)**!
  - **Proof of Zero Data Block Cache on Hot Tries:** `block_cache_bytes = 0` & `enable_query_cache = false` -> across the 57 shared queries, Hot tries re-read **`11,206` GCS GETs / `6.17 GiB`** (`6,624,709,790 B`) vs Cold **`11,843` GCS GETs / `6.17 GiB`** (`6,628,386,350 B`) — **99.94% identical bytes re-fetched from GCS**!

| Query Group | V2 Cold GETs / GiB (query-only) | V2 Cold + Mount GETs / GiB | V2 Hot GETs / GiB | V2 `.ctseg` / `.ctidx` Cold GiB | V1 Cold GETs / GiB | Datadog BYOC Cold GETs / GiB | ClickHouse Cold GETs / GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| **57 Shared (all 4 hippo)** | **11,843 / 6.17 GiB** | 37,493 / 9.00 GiB | 11,206 / 6.17 GiB | 1.05 / 5.12 GiB | 12,662 / 6.14 GiB | 26,384 / 35.36 GiB | 64,111 / 47.74 GiB |
| **77 Datadog-shared** | **24,700 / 11.24 GiB** | 59,350 / 15.06 GiB | 21,012 / 8.63 GiB | 1.09 / 10.15 GiB | 36,748 / 11.07 GiB | 37,589 / 54.80 GiB | 64,111 / 47.74 GiB |
| **70 ClickHouse-shared** | **18,885 / 16.59 GiB** | 50,385 / 20.06 GiB | 16,535 / 16.58 GiB | 10.26 / 6.32 GiB | 20,165 / 48.39 GiB | 26,384 / 35.36 GiB | 119,782 / 84.33 GiB |
| **All 92 Queries** | **33,566 / 22.17 GiB** | 74,966 / 26.74 GiB | 26,820 / 19.06 GiB | 10.31 / 11.87 GiB | 46,070 / 53.84 GiB | 37,589 / 54.80 GiB | 119,782 / 84.33 GiB |
| Q01–Q32 Count (28 shared) | **8,666 / 3.39 GiB** | 21,266 / 4.78 GiB | 8,033 / 3.38 GiB | 0.00 / 3.39 GiB | 9,104 / 3.11 GiB | 13,036 / 7.56 GiB | 37,612 / 29.46 GiB |
| Q01–Q32 Count (all 32) | **10,897 / 3.68 GiB** | 25,297 / 5.27 GiB | 8,749 / 3.67 GiB | 0.00 / 3.68 GiB | 11,383 / 3.40 GiB | 13,482 / 7.70 GiB | 50,264 / 43.62 GiB |
| Q33–Q53 BM25 Top-100 (19 DD-shared) | **12,601 / 4.85 GiB** | 21,151 / 5.80 GiB | 9,550 / 2.25 GiB | 0.04 / 4.82 GiB | 23,702 / 4.72 GiB | 10,759 / 19.30 GiB | N/A |
| Q33–Q53 BM25 Top-100 (all 21) | **14,425 / 5.37 GiB** | 23,875 / 6.42 GiB | 10,029 / 2.27 GiB | 0.05 / 5.33 GiB | 25,521 / 5.23 GiB | 10,759 / 19.30 GiB | N/A |
| Q54–Q67 Group-By (13 shared) | **2,912 / 2.56 GiB** | 8,762 / 3.21 GiB | 2,908 / 2.56 GiB | 0.86 / 1.70 GiB | 3,290 / 2.61 GiB | 6,010 / 10.84 GiB | 9,693 / 11.54 GiB |
| Q54–Q67 Group-By (all 14) | **3,314 / 2.67 GiB** | 9,614 / 3.36 GiB | 3,120 / 2.67 GiB | 0.94 / 1.72 GiB | 3,672 / 2.72 GiB | 6,010 / 10.84 GiB | 20,469 / 18.57 GiB |
| Q68–Q75 Recent ORDERED (8) | **134 / 0.18 GiB** | 3,734 / 0.58 GiB | 134 / 0.18 GiB | 0.16 / 0.02 GiB | 128 / 0.32 GiB | 4,191 / 16.29 GiB | 7,830 / 3.91 GiB |
| Q76–Q83 Recent UNORDERED (8) | **131 / 0.04 GiB** | 3,731 / 0.44 GiB | 131 / 0.04 GiB | 0.03 / 0.01 GiB | 140 / 0.10 GiB | 3,147 / 0.67 GiB | 8,976 / 2.84 GiB |
| Q84–Q92 Self-Join (9) | **4,665 / 10.23 GiB** | 8,715 / 10.67 GiB | 4,657 / 10.23 GiB | 9.12 / 1.10 GiB | 5,226 / 42.06 GiB | N/A | 32,243 / 15.39 GiB |

---

## 5. 1,000,000,000-Row Cross-Check vs TrajectDB V1 (`92/92` Same Recorded Output as V1; 1B Status `NO_ORACLE`)

Every query in `gcp_1b_gcs_v2_inventions_c4a_standard_16.json` (**92/92 queries**) was compared with TrajectDB's own V1 1B run (`gcp_1b_gcs_c4a_standard_16.json`), which is itself `NO_ORACLE` at 1B, and no script that performs the comparison is committed. For V1, a comparison against DuckDB 2.0.1 on upstream `part_000.parquet` was recorded at run time, along with the `Q13` bounds and a `21/21` BM25 row-count check backed by a 1,500-document unit test; that DuckDB output is not committed either. The committed external oracle for this suite is at 1M only: [oracle_1m.json](oracle_1m.json) holds `70` DuckDB 2.0.1 + `22` Python exact-oracle results.

**Evidence status:** no 1B oracle status exists. Every per-query `status` in both the V2 and the V1 JSON is `NO_ORACLE`, and no DuckDB 1B output is committed. This table therefore shows that V2 agrees with TrajectDB's own V1 output. For `Q13` and `Q33–Q53` (22 queries) that V1 output was itself checked only by row count, bounds and a 1,500-document unit test.

| Verification Category | Queries Checked | 1B Status | V2 vs TrajectDB V1 (self-check) |
|---|---:|---|---|
| **Total Corpus Rows** | `SELECT count()` | **NO_ORACLE** | `1,000,000,000 == 1,000,000,000` across 64 GCS segments |
| **Count — Non-Fuzzy (`Q01–Q12, Q14–Q21, Q25–Q32`)** | **28 / 28** | **NO_ORACLE (1B)** | Every count equals V1's (`Q10=27,865,454` via 0-GET hot bigram, the same as V1) |
| **Count — Fuzzy Levenshtein-1/2 (`Q22–Q24`)** | **3 / 3** | **NO_ORACLE (1B)** | `Q22=19,520,292`, `Q23=19,520,916`, `Q24=19,520,322` |
| **Count — Proximity (`Q13`)** | **1 / 1** | **NO_ORACLE (1B)** | `Q13=50,654,023` identical to V1 (`Q11 <= Q13 <= Q03`) |
| **BM25 Top-100 (`Q33–Q53`)** | **21 / 21** | **NO_ORACLE (1B)** | All 21 return `100` rows, and **21/21 have the same `sample_row` + `top5_rows` as V1**; no oracle compared the rows (incl. 0-`.ctidx`-GET `Q33–Q35, Q53` & lazy `AndNot` `Q52`!) |
| **Group-By (`Q54–Q67`)** | **14 / 14** | **NO_ORACLE (1B)** | Every group key & exact count identical (incl. 0-GET `Q55` `[error, 54412537]`, 30/30 minute buckets `Q61–Q65`, 2-key `Q67`) |
| **Recent ORDERED (`Q68–Q75`)** | **8 / 8** | **NO_ORACLE (1B)** | Exact `100/100` rows & exact `top5_rows` nanosecond timestamps (incl. zero-`Timestamp` tail `Q73`) |
| **Recent UNORDERED (`Q76–Q83`)** | **8 / 8** | **NO_ORACLE (1B)** | Exact `100/100` rows & exact `sample_row` / `top5_rows` (incl. zero-`Timestamp` tail `Q81`) |
| **Self-Join `count(DISTINCT a.TraceId)` (`Q84–Q92`)** | **9 / 9** | **NO_ORACLE (1B)** | All 9 exact distinct TraceId counts identical (`Q84=6,857,179`, `Q88=11,746,341`, `Q89=11,199,799`, `Q90=8,690,747`, etc.) via `COL_ENC_HEX32_TILED` + 16-way radix join |
| **TOTAL** | **92 / 92** | **NO_ORACLE (1B)** | **92/92 same recorded output as TrajectDB's own V1 run (a self-check)** (`0` mismatches / `0` errors vs V1). JSON status is `NO_ORACLE` for all 92; V1's 70 DuckDB matches are not committed, and `Q13` and `Q33–Q53` were checked only by row count, bounds and a 1,500-document unit test. External oracle at 1M only: `70` DuckDB 2.0.1 + `22` Python exact oracle ([oracle_1m.json](oracle_1m.json)) |

---

## 6. Honest Transparency: Remaining Queries Where Competitors Are Still Faster & V2 Trade-offs

Reporting every single query where Datadog BYOC (1B S3) or ClickHouse (1B S3) still outperforms TrajectDB V2 (1B GCS), plus every real V2 trade-off:

### 6a. Comparison vs Published Datadog BYOC 0.1.36 AWS S3 Ref (`60/77` Cold, `59/77` Hot)
TrajectDB V2 (GCP `c4a-standard-16` + GCS) is faster on **60/77 Cold** and **59/77 Hot** against the published Datadog BYOC reference (AWS `m8gd.4xlarge` + S3, different hardware and cloud), and is faster on **5/5** supported query groups by `2.34×–5.56×` Cold and `1.61×–7.78×` Hot). The **17 queries where Datadog BYOC is still faster Cold** (and 18 Hot) fall into 3 honest, well-understood buckets:
1. **Non-minute multi-term Group-By (`Q54, Q56, Q57, Q60, Q66, Q67` — 6 queries; plus `Q58` Hot only):** `383–830 ms` Cold (`373–792 ms` Hot) vs Datadog `223–408 ms` Cold (`141–338 ms` Hot; `1.31×–3.03×` slower Cold, `1.17×–4.10×` slower Hot). Although Weak-Spot Fix #2 eliminated extra `.ctseg` GETs (`Q54`: `100 -> 64`, `Q56`: `128 -> 64`, `Q66`: `192 -> 128`), wall time stayed flat because TrajectDB still transfers `210–370 MiB` of full-segment compressed `SeverityText`/`ScopeName` tiles over GCS for multi-term boolean predicates where Tier-0 single-term facet histograms (`Q55`) do not apply, whereas Datadog reads compact bitpacked fast fields. *(Note: On single-term `Q55` = `0.40 ms` and minute-rollup `Q61–Q65` = `57.6–1,023 ms`, TrajectDB V2 dominates, winning the overall Group-By group **`2.97×` Cold / `2.30×` Hot**.)*
2. **4-Token High-Frequency Phrase & Proximity Counts (`Q11, Q13, Q14, Q15` — 4 queries):** `579–1,022 ms` Cold (`568–1,005 ms` Hot) vs Datadog `321–545 ms` Cold (`355–466 ms` Hot; `1.80×–2.20×` slower Cold). Wave-2 coalescing reduced GET counts (`Q11`: `756 -> 686`, `Q14/Q15`: `820 -> 750`) and sped up `Q14/Q15` by `6%–11%`, but coalesced position-stream range reads increased bytes transferred (`423.7 -> 553.2 MiB` on `Q11`, `470.8 -> 600.3 MiB` on `Q14/Q15`). Because 4-token phrases cannot be collapsed into 2-token hot bigrams (`Q10`), Section 5 position decoding across 64 segments remains network-bound (~`550–600 MiB`).
3. **Close Multi-Term BM25 Ties (`Q36, Q37, Q39, Q42, Q44, Q51` — 6 Cold; `Q39, Q42, Q44, Q51` — 4 Hot) & `Q29` (`or,negation` Cold) / `Q03, Q06, Q31` (Hot only):**
   - Multi-term BM25 `Q36, Q37, Q39, Q42, Q44, Q51`: `843–1,303 ms` Cold vs Datadog `784–1,119 ms` (`1.07×–1.34×` slower Cold; `Q36` and `Q37` flip to TrajectDB wins on Hot: `510 vs 705 ms` and `746.5 vs 747.0 ms`!). Pareto impact fast-lanes accelerate single-term / prefix / bigram BM25 (`Q33, Q34, Q35, Q43, Q47, Q53`), while multi-term high-frequency `AND`/`OR` BM25 still scans `393–713 MiB` of posting superblocks.
   - `Q29` (`or,negation` Cold): `244.1 ms` vs Datadog `205.9 ms` (`1.19×` slower Cold; TrajectDB wins Hot `245.9 vs 317.4 ms`).
   - Hot-only narrow margins: `Q03` (`163.8 vs 132.8 ms`), `Q06` (`156.8 vs 138.5 ms`), `Q31` (`139.8 vs 136.9 ms` — 2% diff), where TrajectDB wins all three Cold (`167.5 vs 473.7`, `156.8 vs 236.3`, `187.5 vs 356.6 ms`).

### 6b. Comparison vs Published ClickHouse 26.10 AWS S3 Ref (`70/70` Cold, `68/70` Hot)
- **Cold:** TrajectDB V2 (GCP GCS) is faster on **`70/70` Cold** queries against published ClickHouse 26.10 (AWS S3), including all **9/9 Self-Joins (`Q84–Q92`)** by `3.47×–7.31×`.
- **Hot:** TrajectDB V2 wins **`68/70` Hot**; ClickHouse is faster Hot only on 2 multi-term Group-By queries: `Q54` (`579.4 vs 512.0 ms`, `1.13×`) and `Q66` (`518.0 vs 381.0 ms`, `1.36×`).

### 6c. Honest V2 Resource Trade-offs vs V1
- **Storage size:** `+2.15 GiB` (`+6.0%`: `35.58 -> 37.73 GiB`) from adding Pareto impact fast-lanes, auto-mined hot bigrams, and Tier-0 facet histograms into `.c8.ctidx` (partially offset by `-0.48 GiB` saved in `.ctseg` by `COL_ENC_HEX32_TILED`). Still **`10.4%` smaller than Datadog BYOC (`42.1 GiB`)**.
- **Mount metadata payload:** `18.10 MiB` (V1) -> **`50.80 MiB`** (V2) across all 64 segments (`450` GETs unchanged; `median_mount_ms` unchanged at `345.0 ms` vs V1 `345.86 ms`).
- **Build-time peak RSS & load time:** Peak RSS during 15.6M-row segment compaction rose from `7.18 GiB` (V1) to **`9.30 GiB`** (V2) due to hot-bigram mining and impact-lane construction, requiring `6` parallel workers instead of `7` on a 64 GiB node (`3,084 s` vs V1 `2,646 s`, `+16.6%`).

---

## 7. Complete Per-Query 1B Table (`Q01–Q92`: TrajectDB V2 vs V1 vs Datadog BYOC & ClickHouse)

The Parity column copies each query's `status` from [gcp_1b_gcs_v2_inventions_c4a_standard_16.json](gcp_1b_gcs_v2_inventions_c4a_standard_16.json). It is `NO_ORACLE` for all 92 queries because the 1B run used no oracle. Comparisons with the V1 run are TrajectDB agreeing with its own earlier output, not an independent check.

| QID | Task | Filter | 57 | V2 Cold / Hot (ms) | V1 Cold / Hot (ms) | V2/V1 (C/H) | V2 Cold GETs (seg/idx) | V2 Cold MiB | Datadog C/H (ms) | ClickHouse C/H (ms) | Parity |
|---|---|---|:---:|---:|---:|---:|---:|---:|---:|---:|---|
| Q01 | count | term | Y | **0.35 / 0.23** | 0.36 / 0.20 | 1.03×/0.87× | 0 (0/0) | 0.00 | 423.6 / 117.6 | 290.0 / 120.0 | NO_ORACLE |
| Q02 | count | term | Y | **0.37 / 0.17** | 0.36 / 0.22 | 0.97×/1.29× | 0 (0/0) | 0.00 | 313.3 / 127.5 | 244.0 / 228.0 | NO_ORACLE |
| Q03 | count | and | Y | **167.5 / 163.8** | 171.5 / 165.1 | 1.02×/1.01× | 128 (0/128) | 120.70 | 473.7 / 132.8 | 977.0 / 498.0 | NO_ORACLE |
| Q04 | count | and | Y | **298.1 / 286.0** | 294.6 / 300.1 | 0.99×/1.05× | 256 (0/256) | 205.26 | 476.3 / 330.9 | 1679.0 / 781.0 | NO_ORACLE |
| Q05 | count | and | Y | **158.2 / 114.1** | 119.4 / 123.1 | 0.75×/1.08× | 512 (0/512) | 161.13 | 369.0 / 204.6 | 2039.0 / 1138.0 | NO_ORACLE |
| Q06 | count | or | Y | **156.8 / 156.8** | 160.9 / 156.4 | 1.03×/1.00× | 128 (0/128) | 150.59 | 236.3 / 138.5 | 531.0 / 393.0 | NO_ORACLE |
| Q07 | count | or | Y | **132.5 / 94.95** | 86.87 / 89.46 | 0.66×/0.94× | 256 (0/256) | 43.21 | 369.3 / 212.6 | 1106.0 / 618.0 | NO_ORACLE |
| Q08 | count | or | Y | **126.2 / 93.64** | 99.68 / 100.3 | 0.79×/1.07× | 451 (0/451) | 23.65 | 290.5 / 156.9 | 1653.0 / 1017.0 | NO_ORACLE |
| Q09 | count | or,minmatch | Y | **371.2 / 317.8** | 335.8 / 386.6 | 0.90×/1.22× | 256 (0/256) | 239.71 | 541.8 / 479.8 | 1258.0 / 944.0 | NO_ORACLE |
| Q10 | count | phrase | Y | **0.34 / 0.19** | 416.8 / 385.3 | 1225.82×/2028.00× | 0 (0/0) | 0.00 | 540.4 / 219.5 | 2983.0 / 2217.0 | NO_ORACLE |
| Q11 | count | phrase | Y | **1022.1 / 1005.4** | 1020.3 / 1009.3 | 1.00×/1.00× | 686 (0/686) | 553.24 | 544.1 / 437.1 | 7049.0 / 5844.0 | NO_ORACLE |
| Q12 | count | phrase | Y | **293.7 / 191.2** | 259.8 / 207.3 | 0.88×/1.08× | 1088 (0/1088) | 134.90 | 690.3 / 362.9 | 4738.0 / 3295.0 | NO_ORACLE |
| Q13 | count | phrase,proximity |  | **578.8 / 568.0** | 615.8 / 612.5 | 1.06×/1.08× | 256 (0/256) | 219.33 | 321.0 / 354.6 | — | NO_ORACLE |
| Q14 | count | phrase,or | Y | **1017.9 / 1000.1** | 1077.1 / 1095.3 | 1.06×/1.10× | 750 (0/750) | 600.29 | 545.1 / 466.3 | 6357.0 / 5808.0 | NO_ORACLE |
| Q15 | count | phrase,and | Y | **991.4 / 977.5** | 1097.9 / 1080.4 | 1.11×/1.11× | 750 (0/750) | 600.29 | 450.3 / 400.8 | 6145.0 / 5572.0 | NO_ORACLE |
| Q16 | count | regexp | Y | **26.19 / 0.23** | 31.73 / 0.25 | 1.21×/1.09× | 4 (0/4) | 0.01 | 306.9 / 128.0 | 547.0 / 346.0 | NO_ORACLE |
| Q17 | count | regexp | Y | **115.2 / 65.22** | 106.3 / 62.68 | 0.92×/0.96× | 172 (0/172) | 45.80 | 224.1 / 129.8 | 921.0 / 737.0 | NO_ORACLE |
| Q18 | count | regexp | Y | **130.1 / 57.15** | 84.08 / 58.95 | 0.65×/1.03× | 186 (0/186) | 22.10 | 224.1 / 153.0 | 1508.0 / 993.0 | NO_ORACLE |
| Q19 | count | regexp | Y | **140.0 / 0.33** | 45.90 / 0.30 | 0.33×/0.91× | 89 (0/89) | 0.29 | 565.3 / 369.3 | 568.0 / 486.0 | NO_ORACLE |
| Q20 | count | prefix | Y | **78.41 / 56.25** | 80.56 / 59.26 | 1.03×/1.05× | 186 (0/186) | 22.10 | 423.8 / 148.5 | 1169.0 / 990.0 | NO_ORACLE |
| Q21 | count | prefix | Y | **21.36 / 0.22** | 28.40 / 0.21 | 1.33×/0.95× | 4 (0/4) | 0.01 | 204.3 / 121.0 | 387.0 / 337.0 | NO_ORACLE |
| Q22 | count | fuzzy |  | **243.7 / 50.55** | 150.5 / 53.15 | 0.62×/1.05× | 274 (0/274) | 19.20 | — | 16221.0 / 15843.0 | NO_ORACLE |
| Q23 | count | fuzzy |  | **256.2 / 57.33** | 142.9 / 66.29 | 0.56×/1.16× | 774 (0/774) | 20.95 | — | 8073.0 / 7884.0 | NO_ORACLE |
| Q24 | count | fuzzy,prefix |  | **174.1 / 106.6** | 211.5 / 109.1 | 1.21×/1.02× | 927 (0/927) | 42.78 | — | 9599.0 / 9364.0 | NO_ORACLE |
| Q25 | count | like | Y | **72.83 / 55.90** | 78.86 / 58.29 | 1.08×/1.04× | 186 (0/186) | 22.10 | 230.2 / 140.2 | 1360.0 / 1121.0 | NO_ORACLE |
| Q26 | count | like | Y | **310.8 / 205.9** | 346.5 / 225.9 | 1.11×/1.10× | 1325 (0/1325) | 86.45 | 3450.6 / 3390.2 | 9261.0 / 8824.0 | NO_ORACLE |
| Q27 | count | like | Y | **228.1 / 68.05** | 142.7 / 85.27 | 0.63×/1.25× | 354 (0/354) | 22.74 | 3370.7 / 3177.6 | 7543.0 / 7210.0 | NO_ORACLE |
| Q28 | count | and,negation | Y | **178.4 / 139.3** | 147.7 / 141.9 | 0.83×/1.02× | 128 (0/128) | 115.18 | 295.1 / 285.6 | 1137.0 / 578.0 | NO_ORACLE |
| Q29 | count | or,negation | Y | **244.1 / 245.9** | 258.1 / 246.3 | 1.06×/1.00× | 192 (0/192) | 197.65 | 205.9 / 317.4 | 1060.0 / 724.0 | NO_ORACLE |
| Q30 | count | term,window | Y | **0.37 / 0.24** | 0.38 / 0.21 | 1.03×/0.88× | 0 (0/0) | 0.00 | 210.9 / 118.7 | 2153.0 / 1282.0 | NO_ORACLE |
| Q31 | count | and,window | Y | **187.5 / 139.8** | 159.7 / 146.6 | 0.85×/1.05× | 128 (64/64) | 77.51 | 356.6 / 136.9 | 1130.0 / 893.0 | NO_ORACLE |
| Q32 | count | or,window | Y | **155.0 / 113.1** | 102.3 / 101.2 | 0.66×/0.90× | 451 (0/451) | 23.65 | 232.2 / 141.8 | 3008.0 / 2298.0 | NO_ORACLE |
| Q33 | top_k | term |  | **58.59 / 47.41** | 185.3 / 143.9 | 3.16×/3.04× | 5 (5/0) | 0.65 | 859.5 / 771.7 | — | NO_ORACLE |
| Q34 | top_k | term |  | **103.9 / 52.01** | 813.9 / 221.6 | 7.83×/4.26× | 7 (7/0) | 1.28 | 867.8 / 723.9 | — | NO_ORACLE |
| Q35 | top_k | term |  | **101.7 / 43.54** | 145.0 / 85.09 | 1.43×/1.95× | 5 (5/0) | 0.49 | 704.6 / 649.4 | — | NO_ORACLE |
| Q36 | top_k | and |  | **842.8 / 510.2** | 654.9 / 569.4 | 0.78×/1.12× | 793 (5/788) | 392.73 | 784.4 / 705.2 | — | NO_ORACLE |
| Q37 | top_k | and |  | **902.2 / 746.5** | 943.5 / 800.0 | 1.05×/1.07× | 1305 (5/1300) | 477.52 | 823.8 / 747.0 | — | NO_ORACLE |
| Q38 | top_k | and |  | **551.0 / 458.6** | 561.4 / 440.7 | 1.02×/0.96× | 1550 (5/1545) | 420.26 | 969.5 / 814.9 | — | NO_ORACLE |
| Q39 | top_k | or |  | **1145.8 / 893.1** | 1075.1 / 962.9 | 0.94×/1.08× | 814 (5/809) | 430.81 | 852.3 / 763.1 | — | NO_ORACLE |
| Q40 | top_k | or |  | **656.6 / 327.1** | 524.0 / 386.9 | 0.80×/1.18× | 1134 (31/1103) | 329.84 | 1161.1 / 770.0 | — | NO_ORACLE |
| Q41 | top_k | or |  | **391.2 / 262.2** | 569.8 / 367.5 | 1.46×/1.40× | 809 (42/767) | 311.43 | 1000.5 / 807.2 | — | NO_ORACLE |
| Q42 | top_k | or,minmatch |  | **1189.3 / 1049.8** | 1213.9 / 1109.3 | 1.02×/1.06× | 1305 (5/1300) | 512.15 | 1105.3 / 1041.8 | — | NO_ORACLE |
| Q43 | top_k | phrase |  | **148.5 / 104.9** | 587.1 / 459.6 | 3.95×/4.38× | 264 (5/259) | 5.05 | 835.4 / 772.6 | — | NO_ORACLE |
| Q44 | top_k | phrase |  | **1146.2 / 1085.9** | 1203.5 / 1103.2 | 1.05×/1.02× | 819 (5/814) | 665.78 | 1053.7 / 943.3 | — | NO_ORACLE |
| Q45 | top_k | phrase |  | **372.8 / 253.0** | 357.9 / 272.0 | 0.96×/1.08× | 1221 (5/1216) | 149.29 | 966.8 / 861.5 | — | NO_ORACLE |
| Q46 | top_k | regexp |  | **446.3 / 178.0** | 446.5 / 298.1 | 1.00×/1.68× | 579 (42/537) | 269.24 | 780.7 / 722.8 | — | NO_ORACLE |
| Q47 | top_k | prefix |  | **72.26 / 46.49** | 191.1 / 132.8 | 2.64×/2.86× | 9 (5/4) | 0.66 | 830.2 / 784.7 | — | NO_ORACLE |
| Q48 | top_k | fuzzy |  | **434.1 / 149.6** | 428.5 / 276.3 | 0.99×/1.85× | 664 (42/622) | 266.28 | — | — | NO_ORACLE |
| Q49 | top_k | fuzzy |  | **491.8 / 159.6** | 520.9 / 287.5 | 1.06×/1.80× | 1160 (42/1118) | 268.06 | — | — | NO_ORACLE |
| Q50 | top_k | like |  | **450.6 / 174.0** | 397.8 / 289.9 | 0.88×/1.67× | 579 (42/537) | 269.24 | 773.4 / 715.4 | — | NO_ORACLE |
| Q51 | top_k | phrase,or |  | **1303.4 / 1223.5** | 1371.9 / 1250.1 | 1.05×/1.02× | 1075 (5/1070) | 712.98 | 1119.1 / 1037.0 | — | NO_ORACLE |
| Q52 | top_k | and,negation |  | **260.1 / 125.1** | 4358.6 / 616.0 | 16.76×/4.92× | 259 (54/205) | 18.93 | 1125.0 / 796.4 | — | NO_ORACLE |
| Q53 | top_k | and,window |  | **139.2 / 88.21** | 205.6 / 160.8 | 1.48×/1.82× | 69 (69/0) | 0.68 | 762.2 / 714.7 | — | NO_ORACLE |
| Q54 | group_by | or | Y | **599.5 / 579.4** | 593.1 / 573.3 | 0.99×/0.99× | 192 (64/128) | 283.01 | 369.0 / 174.2 | 605.0 / 512.0 | NO_ORACLE |
| Q55 | group_by | term | Y | **0.40 / 0.23** | 358.4 / 359.9 | 896.02×/1565.00× | 0 (0/0) | 0.00 | 307.3 / 137.5 | 658.0 / 289.0 | NO_ORACLE |
| Q56 | group_by | and | Y | **383.1 / 373.4** | 384.4 / 379.7 | 1.00×/1.02× | 192 (64/128) | 253.12 | 265.0 / 149.8 | 835.0 / 475.0 | NO_ORACLE |
| Q57 | group_by | or | Y | **501.3 / 395.4** | 504.9 / 400.0 | 1.01×/1.01× | 256 (128/128) | 237.79 | 223.1 / 338.0 | 850.0 / 653.0 | NO_ORACLE |
| Q58 | group_by | regexp | Y | **240.5 / 243.9** | 253.1 / 247.8 | 1.05×/1.02× | 196 (128/68) | 134.27 | 388.7 / 156.2 | 1011.0 / 569.0 | NO_ORACLE |
| Q59 | group_by | fuzzy |  | **205.4 / 141.2** | 189.4 / 148.2 | 0.92×/1.05× | 402 (128/274) | 106.40 | — | 16681.0 / 16375.0 | NO_ORACLE |
| Q60 | group_by | or | Y | **391.1 / 386.6** | 405.0 / 400.1 | 1.04×/1.03× | 256 (128/128) | 237.79 | 231.0 / 141.1 | 915.0 / 639.0 | NO_ORACLE |
| Q61 | group_by | term | Y | **61.19 / 59.31** | 63.73 / 61.92 | 1.04×/1.04× | 151 (0/151) | 13.25 | 1426.8 / 1277.5 | 1566.0 / 1253.0 | NO_ORACLE |
| Q62 | group_by | and | Y | **184.8 / 162.8** | 189.9 / 171.9 | 1.03×/1.06× | 128 (0/128) | 120.70 | 1334.6 / 1279.7 | 1363.0 / 993.0 | NO_ORACLE |
| Q63 | group_by | phrase | Y | **1023.4 / 1016.2** | 1026.1 / 1020.3 | 1.00×/1.00× | 686 (0/686) | 553.24 | 1512.6 / 1452.6 | 7078.0 / 5955.0 | NO_ORACLE |
| Q64 | group_by | or | Y | **212.8 / 209.7** | 222.4 / 218.9 | 1.05×/1.04× | 192 (0/192) | 197.65 | 1424.9 / 1391.6 | 2169.0 / 1590.0 | NO_ORACLE |
| Q65 | group_by | term | Y | **57.56 / 55.16** | 61.15 / 56.37 | 1.06×/1.02× | 151 (0/151) | 13.25 | 1396.7 / 1280.8 | 1313.0 / 1253.0 | NO_ORACLE |
| Q66 | group_by | and | Y | **532.9 / 518.0** | 539.2 / 527.2 | 1.01×/1.02× | 192 (128/64) | 209.93 | 408.2 / 202.8 | 619.0 / 381.0 | NO_ORACLE |
| Q67 | group_by | or | Y | **830.2 / 791.6** | 809.7 / 788.4 | 0.98×/1.00× | 320 (192/128) | 370.21 | 273.7 / 193.2 | 994.0 / 810.0 | NO_ORACLE |
| Q68 | recent | and,window | Y | **204.3 / 183.7** | 227.3 / 225.3 | 1.11×/1.23× | 9 (7/2) | 5.34 | 1616.0 / 1381.9 | 1509.0 / 951.0 | NO_ORACLE |
| Q69 | recent | or,window | Y | **495.2 / 294.2** | 691.5 / 528.7 | 1.40×/1.80× | 29 (26/3) | 42.14 | 1496.0 / 1411.7 | 1812.0 / 1223.0 | NO_ORACLE |
| Q70 | recent | term,window | Y | **246.3 / 225.0** | 424.1 / 428.7 | 1.72×/1.91× | 28 (27/1) | 39.12 | 1472.6 / 1374.3 | 1146.0 / 789.0 | NO_ORACLE |
| Q71 | recent | phrase,window | Y | **506.4 / 487.3** | 536.4 / 517.3 | 1.06×/1.06× | 18 (7/11) | 33.00 | 1568.4 / 1502.2 | 5840.0 / 4575.0 | NO_ORACLE |
| Q72 | recent | and,window | Y | **158.7 / 156.1** | 207.7 / 212.8 | 1.31×/1.36× | 8 (7/1) | 3.46 | 1462.4 / 1377.7 | 1373.0 / 765.0 | NO_ORACLE |
| Q73 | recent | window | Y | **221.5 / 144.2** | 473.6 / 461.6 | 2.14×/3.20× | 7 (7/0) | 3.38 | 1399.8 / 1304.4 | 703.0 / 359.0 | NO_ORACLE |
| Q74 | recent | regexp,window | Y | **224.7 / 209.7** | 239.4 / 251.2 | 1.07×/1.20× | 9 (8/1) | 25.67 | 1421.3 / 1370.1 | 1226.0 / 772.0 | NO_ORACLE |
| Q75 | recent | or,window | Y | **265.3 / 229.6** | 270.6 / 252.6 | 1.02×/1.10× | 26 (23/3) | 35.07 | 1417.2 / 1355.1 | 1675.0 / 1103.0 | NO_ORACLE |
| Q76 | recent | and,window | Y | **167.7 / 149.3** | 176.4 / 170.9 | 1.05×/1.15× | 8 (6/2) | 5.12 | 431.4 / 210.4 | 839.0 / 419.0 | NO_ORACLE |
| Q77 | recent | or,window | Y | **253.6 / 211.7** | 261.7 / 248.0 | 1.03×/1.17× | 37 (34/3) | 13.06 | 419.8 / 373.1 | 1042.0 / 547.0 | NO_ORACLE |
| Q78 | recent | term,window | Y | **139.3 / 144.9** | 159.6 / 153.6 | 1.15×/1.06× | 29 (27/2) | 6.54 | 299.2 / 226.6 | 552.0 / 319.0 | NO_ORACLE |
| Q79 | recent | phrase,window | Y | **297.4 / 266.9** | 400.7 / 386.9 | 1.35×/1.45× | 26 (6/20) | 4.52 | 492.2 / 410.0 | 4327.0 / 3424.0 | NO_ORACLE |
| Q80 | recent | and,window | Y | **121.9 / 117.2** | 134.6 / 126.8 | 1.10×/1.08× | 7 (6/1) | 3.57 | 359.4 / 161.3 | 642.0 / 307.0 | NO_ORACLE |
| Q81 | recent | window | Y | **86.32 / 83.96** | 556.8 / 494.8 | 6.45×/5.89× | 6 (6/0) | 2.52 | 243.6 / 158.7 | 670.0 / 311.0 | NO_ORACLE |
| Q82 | recent | regexp,window | Y | **114.4 / 96.79** | 115.3 / 116.8 | 1.01×/1.21× | 8 (6/2) | 3.08 | 335.4 / 171.9 | 590.0 / 328.0 | NO_ORACLE |
| Q83 | recent | or,window | Y | **140.2 / 125.3** | 134.4 / 121.5 | 0.96×/0.97× | 10 (5/5) | 2.96 | 339.1 / 207.7 | 829.0 / 433.0 | NO_ORACLE |
| Q84 | join | term |  | **477.6 / 436.2** | 2806.2 / 2802.5 | 5.88×/6.42× | 320 (256/64) | 759.81 | — | 2762.0 / 2068.0 | NO_ORACLE |
| Q85 | join | or |  | **673.6 / 676.5** | 3454.8 / 3445.4 | 5.13×/5.09× | 1028 (900/128) | 1630.61 | — | 3799.0 / 2852.0 | NO_ORACLE |
| Q86 | join | phrase |  | **1286.3 / 1255.5** | 3424.5 / 3407.5 | 2.66×/2.71× | 878 (192/686) | 1235.53 | — | 8636.0 / 6189.0 | NO_ORACLE |
| Q87 | join | regexp |  | **565.7 / 587.0** | 4508.5 / 4558.6 | 7.97×/7.77× | 260 (192/68) | 729.36 | — | 4136.0 / 3160.0 | NO_ORACLE |
| Q88 | join | and |  | **1618.5 / 1586.6** | 9720.0 / 9741.9 | 6.01×/6.14× | 331 (203/128) | 3061.22 | — | 5622.0 / 5390.0 | NO_ORACLE |
| Q89 | join | or |  | **642.4 / 637.0** | 4537.8 / 4478.7 | 7.06×/7.03× | 884 (756/128) | 825.81 | — | 4533.0 / 4078.0 | NO_ORACLE |
| Q90 | join | and |  | **553.1 / 551.2** | 3744.5 / 3737.9 | 6.77×/6.78× | 320 (192/128) | 742.16 | — | 3003.0 / 2330.0 | NO_ORACLE |
| Q91 | join | term |  | **331.5 / 366.1** | 2733.8 / 2706.9 | 8.25×/7.39× | 384 (320/64) | 758.63 | — | 2186.0 / 1757.0 | NO_ORACLE |
| Q92 | join | prefix |  | **578.1 / 587.9** | 4556.6 / 4570.7 | 7.88×/7.78× | 260 (192/68) | 729.36 | — | 3551.0 / 3114.0 | NO_ORACLE |
