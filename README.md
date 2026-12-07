<div align="center">

<img src="docs/assets/hero-banner.png" alt="TrajectDB by Future AGI — The Petabyte-Scale Database Purpose-Built for AI Agent Trajectories" width="100%" />

<br/>

[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![Release](https://img.shields.io/badge/release-v1.10.0-4F7BFF.svg?style=flat&labelColor=0C0F19)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](LICENSE)

<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/downloads.svg" alt="Downloads" /></a>
<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/docker-pulls.svg" alt="GHCR & Docker Multi-Arch" /></a>
<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/packages.svg" alt="Private SDKs" /></a>
<a href=".github/workflows/ci.yml"><img src="docs/assets/metrics/tests.svg" alt="Rust Tests & 0 CVEs" /></a>

<br/>

[**60-Second Quickstart**](#60-second-quickstart) • [**Live WASM Playground**](https://future-agi.github.io/trajectdb/playground/) • [**Why TrajectDB?**](#why-trajectdb) • [**Verified Benchmarks**](#verified-benchmarks--storage-tco) • [**Private Packages**](#private-registry-installation--adoption-metrics) • [**16-Codec Engine**](#universal-16-codec-bit-exact-lossless-engine) • [**Docs Portal**](#documentation-portal)

</div>

---

<div align="center">

### Live Command Center: Multi-Agent Trace Waterfall, Native `TRAJECTORY` SQL & Stateless Cold GCS

<img src="docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Future AGI Unify Trace Explorer, Trajectory SQL & Cold GCS Stateless Pod Demo" width="96%" />

*Merkle-DAG prefix deduplication (`207.4 KiB -> 9.5 KiB • 21.8×`), native `TRAJECTORY` + `SEARCH_TEXT` (`5.46 ms` Cold P50 on 1M spans), and zero-disk Stateless GCS streaming (`9.0 MiB` local disk, `74 MiB` RAM).*

</div>

---

## Why TrajectDB?

AI labs, multi-tenant agent platforms, voice pipelines, and robotics fleets usually glue together **six fragile distributed systems** — ClickHouse for spans, Postgres + CDC for mutable evals, Elasticsearch for full-text search, a Vector DB for embeddings, raw S3 blob stores for prompts/media, and Spark/Iceberg for training exports.

**TrajectDB consolidates all six into one static, zero-CVE Rust binary** — purpose-built for AI agent trajectories while giving you full ClickHouse-grade arbitrary tables, disk-paged `.ctseg` storage, online zero-rewrite `ALTER TABLE`, and drop-in **ClickHouse Native TCP (`:9000`)** compatibility.

<div align="center">
<img src="docs/assets/why-trajectdb-architecture.png" alt="Before: 6 Fragile Systems vs After: 1 TrajectDB Binary" width="100%" />
</div>

### Core Architectural Pillars

| Pillar | What It Solves | Verified Engine Design |
| :--- | :--- | :--- |
| **Yannakakis+ Pipelined Joins, Tiled Zstd Trigram Bloom, SIMD & Striped Ingest (`v1.4–1.7`)** | Beat DuckDB & ClickHouse cold-to-cold on general SQL, joins, out-of-core & streaming | Runtime **AVX2/NEON**, pure-Rust Linux **`io_uring`**, 1,024-row L1 **`expr_vm`**, **Morsel** joins/group-bys, DPccp **CBO**, **Yannakakis+ Dimension-to-Group-Slot Folding** & tiled Zstd trigram-Bloom `.ctseg` (**beats DuckDB `2.0.1` cold on ClickBench `1M` P50 `8.44 vs 8.66 ms` & `6/8` TPC-H `SF 0.2` incl. 6-way `Q05` `5.55 vs 8.07 ms`**), KMS **`ExternalGraceHashJoin`**, and **16-stripe streaming ingest** (`38.9k–54.0k spans/s`) |
| **Post-Quantum FIPS 203/204 (`ML-KEM-768` + `ML-DSA-65`), PQ TLS 1.3, Cloud KMS/KMIP & TEE (`v1.8–1.10`)** | Quantum-resistant TDE, offline regulator proofs, PQ TLS 1.3, HSM/Vault/Cloud KMS & confidential computing with `0` new crates | **Pure-Rust NIST FIPS 203 `ML-KEM-768` + FIPS 204 `ML-DSA-65` (OpenSSL 4.1.0 KAT verified) + RFC 8032 `Ed25519`:** **`TAE3` Suite 6** (`5.52/5.55 GB/s` 1 MiB 32T), **`ML-DSA-65`** Verify `121.1k ops/s`, **offline public-key `PROVE TRACE` (`296.8 µs`) & `PROVE ERASURE` (`289.7 µs`)** (`SHOW ATTESTATION PUBLIC KEY`, zero server secrets), & **wire-standard IETF `X25519MLKEM768` (`0x11ec`) PQ TLS 1.3** (`0.613 ms` P50). Full **AWS/GCP/Azure Key Vault 7.4/HashiCorp Vault/Apple Keychain/OASIS KMIP 2.1 TTLV HSM** + **Intel TDX v4 & AMD SEV-SNP v2** attestation — hardened by **235 adversarial red-team P0/P1 fixes (`107` v1.8 + `65` v1.9 + `63` v1.10)** |
| **Physical-AI Video GOP `fMP4`, 4D Spatial, LiDAR, Audio, `MCAP` & Distributed RLVR (`v1.9–1.10`)** | 8-camera zero-transcode video slicing, 4D geo-temporal search, ROS 2 `MCAP` & 1,000-GPU training streams without ETL | **H.264/H.265/AV1 GOP Indexer (`549 MB/s`) + Zero-Transcode 8-Cam `fMP4` Slicing (`4.10 ms` P50, `782 MiB/s`)**, **4D Morton `BIGMIN` Spatial (`ST_DISTANCE`/`ST_DWITHIN`/`ST_IOU_3D`: `27.1 µs` P50, `99.99%` pruned)**, **`PC01` LiDAR (`10.25×` lossless)**, **`TA01` audio (`2.88×`)**, **`MCAP` v0 (`661/785 MB/s`)**, **`MINE SCENARIOS` (`2.07 ms`)**, **Shadow-Mode Flight Recorder (`7.04M frames/s`)**, & **Distributed RLVR/VLA (`DLPack v1.0` `6.48 GB/s`, `PerSumTree` `9.06M samples/s`, `TDBDL1` `33.79 GB/s` 64B-aligned decode, PyTorch `IterableDataset` / JAX Grain / Ray Data)** |
| **Native Context-Compaction DAG, `< 1 ms` CoW Branching & Sub-ms Streaming Alerts (`v1.9.0`)** | Lossless multi-compaction agent lineage, 0-byte dataset forks & live ingest guardrails | **Compaction DAG:** `EDGE_COMPACTION_SUMMARY`, `REHYDRATE TRAJECTORY` (`22.4 µs` `ExactLlmView` / `90.4 µs` `FullLossless`), 7-class dropped-entity forensics & `22.2×` `O(\|V\|)` fleet failure causality (`400k` turns in `147 ms`). **Zero-Copy CoW Branching:** `CREATE/DIFF/MERGE/DROP BRANCH` in **`22.1 µs` P50 (`0 B` copied)** with 3-way LCA conflict resolution & GC segment pinning. **Streaming Alerts:** `CUSUM`/`PSI`/`MAD`/6-class `PII`/`KvCacheCliff`/`TTC` inline at **`1.34 µs` P50 (`8.85M events/s` 16T)** + SSE `/api/v1/alerts/stream` |
| **SIGMOD 2025 Multi-Bit RaBitQ++ (`TIV2`) & VLDB `PGM-Index` Learned Indexing (`v1.8.0`)** | `99.95%` Recall@10 1M-vector ANN & `12,541×` smaller sorted-key indexes | **`TIV2` Multi-Bit RaBitQ++ (`B=2,4` + 2-round FWHT + AVX2/NEON FastScan):** `1M×384d` (`100` tenants, `1.555 MiB` index RAM = `942.2×` reduction, `0` leaks) hits **`0.9995` ACORN Recall@10 at `6.06 ms` / `1,325 QPS`** (`B=4+TV01`), **`11,829 QPS` (`0.603 ms`)** zero-rerank `B=4`, & **`25,699 QPS` (`0.233 ms`)** zero-rerank `B=2`. **Pure-Rust VLDB `PGM-Index` (`ε=32`):** `10M` keys in **`16.35 KiB` RAM** (`12,541.8×` smaller than `BTreeMap`), **`198.6 ns/q`** (`2.36×` faster) & `.ctseg` tile-skip sidecars |
| **World-First Homomorphic Merkle-DAG Algebra & Unified Vectorized Analytics (`v1.7–1.8`)** | `150×–800×` asymptotic leaps on AI trajectories + `3.1B rows/s` analytics via SQL, HTTP, MCP & SDKs | **`O(\|unique_nodes\|)` Merkle-DAG Semiring Engine (`dag_algebra.rs`):** **`451×`** multi-pattern scan, **`379×`** 6-class PII/secret scan, **`372×`** bit-exact (`0.0e0` delta) full-history BM25, **`801×`** Mutual-Info Causal Failure-Fork discovery (zero LLM calls), & 8-GPU KV prefix-affinity router (`12.5% → 99.95%`). **Unified Analytics (`analytics.rs`):** `O(N)` sliding windows (`352×`), bit-sliced `64×64` cohorts (`0.89–4.3 ms`), `windowFunnel`, `1M×1M` `ASOF JOIN`, `3.1–7.6B/s` SIMD moments, `16×16` Corr/OLS, `CUSUM`/MAD/`PSI`/`JSD`/`KS` — **all 9 engines native in SQL/ATQL, HTTP, MCP & Python/TS SDKs (`v1.8.0`)** |
| **Cloud Elasticity, Single-Flight/Hedged GCS, NVMe Cache Ring & Auto-Compactor (`v1.4–1.5`)** | Kill object-store tail stalls & cold thundering herds on stateless pods | Adaptive P95 **Hedged `get()` + `get_range()`**, single-flight **`RemotePackRefreshGate`** + `16×` parallel Merkle/segment mount + per-segment `.tidx` `DictBlockCache`, persistent **`NvmeDiskCache`** (`TNC1` CRC32C + KMS AEAD, S3-FIFO, `--nvme-cache-dir`) + **`CacheRingRouter`** (`20.1 ms` Cold P50 / `2,809×`–`2,935×` faster `A5`/`A6` / `3,161.8 QPS`), and off-lock **`AutoTenantCompactor`** |
| **Full R/W Arrow Flight SQL, Iceberg v2 Deletes & Native Edge SDKs (`v1.4–1.10`)** | Drop-in lakehouse interop (Spark/DuckDB/Polars) & native mobile/vehicle edge SDKs | **Full Read/Write Arrow Flight SQL** (`DoPut` bulk ingest `137k rows/s`, Prepared Statements, **8-partition `DoGet` fanout `13.15M rows/s` / `972 MB/s` = `27.8×`**), **Apache Iceberg v2 Position + Equality Deletes (`764k rows/s`, `100%` accuracy) + `refs` branch/tag sync + SQL `AS OF SNAPSHOT/VERSION/TIMESTAMP`**, plus native **Swift 6**, **Android Kotlin + 24 zero-dep JNI exports**, **header-only C++20 RAII**, **ROS 2 `rclcpp` recorder node**, & **`214.7 KiB` gzip WASM** (`12/12` E2E gates) |
| **TrajectDB Edge: Prolly-Tree Sync, 4-Bit RaBitQ, XChaCha20, Compaction & Flight Recorder (`v1.5–1.10`)** | Encrypted local-AI memory, Shadow-Mode telemetry & `O(d log N)` sync anywhere SQLite hits limits | Zero-dependency `--features edge` build: **`214.7 KiB` gzip WASM** (`581.6 KiB` raw, `12/12` Node+WASM E2E gates), native CLI, C-ABI, npm/Swift 6/Android JNI/C++20/ROS 2 SDKs & **zero-backend [Interactive Browser WASM Playground](https://future-agi.github.io/trajectdb/playground/)**. **BLAKE3 Prolly-Tree `O(d log N)` sync** (`96.59%` smaller than `O(N)` manifest), **4-bit FWHT RaBitQ** (`8.0×` smaller, `98.0%` Recall@10), **XChaCha20-Poly1305** `TEDE`/`TEWE` + `TDFR` v1 clips, **Context-Compaction Ledger**, & **Shadow-Mode Flight-Data-Recorder** (`7.04M frames/s`, `95.6%` bandwidth saved) |
| **ClickHouse Drop-In & Composable SQL** | Full migration without shortcuts or query rewrites | Pure-Rust **ClickHouse Native TCP `:9000`** (TLS 1.3 + LZ4), 6 MergeTree engines, 28+ types, **all native ClickHouse/SQL aggregate combinators** (`-If`, `-OrNull`, `-OrNullIf`, `sumKahan`, `groupArraySorted`, `quantileExactWeighted` + `OVER (...)`, `-Array`, `-ForEach`, generalized `FILTER (WHERE ...)`, distributed `UNION`/`INTERSECT`/`EXCEPT`, global `LIMIT N BY`, exact multi-shard `uniqExact`), 11 `system.*` tables, online `ALTER TABLE` |
| **Cold GCS / S3 Stateless Compute (1B+ Spans)** | Cuts cold storage **4.18×** vs ClickHouse & scales to **1 Billion Spans** | `--object-store-primary` / `--stateless-s3` boots in **`3.29 s`** (`0` local `.tseg`, `19.4 MiB` local disk), stores **`27.31 GB` vs `114.06 GB` CH (`4.18×` smaller)**, O(1) `0xB3` eval rollups (`1.30–1.66 ms` Cold `C6`), & proven live at **`1,000,000,000` spans in `58.81 GB` Cold GCS** (`6.7 ms` workspace / `44.6 ms` project / `90.8 ms` 1M-span trace) |
| **Disk/S3-Paged `.tivf` Vectors & Embedded `.tdb`** | Replaces standalone vector DBs & adds server-free embedded analytics | SIGMOD 2024 **Residual RaBitQ + 4-bit FastScan LUT + SQ8 + lossless `TV01` rerank** (`188.4×` RAM reduction, inline ACORN zero-leak tenant filter, HTTP `/api/v1/vectors/{build,search,summary}` + Coordinator scatter-gather) AND zero-server **embedded C-ABI / Python `trajectdb.open("./agent.tdb")` / TypeScript `openEmbedded`** (`42k spans/s`, `1.4 ms` SQL, BLAKE3 `.tdb` container) |
| **Elasticsearch-Class Full-Text, Multimodal & 0-CVE Enterprise HA** | Replaces Elasticsearch, raw blob stores & standalone HA glue | Row-ID-aligned `.tidx` FST (**`BM25_SCORE`, `SEARCH_TEXT`, `PHRASE_SEARCH`, `FUZZY_SEARCH`**), 16 pure-Rust lossless codecs (`TI01` `YCoCg-R`, `FD01`/`TD01` **484×–989×** frame deltas, `TV01` IEEE-754 vectors, `FM01` FastCDC), LiveKit `ANALYZE VOICE`, LeRobot v3, built-in **MCP Server**, 4-level Tenant RLS, OIDC SSO, AWS/GCP/Vault KMS, BLAKE3 SIEM audit & Multi-Raft HA |

---

## Verified Benchmarks & Storage TCO

Every measurement below was collected live end-to-end with **SQL query-result caching bypassed (`query_cache_hits_delta = 0`)**, **0 customer PII**, and full verification across ClickHouse Native TCP (`:9000` LZ4) and HTTP.

<div align="center">
<img src="docs/assets/benchmark-comparison.png" alt="TrajectDB Verified Benchmarks: Storage Footprint vs ClickHouse, Query Latency P50/P95 & Cloud TCO" width="100%" />
</div>

> **Full Anonymized Report:** Read the complete query-by-query 4-way Hot SSD & Cold Object Storage report (100% anonymized, zero PII) in **[docs/benchmarks/multi-agent-scale-vs-clickhouse.md](docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

### 1. 200× (`10.34M`-Span) 4-Way Head-to-Head vs ClickHouse `26.12` (Hot SSD & Cold GCS)

*Same `345.98 GB` raw JSON (`10,341,400` spans + `2,000,000` eval scores) across **5 agent domains** (Mega-Elephant LLM, Coding, Robotics/VLA, Voice, and **20 Monster Traces up to `250,000` spans in one trace**) with **4-level tenant filtering** (`16` Orgs → `48` Workspaces → `64` Customers → `100` Projects) on `32 vCPUs / 128 GiB RAM / 0 B swap`.*

| Engine | Exact Parity | Cold P50 / P95 *(0-Cache)* | Warm P50 / P95 | Stored Size | Compression | 32-Worker Stress (`Cat D`) | Cat D P50 / Errors |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **TrajectDB v1.4.0 Hot SSD (8-Shard, AVX2 + `io_uring`)** | **24/24 (100%)** | **`22.5`** / **`86.5 ms`** *(138.6× CH P95)* | **`0.25`** / **`0.32 ms`** | **`32.15 GB`** *(30.2% smaller)* | **`10.76×`** | **`3,066.2 QPS`** *(86.1× CH; 170.4 uncached)* | **`7.6 ms`** / `0.00%` |
| **ClickHouse Hot SSD** *(tuned ZSTD3)* | **24/24 (100%)** | `32.5` / `11,991.2 ms` | `19.7` / `141.7 ms` | `46.04 GB` | `7.51×` | `35.6 QPS` | `406.5 ms` / `0.00%` |
| **TrajectDB v1.4.0 Cold GCS (Stateless, Empty Cache)** | **24/24 (100%)** | **`173.6`** / **`616.0 ms`** *(46.0× CH P95)* | **`0.24`** / **`0.30 ms`** | **`27.31 GB`** *(4.18× smaller)* | **`12.67×`** | **`3,031–3,110 QPS`** *(219× CH; 175.1 uncached)* | **`7.3 ms`** / `0.00%` |
| **TrajectDB v1.4.0 Cold GCS + Persistent NVMe Cache Ring** *(540 MiB, survives full pod restart + `drop_caches`)* | **24/24 (100%)** | **`20.1`** / **`136.7 ms`** *(207.2× CH Cold P95)* | **`0.24`** / **`0.33 ms`** | **`27.31 GB`** *(0 local `.tseg`)* | **`12.67×`** | **`3,161.8 QPS`** *(222.7× CH Cold)* | **`7.1 ms`** / `0.00%` |
| **ClickHouse Cold GCS** *(tuned ZSTD3)* | **24/24 (100%)** | `457.0` / `28,329.1 ms` | `243.6` / `783.2 ms` | `114.06 GB` | `3.03×` | `14.2 QPS` | `1,314.2 ms` / `0.00%` |

- **Stateless Cold GCS + Persistent NVMe Cache Ring (`v1.4.0`):** With **zero local `.tseg` files** and only **`540 MiB`** of persistent `--nvme-cache-dir` surviving a **full pod kill/restart + Linux `drop_caches`**, TrajectDB wins **`24/24` Cold queries vs ClickHouse Cold GCS** AND beats **ClickHouse Hot SSD** cold latency on **`18/24`** queries — delivering **`20.1 ms` Cold P50** (`22.7×` CH Cold), **`136.7 ms` Cold P95** (`207.2×` CH Cold), **`12.39 ms` on `A5`** (`2,809×` CH Cold), **`11.15 ms` on `A6`** (`2,935×` CH Cold), and **`3,161.8 QPS`** (`7.1 ms` P50, `0.00%` errors). Even starting from a completely empty cache (`NVMe-P1`), `v1.4.0` wins **`24/24` Cold queries** vs ClickHouse Cold (`173.6 ms` P50 / `616.0 ms` P95).
- **100,000-Rollout RLVR/GRPO `MerkleRolloutForest` Benchmark (`v1.4.0`, 1.07 GiB Logical Corpus):** Across `100,000` multi-turn agent rollouts (250 prompt trees), TrajectDB computes exact GRPO advantages + streams `20.86 MiB` Apache Arrow IPC in **`496.14 ms`** (`201,557 rollouts/s`, **`0` payload chunk reads**, **`38.09 MiB`** on disk = **`28.2×` vs raw / `6.0×` smaller than `229.45 MiB` Zstd-JSONL**) — **`17.7×` faster** than flat Zstd-JSONL ETL (`8,804.30 ms`) with `< 1e-9` parity and `89.85%` KV-cache hit telemetry.
- **TrajectDB Edge: Prolly-Tree Sync, 4-Bit RaBitQ, XChaCha20, Compaction & Shadow-Mode Flight Recorder (`v1.8–1.10`, live 32-vCPU Linux `x86_64`):** Pure-Rust zero-dependency `--features edge` compiles to **`214.7 KiB` gzip WASM** (`581.6 KiB` raw, `12/12` Node+WASM E2E gates). vs SQLite `3.45.1` WAL: **`7.0×` smaller on disk** (`458.3 KiB` vs `3,204.0 KiB`), **`99.5%` incremental sync savings**, **`92.9×` faster vector Top-10 search**. `10k`-turn **Prolly-Tree sync** uses a `559 B` root & `49.1 KiB` 4-round handshake (`96.59%` smaller than `O(N)` manifest / `99.911%` vs NDJSON); **FWHT 4-bit RaBitQ** (`8.0×` smaller than `f32`, `98.00%` Recall@10); **Shadow-Mode Flight-Data-Recorder (`v1.9.0`)** sustains **`7.04M frames/s` (`0.14 µs/frame`, `5.61 GiB/s` raw)** inline ring+trigger eval and **`95.64%` (`22.9×`) cloud bandwidth savings** with encrypted `TDFR` v1 clips (`243.6 / 264.3 MB/s` `XChaCha20+LZ4`).
- **Post-Quantum FIPS 204 `ML-DSA-65` & PQ TLS 1.3, Full R/W Arrow Flight SQL, Iceberg v2 Deletes, 8-Cam GOP Video `fMP4`, 4D Spatial & Distributed PER/GRPO (`v1.10.0`, live 32-vCPU AMD EPYC 7B13 Linux `x86_64`):**
  - **FIPS 204 `ML-DSA-65` + `Ed25519` Offline Proofs & IETF `X25519MLKEM768` PQ TLS 1.3:** OpenSSL 4.1.0 & RFC 8032 KATs **VERIFIED**; `ML-DSA-65` Verify **`121.1k ops/s`** (`142.3 µs` 1T) / KeyGen **`110.0k ops/s`** / Sign `25.1k ops/s`; Hybrid offline `PROVE TRACE` verify **`296.8 µs` P50** & `PROVE ERASURE` **`289.7 µs` P50** (**0 server secrets**); Live TCP **IETF `X25519MLKEM768` (`0x11ec`) TLS 1.3** handshake **`0.613 ms` P50 (`1,562 HS/s`)** / mTLS **`0.637 ms` P50** (`+0.239 ms` vs classical `X25519`).
  - **Full R/W Arrow Flight SQL & Apache Iceberg v2 Deletes:** Live HTTP/2 `DoPut` bulk ingest **`137.0k rows/s`**; **8-partition parallel `DoGet` fanout `13.15M rows/s` (`971.8 MB/s`, `27.84×` speedup, 0 drops/dupes)**; Iceberg v2 Position + Equality Deletes projected read **`764.3k raw rows/s` (`65.4 ms`, `100.0%` exact delete accuracy)** + SQL `AS OF SNAPSHOT/VERSION/TIMESTAMP`.
  - **8-Camera Tesla HW4 GOP Video `fMP4` & 100k 4D Morton `BIGMIN` Spatial:** 8-cam H.264/H.265/AV1 indexing **`146.9k frames/s` (`549.4 MB/s`; AV1 `8,853 MB/s`)**; zero-transcode 8-camera synchronized `fMP4` slicing **`4.10 ms` P50 (`782.4 MiB/s`, `800/800` MP4s validated)**; 100k 4D Morton `BIGMIN` queries: **4D BBox+3D IoU `27.1 µs` P50 (`7.8×`, `99.99%` pruned, `100%` recall)**, **WGS-84 Radius-Time `101.4 µs` P50 (`3.5×`, `99.98%` pruned)**, `OrientedBBox3D::iou_3d` **`2.05M ops/s`**.
  - **100k `O(log N)` `PerSumTree` & 8-Rank Distributed GRPO `TDBDL1` Streaming:** `PerSumTree` `sample_batch(256)` **`9.06M samples/s` (`27.2 µs` P50)**, `update_priorities` **`5.43M ops/s`**; **`TDBDL1` encode `8.95M rollouts/s` (`19.55 GB/s`) / zero-copy 64B-aligned decode `15.54M rollouts/s` (`33.79 GB/s`)**; Arrow `RecordBatch` **`10.17M rollouts/s` (`22.12 GB/s`)**; bit-exact `TDBCUR01` preemption resume + PyTorch/JAX Grain/Ray Data connectors.
- **Physical-AI Multimodal, Post-Quantum FIPS 203, Zero-Copy `DLPack v1.0`, Compaction DAG, CoW Branching & Streaming Alerts (`v1.9.0`, live 32-vCPU AMD EPYC 7B13 Linux `x86_64` AVX2 + AES-NI/VAES):**
  - **Post-Quantum `ML-KEM-768` + `X25519` (`TAE3` Suite 6) & Verifiable Proofs:** Official C2SP/CCTV 10,000-vector FIPS 203 KAT **VERIFIED**; `ML-KEM-768` encaps **`22.23 µs` (`872.8k ops/s` 32T)** / decaps `32.69 µs` (`587.3k ops/s` 32T); **`TAE3` Suite 6** **`5.52 GB/s` enc / `5.55 GB/s` dec** (`1 MiB`, 32T — within `4.5%` of classical XChaCha20!); `100k`-trace `PROVE TRACE` **`5.41 µs`** (`184.7k/s`), `PROVE ERASURE` **`2.32 µs`**.
  - **Zero-Copy PyTorch/JAX `DLPack v1.0` `ShmTensorRing` (`100%` bit-exact `CRC32C` parity):** **RLVR (`100k` rollouts × `256` tokens):** **`2.48M rollouts/s` (`5.37 GB/s`, `88.0 µs` P50 — `59.4×` vs JSON/NDJSON, `4.01×` vs Parquet, `2.24×` vs Arrow IPC)**; **VLA / FSD (`10k` frames):** **`1.29M frames/s` (`6.48 GB/s`, `47.1 µs` P50 — `233.7×` vs JSON/NDJSON, `5.55×` vs Parquet, `3.06×` vs Arrow IPC)**.
  - **Tesla Robotics `PC01` LiDAR, `TA01` Audio, `MCAP` v0 & `MINE SCENARIOS`:** `PC01` (`13.1M` pts) **`10.25×` bit-exact lossless** (`205/252 MB/s`, `18.9 ns` spatial prune); `TA01` **`2.88×`** stereo (`562×RT` dec), `VoiceStreamAnalyzer` `35.1 µs/frame`; `MCAP` v0 **`661/785 MB/s` (LZ4)** + `1.84 ms` 11-stream `ASOF` sync; `MINE SCENARIOS` (`1k` eps / `100k` frames) **`2.07 ms`** + Arrow/LeRobot/WebDataset export.
  - **Context-Compaction DAG, Zero-Copy CoW Branching & Sub-ms Streaming Alerts:** Compaction `ExactLlmView` **`22.4 µs`** / 3-level `FullLossless` **`90.4 µs`** (`417k turns/s`) / Fleet Causality **`147.4 ms` (`22.2×`, `2.71M turns/s`)**; CoW `create_branch` (`1,000` segs / `100M` spans) **`22.1 µs` P50 / `38.2 µs` P99 (`0 B` copied)**, `50k`-eval `diff_branches` `47.8 ms` (`1.05M evals/s`); Streaming Alerts (`1M` events × `10` rules) **`1.34 µs` P50 / `1.52 µs` P99** (`8.85M events/s` 16T).
- **Public Industry Benchmarks, Multi-Bit RaBitQ++, VLDB `PGM-Index`, Enterprise Encryption & Unified Analytics (`v1.7–1.9`, live 32-vCPU AMD EPYC 7B13 Linux `x86_64` AVX2 + AES-NI):**
  - **Enterprise Encryption-at-Rest (5 `TAE3` Suites + `1M`-Row `.ctseg` TDE/Per-Column, `v1.8.0`):** Raw `TAE2` AES-256-GCM hits **`16.28 GB/s` enc / `17.47 GB/s` dec** (`64 KiB`, 32T; `20.80 GB/s` dec at `1 MiB`); all 5 `TAE3` suites run **`3.42–14.50 GB/s`** (`AES256_GCM` `14.50/13.88 GB/s`, `APPLE_DATA_PROTECTION` `5.11/3.41 GB/s`, `XCHACHA20_POLY1305` `5.05/4.93 GB/s`, `CASCADE_AES_XCHACHA` `4.09/4.15 GB/s`, `SIV_XCHACHA20_BLAKE3` `3.42/2.41 GB/s`). On `1,000,000` `.ctseg` rows (`198.2 MiB` raw -> `35.16 MiB` disk, **`+0.0%` disk overhead**, `100%` exact parity): Per-Column (`pii_kms`) achieves **`446.6 MB/s`** ingest, **`8.17 ms`** unencrypted analytics (`0%` overhead), and **`9.08 ms`** PGM range (`30/31` = `96.8%` dead tiles never decrypted); Full-DB TDE hits **`464.6 MB/s`** ingest, `12.48 ms` agg, and `14.04 ms` PGM range (`30/31` dead tiles skipped).
  - **ClickBench `1M` (`396.69 MB` raw, 20 official queries):** **`20/20` PASS (`100%` exact parity)** — **TrajectDB beats DuckDB `2.0.1` on Storage (`18.25 MB` vs `24.39 MB`, `25.2%` smaller), Cold Mean (`8.38 ms` in `v1.8.0` vs `9.60 ms` DuckDB), Cold P50 (`8.44–8.66 ms` vs `8.66 ms`), AND Warm P50 (`0.41 ms` vs `5.25 ms`, `12.8×` faster)** (`444.8k rows/s` ingest).
  - **TPC-H `SF 0.2` (`120k` lineitems) & `SF 1.0` (`600k` lineitems, 8 multi-table joins incl. 6-way `Q05`):** **`16/16` PASS (`100%` exact parity)** — **beats DuckDB `2.0.1` cold on `6/8` `SF 0.2` queries** (`Q01` `7.49 vs 17.17 ms`, `Q03` `6.69 vs 7.47 ms`, 6-way `Q05` `5.55 vs 8.07 ms`, `Q10` `5.76 vs 6.53 ms`, `Q12` `4.55 vs 13.36 ms`, `Q19` `4.00 vs 5.97 ms`); `v1.8.0` `SF 1.0` improves further to **6-way `Q05 = 17.52 ms`**, `Q10 = 18.15 ms`, `Q01 = 12.38 ms`, Warm `0.41–0.53 ms`.
  - **`1,000,000 × 384d` Multi-Tenant ANN (`TIV2` Multi-Bit RaBitQ++ `B=2,4` & `TIV1` AVX2, `100` tenants, `1.555 MiB` index RAM = `942.2×` reduction, `0` leaks):** **`B=4 + TV01`** achieves **`0.9995` ACORN Recall@10** (`0.9980` unfiltered) at **`6.06 ms` 1T P50 / `1,324.7 QPS` (32T)** (`np=32`) and **`0.9955` ACORN Recall@10** at **`5.42 ms` / `1,398.3 QPS`** (`np=16`); **`B=4` zero-rerank** (`250.5 MiB` = `5.85×`) delivers **`11,829 QPS` (`0.603 ms` P50, `np=8`)** / **`7,719 QPS` (`0.913 ms`, `np=16`, `0.8795` Recall@10)**; **`B=2` zero-rerank** (`145.8 MiB` = `10.05×`) delivers **`25,699 QPS` (`0.233 ms` P50, `np=8`)**; `B=1` SQ8-only delivers `0.969–0.972` Recall@10 at `1.68–1.82 ms` / `5,309–6,108 QPS` (32T).
  - **Pure-Rust VLDB `ε`-Bounded `PGM-Index` (`10,000,000` Keys, `1M` Queries, `ε=32`, `100.000%` Parity, `v1.8.0`):** Uniform IDs fit in **`16.35 KiB` RAM** vs `200.27 MiB` `BTreeMap` (**`12,541.8×` smaller**) at **`198.6 ns/q`** (`2.36×` faster than `BTreeMap`, `1.55×` faster than `BinarySearch`, `71.1 ns/q` range window); clustered timestamps **`58.54 KiB`** (`3,501×` smaller, `196.8 ns/q`); skewed lognormal **`254.90 KiB`** (`763×` smaller, `239.3 ns/q`).
  - **World-First Homomorphic Merkle-DAG Algebra (`50,000` trajectories / `2M` turns / `1.23 GB`) & Unified Analytics (`1M` rows):** **`451.1×`** multi-pattern scan (`15.38 ms`), **`378.7×`** 6-class PII/secret scan (`12.35 ms`), **`371.9×`** bit-exact (`0.0e0` delta) full-history BM25 (`8.55 ms`), **`801.0×`** Causal Failure-Fork discovery (`3.44 ms`, zero LLM calls), 8-GPU KV router (`12.49% → 99.95%`), plus **`3.11B rows/s`** SIMD moments, **`4.30 ms`** bit-sliced `64×64` cohort matrix, **`5.34 ms`** (`352×`) sliding windows, **`7.03 ms`** 5-step funnel, and **`13.11 ms`** `1M×1M` `ASOF JOIN`.
  - **16-Stripe Streaming Ingest + 4 Concurrent Live Readers (`sync_mode=everyn(1024)`):** Scales **`5.02×`** across `1 -> 32` writers (`7,761 -> 38,937 spans/s` on Linux VM; `54,006 spans/s` / `5.24×` on Apple Silicon) with `480k/480k` spans, `5.10×` group-commit coalescing, `2.15M` live concurrent queries (`0.00 ms` P50 / `0.04 ms` P95), **`0` lost spans, `0` errors**.
- **1,000,000,000-Span (1B) Cold GCS Live Scale Proof (`8/8` Exact Parity):** Streamed `1B` spans across `4,000` `.tseg` segments at **`1.81M spans/sec`** into **`58.81 GB` Cold GCS** (`58.8 B/span`, `~$1.18/mo`, `write_without_fst` analytical profile), stateless-booted in **`10.29 s`** (`0` local `.tseg`), and queried a single workspace in **`6.70 ms`**, single project in **`44.6 ms` (`99.9%` pruned)**, and a **`1,000,000`-span mega-elephant trace in `90.8 ms`**.
- **Linearizable `CoordQueryCache` & vs Langfuse-on-ClickHouse:** Linearizable write-epoch-invalidated caching accelerates repeated multi-tenant dashboards to **`0.24–0.25 ms` (`3,066` / `3,162` QPS on Cat D)** (`170.4` / `175.1` QPS even completely uncached). Eliminates ClickHouse Keeper, Redis/BullMQ queues, Node workers, and S3 raw staging — cutting **storage by `~82%`** and **total storage + compute TCO by `~92%–94%`** in Cold GCS mode (`64%` even Hot-to-Hot). See **[multi-agent-scale-vs-clickhouse.md](docs/benchmarks/multi-agent-scale-vs-clickhouse.md)**.

### 2. Real Production-Scale Workloads, 1M-Span GCS & Chaos Proof

| Benchmark Suite | Scale & Workload | Storage & Compression | Query Latency & Reliability | Highlights |
| :--- | :--- | :--- | :--- | :--- |
| **TrajectDB vs ClickHouse (1× LLM Prod)** *(51,707 real prod spans, TCP `:9000` LZ4)* | `10.22 GiB` raw JSON + `222k` companion rows | **TrajectDB: `467.78 MiB` (`21.84×`)** vs ClickHouse `808.28 MiB` (`12.64×`) | **14/14 P50 wins** & **12/14 Cold wins** vs ClickHouse | **`42.1%` smaller disk** • **`35×` faster P50 / `8.3×` faster Cold `SEARCH_TEXT`** |
| **1M-Span (`20×`) 4-Shard GCS Distributed Suite** *(Wave-3, 10,000 queries)* | `1,000,000` spans (`173.7 GB` raw JSON) + `6.68M` companion rows | **`17.31 GB` total native** (`10.04×` incl. 256 KiB FST + companion tables; `7.6 GB` spans+Merkle = **`22.9×`**) | **Cold 1k: `5.46 ms` P50** / `280.7 ms` P95 (**`0.000%` errors**, 12/12 families) • **32w Conc 10k: `25.05 ms` P50** (`99.86%` pass) | **4/4 shards healthy • `0` OOMs** (`14.8 GiB` peak RSS across 4 shards, `94/125 GiB` RAM free) • `0` GCS errors |
| **5M-Span (`100×`) Multi-Tenant Matrix** *(Q1–Q22)* | `5,000,000` spans • `1,000` projects • `100k` users • `25k` evals | **`391.36 MiB`** `.tseg` (**`82.1 B/span`**, `9.9×` vs `3.88 GB` JSON) | **`0.58–2.48 ms`** point/filter P50 • **`9.89 ms`** 5M-row SIMD `GROUP BY` (`505M rows/s`) | **`62,460 spans/s`** sustained ingest • **`0` cross-tenant RLS leaks** |
| **3 Public Real-World Datasets** *(`718,238` records, zero synthetic)* | Azure GHCP 2026 (`313k`) • SWE-smith (`83k`, `534 MiB` code) • LeRobot DROID (`321k`) | **`43.3×`** GHCP `.tseg` • **`12.41×`** SWE-smith Merkle dedup • **`2.8×`** vs Arrow DROID | **`0.30–0.90 ms`** point/regex • **`11.32 ms`** global 534 MiB `SEARCH_TEXT` • **`3.46 ms`** 321k-frame `SEARCH_TEXT` | Durable `--wal-fsync-every 1` • `27.7k–34.1k spans/s` batch ingest |
| **Multi-Node Chaos & 7-Gate Sandbox** *(60s `SIGKILL` + Gates A–G)* | 3 shards + Coordinator under live `kill -9`, compactions & 28 CH migrations | `3/3` shards `VERIFY INTEGRITY`: **`0` corruptions** | **`0` lost acked spans (`118,740`)** across 4 `SIGKILL`s • **`12.17 ms`** P50 reads under chaos | **7/7 Live Sandbox Gates PASS** (`73.1s`) • Multi-Raft leader failover **`263 ms`** |

### 3. Linear Scaling & Monthly Cloud Storage TCO (`1×` → `200×` → `1B Spans` Measured → `1 PB` Projected)

*Transparent GCP `us-central1` on-demand storage pricing: SSD Persistent Disk `$0.17/GB-mo`, GCS Standard `$0.02/GB-mo`. Multi-agent `200×` Cold GCS measured ratios: TrajectDB v1.4.0 **`12.67×`** (`27.31 GB`) vs ClickHouse **`3.03×`** (`114.06 GB`) — **`4.18×` smaller** in cold object storage (and **`32.15 GB` vs `46.04 GB`** `-30.2%` on Hot SSD!).*

| Raw Logical Scale | Status | ClickHouse Hot SSD | ClickHouse Cold GCS | **TrajectDB v1.4.0 Cold GCS** | Cold GCS Savings vs CH |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **`1×` (`51.7k` LLM spans • `10.22 GiB`)** | **Measured** | `808.3 MiB` | `808.3 MiB` *(est.)* | **`467.8 MiB` (`21.84×`)** | **`-42.1%` disk** |
| **`20×` (`1.0M` spans • `173.7 GB`)** | **Measured** | `13.7 GB` *(est.)* | `17.3 GB` *(est.)* | **`7.6 GB` core (`22.9×`)** | **`22.9×` core** |
| **`200×` (`10.34M` multi-agent • `346 GB`)** | **Measured** | `46.04 GB` | `114.06 GB` (`3.03×`) | **`27.31 GB` (`12.67×`, `0` local `.tseg`)** | **`4.18×` smaller** |
| **`1B Spans` (Analytical Cold Profile)** | **Measured** | — | — | **`58.81 GB` (`58.8 B/span`, `$1.18/mo`)** | **`1.81M spans/s` build** |
| **`10 TB` Raw** *(200× multi-agent ratio)* | *Linearly Projected* | `$226 / mo` | `$66 / mo` | **`$16 / mo`** *(Total w/ compute: `$641` vs `$7,645`)* | **`14.3×` vs SSD / `11.9×` TCO** |
| **`100 TB` Raw** *(200× multi-agent ratio)* | *Linearly Projected* | `$2,264 / mo` | `$660 / mo` | **`$158 / mo`** *(Total w/ compute: `$4,538` vs `$72,662`)* | **`14.3×` vs SSD / `16.0×` TCO** |
| **`1 PB` Raw** *(200× multi-agent ratio)* | *Linearly Projected* | `$22,636 / mo` | `$6,601 / mo` | **`$1,579 / mo`** *(Total w/ compute: `$42.9k` vs `$721.3k`)* | **`14.3×` vs SSD / `16.8×` TCO** |

<details>
<summary><b>Reproduce every benchmark locally (1 command per suite)</b></summary>

```bash
cargo build --locked --release

# 1. All 3 real-world public datasets (Azure GHCP 2026 + SWE-smith + LeRobot DROID 1.0.1)
uv run --python 3.12 --with pyarrow python3 deploy/benchmarks/bench_real_world_datasets.py --binary target/release/trajectdb

# 2. Live 60s 3-shard SIGKILL chaos/soak oracle
python3 deploy/chaos/chaos_soak_runner.py --binary target/release/trajectdb --duration-secs 60 --shards 3 --kill-interval-secs 12

# 3. 16-codec lossless multimodal HTTP benchmark (FastCDC, TI01/FD01 images, TV01 vectors + cold restart)
python3 deploy/benchmarks/bench_lossless_codecs.py

# 4. 5,000,000-span (100x) Q1-Q22 multi-tenant matrix
python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py --scales 1x,10x,100x

# 5. Live 7-gate end-to-end sandbox validation (28 migrations, CH TCP :9000, Multi-Raft SIGKILL, Stateless S3, Backup/Restore)
python3 deploy/sandbox/run_full_sandbox_validation.py --bin ./target/release/trajectdb

# 6. v1.10.0 & v1.9.0 post-quantum, Flight SQL/Iceberg v2, 8-cam GOP/4D spatial, PER/GRPO, DLPack, robotics, compaction, flight-recorder, CoW branching, alerts & SQL suites
cargo run --locked --release --example bench_v110_mldsa_pq_tls
cargo run --locked --release --example bench_v110_flight_iceberg
cargo run --locked --release --example bench_v110_video_spatial_4d
cargo run --locked --release --example bench_v110_per_grpo_stream
cargo run --locked --release --example bench_post_quantum
cargo run --locked --release --example bench_dlpack_feeder
cargo run --locked --release --example bench_robotics_lidar_audio
cargo run --locked --release --example bench_compaction_dag
cargo run --locked --release --example bench_flight_recorder
cargo run --locked --release --example bench_cow_branching
cargo run --locked --release --example bench_streaming_alerts
cargo run --locked --release --example bench_encryption_overhead -- --rows 1000000
cargo run --locked --release --example bench_ann_1m -- --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 4
cargo run --locked --release --example bench_learned_index -- --keys 10000000 --queries 1000000 --epsilon 32
python3 benchmarks/clickbench/run_clickbench.py --trajectdb-bin ./target/release/trajectdb --rows 1000000
python3 benchmarks/tpch/run_tpch.py --trajectdb-bin ./target/release/trajectdb --sf 1.0
cargo run --locked --release --example bench_dag_algebra -- --trajectories 50000 --turns 40 --trees 250 --replicas 8
cargo run --locked --release --example bench_analytics_suite -- --rows 1000000 --iters 5
cargo run --locked --release --example bench_streaming_ingest
cargo run --locked --release --no-default-features --features edge --example bench_edge_vs_sqlite
node sdk/wasm/test_wasm_e2e.mjs
python3 deploy/sandbox/shadow_cutover_verifier.py --self-test --trajectdb-bin ./target/release/trajectdb
```

</details>

---

## 60-Second Quickstart

### 1. Run TrajectDB (Binary, Docker, or Zero-Disk Stateless S3 / GCS)

```bash
# Option A — Single Static Binary (Rust 1.88+, zero C/C++ toolchain, 0 CVEs)
cargo build --locked --release
./target/release/trajectdb serve \
  --data ./trajectdb_data \
  --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 \
  --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 \
  --wal-fsync-every 1

# Option B — True Stateless S3 / GCS Mode (zero local .wal or .tseg files!)
./target/release/trajectdb serve \
  --data ./ephemeral_scratch \
  --object-store s3://<your-bucket>/trajectdb \
  --stateless-s3 --stateless-s3-durability sync \
  --clickhouse-tcp-port 9000 \
  --bind 127.0.0.1:4318

# Option C — Docker (multi-arch amd64/arm64 exposing OTLP :4317, HTTP :4318, PGwire :5432, ClickHouse TCP :9000)
docker run --rm -p 4317:4317 -p 4318:4318 -p 5432:5432 -p 9000:9000 -p 8081:8081 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:v1.10.0 serve \
  --data /data --bind 0.0.0.0:4318 --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --health-bind 0.0.0.0:8081 --allow-insecure-bind

# Option D — TrajectDB Edge (Zero-Dependency Mobile / Pi / Robotics / 214.7 KiB gzip Browser WASM + Prolly + Flight Recorder + XChaCha20)
cargo build --locked --profile edge --no-default-features --features edge --bin trajectdb-edge
./target/edge/trajectdb-edge benchmark 50 1000 128
cargo build --locked --profile edge --target wasm32-unknown-unknown --no-default-features --features edge --lib
```

### 2. Query via ClickHouse Drop-In SQL, Python SDK, or TypeScript SDK

```python
# Drop-in ClickHouse Native TCP (:9000, pure-Rust CityHash128 + LZ4 + TLS 1.3)
from clickhouse_driver import Client

ch = Client("127.0.0.1", port=9000, compression="lz4")
print(ch.execute("SELECT model, count(), uniqExact(trace_id) FROM spans FINAL GROUP BY model"))
```

```python
# Zero-server Embedded Mode ("SQLite for AI Agents" — portable .tdb or ":memory:")
import trajectdb

with trajectdb.open("./agent_runs.tdb") as db:
    db.ingest_spans([{"trace_id": "0"*31 + "1", "name": "plan_patch", "kind": "LLM", "model": "claude-sonnet-4", "cost_usd": 0.012}])
    print(db.query("SELECT model, COUNT(*) AS n, SUMKAHAN(cost_usd) AS cost FROM spans GROUP BY model"))
```

```python
# Zero-dependency Python HTTP Client SDK (sdk/python/trajectdb.py)
from trajectdb import TrajectClient

client = TrajectClient("http://127.0.0.1:4318")
with client.span("plan_patch", kind="LLM", model="claude-sonnet-4", input_messages=msgs) as sp:
    sp["input_tokens"] = 1200
    sp["output_tokens"] = 180

rows = client.query(
    "SELECT trace_id, model, duration_ms FROM spans "
    "WHERE TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND SEARCH_TEXT('AssertionError') LIMIT 20"
)
```

```typescript
// Zero-dependency TypeScript / Node.js 18+ SDK (@future-agi/trajectdb)
import { TrajectClient, newTraceId } from "@future-agi/trajectdb";

const client = new TrajectClient({ baseUrl: "http://127.0.0.1:4318" });
await client.ingestSpan({
  trace_id: newTraceId(),
  name: "repair_diff",
  kind: "LLM",
  model: "claude-sonnet-4",
  attributes: { "env": "prod", "customer.tier": "enterprise" },
});
const res = await client.query("SELECT model, COUNT(*) AS calls FROM spans GROUP BY model");
```

```bash
# Built-in Operations CLI (Migrations, Doctor, Interactive Shell, Atomic BLAKE3 Backups)
trajectdb migrate up       --dir ./migrations --url http://127.0.0.1:4318
trajectdb doctor           --url http://127.0.0.1:4318
trajectdb backup           --url http://127.0.0.1:4318 --out ./backups/snap-01
trajectdb verify-backup    --backup ./backups/snap-01
```

---

## Private Registry Installation & Adoption Metrics

All container images, Python wheels, and NPM packages publish **exclusively to private registries** via [`.github/workflows/publish-private.yml`](.github/workflows/publish-private.yml) (with fail-closed guards blocking public PyPI and public npmjs.org). Live download and package badges update automatically via [`.github/workflows/metrics-badges.yml`](.github/workflows/metrics-badges.yml).

| Artifact | Private Registry | Quick Install Command |
| :--- | :--- | :--- |
| **Multi-Arch Container** (`amd64` + `arm64`, SBOM + SLSA) | Private GHCR (`ghcr.io`) + optional Private Docker Hub | `docker pull ghcr.io/future-agi/trajectdb:v1.0.4` |
| **Python SDK** (`trajectdb`, 0 deps) | Private PyPI / GCP Artifact Registry / GitHub Release `.whl` | `pip install --index-url "$PRIVATE_PYPI_URL" trajectdb==1.0.4` |
| **TypeScript SDK** (`@future-agi/trajectdb`, 0 deps) | GitHub Packages NPM (`https://npm.pkg.github.com`, `restricted`) | `npm install @future-agi/trajectdb@1.0.4` |
| **Go SDK** (`sdk/go`) | Private Go module (`GOPRIVATE=github.com/future-agi/*`) | `go get github.com/future-agi/trajectdb/sdk/go@v1.0.4` |

See the complete 1-page setup guide (GitHub Secrets, `.npmrc`, Artifact Registry & live metrics badge automation) in **[docs/operations/private-publishing.md](docs/operations/private-publishing.md)**.

---

## Universal 16-Codec Bit-Exact Lossless Engine

Every frame enforces zip-bomb bounds, hardware **CRC32C**, and exact IEEE-754 bit preservation (`VERIFY INTEGRITY` verified across cold restarts):

| Modality / Domain | Pure-Rust Lossless Codecs *(All 16 Active in `/api/v1/stats`)* | Format / Wire Tag | Verified Live Result *(100% SHA-256 Bit-Exact)* |
| :--- | :--- | :---: | :--- |
| **Telemetry, Logs & JSON** | `LZ4-Fast`, `LZ4-HC`, `rANS`, `LzRans`, `BWT+MTF+RLE+rANS`, `Delta+rANS`, `RLE` | `TC01` / `.tseg` | **`29.03×`** JSON trace log (`256 KiB -> 9.0 KiB`); **`43.3×`** Azure GHCP `.tseg` |
| **High-Cardinality Strings** | `FSST` (VLDB 2020 `O(1)` access) + Adaptive Dict+RLE + Umbra 4B Prefix | `FS01` / `LZR1` | **`4.81×`–`52.57×`** telemetry URLs; **`0.58–0.77 ms`** `ILIKE` on 5M spans |
| **Floats, Costs & Kinematics** | `ALP` (SIGMOD 2024) • `Chimp128` (VLDB 2022) + Gorilla XOR fallback | `ALP1` / `F64C` | Exact currency & 7-DoF joints; **`2.8×`** vs Arrow / **`9.2×`** vs JSON on DROID |
| **IEEE-754 Embeddings** | `Byte-Stream Split` • `Bit-Shuffle` + 1-bit RaBitQ / SQ8 HNSW | `.thnsw` v3 (`TV01`) | **`1.16×`** on `f32` vectors (**100% bit-exact** incl. `-0.0` across restarts) |
| **Raw Images & UI Video** | `YCoCg-R` + PNG Spatial (`LzRans`) • Temporal Frame-Delta (`depth <= 32`) | `TI01` / `FD01`+`TD01` | Keyframes **`47.2×`–`83.2×`**; sequential +2–3% UI deltas **`484.6×`–`989.2×`** |
| **Multimodal Blobs & Media** | `FastCDC` Gear-hash chunking • Zero-CPU Magic-Byte Passthrough | `FM01` / `TC01` | **`92.9%` shift-invariant dedup (`14.36×`)**; zero-CPU bypass on PNG/JPEG/MP4 |

---

## Documentation Portal

Browse the complete **45-page ClickHouse/PostgreSQL-caliber Reference Manual** at **[https://future-agi.github.io/trajectdb/](https://future-agi.github.io/trajectdb/)** or directly in `docs/`:

| Section | Guide / Reference Manual | What It Covers |
| :--- | :--- | :--- |
| **Overview** | [docs/README.md](docs/README.md) | Complete 45-page manual map, architecture diagram & learning paths |
| **Getting Started** | [Installation](docs/getting-started/installation.md) • [5-Minute Quickstart](docs/getting-started/quickstart.md) • [Core Concepts](docs/getting-started/concepts.md) • [SDKs & Ingestion](docs/getting-started/sdks-and-ingestion.md) | Binary/Docker/Helm/Stateless S3 setup, Python/TS/Go/`clickhouse-driver`, OTLP, Arrow Flight SQL, PGwire & LiveKit/LeRobot |
| **Data Model & Reference** | [Data Types](docs/reference/data-types.md) • [Built-In Tables](docs/reference/built-in-tables.md) • [Table Engines](docs/reference/table-engines.md) • [`system.*` Virtual Tables](docs/reference/system-tables.md) | All 28+ ClickHouse types & `CODEC(...)`, built-in schemas (`spans`/`traces`/`scores`), 6 MergeTree engines & 11 `system.*` tables |
| **SQL & ATQL Reference** | [SQL Index](docs/guides/sql-reference.md) • [`SELECT`](docs/sql/statements-select.md) • [DDL](docs/sql/statements-ddl.md) • [DML & Mutations](docs/sql/statements-dml.md) • [Maintenance & Admin SQL](docs/sql/statements-maintenance.md) | CTEs, `FINAL`, `PREWHERE`, `ARRAY JOIN`, `ALTER TABLE`, `OPTIMIZE`/`VACUUM`/`CHECK TABLE`, MVs, Dictionaries & strict 3VL `NULL` |
| **SQL Functions & AI Queries** | [Scalar Functions](docs/sql/functions-scalar.md) • [Aggregate & Window Functions](docs/sql/functions-aggregate.md) • [ATQL & AI Trajectory Queries](docs/sql/atql-and-ai-queries.md) | 134+ ClickHouse functions, `TRAJECTORY` pattern matching, `SEARCH_TEXT`, vector similarity, `ANALYZE VOICE` & RLVR mining |
| **Interfaces & CLI** | [Operations CLI (`trajectdb`)](docs/interfaces/cli-reference.md) • [HTTP & REST API](docs/interfaces/http-rest-api.md) • [ClickHouse Native TCP `:9000`](docs/interfaces/clickhouse-native-tcp.md) • [PGwire, Flight SQL & OTLP](docs/interfaces/pgwire-and-flight-sql.md) | Every CLI subcommand (`serve`, `coordinator`, `bulk-convert`, `rebuild-fst`, `migrate`, `backup`, `doctor`, `shell`), HTTP/MCP routes & BI connectors |
| **Operations & Release** | [Private Package Publishing](docs/operations/private-publishing.md) • [Schema Migrations](docs/operations/schema-migrations.md) • [Maintenance & Compaction](docs/operations/maintenance-and-compaction.md) • [Backup, Restore & PITR](docs/operations/backup-restore-pitr.md) • [Sandbox & Shadow Validation](docs/operations/sandbox-and-shadow-validation.md) | Private GHCR/Docker/PyPI/NPM workflows, live metrics badges, `trajectdb migrate`, compaction, atomic BLAKE3 backups & 7-gate K8s sandbox |
| **Monitoring, Security & Deploy** | [Monitoring & Alerts](docs/operations/monitoring-and-alerts.md) • [Troubleshooting](docs/operations/troubleshooting.md) • [Production Deployment](docs/operations/production-deployment.md) • [Enterprise Security](docs/operations/enterprise-security.md) | Prometheus/Grafana dashboards, failure runbooks, Multi-Raft/Stateless S3 Helm topologies, OIDC SSO, Cloud KMS & SIEM audit |
| **Migration** | [ClickHouse Migration Guide](docs/MIGRATION_CLICKHOUSE.md) • [PostgreSQL & ClickHouse Parity](docs/POSTGRES_CLICKHOUSE_PARITY.md) | 1:1 ClickHouse DDL/TCP/HTTP/MV/Dictionary parity & resumable SQLite-checkpointed `clickhouse_to_trajectdb.py --shadow-diff` cutover |
| **Architecture & Guides** | [Engine Internals](docs/architecture/engine-internals.md) • [Lossless Compression](docs/architecture/lossless-compression.md) • [Research Lineage](docs/architecture/research-lineage-1920-2026.md) • [Best Practices](docs/guides/best-practices.md) • [Robotics & Multimodal](docs/guides/robotics-and-multimodal.md) | `.tseg`/`.ctseg`/`.tidx`/`.tdv`/Multi-Raft internals, all 16 lossless codecs, 1920–2026 research lineage & LeRobot/LiveKit guides |
| **Benchmarks** | [200× Multi-Agent Scale vs ClickHouse](docs/benchmarks/multi-agent-scale-vs-clickhouse.md) • [Real-World Benchmarks & Datasets](docs/benchmarks/real-world-benchmarks.md) | 4-way 10.34M-span Hot SSD & Cold GCS vs ClickHouse report, 250k-span monster traces, `.tidx` FST benchmarks, 5M-span matrix, 60s `SIGKILL` soak & 1 PB linear TCO |

Additional focused references: [Zero-SDK Quickstart](docs/ZERO_SDK_QUICKSTART.md) • [ATQL Quick Reference](docs/ATQL_REFERENCE.md) • [OTLP Compatibility](docs/OTLP_COMPATIBILITY.md) • [Search & Indexing](docs/SEARCH_AND_INDEXING.md) • [Deploy Any Cloud](docs/DEPLOY_ANY_CLOUD.md).

### Multi-Language Zero-Dependency SDKs

| Language | Package & Source | Live E2E Test Suite |
| :--- | :--- | :--- |
| **Python 3.9+** | [sdk/python/trajectdb.py](sdk/python/trajectdb.py) ([pyproject.toml](sdk/python/pyproject.toml)) | `python3 sdk/python/test_sdk_e2e.py` |
| **TypeScript / Node 18+** | [sdk/typescript/trajectdb.ts](sdk/typescript/trajectdb.ts) ([package.json](sdk/typescript/package.json)) | `node --experimental-strip-types sdk/typescript/test_sdk_e2e.ts` |
| **Go 1.22+** | [sdk/go/trajectdb.go](sdk/go/trajectdb.go) ([go.mod](sdk/go/go.mod)) | `cd sdk/go && go test -v ./...` |

---

## Verification & Quality Gates

| Verification Dimension | Status | Evidence / Reproducible Gate |
| :--- | :---: | :--- |
| **Rust Unit, DST, Fuzz & E2E Suites** | **1,235/1,235 PASS** | `cargo clippy --locked --all-targets -- -D warnings` (0 warnings) • **`1,165` full-workspace tests across `112` suites + `70` edge-lib tests + `12/12` WASM E2E gates** covering PQ `ML-KEM-768`/`ML-DSA-65`/PQ TLS 1.3, Flight SQL & Iceberg v2 Deletes, Cloud KMS/KMIP/TEE, 8-cam GOP `fMP4`/4D Spatial, PER/GRPO streaming, `.ctseg` tables, 28+ types, 134+ CH functions, 40 migrations, 5,500+ frame TCP fuzzing, Dremel Coordinator, Stateless S3/GCS, `.tidx` FST, Raft Pre-Vote/Leader-Lease & 120-seed DST |
| **Cloud CI & Supply-Chain Security** | **Verified Green** | [.github/workflows/ci.yml](.github/workflows/ci.yml) — `cargo-audit` + `cargo-deny` (**0 CVEs**), strict Helm lint, 45-page MkDocs `--strict`, Docker multi-arch & Python/TS/Go E2E |
| **Live 7-Gate Sandbox Validation** | **7/7 Gates PASS** | [run_full_sandbox_validation.py](deploy/sandbox/run_full_sandbox_validation.py) + [deploy/k8s-sandbox/](deploy/k8s-sandbox/README.md) (`73.1s`: 28 migrations, CH TCP LZ4, Multi-Raft `SIGKILL` failover `263 ms`, zero-disk S3, atomic BLAKE3 backup/restore, 60s soak `0` errors, 10/10 query-builder parity) |
| **60s 3-Shard `SIGKILL` Chaos Oracle** | **PASS (`0` Loss)** | [chaos_soak_runner.py](deploy/chaos/chaos_soak_runner.py) — `0` lost spans across 4 hard `SIGKILL`s, `3/3` `VERIFY INTEGRITY` 0 corruptions, bounded RSS |

---

## License

Apache License 2.0 — see [LICENSE](LICENSE). Built by **Future AGI**.
