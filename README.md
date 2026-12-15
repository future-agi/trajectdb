<div align="center">

<img src="docs/assets/hero-banner.png" alt="TrajectDB by Future AGI — The Petabyte-Scale Database Purpose-Built for AI Agent Trajectories" width="100%" />

<br/>

[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![Release](https://img.shields.io/badge/release-v1.12.0-4F7BFF.svg?style=flat&labelColor=0C0F19)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](LICENSE)

<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/downloads.svg" alt="Downloads" /></a>
<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/docker-pulls.svg" alt="GHCR & Docker Multi-Arch" /></a>
<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/packages.svg" alt="Private SDKs" /></a>
<a href=".github/workflows/ci.yml"><img src="docs/assets/metrics/tests.svg" alt="Rust Tests & 0 Known RustSec Advisories" /></a>

<br/>

**One single-binary Rust database purpose-built for AI agent trajectories, evaluations, embeddings, and physical AI — flexible like ClickHouse, federated with Apache Iceberg v2 & Parquet, and built for petabyte-scale object storage (CI-verified `0` known RustSec advisories; zero-dependency pure-Rust `--no-default-features --features edge` build for edge & WASM).**

<br/>

[**60-Second Quickstart**](#60-second-quickstart) • [**TrajectDB Studio (Browser IDE)**](docs/guides/trajectdb-studio.md) • [**Live WASM Playground**](https://future-agi.github.io/trajectdb/playground/) • [**5-Benchmark Grand Slam**](#0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16) • [**PostgreSQL CDC V2**](docs/guides/postgresql-cdc.md) • [**Developer Cookbook**](docs/guides/developer-cheatsheet.md) • [**Docs Portal**](https://future-agi.github.io/trajectdb/)

</div>

---

<div align="center">

### Architecture Walkthrough: Multi-Agent Trace Waterfall, Native `TRAJECTORY` SQL & Stateless Cold Object Storage

<img src="docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer, Trajectory SQL & Stateless Cold Object Storage Demo" width="96%" />

*Merkle-DAG prefix deduplication (`207.4 KiB -> 9.5 KiB • 21.8×`), native `TRAJECTORY` + `SEARCH_TEXT` (`5.46 ms` Cold P50 on 1M spans), and zero-local-segment Stateless Object Storage streaming (`0` local `.tseg`/`.pak` files, `~9 MiB` local metadata, `74 MiB` RAM).*

</div>

---

## Why TrajectDB?

Production AI labs, multi-tenant agent platforms, voice pipelines, and robotics fleets typically stitch together **six fragile distributed systems** — ClickHouse for spans, external PeerDB/Debezium/Temporal stacks for Postgres-to-analytics mirroring, Elasticsearch for full-text search, a Vector DB for embeddings, raw S3/GCS buckets for prompts and media, and Kafka + Spark/Iceberg ETL for training datasets.

**TrajectDB replaces the ClickHouse analytics/observability cluster, standalone PeerDB/Debezium/Temporal CDC orchestrators, full-text & vector search clusters, trajectory deduplication store, and Lakehouse ETL glue in one Rust binary** — backed by S3/GCS/MinIO object storage (TrajectDB runs on object storage rather than replacing it), consuming from existing Kafka/NATS brokers (rather than replacing Kafka/NATS), and keeping PostgreSQL as your OLTP source of truth while writing telemetry/evals directly (zero CDC round-trip) and mirroring Postgres-owned OLTP tables natively via **`trajectdb pg-mirror`** *(on `main` / upcoming `v1.13.0`, `pgoutput` logical replication)*. The default `full` server build compiles from 12 audited Rust crates (including `ring` and `zstd-sys`), links dynamically against `glibc` in `Dockerfile`, and is verified in CI for `0` known RustSec advisories (`cargo audit` / `cargo deny`); only `--no-default-features --features edge` is a zero-dependency pure-Rust build. TrajectDB combines AI-native trajectory storage (Merkle-DAG prefix deduplication, context-compaction lineage, RLVR/GRPO feeders, zero-transcode multi-camera video) with ClickHouse-style arbitrary columnar tables (`.ctseg`), online zero-rewrite `ALTER TABLE`, drop-in **ClickHouse Native TCP (`:9000`)**, **PostgreSQL wire (`:5432`)**, **Full R/W Arrow Flight SQL (`:4317`)**, native **Kafka/NATS consumers**, and **Zero-ETL Iceberg v2 / Parquet federation**, first-class **`ASOF [LEFT] JOIN`**, and **enforced custom-table `.ctseg` `TTL` eviction** *(see [Migration Guide](docs/MIGRATION_CLICKHOUSE.md) and [Table Engines](docs/reference/table-engines.md) for remaining documented ClickHouse caveats such as metadata-only custom-table `PROJECTION` DDL)*.

<div align="center">
<img src="docs/assets/why-trajectdb-architecture.png" alt="Before: 6 Fragile Systems vs After: 1 TrajectDB Binary" width="100%" />
</div>

### Core Capabilities at a Glance

| Domain | What You Get Out of the Box | Verified Engineering Architecture |
| :--- | :--- | :--- |
| **Columnar Speed, Search, JSON, Vector & 10B-Span Catalog** | **5-Benchmark Grand Slam on identical `c4a-standard-16` (`query_cache=OFF`):** SearchBench 1B (`57/57` vs Datadog Husky), ClickBench 100M (`4.206 s`), TPC-H SF10 (`22/22` Hot vs DuckDB 2.0.1 at `0.727 s`, `21/22` Cold), JSONBench 100M (`5/5` at `0.716 s`), Cohere 1M (`9,738 QPS @ 0.958 R@10`) | Portable Vector HAL (`simd_hal`: NEON/`dotprod`/AVX2/WASM), **`.ctidx` token inverted index**, **Co-Partitioned L1/L2 Hyper-Join V2**, exact **`BitsetInt` + `DirectPKArray` + 8-ahead prefetch**, **AVX2/NEON `BP128`/`ALP`/`FDBP`/`ZDF3`**, recursive **`.ctseg` JSON shredding**, **`.tivf` Block-256 FWHT**, **`PGM-Index`**, **`io_uring`**, and 2-level **`CatalogV3`** (`10B` spans pruned in `0.18 ms`) |
| **Compute-Storage Separation, Distributed Serving & Geo-WAN** | Stateless read-only replicas, bounded-RAM shuffle/sort, graceful zero-drop rolling upgrades & multi-region compliance | Multi-shard **`trajectdb reader`** stateless replicas with lock-free 2-phase `CatalogV3` + remote `.ctseg` live manifest tailing & BLAKE3 **`CacheRingRouter`** HRW affinity, Coordinator read/write split (`--read-routing-policy`, `--broadcast-dimension-tables`), graceful zero-drop `/readyz` drain + Multi-Raft `TimeoutNow` leadership transfer, CBO **Broadcast+Bloom** vs **Grace Shuffle** (`97.3%` net saved), KMS NVMe **`ExternalSpillGroupBy`/`ExternalMergeSort`**, autonomous **Zero-Downtime Shard Split**, and **Active-Active Cross-Region WAN Replication** (`TWAN01`) with fail-closed **EU/US/APAC Geo-Residency** |
| **Ecosystem Wire Parity, Native PG CDC V2 & Browser Studio** | Drop-in ClickHouse / Postgres / OTLP / Flight SQL clients, zero-PeerDB PostgreSQL CDC V2, 1-command pgAdmin-style **[TrajectDB Studio](docs/guides/trajectdb-studio.md)**, O(1) live rollups & zero-ETL Iceberg/Parquet joins | **ClickHouse HTTP & Native TCP `:9000`**, **PGwire `:5432` binary mode**, **Native PostgreSQL CDC V2** ([guide](docs/guides/postgresql-cdc.md): `pgoutput` v1–v4 streaming large TXs & 2PC, KMS-AEAD+CRC32C spill-to-disk, parallel `CTID` snapshots, `ToastRowCache`, online schema evolution, DLQ & 256-bit deep parity auto-heal), standalone zero-dep **[TrajectDB Studio](studio/README.md)** (`./studio/install.sh --launch`), **OTLP gRPC `:4317`**, **Full R/W Arrow Flight SQL**, pure-Rust **Kafka/NATS** (`3.25 GiB/s`), **Iceberg v2/Parquet**, and **MCP JSON-RPC** |
| **AI Trajectories, CBO Hybrid Search & Physical AI** | Native agent debugging, SQL-native `RRF(BM25, Vector)`, 99.95% ANN, 8-cam robotics video & multi-rank distributed RLVR/GRPO streaming (`DLPack v1.0` / `TDBDL1`) | **`O(\|unique_nodes\|)` Merkle-DAG Algebra** (`372×–801×` scans, PII, BM25 & causal failure forks), **SQL-Native CBO Hybrid Search (`RRF(BM25_SCORE, COSINE_DISTANCE)`)** with tenant-scoped `FullTextIndex` (`TIZ3`) & inline `TIV2` RaBitQ++ prefilter (`0.9995` ACORN Recall@10, `0` leaks), **Context-Compaction DAG** (`22.4 µs`), **`22 µs` CoW Branching**, **`1.34 µs` Streaming Alerts**, **8-Cam H.264/H.265/AV1 Zero-Transcode `fMP4`** (`4.10 ms`), **4D Morton `BIGMIN`**, **`PC01` LiDAR (`10.25×`)**, **`TA01` Audio**, **`MCAP` v0**, and **`DLPack v1.0` / `TDBDL1` (`33.79 GB/s`)** |
| **Post-Quantum Enterprise Security & Compliance** | Quantum-resistant TDE, offline regulator proofs, Cloud KMS/HSM & TEE attestation (`0` known RustSec advisories in CI) | Pure-Rust **NIST FIPS 203 `ML-KEM-768`** + **FIPS 204 `ML-DSA-65`** (OpenSSL 4.1.0 KAT) + **RFC 8032 `Ed25519`** + **IETF `X25519MLKEM768` (`0x11ec`) PQ TLS 1.3** (`0.613 ms` P50), 6 **`TAE3`** cipher suites (`3.4–14.5 GB/s`), startup **11-Engine Crypto POST** (`124` KATs), offline-verifiable **`VERIFY COMPLIANCE`**, **`PROVE TRACE`**, **`PROVE ERASURE`** (zero server secrets), **AWS/GCP/Azure Key Vault/HashiCorp Vault/Apple Keychain/KMIP 2.1 HSM**, **Intel TDX v4 & AMD SEV-SNP v2**, 4-level Tenant RLS, OIDC SSO & BLAKE3 SIEM audit |
| **TrajectDB Edge & Embedded `.tdb`** | Encrypted local-AI memory, vehicle flight recorder & zero-server embedded analytics | Zero-dep pure-Rust `--no-default-features --features edge` builds to **`214.7 KiB` gzip WASM** (`581.6 KiB` raw, [Browser Playground](https://future-agi.github.io/trajectdb/playground/)), native CLI, C-ABI, **Swift 6**, **Android Kotlin+JNI**, **C++20 RAII**, **ROS 2 `rclcpp`**, plus embedded Python/TS `trajectdb.open("./agent.tdb")`. Includes **BLAKE3 Prolly-Tree `O(d log N)` sync** (`96.6%` smaller), **4-bit FWHT RaBitQ**, **XChaCha20-Poly1305** encryption & **Shadow-Mode Flight Recorder** (`7.04M frames/s`, `95.6%` bandwidth saved) |

---

## Verified Benchmarks & Storage TCO

<a id="0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16"></a>
### 0. Grand Slam 5-Benchmark Sweep (16-vCPU ARM64 `c4a-standard-16`, `query_cache = OFF`)

Every result below was run live on identical **16-vCPU ARM64 GCP `c4a-standard-16`** hardware with `enable_query_cache = false`, per-query OS cache drops (`drop_caches = 3`) for Cold runs, and exact parity verification. Full scorecards & honest trade-offs: **[Grand Slam Scorecards](docs/benchmarks/grand-slam-scorecards.md)**.

| Benchmark Suite | Scale | **TrajectDB Verified Result** | Reference (Same VM) | Result |
| :--- | ---: | :--- | :--- | :--- |
| **[SearchBench 1B](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)** | `1,000,000,000` logs | **`.ctidx` + SIMD + FST inverted search** | Datadog Husky | **`57 / 57` Wins (Undefeated)** |
| **[ClickBench 100M](benchmarks/clickbench/SCORECARD_100M_GCP.md)** | `100,000,000` web rows | **`4.206 s` Hot Sum** · `43.43 s` Cold | ClickHouse / DuckDB | **#1 Single-Node ARM64** |
| **[Official TPC-H SF10](benchmarks/tpch/SCORECARD_SF10_GCP.md)** | `86,586,082` rows (`22Q`) | **`0.727 s` Hot (`23.07 ms` geo)** · **`16.11 s` Cold** · **`2.01 GiB`** | DuckDB 2.0.1 (`1.340 s` Hot / `22.41 s` Cold / `2.82 GiB`) | **`22/22` Hot Wins (`1.84×`) · `21/22` Cold (`1.39×`)** |
| **[JSONBench 100M](benchmarks/jsonbench/SCORECARD_100M_GCP.md)** | `100,000,000` Bluesky JSON | **`0.716 s` Hot** · **`5.25 s` Cold** (`.ctseg` shredding) | ClickHouse / DuckDB | **`5 / 5` Wins (Undefeated)** |
| **[VectorDBBench Cohere 1M](benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** (`.tivf` FWHT + `vdotq_s32`) | Dedicated Vector DBs | **SQL-Native + RLS/LWW/GDPR** |
| **64-Client Live Mixed Soak** | `64` readers + `2` writers + compactor | **`18,235` uncached queries (`893 QPS`) + `368k` rows + `34` live compactions** | `query_cache = OFF` | **`0` Errors · Exact Bit-Parity** |
| **3-VM Multi-Machine GCP Cluster** | `3 × c4a-standard-8` (`24` vCPUs, VPC TCP) | **`116,233 spans/s` ingest (`wal-fsync=1`) · `78,680 QPS` (`2.36M` queries, P99 `1.11 ms`)** | Coordinator + 2 remote shard VMs *(default `CoordQueryCache`)* | **`0` Errors · Cross-VM Exact Parity** |

> *Honest trade-offs:* DuckDB 2.0.1 loads SF10 Parquet faster (`13.71 s` vs TrajectDB `21.69 s` in `balanced` compression mode because TrajectDB runs full multi-codec `.ctseg` + PGM encoding on ingest to win `28.7%` storage and `1.39×` Cold queries), and leads `Q22` Cold by `12.8 ms` (`109.55` vs `122.36 ms`, while TrajectDB wins `Q22` Hot `29.93` vs `30.49 ms`).

---

Every historical multi-agent measurement below was collected live end-to-end on dedicated Linux `x86_64` hardware (`32 vCPUs AMD EPYC 7B13`, AVX2 + AES-NI/VAES) with **SQL query-result caching bypassed (`query_cache_hits_delta = 0`) for cold runs**, **100% exact parity verified**, and **zero PII**.

<div align="center">
<img src="docs/assets/benchmark-comparison.png" alt="TrajectDB Verified Benchmarks: Storage Footprint vs ClickHouse, Query Latency P50/P95 & Cloud TCO" width="100%" />
</div>

> **Full Query-by-Query Report:** See **[docs/benchmarks/multi-agent-scale-vs-clickhouse.md](docs/benchmarks/multi-agent-scale-vs-clickhouse.md)** for the complete anonymized 4-way Hot SSD & Cold Object Storage report and all historical release benchmark suites.

### 1. Head-to-Head: TrajectDB `v1.4.0` vs ClickHouse `26.12.1.1499` (`10.34M` Spans / `345.98 GB` Raw JSON, 32 vCPUs)

*Measured on **TrajectDB `v1.4.0` vs ClickHouse `26.12.1.1499`** over identical `10,341,400` spans + `2,000,000` eval scores across 5 agent domains (LLM, Coding, Robotics/VLA, Voice, and 20 Monster Traces up to `250,000` spans) with 4-level tenant filtering (`16` Orgs → `48` Workspaces → `64` Customers → `100` Projects). Cold P50/P95 runs bypass SQL query caching (`query_cache_hits_delta = 0`). Across the 24-query Hot SSD `v1.4.0` parity cohort, TrajectDB is **`1.94×` per-query median** (`1.44×` P50 `22.5` vs `32.5 ms`, `2.16×` P95 excl. `A5`/`A6`); the `138.6×` Hot SSD (and `46.0×` / `207.2×` Cold GCS) 24-query tail Cold P95 figures include two rare `0.002%` full-text needle queries (`A5`/`A6`). For `Cat D` stress, **cached (`CoordQueryCache`)** QPS and **uncached** QPS are separated explicitly — uncached comparisons against ClickHouse are `170.4 QPS` (`4.8×` CH Hot) and `175.1 QPS` (`12.4×` CH Cold).*

| Engine & Storage Tier | Exact Parity | Cold P50 / P95 *(0-Cache)* | Warm P50 / P95 | Stored Size | Compression | 32-Worker Stress (`Cat D`) | Cat D P50 / Errors |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **TrajectDB `v1.4.0` Hot SSD (8-Shard, AVX2 + `io_uring`)** | **24/24** | **`22.5`** / **`86.5 ms`** *(`1.94×` median, `1.44×` P50; `138.6×` tail P95 incl. `A5`/`A6`)* | **`0.25`** / **`0.32 ms`** | **`32.15 GB`** *(-30.2%)* | **`10.76×`** | **`3,066.2 QPS`** cached (`CoordQueryCache`) / **`170.4 QPS`** uncached *(4.8× CH Hot)* | **`7.6 ms`** / `0.00%` |
| **ClickHouse `26.12.1.1499` Hot SSD** *(tuned ZSTD3)* | **24/24** | `32.5` / `11,991.2 ms` | `19.7` / `141.7 ms` | `46.04 GB` | `7.51×` | `35.6 QPS` *(uncached)* | `406.5 ms` / `0.00%` |
| **TrajectDB `v1.4.0` Cold GCS (Stateless, Empty Cache)** | **24/24** | **`173.6`** / **`616.0 ms`** *(46.0× tail P95 incl. `A5`/`A6`)* | **`0.24`** / **`0.30 ms`** | **`27.31 GB`** *(4.18× smaller)* | **`12.67×`** | **`3,031–3,110 QPS`** cached (`CoordQueryCache`) / **`175.1 QPS`** uncached *(12.4× CH Cold)* | **`7.3 ms`** / `0.00%` |
| **TrajectDB `v1.4.0` Cold GCS + 540 MiB NVMe Cache Ring** *(post-kill + `drop_caches`)* | **24/24** | **`20.1`** / **`136.7 ms`** *(207.2× tail P95 incl. `A5`/`A6`)* | **`0.24`** / **`0.33 ms`** | **`27.31 GB`** *(0 local `.tseg`)* | **`12.67×`** | **`3,161.8 QPS`** cached (`CoordQueryCache`) | **`7.1 ms`** / `0.00%` |
| **ClickHouse `26.12.1.1499` Cold GCS** *(tuned ZSTD3)* | **24/24** | `457.0` / `28,329.1 ms` | `243.6` / `783.2 ms` | `114.06 GB` | `3.03×` | `14.2 QPS` *(uncached)* | `1,314.2 ms` / `0.00%` |

### 2. `v1.12.0` / `v1.11.0` SQL Hot-Path, Compression, Distributed Spill, Streaming & Lakehouse Proofs (Live 32-vCPU AMD EPYC)

| Benchmark (`--locked --release`, Live 32 vCPUs) | Workload Scale | Measured Result | Real Gain vs Baseline |
| :--- | :--- | :--- | :--- |
| **`v1.12.0` TPC-H `SF 1.0` (8-Query Subset)** | `600k` lineitems, `150k` orders, `8`-query TPC-H subset (`6` multi-table joins incl. 6-way `Q05` + `Q01`/`Q06` scans) | **`Q01 = 9.62`**, **`Q03 = 11.28`**, **6-way `Q05 = 6.76`**, **`Q06 = 2.99`**, **`Q10 = 11.38`**, **`Q12 = 11.00`**, **`Q14 = 5.51`**, **`Q19 = 5.66 ms`** (Cold Mean **`8.03 ms`**, Warm **`0.52 ms`**) | **`1.29×–3.42×` faster cold on ALL `8/8` queries vs TrajectDB `v1.11.0` (`15.47 -> 8.03 ms`)** |
| **`v1.12.0` `.ctseg` SQL Hot-Path (`1M` Rows)** | `1M` TPC-H `lineitem`-like rows (`235.25 MiB` raw NDJSON) | Compact `ORDER BY (l_shipdate, l_orderkey)` **`12.59 MiB` (`18.68×`)**; Q01 **`10.27 ms`**, Q06 **`5.39 ms` cold / `2.23 ms` warm**; O(1) `MIN`/`MAX`/`COUNT(*)` **`4.0 µs`**, `COUNT(DISTINCT)` **`172.7 µs`**; Streaming Join Probe **`11.35 ms`** | **True `ORDER BY` sort-on-compact + L1-chunked vectorized agg + zero-copy probe** |
| **SIMD `BP128` & `Delta-BP128` (AVX2)** | `1M` 64-bit timestamps (`8.00 MB`) + 5% range agg | **`946.1 KB (8.26×)`** vs Delta+LZ4 `2.10 MB` & Zstd `3.07 MB`; decode **`7.00 GB/s`** (`FOR-BP128`) / `4.43 GB/s` (`Delta-BP128`); direct range agg **`139.7 µs`** | **`2.22×`–`3.25×` smaller · `19.67×` faster range agg** |
| **`ZDF3` Trained Dict & `SHRD01` JSON Shredding** | `32K` URLs (`7.07 MB`) & `50K` JSON attrs (`6.52 MB`) | **`ZDF3 = 648.6 KB (11.16×)`** vs Plain Zstd `1,289.1 KB` & LZ4 `1,854.8 KB`; **`SHRD01 = 254.2 KB (26.26×)`** vs JSONL+Zstd `716.9 KB`; attr filter **`62.4 µs`** vs `33.56 ms` JSON parse | **`49.7%` smaller than Zstd · `538.1×` faster attr filter** |
| **Parallel Morsel Direct-Dict `GROUP BY`** | `1M` rows (`2,000` groups, 16 tiles / `.ctseg`) | In-RAM parallel direct-dict **`7.59 ms`** vs string-hash `27.83 ms`; on-disk `.ctseg` filtered `GROUP BY` **`15.27 ms`** vs row scan `961.65 ms` | **`3.67×` vs string hash · `63.0×` vs row scan** |
| **`CatalogV3` `100k`-Segment (`10B`-Span) Catalog** | `100,000` segments (`10.0B` spans, `98` super-blocks) | Cold mount **`0.18 ms`** (`127.1 KiB` root RAM); 2-level lazy prune **`0.286 ms` cold / `2.6 µs` warm LRU** (`99,999/100,000` pruned, `0.51 MiB` total RAM) | **`99.9990%` pruned in `2.6 µs` warm** |
| **8-Shard CBO Broadcast+Bloom vs Grace Shuffle** | Real TCP/Arrow IPC: `200k × 250` + `80k × 60k` (`2 MiB` cap) | Broadcast+Bloom **`14.92 ms` / `0.71 MiB` net** vs Repartitioned `155.12 ms` / `26.17 MiB`; Large×Large Grace Shuffle **`248.25 ms` (`564k rows/s`, KMS spill)** | **`97.28%` network saved · `10.40×` faster** |
| **KMS-Encrypted NVMe Spill (`8 MiB` RAM Cap)** | `1M`-row / `250k`-group `GROUP BY` & `1M`-row sort | Spill `GROUP BY` **`2.19 s` (`456k rows/s`, `29.9 MiB` KMS NVMe)**; Top-K `LIMIT 100` **`33.62 ms` (`29.8M rows/s`, `0` spills)**; Full 1M sort **`0.91 s` (`1.10M rows/s`)** | **Flat OS RSS (`152.7 MiB`) · `0` OOM · `0` leaks** |
| **O(1) Incremental Rollup MV & Kafka v2 Wire** | `250k` spans (8 metrics: DDSketch+2×HLL++); `155 MiB` Kafka v2 | Rollup ingest **`1.66M spans/s`**; query **`644.5 µs`** vs `64.26 ms` raw scan; Kafka v2 HW-CRC32C **`3,254 MiB/s` enc / `2,059 MiB/s` dec** | **`99.7×` faster rollup query · `3.25 GiB/s` Kafka wire** |
| **Zero-ETL Hive Parquet & Iceberg v2 Federation** | `500k` rows × `20` cols (10-part Parquet & Iceberg v2 Pos+Eq deletes) | Parquet pruned+2-col **`1.26 ms`** (`0.052 MiB` read) vs `831.4 ms` full; Iceberg v2 pruned+2-col **`10.44 ms`** (`49/50` RGs pruned, `100%` delete accuracy) vs `825.5 ms` | **`661.8×` Parquet pruning · `79.0×` Iceberg v2 pruning** |

### 3. General SQL, Vector ANN, Post-Quantum, Physical AI & Billion-Span Scale Proofs

| Suite (Live 32-vCPU AMD EPYC `x86_64`) | Scale & Setup | Key Verified Result |
| :--- | :--- | :--- |
| **ClickBench `1M` (`v1.12.0`) vs DuckDB `2.0.1`** | `396.69 MB` raw NDJSON, `20`-query ClickBench subset (`Q00–Q19`, `100%` parity) | **Cold P50 `6.99 ms`** (vs `8.66 ms` DuckDB, **`1.24×` faster**, and `-20.1%` vs `v1.11.0`'s `8.75 ms`); **Warm P50 `0.44 ms`** (vs `5.25 ms` DuckDB, `11.9×` faster); **`24.15 MB` (`16.43×`)** vs `24.39 MB` DuckDB (with full `ORDER BY (CounterID, EventDate, UserID)` sort-on-compact active; `4.65 s` incl. 1M-row sort) |
| **TPC-H `SF 0.2` & `SF 1.0` (`v1.12.0`)** | `8`-query TPC-H subset (`6` multi-table joins incl. 6-way `Q05` + `Q01`/`Q06` scans, `100%` parity) | Beats DuckDB `2.0.1` cold on **`6/8` `SF 0.2` queries** (6-way `Q05` `5.55` vs `8.07 ms`); **`SF 1.0` (`600k` lineitems):** `Q01 = 9.62 ms`, `Q06 = 2.99 ms`, `Q10 = 11.38 ms`, **6-way `Q05 = 6.76 ms`**, Cold Mean **`8.03 ms`** (`1.93×` faster than TrajectDB `v1.11.0`), Warm **`0.43–0.57 ms`** |
| **1B-Span Cold GCS Live Scale Proof** | `1,000,000,000` spans (`4,000` `.tseg` segs, analytical profile) | Streamed at **`1.81M spans/s`** into **`58.81 GB` Cold GCS** (`58.8 B/span`, `~$1.18/mo`); stateless boot **`10.29 s`** (`0` local `.tseg`); single workspace **`6.70 ms`**, single project **`44.6 ms`**, **`1M`-span trace `90.8 ms`** |
| **`1M × 384d` Multi-Tenant ANN (`TIV2` RaBitQ++)** | `100` tenants, `1.555 MiB` index RAM (`942×` reduction, `0` leaks) | **`0.9995` ACORN Recall@10** at `6.06 ms` / `1,325 QPS` (`B=4+TV01`); **`11,829 QPS` (`0.60 ms`)** zero-rerank `B=4`; **`25,699 QPS` (`0.23 ms`)** zero-rerank `B=2` |
| **Post-Quantum FIPS 203/204 & PQ TLS 1.3** | Pure-Rust `ML-KEM-768` + `ML-DSA-65` + `X25519MLKEM768` | **`TAE3` Suite 6 `5.52 / 5.55 GB/s`** (32T); `ML-DSA-65` Verify **`121.1k ops/s`**; Offline `PROVE TRACE` **`296.8 µs`** (`0` secrets); Live TCP **PQ TLS 1.3 `0.613 ms` P50** (`+0.239 ms` vs classical) |
| **Physical AI: 8-Cam Video, 4D Spatial & RLVR** | 8-cam HW4 GOPs, `100k` 4D boxes, `PC01` LiDAR, `TDBDL1` | 8-cam zero-transcode `fMP4` **`4.10 ms` P50 (`782 MiB/s`)**; 4D Morton BBox+3D IoU **`27.1 µs` (`99.99%` pruned)**; `PC01` LiDAR **`10.25×` lossless**; `PerSumTree` **`9.06M samples/s`**; **`TDBDL1` decode `33.79 GB/s`** |
| **Merkle-DAG Algebra, CoW Branching & Alerts** | `50k` trajectories (`2M` turns), `1k`-seg branch, `1M` alert events | DAG algebra **`372×–801×`** (PII, BM25, causal failure forks); CoW `create_branch` **`22.1 µs` (`0 B` copied)**; inline streaming alerts **`1.34 µs` P50 (`8.85M events/s` 16T)** |
| **Real Datasets & 60s `SIGKILL` Chaos Proof** | Azure GHCP + SWE-smith + DROID (`718k` recs); 3-shard `kill -9` | **`43.3×`** GHCP `.tseg`, **`12.41×`** SWE-smith Merkle, **`0` lost acked spans (`118,740`)** across 4 `SIGKILL`s, **`0` corruptions**, Multi-Raft leader failover **`263 ms`** |

### 4. Measured Cloud Storage & Modeled Linear TCO (`1×` → `1B` Measured → `1 PB` Modeled)

*Transparent GCP `us-central1` on-demand pricing: SSD PD `$0.17/GB-mo`, GCS Standard `$0.02/GB-mo`. Multi-agent `200×` Cold GCS measured ratios: TrajectDB **`12.67×`** (`27.31 GB`) vs ClickHouse **`3.03×`** (`114.06 GB`) — **`4.18×` smaller** in cold object storage (and `-30.2%` on Hot SSD). Rows at `10 TB`, `100 TB`, and `1 PB` are **linear modeled TCO projections** extrapolating the `200×` measured compression ratios (`12.67×` TrajectDB Cold GCS vs `7.51×` ClickHouse Hot SSD / `3.03×` ClickHouse Cold GCS) with linear compute-node scaling assumptions.*

| Raw Logical Scale | Status | ClickHouse Hot SSD | ClickHouse Cold GCS | **TrajectDB Cold GCS** | Cold GCS Savings vs ClickHouse |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **`1×` (`51.7k` prod LLM spans • `10.22 GiB`)** | **Measured (TDB) / Est. (CH)** | `808.3 MiB` | `808.3 MiB` *(est.)* | **`467.8 MiB` (`21.84×`)** | **`-42.1%` disk** |
| **`20×` (`1.0M` spans • `173.7 GB`)** | **Measured (TDB) / Est. (CH)** | `~13.7 GB` *(est.)* | — | **`7.6 GB` core (`17.3 GB` w/ FST)** | **`22.9×` core (`10.0×` w/ FST)** |
| **`200×` (`10.34M` multi-agent • `346 GB`)** | **Measured** | `46.04 GB` | `114.06 GB` (`3.03×`) | **`27.31 GB` (`12.67×`, `0` local `.tseg`)** | **`4.18×` smaller** |
| **`1B Spans` (Analytical Cold Profile)** | **Measured** | — | — | **`58.81 GB` (`58.8 B/span`, `$1.18/mo`)** | **`1.81M spans/s` build** |
| **`10 TB` Raw** *(200× ratio)* | *Modeled Linear Projection* | `$226 / mo` | `$66 / mo` | **`$16 / mo`** *(Modeled w/ compute: `$641` vs `$7,645`)* | **`14.3×` vs SSD / `11.9×` TCO** |
| **`100 TB` Raw** *(200× ratio)* | *Modeled Linear Projection* | `$2,264 / mo` | `$660 / mo` | **`$158 / mo`** *(Modeled w/ compute: `$4,538` vs `$72,662`)* | **`14.3×` vs SSD / `16.0×` TCO** |
| **`1 PB` Raw** *(200× ratio)* | *Modeled Linear Projection* | `$22,636 / mo` | `$6,601 / mo` | **`$1,579 / mo`** *(Modeled w/ compute: `$42.9k` vs `$721.3k`)* | **`14.3×` vs SSD / `16.8×` TCO** |

<details>
<summary><b>Reproduce every benchmark locally (1 command per suite)</b></summary>

<!-- illustrative -->
```bash
cargo build --locked --release

# 0. Official TPC-H SF10, 64-Client Concurrent Mixed Soak & Multi-Shard Cluster Bench
cargo run --locked --release --example concurrent_soak_bench -- --clients 64 --duration-secs 20
cargo run --locked --release --example cluster_bench -- --shards 4 --traces 2000 --clients 16 --duration-secs 10

# 1. v1.12.0 & v1.11.0 SQL Hot-Path Moat, Distributed Shuffle+Spill, Streaming MV/Kafka & Lakehouse Federation
cargo run --locked --release --example bench_v112_sql_hotpath -- --rows 1000000
cargo run --locked --release --example bench_v111_moat_vs_clickhouse_duckdb
cargo run --locked --release --example bench_v111_dist_shuffle_spill
cargo run --locked --release --example bench_v111_streaming_mv_cdc
cargo run --locked --release --example bench_v111_external_lake_federation

# 2. General SQL (ClickBench 1M & TPC-H SF 1.0)
python3 benchmarks/clickbench/run_clickbench.py --trajectdb-bin ./target/release/trajectdb --rows 1000000
python3 benchmarks/tpch/run_tpch.py --trajectdb-bin ./target/release/trajectdb --sf 1.0

# 3. Post-Quantum FIPS 203/204 + PQ TLS 1.3, Flight SQL/Iceberg v2, 8-Cam GOP/4D Spatial, PER/GRPO & DLPack
cargo run --locked --release --example bench_v110_mldsa_pq_tls
cargo run --locked --release --example bench_v110_flight_iceberg
cargo run --locked --release --example bench_v110_video_spatial_4d
cargo run --locked --release --example bench_v110_per_grpo_stream
cargo run --locked --release --example bench_post_quantum
cargo run --locked --release --example bench_dlpack_feeder
cargo run --locked --release --example bench_robotics_lidar_audio

# 4. Vector ANN (1M×384d RaBitQ++), Learned PGM-Index (10M), Encryption Overhead, Merkle-DAG Algebra & Real Datasets
cargo run --locked --release --example bench_ann_1m -- --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 4
cargo run --locked --release --example bench_learned_index -- --keys 10000000 --queries 1000000 --epsilon 32
cargo run --locked --release --example bench_encryption_overhead -- --rows 1000000
cargo run --locked --release --example bench_dag_algebra -- --trajectories 50000 --turns 40 --trees 250 --replicas 8
cargo run --locked --release --example bench_compaction_dag
cargo run --locked --release --example bench_cow_branching
cargo run --locked --release --example bench_streaming_alerts
cargo run --locked --release --example bench_flight_recorder
cargo run --locked --release --no-default-features --features edge --example bench_edge_vs_sqlite
node sdk/wasm/test_wasm_e2e.mjs

# 5. Real-world public datasets, 60s 3-shard SIGKILL chaos & 7-gate sandbox
uv run --python 3.12 --with pyarrow python3 deploy/benchmarks/bench_real_world_datasets.py --binary target/release/trajectdb
python3 deploy/chaos/chaos_soak_runner.py --binary target/release/trajectdb --duration-secs 60 --shards 3 --kill-interval-secs 12
python3 deploy/sandbox/run_full_sandbox_validation.py --bin ./target/release/trajectdb
```

</details>

### Verified same-VM results (artifact-checked by CI)

All rows below ran on one `GCP n2d-standard-32` host (32 vCPU AMD EPYC 7B13, 125 GiB RAM, Local SSD) with the TrajectDB SQL result cache disabled or bypassed (for the cluster run, only the coordinator cache is shown unused). Only the Multi-Agent artifact records that hardware (`hardware_spec`). The ClickBench, TPC-H, soak and cluster artifacts have no hardware field and name `n2d-standard-32` only in their file names, so for those rows the CPU, RAM and SSD detail is not recorded in the artifact. Result-cache hit counts are recorded for TrajectDB only: `query_cache_hits: 0` in the ClickBench and TPC-H artifacts, `total_cache_hits_delta: 0` in the Multi-Agent artifact (read by a harness collector that at the time also reported `0` when `/metrics` could not be read; the harness now aborts instead), and `coord_query_cache_hits_delta: 0` in the cluster artifact, which counts coordinator cache hits only; the cluster artifact records neither the shard result-cache setting nor any shard hit count (see [methodology](docs/benchmarks/methodology.md#cluster)). The soak artifact records `query_cache: false` but no hit count. No artifact records a comparator hit count (ClickHouse `query_cache_hits_delta: null`; the harness never sets ClickHouse `use_query_cache`, and the ClickHouse server profile is not in this repository). The **ClickBench** artifact records `drop_os_caches: true` (Linux OS page caches dropped before cold trials); the **TPC-H** artifact does not record whether OS caches were dropped; the **Multi-Agent 1M Hot SSD** run executed hot targets immediately after ingest with **no OS page-cache drop** (`caches_dropped: []` on both engines), so its first column is a **1st run (warm OS cache)** rather than a cache-dropped cold trial. See [benchmark results](docs/benchmarks/results-summary.md) and [methodology](docs/benchmarks/methodology.md) for full details and reproduction commands.

| Workload and artifact | Comparator | Cache drop | Result check | TrajectDB (latency · storage · load) | Comparator (latency · storage · load) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (same VM) | Yes (OS caches dropped) | **43 / 43 PASS** vs DuckDB: `34` exact; `8` tie-break and `1` unordered-`LIMIT` matches where the SQL leaves row order open | 55,285.713 ms / 6,063.107 ms cold/hot sum · 10,772,371,913 bytes · load not captured (`null`) | 84,404.384 ms / 11,576.59 ms cold/hot sum · 19,433,271,296 bytes · 79.759 s load |
| [TPC-H SF10 (22Q)](benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 (same VM) | Not recorded in artifact | **22 / 22 PASS** vs DuckDB (`max_rel_err <= 3.4e-15`) | 19,003.719 ms / 1,121.663 ms cold/hot sum · 2,158,235,238 bytes · load not captured (`null`) | 26,901.61 ms / 1,772.796 ms cold/hot sum · 2,810,195,968 bytes · 19.241 s load |
| [Multi-Agent 1M Hot SSD (24Q)](benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse (same VM; version not recorded in artifact) | **No** (`caches_dropped: []`, warm OS cache) | **24 / 24 PASS** for both engines vs precomputed ground truth, tolerance-checked: counts exact, float aggregates within `1e-3` relative, P50/P95/P99 and `uniq` within `3%` (each with a small absolute floor) | 7.14 ms 1st-run / 2.88 ms warm P50 · 3.315 GB (`0.83x`) · 153.648 s load (offline `bulk-convert`) | 12.96 ms 1st-run / 13.44 ms warm P50 · 0.117 GB (`23.65x`) · 12.212 s load (`spans_hot`) |
| [64-Client Soak](benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | None (standalone operational runs) | N/A | `0` errors, exact | 643.4 QPS soak / 3,532.3 QPS cluster | None (soak: `query_cache: false`, no hit count recorded; cluster: `coord_query_cache_hits_delta: 0`, coordinator only; shard hits not recorded) |

**Trade-offs and measurement notes:** On the synthetic `--compact-payloads` Multi-Agent 1M Hot SSD run, ClickHouse stored less on disk (`0.117 GB` / `23.65x` vs TrajectDB `3.315 GB` / `0.83x` over `2.76 GB` raw, per the [Multi-Agent artifact](benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json)) and recorded a shorter load time (`12.212 s` vs `153.648 s`), but the two figures time different work: ClickHouse's is the `spans_hot` INSERT plus `OPTIMIZE TABLE ... FINAL` only (the `scores_hot` load is not timed), while TrajectDB's is the offline `bulk-convert` elapsed time, which also converts scores when they are supplied, so no like-for-like ratio is claimed, and TrajectDB peak RSS was not captured (`0.0 MiB` in artifact vs ClickHouse `4,786.11 MiB`). TrajectDB `load_secs` was `null` (not captured during `--skip-load` query sweeps) in both `n2d-standard-32` ClickBench and TPC-H JSONs; on the earlier measured `c4a-standard-16` TPC-H SF10 run ([SCORECARD_SF10_GCP.md](benchmarks/tpch/SCORECARD_SF10_GCP.md)), DuckDB loaded SF10 faster (`13.71 s` / `4.08 GiB` load RSS vs TrajectDB `20.67 s` / `9.96 GiB` load RSS).

---

## 60-Second Quickstart

### 1. Start TrajectDB (Single Binary, Stateless S3/GCS, Docker, or Edge)

<!-- illustrative -->
```bash
# Option A — Single Binary (Rust 1.88+; default 'full' build uses 12 audited crates incl. ring & zstd-sys; CI-verified 0 known RustSec advisories)
cargo build --locked --release
./target/release/trajectdb serve \
  --data ./trajectdb_data \
  --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 \
  --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 \
  --wal-fsync-every 1 \
  --run-crypto-post

# Option B — Stateless Read-Only Compute Replica (auto-scales independently from writers, live CatalogV3 + .ctseg tailer!)
./target/release/trajectdb reader \
  --object-store s3://<your-bucket>/trajectdb \
  --object-store-prefixes cluster-v3/shard-0,cluster-v3/shard-1 \
  --nvme-cache-dir /var/cache/trajectdb --nvme-cache-gb 16 \
  --manifest-poll-ms 1000 \
  --bind 127.0.0.1:4319

# Option C — Docker (multi-arch amd64/arm64: OTLP/Flight :4317, HTTP/MCP :4318, PGwire :5432, ClickHouse TCP :9000)
docker run --rm -p 4317:4317 -p 4318:4318 -p 5432:5432 -p 9000:9000 -p 8081:8081 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:v1.12.0 serve \
  --data /data --bind 0.0.0.0:4318 --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --health-bind 0.0.0.0:8081 --allow-insecure-bind
# Option D — One-Command Install (TrajectDB + Standalone pgAdmin-Style TrajectDB Studio, zero npm/root!)
./scripts/install.sh --with-studio
# Or Homebrew: brew install --HEAD ./Formula/trajectdb.rb
# Or launch Studio directly: ./studio/install.sh --launch
```

### 2. Query via ClickHouse TCP, Zero-ETL Lakehouse SQL, Python, or TypeScript

<!-- illustrative -->
```sql
-- SQL-Native CBO Hybrid Search (Reciprocal Rank Fusion over tenant-scoped BM25 + TIV2 RaBitQ++ Vector)
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, ...]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- Live Zero-ETL JOIN between hot TrajectDB spans and cold external Parquet / Apache Iceberg v2
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- O(1) Incremental Streaming Rollup View (DDSketch P50/P95/P99 + HLL++ distinct traces)
CREATE ROLLUP VIEW hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');

-- Fail-closed EU Geo-Residency & Offline Post-Quantum Cryptographic Compliance Proof
SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
VERIFY COMPLIANCE;
```

<!-- illustrative -->
```python
# Drop-in ClickHouse Native TCP (:9000, pure-Rust CityHash128 + LZ4 + TLS 1.3)
from clickhouse_driver import Client
ch = Client("127.0.0.1", port=9000, compression="lz4")
print(ch.execute("SELECT model, count(), uniqExact(trace_id) FROM spans FINAL GROUP BY model"))

# Or Zero-Server Embedded Mode ("SQLite for AI Agents" — portable .tdb or ":memory:")
import trajectdb
with trajectdb.open("./agent_runs.tdb") as db:
    db.ingest_spans([{"trace_id": "0"*31 + "1", "name": "plan_patch", "kind": "LLM", "model": "claude-sonnet-4", "cost_usd": 0.012}])
    print(db.query("SELECT model, COUNT(*) AS n, SUMKAHAN(cost_usd) AS cost FROM spans GROUP BY model"))
```

<!-- illustrative -->
```typescript
// Zero-dependency TypeScript / Node.js 18+ SDK (@future-agi/trajectdb)
import { TrajectClient, newTraceId } from "@future-agi/trajectdb";

const client = new TrajectClient({ baseUrl: "http://127.0.0.1:4318" });
await client.ingestSpan({
  trace_id: newTraceId(),
  name: "repair_diff",
  kind: "LLM",
  model: "claude-sonnet-4",
  attributes: { env: "prod", "customer.tier": "enterprise" },
});
const res = await client.query("SELECT model, COUNT(*) AS calls FROM spans GROUP BY model");
```

<!-- illustrative -->
```bash
# Built-in Operations CLI (Migrations, Doctor, Atomic BLAKE3 Backups & Offline PQ Compliance Verification)
trajectdb migrate up        --dir ./migrations --url http://127.0.0.1:4318
trajectdb doctor            --url http://127.0.0.1:4318
trajectdb backup            --url http://127.0.0.1:4318 --out ./backups/snap-01
trajectdb verify-backup     --backup ./backups/snap-01
trajectdb verify-compliance --bundle ./compliance_bundle.json --public-key ./attestation_pk.json
```

### Verified quickstart (run by CI)

The default build enables 12 direct dependencies and scans the root
[Cargo.lock](Cargo.lock) (`ring` and `zstd-sys` are transitive; [`deny.toml`](deny.toml)
ignores `RUSTSEC-2026-0543` for `chrono`, and unshipped dev tooling under `fuzz/` is excluded).
The Linux release links glibc. See [Cargo.toml](Cargo.toml). From the repository root,
build once and add the binary directory to this shell.

<!-- illustrative -->
```bash
cargo build --locked --release --bin trajectdb
export PATH="$PWD/target/release:$PATH"
```

Use a fresh directory for the demo. Run the next three blocks in the same Bash session. **With no authentication configured, anyone
who can reach these listeners has administrator access.** Only use this on a
trusted, isolated machine. See [enable authentication](docs/getting-started/quickstart.md#enable-authentication).

<!-- test -->
```bash
work="$(mktemp -d)"
trajectdb serve --data "$work/data" --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 --wal-fsync-every 1 >"$work/server.log" 2>&1 &
pid=$!
curl --retry 20 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:4318/readyz
kill -0 "$pid"
trajectdb query --url http://127.0.0.1:4318 "SELECT count(*) AS spans FROM spans"
```

Try a rollup and a residency policy against the fresh local server. An empty rollup result is expected before ingest. The policy applies to the example tenant and is removed after inspection.

<!-- test -->
```bash
trajectdb query --url http://127.0.0.1:4318 \
  "CREATE ROLLUP VIEW hourly_model_stats BUCKET 1h GROUP BY model METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id)"
trajectdb query --url http://127.0.0.1:4318 "SELECT * FROM rollup('hourly_model_stats')"
trajectdb query --url http://127.0.0.1:4318 \
  "SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT"
trajectdb query --url http://127.0.0.1:4318 "SHOW GEO RESIDENCY POLICIES"
trajectdb query --url http://127.0.0.1:4318 "DROP GEO RESIDENCY POLICY 'eu_enterprise'"
```

Check a signed compliance report and an offline backup. For a deployed server, confirm the attestation key with the operator over a separate trusted channel before pinning it, and use TLS plus admin authentication. Online `backup --url` requires authentication (`--api-keys-file` or `TRAJECTDB_API_KEYS`), so stop the unauthenticated demo node first to take and verify an offline backup with `--data-dir`.

<!-- test -->
```bash
curl -fsS http://127.0.0.1:4318/api/v1/security/attestation-key -o "$work/attestation_pk.json"
trajectdb verify-compliance --url http://127.0.0.1:4318 --public-key "$work/attestation_pk.json" > "$work/verification.txt"
grep "^Signature Verified:" "$work/verification.txt"
kill "$pid"
wait "$pid" || true
unset pid
trajectdb backup --data-dir "$work/data" --out "$work/backup"
trajectdb verify-backup --backup "$work/backup"
```

---

## TrajectDB Edge & Native SDKs

Compile the zero-dependency pure-Rust `--no-default-features --features edge` engine for browsers, mobile devices, Raspberry Pi, and autonomous vehicles:

| Target / SDK | Path / Artifact | Highlights |
| :--- | :--- | :--- |
| **Browser & Node WASM** | `sdk/wasm/trajectdb.wasm` (`214.7 KiB` gzip / `581.6 KiB` raw) | Zero-backend [Interactive WASM Playground](https://future-agi.github.io/trajectdb/playground/), OPFS/IndexedDB persistence, `12/12` E2E gates |
| **Native Edge CLI & C-ABI** | `trajectdb-edge`, `sdk/c/trajectdb_edge.h` | Crash-safe `.tedge.wal` micro-WAL, `7.0×` smaller than SQLite WAL, BLAKE3 Prolly-Tree `O(d log N)` sync, XChaCha20-Poly1305 |
| **Apple Swift 6** | `sdk/swift/TrajectEdge.swift` | iOS 15+ / macOS 13+ / visionOS 1+ SwiftPM package (`swift-tools-version: 6.0`), full Prolly + 4-bit RaBitQ + Flight Recorder |
| **Android Kotlin (Zero-Dep JNI)** | `sdk/android/` (`arm64-v8a`, `x86_64`) | 24 zero-dependency ART/JVM JNI exports (no JNA), `minSdk = 24`, panic-safe + RAII key zeroization |
| **C++20 RAII & ROS 2 `rclcpp`** | `sdk/cpp/trajectdb_edge.hpp`, `sdk/ros2/` | Header-only C++20 RAII wrapper + drop-in ROS 2 `rclcpp` encrypted shadow-mode flight-data recorder (`7.04M frames/s`) |
| **Server & RLVR SDKs** | `sdk/python/`, `sdk/typescript/`, `sdk/go/` | Zero-dep Python/TS/Go clients + `TrajectDbRlvrIterableDataset` (PyTorch), `TrajectDbGrainSource` (JAX Grain), `TrajectDbRayDatasource` (Ray Data) |

---

## Installation

TrajectDB is open source under Apache-2.0 at [github.com/future-agi/trajectdb](https://github.com/future-agi/trajectdb). Build from a checkout, or use the artifacts each tagged [GitHub release](https://github.com/future-agi/trajectdb/releases) attaches.

| Artifact | Where | Quick Install Command |
| :--- | :--- | :--- |
| **Server & Edge binaries** (Linux amd64/arm64, macOS arm64) | Source checkout or GitHub release archives (`SHA256SUMS.txt`) | `cargo build --locked --release` |
| **Multi-Arch Container** (`amd64` + `arm64`) | Pushed by the release workflow | `docker pull ghcr.io/future-agi/trajectdb:<tag>` |
| **Python SDK** (`trajectdb`, 0 deps) | Source checkout (`sdk/python`) | `pip install ./sdk/python` |
| **TypeScript SDK** (`@future-agi/trajectdb`, 0 deps) | Source checkout (`sdk/typescript`) | `npm install ./sdk/typescript` |
| **Go SDK** (`sdk/go`) | Go module in this repository | `go get github.com/future-agi/trajectdb/sdk/go@<ref>` |

See **[release artifacts and SDKs](docs/getting-started/access.md)** for platform requirements and the exact commands.

---

## Universal Bit-Exact Lossless Compression Engine

Every frame enforces zip-bomb bounds, hardware **CRC32C**, and exact IEEE-754 bit preservation (`VERIFY INTEGRITY` validated across cold restarts):

| Modality / Domain | Pure-Rust Bit-Exact Codecs | Format / Wire Tag | Verified Live Result |
| :--- | :--- | :---: | :--- |
| **Timestamps & Integers** | `BP128` • `Delta-BP128` (AVX2/NEON) • FastLanes `BW=1..64` • Direct RLE | `BP12` / `U64R` | **`8.26×`** on 1M timestamps (`2.22×` smaller than Delta+LZ4, `7.00 GB/s` decode) |
| **Telemetry, Logs & JSON** | `SHRD01` Auto JSON Shredding • `ZDF3` Trained Zstd Dict • `LZ4-HC` • `LzRans` • `BWT+MTF+RLE+rANS` | `SHRD01` / `ZDF3` / `TC01` | **`26.26×`** shredded JSON attrs (`538×` faster filter); **`43.3×`** Azure GHCP `.tseg` |
| **High-Cardinality Strings** | `FDBP` Freq-Sorted Dict+`BP128` • `FSST` (VLDB '20 + `FsstPatternDfa`) • Umbra 4B Prefix | `FDBP` / `FS01` | **`11.16×`** URLs (`49.7%` smaller than plain Zstd); direct dict-ID `GROUP BY` |
| **Floats, Costs & Kinematics** | `ALP` (SIGMOD '24, direct compressed agg) • `Chimp128` (VLDB '22) • Gorilla XOR | `ALP1` / `F64C` | Exact currency & 7-DoF joints; **`2.8×`** vs Arrow / **`9.2×`** vs JSON on DROID |
| **Embeddings & 3D LiDAR** | `Byte-Stream Split` • `Bit-Shuffle` (`TV01`) • `PC01` 3D LiDAR • `TA01` FLAC-class Audio | `TV01` / `PC01` / `TA01` | **`10.25×`** lossless 3D LiDAR (`252 MB/s`); **`2.88×`** stereo audio; 100% bit-exact `f32` |
| **Images, Video & Blobs** | `YCoCg-R` (`TI01`) • Temporal Frame-Delta (`FD01`/`TD01`) • `FastCDC` (`FM01`) • Zero-Transcode GOP `fMP4` | `TI01` / `FD01` / `FM01` | Sequential UI deltas **`484×–989×`**; FastCDC **`92.9%`** shift-invariant dedup |

---

## Documentation Portal

Browse the complete **48-page Reference Manual (`v1.12.0`)** at **[https://future-agi.github.io/trajectdb/](https://future-agi.github.io/trajectdb/)** or directly in `docs/`:

| Section | Guides & Reference Manuals | What It Covers |
| :--- | :--- | :--- |
| **Overview & Playground** | [Docs Home](docs/README.md) • [Interactive WASM Playground](docs/playground.md) | Architecture diagram, learning paths & live zero-backend in-browser engine |
| **Getting Started** | [Installation](docs/getting-started/installation.md) • [5-Minute Quickstart](docs/getting-started/quickstart.md) • [Core Concepts](docs/getting-started/concepts.md) • [SDKs & Ingestion](docs/getting-started/sdks-and-ingestion.md) | Binary/Docker/Helm/Stateless S3 setup, Python/TS/Go/`clickhouse-driver`, OTLP, Flight SQL & PGwire |
| **Data Model & SQL** | [Data Types](docs/reference/data-types.md) • [Table Engines](docs/reference/table-engines.md) • [`system.*` Tables](docs/reference/system-tables.md) • [SQL Index](docs/guides/sql-reference.md) • [DDL](docs/sql/statements-ddl.md) • [ATQL & AI Queries](docs/sql/atql-and-ai-queries.md) | 28+ ClickHouse types, 6 MergeTree engines, 15 `system.*` tables *(note: `system.mutations`, `replicas`, and `clusters` are single-node compatibility views)*, 134+ functions, External Lakehouse, Rollup Views, Geo-Residency & `VERIFY COMPLIANCE` |
| **Interfaces & CLI** | [CLI (`trajectdb`)](docs/interfaces/cli-reference.md) • [HTTP, REST & MCP](docs/interfaces/http-rest-api.md) • [ClickHouse TCP `:9000`](docs/interfaces/clickhouse-native-tcp.md) • [PGwire, Flight SQL & OTLP](docs/interfaces/pgwire-and-flight-sql.md) | Every CLI subcommand, REST/MCP route, ClickHouse wire protocol & BI connectors |
| **Operations & Security** | [Private Publishing](docs/operations/private-publishing.md) • [Migrations](docs/operations/schema-migrations.md) • [Maintenance & Shard Split](docs/operations/maintenance-and-compaction.md) • [Backup & PITR](docs/operations/backup-restore-pitr.md) • [Enterprise Security & PQ Crypto](docs/operations/enterprise-security.md) | GHCR/PyPI/NPM workflows, `trajectdb migrate`, online compaction & shard splitting, atomic BLAKE3 backups, PQ crypto POST, KMS/HSM/TEE & SIEM |
| **Architecture & Benchmarks** | [Engine Internals](docs/architecture/engine-internals.md) • [Lossless Compression](docs/architecture/lossless-compression.md) • [200× Scale vs ClickHouse](docs/benchmarks/multi-agent-scale-vs-clickhouse.md) • [Real-World Datasets](docs/benchmarks/real-world-benchmarks.md) | `.tseg`/`.ctseg`/`BP128`/`ZDF3`/`SHRD01`/`CatalogV3`/Multi-Raft internals, all lossless codecs & full benchmark reports |

---

## Contributing & Verification Gates

**Automated CI Gates** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml), run on every push/PR to `main`):

- **Supply-Chain Security:** `cargo audit` & `cargo deny --all-features check advisories licenses bans sources` (`0` known RustSec advisories, locked `Cargo.lock`).
- **Default `full` Clippy, Tests & Release Build:** `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --all-targets` (unit, DST, red-team regression, live `psql` TLS & Python `clickhouse-driver` TCP E2E), and `cargo build --locked --release`.
- **Server SDK E2E & Chaos:** Live Python, TypeScript, and Go SDK E2E suites plus `./deploy/benchmarks/soak_and_chaos.sh`.
- **Container & Kubernetes Validation:** `helm lint deploy/helm/trajectdb --strict`, `helm template`, Docker image build validation, and Kubernetes YAML validation.

**Local & Release Verification** *(run locally / during release cuts outside default PR CI)*:

- **Edge & WASM Builds:** `--no-default-features --features edge`, `wasm32-unknown-unknown`, and Node+WASM E2E (`sdk/wasm/test_wasm_e2e.mjs`).
- **Native Edge SDKs:** Apple Swift 6, Android Kotlin+JNI, and C++20 RAII wrappers.
- **Structured Fuzzing:** 10 `cargo-fuzz` targets under `fuzz/fuzz_targets/` (`fuzz_clickhouse_tcp`, `fuzz_json_and_proto`, `fuzz_kmip_ttlv`, `fuzz_otlp_ingest`, `fuzz_pgwire`, `fuzz_pq_proofs_wire`, `fuzz_sql_parser`, `fuzz_tee_attestation`, `fuzz_tseg_ctseg`, `fuzz_video_gop`) plus in-tree deterministic fuzz tests.

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).
