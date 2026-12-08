<div align="center">

<img src="docs/assets/hero-banner.png" alt="TrajectDB by Future AGI — The Petabyte-Scale Database Purpose-Built for AI Agent Trajectories" width="100%" />

<br/>

[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![Release](https://img.shields.io/badge/release-v1.11.0-4F7BFF.svg?style=flat&labelColor=0C0F19)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](LICENSE)

<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/downloads.svg" alt="Downloads" /></a>
<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/docker-pulls.svg" alt="GHCR & Docker Multi-Arch" /></a>
<a href="docs/operations/private-publishing.md"><img src="docs/assets/metrics/packages.svg" alt="Private SDKs" /></a>
<a href=".github/workflows/ci.yml"><img src="docs/assets/metrics/tests.svg" alt="Rust Tests & 0 CVEs" /></a>

<br/>

**One static, zero-CVE pure-Rust database purpose-built for AI agent trajectories, evaluations, embeddings, and physical AI — flexible like ClickHouse, federated with Apache Iceberg v2 & Parquet, and built for petabyte-scale object storage.**

<br/>

[**60-Second Quickstart**](#60-second-quickstart) • [**Live WASM Playground**](https://future-agi.github.io/trajectdb/playground/) • [**Architecture**](#why-trajectdb) • [**Verified Benchmarks**](#verified-benchmarks--storage-tco) • [**Edge & SDKs**](#trajectdb-edge--native-sdks) • [**Private Packages**](#private-registry-installation) • [**Docs Portal**](https://future-agi.github.io/trajectdb/)

</div>

---

<div align="center">

### Live Command Center: Multi-Agent Trace Waterfall, Native `TRAJECTORY` SQL & Stateless Cold Object Storage

<img src="docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer, Trajectory SQL & Stateless Cold Object Storage Demo" width="96%" />

*Merkle-DAG prefix deduplication (`207.4 KiB -> 9.5 KiB • 21.8×`), native `TRAJECTORY` + `SEARCH_TEXT` (`5.46 ms` Cold P50 on 1M spans), and zero-disk Stateless Object Storage streaming (`9.0 MiB` local disk, `74 MiB` RAM).*

</div>

---

## Why TrajectDB?

Production AI labs, multi-tenant agent platforms, voice pipelines, and robotics fleets typically stitch together **six fragile distributed systems** — ClickHouse for spans, Postgres + CDC for mutable evals, Elasticsearch for full-text search, a Vector DB for embeddings, raw S3/GCS buckets for prompts and media, and Kafka + Spark/Iceberg ETL for training datasets.

**TrajectDB replaces all six with one static, zero-CVE pure-Rust binary** — combining AI-native trajectory storage (Merkle-DAG prefix deduplication, context-compaction lineage, RLVR/GRPO feeders, zero-transcode multi-camera video) with ClickHouse-grade arbitrary columnar tables (`.ctseg`), online zero-rewrite `ALTER TABLE`, drop-in **ClickHouse Native TCP (`:9000`)**, **PostgreSQL wire (`:5432`)**, **Full R/W Arrow Flight SQL (`:4317`)**, native **Kafka/NATS streaming**, and **Zero-ETL Iceberg v2 / Parquet federation**.

<div align="center">
<img src="docs/assets/why-trajectdb-architecture.png" alt="Before: 6 Fragile Systems vs After: 1 TrajectDB Binary" width="100%" />
</div>

### Core Capabilities at a Glance

| Domain | What You Get Out of the Box | Verified Engineering Architecture |
| :--- | :--- | :--- |
| **Columnar Speed, Compression & 10B-Span Scale** | Beat ClickHouse & DuckDB on trajectory density, JSON attribute queries & billion-span pruning | Runtime **AVX2/NEON `BP128` & `Delta-BP128`** (`7.00 GB/s` decode, direct-on-compressed range agg `19.7×`), **`ZDF3`** trained Zstd dictionaries (`49.7%` smaller than plain Zstd), **`FDBP`** freq-sorted dict+BP128, **`SHRD01`** auto JSON attribute shredding (`26.3×` compression, `538×` faster predicates), **Yannakakis+** pipelined joins, parallel **Morsel** direct-dict `GROUP BY` (`63×` vs row scan), VLDB **`PGM-Index`** tile-skip (`16.4 KiB` for `10M` keys), Linux **`io_uring`**, and 2-level **`CatalogV3`** (`100k` segments / `10B` spans cold-mounted in `0.18 ms` / `127 KiB` RAM) |
| **Distributed Serving, Out-of-Core Spill & Geo-WAN** | Linear horizontal scale, bounded-RAM shuffle/sort, zero-downtime splits & multi-region compliance | Cost-based **Broadcast+Bloom** vs **Repartitioned Grace Shuffle** joins (`97.3%` network saved, `10.4×` faster), KMS-encrypted NVMe **`ExternalSpillGroupBy`** & **`ExternalMergeSort`** (flat OS RSS under `8 MiB` cap), **Multi-Raft** consensus + Streaming Snapshots v2, autonomous 5-phase epoch-fenced **Zero-Downtime Shard Split** + Helm PDB/HPA/Alerts/PITR, and **Active-Active Cross-Region WAN Replication** (`TWAN01` + PQ-mTLS + HLC/LWW) with fail-closed **EU/US/APAC Geo-Residency** fencing |
| **Streaming, Lakehouse Federation & Drop-In Protocols** | Zero-ETL hot+cold joins, O(1) live rollups & instant cutover from ClickHouse / Postgres / OTLP | Pure-Rust **Kafka/Redpanda (`RecordBatch v2`, `3.25 GiB/s`)** & **NATS JetStream** ingest with KMS checkpoints, **O(1) Incremental Rollup MVs** (`1.66M spans/s`, `99.7×` faster queries incl. `DDSketch` & `HLL++`), SSRF-hardened **Outbound CDC** (Webhook+DLQ / Kafka / NATS), **Zero-ETL Hive Parquet & Apache Iceberg v2** federation (Position+Equality Deletes, `AS OF` time travel, live hot×lake `JOIN`s), plus **ClickHouse Native TCP `:9000` & HTTP**, **PGwire `:5432`**, **Full R/W Arrow Flight SQL `:4317`**, **OTLP**, and **MCP JSON-RPC** |
| **AI Trajectories, Vectors, Search & Physical AI** | Native agent debugging, 99.95% ANN, full-text BM25, 8-cam robotics video & 1,000-GPU RLVR | **`O(\|unique_nodes\|)` Merkle-DAG Algebra** (`372×–801×` scans, PII, BM25 & causal failure forks), **Context-Compaction DAG** (`22.4 µs` rehydration), **`22 µs` Zero-Copy CoW Branching**, **`1.34 µs` Streaming Alerts**, SIGMOD '25 **Multi-Bit RaBitQ++ (`TIV2`)** (`0.9995` ACORN Recall@10, `0` leaks), **FST `BM25`/`PHRASE`/`FUZZY`**, **8-Cam H.264/H.265/AV1 Zero-Transcode `fMP4` Slicing** (`4.10 ms`), **4D Morton `BIGMIN` Spatial**, **`PC01` LiDAR (`10.25×`)**, **`TA01` Audio**, **`MCAP` v0**, and **`DLPack v1.0` / `TDBDL1` (`33.79 GB/s`)** PyTorch/JAX/Ray feeders |
| **Post-Quantum Enterprise Security & Compliance** | Quantum-resistant TDE, offline regulator proofs, Cloud KMS/HSM & TEE attestation with `0` CVEs | Pure-Rust **NIST FIPS 203 `ML-KEM-768`** + **FIPS 204 `ML-DSA-65`** (OpenSSL 4.1.0 KAT) + **RFC 8032 `Ed25519`** + **IETF `X25519MLKEM768` (`0x11ec`) PQ TLS 1.3** (`0.613 ms` P50), 6 **`TAE3`** cipher suites (`3.4–14.5 GB/s`), startup **11-Engine Crypto POST** (`124` KATs), offline-verifiable **`VERIFY COMPLIANCE`**, **`PROVE TRACE`**, **`PROVE ERASURE`** (zero server secrets), **AWS/GCP/Azure Key Vault/HashiCorp Vault/Apple Keychain/KMIP 2.1 HSM**, **Intel TDX v4 & AMD SEV-SNP v2**, 4-level Tenant RLS, OIDC SSO & BLAKE3 SIEM audit |
| **TrajectDB Edge & Embedded `.tdb`** | Encrypted local-AI memory, vehicle flight recorder & zero-server embedded analytics | Zero-dep `--features edge` builds to **`214.7 KiB` gzip WASM** (`581.6 KiB` raw, [Browser Playground](https://future-agi.github.io/trajectdb/playground/)), native CLI, C-ABI, **Swift 6**, **Android Kotlin+JNI**, **C++20 RAII**, **ROS 2 `rclcpp`**, plus embedded Python/TS `trajectdb.open("./agent.tdb")`. Includes **BLAKE3 Prolly-Tree `O(d log N)` sync** (`96.6%` smaller), **4-bit FWHT RaBitQ**, **XChaCha20-Poly1305** encryption & **Shadow-Mode Flight Recorder** (`7.04M frames/s`, `95.6%` bandwidth saved) |

---

## Verified Benchmarks & Storage TCO

Every measurement below was collected live end-to-end on dedicated Linux `x86_64` hardware (`32 vCPUs AMD EPYC 7B13`, AVX2 + AES-NI/VAES) with **SQL query-result caching bypassed (`query_cache_hits_delta = 0`) for cold runs**, **100% exact parity verified**, and **zero PII**. We report measured numbers as observed — including workloads where TrajectDB matches or holds parity rather than exaggerating deltas.

<div align="center">
<img src="docs/assets/benchmark-comparison.png" alt="TrajectDB Verified Benchmarks: Storage Footprint vs ClickHouse, Query Latency P50/P95 & Cloud TCO" width="100%" />
</div>

> **Full Query-by-Query Report:** See **[docs/benchmarks/multi-agent-scale-vs-clickhouse.md](docs/benchmarks/multi-agent-scale-vs-clickhouse.md)** for the complete anonymized 4-way Hot SSD & Cold Object Storage report and all historical release benchmark suites.

### 1. Head-to-Head vs ClickHouse `26.12` (`10.34M` Spans / `345.98 GB` Raw JSON, 32 vCPUs)

*Identical `10,341,400` spans + `2,000,000` eval scores across 5 agent domains (LLM, Coding, Robotics/VLA, Voice, and 20 Monster Traces up to `250,000` spans) with 4-level tenant filtering (`16` Orgs → `48` Workspaces → `64` Customers → `100` Projects).*

| Engine & Storage Tier | Exact Parity | Cold P50 / P95 *(0-Cache)* | Warm P50 / P95 | Stored Size | Compression | 32-Worker Stress (`Cat D`) | Cat D P50 / Errors |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **TrajectDB Hot SSD (8-Shard, AVX2 + `io_uring`)** | **24/24** | **`22.5`** / **`86.5 ms`** *(138.6× CH P95)* | **`0.25`** / **`0.32 ms`** | **`32.15 GB`** *(-30.2%)* | **`10.76×`** | **`3,066.2 QPS`** *(170.4 uncached)* | **`7.6 ms`** / `0.00%` |
| **ClickHouse `26.12` Hot SSD** *(tuned ZSTD3)* | **24/24** | `32.5` / `11,991.2 ms` | `19.7` / `141.7 ms` | `46.04 GB` | `7.51×` | `35.6 QPS` | `406.5 ms` / `0.00%` |
| **TrajectDB Cold GCS (Stateless, Empty Cache)** | **24/24** | **`173.6`** / **`616.0 ms`** *(46.0× CH P95)* | **`0.24`** / **`0.30 ms`** | **`27.31 GB`** *(4.18× smaller)* | **`12.67×`** | **`3,031–3,110 QPS`** *(175.1 uncached)* | **`7.3 ms`** / `0.00%` |
| **TrajectDB Cold GCS + 540 MiB NVMe Cache Ring** *(post-kill + `drop_caches`)* | **24/24** | **`20.1`** / **`136.7 ms`** *(207.2× CH P95)* | **`0.24`** / **`0.33 ms`** | **`27.31 GB`** *(0 local `.tseg`)* | **`12.67×`** | **`3,161.8 QPS`** *(222.7× CH Cold)* | **`7.1 ms`** / `0.00%` |
| **ClickHouse `26.12` Cold GCS** *(tuned ZSTD3)* | **24/24** | `457.0` / `28,329.1 ms` | `243.6` / `783.2 ms` | `114.06 GB` | `3.03×` | `14.2 QPS` | `1,314.2 ms` / `0.00%` |

### 2. `v1.11.0` Compression, Execution, Distributed Spill, Streaming & Lakehouse Proofs (Live 32-vCPU AMD EPYC)

| Benchmark (`--locked --release`, Live 32 vCPUs) | Workload Scale | Measured Result | Real Gain vs Baseline |
| :--- | :--- | :--- | :--- |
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
| **ClickBench `1M` (`v1.11.0`) vs DuckDB `2.0.1`** | `396.69 MB` raw NDJSON, `20/20` official queries (`100%` parity) | **`18.25 MB` (`21.73×`)** vs `24.39 MB` DuckDB (`25.2%` smaller); **Cold Mean `8.71 ms`** vs `9.60 ms` DuckDB; Cold P50 `8.75 ms` (vs `8.66 ms` DuckDB); **Warm P50 `0.43 ms`** vs `5.25 ms` DuckDB (`12.2×` faster); `426.8k rows/s` ingest |
| **TPC-H `SF 0.2` & `SF 1.0` (`v1.11.0`)** | `8` multi-table joins incl. 6-way `Q05` (`100%` parity) | Beats DuckDB `2.0.1` cold on **`6/8` `SF 0.2` queries** (6-way `Q05` `5.55` vs `8.07 ms`); **`SF 1.0` (`600k` lineitems):** `Q01 = 12.38 ms`, `Q06 = 8.07 ms`, `Q10 = 17.99 ms`, 6-way `Q05 = 18.36 ms`, Warm `0.50–0.61 ms` |
| **1B-Span Cold GCS Live Scale Proof** | `1,000,000,000` spans (`4,000` `.tseg` segs, analytical profile) | Streamed at **`1.81M spans/s`** into **`58.81 GB` Cold GCS** (`58.8 B/span`, `~$1.18/mo`); stateless boot **`10.29 s`** (`0` local `.tseg`); single workspace **`6.70 ms`**, single project **`44.6 ms`**, **`1M`-span trace `90.8 ms`** |
| **`1M × 384d` Multi-Tenant ANN (`TIV2` RaBitQ++)** | `100` tenants, `1.555 MiB` index RAM (`942×` reduction, `0` leaks) | **`0.9995` ACORN Recall@10** at `6.06 ms` / `1,325 QPS` (`B=4+TV01`); **`11,829 QPS` (`0.60 ms`)** zero-rerank `B=4`; **`25,699 QPS` (`0.23 ms`)** zero-rerank `B=2` |
| **Post-Quantum FIPS 203/204 & PQ TLS 1.3** | Pure-Rust `ML-KEM-768` + `ML-DSA-65` + `X25519MLKEM768` | **`TAE3` Suite 6 `5.52 / 5.55 GB/s`** (32T); `ML-DSA-65` Verify **`121.1k ops/s`**; Offline `PROVE TRACE` **`296.8 µs`** (`0` secrets); Live TCP **PQ TLS 1.3 `0.613 ms` P50** (`+0.239 ms` vs classical) |
| **Physical AI: 8-Cam Video, 4D Spatial & RLVR** | 8-cam HW4 GOPs, `100k` 4D boxes, `PC01` LiDAR, `TDBDL1` | 8-cam zero-transcode `fMP4` **`4.10 ms` P50 (`782 MiB/s`)**; 4D Morton BBox+3D IoU **`27.1 µs` (`99.99%` pruned)**; `PC01` LiDAR **`10.25×` lossless**; `PerSumTree` **`9.06M samples/s`**; **`TDBDL1` decode `33.79 GB/s`** |
| **Merkle-DAG Algebra, CoW Branching & Alerts** | `50k` trajectories (`2M` turns), `1k`-seg branch, `1M` alert events | DAG algebra **`372×–801×`** (PII, BM25, causal failure forks); CoW `create_branch` **`22.1 µs` (`0 B` copied)**; inline streaming alerts **`1.34 µs` P50 (`8.85M events/s` 16T)** |
| **Real Datasets & 60s `SIGKILL` Chaos Proof** | Azure GHCP + SWE-smith + DROID (`718k` recs); 3-shard `kill -9` | **`43.3×`** GHCP `.tseg`, **`12.41×`** SWE-smith Merkle, **`0` lost acked spans (`118,740`)** across 4 `SIGKILL`s, **`0` corruptions**, Multi-Raft leader failover **`263 ms`** |

### 4. Linear Cloud Storage & Total TCO (`1×` → `1B` Measured → `1 PB` Projected)

*Transparent GCP `us-central1` on-demand pricing: SSD PD `$0.17/GB-mo`, GCS Standard `$0.02/GB-mo`. Multi-agent `200×` Cold GCS measured ratios: TrajectDB **`12.67×`** (`27.31 GB`) vs ClickHouse **`3.03×`** (`114.06 GB`) — **`4.18×` smaller** in cold object storage (and `-30.2%` on Hot SSD).*

| Raw Logical Scale | Status | ClickHouse Hot SSD | ClickHouse Cold GCS | **TrajectDB Cold GCS** | Cold GCS Savings vs ClickHouse |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **`1×` (`51.7k` prod LLM spans • `10.22 GiB`)** | **Measured** | `808.3 MiB` | `808.3 MiB` *(est.)* | **`467.8 MiB` (`21.84×`)** | **`-42.1%` disk** |
| **`20×` (`1.0M` spans • `173.7 GB`)** | **Measured** | `13.7 GB` *(est.)* | `17.3 GB` *(est.)* | **`7.6 GB` core (`22.9×`)** | **`22.9×` core** |
| **`200×` (`10.34M` multi-agent • `346 GB`)** | **Measured** | `46.04 GB` | `114.06 GB` (`3.03×`) | **`27.31 GB` (`12.67×`, `0` local `.tseg`)** | **`4.18×` smaller** |
| **`1B Spans` (Analytical Cold Profile)** | **Measured** | — | — | **`58.81 GB` (`58.8 B/span`, `$1.18/mo`)** | **`1.81M spans/s` build** |
| **`10 TB` Raw** *(200× ratio)* | *Linear Projection* | `$226 / mo` | `$66 / mo` | **`$16 / mo`** *(Total w/ compute: `$641` vs `$7,645`)* | **`14.3×` vs SSD / `11.9×` TCO** |
| **`100 TB` Raw** *(200× ratio)* | *Linear Projection* | `$2,264 / mo` | `$660 / mo` | **`$158 / mo`** *(Total w/ compute: `$4,538` vs `$72,662`)* | **`14.3×` vs SSD / `16.0×` TCO** |
| **`1 PB` Raw** *(200× ratio)* | *Linear Projection* | `$22,636 / mo` | `$6,601 / mo` | **`$1,579 / mo`** *(Total w/ compute: `$42.9k` vs `$721.3k`)* | **`14.3×` vs SSD / `16.8×` TCO** |

<details>
<summary><b>Reproduce every benchmark locally (1 command per suite)</b></summary>

```bash
cargo build --locked --release

# 1. v1.11.0 Moat (BP128/ZDF3/SHRD01/Morsel/CatalogV3), Distributed Shuffle+Spill, Streaming MV/Kafka & Lakehouse Federation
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

---

## 60-Second Quickstart

### 1. Start TrajectDB (Static Binary, Stateless S3/GCS, Docker, or Edge)

```bash
# Option A — Single Static Binary (Rust 1.88+, zero C/C++ toolchain, 0 CVEs)
cargo build --locked --release
./target/release/trajectdb serve \
  --data ./trajectdb_data \
  --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 \
  --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 \
  --wal-fsync-every 1 \
  --run-crypto-post

# Option B — True Stateless S3 / GCS Mode (zero local .wal or .tseg files!)
./target/release/trajectdb serve \
  --data ./ephemeral_scratch \
  --object-store s3://<your-bucket>/trajectdb \
  --stateless-s3 --stateless-s3-durability sync \
  --region-id us-east-1 \
  --clickhouse-tcp-port 9000 \
  --bind 127.0.0.1:4318

# Option C — Docker (multi-arch amd64/arm64: OTLP/Flight :4317, HTTP/MCP :4318, PGwire :5432, ClickHouse TCP :9000)
docker run --rm -p 4317:4317 -p 4318:4318 -p 5432:5432 -p 9000:9000 -p 8081:8081 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:v1.11.0 serve \
  --data /data --bind 0.0.0.0:4318 --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --health-bind 0.0.0.0:8081 --allow-insecure-bind
```

### 2. Query via ClickHouse TCP, Zero-ETL Lakehouse SQL, Python, or TypeScript

```sql
-- Live Zero-ETL JOIN between hot TrajectDB spans and cold external Parquet / Apache Iceberg v2
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN parquet('/data/lake/evals/') AS e ON s.trace_id = e.trace_id
WHERE s.TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM' AND e.score >= 0.85
LIMIT 20;

-- O(1) Incremental Streaming Rollup View (DDSketch P50/P95/P99 + HLL++ distinct traces)
CREATE ROLLUP VIEW hourly_model_stats
  GROUP BY model, bucket_ms(60000)
  AGGREGATES COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');

-- Fail-closed EU Geo-Residency & Offline Post-Quantum Cryptographic Compliance Proof
SET GEO RESIDENCY POLICY FOR 'eu_enterprise' REGIONS ('eu-west-1', 'eu-central-1') STRICT;
VERIFY COMPLIANCE;
```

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

```bash
# Built-in Operations CLI (Migrations, Doctor, Atomic BLAKE3 Backups & Offline PQ Compliance Verification)
trajectdb migrate up        --dir ./migrations --url http://127.0.0.1:4318
trajectdb doctor            --url http://127.0.0.1:4318
trajectdb backup            --url http://127.0.0.1:4318 --out ./backups/snap-01
trajectdb verify-backup     --backup ./backups/snap-01
trajectdb verify-compliance --bundle ./compliance_bundle.json --public-key ./attestation_pk.json
```

---

## TrajectDB Edge & Native SDKs

Compile the zero-dependency `--features edge` engine for browsers, mobile devices, Raspberry Pi, and autonomous vehicles:

| Target / SDK | Path / Artifact | Highlights |
| :--- | :--- | :--- |
| **Browser & Node WASM** | `sdk/wasm/trajectdb.wasm` (`214.7 KiB` gzip / `581.6 KiB` raw) | Zero-backend [Interactive WASM Playground](https://future-agi.github.io/trajectdb/playground/), OPFS/IndexedDB persistence, `12/12` E2E gates |
| **Native Edge CLI & C-ABI** | `trajectdb-edge`, `sdk/c/trajectdb_edge.h` | Crash-safe `.tedge.wal` micro-WAL, `7.0×` smaller than SQLite WAL, BLAKE3 Prolly-Tree `O(d log N)` sync, XChaCha20-Poly1305 |
| **Apple Swift 6** | `sdk/swift/TrajectEdge.swift` | iOS 15+ / macOS 13+ / visionOS 1+ SwiftPM package (`swift-tools-version: 6.0`), full Prolly + 4-bit RaBitQ + Flight Recorder |
| **Android Kotlin (Zero-Dep JNI)** | `sdk/android/` (`arm64-v8a`, `x86_64`) | 24 zero-dependency ART/JVM JNI exports (no JNA), `minSdk = 24`, panic-safe + RAII key zeroization |
| **C++20 RAII & ROS 2 `rclcpp`** | `sdk/cpp/trajectdb_edge.hpp`, `sdk/ros2/` | Header-only C++20 RAII wrapper + drop-in ROS 2 `rclcpp` encrypted shadow-mode flight-data recorder (`7.04M frames/s`) |
| **Server & RLVR SDKs** | `sdk/python/`, `sdk/typescript/`, `sdk/go/` | Zero-dep Python/TS/Go clients + `TrajectDbRlvrIterableDataset` (PyTorch), `TrajectDbGrainSource` (JAX Grain), `TrajectDbRayDatasource` (Ray Data) |

---

## Private Registry Installation

All container images, Python wheels, and NPM packages publish **exclusively to private registries** via [`.github/workflows/publish-private.yml`](.github/workflows/publish-private.yml) with fail-closed guards blocking public PyPI and public npmjs.org.

| Artifact | Private Registry | Quick Install Command |
| :--- | :--- | :--- |
| **Multi-Arch Container** (`amd64` + `arm64`, SBOM + SLSA) | Private GHCR (`ghcr.io`) + optional Private Docker Hub | `docker pull ghcr.io/future-agi/trajectdb:v1.11.0` |
| **Python SDK** (`trajectdb`, 0 deps) | Private PyPI / GCP Artifact Registry / GitHub Release `.whl` | `pip install --index-url "$PRIVATE_PYPI_URL" trajectdb==1.11.0` |
| **TypeScript SDK** (`@future-agi/trajectdb`, 0 deps) | GitHub Packages NPM (`https://npm.pkg.github.com`, `restricted`) | `npm install @future-agi/trajectdb@1.11.0` |
| **Go SDK** (`sdk/go`) | Private Go module (`GOPRIVATE=github.com/future-agi/*`) | `go get github.com/future-agi/trajectdb/sdk/go@v1.11.0` |

See the complete setup guide (GitHub Secrets, `.npmrc`, Artifact Registry & live metrics badge automation) in **[docs/operations/private-publishing.md](docs/operations/private-publishing.md)**.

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

Browse the complete **45-page Reference Manual (`v1.11.0`)** at **[https://future-agi.github.io/trajectdb/](https://future-agi.github.io/trajectdb/)** or directly in `docs/`:

| Section | Guides & Reference Manuals | What It Covers |
| :--- | :--- | :--- |
| **Overview & Playground** | [Docs Home](docs/README.md) • [Interactive WASM Playground](docs/playground.md) | Architecture diagram, learning paths & live zero-backend in-browser engine |
| **Getting Started** | [Installation](docs/getting-started/installation.md) • [5-Minute Quickstart](docs/getting-started/quickstart.md) • [Core Concepts](docs/getting-started/concepts.md) • [SDKs & Ingestion](docs/getting-started/sdks-and-ingestion.md) | Binary/Docker/Helm/Stateless S3 setup, Python/TS/Go/`clickhouse-driver`, OTLP, Flight SQL & PGwire |
| **Data Model & SQL** | [Data Types](docs/reference/data-types.md) • [Table Engines](docs/reference/table-engines.md) • [`system.*` Tables](docs/reference/system-tables.md) • [SQL Index](docs/guides/sql-reference.md) • [DDL](docs/sql/statements-ddl.md) • [ATQL & AI Queries](docs/sql/atql-and-ai-queries.md) | 28+ ClickHouse types, 6 MergeTree engines, 11 `system.*` tables, 134+ functions, External Lakehouse, Rollup Views, Geo-Residency & `VERIFY COMPLIANCE` |
| **Interfaces & CLI** | [CLI (`trajectdb`)](docs/interfaces/cli-reference.md) • [HTTP, REST & MCP](docs/interfaces/http-rest-api.md) • [ClickHouse TCP `:9000`](docs/interfaces/clickhouse-native-tcp.md) • [PGwire, Flight SQL & OTLP](docs/interfaces/pgwire-and-flight-sql.md) | Every CLI subcommand, REST/MCP route, ClickHouse wire protocol & BI connectors |
| **Operations & Security** | [Private Publishing](docs/operations/private-publishing.md) • [Migrations](docs/operations/schema-migrations.md) • [Maintenance & Shard Split](docs/operations/maintenance-and-compaction.md) • [Backup & PITR](docs/operations/backup-restore-pitr.md) • [Enterprise Security & PQ Crypto](docs/operations/enterprise-security.md) | GHCR/PyPI/NPM workflows, `trajectdb migrate`, online compaction & shard splitting, atomic BLAKE3 backups, PQ crypto POST, KMS/HSM/TEE & SIEM |
| **Architecture & Benchmarks** | [Engine Internals](docs/architecture/engine-internals.md) • [Lossless Compression](docs/architecture/lossless-compression.md) • [200× Scale vs ClickHouse](docs/benchmarks/multi-agent-scale-vs-clickhouse.md) • [Real-World Datasets](docs/benchmarks/real-world-benchmarks.md) | `.tseg`/`.ctseg`/`BP128`/`ZDF3`/`SHRD01`/`CatalogV3`/Multi-Raft internals, all lossless codecs & full benchmark reports |

---

## Contributing & Verification Gates

TrajectDB enforces strict production quality gates in CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

- **Zero New CVEs & Strict Supply Chain:** `cargo audit` & `cargo deny check advisories licenses bans sources` (`0` CVEs, locked `Cargo.lock`).
- **Zero Compiler or Clippy Warnings:** `cargo clippy --locked --all-targets -- -D warnings` (full + `--features edge` + `wasm32`).
- **Comprehensive Test & Fuzz Coverage:** Unit, Deterministic Simulation Testing (DST), adversarial red-team regression suites, `16,048` deterministic structured fuzz inputs across 8 attack surfaces (`fuzz/fuzz_targets/`), live Multi-Language SDK E2E (Python, TypeScript, Go, Swift 6, Android JNI, C++20, Node+WASM), Helm `--strict` lint, and multi-node `SIGKILL` chaos validation.

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).
