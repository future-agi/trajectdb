<div align="center">

<img src="docs/assets/hero-banner.png" alt="TrajectDB by Future AGI — The Petabyte-Scale Database Purpose-Built for AI Agent Trajectories" width="100%" />

<br/>

[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-4F7BFF.svg?style=flat&labelColor=0C0F19)](https://future-agi.github.io/trajectdb/)
[![Release](https://img.shields.io/badge/release-v1.12.0-4F7BFF.svg?style=flat&labelColor=0C0F19)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-8FB0FF.svg?style=flat&labelColor=0C0F19)](LICENSE)

<a href="docs/getting-started/access.md"><img src="docs/assets/metrics/downloads.svg" alt="Downloads" /></a>
<a href="docs/getting-started/access.md"><img src="docs/assets/metrics/docker-pulls.svg" alt="GHCR & Docker Multi-Arch" /></a>
<a href="docs/getting-started/access.md"><img src="docs/assets/metrics/packages.svg" alt="Private SDKs" /></a>
<a href=".github/workflows/ci.yml"><img src="docs/assets/metrics/tests.svg" alt="Rust source test attribute count" /></a>

<br/>

**One single-binary Rust database purpose-built for AI agent trajectories, evaluations, embeddings, and physical AI — flexible like ClickHouse, federated with Apache Iceberg v2 & Parquet, and built for petabyte-scale object storage (`0` known RustSec vulnerability advisories in CI (`cargo deny` ignores the informational unmaintained notice `RUSTSEC-2026-0543` for `chrono` via `deny.toml`; `cargo audit` reports it as a warning; `fuzz/` is a separate crate and is not scanned); zero-dependency pure-Rust `--no-default-features --features edge` build for edge & WASM).**

<br/>

[**60-Second Quickstart**](#60-second-quickstart) • [**TrajectDB Studio (Browser IDE)**](docs/guides/trajectdb-studio.md) • [**Live WASM Playground**](https://future-agi.github.io/trajectdb/playground/) • [**5-Benchmark Grand Slam**](#0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16) • [**PostgreSQL CDC V2**](docs/guides/postgresql-cdc.md) • [**Developer Cookbook**](docs/guides/developer-cheatsheet.md) • [**Docs Portal**](https://future-agi.github.io/trajectdb/)

</div>

---

<div align="center">

### Architecture Walkthrough: Multi-Agent Trace Waterfall, Native `TRAJECTORY` SQL & Stateless Cold Object Storage

<img src="docs/assets/trace-waterfall-demo.gif" alt="TrajectDB Trace Explorer, Trajectory SQL & Stateless Cold Object Storage Demo" width="96%" />

*Merkle-DAG prefix deduplication, native `TRAJECTORY` + `SEARCH_TEXT`, and zero-local-segment Stateless Object Storage streaming (demo recording; measured figures are in Verified Benchmarks below). In the `v1.4.0` 200× cold object-store passes, the stateless shards left `0` local `.tseg` files, with `16.4 MB` to `20.3 MB` of other local state ([log excerpt](benchmarks/raw/agy/console/v140_cold_and_nvme_run.txt)). A separate 4-shard distributed run recorded a `5.46 ms` P50 over the 1,000 mixed queries of its cold pass, on `712,541` spans across the 3 shards it observed; `165` query-cache hits were counted during that run ([report](benchmarks/raw/agy/10k_run3/report_10k.md)).*

</div>

---

## Why TrajectDB?

Production AI labs, multi-tenant agent platforms, voice pipelines, and robotics fleets typically stitch together **six fragile distributed systems** — ClickHouse for spans, external PeerDB/Debezium/Temporal stacks for Postgres-to-analytics mirroring, Elasticsearch for full-text search, a Vector DB for embeddings, raw S3/GCS buckets for prompts and media, and Kafka + Spark/Iceberg ETL for training datasets.

**TrajectDB replaces the ClickHouse analytics/observability cluster, standalone PeerDB/Debezium/Temporal CDC orchestrators, full-text & vector search clusters, trajectory deduplication store, and Lakehouse ETL glue in one Rust binary** — backed by S3/GCS/MinIO object storage (TrajectDB runs on object storage rather than replacing it), consuming from existing Kafka/NATS brokers (rather than replacing Kafka/NATS), and keeping PostgreSQL as your OLTP source of truth while writing telemetry/evals directly (zero CDC round-trip) and mirroring Postgres-owned OLTP tables natively via **`trajectdb pg-mirror`** *(in `v1.12.0`, `pgoutput` logical replication)*. The default `full` server build has 12 direct dependencies (which pull in `ring` and `zstd-sys` transitively), links dynamically against `glibc` in `Dockerfile`, and has `0` known RustSec vulnerability advisories in CI (`cargo deny` ignores the informational unmaintained notice `RUSTSEC-2026-0543` for `chrono` via `deny.toml`; `cargo audit` reports it as a warning; `fuzz/` is a separate crate and is not scanned); only `--no-default-features --features edge` is a zero-dependency pure-Rust build. TrajectDB combines AI-native trajectory storage (Merkle-DAG prefix deduplication, context-compaction lineage, RLVR/GRPO feeders, zero-transcode multi-camera video) with ClickHouse-style arbitrary columnar tables (`.ctseg`), online zero-rewrite `ALTER TABLE`, drop-in **ClickHouse Native TCP (`:9000`)**, **PostgreSQL wire (`:5432`)**, **Full R/W Arrow Flight SQL (`:4317`)**, native **Kafka/NATS consumers**, and **Zero-ETL Iceberg v2 / Parquet federation**, first-class **`ASOF [LEFT] JOIN`**, and **enforced custom-table `.ctseg` `TTL` eviction** *(see [Migration Guide](docs/MIGRATION_CLICKHOUSE.md) and [Table Engines](docs/reference/table-engines.md) for remaining documented ClickHouse caveats such as metadata-only custom-table `PROJECTION` DDL)*.

<div align="center">
<img src="docs/assets/why-trajectdb-architecture.png" alt="Before: 6 Fragile Systems vs After: 1 TrajectDB Binary" width="100%" />
</div>

### Core Capabilities at a Glance

| Domain | What You Get Out of the Box | Verified Engineering Architecture |
| :--- | :--- | :--- |
| **Columnar Speed, Search, JSON, Vector & 10B-Span Catalog** | **5-Benchmark Grand Slam, TrajectDB on `c4a-standard-16` (`query_cache=OFF`):** SearchBench 1B (`57/57` Cold & Hot on 57 shared queries vs published Datadog BYOC 0.1.36 on AWS; Cold excludes the per-query metadata mount, median `344.3 ms`), ClickBench 100M (`4.206 s` Hot), TPC-H SF10 (`21/22` Hot and `21/22` Cold vs same-VM DuckDB 2.0.1 over three repeats, hot sum about `0.80 s`, all 22 results matching), JSONBench 100M (`5/5` vs same-VM DuckDB at `0.716 s` Hot), Cohere 1M (`9,738 QPS @ 0.958 R@10`, embedded index) | Portable Vector HAL (`simd_hal`: NEON/`dotprod`/AVX2/WASM), **`.ctidx` token inverted index**, **Co-Partitioned L1/L2 Hyper-Join V2**, exact **`BitsetInt` + `DirectPKArray` + 8-ahead prefetch**, **AVX2/NEON `BP128`/`ALP`/`FDBP`/`ZDF3`**, recursive **`.ctseg` JSON shredding**, **`.tivf` Block-256 FWHT**, **`PGM-Index`**, **`io_uring`**, and 2-level **`CatalogV3`** (`10B` spans: `0.18 ms` cold mount, `0.286 ms` cold prune) |
| **Compute-Storage Separation, Distributed Serving & Geo-WAN** | Stateless read-only replicas, bounded-RAM shuffle/sort, rolling upgrades (without downtime only on replicated Multi-Raft shards) & multi-region compliance | Multi-shard **`trajectdb reader`** stateless replicas with lock-free 2-phase `CatalogV3` + remote `.ctseg` live manifest tailing & BLAKE3 **`CacheRingRouter`** HRW affinity, Coordinator read/write split (`--read-routing-policy`, `--broadcast-dimension-tables`), graceful zero-drop `/readyz` drain + Multi-Raft `TimeoutNow` leadership transfer, CBO **Broadcast+Bloom** vs **Grace Shuffle** (`97.3%` net saved), KMS NVMe **`ExternalSpillGroupBy`/`ExternalMergeSort`**, opt-in automatic span **Shard Split** onto a spare shard (`--auto-split-target`; traffic pauses during the split), and **Active-Active Cross-Region WAN Replication** (`TWAN01`) with fail-closed **EU/US/APAC Geo-Residency** |
| **Ecosystem Wire Parity, Native PG CDC V2 & Browser Studio** | Drop-in ClickHouse / Postgres / OTLP / Flight SQL clients, zero-PeerDB PostgreSQL CDC V2, 1-command pgAdmin-style **[TrajectDB Studio](docs/guides/trajectdb-studio.md)**, O(1) live rollups & zero-ETL Iceberg/Parquet joins | **ClickHouse HTTP & Native TCP `:9000`**, **PGwire `:5432` binary mode**, **Native PostgreSQL CDC V2** ([guide](docs/guides/postgresql-cdc.md): `pgoutput` v1–v4 streaming large TXs & 2PC, KMS-AEAD+CRC32C spill-to-disk, parallel `CTID` snapshots, `ToastRowCache`, online schema evolution, DLQ & 256-bit deep parity auto-heal), standalone zero-dep **[TrajectDB Studio](studio/README.md)** (`./studio/install.sh --launch`), **OTLP gRPC `:4317`**, **Full R/W Arrow Flight SQL**, pure-Rust **Kafka/NATS** (`3,254 MiB/s` Kafka encode), **Iceberg v2/Parquet**, and **MCP JSON-RPC** |
| **AI Trajectories, CBO Hybrid Search & Physical AI** | Native agent debugging, SQL-native `RRF(BM25, Vector)`, 99.95% ANN recall on synthetic data, 8-cam robotics video & multi-rank distributed RLVR/GRPO streaming (`DLPack v1.0` / `TDBDL1`) | **`O(\|unique_nodes\|)` Merkle-DAG Algebra** (`372×–801×` scans, PII, BM25 & causal failure forks), **SQL-Native CBO Hybrid Search (`RRF(BM25_SCORE, COSINE_DISTANCE)`)** with tenant-scoped `FullTextIndex` (`TIZ3`) & inline `TIV2` RaBitQ++ prefilter (`0.9995` ACORN Recall@10 on synthetic tenant-clustered data, `200` queries, `0` leaks), **Context-Compaction DAG** (`22.4 µs` P50 per-trace `ExactLlmView` rehydrate, [log excerpt](benchmarks/raw/agy/console/v180_host_and_microbench.txt)), **`22 µs` CoW Branching**, **`1.34 µs` Streaming Alerts**, **8-Cam H.264/H.265/AV1 Zero-Transcode `fMP4`** (`4.10 ms` in-memory `slice_all_fmp4` microbenchmark on synthetic streams), **4D Morton `BIGMIN`**, **`PC01` LiDAR** (`10.25×` lossless on 100 benchmark sweeps of 131,072 points, same log), **`TA01` Audio**, **`MCAP` v0**, and **`DLPack v1.0` / `TDBDL1` (`33.79 GB/s`)** |
| **Post-Quantum Enterprise Security & Compliance** | Quantum-resistant TDE, offline regulator proofs, Cloud KMS/HSM & TEE attestation (`0` known RustSec vulnerability advisories in CI (`cargo deny` ignores the informational unmaintained notice `RUSTSEC-2026-0543` for `chrono` via `deny.toml`; `cargo audit` reports it as a warning; `fuzz/` is a separate crate and is not scanned)) | Pure-Rust **NIST FIPS 203 `ML-KEM-768`** + **FIPS 204 `ML-DSA-65`** (OpenSSL 4.1.0 KAT) + **RFC 8032 `Ed25519`** + **IETF `X25519MLKEM768` (`0x11ec`) PQ TLS 1.3** (`0.613 ms` P50), 6 **`TAE3`** cipher suites (suite 6, `PQ_HYBRID_MLKEM768_XCHACHA20`: `2.85 GB/s` encrypt at 64 KiB blocks and `5.52 GB/s` at 1 MiB, 32 threads, [log excerpt](benchmarks/raw/agy/console/v180_host_and_microbench.txt)), startup **11-Engine Crypto POST** (`124` known-answer checks across the 11 engines in one CI log, where all 11 passed in `130.73 ms` and the test then failed in that run, [excerpt](benchmarks/raw/agy/console/crypto_startup_kats.txt)), offline-verifiable **`VERIFY COMPLIANCE`**, **`PROVE TRACE`**, **`PROVE ERASURE`** (zero server secrets), **AWS/GCP/Azure Key Vault/HashiCorp Vault/Apple Keychain/KMIP 2.1 HSM**, **Intel TDX v4 & AMD SEV-SNP v2** quote verification (Rust library API only: caller-pinned raw PCK/VCEK key, no device collection, no X.509 chain validation), 4-level Tenant RLS, OIDC SSO & BLAKE3 SIEM audit |
| **TrajectDB Edge & Embedded `.tdb`** | Encrypted local-AI memory, vehicle flight recorder & zero-server embedded analytics | Zero-dep pure-Rust `--no-default-features --features edge` builds to a WASM binary within the `215 KiB` gzip / `600 KiB` raw budget checked by `sdk/wasm/test_wasm_e2e.mjs` (an earlier `1.12.0-edge` build measured `214.7 KiB` gzip / `581.6 KiB` raw in that check, [log excerpt](benchmarks/raw/agy/console/edge_wasm_e2e.txt); sizes change with every build) ([Browser Playground](https://future-agi.github.io/trajectdb/playground/)), native CLI, C-ABI, **Swift 6**, **Android Kotlin+JNI**, **C++20 RAII**, **ROS 2 `rclcpp`**, plus embedded Python/TS `trajectdb.open("./agent.tdb")`. Includes **BLAKE3 Prolly-Tree `O(d log N)` sync** (`96.6%` smaller than a full `O(N)` sync manifest, [v1.8.0 run](benchmarks/raw/agy/v180_bench/04_edge_prolly_xchacha.txt)), **4-bit FWHT RaBitQ**, **XChaCha20-Poly1305** encryption & **Shadow-Mode Flight Recorder** (Rust engine benchmark on 100,000 frames: `7.04M frames/s` steady-state ring ingest without sealing, `1.30M frames/s` end to end with XChaCha20-Poly1305 sealing, and `95.6%` upload bandwidth saved in a stream where 4 triggers fired, [log excerpt](benchmarks/raw/agy/console/v180_host_and_microbench.txt)) |

---

## Verified Benchmarks & Storage TCO

<a id="0-grand-slam-5-benchmark-sweep-16-vcpu-arm64-c4a-standard-16"></a>
### 0. Grand Slam 5-Benchmark Sweep (16-vCPU ARM64 `c4a-standard-16`, `query_cache = OFF`)

TrajectDB ran each of the five suite rows below live on **16-vCPU ARM64 GCP `c4a-standard-16`** hardware with `enable_query_cache = false`; TPC-H, ClickBench and JSONBench Cold runs followed per-query OS cache drops (`drop_caches = 3`), and SearchBench Cold runs followed a fresh object-storage metadata mount per query. DuckDB 2.0.1 ran on the same VM; the Datadog BYOC and ClickHouse figures are published references measured on other AWS hardware. Result parity differs by suite: in the TPC-H run of 15 December all 22 results matched DuckDB in each of three repeats (`Q11` uses `FRACTION = 0.0001 / SF` and returns 8,685 rows); the ClickBench `c4a` sweep's parity is `UNVERIFIED`; the JSONBench DuckDB side and parity verdicts were produced outside this repository; SearchBench 1B records `NO_ORACLE` (its external oracle ran at 1M rows). The `n2d-standard-32` soak row and the multi-process cluster row come from the committed `GCP n2d-standard-32` artifacts, not from the `c4a-standard-16` sweep; the cluster artifact records coordinator cache hits only. The `c4a-standard-16` soak row comes from the console output of an earlier `c4a-standard-16` run, recorded after that run's TPC-H sweep ([console excerpt](benchmarks/raw/agy/console/tpch_sf10_c4a_run2_and_soak.txt)); its JSON report was not copied off the VM. The 3-VM cluster row comes from the raw log of a separate run on `3 × c4a-standard-8` ARM64 VMs in `europe-west3-a`, whose build lines are dated 11 December ([log](benchmarks/raw/agy/multinode_gcp/run_gcp_multinode.output.log), [script](benchmarks/raw/agy/run_gcp_multinode.sh)): one coordinator VM and 2 shard VMs, the shards started with `--wal-fsync-every 1` and without `--disable-query-cache` (so their SQL result caches were at the default, on), and the coordinator with no query-cache flag; the client repeated fixed `SELECT` statements without `--unique-nonce`. The log records no query-cache setting or hit count, so the `query_cache = OFF` heading does not apply to that row, and its QPS and latencies can include shard result-cache hits. The script's SIGKILL and WAL recovery step did not run (its ssh call failed, as the log shows), so that run gives no crash-recovery result. Full scorecards & honest trade-offs: **[Benchmark Results](docs/benchmarks/results-summary.md)**.

| Benchmark Suite | Scale | **TrajectDB Verified Result** | Reference Engine & Hardware | Result |
| :--- | ---: | :--- | :--- | :--- |
| **[SearchBench 1B](benchmarks/searchbench/SCORECARD_1B_GCP_V3_FINAL.md)** | `1,000,000,000` logs | **`.ctidx` + SIMD + FST inverted search** | Datadog BYOC 0.1.36 *(published ref, AWS `m8gd.4xlarge` + S3)* | **`57 / 57` Cold & Hot on the 57 shared queries · `68/77` Cold, `72/77` Hot on all Datadog-supported queries** *(Cold excludes the per-query metadata mount, median `344.3 ms`)* |
| **[ClickBench 100M](benchmarks/clickbench/SCORECARD_100M_GCP.md)** | `99,997,497` web rows | **`4.206 s` Hot Sum** · `43.43 s` Cold | DuckDB 2.0.1 *(same VM: `9.627 s` Hot / `67.95 s` Cold)* · ClickHouse *(published ref, AWS `c6a.4xlarge`)* | **`34/43` Hot · `36/43` Cold vs DuckDB** *(result parity `UNVERIFIED`)* |
| **[TPC-H SF10 (derived, not TPC-audited)](benchmarks/tpch/runs/2026-12-15-c4a/README.md)** (15 December, documented protocol, 3 repeats) | `86,586,082` rows (`22Q`) | **about `0.80 s` Hot** (`0.802`–`0.809 s`) · **about `15.65 s` Cold** · **`2.01 GiB`** | DuckDB 2.0.1 *(same VM: about `1.48 s` Hot / `22.34 s` Cold / `2.61 GiB`)* | **`21/22` Hot · `21/22` Cold wins in every repeat; all 22 results match** *(DuckDB faster on `Q15` Hot and `Q22` Cold)* |
| **[JSONBench 100M](benchmarks/jsonbench/SCORECARD_100M_GCP.md)** | `99,999,968` Bluesky JSON docs (of `100,000,000` lines) | **`0.716 s` Hot** · **`5.25 s` Cold** (`.ctseg` shredding) | DuckDB 2.0.1 *(same VM, shredded `STRUCT`: `2.937 s` Hot / `43.23 s` Cold)* · ClickHouse 25.11 *(published ref, AWS `m6i.8xlarge`)* | **`5 / 5` Hot & Cold vs DuckDB · `3 / 5` Hot, `2 / 5` Cold vs published ClickHouse** |
| **[VectorDBBench Cohere 1M](benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` | **`9,738 QPS @ 0.958 Recall@10`** (`.tivf` FWHT + `vdotq_s32`) | None *(TrajectDB-only scorecard)* | **Embedded in-process index throughput** *(SQL path not used)* |
| **64-Client Live Mixed Soak** (`c4a-standard-16`, after the second earlier TPC-H run, [console excerpt](benchmarks/raw/agy/console/tpch_sf10_c4a_run2_and_soak.txt)) | `64` readers + `2` writers + compactor for `20.4 s` | **`18,235` queries (`893.0 QPS`) · `368,000` rows ingested · `34` live compactions** (P50 / P95 / P99 `28.4` / `214.4` / `320.3 ms`) | None (standalone run; `query_cache: false`, no hit count recorded) | **`0` Errors · exact consistency check passed** |
| **64-Client Live Mixed Soak** (`n2d-standard-32`, [artifact](benchmarks/soak/gcp_soak_64_n2d_standard_32.json)) | `64` readers + `2` writers + compactor | **`9,745` queries (`643.4 QPS`)** | None (standalone run; `query_cache: false`, no hit count recorded) | **`0` Errors** |
| **Multi-Process Cluster** (`n2d-standard-32`, [artifact](benchmarks/cluster/gcp_multinode_n2d_standard_32.json)) | 2 shards + coordinator, 32 clients | **`70,823.2 spans/s` ingest · `53,025` queries (`3,532.3 QPS`)** | Coordinator + 2 shards *(`coord_query_cache_hits_delta = 0`, coordinator only)* | **`0` Errors** |
| **3-VM Multi-Machine GCP Cluster** (`3 × c4a-standard-8` ARM64, `24` vCPUs in all, [log](benchmarks/raw/agy/multinode_gcp/run_gcp_multinode.output.log)) | `25,000` traces / `50,000` spans, `32` clients for `30 s` | **`116,233.5 spans/s` ingest (shards `--wal-fsync-every 1`) · `2,361,095` queries (`78,680.2 QPS`, P50 / P95 / P99 `0.362` / `0.760` / `1.111 ms`)** | Coordinator VM + 2 shard VMs *(shards started without `--disable-query-cache`, so their result caches were at the default, on; coordinator started with no query-cache flag; the client repeated fixed queries without `--unique-nonce`; no cache setting or hit count recorded)* | **`0` Errors · coordinator scatter-gather count and `GROUP BY` sum both equal the `50,000` spans ingested** |

> *Honest trade-offs:* In the 15 December TPC-H run, DuckDB 2.0.1 is faster on `Q15` Hot (`35.2` vs `41.4 ms` in repeat 1) and on `Q22` Cold (TrajectDB speed ratio `0.86×` to `0.93×`) in every repeat; the storage sizes in the row are the `disk_bytes` of [`parity_rep1.json`](benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json). Under the [fair protocol](benchmarks/tpch/runs/2026-12-15-c4a/README.md) in the same folder (10 cold and 10 hot samples per query, each in a fresh process, compared against the faster of two DuckDB copies, one of them sorted like TrajectDB's data), TrajectDB wins `16` of 22 Hot and `7` to `8` of 22 Cold, and loses `5` Hot and `14` Cold.
>
> *Earlier `c4a-standard-16` runs (Q11 used the SF1 `FRACTION` at SF10 and returned 0 rows on both engines):* The [committed artifact](benchmarks/tpch/gcp_sf10_c4a_standard_16.json) ([scorecard](benchmarks/tpch/SCORECARD_SF10_GCP.md)) records TrajectDB `0.766 s` Hot (`25.37 ms` geomean) / `16.075 s` Cold / `2.01 GiB` against DuckDB `1.340 s` / `22.41 s` / `2.82 GiB`: `20/22` Hot (`1.75×`) and `20/22` Cold (`1.39×`). In that run DuckDB loaded SF10 Parquet faster (`13.71 s` vs TrajectDB `20.67 s` in `balanced` compression mode, because TrajectDB runs full multi-codec `.ctseg` + PGM encoding on ingest, which gave `28.7%` smaller storage) and led `Q11` Hot (`10.38` vs `19.55 ms`), `Q16` Cold and Hot (`70.19` vs `80.15 ms`, `52.56` vs `58.40 ms`) and `Q22` Cold by `11.39 ms` (`109.55` vs `120.94 ms`), while TrajectDB won `Q22` Hot (`30.21` vs `30.49 ms`). A second run in `europe-west3-a` ([console excerpt](benchmarks/raw/agy/console/tpch_sf10_c4a_run2_and_soak.txt)) recorded TrajectDB `0.727 s` Hot (`23.07 ms` geomean) / `16.106 s` Cold after a `21.69 s` load, against that run's DuckDB `1.796 s` Hot / `22.26 s` Cold: TrajectDB was faster Hot on `22/22` queries (`2.47×` on the sums) and Cold on `21/22` (`1.38×`), slower on `Q22` Cold (`122.36` vs `113.25 ms`) and faster on `Q22` Hot (`29.93` vs `36.54 ms`). In that run `Q15` returned 1 row in TrajectDB and 0 rows in DuckDB, DuckDB's times include converting each result row in Python, and the JSON reports were not copied off the VM, so these console lines are its only record.

---

Every historical multi-agent measurement below was collected live end-to-end on Linux hosts, `32` vCPUs where recorded (vCPU count, CPU model and date are recorded only where the [raw-report table](benchmarks/raw/agy/README.md) lists them; the host logs of the `v1.8.0`, `v1.10.0`, `v1.11.0` and `v1.12.0` microbenchmark runs in sections 2 and 3 record a 32-vCPU AMD EPYC 7B13, and the first three also list the AVX2, AES-NI and VAES CPU flags: [v1.8.0](benchmarks/raw/agy/v180_bench/00_host_info.txt), [v1.10.0](benchmarks/raw/agy/v110_bench/linux_32vcpu_v110.log), [v1.11.0](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log), [v1.12.0](benchmarks/raw/agy/console/v190_header.txt); the section 1 reports record `n2d-standard-32` and 128 GiB RAM but no CPU model). Raw reports for most of these earlier runs are under [benchmarks/raw/agy/](benchmarks/raw/agy/README.md); the section 1 reports record `24/24` parity per tier but no SQL result-cache setting or hit counts; the runs with CI-checked artifacts are under [Verified same-VM results](#verified-same-vm-results-artifact-checked-by-ci).

<div align="center">
<img src="docs/assets/benchmark-comparison.png" alt="TrajectDB Verified Benchmarks: Storage Footprint vs ClickHouse, Query Latency P50/P95 & Cloud TCO" width="100%" />
</div>

> **Full Query-by-Query Report:** See **[docs/benchmarks/multi-agent-scale-vs-clickhouse.md](docs/benchmarks/multi-agent-scale-vs-clickhouse.md)** for the complete anonymized 4-way Hot SSD & Cold Object Storage report and all historical release benchmark suites.

### 1. Head-to-Head: TrajectDB `v1.4.0` vs ClickHouse `26.12.1.1499` (`10.34M` Spans / `345.98 GB` Raw JSON, 32 vCPUs)

*Measured on **TrajectDB `v1.4.0` vs ClickHouse `26.12.1.1499`** (the version the ClickHouse load step printed on connecting, [console excerpt](benchmarks/raw/agy/console/clickhouse_200x_sizes.txt)) over identical `10,341,400` spans + `2,000,000` eval scores across 5 agent domains (LLM, Coding, Robotics/VLA, Voice, and 20 Monster Traces up to `250,000` spans) with 4-level tenant filtering (`16` Orgs → `48` Workspaces → `64` Customers → `100` Projects). No raw report records the SQL result-cache setting or hit counts for these runs. For `Cat D` stress, the TrajectDB QPS figures are **cached (`CoordQueryCache`)** while the ClickHouse figures are uncached. No uncached TrajectDB `Cat D` throughput from this `v1.4.0` run is published. An earlier run of this suite on 2026-12-03, on an earlier build, measured TrajectDB `Cat D` at `170.4 QPS` Hot SSD (`4.8×` ClickHouse Hot) and `175.1 QPS` Cold GCS (`12.4×` ClickHouse Cold); that report records no cache setting ([report](benchmarks/raw/agy/scale_200x_vs_clickhouse_v2/report_200x.md), `n2d-standard-32`). Raw report: [v1.4.0 merged report](benchmarks/raw/agy/v140_bench/final/report_200x_v140_merged.json) (`n2d-standard-32`, 128 GiB RAM, 2026-12-05); its TrajectDB Cold GCS latencies and QPS come from a stateless pass with the NVMe cache ring enabled and empty at start ([run_v140_bench.sh](benchmarks/raw/agy/v140_bench/run_v140_bench.sh), pass 3a). NVMe-ring row (second pass, after the script restarts the shards and drops the OS page cache): [v140_nvme report](benchmarks/raw/agy/v140_bench/final/v140_nvme/report_200x.json). The run passed the stored sizes to the report generator as byte overrides ([run_v140_bench.sh](benchmarks/raw/agy/v140_bench/run_v140_bench.sh)): TrajectDB Cold GCS came from `gcloud storage du -s` of the whole GCS prefix, TrajectDB Hot SSD from `du -sb` of the local shard directory, and the ClickHouse sizes are constants (`114,063,322,457` bytes Cold GCS, `46,041,781,373` bytes Hot SSD). The ClickHouse load step of 2026-12-03 printed sizes that round to the same values ([console excerpt](benchmarks/raw/agy/console/clickhouse_200x_sizes.txt)): active-part `bytes_on_disk` of `42.826` + `0.052 GiB` (`46.04 GB`) on the local disk, and `106.228 GiB` (`114.06 GB`) for the whole cold GCS prefix, while ClickHouse's own active parts on the cold disk total `42.786` + `0.052 GiB` (`46.0 GB`). Both Cold GCS sizes in the table are therefore whole-prefix measurements. An earlier report, generated 2026-12-03T09:13:45Z, records ClickHouse Cold GCS as `114.061 GB` ([report](benchmarks/raw/agy/scale_200x_vs_clickhouse/report_200x.json)). A plain stateless Cold GCS pass of the same run without the NVMe ring recorded `187.87` / `783.57 ms` cold P50 / P95 and `3,109.6 QPS` cached `Cat D` ([v140_v4 cold result](benchmarks/raw/agy/v140_bench/final/v140_v4/target_traject_cold.json)).* *`ClickHouse 26.12.1.1499` is an untagged pre-release/master server build (`ClickHouse/ClickHouse` has no `v26.12.1.1499-stable` release tag). Per-query cold breakdown across the 24 `Cat A–C` queries: on Hot SSD (`22.50 / 86.46 ms` vs `32.52 / 11,991.25 ms`), the overall cold P50 ratio is `1.45×`, the per-query median is `2.01×` (`3.06×` geomean; `20/24 < 3×`; ClickHouse led `A2` `37.96` vs `57.90 ms` and `C4` `23.37` vs `23.56 ms`), while the `138.7×` cold P95 ratio (`138.69×`) is driven by two `0.002%` needle-lookup queries (`A5`: `114.54` vs `39,372.41 ms`, `343.74×`; `A6`: `49.98` vs `14,076.85 ms`, `281.65×`); excluding `A5` and `A6`, linear-interpolated 22-query cold P95 is `74.73` vs `137.23 ms` (`1.84×`, `1.94×` median). On Cold GCS stateless (`173.62 / 616.03 ms` vs `456.98 / 28,329.09 ms`), cold P50 is `2.63×` (`3.45×` 24Q median, `4.58×` geomean) and `46.0×` cold P95 (`45.99×`) reflects `A5` (`5,211.63` vs `34,805.76 ms`) and `A6` (`216.13` vs `32,730.24 ms`) vs `2.31×` linear P95 (`421.27` vs `973.69 ms`, `3.28×` median) across the other 22 queries. On Cold GCS + `540 MiB` NVMe cache ring (`20.06 / 136.74 ms` vs `456.98 / 28,329.09 ms`), cold P50 is `22.78×` (`30.04×` 24Q median, `31.89×` geomean) and `207.2×` cold P95 (`207.17×`) reflects `A5` (`12.39 ms`, `2,809.18×`) and `A6` (`11.15 ms`, `2,935.45×`) vs `6.92×` linear P95 (`140.69` vs `973.69 ms`, `23.70×` median) across the other 22 queries.*

| Engine & Storage Tier | Exact Parity | Cold P50 / P95 | Warm P50 / P95 | Stored Size | Compression | 32-Worker Stress (`Cat D`) | Cat D P50 / Errors |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **TrajectDB `v1.4.0` Hot SSD (8-Shard, AVX2 + `io_uring`)** | **24/24** | **`22.5`** / **`86.5 ms`** *(1.45× P50 · 2.01× 24Q median · 138.7× CH P95 driven by `A5`/`A6`, `1.84×` ex-`A5`/`A6`)* | **`0.25`** / **`0.32 ms`** | **`32.15 GB`** *(-30.2%)* | **`10.76×`** | **`3,066.2 QPS`** cached (`CoordQueryCache`) | **`7.6 ms`** / `0.00%` |
| **ClickHouse Hot SSD** *(tuned ZSTD3)* | **24/24** | `32.5` / `11,991.2 ms` | `19.7` / `141.7 ms` | `46.04 GB` | `7.51×` | `35.6 QPS` *(uncached)* | `406.5 ms` / `0.00%` |
| **TrajectDB `v1.4.0` Cold GCS (Stateless, NVMe cache ring enabled and empty at start)** | **24/24** | **`173.6`** / **`616.0 ms`** *(2.63× P50 · 3.45× 24Q median · 46.0× CH P95 driven by `A5`/`A6`, `2.31×` ex-`A5`/`A6`)* | **`0.24`** / **`0.30 ms`** | **`27.31 GB`** *(4.18× smaller)* | **`12.67×`** | **`3,031.1 QPS`** cached (`CoordQueryCache`) | **`7.3 ms`** / `0.00%` |
| **TrajectDB `v1.4.0` Cold GCS + `540 MiB` NVMe Cache Ring** *(post-kill + `drop_caches`; `566,617,664` bytes cached on local disk across the restart, [log excerpt](benchmarks/raw/agy/console/v140_cold_and_nvme_run.txt))* | **24/24** | **`20.1`** / **`136.7 ms`** *(22.78× P50 · 30.04× 24Q median · 207.2× CH P95 driven by `A5`/`A6`, `6.92×` ex-`A5`/`A6`)* | **`0.24`** / **`0.33 ms`** | **`27.31 GB`** | **`12.67×`** | **`3,161.8 QPS`** cached (`CoordQueryCache`) | **`7.1 ms`** / `0.00%` |
| **ClickHouse Cold GCS** *(tuned ZSTD3)* | **24/24** | `457.0` / `28,329.1 ms` | `243.6` / `783.2 ms` | `114.06 GB` | `3.03×` | `14.2 QPS` *(uncached)* | `1,314.2 ms` / `0.00%` |

### 2. `v1.12.0` / `v1.11.0` SQL Hot-Path, Compression, Distributed Spill, Streaming & Lakehouse Proofs (Live 32-vCPU AMD EPYC)

| Benchmark (`--locked --release`, Live 32 vCPUs) | Workload Scale | Measured Result | Real Gain vs Baseline |
| :--- | :--- | :--- | :--- |
| **`v1.12.0` TPC-H 8-query subset, harness `sf=1.0` (SF0.1 row counts)** | `599,998` lineitems, `150k` orders, `8`-query TPC-H subset (`6` multi-table joins incl. 6-way `Q05` + `Q01`/`Q06` scans) | **`Q01 = 9.62`**, **`Q03 = 11.28`**, **6-way `Q05 = 6.76`**, **`Q06 = 2.99`**, **`Q10 = 11.38`**, **`Q12 = 11.00`**, **`Q14 = 5.51`**, **`Q19 = 5.66 ms`** (Cold Mean **`8.03 ms`**, Warm **`0.52 ms`**; [raw report](benchmarks/raw/agy/tpch_v112_final.json), warm hit counts not recorded) | **`1.29×–3.42×` faster cold on ALL `8/8` queries vs TrajectDB `v1.11.0` (`15.47 -> 8.03 ms`)** ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) |
| **`v1.12.0` `.ctseg` SQL Hot-Path (`1M` Rows)** | `1M` TPC-H `lineitem`-like rows (`235.25 MiB` raw NDJSON) | Compact `ORDER BY (l_shipdate, l_orderkey)` **`12.59 MiB` (`18.68×`)**; Q01 **`10.27 ms`**, Q06 **`5.39 ms` cold / `2.23 ms` warm**; O(1) `MIN`/`MAX`/`COUNT(*)` **`4.0 µs`**, `COUNT(DISTINCT)` **`172.7 µs`**; Streaming Join Probe **`11.35 ms`** ([v1.12.0 log](benchmarks/raw/agy/v112_linux_epyc_bench_final.log)) | **True `ORDER BY` sort-on-compact + L1-chunked vectorized agg + zero-copy probe** |
| **SIMD `BP128` & `Delta-BP128` (AVX2)** | `1M` 64-bit timestamps (`8.00 MB`) + 5% range agg | **`946.1 KB (8.26×)`** vs Delta+LZ4 `2.10 MB` & Zstd `3.07 MB`; decode **`7.00 GB/s`** (`FOR-BP128`) / `4.43 GB/s` (`Delta-BP128`); direct range agg **`139.7 µs`** ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **`2.22×`–`3.25×` smaller · `19.67×` faster range agg** |
| **`ZDF3` Trained Dict & `SHRD01` JSON Shredding** *(`SHRD01` is a standalone library microbenchmark; server ingest and query use `SA02`)* | `32K` URLs (`7.07 MB`) & `50K` JSON attrs (`6.52 MB`) | **`ZDF3 = 648.6 KB (11.16×)`** vs Plain Zstd `1,289.1 KB` & LZ4 `1,854.8 KB`; **`SHRD01 = 254.2 KB (26.26×)`** vs JSONL+Zstd `716.9 KB`; attr filter **`62.4 µs`** vs `33.56 ms` JSON parse ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **`49.7%` smaller than Zstd · `538.1×` faster attr filter** |
| **Parallel Morsel Direct-Dict `GROUP BY`** | `1M` rows (`2,000` groups, 16 tiles / `.ctseg`) | In-RAM parallel direct-dict **`7.59 ms`** vs string-hash `27.83 ms`; on-disk `.ctseg` filtered `GROUP BY` **`15.27 ms`** vs row scan `961.65 ms` ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **`3.67×` vs string hash · `63.0×` vs row scan** |
| **`CatalogV3` `100k`-Segment (`10B`-Span) Catalog** | `100,000` segments (`10.0B` spans, `98` super-blocks) | Cold mount **`0.18 ms`** (`127.1 KiB` root RAM); 2-level lazy prune **`0.286 ms` cold / `2.6 µs` warm LRU** (`99,999/100,000` pruned, `0.51 MiB` total RAM) ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **`99.9990%` pruned in `2.6 µs` warm** |
| **8-Shard CBO Broadcast+Bloom vs Grace Shuffle** | Real TCP/Arrow IPC: `200k × 250` + Large×Large `80k × 60k` (`2 MiB` cap; [bench source](examples/bench_v111_dist_shuffle_spill.rs) sets the split, the [log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log) records `248.25 ms` at `563,951` input rows/s, which matches the `140,000`-row total) | Broadcast+Bloom **`14.92 ms` / `0.71 MiB` net** vs Repartitioned `155.12 ms` / `26.17 MiB`; Large×Large Grace Shuffle **`248.25 ms` (`564k rows/s`, KMS spill)** | **`97.28%` network saved · `10.40×` faster** |
| **KMS-Encrypted NVMe Spill (`8 MiB` RAM Cap)** | `1M`-row / `250k`-group `GROUP BY` & `1M`-row sort | Spill `GROUP BY` **`2.19 s` (`456k rows/s`, `29.9 MiB` KMS NVMe)**; Top-K `LIMIT 100` **`33.62 ms` (`29.7M rows/s`, `0` spills)**; Full 1M sort **`0.91 s` (`1.10M rows/s`)** ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **Flat OS RSS (`152.7 MiB`) · `0` OOM · `0` leaks** |
| **O(1) Incremental Rollup MV & Kafka v2 Wire** | `250k` spans (8 metrics: DDSketch+2×HLL++); `155 MiB` Kafka v2 | Rollup ingest **`1.66M spans/s`**; query **`644.5 µs`** vs `64.26 ms` raw scan; Kafka v2 HW-CRC32C **`3,254 MiB/s` enc / `2,059 MiB/s` dec** ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **`99.7×` faster rollup query · `3,254 MiB/s` Kafka wire encode** |
| **Zero-ETL Hive Parquet & Iceberg v2 Federation** | `500k` rows × `20` cols (10-part Parquet & Iceberg v2 Pos+Eq deletes) | Parquet pruned+2-col **`1.26 ms`** (`0.052 MiB` read) vs `831.4 ms` full; Iceberg v2 pruned+2-col **`10.44 ms`** (`49/50` RGs pruned, `100%` delete accuracy) vs `825.5 ms` ([v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) | **`661.8×` Parquet pruning · `79.0×` Iceberg v2 pruning** |

### 3. General SQL, Vector ANN, Post-Quantum, Physical AI & Billion-Span Scale Proofs

| Suite (Live Linux; 32-vCPU AMD EPYC where the host log records it) | Scale & Setup | Key Verified Result |
| :--- | :--- | :--- |
| **ClickBench `1M` (`v1.12.0`) vs DuckDB (v1.7.0-era run, version not recorded)** | `396.69 MB` raw NDJSON, `20`-query ClickBench subset (`Q00–Q19`; results were checked against DuckDB only in the v1.7.0-era run, `parity_failures: 0` in [clickbench_1m.json](benchmarks/raw/agy/v170_bench/clickbench_1m.json); the v1.12.0 report ran no reference engine) | **Cold P50 `6.99 ms`** (vs `8.66 ms` DuckDB, **`1.24×` faster**, and `-20.1%` vs `v1.11.0`'s `8.75 ms`, [v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)); **Warm P50 `0.44 ms`** (vs `5.25 ms` DuckDB, `11.9×` faster; warm hit counts not recorded, and the DuckDB figures are a `v1.7.0`-era reference run with no recorded hardware or DuckDB version: [TrajectDB](benchmarks/raw/agy/clickbench_v112_final.json), [DuckDB](benchmarks/raw/agy/v170_bench/clickbench_1m.json)); **`24.15 MB` (`16.43×`)** vs `24.39 MB` DuckDB (with full `ORDER BY (CounterID, EventDate, UserID)` sort-on-compact active; `4.65 s` incl. 1M-row sort) |
| **TPC-H subsets at harness `sf=0.2` & `sf=1.0` (SF0.02 & SF0.1 row counts)** | `8`-query TPC-H subset (`6` multi-table joins incl. 6-way `Q05` + `Q01`/`Q06` scans; `8/8` PASS vs DuckDB at harness `sf=0.2` in [tpch_sf02.txt](benchmarks/raw/agy/v170_bench/tpch_sf02.txt); the v1.12.0 `sf=1.0` report ran no reference engine) | Beats DuckDB (v1.7.0-era run, version not recorded) cold on **`6/8`** harness `sf=0.2` queries (6-way `Q05` `5.55` vs `8.07 ms`; [tpch_sf02.txt](benchmarks/raw/agy/v170_bench/tpch_sf02.txt)); **harness `sf=1.0` (`599,998` lineitems, `v1.12.0`):** `Q01 = 9.62 ms`, `Q06 = 2.99 ms`, `Q10 = 11.38 ms`, **6-way `Q05 = 6.76 ms`**, Cold Mean **`8.03 ms`** (`1.93×` faster than TrajectDB `v1.11.0`, [v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)), Warm **`0.43–0.57 ms`** (hit counts not recorded) |
| **1B-Span Cold GCS Live Scale Proof** | `1,000,000,000` spans (`4,000` `.tseg` segs, analytical profile) | Built offline at **`1.81M spans/s`** (segment writer straight to object storage; no ingest path or WAL) into **`58.81 GB` Cold GCS** (`58.8 B/span`, `~$1.18/mo`); stateless boot **`10.29 s`**, after which the run left `0` local `.tseg` files and `1.27 GB` of other local state ([console excerpt](benchmarks/raw/agy/console/cold_gcs_1b_boot.txt)); single workspace **`6.70 ms`**, single project **`44.6 ms`**, **`1M`-span trace `90.8 ms`** |
| **`1M × 384d` Multi-Tenant ANN (`TIV2` RaBitQ++)** | `100` tenants, `1.555 MiB` index RAM (`942×` reduction, `0` leaks) | **`0.9995` ACORN Recall@10** (synthetic tenant-clustered data, `200` queries) at `6.06 ms` / `1,325 QPS` (`B=4+TV01`); **`11,829 QPS` (`0.60 ms`, R@10 `0.8315`)** zero-rerank `B=4`; **`25,699 QPS` (`0.23 ms`, R@10 `0.6335`)** zero-rerank `B=2` ([v1.8.0 run](benchmarks/raw/agy/v180_bench/02_ann_1m_rabitqpp.txt)) |
| **Post-Quantum FIPS 203/204 & PQ TLS 1.3** | Pure-Rust `ML-KEM-768` + `ML-DSA-65` + `X25519MLKEM768` | **`TAE3` Suite 6 `5.52 / 5.55 GB/s`** encrypt / decrypt at 1 MiB blocks, 32 threads (`2.85 / 4.00 GB/s` at 64 KiB; [log excerpt](benchmarks/raw/agy/console/v180_host_and_microbench.txt)); `ML-DSA-65` Verify **`121.1k ops/s`**; Offline `VERIFY TRACE` **`296.8 µs`** P50 (`0` secrets; `PROVE TRACE` issue `610.6 µs`); Live TCP **PQ TLS 1.3 `0.613 ms` P50** (`+0.239 ms` vs classical) (ML-DSA, proof and TLS figures: [v1.10.0 log](benchmarks/raw/agy/v110_bench/linux_32vcpu_v110.log)) |
| **Physical AI: 8-Cam Video, 4D Spatial & RLVR** | 8-cam synthetic H.264/H.265/AV1 GOPs (the benchmark's `HW4` rig profile), `100k` 4D boxes, `PC01` LiDAR, `TDBDL1` | 8-cam zero-transcode `fMP4` **`4.10 ms` P50 (`782 MiB/s`)** (in-memory `slice_all_fmp4` microbenchmark on synthetic streams; no engine, HTTP or disk); 4D Morton BBox+3D IoU **`27.1 µs` (`99.99%` pruned)**; `PC01` LiDAR **`10.25×` lossless** over 100 sweeps of 131,072 points, `252.5 MB/s` decode ([log excerpt](benchmarks/raw/agy/console/v180_host_and_microbench.txt)); `PerSumTree` **`9.06M samples/s`**; **`TDBDL1` decode `33.79 GB/s`** (fMP4, 4D, `PerSumTree` and `TDBDL1` figures: [v1.10.0 log](benchmarks/raw/agy/v110_bench/linux_32vcpu_v110.log)) |
| **Merkle-DAG Algebra, CoW Branching & Alerts** | `50k` trajectories (`2M` turns), `1k`-seg branch, `1M` alert events | DAG algebra **`372×–801×`** (PII, BM25, causal failure forks); CoW `create_branch` **`22.1 µs` (`0 B` copied)**; inline streaming alerts **`1.34 µs` P50 (`8.85M events/s` 16T)** ([DAG algebra](benchmarks/raw/agy/v170_bench/dag_algebra_50k.txt), [CoW](benchmarks/raw/agy/v190_bench/06_cow_branching.txt), [alerts](benchmarks/raw/agy/v190_bench/07_streaming_alerts.txt)) |

### 4. Measured Cloud Storage & Modeled Linear TCO (`1×`, `200×` & `1B` Measured → `1 PB` Modeled)

*Transparent GCP `us-central1` on-demand pricing: SSD PD `$0.17/GB-mo`, GCS Standard `$0.02/GB-mo`. Multi-agent `200×` Cold GCS measured ratios: TrajectDB **`12.67×`** (`27.31 GB`) vs ClickHouse **`3.03×`** (`114.06 GB`) — **`4.18×` smaller** in cold object storage (and `-30.2%` on Hot SSD). The run passed these stored sizes to the report generator as byte overrides ([run_v140_bench.sh](benchmarks/raw/agy/v140_bench/run_v140_bench.sh)): TrajectDB Cold GCS came from `gcloud storage du -s` of the whole GCS prefix, TrajectDB Hot SSD from `du -sb` of the local shard directory, and the ClickHouse sizes are constants (`114,063,322,457` bytes Cold GCS, `46,041,781,373` bytes Hot SSD); the ClickHouse load step of 2026-12-03 printed sizes that round to the same `46.04 GB` and `114.06 GB` ([console excerpt](benchmarks/raw/agy/console/clickhouse_200x_sizes.txt); the cold figure is the whole GCS prefix, see section 1). Rows at `10 TB`, `100 TB`, and `1 PB` are **linear modeled TCO projections** extrapolating the `200×` measured compression ratios (`12.67×` TrajectDB Cold GCS vs `7.51×` ClickHouse Hot SSD / `3.03×` ClickHouse Cold GCS) with linear compute-node scaling assumptions. Sizes and per-month costs in the `200×`, `10 TB`, `100 TB` and `1 PB` rows, including the ClickHouse Cold GCS and TrajectDB Cold GCS columns: [200× report in `v130_bench/r4_v4`](benchmarks/raw/agy/v130_bench/r4_v4/report_200x.md) (the file records no version) and [v1.4.0 merged report](benchmarks/raw/agy/v140_bench/final/report_200x_v140_merged.json) (`n2d-standard-32`, 128 GiB RAM); the ratios in the last column of those rows are computed from them. The `1×` row is a separate run of 2026-12-02 on `51,707` production spans ([console excerpt](benchmarks/raw/agy/console/multiagent_1x_vs_clickhouse.txt)): the ClickHouse size comes from `system.parts` (active `default.spans`), and TrajectDB `1.0.3`'s `467.78 MiB` counts its `.tseg`, `.tidx` and Merkle files; its total including `.ctseg` and WAL was `1,146.78 MiB`, `41.9%` larger than ClickHouse's `spans` table. The report records no storage tier and no object-store measurement for this run. The merged report's `linear_scaling_curve` also holds fixed `1×` and `20×` reference entries hard-coded in the [harness](benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py); they are not results of that run and are not shown. The `200×` row's local-file count comes from the plain `v1.4.0` cold pass on the `27.31 GB` prefix ([log excerpt](benchmarks/raw/agy/console/v140_cold_and_nvme_run.txt)). The `1B Spans` row's size, bytes per span and build rate come from [its own report](benchmarks/raw/agy/report_1b_cold_gcs.json); its monthly cost is computed from the size at the GCS price.*

| Raw Logical Scale | Status | ClickHouse Hot SSD | ClickHouse Cold GCS | **TrajectDB Cold GCS** | Cold GCS Savings vs ClickHouse |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **`1×` (`51,707` production LLM spans • `10,215.45 MiB` raw JSONEachRow)** | **Measured (storage tier not recorded)** | `808.3 MiB` (`12.64×`, `system.parts`) | — | **`467.8 MiB` (`21.84×`; `.tseg` + `.tidx` + Merkle, tier not recorded)** | **`42.1%` smaller on TrajectDB's core files** |
| **`200×` (`10.34M` multi-agent • `346 GB`)** | **Measured** | `46.04 GB` | `114.06 GB` (`3.03×`) | **`27.31 GB` (`12.67×`, `0` local `.tseg`)** | **`4.18×` smaller** |
| **`1B Spans` (Analytical Cold Profile)** | **Measured** | — | — | **`58.81 GB` (`58.8 B/span`, `$1.18/mo`)** | **`1.81M spans/s` build** |
| **`10 TB` Raw** *(200× ratio)* | *Modeled Linear Projection* | `$226 / mo` | `$66 / mo` | **`$16 / mo`** *(Modeled w/ compute: `$641` vs `$7,645`)* | **`14.3×` vs SSD / `11.9×` TCO** |
| **`100 TB` Raw** *(200× ratio)* | *Modeled Linear Projection* | `$2,264 / mo` | `$660 / mo` | **`$158 / mo`** *(Modeled w/ compute: `$4,538` vs `$72,662`)* | **`14.3×` vs SSD / `16.0×` TCO** |
| **`1 PB` Raw** *(200× ratio)* | *Modeled Linear Projection* | `$22,636 / mo` | `$6,601 / mo` | **`$1,579 / mo`** *(Modeled w/ compute: `$42.9k` vs `$721.3k`)* | **`14.3×` vs SSD / `16.8×` TCO** |

<details>
<summary><b>Reproduce selected benchmarks locally (1 command per listed suite; the runners for the five suites in table 0 are not in this list)</b></summary>

<!-- illustrative -->
```bash
cargo build --locked --release

# 0. 64-Client Concurrent Mixed Soak & single-host Multi-Shard Cluster Bench (TPC-H SF10 runner: see its scorecard;
#    the cluster artifact in table 0 came from examples/multinode_cluster_bench.rs: see docs/benchmarks/methodology.md#cluster)
cargo run --locked --release --example concurrent_soak_bench -- --clients 64 --duration-secs 20
cargo run --locked --release --example cluster_bench -- --shards 4 --traces 2000 --clients 16 --duration-secs 10

# 1. v1.12.0 & v1.11.0 SQL Hot-Path Moat, Distributed Shuffle+Spill, Streaming MV/Kafka & Lakehouse Federation
cargo run --locked --release --example bench_v112_sql_hotpath -- --rows 1000000
cargo run --locked --release --example bench_v111_moat_vs_clickhouse_duckdb
cargo run --locked --release --example bench_v111_dist_shuffle_spill
cargo run --locked --release --example bench_v111_streaming_mv_cdc
cargo run --locked --release --example bench_v111_external_lake_federation

# 2. General SQL (ClickBench 1M & TPC-H 8-query subset at harness sf=1.0, SF0.1 row counts)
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
# Option A — Single Binary (Rust 1.88+; default 'full' build has 12 direct dependencies, which pull in ring & zstd-sys; 0 known RustSec vulnerability advisories in CI (cargo deny ignores the informational unmaintained notice RUSTSEC-2026-0543 for chrono via deny.toml; cargo audit reports it as a warning; fuzz/ is a separate crate and is not scanned))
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
# WARNING: local demo only. No TLS and no API keys: anyone who can reach these ports is an administrator
# (PGwire skips authentication). Ports are published on 127.0.0.1 only; never publish this plaintext setup
# on a public interface. For a shared host use TLS + API keys (docs/getting-started/installation.md#docker).
docker run --rm -p 127.0.0.1:4317:4317 -p 127.0.0.1:4318:4318 -p 127.0.0.1:5432:5432 -p 127.0.0.1:9000:9000 -p 127.0.0.1:8081:8081 \
  -v trajectdb_data:/data ghcr.io/future-agi/trajectdb:v1.12.0 serve \
  --data /data --bind 0.0.0.0:4318 --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --health-bind 0.0.0.0:8081 --allow-insecure-bind
# Option D — One-Command Install (TrajectDB + Standalone pgAdmin-Style TrajectDB Studio, zero npm/root!)
# Downloads the v1.12.0 release binary (linux-amd64, linux-arm64, darwin-arm64; Intel macOS must build from source);
# set TRAJECTDB_BUILD_LOCAL=1 to build from this checkout instead. Installs to ~/.local/bin: add it to PATH.
./scripts/install.sh --with-studio
# Or Homebrew: brew install --HEAD ./Formula/trajectdb.rb
# Or launch Studio directly: ./studio/install.sh --launch
```

### 2. Query via ClickHouse TCP, Zero-ETL Lakehouse SQL, Python, or TypeScript

<!-- illustrative -->
```sql
-- SQL-Native CBO Hybrid Search (Reciprocal Rank Fusion over tenant-scoped BM25 + TIV2 RaBitQ++ Vector)
-- The query vector must come from the same embedding model, with the same dimension, as the stored embeddings
SELECT trace_id, name, RRF(BM25_SCORE('gateway timeout'), COSINE_DISTANCE(embedding, [0.12, 0.88, 0.05]), 60) AS score
FROM spans
WHERE project_id = 'prod_agent'
ORDER BY score DESC
LIMIT 10;

-- Live Zero-ETL JOIN between hot TrajectDB spans and cold external Parquet / Apache Iceberg v2
-- Lake reads are refused by default: start serve with --lake-local-root /data/lake (or --lake-mount for S3/GCS)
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
# compression="lz4" needs the driver's lz4 extra: pip install 'clickhouse-driver[lz4]'
from clickhouse_driver import Client
ch = Client("127.0.0.1", port=9000, compression="lz4")
print(ch.execute("SELECT model, count(), uniqExact(trace_id) FROM spans FINAL GROUP BY model"))

# Or Zero-Server Embedded Mode ("SQLite for AI Agents" — portable .tdb or ":memory:")
# Embedded mode needs the native library: run `cargo build --locked --release --lib` before `pip install ./sdk/python` (the install bundles it),
# or set TRAJECTDB_LIB_PATH to the absolute path of target/release/libtrajectdb.so (Linux) or .dylib (macOS)
import trajectdb
with trajectdb.open("./agent_runs.tdb") as db:
    db.ingest_spans([{"trace_id": "0"*31 + "1", "name": "plan_patch", "kind": "LLM", "model": "claude-sonnet-4", "cost_usd": 0.012}])
    print(db.query("SELECT model, COUNT(*) AS n, SUMKAHAN(cost_usd) AS cost FROM spans GROUP BY model"))
```

<!-- illustrative -->
```typescript
// Zero-dependency TypeScript / Node.js 20+ SDK (@future-agi/trajectdb)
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
# Online backup needs an admin key and writes on the SERVER under <data_dir>/backups/<name>,
# so pass a plain name and verify the backup_dir it prints, on the server host
trajectdb backup            --url http://127.0.0.1:4318 --out snap-01 --api-key-file ./admin.key
trajectdb verify-backup     --backup "$SERVER_DATA_DIR/backups/snap-01"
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
| **Browser & Node WASM** | `sdk/wasm/trajectdb.wasm` (within the `215 KiB` gzip / `600 KiB` raw budget checked by `sdk/wasm/test_wasm_e2e.mjs`) | Zero-backend [Interactive WASM Playground](https://future-agi.github.io/trajectdb/playground/), OPFS/IndexedDB persistence, Node+WASM E2E gates |
| **Native Edge CLI & C-ABI** | `trajectdb-edge`, `sdk/c/trajectdb_edge.h` | Crash-safe `.tedge.wal` micro-WAL, compacted on-disk store `7.0×` smaller than SQLite 3.45.1 in WAL mode (`458.3` vs `3,204.0 KiB`, [v1.8.0 run](benchmarks/raw/agy/v180_bench/04_edge_prolly_xchacha.txt)), BLAKE3 Prolly-Tree `O(d log N)` sync, XChaCha20-Poly1305 |
| **Apple Swift 6** | `sdk/swift/TrajectEdge.swift` | iOS 15+ / macOS 13+ / visionOS 1+ SwiftPM package (`swift-tools-version: 6.0`), full Prolly + 4-bit RaBitQ + Flight Recorder |
| **Android Kotlin (Zero-Dep JNI)** | `sdk/android/` (`arm64-v8a`, `x86_64`) | 24 zero-dependency ART/JVM JNI exports (no JNA), `minSdk = 24`, panic-safe + RAII key zeroization |
| **C++20 RAII & ROS 2 `rclcpp`** | `sdk/cpp/trajectdb_edge.hpp`, `sdk/ros2/` | Header-only C++20 RAII wrapper + drop-in ROS 2 `rclcpp` encrypted shadow-mode flight-data recorder |
| **Server & RLVR SDKs** | `sdk/python/`, `sdk/typescript/`, `sdk/go/` | Zero-dep Python/TS/Go clients + `TrajectDbRlvrIterableDataset` (PyTorch), `TrajectDbGrainSource` (JAX Grain), `TrajectDbRayDatasource` (Ray Data) |

---

## Installation

TrajectDB is open source under Apache-2.0 at [github.com/future-agi/trajectdb](https://github.com/future-agi/trajectdb). Build from a checkout, or use the artifacts each tagged [GitHub release](https://github.com/future-agi/trajectdb/releases) attaches.

| Artifact | Where | Quick Install Command |
| :--- | :--- | :--- |
| **Server & Edge binaries** (Linux amd64/arm64, macOS arm64) | Source checkout or GitHub release archives (`SHA256SUMS.txt`) | `cargo build --locked --release` |
| **Multi-Arch Container** (`amd64` + `arm64`) | Pushed by the release workflow | `docker pull ghcr.io/future-agi/trajectdb:<tag>` |
| **Python SDK** (`trajectdb`, 0 deps; embedded mode needs the native library) | Source checkout (`sdk/python`) | `pip install ./sdk/python` |
| **TypeScript SDK** (`@future-agi/trajectdb`, 0 deps) | Source checkout (`sdk/typescript`) | `npm install ./sdk/typescript` |
| **Go SDK** (`sdk/go`) | Go module in this repository | `go get github.com/future-agi/trajectdb/sdk/go@<ref>` |

See **[release artifacts and SDKs](docs/getting-started/access.md)** for platform requirements and the exact commands.

---

## Universal Bit-Exact Lossless Compression Engine

Every `TC01` frame enforces zip-bomb bounds and verifies hardware **CRC32C** on decode, and every codec preserves exact IEEE-754 bits (`VERIFY INTEGRITY` validated across cold restarts):

| Modality / Domain | Pure-Rust Bit-Exact Codecs | Format / Wire Tag | Verified Live Result |
| :--- | :--- | :---: | :--- |
| **Timestamps & Integers** | `BP128` • `Delta-BP128` (AVX2/NEON) • FastLanes `BW=1..64` • Direct RLE | `BP12` / `U64R` | **`8.26×`** on 1M timestamps with `Delta-BP128` (`2.22×` smaller than Delta+LZ4; decode `4.43 GB/s` for `Delta-BP128` and `7.00 GB/s` for `FOR-BP128`, [v1.11.0 log](benchmarks/raw/agy/v111_bench/linux_32vcpu_v111_r3.log)) |
| **Telemetry, Logs & JSON** | `SHRD01` JSON Shredding (standalone library; server ingest and query use `SA02`) • `ZDF3` Trained Zstd Dict • `LZ4-HC` • `LzRans` • `BWT+MTF+RLE+rANS` | `SHRD01` / `ZDF3` / `TC01` | **`26.26×`** shredded JSON attrs (`538×` faster attribute filter than parsing the JSON) in a `SHRD01` library microbenchmark |
| **High-Cardinality Strings** | `FDBP` Freq-Sorted Dict+`BP128` • `FSST` (VLDB '20 + `FsstPatternDfa`) • Umbra 4B Prefix | `FDBP` / `FS01` | **`11.16×`** on 32K URLs, measured with the `ZDF3` trained dictionary (`49.7%` smaller than plain Zstd); direct dict-ID `GROUP BY` |
| **Floats, Costs & Kinematics** | `ALP` (SIGMOD '24, direct compressed agg) • `Chimp128` (VLDB '22) • Gorilla XOR | `ALP1` / `F64C` | Exact currency & 7-DoF joints |
| **Embeddings & 3D LiDAR** | `Byte-Stream Split` • `Bit-Shuffle` (`TV01`) • `PC01` 3D LiDAR • `TA01` FLAC-class Audio | `TV01` / `PC01` / `TA01` | **`10.25×`** lossless 3D LiDAR (`252.5 MB/s` decode) and **`2.88×`** on 48 kHz stereo PCM16 speech (`1.86×` at 16 kHz and `1.96×` at 48 kHz mono) ([log excerpt](benchmarks/raw/agy/console/v180_host_and_microbench.txt)); 100% bit-exact `f32` |
| **Images, Video & Blobs** | `YCoCg-R` (`TI01`) • Temporal Frame-Delta (`FD01`/`TD01`) • `FastCDC` (`FM01`) • Zero-Transcode GOP `fMP4` | `TI01` / `FD01` / `FM01` | Sequential UI deltas **`111.17×–178.57×`** (`FD01`/`TD01`, `profile=balanced`, [codec results](deploy/benchmarks/codec_benchmark_results.json)); FastCDC **`92.9%`** shift-invariant dedup ([log excerpt](benchmarks/raw/agy/console/fastcdc_dedup.txt)) |

---

## Documentation Portal

Browse the complete **Reference Manual (`v1.12.0`)** at **[https://future-agi.github.io/trajectdb/](https://future-agi.github.io/trajectdb/)** or directly in `docs/`:

| Section | Guides & Reference Manuals | What It Covers |
| :--- | :--- | :--- |
| **Overview & Playground** | [Docs Home](docs/README.md) • [Interactive WASM Playground](docs/playground.md) | Architecture diagram, learning paths & live zero-backend in-browser engine |
| **Getting Started** | [Installation](docs/getting-started/installation.md) • [5-Minute Quickstart](docs/getting-started/quickstart.md) • [Core Concepts](docs/getting-started/concepts.md) • [SDKs & Ingestion](docs/getting-started/sdks-and-ingestion.md) | Binary/Docker/Helm/Stateless S3 setup, Python/TS/Go/`clickhouse-driver`, OTLP, Flight SQL & PGwire |
| **Data Model & SQL** | [Data Types](docs/reference/data-types.md) • [Table Engines](docs/reference/table-engines.md) • [`system.*` Tables](docs/reference/system-tables.md) • [SQL Index](docs/guides/sql-reference.md) • [DDL](docs/sql/statements-ddl.md) • [ATQL & AI Queries](docs/sql/atql-and-ai-queries.md) | 28+ ClickHouse types, 6 MergeTree engines, 15 `system.*` tables *(note: `system.mutations`, `replicas`, and `clusters` are single-node compatibility views)*, 134+ functions, External Lakehouse, Rollup Views, Geo-Residency & `VERIFY COMPLIANCE` |
| **Interfaces & CLI** | [CLI (`trajectdb`)](docs/interfaces/cli-reference.md) • [HTTP, REST & MCP](docs/interfaces/http-rest-api.md) • [ClickHouse TCP `:9000`](docs/interfaces/clickhouse-native-tcp.md) • [PGwire, Flight SQL & OTLP](docs/interfaces/pgwire-and-flight-sql.md) | Every CLI subcommand, REST/MCP route, ClickHouse wire protocol & BI connectors |
| **Operations & Security** | [Private Publishing](docs/operations/private-publishing.md) • [Migrations](docs/operations/schema-migrations.md) • [Maintenance & Shard Split](docs/operations/maintenance-and-compaction.md) • [Backup & PITR](docs/operations/backup-restore-pitr.md) • [Enterprise Security & PQ Crypto](docs/operations/enterprise-security.md) | GHCR/PyPI/NPM workflows, `trajectdb migrate`, online compaction & shard splitting, atomic BLAKE3 backups, PQ crypto POST, KMS/HSM/TEE & SIEM |
| **Architecture & Benchmarks** | [Engine Internals](docs/architecture/engine-internals.md) • [Lossless Compression](docs/architecture/lossless-compression.md) • [200× Scale vs ClickHouse](docs/benchmarks/multi-agent-scale-vs-clickhouse.md) • [Real-World Datasets](docs/benchmarks/real-world-benchmarks.md) | `.tseg`/`.ctseg`/`BP128`/`ZDF3`/`SA02`/`CatalogV3`/Multi-Raft internals, all lossless codecs & full benchmark reports |

---

## Contributing & Verification Gates

**Automated CI Gates** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml), run on every push/PR to `main`):

- **Supply-Chain Security:** `cargo audit` & `cargo deny --all-features check advisories licenses bans sources` (`0` known RustSec vulnerability advisories in CI for the locked root `Cargo.lock` (`cargo deny` ignores the informational unmaintained notice `RUSTSEC-2026-0543` for `chrono` via `deny.toml`; `cargo audit` reports it as a warning; `fuzz/` is a separate crate and is not scanned); in one recorded run the job passed while `rustsec/audit-check` reported `3` warnings, [CI excerpt](benchmarks/raw/agy/console/supply_chain_audit.txt)).
- **Default `full` Clippy, Tests & Release Build:** `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --all-targets` (unit, DST, red-team regression, live `psql` TLS & Python `clickhouse-driver` TCP E2E), and `cargo build --locked --release`.
- **Server SDK E2E & Chaos:** Live Python, TypeScript, and Go SDK E2E suites plus `./deploy/benchmarks/soak_and_chaos.sh` (a single-`SIGKILL` recovery smoke test).
- **Container & Kubernetes Validation:** `helm lint deploy/helm/trajectdb --strict`, `helm template`, Docker image build validation, and Kubernetes YAML validation.

**Local & Release Verification** *(run locally / during release cuts outside default PR CI)*:

- **Edge & WASM Builds:** `--no-default-features --features edge`, `wasm32-unknown-unknown`, and Node+WASM E2E (`sdk/wasm/test_wasm_e2e.mjs`).
- **Native Edge SDKs:** Apple Swift 6, Android Kotlin+JNI, and C++20 RAII wrappers.
- **Structured Fuzzing:** 10 `cargo-fuzz` targets under `fuzz/fuzz_targets/` (`fuzz_clickhouse_tcp`, `fuzz_json_and_proto`, `fuzz_kmip_ttlv`, `fuzz_otlp_ingest`, `fuzz_pgwire`, `fuzz_pq_proofs_wire`, `fuzz_sql_parser`, `fuzz_tee_attestation`, `fuzz_tseg_ctseg`, `fuzz_video_gop`) plus in-tree deterministic fuzz tests.

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).
