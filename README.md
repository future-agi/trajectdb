<div align="center">

# TrajectDB

**Purpose-Built & Deeply Optimized for LLM / AI Agent Trajectories, Evals, Embeddings & Multimodal Robotics — with Full ClickHouse-Grade Arbitrary Tables & Zero-Rewrite Online Schema Flexibility**

*One static Rust binary • Zero external runtime dependencies • 0 CVEs • Disk-Paged Columnar `.ctseg` Arbitrary Tables (6 MergeTree Engines, 28+ ClickHouse Data Types, Zero RAM Ceiling) • Zero-Rewrite Online `ALTER TABLE` Schema Evolution on Custom Tables & Built-In `spans`/`scores` • Built-in SQL Migrations (`trajectdb migrate`) & Full Ops CLI (`doctor`/`query`/`shell`/`compact`/`check-table`/`backup`/`restore`) • 11 `system.*` Virtual Tables & `OPTIMIZE`/`VACUUM`/`CHECK TABLE`/`SHOW CREATE` • Pure-Rust ClickHouse Native TCP `:9000` (TLS 1.3 + Coordinator + 5,500+ Frame Fuzz-Hardened) • Unified Atomic BLAKE3 `BACKUP`/`RESTORE` • True Stateless S3 Server Mode • Incremental MVs & Dictionaries • `.tidx` (`TIX2`) FST Inverted Index (11.3 ms over 534 MiB code) • Streaming Multi-Raft HA • 16 bit-exact lossless codecs • OIDC/Cloud KMS/SIEM • OTLP, PGwire v3.0, Arrow Flight SQL, Apache Iceberg v2, LeRobot v3 & MCP*

[![CI](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml/badge.svg)](https://github.com/future-agi/trajectdb/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-future--agi.github.io%2Ftrajectdb-0ea5e9.svg)](https://future-agi.github.io/trajectdb/)
[![Release](https://img.shields.io/badge/release-v1.0.1-7c3aed.svg)](CHANGELOG.md)
[![Pure Rust](https://img.shields.io/badge/pure%20rust-1.88%2B%20%7C%200%20CVEs-16a34a.svg)](SECURITY.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-2563eb.svg)](LICENSE)

[**60-Second Quickstart**](#60-second-quickstart) • [**Why TrajectDB?**](#why-trajectdb) • [**Architecture**](#architecture) • [**16-Codec Lossless Engine**](#universal-16-codec-bit-exact-lossless-compression) • [**Verified Benchmarks**](#verified-real-world-benchmarks) • [**Features**](#full-feature-highlights) • [**Documentation Portal**](#documentation-portal)

</div>

---

## Why TrajectDB?

Modern AI labs, multi-tenant agent platforms, voice pipelines, and robotics fleets typically stitch together **six separate distributed systems** — an OLAP warehouse, a Postgres CDC bridge, a full-text search index, a vector database, a deduplicating blob store, and Spark/Iceberg ETL clusters — just to observe, evaluate, and train on agent trajectories.

TrajectDB is **purpose-built and deeply optimized for LLM / AI agent trajectories, evals, embeddings, and multimodal robotics — while giving you full ClickHouse-grade table & online schema flexibility (never restricted to a fixed telemetry stream)**. Create arbitrary disk-paged analytical tables alongside `spans`/`traces`/`scores`, evolve schemas online with zero historical rewrites, ingest semi-structured `JSON`/`Dynamic` payloads with automatic column promotion, and join freely across everything in one engine.

General-purpose databases break on AI agent and embodied workloads along **five physical axes**:

1. **Quadratic Multi-Turn Context Blowup (`O(N²)`):** Every turn of a 50-turn coding or tool-use agent re-sends the growing system prompt and conversation prefix. TrajectDB interns message prefixes in a checkpointed, disk-backed **BLAKE3 Merkle-DAG** (`64`-partition `DiskHashIndex` + 64 MiB `.tpak` S3 packfiles), cutting real `SWE-bench / SWE-smith` trajectories by **`12.41×`** (**`91.9%`** deduplicated — **`27.4%` smaller core `.tseg`+Merkle footprint than the source Parquet file!**).
2. **Dense Full-Text Search & Hyper-Sparse Multi-Tenant Schemas (`10M+` Global Keys):** TrajectDB pairs direct-seek **`SA02` 2,048 hot typed subcolumns** + 64-way BLAKE3 **`TB64`** overflow + **11 Split-Block Bloom/trigram skip indexes** + **O(1) Roaring `.tdv` Deletion Vectors** with a **Row-ID-Aligned Object-Storage FST + 128-Row FOR Block-Bitpacked Inverted Index (`.tidx` / `TIX2` Unicode case-folding, `TIX1`-compatible)** that executes unfiltered full-text `SEARCH_TEXT` across 534 MiB of dense `SWE-smith` code in **`11.32 ms` P50** (`15.71 ms` P99 — ~35× faster than SmithDB's published ~400 ms P50).
3. **ClickHouse-Grade Arbitrary Disk-Paged Tables, 28+ Types, Full Maintenance Suite & Wire Cutover:** Never locked into a rigid trace schema — create arbitrary **disk-paged columnar `.ctseg` tables** across all 6 MergeTree/Replicated engines (`MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, `VersionedCollapsingMergeTree`) and **28+ ClickHouse data types** (`Int8..128`, `UInt8..128`, `Decimal`, `FixedString`, `UUID`, `Date`/`Date32`/`DateTime`/`DateTime64`, `IPv4`/`IPv6`, `Enum8/16`, `Tuple`, `Array`, `Map`, `JSON`/`Dynamic`/`Variant`, `Vector`) with LZ4 compression, CRC32C, and per-column min/max zone maps (zero RAM ceiling). Run **zero-rewrite online `ALTER TABLE`** on **BOTH custom tables AND built-in `spans`/`scores`**, inspect everything via **11 `system.*` virtual tables** and `SHOW CREATE`/`CHECK TABLE`/`OPTIMIZE TABLE`/`VACUUM`, and operate production clusters cleanly with built-in **`trajectdb migrate`**, **`doctor`**, **`query`**, **`shell`**, **`compact`**, **`check-table`**, and **`backup`/`restore`/`verify-backup`** CLI subcommands. Paired with pure-Rust **ClickHouse Native TCP (`:9000`)** (TLS 1.3, Coordinator scatter-gather, CityHash128 + LZ4, live `clickhouse-driver`, **5,500+ frame adversarial binary fuzzing**), ClickHouse HTTP (`?param_*`, true typed JSON/JSONCompact `meta` even on 0-row results), incremental `AggregatingMergeTree` MVs, Dictionaries (`dictGet*`/`dictHas`), lossless arbitrary-string `span_id`/`trace_id`, mutable LWW **`EvalLsmStore` (`.tsst`)**, the resumable SQLite-checkpointed **[ClickHouse → TrajectDB migrator with `--shadow-diff`](deploy/migration/clickhouse_to_trajectdb.py)**, and the isolated **[Kubernetes Sandbox Validation Bundle](deploy/k8s-sandbox/README.md)**.
4. **Bit-Exact Lossless Vectors, Raw Visual Frames & Robotics Kinematics:** Lossy JPEG/MP4 degrades OCR, GUI click targets, and 16-bit depth maps; lossy vector quantization destroys `f32` weights needed for re-indexing or policy distillation. TrajectDB combines fast **1-bit RaBitQ + SQ8 HNSW** search with a **16-codec pure-Rust bit-exact lossless engine** (`TV01` vectors, `TI01` `YCoCg-R` images, `FD01`/`TD01` **484×–989×** temporal frame deltas, `FM01` FastCDC blobs with tenant-scoped ACLs).
5. **True Stateless S3 Server Mode, Streaming Multi-Raft HA, Unified Atomic `BACKUP`/`RESTORE` & Fortune-50 Security in One Binary:** Run either stateful **Multi-Raft per-shard quorum clusters** (`--multi-raft-*`, **Raft §9.6 Pre-Vote + §4.2.3 Leader Lease**, streaming v2 snapshots >512 MiB, cluster schema-evolution DDL broadcast, monotonic `FencingGuard`, durable `--wal-fsync-every 1` default, inter-shard mTLS) OR **true end-to-end Stateless S3 Server Mode** (`trajectdb serve --stateless-s3`, zero local `.wal`/`.tseg` files, `Sync`/`Async` durability, incremental delta manifests + compaction, inline TraceId Bloom pruning, S3-persisted KMS/RBAC/scores/catalog/extensions/tombstones) — with **unified atomic BLAKE3 `BACKUP`/`RESTORE`** across spans, `.ctseg` custom tables, incremental MVs, dictionaries, and built-in schema extensions, plus pure-Rust RS256-2048/HS256 OIDC SSO, AWS/GCP/Vault Cloud KMS envelope rotation (`TIXE`-encrypted `.tidx`), cross-tenant LWW isolation, and BLAKE3 hash-chained SIEM audit logs — in one static binary with **0 CVEs**.

---

## Architecture

```mermaid
flowchart LR
    Ingest["Ingest, BI & Enterprise Auth\nClickHouse Native TCP :9000 (TLS 1.3 + Fuzz-Hardened)\nClickHouse HTTP (?param_*, Typed JSON/JSONCompact)\nOTLP gRPC :4317 / HTTP :4318 (Lossless IDs)\nArrow Flight SQL • PGwire :5432 • Py/TS/Go • MCP\nOIDC RS256/HS256 • Lock-Free BLAKE3 Auth • Tenant RLS"]
    WAL["Multi-Raft HA, Stateless S3 & Unified Backup\nPer-Shard Raft Quorum + Streaming Snapshots v2\nCluster Schema-Evolution DDL & Custom-Table Replication\nStateless S3 Server Mode (Zero Local WAL/.tseg)\nUnified Atomic BLAKE3 BACKUP / RESTORE (All Stores)\nCloud KMS (AWS/GCP/Vault) • BLAKE3 SIEM Audit"]
    Storage["Petabyte Hybrid Storage & Disk-Paged Tables\n.tseg Columnar Spans (SA02 2,048 Hot + TB64 Tail)\n.ctseg Disk-Paged Custom Tables (LZ4 + Zone Maps)\nZero-Rewrite Online ALTER TABLE (Custom + spans/scores)\n.tidx (TIX2/TIXE) FST Index • Incremental MVs & Dicts\nDiskHashIndex + .tpak • .tdv • 16 Lossless Codecs"]
    Query["Vectorized SIMD & Coordinator Engine\nAVX2 / NEON 64-Row Bitmasks • 256 MiB CLOCK-LRU\nClickHouse SQL (ALTER/UPDATE, JSON/Dynamic, Lambdas)\nThompson NFA Regex • HLL++ • DDSketch • uniqExact\nCoordinator TCP/HTTP/Arrow IPC Gather & Shuffle\nCross-Tenant SpanLwwKey & Score LWW Deduplication"]
    Tiering["S3 / MinIO Zero-Copy Tiering\nIncremental Delta Manifests + Compaction + GC\nInline TraceId Bloom Pruning • Coalesced Range GETs\nProgressive Backward-in-Time Early-Stop Scan\nStateless LWW Compactors (Cross-Bucket Tombstones)\n.ttape WORM • Apache Iceberg v2 • LeRobot v3"]

    Ingest --> WAL
    WAL --> Storage
    Storage <--> Query
    Storage <--> Tiering
    Query -.->|Coalesced Range-GET| Tiering
```

---

## 60-Second Quickstart

### 1. Launch TrajectDB (Binary, Docker, Stateless S3, or Kubernetes Helm)

```bash
# Option A — Single Static Binary (Rust 1.88+, zero C/C++ toolchain)
cargo build --locked --release
./target/release/trajectdb quickstart   # Seeded demo + Web UI (:4318/ui) + PGwire (:5432)

# Full durable production server (HTTP :4318 + OTLP/Flight SQL gRPC :4317 + PGwire :5432 + ClickHouse Native TCP :9000)
./target/release/trajectdb serve \
  --data ./trajectdb_data \
  --bind 127.0.0.1:4318 \
  --grpc-bind 127.0.0.1:4317 \
  --pg-bind 127.0.0.1:5432 \
  --clickhouse-tcp-port 9000 \
  --wal-fsync-every 1 \
  --compression-profile balanced

# Or True End-to-End Stateless S3 Server Mode (zero local .wal/.tseg files!)
./target/release/trajectdb serve \
  --data ./ephemeral_scratch \
  --object-store s3://my-trajectdb-bucket \
  --stateless-s3 --stateless-s3-durability sync \
  --clickhouse-tcp-port 9000 \
  --bind 127.0.0.1:4318
```

```bash
# Option B — Docker (single node exposing gRPC :4317, HTTP :4318, PGwire :5432, ClickHouse TCP :9000, Health :8081)
docker build -t trajectdb:local .
docker run --rm -p 4317:4317 -p 4318:4318 -p 5432:5432 -p 9000:9000 -p 8081:8081 \
  -v trajectdb_data:/data trajectdb:local serve \
  --data /data --bind 0.0.0.0:4318 --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 --clickhouse-tcp-port 9000 --health-bind 0.0.0.0:8081 --allow-insecure-bind
```

```bash
# Option C — Elastic Multi-Shard Kubernetes Cluster (Multi-Raft HA or Stateless S3 + ClickHouse TCP :9000)
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  --namespace trajectdb --create-namespace \
  --set shards.replicas=8 \
  --set coordinator.replicas=2 \
  --set multiRaft.enabled=true \
  --set clickhouseTcp.enabled=true \
  --set objectStore.primary=true \
  --set objectStore.uri=s3://my-trajectdb-bucket \
  --set objectStore.useIrsa=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb
```

### 2. Ingest, Query (SQL / ClickHouse Dialect) & Store Lossless Media — Zero Lock-In

```bash
# 1. OpenTelemetry OTLP Drop-In (gRPC :4317 or HTTP :4318/v1/traces)
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4317"

# 2. ClickHouse Native TCP (:9000, pure-Rust CityHash128 + LZ4 + TLS 1.3) & ClickHouse HTTP Drop-In
python3 -c "from clickhouse_driver import Client; c = Client('127.0.0.1', port=9000, compression='lz4'); print(c.execute('SELECT count(), uniqExact(model) FROM spans FINAL'))"

curl -s "http://127.0.0.1:4318/?query=INSERT%20INTO%20observations%20FORMAT%20JSONEachRow" \
  --data-binary '{"trace_id":"550e8400-e29b-41d4-a716-446655440000","span_id":"01JEXAMP1EULIDSPAN00000001","project_id":"acme","user_id":"alice","model":"claude-sonnet-4","name":"plan_patch","kind":"LLM","status":"OK","cost_usd":0.015,"duration_ms":412.5,"attributes":{"customer.tier":"enterprise_vip"}}'

curl -s "http://127.0.0.1:4318/?param_tier=enterprise_vip&default_format=JSONCompact" \
  --data-binary "SELECT model, uniqExact(user_id) AS users, argMax(name, start_ns) AS latest_span, P95(duration_ms) AS p95_ms FROM spans FINAL PREWHERE attrs_string['customer.tier'] = {tier:String} GROUP BY model LIMIT 10"

# 3. Arbitrary Disk-Paged Custom Tables & Zero-Rewrite Online Schema Evolution (Custom Tables + Built-In spans/scores)
curl -s -X POST http://127.0.0.1:4318/api/v1/query -H 'Content-Type: application/json' \
  -d '{"query":"CREATE TABLE eval_runs (run_id String, model String, payload JSON, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (run_id) SETTINGS allow_extra_columns = 1"}'
curl -s -X POST http://127.0.0.1:4318/api/v1/query -H 'Content-Type: application/json' \
  -d '{"query":"ALTER TABLE eval_runs ADD COLUMN IF NOT EXISTS accuracy Float64 DEFAULT 0.0 AFTER model, RENAME COLUMN model TO model_id"}'
curl -s -X POST http://127.0.0.1:4318/api/v1/query -H 'Content-Type: application/json' \
  -d '{"query":"ALTER TABLE spans ADD COLUMN IF NOT EXISTS deployment_tier String DEFAULT '\''prod'\''"}'

# 4. Vectorized SQL Analytics + Row-ID-Aligned .tidx FST Full-Text Search
curl -s -X POST http://127.0.0.1:4318/api/v1/query \
  -H 'Content-Type: application/json' \
  -d '{"query":"SELECT trace_id, model, deployment_tier, duration_ms FROM spans WHERE SEARCH_TEXT('\''UnicodeDecodeError'\'') ORDER BY start_ns DESC LIMIT 50"}'

# 5. Bit-Exact Lossless Image Keyframe + Temporal Delta Chain (TI01 -> FD01/TD01)
FRAME0_B64=$(base64 < frame_000.rgba | tr -d '\n')
H0=$(curl -s -X POST http://127.0.0.1:4318/api/v1/media/image \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: cam-000' \
  -d "{\"width\":256,\"height\":256,\"pixel_format\":\"rgba8\",\"pixels_b64\":\"${FRAME0_B64}\"}" | jq -r '.media_hash')

FRAME1_B64=$(base64 < frame_001.rgba | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/media/image \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: cam-001' \
  -d "{\"width\":256,\"height\":256,\"pixel_format\":\"rgba8\",\"pixels_b64\":\"${FRAME1_B64}\",\"prev_frame_hash\":\"${H0}\"}"

# 6. Shift-Invariant FastCDC Multimodal Blob Store (FM01 + Tenant-Scoped ACLs + Magic-Byte Passthrough)
BLOB_B64=$(base64 < trace_artifact.bin | tr -d '\n')
BLOB_HASH=$(curl -s -X POST http://127.0.0.1:4318/api/v1/blobs \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: blob-001' \
  -d "{\"data_b64\":\"${BLOB_B64}\"}" | jq -r '.blob_hash')
curl -s "http://127.0.0.1:4318/api/v1/blobs/${BLOB_HASH}?raw=1" -o restored_artifact.bin

# 7. Built-in Schema Migrations, Maintenance, Introspection & Atomic Backups CLI
./target/release/trajectdb migrate plan     --dir ./migrations --url http://127.0.0.1:4318
./target/release/trajectdb migrate up       --dir ./migrations --url http://127.0.0.1:4318
./target/release/trajectdb migrate validate --dir ./migrations --url http://127.0.0.1:4318
./target/release/trajectdb doctor           --url http://127.0.0.1:4318
./target/release/trajectdb check-table      --url http://127.0.0.1:4318 --table spans
./target/release/trajectdb query            --url http://127.0.0.1:4318 --format table "SELECT database, name, engine FROM system.tables LIMIT 10"
./target/release/trajectdb backup           --url http://127.0.0.1:4318 --out ./backups/snap-01
./target/release/trajectdb verify-backup    --backup ./backups/snap-01
```

---

## Universal 16-Codec Bit-Exact Lossless Compression

TrajectDB ships a **100% pure-Rust, zero-CVE, 16-codec bit-exact lossless compression engine** (`--compression-profile fast|balanced|max_ratio` or `TRAJECTDB_COMPRESSION_PROFILE`, exposed live in `GET /api/v1/stats`). Every frame enforces pre-allocation zip-bomb bounds, hardware **CRC32C** validation, exact IEEE-754 bit preservation (including `-0.0`, subnormals, and custom `NaN` bit payloads), and end-to-end verification via `VERIFY INTEGRITY`.

| Modality / Domain | Pure-Rust Lossless Codecs *(All 16 Active in `/api/v1/stats`)* | Format / Wire Tag | Verified Live Result *(100% SHA-256 / Bit-Exact, `profile=balanced`)* |
| :--- | :--- | :---: | :--- |
| **Telemetry, Logs & Structured JSON** | **`LZ4-Fast`** (`lz4_fast`) • **`LZ4-HC`** (`lz4_hc`) • **`rANS`** (`rans`) • **`LzRans`** (`lz_rans`) • **`BWT+MTF+RLE+rANS`** (`bwt_mtf_rle_rans`) • **`Delta+rANS`** (`delta_rans`, + columnar `Delta+BitPack`) • **`RLE`** (`rle`) | `TC01` / `.tseg` | **`29.03×`** on 256 KiB JSON trace log (`262,144 B → 9,029 B`, `PUT 10.4 ms / GET 1.34 ms`); **`43.3×`** vs raw Azure GHCP JSONL (`.tseg` only); **`21.61×`** `BWT+MTF+RLE+rANS` in `MaxRatio` |
| **High-Cardinality Strings & Attributes** | **`FSST`** (`fsst`, VLDB 2020 — `O(1)` random access + compressed-domain `=`) + **BtrBlocks Adaptive Dict+RLE** + **Umbra 4B Prefix** | `FS01` / `\x00FSST` / `\x00LZR1` | **`4.81×`** (`FSST` `O(1)` lookup) to **`52.57×`** (`columnar_auto` `LZR1`) on 500 telemetry URLs; **`0.58–0.77 ms`** `ILIKE` over 5M spans |
| **Floats, Costs & Robotics Kinematics** | **`ALP`** (`alp`, SIGMOD 2024) • **`Chimp128`** (`chimp128`, VLDB 2022) + Gorilla XOR fallback | `\x00F64C` / `\x00ALP1` | Bit-exact decimal currency (`cost_usd`), latencies & 7-DoF robotics joint streams; **`2.8×`** vs Arrow / **`9.2×`** vs JSON on real LeRobot DROID (`.tseg`+Merkle `100.1 B/frame`) |
| **IEEE-754 Vectors & Embeddings** | **`Byte-Stream Split`** (`byte_stream_split`) • **`Bit-Shuffle`** (`bit_shuffle`) alongside 1-bit RaBitQ + SQ8 HNSW | `.thnsw` v3 (`THN3` + `TV01`) | **`1.16×`** on 256 × 128-dim `f32` embeddings (`131,072 B → 113,354 B`, **100% bit-exact IEEE-754** incl. `-0.0` preserved across cold restart!) |
| **Raw Images & Video / UI Sequences** | **`YCoCg-R` + PNG Adaptive Spatial** (`ycocg_r_png` + `LzRans`) • **Temporal Frame-Delta** (`frame_delta_td01`, Sub vs XOR, max depth `32`) | `TI01` / `FD01`+`TD01` | Keyframes: **`47.15×`** (`256×256 rgba8` UI: `5,560 B`), **`83.24×`** (`rgb8` camera: `2,362 B`), **`65.24×`** (`gray16` depth: `2,009 B`). Sequential +2%–3% deltas: **`515.02×`** (`509 B`) and **`484.6×–989.2×`** (`265–541 B`)! |
| **Multimodal Blobs & Pre-Compressed Media** | **`FastCDC`** (`fastcdc`, USENIX ATC 2016 Gear-hash chunking) • **Zero-CPU Magic-Byte Passthrough** (`raw` + CRC32C for PNG, JPEG, WebP, MP4, FLAC, Opus, PDF, Gzip, Zstd, Parquet) | `FM01` / `TC01` | **`92.9%` shift-invariant dedup (`14.36×`)** on 256 KiB binary with 37-byte prefix insert (`13/14` chunks deduped, `262,181 B → 18,254 B`); **`0.96×–0.99×`** zero-CPU bypass on PNG (`4,279 B`) & JPEG (`32,768 B`) |

> **Cold Restart & Bit-Exact Integrity Proof (`deploy/benchmarks/bench_lossless_codecs.py`):** Across a full process restart, **`5/5` FastCDC blobs** and **`7/7` raw images** (including a 4-hop `FD01`/`TD01` temporal delta chain) recovered **100% SHA-256 bit-exact**, and `VERIFY INTEGRITY` reported `healthy=true, corruptions=0, chunks_blake3=34, segments=1` in **`39.70 ms`**.

---

## Verified Real-World Benchmarks

Every measurement below was collected **live end-to-end over real HTTP/1.1 + JSON sockets** against the release binary (`target/release/trajectdb`, Apple Silicon `arm64`, 18 CPUs, local NVMe) with **SQL result caching explicitly bypassed** (`-- {qid}_{i}_{nonce}` unique per iteration and **`query_cache_hits_delta == 0`** asserted via `/api/v1/stats`).

### Table A — Real-World Public Datasets: Storage, Compression & Durable Ingest Footprint (`718,238` Real Records, Zero Synthetic Data)

Downloaded directly from upstream GitHub Releases and Hugging Face with byte-for-byte `Content-Length` and SHA-256 verification (zero synthetic fallback), measured end-to-end with `profile=balanced` and default durable `--wal-fsync-every 1`:

| Real Public Dataset *(100% Real Data)* | Real Records | Durable Ingest Rate *(`wal_fsync_every=1`)* | `.tseg` Columnar Size | **`.tidx` FST Index** | Merkle `chunks/` & Dedup | Total On-Disk & Ratio vs Raw JSON *(Incl. PITR WAL)* | Peak RSS *(Flush / Final)* |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- | :---: |
| **1. Azure GHCP Coding Agent 2026**<br>*(`ghcp_2026_06_06.tar.gz`, 19 segs, CC-BY)* | **`313,642`** spans<br>*(5,000 sess, 19,337 turns)* | **`27,723 /s`**<br>*(`11.31 s`; flush `0.59 s`)* | **`26.34 MiB`**<br>*(`43.3×` raw JSONL, `88.1 B/span`)* | **`73.04 MiB`** | `0.00 MiB` | **`99.98 MiB`** (`11.4×` raw JSONL / `2.25×` `224.7 MiB` ingested JSON)<br>*(`234.10 MiB` incl. WAL)* | `426.0 / 604.2 MiB` |
| **2. SWE-bench / SWE-smith**<br>*(`swe_smith_tool_0004.parquet`, 6 segs, 534 MiB text, MIT)* | **`83,252`** spans<br>*(3,012 multi-turn trajs)* | **`2,861 /s`**<br>*(`29.10 s`; flush `2.03 s`)* | **`10.84 MiB`** | **`166.24 MiB`** | **`43.01 MiB`**<br>*(**`12.41×`** / **`91.9%`** dedup on `534.0 MiB`)* | **`220.30 MiB`** (`2.83×` `623.4 MiB` ingested JSON; core `.tseg`+Merkle `53.85 MiB`)<br>*(`296.64 MiB` incl. WAL)* | `1,002.8 / 1,002.8 MiB` |
| **3. LeRobot v3.0 DROID 1.0.1**<br>*(`lerobot_droid_file_000.parquet`, 18 segs, Franka 7-DoF, Apache-2.0)* | **`321,344`** frames<br>+ **`2,606`** `SensorFrame`s | **`34,052 /s`** spans *(`9.44 s`)*<br>+ `290 /s` 1-frame SF *(`8.98 s`; flush `0.57 s`)* | **`30.59 MiB`**<br>*(`2.8×` 17-col Arrow, `100.1 B/frame`)* | **`76.52 MiB`** | `0.08 MiB`<br>*(+`0.98 MiB` `eval_lsm`)* | **`107.85 MiB`** (`2.62×` `282.5 MiB` ingested JSON)<br>*(`304.92 MiB` incl. WAL)* | `950.8 / 999.3 MiB` |

### Table B — Real-World Public Datasets: Detailed Cache-Bypassed Query Latencies (`cache_hits = 0`)

Every query below runs live over HTTP/1.1 with a unique per-iteration SQL nonce and `query_cache_hits_delta == 0` verified via `/api/v1/stats`. All latencies report measured **Cold / P50 / P99** (7 iterations: 1 cold + 6 warm cache-bypassed):

| Query | Dataset | Workload & SQL Pattern | Pruning / Index Path | Cold / **P50** / P99 |
| :--- | :--- | :--- | :--- | :---: |
| **T1** | Azure GHCP | Global Recent Spans (`ORDER BY start_ns DESC LIMIT 50`) | ZoneMap Top-K (`17/19`, `89.5%` pruned) | `8.14` / **`0.43 ms`** / `0.51 ms` |
| **T2** | Azure GHCP | Exact Session Lookup (`WHERE session_id = '...' LIMIT 50`) | `session_bloom` (`18/19`, `94.7%` pruned) | `5.75` / **`0.35 ms`** / `0.46 ms` |
| **T3** | Azure GHCP | Exact Rare HTTP Status (`attributes->'http.status_code' = 'RequestEntityTooLarge'`, `29` rows) | `attr_val_bloom` (`10/19`, `52.6%` pruned) | `4.93` / **`0.30 ms`** / `0.41 ms` |
| **T4** | Azure GHCP | Tool Substring (`name ILIKE '%replace_string%' AND CONTAINS(tool_name, 'file') LIMIT 50`) | Trigram Bloom + `.tidx` (`18/19`, `94.7%` pruned) | `4.66` / **`2.77 ms`** / `2.89 ms` |
| **T5** | Azure GHCP | Linear Regex (`attributes->>'tool.name' ~* '^tool_960e73fa'`, `36` rows) | Thompson NFA + `SA02` (`3/19`, `15.8%` pruned) | `9.59` / **`0.90 ms`** / `1.20 ms` |
| **T6** | Azure GHCP | Numeric Range (`duration_ms BETWEEN 5000 AND 30000 AND input_tokens > 50000 AND cached_pct > 80`) | Vectorized ALP + SIMD (`0/19` full scan) | `7.49` / **`0.67 ms`** / `0.72 ms` |
| **T7** | Azure GHCP | Hourly Multi-Series Graph (`toStartOfHour(start_ns)` + HLL++ + P50/P95 + Err%, `494` rows) | Vectorized HLL++ + DDSketch (`0/19`) | `20.27` / **`14.80 ms`** / `17.47 ms` |
| **T8** | Azure GHCP | LLM Latency Histogram (`WIDTH_BUCKET(duration_ms, 0, 20000, 10) WHERE kind = 'LLM'`) | Vectorized `WIDTH_BUCKET` (`0/19`) | `1.85` / **`1.35 ms`** / `1.47 ms` |
| **T9a / b / c** | Azure GHCP | Columnar Entity Rollups Top-20 (`traces` / `sessions` / `users` `ORDER BY span_count DESC`) | Lock-free columnar rollups (`0/19`) | **`72.65`** / **`15.50`** / **`19.78 ms`** *(P99: `76.25 / 16.57 / 23.79 ms`)* |
| **T10** | Azure GHCP | Global Attribute Search (`WHERE ANY_ATTR_CONTAINS('RequestEntityTooLarge')`, `29` rows) | `attr_trigram_bloom` + `.tidx` (`10/19`, `52.6%` pruned) | `16.04` / **`13.93 ms`** / `14.41 ms` |
| **T11** | Azure GHCP | Trace Tree (`GET /api/v1/traces/<id>/tree`, `35` spans) & Failure Clustering (`k=5`) | `trace_bloom` + `trace_index` / TF-IDF k-means | **`6.02 ms`** tree P50 • `547.47 ms` cluster |
| **S1** | SWE-smith | Exact Model + Resolved (`model = 'gpt-4o-2024-08-06' AND attributes->'resolved' = true LIMIT 50`) | ZoneMap + `SA02` typed bool (`5/6`, `83.3%` pruned) | `3.53` / **`0.38 ms`** / `0.46 ms` |
| **S2** | SWE-smith | Exact Rare Repo (`attributes->'repo' = 'pyca__pyopenssl' LIMIT 50`) | `attr_val_bloom` (`5/6`, `83.3%` pruned) | `3.36` / **`0.43 ms`** / `0.62 ms` |
| **S3** | SWE-smith | Repo Substring (`session_id ILIKE '%charset_normalizer%' AND CONTAINS(repo, 'charset') LIMIT 50`) | Trigram Bloom + `.tidx` (`5/6`, `83.3%` pruned) | `4.32` / **`2.41 ms`** / `3.05 ms` |
| **S4** | SWE-smith | Linear Regex (`attributes->>'instance_id' ~* 'pdfplumber\|exceptiongroup' LIMIT 50`) | Thompson NFA + `SA02` (`5/6`, `83.3%` pruned) | `7.84` / **`1.15 ms`** / `1.79 ms` |
| **S5** | SWE-smith | Numeric Range (`step_index BETWEEN 10 AND 40 AND patch_bytes > 2000 AND input_tokens > 1000`) | Vectorized `SA02` + SIMD (`0/6` full scan) | `3.69` / **`0.68 ms`** / `0.99 ms` |
| **S6** | SWE-smith | Multi-Series Rollup (`GROUP BY model, kind`, HLL++ + P50/P95 + Err%) | Vectorized HLL++ + DDSketch (`0/6`) | `10.85` / **`4.98 ms`** / `5.32 ms` |
| **S7a / b / c** | SWE-smith | Columnar Rollups (`traces` w/ child `repo` filter / `users` org Top-20 / `sessions` Top-20) | Lock-free columnar rollups (`0/6`) | **`9.37`** / **`2.87`** / **`9.62 ms`** *(P99: `10.15 / 3.12 / 11.90 ms`)* |
| **S8** | SWE-smith | Global Attribute Search (`WHERE ANY_ATTR_CONTAINS('pyopenssl') LIMIT 50`) | `attr_trigram_bloom` + `.tidx` (`5/6`, `83.3%` pruned) | `5.53` / **`2.21 ms`** / `2.62 ms` |
| **S9a** | SWE-smith | Trace-Scoped Full-Text (`trace_id = '...' AND SEARCH_TEXT('UnicodeDecodeError') LIMIT 20`) | `trace_bloom` + `.tidx` FST (`5/6`, `83.3%` pruned) | `5.42` / **`2.20 ms`** / `2.94 ms` |
| **S9b** | SWE-smith | High-Frequency Full-Text (`WHERE SEARCH_TEXT('import') LIMIT 10`) | `.tidx` FST postings + early-stop (`0/6`) | `47.48` / **`26.69 ms`** / `28.33 ms` |
| **S9c** | SWE-smith | Repo-Scoped Full-Text (`repo = 'jawah__charset_normalizer' AND SEARCH_TEXT('UnicodeDecodeError')`, `18` rows) | `.tidx` FST row-ID jump (`1/6`, `16.7%` pruned) | `15.68` / **`11.86 ms`** / `17.53 ms` |
| **S9d** | SWE-smith | **Global Unfiltered 534 MiB Full-Text (`WHERE SEARCH_TEXT('UnicodeDecodeError') LIMIT 50`)** | **`.tidx` FST + 128-row FOR bitpack (`1/6`, `16.7%` pruned)** | `24.00` / **`11.32 ms`** / `15.71 ms` |
| **S10** | SWE-smith | Trajectory Tree (`GET /api/v1/traces/<id>/tree`, `19` spans) & Unresolved Clustering (`k=5`) | `trace_bloom` + `trace_index` / TF-IDF k-means | **`5.58 ms`** tree P50 • `662.08 ms` cluster |
| **R1** | LeRobot DROID | Exact Robotics Lab (`WHERE model = 'PennPAL lab' LIMIT 50`) | ZoneMap + `model_bloom` (`17/18`, `94.4%` pruned) | `4.23` / **`0.38 ms`** / `0.42 ms` |
| **R2** | LeRobot DROID | Exact Teleoperator (`WHERE user_id = 'ah6fcd56' LIMIT 50`) | `user_bloom` (`17/18`, `94.4%` pruned) | `6.08` / **`0.34 ms`** / `0.55 ms` |
| **R3** | LeRobot DROID | Lab Substring (`attributes->'building' ILIKE '%Mila%' AND CONTAINS(model, 'Kitchen') LIMIT 50`) | Trigram Bloom (`17/18`, `94.4%` pruned) | `3.75` / **`0.70 ms`** / `0.81 ms` |
| **R4** | LeRobot DROID | Linear Regex (`attributes->>'building' ~* '^Bayes.*Kitchen' LIMIT 50`) | Thompson NFA + `SA02` (`17/18`, `94.4%` pruned) | `1.46` / **`0.63 ms`** / `0.73 ms` |
| **R5** | LeRobot DROID | 3D Kinematics Range (`ee_z BETWEEN 0.40 AND 0.65 AND gripper_pos > 0.5 AND reward > 0`) | Typed `SA02` ALP Float + SIMD (`0/18` full scan) | `1.71` / **`0.79 ms`** / `0.89 ms` |
| **R6** | LeRobot DROID | Lab Fleet Rollup (`GROUP BY model`, HLL++ episodes/collectors + `AVG(ee_z)` + P95 + Succ%, Top-15) | Vectorized HLL++ + DDSketch (`0/18`) | `19.46` / **`11.76 ms`** / `13.62 ms` |
| **R7a** | LeRobot DROID | Episode Step Histogram (`WIDTH_BUCKET(step_index, 0, 1000, 10)`) | Vectorized `WIDTH_BUCKET` (`0/18`) | `6.65` / **`2.14 ms`** / `2.24 ms` |
| **R7b** | LeRobot DROID | Filtered Joint-0 Histogram (`WIDTH_BUCKET(attributes->'j0', -2.5, 2.5, 10) WHERE model = 'Gates'`) | Shredded `SA02` ALP `WIDTH_BUCKET` (`0/18`) | `7.39` / **`0.69 ms`** / `0.90 ms` |
| **R7c** | LeRobot DROID | **Global 321K Joint-0 Histogram (`WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12)`)** | **Shredded `SA02` ALP `WIDTH_BUCKET` (`0/18`)** | `4.70` / **`0.89 ms`** / `1.08 ms` |
| **R8a / b / c** | LeRobot DROID | Columnar Rollups Top-20 (`traces` episodes / `users` teleoperators / `sessions`) | Lock-free columnar rollups (`0/18`) | **`5.62`** / **`4.88`** / **`5.42 ms`** *(P99: `6.56 / 5.10 / 8.82 ms`)* |
| **R9** | LeRobot DROID | Global Attribute Search (`WHERE ANY_ATTR_CONTAINS('PennPAL') LIMIT 50`) | `attr_trigram_bloom` + `.tidx` (`17/18`, `94.4%` pruned) | `14.38` / **`11.66 ms`** / `11.89 ms` |
| **R10a** | LeRobot DROID | Instruction Substring (`WHERE CONTAINS(output_text, 'windowsill') LIMIT 50`) | `.tidx` FST + row-ID jump (`17/18`, `94.4%` pruned) | `8.34` / **`2.81 ms`** / `3.14 ms` |
| **R10b** | LeRobot DROID | **Global 321K-Frame Full-Text (`WHERE SEARCH_TEXT('windowsill') LIMIT 50`)** | **`.tidx` FST pruning (`17/18`, `94.4%` pruned)** | `5.19` / **`3.46 ms`** / `4.64 ms` |
| **R10c** | LeRobot DROID | Instruction Substring (`WHERE CONTAINS(output_text, 'dishwasher') LIMIT 50`) | `.tidx` FST + row-ID jump (`15/18`, `83.3%` pruned) | `5.51` / **`2.28 ms`** / `2.61 ms` |
| **R11a / b** | LeRobot DROID | Native `sensor_frames` SQL (`GROUP BY episode_id` / Point Episode `step_index BETWEEN 0 AND 100`) | Native robotics LSM table (`2,606` frames) | **`18.78`** / **`19.02 ms`** *(P99: `22.05 / 23.80 ms`)* |
| **R12** | LeRobot DROID | Native LeRobot v3 Export (`GET /api/v1/robotics/episodes/<id>/lerobot`, `167` frames) & Clustering (`k=5`) | Native RLDS v3 exporter / TF-IDF k-means | **`18.94 ms`** export P50 • `1,511.91 ms` cluster |

> **Honest Architectural & Transparency Notes:**
> 1. **Durable WAL Default (`--wal-fsync-every 1`):** Batch span ingestion remains fast (**`27.7K/s`** GHCP, **`34.1K/s`** DROID) because each 200–1,000-span batch commits one WAL `fsync`. Single-record `POST /api/v1/robotics/frames` (`SensorFrame`) measures **`290/s`** (~3.4 ms APFS `fsync` per single-frame POST); use batch ingestion or `--wal-fsync-every N` when relaxed durability is desired.
> 2. **`.tidx` Storage Tradeoff:** Inline `.tidx` FST delivers millisecond-class full-text search (`2.28–11.86 ms` P50 on selective terms) at `73.0 / 166.2 / 76.5 MiB` on GHCP / SWE-smith / DROID (indexing every token across deduplicated prefixes on SWE-smith and stringified numeric attributes on DROID), while core `.tseg` + Merkle footprints stay ultra-compact (`26.34 / 53.85 / 30.67 MiB`). High-frequency common tokens (`'import'`, `S9b`: `26.69 ms` P50) pay modest FST posting-intersection overhead while point, exact, regex, and numeric queries stay sub-millisecond.
> 3. **Dataset Scope & Normalization:** Measured on Apple Silicon `arm64` (18 CPUs, NVMe) with `query_cache_hits_delta == 0`. DROID `.tseg` projects 17 Arrow columns (`85.87 MiB` Arrow → `30.67 MiB` `.tseg`+Merkle = `2.8×` Arrow / `9.2×` JSON); `SWE-smith` assigns monotonic timestamps and `chars // 4` token estimates; DROID `SensorFrame` uses placeholders for absent hardware fields (`battery_pct`, `thermal_c`, `vla_latency_ms`, 7th `ee_pose`). Full audit details live in [docs/benchmarks/real-world-benchmarks.md](docs/benchmarks/real-world-benchmarks.md).

### Table C — 5,000,000-Span FutureAGI Production Workload (`1× → 10× → 100×`, Q1–Q22, `cache_hits = 0`)

Multi-tenant enterprise workload (**1,000 enterprise projects, 100,000 end-users, 1,000,000 traces, 25,000 late-arriving eval scores**, 12+ nested `fi.*`/`gen_ai.*`/`customer.*` attributes per span):

- **Ingest & Storage at `100×` (`5,000,000` spans):** **`62,460 spans/s`** (`80.05 s`, 16 writers) • **`391.36 MiB`** `.tseg` across 291 segments (**`82.1 B/span`**, **`9.9×`** vs `3,878.0 MiB` raw JSON) • Peak RSS **`675.5 MiB`** post-flush / **`1,431.2 MiB`** across all 22 query classes • **`0` cross-tenant RLS leaks**.

| Query | Production Query Class *(5,000,000 Spans, SQL Cache Bypassed)* | `1×` (`48k`) P50 | `10×` (`496k`) P50 | **`100×` (`5M`) Cold / P50 / P99** | Engine Mechanism & Pruning |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Q1** | Global Paginated Top-50 (`ORDER BY start_ns DESC LIMIT 50`) | `0.35 ms` | `0.31 ms` | `3.86` / **`0.67 ms`** / `0.89 ms` | ZoneMap Segment-Order Top-K (**`99.7%` pruned**) |
| **Q2** | Single-Tenant Top-50 (`proj_0042`) | `0.27 ms` | `0.44 ms` | `30.29` / **`2.26 ms`** / `3.47 ms` | Top-K + Compact Dict Attr (`84.9%` pruned) |
| **Q4** | Exact Custom Attribute (`attributes->'customer.tier' = 'enterprise_vip'`) | `0.15 ms` | `0.18 ms` | `6.83` / **`0.62 ms`** / `0.71 ms` | Split-Block `attr_val_bloom` (**`99.7%` pruned**) |
| **Q5** | Nested ALP Float Attr + Cost (`temperature > 0.7 AND cost > 0.005`) | `0.33 ms` | `0.49 ms` | `41.88` / **`2.48 ms`** / `4.07 ms` | Typed `SA02` ALP Float + 64-row SIMD bitmask |
| **Q6 / Q9** | Substring `ILIKE` on Shredded Attr / Span Name | `0.38 / 0.16 ms` | `0.38 / 0.16 ms` | **`0.77 ms`** / **`0.58 ms`** | Split-Block trigram Blooms (**`99.7%` pruned**) |
| **Q7 / Q8** | Exact End-User (`=`) / Substring End-User (`ILIKE`) | `0.26 / 1.71 ms` | `0.20 / 1.48 ms` | **`0.77 ms`** / **`1.88 ms`** | `user_bloom` (`95.5%`) / `trigram_bloom` (**`99.7%`**) |
| **Q10 / Q11** | Tenant Multi-Model `IN` / Global Full-Fleet `GROUP BY model` (5M rows) | `0.35 / 0.57 ms` | `0.42 / 1.34 ms` | **`2.23 ms`** / **`9.89 ms`** | AVX2/NEON SIMD (**`505M rows/sec`** on Q11!) |
| **Q12** | Global `O(1)` ZoneMap KPI (`COUNT, MIN/MAX`) | `0.25 ms` | `0.29 ms` | `1.20` / **`0.68 ms`** / `0.84 ms` | Zero-scan segment metadata short-circuit |
| **Q13** | Single Trace Tree (`GET /api/v1/traces/<id>/tree`) | `6.21 ms` | `6.13 ms` | `7.14` / **`6.09 ms`** / `6.54 ms` | `trace_bloom` + `O(log T)` `trace_index` + 1-RG skip |
| **Q14 / Q15** | Late Eval Rollup (25k scores) / Autocomplete · CH HTTP · Tenant RLS | `4.14 / 4.9–6.5 ms` | `21.37 / 4.5–6.1 ms` | **`57.77 ms`** / **`6.80 · 4.86 · 7.16 ms`** | Mutable LWW `EvalLsmStore` • **`0` RLS leaks** |
| **Q16** | Hourly Multi-Series Graph (`DATE_TRUNC` + HLL++ + P95 + Err%) | `0.53 ms` | `0.74 ms` | `27.92` / **`23.21 ms`** / `24.66 ms` | Vectorized HLL++ + DDSketch (`90` time-series rows) |
| **Q17** | Latency Histogram (`WIDTH_BUCKET`) | `0.32 ms` | `0.38 ms` | `9.00` / **`0.87 ms`** / `1.10 ms` | Core vectorized equi-width histogram bucketing |
| **Q18** | Linear-Time Regex (`~*`) + `ANY_ATTR_CONTAINS` | `10.46 ms` | `11.95 ms` | `12.22` / **`7.38 ms`** / `8.36 ms` | Thompson NFA + streaming `SA02` (**`99.7%` pruned**) |
| **Q19** | Eval Semi-Join (`trace_id IN (SELECT ... FROM scores)`) | `4.57 ms` | `19.73 ms` | `60.94` / **`53.25 ms`** / `60.95 ms` | Strict SQL 3VL semi-join (`82.8%` pruned) |
| **Q20 / Q21** | Columnar `traces` Rollup / `users` Top-20 Spend (RLS) | `6.28 / 6.26 ms` | `6.13 / 6.14 ms` | **`50.74 ms`** / **`45.05 ms`** | Lock-free columnar entity rollups + RLS isolation |
| **Q22** | Attribute Values Dict / RLS Entity Clustering | `6.07 / 111 ms` | `6.23 / 1,118 ms` | **`6.08 ms`** / `1,199.02 ms` | Direct `SA02` dict scan + anti-starvation RLS clustering |

### Table D — Custom Multi-Node 60s 3-Shard `SIGKILL` Chaos/Soak Oracle Harness (**PASS**)

Verified live by our custom multi-node `SIGKILL` chaos/soak oracle harness ([deploy/chaos/chaos_soak_runner.py](deploy/chaos/chaos_soak_runner.py)) using an external SQLite write oracle, concurrent writers & Q1–Q22 readers, active `FLUSH`/`COMPACT` cycles, repeated hard `SIGKILL` (`kill -9`) crashes, and full post-soak `VERIFY INTEGRITY` scrubbing:

| Chaos & Durability Metric *(3 Shards + Coordinator, 60s Active Chaos)* | Measured Verification Result |
| :--- | :--- |
| **Overall Verdict & Post-Soak Audit Speed** | **`PASS`** (`failures = []`, total elapsed `64.5 s` — post-soak flush + 130K-span SQLite audit + 3-shard `VERIFY INTEGRITY` in **`4.5 s`**) |
| **Zero-Loss Write-Oracle Durability Audit** | **`118,740`** acked spans (`29,784` traces) • `130,118` durable spans across shards `[34,224, 45,610, 50,284]` → **`0` lost spans, `0` lost traces** |
| **Live Hard Crashes (`SIGKILL`) & Compactions** | **`4` `SIGKILL` kills** (`shard-0/1/2/0`) recovered in **`59.1 ms` – `1,674.7 ms`** + **`7` live compactions** |
| **Cross-Shard Bit-Rot & Checksum Scrubbing** | **`3/3` shards `VERIFY INTEGRITY`: `all_shards_healthy = true`, `corruptions = 0`** |
| **Concurrent Reads Under Active `SIGKILL`** | **`1,954` queries OK** • **P50 `12.17 ms`** • P95 `94.32 ms` • P99 `153.88 ms` |
| **Bounded Memory Across All 4 OS Processes** | **`bounded = true`**: cold start `146.1 MiB` • post-warmup `337.2 MiB` • peak `1,067.9 MiB` • final `1,062.6 MiB` (`<= 1,685.8 MiB` ceiling) |

- **Additional Verified Scale Benchmarks:** `100,496 spans/s` peak 1M-span ingest (`53.9 B/span`), `24.99×` 50-turn Merkle dedup (`96.0%` refs saved), `100k` unique global custom keys (`0.50 ms` P50), Apache Iceberg v2 export at **`314,044 rows/s`**, and `3 → 4` live zero-downtime RCU shard rebalance with `0` lost acks.

### Reproduce Every Benchmark Locally

```bash
# Build the hardened release binary once
cargo build --locked --release

# 1. All 3 real-world public datasets (Azure GHCP 2026 + SWE-smith + LeRobot DROID 1.0.1)
uv run --python 3.12 --with pyarrow python3 deploy/benchmarks/bench_real_world_datasets.py --binary target/release/trajectdb

# 2. Live 60s 3-shard custom SIGKILL chaos/soak oracle (or deploy/chaos/k8s-72h-soak-job.yaml on EKS/GKE)
python3 deploy/chaos/chaos_soak_runner.py --binary target/release/trajectdb --duration-secs 60 --shards 3 --kill-interval-secs 12

# 3. Live 16-codec lossless multimodal HTTP benchmark (FastCDC, TI01/FD01 images, TV01 vectors + cold restart)
python3 deploy/benchmarks/bench_lossless_codecs.py

# 4. 1x -> 10x -> 100x (5,000,000-span) Q1-Q22 FutureAGI production workload
python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py --scales 1x,10x,100x

# 5. Live 7-gate end-to-end sandbox validation (28 migrations, ClickHouse TCP, Multi-Raft SIGKILL, Stateless S3, Backup/Restore, 60s soak & production query builders)
python3 deploy/sandbox/run_full_sandbox_validation.py --bin ./target/release/trajectdb
```

---

## Full Feature Highlights

- **Full Maintenance Suite, Built-In SQL Migrations CLI, 11 `system.*` Virtual Tables & 28+ ClickHouse Types (`src/storage/{migrations,custom_tables}.rs`, `src/bin/trajectdb.rs`, `src/query/{parser,executor}.rs`):**
  - **Complete Operations & Migrations CLI (`trajectdb`):** Built-in `trajectdb migrate {plan|up|status|validate}` (BLAKE3 checksum drift detection, idempotent tracking in `schema_migrations.json` + Stateless S3 sync), `backup`, `restore`, `verify-backup`, `doctor` (deep CRC32C/AEAD health report across all tables, parts & migrations), `query` (`table|json|tsv|csv` & `-f file.sql`), interactive `shell` (`\dt`, `\d <table>`, `\l`, `:stats`), `compact [--table <name>]`, and `check-table --table <name>` — backed by RBAC-gated HTTP admin APIs (`/api/v1/admin/{migrations,doctor,backup,compact}`).
  - **Maintenance & Administration SQL:** `OPTIMIZE TABLE <name> [FINAL] [DEDUPLICATE]`, `VACUUM [TABLE <name>]`, `CHECK TABLE <name>` (verifying `.tseg`/`.tidx`/`.tdv`/WAL & `.ctseg`/`.wal` CRC32C + LZ4 checksums), `SHOW CREATE [TABLE|VIEW|DICTIONARY] <name>`, `CREATE/DROP DATABASE`, `SHOW DATABASES`, `USE <db>`, `SHOW PROCESSES`, `KILL QUERY WHERE query_id = '...'`, and all 7 `SYSTEM` admin commands (`FLUSH LOGS`, `STOP MERGES`, `START MERGES`, `RELOAD DICTIONARIES`, `COMPACT`, `DROP MARK CACHE`, `SYNC REPLICA`), with Coordinator cluster DDL broadcast.
  - **All 11 `system.*` Virtual Introspection Tables:** Lock-free queryable `system.tables`, `system.columns`, `system.parts`, `system.metrics`, `system.settings`, `system.processes`, `system.query_log`, `system.dictionaries`, `system.mutations`, `system.replicas`, and `system.migrations` with full `WHERE`/`ORDER BY`/`LIMIT` support.
  - **All 28+ ClickHouse Data Types & 6 MergeTree Engines:** Full first-class support for `Int8..128`, `UInt8..128`, `Float32/64`, `Decimal(P,S)` (`Decimal32/64/128`), `Bool`, `String`, `FixedString(N)`, `UUID`, `Date`, `Date32`, `DateTime(tz)`, `DateTime64(P, tz)`, `IPv4`, `IPv6`, `Enum8`/`Enum16`, `LowCardinality`, `Nullable`, `Array`, `Map`, `Tuple`, `JSON`, `Dynamic`, `Variant(...)`, `AggregateFunction`, `SimpleAggregateFunction`, and `Vector(N)` across `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, and `VersionedCollapsingMergeTree` (`Replicated*`), plus column/table DDL (`DEFAULT`, `MATERIALIZED`, `ALIAS`, `EPHEMERAL`, `CODEC(...)`, `TTL`, `COMMENT`, inline/altered `INDEX` & `PROJECTION`).
  - **Isolated Kubernetes Sandbox & 7-Gate Validation (`deploy/k8s-sandbox/`, `deploy/sandbox/run_full_sandbox_validation.py`):** Production-isolated Kustomize + Helm staging bundle (`NetworkPolicy` blocking RFC1918 production CIDRs, ephemeral ClickHouse replay StatefulSet, scheduled `--shadow-diff` CronJob, chaos soak Job) paired with a reproducible 7-gate live validation runner (Gates A–G, including live production query-builder parity over Native TCP `:9000`).
- **Disk-Paged Columnar `.ctseg` Arbitrary Tables & Zero-Rewrite Online Schema Evolution (`src/storage/custom_tables.rs`, `src/engine.rs`, `src/query/{parser,executor}.rs`):**
  - **Zero-RAM-Ceiling Arbitrary Tables:** Bounded memtable (`65,536` rows default) auto-flushing into immutable LZ4-compressed `.ctseg` segments (`CTSG` v1 + per-block CRC32C) under `custom_tables/<table>/seg_*.ctseg` with stable `col_id` directories and **per-column min/max zone maps** (`scan_rows_filtered` skips non-matching segments and reads only projected column blocks). Supports all 6 MergeTree/Replicated engines (`ON CLUSTER`, ZooKeeper args, `AggregateFunction`/`SimpleAggregateFunction`, dynamic `DEFAULT` expressions, crash-safe WAL/segment recovery, and corrupt-file quarantine).
  - **Zero-Rewrite Online `ALTER TABLE` on BOTH Custom Tables & Built-In `spans`/`scores`:** Multi-action ClickHouse `ALTER TABLE <table> [ON CLUSTER <c>] ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` (`FIRST` / `AFTER <col>`, `IF [NOT] EXISTS`, `DEFAULT <expr>`), `ALTER TABLE UPDATE ... WHERE`, `ALTER TABLE DELETE WHERE`, Postgres-style `UPDATE <table> SET ... WHERE`, `RENAME TABLE`, and `TRUNCATE TABLE`. Historical `.ctseg` segments materialize defaults/type coercions on read without rewriting past data; built-in `spans`/`scores`/`annotations` extensions persist via `BuiltinColumnExtension` (`builtin_schema_extensions.json` + Stateless S3 sync), survive `RENAME COLUMN` via stable `attr_key`, and replicate across Coordinator & Multi-Raft (`ExecuteDdl`).
  - **Semi-Structured `JSON` / `Dynamic` & Automatic Extra-Column Promotion:** Native `JSON` / `Object('json')` / `Dynamic` / `Variant(...)` column types, `SETTINGS allow_extra_columns = 1` (default), dot-path nested JSON & array indexing (`payload.items.0.name`), and seamless automatic promotion of undeclared extra fields when formalized via `ALTER TABLE ADD COLUMN`.
- **Pure-Rust ClickHouse Native TCP Protocol (`:9000`, `src/server/clickhouse_tcp.rs`):** First-class `--clickhouse-tcp-port` (`TRAJECTDB_CLICKHOUSE_TCP_PORT`, Helm `clickhouseTcp.enabled`) on both storage nodes and the distributed Coordinator (`CoordinatorClickHouseHandler`), implementing ClickHouse Native TCP wire framing with pure-Rust **CityHash128 + LZ4** block compression, **TLS 1.3** (`rustls::ServerConfig` + non-loopback bind guard), live **`clickhouse-driver`** compatibility, full ClickHouse type coverage (lossless `UInt64`, `Int128`/`UInt128`, `Decimal(P,S)`, `Enum8`/`Enum16`, `IPv4`/`IPv6`, `Tuple`, `Array`, `Map`, `Nullable`, `LowCardinality`, `AggregateFunction`, plus clean wire serialization for `JSON`/`Dynamic` and dynamic built-in `spans`/`scores` extension columns), **live per-query re-authorization** (revoked API keys fail immediately with `Code: 516`), **verified by 5,500+ frame deterministic adversarial binary fuzzing** (incremental bounded reads, connection-storm resilience, zero panics/OOMs/hangs, `active_connections == 0`), strict DoS bounds (`MAX_TYPE_NESTING_DEPTH = 16`, `MAX_ELEMENTS_PER_BLOCK = 1_000_000`, `MAX_QUERY_DECODED_BYTES = 64 MiB`, read-only `Client::Data` rejection, RAII connection slot guards), zero API-key leakage in audit logs, and `__trajectdb_raw_*` anti-spoof protection.
- **Unified Atomic BLAKE3 `BACKUP` / `RESTORE` (`src/storage/backup.rs`, `src/engine.rs`):** Single consistent point-in-time snapshot that flushes spans/WAL/indexes, disk-paged `.ctseg` custom tables, and incremental MVs before recursively snapshotting all stores — spans (`.tseg`/`.tdv`/`.tidx`), Merkle `chunks/`, `.thnsw` vectors, `eval_lsm/`, RBAC & KMS `envelopes.json`, disk-backed `custom_tables/` (`.ctseg`/`.wal`), incremental `mv_states/`, `dictionaries/`, and `builtin_schema_extensions.json`. Verifies BLAKE3 hashes, file sizes, and counts before mutating target directories, writes via atomic `.restore.tmp` + `sync_data` + rename, and removes stale files/directories so deleted objects never resurrect.
- **True End-to-End Stateless S3 Server Mode (`trajectdb serve --stateless-s3`, `src/storage/stateless_ingest.rs`, `src/engine.rs`):** Wired end-to-end into `trajectdb serve` with `--stateless-s3-durability sync|async` (`Sync` default) and `--stateless-s3-snapshot-every N` (Helm `statelessS3.*`) — **zero local `.wal` or `.tseg` files**, incremental delta manifests + atomic compaction (`compact_segments()`/`compact_all_segments()`), server-side `LastModified` orphan GC, **inline TraceId Bloom pruning (`trace_bloom_b64`)** skipping non-matching S3 segments with zero S3 GETs, full S3 state object persistence under `stateless_state/` (**KMS envelopes `kms_envelopes.json`, RBAC roles/RLS `rbac_state.json`, scores `scores_state.json`, recursive MV/dictionary/custom-table `.ctseg` catalog `catalog_bundle.json`, built-in schema extensions `builtin_schema_extensions.json`, and `is_deleted` tombstones**), fail-closed `auth_required` startup protection, `Async` background timer flush, 3-phase off-lock S3 flush, and 64 MiB `.tpak` batched Merkle packfiles (~4,000× fewer S3 PUTs).
- **Incremental `AggregatingMergeTree` MVs & ClickHouse Dictionaries (`src/storage/{materialized_views,dictionaries}.rs`):**
  - **Incremental Materialized Views:** `CREATE MATERIALIZED VIEW ... [TO <target>] [POPULATE] AS SELECT ...` with O(batch) CRC32C-verified `.wal` delta frames + atomic `.bin` v2 checkpoints, per-MV `POPULATE` backfill without double-counting sibling MVs, nested `*State(...)` expressions & `toStartOfInterval`, `*Merge` query combinators, idempotent LWW dedup + higher-version/tombstone retraction, crash-safe WAL replay watermark (`mv_watermark.lsn`), and strict `spans` tenant RLS enforcement.
  - **ClickHouse Dictionaries:** `CREATE`/`DROP DICTIONARY`, `SYSTEM RELOAD DICTIONARY`, `dictGet`/`dictGetOrDefault`/`dictHas` with tenant RLS scoping, `LIFETIME` TTL auto-refresh, and hardened admin-only allowlisted bounded (`<= 32 MiB`) `FILE` sources (canonical path check rejecting symlinks/FIFOs outside the allowlist, parsed outside locks).
- **Lossless Arbitrary-String IDs, Cross-Tenant LWW Isolation & First-Class ClickHouse SQL (`src/model/{ids,span,eval}.rs`, `src/query/{parser,executor}.rs`, `src/server/routes.rs`):**
  - **Lossless IDs:** Preserves arbitrary non-hex `span_id`, `trace_id`, and `parent_span_id` strings (dashed UUIDs, ULIDs, FutureAGI `ObservationSpan.id`, OTLP JSON & Protobuf raw IDs) end-to-end with **zero overhead for canonical OTel hex IDs** and `__trajectdb_raw_*` anti-spoof rejection/stripping across HTTP, TCP, OTLP, and custom tables.
  - **Cross-Tenant LWW & Compaction Safety:** Shared canonical `lww_winner_replaces` tie-breaker + cross-tenant `SpanLwwKey` + tenant-scoped `EvalScoreLwwKey` & scoped deterministic score IDs + Coordinator pre-quorum cross-tenant score write gate, plus `ColumnarStore::compact_all` versioned LWW and cross-bucket compact tombstone retention (`7d` default TTL) preventing deleted-row resurrection.
  - **ClickHouse SQL & HTTP Compatibility:** Full production query-builder compatibility including **134 newly added ClickHouse functions** across Aggregates & Combinators (`any`, `anyLast`, `anyIf`, `anyLastIf`, `minIf`/`maxIf`/`minOrNull`/`maxOrNull`, `uniqIf`, `quantile*If`, `quantiles*`, `groupArrayIf`/`groupUniqArrayIf`, `stddevPop`/`stddevSamp`/`varPop`/`varSamp`, `*IfMerge`/`*MergeIf`, inline subquery `*State` → outer `*Merge`, and `argMin`/`argMax OVER (PARTITION BY ...)`), Arrays/Tuples/Maps (`tupleElement`, `tupleConcat`, `arrayConcat`/`Distinct`/`Compact`/`Flatten`/`Slice`/`Push*`/`Zip`/`Enumerate`/`Sum`/`Min`/`Max`/`Avg`/`Sort`/`ReverseSort`/`Split`/`Fold`, `range`, `indexOf`, `countEqual`, `arrayStringConcat`, `map`, `mapFilter`), Strings & Regex (`positionCaseInsensitiveUTF8`, `substringUTF8`, `multiSearchAny*`, `replaceOne`/`replaceAll`, `extract`/`extractAll`, `countMatches`/`countSubstrings*`, `notLike`/`notILike`, `trim*`), JSON (`JSONLength`, `JSONType`, `JSONExtract*`, `simpleJSONExtract*`, `simpleJSONHas`, `toJSONString`), Date/Time (`fromUnixTimestamp*`, `formatDateTime`, `parseDateTimeBestEffort*`, `toStartOfTenMinutes`/`Month`, `toMonday`, `toRelativeDayNum`, `toYYYYMM`/`DD`, `today`/`yesterday`, `add*`/`subtract*`), and Math/Null/Types/Hashing/Dicts/System (`intDiv*`, `isNaN`/`isFinite`/`isInfinite`/`ifNotFinite`, `toNullable`/`assumeNotNull`, `sipHash64`, `toDecimal*`, `toInt32*`/`toUInt32*`/`toUUID*`, `dictGetOrNull`, `currentDatabase`, `hostName`), plus modern ClickHouse syntax (`expr::Type`, 2-arg `CAST(expr, 'Type')`, typed JSON paths `col.path.sub.:Type`, postfix `.1`/`.2` 1-based tuple access & `[expr]` subscripts, lexicographical tuple keyset comparisons, `GLOBAL [NOT] IN`, `EXPLAIN ESTIMATE`, `SELECT * EXCEPT (...)`, `UNION DISTINCT`, `GLOBAL`/`ANY`/`ALL`/`SEMI`/`ANTI`/`ASOF` JOIN modifiers, `[LEFT|INNER] ARRAY JOIN`, lambdas, and post-aggregate `arrayJoin(groupArray(...))`), hard errors on all unknown SQL functions, **true typed JSON/JSONCompact `meta` even on 0-row results**, `?param_*` substitution, HTTP Basic/`X-ClickHouse-*` auth, and resumable SQLite-checkpointed **[deploy/migration/clickhouse_to_trajectdb.py](deploy/migration/clickhouse_to_trajectdb.py)** (`--resume` & `--shadow-diff`).
- **Row-ID-Aligned Object-Storage FST Inverted Index (`.tidx` / `TIX2` Unicode + KMS `TIXE`, `src/storage/fst_index.rs`):** Dual-granularity (word tokens + 3-grams, zero 32K Bloom saturation) front-coded 64-term dictionary blocks + 128-row FOR block-bitpacked delta postings with galloping skip-pointer intersection, literal `.tseg` `row_idx: u32` alignment, **Unicode case-folding (`TIX2`)** with seamless `TIX1` backward compatibility (and safe scan fallback on legacy `TIX1` non-ASCII edge cases), `.tdv` live-row masking, **KMS/AEAD-encrypted `.tidx` (`TIXE` envelope bound to `tidx:{seg_id}`)**, and **coalesced S3 Range GETs** (`5×` fewer GETs) — delivering **`11.32 ms` P50** unfiltered `SEARCH_TEXT` across 534 MiB of dense code (`15.71 ms` P99) and **`3.46 ms` P50** (`94.4%` segment-pruned) across 321K robotics frames.
- **Streaming Multi-Raft HA, Raft §9.6 Pre-Vote + §4.2.3 Leader Lease, Monotonic Fencing & Durable Defaults (`src/cluster/multi_raft.rs`, `src/bin/trajectdb.rs`, `deploy/helm/`):** First-class `--multi-raft-*` CLI & Helm flags (`multiRaft.enabled`, durable `--wal-fsync-every 1` default), **Raft §9.6 Pre-Vote + §4.2.3 Leader Lease** preventing disruptive lagging-follower elections and false-positive CheckQuorum self-demotions across snapshot compaction, **disk-backed Streaming Multi-Raft Snapshots v2** (`<= 4 MiB` LZ4 chunks in versioned immutable snapshot directories streamed incrementally in constant memory, removing the 512 MiB cap while preserving v1 compat, keyed by `SpanLwwKey`), score quorum replication (`IngestScoreBatch` with tenant enforcement), Cluster DDL & custom-table replication, monotonic `FencingGuard` epoch tokens, `ShardLeaderRouter` failover, and inter-shard mTLS.
- **Petabyte Disk-Backed Storage & O(1) Roaring `.tdv` Deletion Vectors (`src/storage/{disk_index,deletion_vec,columnar_seg}.rs`):** Checkpointed (`checkpoint.meta`) 64-partition `DiskHashIndex` for O(tail) fast boot, bounded `max_mmap_segments` (`4,096`) + wired 48-byte `LazySegmentCatalog` (`catalog.zidx`), and **O(1) Roaring `.tdv` Deletion Vectors** executing SQL/GDPR/TTL deletes without rewriting `.tseg` (physically reclaimed on `COMPACT`/`VACUUM`, retention tiering, rebalance, and S3 publish).
- **Coordinator Arrow IPC Gather / Hash-Partitioned Shuffle (`src/cluster/shuffle.rs`, `POST /api/v1/internal/shuffle`):** Streams Arrow IPC RecordBatches across shards with replica failover, HTTP 413 budgets, RBAC/RLS enforcement, and optional mTLS — enabling cross-shard `JOIN`s (`spans JOIN scores`, `traces JOIN scores`, `spans JOIN memories`, CTEs) and cross-shard `users`/`conversations` post-merge `WHERE`, `COUNT(*)`, weighted `avg_score`/`pass_rate`, and merged `HllSketch` `conversation_count`.
- **Fortune-50 Enterprise Security (`src/security/{mod,enterprise}.rs`):** Lock-free `O(1)` BLAKE3 `AuthLookupCache`, fail-closed `auth_required` + restart-safe `--api-keys-file` loading, duplicate API-key rejection across distinct roles, Coordinator pre-quorum RBAC + cross-tenant score & trace-ownership write gates, per-session `thread_local!` `SET ROLE`, atomic tenant write-scope RLS across spans/scores/custom tables/OTLP/CH-HTTP/CH-TCP, pure-Rust RS256-2048 & HS256 OIDC SSO with explicit `admin_roles`/`write_roles` allowlists, AWS/GCP/Vault/Local Cloud KMS envelope rotation, dedup-preserving `MediaAclStore` (`403` isolation), and BLAKE3 hash-chained SIEM audit logs (JSONL + CEF).
- **BI Ecosystem, Robotics, Voice AI & Multimodal Native:** Standard **Apache Arrow Flight SQL** (`:4317`), **PGwire v3.0** Grafana/Superset/DataGrip catalog parity + 20-panel Grafana dashboard ([deploy/grafana/](deploy/grafana/trajectdb-overview-dashboard.json)), SQL 3VL + Thompson NFA regex + HLL++/DDSketch + vectorized shredded `WIDTH_BUCKET`, dual-schema LeRobot v3 robotics (`sensor_frames` + `EXPORT LEROBOT`), LiveKit voice waterfalls (`ANALYZE VOICE`), bi-temporal memory, RLVR/DPO/GRPO mining, and built-in **MCP Server (`POST /mcp`)**.

---

## Documentation Portal

Browse the complete **45-page ClickHouse/PostgreSQL-caliber Reference Manual** at **[https://future-agi.github.io/trajectdb/](https://future-agi.github.io/trajectdb/)** or read directly in `docs/`:

| Section | Guide / Reference Manual | What It Covers |
| :--- | :--- | :--- |
| **Overview** | [docs/README.md](docs/README.md) | Complete 45-page manual map, architecture diagram & learning paths |
| **Getting Started** | [Installation](docs/getting-started/installation.md) • [5-Minute Quickstart](docs/getting-started/quickstart.md) • [Core Concepts](docs/getting-started/concepts.md) • [SDKs & Ingestion](docs/getting-started/sdks-and-ingestion.md) | System tuning, binary/Docker/Helm/Stateless S3 setup, Python/TS/Go/`clickhouse-driver`, OTLP, Arrow Flight SQL, PGwire & LiveKit/LeRobot |
| **Data Model & Reference** | [Data Types](docs/reference/data-types.md) • [Built-In Tables](docs/reference/built-in-tables.md) • [Table Engines](docs/reference/table-engines.md) • [`system.*` Virtual Tables](docs/reference/system-tables.md) | All 28+ SQL/ClickHouse types & `CODEC(...)`, column-by-column built-in table schemas (`spans`/`traces`/`scores` + online extensions), all 6 MergeTree/Replicated engines & `.ctseg` layout, and all 11 `system.*` introspection tables |
| **SQL & ATQL Reference** | [SQL Index](docs/guides/sql-reference.md) • [`SELECT`](docs/sql/statements-select.md) • [DDL](docs/sql/statements-ddl.md) • [DML & Mutations](docs/sql/statements-dml.md) • [Maintenance & Admin SQL](docs/sql/statements-maintenance.md) | Complete grammar & semantics: CTEs, `FINAL`, `PREWHERE`, `ARRAY JOIN`, `ALTER TABLE`, `OPTIMIZE`/`VACUUM`/`CHECK TABLE`/`SHOW CREATE`, `SYSTEM` commands, MVs, Dictionaries & strict 3VL `NULL` |
| **SQL Functions & AI Queries** | [Scalar Functions](docs/sql/functions-scalar.md) • [Aggregate & Window Functions](docs/sql/functions-aggregate.md) • [ATQL & AI Trajectory Queries](docs/sql/atql-and-ai-queries.md) | Complete function reference (`JSONExtract*`, `array*`, lambdas, `dictGet*`, `argMax`, `uniqExact`, `*Merge`, `WIDTH_BUCKET`, HLL++/DDSketch), `SEARCH_TEXT`, vector similarity, `ANALYZE VOICE` & RLVR mining |
| **Interfaces & CLI** | [Operations CLI (`trajectdb`)](docs/interfaces/cli-reference.md) • [HTTP & REST API](docs/interfaces/http-rest-api.md) • [ClickHouse Native TCP `:9000`](docs/interfaces/clickhouse-native-tcp.md) • [PGwire, Flight SQL & OTLP](docs/interfaces/pgwire-and-flight-sql.md) | Every CLI subcommand (`serve`, `coordinator`, `migrate`, `backup`, `restore`, `verify-backup`, `doctor`, `query`, `shell`, `compact`, `check-table`), every HTTP/ClickHouse/MCP route, Native TCP framing/error codes & BI connectors |
| **Operations & Maintenance** | [Schema Migrations](docs/operations/schema-migrations.md) • [Maintenance & Compaction](docs/operations/maintenance-and-compaction.md) • [Backup, Restore & PITR](docs/operations/backup-restore-pitr.md) • [Sandbox & Shadow Validation](docs/operations/sandbox-and-shadow-validation.md) | `trajectdb migrate` workflows, `.ctseg`/`.tseg` compaction & `CHECK TABLE` playbooks, unified BLAKE3 backup/restore & PITR, isolated K8s sandbox (`deploy/k8s-sandbox/`) & 7-gate validation |
| **Monitoring, Security & Deployment** | [Monitoring & Alerts](docs/operations/monitoring-and-alerts.md) • [Troubleshooting](docs/operations/troubleshooting.md) • [Production Deployment](docs/operations/production-deployment.md) • [Enterprise Security](docs/operations/enterprise-security.md) | Prometheus/Grafana metrics & SLOs, failure runbooks, Multi-Raft/Stateless S3 Helm topologies, lock-free BLAKE3 auth, OIDC RS256-2048/HS256, Cloud KMS, Media ACLs & SIEM audit |
| **Migration** | [ClickHouse Migration Guide](docs/MIGRATION_CLICKHOUSE.md) • [PostgreSQL & ClickHouse Parity](docs/POSTGRES_CLICKHOUSE_PARITY.md) | 1:1 ClickHouse DDL/TCP/HTTP/MV/Dictionary parity & resumable SQLite-checkpointed `clickhouse_to_trajectdb.py --shadow-diff` cutover |
| **Architecture & Guides** | [Engine Internals](docs/architecture/engine-internals.md) • [Lossless Compression](docs/architecture/lossless-compression.md) • [Research Lineage](docs/architecture/research-lineage-1920-2026.md) • [Best Practices](docs/guides/best-practices.md) • [Robotics & Multimodal](docs/guides/robotics-and-multimodal.md) | `.tseg`/`.ctseg`/`.tidx`/`.tdv`/Multi-Raft internals, all 16 pure-Rust lossless codecs, 1920–2026 research lineage, 100k-tenant pruning patterns & LeRobot/LiveKit guides |
| **Benchmarks** | [Real-World Benchmarks & Datasets](docs/benchmarks/real-world-benchmarks.md) | Full query-by-query `.tidx` FST benchmarks, 5M-span Q1–Q22 matrix, 3 real-world datasets, 60s `SIGKILL` soak & TB/PB catalog |

Additional focused references: [Zero-SDK Quickstart](docs/ZERO_SDK_QUICKSTART.md) • [ATQL Quick Reference](docs/ATQL_REFERENCE.md) • [OTLP Compatibility](docs/OTLP_COMPATIBILITY.md) • [Search & Indexing](docs/SEARCH_AND_INDEXING.md) • [Deploy Any Cloud](docs/DEPLOY_ANY_CLOUD.md).

### Multi-Language Zero-Dependency SDKs

| Language | Package & Source | Live E2E Test Suite |
| :--- | :--- | :--- |
| **Python 3.9+** | [sdk/python/trajectdb.py](sdk/python/trajectdb.py) ([pyproject.toml](sdk/python/pyproject.toml)) | `python3 sdk/python/test_sdk_e2e.py` |
| **TypeScript / Node 18+** | [sdk/typescript/trajectdb.ts](sdk/typescript/trajectdb.ts) ([package.json](sdk/typescript/package.json)) | `node --experimental-strip-types sdk/typescript/test_sdk_e2e.ts` |
| **Go 1.22+** | [sdk/go/trajectdb.go](sdk/go/trajectdb.go) ([go.mod](sdk/go/go.mod)) | `cd sdk/go && go test -v ./...` |

---

## Verification & Production Readiness

| Verification Dimension | Status | Evidence / Reproducible Gate |
| :--- | :---: | :--- |
| **Rust Clippy, Unit, `.ctseg` Tables, 28+ Types, 134 ClickHouse Functions, Maintenance/CLI, 28 Real Migrations, Production Query Builders, Unified Backup, 5,500+ Frame TCP Fuzzing, Stateless S3, `.tidx` FST, Raft §9.6 Pre-Vote / §4.2.3 Lease & DST** | **Verified Green** | `cargo clippy --locked --all-targets -- -D warnings` (0 warnings) • Full unit + **47 integration test suites** (incl. 28 real ClickHouse migration replay, all 16 production ClickHouse query-builder suites + trajectory hydration + property catalog over Native TCP `:9000`, deep TCP/CLI/Engine/Flight SQL/OTLP security hardening, 11 `system.*` tables, 28+ data types & 6 MergeTree engines, full `trajectdb` CLI admin suite, disk-paged `.ctseg` tables, zero-rewrite `ALTER TABLE` on custom & built-in `spans`/`scores`, unified BLAKE3 `BACKUP`/`RESTORE`, 5,500+ frame ClickHouse TCP `:9000` adversarial binary fuzzing, Stateless S3, MVs/Dicts, Lossless IDs & Multi-Raft Pre-Vote/Leader-Lease failover + live `clickhouse-driver` verification + 120-seed DST in [tests/dst_fault_injection.rs](tests/dst_fault_injection.rs)) |
| **Live 7-Gate End-to-End Sandbox Validation & Isolated K8s Sandbox Bundle** | **7/7 Gates PASS** | [run_full_sandbox_validation.py](deploy/sandbox/run_full_sandbox_validation.py) + [deploy/k8s-sandbox/](deploy/k8s-sandbox/README.md) (`helm lint --strict`, `helm template`, `kubectl kustomize` all 0 errors; live Gates A–G detailed below) |
| **Cloud CI (`x86_64` + `cargo-audit` + `cargo-deny` + Docker + Helm + 45-Page Docs + SDKs)** | **Verified Green** | [.github/workflows/ci.yml](.github/workflows/ci.yml) — 0 CVEs, strict Helm lint, 45-page MkDocs `--strict` (0 warnings), Docker build & Python/TS/Go E2E |
| **5,000,000-Span (`100×`) Q1–Q22 + 3 Real-World Datasets + 16-Codec HTTP Suite** | **Verified Green** | [bench_real_world_datasets.py](deploy/benchmarks/bench_real_world_datasets.py), [bench_lossless_codecs.py](deploy/benchmarks/bench_lossless_codecs.py), [dryrun_prod_clickhouse_10x_100x.py](deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py) (`11.32 ms` global 534 MiB `SEARCH_TEXT`, `query_cache_hits_delta = 0`, 100% SHA-256 bit-exact, `0` RLS leaks) |
| **Custom Multi-Node 60s 3-Shard `SIGKILL` Chaos/Soak Oracle & EKS/GKE 72h Job** | **Verified Green** | [chaos_soak_runner.py](deploy/chaos/chaos_soak_runner.py) (`0` lost acked spans/traces across 4 `SIGKILL`s, `3/3` shards `VERIFY INTEGRITY` 0 corruptions, P50 `12.17 ms`) • Cloud 72h job: [k8s-72h-soak-job.yaml](deploy/chaos/k8s-72h-soak-job.yaml) |
| **Resumable ClickHouse Cutover & Shadow-Diff Parity Verifier** | **Verified Green** | [clickhouse_to_trajectdb.py](deploy/migration/clickhouse_to_trajectdb.py) — SQLite WAL checkpoints, `--resume` crash recovery & `--shadow-diff` drift detection |

### Live 7-Gate End-to-End Sandbox Validation Results (`deploy/sandbox/run_full_sandbox_validation.py`)

Executed against the release binary (`./target/release/trajectdb`) across all 28 real ClickHouse migrations, Native TCP `:9000`, Multi-Raft `SIGKILL` failover (with Raft §9.6 Pre-Vote + §4.2.3 Leader Lease), zero-disk Stateless S3, atomic BLAKE3 backup/restore, a 60s concurrent stress & maintenance soak, and live production query-builder parity over Native TCP `:9000`:

| Gate | Validation Scope | Result | Duration | Verified Live Measurements |
| :--- | :--- | :---: | :---: | :--- |
| **Gate A** | 28 Real ClickHouse Migrations (`002..028`) + CLI Ops | **PASS** | `1.871s` | `migrate plan` → `migrate up` (**28/28** applied in **`1,434.78 ms`**) → idempotent re-run `0` → `migrate status`/`validate` `0` + drift caught non-zero → `doctor` `0`; `system.tables` (**49**), `system.columns` (**102**), `system.migrations` (**28**), `SHOW CREATE`, `OPTIMIZE TABLE`, `CHECK TABLE` |
| **Gate B** | Python `clickhouse-driver` Native TCP `:9000` (Uncompressed + LZ4) + Online Schema Evolution | **PASS** | `2.098s` | Uncompressed + LZ4 verified across `spans`, `traces`, `trace_sessions`, `spans_per_session` MV, `trajectory_items`, `trace_dict` (`dictGetOrDefault`); **5** online `ALTER TABLE` ops (`ADD`/`RENAME`/`MODIFY`/`UPDATE`/`DROP`) on custom tables + **5** on built-in `spans` over both modes |
| **Gate C** | 3-Node Multi-Raft (Pre-Vote + Leader Lease) + Coordinator (HTTP & TCP `:9000`) + `SIGKILL` Failover | **PASS** | `1.338s` | Initial leader `node-1` → `SIGKILL` → new leader `node-2` elected in **`263.36 ms`** → mid-outage writes + `ALTER TABLE` broadcast → restarted `node-1` → **`0` lost committed spans (`55/55`)** & **100% DDL schema consistency** across all 3 replicas |
| **Gate D** | 2-Pod Zero-Disk Stateless S3 (`--stateless-s3 --stateless-s3-durability sync`) | **PASS** | `0.752s` | **`0`** local `.wal`/`.tseg` files across all pods (`14` shared S3 objects); live cross-pod `SEARCH_TEXT`, immediate cross-pod LWW tombstone delete visibility & full custom-table + `ALTER TABLE` catalog hydration on fresh stateless Pod C |
| **Gate E** | Unified Atomic BLAKE3 `backup` → `verify-backup` → `restore` | **PASS** | `2.882s` | Backup **`337.28 ms`**, `verify-backup` **`5.83 ms`**, clean-dir `restore` **`265.00 ms`**; 100% equality across `spans` (incl. extensions), `scores`, evolved `.ctseg` rows, **28** migrations, MV & dictionary |
| **Gate F** | Sustained 60s Concurrent Stress, Maintenance & RSS Stability Soak | **PASS** | `61.176s` | **`17,065`** spans (`282.93 spans/s`), **`3,226`** reads (`53.49 reads/s`), **7** `OPTIMIZE TABLE` + **7** `CHECK TABLE` ops, **`0` errors**; Write P50/P99 **`14.15 / 28.03 ms`**, Read P50/P99 **`8.80 / 77.50 ms`**; bounded RSS (peak/final **`360.78 MB`**, steady-state growth `+250.08 MB`, ceiling `1,536 MB`) |
| **Gate G** | Production Query Builders Live Verification over Native TCP `:9000` (Uncompressed + LZ4) | **PASS** | `1.808s` | Applies all 28 production migrations and verifies **10/10** production query-builder domains live over `clickhouse-driver` Native TCP `:9000` (both uncompressed and LZ4): spans, traces, sessions + `spans_per_session` MV, users, dashboards (`quantile(0.95)`), evals (`scores`), voice calls (`voice_sessions` + `voice_turns`), agent graphs, property catalog (`system.columns` [80 cols] + `attribute_catalog`), and content-addressed `trajectory_items` hydration |

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
