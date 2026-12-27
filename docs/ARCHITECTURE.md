# TrajectDB Architecture Guide

TrajectDB is a specialized, Rust-native database engineered exclusively for **AI agent telemetry, multi-turn trajectories, voice/multimodal/robotics streams, wide-attribute spans (1,000–10,000+ attributes), evaluations, and RLVR/GRPO/DPO training data**. See [Limits](#limits) for the tested scale.

It intentionally avoids unrelated general-purpose OLTP bloat (arbitrary multi-table banking joins, stored procedures, triggers for ERP) while providing zero-SDK interoperability and compute/storage separation.

Start with a local data directory on persistent storage. Select a [deployment mode](architecture/deployment-modes.md) by deciding which records must survive losing a process, a disk or a replica.

**If a memory, sensor frame, plan or voice turn must survive a restart, avoid `--stateless-s3`.** Those writes can succeed and still disappear when the process exits. See the [durability contract](architecture/durability.md) before choosing a writer.

---

## 1. High-Level System Topology {#topology}

<!-- illustrative -->
```mermaid
flowchart LR
    subgraph Clients["Zero-SDK & Multi-Language Clients"]
        OTLP["OTel Collector / SDKs\n(OTLP HTTP JSON/Protobuf)"]
        BI["psql / Grafana / pgx / JDBC\n(PGwire v3.0 TLS+SCRAM)"]
        ML["PyTorch / Ray / DuckDB\n(Chunked Arrow IPC & Zstd Parquet)"]
        SDKS["Python / TypeScript / Go SDKs\n& plain HTTP / ClickHouse SQL"]
    end

    subgraph ControlPlane["Control Plane (3/5-Node mTLS Raft)"]
        RAFT["trajectdb raft\n(ClusterCatalogStateMachine,\nEpochs, Snapshots, Leases)"]
    end

    subgraph Edge["Stateless Edge Coordinators (HPA 2..20)"]
        COORD["trajectdb coordinator\n(Consistent Hash, Keep-Alive Pool,\nHealth Prober, Top-K Pushdown,\nTwo-Phase Scatter-Gather)"]
    end

    subgraph Compute["Stateless / NVMe-Cached Storage Shards"]
        S0["Shard 0..N (trajectdb serve)\nWAL + Memtable + LRU Cache +\nRow-Group .tseg + Merkle-DAG + Eval LSM"]
    end

    subgraph ObjectStore["Durable Object Storage (S3 / GCS / MinIO)"]
        S3["Immutable .tseg / .tpak / .tsst /\nPartitioned Manifests + _latest Hint\n(If-None-Match CAS + KMS KeyRing)"]
        COMP["trajectdb compactor / gc\n(Stateless Streaming K-Way Merge +\nDeferred GC + Manifest Pruning)"]
    end

    Clients --> COORD
    Clients --> S0
    RAFT -.->|"Lease-verified topology"| COORD
    COORD -->|"Pooled mTLS HTTP/1.1"| S0
    S0 -->|"Chunked/Multipart SigV4 + CAS"| S3
    COMP -->|"CAS Epoch Commit"| S3
```

A client can connect to `serve` directly. A coordinator can route requests to shards and merge their results. Shard replication through Multi-Raft is optional. The catalog Raft service and shard replication have different roles.

### Write paths and durability

<!-- illustrative -->
```mermaid
flowchart LR
    Client --> Shard["serve"]
    Client --> Coordinator
    Coordinator -->|Unreplicated| Shard
    Coordinator -.->|Optional Multi-Raft| Group["Shard leader and followers"]
    Group -->|Apply| Shard
    Shard -->|Local writes| Disk["WAL and table files"]
    Disk -->|Optional publish on flush| Store["Object storage"]
    Shard -->|Stateless span writes| Store
    Shard -->|Stateless local records| Temp["Process scratch space"]
    Store --> Reader["Read-only replica"]
```

The [engine internals](architecture/engine-internals.md) describe how a shard stores data. The [consistency guide](architecture/consistency.md) explains when queries on another node can see it.

---

## 2. Why Does TrajectDB Include PGwire v3.0 & `pg_catalog`?

When building a specialized database from scratch, you might ask: *why implement PostgreSQL Wire Protocol v3.0 (`src/server/pgwire.rs`) and `pg_catalog` if TrajectDB is NOT a general-purpose Postgres clone?*

**Answer: Zero-install ecosystem adoption on Day 1.**

Every frontier AI lab already runs dashboards, notebooks, BI tools, and eval pipelines built on Postgres drivers:

- **Grafana** (uses Go `pgx` Extended Query Protocol + `pg_catalog` introspection)
- **DataGrip / DBeaver / Tableau / Superset / Metabase** (uses JDBC `pgjdbc` + `information_schema`)
- **Python `psycopg3` / SQLAlchemy / `pandas.read_sql`** (uses Extended Query `Parse/Bind/Describe/Execute` + typed OIDs)
- **`psql` CLI** (uses TLS 1.3 + RFC 7677 `SCRAM-SHA-256` + `CancelRequest` on Ctrl-C)

By supporting **PostgreSQL Wire Protocol v3.0** (`SCRAM-SHA-256`, Extended Query `P/B/D/E/C/H/S`, `CancelRequest`, typed OIDs, and lightweight virtual `pg_catalog`/`information_schema` tables) strictly as a **thin read/query/DML wire adapter** over TrajectDB's AI telemetry tables (`spans`, `traces`, `conversations`, `users`, `scores`, `memories`, `voice_sessions`, `voice_turns`, `sensor_frames`, `rl_signals`), every tool in a lab connects with **zero custom plugins or SDKs**—while storage, compression, indexing, and execution remain 100% specialized for AI agents.

---

## 3. Protocol Surface & Wire Honesty

TrajectDB exposes complementary, zero-SDK protocols on the same storage engine. The [server listeners](#listeners) table below lists the flags, defaults and authentication for each listener, including ClickHouse Native TCP and gRPC (OTLP and Arrow Flight SQL).

| Protocol | Endpoint / Port | Framing & Auth | Primary Use Case |
|---|---|---|---|
| **OTLP/HTTP** | `POST /v1/traces` (`4318`) | JSON & binary Protobuf, Keep-Alive, Bearer/API-Key | Zero-SDK ingestion from OpenTelemetry, OpenInference, LiveKit, Pipecat, MCP, BotX |
| **Native REST + Streaming** | `/api/v1/*` (`4318`) | HTTP/1.1 Keep-Alive, `Transfer-Encoding: chunked`, TLS 1.3/mTLS, `429`/`503` + `Retry-After` | Wide-attribute spans, Voice/Media tracks, Robotics frames, RLVR, Evals, Admin |
| **Arrow IPC over HTTP** | `POST /api/v1/flight/query`, `/api/v1/flight/rl` (aliases `/api/v1/arrow/*`) | HTTP/1.1 **chunked Apache Arrow IPC Stream** (`application/vnd.apache.arrow.stream`, 4096-row RecordBatches) | PyArrow / Polars / Ray Data / PyTorch DataLoader training pipelines. The server builds the full result in RAM before encoding; page large exports by key ([paging exports](#exports)) *(Note: HTTP chunked Arrow IPC, not gRPC Arrow Flight; Flight SQL runs on the gRPC listener)* |
| **Zstd Parquet v2 Export** | `POST /api/v1/export/parquet` | HTTP/1.1 chunked Zstd Parquet v2. The server builds the full result in RAM before chunking; the optional `?format=v1` path is limited to 250,000 rows ([paging exports](#exports)) | Offline training lakes, DuckDB, Spark, Iceberg |
| **ClickHouse HTTP SQL** | `GET /?query=...`, `POST /` | `JSON`, chunked `JSONEachRow`/`NDJSON`, `CSV`, `CSVWithNames`, `TabSeparated`, `Pretty` | Zero-SDK `curl`, analytics scripts, ClickHouse tooling |
| **PostgreSQL Wire v3.0** | `--pg-bind :5432` | TLS 1.3, RFC 7677 `SCRAM-SHA-256`, Extended Query (`P/B/D/E/C/H/S`), `CancelRequest`, `pg_catalog` | `psql`, Grafana, `psycopg3`, `pgx`, JDBC, DBeaver, DataGrip |

### Server listeners {#listeners}

These are [`serve` defaults](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) without environment overrides. HTTP routes share a listener. The other listeners require explicit configuration. The authentication column describes configured authentication.

| Protocol | Flag | Default | Authentication and use |
| --- | --- | --- | --- |
| HTTP | `--bind` | [`127.0.0.1:4318`](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs) | [Bearer or API key](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs). REST, OTLP traces, [MCP](reference/mcp.md), Arrow IPC, Parquet and ClickHouse SQL. ClickHouse headers and Basic auth are also accepted. |
| [PostgreSQL wire](https://github.com/future-agi/trajectdb/blob/main/src/server/pgwire.rs) | `--pg-bind` | Disabled | SCRAM-SHA-256 when authentication is required. Supports PostgreSQL clients with a subset of PostgreSQL behavior. |
| [ClickHouse Native TCP](https://github.com/future-agi/trajectdb/blob/main/src/server/clickhouse_tcp.rs) | `--clickhouse-tcp-port` | Disabled | Supply the key as the password. An empty password falls back to the user field. Uses the HTTP bind host. |
| [gRPC](https://github.com/future-agi/trajectdb/blob/main/src/server/grpc.rs) | `--grpc-bind` | Disabled | Bearer or API-key metadata. Carries OTLP and Arrow Flight SQL. |
| Health and metrics | `--health-bind` | Separate listener disabled | Plain HTTP probes and metrics. Restrict network access to monitoring clients. |
| Multi-Raft peers | `--multi-raft-bind` | Disabled | Configure mutual TLS or a peer credential. Client API keys do not establish peer identity. |

Without authentication configured, callers may have administrator privileges. Restrict local development to loopback. Configure credentials and TLS before allowing external clients. See [installation](getting-started/installation.md).

---

## 4. Rust Repository Layout

Every subsystem is strictly separated by responsibility so storage, codecs, security, protocols, and distributed consensus evolve independently:

<!-- illustrative -->
```text
trajectdb/
├── Cargo.toml                         # Rust edition 2024, minimal curated deps (rustls, arrow, parquet)
├── Dockerfile                         # Reproducible --locked multi-stage build, non-root uid 10001, ca-certs
├── docker-compose.yml                 # TLS + MinIO S3 + 3 Shards + Coordinator + Compactor local stack
├── deploy/kubernetes/                 # Production K8s manifests (Shards, Coordinator, Raft, Compactor, GC, NetPol, Monitoring)
├── docs/                              # Architecture, Memory & Storage, Voice/Robotics Modalities, Zero-SDK Quickstart
├── sdk/
│   ├── python/trajectdb.py            # Zero-dep Python 3 SDK (Keep-Alive, TLS/mTLS, retries, Arrow/Parquet, Keyset Torch dataset)
│   ├── typescript/trajectdb.ts        # Zero-dep TypeScript SDK (Node 20+ compiled dist/, Node 22.6+ for the .ts source)
│   └── go/trajectdb.go                # Zero-dep Go net/http SDK
└── src/
    ├── lib.rs                         # Clean public API re-exports
    ├── bin/trajectdb.rs               # Production CLI (serve, coordinator, raft, compactor, gc, healthcheck, flush, bench, shell)
    ├── engine.rs                      # TrajectDb coordinator tying WAL, Memtable, Segments, Merkle-DAG, Eval LSM, Indexes & S3
    ├── error.rs                       # Unified DbError taxonomy
    ├── model/                         # Canonical AI telemetry types (Span, TraceId, EvalScore, RlSignal, Pricing, PII redaction)
    ├── crypto/                        # Pure-Rust BLAKE3, CRC32C, NIST AES-256-GCM + HKDF-SHA256 KeyRing (envelope KMS), rustls TLS 1.3/mTLS
    ├── codec/                         # Varint/Bitpack, LZ4, Columnar encodings, JSON, Protobuf, Zstd Parquet v2 & Chunked Arrow IPC
    ├── storage/
    │   ├── wal.rs                     # CRC32C + KeyRing-encrypted WAL with torn-tail recovery & PITR replay
    │   ├── columnar_seg.rs            # Row-Group `.tseg` format (row groups of 512 rows or 1 MiB, range-GETs, zonemaps, SegmentDropGuard)
    │   ├── attr_store.rs              # Shredded typed columnar storage for 1,000–10,000+ dynamic attributes per span
    │   ├── merkle_dag.rs              # Content-addressed BLAKE3 prompt/payload Merkle-DAG (multi-turn dedup + S3 offload)
    │   ├── eval_lsm.rs                # Mutable LWW LSM overlay for scores, RL signals, voice turns & datasets + remote range-GET `.tsst`
    │   ├── compactor.rs               # Stateless S3 streaming K-way compactor, partitioned manifests, O(1) `_latest`, deferred GC & daemon
    │   ├── object_store.rs            # S3 SigV4 HTTPS + Multipart + Conditional `If-None-Match` CAS + LocalFs/InMemory backends
    │   ├── block_cache.rs             # Bounded byte-capacity LRU block cache (`CachedObjectStore`)
    │   ├── bloom.rs / fulltext.rs / vector.rs / trajectory.rs  # Bloom, BM25, SQ8 HNSW, and ATQL NFA trajectory indexes
    │   ├── scrubber.rs / backup.rs / tiering.rs / relations.rs # Bit-rot scrubber, snapshots, cold `.ttape`, user SQL tables
    ├── query/                         # SQL + ATQL lexer, AST, parser, zonemap/row-group pushdown planner, bounded-pool streaming executor
    ├── ingest/                        # OTLP/HTTP JSON & Protobuf decoder (GenAI, MCP, OpenInference, Voice, BotX, Robotics)
    ├── multimodal/                    # Voice latency waterfall, PCM16 VAD/DTX/Delta, Video XOR+dHash, unified timelines
    ├── robotics/                      # 6-DoF / joint-state SensorFrames, LeRobot episodes, PlanGraphs
    ├── eval/ / rl/ / memory/          # Experiment diffing + bootstrap CIs, contamination detection, GRPO/DPO mining, bitemporal memory
    ├── security/                      # RBAC, RLS, SCRAM-SHA-256 (RFC 7677), constant-time BLAKE3 key verification, CSV escaping
    ├── server/                        # HTTP/1.1 Keep-Alive/Chunked/429 server, REST/ClickHouse/Arrow/MCP routes, PGwire v3.0 server
    └── cluster/                       # ConsistentHashRing, DDSketch, Raft core, mTLS NetworkedRaftNode, Dremel Tree Coordinator
```

---

## 5. BigQuery / Dremel Multi-Level Serving Tree & Native MCP Brain

To scale beyond single-coordinator fan-in limits (see [Limits](#limits) for the tested envelope), TrajectDB's Coordinator supports **arbitrary-depth Dremel / MapReduce serving trees** (`Root Coordinator -> Mixer Coordinators -> Leaf Storage Shards`):

- **Associative MapReduce Rewrite (`AVG` + `HAVING`):** Queries containing `AVG(col)` or `HAVING` are rewritten at the Root into purely associative Map SQL (`SUM(col) AS __tdb_avg_sum_i, COUNT(col) AS __tdb_avg_cnt_i`, stripping `HAVING`/`LIMIT`/`OFFSET`). Every Mixer Coordinator reduces its own shards/children cleanly and passes exact partial aggregates upward so the Root computes exact global `AVG = global_sum / global_count`, evaluates `HAVING`, and applies global `ORDER BY` + `LIMIT`.
- **Native Model Context Protocol (`POST /mcp`):** Both single-node shards and distributed Coordinators expose a RBAC/RLS-enforced JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`) with built-in tools (`trajectdb_query_sql`, `trajectdb_recall_memory`, `trajectdb_store_memory`, `trajectdb_mcp_tool_analytics`, plus `trajectdb_mine_rl` on single nodes and single-shard coordinators), turning TrajectDB into a live self-improvement memory & analytics backend for coding agents, Mem-Agents, and robotics fleets. See the [MCP reference](reference/mcp.md) for per-tool permissions.
- **Extensible Schemas:** Beyond native AI tables (`spans`, `traces`, `memories`, `voice_turns`, `sensor_frames`, `plans`, `scores`, `rl_signals`), teams can define arbitrary custom tables (`CREATE TABLE`), `CREATE MATERIALIZED VIEW`, `CREATE INDEX`, and per-tenant `CREATE POLICY` (RLS), while dynamic 10,000-attribute span maps auto-shred hot keys into typed columnar subcolumns.

---

## Paging exports {#exports}

The [HTTP export handlers](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) accept read queries at `POST /api/v1/flight/query` for Arrow IPC and `POST /api/v1/export/parquet` for Parquet. HTTP Arrow IPC is separate from gRPC Flight SQL. [Both query paths](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) materialize the result rows in memory before chunked encoding. The optional `?format=v1` Parquet path checks a [250,000-row limit](https://github.com/future-agi/trajectdb/blob/main/src/codec/arrow_parquet.rs) after the query and buffers the encoded file too.

Use a unique, immutable sort key. On an empty scratch database, execute these statements in order. The first page ends at `event_id = 2`, so the next page starts after that key.

<!-- test -->
```sql
CREATE TABLE export_example (event_id UInt64, label String) ENGINE = MergeTree;
INSERT INTO export_example (event_id, label) VALUES (2, 'two'), (1, 'one'), (3, 'three');
SELECT event_id, label FROM export_example ORDER BY event_id LIMIT 2;
SELECT event_id, label FROM export_example WHERE event_id > 2 ORDER BY event_id LIMIT 2;
```

For a real export, send each `SELECT` separately and use the last returned key as the next lower bound. Stop when a page is empty. Freeze the source for a consistent copy. Concurrent inserts below an already exported key can be skipped.

## Limits {#limits}

The archived [Cohere benchmark](https://github.com/future-agi/trajectdb/blob/main/benchmarks/ann/SCORECARD_COHERE_1M_GCP.md) exercised an embedded index on one million vectors. Its end-to-end SQL test used a smaller dataset. Those results describe those workloads and hardware only. Size a deployment against its own ingest, cache, restart and recovery requirements.

The [coordinator](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) defaults to [64 MiB](https://github.com/future-agi/trajectdb/blob/main/src/cluster/coordinator.rs) for bounded fan-in paths (`--max-fanin-mb`). Narrow projections and filters reduce intermediate data. [Search](guides/vector-and-hybrid-search.md) and [memory](architecture/storage.md) have additional limits.

## Not supported

A distributed query has no cross-shard snapshot guarantee. Adding a coordinator does not by itself create redundant copies. See [failure and recovery](architecture/failure-model.md) for the consequences of an outage.
