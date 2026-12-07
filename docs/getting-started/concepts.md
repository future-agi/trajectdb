# Core Concepts

TrajectDB is built around a single architectural premise: **AI agent trajectories need specialized storage and query primitives (DAG prefix deduplication, tree rollups, full-text search, HNSW embeddings, late-arriving evals), while real AI platforms equally need the full flexibility of ClickHouse for arbitrary application tables, rollups, dictionaries, and online schema evolution.**

This page explains the foundational concepts that govern how data is modeled, stored, mutated, queried, and replicated in TrajectDB.

---

## 1. Traces, Spans, Trajectories & Conversations

In AI and LLM observability, execution is hierarchical and multi-turn:

```mermaid
flowchart LR
    U["User\n(user_id)"] --> C["Conversation / Session\n(conversation_id / session_id)"]
    C --> T1["Trace / Turn 1\n(trace_id)"]
    C --> T2["Trace / Turn 2\n(trace_id)"]
    T1 --> S1["Root Agent Span\n(kind=AGENT)"]
    S1 --> S2["LLM Call Span\n(kind=LLM)"]
    S1 --> S3["Tool / MCP Span\n(kind=TOOL / MCP)"]
    S1 --> S4["Retriever Span\n(kind=RETRIEVER)"]
    T1 -.-> SC["Eval Scores & Annotations\n(scores / annotations)"]
```

- **Span (`spans`):** The atomic unit of execution — an LLM generation, tool call, MCP invocation, vector retrieval, guardrail check, or robotics control step. Each span carries a `trace_id`, `span_id`, optional `parent_span_id`, timing (`start_ns`, `end_ns`, `duration_ms`), token/cost counters, input/output text, and an arbitrary `attributes` map shredded into typed `SA02` subcolumns.
- **Trace (`traces`):** A materialized/rolled-up tree of all spans sharing a `trace_id`, automatically computing `span_count`, `max_depth`, `critical_path_ms`, `cost_usd`, `error_count`, detected `anomalies`, and joined evaluation scores.
- **Trajectory:** An ordered multi-step sequence of agent reasoning, tool invocations, observations, and rewards across one or more traces — queryable via SQL, ATQL (`DIFF TRAJECTORY`), and exportable for RLVR / DPO / GRPO / SFT training.
- **Conversation / Session (`conversations`):** Multi-turn grouping across traces sharing `conversation_id` (or `session_id`), enabling per-session cost, latency, and quality analytics.
- **Lossless Arbitrary-String IDs:** While OpenTelemetry uses 128-bit hex `trace_id` and 64-bit hex `span_id`, TrajectDB accepts and losslessly preserves **arbitrary string IDs** (dashed UUIDs, ULIDs, custom application span IDs) with zero overhead for canonical hex IDs and strict internal key anti-spoofing.

---

## 2. Multi-Turn Prefix Deduplication (Merkle-DAG)

Multi-turn LLM conversations re-send the entire system prompt and prior message history on every turn (`O(N^2)` raw text growth). TrajectDB automatically hashes each message prefix into a **content-addressed BLAKE3 Merkle-DAG** (`context_dag_head`, `context_depth`):

- Shared system prompts, few-shot examples, tool schemas, and prior conversation prefixes are stored **once** on disk and referenced by 32-byte BLAKE3 hashes.
- Typically reduces multi-turn conversation storage by **5×–25×** before columnar compression is even applied.
- Identical content chunks across multimodal blobs (`POST /api/v1/blobs`) use **FastCDC (`FM01`)** shift-invariant chunking with per-tenant media ACL isolation (`media_acl.json`).

---

## 3. Dual Storage Architecture: Built-In Telemetry + Arbitrary Custom Tables

TrajectDB gives you **both** deeply specialized AI telemetry tables and **unrestricted ClickHouse-style user-defined tables** in the same database engine, queryable and joinable in a single SQL statement:

| Capability | Built-In AI Tables (`spans`, `traces`, `scores`, `conversations`, `users`, `experiments`, `memories`, ...) | User-Defined Custom Tables (`CREATE TABLE ...`) |
| :--- | :--- | :--- |
| **On-Disk Format** | Columnar `.tseg` segments + `SA02` attribute subcolumns + `.tidx` (`TIX2`) FST + `.tdv` Roaring deletion vectors + `.tsst` Eval LSM + `.thnsw` vector index | Disk-paged LZ4-compressed columnar `.ctseg` (`CTSG` v1) segments + CRC32C `.wal` + atomic `manifest.json` |
| **Memory Bound** | Bounded block cache + `max_mmap_segments = 4096` + 48-byte `LazySegmentCatalog` | Bounded memtable (`65,536` rows default, auto-flush on 1,024 WAL frames or 8 MiB) — **zero RAM ceiling** |
| **Zone-Map Pruning** | Per-segment min/max + Bloom filters + `SA02` numeric/string skip indexes | Per-column typed min/max zone maps in every `.ctseg` footer (`scan_rows_filtered`) |
| **Online Schema Evolution** | `ALTER TABLE spans\|scores ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` via `BuiltinColumnExtension` | Zero-rewrite `ALTER TABLE ... ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` via stable monotonic `col_id`s |
| **Semi-Structured Data** | `attributes` map (`attributes->'key'`) + automatic `SA02` shredding (`attribute_catalog`) | `JSON` / `Object('json')`, `Dynamic`, `Variant(...)`, plus `SETTINGS allow_extra_columns = 1` (`EXTRA_COL_ID`) |
| **Cross-Table Joins** | Freely joinable with any custom table, MV, or dictionary | Freely joinable with `spans`, `traces`, `scores`, MVs, and dictionaries |

---

## 4. Zero-Rewrite Online Schema Evolution

Rewriting terabytes of historical Parquet or MergeTree parts just to add, rename, or widen a column is operationally expensive. TrajectDB avoids historical rewrites using two complementary mechanisms:

### Custom Tables (Stable `col_id` Directory)

Every column in a custom table receives a permanent monotonic integer **`col_id`** (`1, 2, 3, ...`) stored inside `.ctseg` segment headers:

- **`ADD COLUMN`:** Allocates a new `col_id`. Historical `.ctseg` segments lack that `col_id`, so reads materialize its `DEFAULT` value/expression (or promote preserved values from `EXTRA_COL_ID` if `allow_extra_columns = 1` was active!).
- **`RENAME COLUMN`:** Updates only the display name in `catalog.json`; `col_id` stays unchanged, so every historical `.ctseg` segment immediately projects under the new name in `O(1)`.
- **`MODIFY COLUMN`:** Updates the declared `CustomColType` (and optional `DEFAULT`/`CODEC`/`COMMENT`); historical values are lazily coerced on read via `CustomColType::coerce_value`.
- **`CLEAR COLUMN`:** Records a `write_seq` watermark (`col_cleared_before_seq[col_id] = current_seq`). Rows written before the watermark read as default/`NULL` instantaneously.
- **`DROP COLUMN`:** Moves `col_id` into `dropped_col_ids` (hidden immediately on read; physical bytes reclaimed on the next `OPTIMIZE TABLE` / compaction).

### Built-In Tables (`BuiltinColumnExtension`)

Built-in `spans` and `scores` tables support the same online `ALTER TABLE ... ADD/RENAME/MODIFY/CLEAR/DROP COLUMN` operations via persisted `BuiltinColumnExtension` definitions (`builtin_schema_extensions.json`, synced to Stateless S3 and replicated across Multi-Raft):

- Each extension maps a first-class SQL column name (visible in `DESCRIBE`, `SELECT`, `INSERT`, and ClickHouse Native TCP `:9000`) to a stable `attr_key` inside the span/score attributes store.
- Renaming the column preserves `attr_key`, so historical spans remain readable under the new column name with zero backfill rewrite.

---

## 5. `ReplacingMergeTree`, LWW Deduplication & Tombstones

TrajectDB provides deterministic **Last-Write-Wins (LWW)** semantics for both `spans` (multi-tenant `SpanLwwKey`) and `ReplacingMergeTree(ver, is_deleted)` custom tables:

1. **Higher version wins:** `incoming._version > existing._version` replaces the row.
2. **Tombstone tie-breaker:** At equal `_version`, a delete tombstone (`is_deleted = 1` / `_peerdb_is_deleted = 1`) beats a live row.
3. **Write-order tie-breaker:** At equal `_version` and delete flag, the strictly later `write_seq` / segment rank wins.
4. **Tenant Isolation (`SpanLwwKey`):** Built-in `spans` and `scores` include `tenant_scope` (`project_id` / `tenant_id` / `org_id` / `workspace_id`) in their LWW key so one tenant can never overwrite or tombstone another tenant's trace or span ID.
5. **Query-Time vs. Compaction-Time Deduplication:** Use `SELECT ... FROM my_table FINAL` to guarantee deduplicated, tombstone-filtered results on read; background compaction and `OPTIMIZE TABLE my_table FINAL` physically collapse old versions and purge tombstones.

---

## 6. Incremental Materialized Views & ClickHouse Dictionaries

- **Materialized Views (`CREATE MATERIALIZED VIEW ... TO target`):** Updated incrementally in **`O(batch)`** on every insert into `spans`, `scores`, or custom tables. Aggregate states (`countState`, `sumState`, `minState`, `maxState`, `uniqState`, `quantilesTDigestState`, `argMinState`, `argMaxState`, `*IfState`) are durably persisted via CRC32C `.wal` frames + periodic `.bin` checkpoints, with `POPULATE` support and idempotent LWW retractions.
- **Dictionaries (`CREATE DICTIONARY ...`):** In-memory hash-indexed lookup tables (`FLAT`, `HASHED`, `COMPLEX_KEY_HASHED`) populated from `CLICKHOUSE(...)` source tables or allowlisted admin-only `FILE` sources, refreshed automatically by `LIFETIME(MIN ... MAX ...)` or on demand via `SYSTEM RELOAD DICTIONARIES`, and queried at sub-microsecond latency via `dictGet*` / `dictHas`.

---

## 7. Deployment Topologies: Single-Node vs. Multi-Raft vs. Stateless S3

TrajectDB runs the **exact same binary** in three deployment topologies:

```mermaid
flowchart TB
    subgraph Topo1["1. Single-Node NVMe"]
        SN["trajectdb serve\nLocal NVMe (.wal, .tseg, .ctseg)\nOptional S3 cold tiering"]
    end
    subgraph Topo2["2. Distributed Multi-Raft Cluster"]
        C1["Coordinators (Stateless HPA)\nHTTP :4318 | TCP :9000 | PG :5432"] --> S1["Shard 0 (3-Node Raft Quorum)"]
        C1 --> S2["Shard 1 (3-Node Raft Quorum)"]
        C1 --> S3["Shard N (3-Node Raft Quorum)"]
        S1 & S2 & S3 <--> OBJ1["S3 / GCS / MinIO"]
    end
    subgraph Topo3["3. Zero-Disk Stateless S3"]
        P1["Writer / Reader Pod A\n(Zero local .wal/.tseg)"] <--> OBJ2["S3 / GCS / MinIO\n(Delta Manifests + State Objects)"]
        P2["Writer / Reader Pod B\n(Zero local .wal/.tseg)"] <--> OBJ2
    end
```

| Topology | Local Disk Required? | Failover / HA | Ideal Use Case |
| :--- | :--- | :--- | :--- |
| **Single-Node NVMe** | Yes (`.wal`, `.tseg`, `.ctseg`) | Point-in-time `BACKUP` + optional S3 tiering | Startups, dev/staging, single-server analytics up to multi-TB NVMe |
| **Distributed Multi-Raft + Coordinator** | Yes (NVMe per shard replica) | Automatic Raft leader failover, zero committed data loss (`RPO = 0`), cluster DDL replication (`MultiRaftCmd::ExecuteDdl`), Streaming Snapshots v2 (`O(4 MiB)` RAM) | Ultra-low-latency high-write-rate production clusters (100k+ tenants, multi-PB) |
| **Zero-Disk Stateless S3 (`--stateless-s3`)** | **None** (zero `.wal`/`.tseg` on local disk) | Any pod can crash or autoscale instantaneously; `Sync` durability persists to S3 before ACK | Elastic Kubernetes / serverless deployments where object storage is the sole source of truth |

---

## Next Steps

- Run through a live hands-on session in the [5-Minute Quickstart](quickstart.md).
- Dive into all 28+ SQL types in [Data Types Reference](../reference/data-types.md).
- Inspect all built-in schemas in [Built-In Tables Reference](../reference/built-in-tables.md).
- Explore storage internals in [Table Engines & Storage](../reference/table-engines.md) and [Engine Internals](../architecture/engine-internals.md).
