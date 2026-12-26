# Core Concepts

TrajectDB is built around a single architectural premise: **AI agent trajectories need specialized storage and query primitives (DAG prefix deduplication, tree rollups, full-text search, HNSW embeddings, late-arriving evals), while real AI platforms equally need the full flexibility of ClickHouse for arbitrary application tables, rollups, dictionaries, and online schema evolution.**

This page explains the foundational concepts that govern how data is modeled, stored, mutated, queried, and replicated in TrajectDB.

---

## 1. Traces, Spans, Trajectories & Conversations

In AI and LLM observability, execution is hierarchical and multi-turn:

<!-- illustrative -->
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

### From spans to summaries

A support request can produce a conversation with several traces. One trace
might contain an agent span, a model call and a tool invocation. Give each
operation its own span ID. Reuse the same trace ID for its children and put
the invoking span's ID in `parent_span_id`.

| Entity | How to identify it | What it tells you |
| --- | --- | --- |
| Span | `trace_id`, `span_id` and tenant scope | A timed operation with a name, kind, status, token counts, cost and optional attributes |
| Trace | `trace_id` | A summary of related spans, including span count, cost and errors. Parent IDs describe the call tree. |
| Conversation | `conversation_id`, with `session_id` as a fallback on JSON ingest | A grouping of activity across turns |
| User | `user_id` | Activity attributed to a caller across traces |
| Score | Evaluation identity and a reference to the evaluated trace or span | A separate evaluation that can arrive after the trace |

Supply user and conversation IDs as top-level fields to populate the built-in
columns. An attribute with the same spelling stays in the attributes map.
A streaming rollup view is a separate definition grouping incoming records
into time buckets and computing the requested metrics. Do not infer that it
backfills all historical spans. See [built-in tables](../reference/built-in-tables.md).

---

## 2. Multi-Turn Prefix Deduplication (Merkle-DAG)

Multi-turn LLM conversations re-send the entire system prompt and prior message history on every turn (`O(N^2)` raw text growth). TrajectDB automatically hashes each message prefix into a **content-addressed BLAKE3 Merkle-DAG** (`context_dag_head`, `context_depth`):

- Shared system prompts, few-shot examples, tool schemas, and prior conversation prefixes are stored **once** on disk and referenced by 32-byte BLAKE3 hashes.
- This reduces multi-turn conversation storage before columnar compression is even applied; the saving grows with the amount of repeated prefix per conversation.
- Identical content chunks across multimodal blobs (`POST /api/v1/blobs`) use **FastCDC (`FM01`)** shift-invariant chunking with per-tenant media ACL isolation (`media_acl.json`).

---

## 3. Dual Storage Architecture: Built-In Telemetry + Arbitrary Custom Tables

TrajectDB gives you **both** deeply specialized AI telemetry tables and **unrestricted ClickHouse-style user-defined tables** in the same database engine, queryable and joinable in a single SQL statement:

| Capability | Built-In AI Tables (`spans`, `traces`, `scores`, `conversations`, `users`, `experiments`, `memories`, ...) | User-Defined Custom Tables (`CREATE TABLE ...`) |
| :--- | :--- | :--- |
| **On-Disk Format** | Columnar `.tseg` segments + `SA02` attribute subcolumns + `.tidx` (`TIX2`) FST + `.tdv` Roaring deletion vectors + `.tsst` Eval LSM + `.thnsw` vector index | Disk-paged columnar `.ctseg` V2 (`CTSG` v2, v1 read-compatible) segments using automatic `BP128`/`Delta-BP128`, `ALP`, `FDBP`+Zstd, and `ZDF3` codecs + `ORDER BY` sort-on-compact + CRC32C `.wal` + atomic `manifest.json` |
| **Memory Bound** | Bounded block cache + `max_mmap_segments = 4096` + 48-byte `LazySegmentCatalog` | Disk-paged `.ctseg` storage with bounded write memtable (`65,536` rows default, auto-flush on `1,024` WAL frames or `32 MiB` WAL) and lazy segment reads *(full-table `UPDATE`/`DELETE` and `ReplacingMergeTree` compaction currently materialize active rows in memory)* |
| **Zone-Map Pruning** | Per-segment min/max + Bloom filters + `SA02` numeric/string skip indexes | Per-column typed min/max zone maps in every `.ctseg` footer (`scan_rows_filtered`) |
| **Online Schema Evolution** | `ALTER TABLE spans\|scores ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` via `BuiltinColumnExtension` | Zero-rewrite `ALTER TABLE ... ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` via stable monotonic `col_id`s |
| **Semi-Structured Data** | `attributes` map (`attributes->'key'`) + automatic `SA02` shredding (`attribute_catalog`) | `JSON` / `Object('json')`, `Dynamic`, `Variant(...)`, plus `SETTINGS allow_extra_columns = 1` (`EXTRA_COL_ID`) |
| **Cross-Table Joins** | Freely joinable with any custom table, MV, or dictionary | Freely joinable with `spans`, `traces`, `scores`, MVs, and dictionaries |

### Three kinds of tables

* **Built-in telemetry tables** expose spans and derived summaries such as
  `traces` and `conversations`. Their fields have predefined meanings.
* **Custom tables** use a declared schema and engine. For example,
  `CREATE TABLE ... ENGINE = MergeTree` stores application rows, while
  `ReplacingMergeTree` resolves versions for an ordering key. Use `FINAL`
  when a query needs replacement semantics before compaction.
* **Keyed tables** store records such as scores, annotations and memories
  under an entity-specific key in the
  [evaluation store](https://github.com/future-agi/trajectdb/blob/main/src/storage/eval_lsm.rs).
  Write them through the corresponding entity API.

The `system.*` views describe the database itself. They are separate from
application storage.

---

## 4. Zero-Rewrite Online Schema Evolution

Rewriting terabytes of historical Parquet or MergeTree parts just to add, rename, or widen a column is operationally expensive. TrajectDB avoids historical rewrites using two complementary mechanisms:

### Custom Tables (Stable `col_id` Directory)

Every column in a custom table receives a permanent monotonic integer **`col_id`** (`1, 2, 3, ...`) stored inside `.ctseg` segment headers:

- **`ADD COLUMN`:** Allocates a new `col_id`. Historical `.ctseg` segments lack that `col_id`, so reads materialize its `DEFAULT` value/expression (or promote preserved values from `EXTRA_COL_ID` if `allow_extra_columns = 1` was active).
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
4. **Tenant Isolation (`SpanLwwKey`):** Built-in `spans` include a tenant scope in their LWW key. For a write through a role with span row-level security policies, the server stamps the policy columns and values (for example `user_id=A`) and the key uses that stamp, which clients cannot set, so one such tenant cannot overwrite or tombstone another tenant's span. Unstamped rows (superuser writes without `lww_scope`, roles without span policies, and rows stored before the stamp existed) use the first non-empty `project_id` / `tenant_id` / `org_id` / `workspace_id` attribute; see [scoped and unscoped span identity](#span-identity).
5. **Query-Time vs. Compaction-Time Deduplication:** Use `SELECT ... FROM my_table FINAL` to guarantee deduplicated, tombstone-filtered results on read; background compaction and `OPTIMIZE TABLE my_table FINAL` physically collapse old versions but keep the winning delete row of each `ReplacingMergeTree` key, as ClickHouse does, so a lower-version row that arrives later stays hidden. Of the compaction statements, only `OPTIMIZE TABLE my_table FINAL CLEANUP`, on a table with the setting `allow_experimental_replacing_merge_with_cleanup = 1`, drops those delete rows; a table `TTL` and an `ALTER TABLE ... UPDATE` that matches rows can also remove them (see [Table engines](../reference/table-engines.md)).

For versioned spans, [`SpanLwwKey`](https://github.com/future-agi/trajectdb/blob/main/src/model/span.rs)
contains tenant scope, trace ID, span ID and the optional original string span
ID. Ordinary unversioned writes can still produce duplicates. These rules
apply to span conflict resolution, independently of request retry handling.

### Duplicates and retries

When an ingest response is lost, retry the same payload with the same
`Idempotency-Key` where the endpoint supports it. The deduplication cache is
bounded and local to a process. Expiry, eviction, restarts and a retry sent to
another replica can repeat a write. Keep stable trace and span IDs and compare
the resulting rows before treating a retry as successful.

### Reserved names

| Attribute | Effect |
| --- | --- |
| `_version`, `_peerdb_version` | Select a version for conflict resolution |
| `is_deleted`, `_peerdb_is_deleted` | Mark a deletion when truthy |
| Other `_peerdb_*` | Reserve for replication metadata |
| `__trajectdb_raw_*` | Internal preservation of arbitrary string IDs |
| `__trajectdb_rls_scope` | Server-stamped scope for enforced row-level security policies |

Avoid these names for ordinary business attributes. For example, store a
third-party deletion flag as `source_deleted` if it should be searchable
without deleting the span.

---

## 6. Incremental Materialized Views & ClickHouse Dictionaries

- **Materialized Views (`CREATE MATERIALIZED VIEW ... TO target`):** Updated incrementally on every insert into `spans`, `scores`, or custom tables. The per-batch aggregate update and its `.wal` delta cost `O(batch)`. The seen-identity history used for LWW retraction is checkpointed as sorted runs: each identity is rewritten `O(log N)` times over the view's life, and the occasional checkpoint that merges every run costs time proportional to the view's whole seen-span history (see Seen-Identity Checkpoint Cost in [maintenance and compaction](../operations/maintenance-and-compaction.md)). Aggregate states (`countState`, `sumState`, `minState`, `maxState`, `uniqState`, `quantilesTDigestState`, `argMinState`, `argMaxState`, `*IfState`) are durably persisted via CRC32C `.wal` frames + periodic `.bin` checkpoints, with `POPULATE` support and idempotent LWW retractions.
- **Dictionaries (`CREATE DICTIONARY ...`):** In-memory hash-indexed lookup tables (`FLAT`, `HASHED`, `COMPLEX_KEY_HASHED`) populated from `CLICKHOUSE(...)` source tables or allowlisted admin-only `FILE` sources, refreshed automatically by `LIFETIME(MIN ... MAX ...)` or on demand via `SYSTEM RELOAD DICTIONARIES`, and queried at sub-microsecond latency via `dictGet*` / `dictHas`.

---

## 7. Deployment Topologies: Single-Node vs. Multi-Raft vs. Stateless S3

TrajectDB runs the **exact same binary** in three deployment topologies:

<!-- illustrative -->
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
    subgraph Topo3["3. Stateless S3"]
        P1["Writer / Reader Pod A\n(No span .wal/.tseg in --data;\nscratch WAL lost on restart)"] <--> OBJ2["S3 / GCS / MinIO\n(Delta Manifests + State Objects)"]
        P2["Writer / Reader Pod B\n(No span .wal/.tseg in --data;\nscratch WAL lost on restart)"] <--> OBJ2
    end
```

| Topology | Local Disk Required? | Failover / HA | Ideal Use Case |
| :--- | :--- | :--- | :--- |
| **Single-Node NVMe** | Yes (`.wal`, `.tseg`, `.ctseg`) | Point-in-time `BACKUP` + optional S3 tiering | Startups, dev/staging, single-server analytics up to multi-TB NVMe (the local `100×` [dry run](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py) replays up to `1,000` projects / `100k` end-users; see [real-world benchmarks](../benchmarks/real-world-benchmarks.md)) |
| **Distributed Multi-Raft + Coordinator** | Yes (NVMe per shard replica) | Automatic Raft leader failover. Acknowledged writes to a Multi-Raft shard survive the loss of any minority of its replicas: an acknowledged write is committed to a quorum of replicas, so losing a minority loses no committed log entry; region loss falls back to the newest off-box backup (see [RPO / RTO targets](../operations/backup-restore-pitr.md)). Each replica applies the log itself: a replica that cannot apply an entry either halts (its `/readyz` returns 503) or records the failure and goes on, and replicas that end the same entry with different outcomes are reported (see [failure and recovery](../architecture/failure-model.md#recovery)). Known case: a ClickHouse HTTP insert into a table that exists on the leader but is missing on one follower is recorded on that follower as a client error instead of halting it, so that follower does not store the insert's rows while the other replicas do. DDL (`MultiRaftCmd::ExecuteDdl`) and migrations travel through each shard's Raft log, and every replica applies them with its own binary, so mixed-version clusters follow the limits in [Upgrades](../operations/upgrades.md). Chunked Streaming Snapshots v2 (96 MiB raw cap per chunk) | Ultra-low-latency high-write-rate production clusters (multi-tenant enterprise platforms) |
| **Stateless S3 (`--stateless-s3`)** | No persistent volume, but local scratch space: spans go to object storage, and the WAL and evaluation store use a per-process scratch directory that is lost on restart | Pods can be replaced or autoscaled; `Sync` durability persists spans to S3 before ACK. Keyed tables such as memories, plans, sensor frames and voice turns do not survive a restart in this mode; see the [durability contract](../architecture/durability.md). | Elastic Kubernetes / serverless deployments where object storage is the sole source of truth |

### Sharding and tenant scope

The [coordinator routing key](https://github.com/future-agi/trajectdb/blob/main/src/cluster/sharding.rs)
prefers a normalized nonzero trace ID so related spans reach the same shard.
A missing or zero ID can fall back to project identity. Generate a stable
trace ID before sending a batch.

### Scoped and unscoped span identity {#span-identity}

For writes subject to row-level security, the server stamps the sorted policy
columns and values, such as `user_id=A`. That stamp alone scopes the
[version key](../architecture/consistency.md#identity), so a project change
does not create a new key while the enforced scope stays the same. Opening a
database does not backfill stamps on older records.

For unscoped and legacy rows, the [fallback](https://github.com/future-agi/trajectdb/blob/main/src/model/span.rs)
checks `project_id`, `tenant_id`, `org_id` and `workspace_id` in order. The
first nonempty trimmed string or signed integer wins. Integers use decimal
text, so `42` and `"42"` represent the same scope. A string such as `"042"`
keeps its leading zero.

[Rollups and sinks](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_identity_consumers.rs)
route by a bare tenant value. For a stamped row they prefer a bound project,
tenant, organization or workspace value over the corresponding metadata. A
bound user ID is the fallback when neither is available. Sharing a shard,
setting a project field or routing a record does not enforce access control.
Configure [authentication](quickstart.md#enable-authentication) and the
required role and row policies separately.

### Replicated writes {#replication}

Helm defaults to `multiRaft.enabled: false`. For replicated writes, configure
`coordinator --multi-raft-shards` and give each replica its own persistent
storage. A routed proposal waits for quorum commit and leader apply. Followers
can still be applying entries, so check their progress before reading from a
replica. See [when data becomes visible](../architecture/consistency.md#visibility).

Each replica stamps the version of a media track or chunk write from its own
clock, so rewriting the same track ID or chunk index can leave a different
write as the latest on different replicas. After such a rewrite, compare the
replicas as described under *Media track and chunk versions in Multi-Raft
shards* in [Upgrades](../operations/upgrades.md).

---

## Next Steps

- Run through a live hands-on session in the [Quickstart](quickstart.md).
- Dive into all 28+ SQL types in [Data Types Reference](../reference/data-types.md).
- Inspect all built-in schemas in [Built-In Tables Reference](../reference/built-in-tables.md).
- Explore storage internals in [Table Engines & Storage](../reference/table-engines.md) and [Engine Internals](../architecture/engine-internals.md).
