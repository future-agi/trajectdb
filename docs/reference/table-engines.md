# Table Engines & Storage Architecture

TrajectDB combines purpose-built AI telemetry storage (`.tseg` + `SA02` + `TIX2` FST + `.tsst` + `.thnsw`) with a full suite of **ClickHouse-compatible MergeTree engines** backed by **disk-paged, LZ4-compressed, CRC32C-verified columnar `.ctseg` segments** — giving you zero RAM ceilings, per-column min/max zone-map pruning, zero-rewrite online schema evolution, and full Multi-Raft / Stateless S3 replication.

---

## Supported Table Engines

| Engine | ClickHouse Syntax | Deduplication / Merge Behavior | Best For |
| :--- | :--- | :--- | :--- |
| **`MergeTree`** | `ENGINE = MergeTree()` | Append-only sorted columnar parts; no row collapsing | Application logs, event streams, immutable audit trails, dataset snapshots |
| **`ReplacingMergeTree`** | `ENGINE = ReplacingMergeTree([ver[, is_deleted]])` | Deterministic Last-Write-Wins (LWW) by `ORDER BY` key + optional `ver` and `is_deleted` tombstone column | Mutable entities, CDC sync (`_peerdb_version`, `_peerdb_is_deleted`), session tables, upserts |
| **`AggregatingMergeTree`** | `ENGINE = AggregatingMergeTree()` | Stores and merges `AggregateFunction(...)` / `SimpleAggregateFunction(...)` partial states by `ORDER BY` key | High-speed incremental Materialized View rollups (`quantilesTDigestState`, `uniqState`, `sumState`) |
| **`SummingMergeTree`** | `ENGINE = SummingMergeTree([(col1, col2, ...)])` | Sums numeric non-key columns (or explicitly listed columns) sharing identical `ORDER BY` keys during merges / `FINAL` | Token/cost/billing counters, daily/hourly usage rollups |
| **`CollapsingMergeTree`** | `ENGINE = CollapsingMergeTree(sign_col)` | Cancels pairs of rows with identical `ORDER BY` key and opposite `sign_col` (`+1` / `-1`) | Streaming state updates without explicit version numbers |
| **`VersionedCollapsingMergeTree`** | `ENGINE = VersionedCollapsingMergeTree(sign_col, version_col)` | Cancels `+1` / `-1` sign pairs sharing identical `(ORDER BY key, version_col)`, tolerant of out-of-order ingestion | Out-of-order streaming state updates & concurrent writers |
| **`Replicated*MergeTree`** | `ENGINE = ReplicatedReplacingMergeTree('/path', '{replica}', ...)` | Parsed transparently and mapped to the corresponding engine; durability & replication handled automatically by TrajectDB Multi-Raft or Stateless S3 | Drop-in ClickHouse migration compatibility (zero ZooKeeper/Keeper required!) |

---

## Engine Deep-Dive & SQL Examples

### 1. `MergeTree`

Append-only columnar table sorted by `ORDER BY`. Ideal for immutable logs, evaluations, and analytics streams.

```sql
CREATE TABLE prompt_audit_log (
    event_id UUID DEFAULT generateUUIDv4(),
    org_id LowCardinality(String),
    prompt_name LowCardinality(String),
    created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    latency_ms Float64 CODEC(Gorilla, LZ4),
    payload JSON,
    INDEX idx_prompt prompt_name TYPE bloom_filter(0.01) GRANULARITY 4
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(created_at)
PRIMARY KEY (org_id, created_at)
ORDER BY (org_id, created_at, event_id)
TTL created_at + INTERVAL 90 DAY
SETTINGS allow_extra_columns = 1, index_granularity = 8192
COMMENT 'Immutable prompt execution audit trail';
```

### 2. `ReplacingMergeTree` (LWW, Tombstones & PeerDB CDC)

Deduplicates rows sharing the exact `ORDER BY` sorting key using TrajectDB's deterministic **3-level LWW tie-breaker**:

1. **Strictly higher version wins:** `incoming[ver_col] > existing[ver_col]`.
2. **Tombstone beats live row at equal version:** If `ver` is equal, a row with `is_deleted = 1` (or `_peerdb_is_deleted = 1`) beats a live row (`0`).
3. **Write-order tie-breaker:** At equal version and delete flag, the strictly higher monotonic `write_seq` wins.

```sql
CREATE TABLE trace_sessions (
    project_id LowCardinality(String),
    session_id String,
    user_id String,
    total_cost_usd Float64,
    _version UInt64 DEFAULT toUnixTimestamp64Nano(now64(9, 'UTC')),
    is_deleted UInt8 DEFAULT 0
) ENGINE = ReplacingMergeTree(_version, is_deleted)
ORDER BY (project_id, session_id);

-- Query with guaranteed read-time deduplication and tombstone filtering:
SELECT session_id, user_id, total_cost_usd
FROM trace_sessions FINAL
WHERE project_id = 'acme_prod';

-- Physically collapse obsolete versions and purge tombstones on disk:
OPTIMIZE TABLE trace_sessions FINAL;
```

!!! tip "PeerDB / CDC Compatibility"
    TrajectDB natively recognizes `_peerdb_version` and `_peerdb_is_deleted` columns on `ReplacingMergeTree` tables (as well as custom `version_col` and `is_deleted_col` arguments), allowing direct drop-in ingestion from PostgreSQL CDC pipelines.

### 3. `AggregatingMergeTree`

Designed as the target table for incremental `CREATE MATERIALIZED VIEW ... TO <target>` rollups storing `AggregateFunction(...)` and `SimpleAggregateFunction(...)` states:

```sql
CREATE TABLE hourly_model_rollups (
    project_id LowCardinality(String),
    hour DateTime('UTC'),
    model LowCardinality(String),
    span_count AggregateFunction(count, UInt64),
    error_count AggregateFunction(countIf, UInt8),
    total_cost AggregateFunction(sum, Float64),
    unique_users AggregateFunction(uniq, String),
    latency_quantiles AggregateFunction(quantilesTDigest(0.5, 0.95, 0.99), Float64)
) ENGINE = AggregatingMergeTree()
ORDER BY (project_id, hour, model);
```

### 4. `SummingMergeTree`

Automatically aggregates numeric columns (either the explicit tuple of columns passed to `SummingMergeTree((c1, c2))` or all numeric non-key columns when omitted) for rows matching the same `ORDER BY` key:

```sql
CREATE TABLE daily_org_tokens (
    org_id LowCardinality(String),
    day Date,
    model LowCardinality(String),
    input_tokens UInt64,
    output_tokens UInt64,
    cost_usd Float64
) ENGINE = SummingMergeTree((input_tokens, output_tokens, cost_usd))
ORDER BY (org_id, day, model);
```

### 5. `CollapsingMergeTree` & `VersionedCollapsingMergeTree`

Supports streaming state transitions via `sign` (`Int8`: `+1` state, `-1` cancel) and optional `version` (`UInt64`):

```sql
CREATE TABLE active_agent_sessions (
    session_id String,
    agent_name LowCardinality(String),
    turn_count UInt32,
    sign Int8,
    version UInt64
) ENGINE = VersionedCollapsingMergeTree(sign, version)
ORDER BY (session_id, agent_name);
```

---

## Disk-Paged `.ctseg` Storage Layout (Zero RAM Ceiling)

Every user-defined custom table persists on disk under `<data_dir>/custom_tables/<table>/` with bounded RAM usage regardless of total table size:

```text
<data_dir>/custom_tables/<table>/
├── manifest.json            # Atomic manifest listing active .ctseg segments & schema_version
├── active.wal               # CRC32C-verified WAL ('CTWL' v1) for un-flushed memtable rows
├── seg_000000000001.ctseg   # Immutable LZ4-compressed columnar segment ('CTSG' v1)
├── seg_000000000002.ctseg   # Immutable LZ4-compressed columnar segment ('CTSG' v1)
└── ...
```

### Bounded Memtable & Automatic Flush Thresholds

| Parameter | Default Value | Behavior |
| :--- | :---: | :--- |
| `DEFAULT_MEMTABLE_MAX_ROWS` | `65,536` rows | Automatically flushes memtable to an immutable `.ctseg` segment and rotates WAL |
| `DEFAULT_AUTO_FLUSH_WAL_FRAMES` | `1,024` frames | Triggers auto-flush even on small-batch streams to keep crash-recovery instant |
| `DEFAULT_AUTO_FLUSH_WAL_BYTES` | `8 MiB` | Caps un-flushed WAL disk footprint |

### Binary `.ctseg` Segment Architecture (`CTSG` v1)

```mermaid
flowchart LR
    H["64-Byte Header\nMagic 'CTSG' | Version 1\nRow Count | Schema Version\nColumn Directory Offset"] --> C1["Column Block 1\ncol_id=1 | Encoding\nLZ4 Compressed Payload\nCRC32C Checksum"]
    C1 --> C2["Column Block N\ncol_id=N | Encoding\nLZ4 Compressed Payload\nCRC32C Checksum"]
    C2 --> EX["Reserved Columns\nWRITE_SEQ_COL_ID (u32::MAX-1)\nEXTRA_COL_ID (u32::MAX)"]
    EX --> DIR["Column Directory + Per-Column Min/Max Zone Maps\nInt64 | UInt64 | Float64 | String Bounds"]
    DIR --> FT["8-Byte Footer\nHeader CRC32C | Magic 'CTSG'"]
```

- **Column Encodings (`COL_ENC_*`):** Compact typed columnar buffers (`Int64`, `Float64`, `Bool`, `String`, `JSON_LINES`, `U64_SEQ`) individually compressed with pure-Rust LZ4 and checksummed with hardware-accelerated CRC32C.
- **Stable `col_id` Directory:** Columns are addressed inside `.ctseg` by permanent monotonic `col_id` (`1, 2, 3, ...`), enabling `O(1)` zero-rewrite `ADD COLUMN`, `RENAME COLUMN`, `MODIFY COLUMN`, `CLEAR COLUMN`, and `DROP COLUMN`.
- **Reserved System Column IDs:**
  - `WRITE_SEQ_COL_ID` (`u32::MAX - 1`): Stores per-row monotonic `write_seq` for `ReplacingMergeTree` LWW tie-breaking and `CLEAR COLUMN` cutoffs.
  - `EXTRA_COL_ID` (`u32::MAX`): Stores undeclared top-level JSON fields when `SETTINGS allow_extra_columns = 1`, enabling lossless preservation and zero-rewrite promotion via `ALTER TABLE ADD COLUMN`.
- **Min/Max Zone-Map Pruning (`scan_rows_filtered`):** Before decompressing a `.ctseg` segment's column blocks, the query engine evaluates `WHERE` predicates (`=`, `!=`, `<`, `<=`, `>`, `>=`, `BETWEEN`, `IN`) against each column's typed min/max bounds and skips entire segments whose ranges cannot satisfy the query.
- **Corruption Detection & Quarantine:** `CHECK TABLE <table>` verifies CRC32C checksums across every `.ctseg` segment, `.wal` frame, and `manifest.json`, and corrupt files are safely quarantined on boot rather than crashing the node.

---

## Table Settings, Indexes, Projections & TTL Metadata

### `SETTINGS`

| Setting | Default | Description |
| :--- | :---: | :--- |
| `allow_extra_columns` | `1` (`true`) | Preserves undeclared top-level keys on `INSERT` in `EXTRA_COL_ID` for later promotion via `ALTER TABLE ADD COLUMN`. Set `= 0` for strict schema enforcement. |
| `index_granularity` | `8192` | ClickHouse DDL metadata preserved in `catalog.json` and `SHOW CREATE TABLE`. |
| `ttl_only_drop_parts` | `0` | ClickHouse TTL metadata setting preserved in schema catalog. |

Modify settings online at any time:

```sql
ALTER TABLE app_events MODIFY SETTING allow_extra_columns = 0;
```

### Data-Skipping Indexes & Projections

Declare inline inside `CREATE TABLE` or manage online via `ALTER TABLE`:

```sql
ALTER TABLE app_events
    ADD INDEX IF NOT EXISTS idx_trace trace_id TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE app_events MATERIALIZE INDEX idx_trace;

ALTER TABLE app_events
    ADD PROJECTION IF NOT EXISTS prj_by_region (
        SELECT region, COUNT(*), SUM(amount) GROUP BY region
    );

ALTER TABLE app_events MATERIALIZE PROJECTION prj_by_region;
ALTER TABLE app_events MODIFY TTL created_at + INTERVAL 30 DAY;
ALTER TABLE app_events REMOVE TTL;
```

All indexes, projections, codecs, comments, `PARTITION BY`, `PRIMARY KEY`, `ORDER BY`, `TTL`, and `SETTINGS` are persisted in `catalog.json` and faithfully reconstructed by `SHOW CREATE TABLE <table>`.

---

## Multi-Tenant Ownership & RBAC Enforcement

Every custom table, Materialized View, and Dictionary records its creator's `owner_role` and `tenant_scope`:

- **Admin / Superuser roles:** Full access across all objects.
- **Tenant-scoped roles:** Can only inspect, alter, truncate, drop, or query custom tables owned by their role/tenant (or explicitly granted via RBAC table allowlists).
- Reserved built-in table names (`spans`, `traces`, `scores`, `annotations`, `users`, `conversations`, `experiments`, `attribute_catalog`) can never be shadowed by user-defined custom tables.

---

## Related Documentation

- [Data Types Reference](data-types.md) — All 28+ SQL types & codecs
- [Built-In Tables Reference](built-in-tables.md) — Built-in telemetry schemas & `spans`/`scores` extensions
- [System Tables Reference](system-tables.md) — Inspect parts, columns, and mutations via `system.parts` and `system.tables`
- [Maintenance & Compaction](../operations/maintenance-and-compaction.md) — `OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, and S3 orphan GC
