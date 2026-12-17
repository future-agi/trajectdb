# Table Engines & Storage Architecture

TrajectDB combines purpose-built AI telemetry storage (`.tseg` + `SA02` + `TIX2` FST + `.tsst` + `.thnsw`) with a suite of **ClickHouse-compatible MergeTree engines** backed by **disk-paged, CRC32C-verified columnar `.ctseg` V2 segments** (automatic `BP128`/`Delta-BP128`, `ALP`, `FDBP`+Zstd, and `ZDF3` codecs) — providing bounded write memtables (`65,536` rows / `32 MiB` WAL), lazy segment reads, per-column/per-tile min/max zone-map pruning, `ORDER BY` sort-on-compact, zero-rewrite online schema evolution, and Multi-Raft / Stateless S3 replication when the deployment enables it *(note: full-table `UPDATE`/`DELETE` mutations and `ReplacingMergeTree` compaction currently materialize active rows in memory)*.

The MergeTree family writes custom tables to columnar `.ctseg` segments. For a legacy relational table or a built-in telemetry name, see [table kinds](../sql/statements-ddl.md#two-table-kinds). This page describes the custom-table engine, including the effect of table clauses during compaction.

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
| **`Replicated*MergeTree`** | `ENGINE = ReplicatedReplacingMergeTree('/path', '{replica}', ...)` | Parsed transparently and mapped to the corresponding engine; the ZooKeeper path and replica arguments are ignored. Durability and replication come from TrajectDB Multi-Raft or Stateless S3 when the deployment configures them, not from the engine name | Drop-in ClickHouse migration compatibility (no ZooKeeper/Keeper required) |

---

## Engine Deep-Dive & SQL Examples

### 1. `MergeTree`

Append-only columnar table sorted by `ORDER BY`. Ideal for immutable logs, evaluations, and analytics streams.

<!-- test -->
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

<!-- test -->
```sql
CREATE TABLE session_versions (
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
FROM session_versions FINAL
WHERE project_id = 'acme_prod';

-- Physically collapse obsolete versions and purge tombstones on disk:
OPTIMIZE TABLE session_versions FINAL;
```

!!! tip "PeerDB / CDC Compatibility"
    TrajectDB natively recognizes `_peerdb_version` and `_peerdb_is_deleted` columns on `ReplacingMergeTree` tables (as well as custom `version_col` and `is_deleted_col` arguments), allowing direct drop-in ingestion from PostgreSQL CDC pipelines.

### 3. `AggregatingMergeTree`

Designed as the target table for incremental `CREATE MATERIALIZED VIEW ... TO <target>` rollups storing `AggregateFunction(...)` and `SimpleAggregateFunction(...)` states:

<!-- test -->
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

<!-- test -->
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

<!-- test -->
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

## Disk-Paged `.ctseg` V2 Storage Layout & Memory Bounds

Every user-defined custom table persists on disk under `<data_dir>/custom_tables/<table>/` using disk-paged `.ctseg` V2 storage with bounded write memtables (`65,536` rows / `32 MiB` WAL) and lazy segment reads:

!!! note "Memory Bounds for Full-Table Mutations & Compaction"
    Normal ingestion and filtered scans stream through bounded write memtables and lazy per-column/per-tile segment reads. However, full-table `UPDATE`/`DELETE` mutations and `ReplacingMergeTree` compaction (`OPTIMIZE TABLE ... FINAL`) currently materialize active rows in memory; size RAM accordingly for very large mutable custom tables.

<!-- illustrative -->
```text
<data_dir>/custom_tables/<table>/
├── manifest.json            # Atomic manifest listing active .ctseg segments & schema_version
├── active.wal               # CRC32C-verified WAL ('CTWL' v1) for un-flushed memtable rows
├── seg_000000000001.ctseg   # Immutable columnar segment ('CTSG' v2: BP128/ALP/FDBP+Zstd/ZDF3 + CRC32C; v1 read-compatible)
├── seg_000000000002.ctseg   # Immutable columnar segment ('CTSG' v2: BP128/ALP/FDBP+Zstd/ZDF3 + CRC32C; v1 read-compatible)
└── ...
```

### Bounded Memtable & Automatic Flush Thresholds

The [custom table store](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs) defines the following automatic flush thresholds.

| Parameter | Default Value | Behavior |
| :--- | :---: | :--- |
| `DEFAULT_MEMTABLE_MAX_ROWS` | `65,536` rows | Automatically flushes memtable to an immutable `.ctseg` segment and rotates WAL |
| `DEFAULT_AUTO_FLUSH_WAL_FRAMES` | `1,024` frames | Triggers auto-flush even on small-batch streams to keep crash-recovery instant |
| `DEFAULT_AUTO_FLUSH_WAL_BYTES` | `32 MiB` | Caps un-flushed WAL disk footprint |

### Binary `.ctseg` Segment Architecture (`CTSG` v2, v1 Read-Compatible)

<!-- illustrative -->
```mermaid
flowchart LR
    H["64-Byte Header\nMagic 'CTSG' | Version 2 (v1 Read-Compat)\nRow Count | Schema Version\nColumn Directory Offset"] --> C1["Column Block 1\ncol_id=1 | Auto Codec\nBP128 / ALP / FDBP+Zstd / ZDF3\nOptional Per-Tile AEAD + CRC32C"]
    C1 --> C2["Column Block N\ncol_id=N | Auto Codec\nBP128 / ALP / FDBP+Zstd / ZDF3\nOptional Per-Tile AEAD + CRC32C"]
    C2 --> EX["Reserved Columns\nWRITE_SEQ_COL_ID (u32::MAX-1)\nEXTRA_COL_ID (u32::MAX)"]
    EX --> DIR["Column Directory + Per-Column / Per-Tile Zone Maps\nInt64 | UInt64 | Float64 | String Bounds"]
    DIR --> FT["8-Byte Footer\nHeader CRC32C | Magic 'CTSG'"]
```

- **Automatic Columnar V2 Codecs (`COL_ENC_*` + `CTSEG_CODEC_*`):** Physical storage automatically selects bit-exact columnar codecs per column type — **`BP128` / `Delta-BP128`** for integers and `write_seq`, **`ALP`** for floating-point columns, lex-sorted **`FDBP` + inner Zstd** for dictionary-encoded strings, and **tiled Zstd / `ZDF3` trained dictionaries** for high-cardinality strings (plus parallel `256 KiB` multi-frame Zstd, optional per-tile `TAE2` AES-256-GCM encryption so pruned tiles are never decrypted, and backwards-compatible reading of legacy `CTSG` v1 LZ4 segments). Every block is checksummed with hardware-accelerated CRC32C.
- **True `ORDER BY` Sort-on-Compact:** Compaction sorts rows physically by the table's declared `ORDER BY` key so per-column and per-tile zone maps achieve tight clustering and high pruning ratios.
- **Stable `col_id` Directory:** Columns are addressed inside `.ctseg` by permanent monotonic `col_id` (`1, 2, 3, ...`), enabling `O(1)` zero-rewrite `ADD COLUMN`, `RENAME COLUMN`, `MODIFY COLUMN`, `CLEAR COLUMN`, and `DROP COLUMN`.
- **Reserved System Column IDs:**
  - `WRITE_SEQ_COL_ID` (`u32::MAX - 1`): Stores per-row monotonic `write_seq` for `ReplacingMergeTree` LWW tie-breaking and `CLEAR COLUMN` cutoffs.
  - `EXTRA_COL_ID` (`u32::MAX`): Stores undeclared top-level JSON fields when `SETTINGS allow_extra_columns = 1`, enabling lossless preservation and zero-rewrite promotion via `ALTER TABLE ADD COLUMN`.
- **Min/Max Zone-Map Pruning (`scan_rows_filtered`):** Before decompressing (or decrypting) a `.ctseg` segment's column blocks or tiles, the query engine evaluates `WHERE` predicates (`=`, `!=`, `<`, `<=`, `>`, `>=`, `BETWEEN`, `IN`) against typed min/max bounds and skips segments/tiles whose ranges cannot satisfy the query.
- **Fail-Closed Corruption Detection & Recovery:** `CHECK TABLE <table>` verifies CRC32C checksums across every `.ctseg` segment block and `.wal` frame and validates `manifest.json` structure and referenced segment presence (individual custom-table WAL insert frames are capped at `128 MiB`; split larger inserts across multiple batches). On boot, `TrajectDb::open` checks WAL frame CRCs/lengths/opcodes, `catalog.json`, `manifest.json`, directory/segment readability (`EACCES`), and `.ctseg` header/directory CRCs + footer magic (full column-block payload CRCs are checked on read and via `CHECK TABLE`). Genuine torn WAL tails (incomplete trailing frames or all-zero tails with no valid frames following) are logged and truncated; mid-file WAL corruption, decode/opcode/I/O errors, missing manifest segments, and corrupt `catalog.json`/`manifest.json`/`.ctseg` headers fail `TrajectDb::open` closed leaving on-disk files untouched (a single bad table stops open, except corrupt individual `catalog.json` entries which are marked unavailable and blocked from `CREATE TABLE`, `RENAME TABLE` (as source or target), `DROP TABLE` and `TRUNCATE TABLE` (with or without `IF EXISTS`), `CHECK TABLE`, `export_state_bytes`, and `import_state_bytes`). A SQL `SELECT ... FROM <table>` or `INSERT INTO <table> ... VALUES` on an unavailable table fails with the same unavailable-table error, except while the statement is applied from the Multi-Raft log or run as a migration (the startup migrations directory or the admin migrations endpoint, which use the same apply path): there it keeps its not-found error, so replicas apply committed entries unchanged. While any custom table on a node is unavailable, that node also refuses to build a Multi-Raft snapshot and refuses to install one, so a snapshot can never omit the table or overwrite its files. Background snapshot compaction logs each refusal (a given message at most once a minute per shard replica), and that node's Raft log is not compacted and keeps growing; repair the catalog entry to resume snapshot compaction and snapshot catch-up on that node.

---

## Table Settings, Indexes, Projections & TTL

### `SETTINGS`

| Setting | Default | Description |
| :--- | :---: | :--- |
| `allow_extra_columns` | `1` (`true`) | Preserves undeclared top-level keys on `INSERT` in `EXTRA_COL_ID` for later promotion via `ALTER TABLE ADD COLUMN`. Set `= 0` to retain only declared keys. Undeclared keys can then be silently discarded. |
| `index_granularity` | Metadata | ClickHouse DDL metadata preserved in `catalog.json` and `SHOW CREATE TABLE`. |
| `ttl_only_drop_parts` | Metadata | ClickHouse TTL metadata setting preserved in schema catalog. |

Modify settings online at any time:

<!-- test -->
```sql
CREATE TABLE app_events (
    trace_id String, region String, amount Float64, created_at DateTime64(9)
) ENGINE = MergeTree() PARTITION BY toYYYYMM(created_at) ORDER BY trace_id;
ALTER TABLE app_events MODIFY SETTING allow_extra_columns = 0;
```

### Data-Skipping Indexes, Projections, `PARTITION BY`, `CODEC(...)` & `TTL`

!!! note "Compaction-Enforced Custom-Table `TTL` Rules"
    Custom `.ctseg` tables validate and enforce comma-separated `TTL` delete rules of the form `<col | toDateTime(col) | toDate(col) | toUnixTimestamp(col) | toDateTime64(col)> [+|- INTERVAL <N> <UNIT>] [DELETE] [WHERE <expr>]` (`SECOND`, `MINUTE`, `HOUR`, `DAY`, `WEEK`, plus calendar-exact `MONTH` and `YEAR` with end-of-month day clamping). Rules execute **only on explicit compaction** (`OPTIMIZE TABLE`, `VACUUM TABLE`, `VACUUM`, `SYSTEM COMPACT`, HTTP compact, CLI compact) — there is **no background TTL eviction timer**. Unsupported TTL clauses (`TO VOLUME`, `TO DISK`, `RECOMPRESS`, `GROUP BY`, subqueries, table-qualified `<table>.<col>` or unknown columns, unknown/`dict*`/aggregate/window functions in `DELETE WHERE`, or malformed/out-of-range intervals/`WHERE` predicates) are **rejected at DDL time** on both `CREATE TABLE` and `ALTER TABLE ... MODIFY TTL`, and `ALTER TABLE DROP/RENAME COLUMN` is blocked for columns referenced by the table's TTL. **Upgrade note:** catalogs written by older versions with unsupported legacy TTLs (such as `TO VOLUME`) emit a startup warning and fail compaction loudly across `OPTIMIZE TABLE`, `VACUUM TABLE`, plain `VACUUM`, and `SYSTEM COMPACT` until updated via `ALTER TABLE ... MODIFY TTL` or `REMOVE TTL`; legacy `toDateTime(col)` delete rules now enforce on explicit compaction. In ClickHouse SQL, a table TTL requires a temporal column or an explicit conversion. Native SQL also accepts integer epochs and ISO strings. `toDate` uses UTC midnight. TTL predicates reject `uptime()`, `version()`, `hostname()`, and backslash escapes.

### What takes effect

| Clause | Effect on custom tables |
| --- | --- |
| `ORDER BY` | Sort key on compaction. Used by engines that merge rows by key. |
| Table `TTL` | **Deletes matching rows during explicit compaction**. Remove tiering and rollup rules before replaying older DDL. Older builds could treat the first interval as unconditional deletion, ignore `WHERE` and approximate months and years. |
| `MATERIALIZE TTL` | Parsed as an empty settings change. Compact explicitly to expire rows. |
| `PARTITION BY` | Recognized time expressions split data into time partitions during compaction. These include `toYYYYMM`, `toYYYYMMDD`, `toDate`, `toStartOfMonth`, `toStartOfDay`, `toStartOfHour`, minute and second buckets, and supported `toStartOfInterval` forms. Arbitrary expressions may remain metadata. |
| `SAMPLE BY` | Discarded by the parser. Use a fractional `SAMPLE` on reads. |
| Column `CODEC` and column `TTL` | Metadata. Physical encoding is automatic. The column TTL does not schedule row expiry. |
| `INDEX` | Supported `text` or `inverted` definitions on unencrypted string columns can materialize local index sidecars. Other declarations, such as `bloom_filter` here, do not guarantee a physical lookup. |
| `PROJECTION` | Catalog metadata. Materializing it can flush data, without producing a projected copy or enabling query rewrites. |

The relevant source is `parse_time_partition_spec`, `parse_and_validate_custom_table_ttl`, `materialize_index` and `materialize_projection` in `src/storage/custom_tables.rs`. The TTL cases are exercised by [the TTL integration suite](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra09_custom_table_ttl.rs).

Declare inline inside `CREATE TABLE` or manage online via `ALTER TABLE`:

<!-- test -->
```sql
ALTER TABLE app_events
    ADD INDEX IF NOT EXISTS idx_trace trace_id TYPE bloom_filter(0.01) GRANULARITY 4;

ALTER TABLE app_events MATERIALIZE INDEX idx_trace;

ALTER TABLE app_events
    ADD PROJECTION IF NOT EXISTS prj_by_region (
        SELECT region, COUNT(*), SUM(amount) GROUP BY region
    );

ALTER TABLE app_events MATERIALIZE PROJECTION prj_by_region;
INSERT INTO app_events VALUES
    ('retained', 'north', 1, 1704067200000000000),
    ('expired', 'south', 2, 1706745600000000000);
ALTER TABLE app_events MODIFY TTL created_at + INTERVAL 30 DAY DELETE WHERE region = 'south';
OPTIMIZE TABLE app_events FINAL;
-- expect [{"trace_id":"retained"}]
SELECT trace_id FROM app_events ORDER BY trace_id;
ALTER TABLE app_events REMOVE TTL;
```

The example keeps the north row even though both timestamps are old enough to expire. Removing the TTL prevents future expiry under that rule. It does not recover previously deleted rows.

All indexes, projections, codecs, comments, `PARTITION BY`, `PRIMARY KEY`, `ORDER BY`, `TTL`, and `SETTINGS` are persisted in `catalog.json` and reconstructed by `SHOW CREATE TABLE <table>` for ClickHouse migration compatibility (`ORDER BY` actively drives physical sort-on-compact and `ReplacingMergeTree` / `SummingMergeTree` / `CollapsingMergeTree` merge keys; table `TTL` and recognized time `PARTITION BY` expressions also act during compaction, as listed above). TrajectDB has no background TTL timer, so schedule `OPTIMIZE TABLE <table>` for regular retention cleanup on a custom table, or run an explicit `ALTER TABLE <table> DELETE WHERE ...` followed by `OPTIMIZE TABLE <table>`.

---

## Multi-Tenant Ownership & RBAC Enforcement

Custom tables, incremental materialized views and dictionaries created by a non-admin role record that role as `owner_role`, with an optional `tenant_scope`. Objects created by administrators have neither field set.

- **Repeated creation** requires the same owner role and tenant scope. A live view stores only the owner role. An administrator cannot use `IF NOT EXISTS` to adopt a role-owned object.
- **Shared custom tables** accept `IF NOT EXISTS` retries from writers with a table grant, in the original database. The exception covers only unowned custom tables. A grant does not override another role's ownership.
- **Reserved built-in table names:** `CREATE TABLE` rejects the 10 reserved built-in table names (`spans`, `traces`, `scores`, `annotations`, `users`, `conversations`, `experiments`, `attribute_catalog`, `observations`, `tracer_observation_span`) so user-defined custom tables and MVs cannot shadow built-in telemetry tables, with two exceptions. The `traces` exception permits a physical custom table that can shadow the rollup. An `IF NOT EXISTS` declaration for `spans` or `scores` can register extensions. Additionally, avoid colliding with built-in query aliases (such as `sessions`, `trace_sessions`, `end_users`, `eval_results`, `tracer_observation_span_v2`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score`, `dataset_runs`) unless you intend to target them explicitly or use a prefix (e.g., `--target-prefix` in `trajectdb pg-mirror`).

---

## Limits

Plan memory for full-table mutations and final merges. Verify the result of compaction on a copy before using a new retention rule.

## Not supported

Move and recompression TTL rules, per-column codec overrides and arbitrary partition operations require changes during migration.

## Related Documentation

- [Data Types Reference](data-types.md) — All 28+ SQL types & codecs
- [Built-In Tables Reference](built-in-tables.md) — Built-in telemetry schemas & `spans`/`scores` extensions
- [System Tables Reference](system-tables.md) — Inspect parts, columns, and mutations via `system.parts` and `system.tables`
- [Maintenance & Compaction](../operations/maintenance-and-compaction.md) — `OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, and S3 orphan GC
