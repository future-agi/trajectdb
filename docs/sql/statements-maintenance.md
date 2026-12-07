# Maintenance, Administration & Diagnostics Statements

TrajectDB provides first-class SQL maintenance commands covering segment compaction, `.tdv` deletion reclamation, CRC32C/BLAKE3 corruption verification, runtime `SYSTEM` controls, live query cancellation, unified atomic BLAKE3 backups, WAL Point-in-Time Recovery (PITR), cold tape archival, and query-plan inspection.

!!! warning "Administrative Privileges"
    Maintenance statements (`OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, `SYSTEM ...`, `KILL QUERY`, `BACKUP TO`, `RESTORE`, `FLUSH`, `COMPACT`, `VERIFY INTEGRITY`, `ARCHIVE TO TAPE`, `APPLY RETENTION`) require an admin/superuser role when authentication is enabled.

---

## Compaction & Space Reclamation

### `OPTIMIZE TABLE`

Merges memtables and multiple small segments into compacted, sorted segments, applies `ReplacingMergeTree`/`SummingMergeTree`/`CollapsingMergeTree` merges, physically reclaims dropped columns and `.tdv` deleted rows, and flushes attached Materialized View WAL checkpoints.

#### Syntax

```sql
OPTIMIZE TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ] [ PARTITION <p> ] [ FINAL ] [ DEDUPLICATE [ BY <cols> ] ] [ SETTINGS ... ];
```

| Target | Action Performed |
| :--- | :--- |
| `spans` | Flushes active span memtable, runs `.tseg` segment compaction + `.tdv` deletion reclamation, compacts Eval LSM SSTables, and checkpoints MV states. This (without `FINAL`) is the routine form. With `FINAL`, while read-time LWW dedup is on, runs the blocking operator full LWW reconcile over every hot segment instead. It must be issued directly on each node, one node at a time: the Coordinator refuses it, and a Multi-Raft replicated apply runs the ordinary compaction instead (see [Read-Time LWW Dedup and the Full Reconcile](../operations/maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile-v181)). |
| Custom `.ctseg` table | Flushes memtable to `.ctseg`, merges segments via `compact_table` (applying LWW dedup/tombstones when `FINAL` is specified), reclaims dropped column bytes, and checkpoints MV states. |

```sql
-- Compact a custom ReplacingMergeTree table and collapse all LWW versions/tombstones
OPTIMIZE TABLE customer_eval_runs FINAL;

-- Compact built-in spans segments and flush Materialized View checkpoints
OPTIMIZE TABLE spans;

-- Operator only: full LWW reconcile while read-time LWW dedup is on. Blocks the node for the
-- whole pass; issue it directly on one node at a time (the Coordinator refuses it).
OPTIMIZE TABLE spans FINAL;
```

---

### `VACUUM`

Reclaims disk space across the entire database (or a single specified table): compacts `.tseg`/`.ctseg` segments, physically purges rows marked by `.tdv` Roaring deletion vectors, compacts Eval LSM tombstones, rebuilds auxiliary indexes, and triggers S3 orphan garbage collection in Stateless S3 mode.

#### Syntax

```sql
VACUUM;
VACUUM [ TABLE ] [ <db>. ]<table_name>;
```

#### Return Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `segments_compacted` | `Int64` | Number of columnar segments merged and rewritten. |
| `eval_ssts_compacted` | `Int64` | Number of Eval LSM SSTables compacted. |
| `indexes_rebuilt` | `Bool` | Whether auxiliary full-text/vector indexes were refreshed. |

```sql
-- Full-database space reclamation after GDPR deletes
DELETE USER 'user_gdpr_request_99';
VACUUM;

-- Single-table vacuum on a custom table
VACUUM TABLE customer_eval_runs;
```

---

### `FLUSH` & `COMPACT`

Low-level engine persistence commands for scripting and operational runbooks:

- **`FLUSH;`**: Atomically flushes span memtables, custom-table memtables, Merkle-DAG chunks, Eval LSM memtables, Materialized View WAL checkpoints, and indexes to disk. Returns `status = 'FLUSHED'`.
- **`COMPACT;`**: Compacts built-in `.tseg` segments and Eval LSM `.tsst` files immediately. Returns `(segments_compacted, eval_ssts_compacted)`.

```sql
FLUSH;
COMPACT;
```

---

## Integrity Verification (`CHECK TABLE` & `VERIFY INTEGRITY`)

### `CHECK TABLE`

Runs cryptographic integrity verification across every part of a table — checking CRC32C checksums and headers on every `.ctseg` segment, `.wal` frame, and `manifest.json` (for custom tables) or every `.tseg`, `.tidx`, and `.tdv` file (for `spans`).

#### Syntax

```sql
CHECK TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ];
```

#### Return Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `part_name` | `String` | Segment or WAL filename checked (e.g., `seg_00000001.ctseg`). |
| `is_passed` | `Bool` | `true` if all CRC32C/BLAKE3 checks passed; `false` on corruption. |
| `rows` | `Int64` | Row count recorded in the part header. |
| `bytes` | `Int64` | Physical file size in bytes. |
| `message` | `String` | `"OK"` or detailed diagnostic mismatch reason. |

```sql
CHECK TABLE spans;
CHECK TABLE customer_eval_runs;
```

### `VERIFY INTEGRITY`

Runs the deep end-to-end bit-rot scrubber (`src/storage/scrubber.rs`) across the entire database — re-hashing every `.tseg` segment, every Merkle-DAG `chunks/` object with BLAKE3, and every Eval LSM `.tsst` file.

#### Return Columns

`healthy` (`Bool`), `segments` (`Int64`), `chunks_blake3` (`Int64`), `eval_ssts` (`Int64`), `corruptions` (`Int64`), plus a detailed ASCII report.

```sql
VERIFY INTEGRITY;
```

---

## `SYSTEM` Operational Controls

ClickHouse-compatible runtime administration commands for controlling background merges, flushing logs, reloading dictionaries, clearing caches, and synchronizing replicas without restarting the server.

| Statement | Behavior |
| :--- | :--- |
| **`SYSTEM FLUSH LOGS;`** | Flushes buffered query log entries, audit logs, and telemetry snapshots to disk immediately. |
| **`SYSTEM STOP MERGES [table];`** | Pauses background compaction merges (useful during heavy bulk imports or incident forensics). |
| **`SYSTEM START MERGES [table];`** | Resumes background compaction merges. |
| **`SYSTEM RELOAD DICTIONARIES;`** (or `RELOAD DICTIONARIES;`) | Reloads **all** registered ClickHouse dictionaries from their backing tables/files immediately. |
| **`SYSTEM RELOAD DICTIONARY <name>;`** | Reloads a single named dictionary (equivalent to `RELOAD DICTIONARY <name>;`). |
| **`SYSTEM COMPACT [table];`** | Triggers immediate synchronous compaction (all tables or a single named table). |
| **`SYSTEM DROP [MARK \| UNCOMPRESSED \| QUERY \| COMPILED \| EXPRESSION] CACHE;`** | Evicts the in-memory block/mark cache and query result cache to reclaim RAM or benchmark cold reads. |
| **`SYSTEM SYNC REPLICA [table];`** | Waits for pending WAL/Multi-Raft replication or Stateless S3 catalog synchronization to catch up. |

```sql
-- Pause background merges during a large historical backfill
SYSTEM STOP MERGES;
-- ... run bulk ingestion ...
SYSTEM START MERGES;
SYSTEM COMPACT customer_eval_runs;

-- Refresh dictionaries and clear caches
SYSTEM RELOAD DICTIONARIES;
SYSTEM DROP MARK CACHE;
SYSTEM FLUSH LOGS;
SYSTEM SYNC REPLICA;
```

---

## Active Query Management (`SHOW PROCESSES` & `KILL QUERY`)

Monitor currently executing queries and cancel runaway or expensive queries cleanly via `query_id`.

### Syntax

```sql
SHOW PROCESSES;

SELECT query_id, user, elapsed, query
FROM system.processes
ORDER BY elapsed DESC;

KILL QUERY WHERE query_id = '<query_id>' [ SYNC | ASYNC | TEST ];
```

### Example

```sql
-- 1. Identify long-running queries
SELECT query_id, user, elapsed, query
FROM system.processes
WHERE elapsed > 10.0;

-- 2. Cancel a runaway query immediately
KILL QUERY WHERE query_id = 'q_9f3a8c12e4b01928';
```

!!! note "Graceful Cooperative Cancellation"
    `KILL QUERY` trips the query's atomic cancellation token (`QueryExecutionContext`), causing segment scans, aggregations, and joins to abort promptly at the next batch boundary without corrupting state or holding locks.

---

## Backup, Restore, PITR & Cold Tape Archival

### Unified Atomic BLAKE3 `BACKUP TO` & CLI Restore

`BACKUP TO` flushes all span memtables, custom `.ctseg` tables, and incremental Materialized View states before writing a single BLAKE3-verified snapshot covering WAL, `.tseg`/`.tdv`/`.tidx`, Merkle `chunks/`, `.thnsw` vector indexes, `eval_lsm`, RBAC/KMS `envelopes.json`, `custom_tables/`, `mv_states/`, `dictionaries/`, `builtin_schema_extensions.json`, `schema_migrations.json`, and `databases.json`.

To verify or restore a BLAKE3 directory backup safely without racing live writers, use `trajectdb verify-backup` and `trajectdb restore` (which verify every BLAKE3 file checksum **before** mutating the target directory and clean stale files atomically).

#### Syntax

```sql
-- Online hot consistent SQL backup
BACKUP TO '<target_dir>';
```

```bash
# Offline BLAKE3 verification and atomic restore via CLI
trajectdb verify-backup --backup /mnt/backups/trajectdb_2026_01_15
trajectdb restore --backup /mnt/backups/trajectdb_2026_01_15 --target /var/lib/trajectdb
```

#### `BACKUP TO` Return Columns

`backup_dir` (`String`), `files_copied` (`Int64`), `total_bytes` (`Int64`).

```sql
BACKUP TO '/mnt/backups/trajectdb_2026_01_15';
```

### Point-in-Time Recovery (`RESTORE PITR`)

Replays archived WAL segments from a source backup/archive directory into a target recovery directory up to an exact Log Sequence Number (`LSN`):

```sql
RESTORE PITR '/var/lib/trajectdb' TO '/var/lib/trajectdb_recovered' LSN 42000;
```

### Sequential Cold Tape Archival & Retention (`ARCHIVE TO TAPE`, `RESTORE FROM TAPE`, `APPLY RETENTION`)

Offload aged segments into WORM `.ttape` archives with per-entry CRC32C + BLAKE3 verification, restore directly back to hot storage, or run configured lifecycle retention policies (`Hot -> Warm -> Cold -> Tape -> Expired`):

```sql
-- Inspect current hot/warm/cold/tape tier placement
SHOW TIERS;

-- Archive segments older than a nanosecond timestamp and offload local hot copies
ARCHIVE TO TAPE '/mnt/archive/2026_q1.ttape' BEFORE 1759276800000000000 OFFLOAD;

-- Restore archived segments back to active storage
RESTORE FROM TAPE '/mnt/archive/2026_q1.ttape';

-- Enforce configured Hot -> Warm -> Cold -> Expired retention policy
APPLY RETENTION;
```

See [Backup, Restore & PITR](../operations/backup-restore-pitr.md) and [Maintenance & Compaction](../operations/maintenance-and-compaction.md) for production automation and disaster-recovery runbooks.

---

## Statistics & Query Plan Inspection (`STATS`, `ANALYZE TABLE`, `EXPLAIN`)

### `STATS` & `ANALYZE TABLE`

- **`STATS;`**: Returns key-value engine telemetry metrics (`metric`, `value`) including span counts, segment counts, memory usage, Merkle-DAG dedup ratio, and cache hit counters.
- **`ANALYZE TABLE <table>;`**: Profiles every column of `<table>` (row count, null count, distinct count, min/max values) and updates the `table_stats` (`pg_stats`) catalog table.

```sql
STATS;
ANALYZE TABLE spans;
SELECT column_name, row_count, null_count, distinct_count, min_val, max_val
FROM table_stats
WHERE table_name = 'spans';
```

### `EXPLAIN` & `EXPLAIN ANALYZE`

Inspect the query planner's predicate-pushdown decisions — including exact `.tseg` segment pruning via min/max zonemaps, Split-Block Bloom filters, trigram Blooms, shredded `SA02` subcolumns, BM25 FST, HNSW vector index, and trajectory matcher.

- **`EXPLAIN <stmt>`**: Builds and renders the plan without executing the query (still enforces RBAC table access checks).
- **`EXPLAIN ANALYZE <stmt>`**: Renders the plan, executes the query, and appends actual wall-clock runtime (`elapsed_ms`), `rows_returned`, `segments_scanned`, and `segments_pruned`.

```sql
EXPLAIN ANALYZE
SELECT
    attributes->'tenant.region' AS region,
    COUNT(*) AS calls,
    P95(duration_ms) AS p95_ms
FROM spans
WHERE project_id = 'acme_prod'
  AND model = 'claude-sonnet-4'
  AND start_ns >= 1740000000000000000
  AND duration_ms >= 250
GROUP BY attributes->'tenant.region';
```

Example output:

```text
QueryPlan(table=spans)
  Segments: total=48, pruned_by_zonemap_or_bloom=45, scanned=3
  FastPath: columnar_projection=true, shredded_attr_subcolumns=true
  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false
  Filter.model = 'claude-sonnet-4'
  ActualExecution: elapsed_ms=2.418, rows_returned=4, segments_scanned=3, segments_pruned=45
```

!!! tip "Diagnosing Slow Queries"
    Check `FastPath: columnar_projection=true` and `pruned_by_zonemap_or_bloom` in `EXPLAIN ANALYZE`. Queries that filter on `project_id`, `trace_id`, `user_id`, `model`, `tool_name`, `start_ns`, `duration_ms`, `cost_usd`, or `attributes->'key'` prune 95%+ of cold segments without decoding payload bytes.

---

## See Also

- [Maintenance & Compaction Operations Guide](../operations/maintenance-and-compaction.md)
- [Backup, Restore & PITR Operations Guide](../operations/backup-restore-pitr.md)
- [System Tables Reference](../reference/system-tables.md)
- [CLI Reference](../interfaces/cli-reference.md)
