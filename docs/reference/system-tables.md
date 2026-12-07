# System Tables Reference (`system.*`)

TrajectDB provides **11 live virtual `system.*` introspection tables** modeled directly after ClickHouse's `system` database. Query them over HTTP (`/api/v1/query` or ClickHouse HTTP `/`), ClickHouse Native TCP (`:9000`), PGwire (`:5432`), Arrow Flight SQL (`:4317`), or `trajectdb query` using standard `SELECT ... WHERE ... ORDER BY ... LIMIT ...`.

---

## Summary of All 11 `system.*` Virtual Tables

| Table | What It Exposes | Typical Use Case |
| :--- | :--- | :--- |
| [`system.tables`](#1-systemtables) | Every built-in, custom, MV, and system table across databases | Schema discovery, BI catalog introspection, migration checks |
| [`system.columns`](#2-systemcolumns) | Column-by-column metadata (types, defaults, codecs, comments) across all tables | Schema audits, ORM/BI codegen, verifying `ALTER TABLE` |
| [`system.parts`](#3-systemparts) | On-disk `.tseg` (spans) and `.ctseg` (custom table) segments/parts | Monitoring part fragmentation, compression, compaction cadence |
| [`system.metrics`](#4-systemmetrics) | Live engine counters & gauges (spans, memory, cache, queries, merges) | Instant SQL health checks without Prometheus |
| [`system.settings`](#5-systemsettings) | Active engine & query runtime settings and defaults | Verifying limits (`max_query_ms`, `block_cache_mb`, etc.) |
| [`system.processes`](#6-systemprocesses) | Currently executing queries (`query_id`, user, SQL, elapsed time) | Identifying runaway queries to cancel with `KILL QUERY` |
| [`system.query_log`](#7-systemquery_log) | Historical completed/failed query executions & latency/row stats | P99 query latency profiling & slow-query debugging |
| [`system.dictionaries`](#8-systemdictionaries) | Registered ClickHouse dictionaries, layouts, lifetimes & entry counts | Monitoring dictionary health & reload freshness |
| [`system.mutations`](#9-systemmutations) | Schema evolution (`schema_version`), `UPDATE`/`DELETE` & `CLEAR COLUMN` history | Auditing online mutations and schema versions |
| [`system.replicas`](#10-systemreplicas) | Shard replication / Multi-Raft / Stateless S3 replica status | Verifying Raft leader/quorum health & replication lag |
| [`system.migrations`](#11-systemmigrations) | Versioned BLAKE3-verified SQL migrations applied via `trajectdb migrate` | Auditing schema deployment history & detecting drift |

!!! info "RBAC Access Control"
    `system.tables`, `system.columns`, `system.parts`, and `system.dictionaries` respect tenant/RBAC scoping so non-admin roles only see objects they are authorized to access. Cluster-wide administrative tables (`system.processes`, `system.query_log`, `system.replicas`, `system.migrations`) require admin privileges when authentication is enabled.

---

## 1. `system.tables`

Lists every table and view registered in the engine (built-in tables, user-defined custom tables, Materialized Views, and `system.*` virtual tables).

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name (`default`, `system`, or user-created database) |
| `name` | `String` | Table or view name |
| `engine` | `String` | Storage engine (`NATIVE_COLUMNAR`, `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, `VersionedCollapsingMergeTree`, `MaterializedView`, `System`, ...) |
| `is_temporary` | `UInt8` | Always `0` for persistent tables |
| `total_rows` | `UInt64` | Current row count (memtable + disk segments) |
| `total_bytes` | `UInt64` | Approximate on-disk compressed byte footprint |
| `sorting_key` | `String` | Comma-separated `ORDER BY` key columns |
| `primary_key` | `String` | Comma-separated `PRIMARY KEY` columns |
| `partition_key` | `String` | `PARTITION BY` expression (empty if unpartitioned) |
| `create_table_query` | `String` | Reconstructed runnable `CREATE TABLE` / `CREATE MATERIALIZED VIEW` DDL |
| `comment` | `String` | Table-level `COMMENT` metadata |

### Diagnostic Queries

```sql
-- List all non-system tables with engines and row counts
SELECT database, name, engine, total_rows, total_bytes, sorting_key
FROM system.tables
WHERE database != 'system'
ORDER BY total_bytes DESC;

-- Find all ReplacingMergeTree tables
SELECT name, sorting_key, create_table_query
FROM system.tables
WHERE engine = 'ReplacingMergeTree';
```

---

## 2. `system.columns`

Complete column catalog across built-in tables (including live `BuiltinColumnExtension` columns added via `ALTER TABLE spans|scores`), custom `.ctseg` tables, and Materialized Views.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `table` | `String` | Table name |
| `name` | `String` | Column name |
| `type` | `String` | Canonical ClickHouse type string (e.g. `LowCardinality(String)`, `DateTime64(6, 'UTC')`, `Decimal(18, 6)`) |
| `position` | `UInt64` | 1-based ordinal position in table schema |
| `default_kind` | `String` | `DEFAULT`, `MATERIALIZED`, `ALIAS`, or empty string |
| `default_expression` | `String` | Default value or expression string |
| `compression_codec` | `String` | Declared `CODEC(...)` metadata (if any) |
| `comment` | `String` | Column-level `COMMENT` metadata |

### Diagnostic Queries

```sql
-- Inspect every column and codec on a custom table
SELECT position, name, type, default_kind, default_expression, compression_codec
FROM system.columns
WHERE table = 'app_events'
ORDER BY position;

-- Find all tables containing a `trace_id` column for cross-table joins
SELECT database, table, type
FROM system.columns
WHERE name = 'trace_id' AND database != 'system'
ORDER BY table;
```

---

## 3. `system.parts`

Exposes every active on-disk columnar segment/part across both built-in **`spans` (`.tseg`)** and user-defined **custom tables (`.ctseg`)**.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name (`default` or custom DB) |
| `table` | `String` | Table name (`spans` or custom table name) |
| `name` | `String` | Part/segment filename (e.g. `seg_000000000001.tseg`, `seg_000000000003.ctseg`) |
| `active` | `UInt8` | `1` if active in current manifest, `0` if superseded/pending GC |
| `rows` | `UInt64` | Row count stored inside this segment |
| `bytes_on_disk` | `UInt64` | Compressed byte size on NVMe / object storage |
| `compression_codec` | `String` | Compression profile / codec (`LZ4`, `Fast`, `Balanced`, `MaxRatio`) |
| `schema_version` | `UInt64` | Table `schema_version` active when this part was written |

### Diagnostic Queries

```sql
-- Identify tables with high part counts that would benefit from OPTIMIZE TABLE
SELECT table, COUNT(*) AS active_parts, SUM(rows) AS total_rows, SUM(bytes_on_disk) AS disk_bytes
FROM system.parts
WHERE active = 1
GROUP BY table
ORDER BY active_parts DESC;

-- Inspect segment schema versions before/after online ALTER TABLE
SELECT table, name, rows, bytes_on_disk, schema_version
FROM system.parts
WHERE table = 'app_events'
ORDER BY name;
```

---

## 4. `system.metrics`

Live point-in-time engine metrics exposed directly as SQL rows (mirroring key Prometheus gauges and counters).

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `metric` | `String` | Metric identifier (e.g. `Query`, `Merge`, `SpansTotal`, `ColumnarSegments`, `CustomTables`, `MergesPaused`, `ActiveQueries`, `BlockCacheBytes`) |
| `value` | `Int64` | Current numeric value |
| `description` | `String` | Human-readable metric description |

### Diagnostic Query

```sql
SELECT metric, value, description
FROM system.metrics
ORDER BY metric;
```

---

## 5. `system.settings`

Displays active server, query-guard, storage, and compaction configuration settings.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `name` | `String` | Setting name (e.g. `max_query_ms`, `max_query_memory_mb`, `block_cache_mb`, `compression_profile`, `merges_paused`, `stateless_s3`) |
| `value` | `String` | Current effective runtime value |
| `changed` | `UInt8` | `1` if overridden from default, `0` if default |
| `description` | `String` | Setting explanation |

### Diagnostic Query

```sql
SELECT name, value, changed, description
FROM system.settings
WHERE changed = 1
ORDER BY name;
```

---

## 6. `system.processes`

Lists queries currently executing on the node (equivalent to `SHOW PROCESSES`). Pair with `KILL QUERY WHERE query_id = '...'` to terminate runaway queries cleanly.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `query_id` | `String` | Unique query execution ID |
| `user` | `String` | Authenticated role/user executing the query |
| `query` | `String` | SQL query text |
| `elapsed` | `Float64` | Seconds elapsed since query start |
| `read_rows` | `UInt64` | Rows scanned so far |
| `memory_usage` | `UInt64` | Estimated query memory usage in bytes |
| `is_cancelled` | `UInt8` | `1` if cancellation has been requested |

### Diagnostic Query

```sql
-- Find long-running queries (> 5 seconds)
SELECT query_id, user, elapsed, query
FROM system.processes
WHERE elapsed > 5.0
ORDER BY elapsed DESC;
```

---

## 7. `system.query_log`

Ring buffer of recently completed and failed SQL queries for latency profiling and audit debugging.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `query_id` | `String` | Unique query execution ID |
| `event_time` | `DateTime64(6)` | Query completion timestamp |
| `user` | `String` | Authenticated role/user |
| `query` | `String` | SQL query text |
| `query_duration_ms` | `Float64` | Total wall-clock execution duration in milliseconds |
| `result_rows` | `UInt64` | Number of rows returned |
| `status` | `String` | `OK` or `ERROR` |
| `exception` | `String` | Error message if `status = 'ERROR'` |

### Diagnostic Queries

```sql
-- Top 10 slowest queries
SELECT event_time, user, query_duration_ms, result_rows, query
FROM system.query_log
ORDER BY query_duration_ms DESC
LIMIT 10;

-- Recent failed queries
SELECT event_time, user, exception, query
FROM system.query_log
WHERE status = 'ERROR'
ORDER BY event_time DESC
LIMIT 20;
```

---

## 8. `system.dictionaries`

Lists every ClickHouse dictionary registered via `CREATE DICTIONARY`, its source, layout, refresh lifetime, and live entry count.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `name` | `String` | Dictionary name |
| `status` | `String` | `LOADED`, `LOADING`, or `FAILED` |
| `origin` | `String` | Source descriptor (`CLICKHOUSE(...)` or `FILE(...)`) |
| `type` | `String` | Layout (`FLAT`, `HASHED`, `COMPLEX_KEY_HASHED`) |
| `element_count` | `UInt64` | Number of entries currently loaded in memory |
| `bytes_allocated` | `UInt64` | Approximate in-memory footprint in bytes |
| `lifetime_min` | `UInt64` | Minimum auto-refresh interval in seconds |
| `lifetime_max` | `UInt64` | Maximum auto-refresh interval in seconds |
| `last_successful_update_time` | `DateTime64(6)` | Timestamp of most recent successful load/reload |

### Diagnostic Query

```sql
SELECT name, status, type, element_count, lifetime_min, lifetime_max, last_successful_update_time
FROM system.dictionaries
ORDER BY name;
```

---

## 9. `system.mutations`

Tracks schema versions and mutation operations (`ALTER TABLE UPDATE/DELETE`, `CLEAR COLUMN`, schema evolution) across custom and built-in tables.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `table` | `String` | Target table name |
| `mutation_id` | `String` | Monotonic mutation / schema version identifier |
| `command` | `String` | Mutation or schema evolution descriptor |
| `create_time` | `DateTime64(6)` | Timestamp when applied |
| `is_done` | `UInt8` | `1` when completed (TrajectDB applies online mutations synchronously) |

### Diagnostic Query

```sql
SELECT table, mutation_id, command, is_done
FROM system.mutations
ORDER BY table, mutation_id;
```

---

## 10. `system.replicas`

Reports replication status for single-node, Multi-Raft quorum shards, and Stateless S3 deployments.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `table` | `String` | Table name |
| `engine` | `String` | Effective table engine |
| `is_leader` | `UInt8` | `1` if this node is the active Raft leader / writer |
| `is_readonly` | `UInt8` | `1` if replica is read-only / fenced |
| `replica_name` | `String` | Node or shard replica identifier |
| `total_replicas` | `UInt32` | Total replicas configured for this shard group |
| `active_replicas` | `UInt32` | Healthy reachable replicas in the quorum |
| `log_pointer` | `UInt64` | Latest applied Raft log index or S3 manifest sequence |

### Diagnostic Query

```sql
SELECT table, is_leader, is_readonly, active_replicas, total_replicas, log_pointer
FROM system.replicas
ORDER BY table;
```

---

## 11. `system.migrations`

Live ledger of every versioned `.sql` schema migration recorded by TrajectDB's built-in `MigrationStore` (`schema_migrations.json`, synced to Stateless S3 and included in atomic `BACKUP`/`RESTORE`).

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `version` | `String` | Unique migration version key (full filename stem, e.g. `002_spans_v2`, safely disambiguating shared numeric prefixes like `021_a` and `021_b`) |
| `name` | `String` | Descriptive migration name |
| `checksum` | `String` | 64-character BLAKE3 hex digest of the `.sql` file contents |
| `applied_at_ns` | `UInt64` | Unix nanosecond timestamp when migration completed |
| `execution_ms` | `UInt64` | Execution duration in milliseconds |
| `statements_count` | `UInt64` | Number of SQL statements executed inside the migration file |
| `status` | `String` | `applied` (or error status) |

### Diagnostic Queries

```sql
-- Audit full schema migration history
SELECT version, name, statements_count, execution_ms, status, checksum
FROM system.migrations
ORDER BY version;

-- Verify expected migration count in CI/CD deployment gates
SELECT COUNT(*) AS applied_migrations FROM system.migrations WHERE status = 'applied';
```

---

## Related Documentation

- [Maintenance SQL Statements](../sql/statements-maintenance.md) — `OPTIMIZE TABLE`, `CHECK TABLE`, `SYSTEM ...`, `KILL QUERY`
- [Schema Migrations Playbook](../operations/schema-migrations.md) — `trajectdb migrate plan|up|status|validate` & drift remediation
- [Monitoring & Alerts](../operations/monitoring-and-alerts.md) — Prometheus `/metrics` & 20-panel Grafana dashboard
- [Troubleshooting Playbooks](../operations/troubleshooting.md) — Using `system.processes`, `system.query_log`, and `system.parts` during incidents
