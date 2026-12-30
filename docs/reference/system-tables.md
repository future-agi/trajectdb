# System Tables Reference (`system.*`)

TrajectDB provides **15 live virtual `system.*` introspection tables** modeled directly after ClickHouse's `system` database. Query them over HTTP (`/api/v1/query` or ClickHouse HTTP `/`), ClickHouse Native TCP (`:9000`), PGwire (`:5432`), Arrow Flight SQL (`:4317`), or `trajectdb query` using standard `SELECT ... WHERE ... ORDER BY ... LIMIT ...`.

The process list and query log describe the node answering the query. **Do not use `system.replicas` for health checks or `system.mutations` as an audit trail.** Both provide compatibility output only.

---

## Summary of All 15 `system.*` Virtual Tables

| Table | What It Exposes | Typical Use Case |
| :--- | :--- | :--- |
| [`system.tables`](#1-systemtables) | Every built-in, custom, MV, dictionary and system table across databases | Schema discovery, BI catalog introspection, migration checks |
| [`system.columns`](#2-systemcolumns) | Column-by-column metadata (types, defaults, codecs, comments) across built-in and custom tables | Schema audits, ORM/BI codegen, verifying `ALTER TABLE` |
| [`system.parts`](#3-systemparts) | On-disk `.tseg` (spans) and `.ctseg` (custom table) segments/parts, plus buffered memtable parts | Monitoring part fragmentation, compression, compaction cadence |
| [`system.metrics`](#4-systemmetrics) | Live engine counters & gauges (uptime, active queries, segments, memtable rows, catalogs, query cache) | Instant SQL health checks without Prometheus |
| [`system.settings`](#5-systemsettings) | Selected engine settings, parser guards and compatibility values | Verifying `merges_paused`, `stateless_s3`, `max_query_depth` and compatibility settings |
| [`system.processes`](#6-systemprocesses) | Currently executing queries (`query_id`, user, SQL, elapsed time) | Identifying runaway queries to cancel with `KILL QUERY` |
| [`system.query_log`](#7-systemquery_log) | Recently completed query executions with latency, row and pruning stats | Query latency profiling & slow-query debugging |
| [`system.dictionaries`](#8-systemdictionaries) | Registered ClickHouse dictionaries, layouts, keys, sources, lifetimes & entry counts | Monitoring dictionary contents & refresh settings |
| [`system.mutations`](#9-systemmutations) | ClickHouse-compatible mutation columns (compatibility stub, always empty) | Client compatibility only |
| [`system.replicas`](#10-systemreplicas) | ClickHouse-compatible replica columns with fixed values (compatibility stub) | Client compatibility only |
| [`system.migrations`](#11-systemmigrations) | Versioned BLAKE3-verified SQL migrations applied via `trajectdb migrate` | Auditing schema deployment history & detecting drift |
| [`system.databases`](#databases-functions-clusters-and-the-single-row-table) | Visible logical databases | Database discovery for BI tools |
| [`system.functions`](#databases-functions-clusters-and-the-single-row-table) | A curated subset of function names | Client autocompletion |
| [`system.clusters`](#databases-functions-clusters-and-the-single-row-table) | A fixed localhost entry | Client compatibility |
| [`system.one`](#databases-functions-clusters-and-the-single-row-table) | One row with `dummy = 0` | Scalar expressions |

!!! info "RBAC Access Control"
    `system.tables`, `system.columns`, `system.parts`, `system.dictionaries` and `system.replicas` respect tenant/RBAC scoping so non-admin roles only see objects they are authorized to access (span parts and span totals are shown to admins only). A custom table or materialized view without an owner is listed for every role that is granted it, as in `SHOW TABLES`. For a non-admin role with a row policy, its row count and size are shown as `0` and its parts are left out. With authentication enabled, `system.processes`, `system.query_log`, `system.mutations` and `system.replicas` require administrative access. The other system tables, including `system.migrations`, are outside that admin-only check. Table permissions, owner checks and policies can still affect results.

## Column index

Generated from `materialize_system_table` in `src/query/executor.rs` by `scripts/generate_sql_reference.py`. The [SQL smoke test](../guides/sql-reference.md) compares the list with live results, including empty tables.

<!-- generated-sql -->

The executor defines **15 virtual tables**.

| Table | Columns in result order |
| --- | --- |
| `system.tables` | `database`, `name`, `engine`, `total_rows`, `total_bytes`, `sorting_key`, `partition_key`, `primary_key`, `create_table_query`, `comment` |
| `system.columns` | `database`, `table`, `name`, `type`, `position`, `default_kind`, `default_expression`, `compression_codec`, `comment` |
| `system.parts` | `database`, `table`, `name`, `active`, `rows`, `bytes_on_disk`, `compression_codec`, `schema_version` |
| `system.metrics` | `metric`, `value`, `description` |
| `system.settings` | `name`, `value`, `changed`, `description`, `type`, `readonly` |
| `system.processes` | `query_id`, `user`, `query`, `elapsed`, `started_ns`, `is_cancelled` |
| `system.query_log` | `type`, `event_time`, `timestamp_ns`, `query_duration_ms`, `elapsed_ms`, `result_rows`, `row_count`, `segments_scanned`, `segments_pruned`, `fast_path`, `cache_hit`, `query`, `sql` |
| `system.dictionaries` | `database`, `name`, `status`, `type`, `key`, `attribute_names`, `element_count`, `source`, `lifetime_min`, `lifetime_max` |
| `system.mutations` | `database`, `table`, `mutation_id`, `command`, `create_time`, `is_done`, `parts_to_do`, `latest_fail_reason` |
| `system.replicas` | `database`, `table`, `engine`, `is_leader`, `is_readonly`, `total_replicas`, `active_replicas`, `queue_size`, `log_pointer`, `zookeeper_path` |
| `system.migrations` | `version`, `name`, `checksum`, `applied_at_ns`, `execution_ms`, `statements_count`, `status` |
| `system.databases` | `name`, `engine`, `data_path`, `metadata_path`, `uuid`, `comment` |
| `system.functions` | `name`, `is_aggregate`, `case_insensitive`, `alias_to`, `origin` |
| `system.clusters` | `cluster`, `shard_num`, `shard_weight`, `replica_num`, `host_name`, `host_address`, `port`, `is_local`, `user`, `default_database` |
| `system.one` | `dummy` |

<!-- /generated-sql -->

---

## 1. `system.tables`

Lists every table and view registered in the engine (built-in tables, user-defined custom tables, Materialized Views, dictionaries, and `system.*` virtual tables).

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name (`default`, `system`, or user-created database) |
| `name` | `String` | Table or view name |
| `engine` | `String` | Storage engine (`NativeColumnar` for spans, `NativeRollup`, `NativeLSM`, `NativeShredded`, custom engines such as `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, `VersionedCollapsingMergeTree`, plus `MaterializedView`, `View`, `Dictionary`, `SystemVirtual`, ...) |
| `total_rows` | `Nullable(UInt64)` | Row count. Custom tables include memtable rows. Span totals use visible on-disk parts and exclude pending writes; some built-in and system rows report a placeholder `0`. Obtain an exact count from the table itself. `NULL` for a materialized view that cannot be read; `comment` gives the reason. |
| `total_bytes` | `UInt64` | Approximate on-disk compressed byte footprint (`0` where not tracked) |
| `sorting_key` | `String` | Comma-separated `ORDER BY` key columns |
| `partition_key` | `String` | `PARTITION BY` expression (empty if unpartitioned) |
| `primary_key` | `String` | Comma-separated `PRIMARY KEY` columns |
| `create_table_query` | `String` | Reconstructed runnable `CREATE TABLE` / `CREATE MATERIALIZED VIEW` DDL |
| `comment` | `String` | Table-level `COMMENT` metadata |

### Diagnostic Queries

<!-- test -->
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

Complete column catalog across built-in tables (including live `BuiltinColumnExtension` columns added via `ALTER TABLE spans|scores`) and custom `.ctseg` tables. The built-in catalog and [names protected by extension DDL](built-in-tables.md) differ.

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
| `compression_codec` | `String` | Declared `CODEC(...)` metadata (if any). A codec declaration does not select the physical encoding. |
| `comment` | `String` | Column-level `COMMENT` metadata |

### Diagnostic Queries

<!-- test -->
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

-- Inspect the built-in spans catalog
SELECT position, name, type, default_kind, default_expression, compression_codec
FROM system.columns
WHERE database = 'default' AND table = 'spans'
ORDER BY position;
```

---

## 3. `system.parts`

Exposes every active on-disk columnar segment/part across both built-in **`spans` (`.tseg`)** and user-defined **custom tables (`.ctseg`)**, plus one `memtable` row per table while writes are buffered. Group by database and table to avoid combining names across catalogs.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name (`default` or custom DB) |
| `table` | `String` | Table name (`spans` or custom table name) |
| `name` | `String` | Part/segment filename (e.g. `seg_000000000001.tseg`, `seg_000003.ctseg`) or `memtable` |
| `active` | `Bool` | Always true: the table lists only parts in the current manifest |
| `rows` | `UInt64` | Live row count stored inside this segment (span parts exclude `.tdv`-deleted rows) |
| `bytes_on_disk` | `UInt64` | Compressed byte size on NVMe / object storage |
| `compression_codec` | `String` | Span parts report the node compression profile; custom-table parts report `ZSTD` or `LZ4`; memtable rows report `uncompressed` or `NONE` |
| `schema_version` | `UInt64` | Table `schema_version` active when this part was written (`1` for span parts) |

### Diagnostic Queries

<!-- test -->
```sql
-- Identify tables with high part counts that would benefit from OPTIMIZE TABLE
SELECT table, COUNT(*) AS active_parts, SUM(rows) AS total_rows, SUM(bytes_on_disk) AS disk_bytes
FROM system.parts
WHERE active = true
GROUP BY table
ORDER BY active_parts DESC;

-- Inspect segment schema versions before/after online ALTER TABLE
SELECT table, name, rows, bytes_on_disk, schema_version
FROM system.parts
WHERE table = 'app_events'
ORDER BY name;

-- Separate tables that share a name across databases
SELECT database, table, COUNT(*) AS active_parts, SUM(rows) AS stored_rows,
       SUM(bytes_on_disk) AS disk_bytes
FROM system.parts WHERE active = true
GROUP BY database, table ORDER BY active_parts DESC;
```

---

## 4. `system.metrics`

Live point-in-time engine metrics exposed directly as SQL rows (mirroring key Prometheus gauges and counters). Metrics describe the node that answers the query.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `metric` | `String` | Metric identifier (`UptimeSeconds`, `Query`, `MergesPaused`, `SpanSegments`, `SpanMemtableRows`, `CustomTables`, `MaterializedViews`, `Dictionaries`, `AppliedMigrations`, `Databases`, `QueryCacheEntries`) |
| `value` | `Int64` | Current numeric value |
| `description` | `String` | Human-readable metric description |

### Diagnostic Query

<!-- test -->
```sql
SELECT metric, value, description
FROM system.metrics
ORDER BY metric;
```

---

## 5. `system.settings`

Displays selected server settings, parser guards and compatibility values such as `standard_conforming_strings` and `allow_extra_columns`. Use `SHOW CREATE TABLE` for table-specific settings.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `name` | `String` | Setting name (`version`, `default_database`, `merges_paused`, `stateless_s3`, `standard_conforming_strings`, `allow_extra_columns`, `max_query_depth`, `max_expr_nodes`) |
| `value` | `String` | Current effective runtime value |
| `changed` | `Bool` | True if overridden from default |
| `description` | `String` | Setting explanation |
| `type` | `String` | Value type (`String`, `Bool`, `UInt64`) |

### Diagnostic Queries

<!-- test -->
```sql
SELECT name, value, changed, description
FROM system.settings
WHERE changed = true
ORDER BY name;

SELECT name, value, type, changed, description FROM system.settings ORDER BY name;
```

---

## 6. `system.processes`

Lists queries currently executing on the node (equivalent to `SHOW PROCESSES`). Pair with `KILL QUERY WHERE query_id = '...'` to terminate runaway queries cleanly. Check the query text and ID before requesting [cancellation](../sql/statements-maintenance.md). Because `system.processes`, `SHOW PROCESSES`, and `KILL QUERY` are not filtered by row-level security, `SHOW PROCESSES`, `KILL QUERY`, and `can_admin` callers bound by any RLS policy require a superuser or an unscoped admin role (unless, for `SELECT`, the role explicitly lists `system.processes` in its allowed tables).

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `query_id` | `String` | Unique query execution ID |
| `user` | `String` | Authenticated role/user executing the query |
| `query` | `String` | SQL query text |
| `elapsed` | `Float64` | Seconds elapsed since query start |
| `started_ns` | `Int64` | Query start time as Unix nanoseconds |
| `is_cancelled` | `Bool` | True if cancellation has been requested |

### Diagnostic Query

<!-- test -->
```sql
-- Find long-running queries (> 5 seconds)
SELECT query_id, user, elapsed, query
FROM system.processes
WHERE elapsed > 5.0
ORDER BY elapsed DESC;
```

---

## 7. `system.query_log`

Ring buffer of recently completed SQL queries (also accessible as `query_log` and via `SHOW QUERIES`) for latency profiling and debugging. The recent in-memory entries have type `QueryFinish`. The log lacks query IDs, user identities, failure status and exceptions. Capture errors from the client response. Because the query log is not filtered by row-level security, `can_admin` roles bound by any RLS policy require a superuser or an unscoped admin role (or an explicit `GRANT SELECT ON query_log`); non-admin roles with an explicit `GRANT SELECT ON query_log` remain permitted for `SELECT`, `EXPLAIN`, and `SHOW QUERIES`.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `type` | `String` | Always `QueryFinish` |
| `event_time` | `Int64` | Query completion time as integer Unix seconds |
| `timestamp_ns` | `Int64` | Query completion time as Unix nanoseconds |
| `query_duration_ms` | `Float64` | Total wall-clock execution duration in milliseconds |
| `elapsed_ms` | `Float64` | Same value as `query_duration_ms` |
| `result_rows` | `UInt64` | Number of rows returned |
| `row_count` | `UInt64` | Same value as `result_rows` |
| `segments_scanned` | `UInt64` | Segments read by the query |
| `segments_pruned` | `UInt64` | Segments skipped by zone maps and skip indexes |
| `fast_path` | `Bool` | True if a fast execution path answered the query |
| `cache_hit` | `Bool` | True if the query result cache answered the query |
| `query` | `String` | SQL query text |
| `sql` | `String` | Same value as `query` |

### Diagnostic Query

<!-- test -->
```sql
-- Top 10 slowest queries
SELECT event_time, query_duration_ms, result_rows, segments_scanned, segments_pruned,
       fast_path, cache_hit, query
FROM system.query_log ORDER BY query_duration_ms DESC LIMIT 10;
```

---

## 8. `system.dictionaries`

Lists every ClickHouse dictionary registered via `CREATE DICTIONARY`, its keys, attributes, source, layout, refresh lifetime, and live entry count. Verify reloads with a known lookup.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `name` | `String` | Dictionary name |
| `status` | `String` | Always `LOADED` |
| `type` | `String` | Layout (`FLAT`, `HASHED`, `COMPLEX_KEY_HASHED`) |
| `key` | `String` | Comma-separated primary key columns |
| `attribute_names` | `String` | Comma-separated attribute names |
| `element_count` | `UInt64` | Number of entries currently loaded in memory |
| `source` | `String` | Source descriptor (`Inline`, `ClickHouse: <table>` or `File: <path>`) |
| `lifetime_min` | `UInt64` | Stored auto-refresh interval in seconds |
| `lifetime_max` | `UInt64` | Same stored auto-refresh interval in seconds |

### Diagnostic Query

<!-- test -->
```sql
SELECT name, status, type, key, attribute_names, element_count, source, lifetime_min, lifetime_max
FROM system.dictionaries
ORDER BY name;
```

---

## 9. `system.mutations`

Exposes the ClickHouse mutation columns for client compatibility. TrajectDB applies online mutations synchronously, and this compatibility stub returns an empty result even after a successful mutation. Inspect the affected table and save statement outcomes in your deployment or application logs.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `table` | `String` | Target table name |
| `mutation_id` | `String` | Mutation identifier |
| `command` | `String` | Mutation descriptor |
| `create_time` | `DateTime64(6)` | Timestamp when applied |
| `is_done` | `UInt8` | Completion flag |
| `parts_to_do` | `UInt64` | Remaining parts |
| `latest_fail_reason` | `String` | Most recent failure |

### Diagnostic Query

<!-- test -->
```sql
SELECT table, mutation_id, command, is_done
FROM system.mutations
ORDER BY table, mutation_id;
```

---

## 10. `system.replicas`

This static stub lists spans and visible custom tables with fixed values. Each row reports a writable leader, one active replica out of one, zero queued entries and a zero log pointer. The ZooKeeper path is synthetic. Check [operational metrics](../operations/monitoring-and-alerts.md) and actual replica progress before failover.

### Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `database` | `String` | Database name |
| `table` | `String` | Table name |
| `engine` | `String` | Effective table engine |
| `is_leader` | `Bool` | Always true |
| `is_readonly` | `Bool` | Always false |
| `total_replicas` | `UInt32` | Always `1` |
| `active_replicas` | `UInt32` | Always `1` |
| `queue_size` | `UInt64` | Always `0` |
| `log_pointer` | `UInt64` | Always `0` |
| `zookeeper_path` | `String` | Synthetic `/trajectdb/raft/<database>/<table>` path |

### Diagnostic Query

<!-- test -->
```sql
SELECT table, is_leader, is_readonly, active_replicas, total_replicas, log_pointer
FROM system.replicas
ORDER BY table;
```

---

## 11. `system.migrations`

Live ledger of every versioned `.sql` schema migration recorded by TrajectDB's built-in `MigrationStore` (`schema_migrations.json`, synced to Stateless S3 and included in atomic `BACKUP`/`RESTORE`). Compare its checksums with the migration files in your release.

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

<!-- test -->
```sql
-- Audit full schema migration history
SELECT version, name, statements_count, execution_ms, status, checksum
FROM system.migrations
ORDER BY version;

-- Verify expected migration count in CI/CD deployment gates
SELECT COUNT(*) AS applied_migrations FROM system.migrations WHERE status = 'applied';
```

---

## Databases, functions, clusters and the single-row table

- `system.databases` lists visible databases. Paths and identifiers are compatibility fields.
- `system.functions` contains a curated subset. Use the [generated function index](../sql/function-index.md) for validator names.
- `system.clusters` returns a fixed localhost entry. Obtain real endpoints from deployment configuration.
- `system.one` supplies one row with `dummy = 0` for scalar expressions.

<!-- test -->
```sql
SELECT name, engine FROM system.databases ORDER BY name;
SELECT name, is_aggregate FROM system.functions ORDER BY name;
SELECT cluster, host_name, is_local FROM system.clusters;
SELECT dummy FROM system.one;
```

## Limits

The virtual tables are built at query time. Use [SHOW and DESCRIBE](../sql/statements-ddl.md) to inspect individual objects.

## Not supported

The compatibility stubs provide neither replica lag nor a history of mutations. The node query log cannot answer which requests failed.

---

## Related Documentation

- [Maintenance SQL Statements](../sql/statements-maintenance.md) — `OPTIMIZE TABLE`, `CHECK TABLE`, `SYSTEM ...`, `KILL QUERY`
- [Schema Migrations Playbook](../operations/schema-migrations.md) — `trajectdb migrate plan|up|status|validate` & drift remediation
- [Monitoring & Alerts](../operations/monitoring-and-alerts.md) — Prometheus `/metrics` & 20-panel Grafana dashboard
- [Troubleshooting Playbooks](../operations/troubleshooting.md) — Using `system.processes`, `system.query_log`, and `system.parts` during incidents
