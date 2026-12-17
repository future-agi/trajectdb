# DDL Statements (Databases, Tables, Views & Dictionaries)

TrajectDB provides ClickHouse-compatible Data Definition Language (DDL) alongside zero-rewrite online schema evolution for both disk-paged `.ctseg` custom tables and built-in AI telemetry tables (`spans`, `scores`). Custom-table DDL enforces multi-tenant RBAC ownership checks, and DDL persists atomically to disk, broadcasts across cluster shards via Multi-Raft (`ExecuteDdl`), and synchronizes catalogs to Stateless S3 deployments.

The same `CREATE TABLE` keyword can create two different storage types. Review the [table kind](#two-table-kinds) and [unsupported clauses](../reference/unsupported-sql.md) before replaying migrations. Run the examples in order against a disposable local database.

!!! danger "CLEAR COLUMN affects the entire table"
    The parser discards `IN PARTITION` on `CLEAR COLUMN`. Every existing row can lose its value, including rows outside the named partition. To change only selected custom-table rows, use [UPDATE with a predicate](statements-dml.md).

---

## Databases (`CREATE DATABASE`, `DROP DATABASE`, `USE`, `SHOW DATABASES`)

Organize custom tables into logical database namespaces. Built-in and legacy relational tables, views, and dictionaries use `default`. The built-in `default` database always exists, and `system` is reserved for virtual introspection views.

### Syntax

<!-- illustrative -->
```text
CREATE DATABASE [ IF NOT EXISTS ] <db_name> [ ON CLUSTER <cluster> ] [ ENGINE = Atomic ] [ COMMENT '...' ];

DROP DATABASE [ IF EXISTS ] <db_name> [ ON CLUSTER <cluster> ];

USE <db_name>;

SHOW DATABASES;
```

### Example

<!-- test -->
```sql
CREATE DATABASE IF NOT EXISTS analytics COMMENT 'Production eval and rollup tables';
SHOW DATABASES;
USE analytics;

CREATE TABLE IF NOT EXISTS analytics.daily_rollups (
    day Date,
    project_id LowCardinality(String),
    total_cost Float64
) ENGINE = SummingMergeTree(total_cost)
ORDER BY (project_id, day);

DROP DATABASE IF EXISTS staging_tmp;
USE default;
```

!!! note "Qualified Table Resolution"
    Queries and DDL statements accept `db.table` identifiers to select a database explicitly (e.g., `default.spans`, `analytics.daily_rollups`). Unqualified names use the request or session database, otherwise `default`. ClickHouse Native TCP retains `USE` on the connection; independent `db.query` calls do not retain it. The `system.*` prefix is always reserved for TrajectDB's [System Tables](../reference/system-tables.md).

    **Compatibility change:** `?database=`, `X-ClickHouse-Database`, the Native TCP Hello database and `USE` now affect unqualified reads, writes and DDL. There is no fallback to `default`. In a non-default database, qualify built-ins (`default.spans`, `default.scores`, `default.traces`, `default.query_log`), legacy tables, views, materialized views and dictionaries. This includes `INSERT INTO default.spans FORMAT JSONEachRow` and Native inserts. Use `CREATE VIEW default.v ...` (likewise for materialized views and dictionaries) or switch to `default` first. Stored SQL view bodies resolve unqualified names in `default`, not the reader's database.

    Custom table names must be unique across databases. If `analytics.daily_rollups` exists, `CREATE TABLE IF NOT EXISTS staging.daily_rollups ...` returns a name conflict. References to `staging.daily_rollups` report table not found; `DROP TABLE IF EXISTS` and `TRUNCATE TABLE IF EXISTS` succeed without changing the analytics table.

---

## `CREATE TABLE`

Create arbitrary analytical tables backed by bounded memtables (default `65,536` rows) that flush automatically to immutable LZ4-compressed columnar `.ctseg` segments with CRC32C checksums and per-column min/max zone maps.

### Syntax

<!-- illustrative -->
```text
CREATE TABLE [ IF NOT EXISTS ] [ <db>. ]<table_name> [ ON CLUSTER <cluster> ] (
    <col_name> <type>
        [ NOT NULL | NULL ]
        [ PRIMARY KEY ]
        [ DEFAULT <expr> | MATERIALIZED <expr> | ALIAS <expr> | EPHEMERAL [ <expr> ] ]
        [ CODEC( <codec_spec> [, ...] ) ]
        [ TTL <ttl_expr> ]
        [ COMMENT '<text>' ],
    ...
    [ INDEX <idx_name> <expr> TYPE <idx_type>(...) [ GRANULARITY <n> ] ],
    [ PROJECTION <proj_name> ( SELECT ... ) ],
    [ CONSTRAINT <c_name> CHECK <expr> ]
)
[ ENGINE = <engine_spec> ]
[ PARTITION BY <expr> ]
[ PRIMARY KEY <key_list> ]
[ ORDER BY <key_list> | tuple() ]
[ SAMPLE BY <expr> ]
[ TTL <ttl_expr> ]
[ SETTINGS key = value [, ...] ]
[ COMMENT '<text>' ];
```

### Two table kinds

For ordinary user names in the default context, plain SQL types and no ClickHouse features select a **legacy relational table**. Inline `PRIMARY KEY` and `NOT NULL` alone do not change that choice. A qualified database, an active non-default database, `IF NOT EXISTS`, a ClickHouse-specific type such as `String` or `Int64`, or a column feature such as `DEFAULT` or `CODEC` selects a **custom columnar table**. So do inline indexes or projections and table clauses such as `ENGINE`, `ORDER BY`, `PRIMARY KEY` after the column list, `PARTITION BY`, `SAMPLE BY`, `TTL`, `SETTINGS` or `COMMENT`.

| Capability | Legacy relational | Custom `.ctseg` |
| --- | --- | --- |
| Example form | Plain `INT` and `TEXT` | Add `ENGINE = MergeTree()` to make the choice explicit |
| Session `BEGIN`, savepoints and rollback | Yes, in a transaction-capable session | Writes inside a transaction are rejected |
| `COPY FROM` | Supported | Use HTTP `JSONEachRow` or Native inserts |
| Ownership | No custom-table `owner_role` | Owner and tenant checks for scoped callers |
| Keys | Relational primary key | Sorting and merge keys, no uniqueness constraint |

<!-- test -->
```sql
CREATE TABLE relational_sample (id INT PRIMARY KEY, label TEXT);
CREATE TABLE custom_sample (id Int64, label String) ENGINE = MergeTree() ORDER BY id;
SHOW CREATE TABLE custom_sample;
```

Built-in telemetry names have separate rules. In particular, creating a physical `traces` table uses custom storage even with plain relational syntax and can replace the derived rollup in name resolution. See [the type and clause tests in the parser](https://github.com/future-agi/trajectdb/blob/main/src/query/parser.rs) and [the table creation dispatch](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs).

### Migration behavior

| Status | Syntax and effect |
| --- | --- |
| Supported | `ENGINE` and `ORDER BY` select storage and merge behavior. Recognized time partitions and table TTL delete rules take effect at compaction. |
| Metadata | Column `CODEC`, column `TTL` and projection definitions. See the [clause table](../reference/table-engines.md) for index exceptions. |
| Ignored | `SAMPLE BY` and named `CONSTRAINT ... CHECK` or `CONSTRAINT ... UNIQUE` are discarded. The constraints are neither stored nor enforced. Validate data before insertion. |
| Unsupported | `INSERT ... SELECT` and `DROP`, `DETACH` or `ATTACH PARTITION` require rewrites. Use [JSONEachRow](statements-dml.md) for backfills. |

Double-quoted expressions are strings. Use bare names or backticks for columns in migrated queries. See [SQL differences](../reference/sql-differences.md).

### Supported Table Engines

| Engine | Parameters | Deduplication / Merge Behavior |
| :--- | :--- | :--- |
| **`MergeTree()`** *(default)* | None | Append-only sorted columnar segments with zone maps. |
| **`ReplacingMergeTree([ver [, is_deleted]])`** | Optional `version_col`, optional `is_deleted_col` | Last-Writer-Wins (LWW) deduplication by `ORDER BY` key on `SELECT ... FINAL` and `OPTIMIZE TABLE ... FINAL`. Rows with `is_deleted != 0` act as tombstones. |
| **`AggregatingMergeTree()`** | None | Target engine for incremental Materialized Views storing `AggregateFunction(...)` states. |
| **`SummingMergeTree([cols...])`** | Optional columns to sum | Collapses rows sharing the same `ORDER BY` key by summing numeric measure columns. |
| **`CollapsingMergeTree(sign)`** | `sign_col` (`Int8`: `1` or `-1`) | Cancels pairs of state/cancel rows with matching sort keys and opposite signs. |
| **`VersionedCollapsingMergeTree(sign, version)`** | `sign_col`, `version_col` | Order-independent collapsing with explicit monotonic version column. |
| **`Replicated*MergeTree(zk_path, replica [, ...])`** | First 2 args accepted for ClickHouse DDL parity | Maps transparently to the corresponding engine. The engine arguments do not configure replication; configure Multi-Raft or Stateless S3 separately. |

See [Table Engines](../reference/table-engines.md) and [Data Types](../reference/data-types.md) for the complete type system (`Int8..128`, `UInt8..128`, `Float32/64`, `Decimal`, `String`, `FixedString`, `UUID`, `Date`, `Date32`, `DateTime`, `DateTime64(p [, tz])`, `IPv4/6`, `Enum8/16`, `LowCardinality`, `Nullable`, `Array`, `Map`, `Tuple`, `JSON` / `Object('json')`, `Dynamic`, `Variant`, `AggregateFunction`, `SimpleAggregateFunction`, `Vector`).

### Column Modifiers

| Modifier | Purpose |
| :--- | :--- |
| `DEFAULT <expr>` | Evaluated when an inserted row omits the column (supports literals and dynamic expressions like `now64(6)` or `generateUUIDv4()`). |
| `MATERIALIZED <expr>` | Computed on insert from other columns and stored physically on disk; omitted from `SELECT *` unless requested explicitly. |
| `ALIAS <expr>` | Virtual computed expression evaluated at query time; occupies zero disk space. |
| `EPHEMERAL [<expr>]` | Write-only input column accepted during ClickHouse DDL migrations and omitted from storage. |
| `CODEC(...)` | Compression codec metadata preserved in schema catalog and `SHOW CREATE TABLE` (e.g., `CODEC(Delta, ZSTD(1))`, `CODEC(Gorilla, LZ4)`). |
| `TTL <expr>` | Column-level expiration metadata preserved in schema catalog. |
| `COMMENT '...'` | Column description exposed in `DESCRIBE`, `system.columns`, and `SHOW CREATE TABLE`. |

### Table Settings

| Setting | Default | Description |
| :--- | :--- | :--- |
| `allow_extra_columns` | `1` (`true`) | Undeclared JSON fields on insert, including misspellings, are preserved inside a dedicated `__extra` column and can be queried via dot-path or promoted zero-rewrite by a future `ALTER TABLE ADD COLUMN`. Set `allow_extra_columns = 0` to keep only declared keys; the row loader then discards extra keys silently, so validate upstream to reject typos. |
| `index_granularity` | Metadata | Preserved for ClickHouse migration parity in `system.tables` and `SHOW CREATE TABLE`. |

### Retrying custom table creation

`CREATE TABLE IF NOT EXISTS` keeps the original schema and rows when the database, owner role and tenant scope match. The column list of the retry is not compared. A caller with a different owner role or tenant scope gets a permission error, even if the caller is an administrator. A retry in another database gets a name conflict. A writer with an explicit table grant or a wildcard grant can retry the creation of an unowned table in its original database without taking ownership.

A physical `traces` table follows the custom-table ownership rules. The local mirror and `bulk-convert` create unowned tables in `default`. When reusing output shards, check the companion tables on each one. A table with a different owner or database stops the conversion, possibly after earlier batches have been written.

### Built-In Table `IF NOT EXISTS` Compatibility

TrajectDB protects built-in telemetry tables (`spans`, `scores`, `annotations`, `users`, `conversations`, `experiments`, `attribute_catalog`, `observations`, `tracer_observation_span`) from accidental shadowing. `traces` is the exception described under [two table kinds](#two-table-kinds).

- `CREATE TABLE spans (...)` (**without** `IF NOT EXISTS`) is **rejected** with an error (`reserved built-in table name`).
- `CREATE TABLE IF NOT EXISTS spans (...)` (**with** `IF NOT EXISTS`) **succeeds idempotently** and automatically registers any extra non-core columns declared in the DDL as online `BuiltinColumnExtension`s on `spans` or `scores` — allowing existing ClickHouse migration suites to run unchanged.

Inspect the result with `DESCRIBE` and check [protected column names](../reference/built-in-tables.md) before a [schema migration](../operations/schema-migrations.md).

!!! tip "Drop-In ClickHouse Migrations"
    Because `ON CLUSTER`, `PARTITION BY`, `PRIMARY KEY`, `TTL`, `CODEC(...)`, inline `INDEX`/`PROJECTION`/`CONSTRAINT`, `Replicated*MergeTree(...)`, and `CREATE TABLE IF NOT EXISTS spans (...)` are all natively parsed, existing ClickHouse `.sql` migration directories execute cleanly without manual rewriting, apart from the statements listed under [migration behavior](#migration-behavior). See [Schema Migrations](../operations/schema-migrations.md).

### Examples

<!-- test -->
```sql
-- 1. ReplacingMergeTree with JSON/Dynamic columns, inline skip index, TTL & extra-column preservation
CREATE TABLE IF NOT EXISTS customer_eval_runs (
    run_id UUID DEFAULT generateUUIDv4(),
    project_id LowCardinality(String),
    trace_id String,
    created_at DateTime64(6, 'UTC') DEFAULT now64(6) CODEC(Delta, LZ4),
    status Enum8('pending' = 1, 'passed' = 2, 'failed' = 3) DEFAULT 'pending',
    score Float64 DEFAULT 0.0 COMMENT 'Normalized rubric score [0, 1]',
    payload JSON,
    extra_meta Dynamic,
    _version UInt64 DEFAULT 1,
    is_deleted UInt8 DEFAULT 0,
    INDEX idx_trace trace_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(_version, is_deleted)
PARTITION BY toYYYYMM(created_at)
PRIMARY KEY (project_id, run_id)
ORDER BY (project_id, run_id)
TTL created_at + INTERVAL 90 DAY
SETTINGS allow_extra_columns = 1, index_granularity = 8192
COMMENT 'Customer evaluation run ledger';

-- 2. AggregatingMergeTree target table for incremental rollups
CREATE TABLE IF NOT EXISTS mv_target_hourly (
    project_id LowCardinality(String),
    hr DateTime64(9),
    model LowCardinality(String),
    cnt AggregateFunction(count),
    spend AggregateFunction(sum, Float64),
    p95 AggregateFunction(quantileTDigest(0.95), Float64)
)
ENGINE = AggregatingMergeTree()
ORDER BY (project_id, hr, model);
```

---

## `ALTER TABLE` (Zero-Rewrite Online Schema Evolution)

`ALTER TABLE` evolves schemas on custom `.ctseg` tables **and** built-in `spans`/`scores` tables without rewriting historical segments. Multiple comma-separated actions may be combined in a single statement.

!!! danger "No partition boundary on CLEAR COLUMN"
    Omit the optional partition clause. Even with that clause the cutoff applies to **all existing rows**.

### Syntax

<!-- illustrative -->
```text
ALTER TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ]
    <action> [, <action> ...]
[ SETTINGS key = value [, ...] ];
```

### Supported Actions

| Action | Targets | Behavior |
| :--- | :--- | :--- |
| `ADD COLUMN [IF NOT EXISTS] <col> <type> [DEFAULT\|MATERIALIZED\|ALIAS <expr>] [CODEC(...)] [COMMENT '...'] [FIRST \| AFTER <col>]` | Custom tables, `spans`, `scores` | Zero-rewrite metadata update. Historical rows return `DEFAULT` (or promote matching preserved `__extra` JSON keys on tables with `allow_extra_columns = 1`). |
| `DROP COLUMN [IF EXISTS] <col>` | Custom tables, `spans`, `scores` | Immediately hides column on read; physical `.ctseg` bytes reclaimed on `OPTIMIZE TABLE` / compaction. |
| `MODIFY COLUMN [IF EXISTS] <col> <type> [DEFAULT <expr>] [CODEC(...)] [COMMENT '...']` | Custom tables, `spans`, `scores` | Updates type/default/codec/comment; coerces historical values to the new type on read. |
| `RENAME COLUMN [IF EXISTS] <old> TO <new>` | Custom tables, `spans`, `scores` | Preserves internal `col_id` (custom tables) or `attr_key` (`spans`/`scores`) so historical rows map seamlessly with zero rewrite. |
| `CLEAR COLUMN [IF EXISTS] <col>` | Custom tables, `spans`, `scores` | Advances a monotonic cutoff watermark (`col_cleared_before_seq` / `cleared_before_ns`) so prior rows return default/`NULL` while future writes retain values. |
| `ADD INDEX [IF NOT EXISTS] <name> <expr> TYPE <type> [GRANULARITY <n>]` | Custom tables | Registers skip-index definition in the table schema catalog. |
| `DROP INDEX [IF EXISTS] <name>` | Custom tables | Removes skip-index definition from the schema catalog. |
| `MATERIALIZE INDEX [IF EXISTS] <name>` | Custom tables | Eligible text indexes build local sidecars. A partition argument is ignored. |
| `CLEAR INDEX [IF EXISTS] <name>` | Custom tables | Clears materialized skip-index metadata. |
| `ADD PROJECTION [IF NOT EXISTS] <name> (SELECT ...)` | Custom tables | Registers a projection definition in the schema catalog. |
| `DROP PROJECTION [IF EXISTS] <name>` | Custom tables | Removes a projection definition. |
| `MATERIALIZE PROJECTION [IF EXISTS] <name>` | Custom tables | Validates the projection and flushes data, without generating a projected copy. |
| `CLEAR PROJECTION [IF EXISTS] <name>` | Custom tables | Clears a projection. |
| `MODIFY TTL <expr>` / `REMOVE TTL` / `MATERIALIZE TTL` | Custom tables | Sets or clears the table-level TTL retention (delete) expression. `MATERIALIZE TTL` is parsed as an empty settings change. Use explicit compaction to apply retention. |
| `MODIFY SETTING[S] k = v [, ...]` | Custom tables | Updates table settings (e.g., `allow_extra_columns = 1`). |
| `MODIFY COMMENT '<text>'` | Custom tables | Updates table description comment. |
| `UPDATE <col> = <expr> [, ...] WHERE <pred>` | Custom tables | Crash-safe conditional row mutation (see [DML Statements](statements-dml.md)). |
| `DELETE WHERE <pred>` | Custom tables, `spans` | Crash-safe conditional deletion (see [DML Statements](statements-dml.md)). |

!!! warning "Admin Privileges on Built-In Tables"
    Altering built-in `spans` or `scores` (`ADD`/`DROP`/`MODIFY`/`RENAME`/`CLEAR COLUMN`) requires an admin/superuser role. Custom-table DDL enforces `owner_role` and `tenant_scope` ownership checks (`check_owner_access`).

### Examples

<!-- test -->
```sql
-- Multi-action online evolution on a custom table (zero segment rewrite)
ALTER TABLE customer_eval_runs
    ADD COLUMN IF NOT EXISTS region LowCardinality(String) DEFAULT 'us-east' AFTER project_id,
    ADD COLUMN IF NOT EXISTS reviewer String DEFAULT 'auto' FIRST,
    MODIFY COLUMN score Float64 DEFAULT 1.0 COMMENT 'Calibrated score',
    RENAME COLUMN region TO aws_region,
    ADD INDEX IF NOT EXISTS idx_status status TYPE set(10) GRANULARITY 4,
    MODIFY TTL created_at + INTERVAL 180 DAY,
    MODIFY SETTING allow_extra_columns = 1;

-- Online column extension on built-in `spans` (immediately queryable via HTTP, TCP :9000, PGwire)
ALTER TABLE spans
    ADD COLUMN IF NOT EXISTS prompt_version LowCardinality(String) DEFAULT 'v1',
    ADD COLUMN IF NOT EXISTS judge_weight Float64 DEFAULT 1.0;

ALTER TABLE spans RENAME COLUMN prompt_version TO prompt_rev;
ALTER TABLE spans CLEAR COLUMN judge_weight;
ALTER TABLE spans DROP COLUMN IF EXISTS judge_weight;
```

---

## `RENAME TABLE`, `TRUNCATE TABLE`, `DROP TABLE`

<!-- illustrative -->
```text
RENAME TABLE [ <db>. ]<old_name> TO [ <db>. ]<new_name> [ ON CLUSTER <cluster> ];

TRUNCATE TABLE [ IF EXISTS ] [ <db>. ]<table_name> [ ON CLUSTER <cluster> ];

DROP TABLE [ IF EXISTS ] [ <db>. ]<table_name> [ ON CLUSTER <cluster> ];
```

- **`RENAME TABLE`**: Atomically renames the catalog entry and on-disk directory within one database (rejecting cross-database moves, collisions or reserved built-in names).
- **`TRUNCATE TABLE`**: Clears memtable and removes all `.ctseg`/`.snap`/`.wal` files while preserving the table schema and settings.
- **`DROP TABLE`**: Removes schema metadata and deletes all on-disk files. Enforces `owner_role` / `tenant_scope` RBAC.

<!-- test -->
```sql
RENAME TABLE custom_sample TO eval_runs_v2;
TRUNCATE TABLE IF EXISTS eval_runs_v2;
DROP TABLE IF EXISTS eval_runs_v2;
```

---

## Materialized Views (`CREATE`, `REFRESH`, `DROP`)

TrajectDB supports **incremental ClickHouse `AggregatingMergeTree` Materialized Views** (auto-triggered on every ingest batch with $O(\text{batch})$ CRC32C-verified `.wal` delta persistence and idempotent LWW retraction) as well as **snapshot Materialized Views** (recomputed on `REFRESH MATERIALIZED VIEW`). See the [aggregate reference](functions-aggregate.md) for exact and approximate states.

### Syntax

<!-- illustrative -->
```text
-- Incremental ClickHouse-style Materialized View
CREATE [ OR REPLACE ] MATERIALIZED VIEW [ IF NOT EXISTS ] [ <db>. ]<mv_name>
    [ ON CLUSTER <cluster> ]
    [ TO [ <db>. ]<target_table> ]
    [ ENGINE = AggregatingMergeTree() ]
    [ PARTITION BY <expr> ]
    [ PRIMARY KEY <key_list> ]
    [ ORDER BY <key_list> ]
    [ POPULATE ]
    [ SETTINGS key = value [, ...] ]
AS SELECT ...;

-- Snapshot Materialized View (without TO / *State combinators)
CREATE MATERIALIZED VIEW <mv_name> AS SELECT ...;
REFRESH MATERIALIZED VIEW <mv_name>;

-- Drop either form
DROP [ MATERIALIZED ] VIEW [ IF EXISTS ] [ <db>. ]<mv_name> [ ON CLUSTER <cluster> ];
```

### Key Behaviors

- **`TO <target_table>`**: Writes incremental partial aggregate states into an existing `AggregatingMergeTree` or `SummingMergeTree` target table.
- **`IF NOT EXISTS`**: Requires the original owner role and tenant scope for incremental views. Live views record only an owner role. Another role, or an administrator retrying a role-owned view, gets a permission error. A matching retry leaves the existing view intact and publishes no additional backfill. When several such `POPULATE` statements for a new view run at once, one creates and backfills the view and the others report a `row_count` of 0.
- **`POPULATE`**: Backfills existing historical rows from the source table (`spans`, `scores`, or a custom table) immediately upon view creation. Writes to that source, including LWW tombstones and score deletes, wait while `POPULATE` takes its source snapshot (for a custom table, the whole table scan) and while it publishes the view. Before each of those two steps `POPULATE` waits for writes already in progress on the source; under steady overlapping writes that wait can last until the statement's deadline, and a timed-out or cancelled `POPULATE` leaves no new view.
- **LWW Retraction**: Incremental MVs track ingested spans by LWW key and version (persisted across restarts) so duplicate retries never double-count, and higher-version updates or tombstones retract reversible contributions (`count`, `sum`, `avg`). They do not recompute non-invertible states. Rollup views keep their own per-span LWW records; see [streaming rollup views](#streaming-rollup-views). Explicit span erasure statements rebuild both types of view from surviving spans.
- **Checkpointing**: Delta WAL frames (`mv_states/<mv>.wal`) automatically checkpoint to atomic `.bin` snapshots every 64 batches or on `FLUSH` / `OPTIMIZE TABLE`. Use `FLUSH` before moving data between processes.
- **Automatic Transparent MV Query Rewrite (`src/query/mv_rewrite.rs`) & O(1) Incremental Rollup Views (`src/streaming/incremental_mv.rs`):** Analytical rollup queries targeting `spans` (e.g. `GROUP BY` over time buckets / tenant / model with `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`) are transparently rewritten to read from matching fresh incremental Materialized Views when RBAC/RLS policies, filter predicates, and freshness invariants provably hold — falling back cleanly to base segments otherwise. Dedicated O(1) `ROLLUP VIEW`s (`CREATE ROLLUP VIEW`, `SHOW ROLLUP VIEWS`, `DROP ROLLUP VIEW`, `SELECT * FROM rollup('<name>')`) also maintain streaming `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, `DDSketch` quantiles, and `HLL++` cardinalities inline on every ingest with KMS-encrypted `TIMV01` checkpoints. A rollup view has its own [streaming syntax](#streaming-rollup-views).

**Release note — DateTime strings in custom-table views:** Earlier builds put custom-table rows whose `Date`, `DateTime` or `DateTime64` value was stored as a string, such as `'2026-12-12 10:05:00'`, into one `1970-01-01 00:00:00` group in views grouped by `toStartOfMinute`, `toStartOfHour`, `toStartOfDay` or `toStartOfInterval`. Existing views keep those groups after upgrading. Drop each affected view with `DROP VIEW` and recreate it with `POPULATE`. The backfill covers only rows still stored in the source table.

**Release note — weekly buckets:** `toStartOfInterval(ts, INTERVAL n WEEK)` now starts weeks on Monday, as `toMonday` and `date_trunc('week', ...)` do. Earlier builds counted 7-day steps from 1970-01-01, a Thursday. A view created by an earlier build keeps Thursday buckets when the week bucket is a whole group key. When the week bucket sits inside another expression, rows ingested after the upgrade get Monday buckets and earlier rows keep Thursday buckets. Drop each weekly view with `DROP VIEW` and recreate it with `POPULATE`. The backfill covers only rows still stored in the source table. A view created by this build whose group key is a whole week bucket stores a granularity that earlier builds cannot load, so drop it before returning to an earlier build. In a Multi-Raft cluster, upgrade every replica before creating a weekly view: a replica still on an earlier build applies the same statement with Thursday buckets.

**Release note — incremental view bodies:** Earlier builds accepted some incremental view bodies that the view cannot compute, for example a `JOIN`, `HAVING` or `DISTINCT` clause, an unknown function, or a group key such as `isNull(model)`. Such a view stores different groups from its `SELECT`, often one `NULL` group. `CREATE` now rejects these bodies (see below). Existing views keep their stored definition and are not checked again. Drop each affected view with `DROP VIEW` and recreate it with a supported body and `POPULATE`. The backfill covers only rows still stored in the source table.

### Incremental view body

`CREATE` rejects any part of the body that the view cannot compute for each inserted row, with an error that names the clause or expression:

- **Source:** one table after `FROM`: `spans`, `scores` or a custom table, with an optional alias. A column may be qualified only by that table name or alias.
- **Clauses:** `JOIN`, `HAVING`, `DISTINCT`, `WITH ROLLUP`, `SAMPLE`, `LIMIT`, `LIMIT BY`, `UNION`, `INTERSECT` and `EXCEPT` are rejected. `ARRAY JOIN` is accepted only over a constant array with an alias, such as `ARRAY JOIN ['a', 'b'] AS k`, with at most 64 combined values. Each source row is then aggregated once per value.
- **`WHERE`:** comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`) between a column or supported expression and a literal, `IS NULL`, `IS NOT NULL`, and one-argument `isNull`, `isNotNull`, `empty`, `notEmpty`, `isEmpty` or `isNotEmpty`, combined with `AND`, `OR` and `NOT`. `<`, `<=`, `>` and `>=` need a numeric literal.
- **Group keys and aggregate arguments:** columns, literals (a string literal not as a whole aggregate argument), a whole `attributes['key']` group key, `toStartOfMinute`, `toStartOfHour`, `toStartOfDay`, `toStartOfInterval(ts, INTERVAL n SECOND|MINUTE|HOUR|DAY|WEEK)`, `toInt64`, `toInt32`, `toUInt64`, `toUInt32`, `toFloat64`, `toFloat32`, `toInt64OrZero`, `toUInt64OrZero`, `toFloat64OrZero`, `toString`, `coalesce`, `ifNull`, `empty`, `notEmpty`, `arrayElement(column, key)`, `if(cond, a, b)` and `+`, `-`, `*`, `/`. On `spans`, a name that is not a built-in column reads the span attribute of that name. The `if` condition is one comparison, an `IS [NOT] NULL` test on a column, or a supported expression used as a truth value; `<`, `<=`, `>` and `>=` there compare numbers only, so, as in `WHERE`, one side must be a numeric literal. Anything else is rejected, for example `isNull(model)`, `cost_usd > 1` or `CAST(...)` as a key, a negative constant such as `-1`, a qualified column or `attributes['key']` inside a function, `AND` or `OR` in an `if` condition, and an `if` ordering comparison with no numeric literal, such as `model > 'm'` or `input_tokens > output_tokens`.
- **Aggregates:** `count`, `sum`, `avg`, `min`, `max`, `uniq`, `uniqExact`, `quantile`, `quantileTDigest`, `quantiles`, `quantilesTDigest`, `argMax` and `argMin`, plain or with `State`, and the `If` forms listed in the [aggregate reference](functions-aggregate.md). `quantileExact`, `quantilesExact` and `PERCENTILE_DISC` are rejected.

The group key and aggregate argument check is skipped while a replicated log entry or a migration is applied, so a statement that an earlier build accepted applies unchanged. A Multi-Raft leader runs the check before it proposes the statement.

### Example

<!-- test -->
```sql
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_hourly_spend
TO mv_target_hourly
POPULATE AS
SELECT
    project_id,
    toStartOfInterval(start_ns, INTERVAL 1 HOUR) AS hr,
    model,
    countState() AS cnt,
    sumState(coalesce(cost_usd, 0.0)) AS spend,
    quantileTDigestState(0.95)(duration_ms) AS p95
FROM spans
WHERE status != 'CANCELLED'
GROUP BY project_id, hr, model;

-- Query the target table using *Merge combinators
SELECT
    hr,
    model,
    countMerge(cnt) AS span_count,
    ROUND(sumMerge(spend), 4) AS total_usd,
    ROUND(quantileTDigestMerge(0.95)(p95), 1) AS p95_ms
FROM mv_target_hourly
GROUP BY hr, model
ORDER BY hr DESC
LIMIT 24;

DROP VIEW IF EXISTS mv_hourly_spend;
```

---

## Dictionaries (`CREATE`, `RELOAD`, `DROP`, `SHOW`)

In-memory ClickHouse dictionaries provide $O(1)$ key-value enrichment inside `SELECT` queries via `dictGet*` and `dictHas`, persisted atomically to `<data_dir>/dictionaries/<name>.json` with automatic `LIFETIME` refresh and tenant RLS enforcement. Declare a primary key, source and layout. Use `RELOAD DICTIONARY` to reload a named dictionary or `SYSTEM RELOAD DICTIONARIES` for all dictionaries.

`CREATE DICTIONARY IF NOT EXISTS` requires the original owner role and tenant scope, as for custom tables. If another creator in the same scope installs the dictionary first, the retry keeps the winning definition and skips the source reload.

### Syntax

<!-- illustrative -->
```text
CREATE [ OR REPLACE ] DICTIONARY [ IF NOT EXISTS ] [ <db>. ]<dict_name>
    [ ON CLUSTER <cluster> ] (
    <col_name> <type> [ DEFAULT <expr> ] [ HIERARCHICAL | INJECTIVE | IS_OBJECT_ID | EXPRESSION <expr> ] [, ...]
)
PRIMARY KEY <key_col> | ( <k1>, <k2>, ... )
SOURCE(
    CLICKHOUSE( TABLE '<source_table>' [ DB '<db>' ] )
    | FILE( PATH '<file_path>' FORMAT 'JSONEachRow' )
    | INLINE()
)
LAYOUT( FLAT() | HASHED() | COMPLEX_KEY_HASHED() )
LIFETIME( <seconds> | MIN <min_s> MAX <max_s> )
[ COMMENT '<text>' ];

RELOAD DICTIONARY <dict_name>;
SYSTEM RELOAD DICTIONARY <dict_name>;
SYSTEM RELOAD DICTIONARIES;
SHOW DICTIONARIES;
DROP DICTIONARY [ IF EXISTS ] <dict_name> [ ON CLUSTER <cluster> ];
```

| Source Type | Behavior & Security |
| :--- | :--- |
| `CLICKHOUSE(TABLE '<t>')` | Loads rows from a custom table in TrajectDB and auto-refreshes when `LIFETIME` expires. |
| `FILE(PATH '<p>' FORMAT 'JSONEachRow')` | **Admin-only.** Path is strictly validated against canonicalized `allowed_file_dirs`, non-regular files (devices/FIFOs) are rejected, and file reads are capped at **32 MiB** outside store locks. |
| `INLINE()` (default if omitted) | Populated directly via `INSERT INTO <dict>`, `INSERT INTO <dict> FORMAT JSONEachRow`, or `POST /api/v1/dictionaries/<name>/rows`. |

### Example

<!-- test -->
```sql
CREATE TABLE model_registry (model String, tier String, input_per_1m Float64, output_per_1m Float64) ENGINE = MergeTree() ORDER BY model;
INSERT INTO model_registry VALUES ('sample', 'standard', 1.0, 2.0);
CREATE OR REPLACE DICTIONARY model_pricing (
    model String,
    tier String DEFAULT 'standard',
    input_per_1m Float64 DEFAULT 0.0,
    output_per_1m Float64 DEFAULT 0.0
)
PRIMARY KEY model
SOURCE(CLICKHOUSE(TABLE 'model_registry'))
LIFETIME(MIN 60 MAX 300)
LAYOUT(HASHED())
COMMENT 'Model tier and token pricing lookup';

SELECT
    model,
    dictGetStringOrDefault('model_pricing', 'tier', model, 'unlisted') AS tier,
    COUNT(*) AS calls
FROM spans
WHERE dictHas('model_pricing', model) = 1
GROUP BY model, tier;

RELOAD DICTIONARY model_pricing;
SHOW DICTIONARIES;
DROP DICTIONARY IF EXISTS model_pricing;
```

---

## External Lakehouse Tables (`CREATE EXTERNAL TABLE`, `parquet(...)`, `iceberg(...)` & Iceberg v2 REST Catalog) {#external-tables}

TrajectDB federates external Apache Parquet files (including Hive-partitioned directories) and Apache Iceberg v2 tables (including Position & Equality Deletes and `AS OF` time travel) zero-copy alongside built-in `spans` and `.ctseg` tables, with sandboxed symlink-safe local mounts (`openat(O_NOFOLLOW)`) and bounded S3/GCS access. It also exposes a live Apache Iceberg v2 REST Catalog (`/v1/config`, `/v1/namespaces`, `/v1/namespaces/{ns}/tables`, `/v1/namespaces/{ns}/tables/{table}` with atomic OCC `assert-ref-snapshot-id` HTTP `409 Conflict` and tenant namespace ACLs).

External scans require a readable Parquet file or Iceberg catalog. Register an external table with `CREATE EXTERNAL TABLE` or use the `parquet` or `iceberg` table function with an authorized path. Use `SHOW EXTERNAL TABLES` to inspect registrations before joining against local tables.
{: #local-parquet }

Paths and buckets are authorized per process. Start the binary with `--lake-local-root DIR` for local files, and with `--lake-mount s3://BUCKET` or `--lake-mount gs://BUCKET` for a cloud bucket. Add `=https://HOST[:PORT]` for an S3- or GCS-compatible endpoint, or `=file:///DIR` to serve a bucket from a local directory. See [local Parquet and Iceberg queries](../interfaces/http-rest-api.md#local-parquet-and-iceberg-queries) for credentials, CA certificates and environment variables.

The example below assumes the server was started with `--lake-local-root /data` and that the files exist:

<!-- illustrative -->
```text
-- Register zero-copy Parquet or Apache Iceberg v2 external tables (local path or s3:// / gs://)
CREATE EXTERNAL TABLE IF NOT EXISTS lake_evals FORMAT PARQUET LOCATION '/data/lake/evals.parquet';
CREATE EXTERNAL TABLE IF NOT EXISTS lake_runs  FORMAT ICEBERG LOCATION '/data/warehouse/runs';
SHOW EXTERNAL TABLES;

-- Or query external lakes directly via table functions with Hive partition & row-group pruning
SELECT * FROM parquet('/data/lake/evals_partitioned/') WHERE dt = '2026-12-01' LIMIT 100;
SELECT * FROM iceberg('/data/warehouse/runs') WHERE score >= 0.85;

-- Live federated JOIN directly between hot TrajectDB spans and cold external Parquet/Iceberg
SELECT s.trace_id, s.model, e.score
FROM spans AS s
JOIN lake_evals AS e ON s.trace_id = e.trace_id
WHERE e.score >= 0.85;

DROP EXTERNAL TABLE IF EXISTS lake_evals;
```

`FORMAT ... LOCATION` registrations read through the lake roots and mounts, as do the runnable examples below. The older `ENGINE = Parquet('<path>')` and `ENGINE = Iceberg('<path>')` forms use a separate registry. Registration and reads of local files through that registry use `<data_dir>/exports/` by default or [`--copy-allowed-dir`](../reference/configuration.md#paths) when configured, not the lake roots.

### Register and query a Parquet file {#parquet-example}

Start with a disposable loopback server as in the [SQL guide](../guides/sql-reference.md). This Bash example exports synthetic rows from that server and runs the lake reads in a separate local database, so the lake settings go on the local `trajectdb query` process.

Hive-style directories such as `dt=2026-12-01` supply a partition column even when the file contains no `dt` field. The [Parquet scanner](https://github.com/future-agi/trajectdb/blob/main/src/storage/external_lake.rs) can skip files in partitions excluded by the predicate. The example checks both days, selects one day and joins local spans to the registered external table by `user_id`. Only the span for user `42` should match.

<!-- test -->
```bash
set -eo pipefail
lake=$(mktemp -d)
url="${TDB_URL:-http://127.0.0.1:4318}"
mkdir "$lake/files"
curl -fsS "$url/api/v1/export/parquet" -H 'Content-Type: application/json' \
  -d '{"query":"SELECT 42 AS run_id, toString(42) AS user_id"}' -o "$lake/files/evals.parquet"
lake_query() {
  trajectdb query --data-dir "$lake/db" --format tsv \
    --lake-local-root "$lake/files" \
    --lake-mount "s3://eval-bucket=file://$lake/files" "$1"
}
lake_query "CREATE EXTERNAL TABLE lake_evals FORMAT PARQUET LOCATION 'evals.parquet'"
lake_query "SHOW EXTERNAL TABLES"
test "$(lake_query 'SELECT run_id FROM lake_evals' | tail -n 1)" = 42
test "$(lake_query "SELECT run_id FROM parquet('s3://eval-bucket/evals.parquet')" | tail -n 1)" = 42
mkdir -p "$lake/files/daily/dt=2026-12-01" "$lake/files/daily/dt=2026-12-02"
cp "$lake/files/evals.parquet" "$lake/files/daily/dt=2026-12-01/part.parquet"
curl -fsS "$url/api/v1/export/parquet" -H 'Content-Type: application/json' \
  -d '{"query":"SELECT 83 AS run_id, toString(83) AS user_id"}' \
  -o "$lake/files/daily/dt=2026-12-02/part.parquet"
test "$(lake_query "SELECT count(*) FROM parquet('daily/')" | tail -n 1)" = 2
day=$(lake_query "SELECT run_id FROM parquet('daily/') WHERE dt = '2026-12-02'" | tail -n +2)
test "$day" = 83

cat > "$lake/span.jsonl" <<'JSON'
{"trace_id":"11111111111111111111111111111111","span_id":"2222222222222222","name":"demo","user_id":"42"}
{"trace_id":"33333333333333333333333333333333","span_id":"4444444444444444","name":"other","user_id":"83"}
JSON
trajectdb ingest --data "$lake/db" --file "$lake/span.jsonl"
test "$(lake_query 'SELECT count(*) FROM spans' | tail -n 1)" = 2
joined=$(lake_query "SELECT s.name, e.run_id FROM spans s INNER JOIN lake_evals e ON s.user_id = e.user_id" | tail -n +2)
test "$joined" = "$(printf 'demo\t42')"
lake_query "DROP EXTERNAL TABLE lake_evals"
```

Registration checks the configured root or mount. A registration survives a restart, but each new process must receive the policy again. See the [lake tests](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra271_local_lake.rs) for both formats and [HTTP and MCP setup](../interfaces/http-rest-api.md#local-parquet-and-iceberg-queries) for service access.

### Query an Iceberg export {#local-iceberg}

Use a disposable loopback server started with `--data ./data` and the default export directory. Run this example from the same working directory with a fresh `data/exports/runs` destination. The server writes the table, then a separate local process reads it through the registered external table `lake_runs` and through `iceberg('runs')` on the directory. Both queries should return one row with ID `42`.

<!-- test -->
```bash
set -eo pipefail
url="${TDB_URL:-http://127.0.0.1:4318}"
iceberg_db=$(mktemp -d)
curl -fsS "$url/api/v1/iceberg/export" -H 'Content-Type: application/json' \
  -d '{"query":"SELECT 42 AS run_id, 0.9 AS score","table_name":"runs","path":"runs"}'
iceberg_query() {
  trajectdb query --data-dir "$iceberg_db" --format tsv \
    --lake-local-root "$PWD/data/exports" "$1"
}
iceberg_query "CREATE EXTERNAL TABLE lake_runs FORMAT ICEBERG LOCATION 'runs'"
test "$(iceberg_query 'SELECT run_id FROM lake_runs' | tail -n +2)" = 42
test "$(iceberg_query "SELECT run_id FROM iceberg('runs') WHERE score >= 0.85" | tail -n +2)" = 42
iceberg_query "DROP EXTERNAL TABLE lake_runs"
```

For a table rooted at `/data/warehouse/runs`, grant `--lake-local-root /data/warehouse` and query `SELECT * FROM iceberg('runs')`. The table’s referenced metadata and data files must also be accessible.

## Streaming Rollup Views, Geo-Residency & Cryptographic Compliance SQL {#streaming-rollup-views}

### Incremental streaming rollup views

`CREATE ROLLUP VIEW [IF NOT EXISTS] name` requires a positive `BUCKET` duration and a nonempty `METRICS` list. Duration suffixes include `ns`, `us`, `ms`, `s`, `m`, `h` and `d`. Optional clauses include `GROUP BY` with comma-separated fields, `WHERE` filters, `TENANT` and `MAX_GROUPS`. Metrics include `COUNT`, `SUM(field)`, `MIN(field)`, `MAX(field)`, `AVG(field)`, `DDSKETCH(field)` quantiles and `HLL(field)`. Distinct counts here use a sketch.

<!-- test -->
```sql
CREATE ROLLUP VIEW IF NOT EXISTS minute_model_stats
  BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd);
SELECT * FROM rollup('minute_model_stats');
SHOW ROLLUP VIEWS;
DROP ROLLUP VIEW IF EXISTS minute_model_stats;
```

A rollup view applies last-write-wins (LWW) updates and deletes per span. The span identity is the tenant scope, `trace_id`, `span_id` and raw span ID. For each span it has counted, the view keeps a record of the version, the delete flag and the span's contribution. A resend with the same version and delete flag changes nothing, and an older version is ignored. A newer version replaces the span's earlier contribution. A tombstone (`is_deleted`) removes it and is never counted, whether it arrives through LWW ingest or plain ingest. `COUNT`, `SUM` and `AVG` are retracted exactly. `MIN`, `MAX`, quantile sketches (`DDSKETCH`, `QUANTILE`) and `HLL` cannot be retracted. Once an update or delete reaches a span that such a view has counted, every read of the view fails with a `non-retractable` error until you drop and recreate the view.

`CREATE ROLLUP VIEW` backfills the new view from the LWW winners already stored. In local mode it reads the segments mounted on this node and the memtable. It loads all of those spans into memory while holding the engine read lock, so writes wait until it finishes. In stateless S3 mode it reads the published segments; spans still buffered for upload are not included.

The per-span records are bounded. When a span without a record opens a new bucket or group in a view that already holds 250,000 records, the view first drops the records that carry no contribution (deleted spans, and spans an update moved outside the view's `WHERE` filter) and the records of buckets it no longer keeps. If 250,000 or more records remain, it drops one eighth of them in no particular order. Evicting a bucket also drops the records that carry no contribution. A saved snapshot keeps only the records that fit the view's share of the 64 MiB snapshot limit. Once a span's record is gone, a later version of that span is counted as a new span and a later delete of it changes nothing. The view is not marked stale when this happens.

Each view holds at most `MAX_GROUPS` (bucket, group) pairs: 100,000 when the clause is omitted, and never more than 1,000,000. A span that updates an existing pair is always applied. When a span would open a new pair in a full view that spans more than one bucket, the view evicts its oldest buckets until it has room and moves its retained start (`retained_from`) to the start of the bucket after the last one evicted. A span for a bucket before `retained_from` is dropped. In a full view, a span that would open a new pair in a bucket older than every retained bucket is dropped, and one for the oldest retained bucket evicts that bucket and is dropped too; neither is counted anywhere. If a single bucket alone holds `MAX_GROUPS` pairs, the new pair is dropped and the view's `cardinality_overflow_drops` counter, shown by `SHOW ROLLUP VIEWS`, goes up. From then on every read of the view fails with an `incomplete` error until you drop it and recreate it with a higher `MAX_GROUPS`. A read without a start time returns only the retained buckets, and no rows if it ends before `retained_from`. A read that starts before `retained_from` fails with an error that names `retained_from`. The rollup view list (`GET /api/v1/streaming/rollups` and the MCP `manage_rollup_view` tool with action `list`) reports each view's `retained_from` in nanoseconds, or `null` while the view has evicted nothing.

Rollup state lives in memory and in `streaming/incremental_mvs.timv` under the data directory. Ingest updates the in-memory state per span, but each save rewrites the whole file, so a save costs time in proportion to the whole rollup state, not to the batch. In local mode a save runs on `CREATE ROLLUP VIEW` and `DROP ROLLUP VIEW`, after every 64th ingest batch that updates a rollup view, and on `FLUSH` or a memtable flush when a batch has updated a view since the last save. In stateless S3 mode every plain ingest batch that updates a rollup view saves the file and uploads it with the catalog bundle. An LWW ingest batch does so only when span materialized views exist; otherwise the next `FLUSH` saves it. Only a memtable flush, `FLUSH` or open-time replay can move `streaming/rollup_watermark.lsn`. On open, every span still in the WAL above that watermark is fed to the rollup views again, and a span a view already holds at the same version changes nothing. A flush, with local storage or an object-store primary, prunes the WAL only once every span it removes is in a saved snapshot. If a save fails, for example because the snapshot is over the 64 MiB limit, the WAL is kept until a later save succeeds, so it keeps growing while the snapshot stays too large. This includes the save after open-time replay: when it fails, the next flush saves again before it prunes. `FLUSH` logs an over-limit snapshot and still succeeds; any other save error fails `FLUSH`.

A fuller rollup with quantile and cardinality sketches, plus the streaming source and CDC sink catalogs:

<!-- illustrative -->
```text
CREATE ROLLUP VIEW IF NOT EXISTS hourly_model_stats
  BUCKET 1h GROUP BY model
  METRICS COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SHOW ROLLUP VIEWS;
SHOW STREAM SOURCES;
SHOW CDC SINKS;
DROP ROLLUP VIEW IF EXISTS hourly_model_stats;
```

### Tenant geo-residency fencing and cross-region replication

Specify the tenant directly, followed by `REGION` and the home region. The optional `ALLOWED` string contains comma-separated region names. Set `MODE STRICT` or `MODE ACTIVE_ACTIVE` explicitly. `SHOW REPLICATION STATUS` reports cross-region async WAN replication.

<!-- test -->
```sql
SET GEO RESIDENCY POLICY 'eu_bank' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;
SHOW GEO RESIDENCY POLICIES;
DROP GEO RESIDENCY POLICY IF EXISTS 'eu_bank';
```

### Offline-verifiable post-quantum compliance bundle

`VERIFY COMPLIANCE` runs the power-on self-test across the 11 cryptographic engines and returns an evidence bundle signed with `ML-DSA-65 + Ed25519` that can be verified offline.

<!-- illustrative -->
```text
VERIFY COMPLIANCE;
```

## AI-Native Analytical SQL Statements & Functions

### Rollout forests

`ROLLOUT_FOREST` performs zero-decompression RLVR / GRPO / Bellman / GAE / RLOO rollout forest extraction. It accepts `prompt_group` and `project_id` filters, numeric `gamma` and `gae_lambda`, a `method` name (`grpo`, `bellman`, `gae` or `rloo`) and a nonnegative `hydrate_top_k`. The returned columns describe nodes and their rewards. Each trace's reward is attached at its final context head, and earlier heads that are its ancestors become interior nodes. When a trace's heads do not nest, for example parallel sub-agents logged under one trace, the reward is attached at each leaf head. `POST /api/v1/rl/rollout-forest` and the Arrow Flight `rl_rollout_forest:` command return the same rows. See [ATQL](atql-and-ai-queries.md) for trajectory comparisons.

<!-- test -->
```sql
SELECT * FROM ROLLOUT_FOREST(
  prompt_group='prompt_root', project_id='rl-prod', method='grpo',
  gamma=0.99, gae_lambda=0.95, hydrate_top_k=4
);
```

### Trajectory diffs, KV-cache economics and loop detection

<!-- illustrative -->
```text
-- O(common_prefix) Merkle trajectory branching diff & failure-cluster analysis
DIFF TRAJECTORY 'trace-pass-01' AND 'trace-fail-09';
DIFF TRAJECTORY FAILURE_CLUSTER WHERE project_id = 'coding-prod' LIMIT 50;
SELECT MERKLE_LCA('trace-a', 'trace-b'), DIVERGENCE_POINT('trace-a', 'trace-b'), MERKLE_PREFIX_SHARE('trace-a', 'trace-b');

-- KV-Cache reuse economics & agent loop pathology detection
ANALYZE KV_CACHE WHERE project_id = 'chat-prod';
DETECT AGENT_LOOPS WHERE project_id = 'coding-prod';
```

---

## Secondary Indexes, RBAC, Policies & Triggers

TrajectDB also supports PostgreSQL-style secondary index, role, row-level security, and streaming trigger DDL.

`CREATE INDEX ... USING HASH` records catalog metadata only (it does not build an external hash index file; physical pruning uses built-in `.tidx` / `.ctidx` sidecars). A policy uses `CREATE POLICY name ON table FOR role USING (column = 'value')`. The name after `FOR` is a role. A trigger uses `CREATE TRIGGER name ON table WHEN field = 'value' NOTIFY channel`. Both accept a single equality with a string or identifier value. Arbitrary PostgreSQL predicates and trigger bodies are unsupported.

<!-- test -->
```sql
CREATE INDEX idx_env ON spans (environment) USING HASH;
SHOW INDEXES;
DROP INDEX idx_env;
CREATE ROLE acme_reader;
GRANT SELECT ON spans TO acme_reader;
CREATE POLICY acme_spans_rls ON spans FOR acme_reader USING (project_id = 'acme_prod');
SHOW POLICIES;
DROP POLICY acme_spans_rls;
REVOKE SELECT ON spans FROM acme_reader;
DROP ROLE acme_reader;
CREATE TRIGGER err_alert ON spans WHEN status = 'ERROR' NOTIFY error_alerts;
SHOW TRIGGERS;
DROP TRIGGER err_alert;
```

The full role vocabulary, with placeholder keys (see [random API keys](#random-api-keys) before using real ones):

<!-- illustrative -->
```text
-- RBAC Roles & Grants
CREATE ROLE acme_reader API_KEY '<reader-key>';
CREATE ROLE acme_writer WRITE API_KEY '<writer-key>';
CREATE ROLE platform_admin SUPERUSER API_KEY '<admin-key>';
GRANT SELECT ON spans TO acme_reader;
GRANT WRITE ON custom_evals TO acme_writer;
SET ROLE acme_reader;
RESET ROLE;
SHOW ROLES;
DROP ROLE acme_reader;

-- Real-Time Streaming Triggers (LISTEN / NOTIFY / SSE)
CREATE TRIGGER err_alert ON spans WHEN status = 'ERROR' NOTIFY error_alerts;
SHOW TRIGGERS;
DROP TRIGGER err_alert;
```

### Random API keys

The local example below creates a throwaway database and uses a random key without including it in the command line. The engine's SQL query log and HTTP audit formatter redact `CREATE ROLE` API-key literals. Client histories, proxies and files can retain SQL text, so avoid embedding production keys in scripts. The scratch directory is removed on exit.

<!-- test -->
```bash
python3 - <<'PYTHON'
from pathlib import Path
import secrets
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    statement = Path(tmp) / "role.sql"
    statement.write_text("CREATE ROLE demo_reader API_KEY '" + secrets.token_hex(32) + "';")
    subprocess.run(["trajectdb", "query", "--data-dir", tmp + "/db", "-f", str(statement)], check=True)
PYTHON
```

### Role lifecycle and upgrades

**Table grants and upgrades**

  - Empty `allowed_tables` means NO tables granted (fail-closed HTTP 403 / SQL permission denied).
    Only explicit table grants or explicit `"*"` (`GRANT SELECT ON *` / `ALL`) allow table access.
  - Roles created via SQL `CREATE ROLE` start with empty `allowed_tables`; roles bootstrapped from
    `--api-keys-file` / `TRAJECTDB_API_KEYS` and OIDC tenant-scoped roles start with `"*"`.
  - Narrowing wildcard `"*"` roles: `GRANT SELECT ON <table>` does NOT narrow a role that already
    holds `"*"`, and `REVOKE SELECT ON <table>` does NOT remove `"*"` (it still returns `REVOKE 1`).
    To narrow a `"*"` role, run `REVOKE SELECT ON * FROM <role>` first, then explicit `GRANT`s.
  - `REVOKE INSERT` / `REVOKE WRITE` (also `UPDATE` / `DELETE`) `ON <table>` removes write access
    to `<table>` only: SELECT on `<table>` and writes to other tables are kept (a role with
    role-wide write records `<table>` as a write exception). `REVOKE INSERT ON *` /
    `REVOKE WRITE ON *` clears the role-wide `can_write` flag and every per-table write grant;
    read grants are unchanged.
  - Pre-v2 upgrade: persisted roles store `"table_acl_v": 3`. Pre-upgrade roles persisted without
    `"table_acl_v"` and with an empty `allowed_tables` set are migrated on decode to explicit `"*"`
    with a `[SECURITY WARNING]` logged once per role per process (on initial boot decode); WAL-replayed
    and CLI-reconciled roles are rewritten as v3, while older SST-only SQL roles retain pre-v2 bytes on
    disk until modified (compaction copies role records unchanged). Operators can run
    `REVOKE SELECT ON * FROM <role>` followed by explicit `GRANT SELECT ON <table> TO <role>` to
    restrict them.
  - Downgrade hazard: downgrading a data directory containing v2 empty-`allowed_tables` roles to a
    pre-v2 binary will interpret empty `allowed_tables` as wildcard all-tables access.

**Role origin and `cli_auth_latched`**

  - Roles created via SQL `CREATE ROLE ... API_KEY` are tagged `origin: "sql"` and are
    preserved across restarts even when `--api-keys-file` is emptied or removed.
  - Roles bootstrapped from `--api-keys-file` / `TRAJECTDB_API_KEYS` are tagged
    `origin: "cli"` and are automatically revoked on every boot (writable `serve` and
    in-memory on read-only `reader`, including newly mounted remote `eval_lsm` SSTs) when
    removed from the CLI key source.
  - On writable local data directories, enabling CLI auth writes `<data_dir>/cli_auth_latched`
    so emptying or removing `--api-keys-file` keeps authentication fail-closed (`401`) across
    all subsequent opens (including `quickstart` on that directory). To intentionally reset a
    latched directory back to open local-dev mode, stop the server, ensure no keyed roles remain,
    and delete `<data_dir>/cli_auth_latched`. Note: `--stateless-s3` and read-only `reader` use
    an ephemeral temp `storage_root` (and `reader` never writes the latch), so those modes rely
    on CLI flags, OIDC, or persisted roles for fail-closed auth.
  - Pre-upgrade roles persisted without `"origin"` metadata (`legacy`) are adopted as `cli`
    if listed in `--api-keys-file`, revoked if unlisted when the CLI key list is non-empty, and
    when the CLI key list is empty, a `legacy` keyed role is revoked if it is a superuser or its
    name (case-insensitive) is `admin`, `superuser`, `root`, `user_N`, `analyst`, `reader`,
    `readonly`, `viewer` or `auditor`, or starts with `ro_` or `read_`, or ends with `_readonly`,
    including SQL-created `legacy` roles with those names. Other `legacy` keyed roles are
    preserved with a `[SECURITY WARNING]`.

---

## Schema Introspection (`SHOW` & `DESCRIBE`)

| Statement | Output |
| :--- | :--- |
| `SHOW DATABASES [LIKE '<pat>'];` | Lists all logical databases (`default`, `system`, and user-created databases). |
| `SHOW TABLES [FROM \| IN <db>] [LIKE '<pat>'];` | Lists built-in tables, user-defined `.ctseg` custom tables, and materialized views visible to the active role. |
| `SHOW VIEWS;` | Lists materialized views (both incremental ClickHouse MVs and snapshot MVs). |
| `SHOW DICTIONARIES;` | Lists dictionaries with layout, source, row count, and lifetime. |
| `SHOW CREATE [TABLE] <name>;` | Returns reconstructed `CREATE TABLE ...` DDL covering columns, types, defaults, codecs, comments, indexes, projections, engine, `ORDER BY`, `PARTITION BY`, `TTL`, and `SETTINGS`. |
| `SHOW CREATE [MATERIALIZED] VIEW <name>;` | Returns runnable `CREATE MATERIALIZED VIEW ...` DDL. |
| `SHOW CREATE DICTIONARY <name>;` | Returns runnable `CREATE DICTIONARY ...` DDL. |
| `DESCRIBE [TABLE] <name>;` (alias `DESC`) | Lists column name, ClickHouse type, nullability, default, codec, and comment — including online `BuiltinColumnExtension` columns on `spans` and `scores`. |
| `SHOW PROCESSES;` (alias `SHOW PROCESSLIST;`) | Lists currently executing queries (`query_id`, user, elapsed time, SQL). |
| `SHOW QUERIES [LIMIT N];` | Lists recent completed queries from the query log (default `LIMIT 25`, max `256`). |

<!-- test -->
```sql
SHOW DATABASES;
SHOW TABLES;
DESCRIBE spans;
SHOW CREATE TABLE customer_eval_runs;
```

---

## Limits

Administrative access is required to alter built-in extensions. Use `SHOW CREATE TABLE` to inspect retained clauses and `DESCRIBE` to inspect exposed columns.

## Not supported

`CLEAR COLUMN` cannot target a single partition. See [migration behavior](#migration-behavior) for discarded constraints and table clauses.

## See Also

- [Data Types Reference](../reference/data-types.md)
- [Table Engines Reference](../reference/table-engines.md)
- [System Tables Reference](../reference/system-tables.md)
- [Schema Migrations Guide](../operations/schema-migrations.md)
- [DML Statements (INSERT, UPDATE, DELETE)](statements-dml.md)
