# DDL Statements (Databases, Tables, Views & Dictionaries)

TrajectDB provides full ClickHouse-compatible Data Definition Language (DDL) alongside zero-rewrite online schema evolution for both disk-paged `.ctseg` custom tables and built-in AI telemetry tables (`spans`, `scores`). All DDL operations enforce multi-tenant RBAC ownership checks, persist atomically to disk, broadcast across cluster shards via Multi-Raft (`ExecuteDdl`), and synchronize catalogs to Stateless S3 deployments.

---

## Databases (`CREATE DATABASE`, `DROP DATABASE`, `USE`, `SHOW DATABASES`)

Organize tables, materialized views, and dictionaries into logical database namespaces. The built-in `default` database always exists, and `system` is reserved for virtual introspection views.

### Syntax

```sql
CREATE DATABASE [ IF NOT EXISTS ] <db_name> [ ON CLUSTER <cluster> ] [ ENGINE = Atomic ] [ COMMENT '...' ];

DROP DATABASE [ IF EXISTS ] <db_name> [ ON CLUSTER <cluster> ];

USE <db_name>;

SHOW DATABASES;
```

### Example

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
```

!!! note "Qualified Table Resolution"
    Queries and DDL statements accept `db.table` identifiers everywhere (e.g., `default.spans`, `analytics.daily_rollups`). The `system.*` prefix is always reserved for TrajectDB's [System Tables](../reference/system-tables.md).

---

## `CREATE TABLE`

Create arbitrary analytical tables backed by bounded memtables (default `65,536` rows) that flush automatically to immutable LZ4-compressed columnar `.ctseg` segments with CRC32C checksums and per-column min/max zone maps.

### Syntax

```sql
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

### Supported Table Engines

| Engine | Parameters | Deduplication / Merge Behavior |
| :--- | :--- | :--- |
| **`MergeTree()`** *(default)* | None | Append-only sorted columnar segments with zone maps. |
| **`ReplacingMergeTree([ver [, is_deleted]])`** | Optional `version_col`, optional `is_deleted_col` | Last-Writer-Wins (LWW) deduplication by `ORDER BY` key on `SELECT ... FINAL` and `OPTIMIZE TABLE ... FINAL`. Rows with `is_deleted != 0` act as tombstones. |
| **`AggregatingMergeTree()`** | None | Target engine for incremental Materialized Views storing `AggregateFunction(...)` states. |
| **`SummingMergeTree([cols...])`** | Optional columns to sum | Collapses rows sharing the same `ORDER BY` key by summing numeric measure columns. |
| **`CollapsingMergeTree(sign)`** | `sign_col` (`Int8`: `1` or `-1`) | Cancels pairs of state/cancel rows with matching sort keys and opposite signs. |
| **`VersionedCollapsingMergeTree(sign, version)`** | `sign_col`, `version_col` | Order-independent collapsing with explicit monotonic version column. |
| **`Replicated*MergeTree(zk_path, replica [, ...])`** | First 2 args accepted for ClickHouse DDL parity | Maps transparently to the corresponding engine; replication is handled natively by Multi-Raft / Stateless S3. |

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
| `allow_extra_columns` | `0` (`false`) | When `1` (`true`), undeclared JSON fields on insert are preserved inside a dedicated `__extra` column and can be queried via dot-path or promoted zero-rewrite by a future `ALTER TABLE ADD COLUMN`. |
| `index_granularity` | `8192` | Preserved for ClickHouse migration parity in `system.tables` and `SHOW CREATE TABLE`. |

### Built-In Table `IF NOT EXISTS` Compatibility

TrajectDB protects built-in telemetry tables (`spans`, `traces`, `scores`, `annotations`, `users`, `conversations`, `experiments`, `attribute_catalog`, `observations`, `tracer_observation_span`) from accidental shadowing:

- `CREATE TABLE spans (...)` (**without** `IF NOT EXISTS`) is **rejected** with an error (`reserved built-in table name`).
- `CREATE TABLE IF NOT EXISTS spans (...)` (**with** `IF NOT EXISTS`) **succeeds idempotently** and automatically registers any extra non-core columns declared in the DDL as online `BuiltinColumnExtension`s on `spans` or `scores` — allowing existing ClickHouse migration suites to run unchanged.

!!! tip "Drop-In ClickHouse Migrations"
    Because `ON CLUSTER`, `PARTITION BY`, `PRIMARY KEY`, `TTL`, `CODEC(...)`, inline `INDEX`/`PROJECTION`/`CONSTRAINT`, `Replicated*MergeTree(...)`, and `CREATE TABLE IF NOT EXISTS spans (...)` are all natively parsed, existing ClickHouse `.sql` migration directories execute cleanly without manual rewriting. See [Schema Migrations](../operations/schema-migrations.md).

### Examples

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

### Syntax

```sql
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
| `CLEAR COLUMN [IF EXISTS] <col> [IN PARTITION <p>]` | Custom tables, `spans`, `scores` | Advances a monotonic cutoff watermark (`col_cleared_before_seq` / `cleared_before_ns`) so prior rows return default/`NULL` while future writes retain values. |
| `ADD INDEX [IF NOT EXISTS] <name> <expr> TYPE <type> [GRANULARITY <n>]` | Custom tables | Registers skip-index definition in the table schema catalog. |
| `DROP INDEX [IF EXISTS] <name>` | Custom tables | Removes skip-index definition from the schema catalog. |
| `MATERIALIZE INDEX [IF EXISTS] <name> [IN PARTITION <p>]` | Custom tables | Marks/materializes skip index over existing parts. |
| `CLEAR INDEX [IF EXISTS] <name> [IN PARTITION <p>]` | Custom tables | Clears materialized skip-index metadata. |
| `ADD PROJECTION [IF NOT EXISTS] <name> (SELECT ...)` | Custom tables | Registers a projection definition in the schema catalog. |
| `DROP PROJECTION [IF EXISTS] <name>` | Custom tables | Removes a projection definition. |
| `MATERIALIZE PROJECTION [IF EXISTS] <name> [IN PARTITION <p>]` | Custom tables | Materializes a projection over existing parts. |
| `CLEAR PROJECTION [IF EXISTS] <name> [IN PARTITION <p>]` | Custom tables | Clears a projection. |
| `MODIFY TTL <expr>` / `REMOVE TTL` / `MATERIALIZE TTL [IN PARTITION <p>]` | Custom tables | Sets, clears, or triggers materialization of the table-level TTL retention expression. |
| `MODIFY SETTING[S] k = v [, ...]` | Custom tables | Updates table settings (e.g., `allow_extra_columns = 1`). |
| `MODIFY COMMENT '<text>'` | Custom tables | Updates table description comment. |
| `UPDATE <col> = <expr> [, ...] WHERE <pred>` | Custom tables | Crash-safe conditional row mutation (see [DML Statements](statements-dml.md)). |
| `DELETE WHERE <pred>` | Custom tables, `spans` | Crash-safe conditional deletion (see [DML Statements](statements-dml.md)). |

!!! warning "Admin Privileges on Built-In Tables"
    Altering built-in `spans` or `scores` (`ADD`/`DROP`/`MODIFY`/`RENAME`/`CLEAR COLUMN`) requires an admin/superuser role. Custom-table DDL enforces `owner_role` and `tenant_scope` ownership checks (`check_owner_access`).

### Examples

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

```sql
RENAME TABLE [ <db>. ]<old_name> TO [ <db>. ]<new_name> [ ON CLUSTER <cluster> ];

TRUNCATE TABLE [ IF EXISTS ] [ <db>. ]<table_name> [ ON CLUSTER <cluster> ];

DROP TABLE [ IF EXISTS ] [ <db>. ]<table_name> [ ON CLUSTER <cluster> ];
```

- **`RENAME TABLE`**: Atomically renames the catalog entry and on-disk directory (rejecting collisions or reserved built-in names).
- **`TRUNCATE TABLE`**: Clears memtable and removes all `.ctseg`/`.snap`/`.wal` files while preserving the table schema and settings.
- **`DROP TABLE`**: Removes schema metadata and deletes all on-disk files. Enforces `owner_role` / `tenant_scope` RBAC.

```sql
RENAME TABLE customer_eval_runs TO eval_runs_v2;
TRUNCATE TABLE IF EXISTS eval_runs_v2;
DROP TABLE IF EXISTS eval_runs_v2;
```

---

## Materialized Views (`CREATE`, `REFRESH`, `DROP`)

TrajectDB supports **incremental ClickHouse `AggregatingMergeTree` Materialized Views** (auto-triggered on every ingest batch with $O(\text{batch})$ CRC32C-verified `.wal` delta persistence and idempotent LWW retraction) as well as **snapshot Materialized Views** (recomputed on `REFRESH MATERIALIZED VIEW`).

### Syntax

```sql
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
- **`POPULATE`**: Backfills existing historical rows from the source table (`spans`, `scores`, or a custom table) immediately upon view creation.
- **LWW Retraction**: Incremental MVs track ingested spans by LWW key and version (persisted across restarts) so duplicate retries never double-count and higher-version updates or tombstones cleanly retract prior contributions.
- **Checkpointing**: Delta WAL frames (`mv_states/<mv>.wal`) automatically checkpoint to atomic `.bin` snapshots every 64 batches or on `FLUSH` / `OPTIMIZE TABLE`.
- **Automatic Transparent MV Query Rewrite (`src/query/mv_rewrite.rs`) & O(1) Incremental Rollup Views (`src/streaming/incremental_mv.rs`):** Analytical rollup queries targeting `spans` (e.g. `GROUP BY` over time buckets / tenant / model with `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`) are transparently rewritten to read from matching fresh incremental Materialized Views when RBAC/RLS policies, filter predicates, and freshness invariants provably hold — falling back cleanly to base segments otherwise. Dedicated O(1) `ROLLUP VIEW`s (`CREATE ROLLUP VIEW`, `SHOW ROLLUP VIEWS`, `DROP ROLLUP VIEW`, `SELECT * FROM rollup('<name>')`) also maintain streaming `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, `DDSketch` quantiles, and `HLL++` cardinalities inline on every ingest with KMS-encrypted `TIMV01` checkpoints.

### Example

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

In-memory ClickHouse dictionaries provide $O(1)$ key-value enrichment inside `SELECT` queries via `dictGet*` and `dictHas`, persisted atomically to `<data_dir>/dictionaries/<name>.json` with automatic `LIFETIME` refresh and tenant RLS enforcement.

### Syntax

```sql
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

```sql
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

## External Lakehouse Tables (`CREATE EXTERNAL TABLE`, `parquet(...)`, `iceberg(...)` & Iceberg v2 REST Catalog)

TrajectDB federates external Apache Parquet files (including Hive-partitioned directories) and Apache Iceberg v2 tables (including Position & Equality Deletes and `AS OF` time travel) zero-copy alongside built-in `spans` and `.ctseg` tables, with sandboxed symlink-safe local mounts (`openat(O_NOFOLLOW)`) and bounded S3/GCS access. It also exposes a live Apache Iceberg v2 REST Catalog (`/v1/config`, `/v1/namespaces`, `/v1/namespaces/{ns}/tables`, `/v1/namespaces/{ns}/tables/{table}` with atomic OCC `assert-ref-snapshot-id` HTTP `409 Conflict` and tenant namespace ACLs):

```sql
-- Register zero-copy Parquet or Apache Iceberg v2 external tables (local path or s3:// / gs://)
CREATE EXTERNAL TABLE IF NOT EXISTS lake_evals ENGINE = Parquet('/data/lake/evals.parquet');
CREATE EXTERNAL TABLE IF NOT EXISTS lake_runs  ENGINE = Iceberg('/data/warehouse/runs');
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

## Streaming Rollup Views, Geo-Residency & Cryptographic Compliance SQL

```sql
-- 1. True O(1) Incremental Streaming Rollup Views (COUNT/SUM/MIN/MAX/AVG/DDSketch/HLL++)
CREATE ROLLUP VIEW IF NOT EXISTS hourly_model_stats
  GROUP BY model, bucket_ms(60000)
  AGGREGATES COUNT(*), SUM(cost_usd), DDSKETCH(duration_ms), HLL(trace_id);
SELECT * FROM rollup('hourly_model_stats');
SHOW ROLLUP VIEWS;
SHOW STREAM SOURCES;
SHOW CDC SINKS;
DROP ROLLUP VIEW IF EXISTS hourly_model_stats;

-- 2. Tenant Geo-Residency Fencing & Cross-Region Async WAN Replication
SET GEO RESIDENCY POLICY FOR 'eu_bank' REGIONS ('eu-west-1', 'eu-central-1') STRICT;
SHOW GEO RESIDENCY POLICIES;
SHOW REPLICATION STATUS;
DROP GEO RESIDENCY POLICY FOR 'eu_bank';

-- 3. Offline-Verifiable Post-Quantum Cryptographic Compliance Bundle (11-Engine POST + ML-DSA-65 + Ed25519)
VERIFY COMPLIANCE;
```

## AI-Native Analytical SQL Statements & Functions

```sql
-- 1. Zero-decompression RLVR / GRPO / Bellman / GAE / RLOO rollout forest extraction
SELECT * FROM ROLLOUT_FOREST(method='grpo', group_by='prompt_root', min_group_size=4)
WHERE project_id = 'rl-prod';

-- 2. O(common_prefix) Merkle trajectory branching diff & failure-cluster analysis
DIFF TRAJECTORY 'trace-pass-01' AND 'trace-fail-09';
DIFF TRAJECTORY FAILURE_CLUSTER WHERE project_id = 'coding-prod' LIMIT 50;
SELECT MERKLE_LCA('trace-a', 'trace-b'), DIVERGENCE_POINT('trace-a', 'trace-b'), MERKLE_PREFIX_SHARE('trace-a', 'trace-b');

-- 3. KV-Cache reuse economics & agent loop pathology detection
ANALYZE KV_CACHE WHERE project_id = 'chat-prod';
DETECT AGENT_LOOPS WHERE project_id = 'coding-prod';
```

---

## Secondary Indexes, RBAC, Policies & Triggers

TrajectDB also supports PostgreSQL-style secondary index, role, row-level security, and streaming trigger DDL:

```sql
-- Secondary Indexes (BTREE, HASH, BLOOM, FULLTEXT, VECTOR, INVERTED)
CREATE INDEX idx_env ON spans (environment) USING HASH;
SHOW INDEXES;
DROP INDEX idx_env;

-- RBAC Roles & Grants
CREATE ROLE acme_reader API_KEY 'tdb_acme_ro_secret';
CREATE ROLE acme_writer WRITE API_KEY 'tdb_acme_rw_secret';
CREATE ROLE platform_admin SUPERUSER API_KEY 'tdb_admin_secret';
GRANT SELECT ON spans TO acme_reader;
GRANT WRITE ON custom_evals TO acme_writer;
SET ROLE acme_reader;
RESET ROLE;
SHOW ROLES;
DROP ROLE acme_reader;

-- Row-Level Security (RLS) Policies
CREATE POLICY acme_spans_rls ON spans FOR acme_reader USING (project_id = 'acme_prod');
SHOW POLICIES;
DROP POLICY acme_spans_rls;

-- Real-Time Streaming Triggers (LISTEN / NOTIFY / SSE)
CREATE TRIGGER err_alert ON spans WHEN status = 'ERROR' NOTIFY error_alerts;
SHOW TRIGGERS;
DROP TRIGGER err_alert;
```

---

## Schema Introspection (`SHOW` & `DESCRIBE`)

| Statement | Output |
| :--- | :--- |
| `SHOW DATABASES [LIKE '<pat>'];` | Lists all logical databases (`default`, `system`, and user-created databases). |
| `SHOW TABLES [FROM \| IN <db>] [LIKE '<pat>'];` | Lists built-in tables, user-defined `.ctseg` custom tables, and materialized views visible to the active role. |
| `SHOW VIEWS;` | Lists materialized views (both incremental ClickHouse MVs and snapshot MVs). |
| `SHOW DICTIONARIES;` | Lists dictionaries with layout, source, row count, and lifetime. |
| `SHOW CREATE [TABLE] <name>;` | Returns runnable `CREATE TABLE ...` DDL reconstructing columns, types, defaults, codecs, comments, indexes, projections, engine, `ORDER BY`, `PARTITION BY`, `TTL`, and `SETTINGS`. |
| `SHOW CREATE [MATERIALIZED] VIEW <name>;` | Returns runnable `CREATE MATERIALIZED VIEW ...` DDL. |
| `SHOW CREATE DICTIONARY <name>;` | Returns runnable `CREATE DICTIONARY ...` DDL. |
| `DESCRIBE [TABLE] <name>;` (alias `DESC`) | Lists column name, ClickHouse type, nullability, default, codec, and comment — including online `BuiltinColumnExtension` columns on `spans` and `scores`. |
| `SHOW PROCESSES;` (alias `SHOW PROCESSLIST;`) | Lists currently executing queries (`query_id`, user, elapsed time, SQL). |
| `SHOW QUERIES [LIMIT N];` | Lists recent completed queries from the query log (default `LIMIT 25`, max `256`). |

```sql
SHOW DATABASES;
SHOW TABLES;
DESCRIBE spans;
SHOW CREATE TABLE customer_eval_runs;
```

---

## See Also

- [Data Types Reference](../reference/data-types.md)
- [Table Engines Reference](../reference/table-engines.md)
- [System Tables Reference](../reference/system-tables.md)
- [Schema Migrations Guide](../operations/schema-migrations.md)
- [DML Statements (INSERT, UPDATE, DELETE)](statements-dml.md)
