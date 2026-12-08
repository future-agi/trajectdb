# SQL & ATQL Reference

TrajectDB combines **ClickHouse-compatible analytical SQL**, **PostgreSQL SQL expressiveness**, **zero-rewrite online schema evolution**, and **Agent Trajectory Query Language (ATQL)** inside a single zero-dependency Rust engine.

This reference manual is organized into seven focused chapters. Use the table below to jump directly to the statements or functions you need.

---

## Reference Manual Chapters

| Chapter | What You'll Find |
| :--- | :--- |
| **[SELECT Queries & Clauses](../sql/statements-select.md)** | Full `SELECT` grammar, CTEs (`WITH`), `FINAL`, `SAMPLE`, `[LEFT\|INNER] ARRAY JOIN`, `JOIN`s, `PREWHERE`/`WHERE` (strict 3VL `NULL`s), `GROUP BY` / `WITH ROLLUP`, `HAVING`, `ORDER BY`, `LIMIT n BY`, `UNION`/`INTERSECT`/`EXCEPT`, `SETTINGS`, `FORMAT` (`JSON`, `JSONCompact`, `JSONEachRow`, `CSV`, `TabSeparated`, `Pretty`), parameterized queries (`?param_*`, `{name:Type}`), and `PREPARE`/`EXECUTE`. |
| **[DDL Statements](../sql/statements-ddl.md)** | `CREATE`/`DROP DATABASE`, `USE`, `CREATE`/`ALTER`/`RENAME`/`TRUNCATE`/`DROP TABLE` (engines, `CODEC`, `MATERIALIZED`/`ALIAS`/`COMMENT`, inline `INDEX`/`PROJECTION`/`CONSTRAINT`, online `spans`/`scores` extensions), `CREATE`/`REFRESH`/`DROP MATERIALIZED VIEW` (`TO`, `POPULATE`), `CREATE`/`RELOAD`/`DROP DICTIONARY`, RBAC/RLS/triggers, `SHOW`, and `DESCRIBE`. |
| **[DML & Ingestion](../sql/statements-dml.md)** | `INSERT INTO ... VALUES`, ClickHouse HTTP `INSERT ... FORMAT JSONEachRow`, Native TCP binary `INSERT` (`:9000`), HTTP `/api/v1/spans/batch` & OTLP `/v1/traces`, `ALTER TABLE ... UPDATE/DELETE`, PostgreSQL `UPDATE`/`DELETE`, LWW upserts & tombstones (`_version`, `is_deleted`), `Idempotency-Key`, `COPY TO`/`FROM`, transactions, and MV fan-out. |
| **[Maintenance & Diagnostics](../sql/statements-maintenance.md)** | `OPTIMIZE TABLE [FINAL]`, `VACUUM [TABLE]`, `CHECK TABLE`, `VERIFY INTEGRITY`, `SYSTEM FLUSH LOGS \| STOP MERGES \| START MERGES \| RELOAD DICTIONARIES \| COMPACT \| DROP MARK CACHE \| SYNC REPLICA`, `SHOW PROCESSES`, `KILL QUERY`, `BACKUP TO`, `RESTORE PITR`, `ARCHIVE TO TAPE` / `RESTORE FROM TAPE`, `APPLY RETENTION`, `STATS`, `ANALYZE TABLE`, and `EXPLAIN [ANALYZE]`. |
| **[Scalar Functions](../sql/functions-scalar.md)** | Exhaustive catalog of every validated scalar function: strings, linear-time NFA regex (`match`, `~`, `~*`), `JSONExtract*` & shredded attributes (`->`, `[]`, dot-paths), maps, math & `width_bucket`, date/time & `INTERVAL`, safe casts (`*OrZero`, `*OrNull`), conditionals (`if`, `multiIf`, `CASE`), `cityHash64`, arrays & higher-order lambdas (`arrayMap`, `arrayFilter`, ...), `dictGet*`, `SEARCH_TEXT`, and `cosineDistance`. |
| **[Aggregate & Window Functions](../sql/functions-aggregate.md)** | Core aggregates (`count`, `sum`, `avg`, `min`, `max`, `uniq`, `uniqExact`, `stddev`, `var`), quantiles (`P25`–`P99`, `quantile`, `quantilesTDigest`, `PERCENTILE_CONT`), `argMin`/`argMax`, `groupArray`/`groupUniqArray`, `topK`, `pass_at_k`/`pass_pow_k`, conditional `*If` & `FILTER (WHERE ...)`, incremental MV `*State`/`*Merge` combinators, and SQL window functions (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, running `SUM`/`AVG`/`COUNT`/`MIN`/`MAX`). |
| **[ATQL & AI Trajectory Queries](../sql/atql-and-ai-queries.md)** | Trace trees (`SHOW TREE`, `SHOW TIMELINE`, `SYNC MULTIMODAL`), Merkle-DAG prompt-cache debugging (`ANALYZE CACHE`), FST `SEARCH_TEXT` / BM25 `MATCHES` / HNSW `SIMILAR_TO` / `HYBRID SEARCH` / `TRAJECTORY`, 4-level rollups (`spans` ↔ `traces` ↔ `conversations` ↔ `users` ↔ `scores`), `DIFF EXPERIMENTS`, `CLUSTER`, `MINE DPO`/`GRPO`, `RECALL MEMORY ... AS OF`, `ANALYZE VOICE`, and `EXPORT LEROBOT`. |

---

## Query Interfaces

Execute any SQL or ATQL statement through any of TrajectDB's wire protocols:

| Interface | Endpoint / Port | Highlights | Documentation |
| :--- | :--- | :--- | :--- |
| **ClickHouse Native TCP** | `:9000` (`--clickhouse-tcp-port`) | `clickhouse-driver`, `clickhouse-client`, CityHash128 + LZ4 (`0x82`), TLS 1.3, live re-auth, binary columnar `INSERT`, `JSON`/`Dynamic` wire types | [ClickHouse Native TCP](../interfaces/clickhouse-native-tcp.md) |
| **ClickHouse HTTP SQL** | `:4318/` (`GET` / `POST`) | `JSON`, `JSONCompact` (typed 0-row `meta`), `JSONEachRow`, `CSV`, `TabSeparated`, `Pretty`, safe `?param_*` binding, streaming `INSERT ... FORMAT JSONEachRow` | [HTTP REST API](../interfaces/http-rest-api.md) |
| **Native JSON REST API** | `:4318/api/v1/query` | `{"query": "..."}` with RBAC/RLS and Arrow/Parquet export endpoints | [HTTP REST API](../interfaces/http-rest-api.md) |
| **PostgreSQL Wire v3.0** | `:5432` (`--pg-bind`) | `psql`, Grafana, Superset, DataGrip, DBeaver, Tableau (`SCRAM-SHA-256`, TLS 1.3, RBAC-filtered `pg_catalog` & `information_schema`) | [PGwire & Flight SQL](../interfaces/pgwire-and-flight-sql.md) |
| **Apache Arrow Flight SQL** | `:4317` (gRPC) | `CommandStatementQuery`, catalog metadata RPCs, HMAC-SHA256 `TFS1` tickets, zero-copy Arrow IPC streaming | [PGwire & Flight SQL](../interfaces/pgwire-and-flight-sql.md) |
| **CLI & Interactive Shell** | `trajectdb query` / `trajectdb shell` | Direct embedded or remote SQL execution and administration | [CLI Reference](../interfaces/cli-reference.md) |

---

## Quick Cheat Sheet

```sql
-- 1. Analytical aggregation with time bucketing & conditional counts
SELECT
    toStartOfInterval(start_ns, INTERVAL 15 MINUTE) AS bucket,
    model,
    COUNT(*) AS calls,
    countIf(status = 'ERROR') AS errors,
    ROUND(P95(duration_ms), 1) AS p95_ms,
    ROUND(SUM(cost_usd), 4) AS spend_usd
FROM spans
WHERE project_id = 'acme_prod'
  AND start_ns >= now() - INTERVAL 6 HOUR
GROUP BY bucket, model
ORDER BY bucket DESC, spend_usd DESC
LIMIT 50;

-- 2. Full-text search + shredded attribute filtering
SELECT trace_id, span_id, model, attributes->'tenant.region' AS region, duration_ms
FROM spans
WHERE project_id = 'acme_prod'
  AND SEARCH_TEXT('timeout')
  AND attributes->'env' = 'production'
ORDER BY start_ns DESC
LIMIT 20;

-- 3. Zero-rewrite online schema evolution (custom tables + built-in spans/scores)
ALTER TABLE spans ADD COLUMN IF NOT EXISTS prompt_version LowCardinality(String) DEFAULT 'v1';

-- 4. Maintenance, verification & backup (admin role)
CHECK TABLE spans;
-- Routine compaction. `OPTIMIZE TABLE spans FINAL` is the operator full LWW reconcile: while
-- read-time LWW dedup is on it blocks the node for the whole pass, so it is issued directly on
-- one node at a time, never through the Coordinator (which refuses it).
OPTIMIZE TABLE spans;
BACKUP TO '/mnt/backups/trajectdb_snap';
```

---

## Related Reference Guides

- [Data Types Reference](../reference/data-types.md)
- [Built-in Tables Reference](../reference/built-in-tables.md)
- [Table Engines Reference](../reference/table-engines.md)
- [System Tables Reference](../reference/system-tables.md)
- [PostgreSQL & ClickHouse Feature Parity](../POSTGRES_CLICKHOUSE_PARITY.md)
- [Schema Migrations Guide](../operations/schema-migrations.md)
