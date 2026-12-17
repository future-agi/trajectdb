# ATQL & SQL Query Reference

TrajectDB supports ANSI / Postgres / ClickHouse-style analytical SQL combined with first-class **Agent Trajectory Query Language (ATQL)** commands for multi-step agents, 4-level analytics, 2,000+ shredded attributes, RL preference mining, bi-temporal cognitive memory, multimodal computer-use timelines, robotics, cold/tape tiering, and database operations.

Start with the [SQL reference](guides/sql-reference.md) to choose a query interface. Runnable examples are in the [topic guides](#topic-guides).

---

## 1. Native Tables & Materialized Views

| Table | Description |
| :--- | :--- |
| `spans` | Individual LLM/Tool/MCP/Agent/Retriever/Guardrail spans (vectorized columnar fast-path + 2,048+ shredded attribute subcolumns) |
| `traces` | Trace-level rollups (`span_count`, `max_depth`, `duration_ms`, `critical_path_ms`, `cost_usd`, `error_count`, `anomalies`) joined with Eval LSM `scores.<name>` |
| `conversations` | Conversation/session multi-turn rollups (`trace_count`, `span_count`, `duration_ms`, `cost_usd`, `avg_score`, merged `attributes`) |
| `users` | User-level rollups (`conversation_count`, `trace_count`, `span_count`, `total_cost_usd`, `pass_rate`, `avg_score`, merged `attributes`) |
| `scores` | Mutable evaluation scores & human annotations in the Eval LSM overlay |
| `datasets` / `dataset('<name>' [, ver])` | Versioned copy-on-write evaluation dataset snapshots & items |
| `experiments` / `experiment('<id>')` | Registered evaluation experiments and filtered trace views |
| `checkpoints` | Persisted forkable replay checkpoints & tool cassettes |
| `prompt_cache_stats` | Live Merkle-DAG prefix reuse & cache-bust statistics per trace |
| `memories` | Bi-temporal 4-tier cognitive agent memories (`valid_from_ns`, `active`, `tier`, `confidence`) |
| `generations` | Recursive self-improvement policy generations (`gen_0 -> gen_N`) |
| `rl_signals` | Step/outcome RL signals (`prm_reward`, `outcome_reward`, `kl_divergence`, `verifier`) |
| `sensor_frames` | Embodied robotics kinematics, SE(3) pose, VLA latency, safety interlocks & rewards |
| `plans` | Hierarchical agent plan graphs & world-model prediction error |
| `media_assets` | BLAKE3-deduplicated screenshots, audio clips, video recordings, DOM snapshots & transcripts |
| `computer_actions` | Computer-use GUI clicks, typing, drags, scrolls & navigations linked to before/after media |
| `storage_tiers` | Hot / Warm / Cold / ArchiveTape segment placement & retention metadata |
| `query_log` (`system.query_log`) | Recent executed queries, wall-clock latency, segments pruned, and cache hits |
| `<materialized_view_name>` | Any user-created materialized view persisted via `CREATE MATERIALIZED VIEW` |

Column lists for every built-in table are in [built-in tables](reference/built-in-tables.md) and [system tables](reference/system-tables.md).

---

## 2. Analytical SQL, Functions & Predicates

- **Clauses:** `SELECT [DISTINCT]`, `FROM`, `WHERE`, `GROUP BY`, `HAVING`, `ORDER BY ... [ASC|DESC]` (supports unprojected columns), `LIMIT N`, `OFFSET M`.
- **Operators:** `=`, `!=`/`<>`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`, `IN (...)`, `IS [NOT] NULL` (strict SQL 3-valued NULL semantics), `[NOT] BETWEEN a AND b`, `LIKE`, `ILIKE`, `CASE WHEN ... THEN ... [ELSE ...] END`, `attributes->'key'`.
- **Scalar Functions:** `LOWER`, `UPPER`, `LENGTH`, `SUBSTR`, `ROUND`, `ABS`, `COALESCE`, `DATE_TRUNC('second'|'minute'|'hour'|'day', ts_ns)`, `TIME_BUCKET(ms, ts_ns)`.
- **Aggregates:** `COUNT(*)`, `COUNT(col)`, `COUNT(DISTINCT col)`, `UNIQ(col)`, `SUM`, `AVG`, `MIN`, `MAX`, `P50`, `P95`, `P99`, `STDDEV`, `VAR`, `PASS_AT_K(col, k)`, `PASS_POW_K(col, k)`.
- **Agent-Native Predicates:**
  - `MATCHES '429 rate limit -cached error.code=429'` (BM25 full-text + JSON-path)
  - `SIMILAR_TO 'postgres auth timeout' TOP 10` (nearest eligible spans or traces after row policies and independent `AND` filters; see [candidate selection and sketch limits](sql/atql-and-ai-queries.md#similar-to))
  - `TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=3}'` (supports `->`, `>>`, `{>=k}`, `{==k}`)

The full list of accepted function names is the [generated function index](sql/function-index.md).

---

## 3. First-Class ATQL & Operational Commands

Syntax summary. Angle brackets mark values to substitute and square brackets mark optional clauses. `STATS | FLUSH | COMPACT` lists three separate statements.

<!-- illustrative -->
```text
-- Execution Inspection & Prompt-Cache Diagnostics
SHOW TREE '<trace_id>';
SHOW TIMELINE '<trace_id>';                  -- Unified multimodal spans + clicks + screenshots + audio + robotics
ANALYZE CACHE '<trace_id>';
DIFF EXPERIMENTS '<exp_a>' VS '<exp_b>' METRIC 'correctness';
DIFF TRAJECTORIES '<trace_a>' VS '<trace_b>';
CLUSTER FAILURES K 4 [EXPERIMENT '<exp_id>'];
HYBRID SEARCH 'rate limit 429' LIMIT 10;
PROMOTE TO DATASET 'golden_v1' FROM TRACES WHERE error_count > 0;
REPLAY '<trace_id>' FROM STEP 4;

-- Recursive Self-Improvement RL
SHOW LINEAGE;
MINE DPO PAIRS [MIN_MARGIN 0.3];
MINE GRPO GROUPS [MIN_STD 0.05];

-- Bi-Temporal Cognitive Memory & Embodied Robotics
RECALL MEMORY '<query>' [USER '<uid>'] [AS OF <unix_ns>] [LIMIT N];
EXPORT LEROBOT '<episode_id>';

-- Materialized Views & Introspection (Postgres / ClickHouse Parity)
CREATE MATERIALIZED VIEW mv_model_spend AS SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS spend FROM spans GROUP BY model;
REFRESH MATERIALIZED VIEW mv_model_spend;
DROP MATERIALIZED VIEW mv_model_spend;
SHOW TABLES;
SHOW VIEWS;
SHOW QUERIES [LIMIT 25];
DESCRIBE spans;
EXPLAIN <query>;
EXPLAIN ANALYZE <query>;

-- Cold / Tape Storage Tiering, Retention, Backup, GDPR & Integrity
SHOW TIERS;
ARCHIVE TO TAPE '/path/archive.ttape' [BEFORE <unix_ns>] [OFFLOAD];
RESTORE FROM TAPE '/path/archive.ttape';
APPLY RETENTION;
BACKUP TO '/path/backup_dir';
DELETE USER '<user_id>';
PURGE TRACE '<trace_id>';
VACUUM;
VERIFY INTEGRITY;
STATS | FLUSH | COMPACT;
```

`ARCHIVE TO TAPE`, `RESTORE FROM TAPE` and `BACKUP TO` accept only paths inside `--copy-allowed-dir`, or inside `backups/` under the data directory when that flag is unset. See [backups, tape archives and PITR](operations/backup-restore-pitr.md).

---

## Topic guides

| Task | Reference |
| --- | --- |
| Inspect a trace tree, compare trajectories or analyze agents, voice and robotics | [ATQL examples](sql/atql-and-ai-queries.md) |
| Find columns, extensions and system views | [Built-in tables](reference/built-in-tables.md) and [system tables](reference/system-tables.md) |
| Filter, join, group or order results | [SELECT clauses](sql/statements-select.md) |
| Find a function or check a window frame | [Generated function index](sql/function-index.md), [scalar functions](sql/functions-scalar.md) and [aggregate functions](sql/functions-aggregate.md) |
| Create or change a table, view or policy | [DDL](sql/statements-ddl.md) and [table engines](reference/table-engines.md) |
| Load data or modify rows | [DML](sql/statements-dml.md) and [data types](reference/data-types.md) |
| Compact, diagnose or back up a node | [Maintenance](sql/statements-maintenance.md) |
| Port a query | [SQL differences](reference/sql-differences.md) and [ignored or unsupported SQL](reference/unsupported-sql.md) |
