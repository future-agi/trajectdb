# TrajectDB — PostgreSQL & ClickHouse Feature Parity Map

This document maps **every major capability category offered by PostgreSQL and ClickHouse** against **TrajectDB**, including where TrajectDB matches them natively, where TrajectDB goes *beyond* both for AI agents/multimodal/RL/robotics, and an honest accounting of multi-decade general-purpose RDBMS extensions that are intentionally out of scope.

Treat this map as a migration guide. Validate application queries on the intended protocol and topology. Availability depends on build features, server flags and deployment mode. The [function index](sql/function-index.md) is generated from the SQL validators.

Legend:
- **Implemented & Tested** — Built natively in TrajectDB's own Rust code and verified by automated tests. Rows that need the default `full` build can also rely on its native dependencies: C `libzstd` through `zstd-sys`, and `rustls` with `ring`, which includes C and assembly.
- **Partial / Scoped** — Implemented for primary use cases with documented scope boundaries.
- **Intentionally Out of Scope** — Multi-decade RDBMS ecosystem extensions outside an AI telemetry/analytics engine's mission.

---

## 1. SQL Query Language & Relational Expressiveness (PostgreSQL + ClickHouse)

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| `SELECT`, `WHERE`, `GROUP BY`, `HAVING`, `ORDER BY` (incl. unprojected), `LIMIT`, `OFFSET` | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| `SELECT DISTINCT` & `COUNT(DISTINCT col)` / `UNIQ(col)` | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| Strict SQL 3-valued `NULL` logic (`IS [NOT] NULL`, `COALESCE`, `NULLIF`) | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| Arithmetic (`+`, `-`, `*`, `/`, `%`, unary `-`), string concat (`\|\|`), `CAST(expr AS Type)`, 2-arg `CAST(expr, 'Type')`, postfix `expr::Type` | Yes | Yes | **Implemented & Tested** | `src/query/{lexer,parser,executor}.rs` |
| `CASE WHEN ... THEN ... ELSE ... END`, `IF(cond, a, b)`, `BETWEEN`, `[GLOBAL] [NOT] IN` (incl. multi-col tuples), lexicographical tuple keyset comparisons `(a, b) < (c, d)`, `LIKE`, `ILIKE` | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| **CTEs (`WITH cte AS (SELECT ...)`)** (incl. nested CTEs/set ops in derived subqueries, `IN`, `EXISTS`) | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| **JOINs (`INNER`, `LEFT`, `RIGHT`, `FULL`, `CROSS` + ClickHouse `GLOBAL`/`ANY`/`ALL`/`SEMI`/`ANTI`/`ASOF` modifiers) with $O(N+M)$ Hash Join** | Yes | Yes | **Implemented & Tested** | `execute_join` in `src/query/executor.rs` |
| **Subqueries** (`FROM (SELECT ...)`, `WHERE x IN (SELECT ...)`, `EXISTS (SELECT ...)`, inline `*State` -> outer `*Merge`) | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| **Window Functions** (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, `argMin`/`argMax OVER (...)`, running `SUM/AVG/COUNT/MIN/MAX OVER (PARTITION BY ... ORDER BY ...)`) | Yes | Yes | **Implemented & Tested** | `compute_window_columns` in `src/query/executor.rs` |
| **Set Operations** (`UNION`, `UNION DISTINCT`, `UNION ALL`, `INTERSECT`, `EXCEPT`) | Yes | Yes | **Implemented & Tested** | `Statement::SetOp` in `src/query/executor.rs` |
| **ClickHouse Analytical Combinators, Lambdas & Rollups** (`SELECT * EXCEPT (...)`, `any`/`anyLast`/`*If`, `minIf`/`maxIf`/`minOrNull`/`maxOrNull`, `argMin`/`argMax`, `groupArray[If]`/`groupUniqArray[If]`, `string_agg`, `countIf`/`sumIf`/`avgIf`/`uniq[Exact]If`, `topK`, `quantile[s][Exact\|TDigest][If]`, `median`, `stddev[Pop\|Samp]`, `var[Pop\|Samp]`, `WITH ROLLUP`, `SAMPLE`, `[LEFT] ARRAY JOIN`, post-aggregate `arrayJoin(groupArray(...))`, `arrayMap`/`arrayFilter`/`arraySplit`/`arrayFold`/`arrayZip`/`tupleElement`/`tupleConcat`/postfix `.1` & `[expr]`, `cityHash64`/`sipHash64`, `dictGetOrNull`, `toStartOfInterval`, `*State`/`*Merge`/`*IfMerge`/`*MergeIf`) | Partial | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| Time-Series Bucketing (`DATE_TRUNC`, `TIME_BUCKET`, `NOW()`, `fromUnixTimestamp64*`, `formatDateTime`, `addDays`/`subtractDays`, `toStartOfTenMinutes`/`Month`/`toMonday`/`toYYYYMMDD`) & String/Regex/Math Functions (`trimBoth`/`Left`/`Right`, `replaceOne`/`All`, `extract`/`extractAll`/`countMatches`, `multiSearchAny*`, `intDiv[OrZero]`, `isNaN`/`isFinite`/`ifNotFinite`, `toNullable`/`assumeNotNull`, `currentDatabase`, `hostName`) | Yes | Yes | **Implemented & Tested** | `src/query/executor.rs` |
| Semi-structured JSON Extraction (`attributes->'path'`, `col.path.sub.:Type`, `JSONExtract*`, `simpleJSONExtract*`, `JSONLength`/`JSONType`, `toJSONString`) | Yes (`JSONB`) | Yes (`JSON` subcolumns) | **Implemented & Tested** | Shredded into up to 2,048 typed sparse subcolumns (`attr_store.rs`, `executor.rs`) |
| `EXPLAIN`, `EXPLAIN ANALYZE` & `EXPLAIN ESTIMATE` | Yes | Yes | **Implemented & Tested** | `src/query/{planner,executor}.rs` |
| Prepared Statements (`PREPARE`, `EXECUTE`, `DEALLOCATE`) | Yes | Partial | **Implemented & Tested** | `src/security/mod.rs`, `src/engine.rs` |
| Recursive CTEs (`WITH RECURSIVE`), Lateral Joins, Correlated Subqueries | Yes | Partial | **Partial / Scoped** | Non-recursive CTEs implemented. Correlated scalar, `[NOT] IN` and `[NOT] EXISTS` subqueries work in `SELECT`; correlation in `UPDATE`/`DELETE` predicates or assignments is rejected. Multi-Raft replicas and migration statements run `UPDATE`/`DELETE` without the checks for an outer-row reference through a JSON path (`t.col->'k'`), `attributes.<key>`, `alias.TRAJECTORY` or an `ARRAY JOIN` / `LIMIT BY` expression. The shard leader runs those checks before it proposes a write, and a migration runs them before each statement. They are still skipped for an entry an older leader already committed. Such an entry is not rejected, and its subquery is computed once, without the outer row. In a migration, migration rollback or multi-statement request replicated through Multi-Raft, the shard leader refuses an `UPDATE` or `DELETE` with a subquery that follows a statement that may change a schema (anything other than `INSERT`, `UPDATE`, `DELETE`, `ALTER TABLE ... UPDATE/DELETE` or a transaction statement); send it as a separate request or migration. `WITH RECURSIVE` needs client iteration. |

### Compatibility notes

| Feature | Support and limits |
| --- | --- |
| `SELECT`, CTEs, joins, grouping, windows, set operations | Use [SELECT](sql/statements-select.md) for grammar, ordering and `NULL` behavior. Recursive CTEs and arbitrary grouping sets need rewrites. |
| Names and quoting | Use backticks. Double-quoted expressions are string literals. Missing fields can return `NULL`. Backslash behavior depends on the dialect. |
| LIKE and ILIKE | `[NOT] LIKE` and `[NOT] ILIKE` accept an optional `ESCAPE 'c'`, on single nodes, cluster coordinators and PGwire catalog filters. The edge engine supports only `LIKE`, which ignores ASCII letter case. PostgreSQL wire treats a backslash literally by default, so name the escape explicitly for PostgreSQL patterns that rely on `\`. The ClickHouse dialect defaults to backslash escaping. See [pattern operators](sql/functions-scalar.md#pattern-operators-like-ilike). |
| Casts and arithmetic | `CAST` and `::` accept DDL type aliases. Int64 addition, subtraction, multiplication and negation wrap, with these exceptions. On custom tables, `SUM` and `AVG` over an Int64 expression wrap each `+`, `-` and `*` at Int64 as above. `SUM` then adds the per-row results in 128-bit integers, so the sum itself does not wrap: a sum outside the Int64 range is returned as Float64, where ClickHouse wraps it. Outside the vectorized join path described below, `SUM` of Int64 values is exact and is returned as Float64 only when the total leaves the Int64 range. `AVG` divides that exact sum by the row count. A Float64 literal such as `2.0` makes the expression Float64, as on the row path, so `sum(x * 2.0)` does not wrap. An integer constant beyond +/-2^53 in such an expression is evaluated by the row path, with the same result. A statement applied from a replicated log keeps the earlier rule (no wrap at Int64 inside the expression, and `AVG` summed in Float64), so entries committed by an earlier release apply the same way on every replica. On a single custom table, `MIN` and `MAX` over an integer expression return the exact integer value; a statement applied from a replicated log keeps the earlier Float64 rule. Aggregates over a join of custom tables can run on a vectorized join path that evaluates `+`, `-`, `*`, `SUM`, `AVG`, and `MIN` and `MAX` over an expression, in Float64 (`MIN` and `MAX` of a bare integer column stay exact): there, Int64 arithmetic does not wrap and values beyond 2^53 are rounded. On a cluster coordinator, `%` in `HAVING`, in a projection over merged aggregates and in a `SELECT` over a derived table (`FROM (SELECT ...)`) returns a float. Integer division with `/` produces a float. |
| Aggregates | `COUNT(DISTINCT x)` is exact in ordinary queries. `uniq` and persisted incremental states have [different accuracy limits](sql/functions-aggregate.md). |
| Date, JSON, array and hash functions | See [SQL differences](reference/sql-differences.md) for calendar arithmetic, timestamp units and compatibility names. |
| `SETTINGS` and `FORMAT` | SELECT settings are ignored. ClickHouse HTTP rejects an unknown output format. |

### Unsupported SQL and workarounds

If the scalar registry lacks `toYear`, `toMonth` or `date_part`, use `EXTRACT`. Replace `GROUPING SETS` with separate groups and `UNION ALL`, `DISTINCT ON` with an outer filter on `ROW_NUMBER()`, `WITH RECURSIVE` with client iteration and `numbers()` with a sequence table. For `INSERT ... SELECT`, use [JSONEachRow backfill](sql/statements-dml.md). See the [full porting checklist](reference/unsupported-sql.md) for partition operations, ignored clauses and more function substitutions.

---

## 2. Storage Engine, Compression, Performance & Analytics (ClickHouse + PostgreSQL)

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Crash-safe Write-Ahead Log (WAL) with CRC32C & torn-tail repair | Yes | ZooKeeper/WAL | **Implemented & Tested** | `src/storage/wal.rs` |
| Immutable Sorted Columnar Segments (Delta+BitPack, Gorilla XOR, Dict, LZ4) | No (row-store) | Yes (MergeTree) | **Implemented & Tested** | `src/storage/columnar_seg.rs` |
| Vectorized Zero-Allocation Columnar Fast-Path Aggregation | No | Yes | **Implemented & Tested** | `try_vectorized_span_aggregation` |
| **Multi-Core Parallel Segment Scanning (`std::thread::scope`)** | Parallel Workers | Yes | **Implemented & Tested** | `decode_segment_fast_rows` parallel fan-out |
| Automatic Write-Invalidated Query Result Cache | External | Yes | **Implemented & Tested** | `DbInner.query_cache` |
| Dynamic Ultra-Wide Column Shredding (1,000–10,000+ JSON attrs: up to 2,048 typed subcolumns per segment, the rest in an overflow tail) | TOAST JSONB | Variant/JSON | **Implemented & Tested** | `src/storage/attr_store.rs` |
| Mutable LSM Overlay for Late-Arriving Updates & Tombstones | MVCC Heap | ReplacingMergeTree | **Implemented & Tested** | `src/storage/eval_lsm.rs` |
| Incremental `AggregatingMergeTree` Materialized Views (`CREATE MATERIALIZED VIEW ... TO ... [POPULATE]`, delta `.wal` with periodic checkpoints, `*Merge`, LWW retraction) | Yes | Yes | **Implemented & Tested** | `src/storage/materialized_views.rs`, `src/engine.rs` |
| ClickHouse In-Memory Dictionaries (`CREATE DICTIONARY`, `dictGet*`, `dictHas`, `RELOAD`, `LIFETIME`, tenant RLS, admin-only allowlisted `FILE`) | No | Yes | **Implemented & Tested** | `src/storage/dictionaries.rs`, `src/query/executor.rs` |
| Generic `MergeTree` / `ReplacingMergeTree` / `ReplicatedReplacingMergeTree` User-Defined Tables (`AggregateFunction`, `.snap` v2, Cluster DDL & Multi-Raft) | Yes | Yes | **Implemented & Tested** | `src/storage/custom_tables.rs`, `src/cluster/coordinator.rs` |
| Full-Text BM25 Search & SQ8 HNSW Vector Search + Hybrid RRF (text-only hybrid uses lexical BM25 + a hash-sketch vector, no language model) | Extensions (`pgvector`) | Experimental | **Implemented & Tested** | `src/storage/{fulltext,vector}.rs`; see the [search limits](guides/vector-and-hybrid-search.md#limits) |
| Min-Max Zonemaps, Bloom Filters & Table Statistics (`ANALYZE TABLE` -> `pg_stats`) | BRIN | Skipping Indexes | **Implemented & Tested** | `columnar_seg.rs`, `relations.rs` |
| User Secondary Indexes (`CREATE INDEX ... USING HASH/BTREE`) | B-Tree/GIN/BRIN | Skipping Indexes | **Metadata only** | `CREATE INDEX` records [catalog metadata](sql/statements-ddl.md) for `SHOW INDEXES` and `DROP INDEX`. It builds no index and does not change the query plan (`src/engine.rs`). |
| Deep End-to-End Bit-Rot Scrubber (CRC32C + full BLAKE3 re-hash) | Page checksums | Part checksums | **Implemented & Tested** | `src/storage/scrubber.rs` |

---

## 3. Relational DDL/DML & ACID Transactions (PostgreSQL)

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Custom Tables (`CREATE TABLE`, `ALTER TABLE ADD COLUMN`, `DROP TABLE`, `PRIMARY KEY`, `NOT NULL`) | Yes | Yes | **Implemented & Tested** | `src/storage/relations.rs` for plain relational DDL. An engine clause, ClickHouse column features or `IF NOT EXISTS` select `src/storage/custom_tables.rs` ([two table kinds](sql/statements-ddl.md#two-table-kinds)). |
| DML (`INSERT INTO`, `UPDATE ... SET ... WHERE`, `DELETE FROM ... WHERE`) | Yes | Mutations | **Partial / Scoped** | `src/query/executor.rs`, `src/engine.rs`. SQL inserts use `VALUES`. Custom tables also support JSONEachRow ingestion. |
| Explicit Transactions (`BEGIN`, `SAVEPOINT`, `ROLLBACK TO`, `ROLLBACK`, `COMMIT`) | Yes (MVCC) | Experimental | **Partial / Scoped** (relational sessions only) | Copy-on-write snapshot buffer + atomic WAL commit (`relations.rs`), plus staged SQL `INSERT INTO` for built-in `spans`/`scores` tables and their aliases (committed on `COMMIT`, discarded on `ROLLBACK` / `ROLLBACK TO SAVEPOINT`, gated at apply level 2 on Multi-Raft); other non-transactional writes and side-effecting statements (custom `.ctseg` tables including `CREATE TABLE traces`, `DELETE`/`UPDATE`/`ALTER` on `spans`, dictionaries, `PURGE TRACE`, `DELETE USER`, `REPLAY`, `PREPARE`, `COPY`, and ClickHouse Native TCP streaming `INSERT`) fail closed inside active transactions with `SQLSTATE 0A000` (PGwire `DEALLOCATE` succeeds as a session-level command and `EXECUTE` delegates to its inner statement); stateless HTTP and transaction-less Flight RPCs reject `BEGIN`/`COMMIT`/`ROLLBACK`/`SAVEPOINT` with `SQLSTATE 0A000` |
| Multi-session Serializable SSI / Foreign Key Cascades / Check Constraints | Yes | No | **Partial / Scoped** | Relational PK and NOT NULL checks. Named CHECK and UNIQUE constraints are discarded. Cross-table FK cascades out of scope. |

---

## 4. Storage Tiering, Cold Tape Archival, Backup, PITR & Compliance

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Hot / Warm / Cold Object-Store Tiering (S3 SigV4 / LocalFS) | External | Storage Policies | **Implemented & Tested** | `src/storage/{object_store,tiering}.rs` |
| **Sequential WORM Cold Tape Archive (`.ttape`)** with per-entry CRC32C + BLAKE3 verify & hot restore | `pg_basebackup`/tar | Frozen Parts | **Implemented & Tested** | `ARCHIVE TO TAPE ... OFFLOAD`, `RESTORE FROM TAPE` |
| Automated TTL & Lifecycle Retention Policies (`APPLY RETENTION`) | External (`pg_partman`) | Native `TTL` | **Partial / Scoped** | `RetentionPolicy` (`Hot -> Warm -> Cold -> Tape -> Expired`) applied by `APPLY RETENTION`. Custom-table delete TTLs run on explicit compaction. |
| Hot Consistent Snapshot Backup & BLAKE3-Verified Restore (`BACKUP TO`) | `pg_basebackup` | `BACKUP TABLE` | **Implemented & Tested** | `src/storage/backup.rs` |
| **Point-in-Time Recovery (PITR)** via Archived Main WAL to Exact LSN (`RESTORE PITR`) | Yes (`archive_mode`) | No | **Partial / Scoped** | `wal_archive/` + `TrajectDb::restore_pitr`. [Main WAL from LSN 1, or from the latest `pitr_base` after pruning, with available payloads](sql/statements-maintenance.md), excluding custom MergeTree tables. |
| GDPR Right-to-Be-Forgotten (`DELETE USER`, `PURGE TRACE`) + `VACUUM` + `COMPACT` | `DELETE` + `VACUUM` | Lightweight Delete | **Implemented & Tested** | Physical `.tseg` rewrite + LSM tombstone compaction ([delete semantics](sql/statements-dml.md#engine-specific-delete-semantics)). `DELETE USER` preserves mixed traces' trace-level scores and stops when linked scores may be present in stateless mode. Standalone uploads (`POST /api/v1/blobs`, ownerless raw images, unattributed edge-sync chunks) are not erased. With Merkle packs on an object store, `VACUUM` reports `merkle_reclaim` as `deferred_remote` and the erased payload bytes stay in the shared pack objects (see [maintenance](sql/statements-maintenance.md)). |
| Bulk Import / Export (`COPY ... TO/FROM` CSV / JSONL / TSV) | Yes (`COPY`) | `INTO OUTFILE` | **Partial / Scoped** | `src/security/mod.rs`. `COPY FROM` targets relational tables only. |

---

## 5. Distribution, Replication, Consensus & Cloud-Native Operations

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Consistent-Hash Sharding (128 vnodes/shard) + Live Scatter-Gather Coordinator | Citus extension | Distributed Engine | **Implemented & Tested** | `src/cluster/{sharding,coordinator}.rs` |
| Consensus & Leader Failover (3-node Multi-Raft with **Raft §9.6 Pre-Vote**, **§4.2.3 Leader Lease**, hardened CheckQuorum & immutable versioned streaming snapshots v2) | Patroni/etcd | ClickHouse Keeper | **Implemented & Tested** | `src/cluster/multi_raft.rs`, `src/cluster/raft.rs` |
| Automatic Replica Failover & Mergeable Distributed Quantiles (DDSketch) | Pooler/PgBouncer | ReplicatedMergeTree | **Implemented & Tested** | `coordinator.rs`, `ddsketch.rs` |
| **Live Async Primary → Follower WAL Shipping Replication** | Streaming Replication | ReplicatedMergeTree | **Implemented & Tested** | `GET /api/v1/replication/wal` + `replicate_from_leader()` |
| Health/Readiness Probes (`/healthz`, `/readyz`), Prometheus `/metrics`, `query_log`, `SHOW TABLES`, `DESCRIBE` | Extensions | Native | **Implemented & Tested** | `src/server/routes.rs`, `src/engine.rs` |
| Docker, Docker Compose & Kubernetes StatefulSet/HPA/PDB/ServiceMonitor | Operators | ClickHouse Operator | **Implemented & Tested** | `Dockerfile`, `docker-compose.yml`, `deploy/kubernetes/` |

---

## 6. Security, Real-Time Streaming & Wire Protocols

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| RBAC Roles (`CREATE/DROP ROLE`, `GRANT`, `SET ROLE`, API-key role binding) | Yes | Yes | **Implemented & Tested** | `src/security/mod.rs`, `src/engine.rs` |
| **Row-Level Security (RLS)** (`CREATE POLICY ... ON <table> FOR <role> USING ...`) | Yes | Row Policies | **Implemented & Tested** | Automatic row filtering on SQL + HTTP queries |
| Real-Time Streaming / CDC (`LISTEN`, `NOTIFY`, Declarative `CREATE TRIGGER`, single-batch SSE-formatted HTTP poll `/api/v1/stream`) | `LISTEN`/`NOTIFY` + Triggers | No | **Implemented & Tested** | `src/streaming/mod.rs`, `src/server/routes.rs` |
| **PostgreSQL Wire Protocol v3.0 TCP Server (`--pg-bind 127.0.0.1:5432`)** | Native | MySQL/PG compat | **Implemented & Tested** | `src/server/pgwire.rs` (Simple Query `'Q'` protocol) |
| **ClickHouse Native Binary TCP Protocol (`--clickhouse-tcp-port 9000`, TLS 1.3, CityHash128 + LZ4 `0x82`, `clickhouse_driver` & `clickhouse-client`, Coordinator TCP, live per-query re-auth, identifier validation, up-front write/owner RBAC, anti-spoof `__trajectdb_raw_*` blocking, 28+ type round-trips & DoS caps)** | No | Native | **Implemented & Tested** | `src/server/clickhouse_tcp.rs` ([protocol and types](interfaces/clickhouse-native-tcp.md)) |
| **ClickHouse-Compatible HTTP SQL Interface** (`GET/POST /?query=...`, `?param_*`, `JSON`/`JSONCompact` with true typed 0-row `meta`, `JSONEachRow`, `CSVWithNames`, `TabSeparated`, `/ping`) | No | Native | **Implemented & Tested** | `handle_clickhouse_http` in `src/server/routes.rs` ([supported output formats](sql/statements-select.md)) |
| **Arrow Flight SQL & OTLP/gRPC (`:4317`)** (unified fail-closed bearer auth, tenant write-scope & `__trajectdb_raw_*` anti-spoofing, `DoPut`/`DoAction` write-privilege & custom-table owner checks, bounded `500k` rows / `64 MiB` response caps) | Extensions | Experimental | **Implemented & Tested** | `src/server/grpc.rs` ([listener and RPC scope](interfaces/pgwire-and-flight-sql.md)) |
| Native TLS 1.3 / mTLS (`rustls`), SCRAM-SHA-256 Auth (PGwire), OIDC SSO (RS256-2048+/HS256), Cloud KMS | Yes | Yes | **Implemented & Tested** (default `full` build; per listener) | `src/crypto/tls.rs`, `src/security/enterprise.rs`, `src/server/pgwire.rs` |

---

## 7. Capabilities Unique to TrajectDB (Beyond Both PostgreSQL & ClickHouse)

| AI-Native Capability | Why Neither Postgres Nor ClickHouse Offers It Natively |
| :--- | :--- |
| **BLAKE3 Merkle-DAG Prompt Prefix Deduplication** | Eliminates quadratic $O(N^2)$ multi-turn LLM prompt bloat and pinpoints exact prompt-cache bust steps (`ANALYZE CACHE`). |
| **4-Level Native Agent Telemetry Hierarchy** | Query seamlessly across `spans`, `traces`, `conversations`, and `users` with merged attributes and zero-copy dataset promotion (`PROMOTE TO DATASET`). |
| **Native Multimodal Media & Computer-Use Timeline** | Content-addressed BLAKE3 screenshots, audio clips, video recordings, and GUI clicks/keystrokes linked with searchable transcripts (`SHOW TIMELINE`). |
| **First-Class Recursive Self-Improvement RL Engine** | Built-in `PolicyGeneration` lineage (`SHOW LINEAGE`), PRM/ORM/KL tracking, `MINE DPO PAIRS`, zero-variance-filtered `MINE GRPO GROUPS`, and clean SFT mining. |
| **Bi-Temporal Six-Tier Cognitive Agent Memory** | Non-destructive belief superseding with exact valid-time time-travel (`RECALL MEMORY ... AS OF <ns>`). |
| **Embodied Robotics & Planning Telemetry** | Native SE(3) pose, joint kinematics, VLA action chunks, safety interlocks, hierarchical plan prediction error, and `EXPORT LEROBOT`. |
| **Deterministic Replay & Statistical Eval Diffing** | Tool cassette replay plans (`REPLAY ... FROM STEP N`), LCS trajectory divergence (`DIFF TRAJECTORIES`), Welch's t-test + McNemar + 2,000-iter bootstrap CI (`DIFF EXPERIMENTS`), and k-means++ failure clustering (`CLUSTER FAILURES`). |

---

## 8. Intentional Scope Boundary — Built for AI Telemetry, Not General-Purpose OLTP

TrajectDB is deliberately **a specialized AI-data database** (agent trajectories, multimodal computer-use, robotics, evals, memory, and RL self-improvement), **not** a general-purpose OLTP RDBMS. Every Postgres/ClickHouse capability included above earns its keep directly for AI telemetry workloads (analytics across traces/users/evals, BI/notebook connectivity, tenant isolation, real-time monitoring, PITR, cold archival, and reliable replication).

We deliberately draw a hard line and **will not bloat the engine** with general-purpose RDBMS features that don't serve AI workloads:
- Procedural server-side languages (`PL/pgSQL`, `PL/Python`, `PL/V8`)
- Geospatial / GIS engines (`PostGIS` C libraries)
- Foreign Data Wrappers (`FDW`) to external legacy databases
- Multi-session Serializable Snapshot Isolation (SSI), cross-table foreign-key cascades, and `XA / 2PC` distributed transactions
- Legacy enterprise directory auth protocols (`Kerberos` / `LDAP` — TrajectDB uses modern OIDC/JWT SSO, API keys, SCRAM-SHA-256, and mTLS instead)

### Limits

Verify the cluster and protocol path independently. `SYSTEM SYNC REPLICA` does not wait for followers. `system.replicas` contains static values. Review [maintenance commands](sql/statements-maintenance.md) before using a PostgreSQL or ClickHouse runbook.

---

## 9. Deep-Dive Reference Chapters

- [Data Types Reference](reference/data-types.md) — All 28+ ClickHouse & ANSI SQL types, byte sizes, custom-table coercion, and ClickHouse TCP wire encodings
- [Table Engines & Storage](reference/table-engines.md) — `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, and `.ctseg` storage
- [System Tables Reference](reference/system-tables.md) — All `system.*` virtual introspection tables and compatibility stubs
- [SQL & ATQL Reference Manual](guides/sql-reference.md) — Complete 7-chapter SQL, DDL, DML, maintenance, scalar, aggregate, and ATQL documentation
- [PGwire, Arrow Flight SQL & OTLP](interfaces/pgwire-and-flight-sql.md) & [ClickHouse Native TCP](interfaces/clickhouse-native-tcp.md)
