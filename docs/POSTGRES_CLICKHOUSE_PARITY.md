# TrajectDB — PostgreSQL & ClickHouse Feature Parity Map

This document maps **every major capability category offered by PostgreSQL and ClickHouse** against **TrajectDB**, including where TrajectDB matches them natively, where TrajectDB goes *beyond* both for AI agents/multimodal/RL/robotics, and an honest accounting of multi-decade general-purpose RDBMS extensions that are intentionally out of scope.

Legend:
- **Implemented & Tested** — Built natively in zero-dependency pure Rust and verified by automated tests.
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
| Recursive CTEs (`WITH RECURSIVE`), Lateral Joins, Correlated Subqueries | Yes | Partial | **Partial / Scoped** | Non-recursive CTEs & uncorrelated `IN`/`EXISTS` subqueries implemented |

---

## 2. Storage Engine, Compression, Performance & Analytics (ClickHouse + PostgreSQL)

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Crash-safe Write-Ahead Log (WAL) with CRC32C & torn-tail repair | Yes | ZooKeeper/WAL | **Implemented & Tested** | `src/storage/wal.rs` |
| Immutable Sorted Columnar Segments (Delta+BitPack, Gorilla XOR, Dict, LZ4) | No (row-store) | Yes (MergeTree) | **Implemented & Tested** | `src/storage/columnar_seg.rs` |
| Vectorized Zero-Allocation Columnar Fast-Path Aggregation | No | Yes | **Implemented & Tested** | `try_vectorized_span_aggregation` (3.00 ms on 6,250 spans) |
| **Multi-Core Parallel Segment Scanning (`std::thread::scope`)** | Parallel Workers | Yes | **Implemented & Tested** | `decode_segment_fast_rows` parallel fan-out |
| Automatic Write-Invalidated Query Result Cache | External | Yes | **Implemented & Tested** | `DbInner.query_cache` (0.002 ms cached repeats) |
| Dynamic Ultra-Wide Column Shredding (1,000–10,000+ JSON attrs) | TOAST JSONB | Variant/JSON | **Implemented & Tested** | `src/storage/attr_store.rs` (0.94 ms over 200k attrs) |
| Mutable LSM Overlay for Late-Arriving Updates & Tombstones | MVCC Heap | ReplacingMergeTree | **Implemented & Tested** | `src/storage/eval_lsm.rs` |
| Incremental `AggregatingMergeTree` Materialized Views (`CREATE MATERIALIZED VIEW ... TO ... [POPULATE]`, `O(batch)` `.wal`, `*Merge`, LWW retraction) | Yes | Yes | **Implemented & Tested** | `src/storage/materialized_views.rs`, `src/engine.rs` |
| ClickHouse In-Memory Dictionaries (`CREATE DICTIONARY`, `dictGet*`, `dictHas`, `RELOAD`, `LIFETIME`, tenant RLS, admin-only allowlisted `FILE`) | No | Yes | **Implemented & Tested** | `src/storage/dictionaries.rs`, `src/query/executor.rs` |
| Generic `MergeTree` / `ReplacingMergeTree` / `ReplicatedReplacingMergeTree` User-Defined Tables (`AggregateFunction`, `.snap` v2, Cluster DDL & Multi-Raft) | Yes | Yes | **Implemented & Tested** | `src/storage/custom_tables.rs`, `src/cluster/coordinator.rs` |
| Full-Text BM25 Search & SQ8 HNSW Semantic Vector Search + Hybrid RRF | Extensions (`pgvector`) | Experimental | **Implemented & Tested** | `src/storage/{fulltext,vector}.rs` |
| Min-Max Zonemaps, Bloom Filters & User Secondary Indexes (`CREATE INDEX`, `ANALYZE TABLE` -> `pg_stats`) | B-Tree/GIN/BRIN | Skipping Indexes | **Implemented & Tested** | `columnar_seg.rs`, `relations.rs` |
| Deep End-to-End Bit-Rot Scrubber (CRC32C + full BLAKE3 re-hash) | Page checksums | Part checksums | **Implemented & Tested** | `src/storage/scrubber.rs` |

---

## 3. Relational DDL/DML & ACID Transactions (PostgreSQL)

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Custom Tables (`CREATE TABLE`, `ALTER TABLE ADD COLUMN`, `DROP TABLE`, `PRIMARY KEY`, `NOT NULL`) | Yes | Yes | **Implemented & Tested** | `src/storage/relations.rs` |
| DML (`INSERT INTO`, `UPDATE ... SET ... WHERE`, `DELETE FROM ... WHERE`) | Yes | Mutations | **Implemented & Tested** | `src/query/executor.rs`, `src/engine.rs` |
| Explicit Transactions (`BEGIN`, `SAVEPOINT`, `ROLLBACK TO`, `ROLLBACK`, `COMMIT`) | Yes (MVCC) | Experimental | **Implemented & Tested** | Copy-on-write snapshot buffer + atomic WAL commit (`relations.rs`) |
| Multi-session Serializable SSI / Foreign Key Cascades / Check Constraints | Yes | No | **Partial / Scoped** | Single active session tx with PK/NOT NULL checks; cross-table FK cascades out of scope |

---

## 4. Storage Tiering, Cold Tape Archival, Backup, PITR & Compliance

| Capability | PostgreSQL | ClickHouse | TrajectDB Status | Implementation |
| :--- | :---: | :---: | :--- | :--- |
| Hot / Warm / Cold Object-Store Tiering (S3 SigV4 / LocalFS) | External | Storage Policies | **Implemented & Tested** | `src/storage/{object_store,tiering}.rs` |
| **Sequential WORM Cold Tape Archive (`.ttape`)** with per-entry CRC32C + BLAKE3 verify & hot restore | `pg_basebackup`/tar | Frozen Parts | **Implemented & Tested** | `ARCHIVE TO TAPE ... OFFLOAD`, `RESTORE FROM TAPE` |
| Automated TTL & Lifecycle Retention Policies (`APPLY RETENTION`) | External (`pg_partman`) | Native `TTL` | **Implemented & Tested** | `RetentionPolicy` (`Hot -> Warm -> Cold -> Tape -> Expired`) |
| Hot Consistent Snapshot Backup & BLAKE3-Verified Restore (`BACKUP TO`) | `pg_basebackup` | `BACKUP TABLE` | **Implemented & Tested** | `src/storage/backup.rs` |
| **Point-in-Time Recovery (PITR)** via Archived WAL to Exact LSN (`RESTORE PITR`) | Yes (`archive_mode`) | No | **Implemented & Tested** | `wal_archive/` + `TrajectDb::restore_pitr` |
| GDPR Right-to-Be-Forgotten (`DELETE USER`, `PURGE TRACE`) + `VACUUM` + `COMPACT` | `DELETE` + `VACUUM` | Lightweight Delete | **Implemented & Tested** | Physical `.tseg` rewrite + LSM tombstone compaction |
| Bulk Import / Export (`COPY ... TO/FROM` CSV / JSONL / TSV) | Yes (`COPY`) | `INTO OUTFILE` | **Implemented & Tested** | `src/security/mod.rs` |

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
| Real-Time Streaming / CDC (`LISTEN`, `NOTIFY`, Declarative `CREATE TRIGGER`, Live HTTP SSE `/api/v1/stream`) | `LISTEN`/`NOTIFY` + Triggers | No | **Implemented & Tested** | `src/streaming/mod.rs`, `src/server/routes.rs` |
| **PostgreSQL Wire Protocol v3.0 TCP Server (`--pg-bind 127.0.0.1:5432`)** | Native | MySQL/PG compat | **Implemented & Tested** | `src/server/pgwire.rs` (Simple Query `'Q'` protocol) |
| **ClickHouse Native Binary TCP Protocol (`--clickhouse-tcp-port 9000`, TLS 1.3, CityHash128 + LZ4 `0x82`, `clickhouse_driver` & `clickhouse-client`, Coordinator TCP, live per-query re-auth, identifier validation, up-front write/owner RBAC, anti-spoof `__trajectdb_raw_*` blocking, 28+ type round-trips & DoS caps)** | No | Native | **Implemented & Tested** | `src/server/clickhouse_tcp.rs` |
| **ClickHouse-Compatible HTTP SQL Interface** (`GET/POST /?query=...`, `?param_*`, `JSON`/`JSONCompact` with true typed 0-row `meta`, `JSONEachRow`, `CSVWithNames`, `TabSeparated`, `/ping`) | No | Native | **Implemented & Tested** | `handle_clickhouse_http` in `src/server/routes.rs` |
| **Arrow Flight SQL & OTLP/gRPC (`:4317`)** (unified fail-closed bearer auth, tenant write-scope & `__trajectdb_raw_*` anti-spoofing, `DoPut`/`DoAction` write-privilege & custom-table owner checks, bounded `500k` rows / `64 MiB` response caps) | Extensions | Experimental | **Implemented & Tested** | `src/server/grpc.rs` |
| Native TLS 1.3 / mTLS (`rustls`), SCRAM-SHA-256 Auth (PGwire), OIDC SSO (RS256-2048+/HS256), Cloud KMS | Yes | Yes | **Implemented & Tested** | `src/crypto/tls.rs`, `src/security/enterprise.rs`, `src/server/pgwire.rs` |

---

## 7. Capabilities Unique to TrajectDB (Beyond Both PostgreSQL & ClickHouse)

| AI-Native Capability | Why Neither Postgres Nor ClickHouse Offers It Natively |
| :--- | :--- |
| **BLAKE3 Merkle-DAG Prompt Prefix Deduplication** | Eliminates quadratic $O(N^2)$ multi-turn LLM prompt bloat (**5.3x–17.3x**) and pinpoints exact prompt-cache bust steps (`ANALYZE CACHE`). |
| **4-Level Native Agent Telemetry Hierarchy** | Query seamlessly across `spans`, `traces`, `conversations`, and `users` with merged attributes and zero-copy dataset promotion (`PROMOTE TO DATASET`). |
| **Native Multimodal Media & Computer-Use Timeline** | Content-addressed BLAKE3 screenshots, audio clips, video recordings, and GUI clicks/keystrokes linked with searchable transcripts (`SHOW TIMELINE`). |
| **First-Class Recursive Self-Improvement RL Engine** | Built-in `PolicyGeneration` lineage (`SHOW LINEAGE`), PRM/ORM/KL tracking, `MINE DPO PAIRS`, zero-variance-filtered `MINE GRPO GROUPS`, and clean SFT mining. |
| **Bi-Temporal 4-Tier Cognitive Agent Memory** | Non-destructive belief superseding with exact valid-time time-travel (`RECALL MEMORY ... AS OF <ns>`). |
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
- Legacy enterprise directory auth protocols (`Kerberos` / `LDAP` — TrajectDB uses modern zero-dependency OIDC/JWT SSO, API keys, SCRAM-SHA-256, and mTLS instead)

---

## 9. Deep-Dive Reference Chapters

- [Data Types Reference](reference/data-types.md) — All 28+ ClickHouse & ANSI SQL types, byte sizes, and ClickHouse TCP wire encodings
- [Table Engines & Storage](reference/table-engines.md) — `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, and `.ctseg` storage
- [System Tables Reference](reference/system-tables.md) — All 11 `system.*` virtual introspection tables
- [SQL & ATQL Reference Manual](guides/sql-reference.md) — Complete 7-chapter SQL, DDL, DML, maintenance, scalar, aggregate, and ATQL documentation
- [PGwire, Arrow Flight SQL & OTLP](interfaces/pgwire-and-flight-sql.md) & [ClickHouse Native TCP](interfaces/clickhouse-native-tcp.md)
