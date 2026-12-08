# TrajectDB Documentation

<div class="tdb-release-bar">
  <span class="tdb-release-bar__tag">v1.11.0</span>
  <span>Pure Rust · 0 CVEs · BP128 / ZDF3 / SHRD01 · Distributed Shuffle &amp; KMS Spill · Native Kafka/NATS &amp; O(1) Rollups · Active-Active Geo-WAN · Zero-ETL Iceberg v2/Parquet · Post-Quantum FIPS 203/204</span>
</div>

**Built for LLM & AI Agent Trajectories, Flexible Like ClickHouse — in One Pure-Rust Binary.**

TrajectDB is **purpose-built and deeply optimized for LLM/AI agent trajectories, multi-turn conversations, evaluations, embeddings, cognitive memory, voice AI, robotics streams, and RLVR** — while giving you **full ClickHouse-style table engines, 28+ SQL data types, versioned migrations, `system.*` introspection, and zero-rewrite online schema flexibility** so you are never locked into a fixed telemetry stream.

Engineered in pure Rust (`0` external runtime dependencies, `0` CVEs) for frontier AI labs, multi-tenant enterprise platforms (`100k+` tenants), ClickHouse Native TCP (`:9000`) & HTTP drop-in cutovers, and zero-disk stateless S3 deployments, TrajectDB unifies what previously required **ClickHouse + PeerDB CDC + Vector DB + Search Cluster + Trajectory Dedup Store + Media Blob Workers + Spark/Iceberg ETL** into a single static binary backed by NVMe and disaggregated S3/GCS/MinIO object storage.

---

## High-Level Architecture

```mermaid
flowchart TB
    Clients["Clients & Protocols\nClickHouse Native TCP (:9000, TLS 1.3, LZ4+CityHash128) | ClickHouse HTTP (:4318/, ?param_*, JSONCompact)\nOTLP & Arrow Flight SQL gRPC (:4317) | PGwire v3.0 (:5432, psql/Grafana/Superset/DBeaver) | MCP (:4318/mcp) | Py/TS/Go SDKs"]

    subgraph Security["Enterprise Security & Governance (Zero-Dep Pure Rust)"]
        Sec["OIDC RS256-2048+/HS256 SSO | Lock-Free O(1) BLAKE3 Auth & Live Per-Query TCP Re-Auth\nCross-Tenant SpanLwwKey & Tenant Write RLS | Cloud KMS (AWS/GCP/Vault/Local) | BLAKE3 SIEM Audit (JSONL/CEF)"]
    end

    subgraph Control["Distributed Serving & Multi-Raft Consensus"]
        Coord["Distributed Coordinator (mTLS + ClickHouse TCP :9000)\nSingle-Shard Trace Routing | Cluster DDL & Migration Broadcast | Arrow IPC Gather/Merge\nDremel V2 HLL++/DDSketch | ClickHouse POST / Routing | ShardLeaderRouter"]
        Raft["Multi-Raft Per-Shard Quorum & Control Plane (mTLS)\nStreaming Snapshots v2 (>512 MiB, O(4 MiB) RAM) | Schema-Evolution, Custom Table, MV & Dict Replication | FencingGuard"]
    end

    subgraph Engine["Storage Shard Engine (Single Pure-Rust Binary)"]
        Ingest["Write, Maintenance & Migration Path\nWAL Group Commit (--wal-fsync-every 1) OR Zero-Disk --stateless-s3 (Sync/Async)\nVersioned BLAKE3 SQL Migrations (trajectdb migrate) | Incremental MVs (.wal) | Unified Atomic BLAKE3 BACKUP/RESTORE"]
        Query["Vectorized SQL, ATQL & Online Schema Engine\n28+ ClickHouse Data Types | 11 system.* Introspection Tables | Zero-Rewrite ALTER TABLE (Custom + spans/scores)\n.tidx (TIX2) Unicode Case-Folded FST | Semi-Structured JSON/Dynamic | Dictionaries (dictGet*/LIFETIME) | ARRAY JOIN + Lambdas"]
        Store["Specialized & Arbitrary Storage Formats\n.tseg Columnar (LazySegmentCatalog + SA02 + O(1) .tdv) | Disk-Paged .ctseg Custom Tables (LZ4 + CRC32C + Zone Maps — Zero RAM Ceiling)\nMergeTree / Replacing / Aggregating / Summing / Collapsing Engines | 16 Bit-Exact Lossless Codecs | Eval LSM (.tsst) | HNSW + RaBitQ (.thnsw v3)"]
    end

    subgraph Lake["Object Storage & Zero-ETL Lakehouse"]
        S3["S3 / GCS / MinIO Object-Store-First & True End-to-End --stateless-s3\nZero Local .wal/.tseg | Incremental Delta Manifests + Inline TraceId Bloom Pruning\nS3 State Objects (kms_envelopes, rbac_state, scores_state, catalog_bundle, builtin_schema_extensions, schema_migrations) | 64 MiB .tpak Packs"]
        Iceberg["Zero-ETL Lakehouse & ML Exports\nApache Iceberg Format v2 | Zstd Parquet v2 | Arrow Flight SQL | LeRobot v3"]
    end

    Clients --> Sec
    Sec --> Coord
    Coord <--> Raft
    Coord --> Query
    Sec -.->|Single-Node / Direct| Ingest
    Ingest <--> Store
    Query <--> Store
    Store <--> S3
    Store --> Iceberg
```

---

## Complete Documentation Portal Sitemap

### 1. Getting Started

| Guide | What You Will Learn |
| :--- | :--- |
| [Installation & System Tuning](getting-started/installation.md) | Source build (`cargo`), prebuilt checksummed binaries, Docker, Docker Compose, Kubernetes Helm, network ports, and Linux/macOS `sysctl`/`ulimit` tuning. |
| [5-Minute Quickstart](getting-started/quickstart.md) | End-to-end walkthrough: ingest LLM spans via JSON/OTLP/ClickHouse HTTP & TCP (`:9000`), create custom `.ctseg` tables, evolve schemas with `ALTER TABLE`, run `trajectdb migrate`, inspect `system.*`, and execute atomic BLAKE3 `BACKUP`/`RESTORE`. |
| [Core Concepts](getting-started/concepts.md) | Traces/Spans/Trajectories, Merkle-DAG prefix dedup, dual `.tseg` + `.ctseg` storage, zero-rewrite `col_id` evolution, `ReplacingMergeTree` LWW & tombstones, MVs, Dictionaries, and Single-Node vs. Multi-Raft vs. Stateless S3. |
| [SDKs & Ingestion Pipelines](getting-started/sdks-and-ingestion.md) | Copy-paste integrations for Python, TypeScript, Go, `clickhouse_driver`, `clickhouse-client`, `psql`, OTLP/OpenInference, LiveKit voice, LeRobot v3 robotics, multimodal blobs/images, Arrow Flight SQL, and Grafana. |
| [Zero-SDK Quickstart](ZERO_SDK_QUICKSTART.md) | Protocol-first workflows (`clickhouse-client`, `curl`, `psql`, OTLP, Arrow, MCP) with zero client libraries. |
| [ClickHouse Migration Guide](MIGRATION_CLICKHOUSE.md) | 1:1 drop-in cutover from ClickHouse + PostgreSQL stacks using Native TCP `:9000`, `clickhouse_to_trajectdb.py`, and dual-write validation. |

---

### 2. Data Model & Reference

| Reference | What You Will Learn |
| :--- | :--- |
| [Data Types Reference](reference/data-types.md) | Exhaustive manual for all **28+ SQL/ClickHouse types** (`Int8..128`, `UInt8..128`, `Float32/64`, `Decimal(P,S)`, `Bool`, `String`, `FixedString(N)`, `UUID`, `Date`/`Date32`/`DateTime`/`DateTime64`, `IPv4`/`IPv6`, `Enum8`/`Enum16`, `LowCardinality`, `Nullable`, `Array`, `Map`, `Tuple`, `JSON`, `Dynamic`, `Variant`, `AggregateFunction`, `SimpleAggregateFunction`, `Vector(dim)`) — exact byte sizes, wire types, coercion, and `CODEC(...)`. |
| [Built-In Tables Reference](reference/built-in-tables.md) | Column-by-column schemas for `spans`, `traces`, `scores`, `annotations`, `conversations`, `users`, `experiments`, `attribute_catalog`, `trajectories`, and `memories`, plus online `ALTER TABLE spans\|scores` schema extensions. |
| [Table Engines & Storage](reference/table-engines.md) | `MergeTree`, `ReplacingMergeTree`, `AggregatingMergeTree`, `SummingMergeTree`, `CollapsingMergeTree`, `VersionedCollapsingMergeTree`, `Replicated*` variants, disk-paged `.ctseg` format, zone maps, and `SETTINGS allow_extra_columns`. |
| [System Tables Reference (`system.*`)](reference/system-tables.md) | Complete column-by-column reference and diagnostic queries for all **11 `system.*` virtual tables**: `tables`, `columns`, `parts`, `metrics`, `settings`, `processes`, `query_log`, `dictionaries`, `mutations`, `replicas`, and `migrations`. |

---

### 3. Complete SQL & ATQL Reference Manual

| Chapter | What You Will Learn |
| :--- | :--- |
| [SQL & ATQL Index](guides/sql-reference.md) | Fast lookup index and cheat sheet linking every statement and function chapter. |
| [SELECT Statements](sql/statements-select.md) | Full `SELECT` grammar, `PREWHERE`, `WHERE`, `FINAL`, `[LEFT\|INNER] ARRAY JOIN`, `JOIN`, `GROUP BY` / `WITH ROLLUP`, `HAVING`, `WINDOW`, `ORDER BY`, `LIMIT n BY`, `SAMPLE`, `SETTINGS`, `FORMAT`, `?param_*`, CTEs, and 3VL `NULL`s. |
| [DDL Statements](sql/statements-ddl.md) | `CREATE/DROP DATABASE`, `USE`, `CREATE/DROP/RENAME/TRUNCATE TABLE`, multi-action `ALTER TABLE` (columns, indexes, projections, TTL, settings), `CREATE/DROP MATERIALIZED VIEW` (+ `POPULATE`), `CREATE/DROP DICTIONARY`, `SHOW`, and `DESCRIBE`. |
| [DML & Mutations](sql/statements-dml.md) | `INSERT` (`VALUES`, `FORMAT JSONEachRow`, Native TCP, HTTP batch, OTLP), `ALTER TABLE UPDATE/DELETE WHERE`, PostgreSQL `UPDATE ... SET`, `DELETE FROM`, LWW tombstones, and `Idempotency-Key`. |
| [Maintenance & Admin SQL](sql/statements-maintenance.md) | `OPTIMIZE TABLE [FINAL]`, `VACUUM`, `CHECK TABLE`, `SYSTEM FLUSH LOGS / STOP\|START MERGES / RELOAD DICTIONARIES / COMPACT / DROP MARK CACHE / SYNC REPLICA`, `KILL QUERY`, `BACKUP TO`, `RESTORE FROM`, and `EXPLAIN`. |
| [Scalar Functions](sql/functions-scalar.md) | Exhaustive catalog of string, regex, `JSONExtract*`/`JSONHas`, math, date/time, type cast, conditional, hash, array & lambda, map, dictionary (`dictGet*`/`dictHas`), and `SEARCH_TEXT` functions. |
| [Aggregate & Window Functions](sql/functions-aggregate.md) | Complete reference for aggregates, `*State`/`*Merge`/`*If` combinators, `quantilesTDigest`, `WIDTH_BUCKET`, `argMin`/`argMax`, `topK`, `groupUniqArray`, and SQL window functions. |
| [ATQL & AI Trajectory Queries](sql/atql-and-ai-queries.md) | Trajectory DAG tree queries, multi-turn prefix dedup, `SEARCH_TEXT` FST search, `COSINE_DISTANCE`/`L2_DISTANCE` HNSW vector search, eval/RLVR joins, session rollups, and DPO/GRPO dataset exports. |
| [ATQL Quick Reference](ATQL_REFERENCE.md) & [PG/CH Parity Map](POSTGRES_CLICKHOUSE_PARITY.md) | Compact ATQL cheat sheet and feature-by-feature PostgreSQL & ClickHouse compatibility matrix. |

---

### 4. Interfaces, Protocols & CLI Reference

| Reference | What You Will Learn |
| :--- | :--- |
| [CLI Reference (`trajectdb`)](interfaces/cli-reference.md) | Every subcommand (`serve`, `coordinator`, `migrate {up\|status\|validate\|plan}`, `backup`, `restore`, `verify-backup`, `doctor`, `query`, `shell`, `compact`, `check-table`), flag, default, and `TRAJECTDB_*` environment variable. |
| [HTTP & REST API Reference](interfaces/http-rest-api.md) | Complete REST API & ClickHouse HTTP (`/`) reference: auth headers, RBAC, output formats (`JSON`, `JSONCompact`, `JSONEachRow`, `TSV`, `CSV`, `Pretty`), query params, admin/migration endpoints, MCP JSON-RPC, and status codes. |
| [ClickHouse Native TCP (`:9000`)](interfaces/clickhouse-native-tcp.md) | Wire protocol guide, TLS 1.3, CityHash128 + LZ4 framing, Python `clickhouse-driver` & `clickhouse-client` recipes, Coordinator distributed TCP, wire type mapping, and complete `CH_ERR_*` exception table. |
| [PGwire, Arrow Flight SQL & OTLP](interfaces/pgwire-and-flight-sql.md) | PostgreSQL wire `:5432` (`psql`, Grafana, Superset, DBeaver), Arrow Flight SQL `:4317` (PyArrow, ADBC, DuckDB), and OTLP gRPC/HTTP with Collector config. |
| [OTLP & OpenInference Compatibility](OTLP_COMPATIBILITY.md) | Exact `gen_ai.*`, `mcp.*`, and `fi.*` attribute promotion map and lossless raw ID preservation. |

---

### 5. Operations, Migrations & Maintenance

| Playbook | What You Will Learn |
| :--- | :--- |
| [Schema Migrations Playbook](operations/schema-migrations.md) | `trajectdb migrate plan\|up\|status\|validate`, BLAKE3 drift detection, `system.migrations`, zero-downtime `ALTER TABLE`, ClickHouse migration directory compatibility, and CI/CD workflows. |
| [Maintenance & Compaction](operations/maintenance-and-compaction.md) | `OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, `.tseg`/`.ctseg` compaction, `.tdv` Roaring GC, S3 orphan GC, MV WAL checkpointing, dictionary `LIFETIME` refresh, and background scrubbing. |
| [Backup, Restore & PITR](operations/backup-restore-pitr.md) | Unified atomic BLAKE3 `BACKUP`/`RESTORE`, `verify-backup`, WAL Point-in-Time Recovery, KMS envelope key rotation, Stateless S3 DR, and RPO/RTO drill checklist. |
| [Sandbox & Shadow Validation](operations/sandbox-and-shadow-validation.md) | Automated 7-gate local sandbox (`deploy/sandbox/run_full_sandbox_validation.py`, Gates A–G incl. Gate G live production query-builder parity over Native TCP `:9000`), isolated Kubernetes staging bundle (`deploy/k8s-sandbox/`), ClickHouse ↔ TrajectDB `--shadow-diff`, and staged production cutover. |
| [Monitoring & Alerts](operations/monitoring-and-alerts.md) | Complete `/metrics` Prometheus catalog, 20-panel Grafana dashboard breakdown, Prometheus alert rules YAML with exact SLO thresholds, and Kubernetes probes. |
| [Troubleshooting Playbooks](operations/troubleshooting.md) | Complete ClickHouse & HTTP error code table plus incident runbooks for OOM, disk full, CRC corruption, TLS/mTLS, RBAC/403, Raft quorum loss, Stateless S3 lag, and slow queries. |
| [Production Deployment & Operations](operations/production-deployment.md) | Single-node NVMe, Multi-Raft clusters, Stateless S3, Helm deployment, rolling upgrades, and live shard rebalancing. |
| [Enterprise Security & Cryptography](operations/enterprise-security.md) | OIDC RS256/HS256 SSO, TLS 1.3 & mTLS CA isolation, RBAC & RLS, Cloud KMS envelope encryption, Tenant Media ACLs, and BLAKE3 SIEM audit logs. |
| [Deploy Any Cloud](DEPLOY_ANY_CLOUD.md) | Cloud-specific patterns for AWS EKS IRSA, GCP GKE Workload Identity, Azure AKS, and bare-metal GPU hosts. |

---

### 6. Architecture, Guides & Benchmarks

| Deep Dive | What You Will Learn |
| :--- | :--- |
| [Engine Internals](architecture/engine-internals.md) | `.tseg`, `.ctseg`, `SA02` attribute shredding, `TIX2` Unicode FST, Merkle-DAG, incremental MVs, and Streaming Multi-Raft Snapshots v2. |
| [Universal Lossless Compression](architecture/lossless-compression.md) | 16 pure-Rust bit-exact lossless codecs (`Fast` / `Balanced` / `MaxRatio`) for tabular telemetry, IEEE-754 tensors (`TV01`), images (`TI01`/`FD01`), and FastCDC blobs (`FM01`). |
| [1920–2026 Research Lineage & PB/ZB Roadmap](architecture/research-lineage-1920-2026.md) | Peer-reviewed systems literature mapped to TrajectDB modules and the zettabyte scaling roadmap. |
| [Architecture Overview](ARCHITECTURE.md), [Memory & Storage](MEMORY_AND_STORAGE.md), [Search & Indexing](SEARCH_AND_INDEXING.md) | Focused architectural deep dives on bounded memory, skip indexes, BM25, HNSW/RaBitQ, and `/api/v1/autocomplete`. |
| [Production Best Practices](guides/best-practices.md) | Schema design for 100k+ tenants, RBAC/RLS, 95%–99.7% segment pruning, and TB → PB cost optimization. |
| [Robotics, Voice & Multimodal](guides/robotics-and-multimodal.md) & [Modalities Reference](MODALITIES_VOICE_ROBOTICS.md) | LeRobot v3 / DROID kinematics, LiveKit voice waterfalls & barge-in, and lossless camera frames. |
| [Real-World Benchmarks & Datasets](benchmarks/real-world-benchmarks.md) | Reproducible query benchmarks across public LLM, coding-agent, and robotics datasets, lossless codec measurements, and `SIGKILL` chaos soak results. |
