# Changelog

All notable changes to TrajectDB are documented in this file.

## [Unreleased]

## [1.14.2] - 2026-12-29

A patch release for the client SDKs and SQL functions. The replicated apply
level stays at 3, so no level change is needed when upgrading from 1.14.1.

### Changed

- **Names of constant result columns:** An unaliased constant expression is named after the written
  expression instead of its value: `SELECT 1+1` returns the column `1 + 1`, `SELECT now()` returns
  `NOW()`, and an unaliased scalar subquery returns `subquery`. Columns of existing views keep their
  names. Clients that look such a column up by its value need an alias.
- **Errors instead of unexpected results:** `arrayMap` and the other lambda array functions refuse arrays
  of different lengths, `AS OF` is refused on tables without snapshots, `SYSTEM COMPACT` returns
  `NotFound` for an unknown table, and expressions beyond the depth limit are refused.
- **Audit actor:** Key, compliance and residency records name the caller. Check rules that match the
  actor `system` or `ingest`; see `docs/operations/enterprise-security.md`.
- **SDK redirects and tenants:** The SDK clients follow redirects only within the same origin. The
  Python trainer client requires a configured tenant to be named in the reply to a priority update.

### Fixed

- **SQL functions:** `abs()` and `%` are exact for the smallest `Int64`, `positionCaseInsensitive`
  counts in the original text, `parseDateTimeBestEffort` returns whole seconds, and hash joins match
  equal arrays.
- **SQL types and names:** Views, aliases and `db.table` references carry their own column types, and
  JSON functions read a custom table's own columns.
- **Listings:** `SHOW TABLES`, `SHOW VIEWS` and the system catalogs no longer copy table rows.
- **Replicated statements:** `INSERT` and other statements that store something each time they run are
  sent to a shard once when they are replicated as SQL and the outcome of the first attempt is unknown.
  A coordinator reads comments and quoted names in a statement the same way as a shard.
- **SDK batches and retries:** The Python, TypeScript and Go clients split large batches, report writes
  with an unknown outcome as such, and do not repeat them.
- **Edge SDKs:** The WASM, C++, Swift, Kotlin and ROS 2 packages keep the write-ahead log and the
  snapshot together when a key changes or an open is interrupted, and retry clips that were not
  confirmed.

### Added

- **Rollup views by tenant:** `rollup('<name>', '<tenant>')`, and `rollup('<name>')` for an admin role
  without row-level security policies.

## [1.14.1] - 2026-12-29

A patch release with coordinator, process control and deployment fixes. The replicated apply
level stays at 3, so no level change is needed when upgrading from 1.14.0.

### Changed

- **Helm `objectStore.uri`:** The chart now stops with an error when the bucket address contains a
  path. Set the path with `objectStore.prefixRoot` instead; see `docs/operations/kubernetes.md`
  before changing the location of an existing release.
- **Coordinator memory:** The default coordinator memory limit is now `4Gi`, sized from the worker
  count. The request stays at `2Gi`. `coordinator.maxFaninMb` and `coordinator.memoryLimitMb` are
  available as chart values.
- **Configuration changes restart pods:** `helm upgrade` restarts the pods that read a changed setting.
- **Span IDs through a coordinator:** On `/api/v1/spans` and `/api/v1/spans/batch`, a span that has
  only an `id` keeps that ID.

### Fixed

- **Process control:** `KILL QUERY` and `SHOW PROCESSLIST` answer while a write is running, over
  HTTP and the PostgreSQL protocol.
- **Aggregate aliases across shards:** A projection that reads the alias of a total, such as
  `round(total / 1000, 1)`, is computed from the merged total.
- **All-zero span IDs:** Spans sent through a coordinator with all-zero trace or span IDs receive
  their own IDs, equal on every replica and stable when a request is repeated with the same
  `Idempotency-Key`.
- **Migration and sandbox tools:** The ClickHouse migrator keeps the scope columns of a span row, the
  soak audit reads shards of any size, and the cutover verifier reads workload files statement by
  statement with read-only queries.

### Added

- **Alert `TrajectDbPgMirrorDown`:** Fires when the PostgreSQL mirror stops reporting or restarts in a loop.
- **Rotated S3 credentials:** The raw Kubernetes manifests can read S3 credentials from a mounted file.

## [1.14.0] - 2026-12-29

### Added

- **Deterministic replicated MCAP span IDs:** Multi-Raft apply level 3 now assigns and replicates MCAP span IDs deterministically across nodes, preserving consistent replay and failover behavior.
- **Rule-based retention (`RetentionPolicy.rules`):** Added `RetentionRule` and public `RetentionPolicy.rules` field so trace-scoped overrides apply consistently across entire traces.

### Changed

- **Rolling upgrades and rollback safety:** Upgrade paths preserve v1.13.2 compatibility across mixed-version clusters and rollback scenarios.
- **MCAP retention:** At apply level 3, MCAP frames with an unusable publish time use message log time for timestamping and retention age, with leader entry time as a fallback. Align region retention rules across the cluster before upgrading so replicas evaluate the same policy.
- **`GET /api/v1/traces/{id}` (`tree`, `spans`, `replay`) RLS:** Non-superuser requests on main or named branches now evaluate caller row-level security policies instead of returning unfiltered spans.
- **Bounded Iceberg refresh deduplication (`ICEBERG_SEEN_CACHE_CAP`):** Compaction respects plain `FROM spans` incremental schedule watermarks so flushed segments are never merged back across a pruned watermark, and unprunable incremental schedules fail closed (`ResourceExhausted`) at 65,536 tracked fingerprints instead of evicting FIFO.
- **Timed object-store publication enabled by default (`1,000 ms`):** `trajectdb serve --object-store-primary` now defaults `--object-store-publish-interval-ms` / `TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS` to `1000` (previously `0` / off). Helm exposes the same setting via `objectStore.publishIntervalMs` (default `1000`). Set `0` to restore size-triggered/manual flush cadence. Because each timed flush checkpoints and rotates a local WAL segment into `wal_archive/`, writes at or above once per second reach the default `4,096`-segment archive cap after roughly `68` minutes (vs. hours to days previously); object-store-primary flushes write no `pitr_base/`, so `RESTORE PITR` fails closed after pruning and WAL-shipping followers that fall behind must re-seed from a snapshot.

### Improved

- **Security and enterprise controls:** Hardened row-level security, authentication, authorization, and enterprise deployment paths.
- **Reliability across integrations:** Improved query and SQL behavior, storage and vector workflows, SDKs, and Helm deployment defaults and validation.

## [1.12.0] - 2026-12-14 — Hello world

Hello world. TrajectDB is now open source under the Apache License 2.0 at
[github.com/future-agi/trajectdb](https://github.com/future-agi/trajectdb).

TrajectDB is a Rust database for AI agent trajectories, evaluations, embeddings,
voice and multimodal telemetry, robotics data and arbitrary disk-backed tables.
It runs as a single binary, as a distributed cluster on object storage, or embedded
in an application.

### What is in this release

- **Columnar storage, search and vectors:** columnar span segments with bit-exact
  lossless codecs, BM25 full-text search, JSON attribute shredding, IVF/RaBitQ vector
  search and SQL-native hybrid search (`RRF(BM25_SCORE(...), COSINE_DISTANCE(...))`).
- **Compute-storage separation and distributed serving:** stateless S3/GCS-primary
  compute, read replicas, a coordinator with Multi-Raft shards and WAN geo-replication.
- **Ecosystem wire compatibility:** ClickHouse HTTP and native TCP (`:9000`), PostgreSQL
  wire protocol (`:5432`), OTLP gRPC and HTTP, Arrow Flight SQL, MCP JSON-RPC, a native
  PostgreSQL CDC mirror (`pg-mirror`) and the browser-based TrajectDB Studio.
- **AI trajectories:** the `TRAJECTORY` pattern operator, incremental rollup and
  materialized views, evaluation scores, rollout forests and training-data export.
- **Security and compliance:** TLS and mTLS, API-key, OIDC and row-level security,
  transparent data encryption with KMS integration, crypto-shredding for GDPR erasure,
  signed compliance reports and a tamper-evident audit log.
- **Edge and embedded:** TrajectDB Edge, the embedded `.tdb` file format, a WebAssembly
  build, and SDKs for Python, TypeScript, Go, C/C++, ROS 2, Swift and Kotlin.

### Notable changes before the public release

- Branch span overlays are keyed by trace and span ID. `branches/catalog.json` moves
  to version 2, which older binaries refuse to open; a bare span-ID tombstone that
  matches spans in two traces now fails with an error that asks for the trace.
- `CREATE MATERIALIZED VIEW` (incremental) rejects group keys and aggregate arguments
  the view cannot compute per row. Recreate existing views built with `JOIN`, `HAVING`,
  `DISTINCT` or such keys.
- Weekly `toStartOfInterval` buckets start on Monday. Drop and recreate (`POPULATE`)
  incremental views keyed by `INTERVAL n WEEK`, and drop new weekly views before
  downgrading.
- With `--pii-redact`, `user_id` and its OTLP aliases no longer card-redact numeric IDs
  that pass the Luhn check. Spans stored earlier keep `[REDACTED_CARD]`.
- OTLP spans with `gen_ai.operation.name=embeddings` are stored as `EMBEDDING`.
  Spans stored earlier keep their kind.
- Score materialized views see a rationale without its internal metadata suffix, and
  a score write that carries a project also retires the unscoped row for that score.
- On the ClickHouse HTTP and native TCP ports, a `\xHH` escape with `HH` from `80` to
  `FF` in a single-quoted string decodes to the character U+0080..U+00FF.

See [upgrades](docs/operations/upgrades.md) before upgrading an existing deployment, and
the [documentation](https://future-agi.github.io/trajectdb/) for everything else.
