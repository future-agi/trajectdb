# Changelog

All notable changes to TrajectDB are documented in this file.

## [Unreleased]

## [1.14.3] - 2026-12-29

A patch release for the PostgreSQL mirror, Multi-Raft recovery, SQL vector search and deployment. The
replicated apply level stays at 3, so no level change is needed when upgrading from 1.14.2.

### Changed

- **The PostgreSQL mirror requires PostgreSQL 15 or later:** `pg-mirror` refuses an older server at
  startup with `InvalidArgument`, before it creates a replication slot, a destination table or a
  checkpoint. PostgreSQL 14 can stop sending the changes of an attached partition without an error.
  Upgrade the source server before you upgrade the mirror; see `docs/guides/postgresql-cdc.md`.
- **More start checks in the PostgreSQL mirror:** A first start stops when a table in `--tables` is not
  published, when row-level security policies apply to the mirror's role, or when an existing
  destination is sorted by columns outside the mirror key. Every start stops when the replication slot
  or the server's timeline no longer matches the checkpoint.
- **Mirror readiness:** `trajectdb_pg_mirror_ready` is `0` while a table is copied again. The metric
  `trajectdb_pg_mirror_tables_recopying` and the status field `recopying_tables` show such copies.
- **Peer connection limit:** A Multi-Raft peer listener accepts at most 192 open connections from one
  IPv4 address or IPv6 `/64` network. Raise `--multi-raft-max-connections-per-address` if many
  coordinators share one address.
- **Refusals before replication:** A shard leader refuses writes to missing catalog objects, statements
  without the needed table rights, and materialized migrations with volatile views or defaults before
  they enter the Raft log.
- **Raw Kubernetes manifests:** The Service `trajectdb` has only port 4318; scrape the coordinator at
  `trajectdb-health:8081`. `networkpolicy.yaml` now selects the coordinator too and limits its egress.
  Read `docs/operations/upgrades.md` before you apply it if Prometheus runs outside the `monitoring`
  namespace or your OIDC provider uses a port other than 443.
- **Helm coordinator state directory:** With `raft.enabled=false`, `coordinator.stateDir.existingClaim`
  means exactly one coordinator, whatever `coordinator.replicas` and `coordinator.hpa` say. A release
  that ran several goes down to one. `podDisruptionBudget.enabled=true` honors `pdb.coordinator`.
- **Migrator cutoff columns:** With `--cutoff-ts`, the ClickHouse migrator reads `created_at` for `traces`
  and `persisted_at` for `trajectory_items`, and stops before the first write when a cutoff column does
  not exist. Pass `--cutoff-ts-col start_time` for a source whose `traces` table has that column.

### Fixed

- **Partitions in the PostgreSQL mirror:** Rows that an attached partition already had are copied,
  including `HASH` and `DEFAULT` partitions. The first start after an upgrade warns about partitions
  that may have been attached earlier.
- **Large rows in the PostgreSQL mirror:** A row that the destination or a replication message cannot
  hold is handled by the row error policy instead of being retried.
- **Deletes in outbound CDC:** CDC sinks receive span deletes in commit order.
- **Shard ownership records:** Records follow the order of the Raft log, and damaged unencrypted files
  are repaired at startup or from another replica. During an upgrade, restart one voter at a time and
  wait for `/readyz`; see `docs/architecture/failure-model.md`.
- **Snapshot installs:** A replica replaces local values that it cannot read and joins spans that are
  stored in several rows before it compares them.
- **Vector search over spans:** A filter on a field inside a payload, such as `tool_result.name`, also
  finds rows on disk. A row without a distance is skipped when the `WHERE` clause fails on it. Failed
  searches return their memory charges.
- **Backup drill and alerts:** The backup verification job deletes its copy after a failure too. Ratio
  alerts print the ratio, and an ejected endpoint counts once.
- **Cutover verifier and sandbox checks:** The verifier authenticates on every protocol, and the sandbox
  soak compares the stored rows with the acknowledged writes.

### Added

- **Filtered vector search from the index:** Direct SQL vector searches over spans use the IVF index
  with a `WHERE` clause, with row policies and while rows are still in memory.
- **Peer listener metrics:** `trajectdb_raft_listener_connections` and
  `trajectdb_raft_listener_closed_total`.
- **Mirror metric:** `trajectdb_pg_mirror_slot_position_adoptions_total` counts starts that continued
  from the slot position because the remote checkpoint copy was older.
- **Helm values:** `shards.preserveDowngrade` keeps an in-place rollback possible, and `shards.nvmeCache`
  adds a disk cache for object-store reads. Both are off by default.
- **Vector graph files:** This release can read the chunked `THN4` format. It does not write it yet.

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
