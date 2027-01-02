# Changelog

All notable changes to TrajectDB are documented in this file.

## [Unreleased]

## [1.14.4] - 2026-12-29

A patch release for SQL execution, custom tables, materialized views, Multi-Raft audit and recovery,
Kafka and NATS sources, and the SDKs. The replicated apply level stays at 3, so no level change is
needed when upgrading from 1.14.3. Read "Breaking changes" before you upgrade.

### Breaking changes

- **Prepared statements belong to one session:** As in PostgreSQL, a statement from `PREPARE` is visible
  only in the session that prepared it, over PGwire, ClickHouse TCP and single-node HTTP with
  `session_id` (Multi-Raft HTTP prepared statements remain role-scoped because replicated log entries do
  not carry a session ID). A statement prepared without a session can no longer be run by `EXECUTE` from
  a client that has one. Prepare it in the session that runs it, or run both without a session.
- **Limits for prepared statements:** At most 512 per session, and as many without a session, 2,048 or
  8 MiB across all sessions of a role, and 4,096 or 32 MiB per database. A Multi-Raft shard at its limit
  refuses `DEALLOCATE ALL`; deallocate by name instead.
- **Limits for text patterns:** `LIKE` and `ILIKE` refuse a compiled pattern above 256 KiB. Plain
  prefix, suffix and substring patterns are exempt. `FUZZY_SEARCH` refuses a query word above 262,144
  characters.
- **Live GRPO stream cursors:** Resume cursors of `/api/v1/training/grpo/stream` and of the Arrow Flight
  stream with `mode = "grpo"` fail once after the upgrade. Start again without `cursor_token`.

- **Edge library, Rust API:** `export_wal_bytes`, `EdgeDistanceMetric::parse` and the edge
  `match_trajectory` return a `Result`. They report a read error, an unknown metric name such as
  `dot_product`, and server-only operators such as `>>` instead of an empty or wrong answer.
- **C library:** `trajectdb_ingest_spans_json` is refused with SQLSTATE `0A000` while the same handle has
  an open transaction, because `ROLLBACK` could not remove the spans.

### Changed

SQL:

- **Stricter input checks:** `INSERT INTO scores` refuses an unknown `source`. `RECALL MEMORY ... AS OF`
  refuses a value that is not a timestamp. A cast of malformed `{...}` text to an array is an error, and
  array literals nest at most 6 levels. `GET /api/v1/analytics/kv-cache` answers 400 when the cached
  price is above the input price.
- **Stricter statements on a single server:** Migrations refuse unknown table engines, reversed
  character ranges such as `[a-Z]`, and malformed `E'...'` strings, also when an old file runs again.
  `MODIFY COLUMN` refuses a column `TTL` on a custom table. Multi-Raft shards still accept it.
- **Stricter statements on Multi-Raft shards:** Writes with an `E'...'` escape other than `\n`, `\t`,
  `\r`, `\\` and `\'` are refused, and so are `Shared*` engines with both a path and a replica name. In
  an HTTP session, `USE` of a database other than `default` is refused.
- **`MODIFY COLUMN` to a `Variant`:** Refused when the first member that fits the old type is narrower
  than it. Put the widest member first, for example `Variant(Int64, UInt8, String)`.
- **Several `arrayJoin` calls in one direct query** return every combination of their elements, and work
  in `WHERE`, `GROUP BY`, `HAVING` and `ORDER BY`.
- **`SELECT` aliases in `WHERE` of direct queries** also resolve on `spans`, inside lambdas and
  below 16 levels of nesting. Aliases that refer to each other in a circle are refused.
- **Shared tables in `system.tables`:** A role sees the tables without an owner that it is granted.
- **Bounded planning of direct queries:** Join planning, nested containers (128 levels), aliases,
  derived tables and `AND`/`OR` rewrites have limits. A join order that the planner cannot represent
  runs as written.
- **Joins with external files on `trace_id`:** Every spelling of a trace ID matches, so the file is no
  longer pruned by that column. A join with a very large file can reach the scan limit of 1,000,000
  rows or 256 MiB; add a filter on another column of the file.

Custom tables:

- **`UInt64` values above 9,223,372,036,854,775,807** compare as numbers in direct `SELECT`, `DELETE`,
  `UPDATE` and `ALTER`. A replicated `DELETE` on a Multi-Raft shard keeps the earlier order at apply
  levels 1 to 3.
- **Omitted columns in bulk loads and `COPY`** get their defaults, as in `INSERT`. A load that would need
  more than 256 MiB of `Vector` defaults per segment is refused. An omitted TTL column that is not
  nullable stores `1970-01-01`, and `OPTIMIZE` removes the row.
- **Defaults with `toUnixTimestamp64*` of another column:** A load that omits such a column is refused.
- **Automatic flush:** The in-memory part of a table is written at 256 MiB, and those of all tables
  together at 1 GiB or 25% of the server's memory. An `INSERT` succeeds when its rows are stored and only
  the flush after it fails.
- **More memory counts against `max_query_memory_bytes`:** cold dictionaries, grouped
  `COUNT(DISTINCT)`, Top-K text and full-text term lists.
- **`EXTRACT(HOUR)` and `toHour` in `GROUP BY` on text** apply the time zone offset. A date without a time
  gives `0`, malformed text gives `NULL`. `ORDER BY ... LIMIT` treats `-0.0` and `0.0` as equal.
- **`manifest.json`** can hold `payload_crc32c`. Remove the field after you repair the file by hand.
  Older releases ignore it.

Cluster:

- **Audit before replication:** The shard leader writes a `mutation.intent` record before a delete,
  update, purge, drop or migration enters the Raft log. Under the default fail-closed policy
  (`--audit-on-failure fail-operation`), the statement fails with SQLSTATE `58030` when the audit ledger
  cannot be written; under `--audit-on-failure continue`, the write proceeds and is reported as unaudited
  by `GET /api/v1/audit/reconcile`. Migration intents have fixed names without a version.
- **After an uncertain log write,** a shard with one replica has no leader until you restart it. With
  several replicas another one takes over, and the old leader is not ready until it applies a later
  entry.
- **While a shard installs a snapshot,** `GET /raft/group/<id>/status` answers 503 at once.
- **`POST /api/v1/training/per/sample`** answers 501 on a coordinator with several shards.
- **Hashes of tied traces:** The stored hash of a trace whose spans tie in time can change once. Voice
  turns that were stored on a wrong shard stay there; new ones go to the right shard.

Materialized views:

- **Damaged view files:** Direct reads of a view with damaged files are refused; a shard still starts and
  warns. Run `trajectdb doctor --downgrade-check` on every shard before a downgrade. It exits `1` while
  a view is damaged. Rebuild once a view that an older release damaged in a crash.
- **Queries that a view cannot answer,** such as dotted attributes, `end_user_id`, `id` and `output_text`,
  read the spans instead.

Storage, streams and tools:

- **`REHYDRATE` and `ANALYZE COMPACTION`** use the newest conversation of a trace under every spelling of
  its ID, so turn counts and the digest can differ from earlier releases. An unknown trace is not found.
- **Retention:** `APPLY RETENTION` queues the payloads of expired spans, and `VACUUM` frees them. The
  queue holds 4,194,304 payloads. Payloads beyond it stay on disk and are counted in
  `trajectdb_retention_payloads_not_queued_total`.
- **Kafka sources** have their own broker connections for each `client_id`. The first answer over TLS
  must arrive within `timeout_ms`, at least 1.5 seconds.
- **`bulk-convert --no-verify`** reports `integrity_checked=false` and `integrity_ok=false`.
- **Go SDK:** The exporter splits a batch refused with 400, 403, 413 or 422 to find the bad spans. It
  never sends a partly stored batch again, and it stops after 8 refused spans in a row.

Edge:

- **SQL limits:** One query keeps at most 128 MiB of text and attributes, and loads only the columns it
  needs. Decimal numbers are limited to 16 KiB in builds without the server.
- **`trajectdb-edge`:** `checkpoint` refuses a path without a database. `ingest-ndjson --wal` stores each
  line as it arrives. Without `--wal` the import is all or nothing, up to 256 MiB.
- **Sync:** The root of the compaction ledger covers trace heads and owners, so an older and a newer
  library exchange data once more. A children request holds at most 256 different hashes. A delta for a
  key list sends only the listed nodes; use `include_ancestors` for a partial list.
- **Downgrade:** A WAL can hold a new, shorter record of the flight recorder state. Read the downgrade
  note in `docs/interfaces/cli-reference.md` first.

### Fixed

- **Stale results after `ALTER TABLE`:** When an `ALTER` with several actions on a `MergeTree` table was
  killed or failed, `SELECT` could return cached rows from before the first actions.
- **Kafka `read_committed`:** Reads stop at the last stable offset, and rows of aborted transactions are
  left out. A slow or unreachable leader no longer blocks the other sources.
- **Live GRPO stream:** Each trace is one rollout made of all its stored steps.
- **`PURGE TRACE`** reads only the media of that trace, after a first pass when the server starts.
- **Views after a crash:** An interrupted `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE` is cleaned up
  at the next start.
- **Memory of window functions, `ASOF JOIN`, `ARRAY JOIN` and `GROUP BY`** is returned during the query, so
  fewer queries reach the memory limit.
- **Top-K over scores** with equal values returns the same rows every time.
- **Joins, set operations and expressions:** Aliases, `NULL` groups, `IN` lists, subqueries in `ORDER BY`
  and `GROUP BY`, empty joins and wide integer sums follow PostgreSQL or ClickHouse in more cases.
- **Branch and Arrow queries on a coordinator** read the requested branch, and a branch that is missing
  on one shard is an error instead of a partial result.
- **Leadership after a full disk:** A leader that cannot write its log hands over when the other
  replicas can take over.
- **Python, TypeScript and ROS 2 SDKs:** Capture time, step index and caller end times are kept, and
  writes with an unknown outcome are reported as such.
- **Edge:** Saving a `.tdb` file waits for running writes instead of failing. A forked child no longer
  releases the lock of its parent. Files left by a killed save are removed. `camera` works with
  `camera_id`, and `prompt_head_hash` is read from JSON spans. Zero and very wide vectors rank correctly.
- **Studio** keeps the selected database when it reloads the catalog, and says so when the database was
  dropped.

### Added

- **`GET /api/v1/audit/reconcile`** on a coordinator lists committed deletes without an audit record. It
  covers entries committed after the upgrade and stops at 128 MiB, about 190,000 record hashes per request. A
  range that it could not check fully reports `complete: false`.
- **Metrics:** `trajectdb_merkle_reclaim_queue_hashes`, `trajectdb_merkle_reclaim_queue_retention_limit`
  and `trajectdb_retention_payloads_not_queued_total`.
- **Training stream statistics** report the number of `incomplete` runs that were left out.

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
