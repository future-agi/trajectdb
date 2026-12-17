# Maintenance, Administration & Diagnostics Statements

TrajectDB provides first-class SQL maintenance commands covering segment compaction, `.tdv` deletion reclamation, CRC32C/BLAKE3 corruption verification, runtime `SYSTEM` controls, live query cancellation, unified atomic BLAKE3 backups, WAL Point-in-Time Recovery (PITR), cold tape archival, and query-plan inspection.

Run the tested examples in order on an empty, disposable local server. Compaction can delete expired rows, changes to merges affect the whole node and query cancellation takes effect even with `TEST`.

!!! warning "Administrative Privileges"
    Maintenance statements (`OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, `SYSTEM ...`, `KILL QUERY`, `BACKUP TO`, `RESTORE`, `FLUSH`, `COMPACT`, `VERIFY INTEGRITY`, `ARCHIVE TO TAPE`, `APPLY RETENTION`) require an admin/superuser role when authentication is enabled.

---

## Compaction & Space Reclamation

### `OPTIMIZE TABLE`

Merges memtables and multiple small segments into compacted, sorted segments, applies `ReplacingMergeTree`/`SummingMergeTree`/`CollapsingMergeTree` merges, physically reclaims dropped columns and `.tdv` deleted rows, and flushes attached Materialized View WAL checkpoints.

#### Syntax

<!-- illustrative -->
```text
OPTIMIZE TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ] [ PARTITION <p> ] [ FINAL ] [ DEDUPLICATE [ BY <cols> ] ] [ SETTINGS ... ];
```

!!! danger "Plan for the whole table"
    The parser accepts `PARTITION` and `DEDUPLICATE BY` but discards the partition expression and the column list, so `OPTIMIZE TABLE name [FINAL]` is the effective form. Execution uses the table engine's merge rules. Matching [custom TTL rules](../reference/table-engines.md) can delete rows across partitions.

| Target | Action Performed |
| :--- | :--- |
| `spans` | Flushes active span memtable, runs `.tseg` segment compaction + `.tdv` deletion reclamation, compacts Eval LSM SSTables, and checkpoints MV states. This (without `FINAL`) is the routine form. With `FINAL`, while read-time LWW dedup is on, runs the blocking operator full LWW reconcile over every hot segment instead. It must be issued directly on each node, one node at a time: the Coordinator refuses it, and a Multi-Raft replicated apply runs the ordinary compaction instead (see [Read-Time LWW Dedup and the Full Reconcile](../operations/maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile)). |
| Custom `.ctseg` table | Flushes memtable to `.ctseg`, merges segments via `compact_table` (applying LWW dedup/tombstones when `FINAL` is specified), reclaims dropped column bytes, and checkpoints MV states. |

<!-- illustrative -->
```text
-- Compact a custom ReplacingMergeTree table and collapse all LWW versions/tombstones
OPTIMIZE TABLE customer_eval_runs FINAL;
```

The tested example below creates its own sample table, `maintenance_runs`, and uses it in place of `customer_eval_runs` throughout this page.

<!-- test -->
```sql
CREATE TABLE maintenance_runs (id Int64, revision UInt64)
ENGINE = ReplacingMergeTree(revision) ORDER BY id;
INSERT INTO maintenance_runs VALUES (1,1), (1,2);
-- Compact a custom ReplacingMergeTree table and collapse all LWW versions/tombstones
OPTIMIZE TABLE maintenance_runs FINAL;

-- Compact built-in spans segments and flush Materialized View checkpoints
OPTIMIZE TABLE spans;

-- Operator only: full LWW reconcile while read-time LWW dedup is on. Blocks the node for the
-- whole pass; issue it directly on one node at a time (the Coordinator refuses it).
OPTIMIZE TABLE spans FINAL;
```

---

### `VACUUM`

Reclaims disk space across the entire database (or a single specified table): compacts `.tseg`/`.ctseg` segments, physically purges rows marked by `.tdv` Roaring deletion vectors, compacts Eval LSM tombstones, rebuilds auxiliary indexes, and triggers S3 orphan garbage collection in Stateless S3 mode.

#### Syntax

<!-- illustrative -->
```text
VACUUM;
VACUUM [ TABLE ] [ <db>. ]<table_name>;
```

Plain `VACUUM` first runs the database-wide pass above, then compacts every custom table in turn. If any custom table fails to compact, for any reason (TTL-related or not), the other custom tables are still compacted, and the statement then returns an error naming each failed table (`VACUUM failed to compact custom table(s): ...`) instead of the result row. Compaction already done on spans and on the other tables is kept, not rolled back. `VACUUM TABLE <name>` compacts one table and returns that table's error directly.

#### Return Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `segments_compacted` | `Int64` | Number of columnar segments merged and rewritten. |
| `eval_ssts_compacted` | `Int64` | Number of Eval LSM SSTables compacted. |
| `indexes_rebuilt` | `Bool` | Whether auxiliary full-text/vector indexes were refreshed. |
| `merkle_reclaim` | `String` | Outcome of reclaiming erased Merkle payloads: `not_needed` (no purge pending), `reclaimed_local` (local packs rewritten without erased payloads), `paused` (merges paused), `deferred_detached` (cold segments or remote Eval SSTs not attached), `deferred_branch` (branches exist), `deferred_remote` (Merkle packs on an object store), `deferred_tape` (a tape-archived segment has no recorded payload hashes or no recorded `offload_hash`; see [tape inventories](../operations/backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives)), `deferred_changed` (state changed during the repack), `deferred_busy` (ingest writers, readers or a local integrity scrub stayed active). |

The reclaim reads span segments and evaluation rows (media assets and tracks, replay checkpoints, sensor frames) without holding the engine write lock, so ingest and queries continue during the scan and the pack rewrite. It takes the lock only to capture its inputs and to publish the new packs.

`VACUUM` succeeds when reclaim is deferred; the erased payload bytes stay on disk until a later `VACUUM` reports `reclaimed_local`. When Merkle packs live on an object store, `VACUUM` does not reclaim them, and a pending purge is reported as `deferred_remote` unless merges are paused, storage is detached or branches exist. When the local reclaim runs, a tape inventory (`tape_<segment-id>.refs`) that is corrupt, or whose digest file (`tape_<segment-id>.digest`) names a different segment, makes `VACUUM` fail with a corruption error and keeps the purge journal. Earlier builds ignore the digest file and read the same inventories, so `VACUUM` keeps working after a rollback to an earlier build.

A local integrity scrub (`VERIFY INTEGRITY`, `POST /api/v1/admin/scrub`, the background scrubber or `VERIFY COMPLIANCE`) holds the current Merkle packs until its local checks finish. A reclaim that cannot publish within its bounded retries reports `deferred_busy` and keeps the purge journal; run `VACUUM` again after the scrub. Existing backups, tape archives and exports can still contain the erased bytes even when stored under `<data_dir>`. Manage these copies and archived WAL under their own retention policies. A successful local sweep or integrity check does not certify their removal.

The purge journal is kept until a later `VACUUM` reclaims it. To clear a deferred outcome, run `SYSTEM START MERGES` (`paused`), attach the pending cold segments or remote Eval SSTs (`deferred_detached`), remove the branches (`deferred_branch`), or run `VACUUM` again (`deferred_busy`, `deferred_changed`). `deferred_remote` needs separate maintenance of the shared object store, because the segment manifest does not govern shared Merkle packs. For `deferred_tape`, **do not blindly restore the archive**. Older versions also labelled copy-only archives as offloaded, and a missing segment may have been superseded by compaction. While the purge is pending, `RESTORE FROM TAPE` refuses a segment without a matching offload record. The refusal is deliberate: a superseded copy can duplicate surviving rows and bring back deleted rows, so do not work around it. Follow the [tape inventory recovery procedure](../operations/backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives).

**Edge sync is not covered by user or trace erasure.** Chunks pushed to `POST /api/v1/edge/sync` can contain message or memory text. They are stored independently of the rows, including when sent in the same request. `DELETE USER`, `PURGE TRACE` and `VACUUM` do not remove these copies or their grants, and authorized callers, including admins, can still fetch them by hash. Do not sync these chunks into a database that must erase every copy by user or trace.

While a purge is pending, a read or a WAL page that references a possibly erased hash can trigger one full visibility scan. Empty and unrelated WAL pages skip it. The scan snapshots the memtable, Eval records and tape inventories under a read lock, then reads segments (including remote segments) and expands references outside the database lock. A WAL page that triggered a scan is read again afterwards, so a stale partial page is never exported. Concurrent first reads can each scan. If a conflicting invalidation arrives during the scan, the read fails with a retryable `ERR_RESOURCE_EXHAUSTED` instead of scanning again. Blob and image GETs return it as HTTP `429`. `GET /api/v1/media/<blake3_hex>` reports it as `404` and the WAL replication endpoint as `500`, so retry before treating the content as erased. New compaction edges and new or unchanged trace heads keep the scan result; replacing a trace head can invalidate it.

Publication briefly pauses new span batches while it copies, under the lock, the records appended since the snapshot and any earlier payloads they reuse. Budget for a second copy of local packs and indexes, an in-memory set of reachable hashes, and a longer publication pause under heavy concurrent writes.

A lagging WAL follower can still advance through an erased span: when a later purge record covers it, the leader sends only the span's identity, without its payload, and the follower then applies that purge. `VACUUM` does not erase data already copied into backups, tapes or archived WAL segments.

`DELETE USER`, `PURGE TRACE`, `DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE` rebuild span-sourced incremental materialized views and rollup views when they remove spans. `VACUUM` reclaims storage; it is not required to remove contributions from those views. Raw-span retention alone preserves aggregates and disables transparent rewrites against the expired data.

A stateless span delete flushes buffered spans first. It rewrites affected immutable segments, then publishes their replacements through the manifest. A reader must refresh the manifest to see the deletion. When the delete commits, the writer refreshes its manifest at once. That refresh, and every reader refresh that installs a newer manifest, evicts retired segment and text-index entries from the process's open handles, RAM range cache, local segment cache directory and any NVMe or block cache. The NVMe cache keeps its entries across restarts, so a stateless engine's first manifest install also drops every NVMe entry whose object that manifest does not reference, including entries for other objects that share the NVMe cache; those are fetched again on demand. When a stateless engine opens, it deletes the segment cache files (`seg_*.tseg` and their staging files) that an earlier process left at the top level of its local segment cache directory; for `trajectdb serve` that directory is `TRAJECTDB_STATELESS_CACHE_DIR`, by default `trajectdb-stateless-cache` under the system temp directory. Processes running at the same time should therefore each use their own directory. The objects themselves stay in the object store until orphan GC. Run `VACUUM` after the configured orphan grace period (minimum 60 seconds) and verify physical removal separately. This does not remove independent object-store versions, backups, other pods’ unrefreshed caches or archives. Stateless `DELETE USER` stops before mutation when linked scores may be present.

The process performing an erasure blocks reads of its span views until the rebuild succeeds. A local writer records the completed WAL position in `span_views.lsn` before removing `span_views.pending`, so a reopen does not rebuild again for erasures at or below that position. A rebuild that completes a retried or interrupted erasure keeps the earlier position, so a later writable open can rebuild again. A local erasure that matches no spans records only `span_erasure_ack.lsn`, unless a cold purge is deferred or an earlier rebuild in the same process kept the earlier position. A reopen then does not rebuild for that erasure, and it still replays earlier inserts that a failed view update missed. If rebuilding fails during startup after the marker is durable, base tables remain available and span views stay blocked. `GET /api/v1/admin/doctor` reports `span_view_rebuild_pending` and `span_view_rebuild_error`, the error code of the last failed rebuild in this process or null. A rebuild scan that needs more than 4,096 key partitions, or more than 1,048,576 distinct keys in one partition, fails with `ERR_RESOURCE_EXHAUSTED`. Repair the reported storage or capacity problem, then retry the deletion or reopen a writer. Recovery waits for detached cold storage to be attached. A read-only opener that sees pending recovery blocks those views without changing the checkpoints or marker. This is **not** a cross-pod read fence: other running stateless processes can retain older views. Quiesce other catalog writers and take readers out of service for erasure; reopen them after the writer finishes.

Stateless readers and writers can spill large winner scans to `<local_cache_dir>/.spill`. On Unix, each active scan holds an exclusive lock on its own directory, and opening a stateless engine removes only the scan directories that no process still holds. With an empty cache path, scans spill to the system temp directory, which the sweep skips. Spill files are encrypted only when at-rest encryption is enabled. On other platforms, remove abandoned spill directories only after stopping every process that uses the cache.

On upgrade, a writable open also rebuilds span views if a legacy span MV checkpoint has invalid coverage. Older checkpoints do not distinguish an erasure from other invalidations. This can change historical totals: the rebuild includes surviving spans from before view creation and excludes rows already expired from raw storage. A read-only opener waits for a writable upgrade and must then be reopened.

<!-- test -->
```sql
-- Full-database space reclamation after GDPR deletes. For stateless stores, observe GC grace first.
DELETE USER 'user_gdpr_request_99';
VACUUM;

-- Single-table vacuum on a custom table
VACUUM TABLE maintenance_runs;
```

---

### `FLUSH` & `COMPACT`

Low-level engine persistence commands for scripting and operational runbooks:

- **`FLUSH;`**: Flushes span memtables, custom-table memtables, Merkle-DAG chunks, Eval LSM memtables, Materialized View WAL checkpoints, and indexes to disk. In stateless S3 mode, `FLUSH` saves the rollup snapshot and then publishes the catalog bundle, which includes it. Plain span ingest that updates a rollup view also saves the snapshot and publishes the bundle after each such batch. LWW span ingest (for example `?dedup_span_id=1`) publishes the bundle per batch only when a span materialized view exists, and then saves the rollup snapshot first. With only rollup views, flush after LWW ingest before moving readers to a fresh process. While an erasure rebuild is pending, a published bundle keeps the previously published span view state, its seen-span history and rollups. It still publishes score and custom-table view updates, the view catalog and its DDL log, custom tables and dictionaries. Finish recovery before relying on span view definitions or state from another process. Returns `status = 'FLUSHED'`.
- **`COMPACT;`**: Compacts built-in `.tseg` segments and Eval LSM `.tsst` files immediately. Returns `(segments_compacted, eval_ssts_compacted)`.

<!-- test -->
```sql
FLUSH;
COMPACT;
```

---

## Integrity Verification (`CHECK TABLE` & `VERIFY INTEGRITY`)

### `CHECK TABLE`

Runs cryptographic integrity verification across every part of a table — checking CRC32C checksums and headers on every `.ctseg` segment, `.wal` frame, and `manifest.json` (for custom tables) or every `.tseg`, `.tidx`, and `.tdv` file (for `spans`).

#### Syntax

<!-- illustrative -->
```text
CHECK TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ];
```

#### Return Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `part_name` | `String` | Segment or WAL filename checked (e.g., `seg_00000001.ctseg`). |
| `is_passed` | `Bool` | `true` if all CRC32C/BLAKE3 checks passed; `false` on corruption. |
| `rows` | `Int64` | Row count recorded in the part header. |
| `bytes` | `Int64` | Physical file size in bytes. |
| `message` | `String` | `"OK"` or detailed diagnostic mismatch reason. |

<!-- test -->
```sql
CHECK TABLE spans;
CHECK TABLE maintenance_runs;
```

### `VERIFY INTEGRITY`

Runs the deep end-to-end bit-rot scrubber (`src/storage/scrubber.rs`) across the entire database — re-hashing every `.tseg` segment, every Merkle-DAG `chunks/` object with BLAKE3, and every Eval LSM `.tsst` file.

#### Return Columns

`healthy` (`Bool`), `segments` (`Int64`), `chunks_blake3` (`Int64`), `eval_ssts` (`Int64`), `corruptions` (`Int64`), plus a detailed ASCII report.

<!-- test -->
```sql
VERIFY INTEGRITY;
```

---

## `SYSTEM` Operational Controls

ClickHouse-compatible runtime administration commands for controlling background merges, flushing logs, reloading dictionaries, clearing caches, and synchronizing replicas without restarting the server.

| Statement | Behavior |
| :--- | :--- |
| **`SYSTEM FLUSH LOGS;`** | Flushes buffered query log entries, audit logs, and telemetry snapshots to disk immediately. |
| **`SYSTEM STOP MERGES [table];`** | Pauses background compaction merges on the entire node (useful during heavy bulk imports or incident forensics). The table argument is ignored. |
| **`SYSTEM START MERGES [table];`** | Resumes background compaction merges on the entire node. The table argument is ignored. |
| **`SYSTEM RELOAD DICTIONARIES;`** (or `RELOAD DICTIONARIES;`) | Reloads **all** registered ClickHouse dictionaries from their backing tables/files immediately. |
| **`SYSTEM RELOAD DICTIONARY <name>;`** | Reloads a single named dictionary (equivalent to `RELOAD DICTIONARY <name>;`). |
| **`SYSTEM COMPACT [table];`** | Triggers immediate synchronous compaction (all tables or a single named table). Without a table, a custom-table failure is handled as for plain `VACUUM`: every custom table is attempted, then the statement fails with an error naming each failed table, and work done on the others is kept. |
| **`SYSTEM DROP [MARK \| UNCOMPRESSED \| QUERY \| COMPILED \| EXPRESSION] CACHE;`** | Evicts the in-memory block/mark cache and query result cache to reclaim RAM or benchmark cold reads. |
| **`SYSTEM SYNC REPLICA [table];`** | Flushes local state and syncs the stateless S3 catalog if configured. It does not wait for followers and cannot serve as a failover barrier. |

<!-- test -->
```sql
-- Pause background merges during a large historical backfill
SYSTEM STOP MERGES;
-- Check the node-wide pause before resuming
-- expect [{"name":"merges_paused","value":"true"}]
SELECT name, value FROM system.settings WHERE name = 'merges_paused';
-- ... run bulk ingestion ...
SYSTEM START MERGES;
-- expect [{"name":"merges_paused","value":"false"}]
SELECT name, value FROM system.settings WHERE name = 'merges_paused';
SYSTEM COMPACT maintenance_runs;

-- Refresh dictionaries and clear caches
SYSTEM RELOAD DICTIONARIES;
SYSTEM DROP MARK CACHE;
SYSTEM FLUSH LOGS;
SYSTEM SYNC REPLICA;
```

---

## Active Query Management (`SHOW PROCESSES` & `KILL QUERY`)

Monitor currently executing queries and cancel runaway or expensive queries cleanly via `query_id`. The executor sets the cancellation flag without waiting for completion. It returns `CANCELLED` or `NOT_FOUND`.

### Syntax

<!-- illustrative -->
```text
SHOW PROCESSES;

SELECT query_id, user, elapsed, query
FROM system.processes
ORDER BY elapsed DESC;

KILL QUERY [ ON CLUSTER <cluster> ] [ WHERE query_id = ] '<query_id>' [ SYNC | ASYNC | TEST ];
```

!!! danger "TEST is a real cancellation"
    `TEST` follows the asynchronous cancellation path. The parser ignores the left-hand column name in `WHERE` and uses the right-hand value as the query ID. Never use this statement for a dry run.

### Example

<!-- illustrative -->
```text
-- 1. Identify long-running queries
SELECT query_id, user, elapsed, query
FROM system.processes
WHERE elapsed > 10.0;

-- 2. Cancel a runaway query immediately
KILL QUERY WHERE query_id = 'q_9f3a8c12e4b01928';
```

The tested example targets a deliberately absent example ID. It should return `NOT_FOUND`.

<!-- test -->
```sql
SHOW PROCESSES;
SELECT query_id, user, elapsed, query FROM system.processes ORDER BY elapsed DESC;
-- expect [{"query_id":"doc-example-absent","status":"NOT_FOUND"}]
KILL QUERY WHERE query_id = 'doc-example-absent' ASYNC;
```

!!! note "Graceful Cooperative Cancellation"
    `KILL QUERY` trips the query's atomic cancellation token (`QueryExecutionContext`), so segment scans, aggregations, and joins abort at their next cancellation check without corrupting state or holding locks. An operator must check its cancellation token before it can stop, so a successful cancellation request does not establish how quickly a running query will stop.

---

## Backup, Restore, PITR & Cold Tape Archival

!!! warning "Server-side file paths"
    SQL backup, tape and PITR paths refer to the server's filesystem. Set `--copy-allowed-dir DIR` (or `TRAJECTDB_COPY_ALLOWED_DIR`) on `trajectdb serve` to confine paths inside that root. When `copy_allowed_dir` is unset, paths must resolve inside `<data_dir>/backups`. Traversal (`..`), hidden dotfile names and the active storage root as a destination are always rejected. The illustrative `/mnt/...` and `/var/lib/...` paths below assume an allowed root that covers them. Restrict administrative access, run under a dedicated OS account and use fresh destinations outside live storage.

### Unified Atomic BLAKE3 `BACKUP TO` & CLI Restore

`BACKUP TO` flushes all span memtables, custom `.ctseg` tables, and incremental Materialized View states before writing a single BLAKE3-verified snapshot covering WAL, `.tseg`/`.tdv`/`.tidx`, Merkle `chunks/`, `.thnsw` vector indexes, `eval_lsm`, RBAC/KMS `envelopes.json`, `custom_tables/`, `mv_states/`, `dictionaries/`, `builtin_schema_extensions.json`, `schema_migrations.json`, and `databases.json`. Use a different empty destination for each backup.

To verify or restore a BLAKE3 directory backup safely without racing live writers, use `trajectdb verify-backup` and `trajectdb restore` (which verify every BLAKE3 file checksum **before** mutating the target directory and clean stale files atomically). Verify the backup before restoring into a fresh directory. The CLI destination flag is `--data-dir`.

#### Syntax

<!-- illustrative -->
```text
-- Online hot consistent SQL backup
BACKUP TO '<target_dir>';
```

<!-- illustrative -->
```text
# Offline BLAKE3 verification and atomic restore via CLI
trajectdb verify-backup --backup /mnt/backups/trajectdb_2026_01_15
trajectdb restore --backup /mnt/backups/trajectdb_2026_01_15 --data-dir /var/lib/trajectdb
```

#### `BACKUP TO` Return Columns

`backup_dir` (`String`), `files_copied` (`Int64`), `total_bytes` (`Int64`).

<!-- illustrative -->
```text
BACKUP TO '/mnt/backups/trajectdb_2026_01_15';
```

### Point-in-Time Recovery (`RESTORE PITR`)

Replays archived WAL segments from a source backup/archive directory into a target recovery directory up to an exact Log Sequence Number (`LSN`):

<!-- illustrative -->
```text
RESTORE PITR '/var/lib/trajectdb' TO '/var/lib/trajectdb_recovered' LSN 42000;
```

`RESTORE PITR` replays the main write-ahead log through the requested LSN. Full replay needs every record from LSN 1 through that LSN. After archive pruning, a target at or after `pitr_base/base.lsn` starts from that copy instead and needs the continuous WAL after it. Either way the payloads the restored rows reference must still be in the source's `chunks/`. The archive limits are `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` and `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`. Check `notes` and `excluded` in the result because custom MergeTree tables have separate logs and need a full backup. See [recovery limits](../operations/backup-restore-pitr.md#point-in-time-recovery-limits) and the main WAL recovery tests for [replay after flushes and pruning](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra60_restore_pitr.rs) and [exact prefixes and span deletes](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra60_pitr.rs).

The tested example uses a single synthetic span in a new offline database. Verify that both the full restore and the recovery at LSN 1 return one row. The command prints the scratch directory so you can inspect the copies.

Local SQL resolves backup, tape and PITR paths under the executing database's `backups/` directory. The example therefore places the PITR source and destination side by side under the admin database's `backups/` directory, here `$scratch/admin/backups/`. On a server with `--copy-allowed-dir`, use that configured directory for both paths. The `verify-backup` and `restore` CLI commands take local filesystem paths instead.

<!-- test -->
```bash
set -eo pipefail
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tdb-maintenance.XXXXXXXX")
src="$scratch/admin/backups/source"
snap="$src/backups/snapshot"
printf '%s\n' '{"trace_id":"11111111111111111111111111111111","span_id":"2222222222222222","name":"backup-example"}' > "$scratch/spans.jsonl"
trajectdb ingest --data "$src" --file "$scratch/spans.jsonl"
trajectdb query --data-dir "$src" "BACKUP TO '$snap'"
trajectdb verify-backup --backup "$snap"
trajectdb restore --backup "$snap" --data-dir "$scratch/restored"
restored_count=$(trajectdb query --data-dir "$scratch/restored" --format tsv "SELECT count(*) AS restored_count FROM spans" | tail -n 1)
echo "restored_count=$restored_count"
test "$restored_count" = 1
trajectdb query --data-dir "$scratch/admin" "RESTORE PITR '$src' TO '$scratch/admin/backups/recovered' LSN 1"
recovered_count=$(trajectdb query --data-dir "$scratch/admin/backups/recovered" --format tsv "SELECT count(*) AS recovered_count FROM spans" | tail -n 1)
echo "recovered_count=$recovered_count"
test "$recovered_count" = 1
```

### Sequential Cold Tape Archival & Retention (`ARCHIVE TO TAPE`, `RESTORE FROM TAPE`, `APPLY RETENTION`)

Offload aged segments into WORM `.ttape` archives with per-entry CRC32C + BLAKE3 verification, restore directly back to hot storage, or run configured lifecycle retention policies (`Hot -> Warm -> Cold -> Tape -> Expired`):

<!-- illustrative -->
```text
-- Inspect current hot/warm/cold/tape tier placement
SHOW TIERS;

-- Archive segments older than a nanosecond timestamp and offload local hot copies
ARCHIVE TO TAPE '/mnt/archive/2026_q1.ttape' BEFORE 1759276800000000000 OFFLOAD;

-- Restore archived segments back to active storage
RESTORE FROM TAPE '/mnt/archive/2026_q1.ttape';

-- Enforce configured Hot -> Warm -> Cold -> Expired retention policy
APPLY RETENTION;
```

Use `ARCHIVE TO TAPE` with a new destination. The optional `BEFORE` argument takes a nanosecond timestamp. `OFFLOAD` removes hot copies, so the tested example omits it. Use a separate destination database when inspecting a restored tape.

<!-- test -->
```bash
set -eo pipefail
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tdb-maintenance.XXXXXXXX")
src="$scratch/restored/backups/source"
tape="$src/backups/sample.ttape"
printf '%s\n' '{"trace_id":"11111111111111111111111111111111","span_id":"2222222222222222","name":"tape-example"}' > "$scratch/spans.jsonl"
trajectdb ingest --data "$src" --file "$scratch/spans.jsonl"
trajectdb query --data-dir "$src" "FLUSH"
trajectdb query --data-dir "$src" "ARCHIVE TO TAPE '$tape'"
trajectdb query --data-dir "$scratch/restored" "RESTORE FROM TAPE '$tape'"
tape_count=$(trajectdb query --data-dir "$scratch/restored" --format tsv "SELECT count(*) AS tape_count FROM spans" | tail -n 1)
echo "tape_count=$tape_count"
test "$tape_count" = 1
```

`SHOW TIERS` inspects placement. `APPLY RETENTION` runs configured lifecycle policies and can remove data.

Tape commands require a persistent local segment store, not stateless S3. `ARCHIVE TO TAPE` replaces partially deleted local segments with live-only segments under new IDs even without `OFFLOAD`. A branch pin that prevents reclamation causes an error before tape creation. `RESTORE FROM TAPE` checks recorded user and trace erasures against each newly registered segment's minimum local WAL position. This can hide later rows in mixed segments and cannot reliably match erasures across databases. A live `chunks/` file that diverges from its tape copy fails the restore before anything is written, except a KMS-rotated `compaction_edges.log` that still contains the tape's edges. If the Merkle index cannot be rebuilt after chunk files were written, the database becomes read-only until restart. See [tape restore and erasure history](../operations/backup-restore-pitr.md).

A purge does not scan offloaded segments; the erasure history applies to them on restore. `OFFLOAD` and retention offloads record the payloads each offloaded segment references, so a local Merkle repack keeps them until the segment is restored. While a purge is pending, or after the local Merkle store has been rewritten, `RESTORE FROM TAPE` accepts only segments still recorded as offloaded whose bytes match the recorded offload, and it does not reinstall the tape's chunk files. See [offload and purge](../operations/backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives).

See [Backup, Restore & PITR](../operations/backup-restore-pitr.md) and [Maintenance & Compaction](../operations/maintenance-and-compaction.md) for production automation and disaster-recovery runbooks.

---

## Statistics & Query Plan Inspection (`STATS`, `ANALYZE TABLE`, `EXPLAIN`)

### `STATS` & `ANALYZE TABLE`

- **`STATS;`**: Returns key-value engine telemetry metrics (`metric`, `value`) including span counts, segment counts, memory usage, Merkle-DAG dedup ratio, and cache hit counters.
- **`ANALYZE TABLE <table>;`**: Profiles every column of `<table>` (row count, null count, distinct count, min/max values) and updates the `table_stats` (`pg_stats`) catalog table.

<!-- test -->
```sql
STATS;
ANALYZE TABLE spans;
SELECT column_name, row_count, null_count, distinct_count, min_val, max_val
FROM table_stats
WHERE table_name = 'spans';
```

### `EXPLAIN` & `EXPLAIN ANALYZE`

Inspect the query planner's predicate-pushdown decisions — including exact `.tseg` segment pruning via min/max zonemaps, Split-Block Bloom filters, trigram Blooms, shredded `SA02` subcolumns, BM25 FST, HNSW vector index, and trajectory matcher.

- **`EXPLAIN <stmt>`**: Builds and renders the plan without executing the query (still enforces RBAC table access checks).
- **`EXPLAIN ANALYZE <stmt>`**: Renders the plan, executes the query, and appends actual wall-clock runtime (`elapsed_ms`), `rows_returned`, `segments_scanned`, and `segments_pruned`.

<!-- test -->
```sql
EXPLAIN ANALYZE
SELECT
    attributes->'tenant.region' AS region,
    COUNT(*) AS calls,
    P95(duration_ms) AS p95_ms
FROM spans
WHERE project_id = 'acme_prod'
  AND model = 'claude-sonnet-4'
  AND start_ns >= 1740000000000000000
  AND duration_ms >= 250
GROUP BY attributes->'tenant.region';
```

Example output (the counts and timing depend on your data):

<!-- illustrative -->
```text
QueryPlan(table=spans)
  Segments: total=48, pruned_by_zonemap_or_bloom=45, scanned=3
  FastPath: columnar_projection=true, shredded_attr_subcolumns=true
  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false
  Filter.model = 'claude-sonnet-4'
  ActualExecution: elapsed_ms=2.418, rows_returned=4, segments_scanned=3, segments_pruned=45
```

Non-admin and RLS-scoped roles see `redacted` in place of the segment counts.

!!! tip "Diagnosing Slow Queries"
    Check `FastPath: columnar_projection=true` and `pruned_by_zonemap_or_bloom` in `EXPLAIN ANALYZE`. Queries that filter on `project_id`, `trace_id`, `user_id`, `model`, `tool_name`, `start_ns`, `duration_ms`, `cost_usd`, or `attributes->'key'` can prune cold segments without decoding payload bytes. Inspect the returned segment counts and plan on your own workload. Pruning depends on the predicate and physical distribution of values.

---

## Limits

A compaction can expire matching rows across the whole table. Validate recovery on a separate copy before destructive operations.

## Not supported

There is no `KILL QUERY` dry run or follower catch-up barrier in `SYSTEM SYNC REPLICA`.

## See Also

- [Maintenance & Compaction Operations Guide](../operations/maintenance-and-compaction.md)
- [Backup, Restore & PITR Operations Guide](../operations/backup-restore-pitr.md)
- [System Tables Reference](../reference/system-tables.md)
- [CLI Reference](../interfaces/cli-reference.md)
