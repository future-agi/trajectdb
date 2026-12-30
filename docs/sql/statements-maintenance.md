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
OPTIMIZE TABLE [ <db>. ]<table_name> [ ON CLUSTER <cluster> ] [ PARTITION <p> ] [ FINAL [ CLEANUP ] ] [ DEDUPLICATE [ BY <cols> ] ] [ SETTINGS ... ];
```

`CLEANUP` also drops the winning delete row of each key. It needs `FINAL`, a `ReplacingMergeTree` with a delete column and the table setting `allow_experimental_replacing_merge_with_cleanup = 1`; otherwise the statement is refused (see [Table engines](../reference/table-engines.md)).

!!! danger "Plan for the whole table"
    The parser accepts `PARTITION` and `DEDUPLICATE BY` but discards the partition expression and the column list, so `OPTIMIZE TABLE name [FINAL]` is the effective form. Execution uses the table engine's merge rules. Matching [custom TTL rules](../reference/table-engines.md) can delete rows across partitions.

| Target | Action Performed |
| :--- | :--- |
| `spans` | Flushes active span memtable, runs `.tseg` segment compaction + `.tdv` deletion reclamation, compacts Eval LSM SSTables, and checkpoints MV states. This (without `FINAL`) is the routine form. With `FINAL`, while read-time LWW dedup is on, runs the blocking operator full LWW reconcile over every hot segment instead. It must be issued directly on each node, one node at a time: the Coordinator refuses it, and a Multi-Raft replicated apply runs the ordinary compaction instead (see [Read-Time LWW Dedup and the Full Reconcile](../operations/maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile)). |
| Custom `.ctseg` table | Flushes memtable to `.ctseg`, merges segments via `compact_table` (applying LWW dedup when `FINAL` is specified, keeping the winning delete row of each `ReplacingMergeTree` key unless `CLEANUP` is given), reclaims dropped column bytes, and checkpoints MV states. |

<!-- illustrative -->
```text
-- Compact a custom ReplacingMergeTree table and collapse superseded LWW versions
-- (the winning delete row of each key is kept, and CLEANUP drops it)
OPTIMIZE TABLE customer_eval_runs FINAL;
```

The tested example below creates its own sample table, `maintenance_runs`, and uses it in place of `customer_eval_runs` throughout this page.

<!-- test -->
```sql
CREATE TABLE maintenance_runs (id Int64, revision UInt64)
ENGINE = ReplacingMergeTree(revision) ORDER BY id;
INSERT INTO maintenance_runs VALUES (1,1), (1,2);
-- Compact a custom ReplacingMergeTree table and collapse superseded LWW versions
-- (the winning delete row of each key is kept, and CLEANUP drops it)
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

On a single server and in Multi-Raft log entries below apply level 3, plain `VACUUM` first runs the database-wide pass above, then compacts every custom table in turn. If any custom table fails to compact, for any reason (TTL-related or not), the other custom tables are still compacted, and the statement then returns an error naming each failed table (`VACUUM failed to compact custom table(s): ...`) instead of the result row. Compaction already done on spans and on the other tables is kept, not rolled back. Inside a Multi-Raft log entry at apply level 3 (`LEVEL_COMPACTION_NODE_FAULT_HALTS`), plain `VACUUM` compacts custom tables before running the database-wide pass: if a custom table hits a node-local fault (any error other than a deterministic client, codec, or corruption error), `VACUUM` stops immediately and returns a storage error without running the database-wide pass so the replica halts apply instead of recording a client error and diverging, and retries wait for repair or a leader snapshot without repeating the database-wide pass; if custom tables fail only with deterministic client, codec, or corruption errors, the remaining tables and the database-wide pass still run before returning `VACUUM failed to compact custom table(s): ...`. `VACUUM TABLE <name>` compacts one table and returns that table's error directly. At apply level 3, plain `VACUUM` and `SYSTEM COMPACT` need free disk space to rewrite the largest custom table. If every server's disk is full, all servers stop at this step; enlarge one server's disk first so it finishes the step and repairs the others. A damaged custom-table file on one server is recorded rather than repaired by plain `VACUUM`. Run `VACUUM TABLE <name>` to halt that server so the leader repairs it.

#### Return Columns

| Column | Type | Description |
| :--- | :--- | :--- |
| `segments_compacted` | `Int64` | Number of columnar segments merged and rewritten. |
| `eval_ssts_compacted` | `Int64` | Number of Eval LSM SSTables compacted. |
| `indexes_rebuilt` | `Bool` | Whether auxiliary full-text/vector indexes were refreshed (`true` also when bucket-only or pending cold segments are present and existing indexes are preserved in place). |
| `merkle_reclaim` | `String` | Outcome of reclaiming erased, expired or superseded LWW Merkle payloads: `not_needed` (no pending purge and no eligible expired or superseded payloads), `reclaimed_local` (local packs rewritten without erased or reclaimed superseded payloads), `paused` (merges paused), `deferred_detached` (cold segments or remote Eval SSTs not attached), `deferred_branch` (branches exist), `deferred_remote` (Merkle packs on an object store), `deferred_tape` (a tape-archived segment has no recorded payload hashes or no recorded `offload_hash`; see [tape inventories](../operations/backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives)), `deferred_changed` (state changed during the repack), `deferred_busy` (ingest writers, readers or a local integrity scrub stayed active). |

When segments lie only in an object-store bucket (mounted cold-remote segments or detached pending cold segments), `VACUUM` no longer rebuilds secondary indexes from local files or detaches an attached remote `.tivf` index (except that while the multimodal synthetic-ID stamp is missing, the in-place vector-preserving rebuild runs first and can still detach a remote `.tivf` when deletes or updates must be excluded, as before): it preserves the existing HNSW/full-text indexes, leaves a remote `.tivf` attached and masked, checkpoints LWW tombstones, restores living higher-version spans above active delete marks into the IVF delta, compacts a local `.tivf` for existing exclusions and active LWW delete marks, and persists the updated index and delta state. Before doing so, when all bucket files are mounted, `VACUUM` reads the ID columns of all mounted files (bucket files included) once outside the engine lock to sweep leftover IDs that no longer have a surviving row from HNSW and full-text indexes; if any file cannot be read or cold segments are detached, that leftover sweep is skipped and logged. The sweep does not change `.tivf` (neither the file nor its masks nor its exclusion journals) and never detaches a remote `.tivf`: a span moved to tape leaves HNSW at the next `VACUUM` and stays in `.tivf`, as before, and vectors of expired spans left behind by a crash under `v1.13.2` or at apply level 1 or 2 stay in `.tivf` until a new `.tivf` is built.

The reclaim reads span segments, evaluation rows (media assets and tracks, replay checkpoints, sensor frames), and—for routine LWW reclamation and any deferred one-time legacy upload migration—retained WAL/archive (`TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`, default `4,096` segments, and `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES`, default `512 MiB`), `pitr_base/`, local backup, `legacy_uploads.refs`, and `media_acl.json` references without holding the engine write lock, so ingest and queries continue during the scan, any off-lock legacy migration or delta scan for concurrent writes, and the pack rewrite. It takes the lock only to capture its inputs (including snapshot handles), to install the O(1) dropped-hash watch across all write paths during the delta scan, and to verify and publish the new packs (updating the fixed-size `lww_reclaim.epoch` and `lww_reclaim.seal` metadata in O(1)).

`VACUUM` succeeds when reclaim is deferred; the erased payload bytes stay on disk until a later `VACUUM` reports `reclaimed_local`. When Merkle packs live on an object store, `VACUUM` does not reclaim them, and a pending purge is reported as `deferred_remote` unless merges are paused, storage is detached or branches exist. The erased payload bytes then stay in those pack objects: several writers can share the packs under one prefix, and the references one node holds cannot show that a chunk is unused, so no node deletes or rewrites them. If you remove such objects yourself in a bucket with versioning enabled, the bucket keeps each deleted or overwritten object as a noncurrent version until a lifecycle rule with `NoncurrentVersionExpiration`, or a delete of that specific version, removes it. When the local reclaim runs, a tape inventory (`tape_<segment-id>.refs`) that is corrupt, or whose digest file (`tape_<segment-id>.digest`) names a different segment, makes `VACUUM` fail with a corruption error and keeps the purge journal. Earlier builds ignore the digest file and read the same inventories, so `VACUUM` keeps working after a rollback to an earlier build.

A sample S3 lifecycle configuration that removes noncurrent versions under the Merkle pack prefix one day after they become noncurrent (replace `<prefix>` with the node's `--object-store-prefix` without leading or trailing `/`, or `trajectdb` when it is empty; the packs live under `<prefix>/merkle/packs/`):

<!-- illustrative -->
```text
{
  "Rules": [
    {
      "ID": "expire-noncurrent-merkle-packs",
      "Filter": { "Prefix": "<prefix>/merkle/packs/" },
      "Status": "Enabled",
      "NoncurrentVersionExpiration": { "NoncurrentDays": 1 }
    }
  ]
}
```

The rule acts only on versions that are already noncurrent; it never deletes a current pack object. A current `pack_<id>.tpak` or `pack_<id>.tidx` object can still hold chunks that other rows reference, and removing it makes those payloads unreadable on every node that shares the prefix.

A local integrity scrub (`VERIFY INTEGRITY`, `POST /api/v1/admin/scrub`, the background scrubber or `VERIFY COMPLIANCE`) holds the current Merkle packs until its local checks finish. A reclaim that cannot publish within its bounded retries reports `deferred_busy` and keeps the purge journal; run `VACUUM` again after the scrub. Existing backups, tape archives and exports can still contain the erased bytes even when stored under `<data_dir>`. Manage these copies and archived WAL under their own retention policies. A successful local sweep or integrity check does not certify their removal.

The purge journal is kept until a later `VACUUM` reclaims it. To clear a deferred outcome, run `SYSTEM START MERGES` (`paused`), attach the pending cold segments or remote Eval SSTs (`deferred_detached`), remove the branches (`deferred_branch`), or run `VACUUM` again (`deferred_busy`, `deferred_changed`). `deferred_remote` needs separate maintenance of the shared object store, because the segment manifest does not govern shared Merkle packs. For `deferred_tape`, **do not blindly restore the archive**. Older versions also labelled copy-only archives as offloaded, and a missing segment may have been superseded by compaction. While the purge is pending, `RESTORE FROM TAPE` refuses any segment without a matching offload record—except, on a single server whose folder never belonged to a cluster shard, outside a replicated cluster log entry, one that is already mounted locally at the same file name with identical on-disk bytes (left untouched with its deletion vector). The refusal is deliberate: a superseded copy can duplicate surviving rows and bring back deleted rows, so do not work around it. Follow the [tape inventory recovery procedure](../operations/backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives).

**Edge sync and user erasure.** Chunks pushed to `POST /api/v1/edge/sync` can contain message or memory text. They are stored independently of the rows, including when sent in the same request. When a push can be attributed to one user, its chunks are recorded under that user: the request's top-level `user_id`, otherwise the caller's `user_id` scope. The user is never taken from the pushed spans or memories. A caller scoped to one `user_id` cannot attribute chunks to another user; through a coordinator with Multi-Raft shards, such a push is refused before it is replicated. `DELETE USER` with that exact `user_id` then erases those chunks, unless another user's push, a standalone upload or a remaining row still references the same bytes, and `VACUUM` reclaims them. Chunks from a push that cannot be attributed to one user are standalone uploads: `DELETE USER`, `PURGE TRACE` and `VACUUM` do not remove them, and authorized callers, including admins, can still fetch them by hash. `PURGE TRACE` does not remove pushed chunks that no remaining row references, and the read grants recorded for pushed chunks are not revoked. Chunks pushed before this behaviour was added stay standalone uploads. Do not push chunks that cannot be attributed to a user into a database that must erase every copy by user or trace.

**Raw images and user erasure.** An image uploaded to `POST /api/v1/media/image` with a `user_id` or `trace_id`, or by a caller scoped to one `user_id`, is recorded as a media asset row of that user and trace (`modality` `SCREENSHOT`, `mime_type` `application/x-trajectdb-raw-image`). `DELETE USER` and `PURGE TRACE` remove the row and erase the image, unless another media asset, a standalone upload or a remaining row references the same bytes, and `VACUUM` reclaims it. Images uploaded without a `user_id` or `trace_id` are standalone uploads and are not covered by `DELETE USER` or `PURGE TRACE`; neither are images uploaded before this behaviour was added. During a rolling upgrade of Multi-Raft shards, a shard leader on this release refuses image uploads with an owner and edge-sync pushes with attributed chunks, with a retryable `ERR_RESOURCE_EXHAUSTED` error, while any replica it has heard from runs an earlier version. Replicas record such an owner only for entries that a leader on this release marked when it proposed them, so an upload or push logged by a leader on an earlier version stays a standalone upload on every replica. A replica that was down or not yet heard from and rejoins on an earlier version still keeps such images and pushed chunks as standalone uploads; see *Replicas that are away during a Multi-Raft mixed-version window* in [upgrades](../operations/upgrades.md).

**Blob uploads and user erasure.** A blob uploaded to `POST /api/v1/blobs` is a standalone upload: `DELETE USER`, `PURGE TRACE` and `VACUUM` do not remove it, and authorized callers, including admins, can still fetch it by hash. Do not upload user content there in a database that must erase every copy by user or trace.

While a purge is pending, a read or a WAL page that references a possibly erased hash can trigger one full visibility scan. Empty and unrelated WAL pages skip it. The scan snapshots the memtable, Eval records and tape inventories under a read lock, then reads segments (including remote segments) and expands references outside the database lock. A WAL page that triggered a scan is read again afterwards, so a stale partial page is never exported. Concurrent first reads can each scan. If a conflicting invalidation arrives during the scan, the read fails with a retryable `ERR_RESOURCE_EXHAUSTED` instead of scanning again. Blob and image GETs return it as HTTP `429`. `GET /api/v1/media/<blake3_hex>` reports it as `404` and the WAL replication endpoint as `500`, so retry before treating the content as erased. New compaction edges and new or unchanged trace heads keep the scan result; replacing a trace head can invalidate it.

Publication briefly pauses new span batches while it copies, under the lock, the records appended since the snapshot and any earlier payloads they reuse. Budget for a second copy of local packs and indexes, an in-memory set of reachable hashes, and a longer publication pause under heavy concurrent writes.

A lagging WAL follower can still advance through an erased span: when a later purge record covers it, the leader sends only the span's identity, without its payload, and the follower then applies that purge. `VACUUM` does not erase data already copied into backups, tapes or archived WAL segments.

`DELETE USER`, `PURGE TRACE`, `DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE` rebuild span-sourced incremental materialized views and rollup views when they remove spans from main. `VACUUM` reclaims storage; it is not required to remove contributions from those views. Raw-span retention alone preserves aggregates and disables transparent rewrites against the expired data.

A stateless span delete flushes buffered spans first. It rewrites affected immutable segments, then publishes their replacements through the manifest. A reader must refresh the manifest to see the deletion. When the delete commits, the writer refreshes its manifest at once. That refresh, and every reader refresh that installs a newer manifest, evicts retired segment and text-index entries from the process's open handles, RAM range cache, local segment cache directory and any NVMe or block cache. The NVMe cache keeps its entries across restarts, so a stateless engine's first manifest install also drops every NVMe entry whose object that manifest does not reference, including entries for other objects that share the NVMe cache; those are fetched again on demand. When a stateless engine opens, it deletes the segment cache files (`seg_*.tseg` and their staging files) that an earlier process left at the top level of its local segment cache directory; for `trajectdb serve` that directory is `TRAJECTDB_STATELESS_CACHE_DIR`, by default `trajectdb-stateless-cache` under the system temp directory. Processes running at the same time should therefore each use their own directory. The objects themselves stay in the object store until orphan GC. Run `VACUUM` after the configured orphan grace period (minimum 60 seconds) and verify physical removal separately. On a prefix switched to the [queued manifest format](../operations/maintenance-and-compaction.md), compaction inputs retired before the delete can also hold the deleted rows; `VACUUM` deletes them once the larger of the pod's grace and the grace recorded in the manifest has passed since their retirement. This does not remove independent object-store versions, backups, other pods’ unrefreshed caches or archives. Stateless `DELETE USER` stops before mutation when linked scores may be present. Rollup record runs, aggregate pages and the rollup snapshot (`streaming/incremental_mvs.timv`) are stored as objects under `stateless_state/state_blobs/` and hold group-key values such as `user_id`. When an erasure rebuilds the rollup views, the catalog publish of the rebuilt state deletes every such object that the new bundle no longer lists, including objects retired earlier and still within the grace period. An object uploaded by a process that stopped before it published a bundle listing that object is listed nowhere; `VACUUM` deletes it once the object store reports it older than the orphan grace period, and keeps an object whose age the store cannot report.

The process performing an erasure blocks reads of its span views until the rebuild succeeds. A local writer records the completed WAL position in `span_views.lsn` before removing `span_views.pending`, so a reopen does not rebuild again for erasures at or below that position. A rebuild that completes a retried or interrupted erasure keeps the earlier position, so a later writable open can rebuild again. A local erasure that matches no spans on main records only `span_erasure_ack.lsn`, unless a cold purge is deferred or an earlier rebuild in the same process kept the earlier position. A reopen then does not rebuild for that erasure, and it still replays earlier inserts that a failed view update missed. If rebuilding fails during startup after the marker is durable, base tables remain available and span views stay blocked. `GET /api/v1/admin/doctor` reports `span_view_rebuild_pending` and `span_view_rebuild_error`, the error code of the last failed rebuild in this process or null. A rebuild scan that needs more than 4,096 key partitions, or more than 1,048,576 distinct keys in one partition, fails with `ERR_RESOURCE_EXHAUSTED`. Large rollup views spill per-span records to disk in `streaming/incremental_mvs.runs/` as the rebuild scans and merge runs as they accumulate, so budget free disk space for the rebuilt runs alongside existing ones until the rebuild completes and removes replaced files. Repair the reported storage or capacity problem, then retry the deletion or reopen a writer. Recovery waits for detached cold storage to be attached. A read-only opener that sees pending recovery blocks those views without changing the checkpoints or marker. This is **not** a cross-pod read fence: other running stateless processes can retain older views. Quiesce other catalog writers and take readers out of service for erasure; reopen them after the writer finishes.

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

- **`FLUSH;`**: Flushes span memtables, custom-table memtables, Merkle-DAG chunks, Eval LSM memtables, Materialized View WAL checkpoints, and indexes to disk. In stateless S3 mode, `FLUSH` takes a rollup checkpoint, which saves the rollup snapshot together with the list of committed span segments it holds, and then publishes the catalog bundle, which includes both. Span ingest, plain or LWW (for example `?dedup_span_id=1`), that updates a rollup view also takes a checkpoint after every 64th such batch, after such a batch once 30 seconds have passed since the last checkpoint, and after the first such batch in a process that did not restore a checkpoint at open. Once a published bundle carries the segment list, batches between checkpoints do not save the snapshot or publish the bundle for the rollups (until then each such batch does), and a fresh writable process restores the last checkpoint and feeds the rollup views the segments committed after it. A read-only process feeds no segment, so it serves the rollup totals of the last published checkpoint. When a span materialized view exists, each batch still publishes the bundle, and LWW span ingest saves the rollup snapshot first. Restored rollup totals are exact with a single writer pod per object-store prefix and `sync` durability; see [rollup views](statements-ddl.md#streaming-rollup-views). A pod whose checkpoint finds span segments added by another process lists no new segments for the rest of its life and publishes the rollup snapshot with each batch again, and a failed ingest-path checkpoint is due again 5 seconds later or after 64 more such batches, whichever comes first. While an erasure rebuild is pending, a published bundle keeps the previously published span view state, its seen-span history and rollups. It still publishes score and custom-table view updates, the view catalog and its DDL log, custom tables and dictionaries. Finish recovery before relying on span view definitions or state from another process. In local and object-store-primary modes, unlike `SYSTEM FLUSH LOGS` (which ignores materialized-view and custom-table flush errors), `FLUSH` returns an error if flushing materialized-view checkpoints or custom-table memtables fails. Returns `status = 'FLUSHED'`.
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
| **`SYSTEM COMPACT [table];`** | Triggers immediate synchronous compaction (all tables or a single named table). Naming a built-in table, a relational table or a view compacts the built-in stores that hold it. A name that matches no table returns `NotFound`, except inside a Multi-Raft log entry, which compacts the built-in stores for any name. Without a table, custom-table compaction follows the same order and error rules as plain `VACUUM`: on a single server or below apply level 3 every custom table is attempted after the database-wide pass and any errors are combined into one client error while keeping completed work, whereas inside a Multi-Raft log entry at apply level 3 (`LEVEL_COMPACTION_NODE_FAULT_HALTS`) custom tables run first and a node-local fault stops immediately with a storage error so the replica halts apply without running the database-wide pass. |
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

On a standalone server, `SHOW PROCESSLIST` (alias `SHOW PROCESSES`) and
`KILL QUERY` work while a span writer holds the store lock. Use an existing
PostgreSQL session because a new login may wait for that writer. A superuser
or admin without row-level policies can use these commands, including
`EXPLAIN ANALYZE KILL QUERY`, in a `BEGIN READ ONLY` transaction. The server
checks the current grants and policies. If it cannot refresh them within
200 ms, retry when the store is available. The audit log records the command
even when a busy store prevents an entry in `query_log`.

A local `DELETE FROM spans WHERE name = 'example'` can stop during its
predicate scan, before it saves the deletion plan. Once the plan is being
saved the operation finishes. Do not rely on cancellation for an applied
replication entry, `OPTIMIZE TABLE spans FINAL`, `ALTER TABLE spans DELETE WHERE`,
or the direct `trace_id` or `user_id` deletion paths.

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

`RESTORE PITR` replays the main write-ahead log through the requested LSN. Full replay needs every record from LSN 1 through that LSN. After archive pruning, a target at or after `pitr_base/base.lsn` starts from that copy instead and needs the continuous WAL after it. Either way the payloads the restored rows reference must still be in the source's `chunks/`. The archive limits are `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` and `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`. Check `notes` and `excluded` in the result because custom MergeTree tables have separate logs and need a full backup. See [recovery limits](../operations/backup-restore-pitr.md#point-in-time-recovery-limits) and the main WAL recovery tests for [replay after flushes and pruning](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_restore_pitr.rs) and [exact prefixes and span deletes](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_wal_pitr_exact.rs).

Add `BASE '<backup>'` to start from a retained `BACKUP TO` copy instead of the WAL from LSN 1 or `pitr_base/`:

<!-- illustrative -->
```text
RESTORE PITR '/srv/pitr/wal-source' TO '/srv/pitr/recovered' LSN 42000 BASE '/srv/pitr/backups/2026_12_01';
```

The backup's LSN must be at or before the target, and the source's `wal/` and `wal_archive/` must hold every WAL record after it through the target, so the recoverable range reaches back to the oldest backup whose later WAL segments you kept, including segments copied off the machine before the archive caps removed them. Every LSN among the backup's last 64 WAL LSNs that the source also holds must carry the same record, and at least one of them must be a data record, not only a flush marker, so keep the segment that holds the backup's last data records too. Custom MergeTree tables come from the backup as they were when it was taken, and `notes` reports the backup's LSN. See [PITR from a retained backup](../operations/backup-restore-pitr.md#pitr-from-a-retained-backup).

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

Use a separate destination name for each `ARCHIVE TO TAPE` archive. The old file is kept when an offloaded segment of this database still needs it, or when it cannot be read while the tape of an offloaded segment is missing. Every other file at that name is written over, also a copy made without OFFLOAD and a tape of another database: give each database its own folder. When kept, the old file is placed next to the destination as `<name>.before-...` (named in `previous_tape_path` and logged with its size) and still needs its disk space because it holds the whole payload store and rows erased since it was written. `RESTORE FROM TAPE` with that name brings its spans back. A put-aside file may be deleted only when no `ARCHIVE_TAPE` row of `SHOW TIERS` names it and its log line did not say `"belongs to no known record"`, otherwise every `BACKUP TO` is refused or the only copy of an offloaded segment can be lost. A tape that was moved away is no longer named once its name is used again; keep it. On a cluster, restore a `.before-` or `.again-` name only when every server has its own file of it; otherwise restore it into an empty single database and send the spans again. **Never copy a tape from one server to another.** The optional `BEFORE` argument takes a nanosecond timestamp. `OFFLOAD` removes hot copies, so the tested example omits it. With `OFFLOAD`, a file whose numeric segment ID is mounted more than once is archived to the tape but not removed. On a single server outside a replicated cluster log entry, `RESTORE FROM TAPE` refuses with `InvalidArgument` before writing any file (naming the existing tape or bucket object and leaving everything unchanged) when a `segments/*.tseg` entry shares a segment number with a different segment already archived on tape with a recorded hash or stored in the bucket (mounted or detached); restore such a tape into an empty database. Use a separate destination database when inspecting a restored tape.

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

`SHOW TIERS` inspects placement. `APPLY RETENTION` runs configured lifecycle policies and can remove data. When retiring or rewriting segments listed on a shared object-store manifest, `APPLY RETENTION` holds both the publish lock and the engine write lock across replacement uploads and the manifest commit, so reads and writes wait until that commit finishes; outside replicated apply and at apply level 3 or higher (not in a single-server migration, which does not expire rows of pinned files), Phase 3 replaces or retires branch-pinned and `.tdv`-marked shared-manifest segments (of any age when `.tdv`-marked) through the shared manifest when every due living row is also due with hidden rows included and every locally hidden row is either due with hidden rows included (for files past policy expiry) or recorded in the purge ledger at or above the segment's `max_lsn` (otherwise pinned files keep local `.tdv` marks while the bucket object stays and the server logs the file as `hidden on this server only, neither due nor erased`, whereas unpinned files with due living rows keep the apply-level-3 shared-manifest rules and log that hidden rows that are neither due nor erased leave the shared list with the file). With `--object-store-primary`, run `APPLY RETENTION` after `DELETE USER` or `PURGE TRACE`; only then do readers lose spans that an earlier retention run hid (erasures recorded since `v1.13.2` count).

Tape commands require a persistent local segment store, not stateless S3. `ARCHIVE TO TAPE` replaces partially deleted local segments with live-only segments under new IDs even without `OFFLOAD`. A branch pin that prevents reclamation causes an error before tape creation. `RESTORE FROM TAPE` checks recorded user and trace erasures against each newly registered segment's minimum local WAL position. This can hide later rows in mixed segments and cannot reliably match erasures across databases. A live `chunks/` file that diverges from its tape copy fails the restore before anything is written, except a KMS-rotated `compaction_edges.log` that still contains the tape's edges. If the Merkle index cannot be rebuilt after chunk files were written, the database becomes read-only until restart. See [tape restore and erasure history](../operations/backup-restore-pitr.md).

`ARCHIVE TO TAPE` and `APPLY RETENTION` stage into a deterministic `.tape-<16 hex>.tmp` file, sync, and read back every `.ttape` archive (checking full-tape and per-entry CRC32C, LZ4 decompression, and BLAKE3-256, using chunked v2 framing automatically for entries above `256 MiB`) before publishing the archive or removing local segments; if verification fails, local segments remain intact. Legacy v1 tapes with single-block entries up to `4 GiB` remain readable on restore once both full-tape and per-entry CRC32C pass (in Multi-Raft clusters, restoring entries above `256 MiB` inside a replicated log entry activates at apply level 3, `LEVEL_TAPE_LARGE_ENTRY_RESTORE`). A purge does not scan offloaded segments; the erasure history applies to them on restore. `OFFLOAD` and retention offloads record the payloads each offloaded segment references, so a local Merkle repack keeps them until the segment is restored. While a purge is pending, or after the local Merkle store has been rewritten, `RESTORE FROM TAPE` accepts only segments still recorded as offloaded whose bytes match the recorded offload (or, on a single server whose folder never belonged to a cluster shard, outside a replicated cluster log entry, segments already mounted locally at the same file name with identical on-disk bytes, left untouched with their deletion vectors), and it does not reinstall the tape's chunk files. See [offload and purge](../operations/backup-restore-pitr.md#5-sequential-worm-ttape-cold-archives).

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
