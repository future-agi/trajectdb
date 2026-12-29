# Backup, Restore & Point-in-Time Recovery (PITR)

TrajectDB delivers **unified, atomic, BLAKE3-256 verified hot backups** (`BACKUP TO` SQL and `trajectdb backup` / `verify-backup` / `restore` CLI), **deterministic WAL Point-in-Time Recovery (PITR)** to an exact Log Sequence Number (`LSN`), **sequential WORM `.ttape` cold archives**, **Cloud KMS envelope encryption with live rotation**, and **Stateless S3 disaster recovery with no durable state in the local data directory**.

> For KMS provider setup (AWS KMS, GCP Cloud KMS, HashiCorp Vault Transit, Local KMS) and SIEM audit chain verification, see [Enterprise Security](enterprise-security.md) and [Key management](key-management.md).

Treat a backup as a copy of **one local storage root**. Plan separately for remote objects, encryption keys, service configuration and consistency across nodes. A verified copy establishes file integrity. A recovery drill establishes whether the application can use that copy.

| Operation | Where it runs | Scope |
| --- | --- | --- |
| `backup --url … --out NAME` or SQL `BACKUP TO` | Storage server | The online CLI accepts a plain name, which the server resolves under its [backup root](#server-side-directories). The destination must be a new or empty directory writable by the server. The server reports the resolved `backup_dir`. |
| `verify-backup --backup …` | Machine running the CLI | Reads the manifest and local files. Mount or retrieve them first. |
| `restore --backup … --data-dir …` | Machine running the CLI | Installs a verified local copy. Use an isolated target with all writers stopped. |
| Offline `backup` or `doctor` | Machine running the CLI | Opens the data directory exclusively without a KeyRing. Use only on **stopped, unencrypted** directories. |
| Offline `scrub` | Machine running the CLI | Opens the data directory exclusively. Use only on a **stopped** directory. For a directory encrypted with a static KeyRing, add `--kms-key-file PATH` or `--kms-key-env VAR`. |
| `RESTORE PITR` | SQL server | Replays the main WAL from the beginning into a separate target. After archive pruning it can instead start from the latest `pitr_base` copy and replay the WAL after it. With `BASE '<backup>'` it starts from a retained backup instead ([PITR from a retained backup](#pitr-from-a-retained-backup)). Requires every WAL record it replays. |

---

## 1. Unified Backup & Recovery Architecture

<!-- illustrative -->
```mermaid
flowchart LR
    Node["Live TrajectDB Node"] --> Flush["1. Atomic Pre-Snapshot Flush\ndb.flush() +\ncustom_tables.flush_all() +\nmv_catalog.flush()"]
    Flush --> Capture["2. Capture Under Store Locks\nList Files, Record Lengths, Pin\nConsistent Point-in-Time View"]
    Capture --> Copy["3. Release Locks, Copy Pinned Files +\nCompute BLAKE3-256 per File\n(sync files + directories)"]
    Copy --> Manifest["4. Commit BACKUP_MANIFEST.json\n(format: trajectdb_backup_v1)\nvia .tmp + sync + rename"]
    Manifest --> Verify["5. trajectdb verify-backup\nRe-Hash Every File vs Manifest"]
    Verify --> Offbox["Off-Box S3 / GCS / WORM .ttape"]
    Offbox --> Restore["6. trajectdb restore\nPre-Mutation Full Verify ->\nStaged Copy -> Durable Install Intent ->\nRetire Previous Files"]
    Restore --> PITR["Optional: RESTORE PITR\nReplay wal_archive/ + wal/\nUp to Exact target_lsn"]
```

---

## 2. What Gets Snapshotted Atomically

When `db.backup_to(dst)` runs (via SQL `BACKUP TO`, HTTP/CLI `trajectdb backup --url`, or offline `trajectdb backup --data-dir`), TrajectDB flushes `spans`/WAL, all custom `.ctseg` tables, and all incremental Materialized View checkpoints. Under the engine read lock and the store snapshot locks it lists and pins **every local durable store** under `data_dir`, then releases those locks and copies the pinned files (see **Pinned files** below). Segments and manifests held only in the object store are not copied; see [object-store primary storage](#object-store-primary-storage):

| Relative Path in Backup | Contents Captured |
| :--- | :--- |
| `segments/MANIFEST` | Active columnar segment catalog and `flushed_lsn` watermark |
| `wal/*`, `wal_archive/*` | Active and archived CRC32C/AEAD-encrypted Write-Ahead Log segments |
| `segments/*.tseg`, `*.tidx`, `*.tdv` | Immutable columnar span segments, FST full-text indexes, and Roaring deletion vectors listed in `segments/MANIFEST` |
| `segments/tape_purges.ledger` | Tape erasure history (see [erasure history](#5-sequential-worm-ttape-cold-archives)) |
| `chunks/*.pak`, `chunks/dag_nodes.log` | Content-addressed Merkle-DAG prompt/multimodal packfiles and DAG node log |
| `indexes/fulltext.tidx`, `indexes/vectors.thnsw` | Secondary BM25 full-text and HNSW vector indexes |
| `eval_lsm/*.tsst` | Eval scores, human annotations, bi-temporal memories, RBAC roles/policies, and triggers (files listed in `eval_lsm/LSM_MANIFEST`) |
| `custom_tables/catalog.json`, `custom_tables/<table>/*.ctseg`, `manifest.json`, `*.snap`, `*.wal` | All user-created ClickHouse-compatible tables, evolved schemas, disk-paged `.ctseg` parts, and custom-table WAL/snapshots |
| `mv_catalog.json`, `mv_states/*.bin`, `mv_states/*.wal` | Incremental `AggregatingMergeTree` Materialized View definitions, checkpoints, and delta WALs |
| `dictionaries/*.json` | Persisted ClickHouse-compatible dictionary schemas and metadata |
| `builtin_schema_extensions.json` | Online `ALTER TABLE spans\|scores` typed column extensions |
| `schema_migrations.json` | Applied migration versions, BLAKE3 checksums, timestamps, and statement counts |
| `databases.json` | Persisted database catalog (`default`, `system`, and user-created databases) |
| `kms/envelopes.json` | Wrapped Cloud KMS DEK envelopes (never plaintext KEKs) |
| `media_acl.json`, `media_acl.grants.*`, `audit/siem_audit.jsonl` | Tenant media/blob ACL checkpoint and its grant journal, and HMAC-SHA256 hash-chained SIEM audit log |
| `TIER_MANIFEST.json`, `tape_*.refs`, `tape_*.digest` | Hot/Warm/Cold/Tape segment placement records (with the `offload_hash` of each offloaded segment), retention policy, the payload inventories of offloaded segments, and the digest files that bind each inventory to its segment (see [tape inventories](#5-sequential-worm-ttape-cold-archives)) |
| `BACKUP_MANIFEST.json` | Canonical `trajectdb_backup_v1` JSON manifest listing `files_count`, `total_bytes`, `created_ns`, and per-file `{path, size, blake3}` |

A backup made through `db.backup_to` first checkpoints both the custom-table and materialized-view catalogs. Each checkpoint (`custom_tables/catalog.json`, `mv_catalog.json`) records the definitions and the last applied `catalog_seq`. TrajectDB removes the `.ddl` delta records covered by that checkpoint before it captures the files, so a complete backup may have no separate catalog deltas. Every `trajectdb backup` and `BACKUP TO` path goes through `db.backup_to`. Only the library function `storage::backup::create_backup`, run on a stopped data directory, copies the files as they are, including any pending `custom_tables/*.ddl` and `mv_states/*.ddl` records. Restore installs those records, and the restored database replays them and continues each sequence for later DDL.

!!! note "Excluded Transient Files"
    `create_backup` automatically skips transient lock and temporary files (`*.tmp`, `*.restore.tmp`, `*.lock`, the `<file>.tmp.<pid>.<seq>` files that atomic writers rename onto `<file>`, `.DS_Store`, and any nested destination directory if the backup path overlaps), the nested `backups/` directory apart from the archive tapes that `TIER_MANIFEST.json` references (see [archived tapes](#archived-tapes-in-snapshots) below), `kms/attestation.key`, and VACUUM's private `indexes/.vacuum-*` staging. [The backup implementation](https://github.com/future-agi/trajectdb/blob/main/src/storage/backup.rs) also skips segment files (`.tseg`, `.tseg.tdv`, `.tidx`) and evaluation SSTs (`.tsst`) that `segments/MANIFEST` or `eval_lsm/LSM_MANIFEST` does not list, such as compaction inputs already replaced and merge outputs not yet published. Concurrent compaction or `VACUUM` can delete those files at any time, and a restore never loads them. Capture also skips the top-level `.chunks-repack/` directory, where `VACUUM` builds a replacement Merkle store; it can hold an unfinished replacement or a retired generation with erased payloads. Only the published `chunks/` store is copied.

**Archived tapes.** A snapshot does not recursively include other snapshots under `backups/`. It does include every tape named by an `ArchiveTape` record in `TIER_MANIFEST.json`, including a local `.ttape` file under `backups/`. A tape outside the data directory is stored under `backups/archived_tapes/` in the snapshot. A missing referenced tape stops capture. Verification and restore also require every referenced tape, so keep the tape files with the backup manifest. Keep independent backups on a separate volume before restoring, and check the complete backup in isolation before switching storage.

**Pinned files.** Every `db.backup_to` call, including the offline `trajectdb backup --data-dir`, pins the listed files before copying them. While it holds the engine read lock and the custom-table, materialized-view, media ACL and audit snapshot locks, [the backup implementation](https://github.com/future-agi/trajectdb/blob/main/src/storage/backup.rs) records each file's length and pins the file in a private `.backup-pins-<id>.tmp` directory in the data directory. Immutable parts and append-only streams, such as segments, indexes, deletion vectors, SSTs, Merkle packs and WAL files, are hard-linked. If a link cannot be created, for example on a filesystem without hard links, TrajectDB writes a private copy to a new file instead and never copies over an existing pin. Other files, such as manifests and JSON metadata, always get a private copy. Archive tapes (`.ttape`) are held open rather than pinned. Writes that need those locks wait until capture ends, and the pause grows with the number of files and the bytes copied under the locks. Where links fail, those copies include the immutable data, so expect a longer pause and allow free space on the data volume for a second copy of it.

After releasing the locks, TrajectDB streams the recorded bytes of each pin to the destination, computes BLAKE3 hashes and syncs the backup while reads and writes continue on the live database. Appends after capture are left out. The backup fails if a pinned file becomes shorter than its recorded length, or if a file that is not an append-only stream changes size while it is being pinned. The pins keep retired files on disk until the copy finishes or fails, so allow free space for them during compaction as well as for the destination. If the process stops during a backup, the next writable open removes leftover `.backup-pins-*.tmp` directories and fails if it cannot remove one. A read-only open leaves them in place. Only `create_backup`, run on a stopped data directory, reads the files in place without pins.

[The engine](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) syncs files and directories before publishing `BACKUP_MANIFEST.json` by rename. An unpublished or partial directory is unusable. Protect the manifest alongside the files and retain a trusted record of the backup independently.

### Archived Tapes in Snapshots

A snapshot includes every tape that an `ArchiveTape` record in `TIER_MANIFEST.json` references. A referenced tape inside the data directory, including one under `backups/`, keeps its relative path. The backup copies a referenced tape from outside the data directory to `backups/archived_tapes/`, and two recorded names for the same file share one copy. `BACKUP_MANIFEST.json` then contains an `archived_tapes` object that maps each recorded tape path to its file in the snapshot. Restore points the tape paths in the restored `TIER_MANIFEST.json` at the restored files, so the snapshot remains usable after the source directory and external tapes are gone. Keep these files with `BACKUP_MANIFEST.json`.

Every other file under `backups/` is excluded, including other snapshots, recovery workspaces and `.ttape` files that no `ArchiveTape` record references, such as a copy written by `ARCHIVE TO TAPE` without `OFFLOAD`. Keep separate tapes outside the database's `backups/` directory or copy them separately. Restoring the database replaces that directory, so copies kept only there can be lost.

A missing tape referenced by an `ArchiveTape` record stops capture before the manifest is published, even if an older release wrote that record for an archive command without `OFFLOAD`. Verification and restore require every referenced tape. When `BACKUP_MANIFEST.json` has an `archived_tapes` map, that map must list every referenced tape. A missing entry fails with `unmapped archived tape`, and restore leaves the previous data in place. For library applications, a relative tape path starting with `tapes/` or `backups/` resolves under the source database. Use an absolute path for an external retention directory.

**Before upgrading**, verify older snapshots in isolation. Earlier writers could omit a referenced tape stored under `<data_dir>/backups/` or include unreferenced `.ttape` files. A snapshot missing a required tape fails verification and restore. A manifest without an `archived_tapes` map can still locate a tape when exactly one listed file matches the end of the recorded path, including at least its parent directory. A bare file name never matches, and two matches fail with `ambiguous archived tape`. The reader never uses that lookup when a map is present but lacks an entry. If the original source and all tapes remain intact, take and verify a fresh snapshot. Otherwise preserve the original media and use a known complete recovery point.

---

## 3. Taking, Verifying & Restoring Backups

### Server-side directories

On a storage node, `trajectdb serve` resolves online backup names, SQL backup and tape paths, and both paths of SQL `RESTORE PITR` under `<data_dir>/backups/` by default. Local `COPY` and Iceberg exports default to `<data_dir>/exports/`. [DLPack ring exports](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) use `<data_dir>/dlpack/`, with a tenant subdirectory for non-superuser administrators.

To use a dedicated mount, set `--copy-allowed-dir DIR` on **the storage server** or supply `TRAJECTDB_COPY_ALLOWED_DIR`. The flag takes precedence. This setting replaces all three roots. Supply it on every restart, including replacement pods. A database snapshot does not persist the process configuration. See [path options](../reference/configuration.md#paths).

For example, with `--copy-allowed-dir /scratch/shard-a`, `backup --url … --out retained-01` creates `/scratch/shard-a/retained-01` on that server. Pass only the name to `backup --url`. Give each shard its own writable directory and use the returned `backup_dir` when checking its files. Online backup needs a storage node with authentication enabled and an admin credential. The local `restore` and `verify-backup` commands read filesystem paths on the machine where they run.

### SQL Interface (`BACKUP TO`)

`BACKUP TO` writes on the server. The path must be inside the server's copy root: `<data_dir>/backups/` by default, or the directory set with `--copy-allowed-dir` (the example assumes `--copy-allowed-dir /mnt/backups/trajectdb`). A migration that resumes at an interrupted `BACKUP TO` first empties that unfinished directory. SQL has no statement that restores a backup directory; use `trajectdb restore` below.

<!-- illustrative -->
```sql
-- Take a hot consistent BLAKE3-verified backup of the live node
BACKUP TO '/mnt/backups/trajectdb/2026-12-01T0200Z';
```

### CLI Interface (`trajectdb backup` / `verify-backup` / `restore`)

Online `backup --url` writes on the **server** under `<data_dir>/backups/<name>` (or the server's `--copy-allowed-dir`), so `--out` takes a plain backup name, not a path. It needs an admin key; a server started without authentication rejects online backup with `401`. `--api-key-file` or the `TRAJECTDB_API_KEY` environment variable keeps the key out of process listings.

<!-- illustrative -->
```bash
# 1a. Online hot backup against a running server (flushes all stores atomically)
trajectdb backup \
  --url https://trajectdb.internal:4318 \
  --out 2026-12-01T0200Z

# 1b. Offline cold backup directly from a stopped, unencrypted NVMe data directory
trajectdb backup \
  --data-dir /var/lib/trajectdb \
  --out /mnt/backups/trajectdb/2026-12-01T0200Z

# 2. Independent cryptographic verification (re-hashes every file with BLAKE3-256)
trajectdb verify-backup --backup /mnt/backups/trajectdb/2026-12-01T0200Z

# 3. Restore into a fresh (or existing TrajectDB) target directory (stop the target node first)
systemctl stop trajectdb
trajectdb restore \
  --backup /mnt/backups/trajectdb/2026-12-01T0200Z \
  --data-dir /var/lib/trajectdb
systemctl start trajectdb

# 4. Post-restore smoke verification
trajectdb doctor --url https://trajectdb.internal:4318
```

For a live node use HTTPS. Run the online backup from a shell **on the storage host or a Job sharing the exact same mount**, so `verify-backup` can read the directory the server wrote. For a mesh listener, pass `--ca-cert`, `--client-cert` and `--client-key`. Encrypted copies can be checked and installed as bytes; reopening them requires the original keys. Avoid overwriting the only surviving copy: restore into an isolated, unused target first when you can.

### Pre-Mutation Verification & Stale-File Cleanup Guarantees

`restore_backup` (`src/storage/backup.rs`) enforces strict safety invariants before retiring a single existing file in `target_dir`. Stop every writer and local reader before restoring. Mount the target volume at the usual data path, such as `/data`, and provide enough free space on that volume for the staged backup alongside the previous files. The restore process needs write permission inside the volume. It can run with a read-only container root filesystem.

1. **Full Pre-Mutation BLAKE3 Verification:** Acquires the target's `.trajectdb.lock`, creates a private staging directory under the target, and verifies the whole manifest before any previous file is moved. Validates `BACKUP_MANIFEST.json` existence, `files_count` equality, duplicate-path absence, path-traversal safety (rejecting `..`, leading `/` or `\`, or `\0`), exact byte size, and exact 64-hex-char BLAKE3-256 digest for **every** file, then checks each digest again as it copies the file into staging. A single flipped bit or missing file aborts immediately with `ERR_CORRUPTION`, leaving the previous data in place. Restore refuses an unrelated non-empty target directory and a target that overlaps the backup.
2. **Crash-Safe Staged Install:** TrajectDB syncs the staged tree and publishes a restore intent by renaming the staging directory. Under the same lock, it moves the previous top-level entries aside, installs the new entries, and removes the retired files. The target directory, its lock and the filesystem's `lost+found` stay in place. The next writable open or restore discards uncommitted preparation or completes the recorded installation before opening the database. A read-only open refuses a pending restore. Do not delete the `.trajectdb_restore_*` working directory.
3. **Stale-File & Stale-Object Cleanup:** Because every previous top-level entry is retired, no file absent from the backup manifest survives the restore (including tables dropped after the backup under `custom_tables/`, deleted MVs under `mv_states/`, deleted dictionaries under `dictionaries/`, and newer WAL/segment files). Deleted objects never linger or resurrect after restore.

Older releases created sibling directories named `.trajectdb_restore_old_<pid>_<time>` and `.trajectdb_restore_staging_<pid>_<time>`. If the data directory is missing and a pair exists, writable startup reports the old path instead of creating an empty database. Those names do not identify the original destination. Verify which database the pair belongs to and preserve both copies until recovery has been checked.

TrajectDB never removes these directories on its own, because a directory with no recorded destination may hold the only copy of a database. ClickHouse handles detached parts the same way: its automatic cleanup is opt-in and limited to name prefixes it can prove are no longer needed, and other detached parts stay until an operator runs `ALTER TABLE ... DROP DETACHED PART` with `allow_drop_detached`. When the data directory exists, startup and `trajectdb restore` print a warning for each legacy directory next to it, with its size and the command that removes it. `trajectdb doctor` lists them under `legacy_restore_siblings` with the same command, and `/metrics` reports their number as `trajectdb_legacy_restore_dirs`. A node with no local data directory (stateless S3 mode, and read-only replicas that read from an object store or cold store) keeps its scratch files under the OS temp directory, so `doctor` lists no legacy directories there and the gauge is `0`. To remove one after checking it, run:

<!-- illustrative -->
```bash
trajectdb restore --data-dir <DIR> --discard-legacy <DIR_PARENT>/.trajectdb_restore_old_<pid>_<time>
```

The command removes only the named directory. It refuses a name that does not match either pattern, a symbolic link, the data directory itself, a directory that is not next to `<DIR>`, a missing `<DIR>`, and a directory whose data-directory lock another process holds. When `<DIR>` is a symbolic link, a directory next to the link or next to the directory it resolves to counts as next to `<DIR>`. On Unix the lock check uses `flock`. On Windows it opens the directory's `.trajectdb.lock` with no sharing, which fails while a server, including an older release, has that file open. On Unix it syncs the parent directory after the removal; on Windows it does not sync the parent directory.

### `BACKUP_MANIFEST.json` Schema (`trajectdb_backup_v1`)

Every completed backup commits a canonical JSON manifest atomically via `BACKUP_MANIFEST.json.tmp` + `sync_data()` + `rename()`:

<!-- illustrative -->
```json
{
  "created_ns": 1764554400123456789,
  "files": [
    {
      "blake3": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "path": "segments/MANIFEST",
      "size": 48
    },
    {
      "blake3": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      "path": "custom_tables/trace_sessions/seg_000001.ctseg",
      "size": 1048576
    },
    {
      "blake3": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "path": "schema_migrations.json",
      "size": 6842
    }
  ],
  "files_count": 3,
  "format": "trajectdb_backup_v1",
  "total_bytes": 1055466
}
```

When `TIER_MANIFEST.json` references archived tapes, the manifest also has an `archived_tapes` object that maps each recorded tape path to a file listed in `files` (see [archived tapes](#archived-tapes-in-snapshots)).

### Automated Nightly Off-Box Backup Pipeline

Combine `trajectdb backup` + `trajectdb verify-backup` with encrypted upload to a separate AWS/GCP account or immutable bucket. Set `BACKUP_ROOT` to the server's backup root as mounted where the script runs (for example `/var/lib/trajectdb/backups`) and `TRAJECTDB_API_KEY_FILE` to a mounted admin key file:

<!-- illustrative -->
```bash
#!/usr/bin/env bash
set -euo pipefail

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="trajectdb-${STAMP}"
STAGE_DIR="${BACKUP_ROOT:?}/${NAME}"

trajectdb backup \
  --url "https://trajectdb.internal:4318" \
  --api-key-file "${TRAJECTDB_API_KEY_FILE:?}" \
  --out "${NAME}"

# Fail immediately if any single byte fails BLAKE3-256 verification
trajectdb verify-backup --backup "${STAGE_DIR}"

# Sync verified snapshot off-box to a versioned DR bucket
aws s3 sync "${STAGE_DIR}" "s3://trajectdb-dr-backups/prod/${STAMP}/" --only-show-errors
rm -rf "${STAGE_DIR}"
```

Upload the verified directory, including hidden files, to independent immutable storage under a unique per-shard path. Retain the manifest, node ID, image digest, source prefix, key versions and an ingestion cutoff. Download into a new directory and repeat verification. Monitor the age of the newest **retrievable** recovery point. Quiesce ingestion and background jobs or use a replayable upstream cutoff when coordinating multiple shards. Independent snapshots do not establish a single cluster transaction.

### Kubernetes

The Helm shard root filesystem is read-only. `/tmp` is ephemeral. With `backupVerify.enabled=true`, set `backupVerify.sharedBackupClaimName` to an existing ReadWriteMany claim. The chart mounts it at `/scratch` in shards and in the [verification CronJob](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/backup-verify-cronjob.yaml).

The drill requires `auth.enabled=true`. It sets `--copy-allowed-dir /scratch/<pod-name>` on each shard, which replaces that shard's [server-side directories](#server-side-directories) with its own directory on the claim. The drill passes only the backup name, `verify-<timestamp>`, and verifies `/scratch/<pod-name>/verify-<timestamp>`. A retention Job targeting one pod sets `BACKUP_ROOT` in the [off-box pipeline](#automated-nightly-off-box-backup-pipeline) to that pod's directory, for example `BACKUP_ROOT=/scratch/trajectdb-shard-0` for pod `trajectdb-shard-0` of a release named `trajectdb`. The Job must upload the **complete directory for that single backup name**, including its manifest, WAL files and all other listed files. Preserve remote objects separately as described in [object-store primary storage](#object-store-primary-storage).

**The CronJob is a drill. It deletes each successful snapshot and retains no backup.** It tests the backup request and checksum verification only. It also deletes its copy after a failed or timed-out attempt, once the shard has stopped writing to it. A run that is killed cannot do that. The next scheduled run removes such a copy when it is older than `backupVerify.activeDeadlineSeconds`, so that a second drill started by hand keeps its own. Use a separate scheduled Job for retention. Mount the same claim at the same path, authorize that Job to reach the shard HTTPS listener through NetworkPolicy, mount its mesh client identity and admin key, and use backup names distinct from the drill's `verify-` names. Run verification and upload from that Job, then verify the independent copy before expiring staging data. Size the claim for concurrent runs. If disabling the chart drill, arrange the shard mount and the matching `--copy-allowed-dir` separately.

---

## 4. WAL Point-in-Time Recovery (PITR)

When `--wal-fsync-every 1` (the durable `SyncMode::Always` default) is enabled, every committed write increments the monotonic Log Sequence Number (`trajectdb_wal_last_lsn`) in `wal/`, and flushed WAL segments automatically rotate into `<data_dir>/wal_archive/`.

### How `RESTORE PITR` Works

`TrajectDb::restore_pitr(source_dir, target_dir, target_lsn)` (and `restore_point_in_time_with_keyring` when KMS at-rest encryption is active; SQL `RESTORE PITR` passes the server's unlocked key ring):

1. Verifies that WAL history has not been pruned past `target_lsn` (fails closed with `"PITR unavailable: WAL history pruned up to LSN ..."` if required segments were removed). When full replay from LSN 1 fails, for example after archive pruning, it starts instead from the latest `pitr_base/` copy if `pitr_base/base.lsn` is at or before `target_lsn` (see [after pruning](#point-in-time-recovery-limits)); otherwise it returns the full-replay error.
2. Reads and verifies every CRC32C-framed (and optionally `TAE2` AEAD-decrypted) WAL record across `wal_archive/` and `wal/` where `entry.lsn <= target_lsn` (only records after `base.lsn` when a base is used; they must be continuous).
3. Replays all state transitions cleanly into a fresh `target_dir`, stopping at the exact `target_lsn` boundary (e.g., immediately before an accidental `DELETE FROM spans` or faulty batch write). Custom MergeTree tables have independent WALs and are not part of PITR.

**Target and publication.** The target must be a new or empty directory. A symbolic link, a file or a non-empty directory is refused, and on Unix so is a mount point: use a new directory inside the mounted filesystem. Replay runs in a hidden `.pitr-<id>` sibling of the target, which is renamed into place only after every record read has been applied, the rebuilt database has been flushed and its span and media payloads resolve. If replay or validation fails, the staging directory is removed and the target is left as it was. The rename replaces a pre-created empty directory, so that directory's owner, mode and ACLs are not kept. Create the target under a restricted parent and check its permissions before cutover.

**Capacity.** The records to replay (from LSN 1, or after `base.lsn`) are read into memory and applied in one call with background flushes paused, then flushed once. Budget memory for those records and for the spans and indexes they rebuild, and disk on the target's parent filesystem for the staged database, the copied `chunks/` and `kms/` and, when a base is used, the base copy.

**Encryption.** SQL `RESTORE PITR` reads the source with the server's key ring. A server with at-rest encryption refuses plaintext WAL frames rather than reading them without keys, and a server without a key ring cannot read encrypted frames, so a history that mixes both cannot be replayed. Restore a plaintext source on a server without encryption, or call `TrajectDb::restore_pitr` directly.

**Span deletes.** Outside `--stateless-s3` mode, `DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE` write `SpanDelete` WAL records, which startup recovery, WAL-shipping followers and `RESTORE PITR` apply at their own LSN. Without row-level security, an unfiltered delete or a simple `user_id = '…'` or `trace_id = '…'` predicate is one record. Any other predicate logs the ID and content digest of each matching row, up to 8,192 rows per record, so a large statement occupies consecutive LSNs and a target inside that run applies only the records up to the target. Pick a target before the first or after the last record of the statement. Retention expiry logs expired rows the same way. Deletes made by builds that did not log them cannot be replayed. Flush markers also occupy LSNs: a target can be a marker's LSN, and `wal_replayed` does not count markers. Startup recovery and follower apply refuse a logged span delete while cold segments are detached, so configure the cold store before opening. When partial span updates have already been merged by object-store compaction, a replayed delete that logged per-row content digests (any predicate other than unfiltered, `user_id = '…'`, or `trace_id = '…'`) does not match the merged row digest and leaves the merged span intact; use a `trace_id = '…'` predicate when replayable deletion across compacted partial spans is required.

### Step-by-Step Accidental Delete Recovery Runbook

Suppose an operator accidentally executes an unfiltered `DELETE` at 14:32 UTC and notices immediately. The example works on a consistent copy of the data directory at `/srv/pitr/source` and runs the SQL on a separate admin server started with `--copy-allowed-dir /srv/pitr`, so both paths sit under its copy root:

<!-- illustrative -->
```bash
# Step 1: Identify the clean LSN just prior to the accidental mutation from Prometheus
# or audit logs (e.g., trajectdb_wal_last_lsn at 14:31 UTC was 128500).
curl -sS "http://prometheus:9090/api/v1/query?query=trajectdb_wal_last_lsn&time=2026-12-01T14:31:00Z" | jq .

# Step 2: Execute deterministic PITR replay into a clean recovery directory
# (the CLI reads the admin key from TRAJECTDB_API_KEY)
trajectdb query --url https://trajectdb-pitr.internal:4318 \
  "RESTORE PITR '/srv/pitr/source' TO '/srv/pitr/target_128500' LSN 128500"
```

SQL returns `(target_dir, target_lsn, wal_replayed, notes, excluded)`. Next:

<!-- illustrative -->
```bash
# Step 3: Validate the recovered directory offline before cutover
trajectdb scrub --data /srv/pitr/target_128500
trajectdb doctor --data-dir /srv/pitr/target_128500

# Step 4: Swap directories during a brief maintenance window and restart
systemctl stop trajectdb
mv /var/lib/trajectdb /var/lib/trajectdb_pre_pitr_$(date -u +%s)
mv /srv/pitr/target_128500 /var/lib/trajectdb
systemctl start trajectdb
```

!!! tip "Monitor `wal_archive/` Disk Usage"
    `wal_archive/` is bounded by default (4,096 segments or 512 MiB, see [the limits below](#point-in-time-recovery-limits)); raising `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` or `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` to keep more PITR history makes it grow with write volume. Archive daily snapshots off-box and monitor `wal_archive/` alongside `trajectdb_columnar_disk_bytes` so local NVMe volumes never approach capacity (see [Troubleshooting](troubleshooting.md#42-disk-full-wal-growth-segment-bloat)).

### Point-in-time recovery limits

The [WAL archive](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs) is local. Flushes rotate WAL segments. By default the archive prunes old segments above **4,096 segments or 512 MiB**, keeping at least the newest segment. Positive values of `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` and `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` change those limits. A local archive is not off-host WAL shipping.

Estimate time to first pruning from the smaller of remaining bytes divided by observed archived bytes per second and remaining segment slots divided by archived segments per second. Include peak flush rates. With `--object-store-primary` (`objectStore.primary=true`), the default `1,000 ms` timed publisher rotates one WAL segment per flush interval with pending writes, reaching `4,096` segments in about `68` minutes at `>= 1` write/s (`~68 * N` minutes with writes every `N` seconds); pass `0` (`--object-store-publish-interval-ms 0`, `TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS=0`, or Helm `objectStore.publishIntervalMs=0`), raise the interval, or raise `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` to extend the window. This estimate is **not a sliding window**. A positive `wal_archive/ARCHIVE_PRUNED_LSN` blocks full replay even for a recent target, unless the original pruned segments from the same WAL lineage are put back in `wal_archive/`. A backup taken after pruning can contain that same marker. Restoring it cannot recreate missing history. Never clear the marker to force replay: the marker alone cannot replace missing records.

**After pruning.** Before a local flush checkpoint that could prune the archive, [the engine](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) replaces `pitr_base/` in the data directory with a copy of `segments/` and `eval_lsm/` and writes the flushed LSN to `pitr_base/base.lsn`. The check counts every `wal/` segment plus the archive against both limits, so it can take a base for a flush that then prunes nothing. A tape restore that prunes takes a base the same way, except with object-store primary. `.tseg`, `.tidx` and `.tsst` files are hard-linked (copied where linking fails) and other files are copied while the flush holds the engine write lock, so pruning flushes take longer on a store with many files. When full replay fails, `RESTORE PITR` copies the base into the staged target and replays the WAL strictly after `base.lsn` through the target; that WAL must be continuous. Only one base is kept, and once the archive is at its limit every flush replaces it. After pruning, the recoverable range therefore starts at the most recent flush that could prune, not at the oldest retained archive segment. An earlier target fails with the full-replay error, for example `PITR unavailable: expected LSN 1, found …`, even while the archive still holds its records. If a background flush cannot write the base, it skips that checkpoint and records the error; other flushes return the error without pruning. Object-store primary flushes upload and remove local segment files and take no base, so after their archive prunes `RESTORE PITR` fails unless an older base and the complete WAL after it are still present.

1. Preserve the source and work on a consistent, isolated copy. Check `wal_archive/ARCHIVE_PRUNED_LSN`, `pitr_base/base.lsn`, the archive index and active WAL files. If the marker is positive, only targets at or after `base.lsn` can be replayed, and only while the WAL after it is complete. For an earlier target, or if history is incomplete, stop and use a verified snapshot and authoritative upstream replay instead.
2. Identify the last known clean main-WAL LSN for **this shard** from retained telemetry and audit evidence. A sampled `trajectdb_wal_last_lsn` is only a bound. Check it against the source.
3. On an isolated copy, submit `RESTORE PITR '/path/to/source' TO '/path/to/new-target' LSN 42` to a separate admin SQL process with access to both paths (the SQL statement returns `(target_dir, target_lsn, wal_replayed, notes, excluded)`; note that the default <data_dir>/backups rejects the source unless both paths reside under an allowed `--copy-allowed-dir` root). Substitute the verified LSN and paths. Relative paths resolve under the server's [backup root](#server-side-directories). For an online recovery drill, place a stable copy in `source-copy` under the configured backup root and submit `RESTORE PITR 'source-copy' TO 'new-target' LSN 42`, replacing the example LSN with the last known clean LSN for this shard. When a base is used, `wal_replayed` counts only the records replayed after it. The [SQL executor](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs) passes that server's unlocked key ring and refuses to run while the key ring is locked, so an encrypted source needs a server that holds every relevant historical key. The Rust API `TrajectDb::restore_point_in_time_with_keyring` takes an explicit key ring.
4. Verify the staged result before routing traffic. Replay includes logged span deletes but excludes independent custom MergeTree table WALs. Recover custom tables from full snapshots or a separate source. Reconcile later erasures before opening reads.

**Targets and payloads.** Use a stable source: quiesce writes, key rotation and cleanup first. Choose a new or empty target outside the source. The engine refuses files, nonempty directories, symlinks and detected mount points. It replays into a sibling staging directory, checks that every replayed record was applied and reads every surviving span and media payload before renaming the staged directory into place. An existing empty target is replaced, including its permissions. Cleanup of a failed staging directory is best effort. Replay holds the selected WAL records in memory, so allow memory for them and the rebuilt indexes as well as disk space for the copy. The LSN selects WAL records only: `chunks/` and the KMS envelopes are copied from the source as they are at restore time and can hold later data (for `RESTORE PITR ... BASE`, missing chunks and DAG nodes from the base backup are merged into the staged `chunks/` only when `lww_reclaim.repacked` is present, the source has no `chunks/purge.pending`, the source's fixed-size `lww_reclaim.epoch` is sealed to `chunks/` via `lww_reclaim.seal` on Unix and Windows, `lww_reclaim.erased` passes CRC validation, and either the backup carries the same `lww_reclaim.epoch`—in which case hashes recorded in `lww_reclaim.erased` are excluded so unrelated LWW-reclaimed chunks still merge—or the backup predates this release and neither side has `chunks/repacked` (nor `backup/chunks/purge.pending`)). Recovery fails instead of publishing a target if a needed payload was removed by a later erasure and `VACUUM`, if a routine LWW `VACUUM` reclaimed a payload written outside the local retention roots (`wal/`, `wal_archive/`, `pitr_base/`, local `backups/`) that is missing from both the backup and the source, if the erasure exclusion journal exceeded its hard entry cap and rotated `lww_reclaim.epoch`, or if the source's `lww_reclaim.seal` was invalidated by an in-place rollback to an earlier build. One operation cannot replay a history that mixes encrypted and plaintext WAL frames. [Span deletes](../sql/statements-dml.md#engine-specific-delete-semantics) larger than one WAL record span several LSNs, so a target between them restores a partial delete.

**Erasure and the local archive.** `DELETE USER`, `PURGE TRACE`, `DELETE FROM spans` and `VACUUM` do not rewrite or prune `wal_archive/`. WAL segments that hold records written before an erasure keep those records once archived, until archive retention removes the segments. Without at-rest encryption, those records, including identifiers such as `user_id`, are readable as plain bytes. Apply the same access controls and retention to `wal_archive/` and its copies as to backups. Erasures do not rewrite `pitr_base/` either: it keeps the rows it copied until the next base replaces it. A replay to an LSN before the erasure brings the erased rows back. Existing backups, tapes and exports retain their contents as well, even under `<data_dir>`, including files in `backups/`, `tapes/` and `exports/`. A backup can also copy archived tapes referenced by the tier manifest. Review those copies and their retention requirements before confirming erasure.

### PITR from a retained backup {#pitr-from-a-retained-backup}

The local archive and `pitr_base/` keep one recent range only. To recover a target from before the latest base, keep `BACKUP TO` copies and the WAL segments written after them, starting with the segment that holds each backup's last data records, and start the replay from a backup:

<!-- illustrative -->
```text
RESTORE PITR '/srv/pitr/wal-source' TO '/srv/pitr/recovered' LSN 42000 BASE '/srv/pitr/backups/2026_12_01';
```

This is the base-backup-plus-archived-WAL model of PostgreSQL and pgBackRest: the recoverable range starts at the oldest backup you keep whose later WAL you also keep. The engine does not track which backups you keep and does not hold back archive pruning for them, so copy each `wal_archive/wal_*.log` segment off the machine before the archive caps remove it, for example in the same job that uploads backups, and apply one retention policy to both. When your retention removes shipped segments, keep, for each backup you keep, the segment that holds its last data records and every later one. `BACKUP TO` flushes first, and the flush archives the segment it was writing and starts a new one with a flush marker, so that segment is usually the one with the same name as the newest `wal_*.log` in the backup's own `wal_archive/` (or in its `wal/`, if its `wal_archive/` holds none). A checkpoint can also archive a segment that holds only flush markers, so if a restore is refused with `holds none of the last WAL data records`, add the next older shipped segment to the source and retry. Use the copies shipped from the database, not the ones inside the backup: a source built from the backup's own segments makes the check below compare the backup with itself.

With object-store primary (`objectStore.primary=true`), `BACKUP TO` does not copy segments held only in the bucket, so `RESTORE PITR ... BASE` is not a supported recovery path for its backups. Once its local archive prunes, recover an earlier point in time with the object-version procedure in [Object-store primary storage](#object-store-primary-storage).

- **Backup.** The `BASE` directory is a backup written by `BACKUP TO` (or `trajectdb backup`) from the same database. Its LSN is the highest of its WAL records and the `flushed_lsn` in its `segments/MANIFEST`, and it must be at or before the target LSN; an earlier target is refused with `precedes base backup`. Every file is checked against `BACKUP_MANIFEST.json` as `restore` checks it. A backup whose tier manifest records archived tapes is refused.
- **WAL source.** The source directory's `wal/` and `wal_archive/` must hold every WAL record after the backup's LSN through the target, without a gap. The source can be the live data directory, a copy of it, or a directory you assemble from shipped segments: put the archived `wal_*.log` files in `wal_archive/`, the current `wal/` files in `wal/`, and copy the source's `chunks/`, `kms/`, and (when present after routine LWW `VACUUM`) `lww_reclaim.repacked`, `lww_reclaim.epoch`, `lww_reclaim.seal`, and `lww_reclaim.erased` next to them. Note that a routine LWW `VACUUM` on the source reclaims payloads once they fall outside the source's local retention roots (`wal/`, `wal_archive/`, `pitr_base/`, local `backups/`), so an assembled source that ships segments older than those caps can still fail if a needed payload was written after the base backup and reclaimed from the source. The source must also hold at least one of the backup's data records among the backup's last 64 WAL LSNs, and every LSN in that range that both hold must carry the same record. A different record refuses the backup as belonging to another database history. A source that shares no data record with them is refused as well, even when it holds the backup's last flush marker: a flush marker records only the flushed LSN, so another database that flushed at the same LSN wrote the same one. A source that starts at the backup's active segment shares only that marker, so it needs the earlier segment described above. This check compares records only and is not a proof of identity.
- **What is restored.** The backup is restored into the staging directory, its `chunks/` and `kms/` files are replaced with the source's, and missing chunks and DAG nodes from the backup are merged back in only when `lww_reclaim.repacked` is present, the source has no `chunks/purge.pending`, the source's fixed-size `lww_reclaim.epoch` passes `lww_reclaim.seal` validation, `lww_reclaim.erased` passes CRC validation, and either the backup carries the same `lww_reclaim.epoch` (excluding every hash in `src/lww_reclaim.erased` so unrelated LWW-reclaimed chunks still merge) or the backup predates this release and neither side has `chunks/repacked` (nor `backup/chunks/purge.pending`). The WAL records after the backup are then replayed through the target. Custom MergeTree tables are restored as they were in the backup; their later changes have separate logs and are not replayed. `notes` reports the backup's LSN and `excluded` reports `custom table changes after the base backup`. Staging, validation and publication are the same as for the other PITR paths, so a failure leaves the target unchanged.
- **Erasure and unavailable payloads.** A target before a `DELETE USER` or `PURGE TRACE` brings back erased rows only while their payloads remain available: while a purge is pending, `chunks/purge.pending` disables base-backup chunk merging, and when `VACUUM` publishes the GDPR sweep it appends only the chunk and DAG hashes physically reclaimed by that sweep to the bounded append-only `lww_reclaim.erased` exclusion journal (capped at 131,072 entries; exceeding the cap writes and seals a new `lww_reclaim.epoch` before clearing the journal; if a later write durably re-creates and syncs content-identical chunk or DAG bytes, those hashes are pruned from `lww_reclaim.erased`; dangling references without actual bytes never prune the journal), so content-shared hashes kept live for other users, durably re-created payloads, and unrelated LWW-reclaimed chunks from a pre-erasure backup remain recoverable while unreferenced payloads physically reclaimed by GDPR sweeps are never merged back. On both Unix and Windows, `lww_reclaim.seal` binds `lww_reclaim.epoch` to `chunks/` via OS file identity, `chunks/repacked` consistency, and anchor pack/DAG prefix fingerprints, so an in-place rollback to an earlier build that replaces `chunks/` invalidates the seal (and across a subsequent directory copy whenever `chunks/repacked` or the sampled pack/DAG prefix changes) and fails closed. A routine LWW `VACUUM` can also cause an assembled-source restore to fail closed when a payload written after the base backup was outside the source's local retention roots and reclaimed. Named keys shredded on the source stay shredded, because the key envelopes come from the source. Shipped WAL segments and kept backups hold erased records until your retention removes them; apply the same access controls to them as to backups, and re-run later erasures on the restored copy before serving it.

---

## 5. Sequential WORM `.ttape` Cold Archives

For long-term regulatory retention (180+ days, Glacier Deep Archive, or immutable WORM object locks), TrajectDB packages cold segments and Merkle packfiles into sequential `.ttape` (`TTAP`) containers (`src/storage/tiering.rs`):

- **Binary Framing:** `[Magic "TTAP" 4B][Version u32][EntryCount u64]`, followed by per-entry metadata and payloads, closed by `[FullTapeCRC32C u32][Magic "TTAP" 4B]`. Version 1 (used when every entry is `<= 256 MiB`) stores `[PathLen varint][Path][BLAKE3 32B][RawLen u64][CompLen u32][LZ4 Payload][EntryCRC32C u32]`. Version 2 (selected automatically whenever any entry exceeds `256 MiB`, such as a large `chunks/dag_nodes.log` or `.tseg` segment) stores `[PathLen varint][Path][BLAKE3 32B][RawLen u64][ChunkCount u64]` followed by `ChunkCount` bounded `16 MiB` LZ4 frames `[ChunkCompLen u32][LZ4 Chunk]` and `[EntryCRC32C u32]`, keeping every individual LZ4 block within the 256 MiB decoder cap.
- **Dual Integrity Verification:** Before publishing a `.ttape` file, reporting `healthy: true`, or unlinking any local `.tseg` segment under `ARCHIVE TO TAPE ... OFFLOAD` or `APPLY RETENTION`, the writer stages the archive in a deterministic `.tape-<16 hex>.tmp` file in the same directory, syncs it, and reads it back end-to-end to check magic header/footer, full-tape CRC32C, every entry's CRC32C, LZ4 decompression of every frame, decoded length, and BLAKE3-256 digest before atomically renaming it into place; any read-back error removes the temporary file and preserves all local segments intact. `read_and_verify_tape_archive` and `RESTORE FROM TAPE` perform the same checks across both v1 (including legacy single-block entries up to `4 GiB`, decoded only after both full-tape and per-entry CRC32C pass and requiring about twice the entry size in memory) and v2 archives before extracting any file (with strict path-traversal rejection). Inside Multi-Raft log entries below apply level 3 (`LEVEL_TAPE_LARGE_ENTRY_RESTORE`), `RESTORE FROM TAPE` rejects any entry above `256 MiB` in either format with HTTP 400 (`DbError::Codec`) before writing any file.
- **Live rows:** `ARCHIVE TO TAPE` replaces partially deleted local `.tseg` files with live-only segments under new IDs, even without `OFFLOAD`. It fails before writing the tape if a selected segment still has deletions, for example because a branch pins it. This does not scrub unreferenced blobs from shared append-only Merkle packs or modify existing tapes.
- **Restore from Tape:** `TrajectDb::restore_from_tape(tape_path)` (`RESTORE FROM TAPE`) verifies all CRC32C and BLAKE3 hashes up front, merges append-only `chunks/` files without shrinking or overwriting live files (failing closed on byte divergence before any file is written; the exceptions are a live `chunks/compaction_edges.log` rewritten by KMS key rotation, which is kept when it decodes under the current key ring and still contains every compaction edge, trace owner and trace head on the tape, and a purge-free store whose packs were rewritten by routine LWW reclamation—marked by `lww_reclaim.repacked` without `chunks/repacked` or `chunks/purge.pending`—where missing chunks and DAG nodes from the tape are merged into the live Merkle store instead of requiring byte-prefix pack files), writes missing or extending files per-entry via `.restore.tmp` + `sync_data()` + `rename()`, and rebuilds `chunks/merkle_idx/` while refreshing the columnar read handle whenever any chunk file was written. If chunk files were written and moving `merkle_idx/` aside or reopening the Merkle store then fails, the database switches to read-only and rejects writes with `database switched to read-only after failed tape-restore Merkle index reopen; restart required`. Restart the process; the next open rescans the packs. On a single server whose folder never belonged to a cluster shard, outside a replicated cluster log entry, after flushing buffered writes and before mounting restored segments, the engine checks for overlapping live `(trace_id, span_id)` pairs across the tape and other mounted segments (reading only ID columns from cold object-store segments on a Bloom hit, and treating unreadable files or pending detached cold segments as overlaps) and durably persists `lww_unreconciled` when an overlap is found. Reads and writes wait while this overlap check runs; with many files in the bucket that check can take minutes, and older bucket files without section checksums are read completely once. On a single server whose folder never belonged to a cluster shard, outside a replicated cluster log entry, restore also checks every `segments/*.tseg` entry before writing any file and refuses with `InvalidArgument` (naming the existing tape or bucket object and leaving everything unchanged) when the segment number belongs to a different segment archived on tape with a recorded `offload_hash` or stored in the bucket (mounted or detached in `pending_cold`); restore such a tape into an empty database. On a cluster, and in a folder that once belonged to a shard, a span that was sent again counts twice after a restore; restore the tape before clients send again.
- **Offload inventories:** `ARCHIVE TO TAPE ... OFFLOAD` and retention offloads write a `tape_<segment-id>.refs` inventory to the data directory and record each offloaded segment's BLAKE3 `offload_hash` in `TIER_MANIFEST.json` before removing the hot segment. Keep both with the database. The inventories keep the payloads an offloaded segment references through local Merkle repacks, even while the tape is offline. Purges do not edit existing tapes or WORM media; apply a separate archive retention policy to them. Use a separate name for each archive. The old file is kept when an offloaded segment of this database still needs it, or when it cannot be read while the tape of an offloaded segment is missing. Every other file at that name is written over, also a copy made without OFFLOAD and a tape of another database: give each database its own folder. When kept, the old file is placed in the same folder as `<name>.before-...` (returned in `previous_tape_path` and logged with its size) and needs its disk space because it holds the whole payload store and rows erased since it was written. `RESTORE FROM TAPE` with that name brings its spans back. A put-aside file may be deleted only when no `ARCHIVE_TAPE` row of `SHOW TIERS` names it and its log line did not say `"belongs to no known record"`, otherwise every `BACKUP TO` is refused or the only copy of an offloaded segment can be lost. A tape that was moved away is no longer named once its name is used again; keep it. On a cluster, restore a `.before-` or `.again-` name only when every server has its own file of it; otherwise restore it into an empty single database and send the spans again. **Never copy a tape from one server to another.** `APPLY RETENTION` writes `retention_<now>.ttape` under the same rule, putting an earlier offloaded retention tape at that path aside as `retention_<now>.before-...` before writing the new archive (and leaving a finished tape untouched on replay while placing remaining mounted segments in `retention_<now>.again-...`).
- **After a purge:** While a GDPR purge is pending (`chunks/purge.pending`), or once the local Merkle store has been rewritten by a GDPR repack (`chunks/repacked`) or a compaction-log rewrite, `RESTORE FROM TAPE` restores segments only. Each segment must either—on a single server whose folder never belonged to a cluster shard, outside a replicated cluster log entry—already be mounted locally at the same file name with identical on-disk bytes (leaving the live segment and its deletion vector untouched), or still be recorded as offloaded—absent from the active manifest, with a matching file name, segment ID and `offload_hash`—and hydrate from the current chunks (inside a replicated cluster log entry, already-mounted segments remain refused). A lost inventory does not block restoring such an exact offload. If any check fails, nothing is extracted. The tape's chunk files (packs, compaction logs and purge journals) are skipped and never merged into that store. (A purge-free routine LWW sweep writes only the sibling `lww_reclaim.repacked` marker outside `chunks/`, not `chunks/repacked`, so earlier tapes still merge missing chunks cleanly on this release.)

**Resolving `deferred_tape`:** `VACUUM` reports `deferred_tape` when a segment recorded as `ARCHIVE_TAPE` is absent from the active manifest and its inventory or `offload_hash` is missing. Do not use `RESTORE FROM TAPE` as a general repair. Older versions labelled even copy-only archives `ARCHIVE_TAPE`. On open, a writer corrects the label of every such segment still in the active manifest. For an absent segment, neither the label nor the existence of a tape proves an offload: compaction may have superseded it. Restore therefore refuses such a segment while the purge is pending (see **After a purge** above). The refusal is deliberate, because a superseded copy can duplicate surviving rows and bring back deleted rows; do not work around it.

1. Compare the tier records, the live segment manifest, the archive history and independent offload or compaction records. If only the inventory was lost and `offload_hash` is present, restore the matching verified offload. Restore checks every segment entry first and rejects an archive that also holds a superseded copy.
2. For a legacy archive without a recorded hash, inspect it in isolation, for example by restoring it into a separate scratch database. Recover only independently verified, still-required rows, excluding superseded and purged rows. Never register the old segments in the live database as a shortcut. If the evidence is insufficient, leave reclamation deferred.
3. For a record independently confirmed obsolete, stop every process using the database and keep a recovery copy. Offline, open the data directory with `TierManager::open`, remove only the confirmed segment ID from `records`, and call `save()` so the policy and unrelated records are kept. Reopen, verify live rows, then retry `VACUUM`. Never discard the purge journal or fabricate an inventory.

**Tape inventories:** When `OFFLOAD` or automated retention removes a local segment, the engine first records the segment's BLAKE3 digest as `offload_hash` in `TIER_MANIFEST.json` and saves a checksummed list of the Merkle hashes the segment references in `tape_<segment-id>.refs` in the data directory. Before the inventory, it writes the same digest to `tape_<segment-id>.digest` in the same directory, which binds the inventory to that segment's tape contents. The engine saves every inventory before it publishes tier changes or removes any selected segment. If inventory creation fails, the tape and any inventories or digest files already written can remain. An archive without `OFFLOAD` writes no inventory and leaves the segment in its original tier.

Keep the inventories and their digest files with the manifest; backups include all of them. Offloaded segments keep their deduplicated payloads live in the local Merkle store until they are restored. If an offloaded segment has no inventory or no `offload_hash`, local `VACUUM` reports `deferred_tape` and keeps the purge journal. An inventory that is corrupt, or whose digest file names a different segment, stops reclamation with an error, and while a purge is pending, payload reads that need a visibility scan fail the same way. Inventories written before the digest binding have no digest file and are still used, without that check. The binding does not change the inventory format: earlier builds ignore the digest file and keep using the inventories, so `VACUUM` and payload reads keep working after a rollback to an earlier build. An earlier build that restores a segment from tape deletes only its inventory and leaves the digest file, which is not read while the segment is local. If the earlier build offloaded such a segment again, the leftover digest can describe an older copy of it, and after you return to this build `VACUUM` then reports that the inventory belongs to a different segment. Deleting that segment's digest file clears the error; its inventory is then used without the check. Writers that predate `offload_hash` can drop it when they save the tier manifest; those segments then report `deferred_tape`. A writable open corrects legacy tape labels for segments that are still in the live manifest.

**Restore after a purge:** While a purge journal is pending, or after a local Merkle rewrite (marked by `chunks/repacked`), `RESTORE FROM TAPE` copies no chunk files from the tape. Each segment on the tape must either—on a single server whose folder never belonged to a cluster shard, outside a replicated cluster log entry—already be mounted locally at the same file name with byte-for-byte identical contents (leaving the live segment and its deletion vector untouched), or match a recorded offload by segment ID, file name and digest, be absent from the live manifest, and hydrate from the current Merkle store; otherwise nothing is restored (inside a replicated cluster log entry, already-mounted segments remain refused). On a cluster, and in a folder that once belonged to a shard, a span that was sent again counts twice after a restore; restore the tape before clients send again. A verified offload is itself a live reference, so it can be remounted even if its local inventory was lost. After registering the segments, the engine deletes their inventories and digest files. Restore copy-only archives and ambiguous legacy tapes in isolation, then reconcile erasures before serving data.

**Erasure history:** Back up `segments/tape_purges.ledger` with the database. Each local `DELETE USER`, `PURGE TRACE` or unrestricted simple `DELETE FROM spans` equality on `user_id` or `trace_id` appends a record even when no matching rows are mounted. The ledger retains BLAKE3 digests of erased identifiers and local WAL positions indefinitely, including on databases that have not yet written tapes. Records are encrypted when database encryption is active. Otherwise the digests are visible and guessable identifiers can be matched against them. Treat the ledger and its backups as sensitive data; monitor disk usage and do not delete it after a restore. The only exception is the last-resort recovery under Crash recovery and ledger integrity below, which keeps a copy and requires re-running erasures whose WAL records were pruned.

**Restore boundaries:** Before registering a segment, the engine marks matching rows deleted when the latest recorded purge LSN is at least the segment's minimum LSN. There are no per-row LSNs. If a memtable flush or compaction combined rows from before and after a purge, this conservative rule can also hide legitimate later rows with the same identifier. Only segments whose minimum LSN is strictly above the cutoff are exempt. Restore rejects non-`.tseg` entries under `segments/` and files that differ from the live segment of the same name; it does not replace local deletion vectors or the ledger with tape metadata.

**Upgrade:** A writable local open imports user and trace purges (including simple `DELETE FROM spans` equality deletes on `user_id` and `trace_id`) from `wal_archive/` into the ledger when the ledger is missing, when the ledger ends in a damaged final frame (see **Crash recovery and ledger integrity** below), or when the marker file `segments/tape_purges.span_delete_backfilled` is missing. Purges still in the retained WAL are noted during WAL replay. Earlier releases did not write that marker, so the first writable open after the upgrade reads every retained archive segment once, even when a ledger already exists. This backfills erasures that an earlier release applied without a ledger record, for example SQL span deletes applied on a follower. Importing a purge the ledger already holds changes nothing. On a database that was upgraded from plaintext to at-rest encryption, the import reads pre-encryption plaintext segments strictly older than the earliest encrypted segment while continuing to reject plaintext segments at or after the encryption boundary. An unreadable or damaged archived WAL segment fails the open with `cannot initialize tape purge ledger from wal_archive; recover the archive and retry` rather than silently omitting erasures. No imported records are saved and the marker is not written. If the import ran because the ledger or the marker was missing, the next writable open runs it again. A cut of a damaged final ledger frame is committed only after the import and WAL replay succeed, so a failed import leaves the damaged tail on disk and the next writable open checks it again. Recover the affected `wal_archive/` files from a verified backup and retry; do not delete a damaged segment to get past the error, because the erasures it holds would then be missing from the ledger. The marker is written after the ledger is saved and records only that the import ran. It is written even when WAL history was pruned before the upgrade, and that history cannot be reconstructed this way. Read-only opens and stateless mode skip the import.

**Crash recovery and ledger integrity:** Every `DELETE USER`, `PURGE TRACE` (except branch-only trace purges, which touch only branch overlays and do not write to the tape purge ledger), and simple `DELETE FROM spans` (`user_id` / `trace_id`) statement, and every replicated purge record for `main`, syncs its WAL record before it appends its ledger frame, so a crash during the append leaves the record in `wal/`. A writable, non-stateless open cuts a damaged final frame of `segments/tape_purges.ledger` only when all of these hold, and only when no valid frame starts at a later byte of the damaged region:

- (a) the damage after the last valid frame is at most one frame: 8 header bytes plus the larger of the current record length and the length of the frame before it;
- (b) it has one of these shapes: fewer than the 8 header bytes; a final frame whose length runs past EOF and is exactly the record length (41 bytes without database encryption, and with it the length of the sealed frame before it or the length of a record sealed under the current key and cipher suite); an all-zero tail, including a fully zeroed final frame; or a frame of exactly that length that ends at EOF, fails its CRC32C and ends in a run of at least 8 zero bytes reaching EOF (a crash that wrote the header and part of the body);
- (c) retained WAL notes a `DELETE USER`, `PURGE TRACE` or simple `DELETE FROM spans` target that the loaded ledger lacks: a record in `wal/`, or in `wal_archive/` on a database whose marker file `segments/tape_purges.span_delete_backfilled` existed before this open;
- (d) without database encryption, when the torn frame kept its header and at least one body byte before its trailing zero run, those surviving bytes (up to the first 33, the record kind and digest) match one of the targets in (c).

The open checks this before WAL replay changes anything. If any condition fails, the open fails closed with `tape purge ledger: damaged final frame at byte <n> is not covered by retained WAL; see docs/operations/backup-restore-pitr.md crash recovery` (or another `tape purge ledger` error for a shape outside (a) and (b)), and the ledger is left byte-for-byte as found. Otherwise WAL replay re-notes every purge record still in `wal/`, the open re-imports those in `wal_archive/`, and after replay succeeds the open rewrites the ledger as a synced snapshot of the valid frames plus every target the ledger lacked, which leaves the damaged bytes out, and logs `[trajectdb-tape-purges] warning: repaired torn tail in <path> at offset <n>, truncated <m> bytes`. A failed open before that leaves the damaged tail on disk. Stateless mode refuses any damaged tail. `wal_archive/` is capped (`TRAJECTDB_WAL_ARCHIVE_MAX_BYTES`, default 512 MiB, and `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`, default 4096) and checkpoints prune its oldest segments; once the record of a damaged frame was pruned, the open refuses instead of dropping that erasure. With database encryption, or for a tail that kept no body bytes, the open cannot read which record the damaged frame held: coverage then shows that some retained record is missing from the ledger, not that it is the one the damaged frame was writing. Every other damaged final frame fails closed with a `tape purge ledger` error and the file unchanged: a full-length frame whose CRC32C does not match and that does not end in such a zero run (for example a flipped byte), a length outside the 41 to 65,536 byte range when the bytes from that frame to EOF are not all zero or are longer than one frame, or any other in-range length that runs past EOF. With database encryption, a torn frame whose length matches neither the frame before it nor a record sealed under the current key and cipher suite is refused instead of cut. A failed key rotation can leave such a first frame. Read-only opens refuse every damaged tail without modifying the file. Invalid header magic (`TPURG001`), mid-file damage (a valid frame after the damaged bytes), and key, encryption or record errors in a frame whose CRC32C matches always fail closed.

After upgrading from an earlier build, a ledger tail torn by that build whose WAL record was never synced or has been pruned now refuses the writable open; so does a tail whose record was pruned while the database kept running after a failed append, and media damage. To recover from a refused open, keep a copy of the damaged ledger, restore `segments/tape_purges.ledger` from a verified backup, delete `segments/tape_purges.span_delete_backfilled` so the next writable open re-imports the purges still in `wal_archive/` (WAL replay re-notes those still in `wal/`), and reopen. Without a verified backup, the last resort is to stop every process using the database and move `segments/tape_purges.ledger` aside, keeping it; do not delete it. The next writable open then builds a new ledger from `wal/` and `wal_archive/`, as on upgrade. Either way, erasures whose WAL records were pruned and that the backup lacks are not recovered: re-run those `DELETE USER` or `PURGE TRACE` statements from your own erasure records before any `RESTORE FROM TAPE`.

**Failed appends and key rotation:** If a ledger append fails and truncating its partial frame also fails, the database refuses later `DELETE USER`, `PURGE TRACE` and `DELETE FROM spans` statements, `RESTORE FROM TAPE`, key rotation and replicated WAL batches that carry purge records with `tape purge ledger needs repair; reopen the database for writing`. Reopen the database for writing: the open cuts the partial frame as described above and WAL replay re-notes the purge. If WAL archive pruning removed the purge record while the database kept running, the open refuses instead; reopen promptly after this error. Key rotation (`rotate_encryption_key`, including the first upgrade to at-rest encryption) seals a copy of a ledger that holds records under the new key as `segments/tape_purges.ledger.tmp` and syncs it before activating that key. If this write fails, the rotation returns an error with the previous key still active and the database stays writable; fix the cause, for example free disk space, and retry. The copy replaces the ledger when the segment store switches to the new key, after the Merkle-DAG store and any segment re-encryption. If that replacement or any later rotation step fails, the database switches to read-only and a restart does not finish the rotation. Keep both the previous and the new key, because the ledger can still be sealed under the previous one.

**Failed upgrade to at-rest encryption:** Take a backup before you enable TDE on a plaintext data directory. The first upgrade refuses to start, and changes nothing, when the data volume cannot hold the re-encrypted copies it writes next to the plaintext files; see [enabling TDE on an existing data directory](enterprise-security.md#tde-upgrade). An upgrade that fails part-way can leave a node that opens with neither the old nor the new key configuration. It leaves `kms/.tde_upgrade_incomplete` behind, and while that file exists every writable open fails. Restore the data directory from the backup taken before the upgrade.

**Before serving a restore:** WAL positions are local to one database history. A foreign tape's minimum LSN can exceed a destination purge LSN even if the destination erased the same identifier later. A fresh database or older backup can also lack the required history. Restore such tapes in isolation and reconcile erasures against the authoritative records before allowing reads. Arbitrary SQL predicates are not replayed against historical tapes.

**Named-key retirement scope:** A pre-shred backup can retain a sealed named key in `kms/named_keys.tae2` and omit later retirement records. Restrict access to backups, enforce retention schedules, and reconcile retirements against an independent ledger before serving a restored copy (re-running `SHRED ENCRYPTION KEY` for any retired name still active or pending, then confirming with `PROVE ERASURE`).

In Rust, `TrajectDb::restore_from_backup_with_erasure_ledger(backup, ledger_data_dir, config)` does this reconciliation as part of the restore. The ledger is the sealed `kms/shredded_keys.tae2` of a data directory that holds the later retirements, for example the live node when it is not the restore target, or a copy of that file kept with your backups. The ledger directory must not be the restore target, contain it or sit inside it, because the restore would replace that ledger with the backup's older copy; to restore over the live node, first copy its `kms/shredded_keys.tae2`, `wal/` and `wal_archive/` to the same paths under a `<dir>` outside the target and pass `<dir>`. The ledger is read and authenticated with the master key in `config` before anything is restored; a ledger that fails authentication, or a directory with neither a ledger nor WAL segment files, refuses the restore and leaves the target untouched. A `config` without a master key, a read-only or stateless `config`, a plaintext `kms/shredded_keys.json` ledger and an overlapping ledger directory are refused the same way. After the verified restore, the call opens the restored copy once, retires every name in the ledger again and removes any key the restored vault still holds under that name. The restored files are installed together with the marker file `kms/.erasure_reapply_pending`, and any other `TrajectDb::open` of that directory, writable or read-only, refuses it while the marker is present. The call also re-applies `DELETE USER` and `PURGE TRACE` statements run after the backup. It reads the main WAL of the ledger directory (`wal/` and `wal_archive/`) above the backup's LSN, which is the highest of the backup's WAL records and its columnar `flushed_lsn`. Each user ID and trace ID found in those records, including erasures the node applied as a Multi-Raft or WAL replica, is erased again on the restored copy once, before the marker is removed. Erasures that the backup already contains are not run again, so data written after them stays. A `PURGE TRACE` record above the backup's LSN that carries no purge timestamp is not re-applied and refuses the restore with `InvalidArgument` before anything is written: a Multi-Raft snapshot install writes such a record for a trace whose surviving spans it then imports again, and replicated erasures from a release that did not stamp them carry none either, so running it again could erase spans that were never erased. Before anything is written, the call refuses with `InvalidArgument` a ledger WAL that has a gap above the backup's LSN, for example because `wal_archive/` segments were pruned by `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` or `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`. It also refuses a ledger WAL that ends before the backup's last WAL record, or that differs from the backup at any of the backup's last 64 WAL LSNs that both hold, which means the ledger directory is not the database the backup was taken from. After any of these refusals, you can still re-apply the named-key retirements alone by passing a directory that holds only `kms/shredded_keys.tae2` (for a database that never retired a named key, use `restore_from_backup`), then re-run the later `DELETE USER` and `PURGE TRACE` statements from your own erasure records. A live ledger directory whose `wal_archive/` no longer reaches back to the backup is refused this way; for such an old backup, use the directory that holds only `kms/shredded_keys.tae2`. Erasures recorded after the ledger directory's last WAL record are unknown to it, so use the live node or a copy taken after the last erasure. A ledger directory without WAL segment files, such as a copy of only `kms/shredded_keys.tae2`, re-applies the named-key retirements only and logs a warning. A ledger directory without `kms/shredded_keys.tae2`, which the first `SHRED ENCRYPTION KEY` or `DROP ENCRYPTION KEY` writes, is accepted when it holds WAL segment files: a database that has never retired a named key re-applies its later `DELETE USER` and `PURGE TRACE` statements and reports no named-key retirement. A directory that holds only a plaintext `kms/shredded_keys.json` is still refused. The call removes the marker after the last retirement and erasure are saved and the restored copy's WAL, which holds the re-applied erasures, is synced to disk. If the call fails, or the process or the machine stops, before that, run the call again. Releases that predate the marker do not check it, so do not open a restored directory with an older binary until the call has completed. The result reports `erasures_reapplied` (keys removed), `names_reserved` (names that had no key in the backup), `user_erasures_reapplied` and `trace_purges_reapplied` (user IDs and trace IDs erased again), and `erasure_history_checked` (`false` when the ledger directory had no WAL segment files). Each named-key re-application writes a `kms.crypto_erasure` audit event, so `PROVE ERASURE` on the restored copy issues a receipt bound to the restore. A simple `DELETE FROM spans` on `user_id` or `trace_id` is not re-applied. The check against another database compares at most the backup's last 64 WAL LSNs, so it is not a proof of identity; pass the directory the backup was taken from. A WAL with an LSN jump, such as the one an open leaves after its WAL was lost, is refused as a gap. On a database upgraded to at-rest encryption, plaintext segments archived in `wal_archive/` before the upgrade are read only for records at or below the backup's LSN, which are compared with the backup; a plaintext record above it refuses the restore. The ledger WAL is read without repair, so a damaged or partly written frame, including one a running node is still writing, refuses the restore; retry, or pass a stopped copy. The CLI `trajectdb restore` and `restore_from_backup` re-apply nothing and log a warning on stderr that says so. A point-in-time restore to an LSN before a `DELETE USER` or `PURGE TRACE` also brings that data back, so re-run those statements on the restored copy from your own erasure records before serving it.

---

## 6. Envelope KMS Encryption & Zero-Downtime Key Rotation

When at-rest encryption is enabled (`--kms-provider local|vault|aws|gcp` or `--kms-key-file`), every `.tseg`, `.tidx` (`TIXE`), `.pak`, `.wal`, and `.tsst` payload is encrypted with NIST **AES-256-GCM (`TAE2`)** using versioned Data Encryption Keys (DEKs) wrapped by your Cloud KMS Key Encryption Key (KEK).

### Live Zero-Downtime DEK Rotation

<!-- illustrative -->
```bash
# Rotate active KMS envelope DEK (old_kid -> new_kid) with zero downtime
curl -sS -X POST https://trajectdb.internal:4318/api/v1/security/kms/rotate \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

What happens atomically on `POST /api/v1/security/kms/rotate`:

1. TrajectDB generates a fresh 256-bit DEK, wraps it via the configured persistent KMS provider (fails closed if no persistent KMS provider is configured — never synthesizes an ephemeral RAM master key), and persists `<data_dir>/kms/envelopes.json` atomically.
2. In `--stateless-s3` mode, TrajectDB immediately syncs `<prefix>/stateless_state/kms_envelopes.json` to object storage so sibling pods load the new key ID cleanly.
3. All new writes encrypt under `new_kid`, while historical segments decrypt transparently via `old_kid` in the `KeyRing` (re-encrypting lazily during background compaction or `OPTIMIZE TABLE`).
4. A `kms.rotate` event (`provider`, `key_id`, `old_kid -> new_kid`, `actor`) is appended to the HMAC-SHA256 hash-chained ledger `audit/siem_audit.jsonl`, which detects edits made without its MAC key (see the [ledger's limits](enterprise-security.md#siem-log-growth-and-archival)).

!!! danger "Backup Key Custody Requirement"
    `BACKUP_MANIFEST.json` backs up wrapped `kms/envelopes.json`, **not** your cloud KEK or static `--kms-key-file`. Never destroy or revoke an old KMS KEK until all historical backups and `.ttape` archives encrypted with its wrapped DEKs have passed retention or been re-encrypted. Preserve external [key access](key-management.md) for every recovery point.

---

## 7. Stateless S3 Disaster Recovery (`--stateless-s3`)

In `--stateless-s3` mode, compute pods hold **no durable state in the local data directory**; local WAL and segment scratch lives in an ephemeral temp directory, and its local scratch copy is insufficient for recovery. Memories, sensor frames, plans and voice turns written in this mode do not survive a restart. All durable data lives in your object store bucket under `<prefix>/`:

| S3 Key Prefix | Contents |
| :--- | :--- |
| `<prefix>/stateless_manifests/v{ver:010}.json`, `CURRENT`, `ROLLBACK_PIN` | Immutable versioned full & delta manifests (full checkpoint every `64` versions by default), advisory `CURRENT` pointer (probed forward in normal operation), and optional explicit `ROLLBACK_PIN` rollback fence |
| `<prefix>/stateless_segments/*.tseg`, `*.tidx` | KMS-encrypted columnar micro-segments and FST inverted indexes |
| `<prefix>/stateless_state/kms_envelopes.json` | Cloud KMS wrapped DEK envelopes |
| `<prefix>/stateless_state/rbac_state.json` | RBAC roles, grants, and RLS policies |
| `<prefix>/stateless_state/scores_state.json` | Eval scores and human annotations |
| `<prefix>/stateless_state/builtin_schema_extensions.json` | `ALTER TABLE spans\|scores` column extensions |
| `<prefix>/stateless_state/catalog_bundle.json` | Custom `.ctseg` tables, Materialized Views, and Dictionaries |
| `<prefix>/stateless_state/schema_migrations.json`, `databases.json` | Applied SQL migrations and database registry |

### Recommended S3 Bucket DR Configuration

1. **Enable S3 Versioning** on the TrajectDB bucket so accidental overwrites or deletes of `stateless_state/*.json` or `stateless_manifests/*` remain recoverable.
2. **Enable Cross-Region Replication (CRR)** to a warm standby region bucket with matching KMS KEK access policies. Verify the replica includes every referenced object, protect against deletion propagation and account for replication lag.
3. **Configure Object Lock / Lifecycle Rules** matching your `gcGraceSecs` (never set S3 lifecycle expiration shorter than `gcGraceSecs`, and keep noncurrent versions for at least 30 days).

### Recovering a Stateless S3 Cluster in a Secondary Region

1. Provision TrajectDB pods in the DR region pointing `--object-store` at the CRR replica bucket and the DR KMS key/IAM role (`IRSA`).
2. Confirm pods boot cleanly and pass `/readyz` (compute pods hydrate directly from `stateless_manifests/CURRENT` and `stateless_state/*`).
3. Run `trajectdb doctor --url ...` and `SELECT COUNT(*) FROM spans` / `SELECT COUNT(*) FROM system.migrations` to verify full hydration.
4. To roll back to an earlier point in time in S3, stop all writers, restore the previous version of `stateless_manifests/CURRENT` (and matching `stateless_state/*.json` versions) via S3 Versioning, and write `stateless_manifests/ROLLBACK_PIN` (containing either `CURRENT` or the target manifest version number) before starting DR pods. In normal operation without `ROLLBACK_PIN`, `CURRENT` is an advisory hint and pods probe forward past any lagging `CURRENT` so crash recovery and orphan GC never miss committed manifests. While `ROLLBACK_PIN` is present, all pods serve the pinned manifest version read-only, never jump forward past it or rewrite `CURRENT` forward, and fail closed on writes, compaction, `stateless_state/*` mutations, and orphan GC so no pod or background compactor can jump onto the superseded timeline. Before resuming writes on the same prefix, delete every manifest object numbered above the pinned version (or restore into an isolated prefix) and remove `stateless_manifests/ROLLBACK_PIN` (or call `unpin_stateless_rollback(..., true)`).

### Object-store primary storage

With the Helm default `objectStore.primary=true`, shards also default to `objectStore.publishIntervalMs=1000` (`TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS=1000`, set `0` to disable), so active writes rotate local WAL archive segments roughly once per second (~68 minutes to first prune at `4,096` segments); segments and manifests can exist **only in the bucket**. The local backup may contain WAL, identity, keys wrapped by a provider, custom tables, metadata and local caches. It does not walk the remote prefix. Enable object versioning and retain immutable copies or object locks where supported. Use independent cross-region or cross-account replication and verify it includes every referenced object.

1. Stop new writes, compaction and GC. Capture a consistent object inventory and matching local snapshots. Preserve the original data and record the exact per-node prefixes.
2. Recover a complete object version set into isolated storage. Restore referenced segment and state objects before exposing manifests. Verify the selected manifests reference existing versions. Keep destination writers stopped.
3. Verify the downloaded local snapshot, restore it to an unused volume, and provide the matching node ID, original storage keys and restored prefix. For stateless mode use the matching remote state and a fresh scratch directory. Keep networking isolated from production.
4. Start a single storage process with the recovery configuration. Use online `doctor`, `POST /api/v1/admin/scrub` and application read-back. Compare known traces, custom tables, deletes, permissions and object counts to the cutoff. Reconcile authoritative erasures and any later accepted writes. For replicated data see [quorum recovery](troubleshooting.md#46-multi-raft-quorum-loss-split-brain-recovery) before starting peers.
5. Restore service only after verification. Record the observed recovery time and missing write interval.

---

## 8. RPO / RTO Targets & Quarterly DR Drill Checklist

### Recovery Objectives by Deployment Topology

Neither local WAL nor a replica count guarantees a recovery-point objective after storage loss. Measure both objectives in drills for your own topology and record them. The RTO figures below are typical planning targets to validate in those drills, not guarantees.

| Topology | Typical RPO | Typical RTO | Primary Recovery Mechanism |
| :--- | :--- | :--- | :--- |
| **Single-Node NVMe + Daily Backup + WAL Archive** | Local WAL PITR while the archive is intact; otherwise writes since the newest retrievable off-box backup | `5 – 20 min` (time to retrieve, verify and restore the snapshot) | `trajectdb restore` + `RESTORE PITR ... LSN` |
| **3-Replica Multi-Raft Cluster** | Writes acknowledged by the quorum survive the loss of a minority; region loss falls back to the newest off-box backup | `< 15 sec` (automatic leader failover) / `5 – 15 min` (full region loss, restore from off-box backups) | Automatic Raft failover; off-box BLAKE3 backup for region DR |
| **Stateless S3 (`--stateless-s3-durability sync`) + CRR** | Same-region AZ loss keeps acknowledged writes; cross-region recovery loses whatever replication had not copied | `< 30 sec` (pod reschedule) / `2 – 5 min` (DR-region spin-up against the replica bucket) | Ephemeral pod boot directly from S3 manifests + `stateless_state/` |

### Quarterly Disaster Recovery Drill Checklist

Execute this checklist in an isolated staging environment (never production) every quarter and archive the signed output. Record the backup identity, storage version set, key versions, elapsed recovery time, last confirmed write and any differences. Review [incident response](troubleshooting.md) if counts diverge. Keep recovery environments isolated until the discrepancy is understood.

- [ ] **Snapshot Integrity:** Run `trajectdb verify-backup --backup <latest-offbox-snapshot>` and verify exit code `0` and expected `files_count`.
- [ ] **Tamper-Detection Negative Test:** Copy a snapshot to `/tmp/dr-tamper-test`, flip 1 byte in any `.tseg` or `segments/MANIFEST`, and confirm `trajectdb verify-backup` and `trajectdb restore` both reject with `ERR_CORRUPTION`.
- [ ] **Clean-Directory Restore:** Run `trajectdb restore --backup <snapshot> --data-dir /tmp/dr-restore-clean` and boot an isolated `trajectdb serve` instance on loopback ports.
- [ ] **KMS Decrypt Verification:** Confirm encrypted segments, WAL, and Merkle chunks decrypt cleanly using the DR KMS role/key (including data written before the last `kms.rotate` event).
- [ ] **Schema & Row Equality:** Verify `SELECT COUNT(*) FROM spans`, `SELECT COUNT(*) FROM scores`, `SELECT COUNT(*) FROM system.migrations`, and row counts across all custom `.ctseg` tables, Materialized Views, and Dictionaries. Read a known trace and a custom table, make a test write, and reconcile against the upstream record.
- [ ] **PITR Replay Drill:** Execute `RESTORE PITR` to a historical LSN and verify records after `target_lsn` are cleanly absent while records at or before `target_lsn` are intact. Also restore to LSNs just before and just after a logged span `DELETE`: the deleted spans must be present only in the first target, and custom MergeTree tables must be reported as excluded. Record peak memory and staged disk use.
- [ ] **Deep Scrub & Doctor:** Run `trajectdb scrub --data /tmp/dr-restore-clean` (`0` corruptions) and `trajectdb doctor` (`healthy: true`).
- [ ] **Record Actual RTO:** Log total elapsed minutes from drill start to passing `/readyz` and query smoke tests.

---

## Related Documentation

- [Maintenance & Compaction](maintenance-and-compaction.md) — Deep scrubbing, `.ttape` tiering, and `.tdv` reclamation
- [Enterprise Security](enterprise-security.md) — Cloud KMS configuration, OIDC SSO, and SIEM audit chains
- [Key management](key-management.md) — Key custody, rotation and recovery
- [Production Deployment](production-deployment.md) — Multi-Raft and Stateless S3 production topologies
- [Troubleshooting](troubleshooting.md) — Recovering from CRC32C/BLAKE3 corruption or Multi-Raft quorum loss
