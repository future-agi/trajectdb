# Failure and recovery

If corruption or data loss is suspected, pause writes. Preserve the original directory, WAL, manifests and logs before trying to reopen the database. Work on a separate copy. Check known IDs, values, versions and deletions after recovery. A successful startup alone cannot establish completeness.

## Recovery decisions {#recovery}

Use the [engine metrics](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) alongside host and storage-provider observations. A counter may reset on restart or be unavailable when a node cannot start.

| Symptom or signal | Procedure | Verification before resuming |
| --- | --- | --- |
| Process crash, `/readyz` unavailable | Preserve the directory and restart with the same identity, mode and key ring. Inspect WAL replay messages. | Compare `trajectdb_wal_last_lsn` and recent acknowledged records with the client log. |
| Mid-segment CRC32C error, open refused | Keep the damaged file. Restore a verified backup to an isolated directory or recover from a healthy replica. | Reopen the copy, run an integrity check and compare records around the last known good LSN. |
| Active WAL truncated on open | Treat even an apparently repaired tail as possible loss. Preserve the pre-open image, then reconcile with the source or a replica. | Check later committed IDs as well as the final visible row. |
| Disk full, `trajectdb_wal_errors_total` or `trajectdb_flush_errors_total` rises | Stop intake and expand storage. Preserve WAL, packs and table files. | Check free space, complete a flush, restart and verify a sample. |
| Object storage unavailable, `trajectdb_s3_errors_total` rises | Protect the local writer volume. Pause stateless input, restore provider access and reconcile pending batches. | Confirm manifest publication and read the new data from a fresh reader. |
| Provider ignores conditional writes | Do not publish to that prefix. Validate the provider in a disposable prefix before migration. | A second create-if-absent for an existing key must fail and leave the original bytes intact. |
| Manifest CAS conflicts or ambiguous result | Stop competing writers. Inspect the published epoch and commit nonce before replaying a batch. | Confirm the intended file references appear once and the reader can fetch them. |
| Multi-Raft has no majority | Stop routing writes to the affected shard. Restore connectivity or the original voting nodes while preserving their state. | Confirm a leader and a successful acknowledged write on that shard. |
| Replica cannot apply entries, `trajectdb_multi_raft_apply_errors_total` rises (once per failed entry, not per retry) and `/readyz` returns 503 | Isolate the affected replica. Preserve its state and resynchronize from a healthy group using a verified snapshot and log. | Compare applied position, sample data and errors before routing reads back. |
| Stateless pod lost | Replace the writer without overlap, mount the same prefix and replay missing records from the source. | Compare [each record class](durability.md#records). Local scratch and pending async writes may be absent. |
| Key service unavailable or key ID missing | Restore access to the original key material and load all [required key IDs](storage.md#rotation). | Verify both current and historical encrypted data, including backups. |

## WAL repair {#wal-repair}

[Recovery](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs) rejects a bad checksum in the middle of a segment. The active file can be shortened to the last valid frame if a frame length runs past the end. A damaged length can make later committed frames disappear as part of that apparent tail. Repeated starts on the only copy can destroy recovery evidence.

## Point-in-time recovery {#pitr}

The [WAL archive defaults](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs) are 4,096 segments and 512 MiB. `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS` and `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` override them. Flushes rotate segments. The older 16-segment default can exhaust history much sooner.

**Any recorded pruning makes full point-in-time recovery (PITR) replay from LSN 1 unavailable, even for a recent target.** `RESTORE PITR` then falls back to the single `pitr_base` copy taken at the most recent local flush that could prune the archive, so only targets at or after that flush stay recoverable, and only while the WAL after it is complete. An earlier target fails with the full-replay error, for example `PITR unavailable: expected LSN 1, found …`. Object-store primary flushes take no base. See [backup and restore](../operations/backup-restore-pitr.md). The public [history readers](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs) such as `read_wal_history_up_to` refuse a positive `wal_archive/ARCHIVE_PRUNED_LSN` with `PITR unavailable: WAL history pruned up to LSN` and the cutoff. Increasing retention later cannot recover discarded records. Restore a verified independent backup and replay from an external source where needed.

[Main WAL replay](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) excludes the separate custom-table WALs. Check those tables independently. A recovery point objective must account for the last usable backup, available source replay and unpublished data. See [backup and restore](../operations/backup-restore-pitr.md).

## Limits {#limits}

[Object publication](https://github.com/future-agi/trajectdb/blob/main/src/storage/object_store.rs) requires real conditional create semantics such as `If-None-Match: *`. Startup alone does not certify that a compatible provider honors the precondition. Conditional manifest writes do not protect [stateless state snapshots](deployment-modes.md#publication) from concurrent replacement.

An unencrypted `.tseg` written before per-section checksums carries only a whole-file CRC32C, which is checked on the first data read from that segment after each open. Span `SELECT` scans, zonemap-only `COUNT`/`MIN`/`MAX` answers, SQL vector and hybrid top-k queries, trace lookups by ID, attribute autocomplete and the tenant checks on score and annotation writes run that check first and fail with a `Corruption` error on a mismatch. Other zonemap uses, including `DELETE USER`, span deletes and their replay, statements applied from a Multi-Raft log and stateless S3 reads, can still skip a damaged segment without an error. After an upgrade, run `CHECK TABLE spans` or a scrub to verify local segment files.

## Not supported

A local backup cannot be assumed to include remote-only files. Retained WAL segments cannot fill a gap at the beginning of history. Restoring service cannot bring back process-local state without another copy.
