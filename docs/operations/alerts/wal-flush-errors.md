# WAL or flush errors

The [chart rule](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) uses `trajectdb_wal_errors_total` and `trajectdb_flush_errors_total`. `trajectdb_wal_errors_total` counts both local WAL write/fsync errors and pre-WAL Merkle storage or I/O failures (including during LWW tombstone flushes). Check that the target is still being scraped before interpreting a missing series.

## Diagnose

Compare new errors with free space, inodes, mount status, sync latency and remote upload failures.

## Respond

Pause incoming writes if durability is uncertain. Preserve the volume and logs. Repair storage access or provision space without deleting WAL or manifests.

If `/readyz` returns `not ready: writes refused: wal_sync_failed`, a local WAL write or fsync failed. The node never retries it in place and refuses every write, flush included, until it restarts. After repairing storage, restart the node so WAL recovery runs. With `--exit-on-storage-fault`, which is on by default for Multi-Raft replicas, `serve` exits with status 1 after the drain and the orchestrator restarts it.

## Verify recovery

After a `wal_sync_failed` latch, first confirm the node restarted, `/readyz` returns `200` and `trajectdb_ingest_latched` is `0`. Then confirm a flush succeeds, error counters stop increasing and a synthetic write can be recovered on an isolated restore.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
