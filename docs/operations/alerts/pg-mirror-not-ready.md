# PostgreSQL mirror not ready

The [chart rule](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) uses `trajectdb_pg_mirror_ready` and `trajectdb_pg_mirror_snapshot_complete`. Check that the target is still being scraped before interpreting a missing series.

## Diagnose

Determine whether the initial snapshot completed. Check the source slot, publication, saved checkpoint and target write errors.

The mirror is also not ready while it copies a table again that already had rows, for example after a column type change. `trajectdb_pg_mirror_tables_recopying` is above zero then, and the status field `recopying_tables` lists the tables. The table is incomplete until its copy ends.

## Respond

Restore source and sink connectivity and review the first failing transaction. Preserve the checkpoint and slot. Consult [mirror recovery](../../guides/postgresql-cdc.md) before restarting.

## Verify recovery

Verify readiness, checkpoint progress and the destination values of a known source change. Check the slot is no longer accumulating WAL.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
