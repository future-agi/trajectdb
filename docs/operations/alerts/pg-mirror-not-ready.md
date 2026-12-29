# PostgreSQL mirror not ready

Two [chart rules](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) lead here:

- `TrajectDbPgMirrorNotReady`: the mirror runs and reports `trajectdb_pg_mirror_ready == 0` after `trajectdb_pg_mirror_snapshot_complete == 1`.
- `TrajectDbPgMirrorDown`: the mirror pod reported no `trajectdb_pg_mirror_ready` series for most of the last five minutes, or its container restarted more than twice within an hour. The process stopped with a fatal error, keeps restarting, or Prometheus does not scrape it. The chart renders this rule with `pgMirror.enabled=true`. The restart count needs [kube-state-metrics](https://github.com/kubernetes/kube-state-metrics). Without it, a mirror that runs for more than about 2.5 minutes between two exits does not trigger the rule. On a new install the rule can fire for a short time when the first scrape comes later than that.

## Diagnose

For `TrajectDbPgMirrorDown`, check the pod first. The last log line before each exit names the error, for example a row that the target refused, a full spill volume, a missing checkpoint or the hard limit for slot lag. If the pod runs, check that Prometheus scrapes its metrics port.

<!-- illustrative -->
```bash
kubectl -n trajectdb get pods -l app=trajectdb-pg-mirror
kubectl -n trajectdb logs deployment/trajectdb-pg-mirror --previous --tail=50
```

Determine whether the initial snapshot completed. Check the source slot, publication, saved checkpoint and target write errors.

The mirror is also not ready while it copies a table again that already had rows, for example after a column type change. `trajectdb_pg_mirror_tables_recopying` is above zero then, and the status field `recopying_tables` lists the tables. The table is incomplete until its copy ends.

## Respond

While the mirror is down, the replication slot keeps WAL on the source PostgreSQL. Watch the free disk space there. Restore source and sink connectivity and review the first failing transaction. Preserve the checkpoint and slot. Consult [mirror recovery](../../guides/postgresql-cdc.md) before restarting.

## Verify recovery

Verify readiness, checkpoint progress and the destination values of a known source change. Check the slot is no longer accumulating WAL.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
