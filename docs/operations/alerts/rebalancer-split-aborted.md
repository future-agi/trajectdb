# Rebalance aborted

The [chart rule](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) uses `trajectdb_rebalancer_splits_aborted_total`. Check that the target is still being scraped before interpreting a missing series. The coordinator increments this counter when a manual `POST /api/v1/cluster/rebalance` fails before cutover or an operator aborts it. The server starts a split by itself only in opt-in [automatic span split](../maintenance-and-compaction.md#redistribute-spans-onto-an-empty-spare) mode. There the split controller reports the counter, and the state lives in `shard-split.trbl` instead of `active_migration.json`.

## Diagnose

Preserve the coordinator's `active_migration.json`, last phase, ownership epoch, source and target IDs. Check capacity and verification failures.

## Respond

Do not start another rebalance. Before cutover verify the original owner still accepts writes. After cutover follow the [roll-forward procedure](../scale-out.md) and retain both sides until reconciliation.

## Verify recovery

Confirm a single authoritative ring and matching traffic through every coordinator. Recheck affected keys and monitor for repeated aborts.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
