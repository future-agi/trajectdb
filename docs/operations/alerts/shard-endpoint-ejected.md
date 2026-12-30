# Shard endpoint ejected

The [chart rule](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) uses `trajectdb_coordinator_ejected_endpoints`. Check that the target is still being scraped before interpreting a missing series.

Each coordinator counts its own ejected endpoints, and the alert shows the highest count that one coordinator reports.

## Diagnose

Identify the failing shard and compare its readiness with coordinator-side connection failures. Check DNS, certificate names, endpoint changes and saturation.

## Respond

Restore the endpoint or an authorized replica with matching ownership. Keep traffic away from a divergent shard. Avoid repeated coordinator restarts that conceal recurring ejections.

## Verify recovery

Verify a routed query against the affected shard and check that ejection counts return to the expected level.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
