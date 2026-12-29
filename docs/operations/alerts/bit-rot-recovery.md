# Corruption detected

The [chart rule](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) uses `trajectdb_scrub_corrupted_objects`. Check that the target is still being scraped before interpreting a missing series.

## Diagnose

Identify the object, storage tier, affected shard and first failed scan. Confirm key availability and distinguish unreadable ciphertext from a checksum mismatch.

## Respond

Isolate affected storage. Preserve the original object and logs. Use a verified replica or an [isolated restore](../backup-restore-pitr.md) to recover the data. Never start a member of a Multi-Raft shard on a backup; see [one cluster server with a lost or damaged file](../troubleshooting.md#one-member-lost-file).

## Verify recovery

Rerun the integrity check and compare representative payloads and counts against a trusted recovery point before reopening writes.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
