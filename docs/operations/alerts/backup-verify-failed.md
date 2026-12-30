# Backup verification failed

The [chart rule](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/prometheusrule.yaml) fires immediately (`for: 0m`) when the latest finished `<release>-backup-verify-*` Job failed, using four kube-state-metrics series: `kube_job_status_failed`, `kube_job_status_succeeded`, `kube_job_status_active`, and `kube_job_status_start_time`. Check that all four series are still being scraped before interpreting a missing alert.

## Diagnose

Identify the failed Job and container, its mount and the exact backup path. Check service identity, permissions, available space and access to required keys.

## Respond

Preserve the log of the failed Job and the latest known good copy. The drill deletes its own copy after a failure too, so to inspect one, take a backup by hand under a name that does not start with `verify-`. Repair the cause, rerun verification in isolation and check the separate retention process.

## Verify recovery

Complete a [restore drill](../backup-restore-pitr.md) with a retained off-node copy and compare representative data. A successful Job alone does not prove recovery.

Return to [monitoring and alerts](../monitoring-and-alerts.md).
