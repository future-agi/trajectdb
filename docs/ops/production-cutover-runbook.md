# Production Zero-Downtime GCS Cutoff & Cutover Runbook

> **Internal, not published.** This runbook is specific to one deployment (the FutureAGI v2 schema) and is excluded from the documentation site. For the general cutover and rollback procedure, see [Cutover and rollback](../operations/production-cutover-runbook.md).

Use this runbook to migrate a ClickHouse observability workload that uses the FutureAGI v2 schema to a distributed **TrajectDB** Multi-Raft cluster on Google Cloud Storage (GCS). Phase 3 checks parity using the application's shadow traffic. The rollback target of less than 30 seconds applies only while ClickHouse is still receiving and serving current data.

> [!CAUTION]
> **Production Safety Rule:** Never execute export queries against a live primary read/write ClickHouse instance (e.g., `prod-primary` or equivalent). Phase 1 MUST target an offline backup snapshot or an isolated read-only replica with `readonly = 1`, `max_threads <= 4`, and strict network bandwidth throttling. All mutating commands in `benchmarks/prod_10k_suite/cutover_pipeline.py` default to **DRY-RUN**.

---

## 1. Architecture Overview

<!-- illustrative -->
```mermaid
flowchart LR
    CH["ClickHouse Backup / Read-Only Replica (<= T0)"] -->|"Phase 1: Throttled .jsonl.zst"| GCS_STAGE["GCS Staging Prefix (gs://bucket/staging-export/)"]
    GCS_STAGE -->|"Phase 2: trajectdb bulk-convert --cutoff-ts T0"| GCS_PROD["GCS Native Shards (gs://bucket/trajectdb-prod/shard_0..N-1)"]
    GCS_PROD -->|"Atomic CAS Manifest + cutoff_manifest.json"| CLUSTER["TrajectDB Coordinator (:9000 TCP LZ4 / :4318 HTTP) + N Multi-Raft Shards"]
    APP["Application API + OTel Collector"] -->|"Phase 3: Dual-Write (> T0) + TRAJECTDB_SHADOW"| CLUSTER
    APP -->|"Phase 3: Primary Reads (0-diff gate)"| CH_LIVE["ClickHouse Live Cluster"]
    APP -->|"Phase 4: TRAJECTDB_PRIMARY 5% -> 25% -> 100% -> TRAJECTDB_ONLY"| CLUSTER
```

### Why Compound Shard Routing Prevents Elephant-Customer Hotspots

Both offline `trajectdb bulk-convert` and the live TrajectDB `Coordinator` route spans using the identical consistent-hash ring (`ConsistentHashRing::for_shard_count(N)`, `128` virtual nodes per shard, keyed by `trace_id` with `project_id` fallback):

1. **Mega-Elephant Balance:** A single enterprise customer generating 50%+ of total span volume distributes evenly (`~1/N` per shard, max/mean skew `<= 1.15`) across all `N` shards instead of saturating a single node.
2. **Single-Shard Trace Co-Location:** Every span of a trace (plus trace-scoped rows in `traces` and `tracer_eval_logger`) resides on **one** shard, keeping `trace_detail`, `agent_graph`, and `TRAJECTORY` queries single-shard `O(log T)` lookups.
3. **Zero-Gap Cutoff Fence (`T0`):** `bulk-convert --cutoff-ts <T0>` drops any record with timestamp `> T0` and persists per-shard watermarks in `cutoff_manifest.json`, while live dual-write absorbs all writes `>= T0 - overlap` (LWW idempotent deduplication eliminates any boundary overlap cleanly).

---

## 2. Pre-Cutover Sign-Off Checklist

Complete and archive every gate before starting Phase 1:

- [ ] **Staging 10,000-Query Distributed Benchmark PASS:** Executed `benchmarks/prod_10k_suite/run_10k_distributed_benchmark.py --concurrency 32` against the amplified 1,000,000-span (~200 GiB logical JSON) elephant-skewed dataset on a 4-shard GCS cluster with:
  - Point / list / search / catalog families P95 `<= 100 ms`
  - Heavy mega-elephant / global rollup families P95 `<= 250 ms`
  - Error rate `<= 0.1%`, shard skew max/mean `<= 1.25`, and `small`-tenant P95 isolated from `elephant` traffic
- [ ] **Schema Migration Parity:** All 40 FutureAGI ClickHouse v2 schema migrations (`002_spans_v2.sql` .. `040_trajectory_items.sql`) applied cleanly on the target TrajectDB cluster (`trajectdb migrate up` + `trajectdb migrate validate`).
- [ ] **GCS & Workload Identity Auth Verified:** Target GKE/GCE pods obtain OAuth2 Bearer tokens from the GCE metadata server (`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`) with read/write/CAS (`ifGenerationMatch=0`) permissions on `gs://<prod-bucket>/trajectdb-prod/`.
- [ ] **Dual-Write Pre-Armed:** OTel Collector and the application API have a TrajectDB dual writer deployed (feature-flagged OFF) and tested in staging.
- [ ] **Cutoff Timestamp `T0` Frozen:** Select a clean UTC hour boundary `T0` (e.g., `2026-12-15T00:00:00Z`) and start dual-write at `T0 - 15m` so live TrajectDB captures a 15-minute overlap window before `T0`.

---

## 3. Phase-by-Phase Execution Playbook

All commands below use the reusable orchestrator at [cutover_pipeline.py](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_10k_suite/cutover_pipeline.py).

### Phase 1: Throttled Read-Only Export up to Cutoff `T0`

1. **Generate and review the DRY-RUN export plan** (executes zero database queries):

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase1-export \
  --cutoff-ts "2026-12-15T00:00:00Z" \
  --source-mode backup-snapshot \
  --replica-host "<readonly-replica-host>" \
  --gcs-staging-prefix "gs://<prod-bucket>/staging-export/cutover-20261215" \
  --max-threads 4 \
  --max-bandwidth-mbps 150 \
  --out-dir ./cutover_artifacts
```

2. Inspect `./cutover_artifacts/phase1_export_plan_dryrun.json` to confirm:
   - Target host is an isolated backup/read-only replica (never a primary writer).
   - Every table query enforces `WHERE <ts_col> <= toDateTime64('<T0>', 6, 'UTC')` and `SETTINGS readonly = 1`.
   - All 19 tables in `EXPORT_TABLES` are listed, from `spans`, `traces`, `trace_sessions` and `end_users` through `tracer_eval_logger`, `model_hub_cell`, `usage_apicalllog` and `trajectory_items`.

3. **Execute throttled read-only export** (requires explicit `--execute --i-understand-prod-readonly` safety lock; supply `CLICKHOUSE_PASSWORD` via environment variable only):

<!-- illustrative -->
```bash
export CLICKHOUSE_PASSWORD="<from-secret-manager>"
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase1-export \
  --cutoff-ts "2026-12-15T00:00:00Z" \
  --source-mode backup-snapshot \
  --replica-host "<readonly-replica-host>" \
  --gcs-staging-prefix "gs://<prod-bucket>/staging-export/cutover-20261215" \
  --max-threads 4 \
  --max-bandwidth-mbps 150 \
  --out-dir ./cutover_artifacts \
  --execute \
  --i-understand-prod-readonly
```

**Phase 1 Exit Criteria:** `phase1_export_manifest.json` written with non-zero compressed byte sizes for all exported tables and zero replica CPU/replication-lag alerts.

---

### Phase 2: Native Bulk Conversion to GCS + Integrity & Manifest Verification

Pull the staging `.jsonl.zst` files onto a dedicated conversion VM with SSD scratch space (or stream from local staging dir) and convert directly into TrajectDB's native optimal layout (4 MiB solid-block Zstd Merkle packfiles + `.tseg` with `trace_id_hll` & shredded subcolumns + `.tidx` FST + `.ctseg` V2 Zstd):

1. **Dry-run verification of exact `trajectdb bulk-convert` command:**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase2-convert \
  --input-dir /var/tmp/trajectdb_export_staging \
  --cutoff-ts "2026-12-15T00:00:00Z" \
  --gcs-out "gs://<prod-bucket>/trajectdb-prod" \
  --shards 8 \
  --workers 24 \
  --compression-profile balanced \
  --local-shards-dir /var/tmp/trajectdb_shards_mirror \
  --trajectdb-bin /usr/local/bin/trajectdb \
  --out-dir ./cutover_artifacts
```

2. **Execute conversion, GCS publish, and automated `verify_integrity()` + `trajectdb scrub`:**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase2-convert \
  --input-dir /var/tmp/trajectdb_export_staging \
  --cutoff-ts "2026-12-15T00:00:00Z" \
  --gcs-out "gs://<prod-bucket>/trajectdb-prod" \
  --shards 8 \
  --workers 24 \
  --compression-profile balanced \
  --local-shards-dir /var/tmp/trajectdb_shards_mirror \
  --trajectdb-bin /usr/local/bin/trajectdb \
  --out-dir ./cutover_artifacts \
  --execute
```

3. **Boot production Multi-Raft shard StatefulSets + Coordinator** pointing at `gs://<prod-bucket>/trajectdb-prod/shard_<i>/` with `--broadcast-dimension-tables end_users,trace_sessions,end_user_id_remap,trace_session_id_remap` (`TRAJECTDB_BROADCAST_DIMENSION_TABLES` / Helm `coordinator.broadcastDimensionTables`), verify `/readyz` returns HTTP `200`, and apply the 40 schema migrations idempotently. Rows loaded into `end_users` and `trace_sessions` by `trajectdb bulk-convert` are spread across shards rather than replicated to every shard, and `trajectdb bulk-convert` does not load `end_user_id_remap` or `trace_session_id_remap`; because a coordinator reads a listed table from one shard only, load `end_users` and `trace_sessions` again from the staging files of phase 1 (or export them from each shard directly) before running `TRUNCATE`, then `TRUNCATE` and reload them through the coordinator with `--broadcast-dimension-tables` configured, load `end_user_id_remap` and `trace_session_id_remap` through the coordinator, and then reload `end_users_dict` and `trace_sessions_dict` with `SYSTEM RELOAD DICTIONARY <name>` (or `SYSTEM RELOAD DICTIONARIES`) — do this before the dual write to TrajectDB is switched on; if it runs already, pause it and export both tables from every shard, because the staging files end at T0. The Helm chart's default object layout is `<objectStore.prefixRoot>/<release>-shard-<ordinal>`, not bulk-convert's `shard_<i>`, so map each shard to its converted prefix explicitly and verify reads after a restart on an isolated copy before continuing.

4. **Verify `phase2_verification_receipt.json` & `cutoff_manifest.json`:**
   - `all_shards_integrity_ok == true` (`verify_integrity()` + `trajectdb scrub` exit code `0` on every shard)
   - `shard_skew_max_over_mean <= 1.25`
   - `cdc_watermarks_ns` per shard matches `<= T0` and overlaps cleanly with the live dual-write stream started at `T0 - 15m`

**Phase 2 Exit Criteria:** Coordinator serves live read probes across all `N` shards, `trajectdb_scrub_corrupted_objects == 0`, and zero records missing across the `T0` boundary.

---

### Phase 3: `TRAJECTDB_SHADOW` Dual-Write & 24–48h Zero-Diff Parity Soak

In Phase 3, ClickHouse remains 100% user-facing while the application executes every query in parallel against TrajectDB through its shadow router (`TRAJECTDB_SHADOW` routing mode) and emits structured diff counters (`shadow_diff_count`, plus `shadow_queries_executed_total`, which the monitor also requires).

1. **Generate the `TRAJECTDB_SHADOW` environment patch:**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase3-shadow \
  --trajectdb-host trajectdb-coordinator.trajectdb.svc.cluster.local \
  --trajectdb-tcp-port 9000 \
  --trajectdb-http-url http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318 \
  --query-types ALL \
  --out-dir ./cutover_artifacts
```

2. Apply `phase3_shadow_env_patch.json` (`TRAJECTDB_DUAL_WRITE_ENABLED=true`, `QUERY_TYPES_TRAJECTDB_SHADOW=SPAN_LIST,TRACE_LIST,...`) via GitOps / Kubernetes rollout.

3. **Run the automated 0-diff parity monitor across the 24–48h soak window:**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase3-shadow \
  --monitor-metrics-url "http://<app-metrics-host>:9100/metrics" \
  --soak-hours 24 \
  --poll-interval-secs 60 \
  --max-allowed-diffs 0 \
  --max-allowed-errors 0 \
  --out-dir ./cutover_artifacts
```

**Phase 3 Exit Criteria (Mandatory Go/No-Go Gate):**

| Gate Metric | Required Threshold | Blocking? |
| :--- | :--- | :---: |
| `shadow_diff_count` (24–48h cumulative) | `0` | **YES** |
| TrajectDB shadow error rate | `< 0.01%` | **YES** |
| Dual-write ingest lag | `< 5 seconds` | **YES** |
| TrajectDB P95 vs ClickHouse P95 | Equal or faster across all 12 query families | **YES** |
| `trajectdb_coordinator_ejected_endpoints` | `0` | **YES** |
| `trajectdb_scrub_corrupted_objects` | `0` | **YES** |

---

### Phase 4: Progressive Tenant Cutover (`5%` → `25%` → `100%` → `TRAJECTDB_ONLY`)

Promote traffic through four stages, holding each for a minimum observation soak. Keep dual-write enabled through `100pct`. Use the same persistent `--out-dir` for all operations on this deployment, including rollback. The CLI checks local stage plans and cannot detect changes made elsewhere.

1. **Stage 1 — Canary `5%` (`TRAJECTDB_PRIMARY`, small/medium tenants, hold 12–24h):**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase4-cutover \
  --stage 5pct \
  --coord-http-url http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318 \
  --k8s-namespace "<app-namespace>" \
  --k8s-deployment "<app-deployment>" \
  --out-dir ./cutover_artifacts \
  --execute
```

2. **Stage 2 — Enterprise `25%` (`TRAJECTDB_PRIMARY`, includes 1 large tenant, hold 24h):**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase4-cutover \
  --stage 25pct \
  --coord-http-url http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318 \
  --k8s-namespace "<app-namespace>" \
  --k8s-deployment "<app-deployment>" \
  --out-dir ./cutover_artifacts \
  --execute
```

3. **Stage 3 — Full Fleet `100%` (`TRAJECTDB_PRIMARY`, includes mega-elephant tenants, dual-write STILL ON, hold 48h):**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase4-cutover \
  --stage 100pct \
  --coord-http-url http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318 \
  --k8s-namespace "<app-namespace>" \
  --k8s-deployment "<app-deployment>" \
  --out-dir ./cutover_artifacts \
  --execute
```

4. **Stage 4 — Steady State `TRAJECTDB_ONLY` (disables ClickHouse reads and dual-write after 48h clean 100% soak):**

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase4-cutover \
  --stage trajectdb-only \
  --coord-http-url http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318 \
  --k8s-namespace "<app-namespace>" \
  --k8s-deployment "<app-deployment>" \
  --out-dir ./cutover_artifacts \
  --execute
```

---

## 4. Rollback while dual-write is active (target under 30 seconds)

Trigger an immediate rollback if ANY of the following occur during Phase 3 or Phase 4 (`5pct` / `25pct` / `100pct`):

- Any sustained non-zero `shadow_diff_count` affecting user-visible counts or scores
- API 5xx rate rises `> 0.1%` above baseline for `> 2 minutes`
- P95 latency exceeds `250 ms` on interactive list/detail views for `> 5 minutes`
- Any shard enters unrecoverable split-brain or `trajectdb_coordinator_ejected_endpoints > 0` for `> 60s`

### Single-Command Rollback

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase4-cutover \
  --stage rollback \
  --k8s-namespace "<app-namespace>" \
  --k8s-deployment "<app-deployment>" \
  --out-dir ./cutover_artifacts \
  --execute
```

Through Stages `5pct`, `25pct` and `100pct`, `TRAJECTDB_DUAL_WRITE_ENABLED="true"` keeps ClickHouse receiving writes. Confirm it has the latest writes before switching reads back. Rollback clears TrajectDB read routing without backfilling ClickHouse and keeps TrajectDB dual-write enabled for diagnosis.

### Recovery after `trajectdb-only`

Once dual-write stops, ClickHouse misses new writes. Switching reads back would hide those records. Freeze or capture new writes, restore ClickHouse write access, backfill the gap and verify parity up to a common cutoff before changing routing. Restarting dual-write alone does not repair the gap.

The CLI checks `phase4_cutover_trajectdb-only.json` in the `--out-dir` before planning or executing rollback. An `EXECUTE` record blocks both by default, including an interrupted attempt, because the plan is written before the Kubernetes update. A preview writes `phase4_cutover_<stage>.dry-run.json` instead, so it never replaces an `EXECUTE` record. Legacy `DRY_RUN` records do not block rollback. A record the CLI cannot read, or one without a `DRY_RUN` or `EXECUTE` mode, also blocks rollback, with or without the acknowledgement below; inspect and repair it first.

After reconciling the data, use the explicit acknowledgement below. It bypasses the history check for an executed stage and does not perform a backfill. The CLI rejects the flag on any other stage and does not accept abbreviations of it. The rollback plan records the acknowledgement in `allow_post_trajectdb_only_rollback`.

<!-- illustrative -->
```bash
python3 benchmarks/prod_10k_suite/cutover_pipeline.py phase4-cutover \
  --stage rollback --allow-post-trajectdb-only-rollback \
  --k8s-namespace "<app-namespace>" \
  --k8s-deployment "<app-deployment>" \
  --out-dir ./cutover_artifacts \
  --execute
```

A direct `kubectl set env` patch of the Deployment skips this history check, so use the CLI for rollback.

---

## 5. Production Monitoring & Alerting Reference

Monitor the following Prometheus metrics exposed by TrajectDB Coordinator and shards (`GET /metrics`):

| Metric | Healthy Target | Page Threshold |
| :--- | :--- | :--- |
| `trajectdb_coordinator_ejected_endpoints` | `0` | `> 0` for `60s` |
| `trajectdb_scrub_corrupted_objects` | `0` | `> 0` immediate |
| `trajectdb_wal_errors_total` / `trajectdb_flush_errors_total` | `0` increase | `rate > 0` for `2m` |
| `trajectdb_s3_errors_total` (GCS/S3 transport errors) | `0` increase | `rate > 0.01/s` for `2m` |
| `trajectdb_column_cache_hits_total / (hits + misses)` | `> 85%` steady state | `< 60%` for `15m` |
| `trajectdb_spans_total` across shards (`max / avg`) | `<= 1.25` | `> 1.50` |
| `shadow_diff_count` (Phase 3 & Phase 4 shadow) | `0` | `> 0` immediate |

---

## 6. Post-Cutover Decommissioning Checklist (Day +14 to Day +30)

1. Retain the ClickHouse cluster in read-only cold archive for 14 days after `TRAJECTDB_ONLY` activation.
2. Verify TrajectDB automated backups (`trajectdb backup` + `trajectdb verify-backup`) and background CRC32C/BLAKE3 scrubber (`trajectdb_scrub_corrupted_objects == 0`) over 14 consecutive days.
3. Take a final ClickHouse GCS archival snapshot for compliance retention, then scale down ClickHouse compute nodes and verify expected GCS storage & compute cost savings.
