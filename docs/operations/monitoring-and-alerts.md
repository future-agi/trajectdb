# Monitoring, Metrics & Production Alerting

TrajectDB exposes native Prometheus exposition metrics (`text/plain; version=0.0.4`) on `/metrics`, lightweight liveness/readiness probes on `/healthz`, `/readyz`, and `/ping`, gRPC health checking (`grpc.health.v1`) on `:4317`, and a pre-built Grafana dashboard (`deploy/grafana/trajectdb-overview-dashboard.json`) combining live PGwire SQL telemetry with Prometheus engine health.

> For incident response runbooks triggered by the alerts below, see [Troubleshooting](troubleshooting.md). For Kubernetes deployment and Helm values, see [Production Deployment](production-deployment.md).

---

## 1. Observability Architecture

```mermaid
flowchart LR
    subgraph Cluster["TrajectDB Production Cluster"]
        Shard["Storage Shards\n:8081/metrics, /healthz, /readyz\n:5432 PGwire SQL"]
        Coord["Coordinators\n:8081/metrics, /healthz, /readyz"]
        Raft["Raft Control Plane\n:8081/healthz, /readyz"]
        Comp["Stateless Compactor\n:8081/healthz, /readyz"]
    end

    SM["Prometheus / ServiceMonitor\nScrape :8081/metrics (15s)"] --> AM["Alertmanager\nPagerDuty / Slack / Opsgenie"]
    Shard --> SM
    Coord --> SM
    SM --> Graf["Grafana Overview Dashboard\n(Prometheus + PGwire SQL)"]
    Shard --> Graf
```

!!! tip "Dedicated Plaintext Probe Port (`--health-bind 0.0.0.0:8081`)"
    Always configure `--health-bind 0.0.0.0:8081` in Kubernetes so kubelet probes (`/healthz`, `/readyz`) and Prometheus `ServiceMonitor` scrapes (`/metrics`) work reliably even when the main ingress port (`--bind :4318`) enforces strict TLS 1.3 + client mTLS or RBAC API-key authentication. Never expose `:8081` outside your cluster network!

---

## 2. Complete Prometheus `/metrics` Catalog

### 2.1 Storage Node & Engine Metrics (`src/engine.rs`)

Every `trajectdb serve` instance exports the following **31 metrics** at `GET /metrics`:

#### Telemetry, Eval & Multimodal Inventory Gauges

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_spans_total` | `gauge` | Total stored AI agent spans across memtable and segments |
| `trajectdb_traces_total` | `gauge` | Total distinct traces tracked |
| `trajectdb_users_total` | `gauge` | Total distinct users tracked |
| `trajectdb_conversations_total` | `gauge` | Total distinct conversations/sessions tracked |
| `trajectdb_eval_scores_total` | `gauge` | Total evaluation scores stored in `eval_lsm` |
| `trajectdb_memories_total` | `gauge` | Total bi-temporal agent memories stored |
| `trajectdb_sensor_frames_total` | `gauge` | Total robotics/telemetry sensor frames stored |
| `trajectdb_media_assets_total` | `gauge` | Total multimodal media assets indexed |
| `trajectdb_computer_actions_total` | `gauge` | Total computer-use action events stored |
| `trajectdb_materialized_views_total` | `gauge` | Active persisted Materialized Views |

#### Storage, Tiering & Compression Gauges

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_columnar_segments` | `gauge` | Active `.tseg` columnar segment count (alert if unbounded bloat occurs) |
| `trajectdb_columnar_disk_bytes` | `gauge` | Total bytes on disk across active `.tseg` columnar segments |
| `trajectdb_merkle_dedup_ratio` | `gauge` | Merkle-DAG content-addressed prompt/prefix deduplication savings multiplier (e.g., `4.2500`) |
| `trajectdb_tape_segments_total` | `gauge` | Segments archived to sequential WORM `.ttape` containers |

#### Throughput, WAL Group Commit & Query Counters

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_ingests_total` | `counter` | Cumulative span ingest operations (`rate(...[5m])` = ingests/sec) |
| `trajectdb_queries_total` | `counter` | Cumulative SQL/ATQL queries executed (`rate(...[5m])` = QPS) |
| `trajectdb_query_cache_hits_total` | `counter` | Cumulative query result cache hits |
| `trajectdb_wal_last_lsn` | `gauge` | Highest durable WAL Log Sequence Number (record for PITR checkpoints) |
| `trajectdb_group_commit_batches_total` | `counter` | Cumulative leader-follower WAL group-commit batches flushed |
| `trajectdb_group_commit_writers_coalesced_total` | `counter` | Cumulative concurrent writers coalesced into group-commit batches (divide rate by `batches_total` for fan-in ratio) |

#### Durability, S3 & Bit-Rot Error Indicators

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_wal_errors_total` | `counter` | Cumulative WAL write or fsync errors (**must remain `0`**) |
| `trajectdb_flush_errors_total` | `counter` | Cumulative segment flush errors (**must remain `0`**) |
| `trajectdb_s3_errors_total` | `counter` | Cumulative S3/object-store PUT/GET/CAS sync errors |
| `trajectdb_scrub_corrupted_objects` | `gauge` | Corrupted objects detected by last CRC32C/BLAKE3 integrity scrub (**page immediately if `> 0`**) |

#### Kernel I/O & Column Block Cache Metrics

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_kernel_hw_crc32c` | `gauge` | `1` if hardware-accelerated CRC32C (`SSE4.2` / `ARMv8`) is active, `0` otherwise |
| `trajectdb_kernel_mmap_active_segments` | `gauge` | Count of currently memory-mapped zero-copy `.tseg` segments |
| `trajectdb_kernel_mmap_read_hits_total` | `counter` | Cumulative zero-copy mmap segment reads |
| `trajectdb_kernel_io_uring_available` | `gauge` | `1` if Linux `io_uring` async kernel I/O is available, `0` otherwise |
| `trajectdb_column_cache_hits_total` | `counter` | Cumulative in-memory column block cache hits |
| `trajectdb_column_cache_misses_total` | `counter` | Cumulative in-memory column block cache misses |
| `trajectdb_column_cache_bytes` | `gauge` | Current RAM bytes occupied by the column block cache |

### 2.2 Coordinator & Distributed Cluster Metrics (`src/cluster/coordinator.rs`)

Every `trajectdb coordinator` instance exports **8 cluster-routing and rebalancing metrics** at `GET /metrics`:

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_coordinator_shards` | `gauge` | Active shard count in the consistent-hash topology ring |
| `trajectdb_coordinator_ejected_endpoints` | `gauge` | Shard endpoints currently ejected by the health circuit breaker (**page if `> 0`**) |
| `trajectdb_coordinator_routed_writes_total` | `counter` | Cumulative write requests routed to owning shard leaders |
| `trajectdb_coordinator_scatter_queries_total` | `counter` | Cumulative scatter-gather analytical queries fanned out across shards |
| `trajectdb_coordinator_replica_failovers_total` | `counter` | Cumulative automatic read/write failovers to healthy replica endpoints |
| `trajectdb_coordinator_pooled_reuses_total` | `counter` | Cumulative persistent HTTP/mTLS connection pool reuses to shards |
| `trajectdb_coordinator_rebalance_active` | `gauge` | `1` while a live shard rebalance (`Preparing`, `Backfilling`, `Verifying`) is in progress, `0` when idle |
| `trajectdb_coordinator_rebalance_spans_migrated_total` | `counter` | Cumulative spans migrated across shards during online rebalancing |

### 2.3 Staging Shadow-Diff Metrics (`deploy/k8s-sandbox/shadow-diff-cronjob.yaml`)

When running ClickHouse-to-TrajectDB shadow parity checks, the sandbox `CronJob` emits **5 parity gauges** labeled with `namespace="trajectdb-sandbox"`:

| Metric Name | Type | Description |
| :--- | :--- | :--- |
| `trajectdb_sandbox_shadow_diff_pass` | `gauge` | `1` if latest shadow-diff passed with zero mismatches, `0` otherwise |
| `trajectdb_sandbox_shadow_diff_checks_total` | `gauge` | Total parity checks executed in the latest run |
| `trajectdb_sandbox_shadow_diff_passed_total` | `gauge` | Parity checks passed in the latest run |
| `trajectdb_sandbox_shadow_diff_mismatches_total` | `gauge` | Parity mismatches detected (**blocks production cutover if `> 0`**) |
| `trajectdb_sandbox_shadow_diff_last_run_timestamp_seconds` | `gauge` | Unix epoch seconds of the most recent completed shadow-diff run |

---

## 3. Grafana Overview Dashboard (`deploy/grafana/`)

TrajectDB ships a ready-to-import Grafana dashboard at `deploy/grafana/trajectdb-overview-dashboard.json` (refresh `15s`, default window `6h`) backed by two datasources:

- `trajectdb-pgwire` (PostgreSQL datasource pointed at TrajectDB PGwire `:5432`)
- `trajectdb-prometheus` (Prometheus datasource scraping `:8081/metrics`)

### Dashboard Panel Breakdown (16 Built-In Panels + 4 Recommended Production SLO Panels)

| Row | Panel ID | Title | Datasource | Query / Metric Summary |
| :--- | :---: | :--- | :--- | :--- |
| **Row 1: Executive KPIs** | `1` | Total Spans | PGwire SQL | `SELECT COUNT(*) AS total_spans FROM spans` |
| | `2` | Total Traces | PGwire SQL | `SELECT COUNT(*) AS total_traces FROM traces` |
| | `3` | Total Token Burn | PGwire SQL | `SELECT SUM(input_tokens) + SUM(output_tokens) AS total_tokens FROM spans` |
| | `4` | Total LLM Cost (USD) | PGwire SQL | `SELECT SUM(cost_usd) AS total_cost_usd FROM spans` (`yellow >= $100`, `red >= $1000`) |
| | `5` | Span Error Rate (%) | PGwire SQL | `100.0 * COUNT_IF(status = 'ERROR') / COUNT(*)` (`yellow >= 2%`, `red >= 5%`) |
| | `6` | Eval Pass Rate (%) | PGwire SQL | `100.0 * COUNT_IF(value_bool = true) / COUNT(*) FROM scores` (`red < 80%`, `green >= 92%`) |
| **Row 2: Throughput & Latency** | `7` | Span Throughput & Errors / Min | PGwire SQL | `DATE_TRUNC('minute', start_ns)` span & error bar timeseries |
| | `8` | Span Latency Percentiles (ms) | PGwire SQL | `P50(duration_ms)`, `P95(duration_ms)`, `P99(duration_ms)` per minute |
| **Row 3: Cost, Models & Users** | `9` | Token Burn, Cost & Latency by Model | PGwire SQL | `GROUP BY model ORDER BY cost_usd DESC` |
| | `10` | Top Failing Models & Agents | PGwire SQL | `WHERE status = 'ERROR' GROUP BY model, agent_name LIMIT 20` |
| | `11` | Top Users by Cost & Eval Pass Rate | PGwire SQL | `SELECT user_id, trace_count, span_count, total_cost_usd, pass_rate FROM users LIMIT 20` |
| | `12` | Evaluation Quality by Scorer | PGwire SQL | `GROUP BY name` avg score & pass rate across `scores` |
| | `13` | Slowest & Highest-Impact Traces | PGwire SQL | `SELECT ... FROM traces ORDER BY duration_ms DESC LIMIT 25` |
| **Row 4: Storage & Cluster Health** | `14` | Engine Ingest & Query Throughput | Prometheus | `rate(trajectdb_ingests_total[5m])`, `rate(trajectdb_queries_total[5m])`, `rate(trajectdb_query_cache_hits_total[5m])` |
| | `15` | Merkle Dedup, Segments & Group Commit | Prometheus | `avg(trajectdb_merkle_dedup_ratio)`, `sum(trajectdb_columnar_segments)`, WAL group-commit fan-in ratio |
| | `16` | Durability, Scrubber & Circuit Breaker | Prometheus | `trajectdb_scrub_corrupted_objects`, `increase(trajectdb_wal_errors_total[5m]) + flush_errors`, `trajectdb_s3_errors_total`, `trajectdb_coordinator_ejected_endpoints` |
| **Recommended SLO Extensions** | `17` | Column Cache Hit Ratio (%) | Prometheus | `100 * rate(trajectdb_column_cache_hits_total[5m]) / clamp_min(rate(hits[5m]) + rate(misses[5m]), 1)` |
| | `18` | Container RSS & Disk Watermark | cAdvisor / K8s | `container_memory_working_set_bytes{container="trajectdb"}` & `kubelet_volume_stats_used_bytes` |
| | `19` | Query Engine P99 Latency (ms) | PGwire SQL | `SELECT P99(elapsed_ms) AS query_p99_ms FROM system.query_log` |
| | `20` | Multi-Raft / Coordinator Failovers | Prometheus | `rate(trajectdb_coordinator_replica_failovers_total[5m])` & `count(up{job="trajectdb-raft"} == 1)` |

---

## 4. Production Prometheus Alerting Rules

Save the following `PrometheusRule` (for `kube-prometheus-stack`) or standalone `alerts.yml` to enforce production durability, availability, latency, and capacity SLOs.

### SLO Threshold Summary

| Alert Name | Severity | Threshold | Window (`for`) | Runbook Link |
| :--- | :---: | :--- | :---: | :--- |
| `TrajectDbBitRotDetected` | `critical` | `trajectdb_scrub_corrupted_objects > 0` | `0m` (immediate) | [Corruption Playbook](troubleshooting.md#43-crc32c-blake3-corruption-detected) |
| `TrajectDbWalOrFlushErrors` | `critical` | `increase(wal_errors + flush_errors[5m]) > 0` | `1m` | [Disk & WAL Playbook](troubleshooting.md#42-disk-full-wal-growth-segment-bloat) |
| `TrajectDbS3SyncErrors` | `critical` | `increase(trajectdb_s3_errors_total[5m]) > 3` | `2m` | [Stateless S3 Playbook](troubleshooting.md#47-stateless-s3-sync-lag-errors) |
| `TrajectDbCoordinatorEndpointsEjected` | `critical` | `trajectdb_coordinator_ejected_endpoints > 0` | `1m` | [Quorum Playbook](troubleshooting.md#46-multi-raft-quorum-loss-split-brain-recovery) |
| `TrajectDbRaftQuorumLoss` | `critical` | Live Raft pods `< 2` (out of 3) | `30s` | [Quorum Playbook](troubleshooting.md#46-multi-raft-quorum-loss-split-brain-recovery) |
| `TrajectDbDiskWatermarkCritical` | `critical` | PVC free space `< 15%` | `5m` | [Disk Playbook](troubleshooting.md#42-disk-full-wal-growth-segment-bloat) |
| `TrajectDbHighMemoryRss` | `warning` | Pod working-set RSS `> 85%` of limit | `10m` | [OOM Playbook](troubleshooting.md#41-oom-kills-high-memory-rss) |
| `TrajectDbSegmentBloatHigh` | `warning` | `trajectdb_columnar_segments > 500` | `15m` | [Compaction Guide](maintenance-and-compaction.md#2-compaction-lifecycle-tseg-and-ctseg) |
| `TrajectDbReplicaFailoverSpike` | `warning` | `increase(replica_failovers_total[5m]) > 5` | `2m` | [Quorum Playbook](troubleshooting.md#46-multi-raft-quorum-loss-split-brain-recovery) |
| `TrajectDbIngestStalled` | `warning` | `rate(trajectdb_ingests_total[10m]) == 0` (when active) | `10m` | [Troubleshooting](troubleshooting.md) |
| `TrajectDbColumnCacheHitRatioLow` | `warning` | Cache hit ratio `< 70%` under load | `15m` | [Slow Query Playbook](troubleshooting.md#48-slow-query-debugging-runaway-queries) |
| `TrajectDbShadowDiffMismatch` | `warning` | `trajectdb_sandbox_shadow_diff_mismatches_total > 0` | `0m` | [Sandbox Validation](sandbox-and-shadow-validation.md) |

### Complete `PrometheusRule` YAML

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: trajectdb-production-alerts
  namespace: monitoring
  labels:
    release: kube-prometheus-stack
spec:
  groups:
    - name: trajectdb.durability
      interval: 15s
      rules:
        - alert: TrajectDbBitRotDetected
          expr: sum by (namespace, pod) (trajectdb_scrub_corrupted_objects) > 0
          for: 0m
          labels:
            severity: critical
          annotations:
            summary: "Bit-rot or CRC32C/BLAKE3 corruption detected on {{ $labels.pod }}"
            description: "Background integrity scrubber reported {{ $value }} corrupted storage object(s). Isolate node immediately and restore from verified BLAKE3 backup or healthy Raft replica."

        - alert: TrajectDbWalOrFlushErrors
          expr: >
            (sum by (namespace, pod) (increase(trajectdb_wal_errors_total[5m]))
            + sum by (namespace, pod) (increase(trajectdb_flush_errors_total[5m]))) > 0
          for: 1m
          labels:
            severity: critical
          annotations:
            summary: "WAL or segment flush errors on {{ $labels.pod }}"
            description: "{{ $value }} WAL/flush error(s) in the last 5m. Check NVMe disk space, inode exhaustion, and kernel I/O logs."

        - alert: TrajectDbS3SyncErrors
          expr: sum by (namespace, pod) (increase(trajectdb_s3_errors_total[5m])) > 3
          for: 2m
          labels:
            severity: critical
          annotations:
            summary: "Elevated S3 object-store sync errors on {{ $labels.pod }}"
            description: "{{ $value }} S3 PUT/GET/CAS errors over 5m. Check IAM/IRSA credentials, bucket connectivity, and CAS contention."

    - name: trajectdb.cluster_and_quorum
      interval: 15s
      rules:
        - alert: TrajectDbCoordinatorEndpointsEjected
          expr: sum by (namespace, pod) (trajectdb_coordinator_ejected_endpoints) > 0
          for: 1m
          labels:
            severity: critical
          annotations:
            summary: "Coordinator {{ $labels.pod }} ejected {{ $value }} shard endpoint(s)"
            description: "One or more storage shards failed coordinator health checks and were ejected from the routing pool."

        - alert: TrajectDbRaftQuorumLoss
          expr: count by (namespace) (up{job=~".*trajectdb.*raft.*"} == 1) < 2
          for: 30s
          labels:
            severity: critical
          annotations:
            summary: "TrajectDB Raft control-plane quorum loss in {{ $labels.namespace }}"
            description: "Fewer than 2 of 3 Raft nodes are reachable. Topology writes are paused until quorum is restored."

        - alert: TrajectDbReplicaFailoverSpike
          expr: sum by (namespace) (increase(trajectdb_coordinator_replica_failovers_total[5m])) > 5
          for: 2m
          labels:
            severity: warning
          annotations:
            summary: "Frequent shard replica failovers in {{ $labels.namespace }}"
            description: "{{ $value }} replica failovers recorded in 5m. Investigate shard pod restarts, mTLS expiry, or network flaps."

    - name: trajectdb.capacity_and_performance
      interval: 30s
      rules:
        - alert: TrajectDbHighMemoryRss
          expr: >
            (container_memory_working_set_bytes{container=~"trajectdb.*"}
            / container_spec_memory_limit_bytes{container=~"trajectdb.*"}) > 0.85
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "TrajectDB pod {{ $labels.pod }} RSS above 85% of container limit"
            description: "Consider reducing --block-cache-mb or --max-query-memory-mb, or run SYSTEM DROP MARK CACHE."

        - alert: TrajectDbDiskWatermarkWarning
          expr: >
            (kubelet_volume_stats_available_bytes{persistentvolumeclaim=~"data-.*trajectdb.*"}
            / kubelet_volume_stats_capacity_bytes{persistentvolumeclaim=~"data-.*trajectdb.*"}) < 0.25
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "PVC {{ $labels.persistentvolumeclaim }} free disk below 25%"
            description: "Run OPTIMIZE TABLE FINAL / VACUUM, evaluate retention tiers, or expand PVC capacity."

        - alert: TrajectDbDiskWatermarkCritical
          expr: >
            (kubelet_volume_stats_available_bytes{persistentvolumeclaim=~"data-.*trajectdb.*"}
            / kubelet_volume_stats_capacity_bytes{persistentvolumeclaim=~"data-.*trajectdb.*"}) < 0.15
          for: 5m
          labels:
            severity: critical
          annotations:
            summary: "PVC {{ $labels.persistentvolumeclaim }} free disk below 15%"
            description: "Immediate action required to prevent WAL write failures. Expand volume or offload cold segments to S3."

        - alert: TrajectDbSegmentBloatHigh
          expr: max by (namespace, pod) (trajectdb_columnar_segments) > 500
          for: 15m
          labels:
            severity: warning
          annotations:
            summary: "High uncompacted segment count ({{ $value }}) on {{ $labels.pod }}"
            description: "Verify merges are not paused (SYSTEM START MERGES) and check compactor worker health."

        - alert: TrajectDbColumnCacheHitRatioLow
          expr: >
            (sum by (pod) (rate(trajectdb_column_cache_hits_total[5m]))
            / clamp_min(sum by (pod) (rate(trajectdb_column_cache_hits_total[5m])
              + rate(trajectdb_column_cache_misses_total[5m])), 1)) < 0.70
            and sum by (pod) (rate(trajectdb_queries_total[5m])) > 1
          for: 15m
          labels:
            severity: warning
          annotations:
            summary: "Column block cache hit ratio below 70% on {{ $labels.pod }}"
            description: "Increase --block-cache-mb or optimize query predicates to leverage zone-map pruning."

        - alert: TrajectDbIngestStalled
          expr: >
            sum by (namespace) (rate(trajectdb_ingests_total[10m])) == 0
            and sum by (namespace) (trajectdb_spans_total) > 0
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "Zero span ingests recorded for 10m in {{ $labels.namespace }}"
            description: "Verify upstream OTLP/ClickHouse writers, API keys, and rate limits (--rate-limit-rps)."

        - alert: TrajectDbShadowDiffMismatch
          expr: trajectdb_sandbox_shadow_diff_mismatches_total > 0
          for: 0m
          labels:
            severity: warning
          annotations:
            summary: "ClickHouse vs TrajectDB shadow-diff detected {{ $value }} mismatch(es)"
            description: "Inspect the shadow-diff CronJob logs before proceeding with production cutover."
```

### Monitoring Query P99 Latency & Materialized View Lag via SQL

In addition to Prometheus counters, query `system.query_log` and `system.tables` from Grafana or a lightweight exporter to track exact query P99 latency and MV freshness:

```sql
-- Query P99 execution latency & cache hit rate over recent queries
SELECT
    COUNT(*) AS total_queries,
    ROUND(P50(elapsed_ms), 2) AS p50_ms,
    ROUND(P95(elapsed_ms), 2) AS p95_ms,
    ROUND(P99(elapsed_ms), 2) AS p99_ms,
    ROUND(100.0 * COUNT_IF(cache_hit = true) / COUNT(*), 2) AS cache_hit_pct
FROM system.query_log;

-- Check active long-running queries exceeding 10 seconds
SELECT query_id, elapsed_ms, query
FROM system.processes
WHERE elapsed_ms > 10000
ORDER BY elapsed_ms DESC;

-- Monitor materialized view refresh lag (stale if > 5 minutes behind wall clock)
SELECT name, engine, total_rows
FROM system.tables
WHERE engine LIKE '%Materialized%' OR engine = 'AggregatingMergeTree';
```

---

## 5. Kubernetes Health Probes & Prometheus `ServiceMonitor`

### Probe Endpoints

| Endpoint | Port | Auth Required? | Response | Recommended Probe |
| :--- | :---: | :---: | :--- | :--- |
| `GET /healthz` (alias `/health`) | `8081` (`--health-bind`) | No | `200 {"status":"ok","engine":"trajectdb"}` | `livenessProbe` |
| `GET /readyz` | `8081` (`--health-bind`) | No | `200 {"status":"ready","engine":"trajectdb"}` | `readinessProbe` |
| `GET /ping` | `4318` | No | `200 Ok.\n` | ClickHouse HTTP load-balancer health check |
| `GET /metrics` | `8081` (`--health-bind`) | No | `200 text/plain; version=0.0.4` | Prometheus `ServiceMonitor` |
| `grpc.health.v1/Check` | `4317` (`--grpc-bind`) | TLS if enabled | `SERVING` | gRPC / Envoy load-balancer health check |

### Production Probe & Graceful Shutdown Configuration (`deploy/helm/trajectdb/templates/shards.yaml`)

```yaml
readinessProbe:
  httpGet:
    path: /readyz
    port: 8081
  initialDelaySeconds: 3
  periodSeconds: 5
livenessProbe:
  httpGet:
    path: /healthz
    port: 8081
  initialDelaySeconds: 5
  periodSeconds: 10
lifecycle:
  preStop:
    exec:
      command:
        - /bin/sh
        - -c
        - >-
          exec /usr/local/bin/trajectdb flush
          --url https://${POD_NAME}.trajectdb-shards.trajectdb.svc.cluster.local:4318/api/v1/admin/flush
          --ca-cert /etc/trajectdb/mesh-tls/ca.crt
          --client-cert /etc/trajectdb/mesh-tls/tls.crt
          --client-key /etc/trajectdb/mesh-tls/tls.key
          --api-key-file /etc/trajectdb/auth/api-keys
          --timeout-secs 45
```

### Enabling the Helm `ServiceMonitor`

Set `serviceMonitor.enabled: true` in your Helm values so Prometheus Operator automatically discovers every shard and coordinator pod:

```yaml
serviceMonitor:
  enabled: true
  interval: "15s"
  additionalLabels:
    release: kube-prometheus-stack
```

---

## Related Documentation

- [Troubleshooting](troubleshooting.md) — Step-by-step incident playbooks for every alert listed above
- [System Tables](../reference/system-tables.md) — Column schemas for `system.metrics`, `system.query_log`, `system.processes`, and `system.parts`
- [Maintenance & Compaction](maintenance-and-compaction.md) — Scrubber intervals, compaction schedules, and cache management
- [Production Deployment](production-deployment.md) — Helm chart tuning and resource sizing
