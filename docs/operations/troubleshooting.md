# Troubleshooting & Incident Response Playbooks

This manual provides a complete reference of every ClickHouse Native TCP (`CH_ERR_*`) and HTTP REST (`DbError`) error code returned by TrajectDB, followed by eight step-by-step incident playbooks for diagnosing and resolving production issues quickly and safely.

> For Prometheus alert thresholds that trigger these playbooks, see [Monitoring & Alerts](monitoring-and-alerts.md). For backup and PITR commands referenced in recovery procedures, see [Backup, Restore & PITR](backup-restore-pitr.md).

---

## 1. First-Response Triage Flow

Always start an incident by capturing node diagnostics **before** restarting pods (restarts clear in-memory `system.processes` and active lock state):

```mermaid
flowchart TD
    Start["Alert or Client Error"] --> Health["1. Check /healthz, /readyz & /metrics\n+ trajectdb doctor --url ..."]
    Health --> Branch{"Primary Symptom?"}
    Branch -- "CH_ERR_241 / OOMKill" --> OOM["Playbook 4.1:\nOOM & High RSS"]
    Branch -- "ERR_IO / WAL/Flush Errors" --> Disk["Playbook 4.2:\nDisk Full & Segment Bloat"]
    Branch -- "CH_ERR_271 / scrub > 0" --> Corrupt["Playbook 4.3:\nCRC32C / BLAKE3 Corruption"]
    Branch -- "TLS Handshake / Cert Error" --> TLS["Playbook 4.4:\nTLS 1.3 & mTLS Failures"]
    Branch -- "403 / CH_ERR_497 / 516" --> Auth["Playbook 4.5:\nRBAC, OIDC & Tenant Isolation"]
    Branch -- "Ejected Endpoints / Raft" --> Raft["Playbook 4.6:\nMulti-Raft Quorum Loss"]
    Branch -- "s3_errors > 0 / 429" --> S3["Playbook 4.7:\nStateless S3 Lag & Errors"]
    Branch -- "CH_ERR_159 / High P99" --> Slow["Playbook 4.8:\nSlow & Runaway Queries"]
```

### Quick Diagnostic Bundle Capture

```bash
# Run comprehensive engine + CHECK TABLE + migration diagnostics
trajectdb doctor --url https://trajectdb.internal:4318 --api-key "${TRAJECTDB_API_KEY}"

# Snapshot Prometheus health counters (plaintext probe port)
curl -sS http://127.0.0.1:8081/metrics | grep -E 'errors|corrupt|ejected|segments|cache_bytes|last_lsn'

# Inspect currently running queries and recent slow queries
trajectdb query --url https://trajectdb.internal:4318 --api-key "${TRAJECTDB_API_KEY}" \
  "SELECT query_id, elapsed_ms, query FROM system.processes ORDER BY elapsed_ms DESC"
```

---

## 2. ClickHouse Native TCP Error Code Reference (`CH_ERR_*`)

When clients connect over ClickHouse Native TCP (`:9000` / `:9440`, e.g., `clickhouse-driver` or `clickhouse-client`), TrajectDB maps internal `DbError` variants and wire-protocol failures onto exact ClickHouse exception codes (`src/server/clickhouse_tcp.rs`):

| Code | Constant | Mapped `DbError` / Wire Trigger | Root Cause | Exact Fix |
| :---: | :--- | :--- | :--- | :--- |
| **`36`** | `CH_ERR_BAD_ARGUMENTS` | `InvalidArgument`, `QueryExec`, invalid client option | Unsupported data type argument, invalid DDL clause, or malformed query parameter value | Inspect exception message; verify column type syntax against [DDL Statements](../sql/statements-ddl.md) |
| **`60`** | `CH_ERR_UNKNOWN_TABLE` | `NotFound`, `"unknown table"`, `"does not exist"` | Table, database, or dictionary not yet created (or created in another database) | Check `SHOW TABLES` / `SHOW DATABASES`; verify `trajectdb migrate status` applied pending migrations |
| **`62`** | `CH_ERR_SYNTAX_ERROR` | `QueryParse`, empty SQL query | Malformed SQL statement, unclosed string literal, or unsupported syntax | Test statement in `trajectdb shell`; check quotes and ClickHouse/SQL syntax |
| **`102`** | `CH_ERR_UNEXPECTED_PACKET` | Out-of-order TCP packet during handshake or `INSERT` | Client/server protocol mismatch, TLS enabled on server while client sent plaintext, or truncated network frame | Verify `secure=True` matches server `--tls-cert`; check LB TCP idle timeouts |
| **`159`** | `CH_ERR_TIMEOUT_EXCEEDED` | `Timeout`, `io::ErrorKind::TimedOut` | Query exceeded `--max-query-ms` cooperative deadline or socket read timed out | Optimize query with `PREWHERE` / time range filters ([Playbook 4.8](#48-slow-query-debugging-runaway-queries)) or raise `--max-query-ms` |
| **`241`** | `CH_ERR_MEMORY_LIMIT_EXCEEDED` | `ResourceExhausted`, `PayloadTooLarge`, block/INSERT size cap exceeded | Query exceeded `--max-query-memory-mb`, ingress rate limit tripped, or oversized batch packet sent | Lower batch size (`<= 2000`–`5000` rows), add `LIMIT` / time filters, or raise `--max-query-memory-mb` ([Playbook 4.1](#41-oom-kills-high-memory-rss)) |
| **`271`** | `CH_ERR_CORRUPTED_DATA` | `Corruption`, `Codec`, CityHash128 / LZ4 checksum mismatch | Corrupted LZ4 frame from client OR on-disk CRC32C/BLAKE3 bit-rot | If on client write: retry and check client compression library (`clickhouse-cityhash`). If on read: run [Playbook 4.3](#43-crc32c-blake3-corruption-detected) |
| **`394`** | `CH_ERR_QUERY_WAS_CANCELLED` | Client sent `Cancel` packet or operator ran `KILL QUERY` | Query cancelled cooperatively by client disconnect or admin `KILL QUERY` | Expected when cancelled; if unexpected, check client socket timeout settings |
| **`456`** | `CH_ERR_QUERY_PARAMETER_MISSING` | Missing `{name:Type}` / `?param_*` binding | Parameterized SQL referenced a parameter not provided in the request | Supply all required parameters in `params` dict before executing |
| **`497`** | `CH_ERR_ACCESS_DENIED` | `PermissionDenied`, `io::ErrorKind::PermissionDenied`, internal `__trajectdb_raw_*` spoof attempt | Authenticated principal lacks write/admin/table-owner privilege, RLS blocked write scope, or client sent reserved `__trajectdb_raw_*` column | Check role grants & OIDC `write_roles`/`admin_roles` ([Playbook 4.5](#45-rbac-api-key-oidc-tenant-isolation-403-access_denied)) |
| **`516`** | `CH_ERR_AUTHENTICATION_FAILED` | Invalid API key, expired/invalid OIDC JWT, or missing credentials | Wrong password/API key or live per-query re-auth rejected a revoked/expired credential | Verify `user`/`password` against `--api-keys-file` or refresh OIDC JWT |

---

## 3. HTTP REST Error Code Reference (`DbError`)

HTTP endpoints return structured JSON `{"error": "...", "code": "ERR_...", "retryable": true|false}` (`src/error.rs`):

| Error Code | HTTP Status | Retryable | `DbError` Variant | Typical Cause & Remediation |
| :--- | :---: | :---: | :--- | :--- |
| `ERR_JSON_SYNTAX` | `400` | No | `Json` | Malformed JSON body in `/api/v1/spans/batch` or `FORMAT JSONEachRow`; validate JSON payload |
| `ERR_PROTOBUF_SYNTAX` | `400` | No | `Protobuf` | Malformed OTLP protobuf payload on `/v1/traces`; check OTel SDK exporter version |
| `ERR_SQL_SYNTAX` | `400` | No | `QueryParse` | SQL parser rejected statement; inspect error detail for line/token position |
| `ERR_INVALID_ARGUMENT` | `400` | No | `InvalidArgument` | Invalid flag, missing KMS provider on rotate, or detached cold segment on GDPR purge |
| `ERR_PERMISSION_DENIED` | `403` | No | `PermissionDenied` | RBAC, RLS, OIDC role allowlist, or tenant `media_acl.json` denied access ([Playbook 4.5](#45-rbac-api-key-oidc-tenant-isolation-403-access_denied)) |
| `ERR_NOT_FOUND` | `404` | No | `NotFound` | Unknown table, missing `BACKUP_MANIFEST.json`, or nonexistent trace/media hash |
| `ERR_PAYLOAD_TOO_LARGE` | `413` | No | `PayloadTooLarge` | Request or scatter fan-in exceeded configured byte/row guardrails; split into smaller batches |
| `ERR_RESOURCE_EXHAUSTED` | `429` | **Yes** | `ResourceExhausted` | `--rate-limit-rps`, `--max-query-memory-mb`, or Stateless S3 async `DEFAULT_MAX_RETRY_BYTES` (32 MiB) backpressure; retry with exponential backoff + jitter |
| `ERR_IO` | `500` | No | `Io` | Local disk full (`ENOSPC`), file descriptor exhaustion (`EMFILE`), or OS permission error ([Playbook 4.2](#42-disk-full-wal-growth-segment-bloat)) |
| `ERR_CORRUPTION` | `500` | No | `Corruption` | CRC32C/BLAKE3 checksum failure, corrupt `TIER_MANIFEST.json`, or tampered backup ([Playbook 4.3](#43-crc32c-blake3-corruption-detected)) |
| `ERR_CODEC` | `500` | No | `Codec` | Corrupt compressed block or incompatible encoding; run `CHECK TABLE` and `trajectdb scrub` |
| `ERR_QUERY_EXEC` | `500` | No | `QueryExec` | Runtime execution failure (type overflow, missing dictionary key without default, etc.) |
| `ERR_STORAGE` | `500` | No | `Storage` | S3/object-store failure or exhausted optimistic-CAS retries ([Playbook 4.7](#47-stateless-s3-sync-lag-errors)) |
| `ERR_INTERNAL_LOCK` | `500` | No | `LockPoisoned` | Unrecovered internal lock poison after a panic; capture logs and restart node |
| `ERR_UPSTREAM_HTTP` | `502` | **Yes** | `Http` | Coordinator failed to reach shard or Raft `/topology` endpoint ([Playbook 4.6](#46-multi-raft-quorum-loss-split-brain-recovery)) |
| `ERR_TIMEOUT` | `504` | **Yes** | `Timeout` | Query exceeded `--max-query-ms` or upstream shard timed out ([Playbook 4.8](#48-slow-query-debugging-runaway-queries)) |

---

## 4. Production Incident Playbooks

### 4.1 OOM Kills & High Memory RSS

**Symptoms:** Kubernetes pod restarts with `OOMKilled` (`Exit Code 137`), `TrajectDbHighMemoryRss` alert (`> 85%`), or queries failing with `CH_ERR_MEMORY_LIMIT_EXCEEDED` (`241`) / HTTP `429` `ERR_RESOURCE_EXHAUSTED`.

**Diagnostics:**
1. Inspect column block cache size and active segment count:
   ```bash
   curl -sS http://127.0.0.1:8081/metrics | grep -E 'column_cache_bytes|mmap_active_segments|columnar_segments'
   ```
2. Check active heavyweight queries (`GROUP BY` high-cardinality keys, unbounded `ORDER BY`, or large `JOIN`s):
   ```sql
   SELECT query_id, elapsed_ms, query FROM system.processes ORDER BY elapsed_ms DESC;
   ```
3. Inspect total dictionary memory footprints (`SELECT name, element_count FROM system.dictionaries`).

**Immediate Mitigation:**
1. Evict cached column/mark buffers immediately without restarting the node:
   ```sql
   SYSTEM DROP MARK CACHE;
   ```
2. Cancel any runaway analytical query:
   ```sql
   KILL QUERY WHERE query_id = '<query_id>';
   ```

**Permanent Prevention:**
- Size `--block-cache-mb` to **25%–35%** of container memory limit (e.g., `--block-cache-mb 4096` for a `16Gi` shard pod; `--block-cache-mb 1024` for a `4Gi` pod).
- Bound per-query RAM with `--max-query-memory-mb` (e.g., `1024` on `16Gi` pods) and limit worker concurrency (`--workers`, `--pg-max-conns`).
- Set container `requests.memory == limits.memory` in Helm (`shards.resources`) to guarantee `Guaranteed` QoS and avoid noisy-neighbor evictions.

---

### 4.2 Disk Full, WAL Growth & Segment Bloat

**Symptoms:** `TrajectDbDiskWatermarkCritical` (`< 15%` free), `TrajectDbWalOrFlushErrors`, `ERR_IO` (`No space left on device`), or `TrajectDbSegmentBloatHigh` (`trajectdb_columnar_segments > 500`).

**Diagnostics:**
1. Break down disk usage by subdirectory inside `data_dir`:
   ```bash
   du -sh /var/lib/trajectdb/* | sort -hr
   ```
   Typical culprits: unpruned `wal_archive/` (PITR retention), uncompacted `segments/*.tseg` + `.tdv` tombstones, or large `custom_tables/*/*.ctseg` after `DROP COLUMN`.
2. Check active part counts per table:
   ```sql
   SELECT table, COUNT(*) AS parts, SUM(bytes_on_disk) AS bytes
   FROM system.parts WHERE active = 1 GROUP BY table ORDER BY bytes DESC;
   ```

**Immediate Mitigation:**
1. Ensure background merges are not paused, then compact and reclaim `.tdv` deletions and dropped columns:
   ```sql
   SYSTEM START MERGES;
   OPTIMIZE TABLE spans;
   VACUUM;
   ```
   Do not use `OPTIMIZE TABLE spans FINAL` on a node that is short of disk. While read-time LWW dedup is on, it rewrites every hot segment and needs free space of about the hot data size. If it runs out of disk it stops, returns the error and leaves dedup on (see [Read-Time LWW Dedup and the Full Reconcile](maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile-v181)).
2. Trigger retention tier offload to move eligible segments (> 30 days) to Cold S3:
   ```bash
   curl -sS -X POST https://trajectdb.internal:4318/api/v1/admin/retention \
     -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"
   ```
3. If `wal_archive/` is the primary consumer, take an off-box verified backup (`trajectdb backup` + `verify-backup`) and archive older `wal_archive/` files off-node before pruning segments older than your latest verified backup LSN.
4. On Kubernetes, expand the StatefulSet PVC if your StorageClass supports `allowVolumeExpansion: true`.

**Permanent Prevention:**
- Schedule automated compaction and tiering cron jobs (see [Maintenance & Compaction](maintenance-and-compaction.md#9-production-maintenance-cron-schedule)).
- Consider migrating high-volume clusters to `--object-store-primary` or `--stateless-s3` so hot NVMe never holds petabyte-scale history.

---

### 4.3 CRC32C / BLAKE3 Corruption Detected

**Symptoms:** `TrajectDbBitRotDetected` (`trajectdb_scrub_corrupted_objects > 0`), `[trajectdb-scrubber] CRITICAL` in stderr, `CH_ERR_CORRUPTED_DATA` (`271`), HTTP `500` `ERR_CORRUPTION`, or `CHECK TABLE` reporting `is_passed = false`.

**Diagnostics:**
1. Run an on-demand scrub and table-level check to identify the exact corrupted filename(s):
   ```bash
   curl -sS -X POST https://trajectdb.internal:4318/api/v1/admin/scrub \
     -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
   ```
   ```sql
   CHECK TABLE spans;
   CHECK TABLE trace_sessions;
   ```
2. Check host storage health (`dmesg -T | grep -iE 'nvme|blk_update_request|i/o error'`, `smartctl -a /dev/nvme0n1`).

**Immediate Mitigation:**
1. **Do NOT run `OPTIMIZE TABLE` or `VACUUM` on a corrupted node** — quarantine the node from read/write traffic first (cordon pod or eject from load balancer).
2. **In a 3-Replica Multi-Raft Cluster (1 node corrupted):**
   - Stop the affected pod, wipe its corrupted PVC (after copying corrupted files to forensics storage if desired), and let Multi-Raft stream a clean snapshot from the healthy quorum leader.
3. **In a Single-Node NVMe Deployment:**
   - Stop `trajectdb`, verify the latest off-box backup (`trajectdb verify-backup --backup ...`), restore cleanly (`trajectdb restore --backup ... --data-dir /var/lib/trajectdb`), and replay clean WAL segments via `RESTORE PITR` if available (see [Backup, Restore & PITR](backup-restore-pitr.md)).
4. **If corruption is KMS-related (`encrypted chunk encountered without KMS KeyRing` or `AEAD error`):**
   - Verify `--kms-provider` / `--kms-key-file` and `kms/envelopes.json` match the key ring used to write the data before declaring disk bit-rot!

**Permanent Prevention:**
- Keep `--scrub-interval-secs 3600` enabled on every storage node and keep `TrajectDbBitRotDetected` routed to critical paging.
- Replace failing NVMe drives immediately after any hardware ECC/media error.

---

### 4.4 TLS 1.3 & mTLS Certificate / Handshake Failures

**Symptoms:** `CH_ERR_UNEXPECTED_PACKET` (`102`) on ClickHouse TCP `:9000`, `ERR_UPSTREAM_HTTP` (`502`) between Coordinator and Shards, Raft peer rejections, or `SSL: CERTIFICATE_VERIFY_FAILED` / `handshake failure` in client logs.

**Diagnostics:**
1. Remember TrajectDB enforces **3 isolated TLS CAs** in Helm deployments:
   - Public Ingress CA (`trajectdb-public-tls`) — clients -> Coordinator (`:4318`, `:4317`, `:5432`, `:9000`)
   - Internal Shard-Mesh mTLS CA (`trajectdb-mesh-tls`) — Coordinator <-> Shards
   - Raft Control-Plane mTLS CA (`trajectdb-raft-tls` + `trajectdb-raft-client-tls`) — Raft peers & Coordinator `/topology:7001`
2. Inspect certificate expiry, issuer, and DNS SANs directly:
   ```bash
   openssl s_client -connect trajectdb.internal:4318 -tls1_3 -showcerts </dev/null 2>/dev/null \
     | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
   ```
3. Verify ClickHouse Native TCP TLS parity: if `--tls-cert` and `--tls-key` are configured on `trajectdb serve` or `coordinator`, port `:9000` **automatically wraps in TLS 1.3**. Clients must connect with `secure=True` (`clickhouse-driver`) or `--secure` (`clickhouse-client`).

**Immediate Mitigation:**
- For Raft `verifyPeerIdentity: true` failures, confirm each pod's leaf cert (`<pod-name>.crt`) contains the exact DNS SAN `<release>-raft-<ordinal>.<release>-raft.<ns>.svc.cluster.local`.
- Never reuse the Raft peer cert secret as the Coordinator's `clientSecret` (and never cross-sign across the three CAs).
- Rotate expired secrets via `cert-manager` or `kubectl create secret tls ...` and perform a rolling restart (`kubectl rollout restart statefulset/trajectdb-shards`).

---

### 4.5 RBAC, API Key, OIDC & Tenant Isolation (`403` / `ACCESS_DENIED`)

**Symptoms:** HTTP `403` `ERR_PERMISSION_DENIED`, ClickHouse `CH_ERR_ACCESS_DENIED` (`497`), `CH_ERR_AUTHENTICATION_FAILED` (`516`), or tenant queries returning `0` rows unexpectedly.

**Diagnostics:**
1. Query the tamper-evident SIEM audit log (admin key required) to inspect exact `actor`, `role`, `tenant`, `action`, and `deny` reason:
   ```bash
   curl -sS "https://trajectdb.internal:4318/api/v1/audit/logs?limit=50" \
     -H "Authorization: Bearer ${TRAJECTDB_ADMIN_KEY}" | jq .
   ```
2. Inspect live OIDC configuration (`GET /api/v1/security/oidc`):
   - **Empty default allowlists:** Both `admin_roles` and `write_roles` default to **empty**! Any OIDC role not explicitly listed in `write_roles` or `admin_roles` is fail-closed read-only.
   - **Strict RSA key strength:** TrajectDB rejects RSA JWKs shorter than 2048 bits (`MIN_RSA_MODULUS_BYTES = 256`).
   - **Exact claim names:** `role_claim` (default `role`) and `tenant_claim` (default `tenant_id`) have zero silent fallback.
3. Verify non-loopback auth gate: binding to `0.0.0.0` requires `--api-keys-file` or `--oidc-issuer` configured (fail-closed).
4. For `403` on media/blob fetches, verify the caller's tenant scope matches `media_acl.json` ownership recorded on ingest.

**Immediate Mitigation:**
- Update OIDC `write_roles` / `admin_roles` or JWKS live without restart via `POST /api/v1/security/oidc` (see [Enterprise Security](enterprise-security.md)).
- For ClickHouse Native TCP connections, remember TrajectDB performs **live per-query re-auth**, so revoking or updating an API key or role takes effect on the very next query without dropping connections.

---

### 4.6 Multi-Raft Quorum Loss & Split-Brain Recovery

**Symptoms:** `TrajectDbRaftQuorumLoss`, `TrajectDbCoordinatorEndpointsEjected` (`> 0`), `TrajectDbReplicaFailoverSpike`, or HTTP `502` `ERR_UPSTREAM_HTTP` on writes.

**Diagnostics:**
1. Check Raft and Shard pod readiness and events:
   ```bash
   kubectl -n trajectdb get pods -o wide
   kubectl -n trajectdb describe pod trajectdb-raft-0 trajectdb-shards-0
   ```
2. Query the Raft `/topology` endpoint (from an authorized pod with `trajectdb-raft-client-tls`) and Coordinator `/metrics` (`trajectdb_coordinator_ejected_endpoints`).

**Immediate Mitigation:**
- **Scenario A — Single Replica Down (2 of 3 Healthy, Quorum Intact):**
  - Cluster remains available for reads and writes. Investigate why the 1 failed pod crashed (OOM, disk full, node drain), resolve, and let it rejoin via Multi-Raft snapshot catch-up.
- **Scenario B — 2 of 3 Replicas Down (Quorum Lost):**
  - Writes pause safely (CP guarantee — zero split-brain!). Do **not** blindly delete PVCs of stopped replicas while the last healthy replica is running.
  - Restore at least one crashed replica back onto its existing PVC so 2 of 3 nodes form quorum cleanly.
- **Scenario C — Permanent Loss of 2+ Replicas (Catastrophic Disk Loss):**
  - Take a verified BLAKE3 backup from the surviving replica (`trajectdb backup --data-dir ...`) or fetch the latest off-box backup.
  - Bootstrap a fresh 3-replica shard group from the verified snapshot (`trajectdb restore`) and verify `trajectdb doctor` + row counts before re-enabling write ingress.

---

### 4.7 Stateless S3 Sync Lag & Errors

**Symptoms:** `TrajectDbS3SyncErrors`, HTTP `500` `ERR_STORAGE`, HTTP `429` `ERR_RESOURCE_EXHAUSTED` in `--stateless-s3-durability async` mode, or reader pods lagging behind writer pods.

**Diagnostics:**
1. Check `trajectdb_s3_errors_total` and pod stderr logs for S3 HTTP status codes (`403 AccessDenied`, `412 PreconditionFailed`, `503 SlowDown`, or DNS/TLS errors).
2. Verify bucket layout under `<prefix>/stateless_manifests/CURRENT` and `<prefix>/stateless_state/`.

**Immediate Mitigation & Fixes:**
- **`403 AccessDenied`:** Verify AWS EKS IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`) or `trajectdb-s3-creds` secret permissions include `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, and `s3:ListBucket` on `<bucket>/<prefix>/*`.
- **Excessive `412` CAS Retries (`DEFAULT_MAX_CAS_RETRIES = 32`):** Too many concurrent writer pods committing tiny 1-row batches simultaneously against the same prefix. Batch writes (`>= 500–2000` spans per request), use `--stateless-s3-durability async` with tuned `TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`, or shard writes across distinct prefixes.
- **HTTP `429` Backpressure in `async` mode:** Buffered + in-flight retry RAM reached `DEFAULT_MAX_RETRY_BYTES` (`32 MiB`) because S3 PUTs are stalling. Resolve upstream S3 latency/throttling; clients should retry with exponential backoff.
- **Stale Reader Visibility:** Default `DEFAULT_MANIFEST_POLL_TTL_MS` is `250 ms`. Run `SYSTEM SYNC REPLICA` to force an immediate manifest refresh during debugging.

---

### 4.8 Slow Query Debugging & Runaway Queries

**Symptoms:** High query P99 latency, `CH_ERR_TIMEOUT_EXCEEDED` (`159`), HTTP `504` `ERR_TIMEOUT`, or `TrajectDbColumnCacheHitRatioLow`.

**Diagnostics:**
1. Inspect the query execution plan (`EXPLAIN`) to verify zone-map pruning, index usage, and pushdown:
   ```sql
   EXPLAIN
   SELECT model, COUNT(*), P95(duration_ms)
   FROM spans
   WHERE start_ns >= 1764547200000000000
     AND SEARCH_TEXT(input_preview, 'rate limit exceeded')
   GROUP BY model;
   ```
2. Audit recent slow queries in `system.query_log` — pay close attention to `segments_scanned` vs `segments_pruned`, `fast_path`, and `cache_hit`:
   ```sql
   SELECT
       elapsed_ms,
       row_count,
       segments_scanned,
       segments_pruned,
       fast_path,
       cache_hit,
       sql
   FROM system.query_log
   ORDER BY elapsed_ms DESC
   LIMIT 20;
   ```
3. Identify and terminate currently stuck queries:
   ```sql
   SHOW PROCESSES;
   KILL QUERY WHERE query_id = '<stuck_query_id>';
   ```

**Root Causes & Fixes:**
- **Zero segments pruned (`segments_pruned == 0`):** Add selective time-range predicates (`start_ns` / `timestamp`) or `trace_id` filters so TrajectDB's segment zone maps and inline TraceId Bloom filters skip non-matching segments in `O(1)`.
- **Full-text scans using `LIKE '%term%'`:** Replace wildcard substring scans with `SEARCH_TEXT(col, 'term')` to hit the FST `.tidx` inverted index instead of decompressing every segment.
- **Heavy scans filtering late:** Move highly selective predicates into `PREWHERE` to skip decoding non-matching columns.
- **Too many small segments:** Check `trajectdb_columnar_segments`; if `> 500`, run `OPTIMIZE TABLE <table>` without `FINAL` (on a cluster, through the Coordinator) to merge them. On `spans`, `FINAL` is not a routine command: it is the operator full LWW reconcile, which blocks the node for the whole pass, needs admin credentials and must be issued directly on one node at a time (see [Read-Time LWW Dedup and the Full Reconcile](maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile-v181)).
- **Repeated dashboard rollups scanning raw spans:** Materialize frequent aggregations using an incremental `CREATE MATERIALIZED VIEW ... TO <target>` (see [DDL Statements](../sql/statements-ddl.md)).

---

## Related Documentation

- [Monitoring & Alerts](monitoring-and-alerts.md) — Prometheus metrics, Grafana dashboard panels, and alert rules
- [Maintenance & Compaction](maintenance-and-compaction.md) — `OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, and scrubber schedules
- [Backup, Restore & PITR](backup-restore-pitr.md) — BLAKE3 backup verification and WAL Point-in-Time Recovery
- [Enterprise Security](enterprise-security.md) — OIDC, RBAC, KMS, and TLS/mTLS configuration
- [System Tables](../reference/system-tables.md) — Full reference for `system.query_log`, `system.processes`, `system.parts`, and `system.metrics`
