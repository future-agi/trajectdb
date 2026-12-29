# Troubleshooting & Incident Response Playbooks

This manual provides a complete reference of every ClickHouse Native TCP (`CH_ERR_*`) and HTTP REST (`DbError`) error code returned by TrajectDB, followed by eight step-by-step incident playbooks for diagnosing and resolving production issues quickly and safely.

Capture diagnostics before restarting. Admin routes (`/api/v1/admin/*`, `/api/v1/audit/*`) need an admin key. When `--api-key` and `--api-key-file` are omitted, the `trajectdb doctor` and `trajectdb query` commands read `TRAJECTDB_API_KEY` from the environment, which keeps the key out of the process list. The examples below set it from `TRAJECTDB_ADMIN_KEY` for a single command, because `doctor` calls an admin route and `system.processes` is admin-only. Substitute your storage-node URL and configure mesh mTLS where required.

> For Prometheus alert thresholds that trigger these playbooks, see [Monitoring & Alerts](monitoring-and-alerts.md). For backup and PITR commands referenced in recovery procedures, see [Backup, Restore & PITR](backup-restore-pitr.md).

---

## 1. First-Response Triage Flow

Always start an incident by capturing node diagnostics **before** restarting pods (restarts clear in-memory `system.processes` and active lock state):

<!-- illustrative -->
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

<!-- illustrative -->
```bash
# Run comprehensive engine + CHECK TABLE + migration diagnostics
TRAJECTDB_API_KEY="${TRAJECTDB_ADMIN_KEY}" trajectdb doctor --url https://trajectdb.internal:4318

# Snapshot Prometheus health counters (plaintext probe port)
curl -sS http://127.0.0.1:8081/metrics | grep -E 'errors|corrupt|ejected|segments|cache_bytes|last_lsn'

# Inspect currently running queries and recent slow queries
TRAJECTDB_API_KEY="${TRAJECTDB_ADMIN_KEY}" trajectdb query --url https://trajectdb.internal:4318 \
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

Endpoints that serialize typed `DbError` responses return structured JSON `{"error": "...", "code": "ERR_...", "retryable": true|false}` (`src/error.rs`); most other HTTP handlers return `{"error": "..."}` only (see [Error codes](../reference/error-codes.md)):

| Error Code | HTTP Status | Retryable | `DbError` Variant | Typical Cause & Remediation |
| :--- | :---: | :---: | :--- | :--- |
| `ERR_JSON_SYNTAX` | `400` | No | `Json` | Malformed JSON body in `/api/v1/spans/batch` or `FORMAT JSONEachRow`; validate JSON payload |
| `ERR_PROTOBUF_SYNTAX` | `400` | No | `Protobuf` | Malformed OTLP protobuf payload on `/v1/traces`; check OTel SDK exporter version |
| `ERR_SQL_SYNTAX` | `400` | No | `QueryParse` | SQL parser rejected statement; inspect error detail for line/token position |
| `ERR_INVALID_ARGUMENT` | `400` | No | `InvalidArgument` | Invalid flag, missing KMS provider on rotate, or detached cold segment on GDPR purge |
| `ERR_PERMISSION_DENIED` | `403` | No | `PermissionDenied` | RBAC, RLS, OIDC role allowlist, or tenant `media_acl.json` denied access ([Playbook 4.5](#45-rbac-api-key-oidc-tenant-isolation-403-access_denied)). A message naming a vault-only database key ring is not about credentials: the writer has no master key, so it refuses span ingest and other writes to the main write-ahead log (SQLSTATE `55000` on PGwire); configure a master key |
| `ERR_NOT_FOUND` | `404` | No | `NotFound` | Unknown table, missing `BACKUP_MANIFEST.json`, or nonexistent trace/media hash |
| `ERR_PAYLOAD_TOO_LARGE` | `413` | No | `PayloadTooLarge` | Request or scatter fan-in exceeded configured byte/row guardrails; split into smaller batches |
| `ERR_STORAGE_FULL` | `507` | No | `StorageFull` | A spill or checkpoint write found the volume full or the disk quota exhausted (`ENOSPC`, `EDQUOT`); SQLSTATE `53100` on PGwire. `pg-mirror` stops with exit code 1 instead of reconnecting. Free space or move the path to a larger volume ([Playbook 4.2](#42-disk-full-wal-growth-segment-bloat)) |
| `ERR_RESOURCE_EXHAUSTED` | `429` | **Yes** | `ResourceExhausted` | `--rate-limit-rps`, `--max-query-memory-mb`, or Stateless S3 async `DEFAULT_MAX_RETRY_BYTES` (32 MiB) backpressure; retry with exponential backoff + jitter. On OTLP/gRPC `Export`, maps to `UNAVAILABLE` (`14`). With Stateless S3 async durability, a single batch whose estimated span bytes exceed a nonzero `TRAJECTDB_STATELESS_MAX_RETRY_BYTES` is not buffered: the node flushes the spans already buffered when it arrives and waits for flushes of earlier spans already in progress, then commits the batch synchronously before answering. Spans that other requests buffer after it arrives do not delay it. The batch gets this error, and nothing of it is retained, when the earlier spans cannot be flushed or their flushes do not finish within the commit deadline, or when its own commit fails with a storage, I/O, upstream or timeout error; a node fault returns `ERR_UNAVAILABLE` instead. |
| `ERR_IO` | `500` (`503` on `/v1/traces`) | No (`Yes` on `/v1/traces`) | `Io` | Local disk full (`ENOSPC`), file descriptor exhaustion (`EMFILE`), or OS permission error ([Playbook 4.2](#42-disk-full-wal-growth-segment-bloat)). On OTLP `POST /v1/traces`, maps to retryable `503` + `Retry-After: 1` (and `UNAVAILABLE` on OTLP/gRPC) before durable commit. |
| `ERR_CORRUPTION` | `500` | No | `Corruption` | CRC32C/BLAKE3 checksum failure, corrupt `TIER_MANIFEST.json`, or tampered backup ([Playbook 4.3](#43-crc32c-blake3-corruption-detected)) |
| `ERR_CODEC` | `500` | No | `Codec` | Corrupt compressed block or incompatible encoding; run `CHECK TABLE` and `trajectdb scrub` |
| `ERR_QUERY_EXEC` | `500` | No | `QueryExec` | Runtime execution failure (type overflow, missing dictionary key without default, etc.) |
| `ERR_STORAGE` | `500` (`503` on `/v1/traces`) | No (`Yes` on `/v1/traces`) | `Storage` | S3/object-store failure or exhausted optimistic-CAS retries ([Playbook 4.7](#47-stateless-s3-sync-lag-errors)). On OTLP `POST /v1/traces`, maps to retryable `503` + `Retry-After: 1` (and `UNAVAILABLE` on OTLP/gRPC) before durable commit. |
| `ERR_INTERNAL_LOCK` | `500` (`503` on `/v1/traces`) | No (`Yes` on `/v1/traces`) | `LockPoisoned` | Unrecovered internal lock poison after a panic; capture logs and restart node. On OTLP `POST /v1/traces`, maps to retryable `503` + `Retry-After: 1` (and `UNAVAILABLE` on OTLP/gRPC) before durable commit. |
| `ERR_UPSTREAM_HTTP` | `502` | **Yes** | `Http` | Coordinator failed to reach shard or Raft `/topology` endpoint ([Playbook 4.6](#46-multi-raft-quorum-loss-split-brain-recovery)) |
| `ERR_TIMEOUT` | `504` | **Yes** | `Timeout` | Query exceeded `--max-query-ms` or upstream shard timed out ([Playbook 4.8](#48-slow-query-debugging-runaway-queries)) |
| `ERR_UNAVAILABLE` | `503` | **Yes** | `Unavailable` | This node cannot accept writes now; retry later or on another node. OTLP `POST /v1/traces` and SQL routes add a `Retry-After` header. On `/v1/traces` and the trace and media routes, the JSON body adds `reason`, `retry_after_ms` and `ambiguous`. `reason` is `wal_sync_failed` after a local WAL fsync failure, or a WAL write failure other than a full disk, quota or file-size limit (the node refuses writes and `/readyz` returns `503` until it restarts and WAL recovery runs; with `serve --exit-on-storage-fault`, on by default for Multi-Raft replicas, the process exits with status 1 so it restarts), `read_only_latched` after a failed tape restore or key rotation (`/readyz` also returns `503`), `manifest_corrupt` when a stateless-S3 commit cannot decode the object-store manifest (`/readyz` returns `503` until a manifest load succeeds; it is rechecked every 10 s), or `key_ring_unavailable` when a stateless-S3 commit cannot seal a new segment because the active KMS key is missing or locked. `ambiguous: true` means the write may or may not have been applied: retry only idempotent requests. Direct standalone OTLP exports on `main` (`POST /v1/traces`, including with `?lww_scope=...`, and OTLP/gRPC `Export`) on local storage skip consecutive identical retries matching the latest local memtable or non-cold-remote segment row for the same tenant scope and `(trace_id, span_id)` while still appending modified payloads, and store a resent span again when a newer file in the bucket may hold it (or while bucket files are detached); replicated Multi-Raft apply, coordinator-routed `/v1/traces` (`IngestSpanBatch` / `/api/v1/spans/batch`), non-`main` branch OTLP writes, and direct stateless-S3 writes remain append-only and can duplicate spans on retry. `Idempotency-Key` receipts on HTTP `/v1/traces` are in-memory only (not persisted or replicated) and are cleared on non-2xx responses. PostgreSQL wire returns SQLSTATE `40003` when ambiguous and `57P03` otherwise; OTLP/gRPC returns `UNAVAILABLE` (`14`) with `google.rpc.RetryInfo`. `trajectdb_ingest_latched` is `1` while writes are refused. |

---

## 4. Production Incident Playbooks

### 4.1 OOM Kills & High Memory RSS

**Symptoms:** Kubernetes pod restarts with `OOMKilled` (`Exit Code 137`), container memory above `85%` of its limit (from cAdvisor metrics; the chart ships no memory alert, see [capacity alerts](monitoring-and-alerts.md#capacity-alerts)), or queries failing with `CH_ERR_MEMORY_LIMIT_EXCEEDED` (`241`) / HTTP `429` `ERR_RESOURCE_EXHAUSTED`.

**Diagnostics:**
1. Inspect column block cache size and active segment count:
   <!-- illustrative -->
   ```bash
   curl -sS http://127.0.0.1:8081/metrics | grep -E 'column_cache_bytes|mmap_active_segments|columnar_segments'
   ```
2. Check active heavyweight queries (`GROUP BY` high-cardinality keys, unbounded `ORDER BY`, or large `JOIN`s):
   <!-- illustrative -->
   ```sql
   SELECT query_id, elapsed_ms, query FROM system.processes ORDER BY elapsed_ms DESC;
   ```
3. Inspect total dictionary memory footprints (`SELECT name, element_count FROM system.dictionaries`).

**Immediate Mitigation:**
1. Evict cached column/mark buffers immediately without restarting the node:
   <!-- illustrative -->
   ```sql
   SYSTEM DROP MARK CACHE;
   ```
2. Cancel any runaway analytical query:
   <!-- illustrative -->
   ```sql
   KILL QUERY WHERE query_id = '<query_id>';
   ```

**Permanent Prevention:**
- Size `--block-cache-mb` to **25%–35%** of container memory limit (e.g., `--block-cache-mb 4096` for a `16Gi` shard pod; `--block-cache-mb 1024` for a `4Gi` pod).
- Bound per-query RAM with `--max-query-memory-mb` (e.g., `1024` on `16Gi` pods) and limit worker concurrency (`--workers`, `--pg-max-conns`). In a Multi-Raft cluster from apply level 3, SQL statements inside a replicated log entry may use four times the larger of `--max-query-memory-mb` and 1 GiB (`0` stays unlimited). Before appending to the Raft log, the shard leader tries the query of a replicated `DELETE`, `UPDATE`, or materialized view first and answers HTTP `429` before anything is written when the query needs more than `--max-query-memory-mb` (from apply level 3: more than the larger of the setting and 1 GiB; `0` is unlimited) or runs longer than `--max-query-ms`.
- Set container `requests.memory == limits.memory` in Helm (`shards.resources`) to guarantee `Guaranteed` QoS and avoid noisy-neighbor evictions.

---

### 4.2 Disk Full, WAL Growth & Segment Bloat

**Symptoms:** Data volume below `15%` free, `TrajectDbWalOrFlushErrors`, `ERR_IO` (`No space left on device`), or segment bloat (`trajectdb_columnar_segments > 500`). The chart ships no disk-space or segment-count alert, so add those conditions to your own rules (see [capacity alerts](monitoring-and-alerts.md#capacity-alerts)).

**Diagnostics:**
1. Break down disk usage by subdirectory inside `data_dir`:
   <!-- illustrative -->
   ```bash
   du -sh /var/lib/trajectdb/* | sort -hr
   ```
   Typical culprits: unpruned `wal_archive/` (PITR retention), uncompacted `segments/*.tseg` + `.tdv` tombstones, or large `custom_tables/*/*.ctseg` after `DROP COLUMN`.
2. Check active part counts per table:
   <!-- illustrative -->
   ```sql
   SELECT table, COUNT(*) AS parts, SUM(bytes_on_disk) AS bytes
   FROM system.parts WHERE active = true GROUP BY table ORDER BY bytes DESC;
   ```

**Immediate Mitigation:**
1. Ensure background merges are not paused, then compact and reclaim `.tdv` deletions and dropped columns:
   <!-- illustrative -->
   ```sql
   SYSTEM START MERGES;
   OPTIMIZE TABLE spans;
   VACUUM;
   ```
   Do not use `OPTIMIZE TABLE spans FINAL` on a node that is short of disk. While read-time LWW dedup is on, it rewrites every hot segment and needs free space of about the hot data size. If it runs out of disk it stops, returns the error and leaves dedup on (see [Read-Time LWW Dedup and the Full Reconcile](maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile)).
2. Trigger retention tier offload to move eligible segments (> 30 days) to Cold S3:
   <!-- illustrative -->
   ```bash
   curl -sS -X POST https://trajectdb.internal:4318/api/v1/admin/retention \
     -H "Authorization: Bearer ${TRAJECTDB_ADMIN_KEY}"
   ```
3. If `wal_archive/` is the primary consumer, take an off-box verified backup (`trajectdb backup` + `verify-backup`) and archive older `wal_archive/` files off-node before pruning segments older than your latest verified backup LSN. Prefer expanding capacity: `RESTORE PITR` replays the complete main WAL from LSN 1, so manual pruning destroys [PITR history](backup-restore-pitr.md#point-in-time-recovery-limits) on that node.
4. On Kubernetes, expand the StatefulSet PVC if your StorageClass supports `allowVolumeExpansion: true`.

**Permanent Prevention:**
- Schedule automated compaction and tiering cron jobs (see [Maintenance & Compaction](maintenance-and-compaction.md#9-production-maintenance-cron-schedule)).
- Consider migrating high-volume clusters to `--object-store-primary` or `--stateless-s3` so hot NVMe does not hold the full history.

---

### WAL LSN reuse detected during startup

This refusal means replay could skip acknowledged changes because a local write sequence overlaps a flushed watermark. It can follow loss of a shard data directory on older versions. A legacy tail can even start below the watermark and finish above it. Files without a clear checkpoint history may be ambiguous.

In `--object-store-primary` mode, when the WAL still holds records between its last checkpoint marker and the local flushed watermark (for example after a publish whose WAL checkpoint was interrupted), startup accepts them only if every span among them is present, by trace and span ID, in a mounted segment whose LSN range overlaps that interval, or is erased by a later record in the same WAL: a rebalance prune or GDPR purge of its trace, a GDPR purge of its user, or a span `DELETE` that matches it. If no span in that range is left once erased spans are set aside, startup refuses.

1. Stop writes to the affected shard. Preserve the entire local data directory, including active and archived WAL, the segment manifest and the current remote manifest generation, before attempting recovery. Do not wipe the PVC, edit watermarks, or truncate the WAL.
2. Compare the reported record type, LSN and checkpoint with the segment ranges and the last verified backup. Use an isolated copy for any recovery. Include erasure and rebalance events in the comparison.
3. Reconcile the uncertain interval against the upstream write receipts or a healthy replica, then restore to a separate directory and verify row identities, deletions and counts before switching traffic. Keep the original WAL for investigation. There is no force-open override.

### 4.3 CRC32C / BLAKE3 Corruption Detected

**Symptoms:** `TrajectDbBitRotCorruptionDetected` (`trajectdb_scrub_corrupted_objects > 0`), `[trajectdb-scrubber] CRITICAL` in stderr, `CH_ERR_CORRUPTED_DATA` (`271`), HTTP `500` `ERR_CORRUPTION`, or `CHECK TABLE` reporting `is_passed = false`.

**Diagnostics:**
1. Run an on-demand scrub and table-level check to identify the exact corrupted filename(s):
   <!-- illustrative -->
   ```bash
   curl -sS -X POST https://trajectdb.internal:4318/api/v1/admin/scrub \
     -H "Authorization: Bearer ${TRAJECTDB_ADMIN_KEY}" | jq .
   ```
   <!-- illustrative -->
   ```sql
   CHECK TABLE spans;
   CHECK TABLE trace_sessions;
   ```
2. Check host storage health (`dmesg -T | grep -iE 'nvme|blk_update_request|i/o error'`, `smartctl -a /dev/nvme0n1`).

**Immediate Mitigation:**
1. **Do NOT run `OPTIMIZE TABLE` or `VACUUM` on a corrupted node** — quarantine the node from read/write traffic first (cordon pod or eject from load balancer).
2. **In a 3-Replica Multi-Raft Cluster (1 node corrupted):**
   - Stop the affected pod and preserve its PVC (copy corrupted files to forensics storage if desired). Do not wipe the volume: it also holds the member's durable Raft term and vote. Follow [one cluster server with a lost or damaged file](#one-member-lost-file). See [replica recovery](#46-multi-raft-quorum-loss-split-brain-recovery) before replacement.
3. **In a Single-Node NVMe Deployment:**
   - Stop `trajectdb`, verify the latest off-box backup (`trajectdb verify-backup --backup ...`), and restore cleanly into a new directory (`trajectdb restore --backup ... --data-dir /var/lib/trajectdb-restored`). `RESTORE PITR` is a separate path that replays the complete main WAL from LSN 1 into its own target; it does not apply on top of a restored backup (see [Backup, Restore & PITR](backup-restore-pitr.md)).
4. **If corruption is KMS-related (`encrypted chunk encountered without KMS KeyRing` or `AEAD error`):**
   - Verify `--kms-provider` / `--kms-key-file` and `kms/envelopes.json` match the key ring used to write the data before declaring disk bit-rot.
5. **If a Multi-Raft shard refuses a damaged or plaintext `delete_subquery_cache.state` file (`ERR_STORAGE`):**
   - Each shard directory stores precomputed subquery answers for in-flight replicated span `DELETE` statements in `delete_subquery_cache.state` beside `applied_index.state`, and stops the next replicated span `DELETE` with a subquery if that file is damaged, fails decryption, or is plaintext while encryption is enabled. Installing a snapshot from a healthy leader removes the file automatically. When no healthy leader can send a snapshot copy (for example in a single-voter group), stop the server, move `delete_subquery_cache.state` aside, and start again; the statement will then evaluate its subquery again and can select different spans than on other servers.

**Permanent Prevention:**
- Keep `--scrub-interval-secs 3600` enabled on every storage node and keep `TrajectDbBitRotCorruptionDetected` routed to critical paging.
- Replace failing NVMe drives immediately after any hardware ECC/media error.

---

### 4.4 TLS & mTLS Certificate / Handshake Failures {#tls-errors}

**Symptoms:** `CH_ERR_UNEXPECTED_PACKET` (`102`) on ClickHouse TCP `:9000`, `ERR_UPSTREAM_HTTP` (`502`) between Coordinator and Shards, Raft peer rejections, or `SSL: CERTIFICATE_VERIFY_FAILED` / `handshake failure` in client logs.

**Diagnostics:**
1. Remember TrajectDB Helm deployments use **3 isolated TLS CAs**. Helm does not compare CAs: with `tls.enabled` and `multiRaft.enabled` it only rejects a coordinator, reader or backup-verify mesh secret that is empty or reuses the shard mesh secret (`meshTls.existingSecret`). Check that each of the following roles uses a distinct CA:
   - Public Ingress CA (`trajectdb-public-tls`) — clients -> Coordinator (`:4318` and optionally `:5432` and `:9000`. gRPC on `:4317` requires a storage-node listener)
   - Internal Shard-Mesh mTLS CA (`trajectdb-mesh-tls`) — Coordinator <-> Shards
   - Raft Control-Plane mTLS CA (`trajectdb-raft-tls` + `trajectdb-raft-client-tls`) — Raft peers & Coordinator `/topology:7001`
2. Inspect certificate expiry, issuer, and DNS SANs directly:
   <!-- illustrative -->
   ```bash
   openssl s_client -connect trajectdb.internal:4318 -tls1_3 -showcerts </dev/null 2>/dev/null \
     | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
   ```
3. Verify ClickHouse Native TCP TLS parity: if `--tls-cert` and `--tls-key` are configured on `trajectdb serve` or `coordinator`, port `:9000` **automatically wraps in TLS 1.3**. Clients must connect with `secure=True` (`clickhouse-driver`) or `--secure` (`clickhouse-client`).

**Immediate Mitigation:**
- For Raft `verifyPeerIdentity: true` failures, confirm each pod's leaf cert (`<pod-name>.crt`) contains the exact DNS SAN `<release>-raft-<ordinal>.<release>-raft.<ns>.svc.cluster.local`.
- Never reuse the Raft peer cert secret as the Coordinator's `clientSecret` (and never cross-sign across the three CAs).
- Rotate expired secrets via `cert-manager` or `kubectl create secret tls ...` and perform a rolling restart (`kubectl rollout restart statefulset/trajectdb-shard`) following [the upgrade procedure](production-deployment.md#rolling-upgrades-and-rollback). The StatefulSet is `statefulset/trajectdb-shard` for release `trajectdb`. Substitute the release prefix throughout.

---

### 4.5 RBAC, API Key, OIDC & Tenant Isolation (`403` / `ACCESS_DENIED`)

**Symptoms:** HTTP `403` `ERR_PERMISSION_DENIED`, ClickHouse `CH_ERR_ACCESS_DENIED` (`497`), `CH_ERR_AUTHENTICATION_FAILED` (`516`), or tenant queries returning `0` rows unexpectedly.

**Diagnostics:**
1. Query the HMAC-SHA256 hash-chained SIEM audit log (admin key required; it detects edits made without its MAC key) to inspect exact `actor`, `role`, `tenant`, `action`, and `deny` reason:
   <!-- illustrative -->
   ```bash
   curl -sS "https://trajectdb.internal:4318/api/v1/audit/logs?limit=50" \
     -H "Authorization: Bearer ${TRAJECTDB_ADMIN_KEY}" | jq .
   ```
2. Inspect live OIDC configuration (`GET /api/v1/security/oidc`):
   - **Empty default allowlists & mandatory tenant scope for non-admins:** Both `admin_roles` and `write_roles` default to **empty**. Any OIDC role not explicitly listed in `write_roles` or `admin_roles` is fail-closed read-only (`oidc_*` role). Any non-admin OIDC token **without** a tenant claim fails closed (`403 Forbidden` on HTTP / ClickHouse `Code: 516` on Coordinator TCP) even if its role is in `write_roles` or shares a name with a local RBAC role.
   - **Strict RSA key strength:** TrajectDB rejects RSA JWKs shorter than 2048 bits (`MIN_RSA_MODULUS_BYTES = 256`).
   - **Exact claim names and tenant type:** `role_claim` (default `role`) and `tenant_claim` (default `tenant_id`) have zero silent fallback. Check that the tenant value is a non-blank string, a signed 64-bit integer, or an array containing one non-blank string. Other values, including `null`, return HTTP `403` even for `admin_roles`. Only an absent tenant claim permits an allowlisted role to act as an unrestricted admin.
3. Verify the non-loopback auth gate (fail-closed): binding to `0.0.0.0` or any other non-loopback data listener requires **both** TLS (`--tls-cert` and `--tls-key`) and authentication (`--api-keys-file` / `TRAJECTDB_API_KEYS` or configured OIDC such as `--oidc-issuer`).
4. For `403` on media/blob fetches (`GET /api/v1/blobs/<hash>`, `GET /api/v1/media/<hash>`, `GET /api/v1/media/image/<hash>`), verify that the caller's tenant scope matches `media_acl.json` ownership recorded on ingest and, for a tenant-scoped OIDC role (`oidc_*`), that `SHOW ROLES` still lists at least one privilege (`SELECT` on any table or any write privilege) on the stored role (run `GRANT SELECT ON spans TO <role>` to restore download access if all privileges were revoked). Exception: a role that was made with `CREATE ROLE` to lock out a token on a read-only server. Let that customer in again with `DROP ROLE <role>` and `FLUSH`, not with `GRANT`.

**Immediate Mitigation:**
- Update OIDC `write_roles` / `admin_roles` or JWKS via `POST /api/v1/security/oidc`. A storage node applies it at once and saves it, and the saved settings stay ahead of the `--oidc-*` flags after a restart until you POST `{"reset_to_startup":true}`. Running stateless readers apply the saved record without a restart, within about 5 seconds plus one `--manifest-poll-ms` interval; watch `trajectdb_oidc_reload_failures_total` (also exported as `trajectdb_oidc_settings_reload_failures_total`) for records they could not load, and expect `/readyz` 503 once checks have failed at least 3 times in a row over 30 seconds. A coordinator with `--state-dir`, `--raft-dir`, or a Raft control plane (`--raft-id` / `--raft-endpoints`) forwards the POST to every shard, saves its copy, and replicates the sealed settings across peer coordinator replicas (via Raft catalog metadata or a shared `--state-dir`) without requiring a restart, also when started without OIDC settings. A coordinator without a state directory or Raft control plane refuses the POST with `400` and changes no shard, unless started without OIDC settings and with `--allow-ephemeral-oidc`; a caller without the superuser privilege gets `401` or `403` instead. For independent coordinator replicas sharing neither Raft nor `--state-dir`, send the POST to each replica or restart with matching `--oidc-*` flags (see [persistence and precedence](enterprise-security.md#live-oidc-configuration)).
- For ClickHouse Native TCP connections, remember TrajectDB performs **live per-query re-auth**, so revoking or updating an API key or role takes effect on the very next query without dropping connections.

---

### 4.6 Multi-Raft Quorum Loss & Split-Brain Recovery

**Symptoms:** `TrajectDbRaftQuorumDegraded`, `TrajectDbShardEndpointsEjected` (`> 0`), or HTTP `502` `ERR_UPSTREAM_HTTP` on writes.

**Diagnostics:**
1. Check Raft and Shard pod readiness and events:
   <!-- illustrative -->
   ```bash
   kubectl -n trajectdb get pods -o wide
   kubectl -n trajectdb describe pod trajectdb-raft-0 trajectdb-shard-0
   ```
2. Query the Raft `/topology` endpoint (from an authorized pod with `trajectdb-raft-client-tls`) and Coordinator `/metrics` (`trajectdb_coordinator_ejected_endpoints`).
3. The separate topology Raft service cannot rebuild lost shard data. Inspect the authenticated Multi-Raft endpoint `GET /raft/group/<shard_id>/status` on each data peer. Record the term, role, `commit_index` and `last_applied`. Preserve logs, PVCs, keys and object versions. Avoid deleting Raft metadata independently of application data.

**Immediate Mitigation:**
- **Scenario A — Single Replica Down (2 of 3 Healthy, Quorum Intact):**
  - Cluster remains available for reads and writes. Investigate why the 1 failed pod crashed (OOM, disk full, node drain), resolve, and let it rejoin via Multi-Raft log or snapshot catch-up.
  - Isolate the failed member and resolve storage or key errors. Restart a recoverable member with its original identity, data volume and peer list; if a bucket object or local file is lost or damaged, follow [one cluster server with a lost or damaged file](#one-member-lost-file). Compare reads to the leader and verify applied indexes before returning it to service.
- **Scenario B — 2 of 3 Replicas Down (Quorum Lost):**
  - Writes pause safely (CP guarantee, no split-brain). Do **not** blindly delete PVCs of stopped replicas while the last healthy replica is running.
  - Restore at least one crashed replica back onto its existing PVC so 2 of 3 nodes form quorum cleanly. Pause client writes and fence disconnected processes first. Verify a single leader and reconcile accepted writes. Do not start a competing group using the same object prefixes.
- **Scenario C — Permanent Loss of 2+ Replicas (Catastrophic Disk Loss):**
  - A survivor can lack acknowledged entries. Fetch the latest verified off-box backup for reconciliation, then follow [Reseed after permanent majority loss](#reseed-after-permanent-majority-loss) and verify `trajectdb doctor` + row counts before re-enabling write ingress. An offline `backup`, `doctor` or `scrub` cannot open a live directory. Offline `backup` and `doctor` cannot open an encrypted one. Offline `scrub` can, with `--kms-key-file` or `--kms-key-env`. A local backup alone is not a quorum bootstrap command. Use authenticated admin HTTP on a live storage node, preserving the matching object-store state separately.

**Snapshot catch-up limits:** A member behind the leader's compacted log prefix can catch up only by installing a snapshot. The leader writes spans, scores, custom-table rows and keyed tables as chunks of about 1 to 2 MiB, but a single row or keyed entry larger than that travels in its own chunk. The materialized-view catalog (with all aggregate state and the identity history of every span and score view) and the dictionaries follow as a definitions chunk and parts of about 1 MiB each; a single view group, identity chunk or dictionary row larger than that travels alone. Only a member that advertises `snapshot_stream_v3` in its Raft replies receives those parts. A member that has replied with `snapshot_format_v3` but without `snapshot_stream_v3` receives the view catalog and the dictionaries as one chunk each. A member the leader has not heard from yet receives no snapshot until a reply reports its capabilities, and a member that does not advertise `snapshot_format_v3` receives none until it is upgraded (see [snapshot format 3](upgrades.md)). A member on a build below protocol version 3 answers HTTP 405 to `install_snapshot_v2` and receives no snapshot until it is upgraded: the leader sends it only empty AppendEntries and, while it needs the snapshot, lists it under `snapshot_held_peers` with `requires_upgrade: true`. A member on this release rejects any chunk above 96 MiB uncompressed with HTTP 413 and an error that names the reason. Every member refuses a request body above 96 MiB, and the leader does not send a chunk whose request would exceed that. In those cases, and on any HTTP 400 reply, the leader logs `peer <id> cannot install snapshot <index>` with the reason and offers that snapshot again only after 60 seconds, or at once when it takes a newer snapshot, so that member's `last_applied` stays below the leader's snapshot index. Other send failures are retried after a short backoff and logged at most once a minute per member and snapshot. When the view catalog or the dictionaries no longer fit one 96 MiB chunk, or one 96 MiB request, for a member without `snapshot_stream_v3`, the leader sends nothing, logs `peer <id> cannot install snapshot <index>` with the reason, and tries again every 60 seconds, or as soon as that member lists `snapshot_stream_v3` in a reply: upgrade that member. While it holds a member back, the leader sends it an empty AppendEntries every heartbeat instead, which keeps the member from starting elections and reports its capabilities. The leader lists the members it holds back for size or a refused chunk, and members on a build below protocol version 3, under `snapshot_held_peers` for that shard in `GET /raft/status`, with the snapshot index, the reason and `requires_upgrade`. Holds for a missing `snapshot_format_v3` capability, for capabilities not yet reported, and for a stored snapshot from an earlier build appear instead in `snapshot_send_blocked_reason` in the shard status. Keep individual rows, keyed entries and view groups well below 96 MiB. Building the snapshot also needs leader memory for the whole materialized-view and dictionary state, the largest custom-table segment and the shard's trace IDs (keyed tables are read in pages of at most 8,192 keys, and building one page reads up to 2 MiB from each SST file and from the memtable); the follower keeps the keys it has seen until the last chunk. At the last chunk the follower also rebuilds the whole materialized-view and dictionary state in memory before it installs it; the 96 MiB chunk limit does not bound that memory. For a member without `snapshot_stream_v3`, the leader joins the parts at send time, and stops reading them once they exceed the 96 MiB chunk limit.

### Reseed after permanent majority loss

1. Fence all old peers, coordinators and background jobs. Preserve upstream input and an agreed cutoff. Restore any [verified recovery point](backup-restore-pitr.md) into an isolated environment for reconciliation. If you lack authoritative history, report the gap before cutover.
2. Start a new, isolated group with fresh volumes, separate object prefixes, new peer identities, complete replica groups and provisioned keys. Never clone a single survivor's Raft metadata onto all members. Wait for a leader and verify that the destination starts empty.
3. Recreate schemas and replay the authoritative upstream data through the new coordinator, preserving identifiers, order and erasures. Use the same ingestion APIs as the application. Check transport errors and OTLP partial rejections. A local backup alone is not a quorum bootstrap command.
4. Verify applied indexes have caught up with the committed index. Compare known rows and counts on each member and through the coordinator to the cutoff. Exercise a test write and read. Reconcile the buffered tail before switching clients. Keep the old group fenced.

### One cluster server with a lost or damaged file {#one-member-lost-file}

A restart brings back only what this server missed since its last confirmed log position. It does not repair a lost or damaged file.

- Keep the server stopped, with its data directory and prefix. Never start it on an empty directory or an older copy: it would forget votes, and confirmed rows of the shard can be lost.
- Lost bucket object: [put the same object back](#missing-manifest-segment) under the same key, soon. The leader shortens its log after at most 4,096 entries or 128 MiB. Then this server gets a snapshot, which lacks spans from `/api/v1/edge/sync`, branches, the Iceberg catalog, media bytes and the retention policy (see [retention policy on Multi-Raft servers](upgrades.md#multi-raft-retention-policy)).
- No copy of the object, or a damaged local file without `--object-store-primary`: this release cannot refill the server. Two of three servers go on, but one more failure stops writes. Plan a [new group](#reseed-after-permanent-majority-loss).
- Until then the shard stays at its apply level, and a reader that lists a prefix with a missing object does not start again.

---

### 4.7 Stateless S3 Sync Lag & Errors

**Symptoms:** `TrajectDbObjectStoreErrors`, HTTP `500` `ERR_STORAGE`, HTTP `429` `ERR_RESOURCE_EXHAUSTED` in `--stateless-s3-durability async` mode, or reader pods lagging behind writer pods.

**Diagnostics:**
1. Check `trajectdb_s3_errors_total` and pod stderr logs for S3 HTTP status codes (`403 AccessDenied`, `412 PreconditionFailed`, `503 SlowDown`, or DNS/TLS errors).
2. Verify bucket layout under `<prefix>/stateless_manifests/CURRENT` and `<prefix>/stateless_state/`.

**Immediate Mitigation & Fixes:**
- **`403 AccessDenied`:** Verify AWS EKS IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`) or `trajectdb-s3-creds` secret permissions include `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, and `s3:ListBucket` on `<bucket>/<prefix>/*`.
- **Excessive `412` CAS Retries (`DEFAULT_MAX_CAS_RETRIES = 32`):** Too many concurrent writer pods committing tiny 1-row batches simultaneously against the same prefix. Sync writers in one pod can share a commit, but pods still compete for the next version on the same prefix. Batch writes (`>= 500–2000` spans per request), use `--stateless-s3-durability async` with tuned `TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`, or shard writes across distinct prefixes. Tune `--stateless-s3-max-cas-retries` or `TRAJECTDB_STATELESS_MAX_CAS_RETRIES` (32 attempts by default). The upload deadline still applies. A writer that loses every attempt to a verified competing nonce tries to remove its own upload. Ambiguous outcomes wait for grace-period cleanup by `trajectdb gc` or `VACUUM`.
- **HTTP `429` Backpressure in `async` mode:** Buffered + in-flight retry RAM reached `DEFAULT_MAX_RETRY_BYTES` (`32 MiB`, override with `TRAJECTDB_STATELESS_MAX_RETRY_BYTES`), usually because S3 PUTs are stalling: the incoming batch plus estimated buffered and in-flight span bytes would exceed the limit. Check event payloads such as exception stack traces, tags and embeddings. Split oversized batches or reduce individual spans that exceed the limit on their own. For transient upload delays, check object-store latency and retry with exponential backoff.
- **Stale Reader Visibility:** Default `DEFAULT_MANIFEST_POLL_TTL_MS` is `250 ms` on stateless-S3 servers (`--manifest-poll-ms` defaults to `500 ms` on `trajectdb reader`). `trajectdb reader` auto-detects `stateless_manifests/` when classic manifests are absent (including activating automatically on refresh if started before the stateless writer's first commit); `--stateless-s3` (`TRAJECTDB_STATELESS_S3=1`) can also be passed explicitly. On a read-only `trajectdb reader`, `SYSTEM SYNC REPLICA` is rejected (read-only); check `/readyz` (`manifest_epoch`) and let the manifest poller refresh, or run `SYSTEM SYNC REPLICA` on writable replicas.

---

### Missing manifest segment {#missing-manifest-segment}

**Symptoms:** Startup or manifest refresh in `--object-store-primary` mode (or on a read-only `trajectdb reader`) fails with `NotFound` naming a missing remote segment key and prefix (`missing remote segment '<key>' listed in manifest for prefix '<prefix>'`).

On `v1.13.2`, running `APPLY RETENTION` on an `--object-store-primary` server could remove an expired segment from the local `segments/MANIFEST` and delete its object from the bucket while leaving the object listed in the remote object-store manifest.

**First, keep the local data directory intact.** Do not wipe or replace the node's volume: spans kept by retention rules (such as `never_expire` or longer rule TTLs) can exist only in the local data directory until they are published.

**Use the same store flags, environment, and credentials as the server** when running the `trajectdb gc` commands below — including `--s3-endpoint`, `--s3-region`, `--s3-ca-cert`, `--s3-creds-file`, or a `gs://` address (with its `--gcs-*` flags). When the prefix is encrypted, pass the server's key flags: either `--kms-key-file` / `--kms-key-env`, or the server's `--kms-provider` flags (such as `--kms-provider`, `--kms-key-id`, `--kms-endpoint`, `--kms-ca-cert`, `--kms-client-cert`, `--kms-client-key`, `--kms-local-secret`) together with `--data <dir>` pointing to the server's data directory containing `kms/envelopes.json`.

**On a cluster:** Each server has its own object-store prefix, its own encryption key (and `kms/envelopes.json` when using `--kms-provider`), and its own local `segments/MANIFEST`.
- After a `v1.13.2` retention run that damaged multiple servers, inspect and repair each affected server against its own prefix and data directory.
- For any other loss of an object on **one** server, do not use `--drop-missing-segment` and do not empty its data directory: the server would miss rows for good, or acknowledged rows of the whole shard could be lost. Restore the object from a bucket version or a backup. Until then leave this server stopped and keep its directory and its prefix; the other servers hold all rows and go on as long as a majority runs, so do not restart them without need. See [one cluster server with a lost or damaged file](#one-member-lost-file).

#### Step 1: List missing segments without changing the manifest

Inspect every missing listed segment (object key, row count, `first_start_ns`, and `last_start_ns`) first with `--list-missing-segments`. This changes nothing and exits `0`:

<!-- illustrative -->
```bash
trajectdb gc \
  --object-store s3://<bucket>/<prefix> \
  --object-store-prefix <prefix> \
  --list-missing-segments
```

#### Step 2: Classify each missing key before changing the manifest

Determine which case applies to each missing key before running `--drop-missing-segment`:

1. **`segments/MANIFEST` still names the key:** The object was not deleted by retention. Restore the deleted object from bucket versioning or backup before restarting; do not drop it from the manifest while a copy can be recovered. When no bucket version and no backup exists, `trajectdb gc --drop-missing-segment` is the last way out here too, and gives those rows up. Dropping the missing segment does not always bring the server back: if startup then reports `WAL LSN reuse detected ... without a covering segment`, rows of the dropped file are still in this server's WAL — keep the data directory as-is and restore the object or a backup.
2. **`segments/MANIFEST` does not name the key, the segment's last start timestamp (`last_start_ns` from Step 1) is past the retention expiry, and bucket access logs or delete markers show the object was deleted during `APPLY RETENTION`:** Remove the stale entry from the remote manifest with `trajectdb gc --drop-missing-segment`:
   <!-- illustrative -->
   ```bash
   trajectdb gc \
     --object-store s3://<bucket>/<prefix> \
     --object-store-prefix <prefix> \
     --drop-missing-segment <object_key>
   ```
   Pass a comma-separated list (`KEY1,KEY2`) or repeat `--drop-missing-segment` to drop multiple confirmed-missing keys in one manifest commit. The command accepts exactly one prefix, prints every missing listed segment with its row count and first/last start timestamps (`first_start_ns`, `last_start_ns`), drops only the named missing keys, and performs no other garbage collection or manifest pruning. Dropping an entry cannot be undone: any object restored under that key later is deleted by the next `gc`.
3. **Otherwise:** Restore the object from bucket versioning or backup if you can. Running `trajectdb gc --drop-missing-segment` removes the entry from the remote manifest and gives up the rows stored in that segment.

---

### Waiting erasure refused on startup {#waiting-erasure-on-mount}

**Symptoms:** Starting a server in `--object-store-primary` mode while `segments/deferred_gdpr_purges.ledger` holds one or more waiting erasures fails with one of these errors:

- **Mixed segment spans rows from both before and after a waiting erasure:** `waiting erasure cannot be applied safely to remote segment '<key>' (LSN range <min>..=<max>) because the segment spans rows from both before and after the erasure; stop the server, move segments/deferred_gdpr_purges.ledger aside, start the server, and repeat each waiting erasure at once ...`
- **Different `--node-id` while an erasure waits:** `cannot apply waiting erasures on object-store prefix '<prefix>' owned by '<owner>' while starting as node '<node_id>'; start the server once with --node-id '<owner>' ...`
- **Missing `--object-store-primary` or wrong `--object-store-prefix`:** `waiting erasure cannot reconcile cold segment '<key>' against object-store manifest prefix '<prefix>' without primary mode and the matching prefix; restart with --object-store-primary and --object-store-prefix '<prefix>' ...`

#### Recovery for a mixed segment

A remote segment that holds rows from both before and after a waiting erasure (for example after restoring an older data directory whose bucket already compacted newer writes into the same segment) is left unchanged so newer rows are never erased silently. To recover:

1. Stop the server.
2. Move `segments/deferred_gdpr_purges.ledger` aside (keep a record of the waiting erasures you need to repeat).
3. Start the server.
4. Repeat each waiting erasure (`DELETE USER` or `PURGE TRACE`) at once.

> **Important:** Until the repeated erasures run, the previously erased rows are readable. Repeating a `DELETE USER` or `PURGE TRACE` also erases any newer rows written for that user or trace since the original erasure.

#### Recovery for a different `--node-id` (including `trajectdb scrub`)

Starting with another `--node-id` while a waiting erasure exists is refused so another node does not alter the owning node's manifest. Because `trajectdb scrub` opens the directory using the default node ID, start the server once with its own `--node-id` to finish the waiting erasure, then run `scrub`. While an erasure waits in a data directory, do not start an empty directory with the same `--node-id` on the same prefix: when the old directory starts again, rows of the erased user that the new one wrote at lower log positions are removed too.

#### Recovery for wrong flags or prefix

Restart with `--object-store-primary` and the matching `--object-store-prefix` reported in the error message so the waiting erasure runs against the current manifest.

---

### 4.8 Slow Query Debugging & Runaway Queries

**Symptoms:** High query P99 latency, `CH_ERR_TIMEOUT_EXCEEDED` (`159`), HTTP `504` `ERR_TIMEOUT`, or `TrajectDbColumnCacheHitRatioLow`.

**Diagnostics:**
1. Inspect the query execution plan (`EXPLAIN`) to verify zone-map pruning, index usage, and pushdown:
   <!-- illustrative -->
   ```sql
   EXPLAIN
   SELECT model, COUNT(*), P95(duration_ms)
   FROM spans
   WHERE start_ns >= 1764547200000000000
     AND SEARCH_TEXT('rate limit exceeded')
   GROUP BY model;
   ```
2. Audit recent slow queries in `system.query_log` — pay close attention to `segments_scanned` vs `segments_pruned`, `fast_path`, and `cache_hit`:
   <!-- illustrative -->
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
   <!-- illustrative -->
   ```sql
   SHOW PROCESSES;
   KILL QUERY WHERE query_id = '<stuck_query_id>';
   ```

**Root Causes & Fixes:**
- **Zero segments pruned (`segments_pruned == 0`):** Add selective time-range predicates (`start_ns` / `timestamp`) or `trace_id` filters so TrajectDB's segment zone maps and inline TraceId Bloom filters skip non-matching segments in `O(1)`.
- **Full-text scans using `LIKE '%term%'`:** Replace wildcard substring scans with `SEARCH_TEXT('term')` for full-span text searches to hit the FST `.tidx` inverted index instead of decompressing every segment (eligible terms use the index). For a single field, use `output_text ILIKE '%term%'` or `PHRASE_SEARCH(output_text, 'rate limit exceeded')`.
- **Heavy scans filtering late:** Move highly selective predicates into `PREWHERE` to skip decoding non-matching columns.
- **Too many small segments:** Check `trajectdb_columnar_segments`; if `> 500`, run `OPTIMIZE TABLE <table>` without `FINAL` (on a cluster, through the Coordinator) to merge them. On `spans`, `FINAL` is not a routine command: it is the operator full LWW reconcile, which blocks the node for the whole pass, needs admin credentials and must be issued directly on one node at a time (see [Read-Time LWW Dedup and the Full Reconcile](maintenance-and-compaction.md#read-time-lww-dedup-and-the-full-reconcile)).
- **Repeated dashboard rollups scanning raw spans:** Materialize frequent aggregations using an incremental `CREATE MATERIALIZED VIEW ... TO <target>` (see [DDL Statements](../sql/statements-ddl.md)).

---

## Related Documentation

- [Monitoring & Alerts](monitoring-and-alerts.md) — Prometheus metrics, Grafana dashboard panels, and alert rules
- [Maintenance & Compaction](maintenance-and-compaction.md) — `OPTIMIZE TABLE`, `VACUUM`, `CHECK TABLE`, and scrubber schedules
- [Backup, Restore & PITR](backup-restore-pitr.md) — BLAKE3 backup verification and WAL Point-in-Time Recovery
- [Enterprise Security](enterprise-security.md) — OIDC, RBAC, KMS, and TLS/mTLS configuration
- [System Tables](../reference/system-tables.md) — Full reference for `system.query_log`, `system.processes`, `system.parts`, and `system.metrics`
