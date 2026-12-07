# Production Deployment & Operations

This guide covers deploying and operating TrajectDB — **purpose-built for LLM/AI agent trajectories, evals, embeddings & robotics, and flexible like ClickHouse for arbitrary disk-paged tables and online schema evolution** — across **single-node NVMe servers**, **true end-to-end zero-disk stateless S3 pods (`--stateless-s3`)**, **fuzz-hardened Native ClickHouse TCP (`:9000`) + TLS 1.3**, **multi-shard Multi-Raft quorum clusters**, and **Kubernetes (Helm)** backed by **S3/GCS/MinIO object storage** — plus **unified atomic BLAKE3 `BACKUP`/`RESTORE`**, **Grafana observability**, our **custom multi-node `SIGKILL` chaos/soak oracle harness**, and **zero-downtime rolling upgrades**.

> For OIDC RS256-2048+/HS256 SSO, Lock-Free BLAKE3 auth & live ClickHouse TCP per-query re-auth, Cross-Tenant `SpanLwwKey` isolation, AWS/GCP/Vault Cloud KMS envelope encryption & live rotation, Tenant-Scoped Media/Blob ACLs, and BLAKE3 hash-chained SIEM audit logs, see [Enterprise Security & Cryptography](enterprise-security.md).

---

## 1. Single-Node NVMe Production Tuning (with ClickHouse Native TCP `:9000`)

Launch a hardened storage node with TLS 1.3 (covering HTTPS, OTLP/gRPC, PGwire, and ClickHouse Native TCP `:9000`), RBAC API keys, AES-256-GCM KMS encryption, dedicated health/metrics listener, and bounded query guardrails:

```bash
./target/release/trajectdb serve \
  --data /var/lib/trajectdb \
  --node-id trajectdb-nvme-01 \
  --bind 0.0.0.0:4318 \
  --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 \
  --clickhouse-tcp-port 9000 \
  --health-bind 127.0.0.1:8081 \
  --workers 16 \
  --pg-max-conns 256 \
  --tls-cert /etc/trajectdb/tls/server.crt \
  --tls-key /etc/trajectdb/tls/server.key \
  --api-keys-file /etc/trajectdb/secrets/api-keys \
  --kms-key-file /etc/trajectdb/secrets/kms-keys \
  --block-cache-mb 4096 \
  --max-query-ms 30000 \
  --max-query-memory-mb 1024 \
  --rate-limit-rps 2000 \
  --drain-secs 10 \
  --scrub-interval-secs 3600 \
  --pii-redact
```

### Core CLI Flags & Environment Variables (`trajectdb serve`)

Every flag can be provided via CLI or its corresponding `TRAJECTDB_*` environment variable (unknown flags are strictly rejected at startup):

| CLI Flag | Environment Variable | Purpose |
| :--- | :--- | :--- |
| `--data DIR` | `TRAJECTDB_DATA_DIR` | Local NVMe data directory (`wal/`, `wal_archive/`, segments, Merkle packs; scratch/cache only in `--stateless-s3` mode) |
| `--node-id ID` | `TRAJECTDB_NODE_ID` | Stable node identity reported in metrics & logs |
| `--bind ADDR` | `TRAJECTDB_BIND` | Primary HTTP/1.1 + OTLP/HTTP + ClickHouse HTTP + MCP bind address |
| `--grpc-bind ADDR` | `TRAJECTDB_GRPC_BIND` | Native HTTP/2 OTLP/gRPC + Arrow Flight + `grpc.health.v1` bind (`:4317`) |
| `--pg-bind ADDR` | `TRAJECTDB_PG_BIND` | PostgreSQL Wire v3.0 bind (`:5432`) |
| `--clickhouse-tcp-port PORT` | `TRAJECTDB_CLICKHOUSE_TCP_PORT` | Pure-Rust ClickHouse Native TCP protocol port (`0` = disabled; e.g. `9000` or `9440`). Automatically wrapped in TLS 1.3 when `--tls-cert`/`--tls-key` are configured! Also supported on `trajectdb coordinator`. |
| `--health-bind ADDR` | `TRAJECTDB_HEALTH_BIND` | Plaintext probe/metrics listener (`/healthz`, `/readyz`, `/metrics`) even when `--bind` enforces mTLS |
| `--workers N` | `TRAJECTDB_WORKERS` | Bounded HTTP worker pool size (default `16` on shards, `32` on coordinator) |
| `--tls-cert` / `--tls-key` / `--tls-client-ca` | `TRAJECTDB_TLS_CERT` / `KEY` / `CLIENT_CA` | TLS 1.3 server cert/key (applies to HTTP, gRPC, PGwire, and ClickHouse Native TCP) and optional client mTLS CA |
| `--api-keys-file PATH` | `TRAJECTDB_API_KEYS_FILE` / `TRAJECTDB_API_KEYS` | One `role:secret` (or raw secret) per line; fail-closed required for non-loopback binds |
| `--kms-key-file PATH` | `TRAJECTDB_KMS_KEY_FILE` / `TRAJECTDB_KMS_KEYS` | Static AES-256-GCM (`TAE2`) KMS `KeyRing` spec |
| `--kms-provider P` | `TRAJECTDB_KMS_PROVIDER` | Cloud KMS envelope provider (`local` \| `vault` \| `aws` \| `gcp`), paired with `--kms-key-id`, `--kms-endpoint`, `--kms-cache-ttl-secs` |
| `--oidc-issuer URL` | `TRAJECTDB_OIDC_ISSUER` | Pure-Rust OIDC/JWT SSO issuer (paired with `--oidc-audience`, `--oidc-jwks-file`, `--oidc-allowed-algs`, `--oidc-role-claim`, `--oidc-tenant-claim`, `--oidc-tenant-column`) |
| `--audit-log-path PATH` | `TRAJECTDB_AUDIT_LOG_PATH` | Tamper-evident BLAKE3 hash-chained SIEM audit JSONL path (default `<data_dir>/audit/siem_audit.jsonl`) |
| `--block-cache-mb N` | `TRAJECTDB_BLOCK_CACHE_MB` | `LruBlockCache` RAM budget for S3/disk block ranges |
| `--max-query-ms N` | `TRAJECTDB_MAX_QUERY_MS` | Per-query wall-clock timeout guardrail |
| `--max-query-memory-mb N` | `TRAJECTDB_MAX_QUERY_MEMORY_MB` | Per-query memory ceiling guardrail |
| `--rate-limit-rps N` | `TRAJECTDB_RATE_LIMIT_RPS` | Token-bucket HTTP ingress rate limit |
| `--scrub-interval-secs N` | `TRAJECTDB_SCRUB_INTERVAL_SECS` | Background CRC32C + BLAKE3 bit-rot scrubber interval |
| `--wal-fsync-every N` | `TRAJECTDB_WAL_FSYNC_EVERY` | WAL fsync cadence: **`1` = always (durable default)**, `0` = buffered, `N` = every `N` commits |
| `--compression-profile P` | `TRAJECTDB_COMPRESSION_PROFILE` | Lossless compression profile (`fast` \| `balanced` \| `max_ratio`; default `balanced`) |
| `--pii-redact` | `TRAJECTDB_PII_REDACT` | Enable automatic PII redaction on ingest |
| `--object-store URI` | `TRAJECTDB_OBJECT_STORE` | S3/MinIO/local object store URI (e.g. `s3://bucket/prefix`) |
| `--object-store-primary` | `TRAJECTDB_OBJECT_STORE_PRIMARY` | Object-store-first mode (stateless NVMe cache, zero-copy S3 mount) |
| `--stateless-s3` | `TRAJECTDB_STATELESS_S3` | **True End-to-End Stateless S3 Server Mode:** wires `trajectdb serve` directly to S3 with **ZERO local `.wal`/`.tseg` files**, incremental delta manifests + compaction, inline TraceId Bloom pruning, S3-persisted state objects (`kms_envelopes.json`, `rbac_state.json`, `scores_state.json`, `catalog_bundle.json`, `builtin_schema_extensions.json`), and S3 tombstones. |
| `--stateless-s3-durability MODE` | `TRAJECTDB_STATELESS_DURABILITY` | Stateless S3 durability mode: **`sync`** (default — awaits durable S3 PUT + optimistic CAS manifest commit before ACK) or **`async`** (bounded RAM buffer + background timer flush via `TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`). |
| `--stateless-s3-snapshot-every N` | `TRAJECTDB_STATELESS_SNAPSHOT_EVERY` | Full manifest checkpoint cadence in stateless S3 mode (default: **`64`**; intermediate commits write compact incremental delta manifests). |
| `--multi-raft-shard-id N` | `TRAJECTDB_MULTI_RAFT_SHARD_ID` | Data shard ID hosted on this Multi-Raft replica (auto-derived from `POD_NAME` ordinal in K8s) |
| `--multi-raft-node-id N` | `TRAJECTDB_MULTI_RAFT_NODE_ID` | Replica node ID (`>= 1`) within the Multi-Raft shard group |
| `--multi-raft-bind ADDR` | `TRAJECTDB_MULTI_RAFT_BIND` | Multiplexed Multi-Raft TCP/mTLS bind address (default port `7200` in Helm) |
| `--multi-raft-peers SPEC` | `TRAJECTDB_MULTI_RAFT_PEERS` | Peer addresses `1=h1:7200,2=h2:7200,3=h3:7200` (plus `--multi-raft-{ca,client-cert,client-key,sni,heartbeat-ms,election-timeout-ms}`) |

### True End-to-End Stateless S3 Server Mode (`--stateless-s3`)

`--stateless-s3` wires `trajectdb serve` completely end-to-end directly against S3/GCS/MinIO with zero persistent local storage:

- **ZERO Local `.wal` / `.tseg` Files:** Ingested spans build ephemeral `.tseg` + `.tidx` (`TIX2`) micro-segments directly to S3 with zero persistent local WAL or segment disk state — pods can be killed and rescheduled onto any clean ephemeral container (`emptyDir`) with zero data loss.
- **`Sync` Durability by Default (`--stateless-s3-durability sync`):** Never false-ACKs an ingest batch before the S3 object PUT and optimistic `If-None-Match: *` CAS manifest commit succeed. Switch to `--stateless-s3-durability async` for higher batching throughput with a lightweight background timer flush (`TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`) and bounded `max_retry_bytes` backpressure (HTTP `429`).
- **Incremental Delta Manifests & Compaction (`--stateless-s3-snapshot-every 64`):** Writes compact delta manifests (`format: "delta"`, referencing `base_version`) between periodic full checkpoints (default every `64` commits), so readers only fetch newly appended deltas and compaction reclaims micro-segments cleanly while retaining winning tombstones on partial compactions.
- **Inline TraceId Bloom Pruning:** Every segment entry in the stateless manifest embeds a compact inline TraceId Bloom filter so point trace queries skip non-matching S3 segments in `O(1)` RAM without S3 GETs.
- **Complete S3 State & Tombstone Persistence (`<prefix>/stateless_state/`):** Persists and restores control-plane, schema-evolution, and mutable state automatically in S3:
  - `kms_envelopes.json` (Cloud KMS wrapped DEK envelopes)
  - `rbac_state.json` (roles, grants, RLS policies)
  - `scores_state.json` (eval scores & human annotations)
  - `builtin_schema_extensions.json` (online `ALTER TABLE spans|scores` typed `BuiltinColumnExtension` definitions)
  - `catalog_bundle.json` (recursive bundle of disk-backed `custom_tables/<table>/*.ctseg` & `catalog.json`, incremental `mv_states/` & `mv_catalog.json`, and ClickHouse `dictionaries/`)
  - S3-persisted LWW tombstones (`has_tombstones` / `has_lww` manifest flags ensuring deletes survive pod restarts and out-of-order segments)

```bash
# Run a 100% zero-local-disk stateless S3 server with ClickHouse Native TCP :9000
trajectdb serve \
  --data /tmp/trajectdb-ephemeral-cache \
  --bind 0.0.0.0:4318 \
  --clickhouse-tcp-port 9000 \
  --stateless-s3 \
  --stateless-s3-durability sync \
  --stateless-s3-snapshot-every 64 \
  --object-store s3://trajectdb-prod-bucket/prod-shard-0 \
  --s3-region us-east-1 \
  --tls-cert /etc/trajectdb/tls/server.crt \
  --tls-key /etc/trajectdb/tls/server.key \
  --api-keys-file /etc/trajectdb/secrets/api-keys
```

### Linux Kernel & NVMe Tuning Notes

- TrajectDB automatically uses **SSE4.2 / ARMv8 hardware CRC32C**, zero-copy `mmap` with `madvise`, `fallocate` / `F_NOCACHE`, `SO_REUSEPORT` / `TCP_QUICKACK`, and Linux `io_uring` when available (`src/storage/kernel_io.rs`).
- Raise process file-descriptor limits (`ulimit -n 65536`) and mount local NVMe with `noatime`.

---

## 2. Distributed Cluster: 3+ Shards, Coordinator (with ClickHouse TCP `:9000`) & 3-Node mTLS Raft

```mermaid
flowchart TB
    Ingress["Clients / Load Balancer\nHTTPS (:4318) | ClickHouse Native TCP+TLS (:9000)\nOTLP/Flight gRPC (:4317) | PGwire (:5432)"] --> Coord["Stateless Coordinators (2..20 HPA)\nSingle-Shard trace_id Routing | Cluster DDL Broadcast\n32-Worker Dremel V2 Fan-Out | Arrow IPC Gather/Merge"]
    Coord <-->|Dedicated Raft Client mTLS CA| Raft["3-Node mTLS Raft Control Plane\nAuthoritative Consistent Hash Ring\nPer-Pod Leaf Certs + SAN Verification"]
    Coord <-->|Dedicated Shard Mesh mTLS CA| S0["Shard 0\nNVMe + Multi-Raft (Streaming Snap v2) OR --stateless-s3"]
    Coord <-->|Dedicated Shard Mesh mTLS CA| S1["Shard 1\nNVMe + Multi-Raft (Streaming Snap v2) OR --stateless-s3"]
    Coord <-->|Dedicated Shard Mesh mTLS CA| S2["Shard 2\nNVMe + Multi-Raft (Streaming Snap v2) OR --stateless-s3"]
    S0 --> S3["S3 / MinIO Bucket\nIf-None-Match CAS Delta Manifests + stateless_state/"]
    S1 --> S3
    S2 --> S3
    Comp["Stateless Compactors (2+)\nK-Way Merge + Deferred GC"] <--> S3
```

### Starting the 3-Node Raft Control Plane

```bash
trajectdb raft \
  --id 1 \
  --bind 0.0.0.0:7000 \
  --peers 1=raft-0:7000,2=raft-1:7000,3=raft-2:7000 \
  --data /var/lib/trajectdb-raft \
  --health-bind 0.0.0.0:8081 \
  --tls-cert /run/raft-tls/raft-0.crt \
  --tls-key /run/raft-tls/raft-0.key \
  --tls-client-ca /run/raft-tls/ca.crt \
  --peer-ca /run/raft-tls/ca.crt \
  --peer-client-cert /run/raft-tls/raft-0.crt \
  --peer-client-key /run/raft-tls/raft-0.key
```

### Starting the Distributed Coordinator (Static Shards or Multi-Raft Quorum + ClickHouse TCP `:9000`)

```bash
trajectdb coordinator \
  --bind 0.0.0.0:4318 \
  --clickhouse-tcp-port 9000 \
  --health-bind 0.0.0.0:8081 \
  --workers 32 \
  --max-fanin-mb 64 \
  --shard-connect-timeout-ms 1500 \
  --multi-raft-shards "0=1@https://shard-0:4318|shard-0:7200+2@https://shard-1:4318|shard-1:7200+3@https://shard-2:4318|shard-2:7200" \
  --tls-cert /run/public-tls/tls.crt \
  --tls-key /run/public-tls/tls.key \
  --shard-ca /run/mesh-tls/ca.crt \
  --shard-client-cert /run/mesh-tls/client.crt \
  --shard-client-key /run/mesh-tls/client.key \
  --api-keys-file /run/auth/api-keys
```

> Pass `--clickhouse-tcp-port 9000` on `trajectdb coordinator` to serve `clickhouse_driver` and `clickhouse-client` connections cluster-wide (with automatic TLS 1.3 wrapping whenever `--tls-cert`/`--tls-key` are configured). Pass `--multi-raft-shards` (or `TRAJECTDB_MULTI_RAFT_SHARDS`) to attach `ShardLeaderRouter` automatic quorum commit & leader failover directly on the Coordinator, or `--shards` + `--raft-endpoints` for single-replica shards with an external 3-node topology Raft control plane.

### Zero-Downtime Online Shard Scaling (`3 → 4+` Shards)

Add a new shard live without stopping writes or dropping spans via the 4-phase RCU rebalancer:

```bash
curl -s -X POST https://trajectdb-coord:4318/api/v1/cluster/rebalance \
  -H 'Authorization: Bearer <admin-api-key>' \
  -H 'Content-Type: application/json' \
  -d '{
    "shard_id": 3,
    "endpoints": ["https://trajectdb-shard-3:4318"],
    "prune_source": true
  }'
```

---

## 3. Kubernetes Deployment (Helm Chart)

The production Helm chart lives at `deploy/helm/trajectdb/` and enforces **Kubernetes Pod Security Standards (`restricted`)**, isolated TLS certificate authorities, PodDisruptionBudgets, NetworkPolicies, Coordinator HPA (`2–20` replicas), and Prometheus `ServiceMonitor`.

### AWS EKS (IRSA) Install Example (with `multiRaft`, `statelessS3`, and `clickhouseTcp` Options)

```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  --namespace trajectdb --create-namespace \
  --set shards.replicas=6 \
  --set shards.storageClassName=gp3-nvme \
  --set shards.storageSize=200Gi \
  --set engine.walFsyncEvery=1 \
  --set multiRaft.enabled=true \
  --set multiRaft.port=7200 \
  --set multiRaft.replicasPerShard=3 \
  --set statelessS3.enabled=false \
  --set statelessS3.durability=sync \
  --set statelessS3.snapshotEvery=64 \
  --set clickhouseTcp.enabled=true \
  --set clickhouseTcp.port=9000 \
  --set coordinator.replicas=2 \
  --set coordinator.hpa.enabled=true \
  --set coordinator.hpa.maxReplicas=20 \
  --set compactor.enabled=true \
  --set compactor.replicas=2 \
  --set raft.enabled=true \
  --set raft.replicas=3 \
  --set objectStore.primary=true \
  --set objectStore.uri=s3://trajectdb-petabyte-prod \
  --set objectStore.region=us-east-1 \
  --set objectStore.useIrsa=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb-s3-role \
  --set serviceMonitor.enabled=true
```

> Set `--set statelessS3.enabled=true --set statelessS3.durability=sync --set statelessS3.snapshotEvery=64` to run zero-local-WAL stateless S3-direct micro-segment shards (`--stateless-s3`), `--set clickhouseTcp.enabled=true --set clickhouseTcp.port=9000` to expose Native ClickHouse TCP (`:9000`), or `--set multiRaft.enabled=true` for 3-replica per-shard Multi-Raft quorum over mesh mTLS on port `7200`.

### Key Helm Secret Separation (`deploy/helm/trajectdb/values.yaml`)

| Secret Key | Purpose | Security Boundary |
| :--- | :--- | :--- |
| `tls.existingSecret` (`trajectdb-public-tls`) | Public Coordinator HTTPS & ClickHouse Native TCP TLS certificate | External client ingress |
| `meshTls.existingSecret` (`trajectdb-mesh-tls`) | Internal Coordinator ↔ Shard mTLS CA & certs | Private shard mesh only |
| `raft.tls.existingSecret` (`trajectdb-raft-tls`) | Raft peer CA + per-pod leaf certs (`<pod>.crt`/`.key`) with exact DNS SAN verification | Raft peer voting & replication |
| `raft.tls.clientSecret` (`trajectdb-raft-client-tls`) | Read-only coordinator client cert for `/topology:7001` | Coordinators cannot forge Raft peer votes |
| `auth.existingSecret` (`trajectdb-auth`) | API keys file | RBAC authentication |
| `kms.existingSecret` (`trajectdb-kms`) | AES-256-GCM `KeyRing` JSON | At-rest envelope encryption |

Verify your values strictly before rollout:

```bash
helm lint ./deploy/helm/trajectdb --strict -f my-prod-values.yaml
```

---

## 4. S3 / MinIO Object-Store Tiering, Stateless Compaction & GC

Run stateless background compactors against your shard prefixes so shards never pause writes for heavy merges:

```bash
# Continuous stateless K-way compactor
trajectdb compactor \
  --object-store s3://trajectdb-petabyte-prod \
  --object-store-prefix cluster-v3/shard-0 \
  --s3-region us-east-1 \
  --scratch-dir /tmp/compactor-scratch \
  --kms-key-file /run/kms/kms-keys \
  --interval-secs 30 \
  --gc-grace-secs 3600 \
  --keep-manifests 32 \
  --health-bind 0.0.0.0:8081

# Deferred Epoch Garbage Collection (safe to run via K8s CronJob; default "15 * * * *")
trajectdb gc \
  --object-store s3://trajectdb-petabyte-prod \
  --object-store-prefix cluster-v3/shard-0 \
  --gc-grace-secs 3600 \
  --keep-manifests 32
```

For MinIO / Ceph RGW / GCS S3-compatible endpoints, pass `--s3-endpoint https://minio.internal:9000` (and `--s3-ca-cert /path/to/ca.crt` for private CAs).

---

## 5. AES-256-GCM Envelope Encryption (`TAE2`) & Live KMS Key Rotation

TrajectDB encrypts WAL records, `.tseg` columnar segments, `.tidx` sidecars (`TIXE`), and Merkle chunks using **NIST SP 800-38D AES-256-GCM** with **HKDF-SHA256** domain-separated DEKs and OS CSPRNG 96-bit nonces (`src/crypto/aead.rs`). In `--stateless-s3` mode, Cloud KMS wrapped envelopes persist automatically to `<prefix>/stateless_state/kms_envelopes.json`.

Wire envelope: `[b"TAE2"][kid: 4B LE][nonce: 12B][ciphertext + 16B GCM auth tag]`.

### Zero-Downtime Key Rotation Procedure

1. **Initial deployment (`kid = 1`):** Mount a JSON `KeyRing` spec at `--kms-key-file` (or `TRAJECTDB_KMS_KEYS`):
   ```json
   {
     "active_kid": 1,
     "keys": {
       "1": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
     }
   }
   ```
2. **Rotate to `kid = 2` (keep `kid = 1` for reading historical segments):**
   ```json
   {
     "active_kid": 2,
     "keys": {
       "1": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
       "2": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
     }
   }
   ```
3. Rolling-restart shards and compactors: all new writes & compacted segments seal immediately under `kid = 2` while legacy `kid = 1` segments remain transparently readable until compacted out.

---

## 6. Point-in-Time Recovery (PITR), Unified Atomic BLAKE3 Backups & Tape Archival

- **Unified Atomic BLAKE3 `BACKUP` / `RESTORE` (`src/storage/backup.rs`, `src/engine.rs`):**
  - `BACKUP TO '<dir>'` (`TrajectDb::backup_to`) flushes the span memtable/WAL/indexes, all disk-backed custom tables (`custom_tables.flush_all()`), and incremental MVs (`mv_catalog.flush()`) first so every store is captured in a **single consistent snapshot**.
  - Recursively snapshots and manifests per-file **BLAKE3 checksums** across the entire storage root: WAL, `.tseg`/`.tdv`/`.tidx`, Merkle `chunks/`, `.thnsw` vectors, `eval_lsm`, RBAC/KMS `envelopes.json`, disk-backed `custom_tables/` (`.ctseg`/`.wal`/`catalog.json`), incremental `mv_states/` & `mv_catalog.json`, `dictionaries/`, and `builtin_schema_extensions.json`.
  - `verify_backup` checks every file's BLAKE3 digest, byte size, and `files_count`; `restore_backup` verifies the full archive *before* mutating the target directory, writes each restored file atomically via `.restore.tmp` + `sync_data` + rename, and removes stale files and empty directories in target subdirectories (`custom_tables/`, `mv_states/`, `dictionaries/`, etc.) so deleted tables, MVs, or dictionaries never linger after restore!
- **Continuous WAL Archiving:** Flushed WAL files automatically rotate into `<data_dir>/wal_archive/`. Monitor `trajectdb_wal_last_lsn` to record recovery checkpoints.
- **Deterministic PITR Restore:** Replay `<source_dir>/wal_archive/` + `wal/` up to an exact `target_lsn` into a clean target directory:
  ```sql
  RESTORE PITR '/var/lib/trajectdb' TO '/var/lib/trajectdb_pitr_recovery' LSN 128500;
  ```
- **Hot Unified Snapshots & Cold WORM Tape (`.ttape`):**
  ```sql
  BACKUP TO '/mnt/snapshots/trajectdb_2026_12_01';
  ARCHIVE TO TAPE '/mnt/worm/2026_q3.ttape' BEFORE 1759276800000000000 OFFLOAD;
  RESTORE FROM TAPE '/mnt/worm/2026_q3.ttape';
  ```
- **Bit-Rot Scrubbing:** Run `trajectdb scrub --data /var/lib/trajectdb` or `POST /api/v1/admin/scrub` (and configure `--scrub-interval-secs 3600`) to verify every `.tseg` CRC32C and Merkle BLAKE3 hash.

---

## 7. Prometheus Metrics Reference (`GET /metrics`)

Key metrics exported natively in Prometheus exposition format (`src/engine.rs`):

| Metric | Type | Alerting / Operational Meaning |
| :--- | :--- | :--- |
| `trajectdb_spans_total` / `trajectdb_traces_total` / `trajectdb_users_total` | `gauge` | Stored entity counts |
| `trajectdb_columnar_segments` / `trajectdb_columnar_disk_bytes` | `gauge` | Segment count & `.tseg` footprint (alert if segment count climbs rapidly -> check compactor) |
| `trajectdb_merkle_dedup_ratio` | `gauge` | Multi-turn context deduplication ratio |
| `trajectdb_ingests_total` / `trajectdb_queries_total` | `counter` | Ingest and query request rates |
| `trajectdb_group_commit_batches_total` / `trajectdb_group_commit_writers_coalesced_total` | `counter` | WAL group-commit efficiency (`writers / batches`) |
| `trajectdb_column_cache_hits_total` / `misses_total` / `bytes` | `counter`/`gauge` | 256 MiB CLOCK-LRU decoded-column pool hit rate |
| `trajectdb_wal_last_lsn` | `gauge` | Highest durable WAL sequence number (for PITR) |
| `trajectdb_wal_errors_total` / `trajectdb_flush_errors_total` / `trajectdb_s3_errors_total` | `counter` | **Page immediately if `> 0`** |
| `trajectdb_scrub_corrupted_objects` | `gauge` | **Page immediately if `> 0`** (on-disk bit-rot detected!) |
| `trajectdb_kernel_hw_crc32c` / `trajectdb_kernel_io_uring_available` / `trajectdb_kernel_mmap_active_segments` | `gauge` | Hardware acceleration & kernel I/O status |

---

## 8. Grafana & Prometheus Observability (`deploy/grafana/`)

TrajectDB ships production-ready Grafana provisioning and a **20-panel overview dashboard**:

- `deploy/grafana/provisioning/datasources/trajectdb-pgwire.yaml` — connects Grafana to TrajectDB PGwire (`:5432`, TLS 1.3 + SCRAM-SHA-256) and Prometheus (`/metrics`)
- `deploy/grafana/provisioning/dashboards/trajectdb.yaml` — auto-loads the dashboard directory
- `deploy/grafana/trajectdb-overview-dashboard.json` — 20 live panels covering ingest throughput, token & spend rollups, P50/P95/P99 latency distributions, eval pass rates, `.tseg` segment/compression health, CLOCK-LRU cache hit rate, WAL group-commit coalescing, and bit-rot scrubber health

Mount `deploy/grafana/provisioning` into `/etc/grafana/provisioning` (or load via Kubernetes ConfigMaps) and set `TRAJECTDB_PGWIRE_ADDR`, `TRAJECTDB_PG_USER`, and `TRAJECTDB_PG_PASSWORD`.

---

## 9. Custom Multi-Node `SIGKILL` Chaos & 72-Hour Soak Oracle Harness (`deploy/chaos/`)

Validate durability, zero lost acknowledged writes, bounded RSS, and bit-rot integrity in your own staging or cloud environment using TrajectDB's custom zero-dependency multi-node `SIGKILL` chaos/soak oracle harness (`deploy/chaos/chaos_soak_runner.py`):

- Tracks every acknowledged write in an indexed external **SQLite write oracle** (`idx_obs_trace` / `idx_acked_trace` — audits 120K+ spans in `< 100 ms`!).
- Drives concurrent writers, Q1–Q22 analytical SQL readers, live `FLUSH`/`COMPACT` cycles, and a **`SIGKILL` Chaos Monkey** killing and restarting shards on a configurable interval.
- Runs deep `VERIFY INTEGRITY` on every shard, validates post-warmup RSS ceilings (`--max-rss-mb`), exposes live soak Prometheus metrics, and emits a structured JSON report (`--report`).

```bash
# Local 60-second 3-shard SIGKILL chaos soak
python3 deploy/chaos/chaos_soak_runner.py \
  --binary target/release/trajectdb \
  --duration-secs 60 \
  --shards 3 \
  --kill-interval-secs 12 \
  --report /tmp/trajectdb_chaos_60s.json
```

For production EKS / GKE 72-hour continuous validation (`--duration-secs 259200` on 200 GiB NVMe PVC with ServiceMonitor and S3 report upload):

```bash
kubectl -n trajectdb create configmap trajectdb-chaos-runner \
  --from-file=chaos_soak_runner.py=deploy/chaos/chaos_soak_runner.py
kubectl apply -f deploy/chaos/k8s-72h-soak-job.yaml
```

---

## 10. Zero-Downtime Rolling Upgrades & On-Disk Compatibility

TrajectDB maintains strict on-disk forward and backward reader compatibility across releases:

- `.tseg` segments open identically with or without `.tdv` Roaring deletion sidecars or `.tidx` FST sidecars; current builds write **`TIX2`** Unicode case-folded `.tidx` sidecars (and KMS-sealed `TIXE` envelopes wrapping `TIX1`/`TIX2`) while transparently reading legacy `TIX1` segments (falling back cleanly to scan for non-ASCII needles on `TIX1`).
- Custom tables flush bounded memtables (`65,536` rows default) to disk-paged LZ4-compressed **`.ctseg` (`CTSG` v1 + CRC32C)** columnar segments with `manifest.json` + `flushed_through_seq` WAL reset while transparently reading and migrating legacy `.snap` v1/v2 + `.wal` files on open. Built-in `spans`/`scores` extensions persist cleanly in `builtin_schema_extensions.json`, and incremental MVs read both `TMVS` v1 and v2 checkpoints alongside `TMVW` incremental `.wal` files.
- `.thnsw` v3 (`THN3` + `TV01`) transparently loads legacy `THNS` v1/v2 vector files.
- Merkle `.pak` files transparently read both legacy LZ4 chunks and `TC01` / `FM01` / `TI01` / `FD01` frames, and `MerkleDagStore` reads both 64 MiB `.tpak` S3 packs and legacy `.blk`/`.dag` objects while `VERIFY INTEGRITY` validates all formats cleanly.
- Multi-Raft followers accept both legacy monolithic snapshots and **Streaming Multi-Raft Snapshots v2** (`>512 MiB` shards in constant `O(4 MiB)` memory), and apply replicated schema-evolution DDL (`MultiRaftCmd::ExecuteDdl`) idempotently during crash recovery and follower catch-up.
- Upgrade shards one replica at a time (rolling StatefulSet update), then coordinators, then stateless compactors.

---

## 11. Operational Runbooks

### Runbook A: Hard Crash (`SIGKILL` / Node Reboot)
1. Restart the shard process against the same `--data` directory (or spin up a fresh container in `--stateless-s3` mode against the same `--object-store` prefix).
2. TrajectDB automatically replays intact WAL frames (truncating any torn trailing frame cleanly), remounts `.tseg` + `.ctseg` segments + `builtin_schema_extensions.json` + S3 manifests (or restores `stateless_state/` + delta manifests in `--stateless-s3` mode), and skips already-flushed custom-table WAL frames via `flushed_through_seq` with **0 lost or duplicated acknowledged writes**.
3. Verify `GET /readyz` returns HTTP `200` and `trajectdb_wal_errors_total == 0`.

### Runbook B: `trajectdb_scrub_corrupted_objects > 0` (Bit-Rot Alert)
1. Inspect `GET /api/v1/admin/scrub` (or run `trajectdb scrub --data ...`) to identify the corrupted segment path.
2. If running `--object-store-primary` or `--stateless-s3`, evict the local cached `.tseg` file and restart the shard to re-hydrate cleanly from S3.
3. For local-only NVMe nodes, restore from the latest `BACKUP TO` snapshot + `RESTORE PITR` up to the last clean LSN.

### Runbook C: Coordinator Returning HTTP `413` on High-Cardinality Queries
1. HTTP `413` indicates a scatter-gather query exceeded `--max-fanin-mb` (default `64 MiB`).
2. Add a tighter time range, tenant predicate, or `LIMIT`, or increase `--max-fanin-mb` on coordinator replicas if memory headroom allows.

### Runbook D: Rising `trajectdb_columnar_segments` (Compaction Lag)
1. Check `trajectdb compactor` pod health and S3 IAM permissions (`s3:PutObject` with `If-None-Match` conditional writes).
2. Scale `compactor.replicas` up horizontally or trigger an immediate local compaction with `POST /api/v1/admin/compact`.
