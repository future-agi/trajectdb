# TrajectDB CLI Reference

The `trajectdb` single static binary serves every runtime role — standalone storage node, distributed query coordinator, Raft control-plane peer, stateless S3 compactor, object-store garbage collector — as well as all operational, schema-migration, backup/restore, health diagnostic, and interactive SQL/ATQL commands.

Every daemon flag enforces strict parsing (unknown flags fail fast with exit code `1`) and supports environment-variable overrides (`TRAJECTDB_*`) for clean Kubernetes, Docker, and systemd deployments.

---

## Command Tree

```text
trajectdb
├── --version | -V | version              Print binary version
├── --help | -h | help                    Print top-level usage summary
│
├── Server & Cluster Daemons
│   ├── serve                             Run a TrajectDB storage node (HTTP/OTLP, ClickHouse TCP, PGwire, gRPC, Multi-Raft)
│   ├── coordinator                       Run a stateless distributed scatter-gather & DDL broadcast coordinator
│   ├── raft                              Run a Raft control-plane consensus & /topology catalog node
│   ├── compactor                         Run a stateless object-store background compactor daemon (or --once)
│   └── gc                                Run deferred object-store garbage collection & manifest pruning
│
├── Schema Migrations & Backup / Restore
│   ├── migrate
│   │   ├── plan                          Preview pending SQL migrations and verify checksums (dry run)
│   │   ├── up                            Apply pending SQL migrations in deterministic order
│   │   ├── status                        List applied and pending migrations with timestamps and BLAKE3 checksums
│   │   └── validate                      Verify all applied migrations match files on disk (fails non-zero on drift)
│   ├── backup                            Create a unified atomic BLAKE3-verified snapshot (local or remote)
│   ├── verify-backup                     Recursively verify every file's BLAKE3 checksum in a backup directory
│   └── restore                           Atomically verify and restore a backup snapshot into a target data directory
│
├── Querying, Ingestion & Diagnostics
│   ├── query                             Execute a single SQL/ATQL statement (local --data-dir or remote --url)
│   ├── shell | repl                      Interactive SQL/ATQL REPL (local --data-dir or remote --url)
│   ├── ingest                            Bulk-ingest JSONL spans or OTLP JSON files into a local data directory
│   ├── doctor                            Run comprehensive health, storage, migration, auth & integrity diagnostics
│   ├── check-table                       Run CRC32C/BLAKE3 part integrity verification on a table
│   ├── compact                           Flush and compact columnar .tseg / .ctseg segments & eval SSTs
│   ├── scrub | verify                    Deep CRC32C + BLAKE3 bit-rot integrity scrub of a local data directory
│   ├── stats                             Print engine, Merkle-DAG deduplication, and index statistics
│   ├── healthcheck                       Native HTTP/HTTPS/mTLS liveness/readiness probe (no curl/bash needed)
│   └── flush                             Trigger remote HTTP/HTTPS/mTLS admin memtable & WAL flush
│
└── Local Evaluation & Benchmarking
    ├── quickstart                        1-command local demo server + Web Console (/ui) + PGwire + seeded AI traces
    ├── demo                              Seed a realistic multi-agent, RL, memory & robotics dataset and run queries
    └── bench                             Run ingest, Merkle-DAG dedup, 2,000-attr shredded, search & recovery benchmarks
```

---

## Global Conventions, Argument Parsing & Exit Codes

### Argument Syntax & Precedence

1. **Flag forms:** Both `--flag value` and `--flag=value` are accepted. Boolean flags accept `--flag` or `--flag=true|1|yes`.
2. **Unknown flag rejection:** Passing an unrecognized `--flag` or `-x` flag terminates immediately with exit code `1` to prevent silent misconfiguration in production manifests.
3. **Precedence order:** Explicit CLI flag > `TRAJECTDB_*` environment variable > cloud/Kubernetes fallback (`POD_NAME`, `HOSTNAME`, `AWS_*`, `VAULT_*`) > compiled default.
4. **Fail-closed network security:** Both `serve` and `coordinator` refuse to bind any non-loopback interface (anything other than `127.0.0.1`, `localhost`, or `::1`) unless **both** TLS (`--tls-cert` + `--tls-key`) **and** authentication (`--api-keys-file` / `TRAJECTDB_API_KEYS` or OIDC) are configured. Pass `--allow-insecure-bind` strictly for isolated local development.
5. **Graceful POSIX shutdown:** All daemons trap `SIGINT` (2) and `SIGTERM` (15), flip `/readyz` and gRPC `Health/Check` to unhealthy/draining, wait `--drain-secs`, close protocol listeners, join worker threads, and flush the memtable, WAL, Merkle-DAG, Eval LSM, and S3 manifests before exiting `0`.

### Standard Exit Codes

| Exit Code | Meaning | Typical Causes |
| :--- | :--- | :--- |
| `0` | Success | Command completed cleanly, healthcheck returned HTTP `2xx`, validation passed, or daemon received `SIGTERM`/`SIGINT` and drained cleanly. |
| `1` | Error / Failure | Unknown or malformed CLI flag, missing required option, fail-closed TLS/auth violation, SQL syntax or execution error, migration checksum drift (`migrate validate`), backup checksum mismatch (`verify-backup`), corrupted table part (`check-table` / `scrub`), or non-`2xx` HTTP response (`healthcheck` / `flush`). |

---

## Server & Cluster Daemons

### `trajectdb serve`

Starts a full TrajectDB storage node exposing the HTTP/REST/OTLP/ClickHouse-HTTP/MCP/Web-UI server (`--bind`) alongside optional PostgreSQL Wire Protocol (`--pg-bind`), Native HTTP/2 gRPC OTLP + Arrow Flight SQL (`--grpc-bind`), ClickHouse Native TCP (`--clickhouse-tcp-port`), dedicated plaintext Kubernetes probe port (`--health-bind`), and per-shard Multi-Raft replication (`--multi-raft-*`).

#### Core, Network & Resource Flags

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data`, `--data-dir` | Path | `./trajectdb_data` | `TRAJECTDB_DATA_DIR` | Local data directory for WAL, `.tseg`/`.ctseg`, Merkle DAG, indexes, and catalog state. |
| `--node-id` | String | `POD_NAME` / `HOSTNAME` / `node-0` | `TRAJECTDB_NODE_ID` | Logical node identifier reported in logs, metrics, and cluster metadata. |
| `--bind` | `HOST:PORT` | `127.0.0.1:4318` | `TRAJECTDB_BIND` | Primary HTTP/HTTPS listener for REST API, OTLP/HTTP, ClickHouse HTTP `/`, `/mcp`, and `/ui`. |
| `--health-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_HEALTH_BIND` | Dedicated plaintext HTTP probe listener serving `/health`, `/healthz`, `/readyz`, `/ping`, `/metrics` isolated from the mTLS worker pool. |
| `--pg-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_PG_BIND` | PostgreSQL Wire Protocol v3.0 bind address (e.g. `0.0.0.0:5432`). |
| `--pg-max-conns` | Integer | `256` | `TRAJECTDB_PG_MAX_CONNS` | Maximum concurrent PostgreSQL wire connections. |
| `--grpc-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_GRPC_BIND` | Native HTTP/2 gRPC listener for OTLP `:4317`, Arrow Flight SQL, and `grpc.health.v1.Health/Check`. |
| `--clickhouse-tcp-port` | `u16` | `0` (disabled) | `TRAJECTDB_CLICKHOUSE_TCP_PORT` | ClickHouse Native TCP port (e.g. `9000` or `9440` with TLS). Binds on the host extracted from `--bind`. |
| `--workers` | Integer | `16` | `TRAJECTDB_WORKERS` | Worker thread pool size for HTTP and gRPC listeners (clamped `2..=256`). |
| `--block-cache-mb` | Integer | Engine default | `TRAJECTDB_BLOCK_CACHE_MB` | In-memory columnar block cache budget in MiB. |
| `--block-cache-bytes` | Integer | Engine default | `TRAJECTDB_BLOCK_CACHE_BYTES` | Exact block cache size in bytes (overrides `--block-cache-mb` if both are set). |
| `--max-query-ms` | Integer | Unlimited | `TRAJECTDB_MAX_QUERY_MS` | Per-query execution timeout in milliseconds (returns HTTP `504` / ClickHouse `Code: 159`). |
| `--max-query-memory-mb` | Integer | Engine default | `TRAJECTDB_MAX_QUERY_MEMORY_MB` | Per-query memory limit in MiB (returns ClickHouse `Code: 241` when exceeded). |
| `--rate-limit-rps` | Integer | Disabled | `TRAJECTDB_RATE_LIMIT_RPS` | Per-API-key (or per-IP for unauthenticated calls) token-bucket rate limit in requests/sec (`burst = max(2*rps, 4)`). |
| `--wal-fsync-every` | Integer | `1` | `TRAJECTDB_WAL_FSYNC_EVERY` | WAL durability cadence: `1` = fsync every write (`Always`), `0` = OS-buffered (`Buffered`), `N` = fsync every `N` batches (`EveryN`). |
| `--compression-profile` | String | `balanced` | `TRAJECTDB_COMPRESSION_PROFILE` | Segment compression profile (`fast` / `balanced` / `max`). |
| `--scrub-interval-secs` | Integer | `3600` | `TRAJECTDB_SCRUB_INTERVAL_SECS` | Background CRC32C + BLAKE3 bit-rot scrubber interval in seconds (`0` disables background scrubbing). |
| `--drain-secs` | Integer | `2` | `TRAJECTDB_DRAIN_SECS` | Graceful shutdown drain delay after `/readyz` flips to `503`. |
| `--pii-redact` | Bool | `false` | `TRAJECTDB_PII_REDACT` | Enable inline PII redaction on ingested telemetry payloads. |
| `--auto-tenant-compaction` | Bool | `false` | `TRAJECTDB_AUTO_TENANT_COMPACTION` | Enable background off-lock online tenant-partitioned `.tseg` repacking + `0xB4 SCOL` eval-score upgrades (`AutoTenantCompactor`). |
| `--allow-insecure-bind` | Bool | `false` | `TRAJECTDB_ALLOW_INSECURE_BIND` | Bypass fail-closed TLS+auth check on non-loopback binds (**isolated dev only**). |

#### TLS, Authentication, OIDC, KMS & Audit Flags

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--tls-cert` | Path (PEM) | Disabled | `TRAJECTDB_TLS_CERT` | Server TLS 1.3 certificate chain (shared across HTTP, ClickHouse TCP, PGwire, gRPC, and Multi-Raft). |
| `--tls-key` | Path (PEM) | Disabled | `TRAJECTDB_TLS_KEY` | Server TLS 1.3 private key (must be paired with `--tls-cert`). |
| `--tls-client-ca` | Path (PEM) | Disabled | `TRAJECTDB_TLS_CLIENT_CA` | Client CA bundle to enforce mutual TLS (mTLS). |
| `--api-keys-file` | Path | Disabled | `TRAJECTDB_API_KEYS_FILE` | File containing `role:key` or bare `key` lines (also accepts `TRAJECTDB_API_KEYS` comma/newline list). See [Enterprise Security](../operations/enterprise-security.md). |
| `--audit-log-path` | Path | Disabled | `TRAJECTDB_AUDIT_LOG_PATH` | Path to hash-chained tamper-evident SIEM audit ledger. |
| `--kms-key-file` | Path | Disabled | `TRAJECTDB_KMS_KEY_FILE` | Local static key-ring file for envelope encryption at rest. |
| `--kms-key-env` | Env var name | `TRAJECTDB_KMS_KEYS` | `TRAJECTDB_KMS_KEYS` | Name of env var containing a key-ring spec. |
| `--kms-provider` | Enum | Disabled | `TRAJECTDB_KMS_PROVIDER` | External KMS backend: `local`, `vault` (`vault_transit`), `aws` (`aws_kms`), or `gcp` (`gcp_kms`). |
| `--kms-key-id` | String | `trajectdb-master` | `TRAJECTDB_KMS_KEY_ID` | Master key identifier / ARN / Vault transit key name. |
| `--kms-endpoint` | URL | Provider default | `TRAJECTDB_KMS_ENDPOINT` | Custom KMS API endpoint (Vault also reads `TRAJECTDB_KMS_VAULT_ADDR` / `VAULT_ADDR`). |
| `--kms-local-secret` | String | — | `TRAJECTDB_KMS_LOCAL_SECRET` | Master secret for `--kms-provider local`. |
| `--kms-ca-cert` | Path (PEM) | System roots | `TRAJECTDB_KMS_CA_CERT` | Custom CA cert for outbound KMS HTTPS calls. |
| `--kms-client-cert` | Path (PEM) | — | `TRAJECTDB_KMS_CLIENT_CERT` | Client certificate for mTLS to KMS (e.g., Vault). |
| `--kms-client-key` | Path (PEM) | — | `TRAJECTDB_KMS_CLIENT_KEY` | Client private key for mTLS to KMS. |
| `--kms-cache-ttl-secs` | Integer | Engine default | `TRAJECTDB_KMS_CACHE_TTL_SECS` | DEK cache TTL in seconds (`>= 1`). |
| `--oidc-issuer` | URL | Disabled | `TRAJECTDB_OIDC_ISSUER` | OIDC JWT issuer (`iss`) URL for Bearer SSO authentication. |
| `--oidc-audience` | String | Disabled | `TRAJECTDB_OIDC_AUDIENCE` | Expected JWT audience (`aud`). |
| `--oidc-jwks-file` | Path | — | `TRAJECTDB_OIDC_JWKS_FILE` | Local JWKS JSON file for JWT signature verification. |
| `--oidc-jwks-json` | JSON | — | `TRAJECTDB_OIDC_JWKS_JSON` | Inline JWKS JSON payload. |
| `--oidc-hs256-secret` | String | — | `TRAJECTDB_OIDC_HS256_SECRET` | Shared HMAC secret for HS256 JWT verification. |
| `--oidc-allowed-algs` | CSV | Provider default | `TRAJECTDB_OIDC_ALLOWED_ALGS` | Comma-separated allowed JWS algorithms (e.g., `RS256,ES256`). |
| `--oidc-role-claim` | String | Default claim | `TRAJECTDB_OIDC_ROLE_CLAIM` | JWT claim name carrying the TrajectDB RBAC role. |
| `--oidc-tenant-claim` | String | Default claim | `TRAJECTDB_OIDC_TENANT_CLAIM` | JWT claim name carrying the tenant RLS scope value. |
| `--oidc-tenant-column` | String | Default column | `TRAJECTDB_OIDC_TENANT_COLUMN` | Column enforced by automatic tenant RLS predicates. |
| `--oidc-clock-skew-secs` | Integer | Default skew | `TRAJECTDB_OIDC_CLOCK_SKEW_SECS` | Allowed JWT `exp`/`nbf` clock skew in seconds. |

> **Provider-specific KMS environment variables:** Vault uses `TRAJECTDB_KMS_VAULT_TOKEN` (or `VAULT_TOKEN`), `TRAJECTDB_KMS_VAULT_MOUNT` (default `transit`), and `TRAJECTDB_KMS_VAULT_NAMESPACE` (or `VAULT_NAMESPACE`). AWS KMS uses `TRAJECTDB_KMS_AWS_REGION` (`AWS_REGION`, default `us-east-1`), `TRAJECTDB_KMS_AWS_ACCESS_KEY` (`AWS_ACCESS_KEY_ID`), `TRAJECTDB_KMS_AWS_SECRET_KEY` (`AWS_SECRET_ACCESS_KEY`), and `TRAJECTDB_KMS_AWS_SESSION_TOKEN` (`AWS_SESSION_TOKEN`). GCP KMS uses `TRAJECTDB_KMS_GCP_TOKEN`.

#### Object Store & Stateless S3 Flags

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--object-store` | URI | Disabled | `TRAJECTDB_OBJECT_STORE` | Object store URI: `s3://<bucket>[/<prefix>]` or `file:///abs/path`. |
| `--object-store-dir` | Path | Disabled | `TRAJECTDB_OBJECT_STORE_DIR` | Local filesystem directory used as an S3-compatible object store. |
| `--object-store-prefix` | String | `trajectdb` | `TRAJECTDB_OBJECT_STORE_PREFIX` | Key prefix within the bucket/store. |
| `--object-store-primary` | Bool | `false` | `TRAJECTDB_OBJECT_STORE_PRIMARY` | Object-store-first manifest boot and CAS flush (disk + S3 tiered mode). |
| `--stateless-s3` | Bool | `false` | `TRAJECTDB_STATELESS_S3` | Enable zero-local-WAL stateless S3-direct micro-segment mode. |
| `--stateless-s3-durability` | Enum | `sync` | `TRAJECTDB_STATELESS_DURABILITY` | Stateless S3 write acknowledgement mode: `sync` (wait for S3 PUT + CAS) or `async` (micro-batch buffer). |
| `--stateless-s3-snapshot-every` | Integer | `64` | `TRAJECTDB_STATELESS_SNAPSHOT_EVERY` | Full manifest snapshot cadence in commits (`>= 1`). |
| `--s3-endpoint` | URL | `https://s3.<region>.amazonaws.com` | `TRAJECTDB_S3_ENDPOINT` | Custom S3-compatible endpoint (MinIO, Cloudflare R2, GCS S3 interop, SeaweedFS). |
| `--s3-bucket` | String | From URI | `TRAJECTDB_S3_BUCKET` | S3 bucket name (overrides URI bucket). |
| `--s3-region` | String | `AWS_REGION` / `us-east-1` | `TRAJECTDB_S3_REGION` | S3 SigV4 signing region. |
| `--s3-access-key-env` | Env var name | `AWS_ACCESS_KEY_ID` | — | Env var name holding the S3 access key ID. |
| `--s3-secret-key-env` | Env var name | `AWS_SECRET_ACCESS_KEY` | — | Env var name holding the S3 secret access key. |
| `--s3-session-token-env` | Env var name | `AWS_SESSION_TOKEN` | — | Env var name holding an optional STS session token. |
| `--s3-creds-file` | Path | Disabled | `TRAJECTDB_S3_CREDS_FILE` | Rotating JSON/INI credentials file (automatic refresh without restarts). |
| `--s3-ca-cert` | Path (PEM) | System roots | `TRAJECTDB_S3_CA_CERT` | Custom CA certificate for private S3 / MinIO TLS endpoints. |
| `--nvme-cache-dir` | Path | Disabled | `TRAJECTDB_NVME_CACHE_DIR` | Persistent local NVMe disk cache directory (`TNC1` CRC32C + optional KMS AEAD, S3-FIFO eviction) surviving stateless pod restarts. |
| `--nvme-cache-mb` | Integer | `4096` | `TRAJECTDB_NVME_CACHE_MB` | Maximum on-disk capacity in MiB for `--nvme-cache-dir`. |

Additional stateless S3, tail-hedging, out-of-core spill, and Linux `io_uring` tuning environment variables: `TRAJECTDB_STATELESS_PREFIX`, `TRAJECTDB_STATELESS_CACHE_DIR`, `TRAJECTDB_STATELESS_MAX_CACHE_BYTES`, `TRAJECTDB_STATELESS_MAX_BATCH_SPANS`, `TRAJECTDB_STATELESS_MAX_BATCH_BYTES`, `TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`, `TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS`, `TRAJECTDB_STATELESS_MAX_RETRY_BYTES`, `TRAJECTDB_SPILL_MEMORY_MB` (memory threshold in MiB before `GROUP BY` and `ExternalGraceHashJoin` automatically spill KMS-encrypted partitions to disk), `TRAJECTDB_DISABLE_HEDGE` (`1` disables adaptive P95 hedged `get()`/`get_range()`), `TRAJECTDB_HEDGE_MIN_DELAY_MS` (default `180`), `TRAJECTDB_HEDGE_MAX_RATIO` (default `0.15`), `TRAJECTDB_DISABLE_IO_URING` (`1` forces `pread` fallback on Linux), and AWS IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `TRAJECTDB_STS_HOST`).

#### Multi-Raft Per-Shard Replication Flags

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--multi-raft-shard-id` | `u32` | Auto from `POD_NAME` / `0` | `TRAJECTDB_MULTI_RAFT_SHARD_ID` | Shard ID hosted by this replica group. |
| `--multi-raft-node-id` | `u64` (`>=1`) | `POD_NAME` ordinal + 1 | `TRAJECTDB_MULTI_RAFT_NODE_ID` | Unique Raft node ID within the shard replica group. |
| `--multi-raft-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_MULTI_RAFT_BIND` | Multiplexed TCP/mTLS Raft replication bind address. |
| `--multi-raft-peers` | Spec | — | `TRAJECTDB_MULTI_RAFT_PEERS` | Peer map `'1=h1:7200,2=h2:7200,3=h3:7200'`. |
| `--multi-raft-shards` | Spec | — | `TRAJECTDB_MULTI_RAFT_SHARDS` | Full cluster Multi-Raft topology spec (auto-extracts peers for this shard). |
| `--multi-raft-replicas-per-shard` | `u64` | — | `TRAJECTDB_MULTI_RAFT_REPLICAS_PER_SHARD` | Used with Kubernetes `POD_NAME` ordinal to auto-derive `--multi-raft-shard-id = ordinal / r`. |
| `--multi-raft-ca` | Path (PEM) | `--tls-client-ca` | `TRAJECTDB_MULTI_RAFT_CA` | Outbound CA certificate for verifying peer Raft nodes. |
| `--multi-raft-client-cert` | Path (PEM) | `--tls-cert` | `TRAJECTDB_MULTI_RAFT_CLIENT_CERT` | Outbound client certificate for peer Raft mTLS. |
| `--multi-raft-client-key` | Path (PEM) | `--tls-key` | `TRAJECTDB_MULTI_RAFT_CLIENT_KEY` | Outbound client private key for peer Raft mTLS. |
| `--multi-raft-sni` | String | `localhost` | `TRAJECTDB_MULTI_RAFT_SNI` | TLS SNI override when connecting to IP-addressed peers. |
| `--multi-raft-heartbeat-ms` | `u64` | Engine default | `TRAJECTDB_MULTI_RAFT_HEARTBEAT_MS` | Raft leader heartbeat interval in milliseconds. |
| `--multi-raft-election-timeout-ms` | `u64` | Engine default | `TRAJECTDB_MULTI_RAFT_ELECTION_TIMEOUT_MS` | Raft election timeout base in milliseconds. |

---

### `trajectdb coordinator`

Starts a stateless distributed query and ingest coordinator that routes writes via consistent hashing (or Multi-Raft shard leader discovery), executes distributed scatter-gather queries and Arrow IPC shuffles, broadcasts DDL/maintenance commands (`CREATE/ALTER/DROP TABLE`, `CREATE/DROP DATABASE`, `OPTIMIZE TABLE`, `VACUUM`, `SYSTEM ...`) to all shards (it refuses `OPTIMIZE TABLE <span table> FINAL`, which is issued per node), and optionally exposes ClickHouse Native TCP (`--clickhouse-tcp-port`).

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--bind` | `HOST:PORT` | `0.0.0.0:4318` | `TRAJECTDB_BIND` | Public Coordinator HTTP/HTTPS listener. |
| `--clickhouse-tcp-port` | `u16` | `0` (disabled) | `TRAJECTDB_CLICKHOUSE_TCP_PORT` | ClickHouse Native TCP listener backed by distributed scatter-gather & DDL broadcast. |
| `--health-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_HEALTH_BIND` | Plaintext probe listener (`/healthz`, `/readyz`, `/metrics`). |
| `--shards` | Spec | — | `TRAJECTDB_SHARDS` | Static shard ring: `0=https://s0:4318,1=https://s1:4318` (multiple replicas separated by `+`). |
| `--multi-raft-shards` | Spec | — | `TRAJECTDB_MULTI_RAFT_SHARDS` | Leader-aware Multi-Raft topology: `0=1@https://s0a:4318\|s0a:7200+2@https://s0b:4318\|s0b:7200,1=...`. |
| `--multi-raft-sni` | String | `localhost` | `TRAJECTDB_MULTI_RAFT_SNI` | TLS SNI override for IP-addressed Multi-Raft shard endpoints. |
| `--workers` | Integer | `32` | `TRAJECTDB_WORKERS` | Worker pool size. |
| `--tls-cert`, `--tls-key`, `--tls-client-ca` | Path (PEM) | Disabled | `TRAJECTDB_TLS_*` | Public Coordinator TLS 1.3 / mTLS server credentials. |
| `--shard-ca`, `--shard-client-cert`, `--shard-client-key` | Path (PEM) | Disabled | `TRAJECTDB_SHARD_*` | Outbound mTLS credentials for Coordinator -> shard mesh calls. |
| `--api-keys-file` | Path | Disabled | `TRAJECTDB_API_KEYS_FILE` | RBAC & tenant-policy API keys file (also honors `TRAJECTDB_API_KEYS`). |
| `--raft-endpoints` | CSV URLs | — | `TRAJECTDB_RAFT_ENDPOINTS` | Control-plane Raft `/topology` HTTPS endpoints for stateless HPA coordinators. |
| `--raft-id`, `--raft-bind`, `--raft-peers`, `--raft-dir` | Various | Disabled | `TRAJECTDB_RAFT_*` | Optional embedded Raft control-plane voter configuration. |
| `--raft-ca`, `--raft-client-cert`, `--raft-client-key` | Path (PEM) | `--shard-*` | `TRAJECTDB_RAFT_*` | Outbound mTLS credentials for polling `/topology` or Raft peer RPCs. |
| `--raft-tls-cert`, `--raft-tls-key`, `--raft-tls-client-ca` | Path (PEM) | — | `TRAJECTDB_RAFT_TLS_*` | Dedicated mutual TLS server credentials for embedded Raft (required on non-loopback). |
| `--raft-sni`, `--raft-peer-identities` | String | — | `TRAJECTDB_RAFT_SNI` / `TRAJECTDB_RAFT_PEER_IDENTITIES` | SNI override and `id=SAN,...` certificate identity pinning for Raft peers. |
| `--max-fanin-mb` | Integer | Engine default | — | Maximum cross-shard scatter-gather fan-in payload memory in MiB. |
| `--shard-connect-timeout-ms` | `u64` | Engine default | — | Per-shard TCP/TLS connection timeout in milliseconds. |
| `--drain-secs` | Integer | `2` | `TRAJECTDB_DRAIN_SECS` | Graceful shutdown drain period. |
| `--allow-insecure-bind` | Bool | `false` | `TRAJECTDB_ALLOW_INSECURE_BIND` | Allow non-loopback plaintext bind or `http://` shard URLs (**isolated dev only**). |

---

### `trajectdb raft`

Runs a dedicated Raft control-plane consensus peer managing the cluster shard catalog and serving quorum-checked `/topology` snapshots to stateless coordinators.

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--id` | `u64` | `POD_NAME` ordinal + 1 | `TRAJECTDB_RAFT_ID` | Unique Raft peer ID (`>= 1`). |
| `--bind` | `HOST:PORT` | `0.0.0.0:7000` | `TRAJECTDB_RAFT_BIND` | Raft RPC listener address (requires mTLS on non-loopback unless `--allow-insecure-bind`). |
| `--peers` | Spec | `""` | `TRAJECTDB_RAFT_PEERS` | Peer list `1=raft-0:7000,2=raft-1:7000,3=raft-2:7000`. |
| `--data` | Path | `./trajectdb_raft` | `TRAJECTDB_DATA_DIR` | Persistent Raft log and snapshot directory. |
| `--health-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_HEALTH_BIND` | Plaintext `/healthz`, `/readyz` (quorum-lease checked), and `/metrics` listener. |
| `--topology-bind` | `HOST:PORT` | Disabled | `TRAJECTDB_TOPOLOGY_BIND` | Dedicated concurrent mTLS/HTTPS `/topology` server (never served over plaintext when TLS is active). |
| `--tls-cert`, `--tls-key`, `--tls-client-ca` | Path (PEM) | Disabled | `TRAJECTDB_TLS_*` | Server mTLS credentials for Raft RPC and `/topology`. |
| `--peer-ca`, `--peer-client-cert`, `--peer-client-key` | Path (PEM) | Disabled | `TRAJECTDB_PEER_*` | Outbound mTLS client credentials to peer Raft nodes. |
| `--tls-sni` | String | — | `TRAJECTDB_RAFT_SNI` | SNI hostname override for peer TLS verification. |
| `--verify-peer-identity` | Bool | `false` | `TRAJECTDB_RAFT_VERIFY_PEER_IDENTITY` | Enforce strict X.509 SAN peer identity verification. |
| `--peer-identities` | Spec | — | `TRAJECTDB_RAFT_PEER_IDENTITIES` | Explicit `id=SAN,...` mapping for peer certificates. |
| `--allow-insecure-bind` | Bool | `false` | `TRAJECTDB_ALLOW_INSECURE_BIND` | Allow plaintext non-loopback Raft bind (**dev only**). |

---

### `trajectdb compactor` & `trajectdb gc`

- **`trajectdb compactor`** runs a stateless background compaction worker against an S3 or local filesystem object store, merging small micro-segments via CAS manifest commits and pruning retired segments after the grace window. Supports multi-shard fan-out via `--object-store-prefixes` (`TRAJECTDB_OBJECT_STORE_PREFIXES=shard-0,shard-1,...`).
- **`trajectdb gc`** executes a one-shot deferred garbage collection and old-manifest pruning pass across one or more object-store prefixes (ideal for Kubernetes `CronJob`s).

| Flag | Applies To | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--object-store` / `--s3-*` | Both | Required | `TRAJECTDB_OBJECT_STORE` / `TRAJECTDB_S3_*` | Target S3 bucket (`s3://bucket/prefix`) or `file:///path`. |
| `--object-store-prefix` | Both | `trajectdb` | `TRAJECTDB_OBJECT_STORE_PREFIX` | Single object-store prefix. |
| `--object-store-prefixes` | Both | Single prefix | `TRAJECTDB_OBJECT_STORE_PREFIXES` | Comma-separated list of per-shard prefixes to compact/GC in one worker. |
| `--worker-id` | `compactor` | `POD_NAME` / `compactor-0` | `TRAJECTDB_WORKER_ID` | Unique compactor identity. |
| `--scratch-dir` | `compactor` | `$TMPDIR/trajectdb_compactor_<id>` | `TRAJECTDB_SCRATCH_DIR` | Temporary local staging directory for merge sorting. |
| `--kms-key-file` / `--kms-key-env` | `compactor` | Disabled | `TRAJECTDB_KMS_KEY_FILE` / `TRAJECTDB_KMS_KEYS` | Keyring for decrypting/re-encrypting encrypted segments. |
| `--interval-secs` | `compactor` | `30` | `TRAJECTDB_COMPACT_INTERVAL_SECS` | Polling interval between compaction cycles. |
| `--gc-grace-secs` | Both | `3600` | `TRAJECTDB_GC_GRACE_SECS` | Grace window (seconds) before deleting retired segments so in-flight readers finish safely. |
| `--keep-manifests` | Both | `32` | `TRAJECTDB_KEEP_MANIFESTS` | Minimum number of recent manifest epochs retained for rollback/time-travel. |
| `--max-segments` | `compactor` | `16` | — | Maximum segments merged per compaction cycle. |
| `--max-rows` | `compactor` | `250000` | — | Maximum rows merged per output compacted segment. |
| `--health-bind` | `compactor` | Disabled | `TRAJECTDB_HEALTH_BIND` | Plaintext `/healthz`, `/readyz`, `/metrics` probe port. |
| `--once` | `compactor` | `false` | — | Execute one compaction + GC + manifest-prune pass and exit `0`. |

---

## Schema Migrations & Backup / Restore Commands

### `trajectdb migrate {plan | up | status | validate}`

Manages deterministic, BLAKE3-checksummed SQL schema migrations from a directory of `.sql` files (fully compatible with existing ClickHouse migration directories). Works in **offline mode** (`--data-dir`) or **online mode** (`--url` against a running node or coordinator). See [Schema Migrations](../operations/schema-migrations.md) for full lifecycle rules.

```bash
trajectdb migrate <plan|up|status|validate> \
  --dir <migrations_dir> \
  [--url <http-url> | --data-dir <dir>] \
  [--api-key <key>]
```

| Subcommand | Behavior | Exit Code on Issue |
| :--- | :--- | :--- |
| `migrate plan` | Discovers `.sql` files in `--dir`, compares against applied `schema_migrations.json` / `system.migrations`, verifies checksums of applied migrations, and prints pending files without executing DDL. | `1` on checksum drift or unreadable directory. |
| `migrate up` | Verifies existing applied checksums, splits each pending `.sql` file into statements, executes them in deterministic lexical order, records each migration's BLAKE3 checksum + timestamp, and syncs to Stateless S3 if enabled. Idempotent when re-run. | `1` on checksum drift or any failed DDL statement. |
| `migrate status` | Displays a formatted table of every migration (version/stem, status `APPLIED` / `PENDING` / `DRIFT`, BLAKE3 checksum prefix, applied timestamp). | `1` on connection/storage error. |
| `migrate validate` | Verifies that every previously applied migration still exists in `--dir` with an identical BLAKE3 checksum. Ideal as a CI/CD deployment gate. | `1` immediately if any applied migration file was modified or removed. |

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--dir` | Path | Required | — | Directory containing ordered `.sql` migration files (e.g., `001_init.sql`, `002_spans.sql`). |
| `--url` | URL | — | `TRAJECTDB_URL` | Online target TrajectDB HTTP/HTTPS base URL (mutually exclusive with `--data-dir`). |
| `--data-dir`, `--data` | Path | `./trajectdb_data` | `TRAJECTDB_DATA_DIR` | Offline local data directory (used when `--url` is omitted). |
| `--api-key` | String | — | `TRAJECTDB_API_KEY` | Admin API key for online `--url` execution. |

---

### `trajectdb backup`, `verify-backup`, and `restore`

Unified atomic BLAKE3 backup and restore covering `spans` (`.tseg`, `.tidx`, `.tdv`, WAL), Merkle-DAG `chunks/`, HNSW `.thnsw`, `eval_lsm`, RBAC/KMS `envelopes.json`, `custom_tables/*/*.ctseg`, `mv_catalog.json`, `mv_states/`, `dictionaries/`, `builtin_schema_extensions.json`, `schema_migrations.json`, and `databases.json`. See [Backup, Restore & PITR](../operations/backup-restore-pitr.md).

```bash
# Create an atomic BLAKE3-checksummed backup (offline or live server)
trajectdb backup --data-dir /var/lib/trajectdb --out /backups/snap-2026-06-01
trajectdb backup --url https://db.internal:4318 --out /backups/snap-2026-06-01 --api-key "$TRAJECTDB_API_KEY"

# Recursively verify every file's BLAKE3 hash against the backup manifest
trajectdb verify-backup --backup /backups/snap-2026-06-01

# Verify then atomically restore into a clean (or existing) target data directory
trajectdb restore --backup /backups/snap-2026-06-01 --data-dir /var/lib/trajectdb-restored
```

| Subcommand | Required Flags | Optional Flags | Notes |
| :--- | :--- | :--- | :--- |
| `backup` | `--out <dst>` and (`--data-dir <src>` or `--url <http-url>`) | `--api-key <key>` | Flushes memtables, custom tables, and MV states before snapshotting and writing the BLAKE3 manifest. |
| `verify-backup` | `--backup <dir>` | — | Re-hashes every file in `<dir>` and fails with exit code `1` on any missing, extra, or bit-flipped file. |
| `restore` | `--backup <src> --data-dir <dst>` | — | Performs full pre-mutation BLAKE3 verification before modifying `<dst>`, writes atomically, and removes stale files/directories from `<dst>`. |

---

## Querying, Ingestion & Diagnostics Commands

### `trajectdb query`

Executes a single SQL or ATQL statement against a local `--data` / `--data-dir` directory or a live server (`--url`) and prints formatted results.

```bash
# Offline query against a local data directory
trajectdb query --data ./trajectdb_data "SELECT model, COUNT(*), SUM(cost_usd) FROM spans GROUP BY model"

# Online query against a live server with output formatting or SQL file input
trajectdb query --url http://127.0.0.1:4318 --api-key "$TRAJECTDB_API_KEY" --format json \
  "SELECT table, count() AS parts, sum(rows) AS rows FROM system.parts GROUP BY table"

trajectdb query --url http://127.0.0.1:4318 --format csv -f reports/daily_cost.sql
```

| Flag | Type | Default | Environment Variable | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data`, `--data-dir` | Path | `./trajectdb_data` | `TRAJECTDB_DATA_DIR` | Local data directory (offline mode). |
| `--url` | URL | — | `TRAJECTDB_URL` | Live TrajectDB HTTP/HTTPS URL (online mode). |
| `--api-key` | String | — | `TRAJECTDB_API_KEY` | API key sent as `Authorization: Bearer` in `--url` mode. |
| `--format` | Enum | `table` | — | Output format for `--url` mode: `table`, `json`, `tsv`, `csv`. |
| `-f`, `--file` | Path | — | — | Read SQL query from a file instead of a positional argument. |

---

### `trajectdb shell` (alias: `repl`)

Opens an interactive SQL/ATQL terminal against a local directory (`--data`) or a live server (`--url`).

```bash
# Local embedded REPL
trajectdb shell --data ./trajectdb_data

# Remote server REPL
trajectdb shell --url http://127.0.0.1:4318 --api-key "$TRAJECTDB_API_KEY"
```

**Built-in REPL meta-commands:**
- `:help` — print example SQL/ATQL queries
- `:stats` — execute `STATS` and render engine & Merkle-DAG metrics
- `\dt` — list all tables (`SHOW TABLES`)
- `\d <table>` — inspect columns and types (`DESCRIBE <table>`)
- `\q`, `:q`, `:quit`, `exit`, `quit` — exit the shell cleanly (also supports `;`-terminated multi-line SQL statements in `--url` mode)

---

### `trajectdb doctor`

Runs a comprehensive diagnostic health check against a live server (`GET /api/v1/admin/doctor`) or a local data directory (`--data-dir`), reporting binary version, storage stats, table & part counts, `CHECK TABLE` pass/fail across `spans` and every custom table, applied migration count, auth/KMS configuration status, and disk usage. Exits `1` if any integrity check fails.

```bash
trajectdb doctor --url https://db.internal:4318 --api-key "$TRAJECTDB_API_KEY"
trajectdb doctor --data-dir /var/lib/trajectdb
```

---

### `trajectdb compact`, `check-table`, `scrub`, `stats`, and `ingest`

| Command | Usage | Description |
| :--- | :--- | :--- |
| `compact` | `trajectdb compact [--data DIR] [--table NAME] [--tenant-partition] [--target-rows N] [--workers W]` or `trajectdb compact --url URL [--table NAME] [--api-key KEY]` | Flushes memtables and compacts local `.tseg`/`.ctseg` segments and eval `.tsst` files (`OPTIMIZE TABLE`). Pass `--tenant-partition` (with optional `--target-rows` / `--workers`) for tenant-pure segment packing with 8,192-row `GranuleMark` pruning, or `--table scores` to upgrade L1 score SSTs to `0xB4 SCOL` columnar layout. |
| `check-table` | `trajectdb check-table --url URL --table NAME [--api-key KEY]` | Runs `CHECK TABLE <name>` to validate CRC32C/BLAKE3 checksums on every part and exits non-zero if any part fails. |
| `scrub` (alias `verify`) | `trajectdb scrub [--data DIR]` | Opens the local directory and executes a deep CRC32C + BLAKE3 bit-rot integrity scrub (`VERIFY INTEGRITY`). |
| `stats` | `trajectdb stats [--data DIR]` | Prints storage footprint, row counts, Merkle-DAG deduplication ratio, and index stats. |
| `ingest` | `trajectdb ingest [--data DIR] --file PATH` | Bulk-ingests an OTLP JSON export (auto-detected via `resourceSpans`) or newline-delimited JSONL spans file into a local directory and flushes. |

---

### `trajectdb healthcheck` & `trajectdb flush`

Purpose-built static-binary HTTP/HTTPS/mTLS utilities designed for distroless container images where `curl`, `wget`, and `bash` are absent.

| Command | Flags | Defaults | Environment Variables |
| :--- | :--- | :--- | :--- |
| `healthcheck` | `--url`, `--ca-cert`, `--client-cert`, `--client-key`, `--timeout-secs` | `--url http://127.0.0.1:8081/healthz`, `--timeout-secs 3` | `TRAJECTDB_HEALTH_URL` |
| `flush` | `--url`, `--ca-cert`, `--client-cert`, `--client-key`, `--api-key-file`, `--timeout-secs` | `--url http://127.0.0.1:4318/api/v1/admin/flush`, `--timeout-secs 30` | `TRAJECTDB_FLUSH_URL`, `TRAJECTDB_API_KEYS_FILE`, `TRAJECTDB_API_KEY` |

> When `--api-key-file` is passed to `flush`, TrajectDB automatically selects the first `admin`/`superuser`/`root` key (or falls back to the first key in the file) and sends it as `Authorization: Bearer <key>`.

---

### `trajectdb quickstart`, `demo`, and `bench`

- **`trajectdb quickstart [--data DIR] [--bind ADDR] [--pg-bind ADDR] [--no-seed]`**: Loopback-only 1-command local server (defaults: `./trajectdb_quickstart`, `127.0.0.1:4318`, `127.0.0.1:5432`) that seeds realistic multi-turn LLM/MCP traces, 35+ typed shredded attributes, eval scores, and cognitive memories, then serves the Web Console (`/ui`), OTLP, ClickHouse HTTP, MCP, and PGwire. Respects `TRAJECTDB_NO_SEED=1`.
- **`trajectdb demo [--data DIR]`**: Seeds 40 multi-turn coding agent traces across two experiments, RL signals, policy lineage, bi-temporal cognitive memories, robotics frames, and plan graphs, then runs and prints 14 analytical, ATQL, statistical diff, cache analysis, DPO mining, and integrity queries.
- **`trajectdb bench [--traces N] [--turns M]`**: Runs an ephemeral benchmark (defaults: `--traces 200`, `--turns 20`) measuring hot-path WAL+DAG ingest throughput, Merkle-DAG deduplication ratio, Eval LSM upsert speed, vectorized SQL GROUP BY, 2,000-attribute shredded columnar query speed, BM25 + HNSW search, BLAKE3 scrub, and cold reopen recovery.

---

## Production CLI Recipes

### 1. Hardened Single-Node Production Server (All Protocols + TLS 1.3 + RBAC + S3)

```bash
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."

trajectdb serve \
  --data /var/lib/trajectdb \
  --node-id trajectdb-prod-0 \
  --bind 0.0.0.0:4318 \
  --health-bind 0.0.0.0:8081 \
  --clickhouse-tcp-port 9440 \
  --pg-bind 0.0.0.0:5432 \
  --grpc-bind 0.0.0.0:4317 \
  --workers 32 \
  --tls-cert /etc/trajectdb/tls/server.crt \
  --tls-key /etc/trajectdb/tls/server.key \
  --api-keys-file /etc/trajectdb/secrets/api_keys.txt \
  --audit-log-path /var/log/trajectdb/audit.jsonl \
  --object-store s3://my-org-telemetry/prod \
  --s3-region us-east-1 \
  --block-cache-mb 4096 \
  --max-query-ms 30000 \
  --max-query-memory-mb 2048 \
  --rate-limit-rps 5000 \
  --drain-secs 15
```

### 2. Zero-Disk Stateless S3 Node + Separate Compactor

```bash
# Stateless ingest/query pod (auto-scales horizontally)
trajectdb serve \
  --bind 0.0.0.0:4318 \
  --health-bind 0.0.0.0:8081 \
  --clickhouse-tcp-port 9440 \
  --tls-cert /etc/tls/tls.crt --tls-key /etc/tls/tls.key \
  --api-keys-file /etc/secrets/api_keys.txt \
  --stateless-s3 \
  --stateless-s3-durability sync \
  --stateless-s3-snapshot-every 64 \
  --object-store s3://my-org-telemetry/stateless-prod

# Background stateless compactor worker
trajectdb compactor \
  --object-store s3://my-org-telemetry/stateless-prod \
  --interval-secs 30 \
  --gc-grace-secs 3600 \
  --keep-manifests 32 \
  --health-bind 0.0.0.0:8081
```

### 3. CI/CD Schema Migration & Disaster Recovery Pipeline

```bash
# 1. Fail CI if an already-applied migration file was mutated
trajectdb migrate validate --dir ./migrations --url https://db.internal:4318 --api-key "$ADMIN_KEY"

# 2. Preview pending DDL changes
trajectdb migrate plan --dir ./migrations --url https://db.internal:4318 --api-key "$ADMIN_KEY"

# 3. Apply pending migrations idempotently
trajectdb migrate up --dir ./migrations --url https://db.internal:4318 --api-key "$ADMIN_KEY"

# 4. Take an atomic BLAKE3 snapshot, verify it, and run doctor diagnostics
trajectdb backup --url https://db.internal:4318 --out /mnt/backups/pre-release --api-key "$ADMIN_KEY"
trajectdb verify-backup --backup /mnt/backups/pre-release
trajectdb doctor --url https://db.internal:4318 --api-key "$ADMIN_KEY"
```

### 4. Kubernetes Distroless Probes & `preStop` Hook

```yaml
livenessProbe:
  exec:
    command: ["trajectdb", "healthcheck", "--url", "http://127.0.0.1:8081/healthz"]
readinessProbe:
  exec:
    command: ["trajectdb", "healthcheck", "--url", "http://127.0.0.1:8081/readyz"]
lifecycle:
  preStop:
    exec:
      command:
        - trajectdb
        - flush
        - --url
        - https://127.0.0.1:4318/api/v1/admin/flush
        - --ca-cert
        - /etc/tls/ca.crt
        - --api-key-file
        - /etc/secrets/api_keys.txt
```

### 5. Compliance Verification & Geo/Spill CLI Flags

```bash
# Run offline verification of a Post-Quantum signed ComplianceEvidenceBundle (11-engine POST + ML-DSA-65 + Ed25519)
trajectdb verify-compliance --bundle ./compliance_bundle.json --public-key ./attestation_pk.json

# Start a shard with startup fail-closed 11-engine Crypto POST and regional geo-residency identity
trajectdb serve --data ./data --region-id eu-west-1 --run-crypto-post

# Start a distributed coordinator with bounded KMS-encrypted NVMe spill and cost-based broadcast join threshold
trajectdb coordinator --shards http://shard0:4318,http://shard1:4318 \
  --coordinator-memory-limit-mb 256 --broadcast-join-threshold-mb 32
```

### 6. TrajectDB Edge CLI (`trajectdb-edge`, Zero Dependencies, `.tedge.wal` & Merkle Sync)

Build the ultra-compact edge binary (`214.7 KiB` gzip / `581.6 KiB` raw Browser WASM, plus native CLI & Swift 6 / Android JNI / C++20 / ROS 2 SDKs) for mobile, Raspberry Pi, robotics, and local-AI apps with crash-safe `.tedge.wal` micro-WAL durability (`EDGE_VERSION=2`), XChaCha20-Poly1305 encryption, and bidirectional BLAKE3 Prolly-Tree delta sync (`POST /api/v1/edge/sync`):

```bash
# Build minimal zero-dependency CLI + C-ABI / WASM libraries (or use scripts/build_edge_targets.sh)
cargo build --locked --profile edge --no-default-features --features edge --lib --bin trajectdb-edge
cargo build --locked --profile edge --target wasm32-unknown-unknown --no-default-features --features edge --lib

# Edge CLI subcommands (atomic `.tedge` snapshots + append-only `.tedge.wal` micro-WAL)
trajectdb-edge open --wal ./agent.tedge
trajectdb-edge ingest-ndjson --wal ./agent.tedge ./spans.ndjson
trajectdb-edge checkpoint ./agent.tedge
trajectdb-edge query ./agent.tedge "SELECT model, COUNT(*), AVG(latency_ms) FROM spans GROUP BY model"
trajectdb-edge sync-manifest ./agent.tedge
trajectdb-edge export-ndjson ./agent.tedge ./sync_spans.ndjson
trajectdb-edge stats ./agent.tedge
trajectdb-edge benchmark 50 1000 128
```

---

## See Also

- [HTTP, REST, OTLP & MCP API Reference](http-rest-api.md)
- [ClickHouse Native TCP Protocol (`:9000`)](clickhouse-native-tcp.md)
- [PostgreSQL Wire Protocol, Arrow Flight SQL & OTLP gRPC](pgwire-and-flight-sql.md)
- [Schema Migrations Guide](../operations/schema-migrations.md)
- [Backup, Restore & PITR](../operations/backup-restore-pitr.md)
- [Enterprise Security & RBAC](../operations/enterprise-security.md)
