# HTTP, REST, ClickHouse HTTP & MCP API Reference

TrajectDB's primary HTTP/1.1 + HTTPS/mTLS server (default bind `127.0.0.1:4318`) unifies five interfaces on a single port:

1. **ClickHouse-compatible HTTP SQL interface** (`GET`/`POST /`) for drop-in ClickHouse clients, `INSERT ... FORMAT JSONEachRow`, and parameterized queries.
2. **OpenTelemetry OTLP/HTTP trace ingest** (`POST /v1/traces`) supporting both JSON and binary Protobuf.
3. **Domain REST API** (`/api/v1/*`) for spans, SQL/ATQL queries, Parquet/Arrow streaming export, eval scores, annotations, datasets, experiments, RL mining, cognitive memory, multimodal media/blobs, voice, robotics, CDC SSE streams, security, and administration.
4. **Native Model Context Protocol (MCP) JSON-RPC 2.0 server** (`POST /mcp`) for direct AI agent tool integration.
5. **Embedded Observatory Web Console** (`GET /`, `/ui`) and **health/Prometheus probes** (`/ping`, `/healthz`, `/readyz`, `/metrics`).

---

## HTTP Transport Architecture & Guarantees

| Feature | Behavior |
| :--- | :--- |
| **Keep-Alive** | Persistent HTTP/1.1 connections up to `1,000` requests/connection and `30s` idle timeout (`Keep-Alive: timeout=30, max=1000`). |
| **Timeouts & Body Limits** | `10s` header deadline; throughput-based body deadline (min `128 KiB/s`, max `300s`); `32 MiB` max request body (`413 Payload Too Large`); supports `Expect: 100-continue`. |
| **Request-Smuggling Defense** | Rejects conflicting `Content-Length` + `Transfer-Encoding` or differing duplicate `Content-Length` headers (`400 Bad Request`). |
| **Streaming Chunked Responses** | `Transfer-Encoding: chunked` for `JSONEachRow`/`NDJSON` (256-row chunks), Zstd Parquet v2, Arrow IPC streams, and SSE CDC streams — zero monolithic response buffering. |
| **Admission Overflow** | Bounded worker queue (`max(workers * 8, 256)`); overflow connections are handled by a dedicated TLS-aware reject pool returning clean `503 Service Unavailable` + `Retry-After: 1` instead of raw `ECONNRESET`. |
| **Dedicated Health Port** | Optional `--health-bind` serves plaintext `/health`, `/healthz`, `/ping`, `/readyz`, and `/metrics` isolated from the mTLS query worker pool. |
| **CORS** | Automatically emitted when auth is disabled (local dev); disabled by default when auth is enabled. `OPTIONS` preflight returns `204 No Content`. |

---

## Authentication, RBAC & Tenant Isolation

All `/api/*`, `/v1/*`, `/mcp`, and ClickHouse SQL (`POST /`, `GET /?query=...`) endpoints enforce fail-closed authentication whenever API keys or OIDC are configured. Probe endpoints (`/ping`, `/health`, `/healthz`, `/readyz`, `/metrics`) and the static UI (`GET /`, `/ui`) remain open for Kubernetes probes and browser loads.

### Credential Extraction Precedence

TrajectDB extracts credentials from HTTP headers in the following exact order:

| Priority | Header | Format | Notes |
| :--- | :--- | :--- | :--- |
| 1 | `X-API-Key` | `<api_key>` | Recommended for REST & OTLP clients. |
| 2 | `X-ClickHouse-Key` | `<api_key>` | Standard ClickHouse HTTP client header. |
| 3 | `Authorization` (Bearer) | `Bearer <api_key_or_oidc_jwt>` | Supports both static RBAC API keys and OIDC SSO JWTs. |
| 4 | `Authorization` (Basic) | `Basic base64(user:pass)` | Uses `pass` if non-empty, else `user` (for ClickHouse & BI HTTP connectors). |
| 5 | `X-ClickHouse-User` | `<api_key>` | Fallback when ClickHouse clients pass the key as the username. |

### Role & Endpoint Enforcement Matrix

```mermaid
flowchart LR
    Req["HTTP Request"] --> Auth{"Valid API Key<br/>or OIDC JWT?"}
    Auth -- No --> E401["401 Unauthorized"]
    Auth -- Role Store Down --> E503["503 Service Unavailable<br/>(Fail-Closed)"]
    Auth -- Yes --> Route{"Route Class"}
    Route -- "/api/v1/admin/*<br/>/api/v1/audit/*<br/>/api/v1/security/*<br/>/api/v1/replication/wal" --> AdminCheck{"is_admin?"}
    AdminCheck -- No --> E403A["403 Forbidden +<br/>Audit Deny"]
    AdminCheck -- Yes --> Exec["Execute Handler"]
    Route -- "Mutating Ingest POSTs<br/>(/v1/traces, /api/v1/spans, ...)" --> WriteCheck{"can_write +<br/>Tenant RLS Scope?"}
    WriteCheck -- No --> E403W["403 Forbidden"]
    WriteCheck -- Yes --> Exec
    Route -- "SQL / Parquet / Arrow /<br/>Autocomplete / Annotations /<br/>Media GET" --> RLS["Execute with Role RBAC<br/>& Row-Level Security"]
```

- **Admin/Superuser roles** (`admin`, `superuser`, `root`): Full access including `/api/v1/admin/*`, `/api/v1/audit/*`, `/api/v1/security/*`, `/api/v1/replication/wal`, and `/api/v1/internal/shard/*`.
- **Write roles** (e.g., `ingestor`): Permitted on ingest `POST` routes (with tenant RLS write-scope enforcement) and RLS-scoped SQL/export routes.
- **Read-only roles** (`analyst`, `reader`, `readonly`, `viewer`, `auditor`, `ro_*`, `read_*`, `*_readonly`): Permitted on RLS-enforced SQL, Parquet/Arrow export, autocomplete, clustering, annotation reads, and tenant-ACL media reads; rejected with `403` on all write routes.
- **SIEM Audit Logging:** All authenticated API-key requests (except `/api/v1/audit/*` so verification stays read-only), SQL queries (with sensitive literals redacted), media reads/denials, and `403` denials are appended to the hash-chained audit ledger. See [Enterprise Security](../operations/enterprise-security.md).

---

## Rate Limiting & Idempotency

### Token-Bucket Rate Limiting (`--rate-limit-rps`)

When `--rate-limit-rps <N>` is configured, TrajectDB enforces a per-principal token bucket (`rate = N req/s`, `burst = max(2*N, 4)`, capped at `16,384` buckets):
- Valid API keys are keyed by a BLAKE3 hash of the key (`key:<hash>`).
- Unauthenticated or invalid-key traffic falls back to client IP (`ip:<peer_ip>`) so header rotation cannot bypass limits.
- Health probes (`/health`, `/healthz`, `/readyz`) are exempt.
- Exceeding the bucket returns **`429 Too Many Requests`** with a **`Retry-After: <secs>`** header.

### Server-Side `Idempotency-Key` Deduplication

All mutating ingest endpoints (`/v1/traces`, `/api/v1/spans`, `/api/v1/spans/batch`, `/api/v1/scores`, `/api/v1/annotations`, `/api/v1/memories`, `/api/v1/blobs`, `/api/v1/media`, `/api/v1/media/image`, `/api/v1/computer-use`, `/api/v1/voice/sessions`, `/api/v1/voice/turns`, `/api/v1/media/tracks*`, `/api/v1/dictionaries/<name>/rows`, `/api/v1/robotics/frames`, `/api/v1/robotics/plans`, `/api/v1/rl/signals`), ClickHouse `INSERT ... FORMAT JSONEachRow`, and `POST /mcp` honor the `Idempotency-Key` header (1–256 chars):

- **First request:** Executes normally; any `2xx` non-streaming response is cached under `(role, method, path, key)`.
- **Duplicate retry after completion:** Replays the exact original status, `Content-Type`, and body with header **`X-Idempotency-Replayed: true`** without re-applying the write.
- **Concurrent duplicate while in flight:** Returns **`409 Conflict`** with **`Retry-After: 1`**.

```bash
curl -X POST http://127.0.0.1:4318/api/v1/spans/batch \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: batch-9f8e7d6c-001" \
  -d '{"spans":[{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","kind":"LLM","model":"claude-4-sonnet","input_tokens":800,"output_tokens":160}]}'
```

---

## ClickHouse-Compatible HTTP Interface (`GET` / `POST /`)

TrajectDB implements the ClickHouse HTTP protocol at `/` so existing ClickHouse HTTP SDKs (`clickhouse-connect`, `@clickhouse/client`, `curl`, Grafana ClickHouse plugin) work without rewriting queries.

### Query Parameters & Headers

| Parameter / Header | Location | Description |
| :--- | :--- | :--- |
| `query` | Query string or POST body | SQL statement. If both `?query=` and POST body are present, they are concatenated with a space (or the POST body supplies NDJSON rows for `INSERT ... FORMAT JSONEachRow`). |
| `default_format` / `X-ClickHouse-Format` | Query param / Header | Default output format when no trailing `FORMAT <fmt>` clause is in the SQL. Defaults to `TabSeparated`. |
| `param_<name>` | Query string | Safe typed query parameter values substituted into ClickHouse `{name:Type}` and `%(name)s` placeholders. Missing parameters return `400` with `Code: 456. DB::Exception: ...`. |
| `database` | Query string | Optional logical database context (qualified `db.table` references are also supported directly in SQL). |
| `X-ClickHouse-User`, `X-ClickHouse-Key` | Header | Standard ClickHouse HTTP authentication headers. |
| `Idempotency-Key` | Header | Deduplicates `INSERT INTO <table> FORMAT JSONEachRow` batches. |

### Supported Output Formats

| Format Name | `Content-Type` | Delivery | Behavior |
| :--- | :--- | :--- | :--- |
| `TabSeparated` (default) | `text/tab-separated-values; charset=utf-8` | Buffered | Standard ClickHouse TSV escaping (`\N` for `NULL`, `\t`, `\n`, `\\`). |
| `JSON` | `application/json; charset=utf-8` | Buffered | `{"meta":[{"name":...,"type":...}],"data":[{...}],"rows":N,"statistics":{"elapsed":...,"rows_read":N,"bytes_read":0}}` |
| `JSONCompact` | `application/json; charset=utf-8` | Buffered | Same envelope as `JSON`, with `data` rows encoded as positional arrays `[...]`. |
| `JSONEachRow` / `NDJSON` | `application/x-ndjson; charset=utf-8` | Chunked (256 rows/chunk) | Streaming newline-delimited JSON objects. |
| `CSV` | `text/csv; charset=utf-8` | Buffered | RFC 4180 escaped CSV rows (no header line). |
| `CSVWithNames` | `text/csv; charset=utf-8` | Buffered | RFC 4180 CSV with column-name header row. |
| `Pretty` | `text/plain; charset=utf-8` | Buffered | Aligned ASCII box table. |

### ClickHouse HTTP Examples

```bash
# 1. Parameterized SELECT returning ClickHouse JSON envelope
curl -G "http://127.0.0.1:4318/" \
  -H "X-ClickHouse-Key: $TRAJECTDB_API_KEY" \
  --data-urlencode "query=SELECT model, count() AS calls, sum(cost_usd) AS cost FROM spans WHERE model = {m:String} GROUP BY model FORMAT JSON" \
  --data-urlencode "param_m=claude-4-sonnet"

# 2. Streaming INSERT INTO custom table or spans via JSONEachRow
curl -X POST "http://127.0.0.1:4318/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow" \
  -H "X-ClickHouse-Key: $TRAJECTDB_API_KEY" \
  -H "Idempotency-Key: ch-ins-001" \
  --data-binary $'{"trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","name":"llm.call","kind":"LLM","model":"gpt-5","input_tokens":500,"output_tokens":120}\n'
# Response: 200 OK  Body: "OK 1\n"
```

> **Automatic LWW & Alias Routing:** `INSERT INTO <table> FORMAT JSONEachRow` accepts `spans` (and compatibility aliases `observations`, `tracer_observation_span`, `tracer_observation_span_v2`), `scores`/`annotations`, any `CREATE TABLE` custom table, and any registered dictionary. If rows include `_version`, `_peerdb_version`, `is_deleted`, or `_peerdb_is_deleted`, TrajectDB automatically routes them through LWW upsert/tombstone ingestion. Errors return ClickHouse-format text (`Code: 60` unknown table, `Code: 27` invalid JSON, `Code: 62` syntax/parse error, `Code: 456` missing param, `Code: 497` access denied).

---

## Complete REST API Reference

### 1. Ingest Endpoints

| Method | Path | Auth / Role | Idemp | Description |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/v1/traces` | `can_write` + RLS | Yes | OpenTelemetry OTLP/HTTP trace ingest. Accepts `application/json` or `application/x-protobuf` (`application/octet-stream`). Rejects unsupported `Content-Encoding` with `415`. Returns `200 {"partialSuccess":{},"acceptedSpans":N}`. |
| `POST` | `/api/v1/spans` | `can_write` + RLS | Yes | Ingest single span object, array of spans, or `{"spans":[...]}`. Optional `?dedup_span_id=1` skips duplicate span IDs. |
| `POST` | `/api/v1/spans/batch` | `can_write` + RLS | Yes | Alias for `/api/v1/spans` optimized for batch SDK ingestion. |
| `POST` | `/api/v1/dictionaries/<name>/rows` | `can_write` + RLS | Yes | Upsert rows into a dictionary (accepts JSON array, `{"rows":[...]}`, single object, or NDJSON). |
| `POST` | `/api/v1/voice/sessions` | `can_write` | Yes | Ingest a real-time voice session record. |
| `POST` | `/api/v1/voice/turns` | `can_write` | Yes | Ingest a voice turn (STT/LLM/TTS latency, barge-in, transcript). |
| `POST` | `/api/v1/computer-use` | `can_write` | Yes | Ingest a GUI / computer-use action event (coordinates, screenshot blob hash, action type). |
| `POST` | `/api/v1/robotics/frames` | `can_write` | Yes | Ingest a high-frequency embodied robotics `SensorFrame` (joints, EE pose, VLA latency, modal blob refs). |
| `POST` | `/api/v1/robotics/plans` | `can_write` | Yes | Ingest a hierarchical agent `PlanGraph`. |

### 2. Query, Search, Export & Streaming Endpoints

| Method | Path | Auth / Role | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/query` | Any valid role (RLS) | Execute SQL/ATQL query. Body: `{"query":"SELECT ..."}` (also accepts `"sql"` or raw SQL body). Returns `200 {"columns":[...],"rows":[[...]],"elapsed_ms":...}`. |
| `GET` | `/api/v1/query?query=...` | Any valid role (RLS) | Execute SQL/ATQL query via URL query parameter (`query` or `sql`). |
| `POST` | `/api/v1/export/parquet` | Any valid role (RLS) | Read-only `SELECT` exported as streaming chunked Zstd Parquet v2 (`application/vnd.apache.parquet`). Pass `?format=v1` for buffered Parquet v1. |
| `POST` | `/api/v1/flight/query` (alias `/api/v1/arrow/query`) | Any valid role (RLS) | Read-only `SELECT` streamed as chunked Apache Arrow IPC (`application/vnd.apache.arrow.stream`). |
| `POST` | `/api/v1/flight/rl` (alias `/api/v1/arrow/rl`) | Admin | Stream mined `GRPO` or `DPO` RL trajectories as Apache Arrow IPC with optional `min_policy_version`, `exclude_eval_dataset`, `contamination_threshold`, and `canaries`. |
| `POST` | `/api/v1/iceberg/export` | Admin | Export a query result to an Apache Iceberg v2 table directory or S3 prefix (`{"query":...,"table_name":...,"path":...,"object_store":false}`). |
| `GET` | `/api/v1/traces/<id>` | Admin | Fetch lossless trace metadata and hydrated spans (`{"trace_id":...,"span_count":N,"spans":[...]}`). |
| `GET` | `/api/v1/traces/<id>/spans` | Admin | Fetch raw hydrated span array for `<id>`. |
| `GET` | `/api/v1/traces/<id>/tree` | Admin | Fetch hierarchical parent-child span tree for `<id>`. |
| `GET` | `/api/v1/traces/<id>/cache` | Admin | Run Merkle-DAG prompt-cache prefix reuse and cache-bust diagnosis for `<id>`. |
| `GET` | `/api/v1/traces/<id>/timeline` | Admin | Fetch unified multimodal timeline events for `<id>`. |
| `POST` | `/api/v1/replay/<trace_id>/<step>` | Admin | Build a forkable agent replay checkpoint starting from `<step>`. |
| `GET` | `/api/v1/autocomplete` | Any valid role (RLS) | Schema- and tenant-aware autocomplete (`?prefix=&table=&column=&mode=&limit=20`). Returns matching `tables`, `columns`, `attributes`, `values`, and `terms`. |
| `GET` | `/api/v1/attributes/values` | Any valid role (RLS) | Distinct observed values for a shredded attribute key (RLS-enforced). |
| `POST` | `/api/v1/search/hybrid` | Admin | Combined BM25 full-text + HNSW vector semantic search. |
| `POST` | `/api/v1/cluster` | Any valid role (RLS) | General semantic entity clustering (RLS-safe). |
| `POST` | `/api/v1/failures/cluster` | Any valid role (RLS) | Cluster failing traces/spans into root-cause failure modes (RLS-safe). |
| `GET` | `/api/v1/stream` | Admin | Live real-time CDC Server-Sent Events stream (`?channel=...&since_seq=0&limit=...`). |

### 3. Evaluations, Annotations, Datasets, Experiments & RL Endpoints

| Method | Path | Auth / Role | Idemp | Description |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/api/v1/scores` | `can_write` + RLS | Yes | Upsert eval scores into the mutable Eval LSM overlay (single object, array, or `{"scores":[...]}`). Returns `201 {"upserted":N}`. |
| `POST` | `/api/v1/annotations` | `can_write` + RLS | Yes | Create human/automated trace or span annotation (`trace_id`, optional `span_id`, `name`, `label`, `score`, `comment`, `annotator`). Returns `201`. |
| `GET` | `/api/v1/annotations` | Any valid role (RLS) | — | List annotations filtered by `?trace_id=&annotator=&limit=100` (max `2000`). |
| `POST` | `/api/v1/datasets` | Admin | — | Create or version a dataset snapshot. |
| `GET` | `/api/v1/datasets/<name>` | Admin | — | Retrieve latest (or `?version=N`) dataset snapshot. |
| `POST` | `/api/v1/datasets/promote` | Admin | — | Zero-copy promote traces matching a filter into a versioned dataset. |
| `POST` | `/api/v1/contamination/check` | Admin | — | Check a dataset for benchmark contamination (`{"dataset":...,"threshold":0.4,"canaries":[...]}`). |
| `POST` | `/api/v1/experiments` | Admin | — | Register an evaluation experiment run. |
| `POST` | `/api/v1/experiments/diff` | Admin | — | Statistical experiment diff (Welch's t-test, McNemar, 95% bootstrap CI). |
| `GET` | `/api/v1/experiments/pareto` | Admin | — | Compute cost/latency/quality Pareto frontier across experiments. |
| `POST` | `/api/v1/rl/generations` | Admin | — | Register a policy generation for recursive self-improvement lineage. |
| `POST` | `/api/v1/rl/signals` | `can_write` | Yes | Ingest RL reward/verifier/logprob training signals. |
| `GET` | `/api/v1/rl/lineage` | Admin | — | Retrieve policy generation lineage graph. |
| `POST` | `/api/v1/rl/mine/dpo` | Admin | — | Mine DPO preference pairs from trajectory rollouts. |
| `POST` | `/api/v1/rl/mine/grpo` | Admin | — | Mine GRPO rollout groups from trajectory rollouts. |
| `POST` | `/api/v1/vectors/build` | `can_write` | — | Build and persist a disk/object-store-paged `.tivf` (SIGMOD 2024 Residual RaBitQ + 4-bit FastScan LUT + SQ8 + lossless `TV01` exact rerank) vector index with inline ACORN tenant tags (`dim`, `metric`, `nlist`, `store_exact_f32`, `items`). |
| `POST` | `/api/v1/vectors/search` | Any valid role (RLS) | — | Execute disk/S3-paged `.tivf` ANN search (`vector`, `k`, `nprobe`, optional `tenant_id`) with fail-closed RLS tenant enforcement, adaptive ACORN `nprobe` expansion, and strict dimension validation (`400` on mismatch). Supported on both single nodes and the distributed Coordinator (scatter-gather global Top-K merge across all shards). |
| `GET` | `/api/v1/vectors/summary` | Any valid role | — | Return `.tivf` index footprint & compression summary (`dim`, `total_vectors`, `nlist`, `ram_bytes`, `raw_f32_bytes`, `rabitq_bytes`, `file_bytes`, `has_exact_tv01`), aggregated across shards when queried on a Coordinator. |

### 4. Cognitive Memory, Multimodal Media/Blobs, Voice & Robotics Endpoints

| Method | Path | Auth / Role | Idemp | Description |
| :--- | :--- | :--- | :---: | :--- |
| `POST` | `/api/v1/memories` | `can_write` | Yes | Store or supersede a bi-temporal cognitive memory record. |
| `POST` | `/api/v1/memories/recall` | Admin | — | Semantic + knowledge-graph + valid-time memory recall. |
| `POST` | `/api/v1/blobs` | `can_write` | Yes | Store a FastCDC content-addressed lossless blob (up to 32 MiB decoded). Returns BLAKE3 hex hash. |
| `GET` | `/api/v1/blobs/<blake3_hex>` | Tenant ACL | — | Retrieve FastCDC blob metadata or raw bytes (`?raw=1`). |
| `POST` | `/api/v1/media` | `can_write` | Yes | Store a content-addressed multimodal `MediaAsset`. |
| `GET` | `/api/v1/media/<blake3_hex>` | Tenant ACL | — | Stream raw binary media bytes (`application/octet-stream`). Audited & tenant-ACL enforced. |
| `POST` | `/api/v1/media/image` | `can_write` | Yes | Store a bit-exact lossless raw image (`gray8`, `gray16`, `rgb8`, `rgba8`, max `16M` pixels). |
| `GET` | `/api/v1/media/image/<blake3_hex>` | Tenant ACL | — | Retrieve bit-exact lossless raw image. |
| `POST` | `/api/v1/media/tracks` | `can_write` | Yes | Create a chunked time-indexed media track (audio/video). |
| `GET` | `/api/v1/media/tracks` | Admin | — | List media tracks. |
| `POST` | `/api/v1/media/tracks/<track_id>/chunks` | `can_write` | Yes | Append a time-indexed chunk to `<track_id>`. |
| `GET` | `/api/v1/media/tracks/<track_id>/slice` | Admin | — | Slice a track by `?start_ms=0&end_ms=5000&format=wav\|json`. |
| `GET` | `/api/v1/voice/sessions` | Admin | — | List voice sessions. |
| `GET` | `/api/v1/voice/turns` | Admin | — | List voice turns filtered by `?trace_id=` or `?session_id=`. |
| `GET` | `/api/v1/voice/analyze/<id>` | Admin | — | Analyze turn-taking, latency breakdown, and barge-in metrics for a voice session/trace. |
| `GET` | `/api/v1/multimodal/sync/<trace_id>` | Admin | — | Retrieve time-synchronized multimodal window (`?start_ms=&end_ms=`). |
| `GET` | `/api/v1/robotics/episodes/<episode_id>/lerobot` | Admin | — | Export an embodied robotics episode as a LeRobot-compatible JSON bundle. |

### 5. Admin, Migrations, Security, Audit, Replication & Health Endpoints

| Method | Path | Auth / Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/ping` | Open | ClickHouse-style liveness check returning `200` `Ok.\n`. |
| `GET` | `/health`, `/healthz` | Open | Liveness probe returning `200 {"status":"ok","engine":"trajectdb"}`. |
| `GET` | `/readyz` | Open | Readiness probe returning `200 {"status":"ready","engine":"trajectdb"}`, or `503` + `Retry-After: 5` during graceful drain. |
| `GET` | `/metrics` | Open | Prometheus exposition metrics (`text/plain; version=0.0.4`). |
| `GET` | `/`, `/ui`, `/index.html` | Open | Embedded single-page TrajectDB Observatory Web Console. |
| `GET` | `/api/v1/stats` | Admin | Detailed storage, Merkle-DAG, Eval LSM, and index statistics JSON. |
| `GET` | `/api/v1/system/capabilities` | Admin | Runtime hardware/kernel capabilities (`hw_crc32c`, `simd_isa`, `mmap_zero_copy`, `io_uring_available`, `direct_io_supported`, `so_reuseport`, `tcp_quickack`, group commit stats). |
| `GET` | `/api/v1/admin/doctor` | Admin | Comprehensive node health, storage, table parts, `CHECK TABLE`, applied migrations, auth/KMS, and disk diagnostic report. |
| `GET` | `/api/v1/admin/migrations` | Admin | List applied schema migrations (`version`, `checksum`, `applied_at`, `statements`). |
| `POST` | `/api/v1/admin/migrations/record` | Admin | Execute/record a validated migration batch over HTTP (used by `trajectdb migrate up --url`). |
| `POST` | `/api/v1/admin/flush` | Admin | Synchronously flush memtable, WAL, Merkle-DAG, Eval LSM, and S3 manifests (`200 {"status":"flushed"}`). |
| `POST` | `/api/v1/admin/compact` | Admin | Trigger compaction (`200 {"status":"compacted","segments_compacted":N,"eval_ssts_compacted":M}`). |
| `POST` / `GET` | `/api/v1/admin/scrub` | Admin | Run deep CRC32C + BLAKE3 bit-rot integrity verification across all on-disk files. |
| `POST` | `/api/v1/admin/vacuum` | Admin | Compact segments, reclaim deletion vectors (`.tdv`), and run orphan GC. |
| `POST` | `/api/v1/admin/retention` | Admin | Trigger retention / cold-tiering lifecycle policy evaluation. |
| `GET` | `/api/v1/admin/tiers` | Admin | List cold/archive tiering segment records. |
| `GET` | `/api/v1/admin/queries` | Admin | Return the 50 most recent recorded SQL queries. |
| `GET` | `/api/v1/audit/logs` | Admin | Query entries from the tamper-evident hash-chained SIEM audit ledger. |
| `GET` | `/api/v1/audit/verify` | Admin | Cryptographically verify the entire SIEM audit hash chain (read-only). |
| `GET` / `POST` | `/api/v1/security/oidc` | Admin | Inspect or hot-update OIDC SSO JWT verifier configuration. |
| `POST` | `/api/v1/security/kms/rotate` | Admin | Rotate envelope data encryption keys (DEKs) via the configured KMS provider. |
| `GET` | `/api/v1/security/attestation-key` | Open / Valid Role | Retrieve the public `ML-DSA-65 + Ed25519` attestation verifying keys (zero server secrets) for offline verification. |
| `GET` | `/api/v1/security/compliance-report` | Superuser | Generate a signed Post-Quantum `ComplianceEvidenceBundle` (11-engine Crypto POST + cipher inventory + SIEM chain verification). |
| `POST` | `/api/v1/security/prove/{trace,erasure}` | Valid Role / Superuser | Generate an offline-verifiable `ML-DSA-65 + Ed25519` inclusion or GDPR crypto-erasure proof. |
| `POST` | `/api/v1/security/verify-proof` | Any valid role | Verify a serialized trace or erasure proof payload. |
| `GET` / `POST` | `/api/v1/streaming/rollups` | Admin / Valid Role | List, create, query (`/api/v1/streaming/rollups/<name>/query`), or delete O(1) incremental rollup views (`COUNT`/`SUM`/`MIN`/`MAX`/`AVG`/`DDSketch`/`HLL++`). |
| `GET` / `POST` | `/api/v1/streaming/sources` | Superuser | List, register, or remove native pure-Rust Kafka/Redpanda and NATS JetStream ingest sources. |
| `GET` / `POST` | `/api/v1/streaming/cdc-sinks` | Superuser | List, register, inspect stats (`/api/v1/streaming/cdc-sinks/stats`), or remove SSRF-hardened outbound CDC sinks (Webhook + DLQ, Kafka, NATS). |
| `GET` / `POST` | `/api/v1/cluster/geo/{policies,status}` | Superuser | Manage tenant geo-residency policies (`DELETE /api/v1/cluster/geo/policies/<tenant>`) and inspect cross-region WAN replication status & RPO lag. |
| `GET` / `POST` | `/api/v1/lake/{external-tables,query}` | Superuser / RLS | Register, list, drop, and query Zero-ETL external Parquet and Apache Iceberg v2 lakehouse tables with partition/row-group pruning. |
| `GET` | `/api/v1/replication/wal` | Admin | Async WAL shipping stream (`?from_lsn=0`) for follower nodes. |
| `GET` / `POST` | `/api/v1/internal/shard/{export,import,prune_traces}` | Admin | Internal live shard rebalancing endpoints used by the Coordinator. |
| `POST` | `/api/v1/internal/shuffle` | Any valid role (RLS) | Internal distributed Arrow IPC shuffle endpoint (`table_scan`, `entity_accumulators`, `trace_entity_lookup`). |

---

## Native MCP JSON-RPC 2.0 Server (`POST /mcp`)

TrajectDB exposes a built-in Model Context Protocol (`protocolVersion: "2024-11-05"`) server over HTTP JSON-RPC 2.0 at `POST /mcp`, enforcing per-tool RBAC, Row-Level Security, and `Idempotency-Key` deduplication.

### Supported JSON-RPC Methods

| Method | Description |
| :--- | :--- |
| `initialize` | Returns `protocolVersion`, `serverInfo` (`name: "trajectdb"`), and `capabilities.tools`. |
| `notifications/initialized` | Client initialization acknowledgement (`202 {"ok":true}`). |
| `ping` | Health ping returning `{}`. |
| `tools/list` | Returns full JSON Schema manifest for all 6 built-in tools. |
| `tools/call` | Executes one of the 6 tools below under the authenticated caller's RBAC/RLS context. |

### Built-In MCP Tools

| Tool Name | RBAC Scope | Key Arguments | Purpose |
| :--- | :--- | :--- | :--- |
| `trajectdb_query_sql` | Any valid role (RLS) | `query` (required) | Run SQL/ATQL analytics over spans, traces, conversations, users, voice, robotics, or custom tables. |
| `trajectdb_autocomplete` | Any valid role (RLS) | `prefix`, `table`, `column`, `mode`, `limit` | Discover live tables, columns, shredded `attribute_catalog` keys, distinct filter values, and FST search terms before writing SQL. |
| `trajectdb_mcp_tool_analytics` | Any valid role (RLS) | `min_calls` (default `1`), `limit` (default `25`) | Aggregate MCP/tool call counts, average latency, and total cost across trajectories. |
| `trajectdb_store_memory` | `can_write` | `content` (required), `tier`, `user_id`, `agent_name`, `confidence`, `salience`, `supersedes` | Store or supersede a bi-temporal cognitive memory record. |
| `trajectdb_recall_memory` | Admin | `query` (required), `user_id`, `as_of_ns`, `limit` | Semantic + knowledge-graph + valid-time memory recall. |
| `trajectdb_mine_rl` | Admin | `mode` (`dpo`\|`grpo`), `min_margin` (`0.2`), `min_std` (`0.01`) | Mine verifiable DPO preference pairs or GRPO rollout groups. |
| `verify_compliance` | Superuser | *(none)* | Execute 11-engine Crypto POST & return signed Post-Quantum `ComplianceEvidenceBundle`. |
| `manage_rollup_view` | Superuser / RLS | `action`, `name`, `group_by`, `aggregates` | Create, list, query, or drop O(1) incremental streaming rollup views. |
| `query_external_lake` | Superuser / RLS | `format` (`parquet`\|`iceberg`), `uri`, `columns`, `limit` | Query Zero-ETL external Parquet / Apache Iceberg v2 lakes with pruning & projection. |
| `manage_geo_residency` | Superuser | `action`, `tenant_id`, `allowed_regions`, `strict` | Manage fail-closed tenant geo-residency policies and inspect WAN replication RPO. |
| `list_streaming_pipelines` | Superuser | *(none)* | Inspect active Kafka/NATS ingest sources, incremental rollup MVs, and outbound CDC sinks. |

### MCP JSON-RPC Example

```bash
curl -X POST http://127.0.0.1:4318/mcp \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "trajectdb_query_sql",
      "arguments": {
        "query": "SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS cost FROM spans GROUP BY model LIMIT 5"
      }
    }
  }'
```

---

## Payload Examples & HTTP Status Codes

### Example: SQL Query (`POST /api/v1/query`)

```bash
curl -X POST http://127.0.0.1:4318/api/v1/query \
  -H "X-API-Key: $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query":"SELECT model, COUNT(*) AS calls, P95(duration_ms) AS p95_ms FROM spans WHERE kind = '\''LLM'\'' GROUP BY model"}'
```

Response (`200 OK`):

```json
{
  "columns": ["model", "calls", "p95_ms"],
  "rows": [
    ["claude-4-sonnet", 1420, 412.5],
    ["gpt-5", 980, 368.2]
  ],
  "elapsed_ms": 1.84
}
```

### Example: Streaming Zstd Parquet v2 & Arrow IPC Export

```bash
# Download query result directly as Zstd-compressed Parquet v2
curl -X POST http://127.0.0.1:4318/api/v1/export/parquet \
  -H "Authorization: Bearer $TRAJECTDB_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query":"SELECT trace_id, model, input_tokens, output_tokens, cost_usd FROM spans"}' \
  --output spans.parquet

# Stream Arrow IPC directly into Python PyArrow
python3 - <<'PY'
import io, urllib.request, pyarrow.ipc as ipc
req = urllib.request.Request(
    "http://127.0.0.1:4318/api/v1/flight/query",
    data=b'{"query":"SELECT model, COUNT(*) AS n FROM spans GROUP BY model"}',
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(req) as resp:
    table = ipc.open_stream(io.BytesIO(resp.read())).read_all()
print(table.to_pandas())
PY
```

### HTTP Status Code Reference

| Status | Reason | Meaning & Client Action |
| :--- | :--- | :--- |
| `200` | OK | Query, ingest, export, or admin operation succeeded. |
| `201` | Created | Resource created (e.g., `POST /api/v1/scores`, `POST /api/v1/annotations`). |
| `202` | Accepted | MCP `notifications/initialized` accepted. |
| `204` | No Content | CORS `OPTIONS` preflight response. |
| `400` | Bad Request | Malformed JSON/UTF-8, SQL syntax error, unknown table, missing required field, or HTTP smuggling violation. Do not retry unchanged. |
| `401` | Unauthorized | Missing or invalid API key / OIDC JWT. |
| `403` | Forbidden | Valid credentials, but caller role lacks write, admin, table, media ACL, or tenant RLS permission. |
| `404` | Not Found | Unknown route, trace ID, dataset, media hash, or episode ID. |
| `408` | Request Timeout | Client exceeded header (`10s`) or body upload throughput deadline. |
| `409` | Conflict | Another request with the same `Idempotency-Key` is currently in flight (`Retry-After: 1`). |
| `413` | Payload Too Large | Request body exceeded `32 MiB` or export size limit. Split into smaller batches. |
| `415` | Unsupported Media Type | Unsupported `Content-Encoding` on `/v1/traces`. |
| `429` | Too Many Requests | Per-key or per-IP token bucket exhausted or engine resource exhausted. Honor `Retry-After` with exponential backoff. |
| `500` | Internal Server Error | Unexpected storage or I/O failure. Inspect node logs and `trajectdb doctor`. |
| `503` | Service Unavailable | Server draining (`/readyz`), admission queue full (`Retry-After: 1`), or fail-closed RBAC role store unavailable. Retry with backoff. |
| `504` | Gateway Timeout | Query exceeded `--max-query-ms` timeout. Optimize query or add partition/time filters. |

---

## See Also

- [TrajectDB CLI Reference](cli-reference.md)
- [ClickHouse Native TCP Protocol (`:9000`)](clickhouse-native-tcp.md)
- [PostgreSQL Wire Protocol, Arrow Flight SQL & OTLP gRPC](pgwire-and-flight-sql.md)
- [OTLP Compatibility Guide](../OTLP_COMPATIBILITY.md)
- [Enterprise Security & RBAC](../operations/enterprise-security.md)
- [Troubleshooting](../operations/troubleshooting.md)
