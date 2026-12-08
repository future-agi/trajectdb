# Enterprise Security & Cryptography

TrajectDB ships a **zero-dependency, pure-Rust enterprise security and compliance suite** (`src/security/enterprise.rs`, `src/security/mod.rs`, `src/crypto/tls.rs`, `src/crypto/aead.rs`) covering:

1. **OIDC / JWT Single Sign-On (RS256-2048+ & HS256)** with strict explicit role allowlists and automatic tenant Row-Level Security (RLS)
2. **Lock-Free `O(1)` BLAKE3 Auth Cache, Per-Session `SET ROLE`, ClickHouse Native TCP Live Per-Query Re-Auth & Cross-Tenant `SpanLwwKey` / Write-Scope RLS** across native spans, OTLP, ClickHouse HTTP, ClickHouse Native TCP (`:9000`), MVs, Dictionaries, and Custom Tables
3. **Cloud KMS Envelope Encryption** (AWS KMS SigV4, GCP Cloud KMS v1, HashiCorp Vault Transit, and `LocalKmsProvider`) with atomic zero-downtime key rotation and S3-persisted `kms_envelopes.json` in `--stateless-s3` mode
4. **Tenant-Scoped Blob & Media ACLs** preserving cross-tenant FastCDC/image deduplication with fail-closed `403` isolation
5. **Tamper-Evident BLAKE3 Hash-Chained SIEM Audit Logging** (JSONL + ArcSight/Splunk/Datadog CEF) with real caller `actor` attribution and cryptographic chain verification
6. **Isolated Public TLS 1.3 (HTTP/gRPC/PGwire/ClickHouse TCP) & Inter-Shard / Multi-Raft mTLS** across public ingress, internal shard gather/shuffle mesh, and Raft consensus

```mermaid
flowchart TB
    Client["Client / BI Tool / Agent\nBearer OIDC JWT or API Key"] --> Auth["Fail-Closed Auth Layer\nRS256-2048+ / HS256 OIDC Verifier\nStrict admin_roles & write_roles Allowlists"]
    Auth --> RBAC["RBAC + Auto-Tenant RLS (table='*')\n+ Tenant Media/Blob ACLs (media_acl.json)"]
    RBAC --> Engine["TrajectDB Shard / Coordinator\nInter-Shard mTLS (Shuffle & Multi-Raft)"]
    Engine --> KMS["Cloud KMS Envelope Manager\nAWS KMS SigV4 | GCP KMS | Vault Transit | LocalKms\nAtomic kms/envelopes.json + TAE2 AES-256-GCM"]
    Auth --> Audit["Tamper-Evident SIEM Audit Log\nBLAKE3-256 Hash Chain (siem_audit.jsonl)\nGET /api/v1/audit/logs (JSON/CEF) | /audit/verify"]
    Engine --> Audit
```

---

## 1. Pure-Rust OIDC / JWT Single Sign-On

TrajectDB validates RFC 7519 / RFC 7515 JWTs directly in pure Rust (`src/security/enterprise.rs`) with **zero external cryptographic crates**:

- **Algorithms:** Constant-time **HS256** and real **RS256** (pure-Rust BigUint Montgomery CIOS modular exponentiation + constant-time full-length PKCS#1 v1.5 SHA-256 DigestInfo verification, cross-verified bit-identically against OpenSSL RSA-2048).
- **RFC 7518 §3.3 Key Strength Enforcement:** RSA JWKs and signatures strictly require a **minimum 2048-bit modulus (`MIN_RSA_MODULUS_BYTES = 256`)** — weaker keys are hard-rejected.
- **Fail-Closed Validation:** Always rejects `alg: "none"`, algorithm confusion, tampered signatures, expired `exp`, future `nbf` (beyond configurable clock skew), wrong `iss`, and wrong `aud`.
- **Zero Implicit Privilege Escalation:**
  - Strict `role_claim` and `tenant_claim` lookup with **zero silent fallback** to alternate claim names.
  - Explicit case-insensitive **`admin_roles`** allowlist (default: **empty** — no OIDC token can become admin/superuser unless explicitly allowlisted!).
  - Explicit case-insensitive **`write_roles`** allowlist (default: **empty** — any unlisted/unknown OIDC role defaults strictly **read-only**!).
  - Verified tenant claims automatically bind dynamic tenant RLS policies scoped to `table_name: "*"` (protecting both built-in telemetry tables and user-created SQL tables!).
- **Auth Gate Enforcement:** Configuring OIDC immediately sets `requires_auth() == true` across HTTP, PGwire, and CORS (preventing unauthenticated fallbacks on OIDC-only deployments).

### OIDC CLI Flags & Environment Variables

| CLI Flag | Environment Variable | Default / Description |
| :--- | :--- | :--- |
| `--oidc-issuer URL` | `TRAJECTDB_OIDC_ISSUER` | Required `iss` claim (e.g. `https://accounts.google.com` or Okta/Auth0 issuer) |
| `--oidc-audience AUD` | `TRAJECTDB_OIDC_AUDIENCE` | Required `aud` claim (e.g. `trajectdb-prod`) |
| `--oidc-jwks-file PATH` | `TRAJECTDB_OIDC_JWKS_FILE` | Path to JWKS JSON file (`keys: [...]` containing RSA-2048+ or `oct` keys) |
| `--oidc-jwks-json JSON` | `TRAJECTDB_OIDC_JWKS_JSON` | Inline JWKS JSON string |
| `--oidc-hs256-secret SECRET` | `TRAJECTDB_OIDC_HS256_SECRET` | Optional raw HS256 shared secret |
| `--oidc-allowed-algs LIST` | `TRAJECTDB_OIDC_ALLOWED_ALGS` | Comma-separated allowlist (default: `RS256,HS256`; recommend `RS256` in prod) |
| `--oidc-role-claim NAME` | `TRAJECTDB_OIDC_ROLE_CLAIM` | Primary JWT claim for user role(s) (default: `role`) |
| `--oidc-tenant-claim NAME` | `TRAJECTDB_OIDC_TENANT_CLAIM` | Primary JWT claim for tenant isolation (default: `tenant_id`) |
| `--oidc-tenant-column COL` | `TRAJECTDB_OIDC_TENANT_COLUMN` | Column enforced by auto-provisioned RLS (default: `user_id`; set `project_id` or `org_id` for multi-tenant SaaS) |
| `--oidc-clock-skew-secs N` | `TRAJECTDB_OIDC_CLOCK_SKEW_SECS` | Allowed `exp`/`nbf` clock skew in seconds (default: `60`) |

### Live Admin OIDC Configuration API (`GET` / `POST /api/v1/security/oidc`)

Configure or rotate JWKS and explicit `admin_roles` / `write_roles` allowlists live (admin-only):

```bash
curl -s -X POST https://trajectdb:4318/api/v1/security/oidc \
  -H 'Authorization: Bearer <admin-api-key>' \
  -H 'Content-Type: application/json' \
  -d '{
    "issuer": "https://sso.acme.com/oauth2/default",
    "audience": "trajectdb-prod",
    "allowed_algs": ["RS256"],
    "clock_skew_secs": 60,
    "role_claim": "role",
    "tenant_claim": "project_id",
    "tenant_rls_column": "project_id",
    "default_role": "viewer",
    "admin_roles": ["platform_admin"],
    "write_roles": ["ingest_writer", "ml_engineer"],
    "jwks": [
      {
        "kty": "RSA",
        "kid": "acme-2026-rsa2048",
        "alg": "RS256",
        "use": "sig",
        "n": "<base64url-2048bit-modulus>",
        "e": "AQAB"
      }
    ]
  }'

# Inspect active OIDC configuration summary (redacts secret material)
curl -s https://trajectdb:4318/api/v1/security/oidc \
  -H 'Authorization: Bearer <admin-api-key>'
```

---

## 2. Lock-Free `O(1)` Auth Cache, Per-Session `SET ROLE`, ClickHouse TCP Re-Auth & Tenant Isolation

TrajectDB hardens multi-tenant authentication, ClickHouse Native TCP sessions, catalog objects, and write isolation under high concurrency (`src/security/mod.rs`, `src/server/clickhouse_tcp.rs`, `src/engine.rs`, `src/server/routes.rs`):

- **Lock-Free `O(1)` BLAKE3 Auth Lookup (`AuthLookupCache`):** Uses fast domain-separated BLAKE3-256 key hashes (`hash_api_key_bytes` + constant-time `ct_bytes_eq`) stored in an independent lock-free cache off `self.inner` — eliminating PBKDF2 latency on the HTTP/TCP auth hot path while keeping persisted SCRAM-SHA-256 verifiers for PGwire. Rebuilt atomically on `CREATE ROLE`, `DROP ROLE`, `GRANT`/`REVOKE`, `CREATE POLICY`/`DROP POLICY`, OIDC config updates, key changes, WAL replay, and persisted to `<prefix>/stateless_state/rbac_state.json` in `--stateless-s3` mode.
- **ClickHouse Native TCP Live Per-Query Re-Auth & TLS 1.3:** Every `Client::Query` on `--clickhouse-tcp-port` re-evaluates live RBAC/OIDC state so revoked keys, dropped roles, and policy updates take effect immediately on long-lived connections (returning ClickHouse `Code: 497` on denial, rejecting `Client::Data` blocks before draining when lacking `can_write`, never logging raw API keys to audit logs, and wrapping all sockets in `rustls` TLS 1.3 when `--tls-cert`/`--tls-key` are configured).
- **ClickHouse HTTP Auth Parity:** Accepts `Authorization: Bearer <key>`, **HTTP Basic Auth** (`user:key` or `key:`), and **`X-ClickHouse-User` / `X-ClickHouse-Key`** headers cleanly through the same auth & RBAC pipeline.
- **Per-Session `SET ROLE` Isolation:** Eliminates process-global active-role state; `SET ROLE` uses per-thread `thread_local!` storage keyed by `instance_id`, and stateless `query_as_role` / `query_in_session` executions never inherit or leak thread-local role state.
- **Cross-Tenant `SpanLwwKey`, `__trajectdb_raw_*` Anti-Spoof & Tenant-Scoped Scores:** LWW deduplication and tombstone watermarks key every span by `SpanLwwKey(tenant_scope, trace_id, span_id, raw_span_id)` (and score keys/IDs are tenant-scoped) so one tenant can never overwrite or delete another tenant's spans or scores even with identical IDs. All ingest entrypoints strip/reject client-supplied internal `__trajectdb_raw_*` markers.
- **Custom Table, MV & Dictionary Security:** Enforces `owner_role`/`tenant_scope` access (`check_owner_access`), blocks shadowing reserved built-in tables, enforces per-dictionary & per-row tenant RLS on `dictGet*`/`dictHas`, and strictly gates `FILE` dictionary sources to **admins only** with canonicalized `allowed_file_dirs`, regular-file (`is_file()`) checks, and **`32 MiB` bounded off-lock reads**.
- **Strict `CREATE ROLE` Duplicate Guard, `--api-keys-file` Restart Safety & Real SIEM Actor Attribution:** Duplicate SQL `CREATE ROLE <name>` fails fast with an explicit error (`create_role_or_replace` is used for `--api-keys-file` startup loading), and all SQL DDL / admin endpoints record the real authenticated `actor` in `AuditLogger` via `AuditActorGuard`.
- **Atomic Tenant Write-Scope RLS Validation (Spans, Scores & Coordinator Pre-Quorum):** Enforced across `POST /api/v1/spans`, `POST /api/v1/spans/batch`, `POST /api/v1/scores`, OTLP `POST /v1/traces`, ClickHouse HTTP & Native TCP `INSERT`s, and the **Coordinator (`--api-keys-file`) pre-quorum** before Multi-Raft replication — rejecting cross-tenant spoofing with HTTP `403 PermissionDenied` (or ClickHouse `Code: 497`) and auto-stamping missing/empty tenant scope fields from active RLS policies.

---

## 3. Cloud KMS Envelope Encryption & Atomic Rotation

TrajectDB wraps per-domain 256-bit Data Encryption Keys (DEKs) via an external Cloud KMS (`KmsEnvelopeManager`), persists encrypted DEK envelopes atomically to `<data_dir>/kms/envelopes.json`, caches unwrapped DEKs in memory up to `--kms-cache-ttl-secs`, and seals all WAL frames, `.tseg` segments, and Merkle chunks with **NIST SP 800-38D AES-256-GCM (`TAE2`)**.

### Supported KMS Providers (`--kms-provider` / `TRAJECTDB_KMS_PROVIDER`)

| Provider | CLI Value | Protocol / Endpoint | Required Auth Env Vars |
| :--- | :---: | :--- | :--- |
| **AWS KMS** | `aws` (`aws_kms`) | Native AWS SigV4 (`TrentService.GenerateDataKey` / `Decrypt`, default `https://kms.<region>.amazonaws.com`) | `TRAJECTDB_KMS_AWS_ACCESS_KEY` (or `AWS_ACCESS_KEY_ID`), `TRAJECTDB_KMS_AWS_SECRET_KEY` (or `AWS_SECRET_ACCESS_KEY`), optional `AWS_SESSION_TOKEN` & `TRAJECTDB_KMS_AWS_REGION`/`AWS_REGION` |
| **GCP Cloud KMS** | `gcp` (`gcp_kms`) | Cloud KMS REST v1 (`:encrypt` / `:decrypt`, default `https://cloudkms.googleapis.com`) | `TRAJECTDB_KMS_GCP_TOKEN` (OAuth2 bearer token); `--kms-key-id` set to full `projects/.../cryptoKeys/...` resource |
| **HashiCorp Vault Transit** | `vault` (`vault_transit`) | Vault HTTP/TLS Transit API (`/v1/{mount}/encrypt\|decrypt/{key}`) | `TRAJECTDB_KMS_VAULT_TOKEN` (or `VAULT_TOKEN`), `--kms-endpoint` (or `TRAJECTDB_KMS_VAULT_ADDR` / `VAULT_ADDR`), optional `TRAJECTDB_KMS_VAULT_MOUNT` (default `transit`) & `VAULT_NAMESPACE` |
| **Local KMS** | `local` | HKDF-SHA256 + AES-256-GCM local master key wrapping (dev / air-gapped) | `--kms-local-secret` or `TRAJECTDB_KMS_LOCAL_SECRET` |

Additional KMS transport flags:
- `--kms-key-id ID` (`TRAJECTDB_KMS_KEY_ID`, default `trajectdb-master`)
- `--kms-endpoint URL` (`TRAJECTDB_KMS_ENDPOINT`)
- `--kms-cache-ttl-secs N` (`TRAJECTDB_KMS_CACHE_TTL_SECS`)
- `--kms-ca-cert`, `--kms-client-cert`, `--kms-client-key` (`TRAJECTDB_KMS_CA_CERT` / `CLIENT_CERT` / `CLIENT_KEY`) for private CA / mTLS KMS endpoints.

> **KMS Transport Hardening:** All KMS HTTP clients enforce unified connect/read deadlines (`TcpStream::connect_timeout`), a strict `1 MiB` response/chunk cap (`PayloadTooLarge`), and reject CR/LF control characters and path traversal (`..`, `?`, `#`, `%`, `\`) in endpoints, headers, mounts, and key IDs.

### Atomic Live KMS Key Rotation (`POST /api/v1/security/kms/rotate`)

Rotate to a fresh DEK version live without restarting shards:

```bash
curl -s -X POST https://trajectdb:4318/api/v1/security/kms/rotate \
  -H 'Authorization: Bearer <admin-api-key>'
```

**Atomicity & Fail-Closed Guarantees:**
1. If no `KmsEnvelopeManager` is attached, rotation **fails closed** (logs a `"deny"` audit event and returns an error — never synthesizes an ephemeral RAM key!).
2. `rotate_active_key` wraps the new DEK via the configured KMS provider and **atomically persists `kms/envelopes.json` to disk BEFORE mutating in-memory `KeyRing`** — rolling back disk state automatically if in-memory activation fails.
3. On restart, `bootstrap_keyring` validates `active_kid` exists and activates it last so `KeyRing::active_kid()` always matches the durable envelope manifest while older `kid` envelopes remain available to decrypt historical `.tseg`/WAL data.

---

## 4. Tenant-Scoped Blob & Media ACLs (Cross-Tenant Dedup + 403 Isolation)

TrajectDB stores content-addressed multimodal blobs (`POST /api/v1/blobs`), lossless raw images (`POST /api/v1/media/image`), and trace media (`POST /api/v1/media`) in a shared BLAKE3 Merkle-DAG so identical FastCDC chunks and visual frames deduplicate globally.

To prevent cross-tenant oracle leaks without sacrificing deduplication, `MediaAclStore` (`src/security/enterprise.rs`) persists an atomic **`<data_dir>/media_acl.json`** mapping `media_hash -> HashSet<tenant_scope>`:

- When Tenant A uploads a blob or raw image, its `tenant_scope` is authorized on that `blob_hash` / `media_hash`.
- If Tenant B later uploads byte-identical data, physical FastCDC chunks deduplicate on disk while Tenant B is also granted ACL access to that hash.
- If Tenant C attempts `GET /api/v1/blobs/{hash}` or `GET /api/v1/media/image/{hash}` — or passes Tenant A's `prev_frame_hash` as a temporal delta base without owning it — TrajectDB **fails closed with HTTP `403 Forbidden`** and records an audit denial event!

---

## 5. Tamper-Evident BLAKE3 Hash-Chained SIEM Audit Log

Every security-relevant action (authentication, RBAC/RLS enforcement, SQL queries, mutations, DDL, KMS rotations, OIDC updates, GDPR erasures, and denied requests) is recorded in a cryptographic hash-chained JSONL log (`<data_dir>/audit/siem_audit.jsonl`, configurable via `--audit-log-path` / `TRAJECTDB_AUDIT_LOG_PATH`):

- **BLAKE3-256 Chain:** Each record `seq` hashes `(prev_hash || length-prefixed canonical fields)` starting from genesis `0000...0000` under a serialized mutex. Modifying, deleting, or reordering **even 1 byte** breaks every downstream hash.
- **Two-Tier Durability Without Sacrificing Read Speed:**
  - **Synchronous `sync_data()` (`log_event`):** Mandatory for ALL mutations, DDL, RBAC/policy changes, auth events, KMS rotations, GDPR deletes, and denied operations.
  - **Buffered Atomic Flush (`log_event_buffered`):** Used exclusively for AST-verified read-only `SELECT`s (`is_pure_select_stmt`), maintaining the exact mutex-serialized BLAKE3 chain with single-`write_all` + `flush` so sub-millisecond point/filter SQL reads retain `~0.2–0.4 ms` latency!

### Querying SIEM Audit Logs (JSON & ArcSight/Splunk/Datadog CEF)

Admin-only endpoints:

```bash
# 1. Fetch recent audit events as structured JSON (filterable by ?action= and ?limit=1..10000)
curl -s "https://trajectdb:4318/api/v1/audit/logs?limit=50&action=kms_rotate" \
  -H 'Authorization: Bearer <admin-api-key>'

# 2. Export directly in ArcSight / Splunk / Datadog Common Event Format (CEF)
curl -s "https://trajectdb:4318/api/v1/audit/logs?limit=200&format=cef" \
  -H 'Authorization: Bearer <admin-api-key>'

# 3. Cryptographically verify the entire BLAKE3 hash chain end-to-end
curl -s "https://trajectdb:4318/api/v1/audit/verify" \
  -H 'Authorization: Bearer <admin-api-key>'
# -> {"valid":true,"entries_verified":1420,"head_hash":"...","first_corrupt_seq":null}
```

---

## 6. Inter-Shard, Gather/Shuffle & Multi-Raft mTLS Isolation

TrajectDB supports strict mutual TLS (`TlsClientConfig::from_mtls_pem_files` / `connect_tls_client` in `src/crypto/tls.rs`) across all internal cluster hops:

| Trust Domain | Purpose | Recommended Secret / Flag |
| :--- | :--- | :--- |
| **Public Ingress TLS** | External HTTPS / OTLP / PGwire clients | `--tls-cert`, `--tls-key` (`tls.existingSecret`) |
| **Shard Mesh & Shuffle mTLS** | Coordinator ↔ Shard HTTP, Arrow IPC `ShuffleExchange` (`POST /api/v1/internal/shuffle`) | `--shard-ca`, `--shard-client-cert`, `--shard-client-key` (`meshTls.existingSecret`) |
| **Multi-Raft Peer mTLS** | Per-shard quorum `RequestVote` / `AppendEntries` / `InstallSnapshot` + exact DNS SAN verification | `--peer-ca`, `--peer-client-cert`, `--peer-client-key` (`raft.tls.existingSecret`) |
| **Raft Topology Client mTLS** | Read-only coordinator `/topology` polling (cannot forge Raft votes) | `--raft-ca`, `--raft-client-cert`, `--raft-client-key` (`raft.tls.clientSecret`) |

---

## 7. Startup Crypto Power-On Self-Tests (POST), Signed Compliance Evidence & Continuous Fuzzing

- **Fail-Closed 11-Engine Crypto POST (`--run-crypto-post` / `src/security/compliance.rs`):** Runs 124 deterministic KAT and negative-tamper self-tests across all 11 pure-Rust cryptographic primitives (`ML-KEM-768`, `ML-DSA-65`, `Ed25519`, `X25519`, `AES-256-GCM`, `XChaCha20-Poly1305`, `BLAKE3`, `SHA-256/512`, `SHA3/SHAKE`, `P-256`, `P-384`) before opening traffic.
- **Offline-Verifiable Post-Quantum Compliance Evidence Bundle:** SQL `VERIFY COMPLIANCE`, HTTP `GET /api/v1/security/compliance-report`, MCP `verify_compliance`, and CLI `trajectdb verify-compliance --bundle ... --public-key ...` generate and offline-verify a dual-signed (`ML-DSA-65 + Ed25519`) evidence bundle covering active cipher suites, POST status, SIEM audit chain integrity, and zero-secret offline attestation.
- **Tenant Geo-Residency Fencing & PQ-mTLS WAN Replication:** `SET GEO RESIDENCY POLICY FOR '<tenant>' REGIONS (...) STRICT` fail-closes writes and cross-region async WAN WAL shipping (`TWAN01` with HLC/LWW convergence) whenever a tenant is not authorized for the target region.
- **Structured Fuzzing:** 8 standalone `libFuzzer` targets (`fuzz/fuzz_targets/`) covering SQL/ATQL, ClickHouse TCP, PGwire, `.tseg`/`.ctseg` codecs, KMIP TTLV, GOP video `fMP4`, TEE attestation, and PQ proofs — plus 16,048 deterministic structured fuzz inputs verified on every CI run.
