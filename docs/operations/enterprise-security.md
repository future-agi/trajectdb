# Enterprise Security & Cryptography

TrajectDB ships an **enterprise security and compliance suite** (`src/security/enterprise.rs`, `src/security/mod.rs`, `src/crypto/tls.rs`, `src/crypto/aead.rs`) covering:

1. **OIDC / JWT Single Sign-On (RS256-2048+ & HS256)** with strict explicit role allowlists and automatic tenant Row-Level Security (RLS)
2. **Indexed BLAKE3 Auth Cache, Per-Session `SET ROLE`, ClickHouse Native TCP Live Per-Query Re-Auth & Cross-Tenant `SpanLwwKey` / Write-Scope RLS** across native spans, OTLP, ClickHouse HTTP, ClickHouse Native TCP (`:9000`), MVs, Dictionaries, and Custom Tables
3. **Cloud KMS Envelope Encryption** (AWS KMS SigV4, GCP Cloud KMS v1, HashiCorp Vault Transit, and `LocalKmsProvider`) with atomic zero-downtime key rotation and S3-persisted `kms_envelopes.json` in `--stateless-s3` mode
4. **Tenant-Scoped Blob & Media ACLs** preserving cross-tenant FastCDC/image deduplication with fail-closed `403` isolation
5. **HMAC-SHA256 Hash-Chained SIEM Audit Logging** (JSONL + ArcSight/Splunk/Datadog CEF) with real caller `actor` attribution, an HMAC-protected checkpoint and chain verification, which detect edits made without the ledger's MAC key (see the [limits](#siem-log-growth-and-archival))
6. **Isolated Public TLS 1.3 (HTTP/gRPC/PGwire/ClickHouse TCP) & Inter-Shard / Multi-Raft mTLS** across public ingress, internal shard gather/shuffle mesh, and Raft consensus

The [default full build](https://github.com/future-agi/trajectdb/blob/main/Cargo.toml) uses `aes-gcm`, `hkdf`, `sha2` and `rustls` with the `ring` provider. Consult the build manifest and lockfile for the dependency set. Keep API keys out of shell history and process arguments. See [key management](key-management.md) and [Helm trust domains](kubernetes.md#secret-inventory).

<!-- illustrative -->
```mermaid
flowchart TB
    Client["Client / BI Tool / Agent\nBearer OIDC JWT or API Key"] --> Auth["Fail-Closed Auth Layer\nRS256-2048+ / HS256 OIDC Verifier\nStrict admin_roles & write_roles Allowlists"]
    Auth --> RBAC["RBAC + Auto-Tenant RLS (table='*')\n+ Tenant Media/Blob ACLs (media_acl.json)"]
    RBAC --> Engine["TrajectDB Shard / Coordinator\nInter-Shard mTLS (Shuffle & Multi-Raft)"]
    Engine --> KMS["Cloud KMS Envelope Manager\nAWS KMS SigV4 | GCP KMS | Vault Transit | LocalKms\nAtomic kms/envelopes.json + TAE2 AES-256-GCM"]
    Auth --> Audit["SIEM Audit Log\nHMAC-SHA256 Chain + HMAC Checkpoint (siem_audit.jsonl)\nGET /api/v1/audit/logs (JSON/CEF) | /audit/verify"]
    Engine --> Audit
```

---

## 1. Pure-Rust OIDC / JWT Single Sign-On

TrajectDB validates RFC 7519 / RFC 7515 JWTs directly in pure Rust in the [identity verifier](https://github.com/future-agi/trajectdb/blob/main/src/security/enterprise.rs), which supports RS256 and HS256:

- **Algorithms:** Constant-time **HS256** and real **RS256** (pure-Rust BigUint Montgomery CIOS modular exponentiation + constant-time full-length PKCS#1 v1.5 SHA-256 DigestInfo verification, cross-verified bit-identically against OpenSSL RSA-2048).
- **RFC 7518 §3.3 Key Strength Enforcement:** RSA JWKs and signatures strictly require a **minimum 2048-bit modulus (`MIN_RSA_MODULUS_BYTES = 256`)** — weaker keys are hard-rejected.
- **Fail-Closed Validation:** Always rejects `alg: "none"`, algorithm confusion, tampered signatures, expired `exp`, future `nbf` (beyond configurable clock skew), wrong `iss`, and wrong `aud`.
- **Zero Implicit Privilege Escalation:**
  - Strict `role_claim` and `tenant_claim` lookup with **zero silent fallback** to alternate claim names.
  - If the JWT contains the claim named by `tenant_claim`, its value must be a non-blank JSON string, a signed 64-bit integer, or an array containing exactly one non-blank string. Strings are trimmed and integers use decimal notation, so `"1042"`, `1042` and `["1042"]` bind the same tenant. Other values, including `null`, `1042.0`, blank strings and multi-element arrays, are rejected (`403 Forbidden` over HTTP) even for allowlisted admins.
  - The case-insensitive **`admin_roles`** allowlist defaults to **empty** — no OIDC token can become admin/superuser unless explicitly allowlisted. An allowlisted role gets unrestricted admin access only when the configured tenant claim is absent. With a valid tenant claim it gets a tenant-scoped writer role, not admin or superuser access.
  - Explicit case-insensitive **`write_roles`** allowlist (default: **empty**). Tenant-scoped non-admin tokens with an unlisted OIDC role receive a dynamic read-only `oidc_*` role bound to their tenant RLS scope; any non-admin OIDC token **without** a tenant claim is rejected fail-closed (`403 Forbidden` on HTTP, ClickHouse `Code: 516` on Coordinator Native TCP, SQLSTATE `28P01` on Coordinator PGwire) even if its role name matches `write_roles` or a local RBAC role (OIDC tokens never inherit local RBAC roles by name).
  - Verified tenant claims automatically bind dynamic tenant RLS policies scoped to `table_name: "*"` (protecting both built-in telemetry tables and user-created SQL tables!).
- **Auth Gate Enforcement:** Configuring OIDC immediately sets `requires_auth() == true` across HTTP, ClickHouse TCP, gRPC, and PGwire (preventing unauthenticated fallbacks on OIDC-only deployments). Browser `Origin`/`Sec-Fetch-Site` checks and non-wildcard CORS protections run in every auth mode (including no-auth local mode). `Host` validation runs on loopback listeners in every auth mode and, when authentication is off, on every listener except health and metrics probes; an authenticated non-loopback listener checks `Host` only when `--allowed-hosts` is set.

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

### Live Admin OIDC Configuration API (`GET` / `POST /api/v1/security/oidc`) {#live-oidc-configuration}

Configure or rotate JWKS and explicit `admin_roles` / `write_roles` allowlists live (superuser-only). The curl examples on this page set `ADMIN_HEADERS` to the path of a protected file (mode `0600`) containing the single line `Authorization: Bearer <admin-api-key>`, so the key stays out of shell history and process arguments:

<!-- illustrative -->
```bash
curl -s -X POST https://trajectdb:4318/api/v1/security/oidc \
  -H "@${ADMIN_HEADERS:?}" \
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
  -H "@${ADMIN_HEADERS:?}"
```

Superusers inspect the settings with `GET /api/v1/security/oidc` and replace them with `POST /api/v1/security/oidc`. GET returns the redacted settings (`hs256_secret` and `oct` key material are never returned), `configured`, and `source`: `saved` when a live override is in force, `startup` when the `--oidc-*` flags or `TRAJECTDB_OIDC_*` variables are in force, or `none`. Verify the issuer, audience, signing keys and explicit roles on each node.

**Persistence and precedence**

- A POST body is a complete configuration. It replaces the previous settings: omitted fields take their defaults and nothing is merged.
- Before it answers `200`, the node saves the complete settings, including `hs256_secret` and `oct` key material:
  - by default in `<data-dir>/oidc_settings.bin`, written to a temporary file, synced and renamed into place, with owner-only (`0600`) permissions on Unix;
  - with `--stateless-s3`, in the object store at `<stateless prefix>/stateless_state/oidc_settings.bin`, next to `rbac_state.json`;
  - on an `--object-store-primary` writer, in the object store at `<object store prefix>/stateless_state/oidc_settings.bin`. Stateless readers of that prefix load the record from the same object.
- The record is encrypted with the TDE key ring when a key ring with an active master key is configured, and a locked key ring makes the POST fail. Without a key ring, settings that contain `hs256_secret` or `oct` keys are refused on an object store and on non-Unix hosts.
- If the save fails, the POST returns an error and the previous settings stay in force.
- When the node opens, a saved record takes precedence over the startup flags and variables. A record that cannot be read or decrypted stops the open with an error; the node does not fall back to the flags.
- POST `{"reset_to_startup":true}`, with no other field, to return to the startup settings. The node saves a reset record, so the startup settings also apply after a restart. The reset is refused when the node has no startup OIDC settings and no API keys.

**Readers and coordinators**

- Stateless readers refuse the POST with `403`. A reader loads the record saved on its prefix only when it opens that prefix and does not reload it while running. Restart the readers after every change: until then a running reader keeps the previous settings, including a rotated-out key.
- A POST sent to a coordinator is forwarded to every shard. When the coordinator was started with OIDC settings and every shard accepts the POST, the coordinator applies the same settings to the verifier that its ClickHouse Native TCP and PostgreSQL listeners use. It first saves them in `oidc_settings.bin` under `--state-dir` / `TRAJECTDB_STATE_DIR` (or `--raft-dir` / `TRAJECTDB_RAFT_DIR`), and that file takes precedence over its flags at the next start. Without one of those directories the coordinator keeps the change in memory only and uses its flags again after a restart. If the coordinator cannot save or apply its copy, it answers `500` (or `502` if it cannot parse a body the shards accepted) and keeps its previous settings while the shards keep the new ones; repeat the POST once the cause is fixed.
- A coordinator started without OIDC settings does not take them on from a POST; restart it with OIDC flags. Each coordinator replica holds its own copy, so send the POST to every replica. GET through a coordinator returns the first shard's settings.

---

## 2. Indexed Auth Cache, Per-Session `SET ROLE`, ClickHouse TCP Re-Auth & Tenant Isolation

TrajectDB hardens multi-tenant authentication, ClickHouse Native TCP sessions, catalog objects, and write isolation under high concurrency (`src/security/mod.rs`, `src/server/clickhouse_tcp.rs`, `src/engine.rs`, `src/server/routes.rs`):

- **Indexed BLAKE3 Auth Lookup (`AuthLookupCache`) & Default-Deny Table ACLs:** Uses fast domain-separated BLAKE3-256 key hashes (`hash_api_key_bytes` + constant-time `ct_bytes_eq`) stored in an indexed cache separate from the database lock — eliminating PBKDF2 latency on the HTTP/TCP auth hot path while keeping persisted SCRAM-SHA-256 verifiers for PGwire. Rebuilt atomically on `CREATE ROLE`, `DROP ROLE`, `GRANT`, `REVOKE`, `CREATE POLICY`/`DROP POLICY`, OIDC config updates, key changes, WAL replay, and persisted to `<prefix>/stateless_state/rbac_state.json` in `--stateless-s3` mode. Non-superuser roles created via SQL `CREATE ROLE` start with an empty `allowed_tables` set meaning **no tables granted** (fail-closed HTTP `403` / SQL `permission denied`), and revoking a role's last table grant returns it to zero table access; wildcard access requires an explicit `"*"` grant (`GRANT SELECT ON *` / `ALL`). Roles bootstrapped from `--api-keys-file` / `TRAJECTDB_API_KEYS` and OIDC tenant-scoped roles default to explicit `"*"` (to narrow them, first run `REVOKE SELECT ON * FROM <role>` then explicit `GRANT SELECT ON <table>`). Pre-v2 persisted roles without `"table_acl_v": 2` and with empty `allowed_tables` are migrated on decode to explicit `"*"` with a `[SECURITY WARNING]` logged once per role per process so existing deployments do not silently lose access.
- **Incremental tenant-scope onboarding:** The first sign-in for a new OIDC tenant scope takes the database write lock to record one dynamic `oidc_*` role and one RLS policy (persisted on writers, in memory on read-only readers), then adds both to the cache without a full rebuild. Later sign-ins for that scope use only the cache. WAL followers and PITR restores rebuild the cache once per replicated batch.
- **ClickHouse Native TCP Live Per-Query Re-Auth & TLS 1.3:** Every `Client::Query` on `--clickhouse-tcp-port` re-evaluates live RBAC/OIDC state so revoked keys, dropped roles, and policy updates take effect immediately on long-lived connections (returning ClickHouse `Code: 497` on denial, rejecting `Client::Data` blocks before draining when lacking `can_write`, never logging raw API keys to audit logs, and wrapping all sockets in `rustls` TLS 1.3 when `--tls-cert`/`--tls-key` are configured).
- **ClickHouse HTTP Auth Parity:** Accepts `Authorization: Bearer <key>`, **HTTP Basic Auth** (`user:key` or `key:`), and **`X-ClickHouse-User` / `X-ClickHouse-Key`** headers cleanly through the same auth & RBAC pipeline.
- **Per-Session `SET ROLE` Isolation:** Eliminates process-global active-role state; `SET ROLE` uses per-thread `thread_local!` storage keyed by `instance_id`, and stateless `query_as_role` / `query_in_session` executions never inherit or leak thread-local role state.
- **Server-Stamped RLS `SpanLwwKey`, Internal-Attribute Anti-Spoof & Tenant-Scoped Scores:** LWW deduplication, read-time dedup, local/stateless compaction, and tombstone watermarks key spans by `SpanLwwKey(lww_tenant_scope, trace_id, span_id, raw_span_id)`, where `lww_tenant_scope` prefers the server-stamped reserved `__trajectdb_rls_scope` (sorted `;`-delimited `col=val` from enforced write RLS, preserved across Multi-Raft log & snapshots, WAL follower, shard rebalance export/import, and geo-replication hops). Rollup views and the `tenant_id` of CDC sink records assign a span to a tenant with `routing_tenant()`: on a stamped span, the first `project_id`, `tenant_id`, `org_id` or `workspace_id` value bound in the stamp, else the span's first non-empty `project_id` > `tenant_id` > `org_id` > `workspace_id` attribute, else a bound `user_id`; on an unstamped span, that first non-empty attribute. Live ingest also feeds every span with a non-empty `routing_tenant()` into global (`tenant_id = ''`) rollup views; WAL replay at open picks the spans for that global feed by a non-empty bare `tenant_scope()` instead. Geo residency checks still compare against bare `tenant_scope()`, the first non-empty `project_id` > `tenant_id` > `org_id` > `workspace_id` attribute. Public ingest paths strip/reject client-supplied `__trajectdb_raw_*` and `__trajectdb_rls_scope` markers.
- **Custom Table, MV & Dictionary Security:** Enforces `owner_role`/`tenant_scope` access (`check_owner_access`), blocks shadowing reserved built-in tables, enforces per-dictionary & per-row tenant RLS on `dictGet*`/`dictHas`, and strictly gates `FILE` dictionary sources to **admins only** with canonicalized `allowed_file_dirs`, regular-file (`is_file()`) checks, and **`32 MiB` bounded off-lock reads**.
- **Strict `CREATE ROLE` Duplicate Guard, `--api-keys-file` Restart Safety & Real SIEM Actor Attribution:** Duplicate SQL `CREATE ROLE <name>` fails fast with an explicit error (`sync_cli_api_key_roles` reconciles `--api-keys-file` / `TRAJECTDB_API_KEYS` on boot and on `reader` remote SST refreshes), and all SQL DDL / admin endpoints record the real authenticated `actor` in `AuditLogger` via `AuditActorGuard`.
- **Atomic Tenant Write-Scope RLS Validation (Spans, Scores & Coordinator Pre-Quorum):** Enforced across `POST /api/v1/spans`, `POST /api/v1/spans/batch`, `POST /api/v1/scores`, OTLP `POST /v1/traces`, ClickHouse HTTP & Native TCP `INSERT`s, and the **Coordinator (`--api-keys-file`) pre-quorum** before Multi-Raft replication — rejecting cross-tenant spoofing with HTTP `403 PermissionDenied` (or ClickHouse `Code: 497`). For custom-table row ingestion, the stored value after column conversion must match an allowed policy value. Only omitted or `null` scope fields can be filled from a single allowed value. Blank strings are rejected, and roles with multiple allowed values must specify one.

---

## 3. Cloud KMS Envelope Encryption & Atomic Rotation

TrajectDB wraps 256-bit Data Encryption Keys (DEKs) via an external Cloud KMS (`KmsEnvelopeManager`), persists encrypted DEK envelopes atomically to `<data_dir>/kms/envelopes.json`, caches unwrapped DEKs in memory up to `--kms-cache-ttl-secs`, and seals WAL frames, `.tseg` segments, and Merkle chunks with **NIST SP 800-38D AES-256-GCM (`TAE2`)**.

[Provider setup](key-management.md#cloud-envelope-keys) is separate from the Helm static ring. The CLI uses a **static** `TRAJECTDB_KMS_GCP_TOKEN` for GCP KMS and static access keys for AWS KMS. It does not refresh the GCP token or obtain AWS KMS keys through IRSA. A running process can continue using data keys already unwrapped at boot while an expired credential prevents restart or rotation. Helm has no `kms.provider` setting.

### Plaintext storage metadata

Transparent data encryption (TDE) protects supported payloads. Anyone who can read the data directory or a backup may still see storage metadata. Examples include the following files when present.

| Path under the data directory | Visible information |
| --- | --- |
| `segments/MANIFEST` | Segment names, flush progress and cold object references |
| `TIER_MANIFEST.json` | Retention policy and per-segment file name, tier, time range, size, row count, cold object key and tape path |
| `wal_archive/ARCHIVE_INDEX` | Archived segment IDs and log sequence number ranges |
| `wal_archive/ARCHIVE_PRUNED_LSN` | Last pruned log position |
| `mv_watermark.lsn`, `score_mv_watermark.lsn`, `span_views.lsn` | Materialized view replay and rebuild positions |
| `custom_tables/<table>/`, `custom_tables/<table>.wal`, `custom_tables/<table>.snap` | Table names in directory and file paths |
| `databases.json` | Database names |
| `mv_states/<view>.bin`, `mv_states/<view>.wal`, `mv_states/<view>.seen.<n>.sst` | Materialized view names in file paths |
| `dictionaries/<name>.json` | Dictionary names in file paths |
| `audit/siem_audit.jsonl` (or the `--audit-log-path` file) | Every audit record in clear JSON: sequence, timestamp, actor, role, tenant, action, resource, outcome and chain hashes. TDE does not encrypt this file; its hash chain and MAC protect integrity only. |

In a backup, `BACKUP_MANIFEST.json` also lists the captured paths in plaintext. Keep sensitive values out of database, table, view and dictionary names. Restrict filesystem and backup access even when `SHOW ENCRYPTION STATUS` reports encrypted writers.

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

For a provider-backed node, rotate to a fresh DEK version live without restarting shards:

<!-- illustrative -->
```bash
curl -s -X POST https://trajectdb:4318/api/v1/security/kms/rotate \
  -H "@${ADMIN_HEADERS:?}"
```

Before rotating, validate provider access, preserve wrapped envelopes and confirm all other processes can read the new key. For a static ring use [staged distribution](key-management.md#rotate-a-static-ring-in-two-stages) instead.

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
- Media tracks (`POST /api/v1/media/tracks`) reject client-supplied `chunks`, `last_keyframe_hash` and `last_keyframe_dhash` with `403` on create and on owner re-POST, so a track's keyframe base only ever comes from its own appends. An owner re-POST only updates [track metadata](../guides/robotics-and-multimodal.md#media-track-metadata) and keeps the chunk list, keyframe and counters. Its reply to a non-admin caller reports the counters as zero and omits the keyframe fields, because the stored counters can include chunks that deduplicated against other tracks or tenants. For non-admin callers, the `POST /api/v1/media/tracks/{id}/chunks` reply reports `deduplicated: true` (with `stored_bytes: 0`) only when the chunk matches that track's own previous keyframe. A chunk that deduplicates against bytes stored by any other track or tenant is still stored once on disk, but the reply shows `deduplicated: false` and `stored_bytes` equal to the encoded payload length, exactly as for a first upload.

---

## 5. HMAC-SHA256 Hash-Chained SIEM Audit Log

Every security-relevant action (authentication, RBAC/RLS enforcement, SQL queries, mutations, DDL, KMS rotations, OIDC updates, GDPR erasures, and denied requests) is recorded in a cryptographic hash-chained JSONL log (`<data_dir>/audit/siem_audit.jsonl`, configurable via `--audit-log-path` / `TRAJECTDB_AUDIT_LOG_PATH`):

- **HMAC-SHA256 Chain:** Each record's hash is an HMAC-SHA256, under the ledger's [MAC key](#audit-mac-key), of `seq`, the timestamp and the length-prefixed `prev_hash`, actor, role, tenant, action, resource and outcome. The first record's `prev_hash` is all zeros (`0000...0000`), and records are appended under a serialized mutex. The checkpoint holds the entry count and head hash under its own HMAC. A change, deletion or reordering of a covered record made without the MAC key fails verification. These checks have limits: anyone who can read the MAC key, for example through access to the data directory, can rewrite the records and the checkpoint consistently; deleting the ledger and its anchor together starts a new chain at 0 entries; and trailing buffered reads past the last checkpoint can be removed unnoticed (see the [checkpoint window](#audit-checkpoint-window) and [log growth and archival](#siem-log-growth-and-archival)). Ship checkpoints to independent storage to keep evidence outside the data directory.
- **Two-Tier Durability Without Sacrificing Read Speed:**
  - **Synchronous `sync_data()` (`log_event`):** Used for mutations, DDL, RBAC/policy changes, auth events, KMS rotations, GDPR deletes, and denied operations while [`audit_fsync`](../reference/configuration.md) is on (the default). A mutation intent always synchronizes before the client mutation starts.
  - **Buffered Atomic Flush (`log_event_buffered`):** Used exclusively for AST-verified read-only `SELECT`s (`is_pure_select_stmt`), maintaining the same mutex-serialized HMAC-SHA256 chain so sub-millisecond point/filter SQL reads do not wait on a per-query fsync. Buffered records synchronize at least every 256 entries.

### Querying SIEM Audit Logs (JSON & ArcSight/Splunk/Datadog CEF) {#audit-export-pages}

Admin-only endpoints:

<!-- illustrative -->
```bash
# 1. Fetch recent audit events as structured JSON (filterable by ?action= prefix and ?limit=1..10000)
curl -s "https://trajectdb:4318/api/v1/audit/logs?limit=50&action=kms.rotate" \
  -H "@${ADMIN_HEADERS:?}"

# 2. Export directly in ArcSight / Splunk / Datadog Common Event Format (CEF)
curl -s "https://trajectdb:4318/api/v1/audit/logs?limit=200&format=cef" \
  -H "@${ADMIN_HEADERS:?}"

# 3. Verify every record's HMAC-SHA256 link and the checkpoint MAC end-to-end
curl -s "https://trajectdb:4318/api/v1/audit/verify" \
  -H "@${ADMIN_HEADERS:?}"
# -> {"append_failures_total":0,"first_corrupt_seq":null,"head_hash":"...","total_entries":1420,"valid":true}
```

Collect events through `GET /api/v1/audit/logs` and check `GET /api/v1/audit/verify`. Ship checkpoints independently to detect simultaneous rollback of the ledger and its local anchor.

### SIEM log growth and archival {#siem-log-growth-and-archival}

The [audit logger](https://github.com/future-agi/trajectdb/blob/main/src/security/enterprise.rs) appends JSONL to `<data_dir>/audit/siem_audit.jsonl` by default. A `trajectdb reader` with one prefix uses `<data_dir>/audit/siem_audit.jsonl`. With several prefixes, each mounted shard keeps its own ledger at `<data_dir>/shard_<i>/audit/siem_audit.jsonl`, where `<i>` is the prefix's 0-based position in `--object-store-prefixes`. Without `--data`, `<data_dir>` is `trajectdb_reader_<node_id>` under the OS temporary directory, so the ledger lasts only as long as that directory (the Helm reader mounts `/tmp` as a pod `emptyDir`). With `--audit-log-path`, every shard in the reader process appends to one hash chain in that file. The ledger is locked to that process, and a second process opening it fails with an 'audit ledger ... is locked' error. There is **no automatic rotation or size cap**. Track bytes per day, free capacity and verification time. Normal startup uses an authenticated checkpoint and surfaces any anchor/MAC mismatch via `checkpoint_problem` on `GET /api/v1/audit/verify`; if a checkpoint is missing, opening can read the entire file and a non-empty unanchored log is suspect. With [`audit_fsync`](../reference/configuration.md) on (the default), mutating, auth, KMS, GDPR, and denied events synchronize and advance the checkpoint immediately; with it off, only [mutation intents](#audit-intent-outcome) do, and every other event follows the [read-outcome window](#audit-checkpoint-window). Successful read-only `SELECT` outcomes are buffered and synchronize at least every 256 buffered reads and on clean shutdown (`flush_checkpoint()`), so an ungraceful `SIGKILL` can leave up to 255 trailing read-only `SELECT` records unanchored (reopening rolls forward authenticated records, while offline truncation of that unsynced read tail is not caught without an external anchor). Anyone with read/write access to the data directory (including the local MAC key file, or companion files placed alongside a custom `--audit-log-path` whose parent directory is not `audit`) can rewrite history or delete both the ledger and anchor together to start at 0 entries; ship checkpoints to independent WORM/SIEM storage for external tamper resistance. Upgrading a legacy v1 ledger without a checkpoint blocks client mutations until you run `trajectdb audit-upgrade`. Verification walks the chain. Budget for both file growth and verification. The log is written as plaintext JSON even when TDE is on, and `SHOW ENCRYPTION STATUS` reports `audit_log` as not encrypted. Restrict access to it as you would to a backup.

### Intent and outcome records {#audit-intent-outcome}

Before a client mutation starts, the server appends a `mutation.intent` record with outcome `requested`, synchronizes it and advances the checkpoint, whatever `audit_fsync` is set to. Intents cover SQL statements that are not read-only (plus `COMMIT`), ClickHouse HTTP and Native TCP `INSERT`s, role creation and removal, grants, revokes, row-level security policy creation and removal, `--api-keys-file` role reconciliation that changes roles, KMS provider rotation, `CREATE`, `ROTATE` and `SHRED ENCRYPTION KEY`, GDPR user deletes, trace purges, OIDC settings changes, geo-residency policy changes and schema migrations. A schema migration takes one intent for the whole migration before its first statement runs: `POST /api/v1/admin/migrations/record` records `migration.record:<version>`, `POST /api/v1/admin/migrations/rollback` records `migration.rollback:<version>`, and `trajectdb migrate` against a local data directory records `migration.apply:<version>` for each pending file (against a server it calls the record endpoint). The statements inside a migration do not take their own intents. If the intent cannot be written, the mutation does not start and the call fails with `audit intent unavailable, mutation not started`. `POST /api/v1/query`, a ClickHouse HTTP `INSERT`, `POST /api/v1/security/kms/rotate` and the two migration endpoints return HTTP `500` in that case. Changes applied from a replicated log skip the intent, so a replica's ledger cannot refuse a committed entry before it runs. [Probe semantics](monitoring-and-alerts.md#probe-semantics) describes how the ledger degrades and recovers.

The outcome record written after a change commits is best-effort. If its append fails, the change stays committed and the call still reports success, because an error for a committed change could prompt an unsafe retry. There are two exceptions. `SHRED ENCRYPTION KEY` needs its `kms.crypto_erasure` record for the erasure receipt, so a failed append fails the statement and leaves the retirement pending until a retry completes it. When `--api-keys-file` reconciliation changes an existing role's `can_admin` or `is_superuser` flag, it records `rbac.cli_privileges_changed`, and a failed append fails the reconciliation after the role change has been applied. Every failed append, whether of an intent, an outcome, an auth event or a buffered read, adds 1 to `append_failures_total` in [`GET /api/v1/audit/verify`](#audit-verification). Standard error gets one line per failed outcome of a SQL statement, trace purge, OIDC change, geo-residency delete or PGwire sign-in. For any kind of append it also gets a running total at the 1st, 2nd, 4th, 8th and each later power-of-two failure.

### Audit action names for SQL, logins, purges and residency deletes {#audit-actions}

Each record has an `action` field. Match on it when you write SIEM rules. One operation can write several records under different actions. For example, a `PURGE TRACE` statement writes two `mutation.intent` records (one for the statement, one for the purge), one `trace.purge` record and one `sql.query` record, so count records per action.

| Action | Written when | `actor` | `resource` | `outcome` |
| --- | --- | --- | --- | --- |
| `sql.query` | Once per SQL statement run through the engine: HTTP `POST /api/v1/query`, PGwire, ClickHouse native TCP, Arrow Flight SQL and the MCP `trajectdb_query_sql` tool. ClickHouse `INSERT ... FORMAT` bodies over HTTP and native TCP data blocks also write one. | The authenticated caller | The statement, with secrets such as `API_KEY`, `WEBHOOK` and `FROM SECRET` values replaced by `'***REDACTED***'`, cut to 256 characters. A statement that does not parse is recorded as `[UNPARSEABLE SQL REDACTED]`. With PII redaction on, the PII-redacted text. | `allow`, `deny` (permission denied) or `error` |
| `mutation.intent` | Before a statement that is not read-only, or a `COMMIT`, starts, and before role, policy, KMS, GDPR erasure, trace purge, geo-residency and schema migration changes. A schema migration writes one record for the whole migration, not one per statement. If this record cannot be written, the operation does not start. It is not written while a node applies a Multi-Raft `ExecuteDdl`, `DeleteByFilter` or replicated HTTP write log entry. | The caller | The statement, as in `sql.query`, or the operation, for example `rbac.create_role`, `gdpr.delete`, `trace.purge`, `geo.residency.delete` or `migration.record:<version>` | `requested` |
| `auth.pgwire.success` | A PGwire login completes, in SCRAM-SHA-256 or cleartext mode | The role the login resolved to, or `admin` when it resolved to no role | `PGwire` | `allow` |
| `auth.pgwire.denied` | Each PGwire login that fails authentication, in SCRAM-SHA-256 or cleartext mode. The submitted user name and password are not recorded. | `unverified` | `28P01` | `deny` |
| `trace.purge` | `PURGE TRACE` on any SQL front end, and REST `DELETE /api/v1/traces/<id>`, including a REST refusal before the purge runs | The caller | The trace id | `allow`, `deny` or `error` |
| `trace.purge.apply` | A trace purge that runs while a node applies one of those Multi-Raft log entries or runs a schema migration statement | As for `trace.purge` | The trace id | As for `trace.purge` |
| `geo.residency.delete` | `DROP GEO RESIDENCY POLICY`, REST `DELETE /api/v1/cluster/geo/policies/<tenant>` and the MCP `manage_geo_residency` delete action | The caller | The tenant id as supplied | `allow`, `not_found` when no policy existed, `deny` or `error` |

A caller without superuser on REST `DELETE /api/v1/cluster/geo/policies/<tenant>` is refused before the delete runs and is recorded as `geo.policy.delete.denied`. Other actions include `auth.success` (API-key authentication on HTTP), `auth.denied` (a missing or invalid key on HTTP or ClickHouse native TCP), `auth.clickhouse_tcp.success`, `auth.oidc.success`, `auth.oidc.denied`, `rbac.change`, `gdpr.delete` and `geo.residency.set`.

### Checkpoint coverage of read outcomes {#audit-checkpoint-window}

Successful read-only query outcomes are buffered: they are appended without moving the authenticated checkpoint. The checkpoint covers them once 256 records lie past it, when the next mutation intent is written, when any other event is written while [`audit_fsync`](../reference/configuration.md) is on (the default), when `serve` or `reader` shuts down after `SIGTERM` or `SIGINT`, before an online backup, and when the ledger closes. A stop that skips all of these, such as `SIGKILL`, a crash or power loss, can leave up to 255 trailing successful read records outside the checkpoint. Those records can be lost. Removing them also leaves `GET /api/v1/audit/verify` at `valid: true` after restart, because reopening accepts every complete, authenticated record past the checkpoint. With `audit_fsync = false`, only mutation intents move the checkpoint immediately, and the same 256-record window applies to every other event.

### Audit MAC key source {#audit-mac-key}

Ledger entries and the checkpoint are authenticated with HMAC-SHA256. When `TrajectDb::open`, `serve` or `reader` opens a ledger, it takes the key from the first of these sources that applies:

1. An existing companion key file, `.<stem>_mac.key` next to the checkpoint (`.siem_audit_mac.key` in the data directory for the default path). It keeps being used when storage encryption is turned on or rotated later.
2. A key derived from `DbConfig::encryption_key`. The `trajectdb` CLI never sets this field; it configures a key ring instead. No key file is written.
3. If a checkpoint already exists and a key ring is configured, a key derived from the ring's key ID 1. This keeps a ledger started with `encryption_key` readable after that key is rotated. If the ring has no key ID 1, the open fails.
4. Otherwise, a new random key is written to the companion key file. If a checkpoint already exists, no replacement key is generated and the open fails with `audit MAC key unavailable for existing checkpoint; restore the original key source`.

`AuditLogger::open_with_key` uses a caller-supplied key as given, and otherwise the companion key file.

If the selected source yields a different key from the one that wrote the checkpoint, for example a different caller-supplied key passed to `AuditLogger::open_with_key`, the ledger file is left unchanged and the ledger opens in a degraded state instead of failing. `checkpoint_problem` reports `audit MAC key differs from checkpoint`, or `audit checkpoint MAC mismatch; check the original key source` for a checkpoint without a `key_id` field. A checkpoint edited without the key reports the same MAC mismatch under the original key. In either case `GET /api/v1/audit/verify` returns `valid: false`, `/readyz` returns `503`, every audit append fails, mutations that record an [audit intent](#audit-intent-outcome) fail with `audit intent unavailable, mutation not started`, and compliance reports and new erasure receipts are refused. The state persists until reopen: restore the original key source (or, for an edited checkpoint, the original checkpoint) and reopen.

### Compliance reports and erasure receipts {#audit-evidence-checks}

A compliance report (`VERIFY COMPLIANCE` or `GET /api/v1/security/compliance-report`) is signed only if the audit chain verifies when the report is issued, and it records `audit_chain_head_hash` and `audit_entries_count`. `trajectdb verify-compliance` and `verify_compliance_bundle` check only the signed bundle (self-test record, digest and signatures). They do not read the ledger, so truncating or rewriting the ledger later does not invalidate a report that was already issued. Erasure receipts are checked again on use: `PROVE ERASURE` and `VERIFY PROOF` require the audit tip recorded at shred time to still be in a verified chain, and otherwise refuse the receipt or report `audit_chain_valid: false`.

### Verify and archive the audit ledger {#audit-verification}

`GET /api/v1/audit/verify` returns HTTP 200 with `valid`, `total_entries`, `first_corrupt_seq`, `head_hash` and `append_failures_total`, plus `checkpoint_problem` while the ledger is degraded, and HTTP 500 if reading the ledger fails. A degraded ledger reports `valid: false`. `valid` covers only the records that reached the ledger, so once a transient fault clears it reports `true` again, although the events whose append failed are missing. `append_failures_total` counts the appends that failed since this process opened the ledger, as described in [intent and outcome records](#audit-intent-outcome). The count is held in memory, starts at 0 after a restart and does not go down when a fault clears. Treat any increase between two checks as missing audit records.

1. For archival, stop the writer and copy the complete log and matching anchor as a unit. Preserve the MAC key or the required encryption keys separately. For the default path the companion files are `.siem_audit_anchor.json` and, when used, `.siem_audit_mac.key` in the data directory.
2. Do not use copy-truncate, delete the anchor or rename only the active log. To start a new chain, archive and verify the complete old chain, record its final head externally and start with a distinct `--audit-log-path` **and filename stem**. Confirm the new anchor and successful verification after new events. Preserve the old history for independent checks. There is no automatic cryptographic link across chains.

---

## 6. Inter-Shard, Gather/Shuffle & Multi-Raft mTLS Isolation

TrajectDB supports strict mutual TLS (`TlsClientConfig::from_mtls_pem_files` / `connect_tls_client` in `src/crypto/tls.rs`) across all internal cluster hops:

| Trust domain | Purpose | Process and flags | Identity |
| --- | --- | --- | --- |
| Public ingress | External HTTPS / OTLP / PGwire clients | `coordinator --tls-cert --tls-key` | `tls.existingSecret` for external HTTPS and optional SQL ports |
| Shard HTTP | Coordinator ↔ Shard HTTP, Arrow IPC `ShuffleExchange` (`POST /api/v1/internal/shuffle`) | `coordinator --shard-ca --shard-client-cert --shard-client-key` | `meshTls.coordinatorSecret` for the client, `meshTls.existingSecret` on the shards |
| Data Multi-Raft | Per-shard quorum `RequestVote` / `AppendEntries` / `InstallSnapshot` + exact DNS SAN verification | `serve --multi-raft-bind --multi-raft-peers --multi-raft-ca --multi-raft-client-cert --multi-raft-client-key` with server TLS and `--tls-client-ca` | Per-pod mesh identities with exact DNS SANs. `--multi-raft-allowed-peers` supports explicit node bindings. A shared `--raft-peer-token` alone does not identify individual peers. |
| Topology Raft | Topology consensus between Raft peers | `raft --peer-ca --peer-client-cert --peer-client-key --verify-peer-identity` with server TLS and `--tls-client-ca` | `raft.tls.existingSecret` for peer leaves |
| Topology reader | Read-only coordinator `/topology` polling (cannot forge Raft votes) | `coordinator --raft-ca --raft-client-cert --raft-client-key` | `raft.tls.clientSecret` for the topology client |

---

## 7. Startup Crypto Power-On Self-Tests (POST), Signed Compliance Evidence & Continuous Fuzzing

- **Fail-Closed 11-Engine Crypto POST (`--run-crypto-post` / `src/security/compliance.rs`):** Runs deterministic KAT and negative-tamper self-tests across all 11 cryptographic engines (`ML-KEM-768`, `ML-DSA-65`, `Ed25519`, `X25519`, `AES-256-GCM`, `XChaCha20-Poly1305`, `BLAKE3`, `SHA-256/512`, `SHA3/SHAKE`, `P-256`, `P-384`) before opening WAL, segments or catalogs, and refuses to start if any check fails.
- **Offline-Verifiable Post-Quantum Compliance Evidence Bundle:** SQL `VERIFY COMPLIANCE`, HTTP `GET /api/v1/security/compliance-report`, MCP `verify_compliance`, and CLI `trajectdb verify-compliance --bundle ... --public-key ...` generate and offline-verify a dual-signed (`ML-DSA-65 + Ed25519`) evidence bundle covering active cipher suites, POST status, SIEM audit chain integrity, and zero-secret offline attestation. A valid signature does not establish regulatory compliance, and the bundle does not verify a hardware quote (see [hardware attestation scope](#hardware-attestation)).
- **Structured Fuzzing:** 10 standalone `libFuzzer` targets (`fuzz/fuzz_targets/`) covering SQL/ATQL, ClickHouse TCP, PGwire, `.tseg`/`.ctseg` codecs, KMIP TTLV, GOP video `fMP4`, TEE attestation, PQ proofs, JSON/protobuf decoding, and OTLP ingest, each run by the fuzz CI matrix.

### Verify compliance evidence

The CLI fetches signed evidence from a running node. Set `SHARD_URL` to its HTTPS base URL and `ADMIN_KEY_FILE` to a mounted admin key. Supply the issuing CA and client identity for an mTLS listener.

<!-- illustrative -->
```bash
trajectdb verify-compliance --url "${SHARD_URL:?}" \
  --api-key-file "${ADMIN_KEY_FILE:?}" --ca-cert "${MESH_DIR:?}/ca.crt" \
  --client-cert "$MESH_DIR/tls.crt" --client-key "$MESH_DIR/tls.key" \
  --fetch-attestation-key
```

### Hardware attestation scope {#hardware-attestation}

For independent signer verification, replace `--fetch-attestation-key` with `--public-key` and a trusted key file obtained separately. Fetching both the report and the key from the server checks consistency with that server's key. Self-tests do not scan dependency advisories. The historical `external_crypto_cves` field in version 1 evidence was hard-coded and cannot establish advisory status.

Intel TDX v4 and AMD SEV-SNP v2 quote parsing and verification exist only as a Rust library API (`src/security/tee_attestation.rs`). `serve`, the CLI, SQL, HTTP and MCP do not collect or verify hardware quotes. `TeeProvider` produces a bundle only from a pre-provisioned `QuoteFile`; the `/dev/tdx_guest` and `/dev/sev-guest` device providers return an error. Verification trusts a caller-pinned raw Intel PCK (P-256) or AMD VCEK (P-384) public key and does not validate an X.509 vendor certificate chain. `TrajectDb::set_tee_attestation_bundle` attaches a quote without verifying it, so `verify_compliance()` reports `tee_attestation_verified` as false. Rust callers that need a verified quote in a signed report call `TrajectDb::verify_compliance_with_tee(&policy, expected_nonce)` with a pinned platform key and a fresh nonce.

On a trusted local instance, save the response from `GET /api/v1/security/attestation-key` as `./attestation_pk.json`. Confirm the key with the operator before pinning it. Run `trajectdb verify-compliance --url http://127.0.0.1:4318 --public-key ./attestation_pk.json` to download the current report and check its signature locally. A valid signature does not establish regulatory compliance.

**Attestation keys without a KeyRing.** Without a master KeyRing, the proof HMAC key and the `ML-DSA-65 + Ed25519` signing key are generated in memory on first use and are never written to `kms/`. A restart generates new keys: `VERIFY PROOF` then reports `valid` as false for a receipt issued before the restart (for a trace proof, `merkle_path_valid` stays true), and the public key from `GET /api/v1/security/attestation-key` changes. With a master KeyRing, both keys are sealed in `kms/attestation.tae2` and `kms/attestation_pq.key` and survive restarts. A data directory that an earlier build used without a KeyRing can still hold plaintext `kms/attestation.key` and `kms/attestation_pq.key` files. Opening it without a KeyRing loads both keys and leaves the files in place, so receipts signed with them still verify. Backups skip `kms/attestation.key` and any `kms/attestation_pq.key` that is not sealed, but both files stay under the data directory. Opening that directory with a KeyRing configured fails. To seal the keys, open it without a KeyRing and enable TDE with the Rust API `TrajectDb::rotate_encryption_key`, which writes `kms/attestation.tae2`, deletes `kms/attestation.key` and replaces `kms/attestation_pq.key` with a sealed copy. Deleting both files instead discards the keys at the next restart, after which receipts they signed no longer verify.

## Tenant residency and WAN span replication {#configure-wan-span-replication}

Use `SET GEO RESIDENCY POLICY 'eu_enterprise' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE STRICT;` and inspect it with `SHOW GEO RESIDENCY POLICIES;`. Check each write and replication path before relying on regional restrictions.

With `--wan-bind` and `--wan-peers`, `serve` queues spans from the append-only ingest path (such as OTLP) for each peer. The queue is held in memory only. A span is dropped from it once every configured peer has batched it. Spans not yet shipped are lost on restart, and the queue grows for as long as a peer stays unreachable. A node started without `--wan-peers` queues nothing, and `serve` refuses to start when `--wan-peers` is set without `--wan-bind`. If queueing a batch fails, the ingest still succeeds and `serve` logs the error to stderr; spans from that batch may not reach peers. With `--wan-bind`, the node also records each span from that ingest path that it accepts for replication (even when no peer is configured) and each span it applies from a peer in an in-memory conflict-resolution table keyed by tenant and span. Nothing removes these entries while the process runs, so this memory grows with the number of distinct spans until restart. Writes through ClickHouse `INSERT INTO spans` and deletes (`delete_user_data`, trace purge, SQL `DELETE`) are not replicated to peers; apply them in each region.

A non-loopback `--wan-bind` starts only with an HMAC secret (`--wan-hmac-secret-file`, `--wan-hmac-secret` or their environment variables) or with dedicated WAN mutual TLS (`--wan-tls-client-ca`), unless `--allow-insecure-bind` is set. The HTTP `--tls-client-ca`, API keys and OIDC do not count. `--wan-tls-client-ca` needs a server certificate: `--wan-tls-cert` and `--wan-tls-key`, or `--tls-cert` and `--tls-key` when those are unset. The WAN listener then accepts only clients whose certificate is signed by that CA, and it checks the `source_region` that each TWAN01 frame claims against the DNS SANs on the client's leaf certificate. Without `--wan-allowed-peers`, one SAN must equal `<region>` or `wan.<region>`, for example `us-east-1` or `wan.us-east-1`. With `--wan-allowed-peers us-east-1=wan-us.example.internal,ap-south-1=wan-ap.example.internal`, that default rule no longer applies: a listed region is accepted only from its listed SAN, and frames that claim a region missing from the list are refused. An entry whose SAN contains `://` is matched against URI SANs instead, and an entry with an empty or wildcard SAN stops `serve` at startup. Without `--wan-tls-client-ca`, peers present no client certificate, so a node started with `--wan-allowed-peers` refuses every inbound frame. A refused frame gets a NACK (`accepted: false`) that carries the error, and it is not applied.

Outbound connections to `--wan-peers` use TLS only when the node has a WAN certificate (`--wan-tls-cert` and `--wan-tls-key`, falling back to `--tls-cert` and `--tls-key`) and a CA (`--wan-tls-client-ca`, or `--tls-client-ca` when no WAN CA is set). They then present that certificate as their client certificate, verify the peer's server certificate against that CA, and send `--wan-tls-server-name` as SNI (default `localhost`). Otherwise they use plain TCP with no client certificate, which a peer that requires WAN TLS does not accept. With WAN mutual TLS, each node's certificate must therefore be signed by the CA its peers trust, and carry both the SNI name its peers send and the SAN its peers expect for its region.

`serve` refuses a non-loopback `--wan-bind` unless an HMAC secret or dedicated WAN mutual TLS (`--wan-tls-client-ca`) is configured, or `--allow-insecure-bind` is set. The shared `--tls-client-ca` alone does not satisfy this check. Supply the HMAC secret with `--wan-hmac-secret-file`, `TRAJECTDB_WAN_HMAC_SECRET_FILE`, `TRAJECTDB_WAN_HMAC_SECRET` or `--wan-hmac-secret`; only the `--wan-hmac-secret` flag puts the secret in the process arguments. `serve` refuses to start when both flags are given, or when `--wan-hmac-secret` is given while `TRAJECTDB_WAN_HMAC_SECRET_FILE` is set. Otherwise a secret file takes precedence over a secret value, and a flag over its environment variable. Leading and trailing whitespace, including a final newline, is removed from the file contents and from the value. An empty file or flag value is refused, and an empty environment variable counts as unset. The frame key is derived from the trimmed secret, so every region must be given the same secret after trimming. Builds from development commit `4da7aedb6bca`, the first with `--wan-bind`, took the secret only from `--wan-hmac-secret` or `TRAJECTDB_WAN_HMAC_SECRET` and derived the key from that value without trimming. Before you upgrade regions from such a build, check that the secret has no leading or trailing whitespace. If it has, upgraded and older regions derive different keys and reject each other's frames, so first replace it on every region at once with a value that has none.

## Key derivation, retirement, and per-table write grants

- **Passphrase KDF:** Local KMS master passphrases, Apple Keychain passphrases (`TAKC2`), SQL `CREATE/ROTATE ENCRYPTION KEY ... FROM SECRET`, edge `set_encryption_passphrase` and the Rust flight-recorder `EdgeEncryptionKey::from_passphrase` derive 32-byte keys with PBKDF2-HMAC-SHA256 using at least 600,000 iterations; a lower round count passed to the edge derivation is raised to 600,000. The server-side paths use a per-key 16-byte OS CSPRNG salt. Legacy un-salted envelopes remain unwrap-only for migration. For `FROM SECRET` keys, the KDF id, iteration count and salt of each key version are sealed with that version in `kms/named_keys.tae2`; versions created before this record existed have none. Edge `set_encryption_passphrase` takes the salt from the caller (at least 16 bytes) and stores no KDF id in the edge file, so keep the salt with your application data. Edge data encrypted with a passphrase by a build that used iterated BLAKE3 does not open with the new derivation: in Rust, derive its key with `crypto::xchacha20::derive_edge_key_from_passphrase_legacy_blake3` and the same passphrase, salt and rounds (pass `0` for the old default of 100,000; the shorter salts those builds allowed are accepted), open it with the raw key, then call `set_encryption_passphrase` with a salt of at least 16 bytes to re-encrypt it. The C, C++, WASM, Swift and Android SDKs open encrypted edge data only with a raw key; their passphrase call re-keys a handle that is already open.
- **Named keys need a master KeyRing:** `CREATE ENCRYPTION KEY`, `ROTATE ENCRYPTION KEY` and `CREATE TABLE` with `ENCRYPTED` columns (and the matching Rust API calls) need a master KMS KeyRing configured with `--kms-key-file`, `--kms-key-env` or `--kms-provider`. Without one they fail with `PermissionDenied` instead of keeping key material only in memory, where it would not survive a restart.
- **Named-key retirement (`SHRED ENCRYPTION KEY` / `PROVE ERASURE`):** Shredding a named key persists a durable pending reservation before removing key material and reserves the key name against reuse across restarts. Pre-shred backups can retain sealed copies in `kms/named_keys.tae2` and externally held passphrases remain outside database control, so `PROVE ERASURE` reports GDPR Article 17 compliance as `partial` until backup expiry and external key governance are reconciled independently.
- **Audit ledger upgrades and recovery:** Use `trajectdb audit-upgrade` offline to attach a verified checkpoint to legacy v1 audit logs. Live opens fail closed on missing or mismatched checkpoints and reconcile interrupted crash tails against the last verified checkpoint. A running `serve` recovers from a transient audit I/O failure without a restart, while tampering and length changes stay latched; see the probe semantics in [monitoring and alerts](monitoring-and-alerts.md).
- **Per-table write grants (v3):** `GRANT WRITE` / `INSERT` / `UPDATE` / `DELETE` / `ALL ON <table>` grants SELECT and WRITE on that table, while `REVOKE WRITE ON <table>` revokes write access without removing SELECT or writes on other tables. Non-superuser `can_admin` roles still obey `allowed_tables` and explicit write exceptions. Rust API readers return `GrantedRole` (dereferencing to `RoleDef`); pass the complete `GrantedRole` back when updating roles so table grants and exceptions are preserved.
