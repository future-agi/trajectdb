# Backup, Restore & Point-in-Time Recovery (PITR)

TrajectDB delivers **unified, atomic, BLAKE3-256 verified hot backups** (`BACKUP TO` / `RESTORE FROM` SQL and `trajectdb backup` / `verify-backup` / `restore` CLI), **deterministic WAL Point-in-Time Recovery (PITR)** to an exact Log Sequence Number (`LSN`), **sequential WORM `.ttape` cold archives**, **Cloud KMS envelope encryption with live rotation**, and **zero-disk Stateless S3 disaster recovery**.

> For KMS provider setup (AWS KMS, GCP Cloud KMS, HashiCorp Vault Transit, Local KMS) and SIEM audit chain verification, see [Enterprise Security](enterprise-security.md).

---

## 1. Unified Backup & Recovery Architecture

```mermaid
flowchart LR
    Node["Live TrajectDB Node"] --> Flush["1. Atomic Pre-Snapshot Flush\ndb.flush() +\ncustom_tables.flush_all() +\nmv_catalog.flush()"]
    Flush --> ReadLock["2. Acquire Read Lock\nConsistent Point-in-Time View"]
    ReadLock --> Copy["3. Copy All Stores +\nCompute BLAKE3-256 per File\n(.restore.tmp -> sync_data -> rename)"]
    Copy --> Manifest["4. Commit BACKUP_MANIFEST.json\n(format: trajectdb_backup_v1)\nPrune Stale Backup Files"]
    Manifest --> Verify["5. trajectdb verify-backup\nRe-Hash Every File vs Manifest"]
    Verify --> Offbox["Off-Box S3 / GCS / WORM .ttape"]
    Offbox --> Restore["6. trajectdb restore\nPre-Mutation Full Verify ->\nAtomic Write -> Stale-File Cleanup"]
    Restore --> PITR["Optional: RESTORE PITR\nReplay wal_archive/ + wal/\nUp to Exact target_lsn"]
```

---

## 2. What Gets Snapshotted Atomically

When `db.backup_to(dst)` runs (via SQL `BACKUP TO`, HTTP/CLI `trajectdb backup --url`, or offline `trajectdb backup --data-dir`), TrajectDB flushes `spans`/WAL, all custom `.ctseg` tables, and all incremental Materialized View checkpoints, acquires a consistent read guard, and recursively snapshots **every durable store** under `data_dir`:

| Relative Path in Backup | Contents Captured |
| :--- | :--- |
| `MANIFEST` | Active columnar segment catalog and `flushed_lsn` watermark |
| `wal/*`, `wal_archive/*` | Active and archived CRC32C/AEAD-encrypted Write-Ahead Log segments |
| `segments/*.tseg`, `*.tidx`, `*.tdv` | Immutable columnar span segments, FST full-text indexes, and Roaring deletion vectors |
| `chunks/*.pak`, `chunks/dag_nodes.log` | Content-addressed Merkle-DAG prompt/multimodal packfiles and DAG node log |
| `indexes/fulltext.tidx`, `indexes/vectors.thnsw` | Secondary BM25 full-text and HNSW vector indexes |
| `eval_lsm/*.tsst` | Eval scores, human annotations, bi-temporal memories, RBAC roles/policies, and triggers |
| `custom_tables/catalog.json`, `custom_tables/<table>/*.ctseg`, `manifest.json`, `*.snap`, `*.wal` | All user-created ClickHouse-compatible tables, evolved schemas, disk-paged `.ctseg` parts, and custom-table WAL/snapshots |
| `mv_catalog.json`, `mv_states/*.bin`, `mv_states/*.wal` | Incremental `AggregatingMergeTree` Materialized View definitions, checkpoints, and delta WALs |
| `dictionaries/*.json` | Persisted ClickHouse-compatible dictionary schemas and metadata |
| `builtin_schema_extensions.json` | Online `ALTER TABLE spans\|scores` typed column extensions |
| `schema_migrations.json` | Applied migration versions, BLAKE3 checksums, timestamps, and statement counts |
| `databases.json` | Persisted database catalog (`default`, `system`, and user-created databases) |
| `kms/envelopes.json` | Wrapped Cloud KMS DEK envelopes (never plaintext KEKs!) |
| `media_acl.json`, `audit/siem_audit.jsonl` | Tenant media/blob ACLs and BLAKE3 hash-chained SIEM audit log |
| `TIER_MANIFEST.json` | Hot/Warm/Cold/Tape segment placement records and retention policy |
| `BACKUP_MANIFEST.json` | Canonical `trajectdb_backup_v1` JSON manifest listing `files_count`, `total_bytes`, `created_ns`, and per-file `{path, size, blake3}` |

!!! note "Excluded Transient Files"
    `create_backup` automatically skips transient lock and temporary files (`*.tmp`, `*.restore.tmp`, `*.lock`, `.DS_Store`, and any nested destination directory if the backup path overlaps).

---

## 3. Taking, Verifying & Restoring Backups

### SQL Interface (`BACKUP TO` / `RESTORE FROM`)

```sql
-- Take a hot consistent BLAKE3-verified backup of the live node
BACKUP TO '/mnt/backups/trajectdb/2026-12-01T0200Z';

-- Verify and restore a backup into a clean target data directory
RESTORE FROM '/mnt/backups/trajectdb/2026-12-01T0200Z' TO '/var/lib/trajectdb_restored';
```

### CLI Interface (`trajectdb backup` / `verify-backup` / `restore`)

```bash
# 1a. Online hot backup against a running server (flushes all stores atomically)
trajectdb backup \
  --url https://trajectdb.internal:4318 \
  --api-key "${TRAJECTDB_API_KEY}" \
  --out /mnt/backups/trajectdb/2026-12-01T0200Z

# 1b. Offline cold backup directly from a stopped NVMe data directory
trajectdb backup \
  --data-dir /var/lib/trajectdb \
  --out /mnt/backups/trajectdb/2026-12-01T0200Z

# 2. Independent cryptographic verification (re-hashes every file with BLAKE3-256)
trajectdb verify-backup --backup /mnt/backups/trajectdb/2026-12-01T0200Z

# 3. Restore into a fresh (or existing) target directory (stop target node first!)
systemctl stop trajectdb
trajectdb restore \
  --backup /mnt/backups/trajectdb/2026-12-01T0200Z \
  --data-dir /var/lib/trajectdb
systemctl start trajectdb

# 4. Post-restore smoke verification
trajectdb doctor --url https://trajectdb.internal:4318 --api-key "${TRAJECTDB_API_KEY}"
```

### Pre-Mutation Verification & Stale-File Cleanup Guarantees

`restore_backup` (`src/storage/backup.rs`) enforces strict safety invariants before modifying a single byte in `target_dir`:

1. **Full Pre-Mutation BLAKE3 Verification:** Calls `verify_backup(backup_dir)` completely before touching `target_dir`. Validates `BACKUP_MANIFEST.json` existence, `files_count` equality, duplicate-path absence, path-traversal safety (rejecting `..`, leading `/` or `\`, or `\0`), exact byte size, and exact 64-hex-char BLAKE3-256 digest for **every** file. A single flipped bit or missing file aborts immediately with `ERR_CORRUPTION` leaving `target_dir` untouched.
2. **Crash-Safe Atomic File Replacement:** Every restored file is written to `<dst>.restore.tmp`, flushed with `sync_data()`, and atomically renamed into place, followed by directory `sync_all()`.
3. **Stale-File & Stale-Object Cleanup:** After restoring every file in the manifest, `restore_backup` scans `target_dir` recursively and removes any stale file absent from the backup manifest (including tables dropped after the backup under `custom_tables/`, deleted MVs under `mv_states/`, deleted dictionaries under `dictionaries/`, and newer WAL/segment files), then prunes empty subdirectories. Deleted objects never linger or resurrect after restore.

### `BACKUP_MANIFEST.json` Schema (`trajectdb_backup_v1`)

Every completed backup commits a canonical JSON manifest atomically via `BACKUP_MANIFEST.json.tmp` + `sync_data()` + `rename()`:

```json
{
  "created_ns": 1764554400123456789,
  "files": [
    {
      "blake3": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "path": "MANIFEST",
      "size": 48
    },
    {
      "blake3": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      "path": "custom_tables/trace_sessions/seg_000001.ctseg",
      "size": 1048576
    },
    {
      "blake3": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "path": "schema_migrations.json",
      "size": 6842
    }
  ],
  "files_count": 3,
  "format": "trajectdb_backup_v1",
  "total_bytes": 1055466
}
```

### Automated Nightly Off-Box Backup Pipeline

Combine `trajectdb backup` + `trajectdb verify-backup` with encrypted upload to a separate AWS/GCP account or immutable bucket:

```bash
#!/usr/bin/env bash
set -euo pipefail

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
STAGE_DIR="/mnt/backup-staging/trajectdb-${STAMP}"

trajectdb backup \
  --url "https://trajectdb.internal:4318" \
  --api-key "${TRAJECTDB_ADMIN_KEY}" \
  --out "${STAGE_DIR}"

# Fail immediately if any single byte fails BLAKE3-256 verification
trajectdb verify-backup --backup "${STAGE_DIR}"

# Sync verified snapshot off-box to a versioned DR bucket
aws s3 sync "${STAGE_DIR}" "s3://trajectdb-dr-backups/prod/${STAMP}/" --only-show-errors
rm -rf "${STAGE_DIR}"
```

---

## 4. WAL Point-in-Time Recovery (PITR)

When `--wal-fsync-every 1` (the durable `SyncMode::Always` default) is enabled, every committed write increments the monotonic Log Sequence Number (`trajectdb_wal_last_lsn`) in `wal/`, and flushed WAL segments automatically rotate into `<data_dir>/wal_archive/`.

### How `RESTORE PITR` Works

`TrajectDb::restore_pitr(source_dir, target_dir, target_lsn)` (and `restore_point_in_time_with_keyring` when KMS at-rest encryption is active):

1. Verifies that WAL history has not been pruned past `target_lsn` (fails closed with `"PITR unavailable: WAL history pruned up to LSN ..."` if required segments were removed).
2. Reads and verifies every CRC32C-framed (and optionally `TAE2` AEAD-decrypted) WAL record across `wal_archive/` and `wal/` where `entry.lsn <= target_lsn`.
3. Replays all state transitions cleanly into a fresh `target_dir`, stopping at the exact `target_lsn` boundary (e.g., immediately before an accidental `DELETE FROM spans` or faulty batch write).

### Step-by-Step Accidental Delete Recovery Runbook

Suppose an operator accidentally executes an unfiltered `DELETE` at 14:32 UTC and notices immediately:

```bash
# Step 1: Identify the clean LSN just prior to the accidental mutation from Prometheus
# or audit logs (e.g., trajectdb_wal_last_lsn at 14:31 UTC was 128500).
curl -sS "http://prometheus:9090/api/v1/query?query=trajectdb_wal_last_lsn&time=2026-12-01T14:31:00Z" | jq .

# Step 2: Execute deterministic PITR replay into a clean recovery directory
trajectdb query --url https://trajectdb.internal:4318 --api-key "${TRAJECTDB_API_KEY}" \
  "RESTORE PITR '/var/lib/trajectdb' TO '/var/lib/trajectdb_pitr_128500' LSN 128500"
```

SQL returns `(target_dir, target_lsn, wal_replayed)`. Next:

```bash
# Step 3: Validate the recovered directory offline before cutover
trajectdb scrub --data /var/lib/trajectdb_pitr_128500
trajectdb doctor --data-dir /var/lib/trajectdb_pitr_128500

# Step 4: Swap directories during a brief maintenance window and restart
systemctl stop trajectdb
mv /var/lib/trajectdb /var/lib/trajectdb_pre_pitr_$(date -u +%s)
mv /var/lib/trajectdb_pitr_128500 /var/lib/trajectdb
systemctl start trajectdb
```

!!! tip "Monitor `wal_archive/` Disk Usage"
    `wal_archive/` grows proportionally with write volume to enable PITR. Archive daily snapshots off-box and monitor `wal_archive/` alongside `trajectdb_columnar_disk_bytes` so local NVMe volumes never approach capacity (see [Troubleshooting](troubleshooting.md#42-disk-full-wal-growth-segment-bloat)).

---

## 5. Sequential WORM `.ttape` Cold Archives

For long-term regulatory retention (180+ days, Glacier Deep Archive, or immutable WORM object locks), TrajectDB packages cold segments and Merkle packfiles into sequential `.ttape` (`TTAP`) containers (`src/storage/tiering.rs`):

- **Binary Framing:** `[Magic "TTAP" 4B][Version u32][EntryCount u64]`, followed by per-entry `[PathLen varint][Path][BLAKE3 32B][RawLen u64][CompLen u32][LZ4 Payload][EntryCRC32C u32]`, closed by `[FullTapeCRC32C u32][Magic "TTAP" 4B]`.
- **Dual Integrity Verification:** `read_and_verify_tape_archive` checks the full-tape CRC32C, every entry's CRC32C, decompressed length, and every entry's BLAKE3-256 hash before extracting any file (with strict path-traversal rejection).
- **Restore from Tape:** `TrajectDb::restore_from_tape(tape_path)` verifies every byte and restores segments atomically via `.restore.tmp` + `sync_data()` + `rename()`.

---

## 6. Envelope KMS Encryption & Zero-Downtime Key Rotation

When at-rest encryption is enabled (`--kms-provider local|vault|aws|gcp` or `--kms-key-file`), every `.tseg`, `.tidx` (`TIXE`), `.pak`, `.wal`, and `.tsst` payload is encrypted with NIST **AES-256-GCM (`TAE2`)** using versioned Data Encryption Keys (DEKs) wrapped by your Cloud KMS Key Encryption Key (KEK).

### Live Zero-Downtime DEK Rotation

```bash
# Rotate active KMS envelope DEK (old_kid -> new_kid) with zero downtime
curl -sS -X POST https://trajectdb.internal:4318/api/v1/security/kms/rotate \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

What happens atomically on `POST /api/v1/security/kms/rotate`:

1. TrajectDB generates a fresh 256-bit DEK, wraps it via the configured persistent KMS provider (fails closed if no persistent KMS provider is configured — never synthesizes an ephemeral RAM master key), and persists `<data_dir>/kms/envelopes.json` atomically.
2. In `--stateless-s3` mode, TrajectDB immediately syncs `<prefix>/stateless_state/kms_envelopes.json` to object storage so sibling pods load the new key ID cleanly.
3. All new writes encrypt under `new_kid`, while historical segments decrypt transparently via `old_kid` in the `KeyRing` (re-encrypting lazily during background compaction or `OPTIMIZE TABLE`).
4. A tamper-evident `kms.rotate` event (`provider`, `key_id`, `old_kid -> new_kid`, `actor`) is appended to `audit/siem_audit.jsonl`.

!!! danger "Backup Key Custody Requirement"
    `BACKUP_MANIFEST.json` backs up wrapped `kms/envelopes.json`, **not** your cloud KEK or static `--kms-key-file`. Never destroy or revoke an old KMS KEK until all historical backups and `.ttape` archives encrypted with its wrapped DEKs have passed retention or been re-encrypted!

---

## 7. Stateless S3 Disaster Recovery (`--stateless-s3`)

In `--stateless-s3` mode, compute pods hold **zero durable local disk state**. All durable data lives in your object store bucket under `<prefix>/`:

| S3 Key Prefix | Contents |
| :--- | :--- |
| `<prefix>/stateless_manifests/v{ver:010}.json` + `CURRENT` | Immutable versioned full & delta manifests (full checkpoint every `64` versions by default) |
| `<prefix>/stateless_segments/*.tseg`, `*.tidx` | KMS-encrypted columnar micro-segments and FST inverted indexes |
| `<prefix>/stateless_state/kms_envelopes.json` | Cloud KMS wrapped DEK envelopes |
| `<prefix>/stateless_state/rbac_state.json` | RBAC roles, grants, and RLS policies |
| `<prefix>/stateless_state/scores_state.json` | Eval scores and human annotations |
| `<prefix>/stateless_state/builtin_schema_extensions.json` | `ALTER TABLE spans\|scores` column extensions |
| `<prefix>/stateless_state/catalog_bundle.json` | Custom `.ctseg` tables, Materialized Views, and Dictionaries |
| `<prefix>/stateless_state/schema_migrations.json`, `databases.json` | Applied SQL migrations and database registry |

### Recommended S3 Bucket DR Configuration

1. **Enable S3 Versioning** on the TrajectDB bucket so accidental overwrites or deletes of `stateless_state/*.json` or `stateless_manifests/*` remain recoverable.
2. **Enable Cross-Region Replication (CRR)** to a warm standby region bucket with matching KMS KEK access policies.
3. **Configure Object Lock / Lifecycle Rules** matching your `gcGraceSecs` (never set S3 lifecycle expiration shorter than `gcGraceSecs`, and keep noncurrent versions for at least 30 days).

### Recovering a Stateless S3 Cluster in a Secondary Region

1. Provision TrajectDB pods in the DR region pointing `--object-store` at the CRR replica bucket and the DR KMS key/IAM role (`IRSA`).
2. Confirm pods boot cleanly and pass `/readyz` (compute pods hydrate directly from `stateless_manifests/CURRENT` and `stateless_state/*` in seconds).
3. Run `trajectdb doctor --url ...` and `SELECT COUNT(*) FROM spans` / `SELECT COUNT(*) FROM system.migrations` to verify full hydration.
4. To roll back to an earlier point in time in S3, restore the previous version of `stateless_manifests/CURRENT` (and matching `stateless_state/*.json` versions) via S3 Versioning before starting DR pods.

---

## 8. RPO / RTO Targets & Quarterly DR Drill Checklist

### Recovery Objectives by Deployment Topology

| Topology | Typical RPO | Typical RTO | Primary Recovery Mechanism |
| :--- | :--- | :--- | :--- |
| **Single-Node NVMe + Daily Backup + WAL Archive** | `0` (local WAL PITR) / `< 24h` (off-box backup) | `5 – 20 min` | `trajectdb restore` + `RESTORE PITR ... LSN` |
| **3-Replica Multi-Raft Cluster** | `0` (synchronous Raft quorum) | `< 15 sec` (auto leader failover) / `5 – 15 min` (full region loss) | Automatic Raft failover; off-box BLAKE3 backup for region DR |
| **Stateless S3 (`--stateless-s3-durability sync`) + CRR** | `0` (same-region AZ loss) / `< 5 min` (CRR lag) | `< 30 sec` (pod reschedule) / `2 – 5 min` (DR region spin-up) | Ephemeral pod boot directly from S3 manifests + `stateless_state/` |

### Quarterly Disaster Recovery Drill Checklist

Execute this checklist in an isolated staging environment (never production!) every quarter and archive the signed output:

- [ ] **Snapshot Integrity:** Run `trajectdb verify-backup --backup <latest-offbox-snapshot>` and verify exit code `0` and expected `files_count`.
- [ ] **Tamper-Detection Negative Test:** Copy a snapshot to `/tmp/dr-tamper-test`, flip 1 byte in any `.tseg` or `MANIFEST`, and confirm `trajectdb verify-backup` and `trajectdb restore` both reject with `ERR_CORRUPTION`.
- [ ] **Clean-Directory Restore:** Run `trajectdb restore --backup <snapshot> --data-dir /tmp/dr-restore-clean` and boot an isolated `trajectdb serve` instance on loopback ports.
- [ ] **KMS Decrypt Verification:** Confirm encrypted segments, WAL, and Merkle chunks decrypt cleanly using the DR KMS role/key (including data written before the last `kms.rotate` event).
- [ ] **Schema & Row Equality:** Verify `SELECT COUNT(*) FROM spans`, `SELECT COUNT(*) FROM scores`, `SELECT COUNT(*) FROM system.migrations`, and row counts across all custom `.ctseg` tables, Materialized Views, and Dictionaries.
- [ ] **PITR Replay Drill:** Execute `RESTORE PITR` to a historical LSN and verify records after `target_lsn` are cleanly absent while records at or before `target_lsn` are intact.
- [ ] **Deep Scrub & Doctor:** Run `trajectdb scrub --data /tmp/dr-restore-clean` (`0` corruptions) and `trajectdb doctor` (`healthy: true`).
- [ ] **Record Actual RTO:** Log total elapsed minutes from drill start to passing `/readyz` and query smoke tests.

---

## Related Documentation

- [Maintenance & Compaction](maintenance-and-compaction.md) — Deep scrubbing, `.ttape` tiering, and `.tdv` reclamation
- [Enterprise Security](enterprise-security.md) — Cloud KMS configuration, OIDC SSO, and SIEM audit chains
- [Production Deployment](production-deployment.md) — Multi-Raft and Stateless S3 production topologies
- [Troubleshooting](troubleshooting.md) — Recovering from CRC32C/BLAKE3 corruption or Multi-Raft quorum loss
