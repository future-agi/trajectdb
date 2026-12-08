# Maintenance, Compaction & Integrity Verification

TrajectDB is engineered as a low-maintenance columnar and LSM storage engine with background compaction, O(1) Roaring deletion vectors, hardware-accelerated CRC32C/BLAKE3 bit-rot scrubbing, incremental Materialized View WAL checkpointing, and automated Hot-to-Cold storage tiering. This manual covers every maintenance subsystem, SQL command, CLI tool, and production cron schedule.

> For exact SQL grammar of `OPTIMIZE`, `VACUUM`, `CHECK TABLE`, and `SYSTEM` commands, see [Maintenance SQL Statements](../sql/statements-maintenance.md). For alert thresholds tied to compaction and scrubbing, see [Monitoring & Alerts](monitoring-and-alerts.md).

---

## 1. Storage & Maintenance Lifecycle Overview

```mermaid
flowchart TB
    Ingest["Live Writes\n(HTTP / OTLP / ClickHouse TCP / PGwire)"] --> WAL["CRC32C + TAE2 WAL\nwal/ -> wal_archive/"]
    Ingest --> Mem["MemTable\n(spans / scores / custom_tables)"]
    Mem -- "Flush" --> Hot["Hot Segments\nsegments/*.tseg + .tidx\ncustom_tables/*/*.ctseg\neval_lsm/*.tsst"]
    Delete["SQL DELETE / GDPR Purge"] --> TDV["O(1) Roaring .tdv Sidecar\n(TDV1: Array / Bitmap / Run)"]
    TDV -. "Mask live rows on read" .-> Hot
    Hot -- "OPTIMIZE TABLE / VACUUM" --> Compact["Compacted Segments\nLWW Dedup + Tombstone Purge\n+ Dropped Column Reclamation"]
    Compact -- "Tier Policy (7d/30d/180d/365d)" --> Tier["Warm -> Cold S3 -> .ttape WORM\n(TIER_MANIFEST.json)"]
    Hot -- "Stateless S3 Compactor" --> S3GC["Deferred Retired & Orphan GC\n(If-None-Match CAS + Grace Period)"]
    Hot --> Scrub["Background Scrubber & CHECK TABLE\n(CRC32C + BLAKE3-256 Verification)"]
    Scrub --> Metric["Prometheus:\ntrajectdb_scrub_corrupted_objects"]
```

---

## 2. Compaction Lifecycle (`.tseg` and `.ctseg`)

TrajectDB stores immutable columnar data in two primary segment formats, both protected by hardware-accelerated CRC32C checksums and optional AES-256-GCM (`TAE2`) KMS envelope encryption:

| Store | Segment Extension | What Compaction Does | Trigger |
| :--- | :--- | :--- | :--- |
| **Built-In `spans`** | `segments/*.tseg` (+ `.tidx`, `.tdv`) | Merges fragmented `.tseg` files into larger sorted segments, resolves `SpanLwwKey` duplicates, physically removes `.tdv`-deleted rows, compacts `eval_lsm/*.tsst` tombstones, and updates `MANIFEST` atomically. While read-time LWW dedup is on, `FINAL` runs a blocking full reconcile instead: an operator command, issued directly on one node at a time (see [Read-Time LWW Dedup and the Full Reconcile](#read-time-lww-dedup-and-the-full-reconcile-v181)) | `OPTIMIZE TABLE spans` (routine), `VACUUM`, `SYSTEM COMPACT`, `POST /api/v1/admin/compact`, `trajectdb compact` |
| **Custom Tables** | `custom_tables/<table>/*.ctseg` | Merges all `.ctseg` parts + active memtable into a single deduplicated, schema-materialized `.ctseg`; resolves `ReplacingMergeTree` LWW `_version`/`is_deleted` tombstones; physically reclaims dropped columns and re-encodes modified column types | `OPTIMIZE TABLE <table> [FINAL]`, `trajectdb compact --table <table>` |
| **Stateless S3 Spans** | `<prefix>/stateless_segments/*.tseg` | Merges up to `MAX_COMPACT_INPUT_SEGMENTS = 256` micro-segments in RAM into compacted `.tseg` + `.tidx` objects, retains compact winning tombstones across uncompacted buckets, and commits a new manifest via S3 `If-None-Match: *` CAS | `trajectdb compactor` daemon or `VACUUM` in `--stateless-s3` mode |

### Running `OPTIMIZE TABLE` and `VACUUM`

```sql
-- Routine: compact built-in spans and flush incremental MV checkpoints
-- (on a cluster, send it through the Coordinator to compact every shard and replica)
OPTIMIZE TABLE spans;

-- Operator only, not routine: while read-time LWW dedup is on this runs the full LWW
-- reconcile instead (rewrites EVERY hot segment and blocks the node while it runs). Needs
-- admin credentials; issue it directly on one node at a time. See the next section.
OPTIMIZE TABLE spans FINAL;

-- Compact a custom ReplacingMergeTree table: deduplicate keys, purge tombstones,
-- and physically reclaim bytes from previously dropped columns
OPTIMIZE TABLE trace_sessions FINAL;

-- Full Postgres-style VACUUM: flush memtables, compact all .tseg & .tsst files,
-- physically reclaim .tdv deletion vectors, rebuild secondary indexes (fulltext.tidx /
-- vectors.thnsw), and run S3 orphan GC in stateless S3 mode
VACUUM;

-- Table-scoped VACUUM
VACUUM TABLE trace_sessions;
```

### Read-Time LWW Dedup and the Full Reconcile (`v1.8.1`)

Spans that carry LWW keys (`_version`, `_peerdb_version`, `is_deleted`, `_peerdb_is_deleted`, for example rows from a CDC pipeline) can have several versions of one span on disk at once. While that may be the case, every span read runs **read-time LWW dedup**, which keeps only the winning version and hides tombstones. This is always correct, but it costs extra decoding on every query.

The state is recorded by two marker files in the data directory:

| Marker | Meaning |
| :--- | :--- |
| `lww_unreconciled` | Read-time dedup is **on**. It always wins when both files exist; an open that finds it does not re-derive anything. |
| `lww_reconciled` (alone) | Read-time dedup is **off**: the last full reconcile left exactly one version per key. Exception: an open that mounts segments this marker does not describe (cold segments mounted from the configured cold store, or a shared object-store manifest) re-derives the flag (see below). |
| Neither | Derived at the next open from the segments, and the answer is written back. |

**The open-time derive** runs only when `lww_unreconciled` is absent, and then only when `lww_reconciled` is absent too or the open mounted segments it does not describe. It never runs on a restart that finds `lww_unreconciled` (dedup simply stays on), and it does not run on a plain restart that finds `lww_reconciled` alone. It switches dedup on when any **mounted** segment may hold LWW rows, checked per segment in two steps:

1. **Zonemap prefilter:** the segment's attribute trigram bloom is checked for the LWW key names. A "no" settles it (no LWW rows). The bloom also indexes attribute values and is missing on segments with interned attribute blobs, so it can only say "maybe".
2. **Shredded-key check:** for a "maybe", the key-level directory of the segment's shredded attributes is checked for an LWW key. When the directory cannot answer, a cached read of the shredded LWW key columns decides. A read error counts as "may hold". A mounted cold segment is not read (no object-store I/O at open): if it passes the prefilter, it counts as "may hold".

Dedup is switched off only by a compaction pass that provably reconciled the whole store: every segment merged in one pass, both memtables empty, and no cold segment (pending or mounted).

!!! note "Stores with cold (object-store) segments"
    - **Cold store configured:** the open mounts the cold segments listed in the MANIFEST. `lww_reconciled` does not describe them, so (when `lww_unreconciled` is absent) the open re-derives the flag. A mounted cold segment that passes the zonemap prefilter switches dedup on. The cost of that check grows with the number of cold segments, but it does no object-store I/O.
    - **No cold store configured:** the cold segments stay **pending**: listed in the MANIFEST but not mounted, so no query can read them and they cannot surface a superseded version. They do not count toward the open-time derive. A tiered store whose mounted segments hold no LWW rows therefore records (or keeps) `lww_reconciled`, not `lww_unreconciled`. When the cold store is attached later, at a later open or at runtime, dedup is switched on before any query can read the mounted segments if any segment, local or newly mounted, or the memtable may hold LWW rows. A newer LWW version written locally while the cold segment was pending must hide the older copy in it, even when that copy carries no LWW attributes.
    - **While any cold segment exists, pending or mounted,** no compaction can switch dedup off, and compaction keeps the winning tombstones, because a cold segment may hold versions written before newer local ones. That includes `OPTIMIZE TABLE spans FINAL`, which **cannot** clear dedup while any cold segment exists. The cost is that a tiered store holding LWW rows in cold segments keeps read-time dedup on.

#### Upgrade impact

On a store that already holds LWW rows, an upgraded node switches dedup on at its first open, and it stays on until a full reconcile. On a store with cold segments, dedup stays on for as long as those segments exist once it is on; mounted cold segments that may hold LWW rows switch it on (see the note above). The routine paths (`OPTIMIZE TABLE spans` without `FINAL`, `VACUUM`, `SYSTEM COMPACT`, `POST /api/v1/admin/compact`, `trajectdb compact --url ...`) merge only segments under **131,072 rows and 96 MiB**. Their own output is written in 131,072-row chunks, so on any store larger than about 131k rows they can never cover every segment, and **dedup stays on**. Results are still correct; only queries are slower.

#### Running the full reconcile online: `OPTIMIZE TABLE spans FINAL`

When read-time dedup is on, `OPTIMIZE TABLE spans FINAL` (also `observations`, `traces`, `tracer_observation_span[_v2]`) runs a full reconcile. In one pass it rewrites **every** local hot segment, oversized ones included, using the tenant-partitioned pass of `trajectdb compact --tenant-partition`, then switches dedup off if the pass proves the store reconciled. When dedup is already off, or the reconcile has to skip the full rewrite (see below), the statement runs the ordinary compaction instead. The statement's result columns are the same in both cases. Check the outcome by looking for `lww_unreconciled` in the data directory.

It runs **only when an operator issues it directly on a node**. Opening a node, `compact()`/`VACUUM`, `SYSTEM COMPACT`, the admin compact endpoint, the background compactors and Multi-Raft log apply or replay never trigger it.

**Operator credentials only.** Like every `OPTIMIZE TABLE` statement, it needs admin credentials: an admin or superuser role, or the node's admin API key. A tenant or write-only role gets a `permission denied` error. Tenants can reach storage nodes directly on single-node deployments, so never run it, or let it be run, with tenant credentials.

!!! warning "Blocks the node for the whole pass"
    The pass holds the memtable flush gate **and** the engine write lock from start to finish. Ingest, flushes and queries on that node all queue behind it until it ends. Run it in a maintenance window, one node at a time.

!!! note "Clusters (Coordinator and Multi-Raft)"
    - **Through the Coordinator, it is refused.** The Coordinator answers `OPTIMIZE TABLE <span table> FINAL` with HTTP 400 ("issue it directly on each node, one node at a time") and sends nothing to the shards. `OPTIMIZE TABLE spans` without `FINAL` through the Coordinator still compacts every shard, and with Multi-Raft every replica, with the ordinary compaction.
    - **Migrations never run it.** Migration statements, whether sent to `POST /api/v1/admin/migrations/record` (which the Coordinator sends to every replica) or applied from migration files, run like replicated log apply on every node: `OPTIMIZE TABLE <span table> FINAL` there runs the ordinary compaction, also when it is wrapped (for example `EXPLAIN ANALYZE`, or `EXECUTE` of a prepared statement). As an early, clearer error, the Coordinator also answers a migration body that plainly contains it with HTTP 400; the node-side rule is what guarantees it. A migration that needs dropped column bytes reclaimed at once should leave that to the operator procedure below.
    - **Operator procedure:** with an admin or ops credential, connect to each storage node's own endpoint (HTTP `/api/v1/query`, ClickHouse HTTP/TCP, or `trajectdb` CLI with `--url` set to that node) and issue `OPTIMIZE TABLE spans FINAL` as a plain statement, not inside a migration, one node at a time. Before starting the next node, confirm the previous one finished and check its `lww_unreconciled` marker.
    - **To run the full reconcile on a cluster,** send `OPTIMIZE TABLE spans FINAL` to each storage node's own HTTP/SQL endpoint, one node at a time: wait for one node to finish (and check its `lww_unreconciled`) before starting the next. On a Multi-Raft shard this means each replica in turn.
    - **Replicated log apply never runs it.** If an `OPTIMIZE ... FINAL` on a span table reaches a replica through the Multi-Raft log (for example an entry proposed by an earlier version), every replica applies it as the ordinary compaction, also on follower catch-up and restart replay. So the full reconcile never runs on every replica at once through the log. Log apply can still halt on a failure that would stop any write, such as a full disk; that risk is not specific to this statement.
    - The Coordinator checks the table name only: it also refuses `OPTIMIZE TABLE traces FINAL` when `traces` is a custom table on the nodes. Issue that one per node as well.

**Resources:**

- **Disk:** free space of about the size of the hot `segments/*.tseg` data, because the new segments are written before the old ones are unlinked. Do not use it to recover a node that is out of disk; use `OPTIMIZE TABLE spans` (without `FINAL`) for that.
- **Memory:** each project group is merged in memory, so peak RAM grows with the row count of the largest single project, not with a fixed batch size.

**Time estimate (approximate, not measured):** the pass decodes and re-encodes every live hot row and builds new `.tidx` sidecars. Assume it runs at roughly 0.5x to 1x of the sustained single-node ingest rate in the README (about 62,000 spans/s). That gives about **30,000 to 60,000 rows/s**, or **15 to 35 seconds per million rows**. At the README's storage density (about 82 B per span on disk, so about 13 million spans per GiB), that is about **4 to 8 minutes per GiB of hot `.tseg` data**. Treat these as planning numbers only: time a run on a staging copy of the data directory before scheduling production nodes.

Set the client's (and any proxy's) request timeout above that estimate. If the client gives up early, the pass still runs to completion on the node.

**If the segment pass fails** (for example the disk fills up while the new segments are written), it stops, removes the new segments it already wrote, leaves read-time dedup on (`lww_unreconciled` stays) and returns the error to the client. Nothing retries it automatically. Fix the cause, then issue the statement again.

**When the flag stays on after the statement:** the reconcile cannot prove a full reconcile, so dedup stays on, when:

- the store has a cold segment (pending or mounted from an object store);
- the node runs in object-store-primary or stateless S3 mode;
- merges are paused (`SYSTEM STOP MERGES`);
- one tenant scope's rows land in more than one project group of the pass.

In the first two cases the statement skips the full rewrite and runs only the ordinary compaction, which still merges small segments. While merges are paused, the statement merges nothing at all: the full rewrite is skipped and the ordinary compaction does nothing either. In the last case the full pass has already rewritten every local hot segment, so no ordinary compaction follows; dedup stays on and reads stay correct.

#### Offline alternative

The same pass can be run offline against a stopped node's data directory (single node, or a parent directory holding `shard_*` subdirectories):

```bash
trajectdb compact --data-dir /var/lib/trajectdb --tenant-partition --target-rows 262144 --workers 4
```

It clears dedup under the same conditions as the online statement.

#### Rolling back to `v1.8.0` and forward again

`v1.8.0` does not maintain the LWW markers, so rows it writes are not reflected in them. Before starting a `v1.8.1` (or later) node again on a data directory that a `v1.8.0` node has written to, stop the node and **delete `lww_reconciled`**. Leave `lww_unreconciled` in place if it exists. The next open then derives the flag from the segments again instead of trusting a stale "reconciled" record:

```bash
rm -f /var/lib/trajectdb/lww_reconciled
```

### HTTP Admin & CLI Compaction Endpoints

```bash
# Trigger live flush + compaction over HTTP (admin role required when auth enabled)
curl -sS -X POST https://trajectdb:4318/api/v1/admin/flush \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"

curl -sS -X POST https://trajectdb:4318/api/v1/admin/compact \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"

curl -sS -X POST https://trajectdb:4318/api/v1/admin/vacuum \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}"

# Online CLI compaction (entire node or a single table)
trajectdb compact --url https://trajectdb:4318 --api-key "${TRAJECTDB_API_KEY}"
trajectdb compact --url https://trajectdb:4318 --table trace_sessions --api-key "${TRAJECTDB_API_KEY}"

# Offline CLI compaction on a stopped local NVMe data directory
trajectdb compact --data /var/lib/trajectdb

# Tenant-partitioned compaction (packs heavy tenants into pure segments with 8,192-row GranuleMark pruning)
trajectdb compact --data /var/lib/trajectdb --tenant-partition --target-rows 250000 --workers 4

# Standalone eval-score SST compaction (upgrades L1 .tsst files to 0xB4 SCOL columnar layout with dashed-UUID support)
trajectdb compact --data /var/lib/trajectdb --table scores
```

### Online Background `AutoTenantCompactor`, Persistent NVMe Cache Ring & Zero-Downtime Shard Splitting

TrajectDB supports **zero-downtime background tenant-partitioned compaction**, a **restart-resilient local NVMe object-store cache**, and **autonomous online hot-shard splitting**:

- **Online `AutoTenantCompactor` (`--auto-tenant-compaction` / `TRAJECTDB_AUTO_TENANT_COMPACTION=1`):** Runs continuously in a low-priority background worker completely off the write/read mutexes, detecting fragmented multi-tenant `.tseg` segments and non-`0xB4 SCOL` eval SSTs, repacking them off-lock with global cross-group LWW reconciliation, validating `.tdv` deletion vectors optimistically before atomic `MANIFEST` swap, and shutting down cleanly via `Weak` references before releasing `.trajectdb.lock`.
- **Persistent NVMe Disk Cache + Consistent-Hash Cache Ring (`--nvme-cache-dir /var/cache/trajectdb --nvme-cache-mb 8192`):** Stores immutable object-store byte ranges in `TNC1` CRC32C-checksummed (and optionally KMS AEAD encrypted) files managed by S3-FIFO eviction and atomic rename. Because the cache survives full stateless pod restarts and OS page-cache drops (`drop_caches`), stateless object-store clusters achieve Hot-SSD-class latency (`20.1 ms` Cold P50 / `3,161.8 QPS` on `10.34M` spans with only `540 MiB` cached and `0` local `.tseg` files), paired with BLAKE3 rendezvous-hashing (`CacheRingRouter`) and adaptive P95 hedged Range-GETs (`HedgeTracker`).
- **Autonomous Zero-Downtime Shard Split (`SkewDetector` + `ShardSplitController`):** Monitors per-shard span/disk/QPS skew ratios and executes a crash-safe 5-phase epoch-fenced split (`Snapshot -> Backfill -> DualWrite -> AtomicCutover -> Prune`) with BLAKE3 digest verification and KMS-encrypted `TRBL01` journal recovery — paired with Helm `PodDisruptionBudget`, `HorizontalPodAutoscaler`, `PrometheusRule`, and automated PITR `backup-verify` `CronJob` manifests in `deploy/helm/trajectdb/`.

### Inspecting Active Parts (`system.parts`)

Monitor segment fragmentation before and after compaction via `system.parts` (see [System Tables](../reference/system-tables.md)):

```sql
SELECT
    table,
    COUNT(*) AS active_parts,
    SUM(rows) AS total_rows,
    ROUND(SUM(bytes_on_disk) / 1048576.0, 2) AS disk_mib,
    MAX(schema_version) AS latest_schema_ver
FROM system.parts
WHERE active = 1
GROUP BY table
ORDER BY active_parts DESC;
```

---

## 3. O(1) `.tdv` Roaring Bitmap Deletion Vector Garbage Collection

Deletes (`DELETE FROM spans WHERE ...`, `ALTER TABLE ... DELETE WHERE ...`, and GDPR right-to-be-forgotten purges) never rewrite immutable local `.tseg` files on the hot path. Instead, TrajectDB writes an Iceberg-v3-style Roaring Deletion Vector sidecar `<segment_path>.tdv` (`TDV1` format):

### Adaptive Roaring Container Layout

| Container Kind | Internal Representation | Cardinality / Switch Threshold | Typical Workload |
| :--- | :--- | :--- | :--- |
| `ArrayContainer` | Sorted `Vec<u16>` | `<= 4,096` deleted rows per 65,536-row chunk | Sparse GDPR or single-span deletes |
| `BitmapContainer` | `[u64; 1024]` (8 KiB dense bitset) | `> 4,096` deleted rows or `> 2,048` runs | Scattered bulk deletes |
| `RunContainer` | Sorted `(start, len_minus_1)` runs | `<= 2,048` contiguous runs (4 bytes per 65,536-row run!) | Contiguous time-range TTL purges |

### `.tdv` Lifecycle & Reclamation Rules

1. **Atomic Sidecar Persistence:** `.tdv` files are written via temp file + `sync_data()` + atomic `rename()`, guarded by a trailing `CRC32C` checksum and a hard `560 MiB` (`MAX_TDV_FILE_BYTES`) zip-bomb cap.
2. **Immediate 100%-Deleted Unlink:** If a delete or GDPR purge marks every row in a `.tseg` segment as deleted, TrajectDB unlinks the `.tseg`, `.tidx`, and `.tdv` immediately with zero rewrite overhead.
3. **Physical Reclamation:** Partial `.tdv` tombstones are physically stripped and rewritten into compact live-only `.tseg` segments during:
   - `VACUUM` (`reclaim_tdv_segments_inner`)
   - `OPTIMIZE TABLE spans [FINAL]` / `db.compact()`
   - Pre-offload Phase 0 before moving a segment to Cold S3 or `.ttape` archive (TrajectDB **never** uploads a `.tseg` containing un-reclaimed `.tdv`-deleted rows to cold object storage, preserving GDPR compliance!).

---

## 4. Integrity Verification: `CHECK TABLE` & Deep Bit-Rot Scrubber

TrajectDB provides two complementary integrity verification mechanisms: **table-level `CHECK TABLE`** for fast part inspection and **node-wide deep bit-rot scrubbing** (`scrubber.rs`) that re-hashes every chunk end-to-end.

### Table-Level `CHECK TABLE`

`CHECK TABLE <name>` verifies CRC32C checksums on every active part, `.wal`, and `manifest.json` for `spans` or any custom table, returning one row per checked part (`part_name`, `is_passed`, `rows`, `bytes`, `message`):

```sql
CHECK TABLE spans;
CHECK TABLE trace_sessions;
```

Via the CLI:

```bash
trajectdb check-table \
  --url https://trajectdb:4318 \
  --table trace_sessions \
  --api-key "${TRAJECTDB_API_KEY}"
```

### Deep Storage Integrity Scrubber (`scrubber.rs`)

`scrub_directory_with_keyring` (invoked via `VERIFY INTEGRITY`, `POST /api/v1/admin/scrub`, `trajectdb scrub`, or the background scrubber daemon) verifies **every** on-disk and S3-primary artifact, decrypting with the active rotatable KMS `KeyRing` when encryption is enabled:

| Storage Artifact | Verification Performed |
| :--- | :--- |
| `segments/*.tseg` | Magic header + full-file CRC32C + optional KMS `KeyRing` AEAD decryption |
| `chunks/*.pak` | Per-chunk CRC32C + AEAD decrypt + TC01/LZ4 decompress + **full BLAKE3-256 content re-hash** (`0x00` raw, `0x02` FastCDC `FM01` reassembled blobs, `0x03` lossless `TI01`/`FD01` image delta chains up to depth 32) |
| `chunks/dag_nodes.log` | Per-record 109-byte framing and CRC32C check |
| `eval_lsm/*.tsst` | `TSST` magic header + full-SSTable trailing CRC32C |
| `indexes/fulltext.tidx`, `indexes/vectors.thnsw` | Full index deserialization and checksum verification |
| Remote S3-Primary Segments | Lock-free manifest resolution + remote `.tseg` footer verification |

### Configuring the Background Scrubber

Enable continuous background scrubbing on every storage node via `--scrub-interval-secs` (`TRAJECTDB_SCRUB_INTERVAL_SECS`, default `3600` in Helm values; minimum enforced floor `5s`):

```bash
trajectdb serve \
  --data /var/lib/trajectdb \
  --scrub-interval-secs 3600 \
  ...
```

Every completed scrub updates the Prometheus gauge `trajectdb_scrub_corrupted_objects`. If any bit-rot is detected, the scrubber logs `[trajectdb-scrubber] CRITICAL` to stderr and increments `trajectdb_scrub_corrupted_objects > 0` to fire PagerDuty alerts immediately (see [Monitoring & Alerts](monitoring-and-alerts.md) and [Troubleshooting](troubleshooting.md#43-crc32c-blake3-corruption-detected)).

On-demand scrub via CLI or HTTP:

```bash
# Online node-wide scrub
curl -sS -X POST https://trajectdb:4318/api/v1/admin/scrub \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .

# Offline scrub against a local data directory
trajectdb scrub --data /var/lib/trajectdb
```

---

## 5. Stateless S3 Compaction, Orphan GC & Cold Tiering

### Distributed Stateless Compactor (`trajectdb compactor`)

In object-store-primary (`--object-store-primary`) or stateless S3 (`--stateless-s3`) clusters, dedicated stateless compactor pods merge micro-segments without blocking ingest pods:

```bash
trajectdb compactor \
  --object-store s3://trajectdb-petabyte-prod \
  --object-store-prefix cluster-v3/shard-0 \
  --worker-id compactor-0 \
  --scratch-dir /var/tmp/trajectdb-compactor \
  --kms-key-file /etc/trajectdb/kms/kms-keys \
  --health-bind 0.0.0.0:8081
```

#### Atomic CAS & Commit-Nonce Safety

Every manifest commit (`{prefix}/manifests/v{epoch:016}.json` or `{prefix}/stateless_manifests/v{ver:010}.json`) uses S3 conditional `PUT If-None-Match: *` with a random `commit_nonce`. If a network timeout or `412 Precondition Failed` leaves commit status ambiguous, the compactor reads back the manifest and checks `commit_nonce` so a lost HTTP response **never** causes a compactor to delete its own newly committed segment.

#### Safe Deferred Retired & Orphan Garbage Collection

1. **Retired Segment Tombstone Queue (`compactor.rs`):** Compaction never deletes replaced input segments immediately. It appends them to `retired_segments` with `retired_at_ns`, and `gc_retired_segments(grace_period_ns)` (default `gcGraceSecs: 3600` in Helm) deletes objects **only after** the grace period elapses and tombstone removal commits via CAS.
2. **Stateless Orphan Segment GC (`stateless_ingest.rs`):** `gc_orphan_segments` enforces a strict **snapshot-after-list barrier**:
   - Lists all keys under `<prefix>/stateless_segments/` first and records `now_secs`.
   - Reads the latest resolved manifest **and every manifest in the active `last_full_version..=latest_version` delta chain** *after* listing, guaranteeing concurrent commits landing during the list call are protected.
   - Uses authoritative server-side object `LastModified` timestamps (falling back to embedded UTC key timestamps) and deletes an unreferenced `.tseg`/`.tidx` **only if** its age is `>= grace_period_secs`.

### Automated Hot / Warm / Cold / `.ttape` Storage Tiering (`tiering.rs`)

`TierManager` persists segment placement and lifecycle rules atomically in `<data_dir>/TIER_MANIFEST.json`. Default `RetentionPolicy` thresholds:

| Tier | Default Age Threshold | Storage Medium | Operational Characteristics |
| :--- | :--- | :--- | :--- |
| `HOT` | `0 – 7 days` | Local NVMe `.tseg` + `.tidx` | Lowest latency, mmap zero-copy reads, active compaction |
| `WARM` | `7 – 30 days` | Local NVMe compacted segments | Read-optimized dense segments |
| `COLD` | `30 – 180 days` | S3 / GCS / MinIO Object Store | On-demand coalesced range-GET reads via `LruBlockCache` |
| `ARCHIVE_TAPE` | `180 – 365 days` | Sequential WORM `.ttape` (`TTAP`) | LZ4-compressed container with per-entry CRC32C + BLAKE3 + full-tape CRC32C |
| `EXPIRED` | `> 365 days` | Purged | Segment unlinked (`keep_eval_scores_forever: true` by default) |

Inspect and trigger tiering policies via HTTP:

```bash
# View current segment tier placement (Hot / Warm / Cold / ArchiveTape)
curl -sS https://trajectdb:4318/api/v1/admin/tiers \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .

# Evaluate retention policy and execute tier transitions / TTL expiration
curl -sS -X POST https://trajectdb:4318/api/v1/admin/retention \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

!!! warning "Corrupt `TIER_MANIFEST.json` Fails Closed"
    If `TIER_MANIFEST.json` fails JSON parsing on startup, TrajectDB refuses to silently reset to the default 365-day policy (which could prematurely expire data) and returns `ERR_CORRUPTION`. Restore `TIER_MANIFEST.json` from backup before restarting.

---

## 6. Materialized View WAL Checkpointing & Catch-Up

Incremental `AggregatingMergeTree` Materialized Views (`CREATE MATERIALIZED VIEW ... TO <target>`) persist state in `O(batch)` time rather than rewriting all historical groups on every ingest:

- **Incremental Delta WAL:** Each ingested batch appends a compact CRC32C-verified delta frame (`TMVW` magic) to `<data_dir>/mv_states/<mv_name>.wal` touching only modified aggregate groups.
- **Periodic Atomic Checkpoints:** Every `DEFAULT_MV_CHECKPOINT_EVERY = 64` batches (or on `flush()` / `OPTIMIZE TABLE` / `BACKUP TO`), TrajectDB writes a full atomic `<mv_name>.bin` (`TMVS` magic) snapshot via temp file + `fsync` + `rename` and truncates the `.wal`.
- **Crash Catch-Up:** On restart, `MvCatalog` loads `<mv_name>.bin` and deterministically replays any trailing CRC32C-valid frames from `<mv_name>.wal`, truncating torn tails safely.
- **Idempotent LWW Retraction:** Each MV tracks up to `MAX_SEEN_SPANS_PER_MV = 200,000` seen `SpanLwwKey` versions so duplicate retries never double-count and higher-version updates or tombstones retract prior reversible aggregate contributions.
- **Bounded Sketch Memory:** `UniqState` stores exact sets up to `UNIQ_EXACT_CAP = 4,096` before spilling to a 1024-register (~1 KiB) HyperLogLog sketch; `QuantileState` caps centroids at `256` (~4 KiB per group).

```sql
-- Manually refresh a snapshot materialized view (always executes under the view's owner_role for RLS safety)
REFRESH MATERIALIZED VIEW daily_model_cost_mv;

-- Flush all pending MV WAL deltas into atomic .bin checkpoints
SYSTEM FLUSH LOGS;
```

---

## 7. Dictionary `LIFETIME` Auto-Refresh & Reload

ClickHouse-compatible in-memory dictionaries (`LAYOUT(FLAT())`, `LAYOUT(HASHED())`, `LAYOUT(COMPLEX_KEY_HASHED())`) persist definitions atomically in `<data_dir>/dictionaries/<name>.json` with single-file corrupt quarantine on startup so one bad dictionary file never blocks node boot.

- **Automatic `LIFETIME` Refresh:** Dictionaries configured with `LIFETIME(MIN n MAX m)` track `last_loaded_epoch_secs` and automatically reload from their backing source table (`CLICKHOUSE(...)` / local table) or allowlisted `FILE` source (bounded at `MAX_DICT_FILE_BYTES = 32 MiB`, read outside the write lock) when the TTL expires.
- **Manual Reload (Single or All):**

```sql
-- Reload a single dictionary immediately
RELOAD DICTIONARY trace_dict;

-- Reload all dictionaries across the node (broadcast to all shards via Coordinator)
SYSTEM RELOAD DICTIONARIES;

-- Inspect dictionary load status, element count, and refresh timestamp
SELECT name, status, layout, element_count, last_successful_update_time
FROM system.dictionaries
ORDER BY name;
```

---

## 8. Runtime `SYSTEM` Controls & `trajectdb doctor`

### Runtime `SYSTEM` Statements

| Statement | Scope | Operational Use Case |
| :--- | :--- | :--- |
| `SYSTEM STOP MERGES` | Node / Cluster | Pause background compaction during incident triage, high-priority benchmark capture, or emergency disk-space stabilization |
| `SYSTEM START MERGES` | Node / Cluster | Resume normal background compaction after maintenance |
| `SYSTEM COMPACT` | Node / Cluster | Trigger an immediate compaction pass across `spans` and `eval_lsm` |
| `SYSTEM DROP MARK CACHE` | Node | Evict in-memory column/mark caches (`trajectdb_column_cache_bytes`) to reclaim RSS or run cold-cache latency tests |
| `SYSTEM RELOAD DICTIONARIES` | Node / Cluster | Force immediate reload of all in-memory dictionaries |
| `SYSTEM FLUSH LOGS` | Node | Flush buffered `system.query_log`, WAL buffers, and MV checkpoints to disk |
| `SYSTEM SYNC REPLICA` | Node / Shard | Synchronize Multi-Raft follower state or refresh Stateless S3 manifest cache |

### Comprehensive Health Diagnostics (`trajectdb doctor`)

`trajectdb doctor` executes an end-to-end operational diagnostic pass returning version, uptime, table/part counts, `CHECK TABLE` pass/fail across `spans` and every custom table, applied migration count, RBAC/KMS configuration status, and disk usage:

```bash
# Run against a live node or Coordinator
trajectdb doctor --url https://trajectdb:4318 --api-key "${TRAJECTDB_API_KEY}"

# Run offline against a local data directory
trajectdb doctor --data-dir /var/lib/trajectdb

# Equivalent Admin HTTP endpoint
curl -sS https://trajectdb:4318/api/v1/admin/doctor \
  -H "Authorization: Bearer ${TRAJECTDB_API_KEY}" | jq .
```

---

## 9. Production Maintenance Cron Schedule

Use the following baseline schedule for production NVMe and hybrid S3 clusters (adjusting cadences for high-write ingestion tiers):

| Cadence | Cron | Command / Endpoint | Purpose |
| :--- | :--- | :--- | :--- |
| **Every 15 min** | `*/15 * * * *` | `trajectdb doctor --url ...` | Automated health, part count, and migration verification |
| **Hourly (:15)** | `15 * * * *` | `trajectdb gc` (Helm `compactor.gcCronSchedule`) | Delete retired/orphaned S3 segments older than `gcGraceSecs` (3600s) |
| **Hourly (:30)** | `30 * * * *` | Built-in `--scrub-interval-secs 3600` | Continuous CRC32C + BLAKE3 bit-rot detection (`trajectdb_scrub_corrupted_objects`) |
| **Every 6 hours** | `0 */6 * * *` | `trajectdb compact --url ...` | Keep `.tseg` / `.ctseg` part counts bounded and reclaim `.tdv` deletions |
| **Daily (02:00 UTC)** | `0 2 * * *` | `trajectdb backup` + `verify-backup` | Automated off-box BLAKE3-verified snapshot (see [Backup, Restore & PITR](backup-restore-pitr.md)) |
| **Daily (03:00 UTC)** | `0 3 * * *` | `POST /api/v1/admin/retention` | Evaluate Hot -> Warm -> Cold -> `.ttape` -> Expire tier transitions |
| **Weekly (Sun 04:00 UTC)** | `0 4 * * 0` | `trajectdb check-table` across all tables + `VACUUM` | Full part-by-part CRC32C audit and secondary index compaction |

### Example Kubernetes Maintenance CronJob

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: trajectdb-nightly-maintenance
  namespace: trajectdb
spec:
  schedule: "0 3 * * *"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      backoffLimit: 1
      activeDeadlineSeconds: 1800
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: maintenance
              image: ghcr.io/future-agi/trajectdb:latest
              env:
                - name: TRAJECTDB_URL
                  value: "https://trajectdb-coordinator.trajectdb.svc.cluster.local:4318"
                - name: TRAJECTDB_API_KEY
                  valueFrom:
                    secretKeyRef:
                      name: trajectdb-auth
                      key: admin-api-key
                - name: SSL_CERT_FILE
                  value: "/etc/trajectdb/public-tls/ca.crt"
              command: ["/bin/sh", "-eu", "-c"]
              args:
                - |
                  trajectdb doctor --url "${TRAJECTDB_URL}" --api-key "${TRAJECTDB_API_KEY}"
                  trajectdb compact --url "${TRAJECTDB_URL}" --api-key "${TRAJECTDB_API_KEY}"
                  trajectdb check-table --url "${TRAJECTDB_URL}" --table spans --api-key "${TRAJECTDB_API_KEY}"
              volumeMounts:
                - name: public-tls
                  mountPath: /etc/trajectdb/public-tls
                  readOnly: true
          volumes:
            - name: public-tls
              secret:
                secretName: trajectdb-public-tls
```

---

## Related Documentation

- [Maintenance SQL Statements](../sql/statements-maintenance.md) — Complete SQL syntax for `OPTIMIZE`, `VACUUM`, `CHECK TABLE`, and `SYSTEM`
- [Backup, Restore & PITR](backup-restore-pitr.md) — Consistent snapshots, `.ttape` archives, and WAL Point-in-Time Recovery
- [Monitoring & Alerts](monitoring-and-alerts.md) — Prometheus metrics for segments, scrubber corruption, and cache hit ratios
- [Troubleshooting](troubleshooting.md) — Diagnosing segment bloat, disk-full conditions, and CRC32C/BLAKE3 corruption
