# Memory Management, Storage Engine & Petabyte Scale Design

TrajectDB is engineered so that **local RAM and NVMe size never bound total dataset size**. A stateless compute pod can boot with zero local disk, mount a petabyte S3 bucket in O(1) requests, and execute bounded-memory analytical queries without OOMing.

---

## 1. Storage Engine Architecture (5 Specialized Subsystems)

### A. Write-Ahead Log (`src/storage/wal.rs`)
- Every write is checksummed with **CRC32C** and optionally envelope-encrypted via **`KeyRing`** (NIST AES-256-GCM + HKDF-SHA256 per-file DEKs, tagging each record/object with its `key_id` for seamless live key rotation without rewriting historical files).
- Torn tails after hard crashes (`SIGKILL` / power loss) are safely truncated at the last valid CRC boundary.
- Secondary index startup uses a persisted LSN watermark (`indexes/watermark.lsn`) so restarts replay **only the delta since the last flush** instead of scanning the entire historical segment set.

### B. Row-Group Columnar Segments (`.tseg` — `src/storage/columnar_seg.rs`)
- Spans flush from the bounded memtable into immutable `.tseg` columnar files divided into **4,096-row groups** (`ROW_GROUP_ROWS = 4096`).
- Each `.tseg` footer stores:
  - **Segment-level zonemaps** (`min/max start_ns`, `duration_ns`, `cost_usd`, Bloom filters for `trace_id`, `user_id`, `conversation_id`, `model`, `tool_name`).
  - **Per-row-group directory (`RowGroupMeta`)** with exact byte offset, byte length, row count, and per-group min/max bounds (`start_ns`, `duration_ns`, `cost_usd`, `min/max trace_id`).
- **Partial S3 Range-GET Reads:** When querying a specific trace or time range on S3-primary pods, TrajectDB issues a single suffix range-GET for the footer, prunes non-matching row groups, and range-GETs **only the matching 4,096-row group bytes** through the LRU block cache!
- **Lock-Free Scans & Safe Unlink (`SegmentDropGuard`):** Active readers hold cheap `Arc<ColumnarSegment>` snapshots and **drop the global `DbInner` read lock BEFORE performing disk or S3 I/O**. Each segment carries a refcounted `SegmentDropGuard` (`unlink_on_drop`) so concurrent compaction, GDPR erasure, or cold offload never causes `ENOENT` races on active readers.

### C. Shredded Wide-Attribute Store (1,000–10,000+ Attributes — `src/storage/attr_store.rs`)
AI voice, robotics, and agent evaluation spans frequently attach **1,000 to 10,000+ dynamic key/value attributes** per span (sensor health flags, feature store embeddings, ASR diagnostics, experiment hyperparameters).
- Rather than storing a giant unindexed JSON blob that must be parsed for every row, `AttrStore` dynamically **shreds each attribute key into its own typed sparse columnar subcolumn** (`Int64`, `Float64`, `Bool`, `String` dictionary-encoded + LZ4 compressed) with roaring-style presence bitmaps.
- Queries like `WHERE attributes->'voice.barge_in' = true` or `GROUP BY attributes->'tenant.region'` read **only the 1–2 touched attribute subcolumns**, completely skipping the other 9,998 attributes!

### D. Content-Addressed Prompt Merkle-DAG (`src/storage/merkle_dag.rs`)
In a 50-turn coding or voice agent trace, turn $k$ resends turns $1 \dots k-1$ in `input_messages` — causing $O(N^2)$ storage blowup in standard log/trace databases.
- Every message and payload blob is hashed with **BLAKE3**, stored once in immutable `.tpak` packs, and chained via a **Merkle-DAG prefix pointer**.
- Multi-turn agent workloads routinely achieve **10x–40x physical payload deduplication**, and the same DAG powers instant prompt-cache bust detection (`ANALYZE CACHE '<trace_id>'`).
- In `object_store_primary` mode, sealed chunks and DAG nodes upload idempotently (chunks before DAG pointers!) on `flush()` and transparently hydrate via `ObjectStore::get` on cold stateless pods.

### E. Mutable Eval & Metadata LSM Overlay (`src/storage/eval_lsm.rs`)
Evaluations, human labels, RL rewards, voice diagnostics, and GDPR tombstones arrive **hours or days after** spans become immutable.
- Instead of rewriting petabytes of columnar `.tseg` segments, mutable metadata lands in an LSM tree flushed into immutable `.tsst` sorted string tables with LWW timestamps and Bloom filters.
- Stateless pods mount remote `.tsst` tables from the S3 manifest and perform **range-GET block lookups** directly against S3 without downloading whole SSTables.

---

## 2. How Memory Is Bounded & Protected

TrajectDB prevents OOM crashes across every layer:

| Layer | Bound / Mechanism | Default | Configuration |
|---|---|---|---|
| **S3 Block Cache** | `LruBlockCache` byte-capped LRU over `(key, offset, len)` | `256 MiB` | `--block-cache-mb` / `TRAJECTDB_BLOCK_CACHE_MB` |
| **Per-Query Memory Budget** | `QueryExecutionContext::reserve_memory()` checked on every row group & accumulation step | `256 MiB` | `--max-query-memory-mb` / `TRAJECTDB_MAX_QUERY_MEMORY_MB` |
| **Per-Query Wall-Clock Deadline** | `QueryExecutionContext::check()` + cooperative `AtomicBool` cancel (wired to PGwire `CancelRequest`) | `30,000 ms` | `--max-query-ms` / `TRAJECTDB_MAX_QUERY_MS` |
| **Query Worker Pool** | Bounded `MAX_QUERY_WORKERS = 8` per query (never spawns 1 thread per segment!) | `8 threads` | Built-in fixed pool |
| **Streaming Execution** | Row-group streaming scan with pushed-down `WHERE`, early-stop `LIMIT`, bounded Top-K truncation, and deferred payload hydration | `4,096 rows/RG` | Automatic |
| **HTTP Streaming Responses** | `ChannelChunkWriter` backpressured `sync_channel(4)` (~256 KiB peak encoding buffer) for Arrow IPC, Zstd Parquet v2 & NDJSON | `64 KiB chunks` | Automatic (zero 64 MiB buffer cap) |
| **Coordinator Fan-In Cap** | Aggregate byte cap across all shards + Top-K `LIMIT (offset + limit)` pushdown | `64 MiB` (`HTTP 413`) | `--max-fanin-mb` |
| **HTTP Admission & Rate Limit** | Fixed worker pool + TLS-aware 503 overflow pool + per-API-key token bucket (`429 + Retry-After`) | `16` (shard) / `32` (coord) | `--workers`, `--rate-limit-rps` |

---

## 3. Petabyte S3 Catalog, Compaction & Zero-Downtime Key Rotation

1. **O(1) Manifest Discovery (`src/storage/compactor.rs`):**
   - Manifest commits use S3 conditional `PUT ... If-None-Match: *` (CAS on epoch `v00000000000000000001.json`).
   - Writers update a small `_latest` hint pointer; readers load `_latest` in **1 GET** and probe forward with `HEAD` (never running O(N) `LIST` over millions of historical manifests!).
   - Once inline segments exceed `256`, older entries are frozen into immutable **Iceberg-style manifest list partitions** (`segment_list_refs`) so the root manifest stays kilobytes even at 100,000+ segments.
2. **Stateless Streaming Compaction (`trajectdb compactor`):**
   - Separate stateless Kubernetes pods run a **bounded streaming K-way min-heap merge** over row groups (peaking at O(K) row groups in RAM, never whole segments!), retire source segments with timestamps, run deferred GC after `gc_grace_secs`, and prune old manifests (`keep_manifests`).
3. **Envelope Encryption & Live Key Rotation (`KeyRing`):**
   - `KeyRing` loads versioned KEKs from `--kms-key-file` or `--kms-key-env` (JSON format: `{"active_kid": 2, "keys": {"1": "<64-hex>", "2": "<64-hex>"}}`, or a bare 64-char hex key).
   - Rotating the active key (`rotate_encryption_key`) immediately encrypts all new WAL records, `.tseg` segments, `.tpak` packs, and `.tsst` tables under the new `key_id` while transparently decrypting historical files encrypted under older keys.
