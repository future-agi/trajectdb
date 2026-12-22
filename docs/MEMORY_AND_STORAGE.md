# Memory Management & Storage Engine Design

TrajectDB is engineered so that **local RAM and NVMe size never bound total dataset size**. See [Limits](ARCHITECTURE.md#limits) for the tested scale. A stateless compute pod can boot without a persistent volume, mount an S3 bucket from a `_latest` hint plus one GET per manifest partition (no O(N) `LIST`), and execute bounded-memory analytical queries without OOMing. Finding the segments is cheap, but the mount then opens every listed segment that is not already open before `/readyz` returns 200: at least 4 dependent ranged reads per segment (the trailer, the footer, the zonemap block and the `.tidx` header), with at most 16 segment opens in flight per prefix. Mount time therefore grows with the number of segments and the object-store latency. The probe port opens before the mount starts and `/healthz` answers 200 throughout, so the chart's startup probe (`shards.startupProbe` and `readers.startupProbe`, default period 5 s and failure threshold 60) and liveness probe pass while the pod stays not ready; see [Kubernetes health probes](operations/monitoring-and-alerts.md). The pod still needs local scratch space for a temporary WAL, the evaluation store and a bounded segment cache. Memories, sensor frames, plans and voice turns kept there do not survive a restart (see [record durability](architecture/durability.md#records)).

---

## 1. Storage Engine Architecture (5 Specialized Subsystems)

### A. Write-Ahead Log (`src/storage/wal.rs`)
- Every write is checksummed with **CRC32C** and optionally envelope-encrypted via **`KeyRing`** (NIST AES-256-GCM + HKDF-SHA256 per-domain DEKs, tagging each record/object with its `key_id`, so a rotated key does not require rewriting historical files; see section 3 for the restart steps).
- Torn tails after hard crashes (`SIGKILL` / power loss) are safely truncated at the last valid CRC boundary.
- Secondary index startup uses a persisted LSN watermark (`indexes/watermark.lsn`) so restarts replay **only the delta since the last flush** instead of scanning the entire historical segment set.

### B. Row-Group Columnar Segments (`.tseg` — `src/storage/columnar_seg.rs`)
- Spans flush from the bounded memtable into immutable `.tseg` columnar files divided into row groups of at most **512 rows or 1 MiB of raw data** (`ROW_GROUP_ROWS = 512`, `ROW_GROUP_MAX_RAW_BYTES = 1 MiB`).
- Each `.tseg` footer stores:
  - **Segment-level zonemaps** (`min/max start_ns`, `duration_ns`, `cost_usd`, Bloom filters for `trace_id`, `user_id`, `conversation_id`, `tool_name`, plus an exact `model` set).
  - **Per-row-group directory (`RowGroupMeta`)** with exact byte offset, byte length, row count, and per-group min/max bounds (`start_ns`, `duration_ns`, `cost_usd`, `min/max trace_id`).
- **Partial S3 Range-GET Reads:** When querying a specific trace or time range on S3-primary pods, TrajectDB issues a single suffix range-GET for the footer, prunes non-matching row groups, and range-GETs **only the matching row-group bytes** through the LRU block cache.
- **Lock-Free Scans & Safe Unlink (`SegmentDropGuard`):** Active readers hold cheap `Arc<ColumnarSegment>` snapshots and **drop the global `DbInner` read lock BEFORE performing disk or S3 I/O**. Each segment carries a refcounted `SegmentDropGuard` (`unlink_on_drop`) so concurrent compaction, GDPR erasure, or cold offload never causes `ENOENT` races on active readers.

### C. Shredded Wide-Attribute Store (1,000–10,000+ Attributes — `src/storage/attr_store.rs`)
AI voice, robotics, and agent evaluation workloads frequently attach **1,000 to 10,000+ dynamic key/value attributes** across the spans of a segment (sensor health flags, feature store embeddings, ASR diagnostics, experiment hyperparameters). Each span is indexed up to **4,096 attribute leaves** (`MAX_ATTR_KEYS_PER_SPAN`).
- Rather than storing a giant unindexed JSON blob that must be parsed for every row, `AttrStore` dynamically **shreds up to 2,048 attribute keys per segment into their own typed sparse columnar subcolumns** (`Int64`, `Float64`, `Bool`, `String` dictionary-encoded + LZ4 compressed) with roaring-style presence bitmaps; further keys share 64 hashed overflow buckets (`TB64`).
- Queries like `WHERE attributes->'voice.barge_in' = true` or `GROUP BY attributes->'tenant.region'` read **only the 1–2 touched attribute subcolumns**, completely skipping the other 4,000+ attributes. (A key that lives in an overflow bucket also decodes the other keys in that bucket.)
- A span over 4,096 attribute leaves makes its segment's attribute index incomplete. While any segment is incomplete, attribute queries decode the full span rows for every segment instead of reading subcolumns, so keep each span under the limit (see [attribute index coverage](guides/best-practices.md#attribute-index-coverage)).

### D. Content-Addressed Prompt Merkle-DAG (`src/storage/merkle_dag.rs`)
In a 50-turn coding or voice agent trace, turn $k$ resends turns $1 \dots k-1$ in `input_messages` — causing $O(N^2)$ storage blowup in standard log/trace databases.
- Every message and payload blob is hashed with **BLAKE3**, stored once in immutable `.tpak` packs, and chained via a **Merkle-DAG prefix pointer**.
- Multi-turn agent workloads routinely achieve **10x–40x physical payload deduplication**, and the same DAG powers instant prompt-cache bust detection (`ANALYZE CACHE '<trace_id>'`).
- In `object_store_primary` mode, sealed chunks and DAG nodes upload idempotently (chunks before DAG pointers) on `flush()` and transparently hydrate via `ObjectStore::get` on cold stateless pods.

### E. Mutable Eval & Metadata LSM Overlay (`src/storage/eval_lsm.rs`)
Evaluations, human labels, RL rewards, voice diagnostics, and GDPR tombstones arrive **hours or days after** spans become immutable.
- Instead of rewriting immutable columnar `.tseg` segments, mutable metadata lands in an LSM tree flushed into immutable `.tsst` sorted string tables with LWW timestamps and Bloom filters.
- Stateless pods mount remote `.tsst` tables from the S3 manifest and perform **range-GET block lookups** directly against S3 without downloading whole SSTables.

---

## 2. How Memory Is Bounded & Protected

Each limit below applies to one component. None of them caps resident process memory, so size the process for their sum plus concurrent queries and result buffers. The [budget table](architecture/storage.md#budget) links each default to its source.

| Layer | Bound / Mechanism | Default | Configuration |
|---|---|---|---|
| **Span Memtable** | Flush trigger (can be exceeded while batches are processed; allow room for a concurrent flush) | `32,768 rows or 128 MiB` | `DbConfig::span_memtable_flush_rows` / `span_memtable_flush_bytes` |
| **Custom-Table Memtables & Column Cache** | Per-table write memtable plus a compressed column cache | `65,536 rows` per memtable; `128 MiB` cache | Internal |
| **Decoded Column Pool** | Built-in CLOCK eviction, split into shards | `256 MiB` | No server flag |
| **In-RAM BM25 & HNSW Indexes** | Document and automatic sketch caps; explicit embeddings can use more | `250,000` documents / `25,000` sketch nodes | Built-in ([search limits](guides/vector-and-hybrid-search.md#limits)) |
| **Merkle Index & Solid-Block Cache** | In-memory index entries before spill, plus a block cache | `262,144` entries; `512 MiB` | `DbConfig::max_ram_index_entries` / `solid_block_cache_bytes` |
| **Local NVMe Cache** | Disk budget when a cache directory is set | Off; `4,096 MiB` when enabled | `--nvme-cache-dir` / `--nvme-cache-mb` |
| **Stateless Read Caches** | Applied separately to RAM and disk | `256 MiB` each | `TRAJECTDB_STATELESS_MAX_CACHE_BYTES` / `TRAJECTDB_STATELESS_CACHE_DIR` |
| **S3 Block Cache** | `LruBlockCache` byte-capped LRU over `(key, offset, len)` | `64 MiB` | `--block-cache-mb` / `TRAJECTDB_BLOCK_CACHE_MB` |
| **Per-Query Memory Budget** | `QueryExecutionContext::reserve_memory()` checked on every row group & accumulation step | `256 MiB` | `--max-query-memory-mb` / `TRAJECTDB_MAX_QUERY_MEMORY_MB` |
| **Per-Query Wall-Clock Deadline** | `QueryExecutionContext::check()` + cooperative `AtomicBool` cancel (wired to PGwire `CancelRequest`) | `30,000 ms` (`0` disables) | `--max-query-ms` / `TRAJECTDB_MAX_QUERY_MS` |
| **Query Worker Pool** | Bounded pool: `MAX_QUERY_WORKERS = 8` per query for local segments, up to 12 when a query touches remote segments (never spawns 1 thread per segment) | `8 threads` (12 with remote segments) | Built-in fixed pool |
| **Streaming Execution** | Row-group streaming scan with pushed-down `WHERE`, early-stop `LIMIT`, bounded Top-K truncation, and deferred payload hydration | `≤ 512 rows or 1 MiB per RG` | Automatic |
| **HTTP Streaming Responses** | `ChannelChunkWriter` backpressured `sync_channel(4)` (~256 KiB peak encoding buffer) for Arrow IPC & Zstd Parquet v2. The full result rows are built in RAM before encoding, so peak memory grows with the result; page large exports by key ([paging exports](ARCHITECTURE.md#exports)) | `64 KiB chunks` | Automatic |
| **Coordinator Fan-In Cap** | Aggregate byte cap across all shards + Top-K `LIMIT (offset + limit)` pushdown | `64 MiB` (`HTTP 413`) | `--max-fanin-mb` |
| **HTTP Admission & Rate Limit** | Fixed worker pool + TLS-aware 503 overflow pool + optional per-API-key token bucket (`429 + Retry-After`) | `16` workers (shard) / `32` (coord); rate limit off | `--workers`; `--rate-limit-rps` (a positive value enables the limit) |

---

## 3. S3 Catalog, Compaction & Key Rotation

1. **Manifest Discovery (`src/storage/compactor.rs`):**
   - Manifest commits use S3 conditional `PUT ... If-None-Match: *` (CAS on epoch `v0000000000000001.json`).
   - Writers update a small `_latest` hint pointer; readers load `_latest` in **1 GET** and probe forward with exponential + binary `HEAD` probes (falling back to `LIST` only when the hint is missing or stale beyond the probe window, never as the normal path over millions of historical manifests).
   - Once inline segments exceed `256`, older entries are frozen into immutable **Iceberg-style manifest list partitions** (`segment_list_refs`) so the root manifest stays kilobytes even at 100,000+ segments.
2. **Stateless Streaming Compaction (`trajectdb compactor`):**
   - Separate stateless Kubernetes pods run a **bounded streaming K-way min-heap merge** over row groups (peaking at O(K) row groups in RAM, never whole segments), retire source segments with timestamps, run deferred GC after `gc_grace_secs`, and prune old manifests (`keep_manifests`).
3. **Envelope Encryption & Key Rotation (`KeyRing`):**
   - `KeyRing` loads versioned KEKs from the file named by `--kms-key-file`, or from the environment variable **named** by `--kms-key-env` (the flag takes the variable's name, not the key). The specification is JSON (`{"active_kid": 2, "keys": {"1": "<64-hex>", "2": "<64-hex>"}}`) or a bare 64-char hex key.
   - `rotate_encryption_key(new_kid, new_key)` is a Rust API on `TrajectDb` for embedded use; `trajectdb serve` has no command or flag that calls it. On an already encrypted database, new WAL records, `.tseg` segments, `.tpak` packs and `.tsst` tables then use the new `key_id`, existing files of those kinds are not re-encrypted, and older key IDs stay in the ring for decryption (see the [`rotate_encryption_key` notes](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) for the metadata stores it rewrites and for the first call on a plaintext database).
   - To rotate the key ring of a running server, follow the [rotation runbook](architecture/storage.md#rotation): add the new key ID while keeping the old `active_kid`, restart every process, then set `active_kid` and restart again, keeping old key IDs as long as any file or backup uses them. The superuser route `POST /api/v1/security/kms/rotate` is a separate mechanism that rotates the envelope key of a configured `--kms-provider`.
