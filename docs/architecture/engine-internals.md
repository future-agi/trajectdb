# Engine Internals

TrajectDB is a single-binary columnar and content-addressed storage engine, with optional Multi-Raft shard replication, written in Rust (the default `full` build also links C `libzstd` through `zstd-sys` and uses `rustls` with `ring`, which includes C and assembly) **purpose-built and deeply optimized for LLM/AI agent trajectories, conversations, evals, embeddings, and robotics streams** — while delivering **full ClickHouse-style disk-paged custom tables (`.ctseg`), zero-rewrite online schema evolution across both custom tables and built-in `spans`/`scores`, semi-structured `JSON`/`Dynamic` storage, and unified atomic BLAKE3 `BACKUP`/`RESTORE`**.

The [architecture overview](../ARCHITECTURE.md) covers clients and topology. This page follows a write inside a shard and describes how the query engine locates the resulting rows. Start with the [replication modes](deployment-modes.md#replication-modes) and [sync defaults](durability.md#sync) when interpreting a successful response.

---

## 1. End-to-End Storage & Query Dataflow

<!-- illustrative -->
```mermaid
flowchart LR
    Write["Ingest Request\nClickHouse Native TCP (:9000, TLS+LZ4, 5,500+ Frame Fuzz-Hardened)\nClickHouse HTTP | OTLP / Flight SQL (Hardened Auth+Caps) | Native JSON | PGwire"] -->|Unreplicated| WAL["Durable Write Path\nRedo-only WAL (--wal-fsync-every 1) + TAE2 KMS\nOR End-to-End --stateless-s3 (No .wal/.tseg in --data)\nUnified Atomic BLAKE3 BACKUP / RESTORE"]
    Write -.->|Optional Multi-Raft| Raft["Multi-Raft Shard Quorum (opt-in)\nRaft §9.6 Pre-Vote + §4.2.3 Leader Lease + Hardened CheckQuorum\nStreaming Snapshots v2 (Versioned Dirs, 96 MiB Raw Cap per Chunk)\nSchema-Evolution DDL, Custom Table, MV & Dict Replication + FencingGuard"]
    Raft -->|Apply| WAL
    WAL --> Mem["Lock-Free Arc<Span> Memtable\nLossless Raw IDs + Cross-Tenant SpanLwwKey\nIncremental MVs (.wal) + Eval LSM (.tsst)\nBounded Custom Table Memtable (65,536 Rows)"]
    Mem -->|3-Phase Off-Lock Flush| Seg[".tseg Columnar + .tidx FST (TIX2 Unicode) + .tdv Roaring DV\nDisk-Paged .ctseg Custom Tables (LZ4 + CRC32C + Zone Maps)\n48B LazySegmentCatalog + SA02/TB64 + 11 Skip Blooms\nmax_mmap_segments=4096 (pread fallback)"]
    Seg --> Pool["256 MiB CLOCK-LRU Pool\n16 Shards x 16 MiB\nZero-Copy mmap / Coalesced S3 Range-GET"]
    Seg --> S3["S3 / MinIO Object Store\nStateless S3 Delta Manifests + Inline TraceId Blooms\nstateless_state/ (KMS, RBAC, Scores, Catalog, builtin_schema_extensions, Tombstones)\n64 MiB .tpak Merkle Packs + LWW Compactor"]
    Pool --> Exec["Vectorized SIMD Executor\n.tidx TIX2 FST + .ctseg Zone-Map Pruning (scan_rows_filtered)\nZero-Rewrite ALTER TABLE + BuiltinColumnExtension + JSON/Dynamic\nDictionaries (dictGet*) | ARRAY JOIN + Lambdas | Coordinator Arrow IPC Gather"]
```

### Write path {#write-path}

The [engine](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) parses a span, applies configured transformations and prepares its searchable fields. A normal local write appends to the redo-only, CRC32C-framed [WAL](https://github.com/future-agi/trajectdb/blob/main/src/storage/wal.rs). Concurrent requests may share a sync. The writer inserts the rows into a striped memtable and schedules secondary indexing.

A flush takes a snapshot so later writes can continue. Readers include both the active and flushing memtables until sealed segments become visible. [Local columnar segments](storage.md#layout) contain compressed row groups and a directory of byte ranges. A [content-addressed store](https://github.com/future-agi/trajectdb/blob/main/src/storage/merkle_dag.rs) can share messages and blobs between spans using hashes and links to earlier messages.

With object-store-primary publication, sealed files upload before a new manifest references them. In [stateless mode](deployment-modes.md#publication), spans instead enter remote micro-segments and carry their ordered input messages inline. Older compactors that do not preserve this suffix can discard those messages. Upgrade readers and compactors before enabling such writers.

The stateless writer applies configured PII redaction before storing messages in the `MSG1` row suffix. The optional `PRT1` extension retains ordered multipart data. Trace reads, dataset prompt resolution, replay plans and timelines use the remote winning span versions. A replay plan returns the messages directly. Its checkpoint has no stored `context_dag_head` for an inline prompt, and replay checkpoints remain local to the writer. [Prefix analysis](storage.md#budget) builds a temporary index for the query. Existing rows written without messages cannot recover them from the suffix. Do not downgrade compactors while these rows are present.

**Stateless mode still uses local disk.** The temporary WAL and evaluation store for memories, sensor frames, plans and voice turns do not survive restart. Review [record durability](durability.md#records), [async loss windows](durability.md#stateless) and [recovery limits](failure-model.md#pitr).

---

## 2. ClickHouse Native TCP `:9000` Server in Rust (`src/server/clickhouse_tcp.rs`)

TrajectDB implements the binary ClickHouse Native TCP wire protocol in its own Rust code, without ClickHouse C++ FFI, enabled via `--clickhouse-tcp-port <PORT>` on both `trajectdb serve` and `trajectdb coordinator`. In the default `full` build, TLS uses `rustls` with `ring` and optional ZSTD `0x90` frames use `zstd-sys` (C `libzstd`):

- **Protocol & Framing:** Negotiates ClickHouse wire revisions **`54405..=54460`** (`min(client_rev, 54460)`), handling `Hello`, `Addendum` (`>= 54458`), `Ping`/`Pong`, `Query`, `Data` (binary columnar blocks for `INSERT` & external tables), `Cancel`, and `TablesStatusRequest` — compatible with Python **`clickhouse_driver`** and **`clickhouse-client`**.
- **Pure-Rust CityHash128 + LZ4 Block Compression:** Encodes/decodes ClickHouse's native compressed block framing `[16B CityHash128][1B method=0x82][4B compressed_size_incl_9B_hdr][4B uncompressed_size][LZ4 raw block]` using TrajectDB's internal pure-Rust CityHash128 and `crate::codec::lz4`.
- **Dynamic Schema Reflection & Full 28+ Type Wire Round-Trips (`spans`/`scores` Extensions + Complex Types):** `describe_insert_target` and `execute_local_insert` reflect live `BuiltinColumnExtension` columns on `spans` and `scores` (mapping declared and renamed extension names onto their stable `ext.attr_key` with `CustomColType::coerce_value` via `apply_span_builtin_extensions`), reflect newly added/renamed/modified custom-table columns immediately after `ALTER TABLE`, support all 28+ `CustomColType` variants (`Vector(N)` as `Array(Float32)`, `SimpleAggregateFunction`, `JSON`/`Dynamic`/`Variant`/`Object`, pre-1970 `Date32` via `div_euclid`, `Decimal` non-finite clamping, SQL `''` enum escaping, and `YYYY-MM-DD` date parsing), and preserve `Tuple(...)`/`Array(...)`/`Vector`/`Map(...)` wire types cleanly on non-empty TCP `SELECT`s as well as accurate schema hints on 0-row, all-null, and `UInt64` results.
- **Native TLS 1.3 & Coordinator Trait Abstraction:** Wraps accepted TCP sockets in `rustls::StreamOwned<ServerConnection, TcpStream>` with bounded handshake deadlines whenever `--tls-cert`/`--tls-key` are configured (`:9440`/`:9000`). All execution routes through the `ClickHouseTcpHandler` trait — implemented both by `LocalDbClickHouseHandler` (single-node shards) and the Distributed Coordinator (multi-shard routing, schema-evolution DDL broadcast, and Multi-Raft quorum).
- **Live Per-Query Re-Authorization, Identifier Validation & Anti-Spoof Guard:** Every `Client::Query` re-executes `handler.authenticate(...)` against live RBAC/OIDC state so revoked API keys, dropped roles, and updated tenant RLS policies take effect immediately on open TCP sessions (returning ClickHouse exception `Code: 497` on denial and rejecting `Client::Data` blocks *before* draining if the caller lacks `can_write` or sends blocks outside `INSERT`). `resolve_local_insert_target` and `parse_streaming_insert` strictly validate target table and column identifiers (`is_valid_sql_ident`) before `DESCRIBE`/SQL generation, enforce up-front RBAC write/table/owner checks (for `spans`, `scores`, custom tables, and dictionaries) plus dictionary row tenant RLS, and close both top-level (`Code: 497`) and JSON-stringified (`metadata`/`resource_attrs`/`attributes_extra`) `__trajectdb_raw_*` smuggling bypasses. Raw API keys are never written to audit logs.
- **Fuzz-Hardened Binary Decoders & DoS Caps (Verified by 5,500+ Adversarial Frames):**
  - Verified against a **5,500+ frame deterministic adversarial binary fuzzing suite** (`SplitMix64` + `XorShift64*` PRNG covering truncated streams, overflowing LEB128 varints, huge length prefixes, invalid UTF-8, deep nested `Array(...)` types, bogus `FixedString`/`LZ4`/CityHash128 frames, huge Array/Map offsets, random packet IDs, and rapid connect/reset storms) with **zero panics, zero OOMs, zero hangs, and zero leaked connection slots**.
  - **Incremental Bounded Reads (`read_exact_incremental`):** Avoids multi-MB upfront heap allocations on truncated length-prefixed or LZ4 frames, caps `Vec::with_capacity`, enforces `read_block_info` field caps (`16`), `drain_external_tables` block caps (`128`), per-offset `MAX_ELEMENTS_PER_BLOCK` Array/Map checks, `usize::try_from` varint guards, `MAX_TYPE_NESTING_DEPTH = 16` in `ChType::parse` and parameter formatting, and resilient accept-loop handling on transient `ConnectionAborted`/`ConnectionReset`/`Interrupted`.
  - Strict hard caps: `MAX_ELEMENTS_PER_BLOCK = 1_000_000`, `DEFAULT_MAX_BLOCK_ROWS = 1_000_000`, `DEFAULT_MAX_BLOCK_COLUMNS = 4096`, `MAX_COLUMN_NAME_BYTES = 256`, `MAX_COLUMN_TYPE_BYTES = 4096`, `MAX_FIXED_STRING_BYTES = 65_536`, `MAX_QUERY_DECODED_BYTES = 64 MiB`, `DEFAULT_MAX_PACKET_BYTES = 64 MiB`, `MAX_TABLES_STATUS_COUNT = 1024`, RAII connection-slot guard (`DEFAULT_MAX_CONNECTIONS = 256`), and up-front rejection of client-supplied `__trajectdb_raw_*` columns.

---

## 3. Row-ID-Aligned `.tidx` (`TIX2`) Unicode Case-Folded FST Inverted Index (`src/storage/fst_index.rs`)

TrajectDB builds an immutable **`.tidx` (`TIX2`) Row-ID-Aligned FST + 128-Row Block-Bitpacked Inverted Index** inline alongside each `.tseg` segment:

- **`TIX2` Unicode Case-Folding:** Applies Rust `char::to_lowercase()` Unicode case-folding consistently across indexing and query execution (`executor.rs`) while maintaining 100% backward reader compatibility with `TIX1` sidecars (falling back conservatively to full scan for non-ASCII / Unicode-foldable needles only on `TIX1` segments, guaranteeing **0 false negatives**).
- **Direct Physical Row-ID Alignment (`row_idx: u32`):** Every posting stores literal `.tseg` physical row IDs — zero doc-ID translation layer, intersecting directly with `.tseg` 64-row SIMD selection bitmasks and masking cleanly against `.tdv` Roaring Deletion Vectors.
- **On-Disk Format (CRC32C + Checked-Arithmetic Zip-Bomb Safe):**
  - **80-byte fixed header** (`TIX2` magic, version `2`) + **front-coded 64-term dictionary blocks** (each block independently CRC32C-checksummed)
  - **128-row Frame-of-Reference (FOR) block-bitpacked delta postings** with an 8-byte/block skip table enabling galloping intersection across multi-term `AND` queries
  - **Tiny in-RAM sparse FST anchor footer** (opened in `O(1)` locally or in **2 HTTP Range GETs** remotely on S3) + Roaring `core_overflow_rows` / `attr_overflow_rows` guaranteeing **100% sound recall even on `100 KB+` overflow payloads** + footer CRC32C + full-file CRC32C trailer.
- **Dual-Granularity, Namespace-Separated Indexing:** Indexes both word tokens and 3-gram substrings across `CoreAndPayload` (`0x01`), `AttributesOnly` (`0x02`), and `AllText` (`0x00`). Newer sidecars can omit the redundant `0x00` word namespace and answer `AllText` word queries from `0x01` ∪ `0x02`.
- **Coalesced Multi-Range Object-Store Reads (`coalesce_byte_ranges` / `get_ranges_coalesced`):** Merges adjacent or overlapping dictionary/posting byte ranges within `DEFAULT_COALESCE_GAP_BYTES = 64 KiB` and `DEFAULT_COALESCE_MAX_BYTES = 4 MiB` (`src/storage/fst_index.rs`) into minimal HTTP `206` Range GETs. The generic object-store default gap is 128 KiB (`DEFAULT_COALESCE_MAX_GAP_BYTES` in `src/storage/object_store.rs`).
- **Executor Pushdown & KMS/AEAD Encryption (`TIXE`):** Conjunctive `SEARCH_TEXT` / `TEXT_SEARCH`, `ANY_ATTR_CONTAINS`, `CONTAINS`, `STARTS_WITH`/`ENDS_WITH`, `LIKE`/`ILIKE`, `~`/`~*`/`REGEXP_LIKE`, and `position* > 0` push down into `ColumnarSegment::fst_search_multi_substrings` + `read_spans_at_rows`. When KMS/AEAD `key_ring` encryption is enabled, `.tidx` sidecars are sealed in a **`TIXE` AES-256-GCM envelope** wrapping `TIX1`/`TIX2` bound to AAD `tidx:{seg_id}`.

---

## 4. Lossless Arbitrary-String `span_id`/`trace_id` Preservation & Cross-Tenant `SpanLwwKey`

Real-world AI telemetry systems (ClickHouse, FutureAGI `ObservationSpan.id`, Lang-agnostic OTLP emitters) frequently use **dashed UUIDs**, **ULIDs**, or custom string IDs instead of canonical 16/32-char lowercase hex OTel IDs (`src/model/ids.rs`, `src/model/span.rs`, `src/ingest/otlp.rs`):

- **Lossless Parsing with Zero Overhead for Canonical Hex:** `TraceId::parse_lossless` and `SpanId::parse_lossless` compute deterministic 128-bit/64-bit internal IDs for fast Bloom/tree/shard indexing while preserving the exact original string in internal `__trajectdb_raw_trace_id`, `__trajectdb_raw_span_id`, and `__trajectdb_raw_parent_span_id` markers **only when non-canonical** — canonical lowercase OTel hex IDs incur **0 extra bytes** of storage overhead.
- **Anti-Spoof Stripping & Rejection:** All ingest entrypoints (native JSON, OTLP HTTP/gRPC, ClickHouse HTTP, and ClickHouse Native TCP) strip or reject any client-supplied internal `__trajectdb_raw_*` attributes/columns before binding authentic parsed IDs.
- **Cross-Tenant `SpanLwwKey` Isolation:** LWW version deduplication, memtable/cold updates, and tombstone suppression key every span by **`SpanLwwKey { tenant_scope, trace_id, span_id, raw_span_id }`** — for stamped rows (written through a role with span RLS policies or by a superuser with `lww_scope`), `tenant_scope` uses the server-stamped RLS scope so Tenant A cannot overwrite or tombstone Tenant B's stamped span even if both tenants emit identical span/trace IDs. Legacy unstamped rows (written without span policies or before RLS stamps existed) fall back to attribute scope and are not backfilled, so two unstamped rows with identical IDs and attribute scope share one key; see [last-write-wins key](consistency.md#identity). Evaluation score keys and IDs are similarly tenant-scoped.

A deletion vector (`.tdv`) can hide physical rows before compaction removes them. When matching versions, the [last-write-wins key](consistency.md#identity) determines which span is visible. Review [reserved version and deletion attributes](../getting-started/concepts.md#reserved-names) before mapping source fields.

---

## 5. Incremental `AggregatingMergeTree` MVs, ClickHouse Dictionaries & Generic `ReplacingMergeTree` Tables {#tables}

### A. Incremental `AggregatingMergeTree` Materialized Views (`src/storage/materialized_views.rs`)

- **`O(batch)` Incremental WAL (`TMVW`) + Atomic Checkpoints (`TMVS`):** Appends CRC32C-verified delta frames to `<data_dir>/mv_states/<mv_name>.wal` serializing **only groups touched by the current batch**, and writes atomic `.bin` checkpoints every `DEFAULT_MV_CHECKPOINT_EVERY = 64` batches (or on `FLUSH`).
- **`POPULATE`, Nested Expressions & `*Merge` Combinators:** Evaluates nested ClickHouse expressions (`eval_mv_expr`: casts, `coalesce`/`ifNull`, `if`, `toStartOfMinute`/`Hour`/`Day`, `toStartOfInterval`, literals, arithmetic), tracks exact sets up to `UNIQ_EXACT_CAP = 4096` before spilling to 1024-register HLL, maintains bounded `QuantileState` sketches (`256` centroids), and merges cleanly via `*Merge` SQL combinators.
- **Idempotent LWW Retraction:** Tracks seen spans by `Span::lww_key()` + `lww_version()` so duplicate retries never double-count and higher-version updates or tombstones retract prior reversible contributions. The in-memory seen set spills to a sorted file at `SEEN_MEM_SPILL_THRESHOLD = 65,536` entries (see [Limits](#limits) for checkpoints written under the former cap).

### B. ClickHouse Dictionaries (`src/storage/dictionaries.rs`)

- Atomic persistence at `<data_dir>/dictionaries/<name>.json` (or `catalog_bundle.json` in `--stateless-s3` mode), supporting `FLAT`, `HASHED`, and `COMPLEX_KEY_HASHED` layouts with `LIFETIME` TTL auto-refresh (`last_loaded_epoch_secs`).
- **Hardened Multi-Tenant & `FILE` Security:** Per-dictionary ownership (`owner_role`, `tenant_scope`) + per-row tenant RLS filtering on `dictGet*` / `dictHas` / reloads. `FILE` (`JsonFile`) sources strictly require `is_admin == true`, canonicalized membership in configured `allowed_file_dirs`, regular-file (`is_file()`) checks rejecting devices/FIFOs, and bounded **`MAX_DICT_FILE_BYTES = 32 MiB`** reads via `Read::take(limit + 1)` performed **outside** the store write lock.

### C. Disk-Paged Columnar `.ctseg` Custom Tables & Zero-Rewrite Online Schema Evolution (`src/storage/custom_tables.rs`)

- **Bounded Memtable + Immutable `.ctseg` Segments (Zero RAM Ceiling):** Every custom table (`MergeTree`, `ReplacingMergeTree(version, is_deleted)`, `ReplicatedReplacingMergeTree(...)`, `AggregatingMergeTree`) buffers recent writes in a bounded memtable (`DEFAULT_MEMTABLE_MAX_ROWS = 65_536`, configurable via `with_memtable_max_rows`) backed by a CRC32C WAL (`CTWL`). When the memtable reaches capacity (or on `flush_table`, `flush_all`, `compact_table`, or `BACKUP`), it atomically writes+fsyncs+renames an immutable **`<data_dir>/custom_tables/<table>/seg_{seg_id:06}.ctseg`** segment (`CTSG` v1 magic + per-block & file CRC32C), updates atomic `manifest.json`, clears the memtable, and resets `.wal` with `flushed_through_seq = next_write_seq` so crash recovery never replays or duplicates flushed rows. Legacy `.snap` + `.wal` tables open and migrate transparently. A corrupt `.ctseg` header or directory, a missing manifest segment, or mid-file WAL corruption fails `TrajectDb::open` closed and leaves the files on disk untouched; only a torn WAL tail is logged and truncated (see [table engines](../reference/table-engines.md)).
- **Stable `col_id` Directory, LZ4 Compression & Per-Column Zone-Map Pruning (`scan_rows_filtered`):** Each `.ctseg` segment stores a per-column directory keyed by stable monotonic `col_id: u32` (plus reserved `WRITE_SEQ_COL_ID` for LWW tie-breaking and `EXTRA_COL_ID = u32::MAX` for flexible extra JSON fields), dense typed binary column blocks compressed via `crate::codec::lz4`, and per-column min/max **`ZoneMapRange`** (`Int`/`UInt`/`Float`/`Str`) metadata. SQL `WHERE` predicates (`=`, `>=`, `>`, `<=`, `<`, `BETWEEN`) compile into `CustomScanPredicate`s passed to `scan_rows_filtered`, skipping non-matching `.ctseg` segments completely and reading only projected `col_id` blocks from matching segments before merging with the memtable and applying `FINAL` LWW dedup.
- **Zero-Rewrite Online Schema Evolution & Mutations:**
  - `ADD COLUMN` (`FIRST` / `AFTER` / `LAST`): assigns a fresh `col_id` and bumps `schema_version`; historical `.ctseg` rows materialize `DEFAULT` values — or **automatically promote matching preserved keys from `__extra`** — with zero historical segment rewrite.
  - `RENAME COLUMN`: updates column display name while preserving `col_id`, mapping historical `.ctseg` blocks seamlessly with zero rewrite.
  - `MODIFY COLUMN`: dynamically coerces historical `.ctseg` values to the new `CustomColType` on read.
  - `CLEAR COLUMN`: records `col_cleared_before_seq[col_id] = next_write_seq` so historical rows with `write_seq < cleared_seq` read as default/`NULL` while newer rows retain values.
  - `DROP COLUMN`: adds `col_id` to `dropped_col_ids` (hidden immediately on read; physical `.ctseg` bytes reclaimed on `compact_table`).
  - `UPDATE ... WHERE` / `DELETE WHERE` / `RENAME TABLE` / `TRUNCATE TABLE`: WAL-durable, crash-safe atomic mutations across memtable + `.ctseg` segments with owner/tenant RBAC enforcement (`check_owner_access`), atomic `catalog.json` persistence, and reserved built-in table name protection.
- **Semi-Structured `JSON` / `Dynamic` & Extra Columns:** Supports `CustomColType::Json` (`JSON`, `Object('json')`) and `CustomColType::Dynamic` (`Dynamic`, `Variant(...)`). When `allow_extra_columns = true` (default; configurable via `SETTINGS allow_extra_columns = 1|0`), undeclared top-level keys on `INSERT` are preserved in `EXTRA_COL_ID`, queryable via nested dot-path notation (`payload.items.0.name`), and promotable later via `ALTER TABLE ADD COLUMN`.

### D. Built-In `spans` / `scores` Typed Schema Extensions (`BuiltinColumnExtension`, `src/engine.rs`)

- **First-Class Online Schema Evolution on Built-In Tables:** Users can run `ALTER TABLE spans|scores ADD/DROP/MODIFY/RENAME/CLEAR COLUMN` directly on built-in telemetry and evaluation tables without sacrificing `.tseg` columnar layout.
- **Persistence & Stability:** Extensions (`BuiltinColumnExtension { name, attr_key, col_type, default_value, default_expr, cleared_before_ns, nullable }`) persist atomically in `<data_dir>/builtin_schema_extensions.json` and sync automatically to Stateless S3 (`stateless_state/builtin_schema_extensions.json`). Keep the extension metadata with the data.
- **Zero-Rewrite Semantics & Protocol Integration:** `RENAME COLUMN` preserves the underlying `attr_key` so historical spans/scores remain readable immediately; `CLEAR COLUMN` records a monotonic `cleared_before_ns` watermark; `MODIFY COLUMN` coerces historical values via `CustomColType::coerce_value`; core built-in column collisions are guarded; and SQL (`SELECT`, `WHERE`, `SELECT *`, `DESCRIBE`, 0-row `FORMAT JSON` `meta`), REST `POST /api/v1/spans`, ClickHouse HTTP, and ClickHouse Native TCP `:9000` all expose extension columns as native typed columns.

### E. Evaluation Storage (`src/storage/eval_lsm.rs`)

[Evaluation storage](https://github.com/future-agi/trajectdb/blob/main/src/storage/eval_lsm.rs) buffers changes to scores and other mutable records, then writes sorted `.tsst` files. Its persistence depends on the selected write path. On a Multi-Raft replica, compaction keeps the delete markers of keyed records such as memories. A follower that installs a snapshot then removes the deleted keys and stores each record at the leader's version. Storage grows with the number of distinct deleted keys. A snapshot from a release without these versions still installs, and its records take the follower's clock.

---

## 6. `.tseg` Columnar Layout, Wired `LazySegmentCatalog`, `max_mmap_segments` & Skip Indexes

Every memtable flush partitions high-cardinality multi-tenant spans deterministically by `blake3(project_id) % P` and writes immutable `.tseg` columnar segments (`src/storage/columnar_seg.rs`).

### Wired 48-Byte `LazySegmentCatalog`, Bounded `mmap` & 64-Partition `DiskHashIndex`

These structures bound the RAM and virtual memory that would otherwise grow as `O(N_segments + N_chunks)` (`src/storage/disk_index.rs`, `src/storage/columnar_seg.rs`, `src/storage/merkle_dag.rs`). They do not establish a tested capacity; see [limits](../reference/limits.md).

- **Wired `LazySegmentCatalog` (`catalog.zidx`):** When enabled (unencrypted mode), synced automatically across flush, compact, purge, mount, and restart. Keeps only a compact `#[repr(C)]` **48-byte `SegmentHotHeader`** (`seg_id, min_ts, max_ts, disk_offset, row_count, disk_len, payload_crc, flags`) hot in RAM (~`48 MB` per `1,000,000` segments) and pages full `SegmentZoneMap` + skip Blooms via a bounded LRU after time-range pre-filtering (`segments_overlapping_time`).
- **Bounded `max_mmap_segments` (Default `4,096`):** `DbConfig::max_mmap_segments` caps active `mmap` descriptors to stay safely below Linux `vm.max_map_count` even across tens of thousands of segments, falling back seamlessly to zero-mmap `pread` reads for excess segments.
- **64-Partition `DiskHashIndex<const VSIZE: usize>` + Fast `checkpoint.meta` Boot:** Backs `MerkleDagStore` (`merkle_idx/chunks` `DiskHashIndex<20>` and `merkle_idx/nodes` `DiskHashIndex<77>`, `DEFAULT_MAX_RAM_INDEX_ENTRIES = 262_144`) using 4 KiB CRC32C blocks, sparse fences, Split-Block Blooms, CLOCK-LRU cache, and crash-safe K-way compaction. On every `spill_ram_index_to_disk`, an atomic `merkle_idx/checkpoint.meta` persists pack/DAG log offsets for **`O(tail)` fast restart**.

### `.tseg` Row Groups & 11 Split-Block Skip Indexes (`SBB1`) {#skip-indexes}

Each `.tseg` segment stores column-striped row groups (enabling `ColMask` projection and S3 byte-range GETs), a sorted `(trace_proj, trace_id, start_ns)` `trace_index` (`O(log T)` trace lookups), exact `SegmentZoneMap` min/max/dictionary summaries, and **11 single-cache-line Split-Block Bloom & trigram skip indexes** (`src/storage/bloom.rs`, 256-bit register-blocked `SBB1` with Lemire reduction). The planner uses this [segment metadata](https://github.com/future-agi/trajectdb/blob/main/src/storage/columnar_seg.rs) to rule out data before reading payloads. Bloom filters can return false positives, so candidates still need predicate checks.

| Skip Index Field | What It Indexes | Queries Accelerated |
| :--- | :--- | :--- |
| Zone maps (not a Bloom) | Minimum and maximum time, duration and cost at segment and row-group level | Time-range, latency and cost filters skip ranges that cannot overlap |
| `models` set (not a Bloom) | Exact set of model names | `model = '...'` rejects segments without that model |
| `trace_bloom` / `span_bloom` | 128-bit `trace_id` / 64-bit `span_id` | Point trace/span lookups & `GET /api/v1/traces/<id>/tree` |
| `user_bloom` / `conversation_bloom` | Exact `user_id` / `conversation_id` (`session_id`) | User & session point filters |
| `project_bloom` | `project_id`, `org_id`, `workspace_id` | Multi-tenant scans & tenant isolation (narrows the scan; authorization is a separate check) |
| `tool_bloom` / `experiment_bloom` | Exact `tool_name` / `experiment_id` | Tool failure diagnostics & experiment comparisons |
| `trigram_bloom` | Lowercased ASCII 3-grams of core string columns | `LIKE`/`ILIKE`, `CONTAINS`, `STARTS_WITH`, `ENDS_WITH`, AST-extracted regex literals |
| `attr_val_bloom` | Lowercased `key\0val` pairs for scalar attributes | `attributes->'k' = 'v'` & `environment` RLS |
| `attr_trigram_bloom` | Lowercased ASCII 3-grams of string attribute values | `attributes->'k' ILIKE '%needle%'` & `ANY_ATTR_CONTAINS` |
| `payload_trigram_bloom` | Lowercased ASCII 3-grams of `output_text`, `status_message`, `tool_args`, `tool_result`, latest `input_messages` | `CONTAINS(output_text, 'needle')` |

A filter skips candidates only if the available index covers that predicate. Optional [text sidecars](../guides/vector-and-hybrid-search.md#files) add full-text coverage.

---

## 7. Deletion Vectors (`TDV1`), `SA02`/`TB64` Attributes & Vectorized Execution

- **Roaring+Run Deletion Vectors (`TDV1`, `src/storage/deletion_vec.rs`):** Adaptive 16-bit `Array`/`Bitmap`/`Run` containers with monotonic `revision`, hardware CRC32C, and vectorized `O(words)` `live_mask &= !dv` masking across every scan, aggregation, `.tidx` FST candidate lookup, and rollup. `COMPACT`, `VACUUM`, S3 publish, and Cold/Tape tiering materialize live-only `.tseg` files so GDPR deletions never resurrect.
- **`SA02` 2,048-Column Shredded Attributes + `TB64` 64-Way Overflow Tail (`src/storage/attr_store.rs`):** Flattens up to `2,048` hot attribute paths per segment into direct-seek typed subcolumns (`Int64`, `Float64`, `Bool`, `String`) and stripes sparse long-tail keys across `64` independently LZ4-compressed `TB64` micro-buckets (`blake3(key) & 63`).
- **256 MiB 16-Shard CLOCK-LRU Pool & Vectorized Fast Paths:** Reuses decoded columnar vectors across hot analytical queries, accelerates shredded `WIDTH_BUCKET` histograms on robotics frame data (`321K` DROID frames, query `R7b` in [real-world benchmarks](../benchmarks/real-world-benchmarks.md)), and executes strict SQL 3VL + true typed JSON `meta` inference (returning accurate ClickHouse column types in `meta` even on 0-row results).

---

## 8. Redo-only WAL, Unified Atomic BLAKE3 `BACKUP`/`RESTORE`, Cloud KMS, Merkle-DAG `.tpak` & `.thnsw` v3 Vectors

- **Durable WAL Default (`--wal-fsync-every 1`):** `SyncMode::Always` with Leader-Follower Group Commit, hardware CRC32C, torn-tail repair, NIST AES-256-GCM (`TAE2`) Cloud KMS envelope encryption, and PITR replay from a bounded `wal_archive/` (4,096 segments / 512 MiB by default; pruning makes earlier targets unavailable, see [point-in-time recovery](failure-model.md#pitr)). The WAL is redo-only and cannot undo arbitrary statements.
- **Unified Atomic BLAKE3 `BACKUP` / `RESTORE` (`src/storage/backup.rs`, `src/engine.rs`):** `TrajectDb::backup_to` flushes the span memtable/WAL/indexes (`self.flush()`), all disk-backed custom tables (`custom_tables.flush_all()`), and incremental MVs (`mv_catalog.flush()`) before recursively snapshotting the storage root into a single BLAKE3-manifested archive covering WAL, `.tseg`/`.tdv`/`.tidx`, Merkle `chunks/`, `.thnsw` vectors, `eval_lsm`, RBAC/KMS `envelopes.json`, disk-backed `custom_tables/` (`.ctseg`/`.wal`/`catalog.json`), `mv_states/` + `mv_catalog.json`, `dictionaries/`, and `builtin_schema_extensions.json`. Segment files and `.tsst` files that the published manifests no longer list are skipped. `verify_backup` validates every file's BLAKE3 digest, byte length, and `files_count`, and `restore_backup` verifies the entire archive *before* retiring any existing file, stages and syncs the full tree under the target, and installs it through a durable restore intent so deleted tables/MVs/dictionaries never linger after restore. See [Backup and restore](../operations/backup-restore-pitr.md).
- **Merkle-DAG Prefix Dedup & 64 MiB `.tpak` S3 Packfiles:** Deduplicates multi-turn `input_messages` prefixes (`12.41×` on SWE-bench / SWE-smith, see [Lossless compression](lossless-compression.md)), stores `FM01` FastCDC blobs and `TI01`/`FD01`+`TD01` lossless images protected by `MediaAclStore`, and uploads batched 64 MiB `.tpak` packfiles (`~4,000×` fewer S3 PUTs than one object per chunk: a full 64 MiB pack holds about 4,096 chunks at the 16 KiB FastCDC average).
- **Vector Search (`.thnsw` v3 `THN3` + `TV01`):** Multi-layer HNSW with 2-round Walsh-Hadamard 1-bit **RaBitQ** shortlist (`32×` smaller than `f32`), AVX2/NEON **SQ8** rerank, optional bit-exact lossless `f32` `TV01` trailer, and `k = 60` hybrid BM25+HNSW RRF search. The text and vector indexes have [different coverage limits](../guides/vector-and-hybrid-search.md#limits).

---

## 9. True End-to-End Stateless S3 Server Mode, 3-Phase Off-Lock Flush & LWW Compaction

TrajectDB supports **two complementary S3-native architectures**:

### A. True End-to-End Stateless S3 Server Mode (`trajectdb serve --stateless-s3`, `src/storage/stateless_ingest.rs`)

`--stateless-s3` is **wired completely end-to-end into `trajectdb serve`**:

- **Zero `.wal` / `.tseg` Files in `--data`:** Local WAL, segment and scratch state is redirected to a per-instance ephemeral temp directory, so no `.wal` or `.tseg` files are created in the data directory. Span batches build ephemeral `.tseg` + `.tidx` (`TIX2`) micro-segments in that scratch space, upload them to S3, and commit via **32-retry (default, `--stateless-s3-max-cas-retries`) jittered optimistic CAS (`If-None-Match: *`)** with ambiguous-CAS `commit_nonce` resolution. The scratch WAL and the evaluation store for memories, sensor frames, plans and voice turns do not survive restart.
- **`Sync` Default & `Async` Background Timer Flush:** `--stateless-s3-durability sync` (default) awaits durable S3 PUT + CAS manifest commit before ACKing the caller. `--stateless-s3-durability async` buffers in bounded RAM (`max_retry_bytes` backpressure -> HTTP `429`) and flushes automatically via a lightweight background timer (`TRAJECTDB_STATELESS_FLUSH_INTERVAL_MS`).
- **Incremental Delta Manifests & Compaction (`--stateless-s3-snapshot-every 64`):** Writes compact `format: "delta"` manifest entries between periodic full snapshots (`snapshot_every`, default `64`) so readers only fetch newly committed delta files. Stateless compaction merges micro-segments with cross-segment `SpanLwwKey` deduplication and retains winning tombstones during partial compaction so uncompacted segments never resurrect deleted rows.
- **Inline TraceId Bloom Pruning:** Each segment metadata record in the stateless manifest carries an inline TraceId Bloom filter for `O(1)` RAM segment pruning on trace lookups — alongside progressive newest-first (`max_ts DESC`) early-stop scanning and bounded CLOCK-LRU read-through caching.
- **S3-Persisted State Objects & Tombstones (`<prefix>/stateless_state/`):** Persists and restores `kms_envelopes.json`, `rbac_state.json`, `scores_state.json`, `builtin_schema_extensions.json`, recursive `catalog_bundle.json` (nested `custom_tables/<table>/*.ctseg`, `mv_states/`, `mv_catalog.json`, `dictionaries/`), and `legacy_mvs_state.json` directly in S3 via `sync_catalog_to_stateless_s3()`, while manifest `has_tombstones`/`has_lww` flags preserve deletes and LWW updates across cold pod restarts. These state objects are written with plain PUTs without CAS, so run **one writer pod per stateless prefix**: the last write wins. A custom-table insert can re-upload every file under `custom_tables/`, and a score write serializes all scores, so cost grows with stored state (see [stateless limits](deployment-modes.md#limits)).

### B. 3-Phase Off-Lock S3 Flush & Version-Aware LWW Compaction (`--object-store-primary`)

- **3-Phase Off-Lock Flush (`src/engine.rs`):** `prepare_offlock_publish` (brief lock) -> parallel S3 PUTs & CAS manifest commit (**no `self.inner` lock held during network I/O**) -> `commit_offlock_publish`. Sealed files upload before a new manifest references them.
- **Cross-Tenant `SpanLwwKey` Compaction & Cross-Bucket Tombstone Retention:** Both live query reads and `compact_all` / stateless K-way compaction reconcile highest `_version`/`_peerdb_version` per `SpanLwwKey(tenant_scope, trace_id, span_id, raw_span_id)` and retain winning tombstones across buckets during partial compactions.

---

## 10. Multi-Raft Shard Quorum (Streaming Snapshots v2) & Distributed Coordinator

### Shard-Scoped Multi-Raft Quorum (`src/cluster/multi_raft.rs`)

- Multi-Raft is opt-in (see [replication modes](deployment-modes.md#replication-modes)); by default a shard is unreplicated. When it is enabled, each data shard runs a Multi-Raft consensus group (`ShardRaftGroup`, three replicas in the chart example) with isolated consensus vs. propose worker pools, monotonic `FencingGuard` tokens, and `ShardLeaderRouter` automatic leader failover.
- **Raft §9.6 Pre-Vote & §4.2.3 Leader-Lease Protection:** Implements full Raft §9.6 Pre-Vote (`handle_pre_vote`, `send_pre_vote`, `on_pre_vote_response`, `PeerGroupRpc::PreVote`) paired with a §4.2.3 Leader-Lease guard (`has_active_quorum_lease` / `has_recent_leader_contact`). A restarted or partitioned lagging follower cannot increment `current_term` or depose a healthy leader while peers maintain an active leader lease.
- **Hardened CheckQuorum & Post-Compaction Grace:** Computes `check_quorum_window = max(2 * election_timeout_ms, 400ms)`, timestamps verified current-term peer ACKs on completion (`Instant::now()`), grants a `compaction_grace_until` window across synchronous snapshot compaction fsyncs, and triggers immediate `wake_peers()` after snapshot compaction so healthy leaders never self-demote under CPU/fsync contention.
- **Streaming Multi-Raft Snapshots v2 (Versioned Chunk Directories):** Replaces monolithic RAM snapshot assembly with a `SnapshotStreamManifest` and self-contained `SnapshotStreamChunk` files that followers apply one at a time. Span and score batches target about 2 MiB of raw JSON, and custom-table rows and keyed entries about 1 MiB. A larger row or entry travels in its own chunk. The MV catalog and the dictionaries are each written as a definitions chunk followed by parts of about 1 MiB (view groups, identity history, dictionary rows). These chunks carry a v3 format tag that older releases do not read, and the leader sends them only to a follower that lists `snapshot_stream_v3` in its Raft replies. For a follower that has replied with `snapshot_format_v3` but without `snapshot_stream_v3`, it joins them back into one chunk each (a follower not yet heard from receives no snapshot until a reply reports its capabilities), and when such a chunk, or its request, would exceed 96 MiB it sends nothing, logs that the follower must be upgraded and retries after 60 seconds, or as soon as the follower lists `snapshot_stream_v3` in a reply. A follower on a build below Multi-Raft protocol version 3 answers HTTP 405 to `install_snapshot_v2` and receives no snapshot until it is upgraded: the leader sends it only empty AppendEntries and, while it needs the snapshot, lists it under `snapshot_held_peers` with `requires_upgrade: true`. A follower on this release rejects a chunk above 96 MiB raw (HTTP 413), or one in a newer format version (HTTP 400), with an error that names the reason; the leader then holds that follower back from that snapshot for 60 seconds instead of resending it. While a follower is held back, the leader sends it an empty AppendEntries every heartbeat, which resets its election timer and reports its capabilities without moving its log indexes. A follower held for size or a refused chunk is listed under `snapshot_held_peers` in the shard status; one held for a missing `snapshot_format_v3` capability, for capabilities not yet reported, or because the stored snapshot predates format 3 is reported in `snapshot_send_blocked_reason` instead. Each chunk is sent base64-encoded as one RPC body within the 96 MiB request limit, so no single row, keyed entry, view group, identity chunk or dictionary row can exceed that. Memory use is not constant: the leader reads each keyed namespace in pages of at most 8,192 keys (reading up to 2 MiB from each SST file and the memtable per page) but holds the whole MV and dictionary state while it exports them, and the follower tracks the keys it has seen until the stream ends. At the last chunk the follower also rebuilds the whole MV and dictionary state in memory before installing it, which the 96 MiB chunk limit does not bound. Chunks are published into immutable versioned directories (`snapshot_stream_v2/snap_<idx:012>_<nonce>/`, retaining the latest 2 generations) so concurrent peer streams never collide with snapshot compaction, and both streaming and legacy `InstallSnapshot` handlers reset leader-RPC election timers on every chunk (including `skip_old`) under resilient RPC timeouts (`500ms` connect, `1.5s` RPC, `5s` snapshot/ingress).
- **Shard-Scoped State, LWW, Scores & Schema-Evolution DDL Replication:** Persists per-shard `owned_traces.state`, replicates spans (with `SpanLwwKey` LWW), eval scores (`MultiRaftCmd::IngestScoreBatch`), and all custom-table, MV, dictionary, and schema-evolution DDL/mutations (`MultiRaftCmd::ExecuteDdl` with upfront SQL parse validation on `propose_cmd_local` and post-condition-checked idempotent replay in `apply_single_entry` so crash-recovery or follower catch-up never wedges `applied_index`), and persists crash-atomic `<state_dir>/active_migration.json` during 4-phase RCU rebalances.

### Distributed Coordinator: ClickHouse TCP, Cluster DDL Broadcast, Dremel V2 & Arrow IPC Gather/Shuffle

- **ClickHouse Native TCP (`--clickhouse-tcp-port`) & HTTP Routing:** Routes Native TCP (`:9000`) and HTTP `POST /` queries and `INSERT`s across shards (supporting built-in and custom tables) and broadcasts all schema-evolution and catalog DDL (`is_cluster_broadcast_ddl`: `CREATE`/`DROP` tables/MVs/dictionaries, `ALTER TABLE ... ADD/DROP/MODIFY/RENAME/CLEAR COLUMN / UPDATE / DELETE`, `RENAME TABLE`, `TRUNCATE TABLE`, and Postgres `UPDATE ... SET ... WHERE`) across all shards via Multi-Raft `ExecuteDdl` or parallel HTTP. It refuses `OPTIMIZE TABLE <span table> FINAL` (the operator full LWW reconcile, issued per node), and a replicated `ExecuteDdl` apply (including catch-up and restart replay) runs `OPTIMIZE ... FINAL` on a span table as the ordinary compaction, never the full reconcile.
- **Dremel V2 Fast Path & Arrow IPC Gather/Merge (`POST /api/v1/internal/shuffle`):** Pushes down partial `HllSketch`/`DdSketch` aggregates over `32` bounded workers with outlier-ejection circuit breakers, and streams typed Arrow IPC RecordBatches in parallel for arbitrary cross-shard `JOIN`s and `users`/`conversations` rollups (enforcing RBAC/RLS, `.tdv` live-row masking, replica failover, inter-shard mTLS, and `--max-fanin-mb` -> HTTP `413`).

---

## 11. Hardened Protocol, Engine Lock-Ordering & CLI Security Invariants

- **OTLP/gRPC & Arrow Flight SQL (`src/server/grpc.rs`):**
  - Enforces cross-tenant `validate_span_write_scope` and strips client-supplied `__trajectdb_raw_*` attributes before `db.ingest_spans` on OTLP/gRPC ingest.
  - Uses unified fail-closed `authenticate_http_bearer` across every Flight SQL RPC, enforces explicit `DoPut`/`DoAction` write-privilege checks (`GRPC_PERMISSION_DENIED`), maps `DbError::PermissionDenied`/`ResourceExhausted`/`Timeout` to exact gRPC status codes, enforces custom-table `check_owner_access` in `flight_all_tables`, merges built-in `spans`/`scores` extension columns into Flight schemas, applies recursive `sanitize_public_json`, enforces bounded result caps (`MAX_FLIGHT_RESULT_ROWS = 500_000`, `MAX_FLIGHT_MESSAGE_BYTES = 64 MiB`), and guards ticket/frame decoders against integer overflow and invalid UTF-8 role bytes.
- **Strict Global Lock Hierarchy & Maintenance Concurrency (`src/engine.rs`):**
  - Maintains a strict acyclic lock order (`mv_catalog` -> `custom_tables` -> `inner` -> `auth_cache`; `s3_publish_lock` -> `inner`) with zero ABBA deadlock paths.
  - `check_spans_integrity()` acquires a leaf `self.inner.read()` lock so concurrent `compact()`/`vacuum()` segment unlinks never cause false `No such file or directory` corruption errors, scans `*.wal` with overflow-safe `checked_add` verification, and both `compact()` and `vacuum()` re-check `merges_paused()` after acquiring `self.inner.write()` to eliminate TOCTOU windows.
- **SQL Parser & CLI Hardening (`src/query/parser.rs`, `src/bin/trajectdb.rs`):**
  - `parse_alter_table_stmt` enforces recursion and cardinality bounds (`MAX_ALTER_ACTIONS = 256`, `MAX_COL_MODIFIERS = 32`, `MAX_UPDATE_ASSIGNMENTS = 256`, `MAX_TYPE_DEPTH = 32`, `MAX_PAREN_DEPTH = 64`, strict `(` after `CODEC`, and non-empty `TTL`/`INDEX` checks), returning clean `QueryParse` errors with zero panics.
  - Interactive `trajectdb shell` and `trajectdb query` use quote/comment-aware statement splitting (`extract_complete_shell_statements` tracking `'...'`, `"..."`, `` `...` ``, `--`, `/* ... */`), decode `Transfer-Encoding: chunked`, detect `Content-Length` truncation, reject CR/LF in API keys, strip UTF-8 BOMs, and redact API keys and URL userinfo from all error messages and banners.

---

## Limits {#limits}

A view's in-memory set of seen span identities [spills at 65,536 entries](https://github.com/future-agi/trajectdb/blob/main/src/storage/materialized_views.rs) to a sorted file. Older checkpoints that reached the former [200,000-key cap](https://github.com/future-agi/trajectdb/blob/main/src/storage/materialized_views.rs) may already have dropped identities and double-counted retries. The loader marks that coverage invalid. Rebuild from complete source rows before trusting those aggregates.

For memory budgeting, account for both resident indexes and any fallback scan.

## Not supported

The WAL cannot undo arbitrary statements. [Recovery](failure-model.md) depends on the remaining history and storage type. A declared SQL secondary index is [catalog metadata](../guides/vector-and-hybrid-search.md#files), with no corresponding acceleration guarantee.
