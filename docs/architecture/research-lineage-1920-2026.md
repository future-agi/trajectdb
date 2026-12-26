# Database & Compression Research Lineage, Architecture Comparison & Roadmap (1948–2026)

!!! note "Historical design note"
    This page records the research background, an architecture comparison and the roadmap as they stood for the 1.12.0 source tree. It is not updated with each release. Roadmap rows are plans, not commitments, and no row is a tested capacity. For current behavior and limits, see the [architecture overview](../ARCHITECTURE.md) and [limits](../reference/limits.md).

Every storage primitive, compression codec, skip index, FST inverted index, cryptographic guard, and distributed protocol in TrajectDB is grounded in landmark peer-reviewed computer science research from **1948 to 2026** — implemented cleanly in Rust with minimal external runtime dependencies. The in-tree codecs and indexes are pure Rust; the full build also links native libzstd and uses the Apache Arrow and Parquet crates for interchange.

Use the [architecture overview](../ARCHITECTURE.md) for deployed behavior and [compression profiles](lossless-compression.md) for build dependencies and tuning.

This document maps:

1. **What TrajectDB implements** from 1948–2026 systems literature (with exact module paths).
2. **An honest architecture comparison: TrajectDB vs. LangChain SmithDB V2**.
3. **Scale-out work status** and the ranked Top-10 Roadmap (plans, not tested capacity).

---

## 1. Research Lineage Mapped Directly to TrajectDB Modules {#storage}

### Information Theory, Compression & Columnar Encoding (1948–2024)

| Era / Paper | Authors & Venue | TrajectDB Module | Concrete Implementation |
| :--- | :--- | :--- | :--- |
| **Information Theory & Entropy Bounds** (1948) / **Huffman** (1952) | C. E. Shannon (*BSTJ* 1948); D. A. Huffman (*IRE* 1952) | `src/codec/compress.rs` | Entropy-aware codec selection (`Fast` / `Balanced` / `MaxRatio`) + incompressible media passthrough |
| **LZ77** (1977) & **LZ4 / LZ4-HC** (2011) | J. Ziv & A. Lempel (*IEEE TIT* 1977); Y. Collet (2011) | [`src/codec/lz4.rs`](https://github.com/future-agi/trajectdb/blob/main/src/codec/lz4.rs), [`src/codec/compress.rs`](https://github.com/future-agi/trajectdb/blob/main/src/codec/compress.rs) | Pure-Rust framed LZ4 (`decompress_bounded`) with 8-byte match extension + lazy-match LZ4-HC. The full build also uses native libzstd. |
| **Burrows-Wheeler Transform (BWT)** (1994) | M. Burrows & D. J. Wheeler (*DEC SRC* 1994) | `src/codec/compress.rs` | `BwtMtfRleRans` (`<= 256 KiB` cold archival blocks in `MaxRatio` mode) |
| **Asymmetric Numeral Systems (rANS / FSE)** (2013–2014) | J. Duda (*arXiv:1311.2540* / 2014) | `src/codec/compress.rs` | 32-bit rANS with 12-bit normalized frequency tables (`M = 4096`) powering `Rans`, `LzRans`, and `DeltaRans` |
| **Gorilla XOR Floating-Point Compression** (2015) | T. Pelkonen et al. (*VLDB* 2015) | [`src/codec/columnar.rs`](https://github.com/future-agi/trajectdb/blob/main/src/codec/columnar.rs) | Leading/trailing-zero XOR float fallback |
| **FastCDC Content-Defined Chunking** (2016) | W. Xia et al. (*USENIX ATC* 2016) | `src/codec/media.rs` | 256-entry Gear-hash normalized chunker (`FM01`) for shift-invariant cross-trajectory blob deduplication |
| **FSST: Fast Random-Access String Compression** (2020) | P. Boncz, T. Neumann & V. Leis (*VLDB* 2020) | `src/codec/fsst.rs`, `src/codec/columnar.rs` | 255-symbol trained static symbol table with `O(1)` random access & compressed-domain equality |
| **Umbra 4-Byte Inline String Prefixes** (2020) | T. Neumann & M. Freitag (*CIDR* 2020) | `src/codec/columnar.rs` | `umbra_prefix_u32` inline prefix fast-reject on string predicates |
| **Chimp128 Lossless Float Compression** (2022) | P. Liakos, K. Papakonstantinopoulou & Y. Kotidis (*VLDB* 2022) | `src/codec/tensor.rs`, `src/codec/columnar.rs` | 128-entry ring-buffer XOR codec for smooth robotics kinematics, rewards, and `f32`/`f64` tensors |
| **BtrBlocks Adaptive Compression** (2023) | M. Kuschewski, D. Sauerwein, A. Alhomssi & V. Leis (*SIGMOD* 2023) | `src/codec/columnar.rs` | Adaptive Dict + RLE string encoding (Modes 0/1/2) + cascade codec selection |
| **ALP: Adaptive Lossless Floating-Point** (2024) | A. Afroozeh, L. X. Kuffó & P. Boncz (*SIGMOD* 2024 Best Artifact) | `src/codec/columnar.rs` | Bit-exact `\x00ALP1` decimal scaling + FOR bitpacking + exception patching for `cost_usd` & latencies |

### Storage Engines, Inverted Indexes, Deletion Vectors & Lakehouse (1979–2025)

| Era / Paper | Authors & Venue | TrajectDB Module | Concrete Implementation |
| :--- | :--- | :--- | :--- |
| **Merkle Trees / Content-Addressed DAGs** (1979) | R. C. Merkle (*PhD Thesis* 1979) | [`src/storage/merkle_dag.rs`](https://github.com/future-agi/trajectdb/blob/main/src/storage/merkle_dag.rs), `src/storage/disk_index.rs` | BLAKE3-256 prompt/blob prefix dedup (message chains refer to earlier prefixes by hash; stateless span records carry messages inline instead), 64-part `DiskHashIndex`, `checkpoint.meta` fast boot, **64 MiB `.tpak` S3 batching** |
| **System R & Cost-Based Query Planning** (1979) | P. G. Selinger et al. (*SIGMOD* 1979) | `src/query/planner.rs` | Predicate pushdown, ZoneMap/Bloom/FST skip planning, Top-K segment ordering |
| **Write-Ahead Logging** (background: ARIES, 1992) | C. Mohan et al. (*ACM TODS* 1992), cited as background only | `src/storage/wal.rs`, `src/engine.rs` | Redo-only, CRC32C-framed WAL without ARIES undo or compensation records; optional `TAE2` AES-256-GCM encryption (Cloud KMS), Leader-Follower Group Commit (`--wal-fsync-every 1` default), torn-tail repair, PITR from a bounded `wal_archive` (4,096 segments or 512 MiB by default; see [recovery limits](failure-model.md#pitr)) |
| **LSM-Tree** (1996) & **WiscKey Packfiles** (2016) | P. O'Neil et al. (1996); L. Lu et al. (*FAST* 2016) | [`src/storage/eval_lsm.rs`](https://github.com/future-agi/trajectdb/blob/main/src/storage/eval_lsm.rs), `src/storage/disk_index.rs`, `src/storage/merkle_dag.rs` | Mutable LWW `.tsst` SSTables + 64-part `.didx` disk hash index + 64 MiB S3 `.tpak` Merkle packfiles (batched S3 PUTs) |
| **C-Store** (2005) & **Late Materialization** (2006) | M. Stonebraker et al. (*VLDB* 2005); D. Abadi et al. (*SIGMOD* 2006) | `src/storage/columnar_seg.rs`, `src/query/executor.rs` | `.tseg` column striping, wired 48B `LazySegmentCatalog` + `max_mmap_segments = 4,096`, `ColMask`, bounded `O(K)` Top-K |
| **FST + FOR Block-Bitpacked Inverted Index** (2011 / 2015) | D. Lemire & L. Boytsov (*SPE* 2015); Lucene/FST | `src/storage/fst_index.rs` | Row-ID-aligned `.tidx` (`TIX2` Unicode case-folded) FST + front-coded 64-term blocks + 128-row FOR bitpacked postings + coalesced S3 Range GETs |
| **Roaring+Run Deletion Vectors & Iceberg v3 DVs** (2016–2025) | S. Chambi & D. Lemire (*SPE* 2016/2018); Iceberg v3 (2024–2025) | `src/storage/deletion_vec.rs`, `src/engine.rs` | `RoaringBitmap32` (Array/Bitmap/Run) `.tdv` sidecars (`TDV1` + CRC32C), deletes without segment rewrites, vectorized masking, zero-resurrection compaction |
| **S3 Conditional-Write Leaderless CAS** (2024) | AWS S3 `If-None-Match: *` / SharedMergeTree | `src/storage/compactor.rs`, `src/storage/stateless_ingest.rs`, `src/storage/object_store.rs` | `trajectdb serve --stateless-s3` (spans in object-store micro-segments with no span `.wal`/`.tseg` in `--data`, `Sync`/`Async`, delta manifests + inline TraceId Bloom pruning, S3 state objects & tombstones; the WAL and evaluation store use a per-process scratch directory, so memories, sensor frames, plans and voice turns are lost on restart) + 3-phase off-lock S3 flush |
| **Apache Iceberg Format v2 & Arrow Flight SQL** | Apache Iceberg / Arrow Flight SQL Specs | `src/storage/iceberg.rs`, `src/server/grpc.rs` | Pure-Rust Avro OCF 1.11.1 + Zstd Parquet v2 + full gRPC Arrow Flight SQL (`CommandStatementQuery`, catalog commands, `TFS1` tickets) |

### Vectorized Execution, Skip Indexes, Sketches, Search & Distributed Systems (1968–2025) {#search}

| Era / Paper | Authors & Venue | TrajectDB Module | Concrete Implementation |
| :--- | :--- | :--- | :--- |
| **Thompson Linear-Time NFA Regex** (1968 / 2007) | K. Thompson (*CACM* 1968); R. Cox / RE2 (2007) | `src/query/regex.rs` | ReDoS-proof linear-time NFA regex + AST literal trigram & `.tidx` FST pushdown |
| **Bloom Filters** (1970) | B. H. Bloom (*CACM* 1970) | [`src/storage/bloom.rs`](https://github.com/future-agi/trajectdb/blob/main/src/storage/bloom.rs) | Skip filters rule out some segment reads. A possible match still requires checking the row. |
| **Consistent Hashing** (1997) | D. Karger et al. (*STOC* 1997) | `src/cluster/sharding.rs`, `src/cluster/rebalancer.rs` | Virtual-node ring routing + crash-atomic `active_migration.json` 4-phase RCU online rebalancing |
| **MonetDB/X100 Vectorized Execution** (2005) & **Velox** (2022) | P. Boncz et al. (*CIDR* 2005); P. Pedreira et al. (*VLDB* 2022) | `src/query/simd.rs`, `src/query/executor.rs` | 64-row AVX2/NEON bitmasks, Dict-Once `LIKE`/`ILIKE`/`IN`, L1 flat-array `GROUP BY` & shredded `WIDTH_BUCKET` |
| **Split-Block Bloom Filters** (2007) | F. Putze, P. Sanders & J. Singler (*WEA* 2007) | `src/storage/bloom.rs` | Single-cache-line 256-bit `SBB1` Bloom with Lemire fast range reduction |
| **Okapi BM25 / Probabilistic Relevance Framework** (2009) | S. Robertson & H. Zaragoza (*FnTIR* 2009) | [`src/storage/fulltext.rs`](https://github.com/future-agi/trajectdb/blob/main/src/storage/fulltext.rs) | Full-text index and [ranking behavior](../guides/vector-and-hybrid-search.md) |
| **Reciprocal Rank Fusion** (2009) | G. Cormack, C. Clarke & S. Buettcher (*SIGIR* 2009) | [`src/engine.rs`](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | Hybrid ranking merges BM25 and HNSW candidate positions (`k = 60`). Results depend on candidate coverage. The query sketch in text-only hybrid search is lexical. |
| **Dremel N-Tier Serving Tree & Arrow IPC Gather/Merge** (2010 / 2020) | S. Melnik et al. (*VLDB* 2010 / 2020) | `src/cluster/coordinator.rs`, `src/cluster/shuffle.rs` | Dremel V2 sketch merge (`HllSketch`, `DdSketch`) + Coordinator Arrow IPC gather/hash-partitioned join & entity accumulator merge |
| **HyperLogLog++** (2013) & **DDSketch** (2019) | S. Heule et al. (*EDBT* 2013); C. Masson et al. (*VLDB* 2019) | `src/cluster/hll.rs`, `src/cluster/ddsketch.rs` | Mergeable distributed `UNIQ` (approximate), streaming rollup `HLL(field)` metrics, and relative-error quantiles (`P25`–`P99`, `MEDIAN`, `PERCENTILE_CONT`); query `COUNT(DISTINCT)` and `uniqExact` keep exact key sets |
| **Morsel-Driven Parallelism** (2014) | V. Leis et al. (*SIGMOD* 2014) | `src/query/morsel.rs`, `src/query/expr_vm.rs` | Work-stealing 4,096-row morsels for parallel hash join and group-by + vectorized register-based bytecode expression VM over 1,024-row batches |
| **Raft & Multi-Raft Per-Shard Quorum + Streaming Snapshots v2** (2014) | D. Ongaro & J. Ousterhout (*USENIX ATC* 2014) | `src/cluster/raft.rs`, [`src/cluster/multi_raft.rs`](https://github.com/future-agi/trajectdb/blob/main/src/cluster/multi_raft.rs) | Control-plane mTLS Raft + optional shard-scoped Multi-Raft quorum (`owned_traces.state`, chunked Streaming Snapshots v2 with a 96 MiB raw cap per chunk and the MV catalog and dictionaries in one chunk each (bounded parts of about 1 MiB for followers that advertise `snapshot_stream_v3`), score/custom-table/MV/dict replication, `FencingGuard`, `ShardLeaderRouter`). See [deployment modes](deployment-modes.md). |
| **HNSW** (2018) & **RaBitQ 1-Bit Quantization** (2024) | Y. Malkov & D. Yashunin (*TPAMI* 2018); J. Gao & C. Long (*SIGMOD* 2024) | [`src/storage/vector.rs`](https://github.com/future-agi/trajectdb/blob/main/src/storage/vector.rs), `src/storage/ivf_vector.rs` | Multi-layer HNSW with 32× Walsh-Hadamard 1-bit RaBitQ shortlist + SQ8 SIMD rerank + `.thnsw` v3 `TV01` exact vectors; IVF-RaBitQ `.tivf` index with disk or object-store paging |
| **Deterministic Simulation Testing & Multi-Node Chaos** (2021) | J. Zhou et al. (*SIGMOD* 2021 — FoundationDB) | `tests/dst_fault_injection.rs`, `deploy/chaos/` | 120-seed Raft simulation plus 25-seed S3-CAS and WAL fault tests ([coverage](#simulation-coverage)) + custom multi-node `SIGKILL` chaos/soak oracle harness (SQLite write oracle + 72h K8s Job) |

---

## 2. Architecture Comparison: TrajectDB vs. LangChain SmithDB V2

A grounded, engineering-first architectural comparison against object-storage-native trace stores like LangChain's published SmithDB V2 design:

| Dimension | **TrajectDB** | **SmithDB V2 (Published Design)** | Architectural Tradeoff / Practical Impact |
| :--- | :--- | :--- | :--- |
| **Full-Text & Substring Search** | **Row-ID-Aligned `.tidx` (`TIX2` Unicode Case-Folded) FST + 128-row FOR block-bitpacked postings** (word tokens + 3-grams, Roaring overflow soundness, coalesced S3 Range GETs, zero doc-ID translation) | Object-storage Tantivy inverted index (`~400 ms` published P50 on large filtered/text scans) | TrajectDB posts literal `.tseg` `row_idx: u32`s directly into `.tdv`-masked row-group seeks with zero Tantivy renumbering or external search service. |
| **Metadata / Manifest Store** | **Zero-metastore leaderless S3 `If-None-Match: *` CAS** (incremental delta manifests + `stateless_state/` objects) **OR** embedded mTLS Raft / Multi-Raft | External PostgreSQL metastore tracking segments & manifest state | TrajectDB eliminates the PostgreSQL metadata scaling & operational dependency in `--stateless-s3` mode (32-retry jittered CAS + `commit_nonce`). |
| **Stateful vs. Stateless Deployment** | **Both in one binary:** `trajectdb serve --stateless-s3` (spans in object storage with no span `.wal`/`.tseg` in `--data`, `Sync`/`Async`, inline TraceId Bloom pruning, S3 state persistence; a per-process scratch directory holds the WAL and evaluation store) **OR** NVMe + Multi-Raft quorum shards | Stateless object-storage-first workers | Teams can run hot NVMe Multi-Raft shards for real-time agents or `--stateless-s3` pods without a persistent volume for bursty archival fleets. In stateless mode, local scratch records (memories, frames, plans, voice turns) are lost on restart. |
| **Compression & Context Dedup** | **16 pure-Rust bit-exact lossless codecs** (ALP, Chimp128, FSST, LzRans, BWT, Byte-Stream Split, Bit-Shuffle, `YCoCg-R`+Paeth, `TD01` frame deltas, FastCDC) + **BLAKE3 Merkle-DAG** multi-turn dedup + 64 MiB `.tpak` packs | Parquet / Zstd columnar files | TrajectDB deduplicates `O(N²)` multi-turn prompt prefixes automatically and compresses images/tensors/kinematics bit-exact losslessly in one engine. |
| **Query Dialect & Ecosystem** | **ClickHouse Native TCP (`:9000`, TLS 1.3, LZ4+CityHash128, `clickhouse_driver`/`clickhouse-client`) + ClickHouse HTTP**, Incremental `AggregatingMergeTree` MVs, Dictionaries, `ReplacingMergeTree` tables, PGwire v3 (`:5432`), Arrow Flight SQL (`:4317`), OTLP, MCP, Iceberg v2, LeRobot v3 | Custom trace query engine / API | Drop-in ClickHouse cutover (`deploy/migration/clickhouse_to_trajectdb.py` + `--shadow-diff`) plus standard SQL/BI tooling out of the box. |
| **Enterprise Security & Governance** | Pure-Rust RS256-2048+/HS256 OIDC SSO, AWS/GCP/Vault/Local Cloud KMS, Cross-Tenant `SpanLwwKey` & live TCP per-query re-auth, Tenant Media/Blob ACLs, HMAC-SHA256 hash-chained SIEM JSONL/CEF, tenant write-scope RLS, `.tdv` GDPR deletes | Cloud SaaS control plane | Self-hostable single binary with compliance controls built in. CI runs `cargo audit` and `cargo deny` on the root `Cargo.lock`; `deny.toml` ignores `RUSTSEC-2026-0543` for `chrono`, and `fuzz/` is not scanned. That scan is not a guarantee of zero vulnerabilities. |
| **Honest Current Limits** | Distributed cross-shard `JOIN`/entity merge gathers Arrow IPC batches onto the Coordinator within a configurable fan-in cap (`64 MiB` default); HNSW vector search remains RAM-resident (the `25K` cap covers auto-sketched vectors only; explicit embeddings are inserted uncapped), with the IVF-RaBitQ `.tivf` index as the disk/object-store-paged alternative until Wave 3 DiskANN lands | Cloud-managed horizontal query tiers | Multi-stage spilled inter-shard shuffle and disk-backed DiskANN/Vamana remain active Wave 2–3 roadmap items below. |

---

## 3. Scale-Out Work Status

These rows describe engineering work, not a tested capacity. See the [measured workload](../ARCHITECTURE.md#limits) for tested limits.

| Structural Scale Challenge | Current Implementation Status | Remaining Work |
| :--- | :--- | :--- |
| **1. `O(N)` Metadata, `mmap` & Merkle RAM** | **Largely Retired:** 64-part `DiskHashIndex` + `checkpoint.meta` fast boot + wired 48B `LazySegmentCatalog` + `max_mmap_segments = 4,096` + shard-scoped Multi-Raft with chunked Streaming Snapshots v2 (96 MiB raw cap per chunk; memory use is not constant) | Multi-cell routing & RS(10,4) erasure coding |
| **2. Per-Chunk S3 PUT Storms & Lock Stalls** | **Retired:** 3-phase off-lock S3 flush + **64 MiB `.tpak` Merkle packfiles (batched PUTs)** + end-to-end `--stateless-s3` zero-metastore CAS. | Lance-style fixed-stride tensor segments for 50 Hz robotics (`#9`) |
| **3. In-Memory Full-Text Ceiling** | **Retired:** Per-segment Row-ID-aligned **`.tidx` (`TIX2` Unicode) FST inverted index** + coalesced S3 Range GETs (zero global RAM doc cap). IVF-RaBitQ `.tivf` vector paging with inline ACORN-style tenant pre-filtering also shipped. | DiskANN/Vamana graph vector search (`#3b`) |
| **4. Full-Segment Delete Rewrites & `FINAL` Stalls** | **Retired:** Roaring `.tdv` Deletion Vectors + version-aware LWW K-way compactor (`_version` / `is_deleted`) + incremental `AggregatingMergeTree` MVs. | DBSP algebraic incremental MV refresh (`#7`) |
| **5. Distributed `JOIN` / Entity Rollups & Many-Core** | **Partially Retired:** Coordinator Arrow IPC gather/merge (`POST /api/v1/internal/shuffle`), vectorized shredded `WIDTH_BUCKET`, lazy `SEARCH_TEXT`, 4,096-row morsel pool + bytecode expression VM, DPccp cost-based `INNER JOIN` reordering + Bloom semi-join filters (`#6`), batched `io_uring` reads. | Multi-stage spilled shuffle beyond fan-in cap (`#10`), persistent `SQPOLL` `io_uring` (`#8`) |

---

## 4. Ranked Top-10 Roadmap (Waves 1–3)

<!-- illustrative -->
```mermaid
flowchart LR
    W1["Wave 1 (Largely Shipped)\n[DONE] #4 Roaring Deletion Vectors (.tdv)\n[DONE] #2a 16 Lossless Codecs (FSST/LzRans/Chimp128)\n[DONE] #3-FT Per-Seg .tidx (TIX2) FST Inverted Index\n[NEXT] #5 Binary Fuse/Ribbon + SuRF | #2b FastLanes-1024"] --> W2["Wave 2: Throughput Work\n[DONE] #6 Morsel Pool + Bytecode VM + Cost-Based Joins & Bloom SIP\n#7 DBSP Incremental Materialized Views\n[PARTIAL] #8 Batched io_uring Done; SQPOLL + S3 Express Next\n[PARTIAL] #9 64 MiB .tpak Done; Lance Tensor Segs Next"]
    W2 --> W3["Wave 3: Scale-Out Work\n[PARTIAL] #1 Disk Merkle + LazyCatalog + Multi-Raft Done\n   Next: Cell Routing & RS(10,4) Erasure\n[PARTIAL] #3b IVF-RaBitQ Paging + ACORN Pre-Filter Done\n   Next: DiskANN/Vamana\n[PARTIAL] #10 Arrow Gather/Merge + Chaos Oracle Done\n   Next: Spilled Inter-Shard Shuffle & VOPR DST"]
```

| Rank | Initiative | Core Literature | Current Status & Impact |
| :---: | :--- | :--- | :--- |
| **1** | **Sharded Lazy Segment Catalog, Disk-Backed Merkle Index & Multi-Raft Cells / RS(10,4)** | FoundationDB (SIGMOD'21), Tectonic (FAST'21), DuckLake (2025) | **Largely Shipped:** 64-part `DiskHashIndex` + `checkpoint.meta`, wired 48B `LazySegmentCatalog`, `max_mmap_segments`, and shard-scoped Multi-Raft quorum with Streaming Snapshots v2 shipped. Remaining: cell routing & RS(10,4). |
| **2** | **Next-Gen Cascade Compression: FastLanes-1024 + FSST + LzRans + LeCo** | FastLanes (VLDB'23), FSST (VLDB'20), LeCo (SIGMOD'24), F3 (SIGMOD'25) | **Largely Shipped:** 16 pure-Rust lossless codecs shipped. Remaining: FastLanes-1024 & LeCo. |
| **3** | **Per-Segment Inverted Index + DiskANN/Vamana + ACORN + 4-Bit Extended RaBitQ** | Lucene/FST, DiskANN (NeurIPS'19), ACORN (SIGMOD'24), Ext. RaBitQ (SIGMOD'25) | **Full-Text Shipped:** `.tidx` (`TIX2` Unicode) Row-ID-aligned FST inverted index shipped. IVF-RaBitQ `.tivf` disk/object-store paging with inline ACORN-style tenant pre-filtering shipped, and 4-bit Extended RaBitQ ships as `Bits4`. Remaining: DiskANN/Vamana. |
| **4** | **Iceberg v3 / Roaring+Run Deletion Vectors (`.tdv`) & LWW Compaction** | Roaring Bitmaps (Lemire SPE'16/'18), Iceberg v3 DVs (2024–2025) | **Shipped:** `TDV1` Roaring DVs, deletes without segment rewrites, zero-resurrection reclamation, and version-aware LWW compaction. |
| **5** | **Binary Fuse / Ribbon Static Filters + SuRF / Rosetta Range Filters** | Binary Fuse (ACM JEA'22), Ribbon (SEA'21), SuRF (SIGMOD'18) | **Planned (Wave 1):** Cuts immutable skip-index RAM `35%–45%` and adds prefix/range pruning. |
| **6** | **Morsel-Driven 4096-Row Pool + Vectorized Bytecode VM + Cost-Based SIP Optimizer** | Morsel-Driven (SIGMOD'14), HyPer/Umbra (VLDB'11/SIGMOD'22), Velox (VLDB'22) | **Shipped (Wave 2):** 4,096-row work-stealing morsels and a vectorized bytecode expression VM are wired into the executor (`src/query/morsel.rs`, `src/query/expr_vm.rs`). `src/query/cbo.rs` adds DPccp cost-based reordering of multi-way `INNER JOIN`s and split-block Bloom semi-join filters; the executor pre-screens hash-join probes with them and pushes semi-join keys into custom-table scans. Aimed at saturating 128-core nodes on single large segments. |
| **7** | **DBSP Algebraic Incremental View Maintenance (IVM)** | DBSP (Budiu et al., VLDB'23) | **Planned (Wave 2):** `O(|Δ|)` Z-set incremental updates for real-time dashboards. |
| **8** | **Persistent `io_uring` (`SQPOLL` + Fixed Buffers + `O_DIRECT`) & Pipelined S3 Express** | LeanStore (ICDE'18), CIDR'22, Haas & Leis (VLDB'23) | **Partially Shipped (Wave 2):** batched `io_uring` reads on a reusable ring with `pread` fallback (`src/storage/io_uring_io.rs`). Remaining: `SQPOLL`, fixed buffers, `O_DIRECT` and pipelined S3 Express to saturate Gen5 NVMe (`14+ GB/s`). |
| **9** | **Lance-Style `O(1)` Tensor Segments & WiscKey 64 MiB S3 `.tpak` Packs** | WiscKey (FAST'16), Lance v2 (2024–2025), BigQuery Vortex (SIGMOD'24) | **64 MiB `.tpak` Shipped:** batched S3 PUTs on Merkle packfiles. Remaining: Lance-style fixed-stride robotics tensor segments. |
| **10** | **Distributed Arrow Shuffle Exchange, Elastic S3 Work-Stealing & Chaos Oracle Harness** | Dremel Decade (VLDB'20), Snowflake Elastic (SIGMOD'16), FoundationDB DST | **Partially Shipped:** Coordinator Arrow IPC gather/merge (`POST /api/v1/internal/shuffle`), end-to-end `--stateless-s3`, and custom multi-node `SIGKILL` chaos/soak oracle harness shipped. Remaining: spilled multi-stage inter-shard shuffle & full-stack VOPR DST. |

## Simulation coverage {#simulation-coverage}

The [fault-injection suite](https://github.com/future-agi/trajectdb/blob/main/tests/dst_fault_injection.rs) runs 120 seeded Raft schedules on five nodes. Seeds 1 through 20 restart crashed nodes from disk. The process state is dropped, but the operating-system page cache survives, so [power loss](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_fsync_power_loss.rs) is tested separately. The remaining schedules simulate pauses or partitions with in-memory state. The separate object-store and WAL tests (25 seeds each) also depend on wall-clock time or operating-system randomness, for example compactor timestamps and nonces, so a seed alone cannot reproduce their full execution order. The [local restart harness](../operations/production-deployment.md#testing-local-recovery) is not seeded.

## Limits {#limits}

The [local WAL](durability.md) provides redo replay. [PITR](failure-model.md#pitr) depends on retaining history. In stateless mode, local scratch records are lost on restart and named state objects require a single writer per prefix.

## Not supported

An algorithm's published scale or performance does not establish a capacity guarantee for this database. Consult the [measured workload](../ARCHITECTURE.md#limits) and verify the intended deployment independently.
