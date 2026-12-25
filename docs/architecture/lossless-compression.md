# Universal Bit-Exact Lossless Compression Engine

TrajectDB embeds a **bit-exact lossless compression engine** covering every modality an AI lab or agent platform stores: **tabular telemetry**, **high-cardinality strings**, **IEEE-754 vector embeddings & robotics tensors**, **point clouds**, **raw RGB/RGBA/Depth16 images**, **sequential camera/UI video frames**, and **multimodal binary blobs**. It uses adaptive lossless codecs (`TC01`, `TV01`, `TI01`, `FD01`/`TD01`, `FM01`, `ZDF3`, `FDBP`, `PC01`).

> **Core Guarantees Across Every Codec:**
> 1. **100% Bit-Exact Lossless:** `decode(encode(x)) == x` down to the exact bit — including IEEE-754 `-0.0`, subnormals, and distinct `NaN` bit payloads (`f32::to_bits()` / `f64::to_bits()`), and exact SHA-256 / byte equality on images and blobs.
> 2. **Zip-Bomb & Corruption Proof:** Every `TC01` frame validates `orig_len <= max_decompressed` **before allocation** and verifies hardware-accelerated **CRC32C** checksums on decode.
> 3. **100% Backwards-Compatible:** Legacy `.tseg` (`\x00ALP1`, Gorilla, Mode 0/1/2 strings) and `.thnsw` blocks continue decoding seamlessly alongside newer magic tags. A `.tseg` written before the per-section `section_crcs` directory has only a whole-file CRC32C. It is checked on the first data read from that segment after each open, not during the open itself. Span `SELECT` scans, zonemap-only `COUNT`/`MIN`/`MAX` answers, SQL vector and hybrid top-k queries, trace lookups by ID, attribute autocomplete, branch segment pinning, live LWW/dedup probes, and the tenant checks on score and annotation writes run that check before they use the segment's zonemap. Outside stateless S3 mode, `DELETE USER`, SQL span `DELETE` and `PURGE TRACE` run it on every legacy segment before they log anything, so a damaged segment fails the statement with the CRC error instead of being skipped, and deferred GDPR purges on open or cold-tier attach never skip an unverified legacy segment on its zonemap. Other zonemap uses can still act on an unverified zonemap, including write-ahead-log entries applied by a replicating follower or a point-in-time restore, and statements applied from a Multi-Raft log. Statements applied from a Multi-Raft log skip the check, so an entry's outcome does not depend on the state of a replica's own files. On a replica whose own legacy segment is damaged, an applied delete or update can therefore leave that segment unchanged, and an applied statement can act on its damaged zonemap. The reads listed above check the segment first and fail instead of returning its rows. `CHECK TABLE` and the integrity scrubber report a damaged local segment file; they do not read cold-tier copies. The apply results check does not compare row counts, so it may not flag the difference. Repair such a replica by resynchronizing it from a healthy replica with a verified snapshot (see [failure and recovery](failure-model.md#recovery)), not by restoring the file in place: a restored file can bring back rows that later entries removed on the other replicas. When the database opens, replaying a `DELETE USER`, span delete or trace purge from the write-ahead log first checks every legacy segment. If one fails, the open fails with an error that names the file. Keep the damaged file and follow [failure and recovery](failure-model.md#recovery): restore a verified backup to an isolated directory, or recover from a healthy replica. Stateless S3 reads do not skip a legacy segment on its unverified zonemap: they run the check first, or read the segment, which runs it. They can still skip a segment on the summary that the stateless manifest keeps for it, which the segment's CRC32C does not cover.
>
> **Native build dependencies (`full` feature):** The default `full` build links C `libzstd` through `zstd` and `zstd-sys` (used by `Balanced`, `MaxRatio`, `ZDF3`/`FDBP` string blocks, `PC01` point clouds, and solid Merkle blocks), and its TLS provider links native code through `ring`. The separate `edge` feature build (`--no-default-features --features edge`) omits `zstd-sys` and `ring`.

---

## 1. Adaptive Compression Pipeline Overview {#formats}

<!-- illustrative -->
```mermaid
flowchart TB
    Input["Incoming Data Block"] --> Kind{"Modality / Column Type"}

    Kind -->|Generic Bytes / Blobs| Magic{"detect_media_format()\nAlready Compressed?\nJPEG / PNG / WebP / MP4 / FLAC / Opus / PDF / Zstd / Gzip"}
    Magic -->|Yes| Pass["Raw Passthrough + CRC32C\n(0 wasted CPU)\n+ FastCDC BLAKE3 Dedup"]
    Magic -->|No| Adapt["compress_adaptive(profile)\nTC01 Self-Describing Frame\nRaw | RLE | LZ4-Fast | Zstd | LZ4-HC | rANS | LzRans | DeltaRans | BWT+MTF+RLE+rANS"]

    Kind -->|Tabular Floats f64| F64["Columnar Float Auto-Selector\nALP (SIGMOD 2024) | Chimp128 (VLDB 2022)\nByte-Stream Split + LzRans | Gorilla XOR"]
    Kind -->|Tabular Strings| Str["Columnar String Auto-Selector\nBtrBlocks Adaptive Dict+RLE | FSST (VLDB 2020) | LzRans"]
    Kind -->|Vectors & Tensors f32/f64| Vec["Lossless Tensor Engine (TV01)\nByte-Stream Split | Bit-Shuffle (Blosc2)\nChimp128 | LZ4-HC | LzRans"]
    Kind -->|Raw Images & Video Frames| Img["Lossless Media Engine\nYCoCg-R Reversible Color Transform\n+ Adaptive Per-Row PNG Predictors (Sub/Up/Avg/Paeth)\n+ Temporal Frame-Delta (Sub vs XOR)"]
```

---

## 2. Compression Profiles (`CompressionProfile`) & Configuration

TrajectDB exposes three explicit profiles (`src/codec/compress.rs`) configurable at server startup via CLI flag or environment variable (`src/bin/trajectdb.rs`, `src/engine.rs`):

<!-- illustrative -->
```bash
# CLI flag (fast | balanced | max_ratio; default: balanced)
./target/release/trajectdb serve --data ./trajectdb_data --compression-profile balanced

# Equivalent environment variable
export TRAJECTDB_COMPRESSION_PROFILE=max_ratio
```

| Profile (`CLI / Env`) | Candidate Codecs Evaluated | Throughput vs. Ratio | Recommended Storage Tier |
| :--- | :--- | :--- | :--- |
| **`Fast`** (`fast`) | `Raw`, `Rle`, `Lz4Fast` | Multi-GB/s encode & decode; minimal ingest CPU overhead | **Hot NVMe** (high-throughput real-time ingest buffers, short-TTL traces) |
| **`Balanced`** (`balanced`) *(default)* | `Raw`, `Rle`, `Lz4Fast`, conditional `Zstd` (level 3 via `zstd-sys` / `libzstd`) (plus `ALP`/`Chimp128`/`FSST`/`ByteStreamSplit`, and `Lz4Hc`/`LzRans` on column blocks; see section 3) | Zstd-class lossless ratios with crisp compaction & read latency | **Warm NVMe + S3 Express One Zone / S3 Standard** (production analytical `.tseg` & active embeddings) |
| **`MaxRatio`** (`max_ratio`) | `Raw`, `Rle`, `Lz4Fast`, conditional `Zstd` (level 6 via `zstd-sys` / `libzstd`), `Lz4Hc`, `Rans`, `LzRans`, `DeltaRans`, and `BwtMtfRleRans` (for blocks `<= 256 KiB`) | bzip2/Zstd-high lossless density for maximum S3/Glacier savings | **Cold S3 Standard / S3 Glacier / `.ttape` WORM** (long-term compliance, RL archives, cold robotics episodes) |

Every adaptive block writes a compact 13-byte self-describing **`TC01`** header:

<!-- illustrative -->
```text
[ magic: b"TC01" (4B) ][ codec_tag: u8 (1B) ][ orig_len: u32 LE (4B) ][ crc32c: u32 LE (4B) ][ payload... ]
```

| Tag | `CompressionCodec` | Algorithm & Best Workload |
| :---: | :--- | :--- |
| `0` | `Raw` | Uncompressed passthrough (incompressible entropy or pre-compressed media) |
| `1` | `Rle` | Packbits-style literal/run encoding (sparse bitmasks, constant UI regions, zero-padded tensors) |
| `2` | `Lz4Fast` | Pure-Rust framed LZ4 with 8-byte match extension (GB/s decode via `lz4::decompress_bounded`) |
| `3` | `Lz4Hc` | Hash-chain lazy-matching LZ4 encoder outputting standard LZ4 frames (higher ratio, identical GB/s LZ4 decode) |
| `4` | `Rans` | 32-bit **rANS** (Asymmetric Numeral Systems — Duda 2013 / Zstd FSE family) with 12-bit normalized frequency table (`SCALE_BITS = 12`, `M = 4096`) |
| `5` | `LzRans` | **Zstd-class hybrid:** LZ77-HC match finder splitting literal bytes, token/length stream, and offset bytes -> rANS entropy coding (compresses JSON, prompts, source code, and byte-split floats) |
| `6` | `DeltaRans` | Byte-wise delta residuals + rANS entropy coding (smooth PCM waveforms, depth gradients, monotonic sensor streams) |
| `7` | `BwtMtfRleRans` | Burrows-Wheeler Transform + Move-to-Front + Zero-Run RLE + rANS on blocks `<= 256 KiB` in `MaxRatio` mode (bzip2-class ratio on structured text & code) |
| `8` | `Zstd` | libzstd frame via `zstd-sys`: level 3 in `Balanced`, level 6 in `MaxRatio`, tried only for blocks of at least 64 bytes |

---

## 3. Tabular & Telemetry Column Codecs

TrajectDB automatically picks the strictly smallest bit-exact representation per column block (`src/codec/columnar.rs`, `src/codec/fsst.rs`):

- **Integers & Timestamps (`i64` / `u64`):** Delta encoding + ZigZag + Frame-of-Reference (FOR) bit-packing — including **SIMD `BP128` (`128`-element vertical bit-packing)** and **`Delta-BP128`** (`src/codec/bp128.rs`) with direct-on-compressed range filters and aggregations (`count`/`sum`/`min`/`max`), **VLDB '24 FastLanes const-specialized `BW = 1..=64` 256-element SIMD tiles** (`src/codec/varint.rs`), **runtime-dispatched hardware AVX2 (`x86_64`) & NEON (`aarch64`) intrinsics** (`src/codec/simd_arch.rs`), single-allocation in-place prefix-sum decoding (`decode_u64_column_rle`), and 2 KiB stack-tile `u8` decoding (`decode_i64_column_as_u8`). On Linux hosts, segment reads automatically accelerate via zero-crate kernel **`io_uring`** (`src/storage/io_uring_io.rs`).
- **Floating-Point Telemetry (`f64`, e.g., `cost_usd`, `duration_ms`, rewards, kinematics):** Auto-selects the smallest encoding behind magic `\x00F64C` while keeping full backwards compatibility with legacy `\x00ALP1` and Gorilla blocks:
  - **ALP (SIGMOD 2024):** Adaptive Lossless Floating-Point encoding using exact decimal scaling + FOR integer bitpacking + exception patching — well-suited for decimal currency (`cost_usd`), latencies, and quantized scores. **`DecodedF64Col::Alp`** executes numeric range filters and masked aggregations directly over compressed ALP blocks without eager dense `Vec<f64>` materialization.
  - **Chimp128 (VLDB 2022):** 128-entry XOR ring buffer indexed by trailing 14-bit hash of prior float bits — significantly outperforms Gorilla XOR on smooth robotics kinematics and repeating sensor readings.
  - **Byte-Stream Split + LzRans:** Transposes IEEE-754 float bytes across lanes so shared exponent bytes compress tightly via rANS.
  - **Gorilla XOR (VLDB 2015):** Fast leading/trailing-zero XOR fallback.
- **Strings (`model`, `name`, `user_id`, shredded attributes):**
  - **Frequency-Sorted Dictionary + `BP128` (`\x00FDBP`) & BtrBlocks Adaptive Dict + RLE (SIGMOD 2023):** Assigns the smallest bit-widths to the hottest dictionary values (ideal for skewed LLM models, tool names, and agent roles), executes **direct dict-ID `GROUP BY`** without string materialization, and pairs with **Umbra 4-byte inline prefix fast-reject** (`umbra_prefix_u32`) and Dict-Once `LIKE`/`ILIKE`/`IN` evaluation.
  - **Trained Zstd Dictionary Tile Blocks (`\x00ZDF3`):** Trains compact column-local Zstd dictionaries over repetitive high-cardinality JSON/URL/prompt tiles with random-access per-tile seeks and CRC32C verification.
  - **Automatic JSON Attribute Shredding into typed subcolumns (`SA02`, `src/storage/attr_store.rs`):** Promotes hot JSON attribute keys into typed, zone-mapped, compressed subcolumns (`i64`, `f64`, `bool`, `String`) with a compressed overflow tail for rare keys, so `attributes['key']` predicates on hot keys skip JSON parsing. The segment writer in `src/storage/columnar_seg.rs` builds this `ShreddedAttrBlock` with skip indexes.
    - `src/storage/attr_shred.rs` (`SHRD01`) is a different, standalone library with its own in-memory store, measured by the microbenchmark in `examples/bench_v111_moat_vs_clickhouse_duckdb.rs`; server ingest and query do not use it.
  - **FSST — Fast Static Symbol Table (VLDB 2020 + DaMoN '26 `FsstPatternDfa`, `src/codec/fsst.rs`):** Trains up to 255 variable-length symbols (1–8 bytes) in 3 fast passes over a sample of strings, using escape code `0xFF` + literal byte for arbitrary UTF-8/binary losslessness (`\x00FSST`). FSST blocks stay **compressed directly in RAM** (`DecodedStringCol::Fsst` & `DecodedAttrColRepr::FsstStr`, `2×–4×` smaller RAM) and execute `=`, `!=`, `IN`, `NOT IN`, provably sound boundary-safe `STARTSWITH`, `FsstPatternDfa` `LIKE`/`ILIKE`, and compressed-domain `GROUP BY` without eagerly decompressing rows.
  - **Direct RLE Execution (`\x00U64R`, `DecodedU64Col::Rle`, `DictRle` / `DictStrRle`):** Preserves integer (`\x00U64R` and constant blocks) and categorical string runs directly in RAM, executing `WHERE` filters via `set_bitmask_range` and masked/unmasked `COUNT`/`SUM`/`MIN`/`MAX` via `popcnt_bitmask_range` in `O(runs)`.
  - **Adaptive `ZDF2` Seekable Dictionary Merkle Frames & Zero-Decompression `MerkleRolloutForest` (`src/storage/merkle_dag.rs`, `src/rl/mod.rs`):** Replaces monolithic `8–16 MiB` solid-block decompression with independently seekable `64–512 KiB` frames backed by a zero-training raw-content prefix dictionary (`<= 1 MiB`) or trained Zstd dictionaries (`8–112 KiB`), complete with per-meta & per-frame CRC32C, per-frame KMS AEAD (`TAE2`), compressed-domain Cold ObjectStore RAM caching, **DAG-memoized fleet subtree search**, and **zero-decompression `MerkleRolloutForest` Bellman credit assignment** directly over shared multi-turn prompt prefixes.
  - **LzRans (`\x00LZR1`):** Automatic fallback for long, high-entropy strings where multi-kilobyte back-references dominate.

---

## 4. Lossless Vector & Tensor Compression (`src/codec/tensor.rs`)

Vector databases typically force a lossy tradeoff (PQ / SQ8 / binary quantization) that destroys the original `f32`/`f64` embeddings needed for re-indexing, model distillation, or robotics policy training. TrajectDB separates **index search quantization** (1-bit RaBitQ + SQ8 in HNSW) from **bit-exact archival storage** (`TV01` frames):

1. **Byte-Stream Split (Parquet v2 / Apache Arrow):** Transposes IEEE-754 `f32` (4 streams), `f64` (8 streams), or `u16` (2 streams) by byte position (`[all byte 0s][all byte 1s]...`). Normalized embeddings share nearly identical sign + exponent bytes across dimensions, exposing massive redundancy to `Lz4Hc` and `LzRans` while remaining **100% bit-exact** (`f32::to_bits()` identical, including `-0.0` and `NaN` payloads).
2. **Bit-Shuffle (Blosc2 / HDF5):** Transposes individual bits across 8-element groups (`bit_shuffle_32`, `bit_shuffle_16`), crushing sparse embeddings, zero-heavy activation tensors, and 16-bit depth maps.
3. **Chimp128 (`f32` & `f64`):** Exploits temporal/spatial correlation across sequential robotics joint angles, SE(3) end-effector poses, and VLA action chunks.

`encode_f32_tensor_lossless(vals, profile)` automatically benchmarks `{Raw, Rle, ByteStreamSplit+Lz4Hc, ByteStreamSplit+LzRans, BitShuffle+Lz4Hc, BitShuffle+LzRans, Chimp128F32}` (and `{Raw, ByteStreamSplit+LzRans, Chimp128F64}` for `f64`) and writes the strictly smallest **`TV01`** frame with count and CRC32C validation.

### `.thnsw` v3/v4 (`THN3` / `THN4`) Exact Lossless Vector Persistence

TrajectDB's `HnswIndex` (`src/storage/vector.rs`) stores full-precision `f32` vectors losslessly alongside 1-bit RaBitQ + SQ8 search codes and persists them in **`.thnsw` v3 (`THN3`)** up to 256 MiB raw graph size — keeping the optional **`TV01` exact-vector trailer** (outer CRC32C + inner `TV01` CRC32C) up to 64 million `f32` values (`MAX_TENSOR_ELEMS = 64 * 1024 * 1024`, ~43,690 vectors at 1536 dims) and dropping exact vectors above 64 million numbers — and switches automatically to framed **`.thnsw` v4 (`THN4`)** above 256 MiB raw:

- **Bounded Framed `THN4` Above 256 MiB:** Splits the HNSW graph into whole-node LZ4 frames of at most 64 MiB raw each and stores full-precision vectors in whole-vector raw `TV01` frames of at most 16 Mi `f32` elements each, streamed with incremental CRC32C (`crc32c_append`) so large indexes save and reload cleanly without hitting the 256 MiB single-block LZ4 limit.
- **100% Backwards-Compatible:** Legacy `THNS` v1/v2 and single-block `THN3` index files (including oversized legacy blocks up to 4 GiB raw) load cleanly; `THNS` files load with `exact_vectors` empty.
- **Exact Retrieval & Telemetry:** `get_exact_vector(node_id)` / `get_exact_vector_for_span(...)` recover bit-exact `f32` embeddings (including `-0.0` sign bits) across restarts, while `vector_raw_bytes` and `vector_compressed_bytes` are reported live via `GET /api/v1/stats`.

---

## 5. Lossless Image, Video-Frame & Multimodal Blob Compression (`src/codec/media.rs`)

Computer-use agents (browser/desktop screenshots) and embodied robotics fleets (wrist & overhead RGB-D cameras) generate terabytes of visual frames where lossy JPEG artifacts degrade OCR, GUI element bounding boxes, and depth-map geometry.

### Raw Lossless Image Codec (`TI01` — `PixelFormat`: `Gray8`, `Gray16`, `Rgb8`, `Rgba8`)

1. **Reversible Color Transform (`YCoCg-R`):** For `Rgb8` and `Rgba8`, applies the bit-exact integer lifting transform (`Co = R - B`, `t = B + (Co >> 1)`, `Cg = G - t`, `Y = t + (Cg >> 1)`) to decorrelate RGB channels into luminance and chrominance with **zero rounding error**.
2. **Adaptive Per-Row PNG Spatial Predictors:** Evaluates all five scanline filters (`None`, `Sub`, `Up`, `Average`, `Paeth`) independently per row and selects the predictor minimizing the Sum of Absolute Differences (SAD).
3. **Adaptive Entropy Stage:** Passes the decorrelated residual planes into `compress_adaptive(profile)`, which keeps the smallest candidate for the store's compression profile (section 2: `Raw`, `Rle`, `Lz4Fast` and `Zstd` level 3 under the default `Balanced`; `MaxRatio` uses `Zstd` level 6 and adds `Lz4Hc`, `Rans`, `LzRans`, `DeltaRans` and `BwtMtfRleRans`), for lossless UI screenshots, RGB camera frames, and `Gray16` depth maps. The result is not always smaller than PNG: in the section 7A run, the `Balanced` UI keyframe (`23,496 B`) is larger than a filter-None, zlib level 6 PNG of the same pixels (`4,279 B`).

### Lossless Temporal Frame-Delta Coding (`FD01` / `TD01`, Max Chain Depth `32`)

Consecutive robot camera frames (15–50 Hz) and agent browser screenshots typically change only `1%–5%` of pixels per step. When `prev_frame_hash` is supplied to `POST /api/v1/media/image` (or `db.put_raw_image_lossless`), `encode_frame_delta_lossless(prev_pixels, curr_pixels, profile)` evaluates:

- Modular byte-subtraction residual (`curr - prev mod 256`)
- Bitwise XOR residual (`curr ^ prev`)
- Keyframe fallback (`TI01`)

If the delta is strictly smaller than the `TI01` keyframe (and the chain depth is `< 32`), TrajectDB stores a compact **`FD01` + `TD01`** envelope keyed by `BLAKE3(0x03 || width || height || fmt || pixels)`. Reads (`GET /api/v1/media/image/{hash}`) reconstruct iteratively with a strict cycle-proof **max chain depth of `32`** (zero recursion, bounded latency).

### FastCDC Content-Defined Chunking (`FM01`) + BLAKE3 Dedup + Magic-Byte Passthrough

- **FastCDC (USENIX ATC 2016):** `POST /api/v1/blobs` (`db.put_blob_fastcdc`) hashes `BLAKE3(0x02 || data)` and runs `fastcdc_split(data, 4096, 16384, 65536)` (single chunk if `<= 16 KiB`) using a 256-entry deterministic Gear hash table with normalized chunking masks, persisting an **`FM01` manifest** referencing deduplicated `TC01` chunks inside packfiles. Even if 37 bytes are inserted at offset 0 of a 128 KiB blob, **95.8%** of chunk bytes remain shift-invariant and deduplicate identically.
- **Magic-Byte Passthrough (`detect_media_format`):** Inspects leading magic headers to recognize already-compressed formats — **JPEG, PNG, WebP, GIF, MP4/HEIC/AVIF (`ftyp`), PDF, FLAC, Ogg/Opus, MP3/ID3, Gzip, Zstd, and ZIP/Parquet** — storing them `Raw` with CRC32C (**zero wasted CPU** attempting to re-compress high-entropy media) while still applying FastCDC + BLAKE3 deduplication across trajectories.
- **Integrity Scrubber:** `VERIFY INTEGRITY` (`src/storage/scrubber.rs`) verifies both legacy LZ4 and `TC01` chunks as well as `0x00` / `0x02` (`FM01`) / `0x03` (`TI01`/`FD01`) content hashes.

---

## 6. Multimodal Compression HTTP APIs & `/api/v1/stats` Telemetry

All multimodal compression endpoints enforce **RBAC authentication** (HTTP `403` for read-only roles on `POST`), **`Idempotency-Key` deduplication** on `POST`, and hard memory-safety caps (**`32 MiB` decoded upload / `16 MP` image cap / `64 MiB` read cap**):

| Endpoint | Method | Purpose & Wire Contract |
| :--- | :---: | :--- |
| **`/api/v1/blobs`** | `POST` | Upload FastCDC + `TC01` lossless blob (`{"data_b64": "..."}`, `<= 32 MiB`) -> HTTP `201` with `blob_hash`, `raw_bytes`, `stored_bytes`, `chunk_count`, `deduped_chunks`, `media_format`, `compression_ratio` |
| **`/api/v1/blobs/{hash}`** | `GET` | Retrieve bit-exact blob (`<= 64 MiB`): JSON `{"blob_hash", "raw_bytes", "data_b64"}`, or append `?raw=1` for raw `application/octet-stream` bytes |
| **`/api/v1/media`** | `POST` | Upload content-addressed multimodal `MediaAsset` (`data_base64` or `data_text`, `<= 32 MiB` decoded) -> HTTP `201` (`413` above `32 MiB`) |
| **`/api/v1/media/{hash}`** | `GET` | Retrieve raw binary media bytes (`<= 64 MiB`, `413` above `64 MiB`), tenant-ACL enforced |
| **`/api/v1/media/tracks/{id}/slice`** | `GET` | Slice a media track (`?start_ms=&end_ms=&format=wav\|json`); enforces `64 MiB` total response cap (counting base64 expansion for JSON and the 44-byte header for WAV) and returns `413` above the cap |
| **`/api/v1/media/image`** | `POST` | Upload bit-exact raw image (`{"width", "height", "pixel_format": "gray8"\|"gray16"\|"rgb8"\|"rgba8", "pixels_b64": "...", "prev_frame_hash": "<opt>"}`) -> HTTP `201` with `media_hash`, `raw_bytes`, `stored_bytes`, `codec`, `is_delta`, `compression_ratio`. Optional `user_id`, `trace_id`, `span_id` and `timestamp_ns` record the image as a media asset of that user and trace, so `DELETE USER` and `PURGE TRACE` erase it (see [user erasure](../sql/statements-maintenance.md)); naming `user_id` or `trace_id` needs the `media_assets` upload privilege |
| **`/api/v1/media/image/{hash}`** | `GET` | Reconstruct bit-exact raw pixels (auto-resolving `FD01`/`TD01` delta chains up to depth `32`): `{"media_hash", "width", "height", "pixel_format", "raw_bytes", "pixels_b64"}` |
| **`/api/v1/stats`** | `GET` | Exposes live `compression_profile`, `supported_codecs` (all 16 codecs), `merkle_dedup_ratio`, `vector_raw_bytes`, and `vector_compressed_bytes` |

<!-- illustrative -->
```bash
# Inspect live compression profile, active codec roster, Merkle dedup & lossless vector stats
curl -s http://127.0.0.1:4318/api/v1/stats | jq '{
  compression_profile,
  supported_codecs,
  merkle_dedup_ratio,
  vector_raw_bytes,
  vector_compressed_bytes
}'
```

---

## 7. Verified Bit-Exact Compression Ratios (Unit Tests + Live HTTP Server)

### A. Live End-to-End HTTP Server Benchmark (`deploy/benchmarks/bench_lossless_codecs.py`, `profile=balanced`)

Measured live over HTTP with the synthetic inputs in `deploy/benchmarks/bench_lossless_codecs.py`, against a local Darwin arm64 debug server started with `--compression-profile balanced`, with **SHA-256 bit-exact round-trip verification** before and after a full server restart (`5/5` blobs + `7/7` images, including a 4-hop `FD01`/`TD01` delta chain). Blob rows were uploaded through `POST /api/v1/blobs` and image rows through `POST /api/v1/media/image`. The run is recorded in `deploy/benchmarks/codec_benchmark_results.json` (which records `platform: "Darwin arm64"`, the server binary's SHA-256 digest, and per-request PUT / GET latencies; see [Real-World Benchmarks](../benchmarks/real-world-benchmarks.md#4-live-multimodal-lossless-codec-http-benchmark-bench_lossless_codecspy)). Each upload response reports its own stored byte count. A blob can reuse chunks from earlier uploads: the 37-byte prefix shift reused 13 of 14 chunks (`92.9%` dedup).

| Endpoint & Workload (`profile=balanced`, SHA-256 verified) | Format / Codec | Raw Bytes | Stored Bytes | Measured Ratio |
| :--- | :--- | ---: | ---: | ---: |
| Synthetic PNG (256x256 RGBA) | `png` | `4,279 B` | `4,481 B` | `0.95×` |
| JFIF header and synthetic bytes (32 KiB) | `jpeg` | `32,768 B` | `33,059 B` | `0.99×` |
| FastCDC 256 KiB Binary Blob (orig) | `unknown` | `262,144 B` | `263,274 B` | `1.00×` |
| FastCDC 256 KiB + 37B Prefix Shift | `unknown` | `262,181 B` | `18,278 B` | `14.34×` |
| 256 KiB Structured JSON Trace Log | `unknown` | `262,144 B` | `8,337 B` | `31.44×` |
| 256x256 RGBA8 UI Keyframe (TI01) | `ti01_lz4_fast` | `262,144 B` | `23,496 B` | `11.16×` |
| 256x256 RGBA8 +3% Next Frame (Delta 1) | `fd01_td01_lz4_fast` | `262,144 B` | `1,949 B` | `134.50×` |
| 256x256 RGBA8 +2% Frame (Delta 2) | `fd01_td01_lz4_fast` | `262,144 B` | `1,971 B` | `133.00×` |
| 256x256 RGBA8 +2% Frame (Delta 3) | `fd01_td01_lz4_fast` | `262,144 B` | `2,358 B` | `111.17×` |
| 256x256 RGBA8 +2% Frame (Delta 4) | `fd01_td01_lz4_fast` | `262,144 B` | `1,468 B` | `178.57×` |
| 256x256 RGB8 Camera Frame (TI01) | `ti01_zstd` | `196,608 B` | `3,425 B` | `57.40×` |
| 256x256 Gray16 Depth Map (TI01) | `ti01_zstd` | `131,072 B` | `2,273 B` | `57.66×` |
| 256 × 128-dim `f32` vectors (`.thnsw` v3, `/api/v1/stats` after flush) | `THN3` + `TV01` | `131,072 B` | `113,354 B` | `1.16×` |

Per-request chunk, dedup and latency detail from the same artifact. Because this run used a local Darwin arm64 debug build (and the JSON does not record a release build profile), treat the PUT / GET latencies as indicative debug-build figures only.

| Workload | Chunks | Deduped Chunks | `is_delta` | PUT | GET |
| :--- | ---: | ---: | :---: | ---: | ---: |
| Synthetic PNG (256x256 RGBA), magic `Raw` bypass | `1` | `0` | — | `39.15 ms` | `19.89 ms` |
| JFIF header and synthetic bytes (32 KiB), magic `Raw` bypass | `2` | `0` | — | `23.80 ms` | `11.15 ms` |
| FastCDC 256 KiB Binary Blob (orig), `FM01` | `14` | `0` | — | `40.79 ms` | `23.02 ms` |
| FastCDC 256 KiB + 37B Prefix Shift, `FM01` | `14` | `13` (`92.9%`) | — | `42.15 ms` | `14.13 ms` |
| 256 KiB Structured JSON Trace Log, `FM01` + `TC01` | `4` | `0` | — | `42.17 ms` | `15.24 ms` |
| 256x256 RGBA8 UI Keyframe (TI01) | — | — | `false` | `67.44 ms` | `34.54 ms` |
| 256x256 RGBA8 +3% Next Frame (Delta 1) | — | — | `true` | `93.38 ms` | `34.11 ms` |
| 256x256 RGBA8 +2% Frame (Delta 2) | — | — | `true` | `103.42 ms` | `34.86 ms` |
| 256x256 RGBA8 +2% Frame (Delta 3) | — | — | `true` | `87.05 ms` | `37.74 ms` |
| 256x256 RGBA8 +2% Frame (Delta 4) | — | — | `true` | `90.93 ms` | `40.93 ms` |
| 256x256 RGB8 Camera Frame (TI01) | — | — | `false` | `55.10 ms` | `26.44 ms` |
| 256x256 Gray16 Depth Map (TI01) | — | — | `false` | `52.76 ms` | `17.81 ms` |

The script checked SHA-256 digests for all 5 blobs and 7 images before and after restarting the server. The post-restart `VERIFY INTEGRITY` check reported `healthy = true, corruptions = 0, chunks_blake3 = 34, segments = 1` in **`193.08 ms`**.

For 256 vectors of 128 `f32` elements, `/api/v1/stats` reported `131,072 B` raw and `113,354 B` compressed (`1.16×`) after flush. The HTTP benchmark measures only vector size counters. The Rust test `test_1_exact_f32_lossless_vectors_thnsw_restart` in `tests/e2e_v06_lossless_codecs.rs` compares vector values bit by bit after restart.

### B. Real-World Public Dataset Storage Impact

Historical storage-footprint numbers for public datasets (GHCP, SWE-smith, DROID) are not reported here because no complete committed measurement artifacts with machine, binary, and storage breakdowns are archived in the repository. To measure storage impact on your own host with `--compression-profile balanced`, run `deploy/benchmarks/bench_real_world_datasets.py` as documented in [Real-World Benchmarks & Public Dataset Handbook](../benchmarks/real-world-benchmarks.md).

### C. Micro-Benchmark Unit-Test Suite (`cargo test --lib -- codec::`)

Every workload below is verified **100% bit-exact lossless** (`decode(encode(x)) == x`, exact `f32::to_bits()`/`f64::to_bits()`, exact pixel/byte equality) in the codec unit & E2E integration test suites. The byte counts and ratios are illustrative unit-test measurements rather than exact test assertions: the tests assert lower bounds instead, such as `>3×` on the RGBA screenshot, `>4×` on the `Gray16` depth map, `>10×` on the 3%-changed frame and `>80%` FastCDC byte reuse (`src/codec/media.rs`). For current `Balanced` `TI01` image and `FD01`/`TD01` frame-delta compression ratios (where `Balanced` tries `Raw`, `Rle`, `Lz4Fast`, and `Zstd`, not `LzRans`), see the committed HTTP benchmark results in section 7A (`deploy/benchmarks/codec_benchmark_results.json`).

| Workload | Raw Size | Baseline | TrajectDB Lossless Codec | Measured Ratio |
| :--- | :---: | :--- | :--- | :---: |
| **Structured JSON logs** (300 lines) | `50,988 B` | `LZ4-Fast`: `5,899 B` (`8.64×`) | `LZ4-HC`: `4,959 B` (`10.28×`) / `LzRans`: `2,600 B` (`19.61×`) / `BWT+MTF+RLE+rANS`: **`2,359 B`** | **`21.61×`** |
| **High-cardinality telemetry URLs** (500 rows) | `62,500 B` | — | `FSST` (`FS01`, `O(1)` random access): **`12,984 B`** (`4.81×`) / `columnar_auto` (`LZR1`): **`1,189 B`** | **`4.81×` / `52.57×`** |
| **1536-dim normalized `f32` Gaussian embedding** | `6,144 B` | Raw `LZ4`: `6,149 B` (`1.00×`) | `TV01` (`bit_shuffle+lz_rans`, exact `to_bits()`): **`5,425 B`** | **`1.13×`** |
| **Smooth robotics `f64` kinematics** (1,024 pts) | `8,192 B` | `Gorilla`: `7,665 B` (`1.07×`) | `Chimp128`: **`6,827 B`** (`1.20×`) / `columnar_auto`: **`6,691 B`** | **`1.20×` / `1.22×`** |
| **FastCDC blob** (128 KiB random + 37 B prefix insert) | `131,072 B` | — | Shift-invariant content-defined chunking (`FM01`) | **`95.8%` byte dedup** |

---

## 8. TrajectDB Edge Universal 6-Modality Deduplication & `.tedge` Format

For mobile devices (iOS / Android), Raspberry Pi, robotics controllers, and WebAssembly browsers where zero external dependencies and minimal binary size (within the 215 KiB gzip / 600 KiB raw WASM budget, including BLAKE3 Prolly-Tree sync, FWHT 4-bit RaBitQ, XChaCha20-Poly1305 encryption, Compaction DAG, and Shadow-Mode Flight Recorder) matter, `TrajectEdgeDb` (`src/edge.rs`, `--no-default-features --features edge`) deduplicates **all six local-AI modalities** inside a single LZ4 + CRC32C `.tedge` (`TEDG\x01` / encrypted `TEDE\x01`) snapshot:

1. **Prompt Prefix Trees (BLAKE3 Merkle-DAG):** Deduplicates shared conversation turns across multi-turn agent loops (`33.20×` on 50-turn chats) while tracking KV-cache reuse & cache-bust cliffs.
2. **Documents, RAG Chunks, Tool I/O & Arbitrary Blobs (FastCDC + BLAKE3 + LZ4):** Unified content-addressed `ChunkPool` using deterministic Gear-hash FastCDC rolling boundaries (`2–8 KiB`) so shifted documents, repeated tool outputs, memory bodies, and binary attachments deduplicate identically across every table.
3. **Camera / Screen Frames (Temporal XOR-Delta + LZ4):** `put_frame` / `get_frame` stores XOR residuals against prior keyframes (`MAX_FRAME_DELTA_CHAIN = 64`), achieving `>10×` compression on low-change frame streams with bit-exact reconstruction.
4. **Global String Interning (`StringPool`):** Assigns compact `u32` IDs to every repeated model name, tool name, trace ID, status, namespace, and episode ID.
5. **Embeddings (BLAKE3 Content-Addressed SQ8 + 1-Bit Sign Sketch):** Deduplicates identical embeddings across vectors and memories, compresses `f32` `4×` via SQ8, and accelerates cosine/dot/L2 search via 1-bit Hamming prefilter + BM25 RRF fusion.
6. **Robotics Sensor Rings (Lossless Temporal Float-XOR + Zero-Run RLE):** Bounded ring buffer (`DEFAULT_MAX_SENSOR_FRAMES = 100_000`) preserving bit-exact `f32::to_bits()` readings with periodic keyframes (`>4×` lossless on a smooth 16-channel test stream, asserted by `test_trajectory_match_loop_detector_and_robotics_sensor_ring` in `src/edge.rs`). The ring keeps the newest frames that fit both the frame limit (100,000 by default) and 67,108,864 finite f32 samples across all streams. It promotes surviving deltas to keyframes during eviction. Opening an older snapshot trims excess frames from the front and reports the count in `stats().sensor_frames_trimmed_on_load`. A checkpoint saves only the retained frames.

---

## 9. Choosing the Right Profile Across Storage Tiers

| Workload / Tier | Recommended Profile | Expected Behavior |
| :--- | :--- | :--- |
| **Real-time High-TPS Ingest (Hot NVMe, 100k+ spans/s)** | `Fast` | Sub-millisecond flush latency, multi-GB/s LZ4 decode, lowest ingest CPU. |
| **Production Analytical Clusters (Warm NVMe + S3 Express)** | `Balanced` *(default)* | Optimal sweet spot: ALP + Chimp128 + FSST + Byte-Stream Split + `LzRans` deliver 8×–40× reduction on real telemetry & trajectories with fast SIMD queries. |
| **Long-Term Retention / RL Training Archives (Cold S3 / Glacier / `.ttape`)** | `MaxRatio` | Engages `DeltaRans` and `BwtMtfRleRans` via `trajectdb bulk-convert --compression-profile max_ratio` or `trajectdb serve --compression-profile max_ratio`, paid once at conversion or write time to cut long-term S3 storage bills (`trajectdb compactor` does not accept `--compression-profile`). |

> **Operational Tip:** Pair `Fast` or `Balanced` on latency-sensitive write shards with `MaxRatio` on archival `trajectdb bulk-convert` jobs (or dedicated archival `trajectdb serve --compression-profile max_ratio` instances) so write paths stay low-latency while archival segments converge to maximum density.
