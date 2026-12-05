/*
 * TrajectDB Edge C99 ABI Header — Ultra-Compact Zero-Dependency Local-AI Engine
 *
 * Targets:
 * - iOS / macOS (static link `libtrajectdb.a` via Swift C-interop / Xcode XCFramework)
 * - Android (`libtrajectdb.so` via JNA / JNI in Kotlin / Java)
 * - Raspberry Pi / Jetson / ROS2 / Linux / Windows (`libtrajectdb.so` / `libtrajectdb.a` / `.dll`)
 * - WebAssembly (`trajectdb.wasm` direct linear memory ABI)
 *
 * Memory & Thread Safety:
 * - `TrajectEdgeHandle*` is internally synchronized (thread-safe).
 * - Strings returned by `traject_edge_exec_json` MUST be freed with `traject_edge_free_str`.
 * - Buffers returned by `traject_edge_save_bytes` MUST be freed with `traject_edge_free_bytes`.
 * - Buffers allocated by `traject_edge_alloc` MUST be freed with `traject_edge_dealloc`.
 * - `traject_edge_version()` and `traject_edge_last_error()` return borrowed pointers (do NOT free).
 */

#ifndef TRAJECTDB_EDGE_H
#define TRAJECTDB_EDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TrajectEdgeHandle TrajectEdgeHandle;

/** Static library version string (do NOT free). */
const char *traject_edge_version(void);

/** Pointer/usize width in bytes (`4` on wasm32/armv7, `8` on 64-bit native). */
size_t traject_edge_ptr_size(void);

/** Thread-local last error message, or NULL if no error (do NOT free). */
const char *traject_edge_last_error(void);

/** Allocate `len` bytes from the engine allocator (returns NULL if `len == 0` or OOM). */
uint8_t *traject_edge_alloc(size_t len);

/** Free `len` bytes previously allocated by `traject_edge_alloc`. */
void traject_edge_dealloc(uint8_t *ptr, size_t len);

/** Open a new empty in-memory TrajectEdgeDb instance. Returns NULL on failure. */
TrajectEdgeHandle *traject_edge_open(void);

/**
 * Open a TrajectEdgeDb instance from a serialized `.tedge` snapshot buffer.
 * Verifies magic, version, 256 MiB cap, and CRC32C checksum BEFORE decompression.
 * Returns NULL on failure (inspect `traject_edge_last_error()`).
 */
TrajectEdgeHandle *traject_edge_open_bytes(const uint8_t *ptr, size_t len);

/**
 * Serialize the database into a newly allocated `.tedge` LZ4+CRC32C snapshot buffer.
 * Writes buffer length to `*out_len`. Caller MUST free via `traject_edge_free_bytes(buf, len)`.
 */
uint8_t *traject_edge_save_bytes(TrajectEdgeHandle *handle, size_t *out_len);

/** Free a byte buffer returned by `traject_edge_save_bytes`. */
void traject_edge_free_bytes(uint8_t *ptr, size_t len);

/** Free a NUL-terminated JSON string returned by `traject_edge_exec_json`. */
void traject_edge_free_str(char *ptr);

/** Close and free a `TrajectEdgeHandle`. Safe to pass NULL. */
void traject_edge_close(TrajectEdgeHandle *handle);

/**
 * Unified JSON command dispatcher.
 * Pass UTF-8 JSON `{"op": "<command>", ...}` and its byte length `op_json_len`.
 *
 * Supported `"op"` values:
 * - `"ingest_span"`             : Ingest telemetry span (auto-dedups messages, tool_args, tool_result, strings)
 * - `"ingest_messages"`         : Merkle-DAG prefix-deduplicated multi-turn conversation ingest
 * - `"reconstruct_conversation"`: Reconstruct `(role, content)` turns from `"head_hash"`
 * - `"put_blob"` / `"get_blob"` : Universal FastCDC + BLAKE3 + LZ4 content-addressed blob storage
 * - `"put_frame"` / `"get_frame"`: Temporal XOR-delta + LZ4 screenshot / camera frame storage
 * - `"upsert_vector"`           : Content-addressed SQ8/exact vector + 1-bit sign sketch + BM25 text
 * - `"search_vectors"`          : Cosine / Dot / L2 vector search with Hamming prefilter
 * - `"search_text"`             : Native BM25 full-text search
 * - `"hybrid_search"`           : Reciprocal Rank Fusion (BM25 + vector cosine)
 * - `"remember"`                : Store bi-temporal agent memory fact
 * - `"recall_memory"`           : Valid-time + BM25 + vector + importance + 1-hop graph recall
 * - `"invalidate_memory"`       : Close valid-time window `[valid_from_ms, invalid_at_ms)`
 * - `"add_memory_edge"`         : Add knowledge-graph edge `(from_id, relation, to_id)`
 * - `"ingest_sensor_frame"`     : Lossless temporal float-XOR + RLE robotics sensor ring ingest
 * - `"get_sensor_frames"`       : Reconstruct lossless robotics sensor frames
 * - `"match_trajectory"`        : Match `->` step/tool/kind trajectory pattern across local traces
 * - `"detect_agent_loops"`      : On-device infinite agent tool/step loop detector
 * - `"kv_cache_stats"`          : Exact KV-cache reuse ratio & cache-bust cliff report
 * - `"dedup_stats"`             : Universal deduplication metrics across all 6 storage layers
 * - `"query_sql"`               : Embedded SQL over `spans`, `memories`, `vectors`, `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`
 * - `"export_ndjson"` / `"import_ndjson"` : NDJSON sync with central TrajectDB cloud clusters
 * - `"enable_wal"` / `"wal_stats"`        : Enable/configure & inspect CRC32C-framed `.tedge.wal` micro-WAL
 * - `"export_wal_bytes"` / `"apply_wal_bytes"` : Export/replay `TEDW\x01` micro-WAL stream (torn-tail crash safe)
 * - `"checkpoint"`                        : Atomically compact `.tedge` snapshot & truncate `.tedge.wal`
 * - `"sync_manifest"`                     : Compact BLAKE3 chunk / Merkle head / span / memory manifest
 * - `"build_sync_delta"` / `"apply_sync_delta"` : Bidirectional BLAKE3 Merkle-hash delta sync (LZ4 chunks + LWW)
 * - `"save_file"` / `"open_file"` / `"open_persistent"` : Atomic `.tedge` + `.tedge.wal` persistence (native non-WASM)
 * - `"stats"`                   : Combined database, KV-cache, and universal dedup telemetry
 *
 * Returns a newly allocated NUL-terminated JSON string (free with `traject_edge_free_str`),
 * or NULL on error (check `traject_edge_last_error()`).
 */
char *traject_edge_exec_json(
    TrajectEdgeHandle *handle,
    const char *op_json_ptr,
    size_t op_json_len
);

#ifdef __cplusplus
}
#endif

#endif /* TRAJECTDB_EDGE_H */
