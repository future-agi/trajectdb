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
 * Fails closed on encrypted `TEDE` snapshots (use `traject_edge_from_snapshot_with_key_hex`).
 * Returns NULL on failure (inspect `traject_edge_last_error()`).
 */
TrajectEdgeHandle *traject_edge_open_bytes(const uint8_t *ptr, size_t len);

/**
 * Feed caller-supplied CSPRNG entropy (e.g. 32+ bytes from browser `crypto.getRandomValues`)
 * into the edge 192-bit XChaCha20 nonce generator pool. Required before encrypting on WASM.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t traject_edge_seed_entropy(const uint8_t *ptr, size_t len);

/**
 * Enable XChaCha20-Poly1305 encryption (`TEDE` v1 snapshots & `TEWE` v1 WAL frames) on `handle`
 * using an exact 64-character hex 256-bit key. Temporary key buffers are volatile-zeroized.
 * Returns `0` on success, `-1` on error.
 */
int32_t traject_edge_set_encryption_key_hex(
    TrajectEdgeHandle *handle,
    const char *key_hex_ptr,
    size_t key_hex_len
);

/**
 * Derive a 256-bit XChaCha20-Poly1305 key via 100,000 rounds of domain-separated salted BLAKE3 KDF
 * and activate encryption on `handle`. Rejects empty passphrases or salts shorter than 8 bytes.
 * Returns `0` on success, `-1` on error.
 */
int32_t traject_edge_set_encryption_passphrase(
    TrajectEdgeHandle *handle,
    const char *pass_ptr,
    size_t pass_len,
    const uint8_t *salt_ptr,
    size_t salt_len
);

/**
 * Return `1` if XChaCha20-Poly1305 encryption is active on `handle`, `0` if plaintext, or `-1` on error.
 */
int32_t traject_edge_is_encrypted(TrajectEdgeHandle *handle);

/**
 * Enable XChaCha20-Poly1305 encryption on `handle` using an exact 32-byte raw 256-bit key.
 * Stack copies are volatile-zeroized before returning. Returns `0` on success, `-1` on error.
 * Available on native (non-WASM) targets.
 */
int32_t traject_edge_set_encryption_key_bytes(
    TrajectEdgeHandle *handle,
    const uint8_t *key_ptr,
    size_t key_len
);

/**
 * Open a TrajectEdgeDb instance from an encrypted (`TEDE` v1) or plaintext (`TEDG`) `.tedge`
 * snapshot buffer using an optional 64-character hex 256-bit encryption key
 * (pass `key_hex_ptr = NULL, key_hex_len = 0` for plaintext snapshots).
 * Fails closed on missing/wrong key, tampered bytes, or plaintext downgrade.
 * Returns NULL on failure (inspect `traject_edge_last_error()`).
 */
TrajectEdgeHandle *traject_edge_from_snapshot_with_key_hex(
    const uint8_t *bytes_ptr,
    size_t bytes_len,
    const char *key_hex_ptr,
    size_t key_hex_len
);

/**
 * Open a TrajectEdgeDb instance from an encrypted (`TEDE` v1) or plaintext (`TEDG`) `.tedge`
 * snapshot buffer using an optional raw 32-byte 256-bit encryption key
 * (pass `key_ptr = NULL, key_len = 0` for plaintext snapshots).
 * Fails closed on missing/wrong key, invalid key length, tampered bytes, or plaintext downgrade.
 * Returns NULL on failure (inspect `traject_edge_last_error()`).
 * Available on native (non-WASM) targets.
 */
TrajectEdgeHandle *traject_edge_from_snapshot_with_key_bytes(
    const uint8_t *bytes_ptr,
    size_t bytes_len,
    const uint8_t *key_ptr,
    size_t key_len
);

/**
 * Open (or create) a crash-safe persistent `.tedge` + `.tedge.wal` database at `path`.
 * Pass `key_hex_ptr = NULL, key_hex_len = 0` for plaintext persistence, or an exact 64-character
 * hex 256-bit key for XChaCha20-Poly1305 encrypted (`TEDE` v1 + `TEWE` v1) persistence.
 * Set `wal_sync` non-zero to `fsync` every WAL append; pass `checkpoint_threshold_bytes = 0`
 * to use the engine default auto-checkpoint threshold.
 * Returns NULL on failure (inspect `traject_edge_last_error()`).
 * Available on native (non-WASM) targets.
 */
TrajectEdgeHandle *traject_edge_open_persistent(
    const char *path_ptr,
    size_t path_len,
    const char *key_hex_ptr,
    size_t key_hex_len,
    int32_t wal_sync,
    size_t checkpoint_threshold_bytes
);

/**
 * Flush and `sync_data()` the active native `.tedge.wal` file descriptor on `handle`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 * Available on native (non-WASM) targets.
 */
int32_t traject_edge_flush_wal(TrajectEdgeHandle *handle);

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
 * - `"upsert_vector"`           : Content-addressed SQ8/exact + FWHT 4-bit RaBitQ vector + BM25 text
 * - `"search_vectors"`          : Cosine / Dot / L2 vector search with automatic FWHT 4-bit RaBitQ prefilter
 * - `"search_vectors_rabitq4"`  : Explicit FWHT 4-bit RaBitQ (`dim/2` B/vec) FastScan vector search + rerank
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
 * - `"prolly_sync_summary"`               : `< 1 KiB` content-defined BLAKE3 Prolly-Tree root summary
 * - `"prolly_children_for_hashes"`        : Bounded Prolly-Tree internal children / leaf entries lookup
 * - `"build_sync_delta_for_keys"`         : Emit verified `EdgeSyncDelta` for exact missing Prolly keys
 * - `"compaction_record"` / `"compaction_rehydrate"` / `"compaction_analyze"` : Context-Compaction ledger & dropped-entity forensics
 * - `"compaction_prolly_summary"` / `"compaction_export_delta"` / `"compaction_apply_delta"` : Prolly-Tree compaction delta sync
 * - `"flight_configure"` / `"flight_deploy_policy"` / `"flight_ingest_frame"` / `"flight_flush_clips"` / `"flight_drain_clips"` / `"flight_ack_clip"` / `"flight_nack_clip"` / `"flight_stats"` : Encrypted Tesla Shadow-Mode Flight-Data-Recorder
 * - `"save_file"` / `"open_file"` / `"open_persistent"` / `"flush_wal"` : Atomic `.tedge` + `.tedge.wal` persistence & fsync (native non-WASM)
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

/**
 * Return the compact `< 1 KiB` content-defined BLAKE3 Prolly-Tree root summary
 * (`root_hash`, `height`, `total_items`, `children`) as a newly allocated NUL-terminated JSON string.
 * Free with `traject_edge_free_str`. Returns NULL on error (check `traject_edge_last_error()`).
 */
char *traject_edge_prolly_summary_json(TrajectEdgeHandle *handle);

/**
 * Return bounded Prolly-Tree children (internal nodes) or leaf entries for a JSON array
 * (`["<64-hex>", ...]`) or object (`{"hashes": [...]}` / `{"parent_hashes": [...]}`) of node hashes.
 * Free returned string with `traject_edge_free_str`. Returns NULL on error.
 */
char *traject_edge_prolly_children_json(
    TrajectEdgeHandle *handle,
    const char *hashes_json_ptr,
    size_t hashes_json_len
);

/**
 * Build a cryptographically verifiable `EdgeSyncDelta` JSON containing ONLY the requested Prolly keys
 * (`chunk:<hex>`, `node:<hex>`, `span:<id>`, `mem:<id>`). Accepts a JSON array of key strings or
 * `{"keys": [...]}` / `{"needed_keys": [...]}`. Free returned string with `traject_edge_free_str`.
 */
char *traject_edge_build_delta_for_keys_json(
    TrajectEdgeHandle *handle,
    const char *keys_json_ptr,
    size_t keys_json_len
);

/**
 * Apply a verified `EdgeSyncDelta` JSON payload directly without routing through `traject_edge_exec_json`.
 * Eliminates JSON-injection op-hijacking from untrusted sync payloads.
 * Writes a newly allocated UTF-8 JSON report buffer to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t traject_edge_apply_sync_delta_json(
    TrajectEdgeHandle *handle,
    const char *delta_ptr,
    size_t delta_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Ingest a single telemetry span JSON object directly without routing through `traject_edge_exec_json`.
 * Eliminates JSON-injection op-hijacking from untrusted span payloads.
 * Writes a newly allocated UTF-8 JSON response buffer (`{"ok":true,"spans":N}`) to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t traject_edge_ingest_span_json(
    TrajectEdgeHandle *handle,
    const char *span_ptr,
    size_t span_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Record a context-compaction turn, edge, or trace head from UTF-8 JSON.
 * Writes a newly allocated UTF-8 JSON buffer to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t tdb_edge_compaction_record_json(
    TrajectEdgeHandle *handle,
    const char *req_ptr,
    size_t req_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Rehydrate a compacted trace in `"exact_llm"`, `"full_lossless"`, or `"at_turn:<n>"` mode.
 * Writes a newly allocated UTF-8 JSON buffer to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t tdb_edge_compaction_rehydrate_json(
    TrajectEdgeHandle *handle,
    const char *trace_ptr,
    size_t trace_len,
    const char *mode_ptr,
    size_t mode_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Analyze dropped-entity / fact recall forensics across all compaction edges of `trace_id`.
 * Writes a newly allocated UTF-8 JSON report buffer to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t tdb_edge_compaction_analyze_json(
    TrajectEdgeHandle *handle,
    const char *trace_ptr,
    size_t trace_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Hot-deploy a versioned, BLAKE3-verified fleet shadow-mode trigger policy JSON onto `handle`.
 * Enforces anti-rollback version monotonicity.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t tdb_edge_flight_deploy_policy_json(
    TrajectEdgeHandle *handle,
    const char *policy_ptr,
    size_t policy_len
);

/**
 * Ingest a multimodal telemetry frame JSON into the bounded flight-recorder ring buffer and
 * evaluate active fleet trigger rules inline.
 * Writes newly allocated UTF-8 JSON (triggered events + ring telemetry) to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t tdb_edge_flight_ingest_frame_json(
    TrajectEdgeHandle *handle,
    const char *frame_ptr,
    size_t frame_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Drain a byte-budgeted priority batch of sealed `TDFR` v1 clip bundles (base64 + metadata)
 * ordered by `(priority ASC, triggered_at_ms DESC)`.
 * Writes newly allocated UTF-8 JSON batch to `*out_ptr` / `*out_len`.
 * Caller MUST free `*out_ptr` with `traject_edge_free_bytes(*out_ptr, *out_len)`.
 * Returns `0` on success, `-1` on error (inspect `traject_edge_last_error()`).
 */
int32_t tdb_edge_flight_drain_clips_json(
    TrajectEdgeHandle *handle,
    size_t max_bytes,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Idempotently acknowledge durable cloud upload of a `TDFR` clip identified by its 64-char hex BLAKE3 `clip_id`.
 * Returns `1` if newly acknowledged, `0` if already acknowledged / unknown, or `-1` on error.
 */
int32_t tdb_edge_flight_ack_clip(
    TrajectEdgeHandle *handle,
    const char *clip_id_ptr,
    size_t clip_id_len
);

/**
 * Re-enqueue a previously drained in-flight `TDFR` clip identified by its 64-char hex BLAKE3 `clip_id`
 * after a transient network / LTE upload failure.
 * Returns `1` if re-enqueued, `0` if not found / already acknowledged, or `-1` on error.
 */
int32_t tdb_edge_flight_nack_clip(
    TrajectEdgeHandle *handle,
    const char *clip_id_ptr,
    size_t clip_id_len
);

#ifdef __cplusplus
}
#endif

#endif /* TRAJECTDB_EDGE_H */
