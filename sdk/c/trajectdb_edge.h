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
 * - `TrajectEdgeHandle*` is internally synchronized (thread-safe). Share one persistent
 *   handle per path; finish all concurrent calls before closing it.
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
 *
 * IMPORTANT (persistent handles): A `-1` error (for example a post-rename directory fsync error)
 * can still leave the on-disk snapshot re-encrypted under the new key. After any error, callers
 * MUST retain both the previous key and the new key until a retry or reopen succeeds. Note that
 * `traject_edge_is_encrypted(handle)` returns only a boolean (`1` encrypted, `0` plaintext) and
 * cannot distinguish between two encrypted key generations during key rotation.
 */
int32_t traject_edge_set_encryption_key_hex(
    TrajectEdgeHandle *handle,
    const char *key_hex_ptr,
    size_t key_hex_len
);

/**
 * Derive a 256-bit XChaCha20-Poly1305 key via RFC 2898 PBKDF2-HMAC-SHA256 (600,000 iterations)
 * and activate encryption on `handle`. Rejects empty passphrases or salts shorter than 16 bytes.
 * At format level 1 the salt is not stored; keep it with your application data.
 * At format level 2 the salt is stored in the snapshot KDF block and must be 16 to 32 bytes
 * (salts longer than 32 bytes are refused at level 2).
 * Returns `0` on success, `-1` on error.
 *
 * IMPORTANT (persistent handles): A `-1` error can still leave the on-disk snapshot re-encrypted
 * under the new passphrase-derived key. After any error, callers MUST retain both the previous
 * and new key/passphrase material until a retry or reopen succeeds. Note that
 * `traject_edge_is_encrypted(handle)` returns only a boolean (`1` encrypted, `0` plaintext) and
 * cannot distinguish between two encrypted key generations during rotation.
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
 * Note: This reports only whether encryption is enabled; it cannot distinguish which key generation
 * is active after an encrypted-to-encrypted key rotation error.
 */
int32_t traject_edge_is_encrypted(TrajectEdgeHandle *handle);

/**
 * Enable XChaCha20-Poly1305 encryption on `handle` using an exact 32-byte raw 256-bit key.
 * Stack copies are volatile-zeroized before returning. Returns `0` on success, `-1` on error.
 *
 * IMPORTANT (persistent handles): A `-1` error can still leave the on-disk snapshot re-encrypted
 * under the new key. After any error, callers MUST retain both the previous key and the new key
 * until a retry or reopen succeeds. Note that `traject_edge_is_encrypted(handle)` returns only a
 * boolean (`1` encrypted, `0` plaintext) and cannot distinguish between two encrypted key generations.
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
 * Choose the `.tedge` format level of files `handle` writes: `1` (the default, the layout
 * earlier releases read) or `2` (enables both KDF metadata blocks on passphrase-sealed snapshots
 * AND paired `TEDW\x02` (`TDWP`) WAL headers plus snapshot pairing metadata section 15 on
 * plaintext databases; v1.12.0 and earlier releases refuse both encrypted and plaintext level-2
 * WAL/snapshot files fail-closed). Lowering the level to `1` is refused while the active key
 * came from a level-2 passphrase.
 * Returns `0` on success, `-1` on error. Available on native (non-WASM) targets.
 */
int32_t traject_edge_set_format_level(TrajectEdgeHandle *handle, uint32_t level);

/**
 * Return the `.tedge` format level `handle` writes (`1` or `2`), or `-1` on error.
 * Available on native (non-WASM) targets.
 */
int32_t traject_edge_format_level(TrajectEdgeHandle *handle);

/**
 * At format level 2, derive a 256-bit key with PBKDF2-HMAC-SHA256 (600,000 iterations) from the
 * passphrase and a 16-byte salt taken from the platform CSPRNG, and activate it. The salt is
 * written to the KDF block of every snapshot this key seals, so the passphrase alone opens them.
 * Refused at format level 1. Returns `0` on success, `-1` on error.
 *
 * IMPORTANT (persistent handles): A `-1` error can still leave the on-disk snapshot re-encrypted
 * under the new passphrase-derived key. After any error, callers MUST retain both the previous
 * key/passphrase and the new passphrase until a retry or reopen succeeds. Note that
 * `traject_edge_is_encrypted(handle)` returns only a boolean (`1` encrypted, `0` plaintext) and
 * cannot distinguish between two encrypted key generations.
 * Available on native (non-WASM) targets.
 */
int32_t traject_edge_set_encryption_passphrase_generated_salt(
    TrajectEdgeHandle *handle,
    const char *pass_ptr,
    size_t pass_len
);

/**
 * Open an encrypted `.tedge` snapshot written at format level 2 using only the passphrase: the
 * salt and round count come from its KDF block, which is bounds-checked before any key
 * derivation. A snapshot without a KDF block is refused; derive its key from your salt and open
 * it with a raw key instead. Returns NULL on failure (inspect the last error).
 * Available on native (non-WASM) targets.
 */
TrajectEdgeHandle *traject_edge_from_snapshot_with_passphrase(
    const uint8_t *bytes_ptr,
    size_t bytes_len,
    const char *pass_ptr,
    size_t pass_len
);

/**
 * Open (or create) a crash-safe persistent `.tedge` + `.tedge.wal` database at `path`.
 * Pass `key_hex_ptr = NULL, key_hex_len = 0` for plaintext persistence, or an exact 64-character
 * hex 256-bit key for XChaCha20-Poly1305 encrypted (`TEDE` v1 + `TEWE` v1) persistence.
 * Set `wal_sync` non-zero to `fsync` every WAL append; pass `checkpoint_threshold_bytes = 0`
 * to start with the default 4 MiB checkpoint threshold. The interval grows
 * with the store. The raw snapshot limit is 256 MiB and the ledger limit is
 * 32 MiB. configure_wal accepts a smaller max_store_bytes per handle. Writes
 * may fail with "edge store full" before those limits based on estimated size.
 * A maintenance failure after a successful append leaves the write successful.
 * Check wal_stats.last_error or traject_edge_last_error() for the warning.
 * Like the `open_persistent` JSON operation, this reserves the snapshot and WAL across
 * processes until close or replacement. Flush and checkpoint retain the reservation.
 * Returns NULL on failure (inspect `traject_edge_last_error()` for `already open`).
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
 * - `"remember"`                : Store bi-temporal agent memory fact (on WebAssembly direct ABI,
 *                                 callers MUST supply `"wall_ms"` in Unix epoch milliseconds so LWW
 *                                 sync versions compare properly against native peers)
 * - `"recall_memory"`           : Valid-time + BM25 + vector + importance + 1-hop graph recall
 * - `"invalidate_memory"`       : Close valid-time window `[valid_from_ms, invalid_at_ms)`
 * - `"add_memory_edge"`         : Add knowledge-graph edge `(from_id, relation, to_id)`
 * - `"ingest_sensor_frame"`     : Lossless temporal float-XOR + RLE robotics sensor ring ingest
 * - `"get_sensor_frames"`       : Reconstruct lossless robotics sensor frames
 * - `"match_trajectory"`        : Match `->` step/tool/kind trajectory pattern across local traces
 *   Here `->` means "later in the trace". The server uses `>>` for that and `->` for the very next span.
 *   Server operators (`>>`, `TOOL(name)`, `{>=3}`) are an error. Write a name with `(` or `{` as `name:...`.
 * - `"detect_agent_loops"`      : On-device infinite agent tool/step loop detector
 * - `"kv_cache_stats"`          : Exact KV-cache reuse ratio & cache-bust cliff report
 * - `"dedup_stats"`             : Universal deduplication metrics across all 6 storage layers
 * - `"query_sql"`               : Embedded SQL over `spans`, `memories`, `vectors`, `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`
 * - `"export_ndjson"` / `"import_ndjson"` : NDJSON sync with central TrajectDB cloud clusters
 * - `"enable_wal"` / `"wal_stats"`        : Enable/configure & inspect CRC32C-framed `.tedge.wal` micro-WAL
 * - `"export_wal_bytes"` / `"apply_wal_bytes"` : Export/replay `TEDW\x01` / `TEDW\x02` micro-WAL stream (torn-tail crash safe)
 * - `"checkpoint"`                        : Atomically compact `.tedge` snapshot & truncate `.tedge.wal`
 * - `"sync_manifest"`                     : Receiver inventory of IDs and BLAKE3 content hashes
 * - `"build_sync_delta"` / `"apply_sync_delta"` : Bidirectional BLAKE3 Merkle-hash delta sync (LZ4 chunks + LWW)
 *   Pass the receiver's sync_manifest result as `remote_manifest`, starting with `cursor: 0`.
 *   Apply each page in order. While `has_more` is true pass `next_cursor` with the same manifest.
 *   Restart with a fresh manifest if the sender or receiver changes independently.
 *   Replays skip identical spans. Conflicting IDs reject the page before writes.
 * - `"prolly_sync_summary"`               : `< 1 KiB` content-defined BLAKE3 Prolly-Tree root summary
 * - `"prolly_children_for_hashes"`        : Prolly-Tree internal children / leaf entries for at most 256 distinct hashes
 * - `"build_sync_delta_for_keys"`         : Emit a page of missing Prolly keys (a partial key list needs `"include_ancestors": true`)
 * - `"compaction_record"` / `"compaction_rehydrate"` / `"compaction_analyze"` : Context-Compaction ledger & dropped-entity forensics
 * - `"compaction_prolly_summary"` / `"compaction_export_delta"` / `"compaction_apply_delta"` : Prolly-Tree compaction delta sync
 * - `"flight_configure"` / `"flight_deploy_policy"` / `"flight_ingest_frame"` / `"flight_close_completed_clips"` / `"flight_flush_clips"` / `"flight_drain_clips"` / `"flight_ack_clip"` / `"flight_nack_clip"` / `"flight_stats"` : Encrypted Shadow-Mode Flight-Data-Recorder
 * - `"save_file"` / `"open_file"` / `"open_persistent"` / `"flush_wal"` : Atomic `.tedge` + `.tedge.wal` persistence & fsync (native non-WASM)
 * - `"stats"`                   : Combined database, KV-cache, and universal dedup telemetry
 *
 * `open_persistent` acquires the new paths before replacing the current database.
 * Reopening the same path on this handle fails with `already open` and leaves the
 * current database intact. Close and open a new handle to reload that path.
 * Standalone `save_file` releases its destination lock on return but leaves the
 * `<path>.lock` file in place for subsequent writers.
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
 * A request may hold at most 256 distinct hashes; a longer list is an error. A hash that is missing
 * from `nodes` is not in this store.
 * Free returned string with `traject_edge_free_str`. Returns NULL on error.
 */
char *traject_edge_prolly_children_json(
    TrajectEdgeHandle *handle,
    const char *hashes_json_ptr,
    size_t hashes_json_len
);

/**
 * Build a verified `EdgeSyncDelta` page for the requested Prolly keys
 * (`chunk:<hex>`, `node:<hex>`, `span:<id>`, `mem:<id>`). Accepts a JSON array of key strings or
 * `{"keys": [...], "cursor": 0}` / `{"needed_keys": [...]}`. A Merkle node is sent only when the
 * list names it, as the full result of a reconciliation does. For a partial list, add
 * `"include_ancestors": true` to send all ancestors, or the receiver refuses the page. Follow
 * `has_more` with the original list, the same option and `next_cursor`. Free returned string with
 * `traject_edge_free_str`.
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
 * Persistent handles retain the policy and per-policy anti-rollback versions
 * through WAL replay and checkpoint. Sync the WAL before powering down.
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
 * Drained bundles count against queue capacity until ACK, except that when the queue is full a
 * strictly higher-priority clip may evict a drained lower-priority clip's stored payload
 * (tracked in `flight_stats.clips_evicted_low_priority`); an evicted clip is no longer listed in
 * `in_flight_clip_ids`, is not requeued on restart, and `tdb_edge_flight_nack_clip` returns `0`
 * for it. Callers requiring guaranteed retention of lower-priority bundles under queue pressure
 * MUST retain the drained bundle bytes until ACK or a NACK result of `1`. Non-evicted
 * unacknowledged sealed bundles are requeued on restart for persistent handles.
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
 * Returns `1` if re-enqueued, `0` if not found / already acknowledged / evicted by a strictly
 * higher-priority clip while in flight, or `-1` on error. Callers that must not lose a
 * lower-priority clip under queue pressure should retain its drained bytes unless this returns `1`.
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
