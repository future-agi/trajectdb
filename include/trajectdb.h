/*
 * TrajectDB C-ABI Header ("SQLite / DuckDB for AI Agents" — Embedded Zero-Server API)
 *
 * Link against `libtrajectdb.dylib` (macOS), `libtrajectdb.so` (Linux), or `trajectdb.dll` (Windows),
 * or load dynamically via Python `ctypes`, Node `koffi`/`ffi-napi`, Go `cgo`, or Ruby/C++/Swift FFI.
 *
 * Thread Safety:
 * - A `TrajectDbHandle*` is thread-safe for concurrent queries and writes.
 * - On a `.tdb` handle, `trajectdb_save` waits for running calls and holds new calls until the
 *   bundle is written. `trajectdb_close` must not overlap any other call on the handle.
 * - `trajectdb_last_error()` returns a thread-local UTF-8 error string valid until the next FFI call
 *   on the same thread.
 * - Every non-NULL `char*` returned by `trajectdb_*_json` MUST be freed with `trajectdb_free_string`.
 */

#ifndef TRAJECTDB_H
#define TRAJECTDB_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TrajectDbHandle TrajectDbHandle;

/** Static library version string (do NOT free). */
const char *trajectdb_version(void);

/** Thread-local last error message, or NULL if no error (do NOT free). */
const char *trajectdb_last_error(void);

/** Free a heap UTF-8 string returned by any `trajectdb_*_json` function. */
void trajectdb_free_string(char *ptr);

/**
 * Open an embedded TrajectDB instance in-process (zero server, zero ports):
 * - `":memory:"`   -> ephemeral in-memory/temp database (cleaned up on close)
 * - `"*.tdb"`      -> portable bundle limited to 16 GiB uncompressed, including paths and entry headers
 * - any directory  -> full multi-segment native TrajectDB directory
 *
 * A native .tdb handle owns its bundle until close or process exit. On reopen,
 * the library recovers a single fully unpacked native workspace.
 * Multiple workspaces or an unverified legacy workspace produce an error
 * naming the retained paths. Preserve them and the bundle for inspection.
 * Returns NULL on failure (check `trajectdb_last_error()`).
 */
TrajectDbHandle *trajectdb_open(const char *path);

/** Flush pending writes (and atomically pack `.tdb` if single-file). Returns 0 on success, -1 on error. */
int32_t trajectdb_save(TrajectDbHandle *handle);

/** Flush, pack and free the handle. Returns 0 on success, -1 on error.
 * On pack failure, trajectdb_last_error() names the retained working directory. */
int32_t trajectdb_close(TrajectDbHandle *handle);

/**
 * Execute any TrajectDB SQL/ATQL query in-process.
 * Returns JSON: `{"columns":[...],"rows":[...],"row_count":N,"elapsed_ms":...}`.
 * Caller must free returned string with `trajectdb_free_string`. Returns NULL on error.
 */
char *trajectdb_query_json(TrajectDbHandle *handle, const char *sql);

/**
 * Ingest a single JSON span object OR a JSON array of span objects in-process.
 * Returns JSON: `{"ingested":N}`. Caller must free with `trajectdb_free_string`.
 * The call is not transactional: between `BEGIN` and `COMMIT` or `ROLLBACK` on the same handle it
 * stores nothing and returns NULL with an SQLSTATE 0A000 error. Use SQL `INSERT INTO spans` there.
 */
char *trajectdb_ingest_spans_json(TrajectDbHandle *handle, const char *spans_json);

/**
 * Build a disk-paged `.tivf` IVF-RaBitQ + SQ8 + exact `TV01` vector index in-process.
 * `req_json`: `{"dim":128,"metric":"cosine","nlist":0,"store_exact_f32":true,"items":[{"trace_id":"...","span_id":"...","tenant_id":"...","vector":[...]}]}`
 * `metric` accepts `cosine`, `l2`/`euclidean`, or `dot`/`ip`. Unknown names and non-string values are refused.
 * The returned summary includes the normalized `metric` name. Caller must free with `trajectdb_free_string`.
 */
char *trajectdb_build_ivf_json(TrajectDbHandle *handle, const char *req_json);

/**
 * Search the attached `.tivf` (or HNSW fallback) vector index in-process with optional ACORN tenant pre-filter.
 * `req_json`: `{"vector":[...],"k":10,"nprobe":0,"tenant_id":"optional_tenant","require_index":"ivf"}`
 * (`require_index` is optional; with `"ivf"`, the call returns NULL with an error instead of an HNSW answer).
 * Returns JSON: `{"hits":[...],"stats":{...},"index":"ivf"|"hnsw","index_used":"ivf"|"hnsw","degraded_reason":null|"..."}`,
 * where `index` (repeated as `index_used`) is `ivf` for the `.tivf` index or `hnsw` when none is attached
 * and the in-memory HNSW index answered.
 * Caller must free with `trajectdb_free_string`.
 */
char *trajectdb_vector_search_json(TrajectDbHandle *handle, const char *req_json);

/** Return database statistics JSON. Caller must free with `trajectdb_free_string`. */
char *trajectdb_stats_json(TrajectDbHandle *handle);

/** Pack a .tdb file (16 GiB raw archive limit). On failure, the prior bundle is unchanged.
 * Returns 0 on success, -1 on error. */
int32_t trajectdb_pack_tdb(const char *src_dir, const char *out_tdb);

/** Verify BLAKE3 integrity and unpack a `.tdb` file into `dst_dir`. Returns 0 on success, -1 on error. */
int32_t trajectdb_unpack_tdb(const char *tdb_path, const char *dst_dir);

#ifdef __cplusplus
}
#endif

#endif /* TRAJECTDB_H */
