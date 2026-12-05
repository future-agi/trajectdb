/**
 * TrajectDB Edge WebAssembly SDK (Zero-Dependency ES Module)
 *
 * Works in Chrome, Safari, Firefox, Edge, Node.js, Bun, Deno, and Cloudflare Workers.
 * Communicates directly with `trajectdb.wasm` linear memory (no wasm-bindgen runtime overhead).
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export class TrajectEdgeWasm {
  /**
   * Initialize the WebAssembly runtime from a URL, path string, ArrayBuffer, Uint8Array, or WebAssembly.Module.
   * @param {string | URL | ArrayBuffer | Uint8Array | WebAssembly.Module} wasmSource
   * @returns {Promise<TrajectEdgeWasm>}
   */
  static async init(wasmSource) {
    const imports = {};
    let instance;

    if (wasmSource instanceof WebAssembly.Module) {
      instance = await WebAssembly.instantiate(wasmSource, imports);
    } else if (wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer) {
      const res = await WebAssembly.instantiate(wasmSource, imports);
      instance = res.instance;
    } else if (typeof wasmSource === "string" || wasmSource instanceof URL) {
      const resp = await fetch(wasmSource);
      if (!resp.ok) {
        throw new Error(`Failed to fetch trajectdb WASM (${resp.status}): ${wasmSource}`);
      }
      if (typeof WebAssembly.instantiateStreaming === "function") {
        try {
          const res = await WebAssembly.instantiateStreaming(resp.clone(), imports);
          instance = res.instance;
        } catch {
          const buf = await resp.arrayBuffer();
          const res = await WebAssembly.instantiate(buf, imports);
          instance = res.instance;
        }
      } else {
        const buf = await resp.arrayBuffer();
        const res = await WebAssembly.instantiate(buf, imports);
        instance = res.instance;
      }
    } else {
      throw new TypeError("Unsupported wasmSource: expected URL, string, Uint8Array, ArrayBuffer, or WebAssembly.Module");
    }

    return new TrajectEdgeWasm(instance);
  }

  constructor(instance) {
    this._exports = instance.exports;
    this._memory = instance.exports.memory;
    this._ptrSize =
      typeof this._exports.traject_edge_ptr_size === "function"
        ? Number(this._exports.traject_edge_ptr_size())
        : 4;
  }

  _normPtr(ptr) {
    return this._ptrSize === 4 ? ptr >>> 0 : Number(ptr);
  }

  get version() {
    return this._readCString(this._exports.traject_edge_version());
  }

  _readCString(rawPtr) {
    const ptr = this._normPtr(rawPtr);
    if (!ptr) return "";
    const mem = new Uint8Array(this._memory.buffer);
    let end = ptr;
    while (end < mem.length && mem[end] !== 0) end++;
    return textDecoder.decode(mem.subarray(ptr, end));
  }

  _lastError() {
    const ptr = this._normPtr(this._exports.traject_edge_last_error());
    return ptr ? this._readCString(ptr) : "unknown TrajectEdge error";
  }

  /** Open a new empty in-memory local-AI database. */
  open() {
    const handle = this._normPtr(this._exports.traject_edge_open());
    if (!handle) throw new Error(this._lastError());
    return new TrajectEdgeInstance(this, handle);
  }

  /** Restore a database from a `.tedge` Uint8Array snapshot (e.g. from IndexedDB or OPFS). */
  openBytes(snapshotBytes) {
    const u8 = snapshotBytes instanceof Uint8Array ? snapshotBytes : new Uint8Array(snapshotBytes);
    const ptr = this._normPtr(this._exports.traject_edge_alloc(u8.length));
    if (!ptr && u8.length > 0) throw new Error("WASM OOM allocating snapshot input buffer");
    try {
      new Uint8Array(this._memory.buffer, ptr, u8.length).set(u8);
      const handle = this._normPtr(this._exports.traject_edge_open_bytes(ptr, u8.length));
      if (!handle) throw new Error(this._lastError());
      return new TrajectEdgeInstance(this, handle);
    } finally {
      this._exports.traject_edge_dealloc(ptr, u8.length);
    }
  }

  /** Load a `.tedge` snapshot from Browser OPFS (Origin Private File System), or open fresh if missing. */
  async openFromOpfs(filename = "trajectdb.tedge") {
    const root = await navigator.storage.getDirectory();
    let fh;
    try {
      fh = await root.getFileHandle(filename);
    } catch (err) {
      if (err && err.name === "NotFoundError") {
        return this.open();
      }
      throw err;
    }
    const file = await fh.getFile();
    const buf = new Uint8Array(await file.arrayBuffer());
    return buf.length > 0 ? this.openBytes(buf) : this.open();
  }

  /**
   * Load a `.tedge` snapshot + replay any sibling `<filename>.wal` micro-WAL from Browser OPFS,
   * automatically healing any torn trailing WAL bytes and enabling WAL recording for new writes.
   */
  async openFromOpfsWithWal(filename = "trajectdb.tedge") {
    const db = await this.openFromOpfs(filename);
    try {
      const root = await navigator.storage.getDirectory();
      try {
        const walFh = await root.getFileHandle(`${filename}.wal`);
        const walFile = await walFh.getFile();
        const walBuf = new Uint8Array(await walFile.arrayBuffer());
        if (walBuf.length > 0) {
          db.applyWalBytes(walBuf);
        }
      } catch (err) {
        if (!(err && err.name === "NotFoundError")) {
          throw err;
        }
      }
      db.enableWal(true);
      return db;
    } catch (err) {
      db.close();
      throw err;
    }
  }

  /** Load a `.tedge` snapshot from Browser IndexedDB, or open fresh if missing. */
  async openFromIndexedDb(dbName = "trajectdb_edge", key = "default") {
    const bytes = await idbGet(dbName, key);
    return bytes && bytes.length > 0 ? this.openBytes(bytes) : this.open();
  }
}

export class TrajectEdgeInstance {
  constructor(runtime, handle) {
    this._rt = runtime;
    this._handle = handle;
  }

  _requireOpen() {
    if (!this._handle) throw new Error("TrajectEdgeInstance is closed");
    return this._handle;
  }

  exec(opObj) {
    const handle = this._requireOpen();
    const encoded = textEncoder.encode(JSON.stringify(opObj));
    const inPtr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(encoded.length));
    if (!inPtr && encoded.length > 0) throw new Error("WASM OOM allocating JSON input");
    try {
      new Uint8Array(this._rt._memory.buffer, inPtr, encoded.length).set(encoded);
      const outPtr = this._rt._normPtr(
        this._rt._exports.traject_edge_exec_json(handle, inPtr, encoded.length)
      );
      if (!outPtr) throw new Error(this._rt._lastError());
      try {
        return JSON.parse(this._rt._readCString(outPtr));
      } finally {
        this._rt._exports.traject_edge_free_str(outPtr);
      }
    } finally {
      this._rt._exports.traject_edge_dealloc(inPtr, encoded.length);
    }
  }

  /** Serialize the entire deduplicated database into a `.tedge` Uint8Array. */
  saveBytes() {
    const handle = this._requireOpen();
    const lenPtr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(this._rt._ptrSize));
    if (!lenPtr) throw new Error("WASM OOM allocating out_len");
    try {
      const dataPtr = this._rt._normPtr(this._rt._exports.traject_edge_save_bytes(handle, lenPtr));
      if (!dataPtr) throw new Error(this._rt._lastError());
      let len = 0;
      try {
        const view = new DataView(this._rt._memory.buffer);
        len =
          this._rt._ptrSize === 8
            ? Number(view.getBigUint64(lenPtr, true))
            : view.getUint32(lenPtr, true);
        return new Uint8Array(this._rt._memory.buffer, dataPtr, len).slice();
      } finally {
        this._rt._exports.traject_edge_free_bytes(dataPtr, len);
      }
    } finally {
      this._rt._exports.traject_edge_dealloc(lenPtr, this._rt._ptrSize);
    }
  }

  async saveToOpfs(filename = "trajectdb.tedge") {
    const bytes = this.saveBytes();
    const root = await navigator.storage.getDirectory();
    const fh = await root.getFileHandle(filename, { create: true });
    const writable = await fh.createWritable();
    try {
      await writable.write(bytes);
      await writable.close();
    } catch (err) {
      await writable.abort().catch(() => {});
      throw err;
    }
    return bytes.length;
  }

  async saveToIndexedDb(dbName = "trajectdb_edge", key = "default") {
    const bytes = this.saveBytes();
    await idbPut(dbName, key, bytes);
    return bytes.length;
  }

  ingestSpan(span) {
    return this.exec({ op: "ingest_span", span });
  }

  ingestMessages(traceId, messages, meta = {}) {
    return this.exec({ op: "ingest_messages", trace_id: traceId, messages, ...meta });
  }

  reconstructConversation(headHash) {
    return this.exec({ op: "reconstruct_conversation", head_hash: headHash }).messages;
  }

  putBlob(bytesOrText) {
    if (typeof bytesOrText === "string") {
      return this.exec({ op: "put_blob", text: bytesOrText }).hash;
    }
    const u8 = bytesOrText instanceof Uint8Array ? bytesOrText : new Uint8Array(bytesOrText);
    return this.exec({ op: "put_blob", data_b64: bytesToBase64(u8) }).hash;
  }

  getBlob(hash) {
    const res = this.exec({ op: "get_blob", hash });
    return base64ToBytes(res.data_b64);
  }

  putFrame(bytes, { prevFrameHash = null, width = 0, height = 0, format = "rgba8" } = {}) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const req = { op: "put_frame", data_b64: bytesToBase64(u8), width, height, format };
    if (prevFrameHash) req.prev_frame_hash = prevFrameHash;
    return this.exec(req).hash;
  }

  getFrame(hash) {
    return base64ToBytes(this.exec({ op: "get_frame", hash }).data_b64);
  }

  upsertVector(id, vector, { namespace = "default", text = null, metadata = {} } = {}) {
    const req = { op: "upsert_vector", id, namespace, vector: Array.from(vector), metadata };
    if (text !== null) req.text = text;
    return this.exec(req);
  }

  searchVectors(vector, { namespace = null, topK = 10, metric = "cosine" } = {}) {
    const req = { op: "search_vectors", vector: Array.from(vector), top_k: topK, metric };
    if (namespace !== null) req.namespace = namespace;
    return this.exec(req).hits;
  }

  hybridSearch(query, { vector = null, namespace = null, topK = 10 } = {}) {
    const req = { op: "hybrid_search", query, top_k: topK };
    if (vector !== null) req.vector = Array.from(vector);
    if (namespace !== null) req.namespace = namespace;
    return this.exec(req).hits;
  }

  remember(id, userId, content, { embedding = null, validFromMs = 0, importance = 0.7 } = {}) {
    const req = { op: "remember", id, user_id: userId, content, valid_from_ms: validFromMs, importance };
    if (embedding !== null) req.embedding = Array.from(embedding);
    return this.exec(req);
  }

  recall(userId, query = "", { vector = null, asOfMs = null, topK = 5 } = {}) {
    const req = { op: "recall_memory", user_id: userId, query, top_k: topK };
    if (vector !== null) req.vector = Array.from(vector);
    if (asOfMs !== null) req.as_of_ms = asOfMs;
    return this.exec(req).hits;
  }

  invalidateMemory(id, invalidAtMs) {
    return this.exec({ op: "invalidate_memory", id, invalid_at_ms: invalidAtMs }).invalidated;
  }

  addMemoryEdge(fromId, relation, toId) {
    return this.exec({ op: "add_memory_edge", from_id: fromId, relation, to_id: toId });
  }

  ingestSensorFrame(episodeId, timestampMs, modality, values) {
    return this.exec({
      op: "ingest_sensor_frame",
      episode_id: episodeId,
      timestamp_ms: timestampMs,
      modality,
      values: Array.from(values),
    });
  }

  matchTrajectory(pattern) {
    return this.exec({ op: "match_trajectory", pattern }).traces;
  }

  detectAgentLoops(minRepeats = 3) {
    return this.exec({ op: "detect_agent_loops", min_repeats: minRepeats }).loops;
  }

  kvCacheStats() {
    return this.exec({ op: "kv_cache_stats" });
  }

  dedupStats() {
    return this.exec({ op: "dedup_stats" });
  }

  querySql(sql) {
    return this.exec({ op: "query_sql", sql });
  }

  exportNdjson() {
    return this.exec({ op: "export_ndjson" }).ndjson;
  }

  importNdjson(ndjson) {
    return this.exec({ op: "import_ndjson", ndjson }).imported;
  }

  /** Enable or configure in-memory CRC32C-framed micro-WAL (`TEDW\x01`) recording. */
  enableWal(enabled = true, { checkpointThresholdBytes = null } = {}) {
    const req = { op: "enable_wal", enabled: Boolean(enabled) };
    if (checkpointThresholdBytes !== null) {
      req.checkpoint_threshold_bytes = checkpointThresholdBytes;
    }
    return this.exec(req);
  }

  /** Inspect micro-WAL sequence, buffered frame/byte counts, and crash-recovery metrics. */
  walStats() {
    return this.exec({ op: "wal_stats" });
  }

  /** Export uncommitted CRC32C-framed micro-WAL bytes (`TEDW\x01`) as a Uint8Array. */
  exportWalBytes() {
    const res = this.exec({ op: "export_wal_bytes" });
    return res.data_b64 ? base64ToBytes(res.data_b64) : new Uint8Array(0);
  }

  /** Replay a micro-WAL Uint8Array with automatic torn-tail recovery (stops cleanly on partial/corrupt tail). */
  applyWalBytes(walBytes) {
    const u8 = walBytes instanceof Uint8Array ? walBytes : new Uint8Array(walBytes);
    return this.exec({ op: "apply_wal_bytes", data_b64: bytesToBase64(u8) });
  }

  /**
   * Compact state and reset the uncommitted micro-WAL buffer.
   * Returns `{ ok, snapshot_bytes, wal_bytes_cleared, wal_frames_cleared, total_checkpoints }`.
   */
  checkpoint() {
    return this.exec({ op: "checkpoint" });
  }

  /** Persist only uncommitted micro-WAL bytes to Browser OPFS (`<filename>.wal`). */
  async saveWalToOpfs(filename = "trajectdb.tedge") {
    const walBytes = this.exportWalBytes();
    const root = await navigator.storage.getDirectory();
    const fh = await root.getFileHandle(`${filename}.wal`, { create: true });
    const writable = await fh.createWritable();
    try {
      await writable.write(walBytes);
      await writable.close();
    } catch (err) {
      await writable.abort().catch(() => {});
      throw err;
    }
    return walBytes.length;
  }

  /** Build a compact BLAKE3 sync manifest (`chunk_hashes`, `merkle_heads`, `span_ids`, `memory_ids`, `sync_seq`). */
  syncManifest() {
    return this.exec({ op: "sync_manifest" });
  }

  /**
   * Build a Merkle-hash sync delta shipping ONLY chunks missing from `remoteKnownChunkHashes`
   * (still LZ4-compressed) plus new spans/Merkle nodes/memories/edges since `sinceSpanCount`.
   */
  buildSyncDelta(remoteKnownChunkHashes = [], sinceSpanCount = 0) {
    return this.exec({
      op: "build_sync_delta",
      remote_known_chunk_hashes: Array.from(remoteKnownChunkHashes),
      since_span_count: sinceSpanCount,
    });
  }

  /** Verify every incoming chunk's BLAKE3 hash and apply a sync delta idempotently with LWW memory resolution. */
  applySyncDelta(delta) {
    return this.exec({ op: "apply_sync_delta", delta });
  }

  stats() {
    return this.exec({ op: "stats" });
  }

  close() {
    if (this._handle) {
      this._rt._exports.traject_edge_close(this._handle);
      this._handle = 0;
    }
  }
}

// ── Minimal IndexedDB Persistence Helpers ────────────────────────────────────────────────────────

function openIdb(dbName) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(dbName, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains("snapshots")) {
        req.result.createObjectStore("snapshots");
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(dbName, key) {
  const db = await openIdb(dbName);
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("snapshots", "readonly");
      const req = tx.objectStore("snapshots").get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
      tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    });
  } finally {
    db.close();
  }
}

async function idbPut(dbName, key, bytes) {
  const db = await openIdb(dbName);
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction("snapshots", "readwrite");
      tx.objectStore("snapshots").put(bytes, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    });
  } finally {
    db.close();
  }
}
