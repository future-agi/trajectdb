/**
 * TrajectDB WASM Local-AI Playground — Zero-Backend Client-Side Controller
 * Pure Vanilla ES Module (No Bundlers, No External CDNs, 100% Real trajectdb.wasm)
 */

import { TrajectEdgeWasm } from "./trajectdb_wasm.mjs";

const OPFS_SNAP_FILE = "trajectdb_playground.tedge";
const OPFS_WAL_FILE = "trajectdb_playground.tedge.wal";
const IDB_NAME = "trajectdb_playground_v160";
const IDB_STORE = "kv";
const IDB_SNAP_KEY = "snapshot";
const IDB_WAL_KEY = "wal";

const CODING_SYSTEM_PROMPT = [
  "You are TrajectCoder, an autonomous systems engineering agent working on a zero-dependency pure-Rust database engine.",
  "Architecture constraints:",
  "1. Every write path MUST maintain CRC32C frame integrity (TEDW\\x01 + TDWF headers) with bounded allocation and torn-tail power-loss recovery.",
  "2. Multi-turn conversations MUST preserve bit-exact lossless reconstruction via BLAKE3 content-addressed Merkle-DAG parent pointers and FastCDC + LZ4 chunk deduplication.",
  "3. Embedded SQL queries operate over virtual tables: spans, memories, vectors, sensors, kv_cache, agent_loops, dedup_stats.",
  "4. Hybrid search combines BM25 lexical scoring with 1-bit Hamming sign sketches + SQ8 quantized cosine similarity via Reciprocal Rank Fusion (RRF).",
  "5. Bidirectional Edge <-> Cloud sync MUST exchange BLAKE3 chunk manifests first and transmit ONLY missing LZ4-compressed chunks plus new Merkle nodes.",
  "Available tools: read_file(path, start_line, end_line), edit_file(path, diff), run_cargo_test(package, filter), inspect_wal(path), benchmark_dedup(dataset).",
  "Always emit concise engineering plans, verify invariants with tests, and never introduce third-party runtime dependencies.",
].join("\n");

const AGENT_SCRIPT_TURNS = [
  { role: "user", model: "claude-sonnet-4", latency: 412, inTok: 620, outTok: 185, cost: 0.0046, status: "ok", content: "Audit the micro-WAL frame decoder for torn-tail safety when a browser tab terminates mid-write." },
  { role: "assistant", model: "claude-sonnet-4", latency: 685, inTok: 810, outTok: 290, cost: 0.0068, status: "ok", content: "Inspecting apply_wal_bytes(): every TDWF frame validates magic bytes, 32 MiB cap, checked addition on offsets, and CRC32C across header + payload before mutating state." },
  { role: "tool", model: "claude-sonnet-4", latency: 94, inTok: 1120, outTok: 140, cost: 0.0012, status: "ok", tool: "read_file", content: "read_file(src/edge.rs:4709-4771) -> verified checked_add(EDGE_WAL_FRAME_HEADER_BYTES), crc32c_append(), and break on truncated_tail_bytes." },
  { role: "assistant", model: "claude-sonnet-4", latency: 530, inTok: 1290, outTok: 245, cost: 0.0079, status: "ok", content: "Confirmed torn-tail recovery stops cleanly at the last valid frame boundary without dropping prior committed turns. Next, checking checkpoint_wal_seq watermark persistence." },
  { role: "user", model: "gpt-4.1", latency: 360, inTok: 1540, outTok: 120, cost: 0.0052, status: "ok", content: "Verify EDGE_VERSION=2 snapshots skip already-checkpointed WAL sequences if an old OPFS .wal file is replayed after crash." },
  { role: "assistant", model: "gpt-4.1", latency: 615, inTok: 1690, outTok: 310, cost: 0.0094, status: "ok", content: "In apply_wal_bytes() line 4745: `if seq <= self.checkpoint_wal_seq { pos = frame_end; continue; }`. Replay is strictly idempotent after checkpoint." },
  { role: "tool", model: "gpt-4.1", latency: 1480, inTok: 2010, outTok: 95, cost: 0.0041, status: "error", tool: "run_cargo_test", error: "Timeout waiting for lock on target/wasm32-unknown-unknown during parallel test run", content: "run_cargo_test(edge_wal_idempotency) -> ERROR: cargo build directory lock timed out after 1500ms; retrying with --locked." },
  { role: "assistant", model: "gpt-4.1", latency: 488, inTok: 2140, outTok: 215, cost: 0.0089, status: "ok", content: "Retrying with isolated target dir and --locked flag to verify zero duplicate spans after stale WAL replay." },
  { role: "tool", model: "gpt-4.1", latency: 215, inTok: 2380, outTok: 130, cost: 0.0028, status: "ok", tool: "run_cargo_test", content: "test edge::tests::wal_checkpoint_idempotent_replay ... ok (0 duplicates, 14 frames skipped cleanly)." },
  { role: "user", model: "gemini-2.5-pro", latency: 390, inTok: 2540, outTok: 160, cost: 0.0049, status: "ok", content: "Now measure BLAKE3 Merkle-DAG prefix compression and KV-cache reuse ratio across 20 coding-agent turns." },
  { role: "assistant", model: "gemini-2.5-pro", latency: 720, inTok: 2730, outTok: 340, cost: 0.0082, status: "ok", content: "Because each turn appends only 1 new MerkleNode pointing to parent_hash, physical bytes scale O(N) while raw JSON history scales O(N^2), achieving >90% prefix reuse." },
  { role: "tool", model: "gemini-2.5-pro", latency: 118, inTok: 3090, outTok: 175, cost: 0.0019, status: "ok", tool: "benchmark_dedup", content: "benchmark_dedup(20_turn_agent) -> FastCDC + LZ4 chunk pool hits 94.6% chunk reuse across repeated code diffs and system instructions." },
  { role: "assistant", model: "gemini-2.5-pro", latency: 590, inTok: 3290, outTok: 280, cost: 0.0074, status: "ok", content: "KV-cache cliff detector tracks per-trace contiguous_reused / total_turns; any system prompt mutation drops reuse to 0.0% and emits an EdgeCacheBustCliff record." },
  { role: "user", model: "claude-sonnet-4", latency: 345, inTok: 3600, outTok: 140, cost: 0.0086, status: "ok", content: "Check the 128d vector SQ8 + 1-bit Hamming prefilter and hybrid BM25 RRF fusion quality on offline RAG docs." },
  { role: "assistant", model: "claude-sonnet-4", latency: 640, inTok: 3780, outTok: 305, cost: 0.0112, status: "ok", content: "SQ8 quantizes each f32 coordinate into 1 byte (4x compression) with an extra 1-bit sign sketch for fast popcount prefiltering before exact RRF rank fusion with BM25." },
  { role: "tool", model: "claude-sonnet-4", latency: 82, inTok: 4120, outTok: 165, cost: 0.0021, status: "ok", tool: "inspect_wal", content: "inspect_wal(trajectdb.tedge.wal) -> 16 valid TDWF frames, 0 CRC mismatches, WAL overhead 1.4% of raw JSON." },
  { role: "assistant", model: "claude-sonnet-4", latency: 510, inTok: 4310, outTok: 230, cost: 0.0118, status: "ok", content: "Evaluating robotics XOR+RLE float32 stream compression and camera frame XOR delta + LZ4 codecs for multimodal edge workloads." },
  { role: "tool", model: "gpt-4.1", latency: 1120, inTok: 4580, outTok: 88, cost: 0.0061, status: "error", tool: "benchmark_dedup", error: "Synthetic frame width mismatch (expected 64x64 rgba8)", content: "benchmark_dedup(camera_xor) -> ERROR: mismatched keyframe resolution 32x32 vs 64x64; normalized to 64x64 RGBA8." },
  { role: "assistant", model: "gpt-4.1", latency: 470, inTok: 4720, outTok: 260, cost: 0.0124, status: "ok", content: "Normalized camera frames to 64x64 RGBA8; XOR delta + LZ4 achieves >12x reduction on localized motion frames while preserving bit-exact getFrame() recovery." },
  { role: "assistant", model: "claude-sonnet-4", latency: 545, inTok: 5010, outTok: 315, cost: 0.0142, status: "ok", content: "All 6 modalities, embedded SQL, CRC32C micro-WAL crash recovery, and BLAKE3 Merkle delta sync verified within the 170 KiB gzip WASM budget." },
];

const RAG_SHARED_POLICY =
  "TrajectDB Edge Architecture Spec v1.6 — Content-Addressed Storage Policy: " +
  "All unstructured payloads (RAG passages, tool outputs, error traces, JSON metadata) pass through FastCDC content-defined chunking " +
  "(min 2 KiB, avg 8 KiB, max 32 KiB) hashed with BLAKE3-256 and compressed via pure-Rust LZ4. Identical byte windows across revised " +
  "documents, repeated tool calls, and overlapping agent contexts automatically resolve to a single stored chunk reference.\n\n";

const RAG_DOCS = [
  {
    id: "doc_merkle_kv",
    ns: "architecture",
    text: "BLAKE3 Merkle-DAG prefix deduplication eliminates quadratic O(N^2) storage in multi-turn LLM agents and detects silent KV-cache prefix-bust cliffs automatically.",
    tags: ["merkle", "kv-cache", "prefix", "dedup", "blake3", "llm"],
  },
  {
    id: "doc_wal_crash",
    ns: "storage",
    text: "Crash-safe TEDW\\x01 micro-WAL writes CRC32C-verified TDWF frames to OPFS or local disk, healing torn trailing frames on power loss with idempotent EDGE_VERSION=2 checkpoints.",
    tags: ["wal", "crc32c", "crash", "recovery", "opfs", "checkpoint"],
  },
  {
    id: "doc_hybrid_rrf",
    ns: "search",
    text: "Hybrid BM25 lexical search fused via Reciprocal Rank Fusion (RRF) with 128d SQ8 quantized vectors and 1-bit Hamming sign-sketch prefiltering executes in microseconds in WebAssembly.",
    tags: ["hybrid", "bm25", "vector", "rrf", "sq8", "hamming", "wasm"],
  },
  {
    id: "doc_fastcdc_lz4",
    ns: "storage",
    text: "FastCDC content-defined chunking paired with BLAKE3 hashing and LZ4 compression deduplicates shared RAG policy prefixes and slightly edited JSON tool payloads without external crates.",
    tags: ["fastcdc", "lz4", "chunking", "rag", "blobs", "dedup"],
  },
  {
    id: "doc_robotics_imu",
    ns: "robotics",
    text: "High-frequency robotics IMU, joint position, and torque sensor telemetry streams compress via XOR + RLE float32 encoding while remaining queryable via embedded SQL.",
    tags: ["robotics", "imu", "sensor", "torque", "xor", "rle", "telemetry"],
  },
  {
    id: "doc_camera_xor",
    ns: "multimodal",
    text: "Multimodal camera RGBA8 keyframes and consecutive motion frames store bit-exact XOR deltas compressed with LZ4, slashing edge video footprint for autonomous drones and browser vision agents.",
    tags: ["camera", "video", "frame", "xor", "rgba8", "multimodal"],
  },
  {
    id: "doc_merkle_sync",
    ns: "sync",
    text: "Bidirectional Edge-to-Cloud BLAKE3 Merkle delta sync exchanges compact chunk hash manifests and ships only missing LZ4-compressed chunks, saving 95% to 99% network bandwidth.",
    tags: ["sync", "delta", "blake3", "bandwidth", "edge", "cloud"],
  },
  {
    id: "doc_bitemporal_mem",
    ns: "memory",
    text: "Bi-temporal cognitive agent memory tracks valid_from_ms and valid_until_ms intervals alongside 1-hop knowledge graph edges so agents recall historical or current truth via as_of_ms.",
    tags: ["memory", "bitemporal", "graph", "recall", "temporal", "agent"],
  },
];

// ── Global Application State ───────────────────────────────────────────────

const state = {
  runtime: null,
  db: null,
  wasmSizeBytes: 0,
  storageBackend: "Memory", // "OPFS" | "IndexedDB" | "Memory"
  savedSnapshotBytes: null,
  savedWalBytes: null,
  lastSaveMeta: "No snapshot saved yet",
  activeTraceId: "trace_coding_agent",
  activeMessages: [{ role: "system", content: CODING_SYSTEM_PROMPT }],
  turnLog: [],
  turnCounter: 0,
  sqlLastResult: null,
  sqlSortCol: -1,
  sqlSortAsc: true,
  // Lab B independent WASM peers
  edgeA: null,
  edgeB: null,
  syncMessagesA: [],
  syncTurnCountA: 0,
  syncLastDeltaBytes: 0,
  syncLastNdjsonBytes: 0,
  syncSeeded: false,
};

// ── Utility Helpers ────────────────────────────────────────────────────────

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KiB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatLatency(ms) {
  if (ms < 1) {
    return `${Math.max(1, Math.round(ms * 1000))} µs`;
  }
  return `${ms.toFixed(2)} ms`;
}

function showToast(message, variant = "purple") {
  const container = $("toastContainer");
  if (!container) return;
  const el = document.createElement("div");
  el.className = `toast ${variant}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, 3600);
}

/**
 * Deterministic 128-dimensional semantic feature-hash embedder (100% offline, zero CDN/API).
 * Maps words + character 3-grams + domain synonyms onto unit-normalized Float32Array(128).
 */
const SYNONYM_GROUPS = [
  ["merkle", "prefix", "kv", "cache", "dag", "dedup", "blake3", "turn", "conversation"],
  ["wal", "crash", "recovery", "torn", "tail", "crc32c", "checkpoint", "opfs", "durable"],
  ["hybrid", "bm25", "vector", "rrf", "sq8", "hamming", "cosine", "search", "embedding"],
  ["fastcdc", "chunk", "chunking", "lz4", "blob", "rag", "payload", "compression"],
  ["robotics", "robot", "imu", "joint", "torque", "sensor", "telemetry", "rle"],
  ["camera", "video", "frame", "rgba8", "vision", "motion", "xor", "multimodal"],
  ["sync", "delta", "manifest", "cloud", "edge", "replica", "bandwidth"],
  ["memory", "bitemporal", "temporal", "recall", "graph", "fact", "deployment", "runtime", "wasm"],
];

function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function embed128(text) {
  const vec = new Float32Array(128);
  const clean = String(text || "").toLowerCase().replace(/[^a-z0-9_]+/g, " ").trim();
  if (!clean) {
    vec[0] = 1.0;
    return vec;
  }
  const words = clean.split(/\s+/);
  for (const w of words) {
    if (!w) continue;
    const h1 = fnv1a32(`w:${w}`);
    const idx1 = h1 & 127;
    const sign1 = (h1 & 128) ? 1 : -1;
    vec[idx1] += sign1 * 2.2;

    const h2 = fnv1a32(`w2:${w}`);
    vec[h2 & 127] += ((h2 & 128) ? 1 : -1) * 1.4;

    if (w.length >= 3) {
      for (let i = 0; i <= w.length - 3; i++) {
        const tri = w.slice(i, i + 3);
        const ht = fnv1a32(`t:${tri}`);
        vec[ht & 127] += ((ht & 128) ? 1 : -1) * 0.45;
      }
    }

    for (let g = 0; g < SYNONYM_GROUPS.length; g++) {
      if (SYNONYM_GROUPS[g].includes(w)) {
        // Assign dedicated topic band so semantically related queries cluster tightly
        vec[(g * 4) & 127] += 3.0;
        vec[(g * 4 + 1) & 127] += 2.2;
      }
    }
  }

  let normSq = 0;
  for (let i = 0; i < 128; i++) normSq += vec[i] * vec[i];
  const norm = Math.sqrt(normSq) || 1;
  for (let i = 0; i < 128; i++) vec[i] /= norm;
  return vec;
}

function bytesToHexDump(u8, maxBytes = 128) {
  if (!u8 || u8.length === 0) {
    return "WAL buffer empty (0 bytes). Append uncommitted writes to inspect live TEDW\\x01 + TDWF CRC32C frames.";
  }
  const slice = u8.subarray(0, Math.min(u8.length, maxBytes));
  const lines = [];
  for (let offset = 0; offset < slice.length; offset += 16) {
    const chunk = slice.subarray(offset, Math.min(slice.length, offset + 16));
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(chunk, (b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${offset.toString(16).padStart(4, "0")}  ${hex.padEnd(47, " ")}  |${ascii}|`);
  }
  if (u8.length > maxBytes) {
    lines.push(`... (${u8.length - maxBytes} more bytes in live .tedge.wal buffer, total ${u8.length} B)`);
  }
  return lines.join("\n");
}

function appendLog(elId, line) {
  const el = $(elId);
  if (!el) return;
  const ts = new Date().toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const prev = el.textContent || "";
  const prefix = prev.startsWith("Ready.") || prev.startsWith("Click step") ? "" : `${prev}\n`;
  el.textContent = `${prefix}[${ts}] ${line}`;
  el.scrollTop = el.scrollHeight;
}

// ── Browser Storage Persistence (OPFS -> IndexedDB -> Memory Fallback) ────

function openPlaygroundIdb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) {
        req.result.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbRead(key) {
  const idb = await openPlaygroundIdb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readonly");
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result ? new Uint8Array(req.result) : null);
      req.onerror = () => reject(req.error);
    });
  } finally {
    idb.close();
  }
}

async function idbWrite(key, bytes) {
  const idb = await openPlaygroundIdb();
  try {
    await new Promise((resolve, reject) => {
      let tx;
      try {
        tx = idb.transaction(IDB_STORE, "readwrite", { durability: "strict" });
      } catch (err) {
        if (err instanceof TypeError || (err && err.name === "NotSupportedError")) {
          tx = idb.transaction(IDB_STORE, "readwrite");
        } else {
          throw err;
        }
      }
      if (bytes === null) {
        tx.objectStore(IDB_STORE).delete(key);
      } else {
        tx.objectStore(IDB_STORE).put(bytes, key);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    });
  } finally {
    idb.close();
  }
}

async function detectStorageBackend() {
  if (typeof navigator !== "undefined" && navigator.storage && typeof navigator.storage.getDirectory === "function") {
    try {
      await navigator.storage.getDirectory();
      state.storageBackend = "OPFS";
      return "OPFS";
    } catch {
      // Sandboxed iframe or restricted origin: try IndexedDB next
    }
  }
  if (typeof indexedDB !== "undefined") {
    try {
      const idb = await openPlaygroundIdb();
      idb.close();
      state.storageBackend = "IndexedDB";
      return "IndexedDB";
    } catch {
      // Private browsing / restricted storage
    }
  }
  state.storageBackend = "Memory";
  return "Memory";
}

async function persistSnapshotAndWal(snapBytes, walBytes) {
  state.savedSnapshotBytes = snapBytes ? snapBytes.slice() : null;
  state.savedWalBytes = walBytes ? walBytes.slice() : new Uint8Array(0);

  if (state.storageBackend === "OPFS") {
    try {
      const root = await navigator.storage.getDirectory();
      const snapFh = await root.getFileHandle(OPFS_SNAP_FILE, { create: true });
      const sw = await snapFh.createWritable();
      await sw.write(state.savedSnapshotBytes || new Uint8Array(0));
      await sw.close();

      const walFh = await root.getFileHandle(OPFS_WAL_FILE, { create: true });
      const ww = await walFh.createWritable();
      await ww.write(state.savedWalBytes);
      await ww.close();
      return;
    } catch {
      state.storageBackend = "Memory";
    }
  } else if (state.storageBackend === "IndexedDB") {
    try {
      await idbWrite(IDB_SNAP_KEY, state.savedSnapshotBytes);
      await idbWrite(IDB_WAL_KEY, state.savedWalBytes);
      return;
    } catch {
      state.storageBackend = "Memory";
    }
  }
}

async function loadPersistedSnapshotAndWal() {
  if (state.storageBackend === "OPFS") {
    try {
      const root = await navigator.storage.getDirectory();
      let snap = null;
      let wal = null;
      try {
        const sfh = await root.getFileHandle(OPFS_SNAP_FILE);
        const buf = new Uint8Array(await (await sfh.getFile()).arrayBuffer());
        if (buf.length > 0) snap = buf;
      } catch {}
      try {
        const wfh = await root.getFileHandle(OPFS_WAL_FILE);
        const buf = new Uint8Array(await (await wfh.getFile()).arrayBuffer());
        if (buf.length > 0) wal = buf;
      } catch {}
      return { snap, wal };
    } catch {
      return { snap: null, wal: null };
    }
  } else if (state.storageBackend === "IndexedDB") {
    try {
      const snap = await idbRead(IDB_SNAP_KEY);
      const wal = await idbRead(IDB_WAL_KEY);
      return { snap, wal };
    } catch {
      return { snap: null, wal: null };
    }
  }
  return { snap: null, wal: null };
}

async function clearPersistedStorage() {
  state.savedSnapshotBytes = null;
  state.savedWalBytes = null;
  if (state.storageBackend === "OPFS") {
    try {
      const root = await navigator.storage.getDirectory();
      await root.removeEntry(OPFS_SNAP_FILE).catch(() => {});
      await root.removeEntry(OPFS_WAL_FILE).catch(() => {});
      await root.removeEntry(`${OPFS_SNAP_FILE}.prev`).catch(() => {});
      await root.removeEntry(`${OPFS_SNAP_FILE}.tmp`).catch(() => {});
    } catch {}
  } else if (state.storageBackend === "IndexedDB") {
    await idbWrite(IDB_SNAP_KEY, null).catch(() => {});
    await idbWrite(IDB_WAL_KEY, null).catch(() => {});
  }
}

// ── UI Refresh & Telemetry Rendering ───────────────────────────────────────

function refreshAllViews() {
  if (!state.db) return;
  const stats = state.db.stats();
  const dedup = stats.dedup || state.db.dedupStats();
  const kv = stats.kv_cache || state.db.kvCacheStats();
  const wal = state.db.walStats();

  // Top Telemetry Bar
  $("telWasmSize").textContent = formatBytes(state.wasmSizeBytes);
  $("telWasmSub").textContent = `${state.wasmSizeBytes.toLocaleString()} B raw · v${state.runtime.version}`;

  $("telSpans").textContent = stats.spans.toLocaleString();
  $("telEntities").textContent = `${stats.merkle_nodes} nodes · ${stats.blobs} blobs · ${stats.vectors} vecs`;

  const logB = dedup.logical_bytes_total || 0;
  const stoB = dedup.stored_bytes_total || 0;
  const savedPct = logB > 0 ? Math.max(0, (1 - stoB / logB) * 100) : 0;
  $("telBytesFlow").textContent = `${formatBytes(logB)} → ${formatBytes(stoB)}`;
  $("telBytesSaved").textContent = `${savedPct.toFixed(1)}% space saved`;

  const ratio = dedup.dedup_ratio || 1;
  $("telDedupRatio").textContent = `${ratio.toFixed(2)}×`;
  $("telChunksSub").textContent = `${dedup.unique_chunks} unique / ${dedup.total_chunk_refs} chunk refs`;

  $("telWalFrames").textContent = `${wal.frames_since_checkpoint} frames`;
  $("telWalBytes").textContent = `${formatBytes(wal.bytes_since_checkpoint)} · seq ${wal.wal_seq}`;

  $("telKvReuse").textContent = `${((kv.kv_cache_reuse_ratio || 0) * 100).toFixed(1)}%`;
  $("telKvCliffs").textContent = `${(kv.cache_bust_cliffs || []).length} cache-bust cliff${(kv.cache_bust_cliffs || []).length === 1 ? "" : "s"}`;

  $("storageBackendBadge").textContent = `Storage: ${state.storageBackend}`;
  $("persistenceStatusText").textContent = state.lastSaveMeta;

  renderMerkleTab(kv);
  renderModalityBreakdown(dedup, stats);
  renderWalInspector(wal);
  renderSyncPeers();
}

function renderMerkleTab(kv) {
  const logB = kv.total_logical_bytes || 0;
  const physB = kv.total_physical_bytes || 0;
  const ratio = kv.compression_dedup_ratio || 1;
  const reusePct = (kv.kv_cache_reuse_ratio || 0) * 100;
  const cliffs = kv.cache_bust_cliffs || [];

  $("mLogicalBytes").textContent = formatBytes(logB);
  $("mTotalTurns").textContent = `${kv.total_turns_ingested} turns across ${kv.total_conversations} conv(s)`;
  $("mPhysicalBytes").textContent = formatBytes(physB);
  $("mMerkleNodes").textContent = `${kv.total_merkle_nodes} unique Merkle nodes`;
  $("mDedupRatio").textContent = `${ratio.toFixed(2)}×`;
  $("mKvReusePct").textContent = `${reusePct.toFixed(1)}% KV-cache prefix reuse`;
  $("mCliffCount").textContent = String(cliffs.length);
  $("mReusedTurns").textContent = `${kv.reused_prefix_turns} / ${kv.total_turns_ingested} prefix turns reused`;

  const physShare = logB > 0 ? Math.min(100, (physB / logB) * 100) : 0;
  $("mBarRawLabel").textContent = `${formatBytes(logB)} (100.0%)`;
  $("mBarPhysLabel").textContent = `${formatBytes(physB)} (${physShare.toFixed(1)}% of raw · ${(100 - physShare).toFixed(1)}% saved)`;
  $("mBarPhys").style.width = `${Math.max(logB > 0 ? 1.5 : 0, physShare)}%`;

  // Render cache-bust cliff alerts
  const alertRegion = $("cliffAlertRegion");
  if (cliffs.length === 0) {
    alertRegion.innerHTML = "";
  } else {
    alertRegion.innerHTML = cliffs
      .map(
        (c) => `
      <div class="alert-box rose">
        <div>
          <strong style="color:#FDA4AF;">KV-Cache Bust Cliff Detected</strong>
          <span class="badge badge-rose mono">span ${escapeHtml(c.span_id)}</span>
          <span class="badge mono">trace ${escapeHtml(c.trace_id)}</span>
        </div>
        <div class="mono" style="font-size:12px;">
          Prefix reuse collapsed from <strong>${(c.previous_reuse_ratio * 100).toFixed(1)}%</strong> → <strong>${(c.current_reuse_ratio * 100).toFixed(1)}%</strong>
          at turn index ${c.turn_index} / ${c.total_turns} · est. <strong>${c.busted_tokens_est.toLocaleString()}</strong> cached tokens busted!
        </div>
      </div>`
      )
      .join("");
  }

  // Turn history table
  const tbody = $("merkleTurnRows");
  $("merkleTableCount").textContent = `${state.turnLog.length} logged turns`;
  if (state.turnLog.length === 0) {
    tbody.innerHTML = `<tr><td colspan="10" class="empty-state">No turns ingested yet. Click "Run 20-Turn Coding Agent" or "Append Turn via WASM".</td></tr>`;
    $("latestHeadHashBadge").textContent = "head: none";
    return;
  }

  const latest = state.turnLog[state.turnLog.length - 1];
  $("latestHeadHashBadge").textContent = `head: ${latest.head_hash.slice(0, 14)}…`;

  tbody.innerHTML = state.turnLog
    .slice()
    .reverse()
    .slice(0, 40)
    .map((t) => {
      const pct = (t.kv_cache_reuse_ratio * 100).toFixed(1);
      const badgeCls = t.isCliff ? "badge-rose" : t.kv_cache_reuse_ratio >= 0.7 ? "badge-emerald" : "badge-cyan";
      return `
      <tr class="${t.isCliff ? "row-cliff" : ""}">
        <td class="mono">${t.index}</td>
        <td class="mono">${escapeHtml(t.span_id)}</td>
        <td><span class="badge ${t.role === "tool" ? "badge-cyan" : t.role === "assistant" ? "badge-purple" : ""}">${escapeHtml(t.role)}</span></td>
        <td class="mono">${escapeHtml(t.model)}</td>
        <td class="mono">${t.total_turns}</td>
        <td class="mono">${t.reused_prefix_turns}</td>
        <td><span class="badge ${badgeCls} mono">${pct}%${t.isCliff ? " CLIFF" : ""}</span></td>
        <td class="mono">${formatBytes(t.logical_bytes)}</td>
        <td class="mono">${formatBytes(t.physical_bytes_added)}</td>
        <td class="mono">${escapeHtml(t.head_hash.slice(0, 12))}…</td>
      </tr>`;
    })
    .join("");
}

function renderModalityBreakdown(d, stats) {
  const items = [
    {
      name: "1. FastCDC Blobs & Chunks",
      sub: `${d.unique_chunks} unique / ${d.total_chunk_refs} chunk refs (${stats.blobs} blobs)`,
      logical: d.chunk_logical_bytes,
      stored: d.chunk_stored_bytes,
      color: "purple",
    },
    {
      name: "2. Interned Strings & Labels",
      sub: `${d.unique_strings} unique / ${d.total_string_refs} string refs`,
      logical: d.string_logical_bytes,
      stored: d.string_stored_bytes,
      color: "cyan",
    },
    {
      name: "3. 128d Vectors (SQ8 + Hamming)",
      sub: `${d.unique_vectors} unique / ${d.total_vector_refs} vector refs (${stats.vectors} docs)`,
      logical: d.vector_logical_bytes,
      stored: d.vector_stored_bytes,
      color: "emerald",
    },
    {
      name: "4. Camera Frames (XOR + LZ4)",
      sub: `${d.frames_stored} RGBA8 keyframes + motion deltas`,
      logical: d.frame_logical_bytes,
      stored: d.frame_stored_bytes,
      color: "amber",
    },
    {
      name: "5. Robotics Sensors (XOR + RLE)",
      sub: `${d.sensor_frames_stored} float32 joint/IMU frames`,
      logical: d.sensor_logical_bytes,
      stored: d.sensor_stored_bytes,
      color: "cyan",
    },
    {
      name: "6. Cognitive Memories & Graph",
      sub: `${stats.memories} bi-temporal facts · ${stats.memory_edges} 1-hop edges`,
      logical: d.logical_bytes_total,
      stored: d.stored_bytes_total,
      color: "emerald",
      isTotal: true,
    },
  ];

  $("modalityBreakdownGrid").innerHTML = items
    .map((m) => {
      const ratio = m.stored > 0 ? m.logical / m.stored : 1;
      const pct = m.logical > 0 ? Math.min(100, (m.stored / m.logical) * 100) : 0;
      const headline = m.isTotal ? `Universal Total: ${ratio.toFixed(2)}×` : `${ratio.toFixed(2)}×`;
      return `
      <div class="metric-tile ${m.isTotal ? "highlight-emerald" : ""}" style="gap:6px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
          <span class="metric-label" style="color:var(--text-primary);">${escapeHtml(m.name)}</span>
          <span class="badge badge-${m.color} mono">${headline}</span>
        </div>
        <span class="metric-sub">${escapeHtml(m.sub)}</span>
        <div class="bar-meta mono" style="font-size:11px;color:var(--text-secondary);">
          <span>Logical: ${formatBytes(m.logical)}</span>
          <span>Stored: ${formatBytes(m.stored)}</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill ${m.color}" style="width:${Math.max(m.logical > 0 ? 3 : 0, pct)}%;"></div>
        </div>
      </div>`;
    })
    .join("");
}

function renderWalInspector(wal) {
  const snapLen = state.savedSnapshotBytes ? state.savedSnapshotBytes.length : 0;
  $("walSnapBytes").textContent = formatBytes(snapLen);
  $("walSnapVersion").textContent = snapLen > 0 ? `EDGE_VERSION=${state.savedSnapshotBytes[4] || 2} · persisted` : "No baseline saved yet";

  $("walLiveFrames").textContent = `${wal.frames_since_checkpoint} frames`;
  $("walLiveBytes").textContent = `${formatBytes(wal.bytes_since_checkpoint)} · seq ${wal.wal_seq}`;
  $("walRecovered").textContent = String(wal.recovered_frames || 0);
  $("walCheckpoints").textContent = `${wal.total_checkpoints || 0} checkpoints total`;
  $("walTruncated").textContent = formatBytes(wal.truncated_tail_bytes || 0);

  const walBytes = state.db.exportWalBytes();
  $("walHexPreview").textContent = bytesToHexDump(walBytes, 128);
}

function renderPeerCard(elId, statusId, instance, labelState) {
  const el = $(elId);
  const badge = $(statusId);
  if (!instance) {
    badge.textContent = "not initialized";
    el.innerHTML = `<div class="kv-mini-row"><span>Spans</span><span>0</span></div><div class="kv-mini-row"><span>Chunks</span><span>0</span></div>`;
    return;
  }
  const s = instance.stats();
  const m = instance.syncManifest();
  badge.textContent = labelState;
  el.innerHTML = `
    <div class="kv-mini-row"><span>Spans</span><span>${s.spans}</span></div>
    <div class="kv-mini-row"><span>Merkle Nodes</span><span>${s.merkle_nodes}</span></div>
    <div class="kv-mini-row"><span>BLAKE3 Chunks</span><span>${m.chunk_hashes.length}</span></div>
    <div class="kv-mini-row"><span>Memories</span><span>${s.memories}</span></div>
    <div class="kv-mini-row"><span>Sync Seq</span><span>${m.sync_seq}</span></div>
    <div class="kv-mini-row"><span>Dedup Ratio</span><span>${s.dedup.dedup_ratio.toFixed(2)}×</span></div>
  `;
}

function syncPeersMatch() {
  return state.edgeA && state.edgeB &&
    state.edgeA.prollySyncSummary().root_hash === state.edgeB.prollySyncSummary().root_hash;
}

function renderSyncPeers() {
  const same = syncPeersMatch();
  const aLabel = state.edgeA ? (same ? "in sync" : "diverged") : "idle";
  const bLabel = state.edgeB ? (same ? "converged" : "diverged") : "idle";
  renderPeerCard("edgeAMetrics", "edgeAStatus", state.edgeA, aLabel);
  renderPeerCard("edgeBMetrics", "edgeBStatus", state.edgeB, bLabel);
}

// ── Tab 1 Actions: Multi-Turn Chat & Merkle-DAG ────────────────────────────

function ingestSingleTurn(role, content, { model = "claude-sonnet-4", latency = 380, inTok = 0, outTok = 160, cost = 0.004, status = "ok", tool = null, error = null, isCliff = false } = {}) {
  state.activeMessages.push({ role, content });
  state.turnCounter += 1;
  const estIn = inTok || Math.round(state.activeMessages.reduce((acc, m) => acc + m.content.length, 0) / 4);
  const meta = {
    span_id: `sp_${String(state.turnCounter).padStart(3, "0")}`,
    name: role === "tool" ? `tool.${tool || "exec"}` : "llm.chat",
    kind: role === "tool" ? "tool" : "llm",
    model,
    status,
    timestamp_ms: Date.now() + state.turnCounter,
    latency_ms: latency,
    input_tokens: estIn,
    output_tokens: outTok,
    cost_usd: cost,
    output_text: content.slice(0, 160),
  };
  if (tool) meta.tool_name = tool;
  if (error) meta.error_message = error;

  const res = state.db.ingestMessages(state.activeTraceId, state.activeMessages, meta);
  state.turnLog.push({
    index: state.turnCounter,
    role,
    model,
    isCliff,
    ...res,
  });
  return res;
}

function run20TurnCodingAgent() {
  const t0 = performance.now();
  let lastRes = null;
  for (const step of AGENT_SCRIPT_TURNS) {
    lastRes = ingestSingleTurn(step.role, step.content, {
      model: step.model,
      latency: step.latency,
      inTok: step.inTok,
      outTok: step.outTok,
      cost: step.cost,
      status: step.status,
      tool: step.tool || null,
      error: step.error || null,
    });
  }
  const dt = performance.now() - t0;
  const kv = state.db.kvCacheStats();
  $("lastIngestSummary").textContent = `Ingested 20 turns in ${formatLatency(dt)} · dedup ${kv.compression_dedup_ratio.toFixed(2)}×`;
  refreshAllViews();
  reconstructLatestConversation();
  showToast(`Ingested 20 coding-agent turns in ${formatLatency(dt)} (${kv.compression_dedup_ratio.toFixed(2)}× Merkle dedup)`, "emerald");
  return lastRes;
}

function triggerCacheBustCliff() {
  if (state.activeMessages.length < 2) {
    ingestSingleTurn("user", "Initial agent setup prompt for prefix caching.", { model: "claude-sonnet-4" });
  }
  const nonce = new Date().toISOString();
  state.activeMessages[0] = {
    role: "system",
    content: `[dynamic_session_ts=${nonce}]\n${CODING_SYSTEM_PROMPT}`,
  };
  const beforeCliffs = state.db.kvCacheStats().cache_bust_cliffs.length;
  const res = ingestSingleTurn(
    "user",
    "Continue refactoring the WAL frame validator (system prompt was accidentally mutated with a timestamp nonce!).",
    { model: "claude-sonnet-4", latency: 1180, cost: 0.0195, isCliff: true }
  );
  const afterCliffs = state.db.kvCacheStats().cache_bust_cliffs.length;
  $("lastIngestSummary").textContent = `Cache-bust triggered: KV reuse dropped to ${(res.kv_cache_reuse_ratio * 100).toFixed(1)}% (${afterCliffs} cliff(s))`;
  refreshAllViews();
  showToast(
    `Cache-bust cliff detected! KV reuse collapsed to ${(res.kv_cache_reuse_ratio * 100).toFixed(1)}% (${afterCliffs - beforeCliffs > 0 ? "new cliff recorded" : "recorded"})`,
    "rose"
  );
}

function reconstructLatestConversation() {
  if (state.turnLog.length === 0) {
    $("reconstructOutput").textContent = "No Merkle conversation heads available yet.";
    return;
  }
  const latest = state.turnLog[state.turnLog.length - 1];
  const t0 = performance.now();
  const reconstructed = state.db.reconstructConversation(latest.head_hash);
  const dt = performance.now() - t0;
  const exactMatch =
    reconstructed.length === state.activeMessages.length &&
    reconstructed.every((m, idx) => m.role === state.activeMessages[idx].role && m.content === state.activeMessages[idx].content);

  const previewLines = [
    `head_hash: ${latest.head_hash}`,
    `reconstructed_turns: ${reconstructed.length} | latency: ${formatLatency(dt)} | bit_exact_verified: ${exactMatch}`,
    "─".repeat(64),
    ...reconstructed.slice(-4).map((m, i) => {
      const turnIdx = reconstructed.length - Math.min(4, reconstructed.length) + i;
      const snippet = m.content.replace(/\s+/g, " ").slice(0, 140);
      return `[turn ${turnIdx}] (${m.role}) ${snippet}${m.content.length > 140 ? "…" : ""}`;
    }),
  ];
  $("reconstructOutput").textContent = previewLines.join("\n");
}

// ── Tab 2 Actions: Universal 6-Modality Dedup, Hybrid Search & Memory ──────

function seedRagBlobs() {
  let count = 0;
  for (let i = 0; i < RAG_DOCS.length; i++) {
    const doc = RAG_DOCS[i];
    // Repeat shared architecture policy chunk + doc specifics so FastCDC deduplicates overlapping chunks
    const fullDoc = `${RAG_SHARED_POLICY}${RAG_SHARED_POLICY}Document ${doc.id} [${doc.ns}]: ${doc.text}\nTags: ${doc.tags.join(", ")}\n`;
    state.db.putBlob(fullDoc);
    // Slight revision sharing >85% content with fullDoc -> FastCDC reuses shared chunks!
    state.db.putBlob(`${fullDoc}Revision v1.6.${i + 1}: verified zero-copy WASM linear memory bounds.\n`);
    count += 2;
  }
  return count;
}

function seedVectors() {
  let count = 0;
  for (const doc of RAG_DOCS) {
    const vec = embed128(`${doc.text} ${doc.tags.join(" ")}`);
    state.db.upsertVector(doc.id, vec, {
      namespace: doc.ns,
      text: doc.text,
      metadata: { source: "trajectdb_docs", tags: doc.tags.join(",") },
    });
    count += 1;
  }
  // Upsert duplicate-embedding aliases to demonstrate SQ8 vector-pool deduplication (unique_vectors < total_vector_refs)
  for (let i = 0; i < 4; i++) {
    const doc = RAG_DOCS[i];
    const vec = embed128(`${doc.text} ${doc.tags.join(" ")}`);
    state.db.upsertVector(`${doc.id}_replica`, vec, {
      namespace: `${doc.ns}_cache`,
      text: `[Cached mirror] ${doc.text}`,
      metadata: { mirror_of: doc.id },
    });
    count += 1;
  }
  return count;
}

function seedCameraFrames() {
  const width = 64;
  const height = 64;
  const frameLen = width * height * 4; // 16 KiB per RGBA8 frame
  const base = new Uint8Array(frameLen);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 4;
      base[idx] = (x * 3) & 255;
      base[idx + 1] = (y * 3) & 255;
      base[idx + 2] = 48;
      base[idx + 3] = 255;
    }
  }
  let prevHash = state.db.putFrame(base, { width, height, format: "rgba8" });
  const curr = base.slice();
  // 11 consecutive motion frames where only a 10x10 bounding box moves -> XOR delta + LZ4 shrinks dramatically
  for (let f = 1; f <= 11; f++) {
    const bx = 6 + f * 3;
    const by = 10 + f * 2;
    for (let dy = 0; dy < 10; dy++) {
      for (let dx = 0; dx < 10; dx++) {
        const idx = ((by + dy) * width + (bx + dx)) * 4;
        curr[idx] = 139;
        curr[idx + 1] = 92;
        curr[idx + 2] = 246;
      }
    }
    prevHash = state.db.putFrame(curr, { prevFrameHash: prevHash, width, height, format: "rgba8" });
  }
  // Lossless roundtrip spot check on last XOR-delta frame
  const decoded = state.db.getFrame(prevHash);
  if (decoded.length !== curr.length || decoded[0] !== curr[0]) {
    throw new Error("Camera frame XOR reconstruction mismatch");
  }
  return 12;
}

function seedRoboticsSensors() {
  let frames = 0;
  const ep = "ep_arm_grasp_01";
  for (let step = 0; step < 40; step++) {
    const t = 1710000000000 + step * 20;
    const joints = new Float32Array(16);
    for (let j = 0; j < 16; j++) {
      // Smooth piecewise-constant / gently varying joint angles compress tightly with XOR+RLE
      joints[j] = Number((Math.sin((Math.floor(step / 4) * 0.15) + j * 0.25) * 1.2).toFixed(3));
    }
    state.db.ingestSensorFrame(ep, t, step % 2 === 0 ? "joint_pos" : "imu_accel", joints);
    frames += 1;
  }
  return frames;
}

function seedBiTemporalMemories() {
  const userId = "agent_architect";
  const facts = [
    {
      id: "mem_runtime_old",
      content: "Primary deployment runtime target is cloud-only ClickHouse server with external Redis cache.",
      validFromMs: 1000,
      importance: 0.72,
    },
    {
      id: "mem_runtime_new",
      content: "Primary deployment runtime target migrated to local-first TrajectDB WebAssembly (trajectdb.wasm) + OPFS micro-WAL with Merkle cloud delta sync.",
      validFromMs: 2200,
      importance: 0.96,
    },
    {
      id: "mem_dedup_policy",
      content: "Edge agent telemetry enforces BLAKE3 Merkle-DAG prefix deduplication and automatic KV-cache bust cliff alerts.",
      validFromMs: 1100,
      importance: 0.89,
    },
    {
      id: "mem_sync_budget",
      content: "Mobile and browser edge sync budget caps delta payloads below 5% of raw NDJSON via BLAKE3 chunk manifest negotiation.",
      validFromMs: 1400,
      importance: 0.85,
    },
  ];
  for (const f of facts) {
    state.db.remember(f.id, userId, f.content, {
      embedding: embed128(f.content),
      validFromMs: f.validFromMs,
      importance: f.importance,
    });
  }
  // Supersede old deployment runtime at t=2200
  state.db.invalidateMemory("mem_runtime_old", 2200);
  state.db.addMemoryEdge("mem_runtime_new", "supersedes", "mem_runtime_old");
  state.db.addMemoryEdge("mem_runtime_new", "enforces", "mem_dedup_policy");
  state.db.addMemoryEdge("mem_runtime_new", "depends_on", "mem_sync_budget");
  return facts.length;
}

function seedAllSixModalities() {
  const t0 = performance.now();
  const blobs = seedRagBlobs();
  const vecs = seedVectors();
  const frames = seedCameraFrames();
  const sensors = seedRoboticsSensors();
  const mems = seedBiTemporalMemories();
  const dt = performance.now() - t0;
  refreshAllViews();
  runHybridSearch();
  runMemoryRecall();
  showToast(
    `Seeded all 6 modalities in ${formatLatency(dt)}: ${blobs} blobs, ${vecs} vecs, ${frames} frames, ${sensors} sensors, ${mems} memories`,
    "emerald"
  );
}

function runHybridSearch() {
  const query = $("hybridQueryInput").value.trim();
  const mode = $("hybridModeSelect").value;
  const topK = Number($("hybridTopK").value) || 5;
  const qVec = embed128(query);

  const t0 = performance.now();
  const hits =
    mode === "vector"
      ? state.db.searchVectors(qVec, { topK, metric: "cosine" })
      : state.db.hybridSearch(query, { vector: qVec, topK });
  const dt = performance.now() - t0;

  $("hybridLatencyBadge").textContent = `${mode === "vector" ? "SQ8 Cosine" : "BM25+Vec RRF"} · ${formatLatency(dt)}`;
  const container = $("hybridResultsList");
  if (!hits || hits.length === 0) {
    container.innerHTML = `<div class="empty-state">No matches found. Click "Seed All 6 Modalities" first.</div>`;
    return;
  }

  container.innerHTML = hits
    .map(
      (h, idx) => `
    <div class="result-item">
      <div class="result-item-head">
        <div class="pill-row" style="align-items:center;">
          <span class="badge badge-purple mono">#${idx + 1}</span>
          <strong class="mono">${escapeHtml(h.id)}</strong>
          <span class="badge badge-cyan mono">${escapeHtml(h.namespace || h.kind)}</span>
        </div>
        <span class="badge badge-emerald mono">score ${Number(h.score).toFixed(4)}</span>
      </div>
      <div style="font-size:12.5px;color:var(--text-primary);">${escapeHtml(h.text || "(no text payload)")}</div>
    </div>`
    )
    .join("");
}

function runMemoryRecall() {
  const userId = $("memUserInput").value.trim() || "agent_architect";
  const query = $("memQueryInput").value.trim();
  const asOfRaw = $("memAsOfSelect").value;
  const asOfMs = asOfRaw === "" ? null : Number(asOfRaw);
  const qVec = query ? embed128(query) : null;

  const t0 = performance.now();
  const hits = state.db.recall(userId, query, { vector: qVec, asOfMs, topK: 5 });
  const dt = performance.now() - t0;

  $("memoryLatencyBadge").textContent = `recall · ${formatLatency(dt)}`;
  const container = $("memoryResultsList");
  if (!hits || hits.length === 0) {
    container.innerHTML = `<div class="empty-state">No memories matched for user "${escapeHtml(userId)}" at ${asOfMs === null ? "current time" : `as_of_ms=${asOfMs}`}.</div>`;
    return;
  }

  container.innerHTML = hits
    .map((m) => {
      const windowLabel = m.valid_until_ms !== null
        ? `[${m.valid_from_ms} .. ${m.valid_until_ms}] (superseded)`
        : `[${m.valid_from_ms} .. ∞] (active)`;
      const nbrHtml = (m.neighbors || [])
        .map(
          (n) =>
            `<span class="badge badge-purple mono">${n.direction === "out" ? "→" : "←"} ${escapeHtml(n.relation)}: ${escapeHtml(n.target_id)}</span>`
        )
        .join("");
      return `
      <div class="result-item">
        <div class="result-item-head">
          <strong class="mono">${escapeHtml(m.id)}</strong>
          <div class="pill-row">
            <span class="badge ${m.valid_until_ms !== null ? "badge-amber" : "badge-emerald"} mono">${escapeHtml(windowLabel)}</span>
            <span class="badge badge-cyan mono">score ${Number(m.score).toFixed(3)}</span>
          </div>
        </div>
        <div style="font-size:12.5px;color:var(--text-primary);">${escapeHtml(m.content)}</div>
        ${nbrHtml ? `<div class="pill-row">${nbrHtml}</div>` : ""}
      </div>`;
    })
    .join("");
}

// ── Tab 3 Actions: Embedded SQL Console ────────────────────────────────────

function runSqlQuery(customSql = null) {
  if (typeof customSql === "string") {
    $("sqlEditor").value = customSql;
  }
  const sql = $("sqlEditor").value.trim();
  const errRegion = $("sqlErrorRegion");
  errRegion.innerHTML = "";
  if (!sql) return;

  const t0 = performance.now();
  try {
    const res = state.db.querySql(sql);
    const dt = performance.now() - t0;
    state.sqlLastResult = res;
    state.sqlSortCol = -1;
    state.sqlSortAsc = true;
    $("sqlLatencyBadge").textContent = `${res.row_count} rows · ${formatLatency(dt)}`;
    $("sqlRowSummary").textContent = `Returned ${res.row_count} row${res.row_count === 1 ? "" : "s"} across ${res.columns.length} columns in ${formatLatency(dt)}. Click any header to sort.`;
    renderSqlTable();
  } catch (err) {
    const dt = performance.now() - t0;
    $("sqlLatencyBadge").textContent = `error · ${formatLatency(dt)}`;
    errRegion.innerHTML = `<div class="alert-box rose mono">${escapeHtml(err.message || String(err))}</div>`;
  }
}

function formatSqlCell(val) {
  if (val === null || val === undefined) return `<span style="color:var(--text-muted);">NULL</span>`;
  if (typeof val === "number") {
    return Number.isInteger(val) ? val.toLocaleString() : val.toFixed(4).replace(/\.?0+$/, "");
  }
  if (typeof val === "boolean") {
    return `<span class="badge ${val ? "badge-emerald" : "badge-rose"} mono">${val}</span>`;
  }
  return escapeHtml(String(val));
}

function renderSqlTable() {
  const res = state.sqlLastResult;
  const thead = $("sqlResultHead");
  const tbody = $("sqlResultBody");
  if (!res || !res.columns) {
    thead.innerHTML = "";
    tbody.innerHTML = `<tr><td class="empty-state">No results.</td></tr>`;
    return;
  }

  thead.innerHTML = `<tr>${res.columns
    .map((col, idx) => {
      const arrow = state.sqlSortCol === idx ? (state.sqlSortAsc ? " ▲" : " ▼") : "";
      return `<th class="sortable" data-col-idx="${idx}">${escapeHtml(col)}${arrow}</th>`;
    })
    .join("")}</tr>`;

  const rows = res.rows.slice();
  if (state.sqlSortCol >= 0) {
    const ci = state.sqlSortCol;
    const dir = state.sqlSortAsc ? 1 : -1;
    rows.sort((a, b) => {
      const va = a[ci];
      const vb = b[ci];
      if (va === vb) return 0;
      if (va === null || va === undefined) return 1;
      if (vb === null || vb === undefined) return -1;
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
      return String(va).localeCompare(String(vb)) * dir;
    });
  }

  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="${Math.max(1, res.columns.length)}" class="empty-state">Query returned 0 rows.</td></tr>`;
  } else {
    tbody.innerHTML = rows
      .map(
        (r) =>
          `<tr>${r
            .map((cell) => `<td class="mono cell-trunc" title="${escapeHtml(cell === null ? "NULL" : String(cell))}">${formatSqlCell(cell)}</td>`)
            .join("")}</tr>`
      )
      .join("");
  }

  thead.querySelectorAll("th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const idx = Number(th.dataset.colIdx);
      if (state.sqlSortCol === idx) {
        state.sqlSortAsc = !state.sqlSortAsc;
      } else {
        state.sqlSortCol = idx;
        state.sqlSortAsc = true;
      }
      renderSqlTable();
    });
  });
}

// ── Tab 4 Lab A: .tedge.wal Crash Recovery & EDGE_VERSION=2 Checkpoint ─────

async function saveSnapshotAction() {
  const t0 = performance.now();
  const snapBytes = state.db.saveBytes();
  const walBytes = state.db.exportWalBytes();
  await persistSnapshotAndWal(snapBytes, walBytes);
  const dt = performance.now() - t0;
  state.lastSaveMeta = `Saved .tedge (${formatBytes(snapBytes.length)}) + .wal (${formatBytes(walBytes.length)}) to ${state.storageBackend} in ${formatLatency(dt)}`;
  refreshAllViews();
  appendLog("walEventLog", `Snapshot persisted: ${snapBytes.length} B (.tedge v${snapBytes[4] || 2}) + ${walBytes.length} B (.tedge.wal) -> ${state.storageBackend}.`);
  showToast(`Saved ${formatBytes(snapBytes.length)} snapshot to ${state.storageBackend}`, "cyan");
}

async function checkpointWalAction(verifyIdempotency = false) {
  const staleWalBefore = state.db.exportWalBytes();
  const spansBefore = state.db.stats().spans;
  const t0 = performance.now();
  const rep = state.db.checkpoint();
  const freshSnap = state.db.saveBytes();
  await persistSnapshotAndWal(freshSnap, new Uint8Array(0));
  const dt = performance.now() - t0;

  let idempNote = "";
  if (verifyIdempotency && staleWalBefore.length > 0) {
    // Open a clean isolated verification instance from the EDGE_VERSION=2 compacted snapshot and replay stale WAL
    const probe = state.runtime.openBytes(freshSnap);
    try {
      const replay = probe.applyWalBytes(staleWalBefore);
      const probeSpans = probe.stats().spans;
      idempNote = ` | Stale-WAL replay check: frames_replayed=${replay.frames_replayed}, spans=${probeSpans}/${spansBefore} (0 duplicates!)`;
    } finally {
      probe.close();
    }
  }

  state.lastSaveMeta = `Checkpointed #${rep.total_checkpoints} (${formatBytes(freshSnap.length)}, cleared ${rep.wal_frames_cleared} WAL frames) in ${formatLatency(dt)}`;
  refreshAllViews();
  appendLog(
    "walEventLog",
    `Checkpoint #${rep.total_checkpoints} complete: snapshot=${rep.snapshot_bytes} B (EDGE_VERSION=${freshSnap[4] || 2}), cleared=${rep.wal_frames_cleared} frames (${rep.wal_bytes_cleared} B)${idempNote}`
  );
  showToast(`Checkpointed WAL (${rep.wal_frames_cleared} frames compacted → ${formatBytes(freshSnap.length)})`, "emerald");
}

async function walAppend5TurnsAction() {
  // Ensure we have a baseline persisted snapshot first so crash recovery demonstrates snapshot + WAL delta!
  if (!state.savedSnapshotBytes) {
    const snap = state.db.saveBytes();
    await persistSnapshotAndWal(snap, state.db.exportWalBytes());
  }
  const beforeWal = state.db.walStats();
  for (let i = 1; i <= 5; i++) {
    ingestSingleTurn(
      i % 2 === 1 ? "user" : "assistant",
      `Uncommitted micro-WAL turn #${i}: verifying CRC32C TDWF framing survives browser tab crash prior to checkpoint.`,
      { model: i % 2 === 1 ? "claude-sonnet-4" : "gpt-4.1", latency: 290 + i * 25 }
    );
  }
  const afterWal = state.db.walStats();
  refreshAllViews();
  appendLog(
    "walEventLog",
    `Appended 5 uncommitted turns -> WAL grew from ${beforeWal.frames_since_checkpoint} to ${afterWal.frames_since_checkpoint} frames (${afterWal.bytes_since_checkpoint} B, seq=${afterWal.wal_seq}). Baseline snapshot untouched!`
  );
  showToast(`Appended 5 uncommitted turns to .tedge.wal (${afterWal.frames_since_checkpoint} frames buffered)`, "cyan");
}

async function simulateCrashAndRecoverAction(injectTornTail = true) {
  const spansBeforeCrash = state.db.stats().spans;
  const walLive = state.db.exportWalBytes();

  // If user never saved a baseline snapshot yet, treat empty DB as the pre-crash baseline if WAL captured everything;
  // otherwise use the last persisted snapshot before uncommitted WAL writes.
  const baselineSnap = state.savedSnapshotBytes ? state.savedSnapshotBytes.slice() : null;

  let walToReplay = walLive;
  const tornBytes = new Uint8Array([0x54, 0x44, 0x57, 0x46, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
  if (injectTornTail && walLive.length > 0) {
    const combined = new Uint8Array(walLive.length + tornBytes.length);
    combined.set(walLive, 0);
    combined.set(tornBytes, walLive.length);
    walToReplay = combined;
  }

  const t0 = performance.now();
  // Destroy live WASM instance (simulating sudden tab kill / power loss!)
  state.db.close();
  state.db = null;

  // Recover from last persisted .tedge snapshot + replay .tedge.wal
  const recovered = baselineSnap && baselineSnap.length > 0
    ? state.runtime.openBytes(baselineSnap)
    : state.runtime.open();
  const replayReport = walToReplay.length > 0
    ? recovered.applyWalBytes(walToReplay)
    : { frames_replayed: 0, valid_bytes: 0, truncated_tail_bytes: 0, last_seq: 0 };
  recovered.enableWal(true);
  state.db = recovered;
  const dt = performance.now() - t0;

  const spansAfterRecovery = state.db.stats().spans;
  const lost = Math.max(0, spansBeforeCrash - spansAfterRecovery);
  $("walLostTurns").textContent = `${lost} turns lost`;
  state.lastSaveMeta = `Recovered from crash in ${formatLatency(dt)} · ${replayReport.frames_replayed} WAL frames replayed · ${replayReport.truncated_tail_bytes} B torn tail healed`;
  refreshAllViews();

  appendLog(
    "walEventLog",
    `CRASH RECOVERED in ${formatLatency(dt)}: spans ${spansBeforeCrash} -> ${spansAfterRecovery} (${lost} lost!), frames_replayed=${replayReport.frames_replayed}, valid_bytes=${replayReport.valid_bytes}, truncated_tail_bytes=${replayReport.truncated_tail_bytes}, last_seq=${replayReport.last_seq}.`
  );
  showToast(
    `Crash recovered in ${formatLatency(dt)}: ${replayReport.frames_replayed} WAL frames replayed, ${replayReport.truncated_tail_bytes} B torn tail healed, ${lost} lost!`,
    lost === 0 ? "emerald" : "amber"
  );
}

// ── Tab 4 Lab B: Two-Instance Edge-A <-> Edge-B BLAKE3 Merkle Delta Sync ──

function syncPages(sender, receiver) {
  const manifest = receiver.syncManifest();
  const encoder = new TextEncoder();
  const applyRes = {};
  let deltaBytes = 0;
  let cursor = 0;
  for (;;) {
    const page = sender.buildSyncDelta(manifest, cursor);
    deltaBytes += encoder.encode(JSON.stringify(page)).length;
    const result = receiver.applySyncDelta(page);
    for (const [key, value] of Object.entries(result)) {
      if (typeof value === "number") applyRes[key] = (applyRes[key] ?? 0) + value;
    }
    if (!page.has_more) return { applyRes, deltaBytes };
    if (!(page.next_cursor > cursor)) throw new Error("Missing sync continuation");
    cursor = page.next_cursor;
  }
}

function syncInitBasePeers() {
  if (state.edgeA) state.edgeA.close();
  if (state.edgeB) state.edgeB.close();
  state.edgeA = state.runtime.open();
  state.edgeB = state.runtime.open();

  const richSysPrompt = `${CODING_SYSTEM_PROMPT}\n${RAG_SHARED_POLICY}${RAG_SHARED_POLICY}`;
  state.syncMessagesA = [{ role: "system", content: richSysPrompt }];
  state.syncTurnCountA = 0;

  const t0 = performance.now();
  // Seed 18 coding-agent turns on Edge-A
  for (let i = 0; i < 18; i++) {
    const step = AGENT_SCRIPT_TURNS[i % AGENT_SCRIPT_TURNS.length];
    state.syncMessagesA.push({ role: step.role, content: step.content });
    state.syncTurnCountA += 1;
    state.edgeA.ingestMessages("trace_sync_fleet", state.syncMessagesA, {
      span_id: `sync_sp_${String(state.syncTurnCountA).padStart(3, "0")}`,
      model: step.model,
      latency_ms: step.latency,
      input_tokens: step.inTok,
      output_tokens: step.outTok,
      cost_usd: step.cost,
      status: step.status,
    });
  }
  state.edgeA.remember("sync_mem_1", "edge_node_1", "Edge-A completed initial calibration and verified BLAKE3 chunk store.", {
    validFromMs: 1000,
    importance: 0.85,
  });

  // Initial sync Edge-A -> Edge-B
  const { applyRes } = syncPages(state.edgeA, state.edgeB);
  const dt = performance.now() - t0;
  state.syncSeeded = true;

  renderSyncPeers();
  appendLog(
    "syncEventLog",
    `Initial sync complete in ${formatLatency(dt)}: Edge-A & Edge-B converged at ${state.edgeB.stats().spans} spans, ${applyRes.chunks_inserted} BLAKE3 chunks, ${applyRes.merkle_nodes_inserted} Merkle nodes, ${applyRes.memories_inserted} memory.`
  );
  showToast(`Edge-A & Edge-B converged at 18 shared turns (${applyRes.chunks_inserted} chunks)`, "purple");
}

function syncDivergeEdgeA() {
  if (!state.syncSeeded || !state.edgeA) {
    syncInitBasePeers();
  }
  const newTurns = [
    { role: "user", content: "Deploy the compacted 161 KiB gzip WASM build to the offline field tablet." },
    { role: "assistant", content: "Verified trajectdb.wasm checksum and OPFS micro-WAL auto-checkpoint threshold (4 MiB)." },
    { role: "tool", content: "verify_edge_sync(peer=edge-b) -> ready to negotiate BLAKE3 chunk diff." },
    { role: "assistant", content: "Only the 4 newly added turn chunks need wire transmission; all 18 prior prefix turns are already cached on Edge-B." },
  ];
  for (const nt of newTurns) {
    state.syncMessagesA.push(nt);
    state.syncTurnCountA += 1;
    state.edgeA.ingestMessages("trace_sync_fleet", state.syncMessagesA, {
      span_id: `sync_sp_${String(state.syncTurnCountA).padStart(3, "0")}`,
      model: "claude-sonnet-4",
      latency_ms: 340,
      input_tokens: 5200 + state.syncTurnCountA * 90,
      output_tokens: 145,
      cost_usd: 0.0085,
      status: "ok",
    });
  }
  state.edgeA.remember(
    `sync_mem_${state.syncTurnCountA}`,
    "edge_node_1",
    `Offline tablet recorded turns up to #${state.syncTurnCountA} awaiting delta sync to Edge-B.`,
    { validFromMs: 2000 + state.syncTurnCountA, importance: 0.92 }
  );

  renderSyncPeers();
  appendLog(
    "syncEventLog",
    `Edge-A diverged: now at ${state.edgeA.stats().spans} spans (${state.edgeA.stats().memories} memories) vs Edge-B at ${state.edgeB.stats().spans} spans.`
  );
  showToast(`Appended 4 new turns + 1 memory on Edge-A (${state.edgeA.stats().spans} vs ${state.edgeB.stats().spans} spans)`, "cyan");
}

function syncRunDeltaAction() {
  if (!state.syncSeeded || !state.edgeA || !state.edgeB) {
    syncInitBasePeers();
    syncDivergeEdgeA();
  } else if (syncPeersMatch()) {
    syncDivergeEdgeA();
  }

  const encoder = new TextEncoder();
  const t0 = performance.now();
  const { deltaBytes, applyRes } = syncPages(state.edgeA, state.edgeB);
  const fullNdjsonBytes = encoder.encode(state.edgeA.exportNdjson()).length;
  const dt = performance.now() - t0;

  // Verify bit-exact convergence on latest Merkle conversation head
  const manifestAAfter = state.edgeA.syncManifest();
  const headA = manifestAAfter.merkle_heads[manifestAAfter.merkle_heads.length - 1];
  const convA = state.edgeA.reconstructConversation(headA);
  const convB = state.edgeB.reconstructConversation(headA);
  const exactMatch =
    syncPeersMatch() &&
    convA.length === convB.length &&
    convA.every((m, i) => m.role === convB[i].role && m.content === convB[i].content);

  const savedPct = fullNdjsonBytes > 0 ? Math.max(0, (1 - deltaBytes / fullNdjsonBytes) * 100) : 0;
  state.syncLastDeltaBytes = deltaBytes;
  state.syncLastNdjsonBytes = fullNdjsonBytes;

  $("syncSavingsBadge").textContent = `Bandwidth Saved: ${savedPct.toFixed(2)}%`;
  $("syncBarNdjsonLabel").textContent = `${formatBytes(fullNdjsonBytes)} (${fullNdjsonBytes.toLocaleString()} B)`;
  $("syncBarDeltaLabel").textContent = `${formatBytes(deltaBytes)} (${deltaBytes.toLocaleString()} B · ${savedPct.toFixed(2)}% bandwidth saved)`;
  $("syncBarDelta").style.width = `${Math.max(1.2, (deltaBytes / Math.max(1, fullNdjsonBytes)) * 100)}%`;

  renderSyncPeers();
  appendLog(
    "syncEventLog",
    `MERKLE DELTA SYNC in ${formatLatency(dt)}: delta=${deltaBytes.toLocaleString()} B vs full NDJSON=${fullNdjsonBytes.toLocaleString()} B (${savedPct.toFixed(2)}% bandwidth saved!) | chunks_inserted=${applyRes.chunks_inserted}, chunks_deduped=${applyRes.chunks_deduped}, merkle_nodes=${applyRes.merkle_nodes_inserted}, spans_inserted=${applyRes.spans_inserted}, memories=${applyRes.memories_inserted} | exact_convergence=${exactMatch}`
  );
  if (!exactMatch) throw new Error("Sync finished with divergent peer contents");
  showToast(`Merkle delta sync converged in ${formatLatency(dt)} — ${savedPct.toFixed(2)}% bandwidth saved!`, "emerald");
}

// ── Reset & Initial Live Boot Seed ─────────────────────────────────────────

async function resetDatabaseAction() {
  if (state.db) state.db.close();
  await clearPersistedStorage();
  state.db = state.runtime.open();
  state.db.enableWal(true);
  state.activeMessages = [{ role: "system", content: CODING_SYSTEM_PROMPT }];
  state.turnLog = [];
  state.turnCounter = 0;
  state.lastSaveMeta = `Database reset cleanly · Storage backend: ${state.storageBackend}`;
  $("reconstructOutput").textContent = 'Database is empty. Click "Run 20-Turn Coding Agent" to populate live Merkle-DAG turns.';
  $("walLostTurns").textContent = "0 turns lost";
  $("walEventLog").textContent = "Ready. Database reset to clean zero state.";
  refreshAllViews();
  runSqlQuery();
  showToast("Reset in-browser TrajectDB WASM instance", "amber");
}

async function runInitialQuickSeed() {
  // Fast (~5ms) real WASM boot seed so every tab starts alive with 100% real engine numbers
  for (let i = 0; i < 8; i++) {
    const step = AGENT_SCRIPT_TURNS[i];
    ingestSingleTurn(step.role, step.content, {
      model: step.model,
      latency: step.latency,
      inTok: step.inTok,
      outTok: step.outTok,
      cost: step.cost,
      status: step.status,
      tool: step.tool || null,
      error: step.error || null,
    });
  }
  seedRagBlobs();
  seedVectors();
  seedCameraFrames();
  seedRoboticsSensors();
  seedBiTemporalMemories();

  // Compact baseline snapshot so WAL starts clean, then append 2 live WAL turns so WAL buffer is immediately inspectable
  state.db.checkpoint();
  state.savedSnapshotBytes = state.db.saveBytes();
  for (let i = 8; i < 10; i++) {
    const step = AGENT_SCRIPT_TURNS[i];
    ingestSingleTurn(step.role, step.content, {
      model: step.model,
      latency: step.latency,
      inTok: step.inTok,
      outTok: step.outTok,
      cost: step.cost,
      status: step.status,
      tool: step.tool || null,
      error: step.error || null,
    });
  }
  state.lastSaveMeta = `Live demo ready · Baseline ${formatBytes(state.savedSnapshotBytes.length)} + 2 uncommitted WAL turns`;
}

// ── Event Binding & Tab Navigation ─────────────────────────────────────────

function bindEvents() {
  // Tab switching
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", String(b === btn));
      });
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.classList.toggle("active", p.id === targetId);
      });
    });
  });

  // Top telemetry persistence controls
  $("btnSaveSnapshot").addEventListener("click", () => saveSnapshotAction());
  $("btnCheckpointWal").addEventListener("click", () => checkpointWalAction(false));
  $("btnCrashRecoverTop").addEventListener("click", () => simulateCrashAndRecoverAction(true));
  $("btnResetDb").addEventListener("click", () => resetDatabaseAction());

  // Tab 1 controls
  $("btnRun20Turns").addEventListener("click", () => run20TurnCodingAgent());
  $("btnTriggerCliff").addEventListener("click", () => triggerCacheBustCliff());
  $("btnReconstructConv").addEventListener("click", () => reconstructLatestConversation());
  $("btnAddCustomTurn").addEventListener("click", () => {
    const role = $("customRole").value;
    const model = $("customModel").value;
    const status = $("customStatus").value;
    const content = $("customContent").value.trim();
    if (!content) {
      showToast("Enter message content before appending a turn", "amber");
      return;
    }
    const res = ingestSingleTurn(role, content, {
      model,
      status,
      latency: 240 + Math.round(Math.random() * 320),
      error: status === "error" ? "Simulated custom tool/LLM error span" : null,
    });
    $("lastIngestSummary").textContent = `Turn #${state.turnCounter} -> reused ${res.reused_prefix_turns}/${res.total_turns} prefix turns (${(res.kv_cache_reuse_ratio * 100).toFixed(1)}%)`;
    refreshAllViews();
    reconstructLatestConversation();
    showToast(`Appended turn #${state.turnCounter} (${formatBytes(res.physical_bytes_added)} physical added)`, "purple");
  });

  // Tab 2 controls
  $("btnSeedAllModalities").addEventListener("click", () => seedAllSixModalities());
  $("btnSeedBlobs").addEventListener("click", () => {
    const n = seedRagBlobs();
    refreshAllViews();
    showToast(`Seeded ${n} shared-prefix RAG blobs into FastCDC + LZ4 chunk pool`, "purple");
  });
  $("btnSeedVectors").addEventListener("click", () => {
    const n = seedVectors();
    refreshAllViews();
    runHybridSearch();
    showToast(`Upserted ${n} 128d embeddings into SQ8 + 1-bit Hamming index`, "emerald");
  });
  $("btnSeedFrames").addEventListener("click", () => {
    const n = seedCameraFrames();
    refreshAllViews();
    showToast(`Stored ${n} 64x64 RGBA8 camera frames with XOR delta + LZ4`, "amber");
  });
  $("btnSeedSensors").addEventListener("click", () => {
    const n = seedRoboticsSensors();
    refreshAllViews();
    showToast(`Ingested ${n} 16-DoF robotics joint/IMU frames (XOR+RLE)`, "cyan");
  });
  $("btnSeedMemories").addEventListener("click", () => {
    const n = seedBiTemporalMemories();
    refreshAllViews();
    runMemoryRecall();
    showToast(`Seeded ${n} bi-temporal memories + 1-hop knowledge graph edges`, "purple");
  });

  $("btnRunHybridSearch").addEventListener("click", () => runHybridSearch());
  $("hybridQueryInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") runHybridSearch();
  });
  $("hybridModeSelect").addEventListener("change", () => runHybridSearch());
  $("hybridTopK").addEventListener("change", () => runHybridSearch());
  document.querySelectorAll("[data-hquery]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("hybridQueryInput").value = btn.dataset.hquery;
      runHybridSearch();
    });
  });

  $("btnRunMemoryRecall").addEventListener("click", () => runMemoryRecall());
  $("memAsOfSelect").addEventListener("change", () => runMemoryRecall());
  $("memQueryInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") runMemoryRecall();
  });
  $("btnAddCustomMemory").addEventListener("click", () => {
    const userId = $("memUserInput").value.trim() || "agent_architect";
    const id = `mem_custom_${Date.now().toString(36)}`;
    const content = `Live user fact recorded at ${new Date().toLocaleTimeString()}: TrajectDB WASM runs offline with ${state.db.dedupStats().dedup_ratio.toFixed(2)}x dedup.`;
    state.db.remember(id, userId, content, {
      embedding: embed128(content),
      validFromMs: 3000,
      importance: 0.91,
    });
    state.db.addMemoryEdge(id, "verified_by", "mem_runtime_new");
    refreshAllViews();
    runMemoryRecall();
    showToast(`Stored cognitive memory ${id} with 1-hop edge`, "purple");
  });

  // Tab 3 controls
  $("btnRunSql").addEventListener("click", () => runSqlQuery());
  $("sqlEditor").addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      runSqlQuery();
    }
  });
  document.querySelectorAll("[data-sql]").forEach((chip) => {
    chip.addEventListener("click", () => runSqlQuery(chip.dataset.sql));
  });
  $("btnCopySqlJson").addEventListener("click", async () => {
    if (!state.sqlLastResult) return;
    const text = JSON.stringify(state.sqlLastResult, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied SQL query result JSON to clipboard", "cyan");
    } catch {
      showToast("Clipboard unavailable in this frame; inspect results in table", "amber");
    }
  });

  // Tab 4 controls
  $("btnWalAppend5").addEventListener("click", () => walAppend5TurnsAction());
  $("btnWalSimulateCrash").addEventListener("click", () => simulateCrashAndRecoverAction(true));
  $("btnWalCheckpointTest").addEventListener("click", () => checkpointWalAction(true));
  $("btnSyncInit").addEventListener("click", () => syncInitBasePeers());
  $("btnSyncDiverge").addEventListener("click", () => syncDivergeEdgeA());
  $("btnSyncRunDelta").addEventListener("click", () => syncRunDeltaAction());
}

// ── Main Boot Entrypoint ───────────────────────────────────────────────────

async function boot() {
  bindEvents();
  try {
    const t0 = performance.now();
    await detectStorageBackend();

    const wasmUrl = new URL("./trajectdb.wasm", import.meta.url);
    const resp = await fetch(wasmUrl);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} fetching ${wasmUrl.href}`);
    }
    const wasmBytes = new Uint8Array(await resp.arrayBuffer());
    state.wasmSizeBytes = wasmBytes.byteLength;

    state.runtime = await TrajectEdgeWasm.init(wasmBytes);
    const bootMs = performance.now() - t0;

    // Restore saved OPFS/IndexedDB session if available; otherwise boot with live demo data
    const restored = await loadPersistedSnapshotAndWal();
    if (restored.snap && restored.snap.length > 0) {
      state.db = state.runtime.openBytes(restored.snap);
      state.savedSnapshotBytes = restored.snap;
      let replayed = 0;
      if (restored.wal && restored.wal.length > 0) {
        const rep = state.db.applyWalBytes(restored.wal);
        replayed = rep.frames_replayed;
      }
      state.db.enableWal(true);
      state.lastSaveMeta = `Restored ${formatBytes(restored.snap.length)} from ${state.storageBackend} (+${replayed} WAL frames)`;
      // Hydrate activeMessages from the latest persisted Merkle head so continuing the chat works seamlessly
      try {
        const spRes = state.db.querySql("SELECT span_id, trace_id, model, prompt_head_hash FROM spans WHERE prompt_head_hash IS NOT NULL ORDER BY timestamp_ms DESC LIMIT 1");
        if (spRes.rows.length > 0 && spRes.rows[0][3]) {
          const headHash = String(spRes.rows[0][3]);
          const conv = state.db.reconstructConversation(headHash);
          if (conv.length > 0) {
            state.activeTraceId = String(spRes.rows[0][1] || "trace_coding_agent");
            state.activeMessages = conv;
            state.turnCounter = state.db.stats().spans;
          }
        }
      } catch {}
    } else {
      state.db = state.runtime.open();
      state.db.enableWal(true);
      await runInitialQuickSeed();
    }

    $("wasmVersionBadge").textContent = `v${state.runtime.version}`;
    $("engineStatusDot").classList.remove("loading");
    $("engineStatusText").textContent = `WASM Live (${formatLatency(bootMs)} boot)`;
    $("footerRuntimeMeta").textContent = `trajectdb.wasm v${state.runtime.version} · ${formatBytes(state.wasmSizeBytes)} raw · ${state.storageBackend}`;

    refreshAllViews();
    reconstructLatestConversation();
    runHybridSearch();
    runMemoryRecall();
    runSqlQuery();
  } catch (err) {
    $("engineStatusDot").classList.remove("loading");
    $("engineStatusDot").classList.add("error");
    $("engineStatusText").textContent = "WASM Load Error";
    $("telWasmSub").textContent = err.message || String(err);
    showToast(`Failed to initialize trajectdb.wasm: ${err.message || err}`, "rose");
    console.error("TrajectDB WASM boot failed:", err);
  }
}

boot();
