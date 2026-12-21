#!/usr/bin/env node
/**
 * Zero-Dependency Node.js + Real WebAssembly End-to-End Verification Suite
 *
 * Loads the WASM named by TRAJECTDB_WASM_PATH, else the first argument (CI passes
 * `target/npm-stage/trajectdb.wasm`, the build script's staged output after optional
 * wasm-opt); with neither it uses `target/wasm32-unknown-unknown/edge/trajectdb.wasm`
 * (rustc output before wasm-opt) when present, else `docs/playground/trajectdb.wasm`;
 * it loads it via `sdk/wasm/trajectdb_wasm.mjs` and
 * verifies every interactive Browser Playground capability directly against the
 * compiled pure-Rust WebAssembly binary:
 *   1. Binary size budget (<= 600 KiB raw / <= 215 KiB gzip; gzip = Node zlib level 9, while
 *      scripts/build_edge_targets.sh uses GNU gzip -9) & runtime version
 *   2. Multi-turn BLAKE3 Merkle-DAG prefix dedup & KV-cache bust cliff detection
 *   3. Universal 6-modality dedup (FastCDC blobs, SQ8/RaBitQ4 vectors, XOR frames, XOR+RLE sensors, memories)
 *   4. Embedded SQL queries (GROUP BY, WHERE filters, aggregates, virtual tables)
 *   5. Hybrid BM25 + Vector RRF search & bi-temporal memory recall + 1-hop graph
 *   6. `.tedge.wal` incremental frames + torn-tail crash recovery + idempotent EDGE_VERSION=2 checkpoint
 *   7. Two-instance BLAKE3 Merkle delta sync (> 90% bandwidth savings + exact convergence)
 *   8. Content-Defined Prolly-Tree O(d log N) set reconciliation (direct WASM C-ABI exports + LWW convergence)
 *   9. On-Device FWHT 4-Bit RaBitQ FastScan vector recall (>= 0.97 Recall@10) & snapshot reload
 *  10. Encrypted `.tedge` (`TEDE` v1) & `.tedge.wal` (`TEWE` v1) XChaCha20-Poly1305 in WASM
 *  11. Context-Compaction Ledger Rehydration (exact_llm / full_lossless / at_turn), Dropped-Entity Forensics & Prolly Sync
 *  12. Encrypted Shadow-Mode Flight-Data-Recorder Trigger, Pre/Post Clip Capture & Priority LTE Upload Queue
 *  13. OPFS snapshot + WAL save/reopen against an in-memory `navigator.storage` stub (checks the SDK's
 *      calls and recovery order, not browser durability)
 */

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { TrajectEdgeWasm, TrajectEdgeDb } from "./trajectdb_wasm.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const TARGET_WASM_PATH = path.join(
  REPO_ROOT,
  "target",
  "wasm32-unknown-unknown",
  "edge",
  "trajectdb.wasm"
);
const PLAYGROUND_WASM_PATH = path.join(REPO_ROOT, "docs", "playground", "trajectdb.wasm");
const WASM_PATH =
  process.env.TRAJECTDB_WASM_PATH ||
  process.argv[2] ||
  (existsSync(TARGET_WASM_PATH) ? TARGET_WASM_PATH : PLAYGROUND_WASM_PATH);

const MAX_RAW_BYTES = 600 * 1024;  // 614,400 B
const MAX_GZIP_BYTES = 215 * 1024; // 220,160 B

const SYSTEM_PROMPT = [
  "You are TrajectCoder, an autonomous pure-Rust systems engineering assistant.",
  "Always preserve CRC32C frame integrity (TEDW\\x01 + TDWF), BLAKE3 Merkle-DAG lossless prefix dedup,",
  "FastCDC + LZ4 chunk reuse, SQ8 + 1-bit Hamming hybrid vector/BM25 RRF search, and bi-temporal memory.",
  "Available tools: read_file, edit_file, run_cargo_test, inspect_wal, benchmark_dedup.",
  "Policy addendum: every serialized buffer must enforce checked arithmetic and bounded memory allocation.",
].join("\n").repeat(3);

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
  const words = clean.split(/\s+/).filter(Boolean);
  for (const w of words) {
    const h1 = fnv1a32(`w:${w}`);
    vec[h1 & 127] += ((h1 & 128) ? 1 : -1) * 2.2;
    const h2 = fnv1a32(`w2:${w}`);
    vec[h2 & 127] += ((h2 & 128) ? 1 : -1) * 1.4;
    for (let g = 0; g < SYNONYM_GROUPS.length; g++) {
      if (SYNONYM_GROUPS[g].includes(w)) {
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

function testMemoryWriteClock(runtime) {
  const a = runtime.open();
  const b = runtime.open();
  const restored = runtime.open();
  const delta = (from, to) => from.buildSyncDelta(to.syncManifest());
  const valid = 1700000000000;
  try {
    a.enableWal(true);
    a.remember("dock", "r1", "room 4B", { validFromMs: valid });
    const original = delta(a, b);
    assert.equal(b.applySyncDelta(original).memories_inserted, 1);
    assert.notEqual(original.memories[0].ingested_at_ms, valid);
    let version = original.memories[0].ingested_at_ms;
    for (const time of [valid, valid - 10000000]) {
      const content = time === valid ? "room 2A" : "room 2A corrected";
      a.remember("dock", "r1", content, { validFromMs: time });
      const correction = delta(a, b);
      assert.ok(correction.memories[0].ingested_at_ms > version);
      version = correction.memories[0].ingested_at_ms;
      assert.equal(b.applySyncDelta(correction).memories_updated, 1);
      const reverse = delta(b, a);
      assert.equal(reverse.memories.length, 0, "an applied correction is absent from the reverse page");
      assert.equal(a.applySyncDelta(reverse).memories_updated, 0);
      assert.equal(b.applySyncDelta(original).memories_updated, 0);
      for (const db of [a, b]) {
        const hit = db.recall("r1")[0];
        assert.equal(hit.content, content);
        assert.equal(hit.valid_from_ms, time);
      }
      const diff = a.prollyReconcileWith(b);
      assert.deepEqual(diff.missingOnLocal, []);
      assert.deepEqual(diff.missingOnRemote, []);
    }
    restored.applyWalBytes(a.exportWalBytes());
    assert.equal(restored.recall("r1")[0].content, "room 2A corrected");
    assert.equal(b.applySyncDelta(delta(restored, b)).memories_updated, 0);

    a.remember("pose", "r2", "home", { validFromMs: 4000000000000 });
    b.applySyncDelta(delta(a, b));
    b.remember("pose", "r2", "station 3");
    assert.equal(a.applySyncDelta(delta(b, a)).memories_updated, 1);
    assert.equal(b.applySyncDelta(delta(a, b)).memories_updated, 0);
    for (const db of [a, b]) {
      assert.equal(db.recall("r2")[0].content, "station 3");
      assert.equal(db.recall("r2")[0].valid_from_ms, 0);
    }
  } finally {
    restored.close();
    b.close();
    a.close();
  }
}

// In-memory stand-in for the OPFS calls the SDK makes. A missing file throws NotFoundError,
// getFileHandle(name, { create: true }) creates an empty file, and a writable stream stages its
// bytes and replaces the file only on close(), so an aborted or unclosed stream leaves the
// committed bytes as they were. It models the API shape only, not browser durability.
function createOpfsStub() {
  const files = new Map();
  const counters = { writablesOpened: 0, aborts: 0 };
  let nextWriteError = null;
  const notFound = (name) => new DOMException(`file not found: ${name}`, "NotFoundError");
  const copyBytes = (data) => {
    if (data instanceof ArrayBuffer) return new Uint8Array(data.slice(0));
    if (ArrayBuffer.isView(data)) {
      return new Uint8Array(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
    }
    throw new TypeError("OPFS stub accepts only binary writes");
  };
  const fileHandle = (name) => ({
    kind: "file",
    name,
    async getFile() {
      const committed = files.get(name);
      if (committed === undefined) throw notFound(name);
      const snapshot = new Uint8Array(committed);
      return { size: snapshot.length, arrayBuffer: async () => snapshot.buffer };
    },
    async createWritable() {
      counters.writablesOpened += 1;
      let staged = new Uint8Array(0);
      let state = "open";
      return {
        async write(data) {
          if (state !== "open") throw new TypeError("writable stream is not open");
          if (nextWriteError !== null) {
            const err = nextWriteError;
            nextWriteError = null;
            throw err;
          }
          const chunk = copyBytes(data);
          const grown = new Uint8Array(staged.length + chunk.length);
          grown.set(staged, 0);
          grown.set(chunk, staged.length);
          staged = grown;
        },
        async close() {
          if (state !== "open") throw new TypeError("writable stream is not open");
          state = "closed";
          files.set(name, staged);
        },
        async abort() {
          state = "aborted";
          counters.aborts += 1;
        },
      };
    },
  });
  const root = {
    kind: "directory",
    name: "",
    async getFileHandle(name, { create = false } = {}) {
      if (!files.has(name)) {
        if (!create) throw notFound(name);
        files.set(name, new Uint8Array(0));
      }
      return fileHandle(name);
    },
  };
  return {
    files,
    counters,
    failNextWrite(err) {
      nextWriteError = err;
    },
    navigator: { storage: { getDirectory: async () => root } },
  };
}

// OPFS persistence through the stub. Every open passes null options. Page lifecycle listeners
// are recorded through stubbed globalThis.addEventListener/removeEventListener, so a background
// pagehide writer would register here and the pagehide checks below would see its write.
async function testOpfsPersistence(runtime) {
  const opfs = createOpfsStub();
  const file = "e2e-opfs.tedge";
  const walFile = `${file}.wal`;
  const listeners = [];
  const savedGlobals = new Map();
  for (const key of ["navigator", "addEventListener", "removeEventListener"]) {
    savedGlobals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
  }
  const setGlobal = (key, value) =>
    Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  const committed = (name) => {
    const bytes = opfs.files.get(name);
    assert.ok(bytes !== undefined, `OPFS file ${name} must exist`);
    return new Uint8Array(bytes);
  };
  const reopen = () => runtime.openFromOpfsWithWal(file, null);
  let ts = 1710000600000;
  const ingest = (db, id) => {
    ts += 1000;
    db.ingestSpan({ span_id: id, trace_id: "tr_opfs", name: "opfs.turn", output_text: `OPFS ${id}`, timestamp_ms: ts });
  };
  const spanIds = (db) => db.querySql("SELECT span_id FROM spans").rows.map((r) => r[0]).sort();
  const firePageHide = async () => {
    for (const { type, listener } of listeners.slice()) {
      if (type === "pagehide" && typeof listener === "function") {
        listener({ type: "pagehide", persisted: false });
      }
    }
    // A write a listener started would finish within the stub's microtasks, before this timer.
    await new Promise((resolve) => setTimeout(resolve, 0));
  };

  try {
    setGlobal("navigator", opfs.navigator);
    setGlobal("addEventListener", (type, listener) => {
      listeners.push({ type: String(type), listener });
    });
    setGlobal("removeEventListener", (type, listener) => {
      const i = listeners.findIndex((l) => l.type === String(type) && l.listener === listener);
      if (i >= 0) listeners.splice(i, 1);
    });

    // Session 1, fresh origin: no snapshot and no WAL file. Save the WAL, checkpoint, then the
    // page is hidden and torn down before saveToOpfs runs.
    const s1 = await reopen();
    assert.equal(s1.stats().spans, 0, "a missing snapshot must open an empty database");
    ingest(s1, "opfs_a");
    ingest(s1, "opfs_b");
    assert.ok((await s1.saveWalToOpfs(file)) > 5, "saveWalToOpfs must write both WAL frames");
    const walAB = committed(walFile);
    assert.equal(new TextDecoder().decode(walAB.subarray(0, 4)), "TEDW", "saved WAL magic must be TEDW");
    assert.equal(s1.checkpoint().wal_frames_cleared, 2);
    const openedBeforePageHide = opfs.counters.writablesOpened;
    await firePageHide();
    assert.equal(opfs.counters.writablesOpened, openedBeforePageHide, "pagehide must not start an OPFS write");
    assert.deepEqual(committed(walFile), walAB, "pagehide must not overwrite the saved WAL with the cleared buffer");
    assert.equal(s1.close(), undefined, "close() must stay synchronous and return nothing");
    assert.equal(opfs.files.has(file), false, "session 1 saved no snapshot");

    // Session 2: no snapshot, so the saved WAL alone restores both spans. Save a snapshot after
    // a checkpoint, then tear down before saveWalToOpfs, leaving the old WAL beside it.
    const s2 = await reopen();
    assert.deepEqual(spanIds(s2), ["opfs_a", "opfs_b"], "the saved WAL must restore both spans");
    assert.equal(s2.walStats().frames_since_checkpoint, 2, "both saved WAL frames must replay");
    assert.equal(s2.checkpoint().wal_frames_cleared, 2);
    assert.ok((await s2.saveToOpfs(file)) > 0, "saveToOpfs must write the snapshot");
    assert.deepEqual(committed(walFile), walAB, "the WAL beside the new snapshot is now stale");
    s2.close();

    // Session 3: snapshot plus stale WAL. Its frames are at or below the snapshot watermark.
    const s3 = await reopen();
    assert.deepEqual(spanIds(s3), ["opfs_a", "opfs_b"], "a stale WAL must not lose or duplicate spans");
    assert.equal(s3.stats().spans, 2, "a stale WAL must not duplicate spans");
    assert.equal(s3.walStats().frames_since_checkpoint, 0, "stale WAL frames must be skipped");
    ingest(s3, "opfs_c");
    assert.ok((await s3.saveWalToOpfs(file)) > 5, "saveWalToOpfs must write the new frame");
    s3.close();

    // Session 4: the WAL written after the snapshot replays. Then the documented order
    // (checkpoint, snapshot, remaining WAL) and a failed WAL write followed by a retry.
    const s4 = await reopen();
    assert.deepEqual(spanIds(s4), ["opfs_a", "opfs_b", "opfs_c"], "the incremental WAL must replay");
    assert.equal(s4.walStats().frames_since_checkpoint, 1);
    ingest(s4, "opfs_d");
    assert.equal(s4.checkpoint().wal_frames_cleared, 2);
    assert.ok((await s4.saveToOpfs(file)) > 0, "saveToOpfs must write the snapshot");
    assert.equal(await s4.saveWalToOpfs(file), 0, "the WAL is empty right after a checkpoint");
    assert.equal(committed(walFile).length, 0);
    ingest(s4, "opfs_e");
    const abortsBefore = opfs.counters.aborts;
    opfs.failNextWrite(new DOMException("quota exceeded", "QuotaExceededError"));
    await assert.rejects(
      s4.saveWalToOpfs(file),
      (err) => err.name === "QuotaExceededError",
      "a failed OPFS write must reject to the caller"
    );
    assert.equal(opfs.counters.aborts, abortsBefore + 1, "a failed OPFS write must abort its stream");
    assert.equal(committed(walFile).length, 0, "a failed OPFS write must leave the committed WAL unchanged");
    assert.ok((await s4.saveWalToOpfs(file)) > 5, "a retry after the error must save the pending frame");
    assert.equal(s4.close(), undefined, "close() must stay synchronous and return nothing");

    // Session 5: snapshot through opfs_d plus the retried WAL frame.
    const s5 = await reopen();
    assert.deepEqual(spanIds(s5), ["opfs_a", "opfs_b", "opfs_c", "opfs_d", "opfs_e"]);
    assert.equal(s5.stats().spans, 5, "reopen must restore every saved span exactly once");
    assert.equal(s5.walStats().frames_since_checkpoint, 1);
    s5.close();

    // Session 6a: writes auto-flush to OPFS on the next event-loop tick while the page is still
    // alive (surviving reload even without pagehide or close()), and re-opening the same file
    // detaches the prior instance so stale handles never overwrite newer WAL bytes.
    const writeFlushFile = "e2e-opfs-autowrite.tedge";
    const s6w = await runtime.openFromOpfsWithWal(writeFlushFile, { autoFlushOnPageHide: false });
    ingest(s6w, "opfs_auto_write_1");
    await new Promise((resolve) => setTimeout(resolve, 10));
    const s6wReopen = await runtime.openFromOpfsWithWal(writeFlushFile, null);
    assert.deepEqual(
      spanIds(s6wReopen),
      ["opfs_auto_write_1"],
      "writes must auto-flush to OPFS before reload even when pagehide/close do not fire"
    );
    ingest(s6wReopen, "opfs_auto_write_2");
    await new Promise((resolve) => setTimeout(resolve, 10));
    // Closing the superseded older handle (s6w) MUST NOT overwrite s6wReopen's newer WAL.
    s6w.close();
    await firePageHide();
    const s6wVerify = await runtime.openFromOpfsWithWal(writeFlushFile, null);
    assert.deepEqual(
      spanIds(s6wVerify),
      ["opfs_auto_write_1", "opfs_auto_write_2"],
      "closing a superseded handle must not clobber the newer instance's WAL"
    );
    s6wReopen.close();
    s6wVerify.close();

    // Session 6b: uncommitted WAL frames flush automatically on pagehide and close() even when
    // write-triggered auto-flush is disabled, surviving a reopen on the same origin.
    const autoFile = "e2e-opfs-autoflush.tedge";
    const s6 = await runtime.openFromOpfsWithWal(autoFile, { autoFlushOnWrite: false });
    ingest(s6, "opfs_auto_pagehide");
    await firePageHide();
    const s6Reopen = await runtime.openFromOpfsWithWal(autoFile, null);
    assert.deepEqual(
      spanIds(s6Reopen),
      ["opfs_auto_pagehide"],
      "uncommitted WAL frames must flush on pagehide and survive reload"
    );
    s6.close();
    s6Reopen.close();

    const closeFile = "e2e-opfs-autoclose.tedge";
    const s7 = await runtime.openFromOpfsWithWal(closeFile, {
      autoFlushOnWrite: false,
      autoFlushOnPageHide: false,
    });
    ingest(s7, "opfs_auto_close");
    assert.equal(s7.close(), undefined, "close() must stay synchronous while scheduling OPFS WAL flush");
    await new Promise((resolve) => setTimeout(resolve, 0));
    const s7Reopen = await runtime.openFromOpfsWithWal(closeFile, { autoFlushOnPageHide: false });
    assert.deepEqual(
      spanIds(s7Reopen),
      ["opfs_auto_close"],
      "uncommitted WAL frames must flush on close() and survive reopen"
    );
    s7Reopen.close();

    // Session 7: after checkpoint() before saveToOpfs() finishes, a post-checkpoint write followed
    // by pagehide or close() MUST NOT overwrite the previously saved pre-checkpoint WAL frames.
    const ckptFile = "e2e-opfs-ckpt-guard.tedge";
    const ckptWalFile = `${ckptFile}.wal`;
    const s8 = await runtime.openFromOpfsWithWal(ckptFile, null);
    ingest(s8, "ckpt_a");
    ingest(s8, "ckpt_b");
    assert.ok((await s8.saveWalToOpfs(ckptFile)) > 5);
    const savedAB = committed(ckptWalFile);
    assert.equal(s8.checkpoint().wal_frames_cleared, 2);
    ingest(s8, "ckpt_c_after_checkpoint");
    const opensBeforeGuard = opfs.counters.writablesOpened;
    await firePageHide();
    assert.equal(
      opfs.counters.writablesOpened,
      opensBeforeGuard,
      "pagehide after checkpoint() before saveToOpfs() must not overwrite saved WAL"
    );
    assert.deepEqual(
      committed(ckptWalFile),
      savedAB,
      "saved pre-checkpoint WAL [a,b] must remain intact after post-checkpoint write + pagehide"
    );
    assert.equal(s8.close(), undefined);
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.deepEqual(
      committed(ckptWalFile),
      savedAB,
      "close() after checkpoint() before saveToOpfs() must not overwrite saved pre-checkpoint WAL"
    );
    const s8Reopen = await runtime.openFromOpfsWithWal(ckptFile, null);
    assert.deepEqual(
      spanIds(s8Reopen),
      ["ckpt_a", "ckpt_b"],
      "reopen must still recover saved pre-checkpoint frames [a,b]"
    );
    s8Reopen.close();

    // An existing 0-byte snapshot, as left by a crash after getFileHandle({ create: true }).
    const emptyFile = "e2e-opfs-empty.tedge";
    opfs.files.set(emptyFile, new Uint8Array(0));
    const empty = await runtime.openFromOpfsWithWal(emptyFile, null);
    assert.equal(empty.stats().spans, 0, "a 0-byte snapshot must open an empty database");
    empty.close();
  } finally {
    for (const [key, desc] of savedGlobals) {
      if (desc) {
        Object.defineProperty(globalThis, key, desc);
      } else {
        delete globalThis[key];
      }
    }
  }
}

async function main() {
  const results = [];
  const tStart = performance.now();

  // ── 0. Load WASM_PATH (see header) & enforce size budget ──
  // Log the selected file and both sizes before either limit is enforced, so a
  // rejected input, or one chosen by TRAJECTDB_WASM_PATH over the argument, shows in the log.
  console.log(`WASM input ${WASM_PATH}`);
  const wasmBytes = new Uint8Array(await readFile(WASM_PATH));
  const gzipBytes = gzipSync(wasmBytes, { level: 9 });
  const measured = `raw=${wasmBytes.byteLength} B, gzip=${gzipBytes.byteLength} B`;
  console.log(`WASM size ${measured}`);
  assert.ok(
    wasmBytes.byteLength > 0 && wasmBytes.byteLength <= MAX_RAW_BYTES,
    `WASM raw size ${wasmBytes.byteLength} B must be <= ${MAX_RAW_BYTES} B (600 KiB); measured ${measured}`
  );
  assert.ok(
    gzipBytes.byteLength > 0 && gzipBytes.byteLength <= MAX_GZIP_BYTES,
    `WASM gzip size ${gzipBytes.byteLength} B must be <= ${MAX_GZIP_BYTES} B (215 KiB); measured ${measured}`
  );

  const runtime = await TrajectEdgeWasm.init(wasmBytes);
  assert.match(runtime.version, /-edge$/, `expected edge version suffix, got ${runtime.version}`);
  results.push(
    `[PASS] 0. WASM binary budget: raw=${wasmBytes.byteLength} B (${(wasmBytes.byteLength / 1024).toFixed(1)} KiB <= 600 KiB), ` +
    `gzip=${gzipBytes.byteLength} B (${(gzipBytes.byteLength / 1024).toFixed(1)} KiB <= 215 KiB), version=${runtime.version}`
  );

  testMemoryWriteClock(runtime);
  results.push("[PASS] Memory corrections, write clock, Prolly convergence and WAL replay");

  const db = runtime.open();
  db.enableWal(true);

  try {
    // ── 1. Multi-Turn Merkle-DAG Prefix Dedup & KV-Cache Bust Cliff Detection ──
    const messages = [{ role: "system", content: SYSTEM_PROMPT }];
    const models = ["claude-sonnet-4", "gpt-4.1", "gemini-2.5-pro"];
    let lastHead = "";

    for (let turn = 1; turn <= 20; turn++) {
      const role = turn % 3 === 1 ? "user" : turn % 3 === 2 ? "assistant" : "tool";
      const model = models[(turn - 1) % models.length];
      const isErr = turn === 7 || turn === 17;
      messages.push({
        role,
        content: `Turn ${turn} (${role}): auditing TrajectDB edge engine invariant #${turn} with deterministic CRC32C and BLAKE3 checks.`,
      });
      const res = db.ingestMessages("trace_e2e_coding", messages, {
        span_id: `sp_${String(turn).padStart(3, "0")}`,
        kind: role === "tool" ? "tool" : "llm",
        model,
        status: isErr ? "error" : "ok",
        error_message: isErr ? `Simulated tool retry error at turn ${turn}` : undefined,
        timestamp_ms: 1710000000000 + turn * 1000,
        latency_ms: 150 + turn * 20,
        input_tokens: 400 + turn * 180,
        output_tokens: 120 + turn * 10,
        cost_usd: 0.002 + turn * 0.0005,
      });
      lastHead = res.head_hash;
      if (turn >= 2) {
        assert.equal(res.reused_prefix_turns, turn, `turn ${turn} should reuse ${turn} prefix turns`);
        assert.ok(res.kv_cache_reuse_ratio > 0.5, `turn ${turn} reuse ratio should exceed 0.5`);
      }
    }

    // Verify lossless bit-exact conversation reconstruction
    const reconstructed = db.reconstructConversation(lastHead);
    assert.equal(reconstructed.length, messages.length, "reconstructed turn count must match exactly");
    for (let i = 0; i < messages.length; i++) {
      assert.equal(reconstructed[i].role, messages[i].role);
      assert.equal(reconstructed[i].content, messages[i].content);
    }

    const kvBeforeCliff = db.kvCacheStats();
    assert.ok(kvBeforeCliff.compression_dedup_ratio > 5.0, `expected Merkle dedup > 5x, got ${kvBeforeCliff.compression_dedup_ratio}`);
    assert.ok(kvBeforeCliff.kv_cache_reuse_ratio > 0.8, `expected KV reuse > 80%, got ${kvBeforeCliff.kv_cache_reuse_ratio}`);
    assert.equal(kvBeforeCliff.cache_bust_cliffs.length, 0, "no cliffs before system prompt mutation");

    // Trigger real system-prompt cache-bust cliff
    messages[0] = { role: "system", content: `[cache_bust_nonce=12345]\n${SYSTEM_PROMPT}` };
    messages.push({ role: "user", content: "Continue after accidental dynamic timestamp in system prompt." });
    const cliffRes = db.ingestMessages("trace_e2e_coding", messages, {
      span_id: "sp_021_cliff",
      model: "claude-sonnet-4",
      status: "ok",
      timestamp_ms: 1710000025000,
      latency_ms: 1250,
      input_tokens: 4800,
      output_tokens: 180,
      cost_usd: 0.021,
    });
    assert.equal(cliffRes.reused_prefix_turns, 0, "mutating turn-0 system prompt must bust entire prefix");
    assert.equal(cliffRes.kv_cache_reuse_ratio, 0, "KV reuse ratio must collapse to 0 on cliff");

    const kvAfterCliff = db.kvCacheStats();
    assert.equal(kvAfterCliff.cache_bust_cliffs.length, 1, "engine must record exactly 1 cache-bust cliff");
    assert.equal(kvAfterCliff.cache_bust_cliffs[0].span_id, "sp_021_cliff");
    assert.equal(kvAfterCliff.cache_bust_cliffs[0].current_reuse_ratio, 0);
    results.push(
      `[PASS] 1. Merkle prefix dedup & KV-cache cliff: 20-turn dedup=${kvBeforeCliff.compression_dedup_ratio.toFixed(2)}x, ` +
      `KV reuse=${(kvBeforeCliff.kv_cache_reuse_ratio * 100).toFixed(1)}%, cliff detected on sp_021_cliff (0% reuse)`
    );

    // ── 2. Universal 6-Modality Dedup (Blobs, Vectors, Frames, Sensors, Memories) ──
    const sharedPrefix = "TrajectDB FastCDC shared policy prefix block for content-defined chunking verification. ".repeat(64);
    const blobA = `${sharedPrefix}\nUnique revision A payload.`;
    const blobB = `${sharedPrefix}\nUnique revision B payload.`;
    const hA = db.putBlob(blobA);
    const hB = db.putBlob(blobB);
    const hA2 = db.putBlob(blobA);
    assert.equal(hA, hA2, "identical blobs must map to identical BLAKE3 hash");
    assert.equal(new TextDecoder().decode(db.getBlob(hA)), blobA, "blob A roundtrip must be bit-exact");
    assert.equal(new TextDecoder().decode(db.getBlob(hB)), blobB, "blob B roundtrip must be bit-exact");

    const ragDocs = [
      { id: "doc_merkle_kv", ns: "arch", text: "BLAKE3 Merkle-DAG prefix dedup prevents quadratic prompt bloat and catches KV-cache bust cliffs." },
      { id: "doc_wal_crash", ns: "storage", text: "CRC32C micro-WAL TEDW frames support torn-tail crash recovery and idempotent EDGE_VERSION=2 checkpoints." },
      { id: "doc_robotics_imu", ns: "robotics", text: "High-frequency robotics IMU joint torque telemetry compresses tightly with XOR and RLE encoding." },
      { id: "doc_hybrid_rrf", ns: "search", text: "Hybrid BM25 and 128d SQ8 vector search with 1-bit Hamming prefilter fuses rankings via RRF." },
    ];
    for (const d of ragDocs) {
      const vec = embed128(d.text);
      db.upsertVector(d.id, vec, { namespace: d.ns, text: d.text, metadata: { ns: d.ns } });
      // Also store a replica vector with identical embedding to exercise vector-pool dedup
      db.upsertVector(`${d.id}_mirror`, vec, { namespace: `${d.ns}_cache`, text: `Mirror: ${d.text}` });
    }

    // Camera frames: 64x64 RGBA8 keyframe + 11 small-motion XOR delta frames
    const width = 64, height = 64;
    const frameBuf = new Uint8Array(width * height * 4);
    for (let i = 0; i < frameBuf.length; i += 4) {
      frameBuf[i] = (i >> 2) & 255;
      frameBuf[i + 1] = 64;
      frameBuf[i + 2] = 128;
      frameBuf[i + 3] = 255;
    }
    let prevFrameHash = db.putFrame(frameBuf, { width, height, format: "rgba8" });
    const currFrame = frameBuf.slice();
    for (let f = 1; f <= 11; f++) {
      for (let k = 0; k < 200; k++) currFrame[f * 64 + k] = (currFrame[f * 64 + k] ^ 0x5a) & 255;
      prevFrameHash = db.putFrame(currFrame, { prevFrameHash, width, height, format: "rgba8" });
    }
    const decodedFrame = db.getFrame(prevFrameHash);
    assert.deepEqual(decodedFrame, currFrame, "XOR-delta camera frame reconstruction must be bit-exact");

    // Robotics sensors: 40 frames x 16 DoF float32
    for (let step = 0; step < 40; step++) {
      const vals = new Float32Array(16);
      for (let j = 0; j < 16; j++) vals[j] = Number((Math.sin(Math.floor(step / 4) * 0.2 + j * 0.3)).toFixed(3));
      db.ingestSensorFrame("ep_e2e_arm", 1710000000000 + step * 20, step % 2 === 0 ? "joint_pos" : "imu_accel", vals);
    }

    // Bi-temporal cognitive memories + invalidation + 1-hop graph edges
    db.remember("mem_runtime_old", "agent_architect", "Deployment runtime target is cloud-only ClickHouse cluster.", {
      embedding: embed128("deployment runtime target cloud clickhouse"),
      validFromMs: 1000,
      importance: 0.7,
    });
    db.remember("mem_runtime_new", "agent_architect", "Deployment runtime target migrated to TrajectDB WASM + OPFS micro-WAL.", {
      embedding: embed128("deployment runtime target trajectdb wasm opfs wal"),
      validFromMs: 2200,
      importance: 0.95,
    });
    db.remember("mem_sync_rule", "agent_architect", "Edge sync transmits only missing BLAKE3 LZ4 chunks.", {
      embedding: embed128("edge sync blake3 lz4 chunks"),
      validFromMs: 1200,
      importance: 0.85,
    });
    assert.equal(db.invalidateMemory("mem_runtime_old", 2200), true);
    db.addMemoryEdge("mem_runtime_new", "supersedes", "mem_runtime_old");
    db.addMemoryEdge("mem_runtime_new", "depends_on", "mem_sync_rule");

    const dedup = db.dedupStats();
    assert.ok(dedup.unique_chunks < dedup.total_chunk_refs, "FastCDC chunk pool must deduplicate repeated chunks");
    assert.ok(dedup.unique_vectors < dedup.total_vector_refs, "Vector pool must deduplicate identical embeddings");
    assert.ok(dedup.vector_stored_bytes < dedup.vector_logical_bytes, "SQ8 quantization must reduce vector storage");
    assert.ok(dedup.frame_stored_bytes < dedup.frame_logical_bytes, "XOR+LZ4 must compress camera frames");
    assert.ok(dedup.sensor_stored_bytes < dedup.sensor_logical_bytes, "XOR+RLE must compress robotics sensors");
    assert.ok(dedup.dedup_ratio > 2.5, `Universal dedup ratio must exceed 2.5x, got ${dedup.dedup_ratio}`);
    results.push(
      `[PASS] 2. Universal 6-modality dedup: overall=${dedup.dedup_ratio.toFixed(2)}x ` +
      `(${dedup.logical_bytes_total} B -> ${dedup.stored_bytes_total} B), ` +
      `chunks=${dedup.unique_chunks}/${dedup.total_chunk_refs}, vecs=${dedup.unique_vectors}/${dedup.total_vector_refs}, ` +
      `frames=${dedup.frames_stored} (${(dedup.frame_logical_bytes / dedup.frame_stored_bytes).toFixed(1)}x), ` +
      `sensors=${dedup.sensor_frames_stored} (${(dedup.sensor_logical_bytes / dedup.sensor_stored_bytes).toFixed(1)}x)`
    );

    // ── 3. Embedded SQL Queries ──
    const qGroup = db.querySql(
      "SELECT model, COUNT(*) AS spans, AVG(latency_ms) AS avg_ms, SUM(input_tokens) AS in_toks FROM spans GROUP BY model ORDER BY spans DESC"
    );
    assert.equal(qGroup.row_count, 3, "expected 3 distinct models in GROUP BY");
    const totalSpansFromSql = qGroup.rows.reduce((acc, r) => acc + Number(r[1]), 0);
    assert.equal(totalSpansFromSql, 21, "GROUP BY model sum must equal 21 ingested spans");

    const qErr = db.querySql("SELECT span_id, status, error_message FROM spans WHERE status = 'error'");
    assert.equal(qErr.row_count, 2, "expected exactly 2 error spans");

    const qKv = db.querySql("SELECT * FROM kv_cache");
    assert.equal(qKv.row_count, 1);
    const qSensors = db.querySql("SELECT modality, COUNT(*) AS frames FROM sensors GROUP BY modality");
    assert.equal(qSensors.row_count, 2, "expected 2 sensor modalities");
    const qActiveMems = db.querySql("SELECT id FROM memories WHERE active = true");
    assert.equal(qActiveMems.row_count, 2, "expected 2 active memories after invalidating mem_runtime_old");
    results.push(
      `[PASS] 3. Embedded SQL: GROUP BY model (${qGroup.row_count} groups, ${totalSpansFromSql} spans), ` +
      `WHERE status='error' (${qErr.row_count} rows), sensors (${qSensors.row_count} modalities), active memories (${qActiveMems.row_count})`
    );

    // ── 4. Hybrid BM25 + Vector RRF Search & Bi-Temporal Memory Recall ──
    const hHits = db.hybridSearch("merkle prefix kv-cache dedup", {
      vector: embed128("merkle prefix kv-cache dedup"),
      topK: 5,
    });
    assert.ok(hHits.length >= 1, "hybridSearch must return hits");
    assert.ok(
      hHits[0].id.startsWith("doc_merkle_kv"),
      `top hybrid hit should be doc_merkle_kv*, got ${hHits[0].id}`
    );

    const vHits = db.searchVectors(embed128("robotics imu joint torque telemetry"), { topK: 4, metric: "cosine" });
    assert.ok(vHits.length >= 1 && vHits[0].id.startsWith("doc_robotics_imu"), `expected doc_robotics_imu*, got ${vHits[0]?.id}`);

    const memPast = db.recall("agent_architect", "deployment runtime target", {
      vector: embed128("deployment runtime target"),
      asOfMs: 1500,
      topK: 5,
    });
    const pastIds = memPast.map((m) => m.id);
    assert.ok(pastIds.includes("mem_runtime_old"), "t=1500 recall must include mem_runtime_old");
    assert.ok(!pastIds.includes("mem_runtime_new"), "t=1500 recall must NOT include future mem_runtime_new");

    const memNow = db.recall("agent_architect", "deployment runtime target", {
      vector: embed128("deployment runtime target"),
      asOfMs: 2800,
      topK: 5,
    });
    const nowIds = memNow.map((m) => m.id);
    assert.ok(nowIds.includes("mem_runtime_new"), "t=2800 recall must include mem_runtime_new");
    assert.ok(!nowIds.includes("mem_runtime_old"), "t=2800 recall must exclude invalidated mem_runtime_old");
    const newMemHit = memNow.find((m) => m.id === "mem_runtime_new");
    assert.ok(newMemHit.neighbors.length >= 2, "1-hop knowledge graph neighbors must be attached on recall");
    results.push(
      `[PASS] 4. Hybrid RRF & Bi-Temporal Memory: top_hybrid=${hHits[0].id} (${hHits[0].score.toFixed(4)}), ` +
      `top_vec=${vHits[0].id}, recall(t=1500)=[${pastIds.join(",")}], recall(t=2800)=[${nowIds.join(",")}] (${newMemHit.neighbors.length} graph edges)`
    );

    // ── 5. .tedge.wal Incremental Frames + Torn-Tail Crash Recovery + EDGE_VERSION=2 Idempotent Checkpoint ──
    const ckptBase = db.checkpoint();
    assert.equal(ckptBase.ok, true);
    const baselineSnap = db.saveBytes();
    assert.equal(baselineSnap[4], 2, "saved .tedge snapshot must encode EDGE_VERSION=2");
    const baselineSpans = db.stats().spans;

    // Append 5 uncommitted WAL turns
    for (let i = 1; i <= 5; i++) {
      messages.push({ role: i % 2 === 1 ? "user" : "assistant", content: `Uncommitted WAL frame turn #${i}` });
      db.ingestMessages("trace_e2e_coding", messages, {
        span_id: `sp_wal_${i}`,
        model: "claude-sonnet-4",
        timestamp_ms: 1710000050000 + i * 100,
        latency_ms: 210,
      });
    }
    const walBeforeCrash = db.walStats();
    assert.equal(walBeforeCrash.frames_since_checkpoint, 5, "expected 5 uncommitted WAL frames");

    const exportedWal = db.exportWalBytes();
    assert.equal(new TextDecoder().decode(exportedWal.subarray(0, 4)), "TEDW", "WAL magic must be TEDW");
    assert.equal(exportedWal[4], 1, "WAL version must be 1");

    // Append 17 corrupt bytes simulating mid-frame power-loss torn tail
    const tornTail = new Uint8Array([0x54, 0x44, 0x57, 0x46, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    const tornWal = new Uint8Array(exportedWal.length + tornTail.length);
    tornWal.set(exportedWal, 0);
    tornWal.set(tornTail, exportedWal.length);

    // Simulate crash: recover from baselineSnap + tornWal in a brand-new instance
    const recovered = runtime.openBytes(baselineSnap);
    try {
      const replay = recovered.applyWalBytes(tornWal);
      assert.equal(replay.frames_replayed, 5, "all 5 committed WAL frames must replay cleanly");
      assert.equal(replay.truncated_tail_bytes, tornTail.length, "17-byte torn tail must be cleanly healed");
      assert.equal(recovered.stats().spans, baselineSpans + 5, "0 committed spans may be lost after crash recovery");

      // Checkpoint compacted state (EDGE_VERSION=2 watermark) and verify stale WAL replay is 100% idempotent!
      const ckptAfter = recovered.checkpoint();
      assert.equal(ckptAfter.ok, true);
      assert.equal(ckptAfter.wal_frames_cleared, 5);
      const compactedSnap = recovered.saveBytes();
      assert.equal(compactedSnap[4], 2, "compacted snapshot must keep EDGE_VERSION=2");

      const idempProbe = runtime.openBytes(compactedSnap);
      try {
        const staleReplay = idempProbe.applyWalBytes(exportedWal);
        assert.equal(staleReplay.frames_replayed, 0, "stale WAL frames <= checkpoint_wal_seq must be skipped idempotently");
        assert.equal(idempProbe.stats().spans, baselineSpans + 5, "0 duplicate spans on stale WAL replay");
      } finally {
        idempProbe.close();
      }
      results.push(
        `[PASS] 5. .tedge.wal crash recovery & EDGE_VERSION=2 checkpoint: ` +
        `replayed=${replay.frames_replayed}/5 frames, healed=${replay.truncated_tail_bytes} B torn tail, ` +
        `0 lost spans, stale replay after checkpoint=0 frames / 0 duplicates`
      );
    } finally {
      recovered.close();
    }
  } finally {
    db.close();
  }

  // ── 6. Two-Instance BLAKE3 Merkle Delta Sync (> 90% Bandwidth Reduction + Convergence) ──
  const edgeA = runtime.open();
  const edgeB = runtime.open();
  try {
    const syncMsgs = [{ role: "system", content: SYSTEM_PROMPT }];
    // Seed 18-turn shared base on Edge-A
    for (let i = 1; i <= 18; i++) {
      syncMsgs.push({
        role: i % 2 === 1 ? "user" : "assistant",
        content: `Fleet sync turn #${i}: executing deterministic offline edge verification pass ${i}.`,
      });
      edgeA.ingestMessages("trace_fleet_sync", syncMsgs, {
        span_id: `sync_sp_${String(i).padStart(3, "0")}`,
        model: "claude-sonnet-4",
        timestamp_ms: 1710000100000 + i * 500,
        latency_ms: 260,
        input_tokens: 900 + i * 120,
        output_tokens: 140,
      });
    }
    edgeA.remember("sync_mem_base", "fleet_node", "Initial calibration verified on Edge-A.", { validFromMs: 1000, importance: 0.8 });

    // Initial full sync Edge-A -> Edge-B
    const initDelta = edgeA.buildSyncDelta(edgeB.syncManifest());
    const initApply = edgeB.applySyncDelta(initDelta);
    assert.equal(initApply.ok, true);
    assert.equal(edgeB.stats().spans, 18);

    // Diverge Edge-A with 4 new turns + 1 new memory
    for (let i = 19; i <= 22; i++) {
      syncMsgs.push({
        role: i % 2 === 1 ? "user" : "assistant",
        content: `Incremental offline edge turn #${i}: only new LZ4 chunks should cross the network.`,
      });
      edgeA.ingestMessages("trace_fleet_sync", syncMsgs, {
        span_id: `sync_sp_${String(i).padStart(3, "0")}`,
        model: "claude-sonnet-4",
        timestamp_ms: 1710000100000 + i * 500,
        latency_ms: 240,
        input_tokens: 900 + i * 120,
        output_tokens: 130,
      });
    }
    edgeA.remember("sync_mem_new", "fleet_node", "Delta sync test memory appended on Edge-A.", { validFromMs: 2500, importance: 0.95 });

    // Compute incremental BLAKE3 Merkle delta
    const manifestB = edgeB.syncManifest();
    const delta = edgeA.buildSyncDelta(manifestB);
    const deltaBytes = Buffer.byteLength(JSON.stringify(delta), "utf8");
    const fullNdjsonBytes = Buffer.byteLength(edgeA.exportNdjson(), "utf8");
    const savedPct = (1 - deltaBytes / fullNdjsonBytes) * 100;

    assert.ok(
      savedPct > 90.0,
      `Expected > 90% bandwidth reduction from BLAKE3 Merkle delta sync, got ${savedPct.toFixed(2)}% (delta=${deltaBytes} B vs ndjson=${fullNdjsonBytes} B)`
    );

    const applyRes = edgeB.applySyncDelta(delta);
    assert.equal(applyRes.ok, true);
    assert.equal(applyRes.spans_inserted, 4);
    assert.equal(edgeB.stats().spans, edgeA.stats().spans, "Edge-A and Edge-B span counts must converge");
    assert.equal(edgeB.stats().memories, edgeA.stats().memories, "Edge-A and Edge-B memory counts must converge");

    // Verify bit-exact conversation convergence on latest Merkle head
    const headsA = edgeA.syncManifest().merkle_heads;
    const headsB = edgeB.syncManifest().merkle_heads;
    assert.deepEqual(headsB, headsA, "Edge-A and Edge-B Merkle heads must match identically");
    const latestHead = headsA[headsA.length - 1];
    assert.deepEqual(
      edgeB.reconstructConversation(latestHead),
      edgeA.reconstructConversation(latestHead),
      "Reconstructed conversations on Edge-A and Edge-B must match bit-for-bit"
    );

    // Verify re-applying the same delta is strictly idempotent
    const replayDelta = edgeB.applySyncDelta(delta);
    assert.equal(replayDelta.spans_inserted, 0);
    assert.equal(replayDelta.spans_skipped, 4);
    assert.equal(edgeB.stats().spans, 22);

    results.push(
      `[PASS] 6. BLAKE3 Merkle delta sync: delta=${deltaBytes} B vs full NDJSON=${fullNdjsonBytes} B ` +
      `(${savedPct.toFixed(2)}% bandwidth saved > 90%), chunks_inserted=${applyRes.chunks_inserted}, ` +
      `exact convergence=${edgeB.stats().spans} spans & identical Merkle heads`
    );
  } finally {
    edgeA.close();
    edgeB.close();
  }

  // ── 7. Content-Defined Prolly-Tree O(d log N) Reconciliation (Direct WASM C-ABI Exports) ──
  const prollyA = runtime.open();
  const prollyB = runtime.open();
  try {
    // Seed 1,000 shared spans across 20 sessions + shared memory on prollyA
    for (let s = 0; s < 20; s++) {
      const msgs = [{ role: "system", content: SYSTEM_PROMPT }];
      for (let t = 1; t <= 50; t++) {
        msgs.push({
          role: t % 2 === 1 ? "user" : "assistant",
          content: `Prolly session ${s} turn ${t}: deterministic edge reconciliation checkpoint.`,
        });
        prollyA.ingestMessages(`tr_prolly_${s}`, msgs, {
          span_id: `psp_${String(s).padStart(2, "0")}_${String(t).padStart(3, "0")}`,
          model: "phi-4-mini",
          timestamp_ms: 1710000200000 + s * 1000 + t,
          latency_ms: 42,
        });
      }
    }
    prollyA.remember("pmem_shared", "fleet", "Node running TrajectDB v1.7", {
      validFromMs: 1000,
      importance: 0.8,
    });

    // Initial full sync via Prolly-Tree
    const initReconcile = prollyA.prollyReconcileWith(prollyB);
    assert.ok(initReconcile.missingOnRemote.length > 2500, "initial prolly diff must find all keys");
    const initDelta = prollyA.buildSyncDeltaForKeys(initReconcile.missingOnRemote);
    assert.equal(prollyB.applySyncDelta(initDelta).spans_inserted, 1000);

    // 0-diff check must complete in exactly 1 round (O(1) root match!)
    const zeroDiff = prollyA.prollyReconcileWith(prollyB);
    assert.equal(zeroDiff.rounds, 1, "identical peers must reconcile in 1 round");
    assert.equal(zeroDiff.missingOnRemote.length, 0);
    assert.equal(zeroDiff.missingOnLocal.length, 0);

    // Diverge both peers: prollyA adds 3 spans + invalidates memory + adds new memory & edge; prollyB adds 2 spans
    for (let k = 1; k <= 3; k++) {
      prollyA.ingestSpan({
        span_id: `psp_a_new_${k}`,
        trace_id: "tr_prolly_a_delta",
        name: "edge.turn",
        output_text: `Edge-A offline turn ${k}`,
        timestamp_ms: 1710000300000 + k,
      });
    }
    assert.equal(prollyA.invalidateMemory("pmem_shared", 5000), true);
    prollyA.remember("pmem_v18", "fleet", "Node upgraded to TrajectDB v1.8 Prolly sync", {
      validFromMs: 5000,
      importance: 0.95,
    });
    prollyA.addMemoryEdge("pmem_v18", "supersedes", "pmem_shared");

    for (let k = 1; k <= 2; k++) {
      prollyB.ingestSpan({
        span_id: `psp_b_new_${k}`,
        trace_id: "tr_prolly_b_delta",
        name: "cloud.audit",
        output_text: `Cloud-B audit turn ${k}`,
        timestamp_ms: 1710000400000 + k,
      });
    }

    const diff = prollyA.prollyReconcileWith(prollyB);
    const fullManifestBytes = Buffer.byteLength(JSON.stringify(prollyA.syncManifest()), "utf8");
    const summaryA = prollyA.prollySyncSummary();
    const summaryBytes = Buffer.byteLength(JSON.stringify(summaryA), "utf8");

    assert.ok(diff.missingOnRemote.includes("span:psp_a_new_3"), "prolly diff must detect Edge-A span");
    assert.ok(diff.missingOnRemote.includes("mem:pmem_shared"), "prolly diff must detect invalidated LWW memory");
    assert.ok(diff.missingOnRemote.includes("mem:pmem_v18"), "prolly diff must detect new Edge-A memory");
    assert.ok(diff.missingOnLocal.includes("span:psp_b_new_2"), "prolly diff must detect Cloud-B span");
    assert.ok(
      diff.handshakeJsonBytes < fullManifestBytes * 0.5,
      `Prolly handshake (${diff.handshakeJsonBytes} B) should be well below full manifest (${fullManifestBytes} B)`
    );

    // Apply bidirectional exact deltas from `buildSyncDeltaForKeys`
    const dAtoB = prollyA.buildSyncDeltaForKeys(diff.missingOnRemote);
    const dBtoA = prollyB.buildSyncDeltaForKeys(diff.missingOnLocal);
    const appB = prollyB.applySyncDelta(dAtoB);
    const appA = prollyA.applySyncDelta(dBtoA);
    assert.equal(appB.spans_inserted, 3);
    assert.equal(appB.memories_updated, 1);
    assert.equal(appB.memories_inserted, 1);
    assert.equal(appB.edges_inserted, 1);
    assert.equal(appA.spans_inserted, 2);

    // Verify exact Prolly root-hash convergence (O(1) 1-round check)
    const after = prollyA.prollyReconcileWith(prollyB);
    assert.equal(after.rounds, 1);
    assert.equal(after.missingOnRemote.length, 0);
    assert.equal(after.missingOnLocal.length, 0);
    assert.equal(prollyA.prollySyncSummary().root_hash, prollyB.prollySyncSummary().root_hash);

    // Duplicate span_id must preserve first-seen key order and converge in 1 round!
    prollyA.ingestSpan({
      span_id: "dup_span_rt5_2",
      trace_id: "tr_dup",
      name: "first",
      output_text: "first-seen-payload",
      timestamp_ms: 1710000500001,
    });
    prollyA.ingestSpan({
      span_id: "dup_span_rt5_2",
      trace_id: "tr_dup",
      name: "second",
      output_text: "second-duplicate-payload",
      timestamp_ms: 1710000500002,
    });
    const dupDiff = prollyA.prollyReconcileWith(prollyB);
    assert.ok(dupDiff.missingOnRemote.includes("span:dup_span_rt5_2"));
    prollyB.applySyncDelta(prollyA.buildSyncDeltaForKeys(dupDiff.missingOnRemote));
    const dupAfter = prollyA.prollyReconcileWith(prollyB);
    assert.equal(dupAfter.rounds, 1, "duplicate span_id Prolly trees must converge in 1 round");
    assert.equal(dupAfter.missingOnRemote.length, 0);
    assert.equal(dupAfter.missingOnLocal.length, 0);
    assert.equal(prollyA.prollySyncSummary().root_hash, prollyB.prollySyncSummary().root_hash);

    results.push(
      `[PASS] 7. Prolly-Tree O(d log N) reconciliation: items=${summaryA.total_items}, height=${summaryA.height}, ` +
      `summary=${summaryBytes} B, handshake=${diff.handshakeJsonBytes} B vs manifest=${fullManifestBytes} B ` +
      `(${((1 - diff.handshakeJsonBytes / fullManifestBytes) * 100).toFixed(1)}% smaller, ${diff.rounds} rounds), ` +
      `exact root convergence (incl. duplicate span_id, post-sync rounds=1)`
    );
  } finally {
    prollyA.close();
    prollyB.close();
  }

  // ── 8. On-Device FWHT 4-Bit RaBitQ Vector Recall (>= 0.97 Recall@10) & Speed ──
  const rqDb = runtime.open();
  try {
    const N = 600;
    const D = 128;
    const CLUSTERS = 15;
    let seed = 0x517cc1b7;
    const nextRand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return (seed / 0xffffffff) * 2 - 1;
    };
    const centers = Array.from({ length: CLUSTERS }, () =>
      Float32Array.from({ length: D }, () => nextRand())
    );
    const rawVecs = [];
    for (let i = 0; i < N; i++) {
      const c = centers[i % CLUSTERS];
      const v = new Float32Array(D);
      let normSq = 0;
      for (let j = 0; j < D; j++) {
        v[j] = c[j] + 0.35 * nextRand();
        normSq += v[j] * v[j];
      }
      const id = `rq_${String(i).padStart(4, "0")}`;
      rqDb.upsertVector(id, v, { namespace: "rq4" });
      rawVecs.push({ id, v, norm: Math.sqrt(normSq) });
    }

    const queries = Array.from({ length: 12 }, (_, qi) => {
      const c = centers[qi % CLUSTERS];
      const q = new Float32Array(D);
      let normSq = 0;
      for (let j = 0; j < D; j++) {
        q[j] = c[j] + 0.35 * nextRand();
        normSq += q[j] * q[j];
      }
      return { q, norm: Math.sqrt(normSq) };
    });

    const evalRecall = (inst) => {
      let recSum = 0;
      const t0 = performance.now();
      for (const { q, norm: qn } of queries) {
        const exact = rawVecs
          .map(({ id, v, norm: vn }) => {
            let dot = 0;
            for (let j = 0; j < D; j++) dot += v[j] * q[j];
            return { id, sc: dot / (vn * qn) };
          })
          .sort((a, b) => b.sc - a.sc || a.id.localeCompare(b.id));
        const truth = new Set(exact.slice(0, 10).map((x) => x.id));
        const hits = inst.searchVectorsRabitq4(q, { namespace: "rq4", topK: 10, metric: "cosine" });
        const overlap = hits.filter((h) => truth.has(h.id)).length;
        recSum += overlap / 10;
      }
      const avgMs = (performance.now() - t0) / queries.length;
      return { recall: recSum / queries.length, avgMs };
    };

    const direct = evalRecall(rqDb);
    assert.ok(
      direct.recall >= 0.97,
      `Expected FWHT 4-bit RaBitQ Recall@10 >= 0.97, got ${direct.recall.toFixed(4)}`
    );

    // Also verify automatic RaBitQ4 prefilter in `searchVectors` AND `.tedge` reload preservation!
    const autoTop = rqDb.searchVectors(queries[0].q, { namespace: "rq4", topK: 10 });
    assert.equal(autoTop.length, 10);
    const snap = rqDb.saveBytes();
    const reloaded = runtime.openBytes(snap);
    try {
      const afterReload = evalRecall(reloaded);
      assert.ok(
        afterReload.recall >= 0.97,
        `Expected reloaded FWHT 4-bit RaBitQ Recall@10 >= 0.97, got ${afterReload.recall.toFixed(4)}`
      );
      results.push(
        `[PASS] 8. On-Device FWHT 4-Bit RaBitQ (${N}x${D}d): Recall@10=${(direct.recall * 100).toFixed(1)}% ` +
        `(reloaded=${(afterReload.recall * 100).toFixed(1)}% >= 97%), avg=${direct.avgMs.toFixed(2)} ms/query in WASM`
      );
    } finally {
      reloaded.close();
    }
  } finally {
    rqDb.close();
  }

  // ── 9. Encrypted .tedge (TEDE v1) & .tedge.wal (TEWE v1) XChaCha20-Poly1305 in WASM ──
  const encDb = runtime.open();
  try {
    assert.equal(encDb.isEncrypted(), false, "fresh DB must start unencrypted");
    const keyHex = "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef";
    const wrongKeyHex = "ffeeddccbbaa99887766554433221100fedcba9876543210fedcba9876543210";
    encDb.setEncryptionKeyHex(keyHex);
    assert.equal(encDb.isEncrypted(), true, "isEncrypted() must return true after setEncryptionKeyHex");

    const promptCanary = "WASM_CANARY_SECRET_PROMPT_XCHACHA20_9911";
    const memoryCanary = "WASM_CANARY_SECRET_MEMORY_POLY1305_8822";
    const vectorCanary = "WASM_CANARY_SECRET_VECTOR_EMBED_7733";
    const blobCanary = "WASM_CANARY_SECRET_BLOB_TEDE_6644";

    const msgRes = encDb.ingestMessages(
      "trace_wasm_secret",
      [
        { role: "system", content: "Confidential browser edge assistant." },
        { role: "user", content: promptCanary },
      ],
      { span_id: "sp_wasm_enc_1", model: "local-wasm-enc", timestamp_ms: 1710000900000 }
    );
    encDb.remember("mem_wasm_enc_1", "vault_user", memoryCanary, {
      embedding: embed128("confidential vault secret memory"),
      validFromMs: 1000,
      importance: 0.99,
    });
    const secretVec = embed128("confidential browser vector payload");
    encDb.upsertVector("vec_wasm_enc_1", secretVec, {
      namespace: "vault",
      text: vectorCanary,
      metadata: { classification: "secret" },
    });
    const secretBlobHash = encDb.putBlob(blobCanary);

    // Export twice -> verify TEDE v1 header, distinct 192-bit nonces, and ZERO plaintext canary leak
    const sealed1 = encDb.exportSnapshot();
    const sealed2 = encDb.exportSnapshot();
    assert.equal(new TextDecoder().decode(sealed1.subarray(0, 4)), "TEDE", "encrypted snapshot magic must be TEDE");
    const hdrView = new DataView(sealed1.buffer, sealed1.byteOffset, sealed1.byteLength);
    assert.equal(hdrView.getUint16(4, true), 1, "TEDE version must be 1");
    assert.equal(hdrView.getUint16(6, true), 0, "TEDE flags must be 0");
    assert.notDeepEqual(sealed1.subarray(8, 32), sealed2.subarray(8, 32), "every exportSnapshot must use a unique 192-bit nonce");
    assert.notDeepEqual(sealed1.subarray(32), sealed2.subarray(32), "IND-CPA ciphertexts must differ across exports");

    const sealedBuf = Buffer.from(sealed1);
    for (const canary of [promptCanary, memoryCanary, vectorCanary, blobCanary, "vault_user", "trace_wasm_secret"]) {
      assert.equal(
        sealedBuf.includes(Buffer.from(canary, "utf8")),
        false,
        `encrypted TEDE snapshot MUST NOT contain plaintext canary '${canary}'`
      );
    }

    // Fail closed without key
    assert.throws(
      () => runtime.openBytes(sealed1),
      /encryption key/i,
      "opening TEDE without key via openBytes must fail closed"
    );
    assert.throws(
      () => TrajectEdgeDb.fromSnapshot(sealed1),
      /encryption key/i,
      "opening TEDE without key via TrajectEdgeDb.fromSnapshot must fail closed"
    );

    // Fail closed with wrong key or empty-string encryptionKeyHex (never downgrade to plaintext!)
    assert.throws(
      () => TrajectEdgeDb.fromSnapshot(sealed1, { encryptionKeyHex: wrongKeyHex }),
      /tag mismatch|authentication|wrong key/i,
      "opening TEDE with wrong key must fail closed"
    );
    assert.throws(
      () => TrajectEdgeDb.fromSnapshot(sealed1, { encryptionKeyHex: "" }),
      /64 hex|encryption key/i,
      "opening TEDE with empty-string encryptionKeyHex must fail closed"
    );
    const plainCheckDb = runtime.open();
    try {
      plainCheckDb.putBlob("plaintext-downgrade-check");
      const plainCheckSnap = plainCheckDb.saveBytes();
      assert.throws(
        () => runtime.openBytes(plainCheckSnap, { encryptionKeyHex: "" }),
        /64 hex|encryption key/i,
        "openBytes with { encryptionKeyHex: '' } must fail closed and never silently open plaintext"
      );
    } finally {
      plainCheckDb.close();
    }

    // Fail closed on 1-bit flip in header, nonce, ciphertext, or Poly1305 tag
    for (const flipIdx of [4, 8, 24, 32, Math.floor(sealed1.length / 2), sealed1.length - 1]) {
      const tampered = sealed1.slice();
      tampered[flipIdx] ^= 0x01;
      assert.throws(
        () => TrajectEdgeDb.fromSnapshot(tampered, { encryptionKeyHex: keyHex }),
        `1-bit flip at offset ${flipIdx} in TEDE snapshot must fail closed`
      );
    }

    // Open with right key -> restores 100% of turns, memories, vectors, and blobs!
    const restoredEnc = TrajectEdgeDb.fromSnapshot(sealed1, { encryptionKeyHex: keyHex });
    try {
      assert.equal(restoredEnc.isEncrypted(), true, "restored encrypted DB must retain encryption state");
      const convo = restoredEnc.reconstructConversation(msgRes.head_hash);
      assert.equal(convo.length, 2);
      assert.equal(convo[1].content, promptCanary);

      const mems = restoredEnc.recall("vault_user", memoryCanary, { asOfMs: 2000, topK: 3 });
      assert.equal(mems.length, 1);
      assert.equal(mems[0].content, memoryCanary);

      const vhits = restoredEnc.searchVectors(secretVec, { namespace: "vault", topK: 3 });
      assert.equal(vhits.length, 1);
      assert.equal(vhits[0].id, "vec_wasm_enc_1");
      assert.equal(vhits[0].text, vectorCanary);

      assert.equal(new TextDecoder().decode(restoredEnc.getBlob(secretBlobHash)), blobCanary);

      // Encrypted WAL (TEWE v1) in WASM: zero plaintext leak + fail closed + right-key replay
      restoredEnc.enableWal(true);
      const walCanary = "WASM_CANARY_WAL_TEWE_FRAME_5544";
      restoredEnc.remember("mem_wasm_wal_enc", "vault_user", walCanary, { validFromMs: 1500, importance: 0.9 });
      const encWal = restoredEnc.exportWalBytes();
      assert.equal(new TextDecoder().decode(encWal.subarray(0, 4)), "TEDW");
      assert.equal(new TextDecoder().decode(encWal.subarray(5, 9)), "TEWE", "encrypted WAL frames must use TEWE magic");
      assert.equal(Buffer.from(encWal).includes(Buffer.from(walCanary, "utf8")), false, "TEWE WAL must contain zero plaintext canary");

      // Unencrypted replay and tampered TEWE replay must fail closed
      const plainPeer = runtime.open();
      try {
        assert.throws(() => plainPeer.applyWalBytes(encWal), /encryption key/i);
      } finally {
        plainPeer.close();
      }
      const encPeer = TrajectEdgeDb.fromSnapshot(sealed1, { encryptionKeyHex: keyHex });
      try {
        const badWal = encWal.slice();
        badWal[badWal.length - 1] ^= 0x01;
        assert.throws(() => encPeer.applyWalBytes(badWal), /tag mismatch|authentication|tamper/i);

        const rep = encPeer.applyWalBytes(encWal);
        assert.equal(rep.frames_replayed, 1);
        const wMems = encPeer.recall("vault_user", walCanary, { asOfMs: 2000, topK: 3 });
        assert.equal(wMems.length, 1);
        assert.equal(wMems[0].content, walCanary);
      } finally {
        encPeer.close();
      }

      // Passphrase KDF API in WASM (PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt)
      restoredEnc.setEncryptionPassphrase("wasm-correct-horse-battery", "wasm-salt-16byte");
      assert.equal(restoredEnc.isEncrypted(), true);
      const passSnap = restoredEnc.exportSnapshot();
      assert.equal(new TextDecoder().decode(passSnap.subarray(0, 4)), "TEDE");
      assert.equal(Buffer.from(passSnap).includes(Buffer.from(promptCanary, "utf8")), false);
    } finally {
      restoredEnc.close();
    }

    results.push(
      `[PASS] 9. Encrypted .tedge (TEDE v1) & .tedge.wal (TEWE v1) XChaCha20-Poly1305 in WASM: ` +
      `snapshot=${sealed1.byteLength} B (unique 192-bit nonces, 0 plaintext canaries), ` +
      `no-key/wrong-key/1-bit-flip fail closed, 100% turns/memories/vectors/blobs & TEWE WAL restored`
    );
  } finally {
    encDb.close();
  }

  // ── 10. Context-Compaction Rehydration & Dropped-Entity Forensics in WASM ──
  const compDb = runtime.open();
  const compPeer = runtime.open();
  try {
    const traceId = "trace_wasm_compaction_10";
    const t0 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "user",
      content: "Investigate E0597 and WalCommitError in src/storage/wal.rs:142 using config/prod.toml; never disable fsync.",
    });
    const t1 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "tool",
      tool_name: "fs_read",
      parent_hash: t0.turn_hash,
      content: "Timeout reached 500ms against https://api.trajectdb.dev/v1/ingest with HTTP 503 and mask 0x8000_0000.",
    });
    const t2 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "assistant",
      parent_hash: t1.turn_hash,
      content: "Proposed retry backoff in src/storage/wal.rs while preserving fsync durability.",
    });
    assert.equal(t0.kind, "turn");
    assert.equal(t0.turn_hash.length, 64);

    // Compaction Round 1: intentionally drops config/prod.toml, WalCommitError, 500ms, URL, constraint
    const s1 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "system",
      content: "Summary R1: fixed E0597 lifetime bug in src/storage/wal.rs.",
    });
    const e1 = compDb.recordCompaction({
      kind: "edge",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      compaction_seq: 1,
      pre_compaction_head: t2.turn_hash,
      compacted_turn_hashes: [t0.turn_hash, t1.turn_hash, t2.turn_hash],
      summary_node_hash: s1.turn_hash,
      strategy: "sliding_summary",
    });
    assert.equal(e1.kind, "edge");
    assert.equal(e1.compaction_seq, 1);

    // Post-round-1 turn + Nested Compaction Round 2 (compacts [s1, t3] into s2)
    const t3 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "user",
      parent_hash: s1.turn_hash,
      content: "Run cargo_test on src/storage/wal.rs after fixing E0597.",
      tool_name: "cargo_test",
    });
    const s2 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "system",
      content: "Summary R2: validated src/storage/wal.rs fix for E0597.",
    });
    const t4 = compDb.recordCompaction({
      kind: "turn",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      role: "assistant",
      parent_hash: s2.turn_hash,
      content: "All checks green; ready to ship patch.",
    });
    const e2 = compDb.recordCompaction({
      kind: "edge",
      trace_id: traceId,
      tenant_id: "acme-wasm",
      compaction_seq: 2,
      pre_compaction_head: t3.turn_hash,
      compacted_turn_hashes: [s1.turn_hash, t3.turn_hash],
      summary_node_hash: s2.turn_hash,
      post_compaction_first_hash: t4.turn_hash,
      strategy: "hierarchical_summary",
    });
    assert.equal(e2.compaction_seq, 2);

    // Verify all 3 rehydration modes directly via tdb_edge_compaction_rehydrate_json
    const exactView = compDb.rehydrateCompaction(traceId, "exact_llm");
    assert.equal(exactView.turns.length, 2, "exact_llm view must contain [s2, t4]");
    assert.equal(exactView.turns[0].turn_hash, s2.turn_hash);
    assert.equal(exactView.turns[1].turn_hash, t4.turn_hash);

    const fullView = compDb.rehydrateCompaction(traceId, "full_lossless");
    assert.equal(fullView.turns.length, 5, "full_lossless must expand nested DAG to all 5 raw turns");
    assert.equal(fullView.compactions_traversed, 2, "must traverse both nested compaction edges");
    assert.deepEqual(
      fullView.turns.map((t) => t.turn_hash),
      [t0.turn_hash, t1.turn_hash, t2.turn_hash, t3.turn_hash, t4.turn_hash]
    );
    assert.equal(fullView.blake3_digest.length, 64);

    const atTurn2 = compDb.rehydrateCompaction(traceId, "at_turn:2");
    assert.equal(atTurn2.turns.length, 3, "at_turn:2 must reconstruct turns 0..=2");
    assert.deepEqual(
      atTurn2.turns.map((t) => t.turn_hash),
      [t0.turn_hash, t1.turn_hash, t2.turn_hash]
    );

    // Verify dropped-entity forensics via tdb_edge_compaction_analyze_json
    const analysis = compDb.analyzeCompaction(traceId);
    assert.equal(analysis.compaction_count, 2);
    assert.ok(analysis.total_pre_entities >= 6, `expected >= 6 extracted entities, got ${analysis.total_pre_entities}`);
    assert.ok(analysis.entity_drop_rate > 0, "summary dropped critical entities, drop rate must be > 0");
    assert.ok(analysis.entity_retention_ratio < 1.0, "retention ratio must be < 1.0");
    const droppedVals = new Set(analysis.dropped_entities.map((e) => e.value.toLowerCase()));
    const preservedVals = new Set(analysis.preserved_entities.map((e) => e.value.toLowerCase()));
    assert.ok(droppedVals.has("config/prod.toml"), "dropped_entities must catch config/prod.toml");
    assert.ok(droppedVals.has("walcommiterror"), "dropped_entities must catch WalCommitError");
    assert.ok(
      droppedVals.has("https://api.trajectdb.dev/v1/ingest"),
      "dropped_entities must catch dropped API URL"
    );
    assert.ok(
      preservedVals.has("e0597") || preservedVals.has("src/storage/wal.rs"),
      "preserved_entities must include retained entities"
    );

    // Verify fail-closed cyclic edge rejection
    assert.throws(
      () =>
        compDb.recordCompaction({
          kind: "edge",
          trace_id: traceId,
          tenant_id: "acme-wasm",
          compaction_seq: 3,
          pre_compaction_head: s2.turn_hash,
          compacted_turn_hashes: [s2.turn_hash],
          summary_node_hash: s2.turn_hash,
        }),
      /self-referential|cyclic/i,
      "self-referential compaction edge must be rejected fail-closed"
    );

    // Verify Prolly-Tree compaction delta sync & .tedge snapshot roundtrip
    const prollyComp = compDb.compactionProllySummary();
    assert.ok(prollyComp.total_items >= 9, `expected >= 9 compaction Prolly items, got ${prollyComp.total_items}`);
    const deltaExp = compDb.exportCompactionDelta();
    assert.ok(deltaExp.bytes > 25 && deltaExp.data.byteLength === deltaExp.bytes);
    // compactionProllySummary().root_hash MUST match exportCompactionDelta().prolly_root_hash & analyzeCompaction().prolly_root_hash
    assert.equal(prollyComp.root_hash, deltaExp.prolly_root_hash, "compactionProllySummary().root_hash must equal exportCompactionDelta().prolly_root_hash");
    assert.equal(prollyComp.root_hash, analysis.prolly_root_hash, "compactionProllySummary().root_hash must equal analyzeCompaction().prolly_root_hash");
    const apply1 = compPeer.applyCompactionDelta(deltaExp.data);
    assert.equal(apply1.ok, true);
    assert.ok(apply1.merged_items > 0);
    assert.equal(apply1.prolly_root_hash, analysis.prolly_root_hash, "peer Prolly root must converge identically");
    const peerFull = compPeer.rehydrateCompaction(traceId, "full_lossless");
    assert.equal(peerFull.blake3_digest, fullView.blake3_digest, "peer lossless rehydration digest must match bit-for-bit");
    const apply2 = compPeer.applyCompactionDelta(deltaExp.data);
    assert.equal(apply2.merged_items, 0, "re-applying TECL compaction delta must be strictly idempotent");

    // exec_json compaction ops + micro-WAL crash recovery for compaction ledger
    const walCompDb = runtime.open();
    const walCompPeer = runtime.open();
    try {
      walCompDb.enableWal(true);
      const wt0 = walCompDb.exec({
        op: "compaction_record",
        kind: "turn",
        trace_id: "wal_comp_trace",
        tenant_id: "wal-t",
        role: "user",
        content: "Check src/storage/wal.rs error E0597",
      });
      const wt1 = walCompDb.exec({
        op: "compaction_record",
        kind: "turn",
        trace_id: "wal_comp_trace",
        tenant_id: "wal-t",
        parent_hash: wt0.turn_hash,
        role: "assistant",
        content: "Must never disable CRC32C checks on https://api.trajectdb.dev/v1/wal",
      });
      walCompDb.exec({
        op: "compaction_record",
        kind: "edge",
        trace_id: "wal_comp_trace",
        tenant_id: "wal-t",
        compaction_seq: 1,
        pre_compaction_head: wt1.turn_hash,
        compacted_turn_hashes: [wt0.turn_hash, wt1.turn_hash],
        summary_content: "Audited src/storage/wal.rs E0597",
      });
      const execReh = walCompDb.exec({
        op: "compaction_rehydrate",
        trace_id: "wal_comp_trace",
        tenant_id: "wal-t",
        mode: "full_lossless",
      });
      const execAn = walCompDb.exec({
        op: "compaction_analyze",
        trace_id: "wal_comp_trace",
        tenant_id: "wal-t",
      });
      assert.equal(execReh.turns.length, 2);
      assert.equal(execAn.compaction_count, 1);

      const compWalBytes = walCompDb.exportWalBytes();
      assert.ok(compWalBytes.byteLength > 20, "compaction mutations must emit micro-WAL frames");
      walCompPeer.applyWalBytes(compWalBytes);
      const walPeerReh = walCompPeer.rehydrateCompaction("wal_comp_trace", "full_lossless");
      assert.equal(walPeerReh.blake3_digest, execReh.blake3_digest, "WAL replay must restore compaction ledger bit-for-bit");
    } finally {
      walCompDb.close();
      walCompPeer.close();
    }

    // Verify compaction ledger survives .tedge snapshot reload
    const compSnap = compDb.saveBytes();
    const reloadedComp = runtime.openBytes(compSnap);
    try {
      const reloadedFull = reloadedComp.rehydrateCompaction(traceId, "full_lossless");
      assert.equal(reloadedFull.blake3_digest, fullView.blake3_digest);
    } finally {
      reloadedComp.close();
    }

    results.push(
      `[PASS] 10. Context-Compaction Rehydration & Forensics in WASM: exact_llm=${exactView.turns.length} turns -> ` +
      `full_lossless=${fullView.turns.length} turns (2 nested edges), at_turn:2=${atTurn2.turns.length} turns, ` +
      `dropped=${analysis.dropped_entities.length}/${analysis.total_pre_entities} entities, Prolly TECL sync & snapshot bit-exact`
    );
  } finally {
    compDb.close();
    compPeer.close();
  }

  // ── 11. Encrypted Shadow-Mode Flight-Recorder Trigger, Pre/Post Clip Capture & Priority LTE Queue in WASM ──
  const flightDb = runtime.open();
  try {
    const flightKeyHex = "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff";
    flightDb.setEncryptionKeyHex(flightKeyHex);
    assert.equal(flightDb.flightStats().encrypted, true, "DB encryption key must auto-propagate to flight recorder");

    flightDb.flightConfigure(256 * 1024, 15_000);
    const flightPolicyV2 = {
      policy_id: "wasm-veh-shadow",
      version: 2,
      fleet_id: "fleet-wasm-prod",
      vehicle_or_node_id: "vin-wasm-001",
      max_ring_bytes: 256 * 1024,
      max_ring_duration_ms: 15_000,
      rules: [
        {
          rule_id: "p0-steer-override",
          priority: 0,
          pre_trigger_ms: 4000,
          post_trigger_ms: 1500,
          cooldown_ms: 500,
          max_clips_per_hour: 20,
          condition: { type: "human_steering_override", min_torque_nm: 3.5 },
        },
        {
          rule_id: "p2-shadow-div",
          priority: 2,
          pre_trigger_ms: 4000,
          post_trigger_ms: 1500,
          cooldown_ms: 500,
          max_clips_per_hour: 20,
          condition: { type: "shadow_policy_divergence", min_l2: 0.75, consecutive_frames: 3 },
        },
      ],
    };
    const depV2 = flightDb.deployFlightPolicy(flightPolicyV2);
    assert.equal(depV2.ok, true);

    // Anti-rollback check: version <= 2 must fail closed; version 3 succeeds
    assert.throws(
      () => flightDb.deployFlightPolicy({ ...flightPolicyV2, version: 1 }),
      /anti-rollback|rejected/i,
      "policy version downgrade must fail closed"
    );
    assert.throws(
      () => flightDb.deployFlightPolicy({ ...flightPolicyV2, version: 2 }),
      /anti-rollback|rejected/i,
      "same policy version replay must fail closed"
    );
    assert.equal(flightDb.deployFlightPolicy({ ...flightPolicyV2, version: 3 }).ok, true);

    const flightCanary = "WASM_FLIGHT_CANARY_VIN_SECRET_7741";
    // Pre-trigger rolling frames
    for (let i = 0; i < 4; i++) {
      const r = flightDb.flightIngestFrame({
        timestamp_ms: 10_000 + i * 400,
        modality: i % 2 === 0 ? "camera:0" : "can_bus",
        payload_text: `pre-frame-${i}:${flightCanary}:${"X".repeat(120)}`,
        metrics: { steering_torque_nm: 0.4, shadow_l2_divergence: 0.12 },
      });
      assert.equal(r.triggered, false);
    }

    // Trigger P2 shadow-mode 3-frame divergence streak FIRST (t=12000, 12100, 12200)
    assert.equal(
      flightDb.flightIngestFrame({
        timestamp_ms: 12_000,
        modality: "shadow_policy_output",
        payload_text: `shadow-1:${flightCanary}`,
        metrics: { shadow_l2_divergence: 0.91 },
      }).triggered,
      false,
      "1/3 shadow divergence frame must not fire yet"
    );
    assert.equal(
      flightDb.flightIngestFrame({
        timestamp_ms: 12_100,
        modality: "shadow_policy_output",
        payload_text: `shadow-2:${flightCanary}`,
        metrics: { shadow_l2_divergence: 0.94 },
      }).triggered,
      false,
      "2/3 shadow divergence frame must not fire yet"
    );
    const p2Trig = flightDb.flightIngestFrame({
      timestamp_ms: 12_200,
      modality: "shadow_policy_output",
      payload_text: `shadow-3:${flightCanary}`,
      metrics: { shadow_l2_divergence: 0.97 },
    });
    assert.equal(p2Trig.triggered, true, "3/3 consecutive shadow divergence frames must fire P2 trigger");
    assert.equal(p2Trig.events[0].rule_id, "p2-shadow-div");
    assert.equal(p2Trig.events[0].priority, 2);

    // Post-trigger frames finalize P2 clip into priority upload queue (window_end = 12200 + 1500 = 13700)
    flightDb.flightIngestFrame({
      timestamp_ms: 13_000,
      modality: "camera:0",
      payload_text: `p2-post:${flightCanary}`,
      metrics: { shadow_l2_divergence: 0.1 },
    });
    const afterP2 = flightDb.flightIngestFrame({
      timestamp_ms: 14_500,
      modality: "can_bus",
      payload_text: `p2-close:${flightCanary}`,
      metrics: { shadow_l2_divergence: 0.05 },
    });
    assert.equal(afterP2.upload_queue_clips, 1, "P2 clip must freeze once post-trigger window closes");

    // Trigger P0 human steering override LATER (t=20000)
    const p0Trig = flightDb.flightIngestFrame({
      timestamp_ms: 20_000,
      modality: "can_bus",
      payload_text: `p0-disengage:${flightCanary}:${"Y".repeat(160)}`,
      metrics: { steering_torque_nm: 6.8 },
    });
    assert.equal(p0Trig.triggered, true);
    assert.equal(p0Trig.events[0].rule_id, "p0-steer-override");
    assert.equal(p0Trig.events[0].priority, 0);
    flightDb.flightIngestFrame({
      timestamp_ms: 20_500,
      modality: "camera:1",
      payload_text: `p0-post-cam:${flightCanary}`,
      metrics: { steering_torque_nm: 2.1 },
    });
    const flushed = flightDb.flightFlushClips();
    assert.equal(flushed.flushed_clips, 1, "flushing armed P0 clip must enqueue it");

    const fStats = flightDb.flightStats();
    assert.equal(fStats.clips_frozen, 2);
    assert.equal(fStats.clips_encrypted, 2);
    assert.equal(fStats.upload_queue_clips, 2);
    assert.equal(fStats.active_policy_version, 3);

    // Rejected rollback policy WITH config overrides must NOT wipe ring or upload queue,
    // and policy-ID bounce (wasm-veh-shadow v3 -> alt-policy v1 -> wasm-veh-shadow v3) must fail closed!
    const preRollbackRing = fStats.ring_frames_current;
    const preRollbackQueue = fStats.upload_queue_clips;
    assert.throws(
      () => flightDb.deployFlightPolicy({ ...flightPolicyV2, version: 2, max_ring_bytes: 16384 }),
      /anti-rollback|rejected/i,
      "rollback policy with config overrides must be rejected"
    );
    assert.equal(flightDb.flightStats().ring_frames_current, preRollbackRing, "rejected rollback must NOT wipe ring");
    assert.equal(flightDb.flightStats().upload_queue_clips, preRollbackQueue, "rejected rollback must NOT wipe upload queue");
    assert.equal(flightDb.flightStats().max_ring_bytes, 256 * 1024, "rejected rollback must NOT mutate config");

    // Bounce to alt policy v1, then try to bounce back to wasm-veh-shadow v3 (must fail closed!)
    assert.equal(
      flightDb.deployFlightPolicy({
        ...flightPolicyV2,
        policy_id: "alt-shadow-policy",
        version: 1,
      }).ok,
      true
    );
    assert.equal(flightDb.flightStats().ring_frames_current, preRollbackRing, "hot-deploy with config overrides must preserve ring");
    assert.equal(flightDb.flightStats().upload_queue_clips, preRollbackQueue, "hot-deploy with config overrides must preserve upload queue");
    assert.throws(
      () => flightDb.deployFlightPolicy({ ...flightPolicyV2, version: 3 }),
      /anti-rollback|rejected/i,
      "policy-ID bounce rollback to previously seen version 3 must fail closed"
    );

    // Byte-budgeted LTE drain: tight budget fits only 1 clip -> MUST drain P0 before older P2!
    const zeroBatch = flightDb.flightDrainClips(16);
    assert.equal(zeroBatch.clip_count, 0, "16-byte budget must respect strict LTE byte ceiling");

    const tightBudget = Math.floor(fStats.upload_queue_bytes * 0.65);
    const lteBatch1 = flightDb.flightDrainClips(tightBudget);
    assert.equal(lteBatch1.clip_count, 1, `tight LTE budget (${tightBudget} B) must fit exactly 1 clip`);
    const p0Clip = lteBatch1.clips[0];
    assert.equal(p0Clip.priority, 0, "P0 critical safety clip must strictly preempt older P2 clip");
    assert.equal(p0Clip.primary_rule_id, "p0-steer-override");
    assert.equal(p0Clip.encrypted, true);
    assert.ok(p0Clip.frame_count >= 2, "P0 clip must contain pre/trigger/post frames");

    // LTE dropout retry via flightNackClip -> re-enqueues P0 clip and re-drains cleanly!
    assert.equal(flightDb.flightNackClip(p0Clip.clip_id), true, "flightNackClip must re-enqueue in-flight P0 clip");
    const retryBatch = flightDb.flightDrainClips(tightBudget);
    assert.equal(retryBatch.clip_count, 1);
    assert.equal(retryBatch.clips[0].clip_id, p0Clip.clip_id, "re-enqueued P0 clip must drain again with priority 0");

    // Forensic verification of sealed TDFR v1 encrypted container (ZERO plaintext leak!)
    const tdfrP0 = Buffer.from(p0Clip.tdfr_b64, "base64");
    assert.equal(tdfrP0.subarray(0, 4).toString("ascii"), "TDFR", "clip bundle magic must be TDFR");
    assert.equal(tdfrP0.readUInt16LE(4), 1, "TDFR version must be 1");
    assert.ok((tdfrP0.readUInt16LE(6) & 0x0001) !== 0, "TDFR_FLAG_ENCRYPTED must be set");
    assert.ok(tdfrP0.subarray(52, 76).some((b) => b !== 0), "TDFR 192-bit XChaCha20 nonce must be non-zero");
    for (const secret of [flightCanary, "p0-steer-override", "fleet-wasm-prod", "vin-wasm-001"]) {
      assert.equal(
        tdfrP0.includes(Buffer.from(secret, "utf8")),
        false,
        `encrypted TDFR clip MUST NOT leak plaintext '${secret}'`
      );
    }

    // Idempotent cloud ACK for P0 clip, then flightDrainClips(Infinity) must clamp on wasm32 & drain P2!
    assert.equal(flightDb.flightAckClip(p0Clip.clip_id), true, "first ACK of P0 clip must return true");
    assert.equal(flightDb.flightAckClip(p0Clip.clip_id), false, "duplicate ACK of P0 clip must return false");

    const lteBatch2 = flightDb.flightDrainClips(Infinity);
    assert.equal(lteBatch2.clip_count, 1, "flightDrainClips(Infinity) must clamp to u32::MAX on wasm32 and return P2 clip");
    const p2Clip = lteBatch2.clips[0];
    assert.equal(p2Clip.priority, 2);
    assert.equal(p2Clip.primary_rule_id, "p2-shadow-div");
    assert.equal(p2Clip.encrypted, true);
    const tdfrP2 = Buffer.from(p2Clip.tdfr_b64, "base64");
    assert.equal(tdfrP2.subarray(0, 4).toString("ascii"), "TDFR");
    assert.equal(tdfrP2.includes(Buffer.from(flightCanary, "utf8")), false, "P2 TDFR must leak zero canary");

    assert.equal(flightDb.flightAckClip(p2Clip.clip_id), true);
    assert.equal(flightDb.flightDrainClips(Infinity).clip_count, 0, "queue must be empty after ACKing all clips");
    assert.equal(flightDb.flightStats().clips_acked, 2);

    // Verify all 4 flight exec_json ops work end-to-end
    const depExec = flightDb.exec({
      op: "flight_deploy_policy",
      policy: { ...flightPolicyV2, version: 4 },
    });
    assert.equal(depExec.ok, true);
    const ingExec = flightDb.exec({
      op: "flight_ingest_frame",
      frame: {
        timestamp_ms: 30_000,
        modality: "can_bus",
        payload_text: "exec-op-p0",
        metrics: { steering_torque_nm: 9.0 },
      },
    });
    assert.equal(ingExec.triggered, true);
    flightDb.flightFlushClips();
    const drainExec = flightDb.exec({ op: "flight_drain_clips", max_bytes: 1024 * 1024 });
    assert.equal(drainExec.clip_count, 1);
    const ackExec = flightDb.exec({ op: "flight_ack_clip", clip_id: drainExec.clips[0].clip_id });
    assert.equal(ackExec.acked, true);

    results.push(
      `[PASS] 11. Encrypted Shadow-Mode Flight-Recorder in WASM: policy v4 (anti-rollback + bounce + no-wipe verified), ` +
      `TDFR v1 clips (P0=${p0Clip.sealed_bytes_len} B preempted P2=${p2Clip.sealed_bytes_len} B, nack retry, Infinity drain, ` +
      `0 plaintext canaries), exec_json ops + idempotent ACK 3/3`
    );
  } finally {
    flightDb.close();
  }

  // 12. Node webcrypto fallback when globalThis.crypto is absent (e.g. Node 18 ESM)
  {
    const prevDesc = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    try {
      Object.defineProperty(globalThis, "crypto", {
        value: undefined,
        configurable: true,
        writable: true,
      });
      const fallbackRuntime = await TrajectEdgeWasm.init(wasmBytes);
      fallbackRuntime.seedEntropy();
      const db = fallbackRuntime.open();
      try {
        assert.ok(db.stats());
      } finally {
        db.close();
      }
      results.push("[PASS] 12. node:crypto webcrypto fallback works when globalThis.crypto is undefined");
    } finally {
      if (prevDesc) {
        Object.defineProperty(globalThis, "crypto", prevDesc);
      } else {
        delete globalThis.crypto;
      }
    }
  }

  // 13. OPFS snapshot + WAL save/reopen against an in-memory navigator.storage stub
  await testOpfsPersistence(runtime);
  results.push(
    "[PASS] 13. OPFS stub save/reopen: openFromOpfsWithWal(name, null) on missing, saved and 0-byte snapshots, " +
    "WAL-only recovery after checkpoint + pagehide, stale WAL skipped, incremental WAL replayed, " +
    "failed write rejected with committed file unchanged, synchronous close()"
  );

  const totalMs = (performance.now() - tStart).toFixed(1);
  console.log("=== TrajectDB WASM Playground E2E Verification ===");
  for (const line of results) console.log(line);
  console.log(`ALL ${results.length} E2E GATES PASSED in ${totalMs} ms`);
}

main().catch((err) => {
  console.error("WASM E2E VERIFICATION FAILED:", err);
  process.exit(1);
});
