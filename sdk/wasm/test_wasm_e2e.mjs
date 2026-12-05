#!/usr/bin/env node
/**
 * Zero-Dependency Node.js + Real WebAssembly End-to-End Verification Suite
 *
 * Loads `docs/playground/trajectdb.wasm` via `sdk/wasm/trajectdb_wasm.mjs` and
 * verifies every interactive Browser Playground capability directly against the
 * compiled pure-Rust WebAssembly binary:
 *   1. Binary size budget (<= 550 KiB raw / <= 170 KiB gzip) & runtime version
 *   2. Multi-turn BLAKE3 Merkle-DAG prefix dedup & KV-cache bust cliff detection
 *   3. Universal 6-modality dedup (FastCDC blobs, SQ8 vectors, XOR frames, XOR+RLE sensors, memories)
 *   4. Embedded SQL queries (GROUP BY, WHERE filters, aggregates, virtual tables)
 *   5. Hybrid BM25 + Vector RRF search & bi-temporal memory recall + 1-hop graph
 *   6. `.tedge.wal` incremental frames + torn-tail crash recovery + idempotent EDGE_VERSION=2 checkpoint
 *   7. Two-instance BLAKE3 Merkle delta sync (> 90% bandwidth savings + exact convergence)
 */

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { TrajectEdgeWasm } from "./trajectdb_wasm.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const WASM_PATH = path.join(REPO_ROOT, "docs", "playground", "trajectdb.wasm");

const MAX_RAW_BYTES = 550 * 1024;  // 563,200 B
const MAX_GZIP_BYTES = 170 * 1024; // 174,080 B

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

async function main() {
  const results = [];
  const tStart = performance.now();

  // ── 0. Load real compiled docs/playground/trajectdb.wasm & enforce size budget ──
  const wasmBytes = new Uint8Array(await readFile(WASM_PATH));
  const gzipBytes = gzipSync(wasmBytes, { level: 9 });
  assert.ok(
    wasmBytes.byteLength > 0 && wasmBytes.byteLength <= MAX_RAW_BYTES,
    `WASM raw size ${wasmBytes.byteLength} B must be <= ${MAX_RAW_BYTES} B (550 KiB)`
  );
  assert.ok(
    gzipBytes.byteLength > 0 && gzipBytes.byteLength <= MAX_GZIP_BYTES,
    `WASM gzip size ${gzipBytes.byteLength} B must be <= ${MAX_GZIP_BYTES} B (170 KiB)`
  );

  const runtime = await TrajectEdgeWasm.init(wasmBytes);
  assert.match(runtime.version, /-edge$/, `expected edge version suffix, got ${runtime.version}`);
  results.push(
    `[PASS] 0. WASM binary budget: raw=${wasmBytes.byteLength} B (${(wasmBytes.byteLength / 1024).toFixed(1)} KiB <= 550 KiB), ` +
    `gzip=${gzipBytes.byteLength} B (${(gzipBytes.byteLength / 1024).toFixed(1)} KiB <= 170 KiB), version=${runtime.version}`
  );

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
    const initDelta = edgeA.buildSyncDelta(edgeB.syncManifest().chunk_hashes, 0);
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
    const delta = edgeA.buildSyncDelta(manifestB.chunk_hashes, edgeB.stats().spans);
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

  const totalMs = (performance.now() - tStart).toFixed(1);
  console.log("=== TrajectDB WASM Playground E2E Verification ===");
  for (const line of results) console.log(line);
  console.log(`ALL ${results.length} E2E GATES PASSED in ${totalMs} ms`);
}

main().catch((err) => {
  console.error("WASM E2E VERIFICATION FAILED:", err);
  process.exit(1);
});
