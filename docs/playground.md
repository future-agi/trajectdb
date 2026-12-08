# Interactive Browser WASM Playground

Run the real compiled pure-Rust **`trajectdb.wasm`** local-AI database (`581.6 KiB` raw / `214.7 KiB` gzip — including **BLAKE3 Prolly-Tree `O(d log N)` sync**, **on-device FWHT 4-bit RaBitQ vectors**, **pure-Rust XChaCha20-Poly1305 encrypted `.tedge`/`.tedge.wal`**, **AI Agent Context-Compaction Ledger**, and **Tesla Shadow-Mode Flight-Data-Recorder**) **100% client-side in your browser** — zero backend servers, zero external CDN dependencies, zero build bundlers, and 100% offline-capable via Browser OPFS & IndexedDB.

[Open Fullscreen Interactive WASM Playground](playground/app.html){ .md-button .md-button--primary target="_blank" }

---

## Live Embedded Playground

<div style="border: 1px solid rgba(255, 255, 255, 0.12); border-radius: 12px; overflow: hidden; background: #070912;">
  <iframe
    src="app.html"
    title="TrajectDB Interactive WASM Playground"
    style="width: 100%; height: 860px; border: 0; display: block; background: #070912;"
    loading="lazy"
  ></iframe>
</div>

> **Tip:** Prefer the full viewport on desktop or mobile? Click **[Open Fullscreen Interactive WASM Playground](playground/app.html){ target="_blank" }**.

---

## What You Can Test Live Inside `trajectdb.wasm`

1. **Multi-Turn Agent Chat & BLAKE3 Merkle-DAG Prefix Dedup**
   - Execute a 20-turn coding-agent workload or append custom turns (`db.ingestMessages()`), comparing raw $O(N^2)$ JSON history against physical Merkle-DAG + LZ4 storage.
   - Trigger a real **System-Prompt Cache-Bust Cliff** and inspect the engine's automatic `EdgeCacheBustCliff` detection and bit-exact `reconstructConversation(head_hash)`.
2. **Universal 6-Modality Dedup & Hybrid BM25 + Vector RRF Search**
   - Seed FastCDC RAG docs & tool blobs (`putBlob`), 128d SQ8 + 1-bit Hamming vectors (`upsertVector`), XOR-delta RGBA8 camera frames (`putFrame`), XOR+RLE robotics IMU/joint streams (`ingestSensorFrame`), and bi-temporal cognitive memories (`remember` + `invalidateMemory` + `addMemoryEdge`).
   - Run live **Hybrid BM25 + Vector RRF** queries (`hybridSearch`) and **Bi-Temporal Time-Travel Recall** (`recall(..., { asOfMs })`) with microsecond latency readouts.
3. **Embedded Zero-Dependency SQL Console**
   - Execute `SELECT`, `WHERE`, `GROUP BY`, `AVG`/`SUM`/`COUNT`/`MIN`/`MAX`, `ORDER BY`, and `LIMIT` directly against `db.querySql(sql)` over virtual tables (`spans`, `memories`, `vectors`, `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`).
4. **Crash-Safe `.tedge.wal` Micro-WAL & Two-Instance BLAKE3 Merkle Delta Sync**
   - Inspect live `TEDW\x01` + `TDWF` CRC32C binary WAL frames, simulate a browser crash with a corrupt 17-byte torn tail, recover with **0 lost turns**, and verify idempotent `EDGE_VERSION=2` checkpoints.
   - Run two independent in-browser WASM instances (`Edge-A` ↔ `Edge-B`) and watch BLAKE3 chunk-manifest delta sync converge bit-for-bit with **95%–99%+** wire bandwidth savings versus full NDJSON.

---

## Zero-Dependency Quickstart Snippets

=== "Browser (Vanilla ES Module)"

    ```html
    <script type="module">
      import { TrajectEdgeWasm } from "./trajectdb_wasm.mjs";

      const wasm = await TrajectEdgeWasm.init("./trajectdb.wasm");
      // Restores `.tedge` + replays `.tedge.wal` from Browser OPFS (or opens fresh)
      const db = await wasm.openFromOpfsWithWal("agent.tedge");

      const res = db.ingestMessages("trace_browser_1", [
        { role: "system", content: "You are a local offline assistant." },
        { role: "user", content: "Summarize my local architecture notes." },
      ], { model: "local-llm", latency_ms: 42 });

      console.log("Dedup ratio:", db.dedupStats().dedup_ratio);
      console.log("SQL:", db.querySql("SELECT model, COUNT(*) AS spans FROM spans GROUP BY model"));

      await db.saveWalToOpfs("agent.tedge");
    </script>
    ```

=== "Node.js / Bun / Deno"

    ```javascript
    import { readFile } from "node:fs/promises";
    import { TrajectEdgeWasm } from "@future-agi/trajectdb-edge";

    const wasmBytes = await readFile(
      new URL("./node_modules/@future-agi/trajectdb-edge/trajectdb.wasm", import.meta.url)
    );
    const runtime = await TrajectEdgeWasm.init(wasmBytes);
    const db = runtime.open();
    db.enableWal(true);

    db.ingestMessages("trace_node_1", [
      { role: "system", content: "Pure-Rust edge engine." },
      { role: "user", content: "Check KV-cache reuse." },
    ], { model: "claude-sonnet-4", latency_ms: 118 });

    console.log(db.kvCacheStats());
    console.log(db.querySql("SELECT trace_id, model, latency_ms FROM spans"));
    db.close();
    ```

=== "Swift (iOS 15+ / macOS 13+)"

    ```bash
    # Build XCFramework (arm64 iOS, iOS Simulator, macOS)
    ./scripts/build_edge_targets.sh --xcframework
    ```

    ```swift
    import TrajectEdge

    let db = try TrajectEdge()
    try db.ingestMessages(
        traceId: "ios_session_1",
        messages: [
            (role: "system", content: "On-device iOS agent."),
            (role: "user", content: "Remember my offline meeting notes."),
        ],
        model: "apple-local",
        latencyMs: 31.5
    )

    let snapshot: Data = try db.saveData()
    // Persist `snapshot` to App Group / FileManager
    ```

=== "Android (Kotlin + JNA)"

    ```bash
    # Build arm64-v8a / armeabi-v7a / x86_64 native libs
    ./scripts/build_edge_targets.sh android
    ```

    ```kotlin
    import io.trajectdb.edge.TrajectEdge

    TrajectEdge.open().use { db ->
        db.ingestMessages(
            traceId = "android_session_1",
            messages = listOf(
                "system" to "On-device Android agent.",
                "user" to "Index local camera frames and sensor telemetry."
            ),
            model = "gemini-nano"
        )
        val snapshotBytes: ByteArray = db.saveBytes()
        // Persist `snapshotBytes` to context.filesDir
    }
    ```

---

## Rebuilding & Syncing the Playground Binary Locally

```bash
# Recompile trajectdb.wasm (--profile edge) and sync docs/playground/ assets
./scripts/build_edge_targets.sh wasm

# Run the automated zero-dependency Node.js + WASM E2E test suite
node sdk/wasm/test_wasm_e2e.mjs
```
