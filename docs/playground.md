# Interactive Browser WASM Playground

Run the real compiled pure-Rust **`trajectdb.wasm`** local-AI database (built to fit a `600 KiB` raw / `215 KiB` gzip budget — including **BLAKE3 Prolly-Tree `O(d log N)` sync**, **on-device FWHT 4-bit RaBitQ vectors**, **pure-Rust XChaCha20-Poly1305 encrypted `.tedge`/`.tedge.wal`**, **AI Agent Context-Compaction Ledger**, and **Shadow-Mode Flight-Data-Recorder**) **100% client-side in your browser** — zero backend servers, zero external CDN dependencies, zero build bundlers, and 100% offline-capable via Browser OPFS & IndexedDB. Once the page and WebAssembly assets load, you do not need a TrajectDB server.

[Open Fullscreen Interactive WASM Playground](playground/app.html){ .md-button .md-button--primary target="_blank" }

---

## Live Embedded Playground

<div style="border: 1px solid rgba(148, 163, 184, 0.22); border-radius: 12px; overflow: hidden; background: #080c15; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.32);">
  <iframe
    src="app.html"
    title="TrajectDB Interactive WASM Playground"
    style="width: 100%; height: 760px; border: 0; display: block; background: #080c15;"
    loading="lazy"
  ></iframe>
</div>

> **Tip:** Prefer the full viewport on desktop or mobile? Click **[Open Fullscreen Interactive WASM Playground](playground/app.html){ target="_blank" }**.

Check the storage indicator before reloading. The demo [tries OPFS, then IndexedDB, then memory](playground/playground.js). In-memory data disappears on reload. Browser storage belongs to the site and can be cleared or evicted.

---

## What You Can Test Live Inside `trajectdb.wasm`

1. **Multi-Turn Agent Chat & BLAKE3 Merkle-DAG Prefix Dedup** (Agent Chat & Dedup workspace)
   - Execute a 20-turn coding-agent workload or append custom turns (`db.ingestMessages()`), comparing raw $O(N^2)$ JSON history against physical Merkle-DAG + LZ4 storage.
   - Trigger a real **System-Prompt Cache-Bust Cliff** and inspect the engine's automatic `EdgeCacheBustCliff` detection and bit-exact `reconstructConversation(head_hash)`.
2. **Universal 6-Modality Dedup & Hybrid BM25 + Vector RRF Search** (Vector & Memory workspace)
   - Seed FastCDC RAG docs & tool blobs (`putBlob`), 128d SQ8 + 1-bit Hamming vectors (`upsertVector`), XOR-delta RGBA8 camera frames (`putFrame`), XOR+RLE robotics IMU/joint streams (`ingestSensorFrame`), and bi-temporal cognitive memories (`remember` + `invalidateMemory` + `addMemoryEdge`).
   - Run live **Hybrid BM25 + Vector RRF** queries (`hybridSearch`) and **Bi-Temporal Time-Travel Recall** (`recall(..., { asOfMs })`) with microsecond latency readouts.
3. **Embedded Zero-Dependency SQL Console** (SQL Console workspace)
   - Execute `SELECT`, `WHERE`, `GROUP BY`, `AVG`/`SUM`/`COUNT`/`MIN`/`MAX`, `ORDER BY`, and `LIMIT` directly against `db.querySql(sql)` over virtual tables (`spans`, `memories`, `vectors`, `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`). Choose a table in the sidebar and run the generated query, or try the aggregation presets after adding sample data.
4. **Crash-Safe `.tedge.wal` Micro-WAL & Two-Instance BLAKE3 Merkle Delta Sync** (WAL & P2P Sync workspace)
   - Inspect live `TEDW\x01` + `TDWF` CRC32C binary WAL frames, simulate a browser crash with a corrupt 17-byte torn tail, recover with **0 lost turns**, and verify idempotent `EDGE_VERSION=2` checkpoints.
   - Run two independent in-browser WASM instances (`Edge-A` ↔ `Edge-B`) and watch BLAKE3 chunk-manifest delta sync converge bit-for-bit while the demo reports the wire bandwidth saved versus full NDJSON.

---

## Zero-Dependency Quickstart Snippets

The snippets use the [WASM SDK](https://github.com/future-agi/trajectdb/tree/main/sdk/wasm), which exposes more APIs than the demo, and the native [Swift](https://github.com/future-agi/trajectdb/tree/main/sdk/swift) and [Android Kotlin JNI](https://github.com/future-agi/trajectdb/tree/main/sdk/android) SDKs. The CI-tested setup steps follow in [Get the SDK files](#get-the-sdk-files).

=== "Browser (Vanilla ES Module)"

    <!-- illustrative -->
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

    If you call `db.checkpoint()`, save the snapshot with `saveToOpfs` before the WAL, as in [Save and reopen in a browser](#save-and-reopen-in-a-browser).

=== "Node.js / Bun / Deno"

    <!-- illustrative -->
    ```javascript
    import { readFile } from "node:fs/promises";
    import { createRequire } from "node:module";
    import { TrajectEdgeWasm } from "@future-agi/trajectdb-edge";

    // Resolve the WASM file through the package export, wherever npm installed it.
    const wasmPath = createRequire(import.meta.url).resolve("@future-agi/trajectdb-edge/trajectdb.wasm");
    const runtime = await TrajectEdgeWasm.init(await readFile(wasmPath));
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

    <!-- illustrative -->
    ```bash
    # Build XCFramework (arm64 iOS, iOS Simulator, macOS)
    ./scripts/build_edge_targets.sh --xcframework
    ```

    <!-- illustrative -->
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

=== "Android (Kotlin + JNI)"

    <!-- illustrative -->
    ```bash
    # Build arm64-v8a / armeabi-v7a / x86_64 native libs
    ./scripts/build_edge_targets.sh android
    ```

    <!-- illustrative -->
    ```kotlin
    import ai.futureagi.trajectdb.TrajectEdge

    TrajectEdge.open().use { db ->
        db.ingestMessages(
            traceId = "android_session_1",
            messages = listOf(
                "system" to "On-device Android agent.",
                "user" to "Index local camera frames and sensor telemetry."
            ),
            model = "gemini-nano"
        )
        val snapshotBytes: ByteArray = db.saveSnapshot()
        // Persist `snapshotBytes` to context.filesDir
    }
    ```

---

## Get the SDK files

Choose one way to create a fresh `wasm-sdk` directory.

### From a release

Download `trajectdb-wasm-<tag>.tar.gz` and the matching `.tar.gz.sha256` file from the same [trusted release](https://github.com/future-agi/trajectdb/releases). In a new directory containing only that pair, use Bash, GNU coreutils and tar. The [release archive](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/release.yml) contains files at the root, so extract into a directory you create.

<!-- illustrative -->
```bash
(
  set -eu
  set -- trajectdb-wasm-*.tar.gz
  test "$#" -eq 1
  test -f "$1"
  sha256sum -c "$1.sha256"
  mkdir wasm-sdk
  tar -xzf "$1" -C wasm-sdk
)
```

### From a checkout

In Bash at the repository root, copy the committed SDK assets without rebuilding them.

<!-- illustrative -->
```bash
mkdir wasm-sdk
cp sdk/wasm/{package.json,trajectdb.wasm,trajectdb_wasm.mjs,trajectdb_wasm.d.ts} wasm-sdk/
```

## Query in Node.js

Run this in the parent directory of `wasm-sdk` with [Node.js 20 or newer](https://github.com/future-agi/trajectdb/blob/main/sdk/wasm/package.json) and npm. Install the local directory. The HTTP TypeScript SDK in `sdk/typescript` is a different package.

<!-- illustrative -->
```bash
npm install --offline --ignore-scripts --no-audit --no-fund ./wasm-sdk
mkdir -p src
cat > src/query.mjs <<'JS'
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { TrajectEdgeWasm } from "@future-agi/trajectdb-edge";

globalThis.crypto ??= webcrypto;
const resolve = createRequire(import.meta.url).resolve;
const file = resolve("@future-agi/trajectdb-edge/trajectdb.wasm");
const runtime = await TrajectEdgeWasm.init(await readFile(file));
const db = runtime.open();
db.ingestMessages("demo", [{ role: "user", content: "What changed?" }], { model: "local" });
console.log(JSON.stringify(db.querySql("SELECT trace_id, model FROM spans").rows));
db.close();
JS
node src/query.mjs
```

Expect `[["demo","local"]]`. The module resolves the exported WASM file relative to the installed package. It can run from a nested source directory. The Web Crypto assignment supplies the built-in Node implementation on runtimes where the global is absent.

## Save and reopen in a browser

Use a browser with Origin Private File System (OPFS) support. From the parent directory of `wasm-sdk`, create a small page and serve it locally with Python.

<!-- illustrative -->
```bash
cat > wasm-sdk/reopen.html <<'HTML'
<!doctype html>
<meta charset="utf-8">
<title>Reopen a local TrajectDB database</title>
<pre id="result">Opening database…</pre>
<script type="module">
  import { TrajectEdgeWasm } from "./trajectdb_wasm.mjs";

  const runtime = await TrajectEdgeWasm.init("./trajectdb.wasm");
  const file = "local-demo.tedge";
  const db = await runtime.openFromOpfsWithWal(file);
  db.ingestMessages("browser", [{ role: "user", content: "Keep this note." }], { model: "local" });
  db.checkpoint();
  await db.saveToOpfs(file);
  await db.saveWalToOpfs(file);
  await db.closeAsync();

  const reopened = await runtime.openFromOpfsWithWal(file);
  const result = reopened.querySql("SELECT trace_id, model FROM spans LIMIT 1");
  document.querySelector("#result").textContent = JSON.stringify(result.rows);
  await reopened.closeAsync();
</script>
HTML
python3 -m http.server 8050 --bind 127.0.0.1 --directory wasm-sdk
```

Open [the local page](http://127.0.0.1:8050/reopen.html). Expect `[["browser","local"]]` on a fresh origin. Stop the file server with Ctrl+C.

The [WASM engine](https://github.com/future-agi/trajectdb/blob/main/src/edge.rs) does not automatically checkpoint the in-memory WAL. A checkpoint (including the internal checkpoint run when rotating an encryption key with a non-empty WAL) clears the pending WAL and advances the snapshot generation, so `saveWalToOpfs` rejects with `OpfsCheckpointError` (`OPFS_SNAPSHOT_REQUIRED`) until `saveToOpfs` succeeds for that filename. `saveToOpfs` stages snapshots through `<filename>.tmp`, preserves the last valid snapshot in `<filename>.prev` (removing `.prev` when writing an encrypted `TEDE` snapshot over plaintext), and promotes via `FileSystemFileHandle.move()` when supported (falling back to rewriting `<filename>` via `createWritable()` when `move()` is unavailable or fails). Reopening a zero-length, bad-header, or corrupt plaintext `.tedge` file recovers from `<filename>.prev` when present or throws `OpfsSnapshotCorruptError` (`OPFS_CORRUPT_SNAPSHOT`); opening and saving throw the same error, with every file left unchanged, when the marker of an interrupted key rotation (`<filename>.rot.commit`) is unreadable; non-corruption failures (WASM OOM, missing/wrong encryption key, plaintext-with-key rejection, and encrypted `TEDE` snapshots truncated past the 48-byte header which fail AEAD authentication) rethrow without falling back to `.prev`. If `<filename>` is missing (new or deleted), `openFromOpfs` and `openFromOpfsWithWal` open a fresh database and clear any orphaned `.prev`/`.tmp` files instead of resurrecting deleted data; call `TrajectEdgeWasm.deleteFromOpfs(filename)` to remove a database and all sibling files. Persist the snapshot first, then the remaining WAL; these are [separate file writes](playground/trajectdb_wasm.mjs). Wait for both to finish before closing the page.

Handles opened through `openFromOpfs` and `openFromOpfsWithWal` enforce single-writer ownership per normalized OPFS filename across tabs, workers, and instances in the same origin via an in-page lock registry and an exclusive Web Lock (`navigator.locks`, `ifAvailable: true`) held until `close()`, `closeAsync()`, or `free()` finishes, rejecting competing opens with `OpfsLockError` (`OPFS_LOCK_HELD`). Plaintext OPFS handles also opt into edge format level 2 (writing snapshot pairing metadata and `TEDW\x02` + `TDWP` WAL headers) so foreign or mismatched-generation WALs are rejected; older v1.12.0 browser bundles cannot read these level-2 files and fail closed instead of silently dropping frames. Handles opened via `open()` or `openBytes()` acquire only a transient lock for the duration of each `saveToOpfs` / `saveWalToOpfs` call and do not provide cross-save conflict detection. Always call `await db.closeAsync()` before another tab opens the same OPFS file so any final WAL flush completes and releases the Web Lock first. Because `closeAsync()` frees the underlying handle even if the final flush rejects (so you cannot retry on the closed handle), call `await db.saveWalToOpfs(file)` (and `await db.saveToOpfs(file)` after `checkpoint()`) before `await db.closeAsync()` whenever zero row loss is required.

`OpfsLockError` uses two error codes: `OPFS_LOCK_HELD` means another handle, worker, or tab currently holds the exclusive lock for that filename, and `OPFS_CONCURRENT_WRITE` means the snapshot or WAL on disk was modified externally since this handle opened or last saved it. For `openFromOpfsWithWal`, `db.lastFlushError` exposes the most recent background, `pagehide`, or close-time WAL flush failure (including `OpfsCheckpointError` if closed with an unsaved checkpoint) and clears back to `null` after a subsequent write succeeds; pass `{ onFlushError(err) { ... } }` in `openFromOpfsWithWal` options to observe those asynchronous flush failures immediately.

`openFromIndexedDb(dbName, key)` enforces the same single-writer ownership per `(dbName, key)` across tabs, workers, and in-page handles via an in-page lock registry and an exclusive Web Lock (`navigator.locks`). A second tab or handle opening the same `(dbName, key)` rejects with `IndexedDbLockError` (`IDB_LOCK_HELD`), and `saveToIndexedDb()` rejects with `IndexedDbLockError` (`IDB_CONCURRENT_WRITE`) if an existing stored record changed externally since this handle opened or last saved it. Always call `db.close()` (or `await db.closeAsync()` when saves may be in flight) before reopening the same `(dbName, key)`. When a page catches `IDB_LOCK_HELD`, inform the user that the database is open in another tab with a retry button, coordinate handoff over `BroadcastChannel` so the active tab saves and calls `close()`, or open a distinct `(dbName, key)` per tab.

## Verify the committed browser build

From the repository root, run the same size and runtime checks used by the [documentation test](https://github.com/future-agi/trajectdb/blob/main/scripts/test_studio_docs.py).

<!-- illustrative -->
```bash
node sdk/wasm/test_wasm_e2e.mjs docs/playground/trajectdb.wasm
```

The test first prints the file it selected and that file's raw and gzip sizes, then checks both limits, so a rejected binary still shows both measurements. If `TRAJECTDB_WASM_PATH` is set, the test loads that file instead of the one you pass, so unset it before checking a specific binary. The [shared budget](https://github.com/future-agi/trajectdb/blob/main/sdk/wasm/test_wasm_e2e.mjs) is 600 KiB (614,400 B) raw and 215 KiB (220,160 B) gzip (also enforced by the [edge build script](https://github.com/future-agi/trajectdb/blob/main/scripts/build_edge_targets.sh)). The build script checks the wasm-opt output (the rustc output when wasm-opt is not installed) when it syncs `docs/playground/` and when it stages `target/npm-stage/`, and CI runs this test on `target/npm-stage/trajectdb.wasm`. Gzip size is DEFLATE level 9: the script uses `gzip -9` and the test uses Node `zlib.gzipSync` at level 9, so their byte counts can differ slightly. These are ceilings. The exact sizes vary with the compiler, compressor and optimization pass.

---

## Rebuilding & Syncing the Playground Binary Locally

For a source build, install Rust with rustup, Node.js and Binaryen's `wasm-opt`. The [build script](https://github.com/future-agi/trajectdb/blob/main/scripts/build_edge_targets.sh) tries `wasm-opt` with `-O1`, `-Oz` and `--gufa --dae-optimizing -O1 --converge`, and keeps the candidate with the smallest gzip size within the raw budget. It skips any candidate the installed `wasm-opt` rejects. To meet the 215 KiB gzip budget, use a `wasm-opt` that accepts `--gufa` (check with `wasm-opt --help | grep -q -- --gufa`). The Ubuntu 24.04 `binaryen` package does not: it rejects `--gufa`, and its `-Oz` output measured 224,144 B gzip, over the 220,160 B budget. With Binaryen version 120, `-O1` alone has measured both under (218,512 B) and over (220,744 B) the budget in different CI runs, which is why the `--gufa` candidate exists. So with a `wasm-opt` that lacks `--gufa`, the build can stop with a size error. If your distribution's `wasm-opt` does not accept `--gufa`, download a release archive from [Binaryen releases](https://github.com/WebAssembly/binaryen/releases) and put its `bin/` directory first on `PATH`. Without `wasm-opt` the unoptimized copy can exceed the budget. The script checks the size before it copies anything into `docs/playground/`: a passing candidate replaces both files there, and a failing one prints its raw and gzip sizes and leaves both files unchanged. If you paste the block below into a shell, its last line still runs after a failed build and tests the previous playground file. The checked-in SDK binary is separate.

<!-- illustrative -->
```bash
rustup target add wasm32-unknown-unknown
# Recompile trajectdb.wasm (--profile edge) and sync docs/playground/ assets
./scripts/build_edge_targets.sh wasm
# Run the automated zero-dependency Node.js + WASM E2E test suite
node sdk/wasm/test_wasm_e2e.mjs docs/playground/trajectdb.wasm
```
