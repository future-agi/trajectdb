#!/usr/bin/env node
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  OpfsSnapshotCorruptError,
  IndexedDbLockError,
  OpfsCheckpointError,
  OpfsLockError,
  OpfsWalPendingError,
  TrajectEdgeWasm,
} from "./trajectdb_wasm.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..", "..");

function createFakeNavigatorLocks() {
  const held = new Set();
  const events = [];
  const waiters = new Map();

  const grant = (name, opts, cb, resolve, reject) => {
    held.add(name);
    events.push({ type: "acquire", name });
    let cbRes;
    try {
      cbRes = cb({ name, mode: opts?.mode || "exclusive" });
    } catch (err) {
      held.delete(name);
      events.push({ type: "release", name });
      reject(err);
      return;
    }
    Promise.resolve(cbRes).then(
      (res) => {
        held.delete(name);
        events.push({ type: "release", name });
        resolve(res);
      },
      (err) => {
        held.delete(name);
        events.push({ type: "release", name });
        reject(err);
      }
    );
  };

  const pump = (name) => {
    if (held.has(name)) return;
    const queue = waiters.get(name);
    if (!queue || queue.length === 0) return;
    const next = queue.shift();
    if (queue.length === 0) waiters.delete(name);
    if (next.cleanupAbort) next.cleanupAbort();
    if (next.opts?.signal?.aborted) {
      pump(name);
      return;
    }
    grant(name, next.opts, next.cb, next.resolve, next.reject);
  };

  const origDelete = held.delete.bind(held);
  held.delete = (name) => {
    const deleted = origDelete(name);
    if (deleted) {
      queueMicrotask(() => pump(name));
    }
    return deleted;
  };

  return {
    held,
    events,
    api: {
      request(name, opts, cb) {
        if (opts && opts.ifAvailable) {
          if (held.has(name)) {
            return Promise.resolve(cb(null));
          }
          return new Promise((resolve, reject) => grant(name, opts, cb, resolve, reject));
        }
        if (opts?.signal?.aborted) {
          const abortErr = new Error("The lock request is aborted.");
          abortErr.name = "AbortError";
          return Promise.reject(abortErr);
        }
        if (!held.has(name)) {
          return new Promise((resolve, reject) => grant(name, opts, cb, resolve, reject));
        }
        return new Promise((resolve, reject) => {
          let queue = waiters.get(name);
          if (!queue) {
            queue = [];
            waiters.set(name, queue);
          }
          const entry = { opts, cb, resolve, reject, cleanupAbort: null };
          if (opts?.signal && typeof opts.signal.addEventListener === "function") {
            const onAbort = () => {
              const q = waiters.get(name);
              if (q) {
                const idx = q.indexOf(entry);
                if (idx >= 0) q.splice(idx, 1);
                if (q.length === 0) waiters.delete(name);
              }
              events.push({ type: "abort", name });
              const abortErr = new Error("The lock request is aborted.");
              abortErr.name = "AbortError";
              reject(abortErr);
            };
            opts.signal.addEventListener("abort", onAbort, { once: true });
            entry.cleanupAbort = () => opts.signal.removeEventListener("abort", onAbort);
          }
          queue.push(entry);
        });
      },
    },
  };
}

function createFakeOpfs({
  writeDelayMs = 0,
  onWrite = null,
  onWriteStart = null,
  onRemove = null,
  supportsMove = false,
} = {}) {
  const files = new Map();
  let nextWriteError = null;
  const root = {
    async getFileHandle(name, { create = false } = {}) {
      if (!files.has(name)) {
        if (!create) {
          const e = new Error(`NotFoundError: ${name}`);
          e.name = "NotFoundError";
          throw e;
        }
        files.set(name, new Uint8Array(0));
      }
      return {
        async getFile() {
          const buf = files.get(name) || new Uint8Array(0);
          return {
            async arrayBuffer() {
              return buf.slice().buffer;
            },
          };
        },
        async createWritable() {
          let pending = new Uint8Array(0);
          return {
            async write(data) {
              if (nextWriteError !== null) {
                const err = nextWriteError;
                nextWriteError = null;
                throw err;
              }
              if (onWriteStart) {
                await onWriteStart(name, data);
              }
              if (writeDelayMs > 0) {
                await new Promise((r) => setTimeout(r, writeDelayMs));
              }
              pending = data instanceof Uint8Array ? data.slice() : new Uint8Array(data);
            },
            async close() {
              if (onWrite) onWrite(name, pending);
              files.set(name, pending);
            },
            async abort() {},
          };
        },
        ...(supportsMove && {
          async move(...args) {
            if (supportsMove === "rejects") throw new Error("Simulated move() rejection");
            // "webkit" needs the directory argument, "one-arg" does not know it.
            if (args.length !== (supportsMove === "webkit" ? 2 : supportsMove === "one-arg" ? 1 : args.length)) {
              throw new TypeError("Simulated move() signature mismatch");
            }
            const target = args[args.length - 1];
            files.set(target, files.get(name));
            files.delete(name);
          },
        }),
      };
    },
    async removeEntry(name) {
      if (onRemove) onRemove(name);
      files.delete(name);
    },
  };
  return {
    files,
    failNextWrite(err) {
      nextWriteError = err;
    },
    storage: { async getDirectory() { return root; } },
  };
}

function createFakeIndexedDb({ writeDelayMs = 0, rejectStrictDurability = false } = {}) {
  const dbs = new Map();
  const txQueues = new Map();
  const txDurabilities = [];
  let nextPutError = null;
  return {
    dbs,
    txDurabilities,
    failNextPut(err) {
      nextPutError = err;
    },
    api: {
      open(dbName) {
        const req = {};
        queueMicrotask(() => {
          let storeMap = dbs.get(dbName);
          const created = !storeMap;
          if (!storeMap) {
            storeMap = new Map();
            dbs.set(dbName, storeMap);
          }
          const dbObj = {
            objectStoreNames: { contains: (n) => n === "snapshots" },
            createObjectStore: () => ({}),
            close() {},
            transaction(storeName, mode, opts) {
              if (rejectStrictDurability && opts && opts.durability === "strict") {
                throw new TypeError("durability option unsupported");
              }
              txDurabilities.push({ dbName, storeName, mode, durability: opts?.durability ?? "default" });
              const prevTx = txQueues.get(dbName) || Promise.resolve();
              let finishTx = () => {};
              let finished = false;
              const doneOnce = () => {
                if (!finished) {
                  finished = true;
                  finishTx();
                }
              };
              if (mode === "readwrite") {
                const thisTxDone = new Promise((resolve) => {
                  finishTx = resolve;
                });
                txQueues.set(dbName, prevTx.then(() => thisTxDone));
              }
              let aborted = false;
              const tx = {
                error: null,
                oncomplete: null,
                onerror: null,
                onabort: null,
                abort() {
                  aborted = true;
                  doneOnce();
                  queueMicrotask(() => tx.onabort && tx.onabort());
                },
                objectStore() {
                  return {
                    get(key) {
                      const greq = {};
                      const deliver = () => {
                        if (aborted) return;
                        greq.result = storeMap.has(key) ? storeMap.get(key).slice() : undefined;
                        if (greq.onsuccess) greq.onsuccess();
                      };
                      prevTx.then(() => {
                        if (writeDelayMs > 0) {
                          setTimeout(deliver, Math.max(1, Math.floor(writeDelayMs / 2)));
                        } else {
                          queueMicrotask(deliver);
                        }
                      });
                      return greq;
                    },
                    put(val, key) {
                      if (aborted) return;
                      const failErr = nextPutError;
                      if (failErr !== null) {
                        nextPutError = null;
                      }
                      const commit = () => {
                        if (aborted) return;
                        if (failErr !== null) {
                          aborted = true;
                          tx.error = failErr;
                          doneOnce();
                          if (tx.onerror) tx.onerror();
                          return;
                        }
                        storeMap.set(key, val instanceof Uint8Array ? val.slice() : new Uint8Array(val));
                        doneOnce();
                        if (!aborted && tx.oncomplete) tx.oncomplete();
                      };
                      prevTx.then(() => {
                        if (writeDelayMs > 0) {
                          setTimeout(commit, writeDelayMs);
                        } else {
                          queueMicrotask(commit);
                        }
                      });
                    },
                  };
                },
              };
              return tx;
            },
          };
          req.result = dbObj;
          if (created && req.onupgradeneeded) req.onupgradeneeded();
          if (req.onsuccess) req.onsuccess();
        });
        return req;
      },
    },
  };
}

function spanIds(db) {
  return db.querySql("SELECT span_id FROM spans").rows.map((r) => r[0]).sort();
}

function assertSqlRefused(db, sql) {
  assert.throws(
    () => db.querySql(sql),
    (err) => !(err instanceof WebAssembly.RuntimeError) && /128 MiB/.test(err.message),
    sql
  );
}

function withOversizedText(rt, check) {
  const db = rt.open();
  db.ingestSpan({ span_id: "s", trace_id: "t", output_text: "x".repeat((128 << 20) + 1) });
  check(db);
  // The handle stays usable after a refusal.
  assert.deepEqual(db.querySql("SELECT COUNT(*) FROM spans").rows, [[1]]);
  db.close();
}

/** Checks that depend only on the engine inside the binary, by name. Each takes the runtime. */
export const engineChecks = {
  "WHERE refuses a text above the SQL limit": (rt) =>
    withOversizedText(rt, (db) =>
      assertSqlRefused(db, "SELECT span_id FROM spans WHERE output_text LIKE 'x%'")
    ),

  "COUNT refuses a filter on a text above the SQL limit": (rt) =>
    withOversizedText(rt, (db) => {
      assert.deepEqual(db.querySql("SELECT COUNT(output_text) FROM spans").rows, [[1]]);
      assertSqlRefused(db, "SELECT COUNT(output_text) FROM spans WHERE output_text LIKE 'x%'");
    }),

  "an owner-only compaction delta is logged and replayed": (rt) => {
    const turn = (trace_id, tenant_id, content) => ({ trace_id, tenant_id, role: "user", content });
    const from = rt.open();
    from.recordCompaction(turn("trace-a", "tenant-a", "shared"));
    const other = from.recordCompaction(turn("trace-b", "tenant-b", "other"));
    const to = rt.open();
    to.applyCompactionDelta(from.exportCompactionDelta().data);
    const snapshot = to.saveBytes();
    to.enableWal(true);
    const walBefore = to.exportWalBytes().length;
    const rootBefore = to.compactionProllySummary().root_hash;

    // A second owner for a known turn, with the trace head unchanged.
    from.recordCompaction(turn("trace-b", "tenant-b", "shared"));
    from.recordCompaction({
      kind: "head",
      trace_id: "trace-b",
      tenant_id: "tenant-b",
      head_hash: other.turn_hash,
    });
    const delta = from.exportCompactionDelta().data;
    assert.equal(to.applyCompactionDelta(delta).merged_items, 0);
    const root = to.compactionProllySummary().root_hash;
    assert.notEqual(root, rootBefore);
    const wal = to.exportWalBytes();
    assert.ok(wal.length > walBefore, `the WAL stayed at ${wal.length} bytes`);

    const replayed = rt.openBytes(snapshot);
    replayed.applyWalBytes(wal);
    assert.equal(replayed.compactionProllySummary().root_hash, root);

    // The same delta again changes nothing, so it is not logged.
    to.applyCompactionDelta(delta);
    assert.equal(to.exportWalBytes().length, wal.length);
    for (const db of [from, to, replayed]) db.close();
  },

  "a ban with a filler phrase drops the positive rule": (rt) => {
    const db = rt.open();
    const constraints = (summary) => {
      const trace_id = `t${summary.length}`;
      const rule = db.recordCompaction({
        trace_id,
        role: "user",
        content: "Always encrypt backups before upload.",
      });
      db.recordCompaction({
        kind: "edge",
        trace_id,
        pre_compaction_head: rule.turn_hash,
        compacted_turn_hashes: [rule.turn_hash],
        summary_content: summary,
      });
      const { preserved_entities: kept, dropped_entities: dropped } = db.analyzeCompaction(trace_id);
      return [kept, dropped].map((list) => list.filter((e) => e.kind === "constraint").length);
    };
    for (const summary of [
      "Never, under any circumstances, encrypt backups before upload.",
      "Never (at any time) encrypt backups before upload.",
      "Under no circumstances encrypt backups before upload.",
    ]) {
      assert.deepEqual(constraints(summary), [0, 1], summary);
    }
    const kept = "Never, under any circumstances, log keys. Always encrypt backups before upload.";
    assert.deepEqual(constraints(kept), [1, 0], kept);
    db.close();
  },

  "a JSON number of 20,000 zeros is refused": (rt) => {
    const db = rt.open();
    // As text: JSON.stringify would shorten the number.
    const turn = (zeros) =>
      `{"trace_id":"t","role":"user","content":"c","x":1.${"0".repeat(zeros)}}`;
    assert.ok(db.recordCompaction(turn(16_000)).turn_hash);
    assert.throws(() => db.recordCompaction(turn(20_000)), /maximum token length/);
    db.close();
  },
};

export async function runWasmHardeningTests(rt) {
  const keyHex = "01".repeat(32);

  for (const [name, check] of Object.entries(engineChecks)) {
    try {
      check(rt);
    } catch (err) {
      err.message = `${name}: ${err.message}`;
      throw err;
    }
  }

  // The SDK clears its temporary copy on both success and failure.
  for (const size of [16, 3]) {
    const backing = Buffer.alloc(size + 4, 0x53);
    const view = backing.subarray(2, size + 2);
    for (const salt of [view, new Uint8Array(view), Uint8Array.from(view).buffer]) {
      const db = rt.open();
      try {
        const bytes = salt instanceof ArrayBuffer ? new Uint8Array(salt) : salt;
        const before = Array.from(bytes);
        if (size === 16) {
          db.setEncryptionPassphrase("sdk test passphrase", salt);
          assert.equal(db.isEncrypted(), true);
        } else {
          assert.throws(() => db.setEncryptionPassphrase("sdk test passphrase", salt));
        }
        assert.deepEqual(Array.from(bytes), before);
        assert.deepEqual(backing, Buffer.alloc(size + 4, 0x53));
      } finally {
        db.close();
      }
    }
  }

  // 0. Verify sdk/wasm/trajectdb_wasm.mjs and docs/playground/trajectdb_wasm.mjs stay in sync
  const [sdkMjsBytes, playgroundMjsBytes, playgroundJsSource] = await Promise.all([
    readFile(path.join(repoRoot, "sdk", "wasm", "trajectdb_wasm.mjs")),
    readFile(path.join(repoRoot, "docs", "playground", "trajectdb_wasm.mjs")),
    readFile(path.join(repoRoot, "docs", "playground", "playground.js"), "utf8"),
  ]);
  assert.deepEqual(
    playgroundMjsBytes,
    sdkMjsBytes,
    "docs/playground/trajectdb_wasm.mjs must stay byte-identical to sdk/wasm/trajectdb_wasm.mjs"
  );
  assert.match(
    playgroundJsSource,
    /durability:\s*"strict"/,
    "docs/playground/playground.js must request strict IndexedDB durability"
  );

  // Edge SQL count on a deduplicated store keeps the handle usable: 4,500 spans share one 1 MiB
  // text, more than the 4 GiB that a wasm32 module can address when every row gets its own copy.
  {
    const db = rt.open();
    const source = rt.open();
    source.ingestSpan({ span_id: "s", trace_id: "t", output_text: "x".repeat(1 << 20) });
    // A sync page refers to the text by hash, which is much faster than 4,500 full ingests.
    const page = source.buildSyncDelta(db.syncManifest());
    source.close();
    page.spans = Array.from({ length: 4500 }, (_, i) => ({ ...page.spans[0], span_id: `s${i}` }));
    db.applySyncDelta(page);
    assert.deepEqual(db.querySql("SELECT COUNT(*) AS n FROM spans").rows, [[4500]]);
    assert.throws(
      () => db.querySql("SELECT output_text FROM spans"),
      (err) => err instanceof Error && !(err instanceof WebAssembly.RuntimeError)
        && /128 MiB/.test(err.message)
    );
    assert.ok(db.saveBytes().length > 0);
    db.close();
  }

  // 1. Option validation: reject unknown/misspelled encryption keys, onFlushError, and
  //    enabling autoFlushOnWrite / autoFlushOnPageHide on non-WAL opens, while preserving
  //    v1.13.2 false/null compat.
  assert.throws(() => rt.open({ encryptionKey: keyHex }), TypeError);
  assert.throws(() => rt.open({ onFlushError: () => {} }), TypeError);
  assert.throws(() => rt.open({ encryptionKeyHex: keyHex, autoFlushOnWrite: true }), TypeError);
  assert.throws(() => rt.open({ encryptionKeyHex: keyHex, autoFlushOnPageHide: true }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { encryptionKey: keyHex }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { onFlushError: () => {} }), TypeError);

  const encDb = rt.open({ encryptionKeyHex: keyHex });
  assert.equal(encDb.isEncrypted(), true);
  const encSnap = encDb.saveBytes();
  encDb.close();

  assert.throws(
    () => rt.openBytes(encSnap, { encryptionKeyHex: keyHex, autoFlushOnWrite: true }),
    TypeError
  );
  assert.throws(
    () => rt.fromSnapshot(encSnap, { encryptionKeyHex: keyHex, autoFlushOnPageHide: true }),
    TypeError
  );

  const fromBytesCompat = rt.openBytes(encSnap, {
    encryptionKeyHex: keyHex,
    autoFlushOnWrite: false,
    autoFlushOnPageHide: false,
  });
  assert.equal(fromBytesCompat.isEncrypted(), true);
  fromBytesCompat.close();

  const fromSnapCompat = rt.fromSnapshot(encSnap, {
    encryptionKeyHex: keyHex,
    autoFlushOnWrite: false,
    autoFlushOnPageHide: false,
  });
  assert.equal(fromSnapCompat.isEncrypted(), true);
  fromSnapCompat.close();

  // Verify ingestSpan rejects prompt_head_hash instead of silently discarding it,
  // and remember/recall reject negative timestamps.
  const validCheckDb = rt.open();
  const msgRes = validCheckDb.ingestMessages("t_prompt", [{ role: "user", content: "hi" }]);
  assert.throws(
    () =>
      validCheckDb.ingestSpan({
        span_id: "s_ph",
        trace_id: "t_prompt",
        kind: "tool",
        prompt_head_hash: msgRes.head_hash,
      }),
    TypeError
  );
  assert.throws(
    () =>
      validCheckDb.ingestSpan({
        span_id: "s_ph_bad",
        trace_id: "t_prompt",
        kind: "tool",
        prompt_head_hash: "zz",
      }),
    TypeError
  );
  assert.throws(
    () => validCheckDb.remember("m_neg", "u1", "pre-1970", { validFromMs: -1 }),
    RangeError
  );
  assert.throws(
    () => validCheckDb.recall("u1", "", { asOfMs: -157766400000 }),
    RangeError
  );
  validCheckDb.close();

  // Verify TypeScript definitions allow deprecated false/null compat on OpenSnapshotOptions
  // and null-only prompt_head_hash on EdgeSpanInput, while keeping boolean autoFlush on OpenOpfsWithWalOptions.
  const dtsSource = await readFile(path.join(__dirname, "trajectdb_wasm.d.ts"), "utf8");
  const openSnapBlock = dtsSource.match(/export interface OpenSnapshotOptions \{[\s\S]*?\}/);
  assert.ok(openSnapBlock, "OpenSnapshotOptions must exist in trajectdb_wasm.d.ts");
  assert.match(openSnapBlock[0], /autoFlushOnWrite\?:\s*false\s*\|\s*null/);
  assert.match(openSnapBlock[0], /autoFlushOnPageHide\?:\s*false\s*\|\s*null/);
  assert.match(openSnapBlock[0], /onFlushError\?:\s*null/);
  const openWalBlock = dtsSource.match(/export interface OpenOpfsWithWalOptions[\s\S]*?\}/);
  assert.ok(openWalBlock, "OpenOpfsWithWalOptions must exist in trajectdb_wasm.d.ts");
  assert.match(openWalBlock[0], /autoFlushOnWrite\?:\s*boolean/);
  assert.match(openWalBlock[0], /autoFlushOnPageHide\?:\s*boolean/);
  const spanInputBlock = dtsSource.match(/export interface EdgeSpanInput \{[\s\S]*?\}/);
  assert.ok(spanInputBlock, "EdgeSpanInput must exist in trajectdb_wasm.d.ts");
  assert.match(spanInputBlock[0], /prompt_head_hash\?:\s*null\s*\|\s*undefined/);

  // null options and null field values behave like undefined.
  const nullOptDb = rt.open(null);
  nullOptDb.close();
  const nullFieldsDb = rt.open({
    encryptionKeyHex: null,
    autoFlushOnWrite: null,
    autoFlushOnPageHide: null,
    onFlushError: null,
  });
  assert.equal(nullFieldsDb.isEncrypted(), false);
  nullFieldsDb.close();

  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const origIdbDesc = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  const setGlobal = (name, value) =>
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });

  try {
    // 2. OPFS close() keeps Web Lock held until close-time WAL write finishes + closeAsync()
    const locks = createFakeNavigatorLocks();
    const opfs = createFakeOpfs({
      writeDelayMs: 40,
      onWrite(name) {
        if (name.endsWith(".wal")) {
          assert.equal(
            locks.held.has("trajectdb:opfs:handoff.tedge"),
            true,
            "Web Lock must still be held when close-time WAL write commits"
          );
        }
      },
    });
    setGlobal("navigator", { storage: opfs.storage, locks: locks.api });

    await assert.rejects(
      () => rt.openFromOpfs("plain.tedge", { onFlushError: () => {} }),
      TypeError
    );
    await assert.rejects(
      () => rt.openFromOpfsWithWal("plain.tedge", { encryptionKey: keyHex }),
      TypeError
    );

    // Non-string OPFS filename must be rejected fail-closed (never coerced to "[object Object]").
    await assert.rejects(() => rt.openFromOpfs({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => rt.openFromOpfsWithWal({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => rt.openFromOpfs(null), TypeError);
    await assert.rejects(() => rt.openFromOpfs(123), TypeError);
    await assert.rejects(() => TrajectEdgeWasm.deleteFromOpfs({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => TrajectEdgeWasm.deleteFromOpfs(null), TypeError);
    const nonStrTargetDb = rt.open();
    await assert.rejects(() => nonStrTargetDb.saveToOpfs({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => nonStrTargetDb.saveWalToOpfs(123), TypeError);
    nonStrTargetDb.close();

    // Enabling autoFlushOnWrite or autoFlushOnPageHide on non-WAL openFromOpfs rejects loudly;
    // explicit false values stay accepted for v1.13.2 compatibility.
    await assert.rejects(
      () =>
        rt.openFromOpfs("compat-true.tedge", {
          autoFlushOnWrite: true,
          autoFlushOnPageHide: true,
        }),
      TypeError
    );
    const compatOpfsFalse = await rt.openFromOpfs("compat-false.tedge", {
      autoFlushOnWrite: false,
      autoFlushOnPageHide: false,
    });
    compatOpfsFalse.close();

    const dbA = await rt.openFromOpfsWithWal("handoff.tedge", { autoFlushOnWrite: false });
    dbA.ingestSpan({ span_id: "a_last", trace_id: "t1", timestamp_ms: 1 });
    await dbA.closeAsync();
    assert.equal(locks.held.has("trajectdb:opfs:handoff.tedge"), false);
    assert.ok(opfs.files.has("handoff.tedge.wal"));

    const dbB = await rt.openFromOpfsWithWal("handoff.tedge", { autoFlushOnWrite: false });
    const statsB = dbB.stats();
    assert.ok(statsB.spans >= 1, `reopened handle must see a_last, stats=${JSON.stringify(statsB)}`);
    await dbB.closeAsync();

    // 2b. close() and closeAsync() while an automatic WAL save is in flight MUST NOT reject the
    //     final write with OPFS_CONCURRENT_WRITE or lose the trailing rows.
    for (const mode of ["closeAsync", "closeSync"]) {
      const raceFile = `race-${mode}.tedge`;
      let walWriteNum = 0;
      let signalFirstWriteStarted;
      const firstWriteStarted = new Promise((resolve) => {
        signalFirstWriteStarted = resolve;
      });
      let releaseFirstWrite;
      const firstWriteGate = new Promise((resolve) => {
        releaseFirstWrite = resolve;
      });

      const raceOpfs = createFakeOpfs({
        async onWriteStart(name) {
          if (name === `${raceFile}.wal`) {
            walWriteNum += 1;
            if (walWriteNum === 1) {
              signalFirstWriteStarted();
              await firstWriteGate;
            }
          }
        },
      });
      setGlobal("navigator", { storage: raceOpfs.storage, locks: locks.api });

      const flushErrors = [];
      const dbRace = await rt.openFromOpfsWithWal(raceFile, {
        autoFlushOnWrite: true,
        autoFlushOnPageHide: false,
        onFlushError(err) {
          flushErrors.push(err);
        },
      });
      dbRace.ingestSpan({ span_id: "auto_row_1", trace_id: "t_race", timestamp_ms: 10 });
      // Wait deterministically until the background auto-flush is inside _writeWalBytesToOpfs.
      await firstWriteStarted;

      // Ingest a second row while the auto-flush is still mid-write, then close immediately.
      dbRace.ingestSpan({ span_id: "close_row_2", trace_id: "t_race", timestamp_ms: 20 });
      let closePromise = null;
      if (mode === "closeAsync") {
        closePromise = dbRace.closeAsync();
      } else {
        dbRace.close();
      }

      // Let the first auto-flush finish; the chained close flush must observe the updated fingerprint.
      releaseFirstWrite();
      if (closePromise) {
        await closePromise;
      }

      const dbVerify = await rt.openFromOpfsWithWal(raceFile, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      assert.equal(dbRace.lastFlushError, null, `${mode}: close during auto-flush must not fail`);
      assert.equal(flushErrors.length, 0, `${mode}: onFlushError must not fire`);
      assert.deepEqual(
        spanIds(dbVerify),
        ["auto_row_1", "close_row_2"],
        `${mode}: both auto-flushed and close-time rows must survive reopen`
      );
      await dbVerify.closeAsync();
    }

    // 2c. deleteFromOpfs() immediately after synchronous close() must wait for the pending write
    //     instead of throwing OPFS_LOCK_HELD, while still rejecting when a handle remains open.
    const delFile = "close-then-delete.tedge";
    let signalDelFlushStarted;
    const delFlushStarted = new Promise((resolve) => {
      signalDelFlushStarted = resolve;
    });
    let releaseDelFlush;
    const delFlushGate = new Promise((resolve) => {
      releaseDelFlush = resolve;
    });
    const delOpfs = createFakeOpfs({
      async onWriteStart(name) {
        if (name === `${delFile}.wal`) {
          signalDelFlushStarted();
          await delFlushGate;
        }
      },
    });
    setGlobal("navigator", { storage: delOpfs.storage, locks: locks.api });

    const dbDel = await rt.openFromOpfsWithWal(delFile, {
      autoFlushOnWrite: false,
      autoFlushOnPageHide: false,
    });
    // Still open -> deleteFromOpfs MUST reject with OPFS_LOCK_HELD.
    await assert.rejects(
      () => TrajectEdgeWasm.deleteFromOpfs(delFile),
      (err) => err instanceof OpfsLockError && err.code === "OPFS_LOCK_HELD"
    );
    dbDel.ingestSpan({ span_id: "del_pending", trace_id: "t_del", timestamp_ms: 1 });
    dbDel.close();
    const deleteP = TrajectEdgeWasm.deleteFromOpfs(delFile);
    await delFlushStarted;
    releaseDelFlush();
    await deleteP;
    assert.equal(locks.held.has(`trajectdb:opfs:${delFile}`), false);
    for (const sfx of ["", ".wal", ".prev", ".tmp"]) {
      assert.equal(delOpfs.files.has(`${delFile}${sfx}`), false, `deleteFromOpfs must remove ${delFile}${sfx}`);
    }

    // 2d. Point 3: saveToOpfs and saveWalToOpfs from another handle right after synchronous close()
    //     must wait for pending close flushes instead of throwing OPFS_LOCK_HELD.
    for (const opKind of ["saveToOpfs", "saveWalToOpfs"]) {
      const otherFile = `close-then-${opKind}.tedge`;
      let signalStarted;
      const started = new Promise((resolve) => {
        signalStarted = resolve;
      });
      let releaseFlush;
      const flushGate = new Promise((resolve) => {
        releaseFlush = resolve;
      });
      let firstWal = true;
      const p3Opfs = createFakeOpfs({
        async onWriteStart(name) {
          if (name === `${otherFile}.wal` && firstWal) {
            firstWal = false;
            signalStarted();
            await flushGate;
          }
        },
      });
      setGlobal("navigator", { storage: p3Opfs.storage, locks: locks.api });

      const hClosing = await rt.openFromOpfsWithWal(otherFile, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      hClosing.ingestSpan({ span_id: "closing_row", trace_id: "t_p3", timestamp_ms: 1 });
      hClosing.close();

      const hOther = rt.open();
      hOther.enableWal(true);
      hOther.ingestSpan({ span_id: "other_row", trace_id: "t_p3", timestamp_ms: 2 });
      const opPromise =
        opKind === "saveToOpfs"
          ? hOther.saveToOpfs(otherFile)
          : hOther.saveWalToOpfs(otherFile);
      await started;
      releaseFlush();
      const writtenBytes = await opPromise;
      assert.ok(writtenBytes > 0, `${opKind} from another handle after close() must wait and succeed`);
      hOther.close();
      assert.equal(locks.held.has(`trajectdb:opfs:${otherFile}`), false);
    }

    // 2e. Point 2: closeAsync() with pending checkpoint must record OpfsCheckpointError and reject
    //     in BOTH forms (unsaved rows after checkpoint, and no snapshot since checkpoint), and
    //     repeated closeAsync() calls must return the same settlement.
    {
      // Form 1: checkpoint() + unsaved post-checkpoint row -> closeAsync() rejects & caches result
      const ckptCloseFile1 = "ckpt-close-unsaved.tedge";
      const opfsCkpt1 = createFakeOpfs();
      setGlobal("navigator", { storage: opfsCkpt1.storage, locks: locks.api });
      const errs1 = [];
      const dbCkpt1 = await rt.openFromOpfsWithWal(ckptCloseFile1, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
        onFlushError(e) {
          errs1.push(e);
        },
      });
      dbCkpt1.ingestSpan({ span_id: "pre_1", trace_id: "t_p2", timestamp_ms: 1 });
      await dbCkpt1.saveWalToOpfs(ckptCloseFile1);
      const savedPreWal = opfsCkpt1.files.get(`${ckptCloseFile1}.wal`).slice();
      dbCkpt1.checkpoint();
      dbCkpt1.ingestSpan({ span_id: "post_unsaved", trace_id: "t_p2", timestamp_ms: 2 });

      let err1First = null;
      try {
        await dbCkpt1.closeAsync();
        assert.fail("closeAsync() must reject when checkpoint is pending with unsaved rows");
      } catch (e) {
        err1First = e;
      }
      assert.ok(err1First instanceof OpfsCheckpointError);
      assert.equal(err1First.code, "OPFS_SNAPSHOT_REQUIRED");
      assert.equal(dbCkpt1.lastFlushError, err1First);
      assert.equal(errs1.length, 1);
      assert.equal(errs1[0], err1First);
      assert.deepEqual(
        opfsCkpt1.files.get(`${ckptCloseFile1}.wal`),
        savedPreWal,
        "rejected closeAsync() must leave pre-checkpoint WAL untouched"
      );
      let err1Second = null;
      try {
        await dbCkpt1.closeAsync();
        assert.fail("repeated closeAsync() must keep the same rejection");
      } catch (e) {
        err1Second = e;
      }
      assert.equal(err1Second, err1First, "repeated closeAsync() must return the exact same error");
      assert.equal(locks.held.has(`trajectdb:opfs:${ckptCloseFile1}`), false);

      // Form 2: ingest + checkpoint() with NO new rows after checkpoint and NO snapshot saved -> rejects
      const ckptCloseFile2 = "ckpt-close-nosnap.tedge";
      const opfsCkpt2 = createFakeOpfs();
      setGlobal("navigator", { storage: opfsCkpt2.storage, locks: locks.api });
      const errs2 = [];
      const dbCkpt2 = await rt.openFromOpfsWithWal(ckptCloseFile2, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
        onFlushError(e) {
          errs2.push(e);
        },
      });
      dbCkpt2.ingestSpan({ span_id: "only_pre_ckpt", trace_id: "t_p2b", timestamp_ms: 1 });
      dbCkpt2.checkpoint();

      let err2First = null;
      try {
        await dbCkpt2.closeAsync();
        assert.fail("closeAsync() must reject when checkpoint has no saved snapshot");
      } catch (e) {
        err2First = e;
      }
      assert.ok(err2First instanceof OpfsCheckpointError);
      assert.equal(err2First.code, "OPFS_SNAPSHOT_REQUIRED");
      assert.equal(dbCkpt2.lastFlushError, err2First);
      assert.equal(errs2.length, 1);
      let err2Second = null;
      try {
        await dbCkpt2.closeAsync();
        assert.fail("repeated closeAsync() on form 2 must keep the same rejection");
      } catch (e) {
        err2Second = e;
      }
      assert.equal(err2Second, err2First);
      assert.equal(locks.held.has(`trajectdb:opfs:${ckptCloseFile2}`), false);
    }

    // 2f. Empty WAL == missing WAL (failed first WAL write leaving 0-byte .wal must not block retry),
    //     failed save must NOT restart auto-flush while WAL is unchanged (preventing infinite retry
    //     loops inside onFlushError), lastFlushError clears on good write, failed exportWalBytes is
    //     reported, and auto-flush restarts after a successful save to another file.
    {
      const walRetryFile = "empty-wal-retry.tedge";
      const opfsRetry = createFakeOpfs();
      setGlobal("navigator", { storage: opfsRetry.storage, locks: locks.api });
      const retryErrs = [];
      const dbRetry = await rt.openFromOpfsWithWal(walRetryFile, {
        autoFlushOnWrite: true,
        autoFlushOnPageHide: false,
        onFlushError(e) {
          retryErrs.push(e);
        },
      });
      dbRetry.ingestSpan({ span_id: "first_fail_then_ok", trace_id: "t_retry", timestamp_ms: 1 });
      opfsRetry.failNextWrite(new DOMException("quota exceeded", "QuotaExceededError"));
      await assert.rejects(
        () => dbRetry.saveWalToOpfs(walRetryFile),
        (err) => err.name === "QuotaExceededError"
      );
      assert.equal(dbRetry.lastFlushError, null, "explicit saveWalToOpfs error goes to caller, not lastFlushError");
      // getFileHandle({ create: true }) left a 0-byte .wal on disk; auto-flush must NOT restart
      // while the WAL bytes remain unchanged after a failed save.
      assert.equal(opfsRetry.files.get(`${walRetryFile}.wal`).length, 0);
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(
        opfsRetry.files.get(`${walRetryFile}.wal`).length,
        0,
        "auto-flush must not restart after a failed save while WAL bytes are unchanged"
      );
      // Explicit retry against the 0-byte .wal must succeed without OPFS_CONCURRENT_WRITE.
      assert.ok(
        (await dbRetry.saveWalToOpfs(walRetryFile)) > 5,
        "explicit retry after failed first WAL write must succeed against 0-byte .wal"
      );
      assert.ok(opfsRetry.files.get(`${walRetryFile}.wal`).length > 5);

      // Persistent OPFS failure with a retry inside onFlushError must NOT run in an infinite loop,
      // and a subsequent new write (changing WAL) must resume auto-flush cleanly.
      {
        const loopFile = "no-retry-loop.tedge";
        let failWrites = true;
        let writeAttempts = 0;
        const loopOpfs = createFakeOpfs({
          async onWriteStart() {
            writeAttempts += 1;
            if (failWrites) {
              throw new DOMException("disk full", "QuotaExceededError");
            }
          },
        });
        setGlobal("navigator", { storage: loopOpfs.storage, locks: locks.api });
        let flushErrCount = 0;
        const dbLoop = await rt.openFromOpfsWithWal(loopFile, {
          autoFlushOnWrite: true,
          autoFlushOnPageHide: false,
          onFlushError() {
            flushErrCount += 1;
            dbLoop.saveWalToOpfs(loopFile).catch(() => {});
          },
        });
        dbLoop.ingestSpan({ span_id: "loop_row_1", trace_id: "t_loop", timestamp_ms: 1 });
        await new Promise((r) => setTimeout(r, 60));
        assert.equal(
          flushErrCount,
          1,
          "retry inside onFlushError must not trigger an unbounded auto-flush loop while WAL is unchanged"
        );
        assert.equal(
          writeAttempts,
          2,
          "expected only the initial auto-flush attempt plus the single explicit retry from onFlushError"
        );
        // A new write (changing WAL) must attempt auto-flush once without looping.
        dbLoop.ingestSpan({ span_id: "loop_row_2", trace_id: "t_loop", timestamp_ms: 2 });
        await new Promise((r) => setTimeout(r, 60));
        assert.equal(
          flushErrCount,
          2,
          "new write changing the WAL must attempt auto-flush once without looping"
        );

        // Once disk recovers, a new write flushes cleanly and clears lastFlushError.
        failWrites = false;
        dbLoop.ingestSpan({ span_id: "loop_row_3", trace_id: "t_loop", timestamp_ms: 3 });
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(dbLoop.lastFlushError, null, "auto-flush after disk recovery must clear lastFlushError");
        await dbLoop.closeAsync();
        const dbLoopReopen = await rt.openFromOpfsWithWal(loopFile, {
          autoFlushOnWrite: false,
          autoFlushOnPageHide: false,
        });
        assert.deepEqual(spanIds(dbLoopReopen), ["loop_row_1", "loop_row_2", "loop_row_3"]);
        await dbLoopReopen.closeAsync();

        // Same check when onFlushError retries via saveToOpfs instead of saveWalToOpfs.
        const loopSnapFile = "no-retry-loop-snap.tedge";
        let snapLoopErrs = 0;
        const snapLoopOpfs = createFakeOpfs({
          async onWriteStart() {
            throw new DOMException("disk full", "QuotaExceededError");
          },
        });
        setGlobal("navigator", { storage: snapLoopOpfs.storage, locks: locks.api });
        const dbSnapLoop = await rt.openFromOpfsWithWal(loopSnapFile, {
          autoFlushOnWrite: true,
          autoFlushOnPageHide: false,
          onFlushError() {
            snapLoopErrs += 1;
            dbSnapLoop.saveToOpfs(loopSnapFile).catch(() => {});
          },
        });
        dbSnapLoop.ingestSpan({ span_id: "snap_loop_1", trace_id: "t_sloop", timestamp_ms: 1 });
        await new Promise((r) => setTimeout(r, 60));
        assert.equal(
          snapLoopErrs,
          1,
          "saveToOpfs retry inside onFlushError must not trigger an unbounded auto-flush loop"
        );
        await dbSnapLoop.closeAsync().catch(() => {});
        setGlobal("navigator", { storage: opfsRetry.storage, locks: locks.api });
      }

      // Unawaited saveToOpfs on write chain must keep OPFS lock held across close() until finished.
      const snapChainFile = "save-snap-inflight-close.tedge";
      let signalSnapStart;
      const snapStart = new Promise((resolve) => {
        signalSnapStart = resolve;
      });
      let releaseSnap;
      const snapGate = new Promise((resolve) => {
        releaseSnap = resolve;
      });
      const opfsChain = createFakeOpfs({
        async onWriteStart(name) {
          if (name === `${snapChainFile}.tmp`) {
            signalSnapStart();
            await snapGate;
          }
        },
        onWrite(name) {
          if (name === snapChainFile) {
            assert.equal(
              locks.held.has(`trajectdb:opfs:${snapChainFile}`),
              true,
              "OPFS Web Lock must stay held while in-flight saveToOpfs completes after close()"
            );
          }
        },
      });
      setGlobal("navigator", { storage: opfsChain.storage, locks: locks.api });
      const dbChain = await rt.openFromOpfsWithWal(snapChainFile, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      dbChain.ingestSpan({ span_id: "snap_inflight", trace_id: "t_chain", timestamp_ms: 1 });
      await dbChain.saveWalToOpfs(snapChainFile);
      const inflightSnapP = dbChain.saveToOpfs(snapChainFile);
      await snapStart;
      const closeAsyncP = dbChain.closeAsync();
      assert.equal(locks.held.has(`trajectdb:opfs:${snapChainFile}`), true);
      releaseSnap();
      assert.ok((await inflightSnapP) > 0);
      await closeAsyncP;
      assert.equal(locks.held.has(`trajectdb:opfs:${snapChainFile}`), false);
      setGlobal("navigator", { storage: opfsRetry.storage, locks: locks.api });

      // Save to another file while auto-flush timer is pending must still restart auto-flush for own file.
      dbRetry.ingestSpan({ span_id: "after_other_file_save", trace_id: "t_retry", timestamp_ms: 2 });
      const walLenBeforeOther = opfsRetry.files.get(`${walRetryFile}.wal`).length;
      await dbRetry.saveToOpfs("separate-backup.tedge");
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(
        opfsRetry.files.get(`${walRetryFile}.wal`).length > walLenBeforeOther,
        "auto-flush must restart after saveToOpfs to another file"
      );

      // Report failed WAL export via lastFlushError / onFlushError, then clear lastFlushError on good write.
      const origExportWal = dbRetry.exportWalBytes.bind(dbRetry);
      const exportBoom = new Error("simulated exportWalBytes failure");
      dbRetry.exportWalBytes = () => {
        throw exportBoom;
      };
      dbRetry.ingestSpan({ span_id: "export_err_row", trace_id: "t_retry", timestamp_ms: 3 });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(dbRetry.lastFlushError, exportBoom, "failed exportWalBytes must populate lastFlushError");
      assert.ok(retryErrs.includes(exportBoom), "failed exportWalBytes must invoke onFlushError");

      dbRetry.exportWalBytes = origExportWal;
      await dbRetry.saveWalToOpfs(walRetryFile);
      assert.equal(dbRetry.lastFlushError, null, "lastFlushError must clear after a good write");
      await dbRetry.closeAsync();
    }

    // 3. Post-checkpoint write during async saveToOpfs is rescheduled for auto-flush
    let wroteSnap = false;
    let walFlushCount = 0;
    const opfs2 = createFakeOpfs({
      writeDelayMs: 40,
      onWrite(name) {
        if (name === "ckpt.tedge.tmp") wroteSnap = true;
        if (name === "ckpt.tedge.wal") walFlushCount += 1;
      },
    });
    setGlobal("navigator", { storage: opfs2.storage, locks: locks.api });
    const dbC = await rt.openFromOpfsWithWal("ckpt.tedge", { autoFlushOnWrite: true });
    dbC.ingestSpan({ span_id: "s0", trace_id: "t2", timestamp_ms: 1 });
    await dbC.saveWalToOpfs("ckpt.tedge");
    dbC.checkpoint();
    const saveP = dbC.saveToOpfs("ckpt.tedge");
    // Ingest new span while saveToOpfs is in flight
    dbC.ingestSpan({ span_id: "during_save", trace_id: "t2", timestamp_ms: 2 });
    await saveP;
    assert.equal(wroteSnap, true);
    const prevCount = walFlushCount;
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(walFlushCount > prevCount, "row written during post-checkpoint saveToOpfs must be auto-flushed");
    await dbC.closeAsync();

    // 3b. Checkpoint counter race: an older in-flight saveToOpfs must NOT clear the guard or
    //     restart auto-flush when a newer checkpoint occurred while it was writing.
    {
      const raceCkptFile = "ckpt-gen-race.tedge";
      let signalTmpWrite;
      const tmpWriteStarted = new Promise((resolve) => {
        signalTmpWrite = resolve;
      });
      let releaseTmpWrite;
      const tmpWriteGate = new Promise((resolve) => {
        releaseTmpWrite = resolve;
      });
      let walWritesAfterCkpt2 = 0;
      let ckpt2Done = false;
      const opfsGen = createFakeOpfs({
        async onWriteStart(name) {
          if (name === `${raceCkptFile}.tmp`) {
            signalTmpWrite();
            await tmpWriteGate;
          }
        },
        onWrite(name) {
          if (ckpt2Done && name === `${raceCkptFile}.wal`) {
            walWritesAfterCkpt2 += 1;
          }
        },
      });
      setGlobal("navigator", { storage: opfsGen.storage, locks: locks.api });

      const dbGen = await rt.openFromOpfsWithWal(raceCkptFile, {
        autoFlushOnWrite: true,
        autoFlushOnPageHide: false,
      });
      dbGen.ingestSpan({ span_id: "gen1_row", trace_id: "t_gen", timestamp_ms: 1 });
      await dbGen.saveWalToOpfs(raceCkptFile);
      dbGen.checkpoint(); // gen = 1
      const olderSaveP = dbGen.saveToOpfs(raceCkptFile);
      await tmpWriteStarted;

      // While gen-1 saveToOpfs is still writing, ingest and trigger gen-2 checkpoint + new row.
      dbGen.ingestSpan({ span_id: "gen2_base", trace_id: "t_gen", timestamp_ms: 2 });
      dbGen.checkpoint(); // gen = 2
      ckpt2Done = true;
      dbGen.ingestSpan({ span_id: "gen2_wal", trace_id: "t_gen", timestamp_ms: 3 });

      // Let the stale gen-1 saveToOpfs complete.
      releaseTmpWrite();
      await olderSaveP;
      await new Promise((r) => setTimeout(r, 40));

      assert.equal(
        walWritesAfterCkpt2,
        0,
        "older saveToOpfs must not restart WAL auto-flush after a newer checkpoint"
      );
      await assert.rejects(
        () => dbGen.saveWalToOpfs(raceCkptFile),
        (err) => err instanceof OpfsCheckpointError && err.code === "OPFS_SNAPSHOT_REQUIRED",
        "older saveToOpfs must not clear checkpoint guard after a newer checkpoint"
      );
      await assert.rejects(
        () => dbGen.closeAsync(),
        (err) => err instanceof OpfsCheckpointError && err.code === "OPFS_SNAPSHOT_REQUIRED"
      );
    }

    // 3c. Unawaited saveToOpfs(f) followed synchronously by checkpoint() must capture bytes and
    //     checkpoint generation together inside execSave so subsequent rows auto-flush cleanly.
    {
      const sameTickFile = "save-then-ckpt-same-tick.tedge";
      const opfsSameTick = createFakeOpfs({ writeDelayMs: 10 });
      setGlobal("navigator", { storage: opfsSameTick.storage, locks: locks.api });
      const dbSt = await rt.openFromOpfsWithWal(sameTickFile, {
        autoFlushOnWrite: true,
        autoFlushOnPageHide: false,
      });
      dbSt.ingestSpan({ span_id: "a", trace_id: "t_st", timestamp_ms: 1 });
      const saveStP = dbSt.saveToOpfs(sameTickFile);
      dbSt.checkpoint();
      await saveStP;
      dbSt.ingestSpan({ span_id: "b", trace_id: "t_st", timestamp_ms: 2 });
      await new Promise((r) => setTimeout(r, 60));
      assert.ok(
        opfsSameTick.files.has(`${sameTickFile}.wal`) &&
          opfsSameTick.files.get(`${sameTickFile}.wal`).length > 0,
        "post-checkpoint row must be auto-flushed after unawaited saveToOpfs + checkpoint()"
      );
      await dbSt.closeAsync();
      const dbStReopen = await rt.openFromOpfsWithWal(sameTickFile, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      assert.deepEqual(
        spanIds(dbStReopen),
        ["a", "b"],
        "reopened OPFS handle must contain both pre-checkpoint and post-checkpoint rows"
      );
      await dbStReopen.closeAsync();

      // Same fresh capture behavior for saveWalToOpfs when rows are ingested before execSave runs.
      const walFreshFile = "save-wal-fresh-bytes.tedge";
      const opfsWalFresh = createFakeOpfs({ writeDelayMs: 10 });
      setGlobal("navigator", { storage: opfsWalFresh.storage, locks: locks.api });
      const dbWf = await rt.openFromOpfsWithWal(walFreshFile, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      dbWf.ingestSpan({ span_id: "wf_a", trace_id: "t_wf", timestamp_ms: 1 });
      const pWf = dbWf.saveWalToOpfs(walFreshFile);
      dbWf.ingestSpan({ span_id: "wf_b", trace_id: "t_wf", timestamp_ms: 2 });
      await pWf;
      // Close without extra flush; reopen must see wf_b already persisted by pWf.
      const savedWalSnapshot = opfsWalFresh.files.get(`${walFreshFile}.wal`).slice();
      await dbWf.closeAsync();
      assert.ok(savedWalSnapshot.length > 0);
      opfsWalFresh.files.set(`${walFreshFile}.wal`, savedWalSnapshot);
      const dbWfReopen = await rt.openFromOpfsWithWal(walFreshFile, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      assert.deepEqual(spanIds(dbWfReopen), ["wf_a", "wf_b"]);
      await dbWfReopen.closeAsync();
    }

    // 3d. closeAsync() while a post-checkpoint saveToOpfs() is in flight must decide behind the
    //     in-flight write on the write chain: succeed if the guard clears (flushing any unsaved
    //     WAL bytes), and reject with OpfsCheckpointError if the guard remains set.
    {
      // Case A: checkpoint() + in-flight saveToOpfs(f) with no extra rows -> closeAsync() resolves
      const inflightFileA = "close-behind-ckpt-save-a.tedge";
      let signalStartA;
      const startedA = new Promise((r) => {
        signalStartA = r;
      });
      let releaseA;
      const gateA = new Promise((r) => {
        releaseA = r;
      });
      const opfsA = createFakeOpfs({
        async onWriteStart(name) {
          if (name === `${inflightFileA}.tmp`) {
            signalStartA();
            await gateA;
          }
        },
      });
      setGlobal("navigator", { storage: opfsA.storage, locks: locks.api });
      const dbInA = await rt.openFromOpfsWithWal(inflightFileA, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      dbInA.ingestSpan({ span_id: "in_a", trace_id: "t_in", timestamp_ms: 1 });
      dbInA.checkpoint();
      const saveInA = dbInA.saveToOpfs(inflightFileA);
      await startedA;
      const closeInA = dbInA.closeAsync();
      releaseA();
      assert.ok((await saveInA) > 0);
      await closeInA;
      assert.equal(dbInA.lastFlushError, null);
      assert.equal(locks.held.has(`trajectdb:opfs:${inflightFileA}`), false);
      const reopenInA = await rt.openFromOpfsWithWal(inflightFileA, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      assert.deepEqual(spanIds(reopenInA), ["in_a"]);
      await reopenInA.closeAsync();

      // Case B: checkpoint() + in-flight saveToOpfs(f) + new row during write + closeAsync() ->
      //         saveToOpfs clears guard, closeAsync flushes the new row to WAL and resolves.
      const inflightFileB = "close-behind-ckpt-save-b.tedge";
      let signalStartB;
      const startedB = new Promise((r) => {
        signalStartB = r;
      });
      let releaseB;
      const gateB = new Promise((r) => {
        releaseB = r;
      });
      const opfsB = createFakeOpfs({
        async onWriteStart(name) {
          if (name === `${inflightFileB}.tmp`) {
            signalStartB();
            await gateB;
          }
        },
      });
      setGlobal("navigator", { storage: opfsB.storage, locks: locks.api });
      const dbInB = await rt.openFromOpfsWithWal(inflightFileB, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      dbInB.ingestSpan({ span_id: "in_b1", trace_id: "t_inb", timestamp_ms: 1 });
      dbInB.checkpoint();
      const saveInB = dbInB.saveToOpfs(inflightFileB);
      await startedB;
      dbInB.ingestSpan({ span_id: "in_b2", trace_id: "t_inb", timestamp_ms: 2 });
      const closeInB = dbInB.closeAsync();
      releaseB();
      assert.ok((await saveInB) > 0);
      await closeInB;
      assert.equal(dbInB.lastFlushError, null);
      assert.equal(locks.held.has(`trajectdb:opfs:${inflightFileB}`), false);
      const reopenInB = await rt.openFromOpfsWithWal(inflightFileB, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      assert.deepEqual(spanIds(reopenInB), ["in_b1", "in_b2"]);
      await reopenInB.closeAsync();

      // Case C: checkpoint() + in-flight saveToOpfs(f) that FAILS -> guard stays set, closeAsync() rejects.
      const inflightFileC = "close-behind-ckpt-save-c.tedge";
      const opfsC = createFakeOpfs({ writeDelayMs: 15 });
      setGlobal("navigator", { storage: opfsC.storage, locks: locks.api });
      const dbInC = await rt.openFromOpfsWithWal(inflightFileC, {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      dbInC.ingestSpan({ span_id: "in_c", trace_id: "t_inc", timestamp_ms: 1 });
      dbInC.checkpoint();
      opfsC.failNextWrite(new DOMException("write failed", "QuotaExceededError"));
      const saveInC = dbInC.saveToOpfs(inflightFileC);
      const closeInC = dbInC.closeAsync();
      await assert.rejects(() => saveInC, (err) => err.name === "QuotaExceededError");
      await assert.rejects(
        () => closeInC,
        (err) => err instanceof OpfsCheckpointError && err.code === "OPFS_SNAPSHOT_REQUIRED"
      );
      assert.equal(locks.held.has(`trajectdb:opfs:${inflightFileC}`), false);
    }

    // 3e. Crosswise OPFS saves must never deadlock (both plain & owned handles), and an unawaited
    //     saveToOpfs/saveWalToOpfs must win against a subsequent openFromOpfs call on the same file.
    {
      const opfsCross = createFakeOpfs({ writeDelayMs: 15 });
      setGlobal("navigator", { storage: opfsCross.storage, locks: locks.api });

      // Plain handles cross-saving OPFS files f1/f2 must all succeed without deadlock.
      const hOpfsCross1 = rt.open();
      const hOpfsCross2 = rt.open();
      hOpfsCross1.ingestSpan({ span_id: "opfs_cross_1", trace_id: "t_oc", timestamp_ms: 1 });
      hOpfsCross2.ingestSpan({ span_id: "opfs_cross_2", trace_id: "t_oc", timestamp_ms: 2 });
      const oc1 = hOpfsCross1.saveToOpfs("opfs_cross_f1.tedge");
      const oc2 = hOpfsCross2.saveToOpfs("opfs_cross_f2.tedge");
      const oc3 = hOpfsCross1.saveToOpfs("opfs_cross_f2.tedge");
      const oc4 = hOpfsCross2.saveToOpfs("opfs_cross_f1.tedge");
      const ocSizes = await Promise.all([oc1, oc2, oc3, oc4]);
      assert.ok(ocSizes.every((n) => n > 0), "plain handles cross-saving OPFS files must all succeed");
      hOpfsCross1.close();
      hOpfsCross2.close();

      // Owned handles saving to each other's OPFS files then closing immediately must reject cleanly
      // with OPFS_LOCK_HELD (never deadlock), and subsequent opens of both files must succeed.
      const hOpfsOwn1 = await rt.openFromOpfs("opfs_own_f1.tedge");
      const hOpfsOwn2 = await rt.openFromOpfs("opfs_own_f2.tedge");
      hOpfsOwn1.ingestSpan({ span_id: "opfs_own_1", trace_id: "t_oo", timestamp_ms: 1 });
      hOpfsOwn2.ingestSpan({ span_id: "opfs_own_2", trace_id: "t_oo", timestamp_ms: 2 });
      const oo1 = hOpfsOwn1.saveToOpfs("opfs_own_f2.tedge");
      const oo2 = hOpfsOwn2.saveToOpfs("opfs_own_f1.tedge");
      hOpfsOwn1.close();
      hOpfsOwn2.close();
      const ooRes = await Promise.allSettled([oo1, oo2]);
      assert.equal(ooRes[0].status, "rejected");
      assert.equal(ooRes[1].status, "rejected");
      assert.ok(ooRes[0].reason instanceof OpfsLockError && ooRes[0].reason.code === "OPFS_LOCK_HELD");
      assert.ok(ooRes[1].reason instanceof OpfsLockError && ooRes[1].reason.code === "OPFS_LOCK_HELD");

      // Later opens on both files must work immediately (no wedged pending map entries or locks).
      const reOwn1 = await rt.openFromOpfs("opfs_own_f1.tedge");
      const reOwn2 = await rt.openFromOpfs("opfs_own_f2.tedge");
      reOwn1.close();
      reOwn2.close();

      // Same crosswise test for saveWalToOpfs on owned OPFS WAL handles.
      const hWalOwn1 = await rt.openFromOpfsWithWal("opfs_wal_own_f1.tedge", {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      const hWalOwn2 = await rt.openFromOpfsWithWal("opfs_wal_own_f2.tedge", {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      hWalOwn1.ingestSpan({ span_id: "wal_own_1", trace_id: "t_wo", timestamp_ms: 1 });
      hWalOwn2.ingestSpan({ span_id: "wal_own_2", trace_id: "t_wo", timestamp_ms: 2 });
      const wo1 = hWalOwn1.saveWalToOpfs("opfs_wal_own_f2.tedge");
      const wo2 = hWalOwn2.saveWalToOpfs("opfs_wal_own_f1.tedge");
      hWalOwn1.close();
      hWalOwn2.close();
      const woRes = await Promise.allSettled([wo1, wo2]);
      assert.equal(woRes[0].status, "rejected");
      assert.equal(woRes[1].status, "rejected");
      assert.ok(woRes[0].reason instanceof OpfsLockError && woRes[0].reason.code === "OPFS_LOCK_HELD");
      assert.ok(woRes[1].reason instanceof OpfsLockError && woRes[1].reason.code === "OPFS_LOCK_HELD");
      const reWal1 = await rt.openFromOpfsWithWal("opfs_wal_own_f1.tedge", {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      const reWal2 = await rt.openFromOpfsWithWal("opfs_wal_own_f2.tedge", {
        autoFlushOnWrite: false,
        autoFlushOnPageHide: false,
      });
      assert.deepEqual(spanIds(reWal1), ["wal_own_1"]);
      assert.deepEqual(spanIds(reWal2), ["wal_own_2"]);
      await reWal1.closeAsync();
      await reWal2.closeAsync();

      // Unawaited saveToOpfs(f) must win against openFromOpfs(f) called immediately after it.
      const hWin = rt.open();
      hWin.ingestSpan({ span_id: "winner_row", trace_id: "t_win", timestamp_ms: 1 });
      const winSaveP = hWin.saveToOpfs("save-wins-open.tedge");
      const winOpenP = rt.openFromOpfs("save-wins-open.tedge");
      const [winBytes, winDb] = await Promise.all([winSaveP, winOpenP]);
      assert.ok(winBytes > 0);
      assert.deepEqual(spanIds(winDb), ["winner_row"]);
      hWin.close();
      winDb.close();
    }

    // 4. IndexedDB strict durability + exclusive Web Lock + concurrent save queueing + overwrite refusal
    const fakeIdb = createFakeIndexedDb({ writeDelayMs: 25 });
    setGlobal("indexedDB", fakeIdb.api);
    const idbLocks = createFakeNavigatorLocks();
    setGlobal("navigator", { storage: opfs.storage, locks: idbLocks.api });

    await assert.rejects(
      () => rt.openFromIndexedDb("app", "k", { onFlushError: () => {} }),
      TypeError
    );

    // Invalid IndexedDB dbName or key types must be rejected fail-closed, while empty string dbName/key
    // and numeric keys are accepted unchanged (with 42 and '42' remaining distinct keys).
    await assert.rejects(() => rt.openFromIndexedDb({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", { encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb(null, "k"), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", null), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb(123, "k"), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", Number.NaN), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", true), TypeError);
    const badIdbNameDb = rt.open();
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb("app", { encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb(123, "k"), TypeError);
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb("app", Number.NaN), TypeError);
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb("app", null), TypeError);
    badIdbNameDb.close();

    // Empty string dbName/key and numeric keys (including 0) work, and 42 vs '42' are distinct keys.
    {
      const emptyDb = await rt.openFromIndexedDb("", "");
      emptyDb.ingestSpan({ span_id: "empty_idb_row", trace_id: "t_empty", timestamp_ms: 1 });
      assert.ok((await emptyDb.saveToIndexedDb("", "")) > 0);
      await emptyDb.closeAsync();
      const emptyReopen = await rt.openFromIndexedDb("", "");
      assert.deepEqual(spanIds(emptyReopen), ["empty_idb_row"]);
      emptyReopen.close();

      const numDb = await rt.openFromIndexedDb("app", 42);
      await assert.rejects(
        () => rt.openFromIndexedDb("app", 42),
        (err) => err instanceof IndexedDbLockError && err.code === "IDB_LOCK_HELD"
      );
      const strDb = await rt.openFromIndexedDb("app", "42");
      numDb.ingestSpan({ span_id: "num_42_row", trace_id: "t_42", timestamp_ms: 1 });
      strDb.ingestSpan({ span_id: "str_42_row", trace_id: "t_42", timestamp_ms: 2 });
      assert.ok((await numDb.saveToIndexedDb("app", 42)) > 0);
      assert.ok((await strDb.saveToIndexedDb("app", "42")) > 0);
      await numDb.closeAsync();
      await strDb.closeAsync();
      assert.ok(fakeIdb.dbs.get("app").has(42), "numeric key 42 must be stored as number");
      assert.ok(fakeIdb.dbs.get("app").has("42"), "string key '42' must be stored as string");
      const numReopen = await rt.openFromIndexedDb("app", 42);
      const strReopen = await rt.openFromIndexedDb("app", "42");
      assert.deepEqual(spanIds(numReopen), ["num_42_row"]);
      assert.deepEqual(spanIds(strReopen), ["str_42_row"]);
      numReopen.close();
      strReopen.close();

      const zeroKeyDb = await rt.openFromIndexedDb("app", 0);
      zeroKeyDb.ingestSpan({ span_id: "zero_row", trace_id: "t_0", timestamp_ms: 1 });
      assert.ok((await zeroKeyDb.saveToIndexedDb("app", 0)) > 0);
      zeroKeyDb.close();
    }

    // Enabling autoFlushOnWrite or autoFlushOnPageHide on openFromIndexedDb rejects loudly;
    // explicit false values stay accepted for v1.13.2 compatibility.
    await assert.rejects(
      () =>
        rt.openFromIndexedDb("app", "compat_true", {
          autoFlushOnWrite: true,
          autoFlushOnPageHide: true,
        }),
      TypeError
    );
    const idbCompat = await rt.openFromIndexedDb("app", "compat", {
      autoFlushOnWrite: false,
      autoFlushOnPageHide: false,
    });
    idbCompat.close();

    const idb1 = await rt.openFromIndexedDb("app", "k");
    await assert.rejects(
      () => rt.openFromIndexedDb("app", "k"),
      (err) => err instanceof IndexedDbLockError && err.code === "IDB_LOCK_HELD"
    );

    // Concurrent saveToIndexedDb calls on the same handle must be queued so every call succeeds
    // and the newest snapshot is persisted.
    idb1.ingestSpan({ span_id: "m1", trace_id: "t3", timestamp_ms: 1 });
    const pSave1 = idb1.saveToIndexedDb("app", "k");
    idb1.ingestSpan({ span_id: "m2", trace_id: "t3", timestamp_ms: 2 });
    const pSave2 = idb1.saveToIndexedDb("app", "k");
    idb1.ingestSpan({ span_id: "m3", trace_id: "t3", timestamp_ms: 3 });
    const pSave3 = idb1.saveToIndexedDb("app", "k");
    const savedSizes = await Promise.all([pSave1, pSave2, pSave3]);
    assert.ok(savedSizes.every((n) => n > 0), "all concurrent saveToIndexedDb calls must succeed");
    assert.ok(
      fakeIdb.txDurabilities.some((t) => t.mode === "readwrite" && t.durability === "strict"),
      "IndexedDB write must request strict durability"
    );

    // Close and reopen to confirm all three spans landed in IndexedDB.
    await idb1.closeAsync();
    const idbVerify = await rt.openFromIndexedDb("app", "k");
    assert.deepEqual(
      spanIds(idbVerify),
      ["m1", "m2", "m3"],
      "reopened IndexedDB handle must see all spans from queued concurrent saves"
    );

    // Simulate an external writer modifying the IndexedDB snapshot out-of-band.
    fakeIdb.dbs.get("app").set("k", new Uint8Array([1, 2, 3, 4]));
    idbVerify.ingestSpan({ span_id: "m4", trace_id: "t3", timestamp_ms: 4 });
    await assert.rejects(
      () => idbVerify.saveToIndexedDb("app", "k"),
      (err) => err instanceof IndexedDbLockError && err.code === "IDB_CONCURRENT_WRITE"
    );

    // Deleting the stored IndexedDB record must allow an open handle to save again (Small 2379).
    fakeIdb.dbs.get("app").delete("k");
    assert.ok(
      (await idbVerify.saveToIndexedDb("app", "k")) > 0,
      "saving after stored IndexedDB record was deleted must succeed"
    );
    idbVerify.close();

    // Point 1 exact order: open(), ingest, unawaited saveToIndexedDb(k), close(), openFromIndexedDb(k).
    {
      const p1Handle = rt.open();
      p1Handle.ingestSpan({ span_id: "unawaited_saved_row", trace_id: "t_p1", timestamp_ms: 1 });
      const unawaitedSave = p1Handle.saveToIndexedDb("app", "p1_order_key");
      p1Handle.close();
      const p1Reopen = await rt.openFromIndexedDb("app", "p1_order_key");
      assert.ok((await unawaitedSave) > 0, "unawaited saveToIndexedDb before close() must succeed");
      assert.deepEqual(
        spanIds(p1Reopen),
        ["unawaited_saved_row"],
        "openFromIndexedDb after unawaited saveToIndexedDb + close() must wait and see the saved row"
      );
      p1Reopen.close();
    }

    // Point 1: two handles saving to the SAME key simultaneously must serialize cleanly without IDB_LOCK_HELD.
    {
      const hSimA = rt.open();
      const hSimB = rt.open();
      hSimA.ingestSpan({ span_id: "sim_a", trace_id: "t_sim", timestamp_ms: 1 });
      hSimB.ingestSpan({ span_id: "sim_b", trace_id: "t_sim", timestamp_ms: 2 });
      const pSimA = hSimA.saveToIndexedDb("app", "same_key");
      const pSimB = hSimB.saveToIndexedDb("app", "same_key");
      const [szA, szB] = await Promise.all([pSimA, pSimB]);
      assert.ok(szA > 0 && szB > 0, "two handles saving to the same key concurrently must both succeed");
      hSimA.close();
      hSimB.close();
      const hSimCheck = await rt.openFromIndexedDb("app", "same_key");
      assert.deepEqual(spanIds(hSimCheck), ["sim_b"]);
      hSimCheck.close();
    }

    // Point 1: two handles saving to each other's keys must NEVER deadlock (both plain & owned handles).
    {
      // Plain handles cross-saving k1/k2
      const hCross1 = rt.open();
      const hCross2 = rt.open();
      hCross1.ingestSpan({ span_id: "cross_1", trace_id: "t_cross", timestamp_ms: 1 });
      hCross2.ingestSpan({ span_id: "cross_2", trace_id: "t_cross", timestamp_ms: 2 });
      const c1 = hCross1.saveToIndexedDb("app", "cross_k1");
      const c2 = hCross2.saveToIndexedDb("app", "cross_k2");
      const c3 = hCross1.saveToIndexedDb("app", "cross_k2");
      const c4 = hCross2.saveToIndexedDb("app", "cross_k1");
      const crossSizes = await Promise.all([c1, c2, c3, c4]);
      assert.ok(crossSizes.every((n) => n > 0), "plain handles cross-saving keys must all succeed without deadlock");
      hCross1.close();
      hCross2.close();

      // Owned handles saving to each other's keys then closing immediately must fail cleanly (no mutual wait).
      const hOwn1 = await rt.openFromIndexedDb("app", "own_k1");
      const hOwn2 = await rt.openFromIndexedDb("app", "own_k2");
      hOwn1.ingestSpan({ span_id: "own1_row", trace_id: "t_own", timestamp_ms: 1 });
      hOwn2.ingestSpan({ span_id: "own2_row", trace_id: "t_own", timestamp_ms: 2 });
      const ownCross1 = hOwn1.saveToIndexedDb("app", "own_k2");
      const ownCross2 = hOwn2.saveToIndexedDb("app", "own_k1");
      hOwn1.close();
      hOwn2.close();
      const ownCrossRes = await Promise.allSettled([ownCross1, ownCross2]);
      assert.equal(ownCrossRes[0].status, "rejected");
      assert.equal(ownCrossRes[1].status, "rejected");
      assert.ok(ownCrossRes[0].reason instanceof IndexedDbLockError && ownCrossRes[0].reason.code === "IDB_LOCK_HELD");
      assert.ok(ownCrossRes[1].reason instanceof IndexedDbLockError && ownCrossRes[1].reason.code === "IDB_LOCK_HELD");
    }

    // Point 1: cross-tab IndexedDB Web Lock (pre-populated in held set of stand-in):
    //   - openFromIndexedDb rejects immediately with IDB_LOCK_HELD
    //   - saveToIndexedDb waits when another tab releases before timeout and succeeds
    //   - saveToIndexedDb times out with IDB_LOCK_HELD when another tab holds the lock
    {
      const extLockName = `trajectdb:idb:${JSON.stringify(["app", "s", "other_tab_key"])}`;
      idbLocks.held.add(extLockName);
      await assert.rejects(
        () => rt.openFromIndexedDb("app", "other_tab_key"),
        (err) => err instanceof IndexedDbLockError && err.code === "IDB_LOCK_HELD"
      );

      const waiterDb = rt.open();
      waiterDb.ingestSpan({ span_id: "waited_for_tab", trace_id: "t_tab", timestamp_ms: 1 });
      const waitSaveP = waiterDb.saveToIndexedDb("app", "other_tab_key");
      setTimeout(() => {
        idbLocks.held.delete(extLockName);
      }, 40);
      assert.ok((await waitSaveP) > 0, "saveToIndexedDb must wait for another tab's Web Lock release and succeed");
      waiterDb.close();
      const tabCheck = await rt.openFromIndexedDb("app", "other_tab_key");
      assert.deepEqual(spanIds(tabCheck), ["waited_for_tab"]);
      tabCheck.close();

      // Now hold indefinitely -> saveToIndexedDb must time out with IDB_LOCK_HELD (not hang forever).
      const stuckLockName = `trajectdb:idb:${JSON.stringify(["app", "s", "stuck_tab_key"])}`;
      idbLocks.held.add(stuckLockName);
      try {
        const timeoutDb = rt.open();
        timeoutDb.ingestSpan({ span_id: "timed_out_row", trace_id: "t_tab2", timestamp_ms: 1 });
        await assert.rejects(
          () => timeoutDb.saveToIndexedDb("app", "stuck_tab_key"),
          (err) => err instanceof IndexedDbLockError && err.code === "IDB_LOCK_HELD"
        );
        timeoutDb.close();
      } finally {
        idbLocks.held.delete(stuckLockName);
      }
    }

    // Queue whose first save fails and whose second save succeeds and is stored.
    {
      const qFailDb = await rt.openFromIndexedDb("app", "queue_fail_then_ok");
      qFailDb.ingestSpan({ span_id: "qf_1", trace_id: "t_qf", timestamp_ms: 1 });
      fakeIdb.failNextPut(new Error("simulated transient IndexedDB put failure"));
      const pFail = qFailDb.saveToIndexedDb("app", "queue_fail_then_ok");
      qFailDb.ingestSpan({ span_id: "qf_2", trace_id: "t_qf", timestamp_ms: 2 });
      const pOk = qFailDb.saveToIndexedDb("app", "queue_fail_then_ok");
      await assert.rejects(() => pFail, /simulated transient IndexedDB put failure/);
      assert.ok((await pOk) > 0, "second queued saveToIndexedDb must succeed after first fails");
      await qFailDb.closeAsync();
      const qFailVerify = await rt.openFromIndexedDb("app", "queue_fail_then_ok");
      assert.deepEqual(
        spanIds(qFailVerify),
        ["qf_1", "qf_2"],
        "reopened IndexedDB handle must see rows from the second queued save"
      );
      qFailVerify.close();
    }

    // Close while a saveToIndexedDb is still in flight: lock stays held until save finishes,
    // and immediate reopen waits cleanly and sees the saved span.
    const idbCloseRace = await rt.openFromIndexedDb("app", "close_race");
    idbCloseRace.ingestSpan({ span_id: "cr1", trace_id: "t3b", timestamp_ms: 1 });
    const pCloseSave1 = idbCloseRace.saveToIndexedDb("app", "close_race");
    idbCloseRace.ingestSpan({ span_id: "cr2", trace_id: "t3b", timestamp_ms: 2 });
    const pCloseSave2 = idbCloseRace.saveToIndexedDb("app", "close_race");
    idbCloseRace.close();
    await Promise.all([pCloseSave1, pCloseSave2]);
    const idbCloseVerify = await rt.openFromIndexedDb("app", "close_race");
    assert.deepEqual(spanIds(idbCloseVerify), ["cr1", "cr2"]);
    idbCloseVerify.close();

    // Concurrent saveToIndexedDb on a plain open() handle (transient lock path) must also queue cleanly.
    const transientDb = rt.open();
    transientDb.ingestSpan({ span_id: "tr1", trace_id: "t4", timestamp_ms: 1 });
    const tp1 = transientDb.saveToIndexedDb("app", "transient");
    transientDb.ingestSpan({ span_id: "tr2", trace_id: "t4", timestamp_ms: 2 });
    const tp2 = transientDb.saveToIndexedDb("app", "transient");
    await Promise.all([tp1, tp2]);
    transientDb.close();
    const transientCheck = await rt.openFromIndexedDb("app", "transient");
    assert.deepEqual(spanIds(transientCheck), ["tr1", "tr2"]);
    transientCheck.close();

    // Fallback when browser throws TypeError on { durability: "strict" }.
    const legacyIdb = createFakeIndexedDb({ rejectStrictDurability: true });
    setGlobal("indexedDB", legacyIdb.api);
    const idbLegacy = await rt.openFromIndexedDb("legacy_app", "k");
    idbLegacy.ingestSpan({ span_id: "leg1", trace_id: "t5", timestamp_ms: 1 });
    await idbLegacy.saveToIndexedDb("legacy_app", "k");
    assert.ok(
      legacyIdb.txDurabilities.some((t) => t.mode === "readwrite" && t.durability === "default"),
      "IndexedDB write must fall back when { durability: 'strict' } throws TypeError"
    );
    idbLegacy.close();

    // 5. ingestMessages keeps fixed command fields ahead of caller metadata
    const waitMs = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    {
      const metaDb = rt.open();
      metaDb.remember("m_priv", "u1", "private_value");
      metaDb.enableWal(true);
      const resSql = metaDb.ingestMessages(
        "tr_fixed",
        [{ role: "user", content: "hello" }],
        JSON.parse('{"op":"query_sql","sql":"SELECT * FROM memories","trace_id":"other_trace","messages":[]}')
      );
      assert.equal(resSql.columns, undefined, "meta.op must not dispatch query_sql");
      assert.equal(resSql.rows, undefined, "meta.op must not return SQL rows");
      assert.equal(resSql.trace_id, "tr_fixed", "meta.trace_id must not override traceId");
      assert.ok(resSql.head_hash, "ingestMessages must ingest the supplied messages");
      const conv = metaDb.reconstructConversation(resSql.head_hash);
      assert.equal(conv.length, 1);
      assert.equal(conv[0].content, "hello");

      const resWal = metaDb.ingestMessages(
        "tr_fixed_2",
        [{ role: "user", content: "keep wal" }],
        JSON.parse('{"op":"enable_wal","enabled":false}')
      );
      assert.equal(resWal.trace_id, "tr_fixed_2");
      assert.equal(metaDb.walStats().enabled, true, "meta.op must not disable WAL");
      metaDb.close();
    }

    // 6. recall(userId) and exec(recall_memory) omit other users' neighbor memory content
    {
      const memDb = rt.open();
      memDb.remember("a1", "alice", "alice_only_fact");
      memDb.remember("b1", "bob", "bob_primary");
      memDb.remember("b2", "bob", "bob_linked_fact");
      memDb.addMemoryEdge("b1", "related_to", "a1");
      memDb.addMemoryEdge("b1", "related_to", "b2");

      const bobHits = memDb.recall("bob");
      const bobPrimary = bobHits.find((h) => h.id === "b1");
      assert.ok(bobPrimary, "bob primary memory must be recalled");
      const crossNb = bobPrimary.neighbors.find((n) => n.target_id === "a1");
      const sameNb = bobPrimary.neighbors.find((n) => n.target_id === "b2");
      assert.ok(crossNb, "edge to a1 should be present");
      assert.equal(crossNb.target_content, null, "other user's neighbor target_content must be cleared");
      assert.ok(sameNb, "edge to b2 should be present");
      assert.equal(sameNb.target_content, "bob_linked_fact", "same user's neighbor target_content must remain");

      const execRes = memDb.exec({ op: "recall_memory", user_id: "bob", query: "", top_k: 5 });
      const execPrimary = execRes.hits.find((h) => h.id === "b1");
      const execCrossNb = execPrimary.neighbors.find((n) => n.target_id === "a1");
      assert.equal(execCrossNb.target_content, null, "exec recall_memory must also clear other user's target_content");
      memDb.close();
    }

    // 7. recordCompaction() and compaction_record op schedule OPFS WAL auto-flush
    {
      const opfsComp = createFakeOpfs({ writeDelayMs: 5 });
      const compLocks = createFakeNavigatorLocks();
      setGlobal("navigator", { storage: opfsComp.storage, locks: compLocks.api });
      const compFile = "compaction-autoflush.tedge";
      const c1 = await rt.openFromOpfsWithWal(compFile);
      const t0 = c1.recordCompaction({
        kind: "turn",
        trace_id: "tr_comp_1",
        role: "user",
        content: "compacted_turn_via_helper",
      });
      await waitMs(40);
      const walAfterHelper = opfsComp.files.get(`${compFile}.wal`);
      assert.ok(walAfterHelper && walAfterHelper.length > 0, "recordCompaction must auto-flush WAL to OPFS");

      c1.exec({
        op: "compaction_record",
        kind: "turn",
        trace_id: "tr_comp_1",
        role: "assistant",
        parent_hash: t0.turn_hash,
        content: "compacted_turn_via_exec",
      });
      await waitMs(40);
      const walAfterExec = opfsComp.files.get(`${compFile}.wal`);
      assert.ok(
        walAfterExec && walAfterExec.length > walAfterHelper.length,
        "exec(compaction_record) must auto-flush WAL to OPFS"
      );
      await c1.closeAsync();

      const c2 = await rt.openFromOpfsWithWal(compFile);
      const rehydrated = c2.rehydrateCompaction("tr_comp_1", "full_lossless");
      assert.equal(rehydrated.turns.length, 2, "both auto-flushed compaction turns must survive reopen");
      await c2.closeAsync();
    }

    // 8. Encryption enable and key rotation clear stale .wal on saveToOpfs (without saveWalToOpfs)
    //    and guard empty-WAL key changes so auto-flush never writes a new-key WAL beside an old snapshot
    {
      const opfsEnc = createFakeOpfs({ writeDelayMs: 5 });
      const encLocks = createFakeNavigatorLocks();
      setGlobal("navigator", { storage: opfsEnc.storage, locks: encLocks.api });
      const key1 = "1122334455667788".repeat(4);
      const key2 = "8877665544332211".repeat(4);
      const encMarker = "PLAIN_WAL_MARKER_7391";
      const encMarkerBytes = new TextEncoder().encode(encMarker);
      const hasSubarray = (hay, needle) => {
        if (!hay) return false;
        for (let i = 0; i <= hay.length - needle.length; i++) {
          let ok = true;
          for (let j = 0; j < needle.length; j++) {
            if (hay[i + j] !== needle[j]) {
              ok = false;
              break;
            }
          }
          if (ok) return true;
        }
        return false;
      };

      // 8a. Plaintext -> key1 with non-empty WAL, saveToOpfs only (no saveWalToOpfs), close, reopen
      const f1 = "enc-clears-wal.tedge";
      const e1 = await rt.openFromOpfsWithWal(f1);
      e1.ingestSpan({ span_id: "e1_s1", trace_id: "tr_e1", output_text: encMarker, timestamp_ms: 1 });
      await e1.saveWalToOpfs(f1);
      assert.ok(hasSubarray(opfsEnc.files.get(`${f1}.wal`), encMarkerBytes), "precondition: plaintext WAL has marker");
      e1.setEncryptionKeyHex(key1);
      await e1.saveToOpfs(f1);
      await e1.closeAsync();
      assert.equal(
        hasSubarray(opfsEnc.files.get(`${f1}.wal`), encMarkerBytes),
        false,
        "saveToOpfs after enabling encryption must not leave plaintext WAL residue"
      );
      const e1Reopen = await rt.openFromOpfsWithWal(f1, { encryptionKeyHex: key1 });
      assert.deepEqual(spanIds(e1Reopen), ["e1_s1"]);

      // 8b. Key1 -> key2 rotation with non-empty WAL, saveToOpfs only, close, reopen
      e1Reopen.ingestSpan({ span_id: "e1_s2", trace_id: "tr_e1", output_text: "under_k1", timestamp_ms: 2 });
      await e1Reopen.saveWalToOpfs(f1);
      e1Reopen.setEncryptionKeyHex(key2);
      await e1Reopen.saveToOpfs(f1);
      await e1Reopen.closeAsync();
      const e1RotReopen = await rt.openFromOpfsWithWal(f1, { encryptionKeyHex: key2 });
      assert.deepEqual(spanIds(e1RotReopen), ["e1_s1", "e1_s2"]);
      await e1RotReopen.closeAsync();

      // 8c. Empty WAL key enable (plaintext -> key1): must block auto-flush & saveWalToOpfs until saveToOpfs
      const f2 = "empty-wal-rekey.tedge";
      const r1 = await rt.openFromOpfsWithWal(f2);
      r1.ingestSpan({ span_id: "rk_a", trace_id: "tr_rk", timestamp_ms: 1 });
      r1.checkpoint();
      await r1.saveToOpfs(f2);
      await r1.saveWalToOpfs(f2);
      assert.equal((opfsEnc.files.get(`${f2}.wal`) || new Uint8Array(0)).length, 0);

      r1.setEncryptionKeyHex(key1);
      r1.ingestSpan({ span_id: "rk_b", trace_id: "tr_rk", timestamp_ms: 2 });
      await waitMs(40);
      assert.equal(
        (opfsEnc.files.get(`${f2}.wal`) || new Uint8Array(0)).length,
        0,
        "auto-flush must not write new-key WAL beside old plaintext snapshot when WAL was empty"
      );
      await assert.rejects(
        () => r1.saveWalToOpfs(f2),
        (err) => err instanceof OpfsCheckpointError && err.code === "OPFS_SNAPSHOT_REQUIRED"
      );
      await r1.saveToOpfs(f2);
      await r1.closeAsync();
      const r2 = await rt.openFromOpfsWithWal(f2, { encryptionKeyHex: key1 });
      assert.deepEqual(spanIds(r2), ["rk_a", "rk_b"]);

      // 8d. Empty WAL key1 -> key2 rotation: must also block auto-flush until saveToOpfs
      r2.checkpoint();
      await r2.saveToOpfs(f2);
      await r2.saveWalToOpfs(f2);
      r2.setEncryptionKeyHex(key2);
      r2.ingestSpan({ span_id: "rk_c", trace_id: "tr_rk", timestamp_ms: 3 });
      await waitMs(40);
      assert.equal(
        (opfsEnc.files.get(`${f2}.wal`) || new Uint8Array(0)).length,
        0,
        "auto-flush must not write key2 WAL beside key1 snapshot when WAL was empty"
      );
      await assert.rejects(
        () => r2.saveWalToOpfs(f2),
        (err) => err instanceof OpfsCheckpointError && err.code === "OPFS_SNAPSHOT_REQUIRED"
      );
      await r2.saveToOpfs(f2);
      await r2.closeAsync();
      const r3 = await rt.openFromOpfsWithWal(f2, { encryptionKeyHex: key2 });
      assert.deepEqual(spanIds(r3), ["rk_a", "rk_b", "rk_c"]);
      await r3.closeAsync();
    }

    // 9. openFromOpfs rejects non-empty sibling .wal and records WAL fingerprint on clean opens
    {
      const opfsWalGuard = createFakeOpfs({ writeDelayMs: 5 });
      const wgLocks = createFakeNavigatorLocks();
      setGlobal("navigator", { storage: opfsWalGuard.storage, locks: wgLocks.api });
      const wgFile = "wal-guard.tedge";

      const w1 = await rt.openFromOpfsWithWal(wgFile);
      w1.ingestSpan({ span_id: "wg_a", trace_id: "tr_wg", timestamp_ms: 1 });
      await waitMs(40);
      await w1.closeAsync();
      const walBefore = new Uint8Array(opfsWalGuard.files.get(`${wgFile}.wal`));
      assert.ok(walBefore.length > 0, "session 1 must leave non-empty auto-flushed WAL");

      await assert.rejects(
        () => rt.openFromOpfs(wgFile),
        (err) =>
          err instanceof OpfsWalPendingError &&
          err.code === "OPFS_WAL_PENDING" &&
          /openFromOpfsWithWal/.test(err.message),
        "openFromOpfs must refuse a non-empty sibling WAL and point callers to openFromOpfsWithWal"
      );
      assert.deepEqual(
        opfsWalGuard.files.get(`${wgFile}.wal`),
        walBefore,
        "rejected openFromOpfs must leave sibling WAL intact"
      );

      // Lock was released on rejection; openFromOpfsWithWal recovers wg_a and checkpoints cleanly.
      const w2 = await rt.openFromOpfsWithWal(wgFile);
      assert.deepEqual(spanIds(w2), ["wg_a"]);
      w2.checkpoint();
      await w2.saveToOpfs(wgFile);
      await w2.saveWalToOpfs(wgFile);
      await w2.closeAsync();

      // Now WAL is 0 bytes; openFromOpfs succeeds and records expected WAL fingerprint.
      const wPlain = await rt.openFromOpfs(wgFile);
      assert.deepEqual(spanIds(wPlain), ["wg_a"]);
      // External WAL write must be caught by both saveWalToOpfs and saveToOpfs.
      opfsWalGuard.files.set(`${wgFile}.wal`, new Uint8Array([1, 2, 3, 4]));
      await assert.rejects(
        () => wPlain.saveWalToOpfs(wgFile),
        (err) => err instanceof OpfsLockError && err.code === "OPFS_CONCURRENT_WRITE"
      );
      await assert.rejects(
        () => wPlain.saveToOpfs(wgFile),
        (err) => err instanceof OpfsLockError && err.code === "OPFS_CONCURRENT_WRITE"
      );
      wPlain.close();
    }

    // 11. External WAL append before rotation, second key change during delayed save
    //     with empty WAL, and crash interruption between snapshot promotion and WAL replacement.
    {
      const installOpfsStub = () => {
        const stub = createFakeOpfs({ writeDelayMs: 5 });
        const stubLocks = createFakeNavigatorLocks();
        setGlobal("navigator", { storage: stub.storage, locks: stubLocks.api });
        return stub;
      };
      // 11a. External WAL write before key rotation must be rejected without clobbering WAL.
      const rotationExt = installOpfsStub();
      const fnA = "rotation_ext_rot.tedge";
      const dA = await rt.openFromOpfs(fnA);
      dA.ingestSpan({ span_id: "rotation_s1", trace_id: "t", name: "n" });
      await dA.saveToOpfs(fnA);
      // External writer creates/appends sibling WAL after clean open.
      const externalWal = new Uint8Array([9, 8, 7, 6, 5, 4]);
      rotationExt.files.set(`${fnA}.wal`, externalWal);
      dA.setEncryptionKeyHex("11".repeat(32));
      await assert.rejects(
        () => dA.saveToOpfs(fnA),
        (err) => err instanceof OpfsLockError && err.code === "OPFS_CONCURRENT_WRITE",
        "rotation saveToOpfs must refuse overwriting externally modified sibling WAL"
      );
      assert.deepEqual(
        rotationExt.files.get(`${fnA}.wal`),
        externalWal,
        "external WAL bytes must remain preserved on rotation conflict"
      );
      dA.close();

      // 11b. Second key rotation during delayed save with empty WAL must NOT clear barrier
      //      or restart auto-flush under the newer key.
      const k1 = "aa".repeat(32);
      const k2 = "bb".repeat(32);
      const k3 = "cc".repeat(32);
      const fnB = "rotation_race_rot.tedge";
      const rotationRace = installOpfsStub();
      const dB = await rt.openFromOpfsWithWal(fnB, { encryptionKeyHex: k1, autoFlushOnWrite: true });
      dB.ingestSpan({ span_id: "r1", trace_id: "t", name: "n" });
      dB.checkpoint();
      await dB.saveToOpfs(fnB);
      await dB.saveWalToOpfs(fnB);

      // Pause OPFS writes inside getDirectory so a second key rotation runs while saveToOpfs is in flight
      // with an empty in-memory WAL.
      let releaseSave;
      let hitDelay = false;
      const origGetDir = navigator.storage.getDirectory;
      navigator.storage.getDirectory = async () => {
        const dir = await origGetDir();
        if (!hitDelay) {
          hitDelay = true;
          await new Promise((r) => {
            releaseSave = r;
          });
        }
        return dir;
      };
      try {
        dB.setEncryptionKeyHex(k2);
        const savePromise = dB.saveToOpfs(fnB);
        await new Promise((r) => setTimeout(r, 10));
        // Second rotation while WAL is empty and save(k2) is in flight!
        dB.setEncryptionKeyHex(k3);
        releaseSave();
        await savePromise;
        assert.equal(
          dB._opfsCheckpointPending,
          true,
          "stale save under k2 must not clear checkpoint barrier after k3 rotation with empty WAL"
        );
        assert.equal(
          dB._opfsKeyRotationPending,
          true,
          "stale save under k2 must not clear key rotation barrier after k3 rotation"
        );
        // Writing under k3 must remain blocked from saveWalToOpfs until a k3 snapshot is saved.
        dB.ingestSpan({ span_id: "r2", trace_id: "t", name: "n" });
        await assert.rejects(
          () => dB.saveWalToOpfs(fnB),
          (err) => err instanceof OpfsCheckpointError,
          "saveWalToOpfs under k3 must remain blocked until k3 saveToOpfs succeeds"
        );
        await dB.saveToOpfs(fnB);
        assert.equal(dB._opfsCheckpointPending, false);
        assert.equal(dB._opfsKeyRotationPending, false);
      } finally {
        navigator.storage.getDirectory = origGetDir;
      }
      await dB.closeAsync();
      const dBReopen = await rt.openFromOpfsWithWal(fnB, { encryptionKeyHex: k3 });
      assert.deepEqual(spanIds(dBReopen), ["r1", "r2"]);
      await dBReopen.closeAsync();

      // 11c. Crash interrupted right after snapshot promotion (before WAL replacement) recovers cleanly
      //      via the staged commit marker without leaving a mixed-key snapshot + WAL pair.
      const rotationCrash = installOpfsStub();
      const fnC = "rotation_crash_rot.tedge";
      const dC = await rt.openFromOpfsWithWal(fnC, { encryptionKeyHex: k1, autoFlushOnWrite: false });
      dC.ingestSpan({ span_id: "c1", trace_id: "t", name: "n" });
      await dC.saveToOpfs(fnC);
      await dC.saveWalToOpfs(fnC);
      // Add a WAL-only row under k1 so `<fnC>.wal` is non-empty k1 ciphertext.
      dC.ingestSpan({ span_id: "c2", trace_id: "t", name: "n" });
      await dC.saveWalToOpfs(fnC);
      const oldK1Wal = new Uint8Array(rotationCrash.files.get(`${fnC}.wal`));
      assert.ok(oldK1Wal.length > 0);

      // Rotate to k2 and inject a failure right when writing/removing `<fnC>.wal` AFTER snapshot promotion.
      dC.setEncryptionKeyHex(k2);
      const origGetDirCrash = navigator.storage.getDirectory;
      let failWalStep = true;
      let snapWrittenAfterCommit = false;
      navigator.storage.getDirectory = async () => {
        const dir = await origGetDirCrash();
        return {
          ...dir,
          getFileHandle: async (name, opts) => {
            if (name === fnC && opts && opts.create && rotationCrash.files.has(`${fnC}.rot.commit`)) {
              snapWrittenAfterCommit = true;
            }
            if (failWalStep && snapWrittenAfterCommit && name === `${fnC}.wal` && opts && opts.create) {
              failWalStep = false;
              throw new Error("Simulated crash between snapshot promotion and WAL replacement");
            }
            return dir.getFileHandle(name, opts);
          },
          removeEntry: async (name) => {
            if (failWalStep && snapWrittenAfterCommit && name === `${fnC}.wal`) {
              throw new Error("Simulated crash during WAL removal");
            }
            return dir.removeEntry(name);
          },
        };
      };
      try {
        await assert.rejects(
          () => dC.saveToOpfs(fnC),
          /Simulated crash/,
          "injected crash between snapshot promotion and WAL cleanup must surface"
        );
      } finally {
        navigator.storage.getDirectory = origGetDirCrash;
      }
      // At this crash point, `<fnC>` is k2, `<fnC>.wal` is stale k1, AND `<fnC>.rot.commit` is present!
      assert.ok(rotationCrash.files.has(`${fnC}.rot.commit`), "commit marker must remain on interrupted rotation");
      dC.close();

      // Reopening with k2 rolls forward the commit marker, cleans stale k1 WAL, and recovers c1 + c2!
      const dCRecovered = await rt.openFromOpfsWithWal(fnC, { encryptionKeyHex: k2 });
      assert.deepEqual(spanIds(dCRecovered), ["c1", "c2"]);
      assert.equal(rotationCrash.files.has(`${fnC}.rot.commit`), false, "commit marker cleaned after recovery");
      await dCRecovered.closeAsync();

      // 11d. An unreadable commit marker proves nothing about the snapshot/WAL pair: opening must
      //      fail and leave the staged WAL, the old WAL, and the marker exactly as they were.
      const rotationBad = installOpfsStub();
      const fnD = "rotation_bad_marker.tedge";
      const dD = await rt.openFromOpfsWithWal(fnD, { encryptionKeyHex: k1, autoFlushOnWrite: false });
      dD.ingestSpan({ span_id: "d1", trace_id: "t", name: "n" });
      await dD.saveToOpfs(fnD);
      dD.ingestSpan({ span_id: "d2", trace_id: "t", name: "n" });
      await dD.saveWalToOpfs(fnD);
      const staleWal = new Uint8Array(rotationBad.files.get(`${fnD}.wal`));
      dD.setEncryptionKeyHex(k2);
      dD.ingestSpan({ span_id: "d3", trace_id: "t", name: "n" });
      const stagedWal = dD.exportWalBytes();
      assert.ok(staleWal.length > 0 && stagedWal.length > 0);
      const decode = (bytes) => new TextDecoder().decode(bytes);
      let goodMarker = null;
      const origGetDirMarker = navigator.storage.getDirectory;
      navigator.storage.getDirectory = async () => {
        const dir = await origGetDirMarker();
        return {
          ...dir,
          removeEntry: async (name) => {
            if (name === `${fnD}.rot.commit`) goodMarker = new Uint8Array(rotationBad.files.get(name));
            return dir.removeEntry(name);
          },
        };
      };
      try {
        await dD.saveToOpfs(fnD);
      } finally {
        navigator.storage.getDirectory = origGetDirMarker;
      }
      await dD.closeAsync();
      assert.deepEqual(Object.keys(JSON.parse(decode(goodMarker))).sort(), [
        "snap_fp",
        "wal_fp",
        "wal_staged",
      ]);
      assert.equal(rotationBad.files.has(`${fnD}.rot.commit.tmp`), false, "staged marker name must not remain");

      const encode = (text) => new TextEncoder().encode(text);
      const goodFields = JSON.parse(decode(goodMarker));
      const badMarkers = {
        empty: new Uint8Array(0),
        truncated: goodMarker.slice(0, goodMarker.length - 5),
        "not JSON": new Uint8Array([0xff, 0x00, 0x7b]),
        null: encode("null"),
        array: encode("[]"),
        "missing snap_fp": encode(JSON.stringify({ ...goodFields, snap_fp: undefined })),
        "missing wal_fp": encode(JSON.stringify({ ...goodFields, wal_fp: undefined })),
        "wrong wal_staged type": encode(JSON.stringify({ ...goodFields, wal_staged: "yes" })),
        "a staged WAL recorded as empty": encode(JSON.stringify({ ...goodFields, wal_fp: "empty" })),
        "a staged WAL with a malformed fingerprint": encode(JSON.stringify({ ...goodFields, wal_fp: "bogus" })),
        "no staged WAL but a fingerprint": encode(JSON.stringify({ ...goodFields, wal_staged: false })),
        "no staged WAL and a malformed fingerprint": encode(
          JSON.stringify({ ...goodFields, wal_staged: false, wal_fp: "bogus" })
        ),
        "malformed snap_fp": encode(JSON.stringify({ ...goodFields, snap_fp: "bogus" })),
      };
      // The old WAL may still hold rows or may be empty. Neither may lead to a guess.
      const badStates = Object.entries(badMarkers).flatMap(([kind, markerBytes]) => [
        [kind, markerBytes, staleWal],
        [`${kind}, empty WAL`, markerBytes, new Uint8Array(0)],
      ]);
      for (const [kind, markerBytes, walBytes] of badStates) {
        // State right after the k2 snapshot was promoted: old k1 WAL, staged k2 WAL, damaged marker.
        rotationBad.files.set(`${fnD}.wal`, walBytes.slice());
        rotationBad.files.set(`${fnD}.wal.stage`, stagedWal.slice());
        rotationBad.files.set(`${fnD}.rot.commit`, markerBytes.slice());
        const before = new Map([...rotationBad.files].map(([name, bytes]) => [name, bytes.slice()]));
        for (const open of ["openFromOpfs", "openFromOpfsWithWal"]) {
          await assert.rejects(
            () => rt[open](fnD, { encryptionKeyHex: k2 }),
            (err) => err instanceof OpfsSnapshotCorruptError && /rot\.commit' is unreadable/.test(err.message),
            `${open} must refuse a rotation marker that is ${kind}`
          );
          assert.deepEqual(rotationBad.files, before, `${open} must not change any file (${kind})`);
        }
      }

      // The intact marker still rolls the same files forward.
      rotationBad.files.set(`${fnD}.wal`, staleWal.slice());
      rotationBad.files.set(`${fnD}.rot.commit`, goodMarker.slice());
      const dDRecovered = await rt.openFromOpfsWithWal(fnD, { encryptionKeyHex: k2 });
      assert.deepEqual(spanIds(dDRecovered), ["d1", "d2", "d3"]);
      await dDRecovered.closeAsync();

      // A marker write that fails (e.g. quota) leaves an empty marker beside its complete staged copy.
      // The snapshot is not replaced yet, so the old key must still open the database.
      const fnE = "rotation_marker_quota.tedge";
      const quotaOpfs = createFakeOpfs({
        onWriteStart(name) {
          if (name === `${fnE}.rot.commit`) throw new Error("Simulated quota exceeded");
        },
      });
      setGlobal("navigator", { storage: quotaOpfs.storage, locks: createFakeNavigatorLocks().api });
      const dE = await rt.openFromOpfs(fnE, { encryptionKeyHex: k1 });
      dE.ingestSpan({ span_id: "e1", trace_id: "t", name: "n" });
      quotaOpfs.files.set(fnE, dE.saveBytes());
      dE.close();
      const dERotate = await rt.openFromOpfsWithWal(fnE, { encryptionKeyHex: k1, autoFlushOnWrite: false });
      dERotate.setEncryptionKeyHex(k2);
      await assert.rejects(() => dERotate.saveToOpfs(fnE), /Simulated quota exceeded/);
      assert.equal(quotaOpfs.files.get(`${fnE}.rot.commit`).length, 0);
      dERotate.close();
      const dEAgain = await rt.openFromOpfs(fnE, { encryptionKeyHex: k1 });
      assert.deepEqual(spanIds(dEAgain), ["e1"]);
      await dEAgain.closeAsync();
      setGlobal("navigator", { storage: rotationBad.storage, locks: createFakeNavigatorLocks().api });

      // deleteFromOpfs() clears a refused database completely, so the name is usable again.
      rotationBad.files.set(`${fnD}.wal.stage`, stagedWal.slice());
      rotationBad.files.set(`${fnD}.rot.commit`, badMarkers.truncated.slice());
      rotationBad.files.set(`${fnD}.rot.commit.tmp`, badMarkers.truncated.slice());
      await TrajectEdgeWasm.deleteFromOpfs(fnD);
      assert.deepEqual([...rotationBad.files.keys()], []);
      const dDFresh = await rt.openFromOpfsWithWal(fnD);
      assert.deepEqual(spanIds(dDFresh), []);
      await dDFresh.closeAsync();

      // 11e. Stop a rotation after every single file change, on the first attempt and on a retry after
      //      the WAL replacement failed. Each state must open with one of the two keys and keep all rows.
      const fnF = "rotation_sweep.tedge";
      const openState = async (files, key) => {
        const stub = createFakeOpfs();
        for (const [name, bytes] of files) stub.files.set(name, bytes.slice());
        setGlobal("navigator", { storage: stub.storage, locks: createFakeNavigatorLocks().api });
        let db;
        try {
          db = await rt.openFromOpfsWithWal(fnF, { encryptionKeyHex: key, autoFlushOnWrite: false });
        } catch {
          return null;
        }
        const rows = spanIds(db);
        await db.closeAsync();
        return rows;
      };
      for (const supportsMove of [false, "webkit", "one-arg", "rejects"]) {
        for (const newRows of [false, true]) {
          for (const retry of [false, true]) {
            const label = JSON.stringify({ supportsMove, newRows, retry });
            let failWal = false;
            const stub = createFakeOpfs({
              supportsMove,
              onWriteStart(name) {
                if (failWal && name === `${fnF}.wal`) throw new Error("Simulated WAL write failure");
              },
              onRemove(name) {
                if (failWal && name === `${fnF}.wal`) throw new Error("Simulated WAL removal failure");
              },
            });
            setGlobal("navigator", { storage: stub.storage, locks: createFakeNavigatorLocks().api });
            const db = await rt.openFromOpfsWithWal(fnF, { encryptionKeyHex: k1, autoFlushOnWrite: false });
            db.ingestSpan({ span_id: "s1", trace_id: "t", name: "n" });
            await db.saveToOpfs(fnF);
            db.ingestSpan({ span_id: "s2", trace_id: "t", name: "n" });
            await db.saveWalToOpfs(fnF);
            db.setEncryptionKeyHex(k2);
            if (newRows) db.ingestSpan({ span_id: "s3", trace_id: "t", name: "n" });
            if (retry) {
              failWal = true;
              await assert.rejects(() => db.saveToOpfs(fnF), /Simulated WAL/, label);
              failWal = false;
              db.ingestSpan({ span_id: "s4", trace_id: "t", name: "n" });
            }
            const states = [];
            for (const op of ["set", "delete"]) {
              const apply = stub.files[op].bind(stub.files);
              stub.files[op] = (...args) => {
                const result = apply(...args);
                states.push([`${op} ${args[0]}`, new Map(stub.files)]);
                return result;
              };
            }
            await db.saveToOpfs(fnF);
            assert.equal(stub.files.has(`${fnF}.rot.commit`), false, label);
            await db.closeAsync();
            assert.ok(states.length >= 8, `${label}: ${states.length} file changes recorded`);
            for (const [step, files] of states) {
              const opened = [await openState(files, k1), await openState(files, k2)].filter(Boolean);
              assert.ok(opened.length > 0, `${label}: no key opens the database after '${step}'`);
              for (const rows of opened) {
                assert.ok(rows.includes("s1") && rows.includes("s2"), `${label}: rows lost after '${step}'`);
              }
            }
          }
        }
      }

      // 11f. A marker that cannot be removed would be applied again later, over newer WAL frames. The
      //      save must report it, keep WAL flushes blocked, and succeed when it is repeated.
      let blockRemove = false;
      const stuckOpfs = createFakeOpfs({
        onRemove(name) {
          if (blockRemove && name === `${fnF}.rot.commit`) throw new Error("Simulated removal failure");
        },
      });
      setGlobal("navigator", { storage: stuckOpfs.storage, locks: createFakeNavigatorLocks().api });
      const dG = await rt.openFromOpfsWithWal(fnF, { encryptionKeyHex: k1, autoFlushOnWrite: false });
      dG.ingestSpan({ span_id: "g1", trace_id: "t", name: "n" });
      await dG.saveToOpfs(fnF);
      dG.setEncryptionKeyHex(k2);
      blockRemove = true;
      await assert.rejects(() => dG.saveToOpfs(fnF), /Simulated removal failure/);
      dG.ingestSpan({ span_id: "g2", trace_id: "t", name: "n" });
      await assert.rejects(() => dG.saveWalToOpfs(fnF), OpfsCheckpointError);
      blockRemove = false;
      await dG.saveToOpfs(fnF);
      await dG.closeAsync();
      const dGAgain = await rt.openFromOpfsWithWal(fnF, { encryptionKeyHex: k2 });
      assert.deepEqual(spanIds(dGAgain), ["g1", "g2"]);
      await dGAgain.closeAsync();

      // 11g. A failed WAL write, then a failed marker removal, and saving works again: the handle must
      //      not take the WAL it settled itself for an external change.
      let failRemove = false;
      let failWalWrite = false;
      const twiceOpfs = createFakeOpfs({
        onWriteStart(name) {
          if (failWalWrite && name.endsWith(".wal")) throw new Error("Simulated WAL write failure");
        },
        onRemove(name) {
          if (failRemove && name.endsWith(".rot.commit")) throw new Error("Simulated removal failure");
        },
      });
      setGlobal("navigator", { storage: twiceOpfs.storage, locks: createFakeNavigatorLocks().api });
      const dH = await rt.openFromOpfsWithWal(fnF, { encryptionKeyHex: k1, autoFlushOnWrite: false });
      dH.ingestSpan({ span_id: "h1", trace_id: "t", name: "n" });
      await dH.saveToOpfs(fnF);
      dH.setEncryptionKeyHex(k2);
      dH.ingestSpan({ span_id: "h2", trace_id: "t", name: "n" });
      failWalWrite = true;
      await assert.rejects(() => dH.saveToOpfs(fnF), /Simulated WAL write failure/);
      failWalWrite = false;
      failRemove = true;
      await assert.rejects(() => dH.saveToOpfs(fnF), /Simulated removal failure/);
      failRemove = false;
      dH.ingestSpan({ span_id: "h3", trace_id: "t", name: "n" });
      await dH.saveToOpfs(fnF);
      await dH.closeAsync();
      const dHAgain = await rt.openFromOpfsWithWal(fnF, { encryptionKeyHex: k2 });
      assert.deepEqual(spanIds(dHAgain), ["h1", "h2", "h3"]);

      // 11h. Saving a WAL to a file with a marker left by a failed save: the marker must not bring the
      //      older staged WAL back at the next open.
      const fnI = "rotation_other.tedge";
      const dPlain = await rt.openFromOpfs(fnI);
      dPlain.ingestSpan({ span_id: "old", trace_id: "t", name: "n" });
      await dPlain.saveToOpfs(fnI);
      await dPlain.closeAsync();
      failRemove = true;
      await assert.rejects(() => dHAgain.saveToOpfs(fnI), /Simulated removal failure/);
      failRemove = false;
      dHAgain.ingestSpan({ span_id: "h4", trace_id: "t", name: "n" });
      await dHAgain.saveWalToOpfs(fnI);
      await dHAgain.closeAsync();
      const dI = await rt.openFromOpfsWithWal(fnI, { encryptionKeyHex: k2 });
      assert.deepEqual(spanIds(dI), ["h1", "h2", "h3", "h4"]);
      await dI.closeAsync();

      // 11i. Rows of an encrypted database reach OPFS by auto-flush before any snapshot was saved: with
      //      the key given on open, set before the first row, and after reopening a WAL-only database.
      const fnJ = "rotation_new_encrypted.tedge";
      for (const setKeyLater of [false, true]) {
        installOpfsStub();
        const flushErrors = [];
        const onFlushError = (err) => flushErrors.push(err);
        const first = await rt.openFromOpfsWithWal(
          fnJ,
          setKeyLater ? { onFlushError } : { encryptionKeyHex: k1, onFlushError }
        );
        if (setKeyLater) first.setEncryptionKeyHex(k1);
        first.ingestSpan({ span_id: "j1", trace_id: "t", name: "n" });
        await waitMs(60);
        await first.closeAsync();
        const second = await rt.openFromOpfsWithWal(fnJ, { encryptionKeyHex: k1, onFlushError });
        assert.deepEqual(spanIds(second), ["j1"], `auto-flushed row survives (setKeyLater=${setKeyLater})`);
        second.ingestSpan({ span_id: "j2", trace_id: "t", name: "n" });
        await waitMs(60);
        await second.closeAsync();
        const third = await rt.openFromOpfsWithWal(fnJ, { encryptionKeyHex: k1 });
        assert.deepEqual(spanIds(third), ["j1", "j2"]);
        await third.closeAsync();
        assert.deepEqual(flushErrors, []);
      }

      // 11j. The barrier still holds for a handle without an own file that has saved under another key.
      installOpfsStub();
      const dK = rt.open({ encryptionKeyHex: k1 });
      dK.enableWal(true);
      dK.ingestSpan({ span_id: "k1", trace_id: "t", name: "n" });
      await dK.saveToOpfs("rotation_memory.tedge");
      dK.setEncryptionKeyHex(k2);
      await assert.rejects(() => dK.saveWalToOpfs("rotation_memory.tedge"), OpfsCheckpointError);
      dK.close();

      // 11k. A WAL written after a second key change, or under a new key beside a snapshot that was
      //      loaded from bytes, could be opened with no key. It must be refused until a snapshot is saved.
      const fnL = "rotation_second_key.tedge";
      for (const secondKey of ["other key", "same key", "passphrase"]) {
        const stub = installOpfsStub();
        const db = await rt.openFromOpfsWithWal(fnL, { encryptionKeyHex: k1 });
        if (secondKey === "passphrase") db.setEncryptionPassphrase("pass-l", "0123456789abcdef");
        else db.setEncryptionKeyHex(secondKey === "same key" ? k1 : k2);
        db.ingestSpan({ span_id: "l1", trace_id: "t", name: "n" });
        await waitMs(60);
        assert.equal(stub.files.has(`${fnL}.wal`), false, `no unreadable WAL is flushed (${secondKey})`);
        await assert.rejects(() => db.saveWalToOpfs(fnL), OpfsCheckpointError);
        await db.saveToOpfs(fnL);
        await db.closeAsync();
        if (secondKey === "passphrase") continue;
        const again = await rt.openFromOpfsWithWal(fnL, { encryptionKeyHex: secondKey === "same key" ? k1 : k2 });
        assert.deepEqual(spanIds(again), ["l1"]);
        await again.closeAsync();
      }
      const fnM = "rotation_from_bytes.tedge";
      const bytesOpfs = installOpfsStub();
      const dM = rt.open({ encryptionKeyHex: k1 });
      dM.ingestSpan({ span_id: "m1", trace_id: "t", name: "n" });
      await dM.saveToOpfs(fnM);
      dM.close();
      const dN = rt.openBytes(bytesOpfs.files.get(fnM), { encryptionKeyHex: k1 });
      dN.enableWal(true);
      dN.setEncryptionKeyHex(k2);
      dN.ingestSpan({ span_id: "m2", trace_id: "t", name: "n" });
      await assert.rejects(() => dN.saveWalToOpfs(fnM), OpfsCheckpointError);
      dN.close();
      const dMAgain = await rt.openFromOpfsWithWal(fnM, { encryptionKeyHex: k1 });
      assert.deepEqual(spanIds(dMAgain), ["m1"]);
      await dMAgain.closeAsync();
    }

  } finally {
    if (origNavDesc) {
      Object.defineProperty(globalThis, "navigator", origNavDesc);
    } else {
      delete globalThis.navigator;
    }
    if (origIdbDesc) {
      Object.defineProperty(globalThis, "indexedDB", origIdbDesc);
    } else {
      delete globalThis.indexedDB;
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const wasmPath =
    process.env.TRAJECTDB_WASM_PATH ||
    process.argv[2] ||
    path.join(repoRoot, "docs", "playground", "trajectdb.wasm");
  readFile(wasmPath)
    .then((wasmBytes) => TrajectEdgeWasm.init(wasmBytes))
    .then((rt) => runWasmHardeningTests(rt))
    .then(() => {
      console.log("WASM SDK hardening tests PASSED!");
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
