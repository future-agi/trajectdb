#!/usr/bin/env node
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  IndexedDbLockError,
  OpfsLockError,
  TrajectEdgeWasm,
} from "./trajectdb_wasm.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const wasmPath = path.join(repoRoot, "docs", "playground", "trajectdb.wasm");

function createFakeNavigatorLocks() {
  const held = new Set();
  const events = [];
  return {
    held,
    events,
    api: {
      request(name, opts, cb) {
        if (opts && opts.ifAvailable && held.has(name)) {
          return Promise.resolve(cb(null));
        }
        held.add(name);
        events.push({ type: "acquire", name });
        return Promise.resolve(cb({ name, mode: opts?.mode || "exclusive" })).finally(() => {
          held.delete(name);
          events.push({ type: "release", name });
        });
      },
    },
  };
}

function createFakeOpfs({ writeDelayMs = 0, onWrite = null } = {}) {
  const files = new Map();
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
      };
    },
    async removeEntry(name) {
      files.delete(name);
    },
  };
  return { files, storage: { async getDirectory() { return root; } } };
}

function createFakeIndexedDb() {
  const dbs = new Map();
  const txDurabilities = [];
  return {
    dbs,
    txDurabilities,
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
              txDurabilities.push({ dbName, storeName, mode, durability: opts?.durability ?? "default" });
              let aborted = false;
              const tx = {
                error: null,
                oncomplete: null,
                onerror: null,
                onabort: null,
                abort() {
                  aborted = true;
                  queueMicrotask(() => tx.onabort && tx.onabort());
                },
                objectStore() {
                  return {
                    get(key) {
                      const greq = {};
                      queueMicrotask(() => {
                        greq.result = storeMap.has(key) ? storeMap.get(key).slice() : undefined;
                        if (greq.onsuccess) greq.onsuccess();
                      });
                      return greq;
                    },
                    put(val, key) {
                      if (aborted) return;
                      storeMap.set(key, val instanceof Uint8Array ? val.slice() : new Uint8Array(val));
                      queueMicrotask(() => {
                        if (!aborted && tx.oncomplete) tx.oncomplete();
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

async function main() {
  const wasmBytes = await readFile(wasmPath);
  const rt = await TrajectEdgeWasm.init(wasmBytes);
  const keyHex = "01".repeat(32);

  // 1. Unknown/misspelled encryption options and autoFlush on non-WAL opens are rejected
  assert.throws(() => rt.open({ encryptionKey: keyHex }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { encryptionKey: keyHex }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { autoFlushOnWrite: true }), TypeError);
  const encDb = rt.open({ encryptionKeyHex: keyHex });
  assert.equal(encDb.isEncrypted(), true);
  encDb.close();

  const origNav = globalThis.navigator;
  const origIdb = globalThis.indexedDB;

  try {
    // 2. OPFS close() keeps Web Lock held until close-time WAL write finishes + closeAsync()
    const locks = createFakeNavigatorLocks();
    const opfs = createFakeOpfs({
      writeDelayMs: 60,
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
    Object.defineProperty(globalThis, "navigator", {
      value: { storage: opfs.storage, locks: locks.api },
      configurable: true,
    });

    await assert.rejects(
      () => rt.openFromOpfs("plain.tedge", { autoFlushOnWrite: true }),
      TypeError
    );
    await assert.rejects(
      () => rt.openFromOpfsWithWal("plain.tedge", { encryptionKey: keyHex }),
      TypeError
    );

    const dbA = await rt.openFromOpfsWithWal("handoff.tedge", { autoFlushOnWrite: false });
    dbA.ingestSpan({ span_id: "a_last", trace_id: "t1", timestamp_ms: 1 });
    await dbA.closeAsync();
    assert.equal(locks.held.has("trajectdb:opfs:handoff.tedge"), false);
    assert.ok(opfs.files.has("handoff.tedge.wal"));

    const dbB = await rt.openFromOpfsWithWal("handoff.tedge", { autoFlushOnWrite: false });
    const statsB = dbB.stats();
    assert.ok(statsB.spans >= 1, `reopened handle must see a_last, stats=${JSON.stringify(statsB)}`);
    await dbB.closeAsync();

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
    Object.defineProperty(globalThis, "navigator", {
      value: { storage: opfs2.storage, locks: locks.api },
      configurable: true,
    });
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

    // 4. IndexedDB strict durability + exclusive Web Lock + concurrent overwrite refusal
    const fakeIdb = createFakeIndexedDb();
    Object.defineProperty(globalThis, "indexedDB", {
      value: fakeIdb.api,
      configurable: true,
    });
    const idbLocks = createFakeNavigatorLocks();
    Object.defineProperty(globalThis, "navigator", {
      value: { storage: opfs.storage, locks: idbLocks.api },
      configurable: true,
    });

    await assert.rejects(
      () => rt.openFromIndexedDb("app", "k", { autoFlushOnWrite: true }),
      TypeError
    );

    const idb1 = await rt.openFromIndexedDb("app", "k");
    await assert.rejects(
      () => rt.openFromIndexedDb("app", "k"),
      (err) => err instanceof IndexedDbLockError && err.code === "IDB_LOCK_HELD"
    );
    idb1.ingestSpan({ span_id: "m1", trace_id: "t3", timestamp_ms: 1 });
    await idb1.saveToIndexedDb("app", "k");
    assert.ok(
      fakeIdb.txDurabilities.some((t) => t.mode === "readwrite" && t.durability === "strict"),
      "IndexedDB write must request strict durability"
    );

    // Simulate an external writer modifying the IndexedDB snapshot out-of-band
    fakeIdb.dbs.get("app").set("k", new Uint8Array([1, 2, 3, 4]));
    idb1.ingestSpan({ span_id: "m2", trace_id: "t3", timestamp_ms: 2 });
    await assert.rejects(
      () => idb1.saveToIndexedDb("app", "k"),
      (err) => err instanceof IndexedDbLockError && err.code === "IDB_CONCURRENT_WRITE"
    );
    idb1.close();
  } finally {
    if (origNav !== undefined) {
      Object.defineProperty(globalThis, "navigator", { value: origNav, configurable: true });
    }
    if (origIdb !== undefined) {
      Object.defineProperty(globalThis, "indexedDB", { value: origIdb, configurable: true });
    }
  }

  console.log("WASM SDK hardening tests PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
