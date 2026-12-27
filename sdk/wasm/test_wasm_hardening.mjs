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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..", "..");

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

function createFakeOpfs({ writeDelayMs = 0, onWrite = null, onWriteStart = null } = {}) {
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
      };
    },
    async removeEntry(name) {
      files.delete(name);
    },
  };
  return { files, storage: { async getDirectory() { return root; } } };
}

function createFakeIndexedDb({ writeDelayMs = 0, rejectStrictDurability = false } = {}) {
  const dbs = new Map();
  const txQueues = new Map();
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
                      const commit = () => {
                        if (aborted) return;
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

export async function runWasmHardeningTests(rt) {
  const keyHex = "01".repeat(32);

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

  // 1. Option validation: reject unknown/misspelled encryption keys and truthy autoFlush on non-WAL
  //    opens, while keeping v1.13.2-accepted options working when explicitly passed as false.
  assert.throws(() => rt.open({ encryptionKey: keyHex }), TypeError);
  assert.throws(() => rt.open({ autoFlushOnWrite: true }), TypeError);
  assert.throws(() => rt.open({ autoFlushOnPageHide: true }), TypeError);
  assert.throws(() => rt.open({ onFlushError: () => {} }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { encryptionKey: keyHex }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { autoFlushOnWrite: true }), TypeError);
  assert.throws(() => rt.openBytes(new Uint8Array(0), { autoFlushOnPageHide: true }), TypeError);

  const encDb = rt.open({ encryptionKeyHex: keyHex, autoFlushOnWrite: false, autoFlushOnPageHide: false });
  assert.equal(encDb.isEncrypted(), true);
  const encSnap = encDb.saveBytes();
  encDb.close();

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
      () => rt.openFromOpfs("plain.tedge", { autoFlushOnWrite: true }),
      TypeError
    );
    await assert.rejects(
      () => rt.openFromOpfs("plain.tedge", { autoFlushOnPageHide: true }),
      TypeError
    );
    await assert.rejects(
      () => rt.openFromOpfsWithWal("plain.tedge", { encryptionKey: keyHex }),
      TypeError
    );

    // Explicit false options accepted in v1.13.2 must not throw on openFromOpfs.
    const compatOpfs = await rt.openFromOpfs("compat-false.tedge", {
      autoFlushOnWrite: false,
      autoFlushOnPageHide: false,
    });
    compatOpfs.close();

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

    // 4. IndexedDB strict durability + exclusive Web Lock + concurrent save queueing + overwrite refusal
    const fakeIdb = createFakeIndexedDb({ writeDelayMs: 25 });
    setGlobal("indexedDB", fakeIdb.api);
    const idbLocks = createFakeNavigatorLocks();
    setGlobal("navigator", { storage: opfs.storage, locks: idbLocks.api });

    await assert.rejects(
      () => rt.openFromIndexedDb("app", "k", { autoFlushOnWrite: true }),
      TypeError
    );
    await assert.rejects(
      () => rt.openFromIndexedDb("app", "k", { autoFlushOnPageHide: true }),
      TypeError
    );

    // Explicit false options accepted in v1.13.2 must not throw on openFromIndexedDb.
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
    idbVerify.close();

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
