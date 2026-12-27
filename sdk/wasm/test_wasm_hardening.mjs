#!/usr/bin/env node
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  IndexedDbLockError,
  OpfsCheckpointError,
  OpfsLockError,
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

function createFakeOpfs({ writeDelayMs = 0, onWrite = null, onWriteStart = null } = {}) {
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
      };
    },
    async removeEntry(name) {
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
    //     lastFlushError clears on good write, failed exportWalBytes is reported, and auto-flush
    //     restarts after a failed save or save to another file.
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
      // getFileHandle({ create: true }) left a 0-byte .wal on disk; retry must NOT fail with OPFS_CONCURRENT_WRITE.
      assert.equal(opfsRetry.files.get(`${walRetryFile}.wal`).length, 0);
      // Auto-flush must also have been restarted after the failed saveWalToOpfs!
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(
        opfsRetry.files.get(`${walRetryFile}.wal`).length > 5,
        "auto-flush must restart after a failed save and succeed against 0-byte .wal"
      );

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

    // Non-string IndexedDB dbName or key must be rejected fail-closed.
    await assert.rejects(() => rt.openFromIndexedDb({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", { encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb(null, "k"), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", null), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb(123, "k"), TypeError);
    await assert.rejects(() => rt.openFromIndexedDb("app", 456), TypeError);
    const badIdbNameDb = rt.open();
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb({ encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb("app", { encryptionKeyHex: keyHex }), TypeError);
    await assert.rejects(() => badIdbNameDb.saveToIndexedDb("app", 456), TypeError);
    badIdbNameDb.close();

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
      const extLockName = "trajectdb:idb:app:other_tab_key";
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
      const stuckLockName = "trajectdb:idb:app:stuck_tab_key";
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
