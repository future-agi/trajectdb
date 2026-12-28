/**
 * TrajectDB Edge WebAssembly SDK (Zero-Dependency ES Module)
 *
 * Works in Chrome, Safari, Firefox, Edge, Node.js, Bun, Deno, and Cloudflare Workers.
 * Communicates directly with `trajectdb.wasm` linear memory (no wasm-bindgen runtime overhead).
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

let _defaultRuntime = null;
let _nodeWebCrypto = null;
const _activeOpfsWalOwners = new Map();
const _pendingOpfsWalFlushes = new Map();
const _WAL_MUTATING_OPS = new Set([
  "ingest_span",
  "ingest_messages",
  "put_blob",
  "put_frame",
  "upsert_vector",
  "remember",
  "invalidate_memory",
  "add_memory_edge",
  "ingest_sensor_frame",
  "import_ndjson",
  "apply_sync_delta",
  "compaction_record",
  "compaction_apply_delta",
  "flight_configure",
  "flight_flush_clips",
]);

function isWalMutatingOp(opObj) {
  if (!opObj || typeof opObj.op !== "string") return false;
  if (_WAL_MUTATING_OPS.has(opObj.op)) return true;
  if (opObj.op === "query_sql" && typeof opObj.sql === "string") {
    const lead = opObj.sql.trim().split(/\s+/, 1)[0].toUpperCase();
    return lead !== "SELECT" && lead !== "EXPLAIN" && lead !== "SHOW" && lead !== "WITH";
  }
  return false;
}

/**
 * Error thrown when an OPFS database filename is already open by another handle or tab/worker,
 * or when a concurrent external write is detected in a lock-less environment.
 */
export class OpfsLockError extends Error {
  constructor(filename, message, { code = "OPFS_LOCK_HELD", cause = undefined } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "OpfsLockError";
    this.code = code;
    this.filename = filename;
  }
}

/**
 * Error thrown when an IndexedDB database/key is already open by another handle or tab/worker,
 * or when a concurrent external write modified the stored snapshot before saveToIndexedDb().
 */
export class IndexedDbLockError extends Error {
  constructor(target, message, { code = "IDB_LOCK_HELD", cause = undefined } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "IndexedDbLockError";
    this.code = code;
    this.target = target;
  }
}

const _activeIdbLocks = new Map();
const _pendingIdbWebLockReleases = new Map();
const _pendingIdbSaves = new Map();
const IDB_SAVE_LOCK_WAIT_MS = 2000;

function formatIdbTarget(dbName, key) {
  const keyTag = typeof key === "number" ? "n" : "s";
  const keyVal =
    typeof key === "number" ? (Object.is(key, -0) ? "0" : String(key)) : key;
  return JSON.stringify([dbName, keyTag, keyVal]);
}

function validateIdbTarget(dbName = "trajectdb_edge", key = "default") {
  if (typeof dbName !== "string") {
    throw new TypeError("IndexedDB dbName must be a string");
  }
  if (typeof key !== "string" && (typeof key !== "number" || Number.isNaN(key))) {
    throw new TypeError("IndexedDB key must be a string or number");
  }
  return { dbName, key, target: formatIdbTarget(dbName, key) };
}

function validateOpenOptions(methodName, options, { allowAutoFlush = false } = {}) {
  if (options === undefined || options === null) {
    return;
  }
  if (typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError(`${methodName}() options must be a plain object`);
  }
  const allowed = allowAutoFlush
    ? new Set(["encryptionKeyHex", "autoFlushOnWrite", "autoFlushOnPageHide", "onFlushError"])
    : new Set(["encryptionKeyHex"]);
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) {
      if (
        !allowAutoFlush &&
        (key === "autoFlushOnWrite" || key === "autoFlushOnPageHide" || key === "onFlushError")
      ) {
        if (options[key] === undefined || options[key] === null || options[key] === false) {
          continue;
        }
        throw new TypeError(
          `${methodName}() does not support enabling '${key}'; use openFromOpfsWithWal() for automatic OPFS WAL flushing.`
        );
      }
      const hint = /encrypt|key/i.test(key) ? " Did you mean 'encryptionKeyHex'?" : "";
      throw new TypeError(`${methodName}() received unsupported option '${key}'.${hint}`);
    }
  }
}

async function acquireIdbLock(dbName, key, { waitTimeoutMs = 0 } = {}) {
  const target = formatIdbTarget(dbName, key);
  if (_activeIdbLocks.has(target)) {
    throw new IndexedDbLockError(
      target,
      `IndexedDB database '${target}' is already open by another handle in this page or worker; close the existing handle before opening it again.`
    );
  }
  const token = Symbol(target);
  _activeIdbLocks.set(target, token);

  let releaseWebLock = null;
  let webLockDone = null;
  const lockName = `trajectdb:idb:${target}`;

  try {
    const pendingRelease = _pendingIdbWebLockReleases.get(target);
    if (pendingRelease) {
      await pendingRelease;
    }

    const locksApi = globalThis.navigator && globalThis.navigator.locks;
    if (locksApi && typeof locksApi.request === "function") {
      const waitForLock = waitTimeoutMs > 0;
      const acquired = await new Promise((resolve, reject) => {
        let settled = false;
        let timer = null;
        const controller =
          waitForLock && typeof AbortController === "function"
            ? new AbortController()
            : null;
        const clearTimer = () => {
          if (timer !== null) {
            clearTimeout(timer);
            timer = null;
          }
        };
        const finishResolve = (val) => {
          if (!settled) {
            settled = true;
            clearTimer();
            resolve(val);
          }
        };
        const finishReject = (err) => {
          if (!settled) {
            settled = true;
            clearTimer();
            reject(err);
          }
        };
        if (waitForLock) {
          timer = setTimeout(() => {
            timer = null;
            if (!settled) {
              settled = true;
              if (controller) {
                try {
                  controller.abort();
                } catch (_) {}
              }
              resolve(false);
            }
          }, waitTimeoutMs);
        }
        const reqOpts = waitForLock
          ? controller
            ? { mode: "exclusive", signal: controller.signal }
            : { mode: "exclusive" }
          : { mode: "exclusive", ifAvailable: true };
        let reqPromise;
        try {
          reqPromise = locksApi.request(lockName, reqOpts, (lock) => {
            if (!lock || settled) {
              finishResolve(false);
              return;
            }
            return new Promise((release) => {
              releaseWebLock = release;
              finishResolve(true);
            });
          });
        } catch (syncErr) {
          finishReject(syncErr);
          return;
        }
        if (reqPromise && typeof reqPromise.then === "function") {
          webLockDone = reqPromise.then(
            () => {},
            () => {}
          );
          reqPromise.catch((err) => {
            if (waitForLock && err && err.name === "AbortError") {
              finishResolve(false);
              return;
            }
            finishReject(err);
          });
        }
      });

      if (!acquired) {
        throw new IndexedDbLockError(
          target,
          waitForLock
            ? `IndexedDB database '${target}' is locked by another tab or worker (exclusive Web Lock '${lockName}' was not released before timeout); close the other handle before saving or opening it here.`
            : `IndexedDB database '${target}' is already open in another tab or worker (exclusive Web Lock '${lockName}' is held); close the other handle before opening it here.`
        );
      }
    }
  } catch (err) {
    if (_activeIdbLocks.get(target) === token) {
      _activeIdbLocks.delete(target);
    }
    if (releaseWebLock) {
      const fn = releaseWebLock;
      releaseWebLock = null;
      fn();
    }
    throw err;
  }

  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    if (_activeIdbLocks.get(target) === token) {
      _activeIdbLocks.delete(target);
    }
    if (releaseWebLock) {
      const fn = releaseWebLock;
      releaseWebLock = null;
      if (webLockDone) {
        const donePromise = webLockDone;
        _pendingIdbWebLockReleases.set(target, donePromise);
        donePromise.finally(() => {
          if (_pendingIdbWebLockReleases.get(target) === donePromise) {
            _pendingIdbWebLockReleases.delete(target);
          }
        });
      }
      fn();
    }
  };

  return { target, dbName, key, release };
}

/**
 * Error thrown when `saveWalToOpfs()` is called after `checkpoint()` before `saveToOpfs()`
 * has persisted a matching snapshot for the current checkpoint generation.
 */
export class OpfsCheckpointError extends Error {
  constructor(filename, message, { code = "OPFS_SNAPSHOT_REQUIRED", cause = undefined } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "OpfsCheckpointError";
    this.code = code;
    this.filename = filename;
  }
}

/**
 * Error thrown when an existing OPFS `.tedge` snapshot file is zero-length, truncated, or has an
 * invalid header and no valid `.prev` fallback snapshot exists, and by opening or saving when the
 * marker of an interrupted key rotation (`<filename>.rot.commit`) is unreadable.
 */
export class OpfsSnapshotCorruptError extends Error {
  constructor(filename, message, { code = "OPFS_CORRUPT_SNAPSHOT", cause = undefined } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "OpfsSnapshotCorruptError";
    this.code = code;
    this.filename = filename;
  }
}

/**
 * Error thrown when `openFromOpfs()` is called on a database that has a non-empty sibling
 * `<filename>.wal` file containing uncheckpointed frames. Open with `openFromOpfsWithWal()` instead.
 */
export class OpfsWalPendingError extends Error {
  constructor(filename, message, { code = "OPFS_WAL_PENDING", cause = undefined } = {}) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "OpfsWalPendingError";
    this.code = code;
    this.filename = filename;
  }
}

const _activeOpfsLocks = new Map();
const _pendingOpfsWebLockReleases = new Map();
const _opfsLockFinalizer =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry((releaseFn) => {
        try {
          releaseFn();
        } catch {
          // Best-effort cleanup if a handle is garbage-collected without close().
        }
      })
    : null;

function normalizeOpfsFilename(filename = "trajectdb.tedge") {
  if (typeof filename !== "string") {
    throw new TypeError("OPFS filename must be a non-empty string");
  }
  const normalized = filename.replace(/^\.\/+/, "");
  if (!normalized) {
    throw new TypeError("OPFS filename must be a non-empty string");
  }
  return normalized;
}

async function waitPendingOpfsWalFlushes(normName) {
  while (_pendingOpfsWalFlushes.has(normName)) {
    const pendingWalFlush = _pendingOpfsWalFlushes.get(normName);
    if (!pendingWalFlush) break;
    try {
      await pendingWalFlush;
    } catch (_) {}
  }
}

function fingerprintBytes(bytes) {
  if (bytes == null) return "missing";
  let h1 = 0x811c9dc5;
  let h2 = 0x050c5d1f;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    h1 = Math.imul(h1 ^ b, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ ((b + i) & 0xff), 0x85ebca6b) >>> 0;
  }
  return `${bytes.length}:${h1.toString(16)}:${h2.toString(16)}`;
}

function fingerprintWalBytes(bytes) {
  if (bytes == null || bytes.length === 0) return "empty";
  return fingerprintBytes(bytes);
}

async function readOpfsFileBytesIfExists(root, name) {
  try {
    const fh = await root.getFileHandle(name);
    const file = await fh.getFile();
    return new Uint8Array(await file.arrayBuffer());
  } catch (err) {
    if (err && err.name === "NotFoundError") {
      return null;
    }
    throw err;
  }
}

function isEncryptedSnapshotBytes(bytes) {
  return (
    bytes instanceof Uint8Array &&
    bytes.length >= 4 &&
    bytes[0] === 0x54 &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x45
  );
}

// Errors that MUST rethrow directly without falling back to `.prev` (even when formatted under
// the engine's `Data corruption:` prefix, such as XChaCha20-Poly1305 wrong-key/AEAD failures).
const NON_FALLBACK_SNAPSHOT_RE =
  /authentication|tag mismatch|wrong key|wrong AAD|xchacha20|poly1305|aead|encryption key|plaintext \.tedge snapshot rejected|passphrase/i;

// Allowlist of genuine plaintext snapshot format/integrity errors that qualify for `.prev` fallback.
// Non-corruption failures (WASM OOM, missing/wrong encryption key, plaintext-with-key rejection,
// decryption/AEAD tag mismatch, or missing exports) MUST rethrow without touching `.prev`.
const CORRUPT_SNAPSHOT_RE =
  /truncated|invalid .*\.tedge|magic|checksum|crc32c|lz4|unexpected bytes|unsupported .*\.tedge|uncompressed length mismatch|decompressed length mismatch|malformed|blob references missing|blob declared raw_len|indexed field references|unknown frame encoding|sensor dim|TECL length|invalid recorder length|unexpected EOF|offset overflow|invalid UTF-?8|varint|chunk raw_len|unsupported WAL pairing flags/i;

function isValidSnapshotHeader(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 14) return false;
  // Plaintext TEDG v1/v2: magic(4) + version(1 in {1,2}) + flags(1) + raw_len(4) + crc32c(4)
  if (
    bytes[0] === 0x54 &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x47 &&
    (bytes[4] === 1 || bytes[4] === 2)
  ) {
    return true;
  }
  // Encrypted TEDE v1: header(32) + tag(16) = 48B minimum, version u16 LE == 1
  if (
    bytes.length >= 48 &&
    bytes[0] === 0x54 &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x45 &&
    bytes[4] === 1 &&
    bytes[5] === 0
  ) {
    return true;
  }
  return false;
}

async function writeOpfsFileBytes(root, name, bytes) {
  const fh = await root.getFileHandle(name, { create: true });
  const writable = await fh.createWritable();
  try {
    await writable.write(bytes);
    await writable.close();
  } catch (err) {
    await writable.abort().catch(() => {});
    throw err;
  }
  return fh;
}

async function removeOpfsEntryBestEffort(root, name) {
  if (root && typeof root.removeEntry === "function") {
    try {
      await root.removeEntry(name);
    } catch {
      // Best-effort cleanup of staging file.
    }
  }
}

/** Atomically rename a staged file to `name`. Returns false where the browser cannot do it. */
async function moveOpfsFile(root, fh, name) {
  if (!fh || typeof fh.move !== "function") {
    return false;
  }
  // WebKit requires the directory argument; the form without it is for engines that lack this one.
  for (const args of [[root, name], [name]]) {
    try {
      await fh.move(...args);
      return true;
    } catch {
      // Try the next form; the caller copies the file if neither works.
    }
  }
  return false;
}

/** Shape of a `fingerprintBytes()` result for a file that is not empty. */
const ROTATION_FINGERPRINT = /^[1-9][0-9]*:[0-9a-f]{1,8}:[0-9a-f]{1,8}$/;

/**
 * Decode a `<name>.rot.commit` marker. Returns null unless every field that decides between
 * roll-forward and roll-back is present, well formed and consistent with the others: a staged WAL
 * has a fingerprint, and a rotation without one records "empty".
 */
function parseRotationMarker(bytes) {
  if (bytes === null) {
    return null;
  }
  let marker;
  try {
    marker = JSON.parse(textDecoder.decode(bytes));
  } catch {
    return null;
  }
  const valid =
    marker !== null &&
    typeof marker === "object" &&
    typeof marker.snap_fp === "string" &&
    typeof marker.wal_staged === "boolean" &&
    typeof marker.wal_fp === "string" &&
    ROTATION_FINGERPRINT.test(marker.snap_fp) &&
    (marker.wal_staged ? ROTATION_FINGERPRINT.test(marker.wal_fp) : marker.wal_fp === "empty");
  return valid ? marker : null;
}

/**
 * Write `<name>.rot.commit` through `<name>.rot.commit.tmp`. Where `move()` is unavailable the marker
 * is briefly empty, so the staged copy stays until the marker is complete and stands in for it.
 */
async function writeRotationMarker(root, name, bytes) {
  const tmpName = `${name}.tmp`;
  if (await moveOpfsFile(root, await writeOpfsFileBytes(root, tmpName, bytes), name)) {
    return;
  }
  await writeOpfsFileBytes(root, name, bytes);
  await removeOpfsEntryBestEffort(root, tmpName);
}

/**
 * Finish or discard a key rotation that stopped after `<name>.rot.commit` was written, so that
 * `<name>` and `<name>.wal` belong to the same key. Must run before anything else is written to these
 * files. `onWalSettled` receives the fingerprint of `<name>.wal` when the rotation had already
 * replaced the snapshot, also if removing the marker fails afterwards.
 */
async function settleOpfsRotation(root, normName, { snapBytes = undefined, onWalSettled = () => {} } = {}) {
  const markerName = `${normName}.rot.commit`;
  const stageName = `${normName}.wal.stage`;
  const walName = `${normName}.wal`;
  const markerBytes = await readOpfsFileBytesIfExists(root, markerName);
  if (markerBytes === null) {
    // Staged files without a marker belong to a rotation that was never committed or is complete.
    await removeOpfsEntryBestEffort(root, `${markerName}.tmp`);
    await removeOpfsEntryBestEffort(root, stageName);
    return;
  }
  const marker =
    parseRotationMarker(markerBytes) ??
    parseRotationMarker(await readOpfsFileBytesIfExists(root, `${markerName}.tmp`));
  if (marker === null) {
    // Without the marker nothing proves whether `<name>` was already replaced, so neither the
    // staged WAL nor `<name>.wal` can be discarded. Leave every file as it is.
    throw new OpfsSnapshotCorruptError(
      normName,
      `OPFS rotation marker '${markerName}' is unreadable or inconsistent (${markerBytes.length} bytes); refusing to use '${normName}' because its snapshot and WAL may belong to different keys. No file was changed. Restore these files from a backup, or discard the database: save an open handle under another name, close it, and call deleteFromOpfs('${normName}').`
    );
  }
  const snapshot = snapBytes !== undefined ? snapBytes : await readOpfsFileBytesIfExists(root, normName);
  if (marker.snap_fp === fingerprintBytes(snapshot)) {
    // Skip a WAL that was already replaced: the staged copy may be gone by then.
    const walBytes = await readOpfsFileBytesIfExists(root, walName);
    if (fingerprintWalBytes(walBytes) !== marker.wal_fp) {
      if (marker.wal_staged) {
        const stagedWal = await readOpfsFileBytesIfExists(root, stageName);
        if (!stagedWal || fingerprintWalBytes(stagedWal) !== marker.wal_fp) {
          throw new OpfsSnapshotCorruptError(
            normName,
            `OPFS rotation recovery for '${normName}' found missing or mismatched staged WAL '${stageName}'; refusing mixed generation pair.`
          );
        }
        await writeOpfsFileBytes(root, walName, stagedWal);
      } else {
        await clearOpfsWal(root, walName);
      }
    }
    onWalSettled(marker.wal_fp);
  }
  await dropOpfsRotationFiles(root, normName);
}

/**
 * End a rotation. The marker goes first and must really be gone: a staged WAL without a marker is
 * ignored, but a marker left behind would be applied again after later WAL writes.
 */
async function dropOpfsRotationFiles(root, normName) {
  const markerName = `${normName}.rot.commit`;
  try {
    await root.removeEntry(markerName);
  } catch (err) {
    if (!(err && err.name === "NotFoundError")) {
      throw err;
    }
  }
  await removeOpfsEntryBestEffort(root, `${markerName}.tmp`);
  await removeOpfsEntryBestEffort(root, `${normName}.wal.stage`);
}

async function clearOpfsWal(root, walName) {
  await removeOpfsEntryBestEffort(root, walName);
  if ((await readOpfsFileBytesIfExists(root, walName)) !== null) {
    await writeOpfsFileBytes(root, walName, new Uint8Array(0));
  }
}

async function writeOpfsSnapshotAtomic(root, normName, bytes, existingBytes) {
  const tmpName = `${normName}.tmp`;
  const prevName = `${normName}.prev`;
  const newIsEncrypted = isEncryptedSnapshotBytes(bytes);

  // 1. Stage the full new snapshot into `<name>.tmp` and close/flush it first.
  const tmpFh = await writeOpfsFileBytes(root, tmpName, bytes);

  // 2. Preserve the previous valid `<name>` into `<name>.prev` so a mid-write crash cannot lose
  //    base rows. Never retain a plaintext snapshot in `.prev` when writing an encrypted snapshot.
  if (newIsEncrypted && existingBytes && !isEncryptedSnapshotBytes(existingBytes)) {
    await removeOpfsEntryBestEffort(root, prevName);
  } else if (existingBytes && isValidSnapshotHeader(existingBytes)) {
    if (!newIsEncrypted || isEncryptedSnapshotBytes(existingBytes)) {
      await writeOpfsFileBytes(root, prevName, existingBytes);
    }
  }

  // 3. Promote `<name>.tmp` to `<name>` via atomic move() when supported, else copy + remove `.tmp`.
  if (!(await moveOpfsFile(root, tmpFh, normName))) {
    try {
      await writeOpfsFileBytes(root, normName, bytes);
    } catch (writeErr) {
      if (existingBytes === null) {
        await removeOpfsEntryBestEffort(root, normName);
      }
      throw writeErr;
    }
    await removeOpfsEntryBestEffort(root, tmpName);
  }
}

async function acquireOpfsLock(normName) {
  if (_activeOpfsLocks.has(normName)) {
    throw new OpfsLockError(
      normName,
      `OPFS database '${normName}' is already open by another handle in this page or worker; close the existing handle before opening it again.`
    );
  }
  const token = Symbol(normName);
  _activeOpfsLocks.set(normName, token);

  let releaseWebLock = null;
  let webLockDone = null;
  const lockName = `trajectdb:opfs:${normName}`;

  try {
    const pendingRelease = _pendingOpfsWebLockReleases.get(normName);
    if (pendingRelease) {
      await pendingRelease;
    }

    const locksApi = globalThis.navigator && globalThis.navigator.locks;
    if (locksApi && typeof locksApi.request === "function") {
      const acquired = await new Promise((resolve, reject) => {
        let settled = false;
        let reqPromise;
        try {
          reqPromise = locksApi.request(
            lockName,
            { mode: "exclusive", ifAvailable: true },
            (lock) => {
              if (!lock) {
                if (!settled) {
                  settled = true;
                  resolve(false);
                }
                return;
              }
              return new Promise((release) => {
                releaseWebLock = release;
                if (!settled) {
                  settled = true;
                  resolve(true);
                }
              });
            }
          );
        } catch (syncErr) {
          if (!settled) {
            settled = true;
            reject(syncErr);
          }
          return;
        }
        if (reqPromise && typeof reqPromise.then === "function") {
          webLockDone = reqPromise.then(
            () => {},
            () => {}
          );
          reqPromise.catch((err) => {
            if (!settled) {
              settled = true;
              reject(err);
            }
          });
        }
      });

      if (!acquired) {
        throw new OpfsLockError(
          normName,
          `OPFS database '${normName}' is already open in another tab or worker (exclusive Web Lock '${lockName}' is held); close the other handle before opening it here.`
        );
      }
    }
  } catch (err) {
    if (_activeOpfsLocks.get(normName) === token) {
      _activeOpfsLocks.delete(normName);
    }
    if (releaseWebLock) {
      const fn = releaseWebLock;
      releaseWebLock = null;
      fn();
    }
    throw err;
  }

  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    if (_activeOpfsLocks.get(normName) === token) {
      _activeOpfsLocks.delete(normName);
    }
    if (releaseWebLock) {
      const fn = releaseWebLock;
      releaseWebLock = null;
      if (webLockDone) {
        const donePromise = webLockDone;
        _pendingOpfsWebLockReleases.set(normName, donePromise);
        donePromise.finally(() => {
          if (_pendingOpfsWebLockReleases.get(normName) === donePromise) {
            _pendingOpfsWebLockReleases.delete(normName);
          }
        });
      }
      fn();
    }
  };

  return { filename: normName, release };
}

async function ensureWebCrypto() {
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    return globalThis.crypto;
  }
  if (_nodeWebCrypto && typeof _nodeWebCrypto.getRandomValues === "function") {
    return _nodeWebCrypto;
  }
  if (typeof process !== "undefined" && process.versions && process.versions.node) {
    try {
      const nodeCrypto = await import("node:crypto");
      const wc = nodeCrypto.webcrypto || (nodeCrypto.default && nodeCrypto.default.webcrypto);
      if (wc && typeof wc.getRandomValues === "function") {
        _nodeWebCrypto = wc;
        return _nodeWebCrypto;
      }
    } catch {
      // Browser or edge runtime without node:crypto.
    }
  }
  return null;
}

function getCryptoRandomBytes(len = 32) {
  const cryptoApi =
    globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function"
      ? globalThis.crypto
      : _nodeWebCrypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
    throw new Error("Web Crypto API (crypto.getRandomValues) is unavailable for CSPRNG entropy seeding");
  }
  const buf = new Uint8Array(len);
  cryptoApi.getRandomValues(buf);
  return buf;
}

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

    await ensureWebCrypto();
    return new TrajectEdgeWasm(instance);
  }

  constructor(instance) {
    this._exports = instance.exports;
    this._memory = instance.exports.memory;
    this._ptrSize =
      typeof this._exports.traject_edge_ptr_size === "function"
        ? Number(this._exports.traject_edge_ptr_size())
        : 4;
    _defaultRuntime = this;
    if (typeof this._exports.traject_edge_seed_entropy === "function") {
      this.seedEntropy();
    }
  }

  /**
   * Feed CSPRNG entropy (defaults to 32 fresh bytes from `crypto.getRandomValues`) into the
   * WASM XChaCha20-Poly1305 192-bit nonce generator pool.
   */
  seedEntropy(entropyBytes = null) {
    if (typeof this._exports.traject_edge_seed_entropy !== "function") {
      throw new Error("WASM export 'traject_edge_seed_entropy' is not available");
    }
    const owned = entropyBytes == null;
    const u8 = owned
      ? getCryptoRandomBytes(32)
      : entropyBytes instanceof Uint8Array
        ? entropyBytes
        : new Uint8Array(entropyBytes);
    const ptr = this._normPtr(this._exports.traject_edge_alloc(u8.length));
    if (!ptr && u8.length > 0) throw new Error("WASM OOM allocating entropy seed buffer");
    try {
      new Uint8Array(this._memory.buffer, ptr, u8.length).set(u8);
      const rc = this._exports.traject_edge_seed_entropy(ptr, u8.length);
      if (rc !== 0) throw new Error(this._lastError());
    } finally {
      if (ptr && u8.length > 0) {
        new Uint8Array(this._memory.buffer, ptr, u8.length).fill(0);
        this._exports.traject_edge_dealloc(ptr, u8.length);
      }
      if (owned) u8.fill(0);
    }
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
  open(options = undefined) {
    if (arguments.length > 1) {
      throw new TypeError("open() accepts at most one options argument ({ encryptionKeyHex })");
    }
    validateOpenOptions("open", options, { allowAutoFlush: false });
    const handle = this._normPtr(this._exports.traject_edge_open());
    if (!handle) throw new Error(this._lastError());
    const db = new TrajectEdgeInstance(this, handle);
    if (
      options != null &&
      options.encryptionKeyHex !== undefined &&
      options.encryptionKeyHex !== null
    ) {
      try {
        db.setEncryptionKeyHex(options.encryptionKeyHex);
      } catch (keyErr) {
        db.close();
        throw keyErr;
      }
    }
    return db;
  }

  /**
   * Restore a database from a plaintext (`TEDG`) or XChaCha20-Poly1305 encrypted (`TEDE`)
   * `.tedge` Uint8Array snapshot (e.g. from IndexedDB or OPFS).
   */
  openBytes(snapshotBytes, options = {}) {
    validateOpenOptions("openBytes", options, { allowAutoFlush: false });
    const u8 = snapshotBytes instanceof Uint8Array ? snapshotBytes : new Uint8Array(snapshotBytes);
    const hasKeyOpt =
      options != null &&
      options.encryptionKeyHex !== undefined &&
      options.encryptionKeyHex !== null;
    const keyHex = hasKeyOpt ? String(options.encryptionKeyHex) : null;
    if (keyHex !== null && keyHex.length === 0) {
      throw new Error("encryption key hex must be exactly 64 hex characters");
    }
    const ptr = this._normPtr(this._exports.traject_edge_alloc(u8.length));
    if (!ptr && u8.length > 0) throw new Error("WASM OOM allocating snapshot input buffer");
    let keyBuf = null;
    let keyPtr = 0;
    try {
      new Uint8Array(this._memory.buffer, ptr, u8.length).set(u8);
      let handle;
      if (keyHex !== null) {
        if (typeof this._exports.traject_edge_from_snapshot_with_key_hex !== "function") {
          throw new Error("WASM export 'traject_edge_from_snapshot_with_key_hex' is not available");
        }
        keyBuf = textEncoder.encode(keyHex);
        keyPtr = this._normPtr(this._exports.traject_edge_alloc(keyBuf.length));
        if (!keyPtr && keyBuf.length > 0) throw new Error("WASM OOM allocating key buffer");
        new Uint8Array(this._memory.buffer, keyPtr, keyBuf.length).set(keyBuf);
        handle = this._normPtr(
          this._exports.traject_edge_from_snapshot_with_key_hex(ptr, u8.length, keyPtr, keyBuf.length)
        );
      } else {
        handle = this._normPtr(this._exports.traject_edge_open_bytes(ptr, u8.length));
      }
      if (!handle) throw new Error(this._lastError());
      const db = new TrajectEdgeInstance(this, handle);
      db._fromSnapshot = true;
      return db;
    } finally {
      if (keyPtr && keyBuf && keyBuf.length > 0) {
        new Uint8Array(this._memory.buffer, keyPtr, keyBuf.length).fill(0);
        this._exports.traject_edge_dealloc(keyPtr, keyBuf.length);
      }
      if (keyBuf) keyBuf.fill(0);
      this._exports.traject_edge_dealloc(ptr, u8.length);
    }
  }

  /** Alias for `openBytes(snapshotBytes, { encryptionKeyHex })`. */
  fromSnapshot(snapshotBytes, options = {}) {
    return this.openBytes(snapshotBytes, options);
  }

  async _openFromOpfsInternal(filename, options, withWal) {
    validateOpenOptions(withWal ? "openFromOpfsWithWal" : "openFromOpfs", options, {
      allowAutoFlush: Boolean(withWal),
    });
    const normName = normalizeOpfsFilename(filename);
    await waitPendingOpfsWalFlushes(normName);
    const lock = await acquireOpfsLock(normName);
    let db = null;
    try {
      await waitPendingOpfsWalFlushes(normName);
      const root = await navigator.storage.getDirectory();
      const snapBuf = await readOpfsFileBytesIfExists(root, normName);
      const prevBuf = await readOpfsFileBytesIfExists(root, `${normName}.prev`);
      // Settle an interrupted key rotation before opening the snapshot or reading
      // `<name>.wal`, guaranteeing a consistent generation pair.
      await settleOpfsRotation(root, normName, { snapBytes: snapBuf });
      const snapFp = fingerprintBytes(snapBuf);

      const openFresh = () => {
        const fresh = this.open();
        if (
          options != null &&
          options.encryptionKeyHex !== undefined &&
          options.encryptionKeyHex !== null
        ) {
          try {
            fresh.setEncryptionKeyHex(options.encryptionKeyHex);
          } catch (keyErr) {
            fresh.close();
            throw keyErr;
          }
        }
        return fresh;
      };

      const snapOpts =
        options != null && options.encryptionKeyHex !== undefined
          ? { encryptionKeyHex: options.encryptionKeyHex }
          : {};
      const tryOpenPrev = (primaryReason, primaryErr = undefined) => {
        if (prevBuf && isValidSnapshotHeader(prevBuf)) {
          try {
            return this.openBytes(prevBuf, snapOpts);
          } catch {
            // Fall through and throw corruption error below.
          }
        }
        throw new OpfsSnapshotCorruptError(
          normName,
          `OPFS snapshot '${normName}' is ${primaryReason} and no valid '${normName}.prev' fallback snapshot exists; refusing to open an empty database.`,
          primaryErr !== undefined ? { cause: primaryErr } : {}
        );
      };

      if (snapBuf === null) {
        // Missing primary snapshot means the DB is new or was deleted; never resurrect from `.prev`.
        if (prevBuf !== null) {
          await removeOpfsEntryBestEffort(root, `${normName}.prev`);
        }
        await removeOpfsEntryBestEffort(root, `${normName}.tmp`);
        db = openFresh();
      } else if (snapBuf.length === 0) {
        db = tryOpenPrev("zero-length (truncated during a prior write)");
      } else if (!isValidSnapshotHeader(snapBuf)) {
        db = tryOpenPrev(`corrupt or truncated (${snapBuf.length} bytes, invalid header)`);
      } else {
        try {
          db = this.openBytes(snapBuf, snapOpts);
        } catch (openErr) {
          const msg = openErr && openErr.message ? String(openErr.message) : "";
          if (NON_FALLBACK_SNAPSHOT_RE.test(msg) || !CORRUPT_SNAPSHOT_RE.test(msg)) {
            throw openErr;
          }
          db = tryOpenPrev(`corrupt or truncated (${msg || "decode failed"})`, openErr);
        }
      }
      db._attachOpfsLock(lock, snapFp);

      if (withWal) {
        const walBuf = await readOpfsFileBytesIfExists(root, `${normName}.wal`);
        const walFp = fingerprintWalBytes(walBuf);
        if (walBuf && walBuf.length > 0) {
          db.applyWalBytes(walBuf);
        }
        db._opfsExpectedWalFp = walFp;
        db.exec({ op: "enable_wal", enabled: true, bind_identity: true });
        const prevOwner = _activeOpfsWalOwners.get(normName);
        if (prevOwner && prevOwner !== db) {
          prevOwner._detachOpfsAutoFlush();
        }
        _activeOpfsWalOwners.set(normName, db);
        db._opfsWalFilename = normName;
        db._autoFlushOnWrite = options?.autoFlushOnWrite !== false;
        db._onFlushError = typeof options?.onFlushError === "function" ? options.onFlushError : null;
        try {
          db._lastSavedWalBytes = new Uint8Array(db.exportWalBytes());
        } catch (_) {
          db._lastSavedWalBytes = null;
        }
        db._autoFlushTimer = null;
        db._opfsWriteChain = Promise.resolve();
        if (
          options?.autoFlushOnPageHide !== false &&
          typeof globalThis !== "undefined" &&
          typeof globalThis.addEventListener === "function"
        ) {
          const onPageHide = () => {
            db._cancelAutoFlushTimer();
            db._enqueueWalAutoFlush();
          };
          db._onPageHide = onPageHide;
          globalThis.addEventListener("pagehide", onPageHide);
        }
      } else {
        const walBuf = await readOpfsFileBytesIfExists(root, `${normName}.wal`);
        const walFp = fingerprintWalBytes(walBuf);
        if (walBuf && walBuf.length > 0) {
          throw new OpfsWalPendingError(
            normName,
            `OPFS database '${normName}' has a non-empty sibling WAL ('${normName}.wal', ${walBuf.length} bytes); use openFromOpfsWithWal('${normName}') to replay pending WAL frames instead of openFromOpfs().`
          );
        }
        db._opfsExpectedWalFp = walFp;
        db.exec({ op: "enable_wal", enabled: false, bind_identity: true });
      }
      return db;
    } catch (err) {
      if (db) {
        db.close();
      } else {
        lock.release();
      }
      throw err;
    }
  }

  /**
   * Load a `.tedge` snapshot from Browser OPFS (Origin Private File System), or open fresh if missing.
   * Acquires an exclusive in-page and Web Lock for `filename` until `close()` / `free()` is called.
   */
  async openFromOpfs(filename = "trajectdb.tedge", options = {}) {
    return this._openFromOpfsInternal(filename, options, false);
  }

  /**
   * Delete an OPFS database and all sibling files (`<filename>`, `<filename>.wal`,
   * `<filename>.prev`, `<filename>.tmp`, and the files of an interrupted key rotation).
   * Acquires the exclusive filename lock while deleting.
   */
  static async deleteFromOpfs(filename = "trajectdb.tedge") {
    const normName = normalizeOpfsFilename(filename);
    await waitPendingOpfsWalFlushes(normName);
    const lock = await acquireOpfsLock(normName);
    try {
      await waitPendingOpfsWalFlushes(normName);
      const root = await navigator.storage.getDirectory();
      const suffixes = ["", ".wal", ".prev", ".tmp", ".wal.stage", ".rot.commit.tmp", ".rot.commit"];
      for (const suffix of suffixes) {
        await removeOpfsEntryBestEffort(root, `${normName}${suffix}`);
      }
    } finally {
      lock.release();
    }
  }

  /**
   * Load a `.tedge` snapshot + replay any sibling `<filename>.wal` micro-WAL from Browser OPFS,
   * automatically healing any torn trailing WAL bytes and enabling WAL recording for new writes.
   * Acquires an exclusive in-page and Web Lock for `filename` until `close()` / `free()` is called.
   * Schedules a coalesced, serialized background OPFS WAL flush on writes (disable with
   * `{ autoFlushOnWrite: false }`) and registers a `pagehide` flush fallback (disable with
   * `{ autoFlushOnPageHide: false }`) so writes persist to OPFS before page reload.
   * For immediate programmatic navigation right after a write, callers may also
   * `await db.saveWalToOpfs(filename)`.
   */
  async openFromOpfsWithWal(filename = "trajectdb.tedge", options = {}) {
    return this._openFromOpfsInternal(filename, options, true);
  }

  /**
   * Load a `.tedge` snapshot from Browser IndexedDB, or open fresh if missing.
   * Acquires an exclusive in-page and cross-tab Web Lock for `(dbName, key)` until `close()`,
   * `closeAsync()`, or `free()` is called, and records the stored snapshot fingerprint so
   * concurrent external overwrites are rejected (`IndexedDbLockError` with `IDB_CONCURRENT_WRITE`).
   *
   * Single-writer ownership: a second tab, worker, or handle opening the same `(dbName, key)`
   * receives `IndexedDbLockError` with `code === "IDB_LOCK_HELD"`. Call `close()` (or
   * `await closeAsync()` when saves may be in flight) before reopening the same `(dbName, key)`.
   * Pages that catch `IDB_LOCK_HELD` should either display an "already open in another tab" prompt
   * with a retry button, ask the active tab to flush and `close()` over `BroadcastChannel` before
   * retrying, or open a distinct `(dbName, key)` per tab.
   */
  async openFromIndexedDb(dbName = "trajectdb_edge", key = "default", options = {}) {
    const { dbName: validDbName, key: validKey, target } = validateIdbTarget(dbName, key);
    validateOpenOptions("openFromIndexedDb", options, { allowAutoFlush: false });
    while (_pendingIdbSaves.has(target)) {
      const pendingSave = _pendingIdbSaves.get(target);
      if (!pendingSave) break;
      try {
        await pendingSave;
      } catch (_) {}
    }
    const idbLock = await acquireIdbLock(validDbName, validKey);
    let db = null;
    try {
      const bytes = await idbGet(validDbName, validKey);
      const storedBytes = bytes ? (bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)) : null;
      const expectedFp = fingerprintBytes(storedBytes);
      if (storedBytes && storedBytes.length > 0) {
        db = this.openBytes(storedBytes, options);
      } else {
        db = this.open(options);
      }
      db._attachIdbLock(idbLock, expectedFp);
      return db;
    } catch (err) {
      if (db) {
        db.close();
      } else {
        idbLock.release();
      }
      throw err;
    }
  }
}

export class TrajectEdgeInstance {
  /**
   * Restore a database from a plaintext (`TEDG`) or encrypted (`TEDE`) snapshot using the
   * most recently initialized `TrajectEdgeWasm` runtime.
   */
  static fromSnapshot(snapshotBytes, options = {}) {
    if (!_defaultRuntime) {
      throw new Error("TrajectEdgeWasm.init() must be called before TrajectEdgeDb.fromSnapshot()");
    }
    return _defaultRuntime.fromSnapshot(snapshotBytes, options);
  }

  constructor(runtime, handle) {
    this._rt = runtime;
    this._handle = handle;
    this._opfsLock = null;
    this._opfsFilename = null;
    this._opfsWalFilename = null;
    this._opfsWriteStarted = false;
    this._fromSnapshot = false;
    this._opfsWriteInFlight = 0;
    this._opfsExpectedSnapFp = undefined;
    this._opfsExpectedWalFp = undefined;
    this._opfsCheckpointGen = 0;
    this._opfsCheckpointPending = false;
    this._opfsCheckpointSavedFiles = new Set();
    this._opfsKeyGen = 0;
    this._opfsKeyRotationPending = false;
    this._idbLock = null;
    this._idbTarget = null;
    this._idbExpectedFp = undefined;
    this._idbSaveChain = null;
    this._idbWriteInFlight = 0;
    this._lastFlushError = null;
    this._onFlushError = null;
    this._closeResultPromise = null;
  }

  get lastFlushError() {
    return this._lastFlushError;
  }

  _recordFlushError(err) {
    this._lastFlushError = err;
    if (typeof this._onFlushError === "function") {
      try {
        this._onFlushError(err);
      } catch (_) {}
    }
  }

  _attachIdbLock(lock, expectedFp) {
    this._releaseIdbLock();
    this._idbLock = lock;
    this._idbTarget = lock.target;
    this._idbExpectedFp = expectedFp;
    if (_opfsLockFinalizer) {
      _opfsLockFinalizer.register(this, lock.release, lock);
    }
  }

  _releaseIdbLock() {
    if (this._idbLock) {
      const lock = this._idbLock;
      this._idbLock = null;
      this._idbTarget = null;
      if (_opfsLockFinalizer) {
        try {
          _opfsLockFinalizer.unregister(lock);
        } catch {
          // Ignore unregistration errors.
        }
      }
      lock.release();
    }
  }

  _attachOpfsLock(lock, snapFp) {
    this._releaseOpfsLock();
    this._opfsLock = lock;
    this._opfsFilename = lock.filename;
    this._opfsExpectedSnapFp = snapFp;
    if (_opfsLockFinalizer) {
      _opfsLockFinalizer.register(this, lock.release, lock);
    }
  }

  _releaseOpfsLock() {
    if (this._opfsLock) {
      const lock = this._opfsLock;
      this._opfsLock = null;
      this._opfsFilename = null;
      if (_opfsLockFinalizer) {
        try {
          _opfsLockFinalizer.unregister(lock);
        } catch {
          // Ignore unregistration errors.
        }
      }
      lock.release();
    }
  }

  _requireOpen() {
    if (!this._handle) throw new Error("TrajectEdgeInstance is closed");
    return this._handle;
  }

  _snapshotWalCheckpointState() {
    try {
      const s = this.walStats();
      return {
        totalCheckpoints: s.total_checkpoints || 0,
        bytesSinceCheckpoint: s.bytes_since_checkpoint || 0,
      };
    } catch {
      return null;
    }
  }

  _markCheckpointPending() {
    this._cancelAutoFlushTimer();
    this._opfsCheckpointGen += 1;
    this._opfsCheckpointPending = true;
    this._opfsCheckpointSavedFiles.clear();
  }

  _markCheckpointIfRotated(before) {
    const after = this._snapshotWalCheckpointState();
    if (
      !before ||
      !after ||
      after.totalCheckpoints > before.totalCheckpoints ||
      (before.bytesSinceCheckpoint > 0 && after.bytesSinceCheckpoint === 0)
    ) {
      this._markCheckpointPending();
    }
  }

  _markEncryptionKeyChanged(before) {
    this._markCheckpointIfRotated(before);
    const hasPersistedOpfsState =
      this._opfsFilename !== null &&
      ((this._opfsExpectedSnapFp !== undefined && this._opfsExpectedSnapFp !== "missing") ||
        (this._opfsExpectedWalFp !== undefined && this._opfsExpectedWalFp !== "empty"));
    // Always advance BOTH key generation and checkpoint generation on every key change, so an
    // in-flight save captured under an older key can never clear the barrier or restart auto-flush.
    // The one exception is the first key of a new database: nothing exists under another key, and
    // its WAL can be opened without a snapshot. After a second key change it no longer can.
    this._opfsKeyGen += 1;
    if (
      hasPersistedOpfsState ||
      this._opfsCheckpointPending ||
      this._opfsWriteStarted ||
      this._fromSnapshot ||
      this._opfsKeyGen > 1
    ) {
      this._markCheckpointPending();
      this._opfsKeyRotationPending = true;
    }
  }

  /** Enable XChaCha20-Poly1305 encryption (`TEDE` v1 / `TEWE` v1) using a 64-char hex 256-bit key. */
  setEncryptionKeyHex(keyHex) {
    const handle = this._requireOpen();
    if (typeof this._rt._exports.traject_edge_set_encryption_key_hex !== "function") {
      throw new Error("WASM export 'traject_edge_set_encryption_key_hex' is not available");
    }
    if (typeof this._rt._exports.traject_edge_seed_entropy === "function") {
      this._rt.seedEntropy();
    }
    const walBefore = this._snapshotWalCheckpointState();
    const encoded = textEncoder.encode(String(keyHex));
    const ptr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(encoded.length));
    if (!ptr && encoded.length > 0) throw new Error("WASM OOM allocating key hex buffer");
    try {
      new Uint8Array(this._rt._memory.buffer, ptr, encoded.length).set(encoded);
      const rc = this._rt._exports.traject_edge_set_encryption_key_hex(handle, ptr, encoded.length);
      if (rc !== 0) throw new Error(this._rt._lastError());
      this._markEncryptionKeyChanged(walBefore);
    } finally {
      if (ptr && encoded.length > 0) {
        new Uint8Array(this._rt._memory.buffer, ptr, encoded.length).fill(0);
        this._rt._exports.traject_edge_dealloc(ptr, encoded.length);
      }
      encoded.fill(0);
    }
  }

  /**
   * Derive a 256-bit XChaCha20-Poly1305 key from `(passphrase, salt)` using
   * PBKDF2-HMAC-SHA256 with 600,000 iterations (salt of at least 16 bytes) and activate
   * encryption on this database.
   */
  setEncryptionPassphrase(passphrase, salt) {
    const handle = this._requireOpen();
    if (typeof this._rt._exports.traject_edge_set_encryption_passphrase !== "function") {
      throw new Error("WASM export 'traject_edge_set_encryption_passphrase' is not available");
    }
    if (typeof this._rt._exports.traject_edge_seed_entropy === "function") {
      this._rt.seedEntropy();
    }
    const walBefore = this._snapshotWalCheckpointState();
    const passBytes = textEncoder.encode(String(passphrase));
    const saltBytes =
      typeof salt === "string"
        ? textEncoder.encode(salt)
        // Buffer.slice() and Uint8Array(ArrayBuffer) can share the caller's storage.
        : Uint8Array.from(salt instanceof Uint8Array ? salt : new Uint8Array(salt));
    const passPtr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(passBytes.length));
    if (!passPtr && passBytes.length > 0) throw new Error("WASM OOM allocating passphrase buffer");
    let saltPtr = 0;
    try {
      saltPtr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(saltBytes.length));
      if (!saltPtr && saltBytes.length > 0) throw new Error("WASM OOM allocating salt buffer");
      new Uint8Array(this._rt._memory.buffer, passPtr, passBytes.length).set(passBytes);
      new Uint8Array(this._rt._memory.buffer, saltPtr, saltBytes.length).set(saltBytes);
      const rc = this._rt._exports.traject_edge_set_encryption_passphrase(
        handle,
        passPtr,
        passBytes.length,
        saltPtr,
        saltBytes.length
      );
      if (rc !== 0) throw new Error(this._rt._lastError());
      this._markEncryptionKeyChanged(walBefore);
    } finally {
      if (saltPtr && saltBytes.length > 0) {
        new Uint8Array(this._rt._memory.buffer, saltPtr, saltBytes.length).fill(0);
        this._rt._exports.traject_edge_dealloc(saltPtr, saltBytes.length);
      }
      if (passPtr && passBytes.length > 0) {
        new Uint8Array(this._rt._memory.buffer, passPtr, passBytes.length).fill(0);
        this._rt._exports.traject_edge_dealloc(passPtr, passBytes.length);
      }
      passBytes.fill(0);
      saltBytes.fill(0);
    }
  }

  /** Return `true` if XChaCha20-Poly1305 encryption is active on this database instance. */
  isEncrypted() {
    const handle = this._requireOpen();
    if (typeof this._rt._exports.traject_edge_is_encrypted !== "function") {
      return false;
    }
    const rc = this._rt._exports.traject_edge_is_encrypted(handle);
    if (rc < 0) throw new Error(this._rt._lastError());
    return rc === 1;
  }

  _execJsonRaw(opObj) {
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

  _filterRecallNeighborsByUser(userId, hits) {
    let hasNeighborContent = false;
    for (const hit of hits) {
      if (hit && Array.isArray(hit.neighbors)) {
        for (const nb of hit.neighbors) {
          if (nb && nb.target_content !== null && nb.target_content !== undefined) {
            hasNeighborContent = true;
            break;
          }
        }
      }
      if (hasNeighborContent) break;
    }
    if (!hasNeighborContent) {
      return;
    }
    const res = this._execJsonRaw({
      op: "query_sql",
      sql: "SELECT id, user_id FROM memories",
    });
    const cols = Array.isArray(res?.columns) ? res.columns : [];
    const idIdx = cols.indexOf("id") >= 0 ? cols.indexOf("id") : 0;
    const userIdx = cols.indexOf("user_id") >= 0 ? cols.indexOf("user_id") : 1;
    const ownerById = new Map();
    if (Array.isArray(res?.rows)) {
      for (const row of res.rows) {
        if (Array.isArray(row) && typeof row[idIdx] === "string" && typeof row[userIdx] === "string") {
          ownerById.set(row[idIdx], row[userIdx]);
        }
      }
    }
    for (const hit of hits) {
      if (!hit || !Array.isArray(hit.neighbors)) continue;
      for (const nb of hit.neighbors) {
        if (!nb || nb.target_content === null || nb.target_content === undefined) continue;
        const owner = ownerById.get(nb.target_id);
        if (owner !== undefined && owner !== userId) {
          nb.target_content = null;
        }
      }
    }
  }

  exec(opObj) {
    const parsed = this._execJsonRaw(opObj);
    if (
      opObj &&
      opObj.op === "recall_memory" &&
      typeof opObj.user_id === "string" &&
      Array.isArray(parsed?.hits)
    ) {
      this._filterRecallNeighborsByUser(opObj.user_id, parsed.hits);
    }
    if (opObj && opObj.op === "checkpoint") {
      this._markCheckpointPending();
    }
    if (isWalMutatingOp(opObj)) {
      this._scheduleOpfsWalAutoFlush();
    }
    return parsed;
  }

  /**
   * Serialize the entire deduplicated database into a `.tedge` Uint8Array (`TEDE` v1 if encrypted,
   * `TEDG` v2 otherwise). Automatically refreshes WASM CSPRNG entropy before exporting.
   */
  saveBytes() {
    const handle = this._requireOpen();
    if (typeof this._rt._exports.traject_edge_seed_entropy === "function") {
      this._rt.seedEntropy();
    }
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

  /** Alias for `saveBytes()` (re-seeds CSPRNG entropy and emits `TEDE` v1 when encrypted). */
  exportSnapshot() {
    return this.saveBytes();
  }

  async saveToOpfs(filename = "trajectdb.tedge") {
    const normName = normalizeOpfsFilename(filename);
    const fallbackBytes = this.saveBytes();
    const ownsFile = this._opfsFilename === normName;
    const hadNoOpfsOwner = !this._opfsFilename;
    const fallbackCheckpointGen = this._opfsCheckpointGen;
    const fallbackKeyGen = this._opfsKeyGen;
    const fallbackKeyRotationPending = this._opfsKeyRotationPending;
    const exportWalForSave = (requireWal) => {
      try {
        return this.exportWalBytes();
      } catch (err) {
        if (requireWal) {
          throw err;
        }
        const msg = err && err.message ? String(err.message).toLowerCase() : "";
        if (msg.includes("not enabled") || msg.includes("disabled")) {
          return null;
        }
        throw err;
      }
    };
    let attemptWalBytes = null;
    if (this._opfsWalFilename || fallbackKeyRotationPending) {
      attemptWalBytes = exportWalForSave(Boolean(this._opfsWalFilename));
    }
    this._cancelAutoFlushTimer();
    const prev = this._opfsWriteChain || Promise.resolve();
    const priorTargetPending = _pendingOpfsWalFlushes.get(normName) || null;
    this._opfsWriteStarted = true;
    this._opfsWriteInFlight += 1;
    const execSave = async () => {
      let transientLock = null;
      let savedOk = false;
      try {
        if (!ownsFile) {
          if (priorTargetPending) {
            try {
              await priorTargetPending;
            } catch (_) {}
          }
          transientLock = await acquireOpfsLock(normName);
        }
        let bytes = fallbackBytes;
        let checkpointGen = fallbackCheckpointGen;
        let keyGen = fallbackKeyGen;
        let keyRotationPending = fallbackKeyRotationPending;
        if (this._handle) {
          bytes = this.saveBytes();
          checkpointGen = this._opfsCheckpointGen;
          keyGen = this._opfsKeyGen;
          keyRotationPending = this._opfsKeyRotationPending;
          if (this._opfsWalFilename || keyRotationPending) {
            attemptWalBytes = exportWalForSave(Boolean(this._opfsWalFilename));
          }
        }
        const root = await navigator.storage.getDirectory();
        const diskBytes = await readOpfsFileBytesIfExists(root, normName);
        if (ownsFile && this._opfsExpectedSnapFp !== undefined) {
          if (fingerprintBytes(diskBytes) !== this._opfsExpectedSnapFp) {
            throw new OpfsLockError(
              normName,
              `OPFS snapshot '${normName}' was modified externally since this handle opened or last saved it; refusing to overwrite concurrent writes.`,
              { code: "OPFS_CONCURRENT_WRITE" }
            );
          }
        }
        const walName = `${normName}.wal`;
        // Always check the expected WAL fingerprint before modifying snapshot or WAL,
        // including on WAL-attached handles and key rotations.
        if (ownsFile && this._opfsExpectedWalFp !== undefined) {
          const diskWalBytes = await readOpfsFileBytesIfExists(root, walName);
          if (fingerprintWalBytes(diskWalBytes) !== this._opfsExpectedWalFp) {
            throw new OpfsLockError(
              normName,
              `OPFS WAL '${walName}' was modified externally since this handle opened or last saved it; refusing to overwrite or orphan concurrent WAL writes.`,
              { code: "OPFS_CONCURRENT_WRITE" }
            );
          }
        }
        // An earlier attempt may have replaced the snapshot but not the WAL. Settle it first: this
        // attempt's marker would hide that the two on disk belong to different keys.
        await settleOpfsRotation(root, normName, {
          snapBytes: diskBytes,
          onWalSettled: (walFp) => {
            if (ownsFile) this._opfsExpectedWalFp = walFp;
          },
        });
        const transitionedToEncrypted =
          isEncryptedSnapshotBytes(bytes) && diskBytes !== null && !isEncryptedSnapshotBytes(diskBytes);
        const needsWalReplace = Boolean(keyRotationPending || transitionedToEncrypted);
        const rotCommitName = `${normName}.rot.commit`;
        const rotWalStageName = `${normName}.wal.stage`;
        const hasNewWal = Boolean(attemptWalBytes && attemptWalBytes.length > 0);
        if (needsWalReplace) {
          if (hasNewWal) {
            await writeOpfsFileBytes(root, rotWalStageName, attemptWalBytes);
          } else {
            await removeOpfsEntryBestEffort(root, rotWalStageName);
          }
          const markerPayload = textEncoder.encode(
            JSON.stringify({
              snap_fp: fingerprintBytes(bytes),
              wal_staged: hasNewWal,
              wal_fp: hasNewWal ? fingerprintWalBytes(attemptWalBytes) : "empty",
            })
          );
          await writeRotationMarker(root, rotCommitName, markerPayload);
        }
        await writeOpfsSnapshotAtomic(root, normName, bytes, diskBytes);
        if (ownsFile) {
          this._opfsExpectedSnapFp = fingerprintBytes(bytes);
        }
        if (needsWalReplace) {
          if (hasNewWal) {
            await writeOpfsFileBytes(root, walName, attemptWalBytes);
            if (ownsFile) {
              this._opfsExpectedWalFp = fingerprintWalBytes(attemptWalBytes);
            }
            if (this._opfsWalFilename === normName) {
              this._lastSavedWalBytes = new Uint8Array(attemptWalBytes);
            }
          } else {
            await clearOpfsWal(root, walName);
            if (ownsFile) {
              this._opfsExpectedWalFp = "empty";
            }
            if (this._opfsWalFilename === normName) {
              this._lastSavedWalBytes = new Uint8Array(0);
            }
          }
          await dropOpfsRotationFiles(root, normName);
          if (this._opfsKeyGen === keyGen && (hadNoOpfsOwner || ownsFile)) {
            this._opfsKeyRotationPending = false;
          }
        }
        // Require BOTH checkpointGen AND keyGen to match before clearing barrier or marking saved.
        if (this._opfsCheckpointGen === checkpointGen && this._opfsKeyGen === keyGen) {
          this._opfsCheckpointSavedFiles.add(normName);
          if (hadNoOpfsOwner || ownsFile) {
            this._opfsCheckpointPending = false;
          }
          if (ownsFile && this._closeResultPromise === null) {
            this._lastFlushError = null;
          }
        }
        savedOk = true;
        return bytes.length;
      } finally {
        this._opfsWriteInFlight = Math.max(0, this._opfsWriteInFlight - 1);
        if (transientLock) {
          transientLock.release();
        }
        this._maybeRestartOpfsAutoFlush(savedOk ? null : attemptWalBytes);
      }
    };
    const run = prev.then(execSave, execSave);
    const settled = run.then(
      () => {},
      () => {}
    );
    this._opfsWriteChain = settled;
    const targetEntry = priorTargetPending
      ? priorTargetPending.then(
          () => settled,
          () => settled
        )
      : settled;
    _pendingOpfsWalFlushes.set(normName, targetEntry);
    targetEntry.finally(() => {
      if (_pendingOpfsWalFlushes.get(normName) === targetEntry) {
        _pendingOpfsWalFlushes.delete(normName);
      }
    });
    return await run;
  }

  async saveToIndexedDb(dbName = "trajectdb_edge", key = "default") {
    const { dbName: validDbName, key: validKey, target } = validateIdbTarget(dbName, key);
    const bytes = this.saveBytes();
    const ownsTarget = this._idbTarget === target;
    const prevHandle = this._idbSaveChain || Promise.resolve();
    const priorTargetPending = _pendingIdbSaves.get(target) || null;
    this._idbWriteInFlight += 1;
    const execSave = () =>
      this._saveToIndexedDbQueued(
        validDbName,
        validKey,
        target,
        bytes,
        ownsTarget,
        priorTargetPending
      );
    const run = prevHandle.then(execSave, execSave);
    const settled = run.then(
      () => {},
      () => {}
    );
    this._idbSaveChain = settled;
    const targetEntry = priorTargetPending
      ? priorTargetPending.then(
          () => settled,
          () => settled
        )
      : settled;
    _pendingIdbSaves.set(target, targetEntry);
    targetEntry.finally(() => {
      if (_pendingIdbSaves.get(target) === targetEntry) {
        _pendingIdbSaves.delete(target);
      }
    });
    return await run;
  }

  async _saveToIndexedDbQueued(dbName, key, target, bytes, ownsTarget, priorTargetPending) {
    let transientLock = null;
    try {
      if (!ownsTarget) {
        if (priorTargetPending) {
          try {
            await priorTargetPending;
          } catch (_) {}
        }
        transientLock = await acquireIdbLock(dbName, key, {
          waitTimeoutMs: IDB_SAVE_LOCK_WAIT_MS,
        });
      }
      const enforceExpectedFp = ownsTarget && this._idbExpectedFp !== undefined;
      await idbPut(dbName, key, bytes, {
        expectedFp: enforceExpectedFp ? this._idbExpectedFp : undefined,
        enforceExpectedFp,
      });
      if (ownsTarget) {
        this._idbExpectedFp = fingerprintBytes(bytes);
      }
      return bytes.length;
    } finally {
      this._idbWriteInFlight = Math.max(0, this._idbWriteInFlight - 1);
      if (transientLock) {
        transientLock.release();
      }
    }
  }

  ingestSpan(span) {
    if (
      span &&
      typeof span === "object" &&
      !Array.isArray(span) &&
      span.prompt_head_hash !== undefined &&
      span.prompt_head_hash !== null
    ) {
      throw new TypeError(
        "ingestSpan() does not accept 'prompt_head_hash'; pass 'messages' on the span or call ingestMessages() to link a prompt head."
      );
    }
    return this.exec({ op: "ingest_span", span });
  }

  ingestMessages(traceId, messages, meta = {}) {
    const extra = meta && typeof meta === "object" && !Array.isArray(meta) ? meta : {};
    return this.exec({ ...extra, op: "ingest_messages", trace_id: traceId, messages });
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

  /** Search vectors using the on-device FWHT 4-bit RaBitQ (`dim/2` B/vec) FastScan prefilter + rerank. */
  searchVectorsRabitq4(vector, { namespace = null, topK = 10, metric = "cosine" } = {}) {
    const req = { op: "search_vectors_rabitq4", vector: Array.from(vector), top_k: topK, metric };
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
    if (
      typeof validFromMs !== "number" ||
      !Number.isFinite(validFromMs) ||
      !Number.isInteger(validFromMs) ||
      validFromMs < 0
    ) {
      throw new RangeError(
        `remember() validFromMs must be a non-negative integer, got ${validFromMs}`
      );
    }
    const req = { op: "remember", id, user_id: userId, content, wall_ms: Date.now(), valid_from_ms: validFromMs, importance };
    if (embedding !== null) req.embedding = Array.from(embedding);
    return this.exec(req);
  }

  recall(userId, query = "", { vector = null, asOfMs = null, topK = 5 } = {}) {
    const req = { op: "recall_memory", user_id: userId, query, top_k: topK };
    if (vector !== null) req.vector = Array.from(vector);
    if (asOfMs !== null && asOfMs !== undefined) {
      if (
        typeof asOfMs !== "number" ||
        !Number.isFinite(asOfMs) ||
        !Number.isInteger(asOfMs) ||
        asOfMs < 0
      ) {
        throw new RangeError(`recall() asOfMs must be a non-negative integer, got ${asOfMs}`);
      }
      req.as_of_ms = asOfMs;
    }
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
    this._cancelAutoFlushTimer();
    return this.exec({ op: "checkpoint" });
  }

  /** Persist only uncommitted micro-WAL bytes to Browser OPFS (`<filename>.wal`). */
  async saveWalToOpfs(filename = "trajectdb.tedge") {
    const normName = normalizeOpfsFilename(filename);
    const fallbackWalBytes = this.exportWalBytes();
    const ownsFile = this._opfsFilename === normName;
    const isWalFile = this._opfsWalFilename === normName;
    this._cancelAutoFlushTimer();
    const prev = this._opfsWriteChain || Promise.resolve();
    const priorTargetPending = _pendingOpfsWalFlushes.get(normName) || null;
    this._opfsWriteStarted = true;
    this._opfsWriteInFlight += 1;
    const execSave = async () => {
      let transientLock = null;
      let attemptWalBytes = fallbackWalBytes;
      let savedOk = false;
      try {
        if (this._opfsCheckpointPending && !this._opfsCheckpointSavedFiles.has(normName)) {
          throw new OpfsCheckpointError(
            normName,
            `Cannot save WAL to OPFS ('${normName}.wal') after checkpoint() until saveToOpfs('${normName}') succeeds; writing the WAL before the matching snapshot is persisted would lose or orphan checkpointed rows.`
          );
        }
        if (!ownsFile) {
          if (priorTargetPending) {
            try {
              await priorTargetPending;
            } catch (_) {}
          }
          transientLock = await acquireOpfsLock(normName);
          if (this._opfsCheckpointPending && !this._opfsCheckpointSavedFiles.has(normName)) {
            throw new OpfsCheckpointError(
              normName,
              `Cannot save WAL to OPFS ('${normName}.wal') after checkpoint() until saveToOpfs('${normName}') succeeds; writing the WAL before the matching snapshot is persisted would lose or orphan checkpointed rows.`
            );
          }
        }
        const walBytes = this._handle ? this.exportWalBytes() : fallbackWalBytes;
        attemptWalBytes = walBytes;
        const root = await navigator.storage.getDirectory();
        const walName = `${normName}.wal`;
        if (ownsFile && this._opfsExpectedWalFp !== undefined) {
          const diskBytes = await readOpfsFileBytesIfExists(root, walName);
          if (fingerprintWalBytes(diskBytes) !== this._opfsExpectedWalFp) {
            throw new OpfsLockError(
              normName,
              `OPFS WAL '${walName}' was modified externally since this handle opened or last saved it; refusing to overwrite concurrent writes.`,
              { code: "OPFS_CONCURRENT_WRITE" }
            );
          }
        }
        // A marker left by a failed save would replace the WAL written here at the next open.
        await settleOpfsRotation(root, normName, {
          onWalSettled: (walFp) => {
            if (ownsFile) this._opfsExpectedWalFp = walFp;
          },
        });
        const fh = await root.getFileHandle(walName, { create: true });
        const writable = await fh.createWritable();
        try {
          await writable.write(walBytes);
          await writable.close();
        } catch (err) {
          await writable.abort().catch(() => {});
          throw err;
        }
        if (ownsFile) {
          this._opfsExpectedWalFp = fingerprintWalBytes(walBytes);
        }
        if (isWalFile) {
          this._lastSavedWalBytes = new Uint8Array(walBytes);
          if (this._closeResultPromise === null) {
            this._lastFlushError = null;
          }
        }
        savedOk = true;
        return walBytes.length;
      } finally {
        this._opfsWriteInFlight = Math.max(0, this._opfsWriteInFlight - 1);
        if (transientLock) {
          transientLock.release();
        }
        this._maybeRestartOpfsAutoFlush(savedOk ? null : attemptWalBytes);
      }
    };
    const run = prev.then(execSave, execSave);
    const settled = run.then(
      () => {},
      () => {}
    );
    this._opfsWriteChain = settled;
    const targetEntry = priorTargetPending
      ? priorTargetPending.then(
          () => settled,
          () => settled
        )
      : settled;
    _pendingOpfsWalFlushes.set(normName, targetEntry);
    targetEntry.finally(() => {
      if (_pendingOpfsWalFlushes.get(normName) === targetEntry) {
        _pendingOpfsWalFlushes.delete(normName);
      }
    });
    return await run;
  }

  /** Receiver inventory with content hashes for spans, memories, edges and blobs. */
  syncManifest() {
    return this.exec({ op: "sync_manifest" });
  }

  /**
   * Build one page against a fixed receiver manifest. Apply it before passing
   * next_cursor back. The old (chunkHashes, count) call ignores the count and
   * throws on incomplete transfers. Supply a third argument starting at zero
   * to page through legacy data using the original chunk list.
   */
  buildSyncDelta(remote = [], cursor = 0, legacyCursor = undefined) {
    if (!Array.isArray(remote?.chunk_hashes)) {
      const req = { op: "build_sync_delta", remote_known_chunk_hashes: Array.from(remote) };
      if (legacyCursor !== undefined) req.cursor = legacyCursor;
      return this.exec(req);
    }
    return this.exec({ op: "build_sync_delta", remote_manifest: remote, cursor });
  }

  /** Verify every incoming chunk's BLAKE3 hash and apply a sync delta idempotently with LWW memory resolution. */
  applySyncDelta(delta) {
    return this.exec({ op: "apply_sync_delta", delta });
  }

  _callDirectJsonExport(exportName, payload = undefined) {
    const handle = this._requireOpen();
    const fn = this._rt._exports[exportName];
    if (typeof fn !== "function") {
      throw new Error(`WASM export '${exportName}' is not available`);
    }
    if (payload === undefined) {
      const outPtr = this._rt._normPtr(fn(handle));
      if (!outPtr) throw new Error(this._rt._lastError());
      try {
        return JSON.parse(this._rt._readCString(outPtr));
      } finally {
        this._rt._exports.traject_edge_free_str(outPtr);
      }
    }
    const encoded = textEncoder.encode(JSON.stringify(payload));
    const inPtr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(encoded.length));
    if (!inPtr && encoded.length > 0) throw new Error(`WASM OOM allocating ${exportName} input`);
    try {
      new Uint8Array(this._rt._memory.buffer, inPtr, encoded.length).set(encoded);
      const outPtr = this._rt._normPtr(fn(handle, inPtr, encoded.length));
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

  /** Return the `< 1 KiB` BLAKE3 Prolly-Tree root summary (`root_hash`, `height`, `total_items`, `children`). */
  prollySyncSummary() {
    return this._callDirectJsonExport("traject_edge_prolly_summary_json");
  }

  /** Return bounded Prolly-Tree internal children or leaf entries for the requested 64-char hex node hashes. */
  prollyChildrenForHashes(parentHashes) {
    return this._callDirectJsonExport(
      "traject_edge_prolly_children_json",
      Array.from(parentHashes)
    ).nodes;
  }

  /**
   * Page through a fixed set of Prolly keys. A Merkle node is sent only when the list names it, as
   * the full result of a reconciliation does. A partial list needs `includeAncestors`.
   */
  buildSyncDeltaForKeys(neededKeys, cursor = 0, includeAncestors = false) {
    const request = { needed_keys: Array.from(neededKeys), cursor };
    if (includeAncestors) request.include_ancestors = true;
    return this._callDirectJsonExport("traject_edge_build_delta_for_keys_json", request);
  }

  /**
   * Run multi-round `O(d log N)` Prolly-Tree set reconciliation against `remoteInstance` using ONLY
   * `prollySyncSummary()` and `prollyChildrenForHashes()`.
   * Returns `{ missingOnRemote, missingOnLocal, rounds, handshakeJsonBytes }`.
   */
  prollyReconcileWith(remoteInstance) {
    const localSummary = this.prollySyncSummary();
    const remoteSummary = remoteInstance.prollySyncSummary();
    let rounds = 1;
    let handshakeJsonBytes = textEncoder.encode(JSON.stringify(remoteSummary)).length;

    if (localSummary.root_hash === remoteSummary.root_hash) {
      return { missingOnRemote: [], missingOnLocal: [], rounds, handshakeJsonBytes };
    }

    const fetchNodes = (inst, hashes, countWire) => {
      const out = [];
      for (let i = 0; i < hashes.length; i += 256) {
        const batch = hashes.slice(i, i + 256);
        const nodes = inst.prollyChildrenForHashes(batch);
        if (countWire) {
          rounds += 1;
          handshakeJsonBytes +=
            textEncoder.encode(JSON.stringify(batch)).length +
            textEncoder.encode(JSON.stringify(nodes)).length;
        }
        out.push(...nodes);
      }
      return out;
    };

    const expandInternal = (inst, hashes, countWire) => {
      const details = fetchNodes(inst, hashes, countWire);
      const next = [];
      for (const d of details) {
        if (d.kind === "internal") {
          for (const c of d.children) next.push(c.subtree_hash);
        }
      }
      return next;
    };

    if (remoteSummary.total_items === 0) {
      let lv = localSummary.height <= 1 ? 0 : localSummary.height - 2;
      let fr = localSummary.height <= 1
        ? [localSummary.root_hash]
        : localSummary.children.map((c) => c.subtree_hash);
      while (lv > 0) {
        fr = expandInternal(this, fr, false);
        lv -= 1;
      }
      const keys = [];
      for (const d of fetchNodes(this, fr, false)) {
        if (d.kind === "leaf") for (const e of d.entries) keys.push(e.key);
      }
      keys.sort();
      return { missingOnRemote: keys, missingOnLocal: [], rounds, handshakeJsonBytes };
    }

    let rLevel = remoteSummary.height <= 1 ? 0 : remoteSummary.height - 2;
    let rFrontier = remoteSummary.height <= 1
      ? [remoteSummary.root_hash]
      : remoteSummary.children.map((c) => c.subtree_hash);

    let lLevel = 0;
    let lFrontier = [];
    if (localSummary.total_items > 0) {
      if (localSummary.height <= 1) {
        lLevel = 0;
        lFrontier = [localSummary.root_hash];
      } else {
        lLevel = localSummary.height - 2;
        lFrontier = localSummary.children.map((c) => c.subtree_hash);
      }
      while (lLevel > rLevel) {
        lFrontier = expandInternal(this, lFrontier, false);
        lLevel -= 1;
      }
    }

    while (true) {
      if (rLevel > lLevel) {
        rFrontier = expandInternal(remoteInstance, rFrontier, true);
        rLevel -= 1;
        continue;
      }
      const rSet = new Set(rFrontier);
      const lSet = new Set(lFrontier);
      lFrontier = lFrontier.filter((h) => !rSet.has(h));
      rFrontier = rFrontier.filter((h) => !lSet.has(h));
      if (lLevel === 0) break;
      if (lFrontier.length > 0) {
        lFrontier = expandInternal(this, lFrontier, false);
      }
      if (rFrontier.length > 0) {
        rFrontier = expandInternal(remoteInstance, rFrontier, true);
      }
      lLevel -= 1;
      rLevel -= 1;
    }

    const localMap = new Map();
    if (lFrontier.length > 0) {
      for (const d of fetchNodes(this, lFrontier, false)) {
        if (d.kind === "leaf") {
          for (const e of d.entries) localMap.set(e.key, e.version_hash);
        }
      }
    }
    const remoteMap = new Map();
    if (rFrontier.length > 0) {
      for (const d of fetchNodes(remoteInstance, rFrontier, true)) {
        if (d.kind === "leaf") {
          for (const e of d.entries) remoteMap.set(e.key, e.version_hash);
        }
      }
    }

    const missingOnRemote = [];
    for (const [k, v] of localMap.entries()) {
      if (remoteMap.get(k) !== v) missingOnRemote.push(k);
    }
    missingOnRemote.sort();

    const missingOnLocal = [];
    for (const [k, v] of remoteMap.entries()) {
      if (localMap.get(k) !== v) missingOnLocal.push(k);
    }
    missingOnLocal.sort();

    return { missingOnRemote, missingOnLocal, rounds, handshakeJsonBytes };
  }

  _readPtr(view, offset) {
    return this._rt._ptrSize === 8
      ? Number(view.getBigUint64(offset, true))
      : view.getUint32(offset, true);
  }

  _withUtf8Arg(str, fn) {
    const encoded = textEncoder.encode(String(str));
    const ptr =
      encoded.length > 0
        ? this._rt._normPtr(this._rt._exports.traject_edge_alloc(encoded.length))
        : 0;
    if (!ptr && encoded.length > 0) throw new Error("WASM OOM allocating UTF-8 argument");
    try {
      if (encoded.length > 0) {
        new Uint8Array(this._rt._memory.buffer, ptr, encoded.length).set(encoded);
      }
      return fn(ptr, encoded.length);
    } finally {
      if (ptr && encoded.length > 0) {
        this._rt._exports.traject_edge_dealloc(ptr, encoded.length);
      }
    }
  }

  _callTdbOutJson(exportName, invoke) {
    const handle = this._requireOpen();
    const fn = this._rt._exports[exportName];
    if (typeof fn !== "function") {
      throw new Error(`WASM export '${exportName}' is not available`);
    }
    const ptrSize = this._rt._ptrSize;
    const slotPtr = this._rt._normPtr(this._rt._exports.traject_edge_alloc(ptrSize * 2));
    if (!slotPtr) throw new Error(`WASM OOM allocating ${exportName} output slots`);
    const outPtrSlot = slotPtr;
    const outLenSlot = slotPtr + ptrSize;
    try {
      const rc = invoke(fn, handle, outPtrSlot, outLenSlot);
      const view = new DataView(this._rt._memory.buffer);
      const dataPtr = this._rt._normPtr(this._readPtr(view, outPtrSlot));
      const dataLen = this._readPtr(view, outLenSlot);
      if (rc !== 0) {
        if (dataPtr && dataLen > 0) {
          this._rt._exports.traject_edge_free_bytes(dataPtr, dataLen);
        }
        throw new Error(this._rt._lastError());
      }
      try {
        if (!dataPtr || dataLen === 0) return {};
        const jsonText = textDecoder.decode(
          new Uint8Array(this._rt._memory.buffer, dataPtr, dataLen)
        );
        return JSON.parse(jsonText);
      } finally {
        if (dataPtr && dataLen > 0) {
          this._rt._exports.traject_edge_free_bytes(dataPtr, dataLen);
        }
      }
    } finally {
      this._rt._exports.traject_edge_dealloc(slotPtr, ptrSize * 2);
    }
  }

  /**
   * Record a context-compaction turn (`kind: "turn"`), compaction boundary (`kind: "edge"`),
   * or head pointer (`kind: "head"`) via `tdb_edge_compaction_record_json`.
   */
  recordCompaction(req) {
    const jsonStr = typeof req === "string" ? req : JSON.stringify(req);
    const res = this._withUtf8Arg(jsonStr, (reqPtr, reqLen) =>
      this._callTdbOutJson("tdb_edge_compaction_record_json", (fn, h, outP, outL) =>
        fn(h, reqPtr, reqLen, outP, outL)
      )
    );
    this._scheduleOpfsWalAutoFlush();
    return res;
  }

  /**
   * Rehydrate a compacted trace in `"exact_llm"`, `"full_lossless"`, or `"at_turn:<n>"` mode
   * via `tdb_edge_compaction_rehydrate_json`.
   */
  rehydrateCompaction(traceId, mode = "full_lossless") {
    return this._withUtf8Arg(traceId, (tPtr, tLen) =>
      this._withUtf8Arg(mode, (mPtr, mLen) =>
        this._callTdbOutJson("tdb_edge_compaction_rehydrate_json", (fn, h, outP, outL) =>
          fn(h, tPtr, tLen, mPtr, mLen, outP, outL)
        )
      )
    );
  }

  /**
   * Analyze dropped-entity / fact-retention forensics across all compaction boundaries of `traceId`
   * via `tdb_edge_compaction_analyze_json`.
   */
  analyzeCompaction(traceId) {
    return this._withUtf8Arg(traceId, (tPtr, tLen) =>
      this._callTdbOutJson("tdb_edge_compaction_analyze_json", (fn, h, outP, outL) =>
        fn(h, tPtr, tLen, outP, outL)
      )
    );
  }

  /** Return the `< 1 KiB` Prolly-Tree root summary over the compaction ledger (turns, edges, trace heads and owners). */
  compactionProllySummary() {
    return this.exec({ op: "compaction_prolly_summary" });
  }

  /** Export a CRC32C-verified `TECL` v1 compaction sync delta (`{ bytes, data, data_b64, prolly_root_hash }`). */
  exportCompactionDelta() {
    const res = this.exec({ op: "compaction_export_delta" });
    return {
      ...res,
      data: res.data_b64 ? base64ToBytes(res.data_b64) : new Uint8Array(0),
    };
  }

  /** Verify and idempotently merge a `TECL` v1 compaction sync delta (`Uint8Array` or base64 string). */
  applyCompactionDelta(deltaBytesOrB64) {
    const data_b64 =
      typeof deltaBytesOrB64 === "string"
        ? deltaBytesOrB64
        : bytesToBase64(
            deltaBytesOrB64 instanceof Uint8Array
              ? deltaBytesOrB64
              : new Uint8Array(deltaBytesOrB64)
          );
    return this.exec({ op: "compaction_apply_delta", data_b64 });
  }

  /**
   * Hot-deploy a versioned, BLAKE3-verified fleet shadow-mode trigger policy
   * via `tdb_edge_flight_deploy_policy_json`.
   */
  deployFlightPolicy(policy) {
    const handle = this._requireOpen();
    const fn = this._rt._exports.tdb_edge_flight_deploy_policy_json;
    if (typeof fn !== "function") {
      throw new Error("WASM export 'tdb_edge_flight_deploy_policy_json' is not available");
    }
    if (typeof this._rt._exports.traject_edge_seed_entropy === "function") {
      this._rt.seedEntropy();
    }
    const jsonStr = typeof policy === "string" ? policy : JSON.stringify(policy);
    return this._withUtf8Arg(jsonStr, (pPtr, pLen) => {
      const rc = fn(handle, pPtr, pLen);
      if (rc !== 0) throw new Error(this._rt._lastError());
      return { ok: true };
    });
  }

  /**
   * Ingest a multimodal telemetry frame into the bounded flight-recorder ring buffer and evaluate
   * active trigger rules inline via `tdb_edge_flight_ingest_frame_json`.
   */
  flightIngestFrame(frame) {
    let payloadStr;
    if (typeof frame === "string") {
      payloadStr = frame;
    } else if (
      frame &&
      frame.payload !== undefined &&
      frame.payload_b64 === undefined &&
      frame.payload_text === undefined
    ) {
      const copy = { ...frame };
      if (typeof copy.payload === "string") {
        copy.payload_text = copy.payload;
      } else {
        const u8 = copy.payload instanceof Uint8Array ? copy.payload : new Uint8Array(copy.payload);
        copy.payload_b64 = bytesToBase64(u8);
      }
      delete copy.payload;
      payloadStr = JSON.stringify(copy);
    } else {
      payloadStr = JSON.stringify(frame);
    }
    return this._withUtf8Arg(payloadStr, (fPtr, fLen) =>
      this._callTdbOutJson("tdb_edge_flight_ingest_frame_json", (fn, h, outP, outL) =>
        fn(h, fPtr, fLen, outP, outL)
      )
    );
  }

  /**
   * Drain a byte-budgeted priority batch of sealed `TDFR` v1 clip bundles (P0 before P1..P255)
   * via `tdb_edge_flight_drain_clips_json`.
   */
  flightDrainClips(maxBytes = 1048576) {
    const raw = Number(maxBytes);
    const maxCap = this._rt._ptrSize === 4 ? 0xffff_ffff : Number.MAX_SAFE_INTEGER;
    const budget =
      Number.isNaN(raw) || raw <= 0
        ? 0
        : raw >= maxCap
          ? maxCap
          : Math.floor(raw);
    return this._callTdbOutJson("tdb_edge_flight_drain_clips_json", (fn, h, outP, outL) =>
      fn(h, budget, outP, outL)
    );
  }

  /**
   * Idempotently acknowledge durable cloud upload of a `TDFR` clip by 64-char hex BLAKE3 `clipIdHex`
   * via `tdb_edge_flight_ack_clip`. Returns `true` if newly acknowledged, `false` if already acked.
   */
  flightAckClip(clipIdHex) {
    const handle = this._requireOpen();
    const fn = this._rt._exports.tdb_edge_flight_ack_clip;
    if (typeof fn !== "function") {
      throw new Error("WASM export 'tdb_edge_flight_ack_clip' is not available");
    }
    return this._withUtf8Arg(String(clipIdHex).trim(), (cPtr, cLen) => {
      const rc = fn(handle, cPtr, cLen);
      if (rc < 0) throw new Error(this._rt._lastError());
      return rc === 1;
    });
  }

  /**
   * Re-enqueue a previously drained in-flight `TDFR` clip by 64-char hex BLAKE3 `clipIdHex`
   * after a transient network / LTE failure via `tdb_edge_flight_nack_clip`.
   * Returns `true` if re-enqueued, `false` if not found / already acked.
   */
  flightNackClip(clipIdHex) {
    const handle = this._requireOpen();
    const fn = this._rt._exports.tdb_edge_flight_nack_clip;
    if (typeof fn !== "function") {
      throw new Error("WASM export 'tdb_edge_flight_nack_clip' is not available");
    }
    return this._withUtf8Arg(String(clipIdHex).trim(), (cPtr, cLen) => {
      const rc = fn(handle, cPtr, cLen);
      if (rc < 0) throw new Error(this._rt._lastError());
      return rc === 1;
    });
  }

  /** Reconfigure flight-recorder ring buffer byte & duration caps while retaining policy & key. */
  flightConfigure(maxRingBytes, maxRingDurationMs) {
    return this.exec({
      op: "flight_configure",
      max_ring_bytes: maxRingBytes,
      max_ring_duration_ms: maxRingDurationMs,
    });
  }

  /** Immediately seal and enqueue all armed post-trigger flight-recorder clips. */
  flightFlushClips() {
    if (typeof this._rt._exports.traject_edge_seed_entropy === "function") {
      this._rt.seedEntropy();
    }
    return this.exec({ op: "flight_flush_clips" });
  }

  /** Return flight-recorder ring buffer, trigger, encryption, and upload-queue telemetry. */
  flightStats() {
    return this.exec({ op: "flight_stats" });
  }

  stats() {
    return this.exec({ op: "stats" });
  }

  _cancelAutoFlushTimer() {
    if (this._autoFlushTimer !== null && this._autoFlushTimer !== undefined) {
      clearTimeout(this._autoFlushTimer);
      this._autoFlushTimer = null;
    }
  }

  _scheduleOpfsWalAutoFlush() {
    if (
      !this._handle ||
      !this._opfsWalFilename ||
      !this._autoFlushOnWrite ||
      this._opfsCheckpointPending ||
      this._autoFlushTimer !== null
    ) {
      return;
    }
    if (typeof setTimeout !== "function") {
      return;
    }
    this._autoFlushTimer = setTimeout(() => {
      this._autoFlushTimer = null;
      this._enqueueWalAutoFlush();
    }, 0);
  }

  _maybeRestartOpfsAutoFlush(skipWalBytes = null) {
    if (
      !this._handle ||
      !this._opfsWalFilename ||
      !this._autoFlushOnWrite ||
      this._opfsCheckpointPending ||
      this._opfsKeyRotationPending
    ) {
      return;
    }
    try {
      const walNow = this.exportWalBytes();
      if (
        walNow &&
        walNow.length > 0 &&
        !this._walBytesMatchLastSaved(walNow) &&
        (!skipWalBytes || !this._bytesEqual(walNow, skipWalBytes))
      ) {
        this._scheduleOpfsWalAutoFlush();
      }
    } catch (err) {
      this._recordFlushError(err);
    }
  }

  _enqueueWalAutoFlush() {
    if (
      !this._handle ||
      !this._opfsWalFilename ||
      this._opfsCheckpointPending ||
      this._opfsKeyRotationPending ||
      _activeOpfsWalOwners.get(this._opfsWalFilename) !== this
    ) {
      return this._opfsWriteChain || Promise.resolve();
    }
    const filename = this._opfsWalFilename;
    let walBytes;
    try {
      walBytes = this.exportWalBytes();
    } catch (err) {
      this._recordFlushError(err);
      return this._opfsWriteChain || Promise.resolve();
    }
    if (!walBytes || walBytes.length === 0 || this._walBytesMatchLastSaved(walBytes)) {
      return this._opfsWriteChain || Promise.resolve();
    }
    const snapshot = new Uint8Array(walBytes);
    const chain = this._opfsWriteChain || Promise.resolve();
    this._opfsWriteStarted = true;
    this._opfsWriteInFlight += 1;
    const next = chain.then(async () => {
      try {
        if (
          _activeOpfsWalOwners.get(filename) !== this ||
          this._opfsCheckpointPending ||
          this._opfsKeyRotationPending ||
          this._walBytesMatchLastSaved(snapshot)
        ) {
          return 0;
        }
        const written = await this._writeWalBytesToOpfs(filename, snapshot, this._opfsExpectedWalFp);
        this._opfsExpectedWalFp = fingerprintWalBytes(snapshot);
        if (this._opfsWalFilename === filename) {
          this._lastSavedWalBytes = snapshot;
        }
        if (this._closeResultPromise === null) {
          this._lastFlushError = null;
        }
        return written;
      } finally {
        this._opfsWriteInFlight = Math.max(0, this._opfsWriteInFlight - 1);
      }
    });
    this._opfsWriteChain = next.catch((err) => {
      this._recordFlushError(err);
    });
    return this._opfsWriteChain;
  }

  _detachOpfsAutoFlush() {
    this._cancelAutoFlushTimer();
    if (
      this._onPageHide &&
      typeof globalThis !== "undefined" &&
      typeof globalThis.removeEventListener === "function"
    ) {
      globalThis.removeEventListener("pagehide", this._onPageHide);
      this._onPageHide = null;
    }
    if (this._opfsWalFilename && _activeOpfsWalOwners.get(this._opfsWalFilename) === this) {
      _activeOpfsWalOwners.delete(this._opfsWalFilename);
    }
  }

  _bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  _walBytesMatchLastSaved(walBytes) {
    return this._bytesEqual(this._lastSavedWalBytes, walBytes);
  }

  async _writeWalBytesToOpfs(filename, walBytes, expectedWalFp = undefined) {
    if (
      typeof navigator === "undefined" ||
      !navigator.storage ||
      typeof navigator.storage.getDirectory !== "function"
    ) {
      return 0;
    }
    const root = await navigator.storage.getDirectory();
    const walName = `${filename}.wal`;
    if (expectedWalFp !== undefined) {
      const diskBytes = await readOpfsFileBytesIfExists(root, walName);
      if (fingerprintWalBytes(diskBytes) !== expectedWalFp) {
        throw new OpfsLockError(
          filename,
          `OPFS WAL '${walName}' was modified externally since this handle opened or last saved it; refusing to overwrite concurrent writes.`,
          { code: "OPFS_CONCURRENT_WRITE" }
        );
      }
    }
    const fh = await root.getFileHandle(walName, { create: true });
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

  _closeInternal({ suppressUnhandled = false } = {}) {
    if (this._closeResultPromise !== null) {
      return this._closeResultPromise;
    }
    const isOwner =
      Boolean(this._opfsWalFilename) &&
      _activeOpfsWalOwners.get(this._opfsWalFilename) === this;
    this._detachOpfsAutoFlush();
    const filename = this._opfsWalFilename;
    const lockFilename = filename || this._opfsFilename;
    let closeWritePromise = null;
    let closeFailureErr = null;
    if (this._handle && filename) {
      this._opfsWalFilename = null;
      if (isOwner) {
        let capturedWalBytes = null;
        let walExportErr = null;
        if (
          this._opfsWriteInFlight > 0 ||
          !this._opfsCheckpointPending ||
          this._opfsCheckpointSavedFiles.has(filename)
        ) {
          try {
            const walBytes = this.exportWalBytes();
            if (walBytes && walBytes.length > 0) {
              capturedWalBytes = new Uint8Array(walBytes);
            }
          } catch (err) {
            walExportErr = err;
          }
        }

        const makeCheckpointErr = () =>
          new OpfsCheckpointError(
            filename,
            `Cannot flush OPFS WAL ('${filename}.wal') on close after checkpoint() until saveToOpfs('${filename}') succeeds; closing without saving a matching snapshot leaves post-checkpoint state unpersisted.`
          );

        if (this._opfsWriteInFlight > 0) {
          const chain = this._opfsWriteChain || Promise.resolve();
          this._opfsWriteInFlight += 1;
          const rawFlush = chain.then(async () => {
            try {
              const pendingCheckpoint = Boolean(this._opfsCheckpointPending);
              const noSnapshotSinceCheckpoint = !this._opfsCheckpointSavedFiles.has(filename);
              const hasUnsavedWal = Boolean(
                capturedWalBytes &&
                  capturedWalBytes.length > 0 &&
                  !this._walBytesMatchLastSaved(capturedWalBytes)
              );
              if (pendingCheckpoint) {
                if (noSnapshotSinceCheckpoint) {
                  const ckptErr = makeCheckpointErr();
                  this._recordFlushError(ckptErr);
                  throw ckptErr;
                }
                if (walExportErr !== null) {
                  this._recordFlushError(walExportErr);
                  throw walExportErr;
                }
                if (hasUnsavedWal) {
                  const ckptErr = makeCheckpointErr();
                  this._recordFlushError(ckptErr);
                  throw ckptErr;
                }
                return;
              }
              if (walExportErr !== null) {
                this._recordFlushError(walExportErr);
                throw walExportErr;
              }
              if (hasUnsavedWal) {
                try {
                  await this._writeWalBytesToOpfs(filename, capturedWalBytes, this._opfsExpectedWalFp);
                  this._opfsExpectedWalFp = fingerprintWalBytes(capturedWalBytes);
                  this._lastFlushError = null;
                } catch (err) {
                  this._recordFlushError(err);
                  throw err;
                }
              }
            } finally {
              this._lastSavedWalBytes = null;
              this._opfsWriteInFlight = Math.max(0, this._opfsWriteInFlight - 1);
            }
          });
          closeWritePromise = rawFlush;
          this._opfsWriteChain = rawFlush.catch(() => {});
        } else {
          const pendingCheckpoint = Boolean(this._opfsCheckpointPending);
          const noSnapshotSinceCheckpoint = !this._opfsCheckpointSavedFiles.has(filename);
          const hasUnsavedWal = Boolean(
            capturedWalBytes &&
              capturedWalBytes.length > 0 &&
              !this._walBytesMatchLastSaved(capturedWalBytes)
          );
          if (pendingCheckpoint) {
            if (noSnapshotSinceCheckpoint) {
              const ckptErr = makeCheckpointErr();
              this._recordFlushError(ckptErr);
              closeFailureErr = ckptErr;
            } else if (walExportErr !== null) {
              this._recordFlushError(walExportErr);
              closeFailureErr = walExportErr;
            } else if (hasUnsavedWal) {
              const ckptErr = makeCheckpointErr();
              this._recordFlushError(ckptErr);
              closeFailureErr = ckptErr;
            }
          } else if (walExportErr !== null) {
            this._recordFlushError(walExportErr);
            closeFailureErr = walExportErr;
          } else if (hasUnsavedWal) {
            const chain = this._opfsWriteChain || Promise.resolve();
            this._opfsWriteInFlight += 1;
            const rawFlush = chain.then(async () => {
              try {
                await this._writeWalBytesToOpfs(filename, capturedWalBytes, this._opfsExpectedWalFp);
                this._opfsExpectedWalFp = fingerprintWalBytes(capturedWalBytes);
                this._lastFlushError = null;
              } catch (err) {
                this._recordFlushError(err);
                throw err;
              } finally {
                this._opfsWriteInFlight = Math.max(0, this._opfsWriteInFlight - 1);
              }
            });
            closeWritePromise = rawFlush;
            this._opfsWriteChain = rawFlush.catch(() => {});
          }
          this._lastSavedWalBytes = null;
        }
      } else {
        this._lastSavedWalBytes = null;
      }
    }
    const hasPendingOpfsWrite = Boolean(closeWritePromise) || this._opfsWriteInFlight > 0;
    const pendingChain = closeWritePromise || this._opfsWriteChain;
    let releaseDone = null;
    if (hasPendingOpfsWrite && pendingChain && this._opfsLock) {
      // Keep the cross-tab Web Lock held until the final WAL flush settles.
      const opfsLock = this._opfsLock;
      this._opfsLock = null;
      this._opfsFilename = null;
      const releaseOpfs = () => {
        if (_opfsLockFinalizer) {
          try {
            _opfsLockFinalizer.unregister(opfsLock);
          } catch {
            // Ignore unregistration errors.
          }
        }
        opfsLock.release();
      };
      releaseDone = pendingChain.then(releaseOpfs, releaseOpfs);
    } else {
      this._releaseOpfsLock();
    }
    const flushTracker = releaseDone || (hasPendingOpfsWrite ? this._opfsWriteChain : null);
    if (lockFilename && flushTracker) {
      const prev = _pendingOpfsWalFlushes.get(lockFilename);
      const tracked = prev ? prev.then(() => flushTracker, () => flushTracker) : flushTracker;
      _pendingOpfsWalFlushes.set(lockFilename, tracked);
      tracked.finally(() => {
        if (_pendingOpfsWalFlushes.get(lockFilename) === tracked) {
          _pendingOpfsWalFlushes.delete(lockFilename);
        }
      });
    }
    const idbTarget = this._idbTarget;
    let idbReleaseDone = null;
    if (this._idbWriteInFlight > 0 && this._idbSaveChain && this._idbLock) {
      const idbLock = this._idbLock;
      this._idbLock = null;
      this._idbTarget = null;
      const releaseIdb = () => {
        if (_opfsLockFinalizer) {
          try {
            _opfsLockFinalizer.unregister(idbLock);
          } catch {
            // Ignore unregistration errors.
          }
        }
        idbLock.release();
      };
      idbReleaseDone = this._idbSaveChain.then(releaseIdb, releaseIdb);
      if (idbTarget) {
        const prev = _pendingIdbSaves.get(idbTarget);
        const tracked = prev ? prev.then(() => idbReleaseDone, () => idbReleaseDone) : idbReleaseDone;
        _pendingIdbSaves.set(idbTarget, tracked);
        tracked.finally(() => {
          if (_pendingIdbSaves.get(idbTarget) === tracked) {
            _pendingIdbSaves.delete(idbTarget);
          }
        });
      }
    } else {
      this._releaseIdbLock();
    }
    if (this._handle) {
      this._rt._exports.traject_edge_close(this._handle);
      this._handle = 0;
    }
    const settleOps = [];
    if (releaseDone) {
      settleOps.push(releaseDone);
    } else if (this._opfsWriteChain) {
      settleOps.push(this._opfsWriteChain);
    }
    if (idbReleaseDone) {
      settleOps.push(idbReleaseDone);
    } else if (this._idbSaveChain) {
      settleOps.push(this._idbSaveChain);
    }
    const allSettled = settleOps.length > 0 ? Promise.all(settleOps).then(() => {}) : Promise.resolve();
    let finalPromise;
    if (closeFailureErr !== null) {
      finalPromise = allSettled.then(() => {
        throw closeFailureErr;
      });
    } else if (closeWritePromise) {
      closeWritePromise.catch(() => {});
      finalPromise = allSettled.then(() => closeWritePromise);
    } else {
      finalPromise = allSettled;
    }
    this._closeResultPromise = finalPromise;
    if (suppressUnhandled) {
      // Prevent unhandled rejection on synchronous close(); error is recorded via _recordFlushError.
      finalPromise.catch(() => {});
    }
    return finalPromise;
  }

  close() {
    this._closeInternal({ suppressUnhandled: true });
  }

  /**
   * Close the handle and await any pending OPFS/IndexedDB writes before releasing the lock.
   * Rejects if the final OPFS WAL write fails or a checkpoint is pending without a matching
   * snapshot; repeated calls return the same settlement.
   */
  async closeAsync() {
    await this._closeInternal({ suppressUnhandled: false });
  }

  /** Alias for `close()` that releases both WASM memory and any held OPFS/IndexedDB lock. */
  free() {
    this.close();
  }
}

export { TrajectEdgeInstance as TrajectEdgeDb };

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

function openIdbReadWriteTx(db, storeName) {
  try {
    return db.transaction(storeName, "readwrite", { durability: "strict" });
  } catch (err) {
    if (err instanceof TypeError || (err && err.name === "NotSupportedError")) {
      return db.transaction(storeName, "readwrite");
    }
    throw err;
  }
}

async function idbPut(dbName, key, bytes, { expectedFp = undefined, enforceExpectedFp = false } = {}) {
  const db = await openIdb(dbName);
  try {
    await new Promise((resolve, reject) => {
      let conflictErr = null;
      const tx = openIdbReadWriteTx(db, "snapshots");
      const store = tx.objectStore("snapshots");
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(conflictErr || tx.error);
      tx.onabort = () => reject(conflictErr || tx.error || new Error("IndexedDB transaction aborted"));
      if (enforceExpectedFp) {
        const getReq = store.get(key);
        getReq.onsuccess = () => {
          const cur = getReq.result || null;
          const curBytes = cur ? (cur instanceof Uint8Array ? cur : new Uint8Array(cur)) : null;
          if (curBytes !== null && fingerprintBytes(curBytes) !== expectedFp) {
            const target = formatIdbTarget(dbName, key);
            conflictErr = new IndexedDbLockError(
              target,
              `IndexedDB snapshot '${target}' was modified concurrently since this handle opened or last saved it; refusing to overwrite newer state.`,
              { code: "IDB_CONCURRENT_WRITE" }
            );
            try {
              tx.abort();
            } catch (_) {
              reject(conflictErr);
            }
            return;
          }
          try {
            store.put(bytes, key);
          } catch (putErr) {
            reject(putErr);
          }
        };
        getReq.onerror = () => reject(getReq.error);
      } else {
        store.put(bytes, key);
      }
    });
  } finally {
    db.close();
  }
}
