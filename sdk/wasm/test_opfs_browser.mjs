/**
 * Real-browser OPFS locking, contention, and crash-recovery (SIGKILL kill-sweep) test
 * for TrajectDB Edge WASM.
 *
 * Requires Playwright and a built `sdk/wasm/trajectdb.wasm`:
 *   node sdk/wasm/test_opfs_browser.mjs
 *   BROWSER=firefox node sdk/wasm/test_opfs_browser.mjs
 *   KILL_SWEEP_DELAYS=10,40,120,300 node sdk/wasm/test_opfs_browser.mjs
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import http from "node:http";
import { cp, mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".wasm": "application/wasm",
};

function startStaticServer(rootDir, wasmPathOverride = null) {
  const server = http.createServer(async (req, res) => {
    try {
      const urlPath = (req.url || "/").split("?")[0];
      if (urlPath === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end("<!doctype html><meta charset=utf-8><title>opfs-test</title>");
        return;
      }
      if (urlPath === "/trajectdb.wasm" && wasmPathOverride) {
        const data = await readFile(wasmPathOverride);
        res.writeHead(200, { "content-type": "application/wasm" });
        res.end(data);
        return;
      }
      const safeRel = path.normalize(urlPath).replace(/^(\.\.(\/|\\|$))+/, "");
      const filePath = path.join(rootDir, safeRel);
      const data = await readFile(filePath);
      const ext = path.extname(filePath);
      res.writeHead(200, { "content-type": MIME_TYPES[ext] || "application/octet-stream" });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end("not found");
    }
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function loadPlaywright() {
  const override = process.env.PLAYWRIGHT_PATH;
  return import(override || "playwright");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Discover the detached browser process(es) and process group(s) launched by Playwright's
 * `launchPersistentContext(trialDir, ...)` inside `workerPid`.
 *
 * Playwright spawns browser binaries with `detached: true` on non-Windows, so each browser leads
 * its own process group outside `-workerPid`. Identifying browser processes by their unique
 * `trialDir` profile path (plus all descendants in those trees) lets the sweep SIGKILL the actual
 * browser process group directly.
 */
function findBrowserProcesses(trialDir, workerPid) {
  if (process.platform === "win32") {
    return { pids: [], pgids: [] };
  }
  let out = "";
  try {
    out = execFileSync("ps", ["-eo", "pid=,ppid=,pgid=,args="], {
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch {
    return { pids: [], pgids: [] };
  }

  const rows = [];
  let selfPgid = null;
  for (const rawLine of out.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = /^(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(line);
    if (!m) continue;
    const pid = Number(m[1]);
    const ppid = Number(m[2]);
    const pgid = Number(m[3]);
    const args = m[4];
    if (pid === process.pid) selfPgid = pgid;
    rows.push({ pid, ppid, pgid, args });
  }

  const seedPids = new Set();
  for (const row of rows) {
    if (row.pid === process.pid || row.pid === workerPid) continue;
    if (row.args.includes(trialDir)) {
      seedPids.add(row.pid);
    }
  }

  // Expand to all descendants of matched browser processes (renderer, utility, GPU helpers).
  const matchedPids = new Set(seedPids);
  let grew = true;
  while (grew) {
    grew = false;
    for (const row of rows) {
      if (row.pid === process.pid || row.pid === workerPid) continue;
      if (!matchedPids.has(row.pid) && matchedPids.has(row.ppid)) {
        matchedPids.add(row.pid);
        grew = true;
      }
    }
  }

  const pgids = new Set();
  for (const row of rows) {
    if (!matchedPids.has(row.pid)) continue;
    if (row.pgid > 0 && row.pgid !== selfPgid && row.pgid !== workerPid) {
      pgids.add(row.pgid);
    }
  }
  return { pids: [...matchedPids], pgids: [...pgids] };
}

function sigkillProcessOrGroup(id, asGroup) {
  const target = asGroup ? -id : id;
  try {
    process.kill(target, "SIGKILL");
    return true;
  } catch {
    return false;
  }
}

function sigkillBrowserAndWorker(targets, workerPid) {
  let killedBrowser = 0;
  if (process.platform !== "win32") {
    for (const pgid of targets.pgids) {
      if (sigkillProcessOrGroup(pgid, true)) {
        killedBrowser += 1;
      }
    }
    for (const pid of targets.pids) {
      if (sigkillProcessOrGroup(pid, false)) {
        killedBrowser += 1;
      }
    }
    if (!sigkillProcessOrGroup(workerPid, true)) {
      sigkillProcessOrGroup(workerPid, false);
    }
  } else {
    sigkillProcessOrGroup(workerPid, false);
  }
  return killedBrowser;
}

async function waitPidsExited(pids, timeoutMs = 5000) {
  if (process.platform === "win32" || pids.length === 0) return;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    let anyAlive = false;
    for (const pid of pids) {
      try {
        process.kill(pid, 0);
        anyAlive = true;
      } catch (err) {
        if (err && err.code === "EPERM") anyAlive = true;
      }
    }
    if (!anyAlive) return;
    await sleep(20);
  }
}

async function runKillWorker(browserName, baseUrl, userDataDir, dbName, extraRows, payloadBytes) {
  const pw = await loadPlaywright();
  const browserType = pw[browserName];
  const context = await browserType.launchPersistentContext(userDataDir, { headless: true });
  const page = context.pages()[0] || (await context.newPage());
  await page.goto(`${baseUrl}/`);
  await page.exposeFunction("__signalSaveStart", () => {
    process.stdout.write("SAVE_START\n");
  });
  process.stdout.write("BROWSER_READY\n");

  await page.evaluate(
    async ({ dbName: name, extraRows: count, payloadBytes: bytesPerRow }) => {
      const mod = await import("/trajectdb_wasm.mjs");
      const rt = await mod.TrajectEdgeWasm.init("/trajectdb.wasm");
      const db = await rt.openFromOpfsWithWal(name);
      if (db.stats().spans !== 20) {
        throw new Error(`expected 20 base spans before kill-sweep write, got ${db.stats().spans}`);
      }
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      const dec = new TextDecoder();
      const raw = new Uint8Array(bytesPerRow);
      for (let i = 0; i < count; i++) {
        let x = ((i + 1) * 0x9e3779b1) >>> 0;
        for (let j = 0; j < bytesPerRow; j++) {
          x ^= x << 13;
          x ^= x >>> 17;
          x ^= x << 5;
          raw[j] = alphabet.charCodeAt(x & 63);
        }
        db.ingestSpan({
          span_id: `extra_${String(i).padStart(3, "0")}`,
          trace_id: "tr_kill",
          name: "bulk",
          output_text: dec.decode(raw),
          timestamp_ms: 1000 + i,
        });
      }
      db.checkpoint();
      await window.__signalSaveStart();
      await db.saveToOpfs(name);
      db.close();
    },
    { dbName, extraRows, payloadBytes }
  );
  process.stdout.write("SAVE_DONE\n");
  await context.close();
}

async function runKillSweepForBrowser(browserName, baseUrl) {
  const pw = await loadPlaywright();
  const browserType = pw[browserName];
  const delays = (process.env.KILL_SWEEP_DELAYS || "5,20,50,100,200,400,800,1500")
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n) && n >= 0);
  const extraRows = Number(process.env.KILL_SWEEP_EXTRA_ROWS || 120);
  const payloadBytes = Number(process.env.KILL_SWEEP_PAYLOAD_BYTES || 1024 * 1024);
  const dbName = "kill-sweep.tedge";

  const rootTmp = await mkdtemp(path.join(os.tmpdir(), `tdb-opfs-kill-${browserName}-`));
  const seedDir = path.join(rootTmp, "seed");
  try {
    // Seed 20 base rows into a clean persistent profile and close cleanly.
    const seedCtx = await browserType.launchPersistentContext(seedDir, { headless: true });
    try {
      const page = seedCtx.pages()[0] || (await seedCtx.newPage());
      await page.goto(`${baseUrl}/`);
      const seeded = await page.evaluate(async (name) => {
        const mod = await import("/trajectdb_wasm.mjs");
        const rt = await mod.TrajectEdgeWasm.init("/trajectdb.wasm");
        const db = await rt.openFromOpfsWithWal(name);
        for (let i = 0; i < 20; i++) {
          db.ingestSpan({
            span_id: `base_${String(i).padStart(2, "0")}`,
            trace_id: "tr_base",
            name: "seed",
            output_text: `base-row-${i}`,
            timestamp_ms: 100 + i,
          });
        }
        db.checkpoint();
        await db.saveToOpfs(name);
        await db.saveWalToOpfs(name);
        const spans = db.stats().spans;
        db.close();
        return spans;
      }, dbName);
      assert.equal(seeded, 20, `${browserName}: seed must commit 20 base rows`);
    } finally {
      await seedCtx.close();
    }

    const expectedTotal = 20 + extraRows;
    const outcomes = [];
    let killedMidSaveCount = 0;
    let killedBrowserMidSaveCount = 0;
    for (let idx = 0; idx < delays.length; idx++) {
      const delayMs = delays[idx];
      const trialDir = path.join(rootTmp, `trial-${idx}-${delayMs}ms`);
      await cp(seedDir, trialDir, { recursive: true });

      const child = spawn(
        process.execPath,
        [
          __filename,
          "--kill-worker",
          browserName,
          baseUrl,
          trialDir,
          dbName,
          String(extraRows),
          String(payloadBytes),
        ],
        {
          detached: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: process.env,
        }
      );

      let stderr = "";
      let saveDone = false;
      let browserTargets = { pids: [], pgids: [] };
      child.stderr.on("data", (chunk) => {
        stderr += String(chunk);
      });

      const started = await new Promise((resolve, reject) => {
        let buf = "";
        let discovered = false;
        child.stdout.on("data", (chunk) => {
          buf += String(chunk);
          if (!discovered && buf.includes("BROWSER_READY")) {
            discovered = true;
            browserTargets = findBrowserProcesses(trialDir, child.pid);
          }
          if (buf.includes("SAVE_DONE")) saveDone = true;
          if (buf.includes("SAVE_START")) {
            if (browserTargets.pids.length === 0) {
              browserTargets = findBrowserProcesses(trialDir, child.pid);
            }
            resolve(true);
          }
        });
        child.once("exit", (code, sig) => {
          if (!buf.includes("SAVE_START")) {
            reject(
              new Error(
                `${browserName} kill-worker exited before SAVE_START (code=${code}, sig=${sig}): ${stderr}`
              )
            );
          }
        });
      });
      assert.equal(started, true);
      if (process.platform !== "win32") {
        assert.ok(
          browserTargets.pids.length >= 1,
          `${browserName} SIGKILL@${delayMs}ms: failed to discover detached browser process for ${trialDir}`
        );
      }

      let killedMidSave = false;
      let killedBrowser = 0;
      await sleep(delayMs);
      if (child.exitCode === null && !saveDone) {
        killedMidSave = true;
        killedMidSaveCount += 1;
        killedBrowser = sigkillBrowserAndWorker(browserTargets, child.pid);
        if (killedBrowser > 0) {
          killedBrowserMidSaveCount += 1;
        }
        // Catch any helper process spawned after BROWSER_READY.
        const stragglers = findBrowserProcesses(trialDir, child.pid);
        if (stragglers.pids.length > 0 || stragglers.pgids.length > 0) {
          sigkillBrowserAndWorker(stragglers, child.pid);
          for (const pid of stragglers.pids) {
            if (!browserTargets.pids.includes(pid)) browserTargets.pids.push(pid);
          }
        }
      }
      await new Promise((resolve) => {
        if (child.exitCode !== null || child.signalCode !== null) resolve();
        else child.once("exit", () => resolve());
      });
      await waitPidsExited(browserTargets.pids);

      // Reopen the killed profile and assert either 20 base rows or all 140 rows survive (never 0).
      const checkCtx = await browserType.launchPersistentContext(trialDir, { headless: true });
      try {
        const page = checkCtx.pages()[0] || (await checkCtx.newPage());
        await page.goto(`${baseUrl}/`);
        const res = await page.evaluate(async (name) => {
          const mod = await import("/trajectdb_wasm.mjs");
          const rt = await mod.TrajectEdgeWasm.init("/trajectdb.wasm");
          const db = await rt.openFromOpfsWithWal(name);
          const spans = db.stats().spans;
          const baseCount = db.querySql(
            "SELECT span_id FROM spans WHERE trace_id = 'tr_base'"
          ).rows.length;
          db.close();
          return { spans, baseCount };
        }, dbName);
        assert.ok(
          res.spans === 20 || res.spans === expectedTotal,
          `${browserName} SIGKILL@${delayMs}ms: expected 20 or ${expectedTotal} spans, got ${res.spans}`
        );
        assert.equal(
          res.baseCount,
          20,
          `${browserName} SIGKILL@${delayMs}ms: all 20 base rows must survive`
        );
        const mode = killedMidSave ? `killed(browser=${killedBrowser})` : "done";
        outcomes.push(`${delayMs}ms(${mode})->${res.spans}`);
      } finally {
        await checkCtx.close();
        await rm(trialDir, { recursive: true, force: true }).catch(() => {});
      }
    }
    assert.ok(
      killedMidSaveCount >= 1,
      `${browserName}: kill-sweep must kill at least one trial mid-save (got 0/${delays.length})`
    );
    if (process.platform !== "win32") {
      assert.ok(
        killedBrowserMidSaveCount >= 1,
        `${browserName}: kill-sweep must SIGKILL a live detached browser process mid-save in at least one trial (got 0/${delays.length})`
      );
    }
    console.log(
      `[PASS] ${browserName}: SIGKILL kill-sweep (${outcomes.join(", ")}; mid-save kills=${killedMidSaveCount}/${delays.length}, browser SIGKILLs=${killedBrowserMidSaveCount}/${delays.length})`
    );
  } finally {
    await rm(rootTmp, { recursive: true, force: true }).catch(() => {});
  }
}

async function runForBrowser(browserName, baseUrl) {
  const pw = await loadPlaywright();
  const browserType = pw[browserName];
  if (!browserType) {
    throw new Error(`Unsupported BROWSER=${browserName}; expected chromium or firefox`);
  }
  const browser = await browserType.launch({ headless: true });
  try {
    const context = await browser.newContext();
    const page1 = await context.newPage();
    const page2 = await context.newPage();
    await page1.goto(`${baseUrl}/`);
    await page2.goto(`${baseUrl}/`);

    // 1. Two tabs/pages sharing an origin + OPFS filename: second open must reject with OPFS_LOCK_HELD.
    const lockRes = await page1.evaluate(async () => {
      const mod = await import("/trajectdb_wasm.mjs");
      const rt = await mod.TrajectEdgeWasm.init("/trajectdb.wasm");
      window.__rt = rt;
      window.__mod = mod;
      const db = await rt.openFromOpfsWithWal("browser-lock.tedge");
      db.ingestSpan({ span_id: "tab1_a", trace_id: "tr_b", timestamp_ms: 1 });
      db.checkpoint();
      await db.saveToOpfs("browser-lock.tedge");
      await db.saveWalToOpfs("browser-lock.tedge");
      window.__db = db;
      return { spans: db.stats().spans };
    });
    assert.equal(lockRes.spans, 1);

    const tab2Blocked = await page2.evaluate(async () => {
      const mod = await import("/trajectdb_wasm.mjs");
      const rt = await mod.TrajectEdgeWasm.init("/trajectdb.wasm");
      window.__rt = rt;
      try {
        const db = await rt.openFromOpfsWithWal("browser-lock.tedge");
        db.close();
        return { blocked: false };
      } catch (err) {
        return { blocked: true, name: err.name, code: err.code };
      }
    });
    assert.equal(tab2Blocked.blocked, true, `${browserName}: second tab must be blocked`);
    assert.equal(tab2Blocked.name, "OpfsLockError");
    assert.equal(tab2Blocked.code, "OPFS_LOCK_HELD");

    // Releasing tab1 allows tab2 to acquire the lock and see tab1's row.
    await page1.evaluate(() => window.__db.close());
    const tab2After = await page2.evaluate(async () => {
      const db = await window.__rt.openFromOpfsWithWal("browser-lock.tedge");
      const spans = db.stats().spans;
      db.ingestSpan({ span_id: "tab2_b", trace_id: "tr_b", timestamp_ms: 2 });
      await db.saveWalToOpfs("browser-lock.tedge");
      db.close();
      return { spans };
    });
    assert.equal(tab2After.spans, 1, `${browserName}: tab2 must see tab1's row after handoff`);

    // 2. Eight concurrent opens in a single page: exactly 1 succeeds, 7 fail with OPFS_LOCK_HELD.
    const eightRes = await page1.evaluate(async () => {
      const results = await Promise.allSettled(
        Array.from({ length: 8 }, () => window.__rt.openFromOpfsWithWal("browser-8way.tedge"))
      );
      let ok = 0;
      let held = 0;
      for (const r of results) {
        if (r.status === "fulfilled") {
          ok += 1;
          r.value.close();
        } else if (r.reason && r.reason.code === "OPFS_LOCK_HELD") {
          held += 1;
        }
      }
      return { ok, held, total: results.length };
    });
    assert.equal(eightRes.ok, 1, `${browserName}: exactly 1 of 8 opens should win`);
    assert.equal(eightRes.held, 7, `${browserName}: other 7 opens should report OPFS_LOCK_HELD`);

    // 3. Reopen preserves both tabs' rows; simulated 0-byte snapshot with valid .prev recovers cleanly.
    const recoverRes = await page1.evaluate(async () => {
      const db = await window.__rt.openFromOpfsWithWal("browser-lock.tedge");
      const spans = db.stats().spans;
      db.checkpoint();
      await db.saveToOpfs("browser-lock.tedge");
      await db.saveWalToOpfs("browser-lock.tedge");
      await db.saveToOpfs("browser-lock.tedge"); // ensure .prev exists
      db.close();

      // Simulate mid-overwrite 0-byte primary snapshot.
      const root = await navigator.storage.getDirectory();
      const fh = await root.getFileHandle("browser-lock.tedge", { create: false });
      const w = await fh.createWritable();
      await w.write(new Uint8Array(0));
      await w.close();

      const healed = await window.__rt.openFromOpfsWithWal("browser-lock.tedge");
      const healedSpans = healed.stats().spans;
      healed.close();

      // Deleting primary + WAL must not resurrect from .prev.
      await root.removeEntry("browser-lock.tedge");
      await root.removeEntry("browser-lock.tedge.wal").catch(() => {});
      const fresh = await window.__rt.openFromOpfsWithWal("browser-lock.tedge");
      const freshSpans = fresh.stats().spans;
      fresh.close();
      await window.__mod.TrajectEdgeWasm.deleteFromOpfs("browser-lock.tedge");
      return { spans, healedSpans, freshSpans };
    });
    assert.equal(recoverRes.spans, 2, `${browserName}: both tabs' rows must survive reopen`);
    assert.equal(recoverRes.healedSpans, 2, `${browserName}: 0-byte main with .prev must recover`);
    assert.equal(recoverRes.freshSpans, 0, `${browserName}: deleted DB must not resurrect .prev`);

    await context.close();
    console.log(`[PASS] ${browserName}: two-tab lock, 8-way contention, crash recovery, no-resurrect`);
  } finally {
    await browser.close();
  }

  // 4. Real SIGKILL kill-sweep during saveToOpfs (20 base rows + 120 x 1 MiB -> always 20 or 140 rows).
  await runKillSweepForBrowser(browserName, baseUrl);
}

async function main() {
  if (process.argv[2] === "--kill-worker") {
    const [, , , browserName, baseUrl, userDataDir, dbName, extraRowsStr, payloadBytesStr] =
      process.argv;
    await runKillWorker(
      browserName,
      baseUrl,
      userDataDir,
      dbName,
      Number(extraRowsStr),
      Number(payloadBytesStr)
    );
    return;
  }

  const wasmPathOverride = process.env.WASM_PATH ? path.resolve(process.env.WASM_PATH) : null;
  const { server, url } = await startStaticServer(__dirname, wasmPathOverride);
  const targets = process.env.BROWSER ? [process.env.BROWSER] : ["chromium", "firefox"];
  try {
    for (const name of targets) {
      await runForBrowser(name, url);
    }
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
