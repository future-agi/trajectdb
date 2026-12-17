#!/usr/bin/env node
// Browser regression test for Studio's importer destination binding (TRA-306).
//
// Drives the shipped `studio/index.html` through `studio/server.py` against two
// mock TrajectDB upstreams (A and B) in headless Chrome.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Browser, findChrome, sleep } from "./cdp.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const SERVER_PY = path.join(ROOT, "studio", "server.py");

if (!findChrome()) {
  if (process.env.CI) throw new Error("Chrome is required in CI");
  console.log("SKIP: no Chrome binary found");
  process.exit(0);
}

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });

function startMockUpstream(name) {
  const state = {
    name,
    inserts: [], // { db, rowsCount, sql }
    queries: [], // { path, sql }
    rowCount: 0,
    onInsert: null,
    holdInsert: null, // promise: the next INSERT is answered only once it resolves
  };
  const srv = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const u = new URL(req.url, "http://127.0.0.1");
      if (u.pathname === "/health") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok" }));
        return;
      }
      if (u.pathname === "/api/v1/query" && req.method === "POST") {
        const payload = JSON.parse(body || "{}");
        const sql = payload.sql || payload.query || "";
        const db = u.searchParams.get("database");
        state.queries.push({ path: req.url, db, sql });
        if (/^\s*INSERT\s+INTO\s+lead_import\b/i.test(sql)) {
          // Count value tuples: each row in "(1),\n(2)" is a single-column integer tuple.
          const m = sql.match(/\(\s*-?\d+\s*\)/g);
          const n = m ? m.length : 0;
          state.rowCount += n;
          state.inserts.push({ path: req.url, db, n });
          const cb = state.onInsert;
          if (cb) {
            state.onInsert = null;
            cb(state.inserts.length);
          }
          const reply = () => {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ columns: [], rows: [], row_count: n }));
          };
          const hold = state.holdInsert;
          state.holdInsert = null;
          if (hold) hold.then(reply);
          else reply();
          return;
        }
        if (/system\.databases/i.test(sql)) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              columns: ["name"],
              rows: [{ name: "default" }, { name: "analytics" }],
              row_count: 2,
            }),
          );
          return;
        }
        if (/system\.tables/i.test(sql)) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              columns: ["name", "engine", "total_rows", "total_bytes"],
              rows: [{ name: "lead_import", engine: "MergeTree", total_rows: state.rowCount, total_bytes: 0 }],
              row_count: 1,
            }),
          );
          return;
        }
        if (/system\.parts/i.test(sql)) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ columns: ["table", "rows", "bytes_on_disk"], rows: [], row_count: 0 }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ columns: ["server"], rows: [{ server: name }], row_count: 1 }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({}));
    });
  });
  return new Promise((resolve) => {
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      resolve({
        url: `http://127.0.0.1:${port}`,
        state,
        reset() {
          state.inserts.length = 0;
          state.queries.length = 0;
          state.rowCount = 0;
          state.onInsert = null;
          state.holdInsert = null;
        },
        close: () => new Promise((r) => srv.close(r)),
      });
    });
  });
}

const upA = await startMockUpstream("ServerA");
const upB = await startMockUpstream("ServerB");
const studioHome = mkdtempSync(path.join(tmpdir(), "tdb-studio-imp-"));
const studioPort = await freePort();
const secret = "test-secret-306";
const studioProc = spawn(
  "python3",
  [SERVER_PY, "--host", "127.0.0.1", "--port", String(studioPort), "--target", upA.url, "--secret", secret],
  {
    env: { ...process.env, TRAJECTDB_STUDIO_HOME: studioHome },
    stdio: ["ignore", "ignore", "pipe"],
  },
);
let studioErr = "";
studioProc.stderr.on("data", (d) => (studioErr += d.toString()));

let browser;
let failed = false;
// Check 6 runs a second Studio proxy whose --target is a third upstream C.
let upC = null;
let studioProc2 = null;
let studioHome2 = null;
try {
  const studioBase = `http://127.0.0.1:${studioPort}`;
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`${studioBase}/studio-api/info`, { headers: { "X-Studio-Secret": secret } });
      if (r.ok) break;
    } catch {}
    await sleep(50);
  }

  // Pre-seed two profiles: A and B.
  const seedProfiles = async () => {
    const r = await fetch(`${studioBase}/studio-api/profiles`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Studio-Secret": secret },
      body: JSON.stringify({
        profiles: [
          { id: "prof-a", name: "Server A", url: upA.url, database: "default", authType: "none" },
          { id: "prof-b", name: "Server B", url: upB.url, database: "default", authType: "none" },
        ],
      }),
    });
    assert.ok(r.ok);
  };
  await seedProfiles();

  browser = await Browser.launch();
  const page = await browser.newPage();
  await page.goto(`${studioBase}/#secret=${secret}`);
  await page.waitFor("document.querySelectorAll('#server-select option').length === 2", {
    what: "profiles loaded",
  });
  await page.waitFor("document.querySelector('#imp-table option[value=\"lead_import\"]') !== null", {
    what: "catalog loaded",
  });

  // Build 10,000-row CSV (40 batches of 250) — enough batches to switch reliably after batch 1.
  const csv10k = "id\n" + Array.from({ length: 10000 }, (_, i) => i + 1).join("\n");

  const startImportOnA = async () => {
    upA.reset();
    upB.reset();
    await seedProfiles();
    await page.goto("about:blank");
    await page.goto(`${studioBase}/#secret=${secret}`);
    await page.waitFor("document.querySelectorAll('#server-select option').length === 2", {
      what: "profiles reloaded",
    });
    await page.eval(`
      document.getElementById('server-select').value = 'prof-a';
      document.getElementById('server-select').dispatchEvent(new Event('change'));
      true
    `);
    await page.waitFor("document.getElementById('conn-dot').classList.contains('ok') && document.querySelector('#imp-table option[value=\"lead_import\"]') !== null", { what: "A connected and catalog loaded" });
    await page.eval(`
      document.querySelector('[data-view="designer"]').click();
      document.getElementById('imp-table').value = 'lead_import';
      document.getElementById('imp-text').value = ${JSON.stringify(csv10k)};
      document.getElementById('imp-status').textContent = '';
      true
    `);
  };

  const waitFirstBatchOnA = () =>
    new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("timeout waiting for first batch on A")), 10000);
      upA.state.onInsert = () => {
        clearTimeout(t);
        resolve();
      };
    });

  const waitImportSettled = () =>
    page.waitFor(
      "/Successfully imported|Import stopped|Import error|partial/i.test(document.getElementById('imp-status').textContent)",
      { timeout: 20000, what: "import settled" },
    );

  // Check 1: switch top-bar selector to B after first batch completes.
  await startImportOnA();
  let firstBatch = waitFirstBatchOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await firstBatch;
  await page.eval(`
    document.getElementById('server-select').value = 'prof-b';
    document.getElementById('server-select').dispatchEvent(new Event('change'));
    true
  `);
  await waitImportSettled();
  const status1 = await page.eval(`document.getElementById('imp-status').textContent`);
  assert.equal(upB.state.rowCount, 0, `Check 1: B must receive 0 rows (got ${upB.state.rowCount}, status=${status1})`);
  assert.ok(
    upA.state.rowCount === 10000 ||
      (/Server A/.test(status1) && !/Successfully imported 10,000 rows/.test(status1)),
    `Check 1: either A gets all 10000 rows or status reports partial on Server A: ${status1}`,
  );

  // Check 2: switch via Servers > Connect on B mid-import.
  await startImportOnA();
  firstBatch = waitFirstBatchOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await firstBatch;
  await page.eval(`
    document.getElementById('btn-manage-servers').click();
    document.querySelector('#srv-list [data-srv-use="prof-b"]').click();
    true
  `);
  await waitImportSettled();
  const status2 = await page.eval(`document.getElementById('imp-status').textContent`);
  assert.equal(upB.state.rowCount, 0, `Check 2: B must receive 0 rows (got ${upB.state.rowCount}, status=${status2})`);
  assert.ok(
    upA.state.rowCount === 10000 ||
      (/Server A/.test(status2) && !/Successfully imported 10,000 rows/.test(status2)),
    `Check 2: either A gets all 10000 rows or status reports partial on Server A: ${status2}`,
  );

  // Check 3: edit active profile A's URL in-place to B and click Save mid-import.
  await startImportOnA();
  firstBatch = waitFirstBatchOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await firstBatch;
  await page.eval(`
    document.getElementById('btn-manage-servers').click();
    document.querySelector('#srv-list [data-srv-edit="prof-a"]').click();
    document.getElementById('srv-url').value = ${JSON.stringify(upB.url)};
    document.getElementById('btn-save-srv').click();
    true
  `);
  await waitImportSettled();
  const status3 = await page.eval(`document.getElementById('imp-status').textContent`);
  assert.equal(upB.state.rowCount, 0, `Check 3: B must receive 0 rows after in-place URL edit (got ${upB.state.rowCount}, status=${status3})`);
  assert.ok(
    upA.state.rowCount === 10000 ||
      (/Server A/.test(status3) && !/Successfully imported 10,000 rows/.test(status3)),
    `Check 3: either A gets all 10000 rows or status reports partial on Server A: ${status3}`,
  );

  // Check 3b: delete the active profile A in Servers mid-import.
  await startImportOnA();
  firstBatch = waitFirstBatchOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await firstBatch;
  await page.eval(`
    document.getElementById('btn-manage-servers').click();
    document.querySelector('#srv-list [data-srv-del="prof-a"]').click();
    true
  `);
  await waitImportSettled();
  const status3b = await page.eval(`document.getElementById('imp-status').textContent`);
  assert.equal(upB.state.rowCount, 0, `Check 3b: B must receive 0 rows after deleting active A (got ${upB.state.rowCount}, status=${status3b})`);
  assert.ok(
    upA.state.rowCount === 10000 ||
      (/Server A/.test(status3b) && !/Successfully imported 10,000 rows/.test(status3b)),
    `Check 3b: either A gets all 10000 rows or status reports partial on Server A: ${status3b}`,
  );

  // Check 4: change SQL Workbench DB selector to 'analytics' mid-import; every INSERT must use default (no ?database=).
  await startImportOnA();
  firstBatch = waitFirstBatchOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await firstBatch;
  await page.eval(`
    document.getElementById('db-select').value = 'analytics';
    document.getElementById('db-select').dispatchEvent(new Event('change'));
    true
  `);
  await waitImportSettled();
  for (const ins of upA.state.inserts) {
    assert.equal(ins.db, null, `Check 4: INSERT must target default (no ?database=), got ${ins.path}`);
  }

  // Check 5: positive controls.
  // 5a: import with no switch puts all 10,000 rows on A and 0 on B.
  await startImportOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await waitImportSettled();
  const status5a = await page.eval(`document.getElementById('imp-status').textContent`);
  assert.equal(upA.state.rowCount, 10000);
  assert.equal(upB.state.rowCount, 0);
  assert.ok(/Server A/.test(status5a) && /default/.test(status5a), `status must name server and db: ${status5a}`);

  // 5b: switching to B before clicking Import Rows puts 10,000 rows on B and 0 on A.
  upA.reset();
  upB.reset();
  await page.eval(`
    document.getElementById('server-select').value = 'prof-b';
    document.getElementById('server-select').dispatchEvent(new Event('change'));
    true
  `);
  await page.waitFor("document.getElementById('conn-dot').classList.contains('ok')", { what: "B connected" });
  await page.eval(`
    document.getElementById('imp-table').value = 'lead_import';
    document.getElementById('imp-text').value = ${JSON.stringify(csv10k)};
    document.getElementById('imp-status').textContent = '';
    document.getElementById('btn-run-import').click();
    true
  `);
  await waitImportSettled();
  assert.equal(upB.state.rowCount, 10000);
  assert.equal(upA.state.rowCount, 0);

  // 5c: after import finishes, switching back to A sends the next SQL Workbench query to A.
  upA.reset();
  upB.reset();
  await page.eval(`
    document.getElementById('server-select').value = 'prof-a';
    document.getElementById('server-select').dispatchEvent(new Event('change'));
    true
  `);
  await page.waitFor("document.getElementById('conn-dot').classList.contains('ok')", { what: "A reconnected" });
  await page.eval(`
    document.querySelector('[data-view="sql"]').click();
    document.getElementById('sql-editor').value = 'SELECT 1 AS ping_after_import';
    document.getElementById('btn-run-sql').click();
    true
  `);
  await page.waitFor(
    "document.getElementById('res-main').textContent.includes('ServerA')",
    { what: "SQL Workbench query after import" },
  );
  assert.ok(upA.state.queries.some((q) => /ping_after_import/.test(q.sql)));
  assert.ok(!upB.state.queries.some((q) => /ping_after_import/.test(q.sql)));

  // Check 6: a batch that fails mid-import still reports rows written, table, server and db.
  // This proxy's --target is C (neither A nor B), so once A is no longer a saved profile the
  // proxy answers A's next batch with 403. The page keeps its own profile list, so its
  // destination check passes and the failure lands in the importer's error path.
  upA.reset();
  upB.reset();
  upC = await startMockUpstream("ServerC");
  studioHome2 = mkdtempSync(path.join(tmpdir(), "tdb-studio-imp-c-"));
  const studioPort2 = await freePort();
  studioProc2 = spawn(
    "python3",
    [SERVER_PY, "--host", "127.0.0.1", "--port", String(studioPort2), "--target", upC.url, "--secret", secret],
    {
      env: { ...process.env, TRAJECTDB_STUDIO_HOME: studioHome2 },
      stdio: ["ignore", "ignore", "pipe"],
    },
  );
  studioProc2.stderr.on("data", (d) => (studioErr += d.toString()));
  const studioBase2 = `http://127.0.0.1:${studioPort2}`;
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`${studioBase2}/studio-api/info`, { headers: { "X-Studio-Secret": secret } });
      if (r.ok) break;
    } catch {}
    await sleep(50);
  }
  const saveProfiles2 = async (profiles) => {
    const r = await fetch(`${studioBase2}/studio-api/profiles`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Studio-Secret": secret },
      body: JSON.stringify({ profiles }),
    });
    assert.ok(r.ok);
  };
  const profA = { id: "prof-a", name: "Server A", url: upA.url, database: "default", authType: "none" };
  const profB = { id: "prof-b", name: "Server B", url: upB.url, database: "default", authType: "none" };
  await saveProfiles2([profA, profB]);
  await page.goto("about:blank");
  await page.goto(`${studioBase2}/#secret=${secret}`);
  await page.waitFor("document.querySelectorAll('#server-select option').length === 2", {
    what: "profiles loaded through the --target C proxy",
  });
  await page.eval(`
    document.getElementById('server-select').value = 'prof-a';
    document.getElementById('server-select').dispatchEvent(new Event('change'));
    true
  `);
  await page.waitFor("document.getElementById('conn-dot').classList.contains('ok') && document.querySelector('#imp-table option[value=\"lead_import\"]') !== null", { what: "A connected through the --target C proxy" });
  await page.eval(`
    document.querySelector('[data-view="designer"]').click();
    document.getElementById('imp-table').value = 'lead_import';
    document.getElementById('imp-text').value = ${JSON.stringify(csv10k)};
    document.getElementById('imp-status').textContent = '';
    true
  `);
  // Hold A's answer to the first batch until A is no longer a saved profile.
  let releaseFirstBatch;
  upA.state.holdInsert = new Promise((resolve) => (releaseFirstBatch = resolve));
  firstBatch = waitFirstBatchOnA();
  await page.eval(`document.getElementById('btn-run-import').click(); true`);
  await firstBatch;
  await saveProfiles2([profB]);
  releaseFirstBatch();
  await waitImportSettled();
  const status6 = await page.eval(`document.getElementById('imp-status').textContent`);
  assert.equal(upA.state.rowCount, 250, `Check 6: only the first batch reaches A (status=${status6})`);
  assert.equal(upB.state.rowCount, 0, `Check 6: B must receive 0 rows (status=${status6})`);
  assert.equal(upC.state.rowCount, 0, `Check 6: C must receive 0 rows (status=${status6})`);
  assert.ok(
    /^Import error: /.test(status6) &&
      /Wrote 250 \/ 10\D?000 rows into lead_import on Server A \(db=default\) before the error\./.test(status6),
    `Check 6: the error status must name rows written, table, server and db: ${status6}`,
  );

  console.log("studio import target: OK");
} catch (e) {
  failed = true;
  console.error("FAIL:", e.stack || e);
  console.error(studioErr.slice(-1500));
} finally {
  if (browser) await browser.close();
  studioProc.kill("SIGKILL");
  if (studioProc2) studioProc2.kill("SIGKILL");
  await upA.close();
  await upB.close();
  if (upC) await upC.close();
  await sleep(100);
  rmSync(studioHome, { recursive: true, force: true });
  if (studioHome2) rmSync(studioHome2, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
