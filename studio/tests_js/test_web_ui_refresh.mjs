#!/usr/bin/env node
// Browser regression test for the embedded Observatory (`/ui`, src/server/web_ui.html).
//
// Header Refresh / Compact and page load must never send the SQL console editor text to
// the server (TRA-305). The test drives the page shipped by a real `trajectdb serve`
// process in headless Chrome and checks server-side observables.
//
//   TRAJECTDB_BIN=target/debug/trajectdb node studio/tests_js/test_web_ui_refresh.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Browser, findChrome, sleep } from "./cdp.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const BIN = process.env.TRAJECTDB_BIN || path.join(ROOT, "target", "debug", "trajectdb");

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

const dataDir = mkdtempSync(path.join(tmpdir(), "tdb-webui-"));
const port = await freePort();
const base = `http://127.0.0.1:${port}`;
const env = { ...process.env };
for (const k of Object.keys(env)) if (k.startsWith("TRAJECTDB_")) delete env[k];
const server = spawn(BIN, ["serve", "--data", dataDir, "--bind", `127.0.0.1:${port}`], {
  env,
  stdio: ["ignore", "ignore", "pipe"],
});
let serverLog = "";
server.stderr.on("data", (d) => (serverLog += d.toString()));

async function api(sql) {
  const r = await fetch(`${base}/api/v1/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query: sql }),
  });
  return r.json();
}
const count = async () => (await api("SELECT COUNT(*) AS n FROM refresh_check")).rows[0].n;
const nonSelectAudit = async () =>
  (await (await fetch(`${base}/api/v1/audit/logs?action=sql.query&limit=10000`)).json()).entries.filter(
    (e) => !/^\s*select\b/i.test(e.resource),
  ).length;

let browser;
let failed = false;
try {
  for (let i = 0; i < 200; i++) {
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch {}
    await sleep(100);
  }
  const created = await api(
    "CREATE TABLE refresh_check (id Int64) ENGINE = MergeTree ORDER BY id",
  );
  assert.ok(!created.error, JSON.stringify(created));
  const auditBase = await nonSelectAudit();
  assert.ok(auditBase >= 1, "CREATE TABLE must be audited as a non-SELECT sql.query");

  browser = await Browser.launch();
  const page = await browser.newPage();
  await page.goto(`${base}/ui`);
  await page.waitFor("document.querySelectorAll('#statsGrid .card').length > 0", {
    what: "stats cards after page load",
  });

  const draft = "INSERT INTO refresh_check (id) VALUES (7)";
  const setEditor = (q) =>
    page.eval(`document.getElementById('sqlInput').value = ${JSON.stringify(q)}; true`);
  const clickBtn = (label) =>
    page.eval(
      `[...document.querySelectorAll('button')].find(b => b.textContent.trim() === ${JSON.stringify(label)}).click(); true`,
    );
  const insertsSent = () =>
    page.requests.filter((r) => /insert\s+into/i.test(r.body || "")).length;
  const settle = async (expr) => {
    await page.waitFor(expr, { what: expr });
    await sleep(400);
  };

  // Page load alone must not have sent the editor text either (default editor is a SELECT, but
  // after the draft below a reload would restore it).
  assert.equal(insertsSent(), 0, "page load must not send INSERT");

  // 1. Refresh x2 with the console tab hidden.
  await setEditor(draft);
  await page.eval(
    `showTab('traces', document.querySelectorAll('.tab')[1]); document.getElementById('tab-console').classList.contains('hidden')`,
  );
  for (let i = 0; i < 2; i++) {
    page.clearRequests();
    await clickBtn("Refresh");
    await settle("true");
    await page.waitFor(`true`);
    assert.ok(
      page.requests.some((r) => r.url.endsWith("/api/v1/stats")),
      "Refresh must still reload the stats cards",
    );
    assert.equal(insertsSent(), 0, "hidden-console Refresh must not send INSERT");
  }
  assert.equal(await count(), 0, "hidden-console Refresh must not run the editor text");
  assert.equal(insertsSent(), 0);

  // 2. Refresh x2 with the console visible.
  await page.eval(`showTab('console', document.querySelectorAll('.tab')[0]); true`);
  await setEditor(draft);
  for (let i = 0; i < 2; i++) {
    await clickBtn("Refresh");
    await settle("true");
  }
  assert.equal(await count(), 0, "visible-console Refresh must not run the editor text");
  assert.equal(insertsSent(), 0, "visible-console Refresh must not send INSERT");

  // 3. Compact, console hidden and visible.
  for (const hidden of [true, false]) {
    if (hidden) await page.eval(`showTab('traces', document.querySelectorAll('.tab')[1]); true`);
    else await page.eval(`showTab('console', document.querySelectorAll('.tab')[0]); true`);
    await setEditor(draft);
    page.clearRequests();
    await clickBtn("Compact");
    await page.waitFor(
      `true`,
    );
    await sleep(800);
    assert.ok(
      page.requests.some((r) => r.url.endsWith("/api/v1/admin/compact")),
      "Compact must still call the compact endpoint",
    );
    assert.equal(await count(), 0, `Compact (console hidden=${hidden}) must not run the editor text`);
    assert.equal(insertsSent(), 0, `Compact (console hidden=${hidden}) must not send INSERT`);
  }
  assert.equal(insertsSent(), 0, "no INSERT may reach the server from header buttons");

  // 4. Audit trail: no non-SELECT sql.query event besides the one CREATE TABLE we ran.
  assert.equal(
    await nonSelectAudit(),
    auditBase,
    "header buttons must not produce a non-SELECT sql.query audit event",
  );
  // 5. Positive controls.
  await page.eval(`showTab('console', document.querySelectorAll('.tab')[0]); true`);
  await setEditor(draft);
  await clickBtn("Run Query");
  await page.waitFor(
    `document.getElementById('queryMeta').textContent.length >= 0 && true`,
  );
  await sleep(500);
  assert.equal(await count(), 1, "Run Query must still execute the editor text once");
  assert.equal(await nonSelectAudit(), auditBase + 1, "Run Query INSERT must be audited (control)");

  page.clearRequests();
  await clickBtn("Refresh");
  await sleep(500);
  assert.ok(page.requests.some((r) => r.url.endsWith("/api/v1/stats")), "Refresh reloads stats");
  assert.equal(await count(), 1, "Refresh after an explicit INSERT must not repeat it");

  const compact = await page.eval(
    `fetch('/api/v1/admin/compact', {method:'POST', headers:{'Content-Type':'application/json'}}).then(r => r.json())`,
  );
  assert.equal(compact.status, "compacted");

  await clickBtn("Describe Columns");
  await sleep(500);
  assert.ok(
    page.requests.some((r) => r.method === "POST" && /DESCRIBE observations/.test(r.body || "")),
    "preset button must still run its query",
  );

  // Refresh after an explicit SELECT re-runs that SELECT read-only.
  await setEditor("SELECT COUNT(*) AS n FROM refresh_check");
  await clickBtn("Run Query");
  await sleep(500);
  page.clearRequests();
  await clickBtn("Refresh");
  await sleep(600);
  const rerunOf = () =>
    page.requests.filter((r) => r.method === "POST" && /refresh_check/.test(r.body || ""));
  for (let i = 0; i < 100 && rerunOf().length === 0; i++) await sleep(50);
  const rerun = rerunOf();
  // Without this, the header check below passes when Refresh re-ran nothing.
  assert.ok(rerun.length >= 1, "Refresh must re-run the last explicit SELECT");
  for (const r of rerun) {
    const h = Object.fromEntries(Object.entries(r.headers).map(([k, v]) => [k.toLowerCase(), v]));
    assert.equal(h["x-trajectdb-read-only"], "1", "Refresh re-runs must be read-only");
  }
  console.log("web_ui refresh: OK");
} catch (e) {
  failed = true;
  console.error("FAIL:", e.stack || e);
  console.error(serverLog.slice(-2000));
} finally {
  if (browser) await browser.close();
  server.kill("SIGKILL");
  await sleep(200);
  rmSync(dataDir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
