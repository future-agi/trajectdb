#!/usr/bin/env node
// Headless-Chrome browser regression test for embedded Observatory (`/ui`) API-key auth.
//
// Verifies that when API-key authentication is enabled on `trajectdb serve`:
// 1. Opening `/ui` without credentials shows the auth alert and never renders `undefined` cards.
// 2. Submitting an invalid key sends `X-API-Key`, keeps the auth alert visible, and avoids `undefined`.
// 3. Entering a valid admin key stores it in `sessionStorage` only (never `localStorage`),
//    loads numeric stats cards, persists across reload in the same tab, and authenticates
//    query, autocomplete, trace tree/cache, replay, hybrid search, failure clustering,
//    experiment diff, and admin compaction actions.
// 4. Entering a valid non-admin key reports HTTP 403 failures cleanly without rendering `undefined`.
// 5. Opening a fresh tab does not share credentials across tabs via `localStorage`.
//
//   TRAJECTDB_BIN=target/debug/trajectdb node studio/tests_js/test_web_ui_auth.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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

const ADMIN_KEY = "tdb_ui_auth_admin_secret_key";
const READER_KEY = "tdb_ui_auth_reader_secret_key";
const WRONG_KEY = "tdb_ui_auth_invalid_key";

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });

const dataDir = mkdtempSync(path.join(tmpdir(), "tdb-webui-auth-"));
const keysFile = path.join(dataDir, "api_keys.txt");
writeFileSync(keysFile, `admin:${ADMIN_KEY}\nreader:${READER_KEY}\n`, { mode: 0o600 });

const port = await freePort();
const base = `http://127.0.0.1:${port}`;
const env = { ...process.env };
for (const k of Object.keys(env)) if (k.startsWith("TRAJECTDB_")) delete env[k];

const server = spawn(
  BIN,
  ["serve", "--data", dataDir, "--bind", `127.0.0.1:${port}`, "--api-keys-file", keysFile],
  { env, stdio: ["ignore", "ignore", "pipe"] },
);
let serverLog = "";
server.stderr.on("data", (d) => (serverLog += d.toString()));

const getHeader = (req, name) => {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(req.headers || {})) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
};

let browser;
let failed = false;
try {
  let ready = false;
  for (let i = 0; i < 200; i++) {
    try {
      if ((await fetch(`${base}/health`)).ok) {
        ready = true;
        break;
      }
    } catch {}
    await sleep(100);
  }
  assert.ok(ready, "server did not become healthy");

  // Direct HTTP sanity controls: /ui is served (200), /api/v1/stats requires a key (401).
  const uiRes = await fetch(`${base}/ui`);
  assert.equal(uiRes.status, 200, "GET /ui must remain reachable with API-key auth enabled");
  const unauthStats = await fetch(`${base}/api/v1/stats`);
  assert.equal(unauthStats.status, 401, "GET /api/v1/stats without a key must return 401");

  // Seed spans and evaluation scores with the admin API key so all UI tabs have real data.
  const traceA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const traceB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  const seedSpans = await fetch(`${base}/api/v1/spans/batch`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": ADMIN_KEY },
    body: JSON.stringify({
      spans: [
        {
          trace_id: traceA,
          span_id: "1111111111111111",
          name: "auth_ui_error_span",
          kind: "LLM",
          status: "ERROR",
          status_message: "upstream rate limit 429 timeout",
          model: "gpt-4o-mini",
          provider: "openai",
          experiment_id: "exp_v1_baseline",
          output_text: "rate limit 429 timeout during tool execution",
          attributes: { project_id: "auth_ui_proj" },
        },
        {
          trace_id: traceB,
          span_id: "2222222222222222",
          name: "auth_ui_ok_span",
          kind: "LLM",
          status: "OK",
          model: "gpt-4o",
          provider: "openai",
          experiment_id: "exp_v2_candidate",
          output_text: "completed successfully without rate limit",
          attributes: { project_id: "auth_ui_proj" },
        },
      ],
    }),
  });
  assert.ok(
    seedSpans.status === 200 || seedSpans.status === 201,
    `seed spans failed (${seedSpans.status}): ${await seedSpans.text()}`,
  );

  const seedScores = await fetch(`${base}/api/v1/scores`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": ADMIN_KEY },
    body: JSON.stringify({
      scores: [
        {
          score_id: "sc_auth_a",
          trace_id: traceA,
          name: "correctness",
          value_num: 0.4,
          experiment_id: "exp_v1_baseline",
        },
        {
          score_id: "sc_auth_b",
          trace_id: traceB,
          name: "correctness",
          value_num: 0.9,
          experiment_id: "exp_v2_candidate",
        },
      ],
    }),
  });
  assert.ok(
    seedScores.status === 200 || seedScores.status === 201,
    `seed scores failed (${seedScores.status}): ${await seedScores.text()}`,
  );

  browser = await Browser.launch();
  const page = await browser.newPage();

  const clickBtn = (label) =>
    page.eval(
      `(() => {
        const b = [...document.querySelectorAll('button')].find(el => el.textContent.trim() === ${JSON.stringify(label)});
        if (!b) throw new Error('button not found: ' + ${JSON.stringify(label)});
        b.click();
        return true;
      })()`,
    );

  const setApiKey = (val) =>
    page.eval(
      `(() => {
        const el = document.getElementById('apiKeyInput');
        el.value = ${JSON.stringify(val)};
        el.dispatchEvent(new Event('input', { bubbles: true }));
        return true;
      })()`,
    );

  const assertNoUndefinedText = async (context) => {
    const bodyText = await page.eval("document.body.innerText");
    assert.ok(
      !/\bundefined\b/i.test(bodyText),
      `${context}: page must not render 'undefined', got:\n${bodyText}`,
    );
    assert.ok(
      !/\bNaN\b/.test(bodyText),
      `${context}: page must not render 'NaN', got:\n${bodyText}`,
    );
  };

  // 1. Unauthenticated /ui load: auth alert shown, zero stats cards, zero 'undefined' tokens.
  await page.goto(`${base}/ui`);
  await page.waitFor(
    "!document.getElementById('authStatus').classList.contains('hidden') && document.getElementById('authStatus').textContent.includes('API key required/invalid')",
    { what: "auth error badge on unauthenticated load" },
  );
  assert.equal(
    await page.eval("document.querySelectorAll('#statsGrid .card').length"),
    0,
    "unauthenticated load must not render partial stats cards",
  );
  assert.equal(await page.eval("localStorage.length"), 0, "localStorage must stay empty");
  await assertNoUndefinedText("unauthenticated load");

  // 2. Wrong key: sends X-API-Key, receives 401, keeps auth alert visible, and query reports error.
  page.clearRequests();
  await setApiKey(WRONG_KEY);
  await clickBtn("Refresh");
  await page.waitFor(
    "!document.getElementById('authStatus').classList.contains('hidden')",
    { what: "auth alert stays visible for wrong key" },
  );
  await sleep(300);
  const wrongStatsReqs = page.requests.filter((r) => r.url.endsWith("/api/v1/stats"));
  assert.ok(wrongStatsReqs.length >= 1, "Refresh with wrong key must request /api/v1/stats");
  assert.equal(
    getHeader(wrongStatsReqs[0], "x-api-key"),
    WRONG_KEY,
    "wrong-key request must send X-API-Key",
  );
  assert.equal(await page.eval("document.querySelectorAll('#statsGrid .card').length"), 0);

  await clickBtn("Run Query");
  await page.waitFor(
    "document.getElementById('queryMeta').textContent.includes('Error:')",
    { what: "query error message with wrong key" },
  );
  assert.equal(
    await page.eval("document.getElementById('queryResult').innerHTML"),
    "",
    "failed auth query must clear result table",
  );
  await assertNoUndefinedText("wrong key");

  // 3. Valid admin key: stored in sessionStorage only, loads numeric stats cards & autocomplete.
  page.clearRequests();
  await setApiKey(ADMIN_KEY);
  assert.equal(
    await page.eval("sessionStorage.getItem('trajectdb-api-key')"),
    ADMIN_KEY,
    "API key must be stored in sessionStorage",
  );
  assert.equal(
    await page.eval("localStorage.length"),
    0,
    "API key must never be stored in localStorage",
  );
  await clickBtn("Refresh");
  await page.waitFor(
    "document.querySelectorAll('#statsGrid .card').length >= 5 && document.getElementById('authStatus').classList.contains('hidden')",
    { what: "numeric stats cards after valid admin key" },
  );
  await page.waitFor("document.querySelectorAll('#acBar .pill').length > 0", {
    what: "autocomplete pills after valid admin key",
  });

  const adminStatsReqs = page.requests.filter((r) => r.url.endsWith("/api/v1/stats"));
  assert.ok(adminStatsReqs.length >= 1);
  assert.equal(getHeader(adminStatsReqs[0], "x-api-key"), ADMIN_KEY);
  const cardVals = await page.eval(
    "[...document.querySelectorAll('#statsGrid .card .val')].map(el => el.textContent.trim())",
  );
  assert.ok(cardVals.length >= 5, `expected >= 5 stat cards, got: ${JSON.stringify(cardVals)}`);
  assert.match(cardVals[0], /\b2\s*\/\s*2\b/, `expected 2 / 2 traces/spans, got: ${cardVals[0]}`);
  for (const val of cardVals) {
    assert.match(val, /\d/, `stat card value must be numeric, got: ${val}`);
  }
  await assertNoUndefinedText("authenticated load");

  // 4. Reload in same tab: key persists via sessionStorage and stats load automatically.
  page.clearRequests();
  await page.goto(`${base}/ui`);
  await page.waitFor(
    "document.querySelectorAll('#statsGrid .card').length >= 5 && document.getElementById('authStatus').classList.contains('hidden')",
    { what: "stats cards after same-tab reload" },
  );
  assert.equal(await page.eval("document.getElementById('apiKeyInput').value"), ADMIN_KEY);
  assert.equal(await page.eval("localStorage.length"), 0);

  // 5. SQL query with admin key.
  page.clearRequests();
  await page.eval(
    `document.getElementById('sqlInput').value = "SELECT trace_id, name, model FROM spans ORDER BY name ASC"; true`,
  );
  await clickBtn("Run Query");
  await page.waitFor("document.querySelectorAll('#queryResult table tbody tr').length === 2", {
    what: "2 span rows rendered in SQL query table",
  });
  const queryReq = page.requests.find((r) => r.url.endsWith("/api/v1/query"));
  assert.ok(queryReq, "Run Query must POST /api/v1/query");
  assert.equal(getHeader(queryReq, "x-api-key"), ADMIN_KEY);
  const tableText = await page.eval("document.getElementById('queryResult').innerText");
  assert.ok(tableText.includes("auth_ui_error_span") && tableText.includes("auth_ui_ok_span"));

  // 6. Autocomplete with admin key.
  page.clearRequests();
  await page.eval(
    `(() => {
      const el = document.getElementById('acInput');
      el.value = 'model';
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return true;
    })()`,
  );
  await page.waitFor(
    "document.getElementById('acBar').textContent.toLowerCase().includes('model')",
    { what: "autocomplete results for 'model'" },
  );
  const acReq = page.requests.find((r) => r.url.includes("/api/v1/autocomplete"));
  assert.ok(acReq, "autocomplete must request /api/v1/autocomplete");
  assert.equal(getHeader(acReq, "x-api-key"), ADMIN_KEY);

  // 7. Trace tree + cache inspection and replay plan with admin key.
  page.clearRequests();
  await page.eval(
    `showTab('traces', document.querySelectorAll('.tab')[1]);
     document.getElementById('traceIdInput').value = ${JSON.stringify(traceA)};
     true`,
  );
  await clickBtn("Inspect Tree + Cache");
  await page.waitFor(
    "document.getElementById('traceView').textContent.includes('auth_ui_error_span') && document.getElementById('traceView').textContent.includes('Merkle-DAG Prompt-Cache')",
    { what: "trace tree and cache output" },
  );
  const treeReq = page.requests.find((r) => r.url.endsWith(`/api/v1/traces/${traceA}/tree`));
  const cacheReq = page.requests.find((r) => r.url.endsWith(`/api/v1/traces/${traceA}/cache`));
  assert.ok(treeReq && cacheReq, "inspectTrace must call both /tree and /cache");
  assert.equal(getHeader(treeReq, "x-api-key"), ADMIN_KEY);
  assert.equal(getHeader(cacheReq, "x-api-key"), ADMIN_KEY);

  page.clearRequests();
  await page.eval("document.getElementById('replayStepInput').value = '1'; true");
  await clickBtn("Create Replay Plan");
  await page.waitFor(
    "document.getElementById('traceView').textContent.includes('Forkable Replay Plan')",
    { what: "replay plan output" },
  );
  const replayReq = page.requests.find((r) => r.url.includes(`/api/v1/replay/${traceA}/1`));
  assert.ok(replayReq, "Create Replay Plan must POST /api/v1/replay");
  assert.equal(getHeader(replayReq, "x-api-key"), ADMIN_KEY);

  // 8. Hybrid search and failure clustering with admin key.
  page.clearRequests();
  await page.eval(
    `showTab('clusters', document.querySelectorAll('.tab')[3]);
     document.getElementById('hybridQuery').value = 'rate limit 429';
     true`,
  );
  await clickBtn("Hybrid Search");
  await page.waitFor(
    "document.getElementById('clusterView').textContent.includes('Hybrid BM25') && document.getElementById('clusterView').textContent.includes('" +
      traceA +
      "')",
    { what: "hybrid search results" },
  );
  const hybridReq = page.requests.find((r) => r.url.endsWith("/api/v1/search/hybrid"));
  assert.ok(hybridReq);
  assert.equal(getHeader(hybridReq, "x-api-key"), ADMIN_KEY);

  page.clearRequests();
  await clickBtn("Run Failure Clustering (k=3)");
  await page.waitFor(
    "document.getElementById('clusterView').textContent.includes('Semantic Failure Clusters')",
    { what: "failure clustering results" },
  );
  const clusterReq = page.requests.find((r) => r.url.endsWith("/api/v1/failures/cluster"));
  assert.ok(clusterReq);
  assert.equal(getHeader(clusterReq, "x-api-key"), ADMIN_KEY);

  // 9. Experiment diff with admin key.
  page.clearRequests();
  await page.eval(`showTab('diff', document.querySelectorAll('.tab')[2]); true`);
  await clickBtn("Compare Experiments");
  await page.waitFor("document.querySelector('#diffView pre') !== null", {
    what: "experiment diff output",
  });
  const diffReq = page.requests.find((r) => r.url.endsWith("/api/v1/experiments/diff"));
  assert.ok(diffReq);
  assert.equal(getHeader(diffReq, "x-api-key"), ADMIN_KEY);

  // 10. Admin compaction action with admin key succeeds and keeps auth alert hidden.
  page.clearRequests();
  await clickBtn("Compact");
  await page.waitFor(
    "document.querySelectorAll('#statsGrid .card').length >= 5 && document.getElementById('authStatus').classList.contains('hidden')",
    { what: "stats refreshed after admin Compact" },
  );
  await sleep(300);
  const compactReq = page.requests.find((r) => r.url.endsWith("/api/v1/admin/compact"));
  assert.ok(compactReq, "Compact must POST /api/v1/admin/compact");
  assert.equal(getHeader(compactReq, "x-api-key"), ADMIN_KEY);
  const metaAfterCompact = await page.eval("document.getElementById('queryMeta').textContent");
  assert.ok(!metaAfterCompact.includes("Compact failed"), `unexpected compact error: ${metaAfterCompact}`);
  await assertNoUndefinedText("after all admin actions");

  // 11. Valid non-admin key (`reader`): 403 on admin compaction surfaces auth alert cleanly.
  page.clearRequests();
  await setApiKey(READER_KEY);
  await clickBtn("Compact");
  await page.waitFor(
    "!document.getElementById('authStatus').classList.contains('hidden') && document.getElementById('queryMeta').textContent.includes('Compact failed:')",
    { what: "403 alert and error message for non-admin Compact" },
  );
  const readerCompactReq = page.requests.find((r) => r.url.endsWith("/api/v1/admin/compact"));
  assert.ok(readerCompactReq);
  assert.equal(getHeader(readerCompactReq, "x-api-key"), READER_KEY);
  await assertNoUndefinedText("reader 403 handling");

  // 12. Fresh tab must not inherit the key (proves sessionStorage tab isolation).
  const freshPage = await browser.newPage();
  await freshPage.goto(`${base}/ui`);
  await freshPage.waitFor(
    "!document.getElementById('authStatus').classList.contains('hidden')",
    { what: "fresh tab shows auth error without stored session key" },
  );
  assert.equal(await freshPage.eval("document.getElementById('apiKeyInput').value"), "");
  assert.equal(await freshPage.eval("localStorage.length"), 0);
  await freshPage.close();

  console.log("web_ui auth: OK");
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
