#!/usr/bin/env node
// Browser regression test for Studio Chart X/Y column-name binding and for leaving NULL Y values out
// of the chart (TRA-356).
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

const BIG = "9007199254740993"; // 2^53 + 1, Number() gives 9007199254740992

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });

const mockUp = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url === "/health") return res.end(JSON.stringify({ status: "ok" }));
    const { sql = "" } = JSON.parse(body || "{}");
    if (/system\./i.test(sql)) return res.end(JSON.stringify({ columns: [], rows: [], row_count: 0 }));
    // Matched before /region, 72 AS latency_ms/, which this query also contains.
    if (/UNION ALL SELECT 'south', NULL/.test(sql)) {
      return res.end(
        JSON.stringify({
          columns: ["region", "latency_ms"],
          rows: [
            { region: "north", latency_ms: 72 },
            { region: "south", latency_ms: null },
          ],
          row_count: 2,
        }),
      );
    }
    if (/NULL AS region, 5 AS latency_ms/.test(sql)) {
      return res.end(
        JSON.stringify({
          columns: ["region", "latency_ms"],
          rows: [{ region: null, latency_ms: 5 }],
          row_count: 1,
        }),
      );
    }
    if (/AS big_calls/.test(sql)) {
      // Written by hand: JSON.stringify cannot emit an integer above 2^53.
      return res.end(
        `{"columns":["region","big_calls"],"rows":[{"region":"north","big_calls":${BIG}}],"row_count":1}`,
      );
    }
    if (/72 AS latency_ms, 'x' AS tag/.test(sql)) {
      return res.end(
        JSON.stringify({
          columns: ["latency_ms", "tag", "region"],
          rows: [{ latency_ms: 72, tag: "x", region: "north" }],
          row_count: 1,
        }),
      );
    }
    if (/region, 72 AS latency_ms/.test(sql)) {
      return res.end(
        JSON.stringify({
          columns: ["region", "latency_ms"],
          rows: [{ region: "north", latency_ms: 72 }],
          row_count: 1,
        }),
      );
    }
    if (/region, 3 AS calls$/.test(sql)) {
      return res.end(
        JSON.stringify({
          columns: ["region", "calls"],
          rows: [{ region: "north", calls: 3 }],
          row_count: 1,
        }),
      );
    }
    return res.end(
      JSON.stringify({
        columns: ["region", "calls", "latency_ms"],
        rows: [{ region: "north", calls: 3, latency_ms: 72 }],
        row_count: 1,
      }),
    );
  });
});
await new Promise((r) => mockUp.listen(0, "127.0.0.1", r));
const upUrl = `http://127.0.0.1:${mockUp.address().port}`;

const studioHome = mkdtempSync(path.join(tmpdir(), "tdb-356-home-"));
const studioPort = await freePort();
const studioBase = `http://127.0.0.1:${studioPort}`;
const secret = "test-secret-356";
const studioProc = spawn(
  "python3",
  [SERVER_PY, "--host", "127.0.0.1", "--port", String(studioPort), "--target", upUrl, "--secret", secret],
  { env: { ...process.env, TRAJECTDB_STUDIO_HOME: studioHome }, stdio: ["ignore", "ignore", "pipe"] },
);

let browser;
let failed = false;
try {
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`${studioBase}/studio-api/info`, { headers: { "X-Studio-Secret": secret } });
      if (r.ok) break;
    } catch {}
    await sleep(50);
  }

  browser = await Browser.launch();
  const page = await browser.newPage();
  const loadFresh = async () => {
    await page.goto("about:blank");
    await page.goto(`${studioBase}/#secret=${secret}`);
    await page.waitFor("document.getElementById('sql-editor') !== null");
  };

  const runSql = async (sql) => {
    await page.eval(`
      document.getElementById('sql-editor').value = ${JSON.stringify(sql)};
      document.getElementById('btn-run-sql').click();
      true
    `);
    await page.waitFor("document.querySelector('#res-main svg rect title') !== null", {
      what: `chart rendered for ${sql}`,
    });
  };
  const chartInfo = () =>
    page.eval(`({
      xLabel: document.querySelector('#ch-x option:checked')?.textContent,
      yLabel: document.querySelector('#ch-y option:checked')?.textContent,
      title: document.querySelector('#res-main svg rect title')?.textContent,
    })`);

  const qA = "SELECT 'north' AS region, 3 AS calls, 72 AS latency_ms";
  const qB = "SELECT 'north' AS region, 72 AS latency_ms";
  const qC = "SELECT 'north' AS region, 3 AS calls";
  const qMoved = "SELECT 72 AS latency_ms, 'x' AS tag, 'north' AS region";

  // Check 5a (positive control): fresh page charts first numeric column (calls, north: 3).
  await loadFresh();
  await page.eval(`document.querySelector('[data-rv="chart"]').click(); true`);
  await runSql(qA);
  let info = await chartInfo();
  assert.equal(info.yLabel, "calls");
  assert.equal(info.title, "north: 3");

  // Pick Y = latency_ms and re-run qA (Check 5b): keeps latency_ms and plots 72.
  await page.eval(`
    const opt = [...document.querySelectorAll('#ch-y option')].find(o => o.textContent === 'latency_ms');
    document.getElementById('ch-y').value = opt.value;
    document.getElementById('ch-y').dispatchEvent(new Event('change'));
    true
  `);
  await runSql(qA);
  info = await chartInfo();
  assert.equal(info.yLabel, "latency_ms");
  assert.equal(info.title, "north: 72");

  // Check 1: run qB (2 columns: region, latency_ms) -> Y still latency_ms, bar title north: 72.
  await runSql(qB);
  info = await chartInfo();
  assert.equal(info.yLabel, "latency_ms");
  assert.equal(info.title, "north: 72", `Check 1: expected north: 72, got ${info.title}`);

  // Check 3: run qMoved (latency_ms at index 0, region at index 2) -> Y is latency_ms, plots 72.
  await runSql(qMoved);
  info = await chartInfo();
  assert.equal(info.yLabel, "latency_ms");
  assert.ok(info.title.endsWith(": 72"), `Check 3: expected value 72, got ${info.title}`);

  // Check 4: a NULL Y value leaves its row out of the chart instead of drawing it as 0.
  await runSql("SELECT 'north' AS region, 72 AS latency_ms UNION ALL SELECT 'south', NULL");
  info = await chartInfo();
  assert.equal(info.yLabel, "latency_ms");
  assert.equal(await page.eval(`document.querySelectorAll('#res-main svg rect title').length`), 1);
  assert.equal(info.title, "north: 72", `Check 4: expected north: 72, got ${info.title}`);

  // Check 4b: a NULL X value is labelled NULL, not with the row number.
  await runSql("SELECT NULL AS region, 5 AS latency_ms");
  info = await chartInfo();
  assert.equal(info.xLabel, "region");
  assert.equal(info.title, "NULL: 5", `Check 4b: expected NULL: 5, got ${info.title}`);

  // Check 4c: a BigInt Y column above 2^53 stays chartable and its bar keeps every digit.
  await runSql(`SELECT 'north' AS region, ${BIG} AS big_calls`);
  info = await chartInfo();
  assert.equal(info.yLabel, "big_calls");
  assert.equal(info.title, `north: ${BIG}`, `Check 4c: expected north: ${BIG}, got ${info.title}`);

  // Check 2: fresh page, set X = latency_ms, then run qC (latency_ms absent) -> X falls back to region ('north').
  await loadFresh();
  await page.eval(`document.querySelector('[data-rv="chart"]').click(); true`);
  await runSql(qA);
  await page.eval(`
    const opt = [...document.querySelectorAll('#ch-x option')].find(o => o.textContent === 'latency_ms');
    document.getElementById('ch-x').value = opt.value;
    document.getElementById('ch-x').dispatchEvent(new Event('change'));
    true
  `);
  await runSql(qC);
  info = await chartInfo();
  assert.equal(info.xLabel, "region");
  assert.equal(info.title, "north: 3", `Check 2: expected north: 3, got ${info.title}`);

  console.log("studio chart columns: OK");
} catch (e) {
  failed = true;
  console.error("FAIL:", e.stack || e);
} finally {
  if (browser) await browser.close();
  studioProc.kill("SIGKILL");
  await new Promise((r) => mockUp.close(r));
  await sleep(100);
  rmSync(studioHome, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
