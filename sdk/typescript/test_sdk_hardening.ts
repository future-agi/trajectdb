import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { TrajectClient, TrajectHttpError } from "./trajectdb.ts";
import { TrajectClient as DistTrajectClient } from "./dist/trajectdb.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function startServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void | Promise<void>,
  host = "127.0.0.1"
): Promise<{ url: string; port: number; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    void Promise.resolve(handler(req, res));
  });
  await new Promise<void>((resolve) => server.listen(0, host, () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const urlHost = host.includes(":") ? `[${host}]` : host;
  return {
    url: `http://${urlHost}:${addr.port}`,
    port: addr.port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function testRedirectRejectedAndParquetPreserved(): Promise<void> {
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    res.writeHead(308, { Location: "https://secure.example.test/api/v1/export/parquet" });
    res.end("<html>Moved</html>");
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-pq-"));
  const outPath = path.join(tmpDir, "existing.parquet");
  fs.writeFileSync(outPath, "PAR1_GOOD_CONTENT");
  const client = new TrajectClient({ baseUrl: srv.url, maxRetries: 0 });
  try {
    await assert.rejects(
      () => client.exportParquet("SELECT * FROM spans", outPath),
      (err: unknown) => {
        assert.ok(err instanceof TrajectHttpError);
        assert.equal(err.status, 308);
        assert.ok(err.message.includes("https://secure.example.test/api/v1/export/parquet"));
        return true;
      }
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), "PAR1_GOOD_CONTENT");
    await assert.rejects(() => client.streamAlerts(), TrajectHttpError);
  } finally {
    client.close();
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testIpv6LiteralBaseUrlConnects(): Promise<void> {
  let srv: { url: string; port: number; close: () => Promise<void> };
  try {
    srv = await startServer(async (_req, res) => {
      const body = Buffer.from(`{"status":"ok"}`);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
    }, "::1");
  } catch {
    // Skip if IPv6 loopback is disabled in kernel
    return;
  }
  const client = new TrajectClient({ baseUrl: srv.url, maxRetries: 0 });
  try {
    const h = await client.health();
    assert.equal(h.status, "ok");
  } finally {
    client.close();
    await srv.close();
  }
}

async function testEnqueueSpanSnapshotsNestedAttributesAndCloseFlushes(): Promise<void> {
  const received: Array<Record<string, unknown>> = [];
  const srv = await startServer(async (req, res) => {
    const body = JSON.parse((await readBody(req)).toString("utf8")) as {
      spans: Array<Record<string, unknown>>;
    };
    received.push(...body.spans);
    const out = Buffer.from(`{"ingested":${body.spans.length}}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  const client = new TrajectClient({
    baseUrl: srv.url,
    maxRetries: 0,
    batchExport: true,
    batchFlushMs: 60_000,
  });
  try {
    const attrs: Record<string, unknown> = { step: 0 };
    for (let i = 0; i < 5; i++) {
      attrs.step = i;
      client.enqueueSpan({
        trace_id: "a".repeat(32),
        span_id: i.toString(16).padStart(16, "0"),
        name: `s${i}`,
        attributes: attrs,
      });
    }
    // Mutate after enqueue
    attrs.step = 999;
    // Call synchronous close() which must initiate bounded flush before destroying agents
    client.close();
    const deadline = Date.now() + 3_000;
    while (received.length < 5 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(received.length, 5);
    assert.deepEqual(
      received.map((s) => (s.attributes as Record<string, unknown>).step),
      [0, 1, 2, 3, 4]
    );
    assert.equal(client.failedSpans, 0);
  } finally {
    await srv.close();
  }
}

async function testMultipleDrainsAndShorterFlushJoin(): Promise<void> {
  const received: string[] = [];
  let reqIdx = 0;
  const srv = await startServer(async (req, res) => {
    const body = JSON.parse((await readBody(req)).toString("utf8")) as {
      spans: Array<{ name: string }>;
    };
    reqIdx += 1;
    const delay = reqIdx === 1 ? 150 : 10;
    await new Promise((r) => setTimeout(r, delay));
    for (const s of body.spans) received.push(s.name);
    const out = Buffer.from(`{"ingested":${body.spans.length}}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  const client = new TrajectClient({
    baseUrl: srv.url,
    maxRetries: 0,
    batchExport: true,
    batchFlushMs: 60_000,
  });
  try {
    client.enqueueSpan({ trace_id: "b".repeat(32), name: "A" });
    const shortFlush = client.batchProcessor!.flush(60);
    await new Promise((r) => setTimeout(r, 20));
    client.enqueueSpan({ trace_id: "b".repeat(32), name: "B" });
    await client.closeAsync(5_000);
    await shortFlush;
    assert.deepEqual(received.sort(), ["A", "B"]);
    assert.equal(client.failedSpans, 0);
  } finally {
    await srv.close();
  }
}

async function testOutageRetainsPendingBatchWithStableIdempotencyKey(): Promise<void> {
  let outage = true;
  const seenKeys: string[] = [];
  const received: string[] = [];
  const srv = await startServer(async (req, res) => {
    const body = JSON.parse((await readBody(req)).toString("utf8")) as {
      spans: Array<{ name: string }>;
    };
    const key = String(req.headers["idempotency-key"] ?? "");
    if (key) seenKeys.push(key);
    if (outage) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(`{"error":"unavailable"}`);
      return;
    }
    for (const s of body.spans) received.push(s.name);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(`{"ingested":${body.spans.length}}`);
  });
  const client = new TrajectClient({
    baseUrl: srv.url,
    maxRetries: 1,
    backoffBaseMs: 30,
    backoffMaxMs: 60,
    batchExport: true,
    batchFlushMs: 80,
  });
  try {
    client.enqueueSpan({ trace_id: "c".repeat(32), name: "O1" });
    await new Promise((r) => setTimeout(r, 220));
    assert.equal(client.failedSpans, 0);
    outage = false;
    await client.batchProcessor!.flush(3_000);
    assert.deepEqual(received, ["O1"]);
    assert.ok(seenKeys.length >= 2);
    assert.equal(new Set(seenKeys).size, 1);
  } finally {
    await client.closeAsync(2_000);
    await srv.close();
  }
}

async function testPublicIdempotencyKeyOptionAndPemTyping(): Promise<void> {
  const keys: string[] = [];
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    keys.push(String(req.headers["idempotency-key"] ?? ""));
    const body = Buffer.from(`{"columns":[],"rows":[],"row_count":0}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
    res.end(body);
  });
  const client = new TrajectClient({ baseUrl: srv.url, maxRetries: 0 });
  try {
    await client.query("INSERT INTO events VALUES (1)", { idempotencyKey: "custom-idem-123" });
    await client.ingestSpan({ trace_id: "d".repeat(32), name: "k1" }, { idempotencyKey: "custom-idem-456" });
    assert.deepEqual(keys, ["custom-idem-123", "custom-idem-456"]);
  } finally {
    client.close();
    await srv.close();
  }
  // Verify PEM options accepted by both TS source and compiled dist build
  const tlsClient = new DistTrajectClient({
    baseUrl: "https://127.0.0.1:4318",
    caCertPem: "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
  });
  tlsClient.close();
}

async function testRetryTimerKeepsShortLivedProcessAlive(): Promise<void> {
  let attempts = 0;
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    attempts += 1;
    if (attempts === 1) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(`{"error":"retry me"}`);
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(`{"ok":true}`);
  });
  try {
    const distUrl = `file://${path.join(__dirname, "dist", "trajectdb.js")}`;
    const script = `
      import { TrajectClient } from ${JSON.stringify(distUrl)};
      async function main() {
        const c = new TrajectClient({ baseUrl: ${JSON.stringify(srv.url)}, maxRetries: 2, backoffBaseMs: 80 });
        const r = await c.ingestSpan({ trace_id: "${"e".repeat(32)}", name: "short_lived" });
        c.close();
        process.stdout.write(JSON.stringify(r));
      }
      main().catch((e) => { console.error(e); process.exit(1); });
    `;
    const proc = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
      child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("child timed out"));
      }, 10_000);
      child.on("close", (code) => {
        clearTimeout(timer);
        resolve({ code, stdout, stderr });
      });
      child.on("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    assert.equal(proc.code, 0, `child failed: ${proc.stderr}`);
    assert.equal(attempts, 2, "short-lived child process must stay alive across retry backoff");
    assert.ok(proc.stdout.includes('"ok":true'));
  } finally {
    await srv.close();
  }
}

async function main(): Promise<void> {
  await testRedirectRejectedAndParquetPreserved();
  await testIpv6LiteralBaseUrlConnects();
  await testEnqueueSpanSnapshotsNestedAttributesAndCloseFlushes();
  await testMultipleDrainsAndShorterFlushJoin();
  await testOutageRetainsPendingBatchWithStableIdempotencyKey();
  await testPublicIdempotencyKeyOptionAndPemTyping();
  await testRetryTimerKeepsShortLivedProcessAlive();
  console.log("TypeScript SDK hardening tests PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
