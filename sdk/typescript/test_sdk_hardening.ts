import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { TrajectClient, TrajectHttpError, type SpanPayload } from "./trajectdb.ts";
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
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function generateSelfSignedCert(tmpDir: string): { certPem: string; keyPem: string } | undefined {
  const keyPath = path.join(tmpDir, "key.pem");
  const certPath = path.join(tmpDir, "cert.pem");
  const res = spawnSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ],
    { stdio: "ignore" }
  );
  if (res.status !== 0 || !fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    return undefined;
  }
  return {
    certPem: fs.readFileSync(certPath, "utf8"),
    keyPem: fs.readFileSync(keyPath, "utf8"),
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
    await assert.rejects(() => client.streamGrpoBatches({ format: "tdbdl1" }), TrajectHttpError);
  } finally {
    client.close();
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testExportParquetPreservesFileModeAndFollowsSymlinks(): Promise<void> {
  if (process.platform === "win32") {
    return;
  }
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    const body = Buffer.from("PAR1_TS_NEW_PAR1");
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": body.length });
    res.end(body);
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-pq-mode-"));
  const client = new TrajectClient({ baseUrl: srv.url, maxRetries: 0 });
  try {
    // 1. Existing regular file preserves restrictive mode (0600).
    const restrictedPath = path.join(tmpDir, "restricted.parquet");
    fs.writeFileSync(restrictedPath, "PAR1_OLD", { mode: 0o600 });
    fs.chmodSync(restrictedPath, 0o600);
    await client.exportParquet("SELECT 1", restrictedPath);
    assert.equal(fs.readFileSync(restrictedPath, "utf8"), "PAR1_TS_NEW_PAR1");
    assert.equal(fs.statSync(restrictedPath).mode & 0o777, 0o600);

    // 2. Relative symlink is followed (not replaced) and target keeps its mode (0640).
    const targetDir = path.join(tmpDir, "targets");
    fs.mkdirSync(targetDir, { recursive: true });
    const targetPath = path.join(targetDir, "real.parquet");
    fs.writeFileSync(targetPath, "PAR1_OLD_TARGET", { mode: 0o640 });
    fs.chmodSync(targetPath, 0o640);
    const linkPath = path.join(tmpDir, "latest.parquet");
    fs.symlinkSync(path.join("targets", "real.parquet"), linkPath);

    await client.exportParquet("SELECT 1", linkPath);
    assert.equal(fs.lstatSync(linkPath).isSymbolicLink(), true, "symlink must not be replaced");
    assert.equal(fs.readFileSync(targetPath, "utf8"), "PAR1_TS_NEW_PAR1");
    assert.equal(fs.statSync(targetPath).mode & 0o777, 0o640);

    // 3. Dangling symlink creates target file while keeping the symlink intact.
    const danglingTarget = path.join(targetDir, "dangling_target.parquet");
    const danglingLink = path.join(tmpDir, "dangling.parquet");
    fs.symlinkSync(danglingTarget, danglingLink);

    await client.exportParquet("SELECT 1", danglingLink);
    assert.equal(fs.lstatSync(danglingLink).isSymbolicLink(), true, "dangling symlink must stay a symlink");
    assert.equal(fs.readFileSync(danglingTarget, "utf8"), "PAR1_TS_NEW_PAR1");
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

async function testEnqueueSpanCircularAttributesDoesNotThrow(): Promise<void> {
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

  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;

  try {
    for (const [label, ClientCtor] of ctors) {
      received.length = 0;
      const reported: Array<{ batch: SpanPayload[]; err: unknown }> = [];
      const client = new ClientCtor({
        baseUrl: srv.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
        onExportError: (batch, err) => reported.push({ batch, err }),
      });
      try {
        const circular: Record<string, unknown> = { ok: true };
        circular.self = circular;
        const okCircular = client.enqueueSpan({
          trace_id: "f".repeat(32),
          name: `circular_${label}`,
          attributes: circular,
        });
        assert.equal(okCircular, false, `${label}: circular span must return false instead of throwing`);
        assert.equal(client.failedSpans, 1, `${label}: circular span must increment failedSpans`);
        assert.equal(reported.length, 1, `${label}: circular span must invoke onExportError`);
        assert.equal(reported[0].batch.length, 1);
        assert.ok(reported[0].err instanceof TypeError, `${label}: expected TypeError, got ${reported[0].err}`);

        // Shared non-circular DAG reference still serializes and exports cleanly.
        const sharedLeaf = { tag: "shared" };
        assert.equal(
          client.enqueueSpan({
            trace_id: "f".repeat(32),
            name: `valid_after_circular_${label}`,
            attributes: { a: sharedLeaf, b: sharedLeaf },
          }),
          true
        );
        const flushed = await client.batchProcessor!.flush(3_000);
        assert.equal(flushed, true, `${label}: flush after valid span must return true`);
        assert.equal(received.length, 1);
        assert.equal(received[0].name, `valid_after_circular_${label}`);
      } finally {
        await client.closeAsync(2_000);
      }
    }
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
    const shortFlushResult = await shortFlush;
    assert.equal(shortFlushResult, false, "timed-out short flush must return false");
    assert.deepEqual(received.sort(), ["A", "B"]);
    assert.equal(client.failedSpans, 0);
  } finally {
    await srv.close();
  }
}

async function testOutageRetainsPendingBatchWithStableIdempotencyKeyAndIds(): Promise<void> {
  let outage = true;
  const seenKeys: string[] = [];
  const seenTraceIds: string[] = [];
  const seenSpanIds: string[] = [];
  const received: string[] = [];
  const srv = await startServer(async (req, res) => {
    const body = JSON.parse((await readBody(req)).toString("utf8")) as {
      spans: Array<{ trace_id?: string; span_id?: string; name: string }>;
    };
    const key = String(req.headers["idempotency-key"] ?? "");
    if (key) seenKeys.push(key);
    if (body.spans.length > 0) {
      if (body.spans[0].trace_id) seenTraceIds.push(body.spans[0].trace_id);
      if (body.spans[0].span_id) seenSpanIds.push(body.spans[0].span_id);
    }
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
    // Enqueue without trace_id/span_id; verify caller object is not mutated.
    const callerSpan: SpanPayload = { trace_id: "", name: "O1" };
    assert.equal(client.enqueueSpan(callerSpan), true);
    assert.equal(callerSpan.trace_id, "", "enqueueSpan must not mutate caller trace_id");
    assert.equal(callerSpan.span_id, undefined, "enqueueSpan must not mutate caller span_id");

    // Flush during outage must return false while batch stays pending.
    const flushedDuringOutage = await client.batchProcessor!.flush(2_000);
    assert.equal(flushedDuringOutage, false, "flush must return false while a batch is still pending");
    assert.equal(client.failedSpans, 0);

    outage = false;
    const flushedAfterRecovery = await client.batchProcessor!.flush(3_000);
    assert.equal(flushedAfterRecovery, true, "flush must return true once pending batch succeeds");
    assert.deepEqual(received, ["O1"]);
    assert.ok(seenKeys.length >= 2);
    assert.equal(new Set(seenKeys).size, 1);
    assert.ok(seenTraceIds.length >= 2 && seenTraceIds[0].length === 32);
    assert.ok(seenSpanIds.length >= 2 && seenSpanIds[0].length === 16);
    assert.equal(new Set(seenTraceIds).size, 1, "trace_id must stay stable across retries");
    assert.equal(new Set(seenSpanIds).size, 1, "span_id must stay stable across retries");
  } finally {
    await client.closeAsync(2_000);
    await srv.close();
  }
}

async function testOutageClassificationRejectsCertHeaderAndUnreadableResponses(): Promise<void> {
  // 1. Self-signed HTTPS certificate error must NOT be treated as an outage,
  //    while passing caCertPem connects cleanly.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-tls-"));
  try {
    const certPair = generateSelfSignedCert(tmpDir);
    if (certPair) {
      const tlsServer = https.createServer(
        { cert: certPair.certPem, key: certPair.keyPem },
        async (req, res) => {
          await readBody(req);
          const out = Buffer.from(`{"status":"ok","ingested":1}`);
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
          res.end(out);
        }
      );
      await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", () => resolve()));
      const addr = tlsServer.address();
      assert.ok(addr && typeof addr !== "string");
      const tlsUrl = `https://127.0.0.1:${addr.port}`;
      try {
        // Without caCertPem: cert verification fails immediately and is NOT retained as an outage.
        const tlsErrs: unknown[] = [];
        const untrusted = new TrajectClient({
          baseUrl: tlsUrl,
          maxRetries: 2,
          backoffBaseMs: 20,
          batchExport: true,
          batchFlushMs: 60_000,
          onExportError: (_batch, err) => tlsErrs.push(err),
        });
        try {
          untrusted.enqueueSpan({ trace_id: "1".repeat(32), name: "tls_untrusted" });
          const flushed = await untrusted.batchProcessor!.flush(3_000);
          assert.equal(flushed, true, "TLS cert error must not leave batch pending");
          assert.equal(untrusted.failedSpans, 1);
          assert.equal(tlsErrs.length, 1);
        } finally {
          await untrusted.closeAsync(1_000);
        }

        // With caCertPem (both src and dist): TLS handshake succeeds.
        const tlsCtors: Array<typeof TrajectClient> = [
          TrajectClient,
          DistTrajectClient as unknown as typeof TrajectClient,
        ];
        for (const ClientCtor of tlsCtors) {
          const trusted: TrajectClient = new ClientCtor({
            baseUrl: tlsUrl,
            caCertPem: certPair.certPem,
            maxRetries: 0,
          });
          try {
            const h = await trusted.health();
            assert.equal(h.status, "ok");
          } finally {
            trusted.close();
          }
        }
      } finally {
        tlsServer.closeAllConnections();
        await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 2. Invalid header value must fail immediately and NOT be retained as an outage.
  const okSrv = await startServer(async (req, res) => {
    await readBody(req);
    const out = Buffer.from(`{"ingested":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  try {
    const hdrErrs: unknown[] = [];
    const badHdrClient = new TrajectClient({
      baseUrl: okSrv.url,
      apiKey: "invalid\r\nheader",
      maxRetries: 2,
      backoffBaseMs: 20,
      batchExport: true,
      batchFlushMs: 60_000,
      onExportError: (_batch, err) => hdrErrs.push(err),
    });
    try {
      badHdrClient.enqueueSpan({ trace_id: "2".repeat(32), name: "bad_header" });
      const flushed = await badHdrClient.batchProcessor!.flush(2_000);
      assert.equal(flushed, true, "invalid header must not stay pending");
      assert.equal(badHdrClient.failedSpans, 1);
      assert.equal(hdrErrs.length, 1);
    } finally {
      await badHdrClient.closeAsync(1_000);
    }
  } finally {
    await okSrv.close();
  }

  // 3. Unreadable 200 HTML response must fail immediately without blocking later batches.
  let reqCount = 0;
  const unreadableSrv = await startServer(async (req, res) => {
    await readBody(req);
    reqCount += 1;
    if (reqCount === 1) {
      const html = Buffer.from("<html>captive portal</html>");
      res.writeHead(200, { "Content-Type": "text/html", "Content-Length": html.length });
      res.end(html);
      return;
    }
    const ok = Buffer.from(`{"ingested":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
    res.end(ok);
  });
  try {
    const parseErrs: unknown[] = [];
    const client = new TrajectClient({
      baseUrl: unreadableSrv.url,
      maxRetries: 2,
      backoffBaseMs: 20,
      batchExport: true,
      batchSize: 1,
      batchFlushMs: 60_000,
      onExportError: (_batch, err) => parseErrs.push(err),
    });
    try {
      client.enqueueSpan({ trace_id: "3".repeat(32), name: "bad_resp_1" });
      assert.equal(await client.batchProcessor!.flush(2_000), true);
      assert.equal(client.failedSpans, 1);
      assert.equal(parseErrs.length, 1);
      assert.ok(parseErrs[0] instanceof SyntaxError);

      client.enqueueSpan({ trace_id: "3".repeat(32), name: "good_resp_2" });
      assert.equal(await client.batchProcessor!.flush(2_000), true);
      assert.equal(client.batchProcessor!.exportedSpans, 1);
    } finally {
      await client.closeAsync(1_000);
    }
  } finally {
    await unreadableSrv.close();
  }

  // 4. Plain 409 without Retry-After fails immediately, while 409 with Retry-After is retained.
  let inflight409 = true;
  let plain409Mode = true;
  const srv409 = await startServer(async (req, res) => {
    await readBody(req);
    if (plain409Mode) {
      const body = Buffer.from(`{"error":"conflict"}`);
      res.writeHead(409, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (inflight409) {
      const body = Buffer.from(`{"error":"in flight"}`);
      res.writeHead(409, {
        "Content-Type": "application/json",
        "Retry-After": "0.01",
        "Content-Length": body.length,
      });
      res.end(body);
      return;
    }
    const ok = Buffer.from(`{"ingested":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
    res.end(ok);
  });
  try {
    const client = new TrajectClient({
      baseUrl: srv409.url,
      maxRetries: 1,
      backoffBaseMs: 15,
      backoffMaxMs: 30,
      batchExport: true,
      batchSize: 4,
      batchFlushMs: 60_000,
    });
    try {
      client.enqueueSpan({ trace_id: "4".repeat(32), name: "plain_409" });
      assert.equal(await client.batchProcessor!.flush(2_000), true, "plain 409 must not stay pending");
      assert.equal(client.failedSpans, 1);

      plain409Mode = false;
      client.enqueueSpan({ trace_id: "4".repeat(32), name: "inflight_409" });
      assert.equal(await client.batchProcessor!.flush(2_000), false, "in-flight 409 must retain pending batch");
      assert.equal(client.failedSpans, 1);

      inflight409 = false;
      assert.equal(await client.batchProcessor!.flush(2_000), true, "flush must succeed after 409 clears");
      assert.equal(client.batchProcessor!.exportedSpans, 1);
    } finally {
      await client.closeAsync(1_000);
    }
  } finally {
    await srv409.close();
  }
}

async function testPendingBatchExpiresAtMaxBatchAgeAndUnblocksLaterSpans(): Promise<void> {
  let outage = true;
  const received: string[] = [];
  const srv = await startServer(async (req, res) => {
    const body = JSON.parse((await readBody(req)).toString("utf8")) as {
      spans: Array<{ name: string }>;
    };
    if (outage) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(`{"error":"down"}`);
      return;
    }
    for (const s of body.spans) received.push(s.name);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(`{"ingested":${body.spans.length}}`);
  });

  const reported: Array<{ batch: SpanPayload[]; err: unknown }> = [];
  const client = new TrajectClient({
    baseUrl: srv.url,
    maxRetries: 1,
    backoffBaseMs: 25,
    backoffMaxMs: 40,
    batchExport: true,
    batchFlushMs: 50,
    maxBatchAgeMs: 140,
    onExportError: (batch, err) => reported.push({ batch, err }),
  });
  try {
    client.enqueueSpan({ trace_id: "5".repeat(32), name: "expired_batch_span" });
    const firstFlush = await client.batchProcessor!.flush(2_000);
    assert.equal(firstFlush, false, "flush must return false while batch is retained");
    assert.equal(client.failedSpans, 0);

    // Wait past maxBatchAgeMs so the retained batch expires and is reported.
    const deadline = Date.now() + 2_000;
    while ((client.failedSpans < 1 || reported.length < 1) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(client.failedSpans, 1);
    assert.equal(reported.length, 1);

    // Server recovers and later spans export cleanly.
    outage = false;
    client.enqueueSpan({ trace_id: "5".repeat(32), name: "after_expiry_span" });
    const recoveredFlush = await client.batchProcessor!.flush(2_000);
    assert.equal(recoveredFlush, true);
    assert.deepEqual(received, ["after_expiry_span"]);
  } finally {
    await client.closeAsync(1_000);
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
    await client.flush({ idempotencyKey: "custom-idem-789" });
    assert.deepEqual(keys, ["custom-idem-123", "custom-idem-456", "custom-idem-789"]);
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

export async function runSdkHardeningTests(): Promise<void> {
  await testRedirectRejectedAndParquetPreserved();
  await testExportParquetPreservesFileModeAndFollowsSymlinks();
  await testIpv6LiteralBaseUrlConnects();
  await testEnqueueSpanSnapshotsNestedAttributesAndCloseFlushes();
  await testEnqueueSpanCircularAttributesDoesNotThrow();
  await testMultipleDrainsAndShorterFlushJoin();
  await testOutageRetainsPendingBatchWithStableIdempotencyKeyAndIds();
  await testOutageClassificationRejectsCertHeaderAndUnreadableResponses();
  await testPendingBatchExpiresAtMaxBatchAgeAndUnblocksLaterSpans();
  await testPublicIdempotencyKeyOptionAndPemTyping();
  await testRetryTimerKeepsShortLivedProcessAlive();
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  runSdkHardeningTests()
    .then(() => {
      console.log("TypeScript SDK hardening tests PASSED!");
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
