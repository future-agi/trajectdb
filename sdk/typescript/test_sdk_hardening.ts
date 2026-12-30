import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  AmbiguousWriteError,
  EmbeddedTrajectDb,
  TrajectClient,
  TrajectHttpError,
  type SpanPayload,
} from "./trajectdb.ts";
import {
  AmbiguousWriteError as DistAmbiguousWriteError,
  EmbeddedTrajectDb as DistEmbeddedTrajectDb,
  TrajectClient as DistTrajectClient,
  TrajectHttpError as DistTrajectHttpError,
} from "./dist/trajectdb.js";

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

async function testEnqueuePreservesCustomJsonIdsAndIdField(): Promise<void> {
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

  type NamedTraceId = string & { readonly __brand?: "TraceId" };
  type NamedSpanId = string & { readonly __brand?: "SpanId" };

  class CustomJsonId {
    private readonly value: string;
    constructor(value: string) {
      this.value = value;
    }
    toJSON(): string {
      return this.value;
    }
  }

  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;

  try {
    for (const [label, ClientCtor] of ctors) {
      received.length = 0;
      const client = new ClientCtor({
        baseUrl: srv.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
      });
      try {
        const namedTrace = "11223344556677889900aabbccddeeff" as NamedTraceId;
        const namedSpan = "1122334455667788" as NamedSpanId;
        const boxedTrace = new String("aabbccddeeff00112233445566778899");
        const boxedSpan = new String("0011223344556677");

        // 1. Custom type with toJSON() (MarshalJSON equivalent)
        assert.equal(
          client.enqueueSpan({
            trace_id: new CustomJsonId("0102030405060708090a0b0c0d0e0f10") as unknown as string,
            span_id: new CustomJsonId("a0a1a2a3a4a5a6a7") as unknown as string,
            name: `tojson_${label}`,
          }),
          true
        );
        // 2. Named/branded string type
        assert.equal(
          client.enqueueSpan({
            trace_id: namedTrace,
            span_id: namedSpan,
            name: `named_${label}`,
          }),
          true
        );
        // 3. Boxed String wrapper (non-primitive string reference)
        assert.equal(
          client.enqueueSpan({
            trace_id: boxedTrace as unknown as string,
            span_id: boxedSpan as unknown as string,
            name: `boxed_${label}`,
          }),
          true
        );
        // 4. Span with `id` only copies the same non-blank string to `span_id`
        assert.equal(
          client.enqueueSpan({
            trace_id: "c".repeat(32),
            id: "span-via-id-only",
            name: `id_only_${label}`,
          }),
          true
        );
        // 5. Null/blank trace_id and span_id still populated
        assert.equal(
          client.enqueueSpan({
            trace_id: null as unknown as string,
            span_id: "   ",
            name: `blank_${label}`,
          }),
          true
        );
        // 6. Numeric trace_id / span_id are replaced with valid string IDs
        assert.equal(
          client.enqueueSpan({
            trace_id: 123456 as unknown as string,
            span_id: 789012 as unknown as string,
            name: `numeric_ids_${label}`,
          }),
          true
        );
        // 7. Numeric `id` alone does not count as set; random 16-hex `span_id` is assigned
        assert.equal(
          client.enqueueSpan({
            trace_id: "c".repeat(32),
            id: 42 as unknown as string,
            name: `numeric_id_only_${label}`,
          }),
          true
        );
        // 8. Numeric `span_id` with non-blank string `id` copies `id` to `span_id`
        assert.equal(
          client.enqueueSpan({
            trace_id: "c".repeat(32),
            span_id: 77 as unknown as string,
            id: "fallback-id-99",
            name: `numeric_span_id_string_id_${label}`,
          }),
          true
        );

        assert.equal(await client.batchProcessor!.flush(3_000), true);
        assert.equal(received.length, 8);
        assert.equal(received[0].trace_id, "0102030405060708090a0b0c0d0e0f10", `${label}: toJSON trace_id`);
        assert.equal(received[0].span_id, "a0a1a2a3a4a5a6a7", `${label}: toJSON span_id`);
        assert.equal(received[1].trace_id, namedTrace, `${label}: named trace_id`);
        assert.equal(received[1].span_id, namedSpan, `${label}: named span_id`);
        assert.equal(received[2].trace_id, "aabbccddeeff00112233445566778899", `${label}: boxed trace_id`);
        assert.equal(received[2].span_id, "0011223344556677", `${label}: boxed span_id`);
        assert.equal(received[3].id, "span-via-id-only", `${label}: id preserved`);
        assert.equal(received[3].span_id, "span-via-id-only", `${label}: id-only span copies id to span_id`);
        assert.equal(typeof received[4].trace_id, "string");
        assert.equal((received[4].trace_id as string).length, 32);
        assert.equal(typeof received[4].span_id, "string");
        assert.equal((received[4].span_id as string).length, 16);
        assert.equal(typeof received[5].trace_id, "string", `${label}: numeric trace_id replaced`);
        assert.equal((received[5].trace_id as string).length, 32);
        assert.equal(typeof received[5].span_id, "string", `${label}: numeric span_id replaced`);
        assert.equal((received[5].span_id as string).length, 16);
        assert.equal(typeof received[6].span_id, "string", `${label}: numeric id gets string span_id`);
        assert.equal((received[6].span_id as string).length, 16);
        assert.equal(received[7].span_id, "fallback-id-99", `${label}: numeric span_id falls back to string id`);
      } finally {
        await client.closeAsync(1_000);
      }
    }
  } finally {
    await srv.close();
  }
}

async function testDnsLookupRetriesAndRetention(): Promise<void> {
  // 1. Permanent DNS lookup error (ENOTFOUND): retried 4 times inside request, NOT retained as outage.
  let permAttempts = 0;
  const makeDnsErr = (code: string): NodeJS.ErrnoException => {
    const e = new Error(`getaddrinfo ${code} bad.invalid`) as NodeJS.ErrnoException;
    e.code = code;
    e.syscall = "getaddrinfo";
    return e;
  };

  // Use a custom httpAgent lookup hook with a non-IP hostname so Node invokes `lookup`
  // through the real http.request path without monkey-patching module exports.
  type LookupCb = (
    err: NodeJS.ErrnoException | null,
    addr?: string | Array<{ address: string; family: number }>,
    family?: number
  ) => void;
  const attachLookup = (
    client: TrajectClient,
    lookupFn: (opts: { all?: boolean } | undefined, cb: LookupCb) => void
  ) => {
    const agent = (client as unknown as { httpAgent: http.Agent }).httpAgent;
    const origCreate = agent.createConnection.bind(agent);
    (agent as unknown as { createConnection: (opts: Record<string, unknown>, cb?: unknown) => unknown }).createConnection = (
      opts: Record<string, unknown>,
      cb?: unknown
    ) => {
      const customOpts = {
        ...opts,
        lookup: (_host: string, lopts: unknown, done: LookupCb) => {
          const cbFn = typeof lopts === "function" ? (lopts as LookupCb) : done;
          const optObj = typeof lopts === "object" && lopts !== null ? (lopts as { all?: boolean }) : undefined;
          lookupFn(optObj, cbFn);
        },
      };
      return origCreate(customOpts as never, cb as never);
    };
  };

  // Permanent ENOTFOUND: 4 attempts inside request (1 + 3 retries), then fails immediately (not pending).
  const permClient = new TrajectClient({
    baseUrl: "http://nonexistent.invalid:4318",
    maxRetries: 3,
    backoffBaseMs: 5,
    backoffMaxMs: 10,
    batchExport: true,
    batchSize: 4,
    batchFlushMs: 60_000,
  });
  attachLookup(permClient, (_opts, done) => {
    permAttempts += 1;
    done(makeDnsErr("ENOTFOUND"));
  });
  try {
    permClient.enqueueSpan({ trace_id: "1".repeat(32), name: "perm_dns" });
    const flushed = await permClient.batchProcessor!.flush(3_000);
    assert.equal(flushed, true, "ENOTFOUND must not keep batch pending after retries");
    assert.equal(permAttempts, 4, `ENOTFOUND must retry 4 times total, got ${permAttempts}`);
    assert.equal(permClient.failedSpans, 1);
  } finally {
    await permClient.closeAsync(1_000);
  }

  // Temporary EAI_AGAIN: retried inside request AND retained as outage until DNS recovers.
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    const out = Buffer.from(`{"ingested":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  let dnsDown = true;
  let tempAttempts = 0;
  const tempClient = new TrajectClient({
    baseUrl: `http://flaky.invalid:${srv.port}`,
    maxRetries: 1,
    backoffBaseMs: 5,
    backoffMaxMs: 10,
    batchExport: true,
    batchSize: 4,
    batchFlushMs: 60_000,
  });
  attachLookup(tempClient, (opts, done) => {
    tempAttempts += 1;
    if (dnsDown) {
      done(makeDnsErr("EAI_AGAIN"));
      return;
    }
    if (opts?.all) {
      done(null, [{ address: "127.0.0.1", family: 4 }]);
    } else {
      done(null, "127.0.0.1", 4);
    }
  });
  try {
    tempClient.enqueueSpan({ trace_id: "2".repeat(32), name: "temp_dns" });
    const flushedDown = await tempClient.batchProcessor!.flush(2_000);
    assert.equal(flushedDown, false, "EAI_AGAIN must retain pending batch");
    assert.equal(tempAttempts, 2, `EAI_AGAIN with maxRetries=1 must try 2 times, got ${tempAttempts}`);
    assert.equal(tempClient.failedSpans, 0);

    dnsDown = false;
    const flushedUp = await tempClient.batchProcessor!.flush(2_000);
    assert.equal(flushedUp, true, "flush must succeed after EAI_AGAIN recovers");
    assert.equal(tempClient.batchProcessor!.exportedSpans, 1);
  } finally {
    await tempClient.closeAsync(1_000);
    await srv.close();
  }
}

async function testRedirect307And308SameHostPolicy(): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-redir-"));
  try {
    const certPair = generateSelfSignedCert(tmpDir);
    let lastMethod = "";
    let lastAuth = "";
    let lastIdemp = "";
    let lastBody = "";

    if (certPair) {
      const tlsServer = https.createServer(
        { cert: certPair.certPem, key: certPair.keyPem },
        async (req, res) => {
          lastMethod = req.method ?? "";
          lastAuth = String(req.headers["authorization"] ?? "");
          lastIdemp = String(req.headers["idempotency-key"] ?? "");
          lastBody = (await readBody(req)).toString("utf8");
          const out = Buffer.from(`{"accepted":1}`);
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
          res.end(out);
        }
      );
      await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", () => resolve()));
      const addr = tlsServer.address();
      assert.ok(addr && typeof addr !== "string");
      const tlsBase = `https://127.0.0.1:${addr.port}`;

      try {
        // 1a. Cross-port 307/308 redirects MUST be refused by default so credentials never cross ports.
        for (const status of [307, 308]) {
          lastAuth = "";
          const redir = await startServer(async (req, res) => {
            await readBody(req);
            res.writeHead(status, { Location: `${tlsBase}${req.url}` });
            res.end();
          });
          const client: TrajectClient = new TrajectClient({
            baseUrl: redir.url,
            apiKey: "redir-secret",
            caCertPem: certPair.certPem,
            maxRetries: 0,
          });
          try {
            await assert.rejects(
              () => client.ingestSpan({ trace_id: "a".repeat(32), name: `blocked_${status}` }),
              (err: unknown) => err instanceof TrajectHttpError && err.status === status
            );
            assert.equal(lastAuth, "", `cross-port ${status} must not forward bearer auth`);
          } finally {
            client.close();
            await redir.close();
          }
        }

        // 1b. With explicit trustedRedirectOrigins, 307 and 308 HTTP -> HTTPS ARE followed with body + headers preserved.
        for (const status of [307, 308]) {
          const redir = await startServer(async (req, res) => {
            await readBody(req);
            res.writeHead(status, { Location: `${tlsBase}${req.url}` });
            res.end();
          });
          const client: TrajectClient = new TrajectClient({
            baseUrl: redir.url,
            apiKey: "redir-secret",
            caCertPem: certPair.certPem,
            trustedRedirectOrigins: [tlsBase],
            maxRetries: 0,
          });
          try {
            const out: Record<string, unknown> = await client.ingestSpan({
              trace_id: "a".repeat(32),
              name: `ok_${status}`,
            });
            assert.equal(out.accepted, 1);
            assert.equal(lastMethod, "POST");
            assert.equal(lastAuth, "Bearer redir-secret");
            assert.ok(lastIdemp.length > 0);
            assert.ok(lastBody.includes(`ok_${status}`));
          } finally {
            client.close();
            await redir.close();
          }
        }

        // 2. HTTPS -> HTTP 307 and 308 downgrade on same host MUST be refused.
        const plainTarget = await startServer(async (req, res) => {
          await readBody(req);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(`{"accepted":1}`);
        });
        try {
          for (const status of [307, 308]) {
            const httpsDowngrade = https.createServer(
              { cert: certPair.certPem, key: certPair.keyPem },
              async (req, res) => {
                await readBody(req);
                res.writeHead(status, { Location: `${plainTarget.url}${req.url}` });
                res.end();
              }
            );
            await new Promise<void>((resolve) => httpsDowngrade.listen(0, "127.0.0.1", () => resolve()));
            const dAddr = httpsDowngrade.address();
            assert.ok(dAddr && typeof dAddr !== "string");
            const client = new TrajectClient({
              baseUrl: `https://127.0.0.1:${dAddr.port}`,
              caCertPem: certPair.certPem,
              maxRetries: 0,
            });
            try {
              await assert.rejects(
                () => client.ingestSpan({ trace_id: "b".repeat(32), name: "downgrade" }),
                (err: unknown) => err instanceof TrajectHttpError && err.status === status
              );
            } finally {
              client.close();
              httpsDowngrade.closeAllConnections();
              await new Promise<void>((resolve) => httpsDowngrade.close(() => resolve()));
            }
          }
        } finally {
          await plainTarget.close();
        }
      } finally {
        tlsServer.closeAllConnections();
        await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      }
    }

    // 3. 301/302 on same host and 307/308 to different host MUST be refused.
    for (const tc of [
      { status: 301, loc: "http://127.0.0.1:4318/api/v1/spans" },
      { status: 302, loc: "http://127.0.0.1:4318/api/v1/spans" },
      { status: 307, loc: "https://other.example.test/api/v1/spans" },
      { status: 308, loc: "https://other.example.test/api/v1/spans" },
    ]) {
      const srv = await startServer(async (req, res) => {
        await readBody(req);
        res.writeHead(tc.status, { Location: tc.loc });
        res.end();
      });
      const client = new TrajectClient({ baseUrl: srv.url, maxRetries: 0 });
      try {
        await assert.rejects(
          () => client.ingestSpan({ trace_id: "c".repeat(32), name: "refuse" }),
          (err: unknown) => err instanceof TrajectHttpError && err.status === tc.status
        );
      } finally {
        client.close();
        await srv.close();
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testFlushTrueUnderSteadyTraffic(): Promise<void> {
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    await new Promise((r) => setTimeout(r, 15));
    const out = Buffer.from(`{"ingested":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  const client = new TrajectClient({
    baseUrl: srv.url,
    maxRetries: 0,
    batchExport: true,
    batchSize: 8,
    batchFlushMs: 50,
    maxQueueSize: 5_000,
  });
  let producer: ReturnType<typeof setInterval> | undefined;
  try {
    let seq = 0;
    producer = setInterval(() => {
      client.enqueueSpan({ trace_id: "7".repeat(32), name: `steady_${seq++}` });
    }, 3);
    await new Promise((r) => setTimeout(r, 40));
    const ok = await client.batchProcessor!.flush(2_000);
    assert.equal(ok, true, "flush() must return true under steady traffic once earlier spans are finished");
  } finally {
    if (producer) clearInterval(producer);
    await client.closeAsync(2_000);
    await srv.close();
  }
}

async function testParquetDirectFallbackAndBytesOnError(): Promise<void> {
  if (process.platform === "win32") {
    return;
  }
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    const body = Buffer.from("PAR1_TS_FALLBACK_PAR1");
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": body.length });
    res.end(body);
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-pq-fb-"));
  const client = new TrajectClient({ baseUrl: srv.url, maxRetries: 0 });
  const roDir = path.join(tmpDir, "ro");
  try {
    // 1. Non-regular file (/dev/null) writes directly.
    const devNullBytes = await client.exportParquet("SELECT 1", "/dev/null");
    assert.equal(devNullBytes.toString("utf8"), "PAR1_TS_FALLBACK_PAR1");

    // 2. Read-only directory with existing writable file falls back to direct write.
    fs.mkdirSync(roDir, { recursive: true });
    const target = path.join(roDir, "existing.parquet");
    fs.writeFileSync(target, "OLD", { mode: 0o644 });
    fs.chmodSync(roDir, 0o555);
    if (typeof process.geteuid !== "function" || process.geteuid() !== 0) {
      await client.exportParquet("SELECT 1", target);
      assert.equal(fs.readFileSync(target, "utf8"), "PAR1_TS_FALLBACK_PAR1");
    }

    // 3. Write error (target is a directory) attaches fetched bytes on error.data.
    const errDir = path.join(tmpDir, "adir");
    fs.mkdirSync(errDir, { recursive: true });
    await assert.rejects(
      () => client.exportParquet("SELECT 1", errDir),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        const data = (err as Error & { data?: Buffer }).data;
        assert.ok(Buffer.isBuffer(data) && data.toString("utf8") === "PAR1_TS_FALLBACK_PAR1");
        return true;
      }
    );

    // 4. Writing to /dev/stdout when stdout is a pipe writes directly (both src and dist).
    const targets: Array<[string, string[], string]> = [
      ["src", ["--experimental-strip-types"], pathToFileURL(path.join(__dirname, "trajectdb.ts")).href],
      ["dist", [], pathToFileURL(path.join(__dirname, "dist", "trajectdb.js")).href],
    ];
    for (const [label, extraFlags, modUrl] of targets) {
      const code = `
        import { TrajectClient } from ${JSON.stringify(modUrl)};
        const c = new TrajectClient({ baseUrl: ${JSON.stringify(srv.url)}, maxRetries: 0 });
        try {
          await c.exportParquet("SELECT 1", "/dev/stdout");
        } finally {
          c.close();
        }
      `;
      // Connect child stdout through an OS pipe (`| cat`) so /dev/stdout is a real pipe on Linux
      // (Node's child_process pipe uses a Unix socketpair, which Linux rejects on open("/dev/stdout")).
      const statusFile = path.join(tmpDir, `pipe_status_${label}`);
      const child = spawn(
        "sh",
        [
          "-c",
          'sf="$1"; shift; ( "$@"; echo $? > "$sf" ) | cat; exit "$(cat "$sf")"',
          "sh",
          statusFile,
          process.execPath,
          ...extraFlags,
          "--input-type=module",
          "-e",
          code,
        ],
        { stdio: ["ignore", "pipe", "pipe"] }
      );
      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      child.stdout.on("data", (chunk: Buffer) => stdoutChunks.push(chunk));
      child.stderr.on("data", (chunk: Buffer) => stderrChunks.push(chunk));
      const exitCode = await new Promise<number | null>((resolve, reject) => {
        child.on("error", reject);
        child.on("close", resolve);
      });
      assert.equal(
        exitCode,
        0,
        `${label}: exportParquet(/dev/stdout pipe) failed: ${Buffer.concat(stderrChunks).toString("utf8")}`
      );
      assert.equal(
        Buffer.concat(stdoutChunks).toString("utf8"),
        "PAR1_TS_FALLBACK_PAR1",
        `${label}: exportParquet(/dev/stdout pipe) output mismatch`
      );
    }
  } finally {
    try {
      fs.chmodSync(roDir, 0o755);
    } catch {
      // ignore
    }
    client.close();
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testHttpBaseUrlSkipsTlsCertFileReadsUntilHttps(): Promise<void> {
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    const out = Buffer.from(`{"accepted":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-tls-lazy-"));
  const missingCa = path.join(tmpDir, "does-not-exist-ca.pem");
  const missingCert = path.join(tmpDir, "does-not-exist-cert.pem");
  const missingKey = path.join(tmpDir, "does-not-exist-key.pem");
  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;

  try {
    // 1. http:// baseUrl with missing caCertPath/clientCertPath/clientKeyPath constructs and sends a span cleanly.
    for (const [label, ClientCtor] of ctors) {
      const client = new ClientCtor({
        baseUrl: srv.url,
        caCertPath: missingCa,
        clientCertPath: missingCert,
        clientKeyPath: missingKey,
        maxRetries: 0,
      });
      try {
        const res = await client.ingestSpan({
          trace_id: "a".repeat(32),
          name: `http_missing_ca_${label}`,
        });
        assert.equal(res.accepted, 1, `${label}: http:// span with missing caCertPath must succeed`);
      } finally {
        client.close();
      }

      // 2. https:// baseUrl with missing caCertPath throws in constructor.
      assert.throws(
        () =>
          new ClientCtor({
            baseUrl: "https://127.0.0.1:4318",
            caCertPath: missingCa,
            maxRetries: 0,
          }),
        (err: unknown) => (err as NodeJS.ErrnoException)?.code === "ENOENT",
        `${label}: https:// constructor must read caCertPath eagerly`
      );
    }

    // 3. http:// baseUrl with valid caCertPath loads it lazily after a same-host 307 redirect to https://.
    const certPair = generateSelfSignedCert(tmpDir);
    if (certPair) {
      const caPath = path.join(tmpDir, "cert.pem");
      const tlsServer = https.createServer(
        { cert: certPair.certPem, key: certPair.keyPem },
        async (req, res) => {
          await readBody(req);
          const out = Buffer.from(`{"accepted":1}`);
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
          res.end(out);
        }
      );
      await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", () => resolve()));
      const addr = tlsServer.address();
      assert.ok(addr && typeof addr !== "string");
      const redir = await startServer(async (req, res) => {
        await readBody(req);
        res.writeHead(307, { Location: `https://127.0.0.1:${addr.port}${req.url}` });
        res.end();
      });
      try {
        for (const [label, ClientCtor] of ctors) {
          const client = new ClientCtor({
            baseUrl: redir.url,
            caCertPath: caPath,
            trustedRedirectOrigins: [`https://127.0.0.1:${addr.port}`],
            maxRetries: 0,
          });
          try {
            const res = await client.ingestSpan({
              trace_id: "b".repeat(32),
              name: `http_redir_https_ca_path_${label}`,
            });
            assert.equal(res.accepted, 1, `${label}: redirect to https:// must read caCertPath lazily`);
          } finally {
            client.close();
          }
        }
      } finally {
        await redir.close();
        tlsServer.closeAllConnections();
        await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      }
    }
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testOnExportErrorPreservesNumberAndBigIntTypes(): Promise<void> {
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    const out = Buffer.from(`{"error":"bad request"}`);
    res.writeHead(400, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;

  try {
    for (const [label, ClientCtor] of ctors) {
      const batches: SpanPayload[][] = [];
      const client = new ClientCtor({
        baseUrl: srv.url,
        maxRetries: 0,
        batchExport: true,
        batchSize: 10,
        batchFlushMs: 60_000,
        onExportError: (batch) => {
          batches.push(batch);
        },
      });
      try {
        // 1. Batch with large number (Date.now() * 1e6) only: arrives as number and JSON.stringify(batch) succeeds.
        const numStartNs = Date.now() * 1e6;
        assert.equal(
          client.enqueueSpan({
            trace_id: "1".repeat(32),
            span_id: "1".repeat(16),
            name: `num_span_${label}`,
            start_ns: numStartNs,
          }),
          true
        );
        assert.equal(await client.batchProcessor!.flush(3_000), true);
        assert.equal(batches.length, 1, `${label}: expected 1 error batch for number span`);
        assert.equal(batches[0].length, 1, `${label}: expected 1 span in number error batch`);
        assert.equal(typeof batches[0][0].start_ns, "number", `${label}: number start_ns must arrive as number`);
        assert.equal(batches[0][0].start_ns, numStartNs, `${label}: number start_ns value preserved`);
        assert.doesNotThrow(
          () => JSON.stringify(batches[0]),
          `${label}: JSON.stringify(batch) on number span in onExportError must succeed`
        );

        // 2. Mixed batch with number span, bigint start_ns span, and nested bigint attribute span.
        const bigStartNs = 1700000000000000123n;
        const nestedBig = 9007199254740993n;
        assert.equal(
          client.enqueueSpan({
            trace_id: "1".repeat(32),
            span_id: "a".repeat(16),
            name: `mixed_num_${label}`,
            start_ns: numStartNs,
          }),
          true
        );
        assert.equal(
          client.enqueueSpan({
            trace_id: "2".repeat(32),
            span_id: "2".repeat(16),
            name: `bigint_span_${label}`,
            start_ns: bigStartNs,
          }),
          true
        );
        assert.equal(
          client.enqueueSpan({
            trace_id: "3".repeat(32),
            span_id: "3".repeat(16),
            name: `nested_bigint_${label}`,
            attributes: { exact_id: nestedBig },
          }),
          true
        );

        assert.equal(await client.batchProcessor!.flush(3_000), true);
        assert.equal(batches.length, 2, `${label}: expected 2 error batches`);
        assert.equal(batches[1].length, 3, `${label}: expected 3 spans in mixed error batch`);

        const [mixedNumSpan, bigSpan, nestedBigSpan] = batches[1];
        assert.equal(typeof mixedNumSpan.start_ns, "number", `${label}: mixed number span must arrive as number`);
        assert.equal(mixedNumSpan.start_ns, numStartNs, `${label}: mixed number start_ns preserved`);
        assert.doesNotThrow(
          () => JSON.stringify([mixedNumSpan]),
          `${label}: JSON.stringify on mixed number span must succeed`
        );

        assert.equal(typeof bigSpan.start_ns, "bigint", `${label}: bigint start_ns must arrive as bigint`);
        assert.equal(bigSpan.start_ns, bigStartNs, `${label}: exact bigint start_ns preserved`);

        const attrs = nestedBigSpan.attributes as Record<string, unknown>;
        assert.equal(typeof attrs.exact_id, "bigint", `${label}: nested bigint must arrive as bigint`);
        assert.equal(attrs.exact_id, nestedBig, `${label}: exact nested bigint preserved`);
      } finally {
        await client.closeAsync(1_000);
      }
    }
  } finally {
    await srv.close();
  }
}

async function testDoubleSlashBasePathKeepsConfiguredOrigin(): Promise<void> {
  const seen: Array<{ url: string; auth: string }> = [];
  const srv = await startServer(async (req, res) => {
    await readBody(req);
    seen.push({
      url: req.url ?? "",
      auth: String(req.headers["authorization"] ?? ""),
    });
    const out = Buffer.from(`{"accepted":1}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": out.length });
    res.end(out);
  });
  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;

  try {
    for (const [label, ClientCtor] of ctors) {
      seen.length = 0;
      const client = new ClientCtor({
        baseUrl: `${srv.url}//other.invalid`,
        apiKey: "origin-key-123",
        maxRetries: 0,
      });
      try {
        const res = await client.ingestSpan({
          trace_id: "4".repeat(32),
          name: `double_slash_${label}`,
        });
        assert.equal(res.accepted, 1);
        assert.equal(seen.length, 1, `${label}: request must stay on configured origin`);
        assert.equal(seen[0].url, "//other.invalid/api/v1/spans", `${label}: path must stay on origin`);
        assert.equal(seen[0].auth, "Bearer origin-key-123");
      } finally {
        client.close();
      }
    }
  } finally {
    await srv.close();
  }
}

async function testShutdownReportsLargeUnsentQueueWithoutStackOverflow(): Promise<void> {
  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;
  const total = 150_000;

  for (const [label, ClientCtor] of ctors) {
    let reportedCount = 0;
    let callbackCalls = 0;
    let reportedErr: unknown;
    const client = new ClientCtor({
      baseUrl: "http://127.0.0.1:1",
      maxRetries: 0,
      batchExport: true,
      batchSize: total + 1,
      maxQueueSize: total + 1,
      batchFlushMs: 60_000,
      onExportError: (batch, err) => {
        callbackCalls += 1;
        reportedCount += batch.length;
        reportedErr = err;
      },
    });
    const tid = "5".repeat(32);
    const sid = "5".repeat(16);
    for (let i = 0; i < total; i++) {
      assert.equal(
        client.enqueueSpan({ trace_id: tid, span_id: sid, name: "bulk" }),
        true
      );
    }
    await client.closeAsync(0);
    assert.equal(client.failedSpans, total, `${label}: failedSpans must count all unsent spans`);
    assert.equal(callbackCalls, 1, `${label}: onExportError must be called once for leftover spans`);
    assert.equal(reportedCount, total, `${label}: all ${total} unsent spans must be reported`);
    assert.ok(reportedErr instanceof Error, `${label}: shutdown error must be passed`);
  }
}

async function testServerReportedAmbiguousWriteAndRetriedDelete(): Promise<void> {
  for (const [label, ClientCtor, AmbigErrCtor, HttpErrCtor] of [
    ["ts", TrajectClient, AmbiguousWriteError, TrajectHttpError],
    ["dist", DistTrajectClient, DistAmbiguousWriteError, DistTrajectHttpError],
  ] as const) {
    // 1. HTTP 500 with SQLSTATE 40003 / outcome_unknown=true throws AmbiguousWriteError.
    {
      const mock = await startServer(async (req, res) => {
        await readBody(req);
        const body = Buffer.from(
          '{"error":"SQLSTATE 40003: propose outcome unknown","outcome_unknown":true,"retryable":false}'
        );
        res.writeHead(500, { "Content-Type": "application/json", "Content-Length": body.length });
        res.end(body);
      });
      const client = new ClientCtor({ baseUrl: mock.url, maxRetries: 2, backoffBaseMs: 5 });
      try {
        await assert.rejects(
          () => client.query("UPDATE t SET x = 1"),
          (err: unknown) => err instanceof AmbigErrCtor && err.status === 500
        );
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 2. Nested shard error with SQLSTATE 40003 throws AmbiguousWriteError.
    {
      const mock = await startServer(async (req, res) => {
        await readBody(req);
        const body = Buffer.from(
          '{"error":"shard_insert_failure","shards":[{"shard":1,"error":"SQLSTATE 40003: unknown"}]}'
        );
        res.writeHead(500, { "Content-Type": "application/json", "Content-Length": body.length });
        res.end(body);
      });
      const client = new ClientCtor({ baseUrl: mock.url, maxRetries: 0 });
      try {
        await assert.rejects(
          () => client.query("INSERT INTO t VALUES (1)"),
          (err: unknown) => err instanceof AmbigErrCtor && err.status === 500
        );
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 3. First 503 with ambiguous=true then 503 with ambiguous=false retains AmbiguousWriteError.
    {
      let calls = 0;
      const mock = await startServer(async (req, res) => {
        await readBody(req);
        calls += 1;
        const body = Buffer.from(
          calls === 1
            ? '{"error":"wal fsync failed","ambiguous":true}'
            : '{"error":"wal latched","ambiguous":false}'
        );
        res.writeHead(503, {
          "Content-Type": "application/json",
          "Retry-After": "0",
          "Content-Length": body.length,
        });
        res.end(body);
      });
      const client = new ClientCtor({ baseUrl: mock.url, maxRetries: 2, backoffBaseMs: 5 });
      try {
        await assert.rejects(
          () => client.ingestSpans([{ trace_id: "1".repeat(32), span_id: "2".repeat(16), name: "a" }]),
          (err: unknown) => err instanceof AmbigErrCtor && err.status === 503
        );
        assert.equal(calls, 3, `${label}: expected 3 attempts`);
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 4. Retried DELETE returning 404 after lost reply throws AmbiguousWriteError(404).
    {
      let calls = 0;
      const mock = await startServer((req, res) => {
        calls += 1;
        if (calls === 1) {
          req.socket.destroy();
          return;
        }
        const body = Buffer.from('{"error":"not found"}');
        res.writeHead(404, { "Content-Type": "application/json", "Content-Length": body.length });
        res.end(body);
      });
      const client = new ClientCtor({ baseUrl: mock.url, maxRetries: 2, backoffBaseMs: 5 });
      try {
        await assert.rejects(
          () => client.dropStreamSource("src-lost-reply"),
          (err: unknown) => err instanceof AmbigErrCtor && err.status === 404
        );
        assert.equal(calls, 2, `${label}: expected 2 attempts on retried DELETE -> 404`);
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 5. Retried DELETE exhausting transport failures throws AmbiguousWriteError; direct 404 stays TrajectHttpError.
    {
      const mockDrop = await startServer((req) => {
        req.socket.destroy();
      });
      const clientDrop = new ClientCtor({ baseUrl: mockDrop.url, maxRetries: 1, backoffBaseMs: 5 });
      try {
        await assert.rejects(
          () => clientDrop.dropCdcSink("sink-lost"),
          (err: unknown) => err instanceof AmbigErrCtor
        );
      } finally {
        clientDrop.close();
        await mockDrop.close();
      }

      const mock404 = await startServer((_req, res) => {
        const body = Buffer.from('{"error":"missing"}');
        res.writeHead(404, { "Content-Type": "application/json", "Content-Length": body.length });
        res.end(body);
      });
      const client404 = new ClientCtor({ baseUrl: mock404.url, maxRetries: 2, backoffBaseMs: 5 });
      try {
        await assert.rejects(
          () => client404.dropStreamSource("src-missing"),
          (err: unknown) => err instanceof HttpErrCtor && err.status === 404
        );
      } finally {
        client404.close();
        await mock404.close();
      }
    }
  }
}

async function testBatchProcessorByteCapAnd413Split(): Promise<void> {
  for (const [label, ClientCtor] of [
    ["ts", TrajectClient],
    ["dist", DistTrajectClient],
  ] as const) {
    // 1. Byte cap keeps every POST body within batchMaxBytes and exports all spans.
    {
      const bodySizes: number[] = [];
      let received = 0;
      const mock = await startServer(async (req, res) => {
        const raw = await readBody(req);
        bodySizes.push(raw.length);
        const parsed = JSON.parse(raw.toString("utf8")) as { spans: unknown[] };
        received += parsed.spans.length;
        const ok = Buffer.from('{"accepted":1}');
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
        res.end(ok);
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        batchExport: true,
        batchSize: 256,
        batchMaxBytes: 4096,
        batchFlushMs: 60_000,
        maxRetries: 0,
      });
      try {
        const payloadText = "x".repeat(1200);
        for (let i = 0; i < 12; i++) {
          assert.equal(
            client.enqueueSpan({
              trace_id: "a".repeat(32),
              span_id: i.toString(16).padStart(16, "0"),
              name: `large_${i}`,
              output_text: payloadText,
            }),
            true
          );
        }
        const ok = await client.batchProcessor!.flush(5_000);
        assert.equal(ok, true, `${label}: flush must succeed`);
        assert.equal(received, 12, `${label}: all 12 spans must be exported`);
        assert.equal(client.failedSpans, 0);
        assert.ok(bodySizes.length >= 4, `${label}: expected byte cap to split into >=4 batches, got ${bodySizes.length}`);
        assert.ok(
          bodySizes.every((sz) => sz <= 4096),
          `${label}: every batch must respect batchMaxBytes=4096, got ${JSON.stringify(bodySizes)}`
        );
      } finally {
        await client.closeAsync(5_000);
        await mock.close();
      }
    }

    // 2. HTTP 413 splits batch with distinct Idempotency-Key values and exports all spans.
    {
      const seenKeys = new Set<string>();
      const receivedNames: string[] = [];
      const mock = await startServer(async (req, res) => {
        const raw = await readBody(req);
        const key = String(req.headers["idempotency-key"] ?? "");
        assert.ok(key.length > 0 && !seenKeys.has(key), `${label}: split batches must use distinct Idempotency-Key`);
        seenKeys.add(key);
        const parsed = JSON.parse(raw.toString("utf8")) as { spans: Array<{ name: string }> };
        if (parsed.spans.length > 2) {
          const errBody = Buffer.from('{"error":"payload too large"}');
          res.writeHead(413, { "Content-Type": "application/json", "Content-Length": errBody.length });
          res.end(errBody);
          return;
        }
        for (const s of parsed.spans) receivedNames.push(s.name);
        const ok = Buffer.from('{"accepted":1}');
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
        res.end(ok);
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        batchExport: true,
        batchSize: 16,
        batchFlushMs: 60_000,
        maxRetries: 0,
      });
      try {
        for (const name of ["a", "b", "c", "d", "e"]) {
          client.enqueueSpan({ trace_id: "b".repeat(32), name });
        }
        const ok = await client.batchProcessor!.flush(5_000);
        assert.equal(ok, true, `${label}: 413 split flush must succeed`);
        assert.deepEqual(receivedNames, ["a", "b", "c", "d", "e"]);
        assert.equal(client.failedSpans, 0);
      } finally {
        await client.closeAsync(5_000);
        await mock.close();
      }
    }
  }
}

async function testBatchProcessorIsolates400RejectedSpan(): Promise<void> {
  const ctors = [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const;

  for (const [label, ClientCtor] of ctors) {
    const received: SpanPayload[] = [];
    const srv = await startServer(async (req, res) => {
      const raw = await readBody(req);
      const parsed = JSON.parse(raw.toString("utf8")) as { spans: SpanPayload[] };
      if (parsed.spans.some((s) => (s as Record<string, unknown>).start_time === "yesterday")) {
        const errBody = Buffer.from('{"error":"invalid start_time"}');
        res.writeHead(400, { "Content-Type": "application/json", "Content-Length": errBody.length });
        res.end(errBody);
        return;
      }
      received.push(...parsed.spans);
      const okBody = Buffer.from(JSON.stringify({ ingested: parsed.spans.length }));
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": okBody.length });
      res.end(okBody);
    });

    const reported: SpanPayload[][] = [];
    const client = new ClientCtor({
      baseUrl: srv.url,
      maxRetries: 0,
      batchExport: true,
      batchSize: 16,
      batchFlushMs: 60_000,
      onExportError: (batch) => {
        reported.push(batch);
      },
    });
    try {
      for (let i = 0; i < 9; i++) {
        assert.equal(
          client.enqueueSpan({ trace_id: "c".repeat(32), name: `valid_${i}` }),
          true
        );
      }
      assert.equal(
        client.enqueueSpan({
          trace_id: "c".repeat(32),
          name: "bad_span",
          start_time: "yesterday",
        } as unknown as SpanPayload),
        true
      );
      const flushed = await client.batchProcessor!.flush(5_000);
      assert.equal(flushed, true, `${label}: flush after 400 isolation must finish`);
      assert.deepEqual(
        received.map((s) => s.name),
        Array.from({ length: 9 }, (_, i) => `valid_${i}`),
        `${label}: all 9 valid spans must be delivered despite 1 rejected span`
      );
      assert.equal(client.failedSpans, 1, `${label}: only the 1 rejected span must count as failed`);
      assert.equal(reported.length, 1, `${label}: onExportError must be invoked once for the rejected span`);
      assert.equal(reported[0].length, 1);
      assert.equal(reported[0][0].name, "bad_span");
    } finally {
      await client.closeAsync(5_000);
      await srv.close();
    }
  }
}

async function testWithSelectAndExplainAnalyzeClassification(): Promise<void> {
  const ctors = [
    ["src", TrajectClient, AmbiguousWriteError],
    [
      "dist",
      DistTrajectClient as unknown as typeof TrajectClient,
      DistAmbiguousWriteError as unknown as typeof AmbiguousWriteError,
    ],
  ] as const;

  const hangingSockets = new Set<import("node:net").Socket>();
  const srv = await startServer(async (req) => {
    await readBody(req);
    if (req.socket) hangingSockets.add(req.socket);
    // Intentionally never reply so the client hits post-send timeout.
  });

  try {
    for (const [label, ClientCtor, AmbigErrCtor] of ctors) {
      const client = new ClientCtor({ baseUrl: srv.url, maxRetries: 0, timeoutMs: 120 });
      try {
        for (const roSql of [
          "SELECT 1",
          "WITH t AS (SELECT 1 AS a) SELECT a FROM t",
          "/* c */ (SELECT 1) UNION ALL (SELECT 2)",
          "MINE GRPO GROUPS FROM spans",
          "EXPLAIN INSERT INTO t VALUES (1)",
          "EXPLAIN ANALYZE SELECT 1",
        ]) {
          await assert.rejects(
            () => client.query(roSql),
            (err: unknown) => {
              assert.equal(
                err instanceof AmbigErrCtor,
                false,
                `${label}: read-only SQL '${roSql}' must not throw AmbiguousWriteError`
              );
              return true;
            }
          );
        }

        for (const mutSql of [
          "EXPLAIN ANALYZE INSERT INTO t VALUES (1)",
          "EXPLAIN (ANALYZE, FORMAT JSON) DELETE FROM t",
          "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
          "WITH t AS (SELECT 1) INSERT INTO x SELECT * FROM t",
          "SELECT 1; INSERT INTO t VALUES (1)",
        ]) {
          await assert.rejects(
            () => client.query(mutSql),
            (err: unknown) => {
              assert.ok(
                err instanceof AmbigErrCtor,
                `${label}: mutating SQL '${mutSql}' must throw AmbiguousWriteError`
              );
              return true;
            }
          );
        }
      } finally {
        client.close();
      }
    }
  } finally {
    for (const s of hangingSockets) s.destroy();
    await srv.close();
  }
}

async function testEmbeddedSessionWaitRespectsProcessLivenessAndOptionalTimeout(): Promise<void> {
  const ctors = [
    ["src", EmbeddedTrajectDb],
    ["dist", DistEmbeddedTrajectDb as unknown as typeof EmbeddedTrajectDb],
  ] as const;

  for (const [label, DbCtor] of ctors) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-win-sess-"));
    try {
      // 1. Default sessionTimeoutMs (0) waits while child is alive and returns reply.
      const db = new DbCtor(":memory:");
      const anyDb = db as unknown as Record<string, unknown>;
      anyDb.sessionControlDir = tmpDir;
      const resFile = path.join(tmpDir, "res.1");
      const child = spawn(
        process.execPath,
        [
          "-e",
          `const fs=require('fs'); setTimeout(()=>{ fs.writeFileSync(${JSON.stringify(resFile)}, 'OK:done'); }, 120);`,
        ],
        { stdio: "ignore" }
      );
      anyDb.sessionChild = child;
      try {
        const reply = (anyDb.waitForSessionRes as (seq: number, lbl: string) => string).call(
          db,
          1,
          "embedded-pack"
        );
        assert.equal(reply, "OK:done", `${label}: waitForSessionRes must wait for live child`);
      } finally {
        anyDb.sessionChild = undefined;
        anyDb.sessionControlDir = undefined;
        child.kill();
        db.close();
      }

      // 2. If child exits before replying, fail promptly instead of waiting forever.
      const dbGone = new DbCtor(":memory:");
      const anyGone = dbGone as unknown as Record<string, unknown>;
      anyGone.sessionControlDir = tmpDir;
      const deadChild = spawn(process.execPath, ["-e", "process.exit(1);"], { stdio: "ignore" });
      await new Promise<void>((resolve) => deadChild.once("exit", () => resolve()));
      anyGone.sessionChild = deadChild;
      try {
        assert.throws(
          () =>
            (anyGone.waitForSessionRes as (seq: number, lbl: string) => string).call(
              dbGone,
              2,
              "embedded-open"
            ),
          /exited before replying/,
          `${label}: exited session must fail promptly`
        );
        // Also verify ESRCH probe path when exitCode has not been populated yet.
        anyGone.sessionChild = { exitCode: null, pid: deadChild.pid };
        assert.throws(
          () =>
            (anyGone.waitForSessionRes as (seq: number, lbl: string) => string).call(
              dbGone,
              2,
              "embedded-open"
            ),
          /exited before replying/,
          `${label}: ESRCH-probed exited session must fail promptly`
        );
      } finally {
        anyGone.sessionChild = undefined;
        anyGone.sessionControlDir = undefined;
        dbGone.close();
      }

      // 3. Explicit positive sessionTimeoutMs is honored.
      const dbTimeout = new DbCtor(":memory:", { sessionTimeoutMs: 60 });
      const anyTo = dbTimeout as unknown as Record<string, unknown>;
      anyTo.sessionControlDir = tmpDir;
      const slowChild = spawn(process.execPath, ["-e", "setTimeout(() => {}, 5000);"], {
        stdio: "ignore",
      });
      anyTo.sessionChild = slowChild;
      try {
        assert.throws(
          () =>
            (anyTo.waitForSessionRes as (seq: number, lbl: string) => string).call(
              dbTimeout,
              3,
              "embedded-pack"
            ),
          /timed out waiting for embedded session/,
          `${label}: explicit sessionTimeoutMs must still time out`
        );
      } finally {
        anyTo.sessionChild = undefined;
        anyTo.sessionControlDir = undefined;
        slowChild.kill();
        dbTimeout.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}


async function testTypeScriptSdkHardening(): Promise<void> {
  const ctors: Array<[string, typeof TrajectClient, typeof TrajectHttpError, typeof AmbiguousWriteError]> = [
    ["src", TrajectClient, TrajectHttpError, AmbiguousWriteError],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient, DistTrajectHttpError as unknown as typeof TrajectHttpError, DistAmbiguousWriteError as unknown as typeof AmbiguousWriteError],
  ];

  for (const [label, ClientCtor, HttpErrCtor, AmbErrCtor] of ctors) {
    // 1. start_ns-only creation with SDK-generated span_id sends end_ns >= start_ns;
    //    partial update with explicit span_id omits end_ns; empty/non-string id generates span_id.
    const capturedSpans: Array<Record<string, unknown>> = [];
    const spanSrv = await startServer(async (req, res) => {
      const body = JSON.parse((await readBody(req)).toString("utf8")) as Record<string, unknown>;
      capturedSpans.push(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"accepted":1}');
    });
    const spanCli = new ClientCtor({ baseUrl: spanSrv.url, maxRetries: 0 });
    try {
      const startNs = Date.now() * 1_000_000 - 50_000_000;
      await spanCli.ingestSpan({ name: "start_only_new", start_ns: startNs });
      assert.equal(typeof capturedSpans[0].span_id, "string");
      assert.ok(typeof capturedSpans[0].end_ns === "number" && (capturedSpans[0].end_ns as number) >= startNs,
        `${label}: start_ns-only new span must send end_ns >= start_ns`);

      await spanCli.ingestSpan({ span_id: "existing-span-1234", name: "partial_upd", start_ns: startNs });
      assert.equal(capturedSpans[1].end_ns, undefined, `${label}: partial update with explicit span_id must omit end_ns`);

      await spanCli.ingestSpan({ id: "", name: "empty_id" } as unknown as SpanPayload);
      assert.ok(typeof capturedSpans[2].span_id === "string" && (capturedSpans[2].span_id as string).length > 0,
        `${label}: empty id must still generate span_id`);
    } finally {
      spanCli.close();
      await spanSrv.close();
    }

    // 2. Partial acceptance 400 does NOT split/replay; request-level 400 stops at 1 req;
    //    opaque all-bad 400 stops after 8 consecutive singleton failures; isolated child keeps key on retry.
    let partialReqs = 0;
    const partialSrv = await startServer(async (req, res) => {
      await readBody(req);
      partialReqs += 1;
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end('{"ingested":2,"rejected":2,"shards_written":1,"error":"shard 1 HTTP 400: bad"}');
    });
    const partialErrs: Array<[number, unknown]> = [];
    const partialCli = new ClientCtor({
      baseUrl: partialSrv.url,
      batchExport: true,
      batchFlushMs: 60_000,
      maxRetries: 0,
      onExportError: (batch, err) => partialErrs.push([batch.length, err]),
    });
    try {
      for (let i = 0; i < 4; i++) partialCli.batchProcessor!.enqueue({ name: `p${i}` });
      await partialCli.batchProcessor!.flush();
      assert.equal(partialReqs, 1, `${label}: partial-acceptance 400 must not replay`);
      assert.equal(partialErrs.length, 1);
      assert.equal(partialErrs[0][0], 4);
      assert.equal((partialErrs[0][1] as { ingested?: number }).ingested, 2);
    } finally {
      await partialCli.close();
      await partialSrv.close();
    }

    let hostReqs = 0;
    const hostSrv = await startServer(async (req, res) => {
      await readBody(req);
      hostReqs += 1;
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end('{"error":"malformed Host header"}');
    });
    const hostErrs: number[] = [];
    const hostCli = new ClientCtor({
      baseUrl: hostSrv.url,
      batchExport: true,
      batchSize: 32,
      batchFlushMs: 60_000,
      maxRetries: 0,
      onExportError: (batch) => hostErrs.push(batch.length),
    });
    try {
      for (let i = 0; i < 32; i++) hostCli.batchProcessor!.enqueue({ name: `h${i}` });
      await hostCli.batchProcessor!.flush();
      assert.equal(hostReqs, 1, `${label}: request-level 400 must stop at 1 request`);
      assert.deepEqual(hostErrs, [32]);
    } finally {
      await hostCli.close();
      await hostSrv.close();
    }

    let opaqueReqs = 0;
    const opaqueSrv = await startServer(async (req, res) => {
      await readBody(req);
      opaqueReqs += 1;
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end('{"error":"invalid span payload"}');
    });
    const opaqueErrs: number[] = [];
    const opaqueCli = new ClientCtor({
      baseUrl: opaqueSrv.url,
      batchExport: true,
      batchSize: 64,
      batchFlushMs: 60_000,
      maxRetries: 0,
      onExportError: (batch) => opaqueErrs.push(batch.length),
    });
    try {
      for (let i = 0; i < 64; i++) opaqueCli.batchProcessor!.enqueue({ name: `o${i}` });
      await opaqueCli.batchProcessor!.flush();
      assert.ok(opaqueReqs < 30, `${label}: opaque all-bad 400 should stop early, got ${opaqueReqs} reqs`);
      assert.equal(opaqueErrs.reduce((a, b) => a + b, 0), 64);
    } finally {
      await opaqueCli.close();
      await opaqueSrv.close();
    }

    // Isolated child batch whose first reply drops/returns 503 must reuse the EXACT same Idempotency-Key!
    const childKeysByPayload = new Map<string, string[]>();
    let firstChildDropped = false;
    const childRetrySrv = await startServer(async (req, res) => {
      const raw = (await readBody(req)).toString("utf8");
      const body = JSON.parse(raw) as { spans: Array<{ name: string }> };
      const key = String(req.headers["idempotency-key"] ?? "");
      const names = body.spans.map((s) => s.name).join(",");
      if (body.spans.some((s) => s.name === "bad")) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end('{"error":"bad span"}');
        return;
      }
      const list = childKeysByPayload.get(names) ?? [];
      list.push(key);
      childKeysByPayload.set(names, list);
      if (names === "good1" && !firstChildDropped) {
        firstChildDropped = true;
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end('{"error":"transient outage"}');
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"ingested":1}');
    });
    const childCli = new ClientCtor({
      baseUrl: childRetrySrv.url,
      batchExport: true,
      batchSize: 2,
      batchFlushMs: 60_000,
      maxRetries: 1,
      backoffBaseMs: 5,
      backoffMaxMs: 10,
    });
    try {
      childCli.batchProcessor!.enqueue({ name: "good1" });
      childCli.batchProcessor!.enqueue({ name: "bad" });
      await childCli.batchProcessor!.flush();
      const goodKeys = childKeysByPayload.get("good1") ?? [];
      assert.equal(goodKeys.length, 2, `${label}: isolated child good1 should be sent twice`);
      assert.equal(goodKeys[0], goodKeys[1], `${label}: retried isolated child must keep exact same Idempotency-Key`);
    } finally {
      await childCli.close();
      await childRetrySrv.close();
    }

    // 3. Oversized singleton span exceeding batchMaxBytes is rejected locally with 1 callback.
    let oversizeReqs = 0;
    const oversizeSrv = await startServer(async (req, res) => {
      await readBody(req);
      oversizeReqs += 1;
      res.writeHead(200);
      res.end("{}");
    });
    const oversizeErrs: Array<[number, unknown]> = [];
    const oversizeCli = new ClientCtor({
      baseUrl: oversizeSrv.url,
      batchExport: true,
      batchMaxBytes: 128,
      batchFlushMs: 60_000,
      maxRetries: 0,
      onExportError: (b, e) => oversizeErrs.push([b.length, e]),
    });
    try {
      const ok = oversizeCli.batchProcessor!.enqueue({ name: "huge", attributes: { pad: "é".repeat(100) } });
      assert.equal(ok, false, `${label}: oversized singleton must return false from enqueue`);
      await oversizeCli.batchProcessor!.flush();
      assert.equal(oversizeReqs, 0);
      assert.equal(oversizeErrs.length, 1);
      assert.equal(oversizeErrs[0][0], 1);
      assert.ok(oversizeErrs[0][1] instanceof RangeError);
    } finally {
      await oversizeCli.close();
      await oversizeSrv.close();
    }

    // 4. Read errors quoting SQLSTATE 40003 stay TrajectHttpError; flagged 409
    //    followed by 500 stays AmbiguousWriteError; flattened shard string detected; redirect/key
    //    sanitized; E'...' escape string SQL retries cleanly as read-only!
    let spanStep = 0;
    let escAttempts = 0;
    const errorSrv = await startServer(async (req, res) => {
      const raw = (await readBody(req)).toString("utf8");
      if (req.url === "/health") {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end('{"error":"SQLSTATE 40003 quoted in read","ambiguous":true}');
        return;
      }
      if (req.url === "/api/v1/query" && raw.includes("SELECT 1")) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end('{"error":"SQLSTATE 40003 in SELECT"}');
        return;
      }
      if (req.url === "/api/v1/query" && raw.includes("DROP TABLE")) {
        escAttempts += 1;
        if (escAttempts === 1) {
          req.socket.destroy();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"columns":["v"],"rows":[{"v":"ok"}],"row_count":1}');
        return;
      }
      if (req.url === "/api/v1/export/parquet") {
        res.writeHead(302, { Location: "https://alice:topsecret@other.test/dl?token=secret_tok#frag" });
        res.end();
        return;
      }
      spanStep += 1;
      if (spanStep === 1) {
        res.writeHead(409, { "Content-Type": "application/json", "Retry-After": "0" });
        res.end('{"outcome_unknown":true}');
        return;
      }
      if (spanStep === 2) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end('{"error":"storage err"}');
        return;
      }
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end('{"error":"shard 0 HTTP 500: {\\"ambiguous\\":true}"}');
    });
    const errorCli = new ClientCtor({
      baseUrl: errorSrv.url,
      maxRetries: 1,
      backoffBaseMs: 5,
      backoffMaxMs: 10,
    });
    try {
      await assert.rejects(() => errorCli.health(), (err: unknown) => err instanceof HttpErrCtor && !(err instanceof AmbErrCtor));
      await assert.rejects(() => errorCli.query("SELECT 1"), (err: unknown) => err instanceof HttpErrCtor && !(err instanceof AmbErrCtor));

      // Flagged 409 -> plain 500 retains AmbiguousWriteError and redacts full key in message.
      const fullKey = "receipt-secret-abcdef1234567890";
      await assert.rejects(
        () => errorCli.ingestSpan({ name: "s409" }, { idempotencyKey: fullKey }),
        (err: unknown) =>
          err instanceof AmbErrCtor &&
          err.idempotencyKey === fullKey &&
          !err.message.includes(fullKey)
      );

      // Flattened coordinator shard string raises AmbiguousWriteError.
      await assert.rejects(
        () => errorCli.ingestSpan({ name: "sflat" }),
        (err: unknown) => err instanceof AmbErrCtor
      );

      // Redirect URL sanitizes userinfo & query string AND preserves Parquet file atomically.
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-hardening-"));
      try {
        const pqPath = path.join(tmpDir, "existing.parquet");
        fs.writeFileSync(pqPath, "ORIGINAL_PARQUET_DATA");
        await assert.rejects(
          () => errorCli.exportParquet("SELECT 1", pqPath),
          (err: unknown) =>
            err instanceof HttpErrCtor &&
            err.message.includes("https://other.test/dl") &&
            !err.message.includes("topsecret") &&
            !err.message.includes("secret_tok")
        );
        assert.equal(fs.readFileSync(pqPath, "utf8"), "ORIGINAL_PARQUET_DATA");
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }

      // E'...' escape string SELECT retries on dropped reply.
      const escRes = await errorCli.query("SELECT E'it\\'s; DROP TABLE spans' AS v");
      assert.equal(escRes.row_count, 1);
      assert.equal(escAttempts, 2);
    } finally {
      errorCli.close();
      await errorSrv.close();
    }

    // An abort that lands after the retry backoff, before the next send, also redacts the key.
    const abortKey = "receipt-secret-abort-1234567890";
    let abortReqs = 0;
    const abortSrv = await startServer(async (req) => {
      await readBody(req);
      abortReqs += 1;
      req.socket.destroy();
    });
    const abortCli = new ClientCtor({ baseUrl: abortSrv.url, maxRetries: 3, backoffBaseMs: 5, backoffMaxMs: 10 });
    const abortCtl = new AbortController();
    const abortSignal = abortCtl.signal;
    // Listener removals: the first belongs to the dropped request, the second to the finished backoff.
    let removals = 0;
    const removeListener = abortSignal.removeEventListener.bind(abortSignal);
    abortSignal.removeEventListener = ((...args: Parameters<typeof removeListener>) => {
      removeListener(...args);
      removals += 1;
      if (removals === 2) abortCtl.abort();
    }) as typeof abortSignal.removeEventListener;
    try {
      await assert.rejects(
        () => abortCli._ingestSpansInternal([{ name: "aborted" }], { idempotencyKey: abortKey, signal: abortSignal }),
        (err: unknown) => {
          assert.ok(err instanceof AmbErrCtor, `${label}: abort after a lost reply is ambiguous`);
          assert.match(err.message, /\(aborted, Idempotency-Key=/, `${label}: must take the pre-send abort path`);
          assert.ok(!err.message.includes(abortKey), `${label}: aborted write must not print the full key`);
          assert.equal(err.idempotencyKey, abortKey);
          return true;
        }
      );
      assert.equal(abortReqs, 1);
    } finally {
      abortCli.close();
      await abortSrv.close();
    }

    // 5. Same-origin 307 IS followed by default; different port on same host is blocked & Parquet preserved.
    let otherPortHits = 0;
    const otherPortSrv = await startServer(async (req, res) => {
      await readBody(req);
      otherPortHits += 1;
      res.writeHead(200);
      res.end("WRONG_PORT");
    });
    let sameOrigHits = 0;
    const sameOrigSrv = await startServer(async (req, res) => {
      await readBody(req);
      if (req.url === "/api/v1/spans") {
        res.writeHead(307, { Location: "/api/v1/spans/v2" });
        res.end();
        return;
      }
      if (req.url === "/api/v1/spans/v2") {
        sameOrigHits += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"accepted":1}');
        return;
      }
      res.writeHead(307, { Location: `${otherPortSrv.url}/api/v1/export/parquet` });
      res.end();
    });
    const origCli = new ClientCtor({ baseUrl: sameOrigSrv.url, apiKey: "k-orig", maxRetries: 0 });
    try {
      const ok = await origCli.ingestSpan({ name: "same-origin" });
      assert.equal(ok.accepted, 1);
      assert.equal(sameOrigHits, 1);
      const tmpDir2 = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-hardening-"));
      try {
        const pqPath = path.join(tmpDir2, "keep.parquet");
        fs.writeFileSync(pqPath, "KEEP_ME");
        await assert.rejects(
          () => origCli.exportParquet("SELECT 1", pqPath),
          (err: unknown) => err instanceof HttpErrCtor && err.status === 307
        );
        assert.equal(otherPortHits, 0);
        assert.equal(fs.readFileSync(pqPath, "utf8"), "KEEP_ME");
      } finally {
        fs.rmSync(tmpDir2, { recursive: true, force: true });
      }
    } finally {
      origCli.close();
      await sameOrigSrv.close();
      await otherPortSrv.close();
    }
  }

  // 6. Embedded query NDJSON validation catches error envelopes & malformed responses.
  const tmpBinDir = fs.mkdtempSync(path.join(os.tmpdir(), "tdb-ts-hardening-"));
  try {
    const modeFile = path.join(tmpBinDir, "mode.txt");
    const fakeCli = path.join(tmpBinDir, "fake_tdb.sh");
    fs.writeFileSync(
      fakeCli,
      `#!/usr/bin/env bash
mode=$(cat "${modeFile}")
if [[ "$mode" == "err_first" ]]; then
  printf '{"error":"statement 0 boom"}\\n{"columns":["x"],"rows":[[1]],"row_count":1}\\n'
elif [[ "$mode" == "malformed" ]]; then
  printf '{"unexpected":true}\\n'
else
  printf '{"affected_rows":1}\\n{"columns":["x"],"rows":[[42]],"row_count":1}\\n'
fi
`,
      { mode: 0o755 }
    );
    const emb = new EmbeddedTrajectDb(":memory:", { binaryPath: fakeCli });
    try {
      fs.writeFileSync(modeFile, "ok");
      const ok = emb.query("INSERT 1; SELECT 42");
      assert.equal(ok.row_count, 1);

      fs.writeFileSync(modeFile, "err_first");
      assert.throws(() => emb.query("BAD; SELECT 1"), /statement 0 failed.*boom/);

      fs.writeFileSync(modeFile, "malformed");
      assert.throws(() => emb.query("SELECT 1"), /malformed response envelope/);
    } finally {
      emb.close();
    }
  } finally {
    fs.rmSync(tmpBinDir, { recursive: true, force: true });
  }
}

async function testIngestSpanKeepsCallerEndAliases(): Promise<void> {
  for (const [label, ClientCtor] of [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const) {
    const bodies: Array<Record<string, unknown>> = [];
    const srv = await startServer(async (req, res) => {
      bodies.push(JSON.parse((await readBody(req)).toString("utf8")) as Record<string, unknown>);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });
    const client = new ClientCtor({ baseUrl: srv.url, maxRetries: 0 });
    try {
      const startNs = Date.now() * 1e6 - 60e9;
      const name = "aliased_end";
      const aliases: Array<Record<string, unknown>> = [
        { latency_ms: 1450 },
        { end_time: "2026-01-01T00:00:01Z" },
        { end_time_unix_nano: startNs + 1e9 },
        { duration_ms: 1450 },
      ];
      for (const alias of aliases) {
        await client.ingestSpan({ name, start_ns: startNs, ...alias } as unknown as SpanPayload);
      }
      await client.ingestSpan({ name, start_ns: startNs } as unknown as SpanPayload);
      assert.equal(bodies.length, aliases.length + 1);
      aliases.forEach((alias, i) => {
        assert.equal("end_ns" in bodies[i], false, `${label}: ${JSON.stringify(alias)} must not gain end_ns`);
        for (const [key, value] of Object.entries(alias)) assert.equal(bodies[i][key], value);
      });
      assert.ok(
        Number(bodies[aliases.length].end_ns) >= startNs,
        `${label}: a new span with only start_ns still gets an end`
      );
    } finally {
      client.close();
      await srv.close();
    }
  }
}

async function testAmbiguousWriteOutcomes(): Promise<void> {
  type Reply = [status: number, body: string] | undefined;
  for (const [label, ClientCtor, AmbigErrCtor, HttpErrCtor] of [
    ["src", TrajectClient, AmbiguousWriteError, TrajectHttpError],
    ["dist", DistTrajectClient, DistAmbiguousWriteError, DistTrajectHttpError],
  ] as const) {
    // `answer(call, names)` returns the reply, or undefined to drop it.
    const serve = async (answer: (call: number, names: string[]) => Reply) => {
      let calls = 0;
      const srv = await startServer(async (req, res) => {
        const raw = (await readBody(req)).toString("utf8");
        const rows = raw ? ((JSON.parse(raw) as { spans?: Array<{ name: string }> }).spans ?? []) : [];
        calls += 1;
        const reply = answer(calls, rows.map((r) => r.name));
        if (!reply) {
          req.socket.destroy();
          return;
        }
        const data = Buffer.from(reply[1]);
        res.writeHead(reply[0], { "Content-Type": "application/json", "Content-Length": data.length });
        res.end(data);
      });
      return { url: srv.url, close: srv.close, calls: () => calls };
    };
    type Client = InstanceType<typeof TrajectClient>;
    const failure = async (
      answer: (call: number, names: string[]) => Reply,
      run: (client: Client) => Promise<unknown>
    ) => {
      const srv = await serve(answer);
      const client = new ClientCtor({ baseUrl: srv.url, maxRetries: 1, backoffBaseMs: 5, backoffMaxMs: 10 });
      try {
        const err = await run(client as unknown as Client).then(
          () => assert.fail(`${label}: the write must fail`),
          (e: unknown) => e
        );
        return { err, calls: srv.calls() };
      } finally {
        client.close();
        await srv.close();
      }
    };
    const exported = async (answer: (call: number, names: string[]) => Reply, names: string[]) => {
      const srv = await serve(answer);
      const reported: Array<{ names: unknown[]; err: unknown }> = [];
      const client = new ClientCtor({
        baseUrl: srv.url,
        maxRetries: 1,
        backoffBaseMs: 5,
        backoffMaxMs: 10,
        batchExport: true,
        batchSize: 16,
        batchFlushMs: 60_000,
        onExportError: (batch: SpanPayload[], err: unknown) =>
          void reported.push({ names: batch.map((s) => s.name), err }),
      });
      try {
        for (const name of names) client.enqueueSpan({ trace_id: "d".repeat(32), name });
        assert.equal(await client.batchProcessor!.flush(5_000), true, `${label}: batch must not stay pending`);
        return {
          ok: client.batchProcessor!.exportedSpans,
          failed: client.failedSpans,
          calls: srv.calls(),
          reported,
        };
      } finally {
        await client.closeAsync(1_000);
        await srv.close();
      }
    };
    const update = (c: Client) => c.query("UPDATE t SET x = 1");
    const isAmbiguous = (err: unknown, status: number) => {
      assert.ok(err instanceof AmbigErrCtor, `${label}: expected AmbiguousWriteError, got ${String(err)}`);
      assert.equal(err.status, status);
      return err;
    };

    // The server says that the write is committed.
    const committed = await failure(
      () => [500, '{"error":"write committed at raft_index=7","committed":true,"retryable":false}'],
      update
    );
    isAmbiguous(committed.err, 500);
    assert.equal(committed.calls, 1);

    // A lost reply followed by a definite status leaves the outcome open.
    const lost = await failure(
      (call) => (call === 1 ? undefined : [500, '{"error":"storage error"}']),
      (c) => c.ingestSpan({ trace_id: "d".repeat(32), name: "lost" })
    );
    assert.ok(isAmbiguous(lost.err, 500).idempotencyKey.length > 0);
    assert.equal(lost.calls, 2);

    // An unkeyed write that the server reports as ambiguous is never a definite failure.
    const unkeyed = await failure(
      () => [500, '{"error":"wal fsync failed","ambiguous":true}'],
      (c) => c.dropStreamSource("src")
    );
    assert.equal(isAmbiguous(unkeyed.err, 500).idempotencyKey, "");
    assert.equal(unkeyed.calls, 1);

    // Definite errors stay definite, also when a 4xx text quotes the marker.
    for (const [status, body] of [
      [400, JSON.stringify({ error: 'bad value {"committed": true}' })],
      [500, '{"error":"storage error"}'],
    ] as const) {
      for (const run of [update, (c: Client) => c.dropStreamSource("src")]) {
        const { err } = await failure(() => [status, body], run);
        assert.ok(err instanceof HttpErrCtor && err.status === status, `${label}: ${String(err)}`);
      }
    }

    // Isolation still works after a lost reply.
    const nine = Array.from({ length: 9 }, (_, i) => `ok${i}`);
    const isolated = await exported((call, names) => {
      if (call === 1) return undefined;
      return names.includes("bad") ? [400, '{"error":"bad row"}'] : [200, "{}"];
    }, [...nine, "bad"]);
    assert.deepEqual([isolated.ok, isolated.failed], [9, 1], label);
    assert.deepEqual(isolated.reported.map((r) => r.names), [["bad"]]);

    // A plain 409 after a lost reply fails at once.
    const conflict = await exported((call) => (call === 1 ? undefined : [409, '{"error":"conflict"}']), ["a", "b"]);
    assert.deepEqual([conflict.ok, conflict.failed, conflict.calls], [0, 2, 2], label);
    assert.equal(conflict.reported.length, 1);
    isAmbiguous(conflict.reported[0].err, 409);

    // Rows that the server says may be stored are not sent again under new keys.
    for (const status of [400, 413, 422]) {
      const refused = await exported(() => [status, '{"error":"unknown","ambiguous":true}'], ["a", "b", "c", "d"]);
      assert.deepEqual([refused.ok, refused.failed, refused.calls], [0, 4, 1], `${label}: HTTP ${status}`);
      assert.equal(refused.reported.length, 1);
    }

    // The callback gets the counts of a partly accepted batch.
    const partial = await exported(
      (call) => (call === 1 ? undefined : [400, '{"error":"bad row","ingested":3,"shards_written":1}']),
      ["a", "b", "c", "d"]
    );
    assert.deepEqual([partial.ok, partial.failed, partial.calls], [0, 4, 2], label);
    const partialErr = isAmbiguous(partial.reported[0].err, 400);
    assert.deepEqual([partialErr.ingested, partialErr.shardsWritten], [3, 1]);
  }
}

async function testBatchProcessorIsolates403PolicyRefusedSpan(): Promise<void> {
  const policyTexts = [
    "Permission denied: cross-tenant span write rejected: project_id='b' violates policy 'project_id=a' for role 'r'",
    "forbidden: cross-tenant span write rejected (project_id='b' not permitted for role 'r')",
    "forbidden: role 'r' must specify project_id on span write",
    "Permission denied: geo_residency_violation: tenant 'b' (EU) forbids write to region 'us'",
  ];
  const keyTexts = [
    "role 'r' lacks WRITE privilege on spans",
    "cross-tenant span write rejected: unknown role 'r'",
    "cross-tenant span write rejected: invalid trace_id policy for role 'r'",
  ];
  for (const [label, ClientCtor] of [
    ["src", TrajectClient],
    ["dist", DistTrajectClient as unknown as typeof TrajectClient],
  ] as const) {
    // Exports nine rows of project `a` and one of `b`; `refuses` picks the refused requests.
    const run = async (
      text: string,
      refuses: (projects: string[]) => boolean,
      opts: { maxRetries: number; dropFirst?: boolean }
    ) => {
      let calls = 0;
      const srv = await startServer(async (req, res) => {
        const rows = (JSON.parse((await readBody(req)).toString("utf8")) as {
          spans: Array<{ project_id: string }>;
        }).spans;
        calls += 1;
        if (opts.dropFirst && calls === 1) {
          req.socket.destroy();
          return;
        }
        const refused = refuses(rows.map((r) => r.project_id));
        res.writeHead(refused ? 403 : 200, { "Content-Type": "application/json" });
        res.end(refused ? JSON.stringify({ error: text }) : "{}");
      });
      const reported: unknown[][] = [];
      const client = new ClientCtor({
        baseUrl: srv.url,
        maxRetries: opts.maxRetries,
        backoffBaseMs: 5,
        backoffMaxMs: 10,
        batchExport: true,
        batchSize: 16,
        batchFlushMs: 60_000,
        onExportError: (batch) => void reported.push(batch.map((s) => (s as Record<string, unknown>).project_id)),
      });
      try {
        for (let i = 0; i < 10; i++) {
          client.enqueueSpan({
            trace_id: "e".repeat(32),
            name: `span_${i}`,
            project_id: i === 6 ? "b" : "a",
          } as unknown as SpanPayload);
        }
        assert.equal(await client.batchProcessor!.flush(5_000), true, `${label}: ${text}`);
        return { ok: client.batchProcessor!.exportedSpans, failed: client.failedSpans, calls, reported };
      } finally {
        await client.closeAsync(1_000);
        await srv.close();
      }
    };

    const hasB = (projects: string[]) => projects.includes("b");
    for (const text of policyTexts) {
      const got = await run(text, hasB, { maxRetries: 0 });
      assert.deepEqual([got.ok, got.failed, got.reported], [9, 1, [["b"]]], `${label}: ${text}`);
    }
    const afterLostReply = await run(policyTexts[0], hasB, { maxRetries: 1, dropFirst: true });
    assert.deepEqual([afterLostReply.ok, afterLostReply.failed, afterLostReply.reported], [9, 1, [["b"]]], label);
    for (const text of keyTexts) {
      const got = await run(text, () => true, { maxRetries: 0 });
      assert.deepEqual([got.ok, got.failed, got.calls, got.reported.length], [0, 10, 1, 1], `${label}: ${text}`);
    }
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
  await testEnqueuePreservesCustomJsonIdsAndIdField();
  await testDnsLookupRetriesAndRetention();
  await testRedirect307And308SameHostPolicy();
  await testFlushTrueUnderSteadyTraffic();
  await testParquetDirectFallbackAndBytesOnError();
  await testHttpBaseUrlSkipsTlsCertFileReadsUntilHttps();
  await testOnExportErrorPreservesNumberAndBigIntTypes();
  await testDoubleSlashBasePathKeepsConfiguredOrigin();
  await testShutdownReportsLargeUnsentQueueWithoutStackOverflow();
  await testServerReportedAmbiguousWriteAndRetriedDelete();
  await testBatchProcessorByteCapAnd413Split();
  await testBatchProcessorIsolates400RejectedSpan();
  await testWithSelectAndExplainAnalyzeClassification();
  await testEmbeddedSessionWaitRespectsProcessLivenessAndOptionalTimeout();
  await testTypeScriptSdkHardening();
  await testIngestSpanKeepsCallerEndAliases();
  await testAmbiguousWriteOutcomes();
  await testBatchProcessorIsolates403PolicyRefusedSpan();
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
