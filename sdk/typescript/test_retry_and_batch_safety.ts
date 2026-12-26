import assert from "node:assert/strict";
import * as http from "node:http";
import * as net from "node:net";
import { pathToFileURL } from "node:url";
import {
  AmbiguousWriteError,
  BatchSpanProcessor,
  TrajectClient,
  TrajectHttpError,
  normalizeQueryResponseRows,
  parseJsonLossless,
  parseRetryAfterMs,
  stringifyJsonLossless,
  type SpanPayload,
} from "./trajectdb.ts";
import {
  AmbiguousWriteError as DistAmbiguousWriteError,
  BatchSpanProcessor as DistBatchSpanProcessor,
  TrajectClient as DistTrajectClient,
  TrajectHttpError as DistTrajectHttpError,
  normalizeQueryResponseRows as distNormalizeQueryResponseRows,
  parseJsonLossless as distParseJsonLossless,
  parseRetryAfterMs as distParseRetryAfterMs,
  stringifyJsonLossless as distStringifyJsonLossless,
} from "./dist/trajectdb.js";

async function startMockServer(
  handler: http.RequestListener
): Promise<{ server: http.Server; url: string; close: () => Promise<void> }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string", "expected TCP server address");
  const url = `http://127.0.0.1:${addr.port}`;
  const close = async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  };
  return { server, url, close };
}

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function testSlowFirstAttemptThen409ThenReplayCommitsOnce(): Promise<void> {
  const keys: string[] = [];
  let commits = 0;
  const inflight = new Set<string>();
  const done = new Map<string, Buffer>();

  const mock = await startMockServer(async (req, res) => {
    await readBody(req);
    const key = String(req.headers["idempotency-key"] ?? "");
    keys.push(key);
    if (done.has(key)) {
      const payload = done.get(key)!;
      res.writeHead(200, {
        "Content-Type": "application/json",
        "X-Idempotency-Replayed": "true",
        "Content-Length": payload.length,
      });
      res.end(payload);
      return;
    }
    if (inflight.has(key)) {
      const body = Buffer.from('{"error":"write already in flight"}');
      res.writeHead(409, {
        "Content-Type": "application/json",
        "Retry-After": "0.05",
        "Content-Length": body.length,
      });
      res.end(body);
      return;
    }
    inflight.add(key);
    setTimeout(() => {
      commits += 1;
      const payload = Buffer.from(JSON.stringify({ accepted: 1, commits }));
      done.set(key, payload);
      inflight.delete(key);
      if (!res.destroyed) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": payload.length,
        });
        res.end(payload);
      }
    }, 220);
  });

  const client = new TrajectClient({
    baseUrl: mock.url,
    timeoutMs: 100,
    maxRetries: 5,
    backoffBaseMs: 40,
    backoffMaxMs: 200,
  });
  try {
    const out = await client.ingestSpan({
      trace_id: "a".repeat(32),
      span_id: "b".repeat(16),
      name: "slow_ts_op",
    });
    assert.equal(out.accepted, 1);
    assert.equal(commits, 1, "write must commit exactly once");
    assert.ok(keys.length >= 3, `expected timeout -> 409 -> replay, got ${keys.length} attempts`);
    assert.ok(keys[0].length > 0);
    assert.ok(keys.every((k) => k === keys[0]), "every retry must send the same Idempotency-Key");
  } finally {
    client.close();
    await mock.close();
  }
}

async function testExhausted409RaisesAmbiguousWriteError(): Promise<void> {
  const seenKeys: string[] = [];
  const mock = await startMockServer(async (req, res) => {
    await readBody(req);
    seenKeys.push(String(req.headers["idempotency-key"] ?? ""));
    const body = Buffer.from('{"error":"still in flight"}');
    res.writeHead(409, {
      "Content-Type": "application/json",
      "Retry-After": "0.02",
      "Content-Length": body.length,
    });
    res.end(body);
  });

  const client = new TrajectClient({
    baseUrl: mock.url,
    timeoutMs: 2_000,
    maxRetries: 2,
    backoffBaseMs: 20,
    backoffMaxMs: 100,
  });
  try {
    await assert.rejects(
      () =>
        client.ingestSpan({
          trace_id: "c".repeat(32),
          span_id: "d".repeat(16),
          name: "stuck_409",
        }),
      (err: unknown) => {
        assert.ok(err instanceof AmbiguousWriteError, `expected AmbiguousWriteError, got ${err}`);
        assert.equal(err.status, 409);
        assert.equal(err.path, "/api/v1/spans");
        assert.equal(err.idempotencyKey, seenKeys[0]);
        assert.equal(err.idempotency_key, seenKeys[0]);
        return true;
      }
    );
    assert.equal(seenKeys.length, 3);
    assert.ok(seenKeys[0].length > 0);
    assert.ok(seenKeys.every((k) => k === seenKeys[0]));
  } finally {
    client.close();
    await mock.close();
  }
}

async function testPlain409WithoutRetryAfterNotRetried(): Promise<void> {
  let calls = 0;
  const mock = await startMockServer(async (req, res) => {
    calls += 1;
    await readBody(req);
    const body = Buffer.from('{"error":"already exists"}');
    res.writeHead(409, { "Content-Type": "application/json", "Content-Length": body.length });
    res.end(body);
  });
  const client = new TrajectClient({ baseUrl: mock.url, maxRetries: 3, backoffBaseMs: 10 });
  try {
    await assert.rejects(
      () => client.createBranch("dup-branch"),
      (err: unknown) => err instanceof TrajectHttpError && err.status === 409
    );
    assert.equal(calls, 1, "domain 409 without Retry-After must not be retried");
  } finally {
    client.close();
    await mock.close();
  }
}

async function testSentTimeoutExhaustedRaisesAmbiguousWriteError(): Promise<void> {
  const seenKeys: string[] = [];
  const mock = await startMockServer(async (req, _res) => {
    await readBody(req);
    seenKeys.push(String(req.headers["idempotency-key"] ?? ""));
    // Never respond so the client times out after sending
  });

  const client = new TrajectClient({
    baseUrl: mock.url,
    timeoutMs: 60,
    maxRetries: 1,
    backoffBaseMs: 15,
  });
  try {
    await assert.rejects(
      () =>
        client.ingestSpan({
          trace_id: "e".repeat(32),
          span_id: "f".repeat(16),
          name: "timeout_ambiguous",
        }),
      (err: unknown) => {
        assert.ok(err instanceof AmbiguousWriteError, `expected AmbiguousWriteError, got ${err}`);
        assert.equal(err.idempotencyKey, seenKeys[0]);
        assert.equal(err.status, undefined);
        return true;
      }
    );
    assert.equal(seenKeys.length, 2);
  } finally {
    client.close();
    await mock.close();
  }
}

async function testPresendConnectionRefusedNotAmbiguous(): Promise<void> {
  const srv = net.createServer();
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const addr = srv.address();
  assert.ok(addr && typeof addr !== "string");
  const unusedPort = addr.port;
  await new Promise<void>((resolve) => srv.close(() => resolve()));

  const client = new TrajectClient({
    baseUrl: `http://127.0.0.1:${unusedPort}`,
    timeoutMs: 500,
    maxRetries: 0,
  });
  try {
    await assert.rejects(
      () =>
        client.ingestSpan({
          trace_id: "1".repeat(32),
          span_id: "2".repeat(16),
          name: "refused",
        }),
      (err: unknown) => !(err instanceof AmbiguousWriteError)
    );
  } finally {
    client.close();
  }
}

async function testHttpDateRetryAfterParsingAndCap(): Promise<void> {
  const nowMs = 1_700_000_000_000;
  const future5s = new Date(nowMs + 5_000).toUTCString();
  const future1h = new Date(nowMs + 3_600_000).toUTCString();
  const past10s = new Date(nowMs - 10_000).toUTCString();

  assert.equal(parseRetryAfterMs("1.5", 10_000, nowMs), 1_500);
  assert.equal(parseRetryAfterMs("999", 10_000, nowMs), 10_000);
  assert.equal(parseRetryAfterMs(future5s, 10_000, nowMs), 5_000);
  assert.equal(parseRetryAfterMs(future1h, 10_000, nowMs), 10_000);
  assert.equal(parseRetryAfterMs(past10s, 10_000, nowMs), 0);
  assert.equal(parseRetryAfterMs("-5", 10_000, nowMs), undefined);
  assert.equal(parseRetryAfterMs("invalid-date", 10_000, nowMs), undefined);

  // Verify dist bundle export matches
  assert.equal(distParseRetryAfterMs(future1h, 10_000, nowMs), 10_000);
  assert.equal(typeof DistAmbiguousWriteError, "function");
  assert.equal(typeof DistBatchSpanProcessor, "function");

  // End-to-end against server returning far-future HTTP-date Retry-After
  let attempts = 0;
  const mock = await startMockServer(async (req, res) => {
    attempts += 1;
    await readBody(req);
    if (attempts === 1) {
      const farFuture = new Date(Date.now() + 3_600_000).toUTCString();
      const body = Buffer.from('{"error":"rate limited"}');
      res.writeHead(429, {
        "Content-Type": "application/json",
        "Retry-After": farFuture,
        "Content-Length": body.length,
      });
      res.end(body);
      return;
    }
    const ok = Buffer.from('{"accepted":1}');
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
    res.end(ok);
  });

  const client = new TrajectClient({
    baseUrl: mock.url,
    maxRetries: 2,
    backoffBaseMs: 10,
    backoffMaxMs: 80,
  });
  const t0 = Date.now();
  try {
    const out = await client.ingestSpan({
      trace_id: "3".repeat(32),
      span_id: "4".repeat(16),
      name: "cap_http_date",
    });
    assert.equal(out.accepted, 1);
  } finally {
    client.close();
    await mock.close();
  }
  const elapsed = Date.now() - t0;
  assert.equal(attempts, 2);
  assert.ok(elapsed >= 50 && elapsed < 1_000, `expected capped delay, got ${elapsed}ms`);
}

async function testBatchExportFailureCounterCallbacksAndBoundedClose(): Promise<void> {
  const dropped: SpanPayload[] = [];
  const exportErrors: Array<{ batch: SpanPayload[]; err: unknown }> = [];

  const failMock = await startMockServer(async (req, res) => {
    await readBody(req);
    const body = Buffer.from('{"error":"boom"}');
    res.writeHead(500, { "Content-Type": "application/json", "Content-Length": body.length });
    res.end(body);
  });

  const client = new TrajectClient({
    baseUrl: failMock.url,
    maxRetries: 0,
    batchExport: true,
    batchSize: 10,
    batchFlushMs: 60_000,
    maxQueueSize: 2,
    onDrop: (sp) => dropped.push(sp),
    onExportError: (batch, err) => exportErrors.push({ batch, err }),
  });
  try {
    assert.ok(client.batchProcessor instanceof BatchSpanProcessor);
    assert.equal(client.enqueueSpan({ trace_id: "a".repeat(32), name: "s1" }), true);
    assert.equal(client.enqueueSpan({ trace_id: "a".repeat(32), name: "s2" }), true);
    assert.equal(client.enqueueSpan({ trace_id: "a".repeat(32), name: "s3" }), false);
    assert.equal(client.droppedSpans, 1);
    assert.equal(dropped.length, 1);
    assert.equal(dropped[0].name, "s3");

    await client.batchProcessor.flush(5_000);
    assert.equal(client.failedSpans, 2);
    assert.equal(client.batchProcessor.failed_spans, 2);
    assert.equal(client.batchProcessor.dropped_spans, 1);
    assert.equal(client.batchProcessor.exported_spans, 0);
    assert.equal(exportErrors.length, 1);
    assert.equal(exportErrors[0].batch.length, 2);
    assert.ok(exportErrors[0].err instanceof TrajectHttpError);
  } finally {
    await client.closeAsync(1_000);
    await failMock.close();
  }

  // Bounded close against a hanging server
  let arrived!: () => void;
  const arrivedPromise = new Promise<void>((r) => {
    arrived = r;
  });
  const slowErrors: Array<{ batch: SpanPayload[]; err: unknown }> = [];
  const slowMock = await startMockServer(async (req, _res) => {
    await readBody(req);
    arrived();
  });
  const slowClient = new TrajectClient({
    baseUrl: slowMock.url,
    timeoutMs: 15_000,
    maxRetries: 3,
    batchExport: true,
    batchSize: 1,
    batchFlushMs: 50,
    onExportError: (batch, err) => slowErrors.push({ batch, err }),
  });
  try {
    assert.equal(slowClient.enqueueSpan({ trace_id: "b".repeat(32), name: "hang" }), true);
    await arrivedPromise;
    const t0 = Date.now();
    await slowClient.batchProcessor!.close(200);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 1_000, `close() took too long: ${elapsed}ms`);
    assert.ok(slowClient.failedSpans >= 1);
    assert.ok(slowErrors.length >= 1);
    assert.equal(slowClient.enqueueSpan({ trace_id: "b".repeat(32), name: "after_close" }), false);
    assert.equal(slowClient.droppedSpans, 1);
  } finally {
    slowClient.close();
    await slowMock.close();
  }
}

async function testBatchProcessorDrainsAgainAfterEarlierDrain(): Promise<void> {
  const received: string[] = [];
  const mock = await startMockServer(async (req, res) => {
    const { spans } = JSON.parse((await readBody(req)).toString("utf8")) as { spans: SpanPayload[] };
    received.push(...spans.map((sp) => sp.name));
    const ok = Buffer.from(`{"accepted":${spans.length}}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
    res.end(ok);
  });
  try {
    for (const [label, Ctor] of [
      ["src", TrajectClient],
      ["dist", DistTrajectClient as unknown as typeof TrajectClient],
    ] as const) {
      const span = (name: string): SpanPayload => ({ trace_id: "c".repeat(32), name });

      // Later flush() and closeAsync() calls must export spans queued after an earlier drain.
      received.length = 0;
      const client = new Ctor({
        baseUrl: mock.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
      });
      try {
        client.enqueueSpan(span("first"));
        await client.batchProcessor!.flush(5_000);
        client.enqueueSpan(span("second"));
        await client.batchProcessor!.flush(5_000);
        assert.deepEqual(received, ["first", "second"], `${label}: second flush`);
        client.enqueueSpan(span("third"));
      } finally {
        await client.closeAsync(5_000);
      }
      assert.deepEqual(received, ["first", "second", "third"], `${label}: closeAsync`);
      assert.equal(client.failedSpans, 0);

      // An empty flush immediately followed by enqueue + closeAsync must not reuse a finished drain.
      received.length = 0;
      const emptyFlushClient = new Ctor({
        baseUrl: mock.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
      });
      try {
        const firstEmpty = emptyFlushClient.batchProcessor!.flush(5_000);
        emptyFlushClient.enqueueSpan(span("after_empty_flush"));
        await emptyFlushClient.closeAsync(5_000);
        await firstEmpty;
        assert.deepEqual(received, ["after_empty_flush"], `${label}: enqueue + closeAsync after empty flush`);
        assert.equal(emptyFlushClient.failedSpans, 0);
      } finally {
        emptyFlushClient.close();
      }

      // A zero-timeout flush (expired deadline) must not wedge a subsequent flush or closeAsync.
      received.length = 0;
      const expiredClient = new Ctor({
        baseUrl: mock.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
      });
      try {
        expiredClient.enqueueSpan(span("after_zero_flush"));
        await expiredClient.batchProcessor!.flush(0);
        await expiredClient.closeAsync(5_000);
        assert.deepEqual(received, ["after_zero_flush"], `${label}: closeAsync after flush(0)`);
        assert.equal(expiredClient.failedSpans, 0);
      } finally {
        expiredClient.close();
      }

      // A timer tick on an empty queue must not block later exports.
      received.length = 0;
      const idleClient = new Ctor({
        baseUrl: mock.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 50,
      });
      try {
        await new Promise<void>((resolve) => setTimeout(resolve, 150));
        idleClient.enqueueSpan(span("after_idle"));
        await idleClient.batchProcessor!.flush(5_000);
        assert.deepEqual(received, ["after_idle"], `${label}: flush after idle tick`);
      } finally {
        await idleClient.closeAsync(1_000);
      }
    }
  } finally {
    await mock.close();
  }

  // A failed drain must also clear activeDrain so subsequent spans export normally.
  let failOnce = true;
  const retryReceived: string[] = [];
  const flakyMock = await startMockServer(async (req, res) => {
    const { spans } = JSON.parse((await readBody(req)).toString("utf8")) as { spans: SpanPayload[] };
    if (failOnce) {
      failOnce = false;
      const errBody = Buffer.from('{"error":"temporary"}');
      res.writeHead(400, { "Content-Type": "application/json", "Content-Length": errBody.length });
      res.end(errBody);
      return;
    }
    retryReceived.push(...spans.map((sp) => sp.name));
    const ok = Buffer.from(`{"accepted":${spans.length}}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
    res.end(ok);
  });
  try {
    for (const [label, Ctor] of [
      ["src", TrajectClient],
      ["dist", DistTrajectClient as unknown as typeof TrajectClient],
    ] as const) {
      failOnce = true;
      retryReceived.length = 0;
      const client = new Ctor({
        baseUrl: flakyMock.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
      });
      try {
        client.enqueueSpan({ trace_id: "d".repeat(32), name: "fails_first" });
        await client.batchProcessor!.flush(5_000);
        assert.equal(client.failedSpans, 1, `${label}: first drain fails`);
        client.enqueueSpan({ trace_id: "d".repeat(32), name: "succeeds_second" });
        await client.closeAsync(5_000);
        assert.deepEqual(retryReceived, ["succeeds_second"], `${label}: drain after rejected export`);
        assert.equal(client.failedSpans, 1, `${label}: no extra failed spans`);
      } finally {
        client.close();
      }
    }
  } finally {
    await flakyMock.close();
  }
}

async function testInt64LosslessRoundTripAndReFilter(): Promise<void> {
  const ns = 1766000000123456789n;
  const aboveSafe = 9007199254740993n;
  const i64Min = -9223372036854775808n;
  const i64Max = 9223372036854775807n;
  const u64Max = 18446744073709551615n;

  // Unit tests for parseJsonLossless & stringifyJsonLossless (source and dist)
  const wire =
    `{"start_ns":1766000000123456789,"above":9007199254740993,` +
    `"i64_min":-9223372036854775808,"i64_max":9223372036854775807,` +
    `"u64_max":18446744073709551615,"small":42,"flt":1.25,"str_digits":"1766000000123456789"}`;
  const parsed = parseJsonLossless(wire) as Record<string, unknown>;
  assert.equal(parsed.start_ns, ns);
  assert.equal(parsed.above, aboveSafe);
  assert.equal(parsed.i64_min, i64Min);
  assert.equal(parsed.i64_max, i64Max);
  assert.equal(parsed.u64_max, u64Max);
  assert.equal(parsed.small, 42);
  assert.equal(parsed.flt, 1.25);
  assert.equal(parsed.str_digits, "1766000000123456789");
  assert.equal(stringifyJsonLossless(parsed), wire);
  assert.deepEqual(distParseJsonLossless(wire), parsed);
  assert.equal(distStringifyJsonLossless(parsed), wire);

  // Mock-server ingest + read + re-filter round-trip
  let storedStartNs = "";
  let lastFilterSql = "";
  const mock = await startMockServer(async (req, res) => {
    const raw = (await readBody(req)).toString("utf8");
    if (req.url === "/api/v1/spans" || req.url === "/api/v1/spans/batch") {
      const m = raw.match(/"start_ns"\s*:\s*(-?\d+)/);
      assert.ok(m, `expected integer start_ns on wire, got: ${raw}`);
      storedStartNs = m[1];
      const ok = Buffer.from(`{"accepted":1,"start_ns":${storedStartNs}}`);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
      res.end(ok);
      return;
    }
    if (req.url === "/api/v1/query") {
      const q = (JSON.parse(raw) as { query: string }).query;
      lastFilterSql = q;
      if (q.includes("WHERE")) {
        const matched = q.includes(`start_ns = ${storedStartNs}`);
        const rows = matched ? `[{"start_ns":${storedStartNs},"u64_max":18446744073709551615}]` : "[]";
        const body = Buffer.from(
          `{"columns":["start_ns","u64_max"],"rows":${rows},"row_count":${matched ? 1 : 0}}`
        );
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
        res.end(body);
        return;
      }
      const body = Buffer.from(
        `{"columns":["start_ns","above","i64_min","i64_max","u64_max"],` +
          `"rows":[{"start_ns":${storedStartNs},"above":9007199254740993,` +
          `"i64_min":-9223372036854775808,"i64_max":9223372036854775807,` +
          `"u64_max":18446744073709551615}],"row_count":1}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const client = new TrajectClient({ baseUrl: mock.url, maxRetries: 0 });
  try {
    // JS number nanosecond timestamps remain accepted for compatibility with earlier releases (on src and dist).
    const compatNowNs = Date.now() * 1_000_000;
    for (const [label, Ctor] of [
      ["src", TrajectClient],
      ["dist", DistTrajectClient as unknown as typeof TrajectClient],
    ] as const) {
      const c = new Ctor({
        baseUrl: mock.url,
        maxRetries: 0,
        batchExport: true,
        batchFlushMs: 60_000,
        maxQueueSize: 4,
      });
      try {
        await c.ingestSpan({
          trace_id: "1".repeat(32),
          name: `compat_num_${label}`,
          start_ns: compatNowNs,
        });
        await c.ingestSpans([
          {
            trace_id: "1".repeat(32),
            name: `compat_batch_num_${label}`,
            start_ns: compatNowNs,
          },
        ]);
        assert.equal(
          c.enqueueSpan({
            trace_id: "1".repeat(32),
            name: `compat_enqueue_num_${label}`,
            start_ns: compatNowNs,
          }),
          true
        );
        // Non-finite numbers still throw RangeError.
        await assert.rejects(
          () =>
            c.ingestSpan({
              trace_id: "1".repeat(32),
              name: "nan_num",
              start_ns: Number.NaN,
            }),
          RangeError
        );
      } finally {
        c.close();
      }
    }

    // BigInt ingest succeeds with exact wire representation
    const ingestBig = await client.ingestSpan({
      trace_id: "2".repeat(32),
      name: "exact_bigint",
      start_ns: ns,
      end_ns: ns + 10n,
    });
    assert.equal(storedStartNs, "1766000000123456789");
    assert.equal(ingestBig.start_ns, ns);

    // Decimal string ingest also sends exact integer on the wire
    await client.ingestSpan({
      trace_id: "3".repeat(32),
      name: "exact_str",
      start_ns: "1766000000123456789",
      end_ns: "1766000000123456799",
    });
    assert.equal(storedStartNs, "1766000000123456789");

    // Query returns exact bigint values and re-filter matches 1 row
    const qr = await client.query("SELECT start_ns, above, i64_min, i64_max, u64_max FROM t");
    assert.equal(qr.rows[0].start_ns, ns);
    assert.equal(qr.rows[0].above, aboveSafe);
    assert.equal(qr.rows[0].i64_min, i64Min);
    assert.equal(qr.rows[0].i64_max, i64Max);
    assert.equal(qr.rows[0].u64_max, u64Max);

    const refilter = await client.query(
      `SELECT start_ns, u64_max FROM t WHERE start_ns = ${qr.rows[0].start_ns}`
    );
    assert.equal(refilter.row_count, 1, `re-filter failed with SQL: ${lastFilterSql}`);
    assert.equal(refilter.rows[0].start_ns, ns);
    assert.equal(refilter.rows[0].u64_max, u64Max);
  } finally {
    client.close();
    await mock.close();
  }
}

async function testEmbeddedQueryRowShapeNormalization(): Promise<void> {
  // Scalar positional array row -> label-keyed object
  const scalar = normalizeQueryResponseRows({
    columns: ["n"],
    rows: [[1]],
    row_count: 1,
  });
  assert.deepEqual(scalar.rows, [{ n: 1 }]);
  assert.equal(scalar.rows[0].n, 1);

  // GROUP BY positional array rows -> label-keyed objects (including bigint)
  const grouped = normalizeQueryResponseRows({
    columns: ["model", "cnt", "max_ns"],
    rows: [
      ["gpt-5", 2, 1766000000123456789n],
      ["claude-4", 1, 9007199254740993n],
    ],
    row_count: 2,
  });
  assert.deepEqual(grouped.rows, [
    { model: "gpt-5", cnt: 2, max_ns: 1766000000123456789n },
    { model: "claude-4", cnt: 1, max_ns: 9007199254740993n },
  ]);

  // Repeated column labels stay positional arrays (same rule as HTTP /api/v1/query)
  const dup = normalizeQueryResponseRows<unknown[]>({
    columns: ["dup", "dup"],
    rows: [
      [100, 200],
      [300, 400],
    ],
    row_count: 2,
  });
  assert.deepEqual(dup.rows, [
    [100, 200],
    [300, 400],
  ]);
  assert.deepEqual(distNormalizeQueryResponseRows({ columns: ["n"], rows: [[1]], row_count: 1 }).rows, [
    { n: 1 },
  ]);
}

async function testTypedReadHelpersPreserveInt64BigInt(): Promise<void> {
  const bigId = 9007199254740993n;
  const bigTs = 1766000000123456789n;
  const u64Max = 18446744073709551615n;
  let verifyExactWire = true;

  const mock = await startMockServer(async (req, res) => {
    const raw = (await readBody(req)).toString("utf8");
    const url = req.url ?? "/";
    if (url === "/api/v1/robotics/spatial/query") {
      if (verifyExactWire) {
        assert.ok(
          raw.includes(`"t_start_ns":1766000000123456789`),
          `expected exact bigint t_start_ns on wire, got: ${raw}`
        );
      }
      const body = Buffer.from(
        `{"hits":[{"record_id":9007199254740993,"timestamp_ns":1766000000123456789}],"count":1}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (url.startsWith("/api/v1/streaming/rollups/latency_mv/query")) {
      if (verifyExactWire) {
        assert.ok(
          url.includes("start_ns=1766000000123456789"),
          `expected exact bigint start_ns query param, got: ${url}`
        );
      }
      const body = Buffer.from(
        `{"buckets":[{"bucket_start_ns":1766000000123456789,"total_tokens":9007199254740993}]}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (url === "/api/v1/lake/query") {
      const body = Buffer.from(
        `{"columns":["snapshot_id","ts_ns"],"rows":[{"snapshot_id":9007199254740993,"ts_ns":1766000000123456789}],"row_count":1}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (url === "/api/v1/robotics/video/slice") {
      if (verifyExactWire) {
        assert.ok(
          raw.includes(`"start_ns":1766000000123456789`),
          `expected exact bigint start_ns in sliceVideo body, got: ${raw}`
        );
      }
      const body = Buffer.from(
        `{"track_id":"cam_0","start_ns":1766000000123456789,"end_ns":1766000000123456799,"frame_ids":[9007199254740993]}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (url.startsWith("/api/v1/alerts/history")) {
      if (verifyExactWire) {
        assert.ok(
          url.includes("since_seq=9007199254740993"),
          `expected exact bigint since_seq param, got: ${url}`
        );
      }
      const body = Buffer.from(
        `{"events":[{"seq":9007199254740993,"fired_at_ns":1766000000123456789}]}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (
      url === "/api/v1/robotics/spatial/ingest" ||
      url === "/api/v1/robotics/video/ingest" ||
      url === "/api/v1/iceberg/v1/namespaces/ns/tables/tbl/refs" ||
      url === "/api/v1/compaction/record"
    ) {
      const body = Buffer.from(`{"ok":true}`);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (url.startsWith("/api/v1/alerts/stream")) {
      const sse = Buffer.from(
        `event: alert\ndata: {"seq":9007199254740993,"fired_at_ns":1766000000123456789}\n\n`
      );
      res.writeHead(200, { "Content-Type": "text/event-stream", "Content-Length": sse.length });
      res.end(sse);
      return;
    }
    if (url === "/mcp") {
      const body = Buffer.from(
        `{"jsonrpc":"2.0","id":"1","result":{"snapshot_id":18446744073709551615,"ts_ns":1766000000123456789}}`
      );
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    if (url === "/health") {
      const body = Buffer.from(`{"status":"ok","uptime_ns":1766000000123456789}`);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
      res.end(body);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const clients = [
    new TrajectClient({ baseUrl: mock.url, maxRetries: 0 }),
    new DistTrajectClient({ baseUrl: mock.url, maxRetries: 0 }) as unknown as TrajectClient,
  ];
  try {
    for (const client of clients) {
      const spatial = await client.querySpatial4d({ t_start_ns: bigTs, t_end_ns: bigTs + 10n });
      const hits = spatial.hits as Array<Record<string, unknown>>;
      assert.equal(hits[0].record_id, bigId);
      assert.equal(hits[0].timestamp_ns, bigTs);

      const rollup = await client.queryRollupView("latency_mv", { start_ns: bigTs });
      const buckets = rollup.buckets as Array<Record<string, unknown>>;
      assert.equal(buckets[0].bucket_start_ns, bigTs);
      assert.equal(buckets[0].total_tokens, bigId);

      const lake = await client.queryExternalLake({ table_name: "evals", snapshot_id: bigId });
      const rows = lake.rows as Array<Record<string, unknown>>;
      assert.equal(rows[0].snapshot_id, bigId);
      assert.equal(rows[0].ts_ns, bigTs);

      const video = await client.sliceVideo("cam_0", bigTs, bigTs + 10n);
      assert.equal(video.start_ns, bigTs);
      assert.equal(video.end_ns, bigTs + 10n);
      assert.deepEqual(video.frame_ids, [bigId]);

      const hist = await client.alertHistory({ since_seq: bigId });
      const histEvents = hist.events as Array<Record<string, unknown>>;
      assert.equal(histEvents[0].seq, bigId);
      assert.equal(histEvents[0].fired_at_ns, bigTs);

      const sseEvents = await client.streamAlerts({ since_seq: bigId });
      assert.equal(sseEvents.length, 1);
      assert.equal(sseEvents[0].seq, bigId);
      assert.equal(sseEvents[0].fired_at_ns, bigTs);

      const mcp = await client.mcpCall("trajectdb_query_sql", { sql: "SELECT 1" });
      const mcpRes = mcp.result as Record<string, unknown>;
      assert.equal(mcpRes.snapshot_id, u64Max);
      assert.equal(mcpRes.ts_ns, bigTs);

      const health = await client.health();
      assert.equal(health.uptime_ns, bigTs);

      // All 64-bit integer/timestamp input fields accept finite JS numbers for
      // compatibility with earlier releases (matching docs), without throwing RangeError.
      verifyExactWire = false;
      const compatNum = 1766000000123456789;
      await client.querySpatial4d({ t_start_ns: compatNum, t_end_ns: compatNum });
      await client.ingestSpatial4d([{ record_id: compatNum, timestamp_ns: compatNum }]);
      await client.sliceVideo("cam_0", compatNum, compatNum);
      await client.ingestVideoTrack("cam_0", "front", Buffer.from([0]), {
        frame_timestamps_ns: [compatNum],
      });
      await client.queryRollupView("latency_mv", { start_ns: compatNum, end_ns: compatNum });
      await client.queryExternalLake({
        table_name: "evals",
        snapshot_id: compatNum,
        time_travel: { as_of_timestamp_ms: compatNum },
      });
      await client.icebergSetRef("ns", "tbl", "b", compatNum);
      await client.alertHistory({ since_seq: compatNum });
      await client.streamAlerts({ since_seq: compatNum });
      await client.recordCompaction({
        trace_id: "0".repeat(32),
        compaction_seq: 1,
        pre_compaction_head: "a".repeat(64),
        compacted_turn_hashes: ["a".repeat(64)],
        summary_node_hash: "b".repeat(64),
        timestamp_ns: compatNum,
      });
      verifyExactWire = true;
    }
  } finally {
    for (const client of clients) {
      client.close();
    }
    await mock.close();
  }
}

async function testUInt64AboveI64MaxAndSignedStringSerialization(): Promise<void> {
  const captured: Array<{ url: string; raw: string }> = [];
  const mock = await startMockServer(async (req, res) => {
    const raw = (await readBody(req)).toString("utf8");
    const url = req.url ?? "/";
    captured.push({ url, raw });
    if (url.startsWith("/api/v1/alerts/stream")) {
      const sse = Buffer.from(`event: alert\ndata: {"seq":5}\n\n`);
      res.writeHead(200, { "Content-Type": "text/event-stream", "Content-Length": sse.length });
      res.end(sse);
      return;
    }
    const body = Buffer.from(`{"ok":true,"events":[]}`);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
    res.end(body);
  });

  const clients = [
    new TrajectClient({ baseUrl: mock.url, maxRetries: 0 }),
    new DistTrajectClient({ baseUrl: mock.url, maxRetries: 0 }) as unknown as TrajectClient,
  ];
  try {
    for (const client of clients) {
      captured.length = 0;

      // 1. ingestSpatial4d: UInt64 record_id above i64::MAX must serialize as JSON string,
      //    while values <= i64::MAX (including leading '+') serialize as exact bare integers.
      await client.ingestSpatial4d([
        { record_id: "18446744073709551615", timestamp_ns: "1766000000123456789", x: 1, y: 2, z: 3 },
        { record_id: 18446744073709551615n, timestamp_ns: 1766000000123456789n, x: 1, y: 2, z: 3 },
        { record_id: "9223372036854775808", timestamp_ns: "+1766000000123456789", x: 1, y: 2, z: 3 },
        { record_id: "9223372036854775807", timestamp_ns: "1766000000123456789", x: 1, y: 2, z: 3 },
        { record_id: "+5", timestamp_ns: "+42", x: 1, y: 2, z: 3 },
        { record_id: "+18446744073709551615", timestamp_ns: "1766000000123456789", x: 1, y: 2, z: 3 },
      ]);
      const spatialIngest = captured.pop()!;
      assert.equal(spatialIngest.url, "/api/v1/robotics/spatial/ingest");
      assert.equal(
        spatialIngest.raw.split(`"record_id":"18446744073709551615"`).length - 1,
        3,
        `expected 3 quoted u64::MAX record_id values, got: ${spatialIngest.raw}`
      );
      assert.ok(
        spatialIngest.raw.includes(`"record_id":"9223372036854775808"`),
        `expected quoted i64::MAX+1 record_id, got: ${spatialIngest.raw}`
      );
      assert.ok(
        spatialIngest.raw.includes(`"record_id":9223372036854775807`),
        `expected bare i64::MAX record_id, got: ${spatialIngest.raw}`
      );
      assert.ok(
        spatialIngest.raw.includes(`"record_id":5`),
        `expected '+5' record_id as integer 5, got: ${spatialIngest.raw}`
      );
      assert.ok(
        spatialIngest.raw.includes(`"timestamp_ns":42`),
        `expected '+42' timestamp_ns as integer 42, got: ${spatialIngest.raw}`
      );
      assert.ok(
        !spatialIngest.raw.includes(`"record_id":18446744073709551615`),
        `must not emit bare JSON number above i64::MAX: ${spatialIngest.raw}`
      );
      assert.ok(
        !spatialIngest.raw.includes(`"record_id":9223372036854775808`),
        `must not emit bare JSON number at i64::MAX+1: ${spatialIngest.raw}`
      );

      // 2. querySpatial4d: t_start_ns / t_end_ns above i64::MAX serialize as JSON strings.
      await client.querySpatial4d({
        t_start_ns: "+0",
        t_end_ns: "18446744073709551615",
        min_xyz: [0, 0, 0],
        max_xyz: [1, 1, 1],
      });
      const spatialQ1 = captured.pop()!;
      assert.equal(spatialQ1.url, "/api/v1/robotics/spatial/query");
      assert.ok(spatialQ1.raw.includes(`"t_start_ns":0`), spatialQ1.raw);
      assert.ok(spatialQ1.raw.includes(`"t_end_ns":"18446744073709551615"`), spatialQ1.raw);

      await client.querySpatial4d({
        t_start_ns: "9223372036854775808",
        t_end_ns: 18446744073709551615n,
        min_xyz: [0, 0, 0],
        max_xyz: [1, 1, 1],
      });
      const spatialQ2 = captured.pop()!;
      assert.ok(spatialQ2.raw.includes(`"t_start_ns":"9223372036854775808"`), spatialQ2.raw);
      assert.ok(spatialQ2.raw.includes(`"t_end_ns":"18446744073709551615"`), spatialQ2.raw);

      // 3. Sibling UInt64 JSON routes: sliceVideo, ingestVideoTrack, and ingestSpan.
      await client.sliceVideo("cam_0", "+5", "18446744073709551615");
      const slice1 = captured.pop()!;
      assert.equal(slice1.url, "/api/v1/robotics/video/slice");
      assert.ok(slice1.raw.includes(`"start_ns":5`), slice1.raw);
      assert.ok(slice1.raw.includes(`"end_ns":"18446744073709551615"`), slice1.raw);

      await client.sliceVideo("cam_0", 9223372036854775807n, 18446744073709551615n);
      const slice2 = captured.pop()!;
      assert.ok(slice2.raw.includes(`"start_ns":9223372036854775807`), slice2.raw);
      assert.ok(slice2.raw.includes(`"end_ns":"18446744073709551615"`), slice2.raw);

      await client.ingestVideoTrack("cam_0", "front", Buffer.from([0]), {
        frame_timestamps_ns: [
          "+5",
          "9223372036854775807",
          "9223372036854775808",
          "18446744073709551615",
          18446744073709551615n,
        ],
      });
      const vidIngest = captured.pop()!;
      assert.equal(vidIngest.url, "/api/v1/robotics/video/ingest");
      assert.ok(
        vidIngest.raw.includes(
          `"frame_timestamps_ns":[5,9223372036854775807,"9223372036854775808","18446744073709551615","18446744073709551615"]`
        ),
        vidIngest.raw
      );

      await client.ingestSpan({
        trace_id: "3".repeat(32),
        name: "u64_max_span",
        start_ns: "18446744073709551615",
        end_ns: 18446744073709551615n,
      });
      const spanReq = captured.pop()!;
      assert.equal(spanReq.url, "/api/v1/spans");
      assert.ok(spanReq.raw.includes(`"start_ns":"18446744073709551615"`), spanReq.raw);
      assert.ok(spanReq.raw.includes(`"end_ns":"18446744073709551615"`), spanReq.raw);

      // 4. Leading '+' decimal strings accepted across other int64/u64 fields.
      await client.icebergSetRef("ns", "tbl", "b", "+42");
      const iceReq = captured.pop()!;
      assert.ok(iceReq.raw.includes(`"snapshot_id":42`), iceReq.raw);

      await client.alertHistory({ since_seq: "+5" });
      const alertReq = captured.pop()!;
      assert.ok(alertReq.url.includes("since_seq=5"), alertReq.url);

      await client.queryRollupView("mv", { start_ns: "+10", end_ns: "+18446744073709551615" });
      const rollupReq = captured.pop()!;
      assert.ok(
        rollupReq.url.includes("start_ns=10&end_ns=18446744073709551615"),
        rollupReq.url
      );

      await client.recordCompaction({
        trace_id: "0".repeat(32),
        compaction_seq: 1,
        pre_compaction_head: "a".repeat(64),
        compacted_turn_hashes: ["a".repeat(64)],
        summary_node_hash: "b".repeat(64),
        timestamp_ns: "+1766000000123456789",
      });
      const compReq = captured.pop()!;
      assert.ok(compReq.raw.includes(`"timestamp_ns":1766000000123456789`), compReq.raw);

      await client.queryExternalLake({ table_name: "evals", snapshot_id: "+99" });
      const lakeReq = captured.pop()!;
      assert.ok(lakeReq.raw.includes(`"snapshot_id":"99"`), lakeReq.raw);

      // 5. Malformed strings still throw RangeError.
      for (const bad of ["+", "-", "+1.5", "abc"]) {
        await assert.rejects(
          () => client.ingestSpatial4d([{ record_id: bad, timestamp_ns: 1, x: 0, y: 0, z: 0 }]),
          RangeError
        );
      }
    }
  } finally {
    for (const client of clients) {
      client.close();
    }
    await mock.close();
  }
}

async function testGuardedDeleteRetrySafety(): Promise<void> {
  const variants: Array<{
    label: string;
    ClientCtor: typeof TrajectClient;
    HttpErrorCtor: typeof TrajectHttpError;
  }> = [
    { label: "source", ClientCtor: TrajectClient, HttpErrorCtor: TrajectHttpError },
    {
      label: "dist",
      ClientCtor: DistTrajectClient as unknown as typeof TrajectClient,
      HttpErrorCtor: DistTrajectHttpError as unknown as typeof TrajectHttpError,
    },
  ];

  for (const { label, ClientCtor, HttpErrorCtor } of variants) {
    // 1. Connection closed after DELETE: exactly 1 request (no blind retry).
    const closeCases: Array<{
      name: string;
      warmKeepAlive?: boolean;
      invoke: (c: TrajectClient) => Promise<Record<string, unknown>>;
    }> = [
      { name: "rollup_no_tenant", warmKeepAlive: true, invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_snake_no_tenant", invoke: (c) => c.drop_rollup_view("r") },
      { name: "rollup_blank_tenant", invoke: (c) => c.dropRollupView("r", { tenant_id: "   " }) },
      { name: "external_no_tenant", invoke: (c) => c.dropExternalTable("e") },
      { name: "external_snake_no_tenant", invoke: (c) => c.drop_external_table("e") },
      { name: "external_with_tenant", invoke: (c) => c.dropExternalTable("e", { tenant_id: "acme" }) },
    ];
    for (const tc of closeCases) {
      let calls = 0;
      const mock = await startMockServer((req, res) => {
        if (req.method === "GET" && req.url === "/health") {
          const ok = Buffer.from('{"status":"ok"}');
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
          res.end(ok);
          return;
        }
        calls += 1;
        req.socket.destroy();
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        timeoutMs: 1_000,
        maxRetries: 3,
        backoffBaseMs: 10,
      });
      try {
        if (tc.warmKeepAlive) {
          const h = await client.health();
          assert.equal(h.status, "ok");
        }
        await assert.rejects(() => tc.invoke(client));
        assert.equal(
          calls,
          1,
          `${label}/${tc.name}: connection closed after DELETE must send exactly 1 request`
        );
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 2. Post-send timeout: exactly 1 request.
    const timeoutCases: Array<{
      name: string;
      invoke: (c: TrajectClient) => Promise<Record<string, unknown>>;
    }> = [
      { name: "rollup_no_tenant", invoke: (c) => c.dropRollupView("r") },
      { name: "external_table", invoke: (c) => c.dropExternalTable("e") },
    ];
    for (const tc of timeoutCases) {
      let calls = 0;
      const timers: Array<ReturnType<typeof setTimeout>> = [];
      const mock = await startMockServer((_req, res) => {
        calls += 1;
        const t = setTimeout(() => {
          if (!res.destroyed) {
            const ok = Buffer.from('{"status":"ok","dropped":true}');
            res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
            res.end(ok);
          }
        }, 250);
        timers.push(t);
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        timeoutMs: 50,
        maxRetries: 3,
        backoffBaseMs: 10,
      });
      try {
        await assert.rejects(() => tc.invoke(client));
        assert.equal(calls, 1, `${label}/${tc.name}: post-send timeout must not retry`);
      } finally {
        for (const t of timers) clearTimeout(t);
        client.close();
        await mock.close();
      }
    }

    // 3. First answer 503 or 429 WITH Retry-After: retries (2 requests) and succeeds.
    const retryCases: Array<{
      name: string;
      status: number;
      invoke: (c: TrajectClient) => Promise<Record<string, unknown>>;
    }> = [
      { name: "rollup_503_retry_after", status: 503, invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_429_retry_after", status: 429, invoke: (c) => c.dropRollupView("r") },
      { name: "external_503_retry_after", status: 503, invoke: (c) => c.dropExternalTable("e") },
      {
        name: "external_with_tenant_503_retry_after",
        status: 503,
        invoke: (c) => c.dropExternalTable("e", { tenant_id: "acme" }),
      },
      { name: "external_429_retry_after", status: 429, invoke: (c) => c.dropExternalTable("e") },
    ];
    for (const tc of retryCases) {
      let calls = 0;
      const mock = await startMockServer((_req, res) => {
        calls += 1;
        if (calls === 1) {
          const busy = Buffer.from('{"error":"busy"}');
          res.writeHead(tc.status, {
            "Content-Type": "application/json",
            "Retry-After": "0",
            "Content-Length": busy.length,
          });
          res.end(busy);
          return;
        }
        const ok = Buffer.from('{"status":"ok","dropped":true}');
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
        res.end(ok);
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        timeoutMs: 1_000,
        maxRetries: 3,
        backoffBaseMs: 10,
      });
      try {
        const res = await tc.invoke(client);
        assert.equal(res.dropped, true, `${label}/${tc.name}: expected dropped=true`);
        assert.equal(calls, 2, `${label}/${tc.name}: expected 2 requests`);
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 3b. 503 with Retry-After followed by connection close stops at 2 requests.
    {
      let calls = 0;
      const mock = await startMockServer((req, res) => {
        calls += 1;
        if (calls === 1) {
          const busy = Buffer.from('{"error":"busy"}');
          res.writeHead(503, {
            "Content-Type": "application/json",
            "Retry-After": "0",
            "Content-Length": busy.length,
          });
          res.end(busy);
          return;
        }
        req.socket.destroy();
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        timeoutMs: 1_000,
        maxRetries: 3,
        backoffBaseMs: 10,
      });
      try {
        await assert.rejects(() => client.dropRollupView("r"));
        assert.equal(calls, 2, `${label}/503_then_close: expected exactly 2 requests`);
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 4. 503/429 without Retry-After, blank Retry-After, or 500/502/504 (even with Retry-After): 1 request.
    const noRetryCases: Array<{
      name: string;
      status: number;
      retryAfter?: string;
      invoke: (c: TrajectClient) => Promise<Record<string, unknown>>;
    }> = [
      { name: "rollup_503_no_header", status: 503, invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_503_blank_header", status: 503, retryAfter: "   ", invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_429_no_header", status: 429, invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_500_with_header", status: 500, retryAfter: "0", invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_502_with_header", status: 502, retryAfter: "0", invoke: (c) => c.dropRollupView("r") },
      { name: "rollup_504_with_header", status: 504, retryAfter: "0", invoke: (c) => c.dropRollupView("r") },
      { name: "external_503_no_header", status: 503, invoke: (c) => c.dropExternalTable("e") },
      { name: "external_429_no_header", status: 429, invoke: (c) => c.dropExternalTable("e") },
      { name: "external_502_with_header", status: 502, retryAfter: "0", invoke: (c) => c.dropExternalTable("e") },
      { name: "external_504_with_header", status: 504, retryAfter: "0", invoke: (c) => c.dropExternalTable("e") },
    ];
    for (const tc of noRetryCases) {
      let calls = 0;
      const mock = await startMockServer((_req, res) => {
        calls += 1;
        const body = Buffer.from('{"error":"temporary"}');
        const hdrs: Record<string, string | number> = {
          "Content-Type": "application/json",
          "Content-Length": body.length,
        };
        if (tc.retryAfter !== undefined) {
          hdrs["Retry-After"] = tc.retryAfter;
        }
        res.writeHead(tc.status, hdrs);
        res.end(body);
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        timeoutMs: 1_000,
        maxRetries: 3,
        backoffBaseMs: 10,
      });
      try {
        await assert.rejects(
          () => tc.invoke(client),
          (err: unknown) => {
            assert.ok(err instanceof HttpErrorCtor, `${label}/${tc.name}: expected TrajectHttpError, got ${err}`);
            assert.equal((err as TrajectHttpError).status, tc.status);
            return true;
          }
        );
        assert.equal(calls, 1, `${label}/${tc.name}: must not retry`);
      } finally {
        client.close();
        await mock.close();
      }
    }

    // 5. Explicit-tenant rollup drop and ordinary GET / other DELETE keep existing retry behavior.
    const controlCases: Array<{
      name: string;
      mode: "close" | "503_no_hdr";
      invoke: (c: TrajectClient) => Promise<Record<string, unknown>>;
    }> = [
      {
        name: "rollup_with_tenant_close",
        mode: "close",
        invoke: (c) => c.dropRollupView("r", { tenant_id: "acme" }),
      },
      {
        name: "rollup_with_tenant_503",
        mode: "503_no_hdr",
        invoke: (c) => c.dropRollupView("r", { tenant_id: "acme" }),
      },
      {
        name: "other_delete_close",
        mode: "close",
        invoke: (c) => c.dropStreamSource("src-1"),
      },
      {
        name: "other_delete_503",
        mode: "503_no_hdr",
        invoke: (c) => c.dropStreamSource("src-1"),
      },
      {
        name: "ordinary_get_503",
        mode: "503_no_hdr",
        invoke: (c) => c.health(),
      },
    ];
    for (const tc of controlCases) {
      let calls = 0;
      const mock = await startMockServer((req, res) => {
        calls += 1;
        if (calls === 1) {
          if (tc.mode === "close") {
            req.socket.destroy();
            return;
          }
          const body = Buffer.from('{"error":"temporary"}');
          res.writeHead(503, {
            "Content-Type": "application/json",
            "Content-Length": body.length,
          });
          res.end(body);
          return;
        }
        const ok = Buffer.from('{"status":"ok","dropped":true}');
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": ok.length });
        res.end(ok);
      });
      const client = new ClientCtor({
        baseUrl: mock.url,
        timeoutMs: 1_000,
        maxRetries: 3,
        backoffBaseMs: 10,
      });
      try {
        const res = await tc.invoke(client);
        assert.equal(res.status, "ok", `${label}/${tc.name}: expected ok`);
        assert.equal(calls, 2, `${label}/${tc.name}: expected 2 requests`);
      } finally {
        client.close();
        await mock.close();
      }
    }
  }
}

export async function runRetryAndBatchSafetyTests(): Promise<void> {
  await testSlowFirstAttemptThen409ThenReplayCommitsOnce();
  await testExhausted409RaisesAmbiguousWriteError();
  await testPlain409WithoutRetryAfterNotRetried();
  await testSentTimeoutExhaustedRaisesAmbiguousWriteError();
  await testPresendConnectionRefusedNotAmbiguous();
  await testHttpDateRetryAfterParsingAndCap();
  await testBatchExportFailureCounterCallbacksAndBoundedClose();
  await testBatchProcessorDrainsAgainAfterEarlierDrain();
  await testInt64LosslessRoundTripAndReFilter();
  await testTypedReadHelpersPreserveInt64BigInt();
  await testUInt64AboveI64MaxAndSignedStringSerialization();
  await testEmbeddedQueryRowShapeNormalization();
  await testGuardedDeleteRetrySafety();
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  runRetryAndBatchSafetyTests()
    .then(() => {
      console.log("TypeScript SDK retry & batch safety tests PASSED!");
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
