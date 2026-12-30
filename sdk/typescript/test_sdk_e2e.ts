import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { TrajectClient, newTraceId, openEmbedded, stringifyJsonLossless } from "./trajectdb.ts";
import { TrajectClient as DistTrajectClient } from "./dist/trajectdb.js";
// Synchronous and evaluated first: it swaps TMPDIR while it runs.
import "./test_embedded_limits.ts";
import { runRetryAndBatchSafetyTests } from "./test_retry_and_batch_safety.ts";
import { runSdkHardeningTests } from "./test_sdk_hardening.ts";

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate port"));
        return;
      }
      const p = addr.port;
      srv.close(() => resolve(p));
    });
  });
}

type Upstream = { status: number; headers: http.IncomingHttpHeaders; data: Buffer };

// After a lost reply the SDK retries with the same Idempotency-Key, and the
// server replays the first result instead of inserting again.
async function checkLostReplyRetry(upstreamPort: number, direct: TrajectClient): Promise<void> {
  const forward = (target: string, body: Buffer, key?: string): Promise<Upstream> =>
    new Promise((resolve, reject) => {
      const headers: Record<string, string | number> = {
        "Content-Type": "application/json",
        "Content-Length": body.length,
      };
      if (key) headers["Idempotency-Key"] = key;
      const req = http.request(
        { hostname: "127.0.0.1", port: upstreamPort, path: target, method: "POST", headers, agent: false },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, data: Buffer.concat(chunks) }));
          res.on("error", reject);
        },
      );
      req.on("error", reject);
      req.end(body);
    });

  await direct.query("CREATE TABLE ts_delivery_log (id UInt64) ENGINE = MergeTree ORDER BY id");
  const seen: Array<{ key: string | undefined; status: number; replayed: string | string[] | undefined }> = [];
  const proxy = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const header = req.headers["idempotency-key"];
      const key = typeof header === "string" ? header : undefined;
      forward(req.url ?? "/", Buffer.concat(chunks), key).then(
        (up) => {
          seen.push({ key, status: up.status, replayed: up.headers["x-idempotency-replayed"] });
          if (seen.length === 1) {
            // The write committed upstream; drop the reply so the SDK retries.
            req.socket.destroy();
            return;
          }
          res.writeHead(up.status, {
            "Content-Type": up.headers["content-type"] ?? "application/json",
            "Content-Length": up.data.length,
          });
          res.end(up.data);
        },
        () => req.socket.destroy(),
      );
    });
  });
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", () => resolve()));
  const addr = proxy.address();
  assert.ok(addr !== null && typeof addr !== "string", "proxy address");
  const retrying = new TrajectClient({ baseUrl: `http://127.0.0.1:${addr.port}` });
  try {
    await retrying.query("INSERT INTO ts_delivery_log VALUES (7)");
  } finally {
    retrying.close();
    proxy.closeAllConnections();
    await new Promise<void>((resolve) => proxy.close(() => resolve()));
  }
  assert.equal(seen.length, 2, JSON.stringify(seen));
  assert.ok(seen[0].key, "the SDK must send an Idempotency-Key");
  assert.equal(seen[1].key, seen[0].key, "the retry must reuse the Idempotency-Key");
  assert.deepEqual(
    seen.map((s) => [s.status, s.replayed]),
    [[200, undefined], [200, "true"]],
  );
  const count = await direct.query("SELECT count(*) AS n FROM ts_delivery_log WHERE id = 7");
  assert.deepEqual(count.rows, [{ n: 1 }]);
}

async function main(): Promise<void> {
  const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../..");
  const binPath = path.join(repoRoot, "target/release/trajectdb");
  assert.ok(fs.existsSync(binPath), `release binary missing at ${binPath}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb_ts_e2e_"));
  const port = await getFreePort();
  const proc = spawn(binPath, ["serve", "--data", tmpDir, "--bind", `127.0.0.1:${port}`], {
    stdio: "ignore",
  });

  const client = new TrajectClient({ baseUrl: `http://127.0.0.1:${port}`, maxRetries: 2 });
  try {
    // Wait for server readiness
    let ready = false;
    for (let i = 0; i < 60; i++) {
      try {
        const h = await client.health();
        if (h.status === "ok") {
          ready = true;
          break;
        }
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    assert.ok(ready, "TrajectDB server did not become ready in time");

    const tid = newTraceId();
    await client.ingestSpan({
      trace_id: tid,
      name: "ts_agent_step",
      kind: "LLM",
      model: "claude-4-sonnet",
      user_id: "ts_user_1",
      input_tokens: 420,
      output_tokens: 180,
      cost_usd: 0.015,
      attributes: { "sdk.lang": "typescript", "botx.arm_temp_c": 38.4 },
    });

    await client.ingestOtlpJson({
      resourceSpans: [
        {
          scopeSpans: [
            {
              spans: [
                {
                  traceId: tid,
                  spanId: "0102030405060708",
                  name: "mcp.call",
                  startTimeUnixNano: "1700000000000000000",
                  endTimeUnixNano: "1700000000040000000",
                  attributes: [
                    { key: "mcp.server.name", value: { stringValue: "postgres" } },
                    { key: "mcp.tool.name", value: { stringValue: "query" } },
                  ],
                },
              ],
            },
          ],
        },
      ],
    });

    await client.flush();

    const qr = await client.query("SELECT model, COUNT(*) AS cnt FROM spans WHERE model = 'claude-4-sonnet' GROUP BY model");
    assert.equal(qr.rows.length, 1);
    assert.equal(qr.rows[0].model, "claude-4-sonnet");
    assert.equal(qr.rows[0].cnt, 1);

    // A repeated label arrives as positional array rows that keep both values.
    await client.query("CREATE TABLE p01 (id Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id");
    await client.query("INSERT INTO p01 VALUES (1,100,200),(2,300,400)");
    const dup = await client.query<unknown[]>("SELECT x AS dup, y AS dup FROM p01 ORDER BY id");
    assert.deepEqual(dup.columns, ["dup", "dup"]);
    assert.deepEqual(dup.rows, [[100, 200], [300, 400]]);

    const arrowBuf = await client.queryArrowIpc("SELECT trace_id, model FROM spans");
    assert.ok(arrowBuf.length > 64, "expected non-empty Arrow IPC stream");

    const pqBuf = await client.exportParquet("SELECT trace_id, model FROM spans");
    assert.equal(pqBuf.subarray(0, 4).toString("ascii"), "PAR1", "Parquet magic PAR1 missing");
    assert.equal(pqBuf.subarray(pqBuf.length - 4).toString("ascii"), "PAR1", "Parquet footer PAR1 missing");

    const mcpRes = await client.mcpCall("trajectdb_mcp_tool_analytics", { min_calls: 1, limit: 10 });
    assert.ok(stringifyJsonLossless(mcpRes).includes("postgres/query"), "MCP tool analytics missed postgres/query");

    await checkLostReplyRetry(port, client);
    await runRetryAndBatchSafetyTests();
    await runSdkHardeningTests();

    // Omitted fields on an update must be left to the server's merge rules.
    for (const Client of [TrajectClient, DistTrajectClient]) {
      const writer = new Client({ baseUrl: "http://127.0.0.1:" + port });
      try {
        const trace_id = newTraceId();
        const span_id = "ab".repeat(8);
        const span = { trace_id, span_id, name: "timed" };
        await writer.ingestSpan({ ...span, duration_ms: 1450 });
        const sql = "SELECT duration_ms, start_ns, end_ns, status FROM spans WHERE trace_id = '" + trace_id + "'";
        assert.equal(Number((await writer.query(sql)).rows[0].duration_ms), 1450);

        const start = 1766000000123456789n;
        await writer.ingestSpan({ ...span, start_ns: start, end_ns: start + 50n, status: "ERROR" });
        await writer.ingestSpan({ ...span, attributes: { reviewed: true } });
        const result = await writer.query(sql);
        assert.equal(result.rows.length, 1);
        assert.equal(result.rows[0].start_ns, start);
        assert.equal(result.rows[0].end_ns, start + 50n);
        assert.equal(result.rows[0].status, "ERROR");

        // A new span with a start and a latency keeps that latency instead of ending "now".
        const latencyTrace = newTraceId();
        await writer.ingestSpan({
          trace_id: latencyTrace,
          name: "timed_by_latency",
          start_ns: Date.now() * 1e6 - 60e9,
          latency_ms: 1450,
        });
        const byLatency = await writer.query(
          "SELECT duration_ms FROM spans WHERE trace_id = '" + latencyTrace + "'"
        );
        assert.equal(Number(byLatency.rows[0].duration_ms), 1450);
      } finally {
        writer.close();
      }
    }

    // Exact 64-bit integer write, read, and re-filter round-trip (ns timestamps + Int64/UInt64 extremes)
    const exactNs = 1766000000123456789n;
    const aboveSafe = 9007199254740993n;
    const i64Min = -9223372036854775808n;
    const i64Max = 9223372036854775807n;
    const nsTrace = newTraceId();
    await client.ingestSpan({
      trace_id: nsTrace,
      name: "exact_ns_span",
      kind: "TOOL",
      start_ns: exactNs,
      end_ns: exactNs + 50n,
    });
    const spanRead = await client.query(
      `SELECT start_ns, end_ns FROM spans WHERE trace_id = '${nsTrace}'`
    );
    assert.equal(spanRead.rows.length, 1);
    assert.equal(spanRead.rows[0].start_ns, exactNs);
    assert.equal(spanRead.rows[0].end_ns, exactNs + 50n);
    const spanRefilter = await client.query(
      `SELECT start_ns FROM spans WHERE trace_id = '${nsTrace}' AND start_ns = ${spanRead.rows[0].start_ns}`
    );
    assert.equal(spanRefilter.rows.length, 1);
    assert.equal(spanRefilter.rows[0].start_ns, exactNs);

    await client.query(
      "CREATE TABLE ts_int64_exact (id UInt64, s Int64, u UInt64) ENGINE = MergeTree ORDER BY id"
    );
    await client.query(
      `INSERT INTO ts_int64_exact VALUES ` +
        `(1, ${exactNs}, ${aboveSafe}), ` +
        `(2, ${i64Min}, ${i64Max}), ` +
        `(3, ${i64Max}, ${exactNs})`
    );
    const int64Rows = await client.query("SELECT id, s, u FROM ts_int64_exact ORDER BY id");
    assert.deepEqual(int64Rows.rows, [
      { id: 1, s: exactNs, u: aboveSafe },
      { id: 2, s: i64Min, u: i64Max },
      { id: 3, s: i64Max, u: exactNs },
    ]);
    for (const row of int64Rows.rows) {
      const refiltered = await client.query(
        `SELECT id, s, u FROM ts_int64_exact WHERE s = ${row.s} AND u = ${row.u}`
      );
      assert.deepEqual(refiltered.rows, [row]);
    }

    // Live-server UInt64 spatial 4D ingest/query round-trip above i64::MAX (src and dist)
    const distClient = new DistTrajectClient({
      baseUrl: `http://127.0.0.1:${port}`,
      maxRetries: 2,
    }) as unknown as TrajectClient;
    try {
      for (const c of [client, distClient]) {
        const spatialIngest = await c.ingestSpatial4d([
          {
            record_id: "18446744073709551615",
            timestamp_ns: "1766000000123456789",
            x: 1.0,
            y: 2.0,
            z: 3.0,
          },
          {
            record_id: 18446744073709551615n,
            timestamp_ns: 1766000000123456789n,
            x: 1.5,
            y: 2.5,
            z: 3.5,
          },
          {
            record_id: "+5",
            timestamp_ns: "+1766000000123456789",
            x: 2.0,
            y: 3.0,
            z: 4.0,
          },
        ]);
        assert.equal(spatialIngest.ingested, 3);

        const spatialStr = await c.querySpatial4d({
          min_xyz: [0, 0, 0],
          max_xyz: [5, 5, 5],
          t_start_ns: "+0",
          t_end_ns: "18446744073709551615",
        });
        assert.ok(Number(spatialStr.count) >= 3, `expected >= 3 spatial hits, got: ${stringifyJsonLossless(spatialStr)}`);

        const spatialBig = await c.querySpatial4d({
          min_xyz: [0, 0, 0],
          max_xyz: [5, 5, 5],
          t_start_ns: 0n,
          t_end_ns: 18446744073709551615n,
        });
        assert.ok(Number(spatialBig.count) >= 3, `expected >= 3 spatial hits, got: ${stringifyJsonLossless(spatialBig)}`);
      }
    } finally {
      distClient.close();
    }

    // Embedded vs HTTP row-shape parity (:memory: and directory): scalars, GROUP BY, repeated labels
    const embDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb_ts_emb_parity_"));
    try {
      for (const target of [":memory:", embDir]) {
        const emb = openEmbedded(target, { binaryPath: binPath });
        try {
          emb.ingestSpans([
            {
              trace_id: newTraceId(),
              name: "compat_emb_num",
              start_ns: Date.now() * 1_000_000,
            },
          ]);
          emb.query("CREATE TABLE p01 (id Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id");
          emb.query("INSERT INTO p01 VALUES (1,100,200),(2,300,400)");
          const httpScalar = await client.query("SELECT 1 AS n");
          const embScalar = emb.query("SELECT 1 AS n");
          assert.deepEqual(httpScalar.rows, [{ n: 1 }]);
          assert.deepEqual(embScalar.rows, [[1]]);

          const httpGroup = await client.query(
            "SELECT x, COUNT(*) AS cnt FROM p01 GROUP BY x ORDER BY x"
          );
          const embGroup = emb.query(
            "SELECT x, COUNT(*) AS cnt FROM p01 GROUP BY x ORDER BY x"
          );
          assert.deepEqual(httpGroup.rows, [
            { x: 100, cnt: 1 },
            { x: 300, cnt: 1 },
          ]);
          assert.deepEqual(embGroup.rows, [
            [100, 1],
            [300, 1],
          ]);

          const httpDup = await client.query<unknown[]>(
            "SELECT x AS dup, y AS dup FROM p01 ORDER BY id"
          );
          const embDup = emb.query<unknown[]>(
            "SELECT x AS dup, y AS dup FROM p01 ORDER BY id"
          );
          assert.deepEqual(embDup.rows, httpDup.rows);
        } finally {
          emb.close();
        }
      }
    } finally {
      fs.rmSync(embDir, { recursive: true, force: true });
    }

    console.log("TypeScript E2E SDK v0.3 test PASSED!");
  } finally {
    client.close();
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main()
  .then(async () => {
    // Run node:test embedded bundle suite after timing-sensitive HTTP retry tests
    // so synchronous CLI spawns do not stall mock-server timers.
    await import("../../tests/embedded_bundle.mts");
  })
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
