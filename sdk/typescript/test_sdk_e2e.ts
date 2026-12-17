import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { TrajectClient, newTraceId } from "./trajectdb.ts";
// Synchronous and evaluated first: it swaps TMPDIR while it runs (TRA-303).
import "./test_embedded_limits.ts";
import "../../tests/embedded_bundle.mts";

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

// TRA-302: after a lost reply the SDK retries with the same Idempotency-Key, and the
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

    // TRA-212: a repeated label arrives as positional array rows that keep both values.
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
    assert.ok(JSON.stringify(mcpRes).includes("postgres/query"), "MCP tool analytics missed postgres/query");

    await checkLostReplyRetry(port, client);

    console.log("TypeScript E2E SDK v0.3 test PASSED!");
  } finally {
    client.close();
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
