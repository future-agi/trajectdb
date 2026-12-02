import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { TrajectClient, newTraceId } from "./trajectdb.ts";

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

    const arrowBuf = await client.queryArrowIpc("SELECT trace_id, model FROM spans");
    assert.ok(arrowBuf.length > 64, "expected non-empty Arrow IPC stream");

    const pqBuf = await client.exportParquet("SELECT trace_id, model FROM spans");
    assert.equal(pqBuf.subarray(0, 4).toString("ascii"), "PAR1", "Parquet magic PAR1 missing");
    assert.equal(pqBuf.subarray(pqBuf.length - 4).toString("ascii"), "PAR1", "Parquet footer PAR1 missing");

    const mcpRes = await client.mcpCall("trajectdb_mcp_tool_analytics", { min_calls: 1, limit: 10 });
    assert.ok(JSON.stringify(mcpRes).includes("postgres/query"), "MCP tool analytics missed postgres/query");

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
