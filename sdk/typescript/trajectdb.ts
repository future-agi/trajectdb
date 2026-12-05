/**
 * TrajectDB v0.3 Zero-Dependency TypeScript / Node.js 18+ SDK.
 *
 * Features:
 * - Persistent HTTP/1.1 Keep-Alive agent (`http` / `https` built-in Node modules)
 * - Custom CA & mTLS client certificates (`caCertPem`, `clientCertPem`, `clientKeyPem`)
 * - Consistent `Authorization: Bearer <apiKey>` auth + automatic exponential backoff + jitter
 *   retries honoring `Retry-After` & `Idempotency-Key` on 429/502/503/504
 * - Native spans (10,000+ attributes), OTLP/JSON, Voice, BotX/Robotics, SQL/ATQL,
 *   streaming Arrow IPC (`/api/v1/flight/query`), and Zstd Parquet v2 export!
 */

import * as childProcess from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as os from "node:os";
import * as path from "node:path";
import { URL } from "node:url";

export interface TrajectClientOptions {
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  maxRetries?: number;
  backoffBaseMs?: number;
  caCertPath?: string;
  clientCertPath?: string;
  clientKeyPath?: string;
  rejectUnauthorized?: boolean;
}

export interface SpanPayload {
  trace_id: string;
  span_id?: string;
  parent_span_id?: string;
  user_id?: string;
  conversation_id?: string;
  session_id?: string;
  agent_name?: string;
  embodiment_id?: string;
  name: string;
  kind?: string;
  model?: string;
  tool_name?: string;
  start_ns?: number;
  end_ns?: number;
  status?: "OK" | "ERROR" | "UNSET";
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
  attributes?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface QueryResponse {
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  elapsed_ms?: number;
  [key: string]: unknown;
}

const RETRYABLE_STATUS = new Set([429, 502, 503, 504]);

export function newTraceId(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function newSpanId(): string {
  return crypto.randomBytes(8).toString("hex");
}

export class TrajectHttpError extends Error {
  readonly status: number;
  readonly body: string;
  readonly path: string;

  constructor(status: number, body: string, path: string) {
    super(`TrajectDB HTTP ${status} on ${path}: ${body}`);
    this.status = status;
    this.body = body;
    this.path = path;
    this.name = "TrajectHttpError";
  }
}

export class TrajectClient {
  private readonly url: URL;
  private readonly apiKey?: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly backoffBaseMs: number;
  private readonly httpAgent?: http.Agent;
  private readonly httpsAgent?: https.Agent;

  constructor(opts: TrajectClientOptions = {}) {
    this.url = new URL(opts.baseUrl ?? "http://127.0.0.1:4318");
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.maxRetries = Math.max(0, opts.maxRetries ?? 3);
    this.backoffBaseMs = Math.max(20, opts.backoffBaseMs ?? 200);

    if (this.url.protocol === "https:") {
      this.httpsAgent = new https.Agent({
        keepAlive: true,
        maxSockets: 16,
        ca: opts.caCertPath ? fs.readFileSync(opts.caCertPath) : undefined,
        cert: opts.clientCertPath ? fs.readFileSync(opts.clientCertPath) : undefined,
        key: opts.clientKeyPath ? fs.readFileSync(opts.clientKeyPath) : undefined,
        rejectUnauthorized: opts.rejectUnauthorized ?? true,
      });
    } else {
      this.httpAgent = new http.Agent({ keepAlive: true, maxSockets: 16 });
    }
  }

  close(): void {
    this.httpAgent?.destroy();
    this.httpsAgent?.destroy();
  }

  private async requestRaw(
    method: string,
    path: string,
    body?: Buffer | string | object
  ): Promise<{ status: number; headers: http.IncomingHttpHeaders; data: Buffer }> {
    const payload =
      body === undefined
        ? undefined
        : Buffer.isBuffer(body)
        ? body
        : typeof body === "string"
        ? Buffer.from(body, "utf8")
        : Buffer.from(JSON.stringify(body), "utf8");

    const idempotencyKey = method === "POST" ? crypto.randomUUID() : undefined;
    const basePath = this.url.pathname.replace(/\/$/, "");
    const targetPath = `${basePath}${path}`;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      try {
        const res = await new Promise<{
          status: number;
          headers: http.IncomingHttpHeaders;
          data: Buffer;
        }>((resolve, reject) => {
          const headers: Record<string, string | number> = {
            Connection: "keep-alive",
          };
          if (payload !== undefined) {
            headers["Content-Type"] = "application/json";
            headers["Content-Length"] = payload.length;
          }
          if (this.apiKey) {
            headers["Authorization"] = `Bearer ${this.apiKey}`;
          }
          if (idempotencyKey) {
            headers["Idempotency-Key"] = idempotencyKey;
          }
          const reqOpts: https.RequestOptions = {
            protocol: this.url.protocol,
            hostname: this.url.hostname,
            port: this.url.port || (this.url.protocol === "https:" ? 443 : 80),
            path: targetPath,
            method,
            headers,
            timeout: this.timeoutMs,
            agent: this.url.protocol === "https:" ? this.httpsAgent : this.httpAgent,
          };
          const transport = this.url.protocol === "https:" ? https : http;
          const req = transport.request(reqOpts, (resp) => {
            const chunks: Buffer[] = [];
            resp.on("data", (c: Buffer) => chunks.push(c));
            resp.on("end", () =>
              resolve({
                status: resp.statusCode ?? 500,
                headers: resp.headers,
                data: Buffer.concat(chunks),
              })
            );
          });
          req.on("timeout", () => req.destroy(new Error("TrajectDB request timeout")));
          req.on("error", reject);
          if (payload) req.write(payload);
          req.end();
        });

        if (RETRYABLE_STATUS.has(res.status) && attempt < this.maxRetries) {
          const retryAfter = Number(res.headers["retry-after"]);
          const delayMs = Number.isFinite(retryAfter) && retryAfter > 0
            ? Math.min(retryAfter * 1000, 10_000)
            : Math.min(10_000, this.backoffBaseMs * 2 ** attempt) * (0.5 + Math.random() * 0.5);
          await new Promise((r) => setTimeout(r, delayMs));
          continue;
        }
        if (res.status >= 400) {
          throw new TrajectHttpError(res.status, res.data.toString("utf8"), path);
        }
        return res;
      } catch (err) {
        if (err instanceof TrajectHttpError || attempt >= this.maxRetries) {
          throw err;
        }
        const delayMs = Math.min(10_000, this.backoffBaseMs * 2 ** attempt) * (0.5 + Math.random() * 0.5);
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
    throw new Error("TrajectDB request retries exhausted");
  }

  async health(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/health");
    return JSON.parse(r.data.toString("utf8"));
  }

  async ingestSpan(span: SpanPayload): Promise<Record<string, unknown>> {
    const nowNs = Date.now() * 1_000_000;
    const enriched: SpanPayload = {
      span_id: newSpanId(),
      start_ns: nowNs,
      end_ns: nowNs,
      status: "OK",
      ...span,
    };
    const r = await this.requestRaw("POST", "/api/v1/spans", enriched);
    return JSON.parse(r.data.toString("utf8"));
  }

  async ingestSpans(spans: SpanPayload[]): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/spans/batch", { spans });
    return JSON.parse(r.data.toString("utf8"));
  }

  async ingestOtlpJson(otlp: Record<string, unknown>): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/v1/traces", otlp);
    return JSON.parse(r.data.toString("utf8"));
  }

  async logVoiceSession(session: Record<string, unknown>): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/voice/sessions", session);
    return JSON.parse(r.data.toString("utf8"));
  }

  async logVoiceTurn(turn: Record<string, unknown>): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/voice/turns", turn);
    return JSON.parse(r.data.toString("utf8"));
  }

  async logSensorFrame(frame: Record<string, unknown>): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/robotics/frames", frame);
    return JSON.parse(r.data.toString("utf8"));
  }

  async query(sql: string): Promise<QueryResponse> {
    const r = await this.requestRaw("POST", "/api/v1/query", { query: sql });
    return JSON.parse(r.data.toString("utf8"));
  }

  async queryArrowIpc(sql: string): Promise<Buffer> {
    const r = await this.requestRaw("POST", "/api/v1/flight/query", { query: sql });
    return r.data;
  }

  async exportParquet(sql: string, outPath?: string): Promise<Buffer> {
    const r = await this.requestRaw("POST", "/api/v1/export/parquet", { sql });
    if (outPath) {
      fs.writeFileSync(outPath, r.data);
    }
    return r.data;
  }

  async flush(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/admin/flush", {});
    return JSON.parse(r.data.toString("utf8"));
  }

  async mcpCall(toolName: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/mcp", {
      jsonrpc: "2.0",
      id: crypto.randomUUID(),
      method: "tools/call",
      params: { name: toolName, arguments: args },
    });
    return JSON.parse(r.data.toString("utf8"));
  }
}

export interface EmbeddedDbOptions {
  /** Path to `trajectdb` CLI binary (defaults to `TRAJECTDB_BIN` or `trajectdb` on PATH). */
  binaryPath?: string;
}

/**
 * Zero-server embedded TrajectDB wrapper for Node.js/TypeScript ("SQLite for AI Agents").
 * Supports `":memory:"`, native directories, and single-file portable `.tdb` containers!
 */
export class EmbeddedTrajectDb {
  private readonly targetPath: string;
  private readonly isMemory: boolean;
  private readonly isSingleFile: boolean;
  private readonly workDir: string;
  private readonly bin: string;
  private closed = false;

  constructor(targetPath: string, opts: EmbeddedDbOptions = {}) {
    this.isMemory = targetPath.trim() === ":memory:";
    this.targetPath = this.isMemory ? ":memory:" : path.resolve(targetPath);
    this.isSingleFile = !this.isMemory && this.targetPath.toLowerCase().endsWith(".tdb");
    this.bin = opts.binaryPath ?? process.env.TRAJECTDB_BIN ?? "trajectdb";
    if (this.isMemory || this.isSingleFile) {
      this.workDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb-tdb-"));
      if (this.isSingleFile && fs.existsSync(this.targetPath)) {
        this.runCli(["unpack", this.targetPath, this.workDir]);
      }
    } else {
      this.workDir = this.targetPath;
      fs.mkdirSync(this.workDir, { recursive: true });
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error("EmbeddedTrajectDb handle is closed");
    }
  }

  private runCli(args: string[]): string {
    const res = childProcess.spawnSync(this.bin, args, {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
    if (res.error) {
      throw res.error;
    }
    if (res.status !== 0) {
      throw new Error(`trajectdb ${args[0]} failed: ${res.stderr || res.stdout}`);
    }
    return res.stdout;
  }

  ingestSpans(spans: SpanPayload[]): void {
    this.assertOpen();
    const tmp = path.join(os.tmpdir(), `tdb-ingest-${crypto.randomUUID()}.jsonl`);
    try {
      fs.writeFileSync(tmp, spans.map((s) => JSON.stringify(s)).join("\n") + "\n", "utf8");
      this.runCli(["ingest", "--data", this.workDir, "--file", tmp]);
    } finally {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    }
  }

  query(sql: string): QueryResponse {
    this.assertOpen();
    const out = this.runCli(["query", "--data", this.workDir, "--format", "json", sql]);
    return JSON.parse(out) as QueryResponse;
  }

  stats(): QueryResponse {
    return this.query("STATS");
  }

  save(): void {
    this.assertOpen();
    if (this.isSingleFile) {
      this.runCli(["pack", this.workDir, this.targetPath]);
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.isSingleFile) {
        this.runCli(["pack", this.workDir, this.targetPath]);
      }
    } finally {
      if ((this.isSingleFile || this.isMemory) && fs.existsSync(this.workDir)) {
        fs.rmSync(this.workDir, { recursive: true, force: true });
      }
    }
  }
}

export function openEmbedded(targetPath: string, opts?: EmbeddedDbOptions): EmbeddedTrajectDb {
  return new EmbeddedTrajectDb(targetPath, opts);
}
