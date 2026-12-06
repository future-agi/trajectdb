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

export interface MerklePiiScanOptions {
  tenant?: string;
  limit?: number;
}

export interface MerklePatternScanOptions {
  case_insensitive?: boolean;
  tenant?: string;
  limit?: number;
}

export interface MerkleBm25Options {
  top_k?: number;
  k1?: number;
  b?: number;
  tenant?: string;
}

export interface CausalForkOptions {
  min_support?: number;
  min_failure_lift?: number;
  min_chi2?: number;
  top_k?: number;
  only_positive_lift?: boolean;
  require_multi_child_fork?: boolean;
  tenant?: string;
}

export interface KvRoutingSimOptions {
  replicas?: number;
  input_usd_per_1m?: number;
  cached_input_usd_per_1m?: number;
  strip_dynamic_root_prefix?: boolean;
  max_context_turns?: number;
  max_load_imbalance?: number;
  monthly_scale_factor?: number;
  tenant?: string;
}

export interface CohortRetentionOptions {
  table: string;
  entity_col: string;
  bucket_col: string;
  where?: string;
}

export interface DriftAnalysisOptions {
  table: string;
  value_col: string;
  split_col: string;
  baseline: string | number | boolean;
  current: string | number | boolean;
  bins?: number;
  where?: string;
}

export interface ChangepointOptions {
  table: string;
  value_col: string;
  order_by?: string;
  drift_k?: number;
  threshold_h?: number;
  mad_window?: number;
  mad_z?: number;
  where?: string;
  limit?: number;
}

export interface CorrelationOptions {
  table: string;
  columns: string[];
  where?: string;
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

  // ── Factorized Merkle-DAG Query Algebra & Vectorized Analytics (v1.8.0) ────────────────────────

  async scanMerklePii(opts: MerklePiiScanOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {};
    if (opts.tenant !== undefined) body.tenant = opts.tenant;
    if (opts.limit !== undefined) body.limit = opts.limit;
    const r = await this.requestRaw("POST", "/api/v1/merkle/scan-pii", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async scanMerklePatterns(
    patterns: string[],
    opts: MerklePatternScanOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      patterns,
      case_insensitive: opts.case_insensitive ?? false,
    };
    if (opts.tenant !== undefined) body.tenant = opts.tenant;
    if (opts.limit !== undefined) body.limit = opts.limit;
    const r = await this.requestRaw("POST", "/api/v1/merkle/scan-patterns", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async searchMerkleBm25(
    query: string,
    opts: MerkleBm25Options = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      query,
      top_k: opts.top_k ?? 20,
    };
    if (opts.k1 !== undefined) body.k1 = opts.k1;
    if (opts.b !== undefined) body.b = opts.b;
    if (opts.tenant !== undefined) body.tenant = opts.tenant;
    const r = await this.requestRaw("POST", "/api/v1/merkle/bm25", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async discoverCausalForks(opts: CausalForkOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      min_support: opts.min_support ?? 5,
      top_k: opts.top_k ?? 20,
    };
    if (opts.min_failure_lift !== undefined) body.min_failure_lift = opts.min_failure_lift;
    if (opts.min_chi2 !== undefined) body.min_chi2 = opts.min_chi2;
    if (opts.only_positive_lift !== undefined) body.only_positive_lift = opts.only_positive_lift;
    if (opts.require_multi_child_fork !== undefined) {
      body.require_multi_child_fork = opts.require_multi_child_fork;
    }
    if (opts.tenant !== undefined) body.tenant = opts.tenant;
    const r = await this.requestRaw("POST", "/api/v1/merkle/causal-forks", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async simulateKvRouting(opts: KvRoutingSimOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      replicas: opts.replicas ?? 8,
      input_usd_per_1m: opts.input_usd_per_1m ?? 3.0,
      cached_input_usd_per_1m: opts.cached_input_usd_per_1m ?? 0.3,
      strip_dynamic_root_prefix: opts.strip_dynamic_root_prefix ?? true,
    };
    if (opts.max_context_turns !== undefined) body.max_context_turns = opts.max_context_turns;
    if (opts.max_load_imbalance !== undefined) body.max_load_imbalance = opts.max_load_imbalance;
    if (opts.monthly_scale_factor !== undefined) body.monthly_scale_factor = opts.monthly_scale_factor;
    if (opts.tenant !== undefined) body.tenant = opts.tenant;
    const r = await this.requestRaw("POST", "/api/v1/merkle/simulate-kv", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async analyzeCohortRetention(opts: CohortRetentionOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      table: opts.table,
      entity_col: opts.entity_col,
      bucket_col: opts.bucket_col,
    };
    if (opts.where !== undefined) body.where = opts.where;
    const r = await this.requestRaw("POST", "/api/v1/analytics/cohort-retention", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async analyzeDrift(opts: DriftAnalysisOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      table: opts.table,
      value_col: opts.value_col,
      split_col: opts.split_col,
      baseline: opts.baseline,
      current: opts.current,
      bins: opts.bins ?? 20,
    };
    if (opts.where !== undefined) body.where = opts.where;
    const r = await this.requestRaw("POST", "/api/v1/analytics/drift", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async detectChangepoints(opts: ChangepointOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      table: opts.table,
      value_col: opts.value_col,
      drift_k: opts.drift_k ?? 0.5,
      threshold_h: opts.threshold_h ?? 5.0,
    };
    if (opts.order_by !== undefined) body.order_by = opts.order_by;
    if (opts.mad_window !== undefined) body.mad_window = opts.mad_window;
    if (opts.mad_z !== undefined) body.mad_z = opts.mad_z;
    if (opts.where !== undefined) body.where = opts.where;
    if (opts.limit !== undefined) body.limit = opts.limit;
    const r = await this.requestRaw("POST", "/api/v1/analytics/changepoints", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async analyzeCorrelation(opts: CorrelationOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      table: opts.table,
      columns: opts.columns,
    };
    if (opts.where !== undefined) body.where = opts.where;
    const r = await this.requestRaw("POST", "/api/v1/analytics/correlation", body);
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
