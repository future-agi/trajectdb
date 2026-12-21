/**
 * TrajectDB v0.3 Zero-Dependency TypeScript / Node.js 20+ SDK.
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

/**
 * Validate and percent-encode a single dynamic URL path segment.
 * Rejects empty strings, dot-traversal segments ('.', '..'), and ASCII control characters.
 */
function encodePathSegment(value: string, label = "path segment"): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (value === "." || value === "..") {
    throw new Error(`invalid ${label}: path traversal segments ('.', '..') are forbidden`);
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`invalid ${label}: control characters are forbidden`);
    }
  }
  return encodeURIComponent(value);
}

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

/**
 * One `/api/v1/query` row in either shape the server sends: an object keyed by column label
 * while every label in `columns` is distinct, or a positional array (one value per `columns`
 * entry, in order) when a label repeats, such as `SELECT a.id, b.id` from a JOIN.
 */
export type QueryRow = Record<string, unknown> | unknown[];

/**
 * `rows` holds objects keyed by label while labels are distinct. When `columns` repeats a
 * label, every row is a positional array instead, because an object cannot hold two values
 * under one key. Request `client.query<QueryRow>(sql)` (or `<unknown[]>`) for SQL that can
 * repeat a label, and test rows with `Array.isArray` before reading them by name.
 */
export interface QueryResponse<Row = Record<string, unknown>> {
  columns: string[];
  rows: Row[];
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

export interface CompactionEdgePayload {
  trace_id: string;
  tenant_id?: string;
  compaction_seq: number;
  pre_compaction_head: string;
  compacted_turn_hashes: string[];
  summary_node_hash: string;
  post_compaction_first_hash?: string | null;
  pre_tokens?: number;
  summary_tokens?: number;
  timestamp_ns?: number;
  strategy?: string;
  metadata?: Record<string, string>;
}

export interface RecordCompactionOptions {
  trace_head?: string;
  tenant_id?: string;
}

export interface RehydrateTrajectoryOptions {
  mode?: "exact_llm" | "full_lossless" | "at_turn" | string;
  turn?: number;
  tenant_id?: string;
}

export interface CreateBranchOptions {
  parent?: string;
  description?: string;
  tenant_id?: string;
}

export interface MergeBranchOptions {
  policy?: "fail" | "source_wins" | "target_wins";
  tenant_id?: string;
}

export interface DropOptions {
  tenant_id?: string;
  if_exists?: boolean;
}

export interface CreateContinuousAlertOptions {
  metric?: string;
  threshold?: number;
  severity?: "INFO" | "WARNING" | "CRITICAL" | string;
  cooldown_ms?: number;
  webhook_url?: string;
  sink?: Record<string, unknown>;
  tenant_id?: string;
  enabled?: boolean;
  if_not_exists?: boolean;
}

export interface AlertHistoryOptions {
  limit?: number;
  since_seq?: number;
  tenant_id?: string;
}

export interface IngestMcapOptions {
  master_channel?: string;
  max_skew_ns?: number;
  tenant_id?: string;
  raw?: boolean;
}

export interface MineScenariosOptions {
  ttc_below?: number;
  disengagement?: boolean;
  hard_brake_g?: number;
  steering_torque_spike?: number;
  voice_barge_in_latency_above_ms?: number;
  predicates?: Record<string, unknown>[];
  match_mode?: "any" | "all";
  spatial?: Record<string, unknown>;
  embedding?: Record<string, unknown>;
  pre_window_ms?: number;
  post_window_ms?: number;
  limit?: number;
  tenant_id?: string;
}

export interface FlightTriggerPolicyOptions {
  version?: number;
  policy_hash?: string;
  fleet_signature?: string;
}

export interface DlpackExportOptions {
  tenant_id?: string;
  rank?: number;
  world_size?: number;
  batch_size?: number;
  seed?: number;
}

export interface IngestVideoTrackOptions {
  rig_id?: string;
  codec?: "h264" | "h265" | "av1" | string;
  frame_timestamps_ns?: (number | string)[];
  tenant_id?: string;
}

export interface SliceVideoOptions {
  format?: "mp4" | "annexb" | string;
  tenant_id?: string;
}

export interface Spatial4dBBoxInput {
  min?: [number, number, number];
  max?: [number, number, number];
  min_xyz?: [number, number, number];
  max_xyz?: [number, number, number];
}

export interface Spatial4dEntryInput {
  record_id: number | string;
  timestamp_ns: number | string;
  lat?: number;
  lon?: number;
  alt_m?: number;
  x?: number;
  y?: number;
  z?: number;
  class_id?: number;
  bbox?: Spatial4dBBoxInput;
}

export interface QuerySpatial4dOptions {
  lat?: number;
  lon?: number;
  radius_m?: number;
  min_xyz?: [number, number, number];
  max_xyz?: [number, number, number];
  t_start_ns?: number | string;
  t_end_ns?: number | string;
  limit?: number;
  tenant_id?: string;
}

export interface TrainingPriorityUpdate {
  sample_id: string | number;
  priority: number;
}

export interface UpdateTrainingPrioritiesOptions {
  updates?: TrainingPriorityUpdate[];
  sample_ids?: (string | number)[];
  priorities?: number[];
  tenant_id?: string;
}

export interface SamplePerBatchOptions {
  batch_size?: number;
  beta?: number;
  seed?: number;
  tenant_id?: string;
}

export interface StreamGrpoBatchesOptions {
  rank?: number;
  world_size?: number;
  batch_size?: number;
  epoch?: number;
  seed?: number;
  min_group_size?: number;
  min_policy_version?: number;
  skip_zero_variance?: boolean;
  cursor_token?: string;
  format?: "json" | "tdbdl1" | string;
  tenant_id?: string;
}

export interface IcebergSetRefOptions {
  ref_type?: "branch" | "tag" | string;
  min_snapshots_to_keep?: number;
  max_ref_age_ms?: number;
}

export interface CreateRollupViewOptions {
  bucket_secs?: number;
  time_bucket_ns?: number | string;
  group_by?: string[];
  metrics: (string | Record<string, unknown>)[];
  where_filters?: Record<string, unknown>[];
  max_groups?: number;
  tenant_id?: string;
  if_not_exists?: boolean;
}

export interface QueryRollupViewOptions {
  start_ns?: number | string;
  end_ns?: number | string;
  tenant_id?: string;
}

export interface RegisterStreamSourceOptions {
  tenant_id?: string;
  org_id?: string;
  payload_format?: "auto" | "json" | "otlp_json" | "otlp_protobuf" | string;
  enabled?: boolean;
}

export interface RegisterCdcSinkOptions {
  tenant_id?: string;
  batch_size?: number;
  enabled?: boolean;
}

export interface SetGeoResidencyPolicyOptions {
  mode?: "strict_pinned" | "active_active" | string;
  allowed_regions?: string[];
  replica_regions?: string[];
  compliance_tags?: string[];
  require_tls?: boolean;
}

export interface CreateExternalTableOptions {
  tenant_id?: string;
  if_not_exists?: boolean;
  properties?: Record<string, string>;
}

export interface ExternalLakeTimeTravel {
  snapshot_id?: number | string | bigint;
  ref_name?: string;
  as_of_timestamp_ms?: number | string | bigint;
}

export interface QueryExternalLakeOptions {
  table_name?: string;
  format?: "parquet" | "iceberg" | string;
  location?: string;
  projection?: string[];
  limit?: number;
  time_travel?: ExternalLakeTimeTravel;
  snapshot_id?: number | string | bigint;
  ref_name?: string;
  as_of_timestamp_ms?: number | string | bigint;
  tenant_id?: string;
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
    body?: Buffer | string | object,
    contentType?: string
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
            headers["Content-Type"] = contentType ?? "application/json";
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

  async query<Row = Record<string, unknown>>(sql: string): Promise<QueryResponse<Row>> {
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

  // ── v1.9.0 Compaction DAG, Post-Quantum Proofs, CoW Branching, Alerts, Robotics & DLPack ──

  async recordCompaction(
    edge: CompactionEdgePayload,
    opts: RecordCompactionOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { edge };
    if (opts.trace_head !== undefined) body.trace_head = opts.trace_head;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/compaction/record", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async rehydrateTrajectory(
    traceId: string,
    opts: RehydrateTrajectoryOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      trace_id: traceId,
      mode: opts.mode ?? "exact_llm",
    };
    if (opts.turn !== undefined) body.turn = opts.turn;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/compaction/rehydrate", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async analyzeCompaction(
    traceId: string,
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { trace_id: traceId };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/compaction/analyze", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async proveTrace(traceId: string, tenantId?: string): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { trace_id: traceId };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/security/prove/trace", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async proveErasure(keyName: string): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/security/prove/erasure", {
      key_name: keyName,
    });
    return JSON.parse(r.data.toString("utf8"));
  }

  async verifyProof(proof: Record<string, unknown> | string): Promise<Record<string, unknown>> {
    const body = typeof proof === "string" ? { proof_json: proof } : { proof };
    const r = await this.requestRaw("POST", "/api/v1/security/verify-proof", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async createBranch(
    name: string,
    opts: CreateBranchOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      description: opts.description ?? "",
    };
    if (opts.parent !== undefined) body.parent = opts.parent;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/branches", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listBranches(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/branches${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async diffBranches(
    base: string,
    target: string,
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { base, target };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/branches/diff", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async mergeBranch(
    source: string,
    target: string,
    opts: MergeBranchOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      source,
      target,
      policy: opts.policy ?? "fail",
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/branches/merge", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async dropBranch(name: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      if_exists: opts.if_exists ?? false,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/branches/drop", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async createContinuousAlert(
    name: string,
    condition: string | Record<string, unknown>,
    opts: CreateContinuousAlertOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      metric: opts.metric ?? "latency_ms",
      condition,
      threshold: opts.threshold ?? 0.0,
      severity: opts.severity ?? "WARNING",
      cooldown_ms: opts.cooldown_ms ?? 0,
      enabled: opts.enabled ?? true,
      if_not_exists: opts.if_not_exists ?? false,
    };
    if (opts.webhook_url !== undefined) body.webhook_url = opts.webhook_url;
    if (opts.sink !== undefined) body.sink = opts.sink;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/alerts", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listContinuousAlerts(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/alerts${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async dropContinuousAlert(
    name: string,
    opts: DropOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      if_exists: opts.if_exists ?? false,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/alerts/drop", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async alertHistory(opts: AlertHistoryOptions = {}): Promise<Record<string, unknown>> {
    const params: string[] = [`limit=${opts.limit ?? 100}`];
    if (opts.since_seq !== undefined && opts.since_seq > 0) {
      params.push(`since_seq=${opts.since_seq}`);
    }
    if (opts.tenant_id !== undefined) {
      params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    }
    const r = await this.requestRaw("GET", `/api/v1/alerts/history?${params.join("&")}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async streamAlerts(opts: AlertHistoryOptions = {}): Promise<Record<string, unknown>[]> {
    const params: string[] = [`limit=${opts.limit ?? 100}`];
    if (opts.since_seq !== undefined && opts.since_seq > 0) {
      params.push(`since_seq=${opts.since_seq}`);
    }
    if (opts.tenant_id !== undefined) {
      params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    }
    const r = await this.requestRaw("GET", `/api/v1/alerts/stream?${params.join("&")}`);
    const events: Record<string, unknown>[] = [];
    for (const line of r.data.toString("utf8").split(/\r?\n/)) {
      if (line.startsWith("data: ")) {
        const payload = line.slice(6).trim();
        if (payload.length > 0) {
          events.push(JSON.parse(payload));
        }
      }
    }
    return events;
  }

  async ingestMcap(
    mcapBytes: Buffer | Uint8Array,
    opts: IngestMcapOptions = {}
  ): Promise<Record<string, unknown>> {
    const buf = Buffer.isBuffer(mcapBytes) ? mcapBytes : Buffer.from(mcapBytes);
    if (opts.raw) {
      const params: string[] = [`max_skew_ns=${opts.max_skew_ns ?? 50_000_000}`];
      if (opts.master_channel !== undefined) {
        params.push(`master_channel=${encodeURIComponent(opts.master_channel)}`);
      }
      if (opts.tenant_id !== undefined) {
        params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
      }
      const r = await this.requestRaw(
        "POST",
        `/api/v1/robotics/mcap?${params.join("&")}`,
        buf,
        "application/octet-stream"
      );
      return JSON.parse(r.data.toString("utf8"));
    }
    const body: Record<string, unknown> = {
      mcap_base64: buf.toString("base64"),
      max_skew_ns: opts.max_skew_ns ?? 50_000_000,
    };
    if (opts.master_channel !== undefined) body.master_channel = opts.master_channel;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/mcap", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async mineScenarios(opts: MineScenariosOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      match_mode: opts.match_mode ?? "any",
      pre_window_ms: opts.pre_window_ms ?? 5_000,
      post_window_ms: opts.post_window_ms ?? 5_000,
    };
    if (opts.ttc_below !== undefined) body.ttc_below = opts.ttc_below;
    if (opts.disengagement !== undefined) body.disengagement = opts.disengagement;
    if (opts.hard_brake_g !== undefined) body.hard_brake_g = opts.hard_brake_g;
    if (opts.steering_torque_spike !== undefined) {
      body.steering_torque_spike = opts.steering_torque_spike;
    }
    if (opts.voice_barge_in_latency_above_ms !== undefined) {
      body.voice_barge_in_latency_above_ms = opts.voice_barge_in_latency_above_ms;
    }
    if (opts.predicates !== undefined) body.predicates = opts.predicates;
    if (opts.spatial !== undefined) body.spatial = opts.spatial;
    if (opts.embedding !== undefined) body.embedding = opts.embedding;
    if (opts.limit !== undefined) body.limit = opts.limit;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/scenarios/mine", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async deployFlightTriggerPolicy(
    policyId: string,
    rules: Record<string, unknown>[],
    opts: FlightTriggerPolicyOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      policy_id: policyId,
      version: opts.version ?? 1,
      rules,
    };
    if (opts.policy_hash !== undefined) body.policy_hash = opts.policy_hash;
    if (opts.fleet_signature !== undefined) body.fleet_signature = opts.fleet_signature;
    const r = await this.requestRaw("POST", "/api/v1/robotics/flight-recorder/policy", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listFlightTriggerPolicies(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/robotics/flight-recorder/policies");
    return JSON.parse(r.data.toString("utf8"));
  }

  async exportRlvrDlpackShm(
    ringPath: string,
    opts: DlpackExportOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      ring_path: ringPath,
      rank: opts.rank ?? 0,
      world_size: opts.world_size ?? 1,
      batch_size: opts.batch_size ?? 32,
      seed: opts.seed ?? 42,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/training/dlpack/export", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  // v1.10.0 Post-Quantum Attestation, Multi-Cam Video GOP, 4D Spatial, Live PER/GRPO & Iceberg v2 Refs

  async getAttestationPublicKey(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/security/attestation-key");
    return JSON.parse(r.data.toString("utf8"));
  }

  async ingestVideoTrack(
    trackId: string,
    cameraName: string,
    rawData: Buffer | Uint8Array | string,
    opts: IngestVideoTrackOptions = {}
  ): Promise<Record<string, unknown>> {
    const raw_b64 =
      typeof rawData === "string"
        ? rawData
        : (Buffer.isBuffer(rawData) ? rawData : Buffer.from(rawData)).toString("base64");
    const body: Record<string, unknown> = {
      track_id: trackId,
      camera_name: cameraName,
      codec: opts.codec ?? "h264",
      raw_b64,
    };
    if (opts.rig_id !== undefined) body.rig_id = opts.rig_id;
    if (opts.frame_timestamps_ns !== undefined) body.frame_timestamps_ns = opts.frame_timestamps_ns;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/video/ingest", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async sliceVideo(
    trackOrRig: string,
    startNs: number | string,
    endNs: number | string,
    opts: SliceVideoOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      track_or_rig: trackOrRig,
      start_ns: startNs,
      end_ns: endNs,
      format: opts.format ?? "mp4",
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/video/slice", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async ingestSpatial4d(
    entries: Spatial4dEntryInput[],
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { entries };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/robotics/spatial/ingest", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async querySpatial4d(opts: QuerySpatial4dOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      t_start_ns: opts.t_start_ns ?? 0,
      limit: opts.limit ?? 100,
    };
    if (opts.t_end_ns !== undefined) body.t_end_ns = opts.t_end_ns;
    if (opts.lat !== undefined) body.lat = opts.lat;
    if (opts.lon !== undefined) body.lon = opts.lon;
    if (opts.radius_m !== undefined) body.radius_m = opts.radius_m;
    if (opts.min_xyz !== undefined) body.min_xyz = opts.min_xyz;
    if (opts.max_xyz !== undefined) body.max_xyz = opts.max_xyz;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/spatial/query", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async updateTrainingPriorities(
    updatesOrOpts: TrainingPriorityUpdate[] | UpdateTrainingPrioritiesOptions,
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = Array.isArray(updatesOrOpts)
      ? { updates: updatesOrOpts }
      : { ...updatesOrOpts };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/training/per/priorities", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async samplePerBatch(opts: SamplePerBatchOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      batch_size: opts.batch_size ?? 32,
      beta: opts.beta ?? 0.4,
      seed: opts.seed ?? 42,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/training/per/sample", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async streamGrpoBatches(opts: StreamGrpoBatchesOptions = {}): Promise<Record<string, unknown>> {
    const fmt = (opts.format ?? "json").trim().toLowerCase();
    const body: Record<string, unknown> = {
      rank: opts.rank ?? 0,
      world_size: opts.world_size ?? 1,
      batch_size: opts.batch_size ?? 4,
      epoch: opts.epoch ?? 0,
      seed: opts.seed ?? 42,
      min_group_size: opts.min_group_size ?? 2,
      min_policy_version: opts.min_policy_version ?? 0,
      skip_zero_variance: opts.skip_zero_variance ?? true,
      format: fmt,
    };
    if (opts.cursor_token !== undefined) body.cursor_token = opts.cursor_token;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/training/grpo/stream", body);
    if (fmt === "tdbdl1" || fmt === "binary" || fmt === "dlpack") {
      const curHdr = r.headers["x-trajectdb-cursor"];
      const cursor_token = Array.isArray(curHdr) ? curHdr[0] : (curHdr ?? null);
      const bcHdr = r.headers["x-trajectdb-batch-count"];
      const batch_count = Number(Array.isArray(bcHdr) ? bcHdr[0] : (bcHdr ?? 0)) || 0;
      return {
        format: "tdbdl1",
        data: r.data,
        cursor_token,
        batch_count,
      };
    }
    return JSON.parse(r.data.toString("utf8"));
  }

  async trainingStreamStats(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/training/stream/stats${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async icebergSetRef(
    namespace: string,
    table: string,
    refName: string,
    snapshotId: number | string,
    opts: IcebergSetRefOptions = {}
  ): Promise<Record<string, unknown>> {
    const nsEnc = encodePathSegment(namespace, "namespace");
    const tblEnc = encodePathSegment(table, "table");
    const body: Record<string, unknown> = {
      ref_name: refName,
      ref_type: opts.ref_type ?? "branch",
      snapshot_id: snapshotId,
    };
    if (opts.min_snapshots_to_keep !== undefined) {
      body.min_snapshots_to_keep = opts.min_snapshots_to_keep;
    }
    if (opts.max_ref_age_ms !== undefined) {
      body.max_ref_age_ms = opts.max_ref_age_ms;
    }
    const r = await this.requestRaw(
      "POST",
      `/api/v1/iceberg/v1/namespaces/${nsEnc}/tables/${tblEnc}/refs`,
      body
    );
    return JSON.parse(r.data.toString("utf8"));
  }

  async icebergRemoveRef(
    namespace: string,
    table: string,
    refName: string
  ): Promise<Record<string, unknown>> {
    const nsEnc = encodePathSegment(namespace, "namespace");
    const tblEnc = encodePathSegment(table, "table");
    const refEnc = encodeURIComponent(refName);
    const r = await this.requestRaw(
      "DELETE",
      `/api/v1/iceberg/v1/namespaces/${nsEnc}/tables/${tblEnc}/refs?ref=${refEnc}`
    );
    return JSON.parse(r.data.toString("utf8"));
  }

  // v1.11.0 Compliance POST, Incremental Rollup MVs, Streaming Sources & CDC Sinks, Geo-Residency & External Lakehouse

  async verifyCompliance(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/security/compliance-report");
    return JSON.parse(r.data.toString("utf8"));
  }

  async createRollupView(
    name: string,
    opts: CreateRollupViewOptions
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      group_by: opts.group_by ?? [],
      metrics: opts.metrics,
      if_not_exists: opts.if_not_exists ?? false,
    };
    if (opts.bucket_secs !== undefined) body.bucket_secs = opts.bucket_secs;
    if (opts.time_bucket_ns !== undefined) body.time_bucket_ns = opts.time_bucket_ns;
    if (opts.where_filters !== undefined) body.where_filters = opts.where_filters;
    if (opts.max_groups !== undefined) body.max_groups = opts.max_groups;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/streaming/rollups", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listRollupViews(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/rollups${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async queryRollupView(
    name: string,
    opts: QueryRollupViewOptions = {}
  ): Promise<Record<string, unknown>> {
    const nameEnc = encodePathSegment(name, "rollup view name");
    const params: string[] = [];
    if (opts.start_ns !== undefined) params.push(`start_ns=${encodeURIComponent(String(opts.start_ns))}`);
    if (opts.end_ns !== undefined) params.push(`end_ns=${encodeURIComponent(String(opts.end_ns))}`);
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/rollups/${nameEnc}/query${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async dropRollupView(name: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const nameEnc = encodePathSegment(name, "rollup view name");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("DELETE", `/api/v1/streaming/rollups/${nameEnc}${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listStreamSources(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/sources${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async registerStreamSource(
    sourceId: string,
    kind: Record<string, unknown>,
    opts: RegisterStreamSourceOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      source_id: sourceId,
      kind,
      payload_format: opts.payload_format ?? "auto",
      enabled: opts.enabled ?? true,
    };
    if (opts.tenant_id !== undefined && opts.tenant_id !== "") body.tenant_id = opts.tenant_id;
    if (opts.org_id !== undefined) body.org_id = opts.org_id;
    const r = await this.requestRaw("POST", "/api/v1/streaming/sources", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async dropStreamSource(
    sourceId: string,
    opts: DropOptions = {}
  ): Promise<Record<string, unknown>> {
    const idEnc = encodePathSegment(sourceId, "sourceId");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("DELETE", `/api/v1/streaming/sources/${idEnc}${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listCdcSinks(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/cdc-sinks${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async registerCdcSink(
    sinkId: string,
    target: Record<string, unknown>,
    opts: RegisterCdcSinkOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      sink_id: sinkId,
      target,
      batch_size: opts.batch_size ?? 100,
      enabled: opts.enabled ?? true,
    };
    if (opts.tenant_id !== undefined && opts.tenant_id !== "") body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/streaming/cdc-sinks", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async dropCdcSink(sinkId: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const idEnc = encodePathSegment(sinkId, "sinkId");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("DELETE", `/api/v1/streaming/cdc-sinks/${idEnc}${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async cdcSinkStats(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/streaming/cdc-sinks/stats");
    return JSON.parse(r.data.toString("utf8"));
  }

  async setGeoResidencyPolicy(
    tenantId: string,
    homeRegion: string,
    opts: SetGeoResidencyPolicyOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      tenant_id: tenantId,
      home_region: homeRegion,
      require_tls: opts.require_tls ?? false,
    };
    if (opts.mode !== undefined) body.mode = opts.mode;
    if (opts.allowed_regions !== undefined) body.allowed_regions = opts.allowed_regions;
    if (opts.replica_regions !== undefined) body.replica_regions = opts.replica_regions;
    if (opts.compliance_tags !== undefined) body.compliance_tags = opts.compliance_tags;
    const r = await this.requestRaw("POST", "/api/v1/cluster/geo/policies", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listGeoResidencyPolicies(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/cluster/geo/policies");
    return JSON.parse(r.data.toString("utf8"));
  }

  async deleteGeoResidencyPolicy(
    tenantId: string,
    opts: { if_exists?: boolean } = {}
  ): Promise<Record<string, unknown>> {
    const tEnc = encodePathSegment(tenantId, "tenantId");
    const qs = opts.if_exists ? "?if_exists=true" : "";
    const r = await this.requestRaw("DELETE", `/api/v1/cluster/geo/policies/${tEnc}${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async geoReplicationStatus(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/cluster/geo/status");
    return JSON.parse(r.data.toString("utf8"));
  }

  async createExternalTable(
    name: string,
    format: string,
    location: string,
    opts: CreateExternalTableOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      format,
      location,
      if_not_exists: opts.if_not_exists ?? false,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    if (opts.properties !== undefined) body.properties = opts.properties;
    const r = await this.requestRaw("POST", "/api/v1/lake/external-tables", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async listExternalTables(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/lake/external-tables${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  async queryExternalLake(opts: QueryExternalLakeOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {};
    if (opts.table_name !== undefined) body.table_name = opts.table_name;
    if (opts.format !== undefined) body.format = opts.format;
    if (opts.location !== undefined) body.location = opts.location;
    if (opts.projection !== undefined) body.projection = opts.projection;
    if (opts.limit !== undefined) body.limit = opts.limit;
    if (opts.time_travel !== undefined) {
      const tt: Record<string, unknown> = {};
      if (opts.time_travel.snapshot_id !== undefined) {
        tt.snapshot_id = typeof opts.time_travel.snapshot_id === "bigint"
          ? opts.time_travel.snapshot_id.toString()
          : opts.time_travel.snapshot_id;
      }
      if (opts.time_travel.ref_name !== undefined) tt.ref_name = opts.time_travel.ref_name;
      if (opts.time_travel.as_of_timestamp_ms !== undefined) {
        tt.as_of_timestamp_ms = typeof opts.time_travel.as_of_timestamp_ms === "bigint"
          ? opts.time_travel.as_of_timestamp_ms.toString()
          : opts.time_travel.as_of_timestamp_ms;
      }
      if (Object.keys(tt).length > 0) body.time_travel = tt;
    } else {
      const tt: Record<string, unknown> = {};
      if (opts.snapshot_id !== undefined) {
        tt.snapshot_id = typeof opts.snapshot_id === "bigint"
          ? opts.snapshot_id.toString()
          : opts.snapshot_id;
      }
      if (opts.ref_name !== undefined) tt.ref_name = opts.ref_name;
      if (opts.as_of_timestamp_ms !== undefined) {
        tt.as_of_timestamp_ms = typeof opts.as_of_timestamp_ms === "bigint"
          ? opts.as_of_timestamp_ms.toString()
          : opts.as_of_timestamp_ms;
      }
      if (Object.keys(tt).length > 0) body.time_travel = tt;
    }
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/lake/query", body);
    return JSON.parse(r.data.toString("utf8"));
  }

  async dropExternalTable(name: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const nameEnc = encodePathSegment(name, "external table name");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("DELETE", `/api/v1/lake/external-tables/${nameEnc}${qs}`);
    return JSON.parse(r.data.toString("utf8"));
  }

  // Snake-case ergonomic aliases matching Python SDK method names
  record_compaction = this.recordCompaction.bind(this);
  rehydrate_trajectory = this.rehydrateTrajectory.bind(this);
  analyze_compaction = this.analyzeCompaction.bind(this);
  prove_trace = this.proveTrace.bind(this);
  prove_erasure = this.proveErasure.bind(this);
  verify_proof = this.verifyProof.bind(this);
  create_branch = this.createBranch.bind(this);
  list_branches = this.listBranches.bind(this);
  diff_branches = this.diffBranches.bind(this);
  merge_branch = this.mergeBranch.bind(this);
  drop_branch = this.dropBranch.bind(this);
  create_continuous_alert = this.createContinuousAlert.bind(this);
  list_continuous_alerts = this.listContinuousAlerts.bind(this);
  drop_continuous_alert = this.dropContinuousAlert.bind(this);
  alert_history = this.alertHistory.bind(this);
  stream_alerts = this.streamAlerts.bind(this);
  ingest_mcap = this.ingestMcap.bind(this);
  mine_scenarios = this.mineScenarios.bind(this);
  deploy_flight_trigger_policy = this.deployFlightTriggerPolicy.bind(this);
  list_flight_trigger_policies = this.listFlightTriggerPolicies.bind(this);
  export_rlvr_dlpack_shm = this.exportRlvrDlpackShm.bind(this);
  get_attestation_public_key = this.getAttestationPublicKey.bind(this);
  ingest_video_track = this.ingestVideoTrack.bind(this);
  slice_video = this.sliceVideo.bind(this);
  ingest_spatial_4d = this.ingestSpatial4d.bind(this);
  query_spatial_4d = this.querySpatial4d.bind(this);
  update_training_priorities = this.updateTrainingPriorities.bind(this);
  sample_per_batch = this.samplePerBatch.bind(this);
  stream_grpo_batches = this.streamGrpoBatches.bind(this);
  training_stream_stats = this.trainingStreamStats.bind(this);
  iceberg_set_ref = this.icebergSetRef.bind(this);
  iceberg_remove_ref = this.icebergRemoveRef.bind(this);
  verify_compliance = this.verifyCompliance.bind(this);
  create_rollup_view = this.createRollupView.bind(this);
  list_rollup_views = this.listRollupViews.bind(this);
  query_rollup_view = this.queryRollupView.bind(this);
  drop_rollup_view = this.dropRollupView.bind(this);
  list_stream_sources = this.listStreamSources.bind(this);
  register_stream_source = this.registerStreamSource.bind(this);
  drop_stream_source = this.dropStreamSource.bind(this);
  list_cdc_sinks = this.listCdcSinks.bind(this);
  register_cdc_sink = this.registerCdcSink.bind(this);
  drop_cdc_sink = this.dropCdcSink.bind(this);
  cdc_sink_stats = this.cdcSinkStats.bind(this);
  set_geo_residency_policy = this.setGeoResidencyPolicy.bind(this);
  list_geo_residency_policies = this.listGeoResidencyPolicies.bind(this);
  delete_geo_residency_policy = this.deleteGeoResidencyPolicy.bind(this);
  geo_replication_status = this.geoReplicationStatus.bind(this);
  create_external_table = this.createExternalTable.bind(this);
  list_external_tables = this.listExternalTables.bind(this);
  query_external_lake = this.queryExternalLake.bind(this);
  drop_external_table = this.dropExternalTable.bind(this);
}

export const TrajectDbClient = TrajectClient;
export const TrajectDB = TrajectClient;

function canonicalizeBundleTarget(targetPath: string): string {
  const MAX_SYMLINK_DEPTH = 40;
  let cur = path.resolve(targetPath);
  for (let depth = 0; depth < MAX_SYMLINK_DEPTH; depth++) {
    try {
      return fs.realpathSync(cur);
    } catch (err) {
      if ((err as { code?: string }).code !== "ENOENT") {
        throw err;
      }
    }
    const tail: string[] = [];
    let probe = cur;
    let followedSymlink = false;
    while (true) {
      try {
        const canon = fs.realpathSync(probe);
        return tail.length === 0 ? canon : path.join(canon, ...tail.reverse());
      } catch (err) {
        if ((err as { code?: string }).code !== "ENOENT") {
          throw err;
        }
      }
      try {
        const st = fs.lstatSync(probe);
        if (st.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(probe);
          const resolvedLink = path.isAbsolute(linkTarget)
            ? linkTarget
            : path.resolve(path.dirname(probe), linkTarget);
          cur = tail.length === 0 ? resolvedLink : path.join(resolvedLink, ...tail.reverse());
          followedSymlink = true;
          break;
        }
      } catch (err) {
        if ((err as { code?: string }).code !== "ENOENT") {
          throw err;
        }
      }
      const parent = path.dirname(probe);
      if (parent === probe) {
        return cur;
      }
      tail.push(path.basename(probe));
      probe = parent;
    }
    if (!followedSymlink) {
      return cur;
    }
  }
  throw new Error(`too many levels of symbolic links resolving bundle path '${targetPath}'`);
}

export interface EmbeddedDbOptions {
  /** Path to `trajectdb` CLI binary (defaults to `TRAJECTDB_BIN` or `trajectdb` on PATH). */
  binaryPath?: string;
}

/**
 * Zero-server embedded TrajectDB wrapper for Node.js/TypeScript ("SQLite for AI Agents").
 * Supports `":memory:"`, native directories, and single-file portable `.tdb` containers.
 * A bundle can contain up to 16 GiB uncompressed, including paths and entry headers.
 * Failed packing keeps this handle open and reports the retained working directory.
 */
export class EmbeddedTrajectDb {
  private readonly targetPath: string;
  private readonly isMemory: boolean;
  private readonly isSingleFile: boolean;
  private readonly workDir: string;
  private readonly bin: string;
  private dirty = false;
  private lockFd?: number;
  private sessionChild?: childProcess.ChildProcess;
  private sessionControlDir?: string;
  private sessionSeq = 0;
  private sessionReady = false;
  private closed = false;

  constructor(targetPath: string, opts: EmbeddedDbOptions = {}) {
    this.isMemory = targetPath.trim() === ":memory:";
    this.targetPath = this.isMemory ? ":memory:" : path.resolve(targetPath);
    this.isSingleFile = !this.isMemory && this.targetPath.toLowerCase().endsWith(".tdb");
    this.bin = opts.binaryPath ?? process.env.TRAJECTDB_BIN ?? "trajectdb";
    if (this.isMemory || this.isSingleFile) {
      this.workDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb-tdb-"));
      if (this.isSingleFile) {
        try {
          // Canonicalize only for lock identity / directory creation so user-facing errors and
          // recovery hints preserve the path the caller supplied (important on Windows where
          // realpath/canonicalize can expand 8.3 short names).
          const lockTarget = canonicalizeBundleTarget(this.targetPath);
          const dir = path.dirname(lockTarget);
          fs.mkdirSync(dir, { recursive: true });
          if (process.platform === "win32") {
            // Delegate locking to a persistent `trajectdb embedded-session` process that
            // holds LockFileEx on the shared sidecar (never unlinked, released on crash).
            this.sessionControlDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb-sess-"));
            const child = childProcess.spawn(
              this.bin,
              ["embedded-session", this.targetPath, this.workDir, this.sessionControlDir],
              { stdio: ["pipe", "ignore", "ignore"], windowsHide: true },
            );
            // A spawn failure leaves `pid` undefined and also emits 'error' later;
            // the listener keeps that event from becoming an uncaught exception.
            child.on("error", () => { /* reported synchronously below */ });
            child.stdin?.on("error", () => { /* the session may already have exited */ });
            child.unref();
            this.sessionChild = child;
            if (child.pid === undefined) {
              throw new Error(`trajectdb embedded-open failed: could not start ${this.bin}`);
            }
            this.waitForSessionRes(0, "embedded-open");
            this.sessionReady = true;
          } else {
            const base = path.basename(lockTarget);
            const sidecar = base.toLowerCase().endsWith(".tdb")
              ? `.${base.slice(0, -4)}.tdb.lock`
              : `.${base}.lock`;
            const lockPath = path.join(dir, sidecar);
            // The CLI validates and locks this open file description before checking for
            // an existing bundle. Keep our descriptor across child exits and atomic saves.
            this.lockFd = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_RDWR | fs.constants.O_NOFOLLOW, 0o600);
            this.runCli(["embedded-open", this.targetPath, this.workDir], this.lockFd);
          }
        } catch (err) {
          this.cleanup();
          throw err;
        }
      }
    } else {
      this.workDir = this.targetPath;
      fs.mkdirSync(this.workDir, { recursive: true });
    }
  }

  private sleepSync(ms: number): void {
    const sab = new SharedArrayBuffer(4);
    Atomics.wait(new Int32Array(sab), 0, 0, ms);
  }

  private waitForSessionRes(seq: number, label: string): void {
    const resPath = path.join(this.sessionControlDir!, `res.${seq}`);
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline) {
      if (fs.existsSync(resPath)) {
        const reply = fs.readFileSync(resPath, "utf8").trim();
        try { fs.unlinkSync(resPath); } catch { /* ignore */ }
        if (reply === "OK") return;
        const detail = reply.startsWith("ERR:") ? reply.slice(4) : reply;
        throw new Error(`trajectdb ${label} failed: ${detail}`);
      }
      // `exitCode` changes only on the event loop, which this synchronous wait never yields to,
      // so also probe the process: ESRCH means a session that died or an older CLI that exited.
      let gone = this.sessionChild !== undefined && this.sessionChild.exitCode !== null;
      const pid = this.sessionChild?.pid;
      if (!gone && pid !== undefined) {
        try {
          process.kill(pid, 0);
        } catch (err) {
          gone = (err as { code?: unknown }).code === "ESRCH";
        }
      }
      if (gone) {
        if (fs.existsSync(resPath)) continue;
        throw new Error(`trajectdb ${label} failed: embedded session exited before replying`);
      }
      this.sleepSync(5);
    }
    throw new Error(`trajectdb ${label} failed: timed out waiting for embedded session`);
  }

  private sendSessionCmd(cmd: string, label: string): void {
    const seq = ++this.sessionSeq;
    const tmpPath = path.join(this.sessionControlDir!, `req.${seq}.tmp`);
    const reqPath = path.join(this.sessionControlDir!, `req.${seq}`);
    fs.writeFileSync(tmpPath, cmd, "utf8");
    fs.renameSync(tmpPath, reqPath);
    this.waitForSessionRes(seq, label);
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error("EmbeddedTrajectDb handle is closed");
    }
  }

  private runCli(args: string[], lockFd?: number, input?: string): string {
    const res = childProcess.spawnSync(this.bin, args, {
      encoding: "utf8",
      stdio: lockFd === undefined ? "pipe" : [lockFd, "pipe", "pipe"],
      input: lockFd === undefined ? input : undefined,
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
      this.dirty = true;
      this.runCli(["ingest", "--data", this.workDir, "--file", tmp]);
    } finally {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    }
  }

  query(sql: string): QueryResponse {
    this.assertOpen();
    // SQL also accepts writes, so retain the workspace on any failed publish.
    this.dirty = true;
    const out = this.runCli(["query", "--data", this.workDir, "--format", "json", "--sql-stdin"], undefined, sql);
    return JSON.parse(out) as QueryResponse;
  }

  stats(): QueryResponse {
    return this.query("STATS");
  }

  save(): void {
    this.assertOpen();
    try {
      if (this.lockFd !== undefined) {
        this.runCli(["embedded-pack", this.targetPath, this.workDir], this.lockFd);
      } else if (this.sessionChild !== undefined) {
        this.sendSessionCmd("PACK", "embedded-pack");
      }
      this.dirty = false;
    } catch (error) {
      if (!this.dirty) throw error;
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`${detail}. Unsaved data retained at ${this.workDir}`);
    }
  }

  private cleanup(): void {
    try {
      if (this.sessionChild !== undefined) {
        try {
          if (this.sessionReady && this.sessionChild.exitCode === null) {
            this.sendSessionCmd("CLOSE", "embedded-close");
          } else {
            // A session whose open failed has already exited (or never started) and
            // reads no requests, so never wait for a CLOSE reply from it.
            this.sessionChild.kill();
          }
        } catch {
          try { this.sessionChild.kill(); } catch { /* ignore */ }
        } finally {
          try { this.sessionChild.stdin?.end(); } catch { /* ignore */ }
          this.sessionChild = undefined;
        }
      }
      if (this.sessionControlDir !== undefined) {
        fs.rmSync(this.sessionControlDir, { recursive: true, force: true });
        this.sessionControlDir = undefined;
      }
      if (this.isSingleFile || this.isMemory) {
        fs.rmSync(this.workDir, { recursive: true, force: true });
      }
    } finally {
      if (this.lockFd !== undefined) {
        fs.closeSync(this.lockFd);
        this.lockFd = undefined;
      }
    }
  }

  close(): void {
    if (this.closed) return;
    try {
      this.save();
    } finally {
      // Keep a failed dirty handle and its lock retryable. The private working
      // copy may contain the only surviving version of an acknowledged write.
      if (!this.dirty) {
        this.closed = true;
        this.cleanup();
      }
    }
  }
}

export function openEmbedded(targetPath: string, opts?: EmbeddedDbOptions): EmbeddedTrajectDb {
  return new EmbeddedTrajectDb(targetPath, opts);
}
