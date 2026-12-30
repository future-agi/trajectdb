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

export interface BatchSpanProcessorOptions {
  maxBatchSize?: number;
  maxBatchBytes?: number;
  flushIntervalMs?: number;
  maxQueueSize?: number;
  maxBatchAgeMs?: number;
  onDrop?: (span: SpanPayload) => void;
  onExportError?: (batch: SpanPayload[], error: unknown) => void;
}

export interface TrajectClientOptions {
  /**
   * TrajectDB server base URL (default `"http://127.0.0.1:4318"`).
   * HTTP 307 and 308 redirects are followed only to the same host name and
   * never from `https` to `http`; all other redirects are refused.
   */
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  maxRetries?: number;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  caCertPath?: string;
  clientCertPath?: string;
  clientKeyPath?: string;
  caCertPem?: string | Buffer;
  clientCertPem?: string | Buffer;
  clientKeyPem?: string | Buffer;
  rejectUnauthorized?: boolean;
  /**
   * Additional normalized origins (`scheme://host[:port]`) trusted for 307/308
   * credentialed redirects beyond the exact request origin. HTTPS-to-HTTP
   * downgrades and embedded userinfo are always refused.
   */
  trustedRedirectOrigins?: string[];
  batchExport?: boolean;
  batchSize?: number;
  batchMaxBytes?: number;
  batchFlushMs?: number;
  maxQueueSize?: number;
  maxBatchAgeMs?: number;
  onDrop?: (span: SpanPayload) => void;
  onExportError?: (batch: SpanPayload[], error: unknown) => void;
}

export interface RequestWriteOptions {
  idempotencyKey?: string;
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
  start_ns?: number | bigint | string;
  end_ns?: number | bigint | string;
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
  timestamp_ns?: number | bigint | string;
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
  since_seq?: number | bigint | string;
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
  frame_timestamps_ns?: (number | bigint | string)[];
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
  record_id: number | bigint | string;
  timestamp_ns: number | bigint | string;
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
  t_start_ns?: number | bigint | string;
  t_end_ns?: number | bigint | string;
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
  start_ns?: number | bigint | string;
  end_ns?: number | bigint | string;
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
const EXPLICIT_RETRY_AFTER_STATUS = new Set([429, 503]);

const READ_ONLY_POST_PATHS = new Set([
  "/api/v1/export/parquet",
  "/api/v1/flight/query",
  "/api/v1/arrow/query",
  "/api/v1/flight/rl",
  "/api/v1/arrow/rl",
  "/api/v1/rl/rollout-forest",
  "/api/v1/vectors/search",
  "/api/v1/experiments/diff",
  "/api/v1/search/hybrid",
  "/api/v1/failures/cluster",
  "/api/v1/memories/recall",
  "/api/v1/contamination/check",
  "/api/v1/merkle/scan-pii",
  "/api/v1/merkle/scan-patterns",
  "/api/v1/merkle/bm25",
  "/api/v1/merkle/causal-forks",
  "/api/v1/merkle/simulate-kv",
  "/api/v1/analytics/cohort-retention",
  "/api/v1/analytics/drift",
  "/api/v1/analytics/changepoints",
  "/api/v1/analytics/correlation",
  "/api/v1/compaction/rehydrate",
  "/api/v1/compaction/analyze",
  "/api/v1/security/prove/trace",
  "/api/v1/security/prove/erasure",
  "/api/v1/security/verify-proof",
  "/api/v1/branches/diff",
  "/api/v1/robotics/scenarios/mine",
  "/api/v1/robotics/video/slice",
  "/api/v1/robotics/spatial/query",
  "/api/v1/training/per/sample",
  "/api/v1/training/grpo/stream",
  "/api/v1/lake/query",
]);

const IDEMPOTENT_MUTATING_POST_PATHS = new Set([
  "/v1/traces",
  "/api/v1/spans",
  "/api/v1/spans/batch",
  "/api/v1/scores",
  "/api/v1/annotations",
  "/api/v1/memories",
  "/api/v1/blobs",
  "/api/v1/media",
  "/api/v1/media/image",
  "/api/v1/computer-use",
  "/api/v1/voice/sessions",
  "/api/v1/voice/turns",
  "/api/v1/robotics/frames",
  "/api/v1/robotics/plans",
  "/api/v1/robotics/mcap",
  "/api/v1/robotics/video/ingest",
  "/api/v1/robotics/spatial/ingest",
  "/api/v1/robotics/flight-recorder/policy",
  "/api/v1/training/per/priorities",
  "/api/v1/training/dlpack/export",
  "/api/v1/rl/generations",
  "/api/v1/rl/signals",
  "/api/v1/datasets",
  "/api/v1/datasets/promote",
  "/api/v1/experiments",
  "/api/v1/edge/sync",
  "/api/v1/compaction/record",
  "/api/v1/branches",
  "/api/v1/branches/merge",
  "/api/v1/branches/drop",
  "/api/v1/alerts",
  "/api/v1/alerts/drop",
  "/api/v1/streaming/rollups",
  "/api/v1/streaming/sources",
  "/api/v1/streaming/cdc-sinks",
  "/api/v1/cluster/geo/policies",
  "/api/v1/lake/external-tables",
  "/api/v1/vectors/build",
  "/api/v1/admin/flush",
  "/api/v1/admin/compact",
  "/api/v1/admin/vacuum",
  "/api/v1/admin/scrub",
  "/mcp",
]);

const PRESEND_ERROR_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
]);

const READ_ONLY_SQL_START_WORDS = new Set([
  "SELECT",
  "SHOW",
  "DESCRIBE",
  "DESC",
  "STATS",
  "MINE",
  "RECALL",
  "HYBRID",
  "VERIFY",
  "PROVE",
  "DIFF",
  "CLUSTER",
  "DETECT",
  "SCAN",
  "SEARCH",
  "DISCOVER",
  "SIMULATE",
  "SYNC",
  "SLICE",
  "REHYDRATE",
  "CHECK",
]);

const READ_ONLY_ANALYZE_TARGETS = new Set([
  "CACHE",
  "VOICE",
  "KV",
  "COHORT",
  "DRIFT",
  "CORRELATION",
  "COMPACTION",
]);

type SqlTokenKind = "WORD" | "LPAREN" | "RPAREN" | "SEMI" | "COMMA" | "OTHER";
interface SqlToken {
  kind: SqlTokenKind;
  value: string;
}

function tokenizeSql(sql: string): SqlToken[] | null {
  const tokens: SqlToken[] = [];
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "-" && i + 1 < n && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl < 0 ? n : nl + 1;
      continue;
    }
    if (ch === "/" && i + 1 < n && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      if (end < 0) return null;
      i = end + 2;
      continue;
    }
    if ((ch === "E" || ch === "e") && i + 1 < n && sql[i + 1] === "'") {
      // PostgreSQL E'...' / e'...' escape string literal (matches src/query/lexer.rs).
      i += 2;
      let closed = false;
      while (i < n) {
        if (sql[i] === "\\" && i + 1 < n) {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          if (i + 1 < n && sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return null;
      tokens.push({ kind: "OTHER", value: "'" });
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      let closed = false;
      while (i < n) {
        if (sql[i] === quote) {
          if (i + 1 < n && sql[i + 1] === quote) {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return null;
      tokens.push({ kind: "OTHER", value: quote });
      continue;
    }
    if (ch === "$") {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j += 1;
      if (j < n && sql[j] === "$") {
        const tag = sql.slice(i, j + 1);
        const end = sql.indexOf(tag, j + 1);
        if (end < 0) return null;
        i = end + tag.length;
        tokens.push({ kind: "OTHER", value: "$" });
        continue;
      }
      i += 1;
      tokens.push({ kind: "OTHER", value: "$" });
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "LPAREN", value: "(" });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "RPAREN", value: ")" });
      i += 1;
      continue;
    }
    if (ch === ";") {
      tokens.push({ kind: "SEMI", value: ";" });
      i += 1;
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "COMMA", value: "," });
      i += 1;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j += 1;
      tokens.push({ kind: "WORD", value: sql.slice(i, j).toUpperCase() });
      i = j;
      continue;
    }
    let j = i + 1;
    while (j < n && !/\s/.test(sql[j]) && !"();,'\"`$-/".includes(sql[j])) j += 1;
    tokens.push({ kind: "OTHER", value: sql.slice(i, j) });
    i = j;
  }
  return tokens;
}

function findMatchingSqlRParen(tokens: SqlToken[], openIdx: number): number {
  let depth = 0;
  for (let idx = openIdx; idx < tokens.length; idx++) {
    if (tokens[idx].kind === "LPAREN") {
      depth += 1;
    } else if (tokens[idx].kind === "RPAREN") {
      depth -= 1;
      if (depth === 0) return idx;
    }
  }
  return -1;
}

function isReadOnlySqlStmtTokens(tokens: SqlToken[], depth = 0): boolean {
  if (tokens.length === 0 || depth > 16) return false;
  const first = tokens[0];
  if (first.kind === "LPAREN") {
    const closeIdx = findMatchingSqlRParen(tokens, 0);
    if (closeIdx < 0) return false;
    if (!isReadOnlySqlStmtTokens(tokens.slice(1, closeIdx), depth + 1)) return false;
    const rest = tokens.slice(closeIdx + 1);
    if (rest.length === 0) return true;
    if (
      rest[0].kind === "WORD" &&
      (rest[0].value === "UNION" || rest[0].value === "INTERSECT" || rest[0].value === "EXCEPT")
    ) {
      let j = 1;
      if (j < rest.length && rest[j].kind === "WORD" && (rest[j].value === "ALL" || rest[j].value === "DISTINCT")) {
        j += 1;
      }
      return isReadOnlySqlStmtTokens(rest.slice(j), depth + 1);
    }
    return (
      rest[0].kind === "WORD" &&
      (rest[0].value === "ORDER" ||
        rest[0].value === "LIMIT" ||
        rest[0].value === "OFFSET" ||
        rest[0].value === "FETCH")
    );
  }
  if (first.kind !== "WORD") return false;
  if (READ_ONLY_SQL_START_WORDS.has(first.value)) return true;
  if (first.value === "ANALYZE") {
    return tokens.length >= 2 && tokens[1].kind === "WORD" && READ_ONLY_ANALYZE_TARGETS.has(tokens[1].value);
  }
  if (first.value === "EXPLAIN") {
    if (tokens.length < 2) return false;
    const next = tokens[1];
    if (next.kind === "LPAREN") {
      const closeIdx = findMatchingSqlRParen(tokens, 1);
      if (closeIdx < 0) return false;
      const hasAnalyze = tokens
        .slice(2, closeIdx)
        .some((t) => t.kind === "WORD" && t.value === "ANALYZE");
      const rest = tokens.slice(closeIdx + 1);
      if (rest.length === 0) return false;
      return hasAnalyze ? isReadOnlySqlStmtTokens(rest, depth + 1) : true;
    }
    if (next.kind === "WORD" && next.value === "ANALYZE") {
      return isReadOnlySqlStmtTokens(tokens.slice(2), depth + 1);
    }
    return true;
  }
  if (first.value === "WITH") {
    let i = 1;
    const n = tokens.length;
    if (i < n && tokens[i].kind === "WORD" && tokens[i].value === "RECURSIVE") i += 1;
    let sawCte = false;
    while (i < n) {
      if (tokens[i].kind !== "WORD" && tokens[i].kind !== "OTHER") return false;
      i += 1;
      if (i < n && tokens[i].kind === "LPAREN") {
        const colEnd = findMatchingSqlRParen(tokens, i);
        if (colEnd < 0) return false;
        i = colEnd + 1;
      }
      if (i >= n || tokens[i].kind !== "WORD" || tokens[i].value !== "AS") return false;
      i += 1;
      if (i < n && tokens[i].kind === "WORD" && tokens[i].value === "NOT") i += 1;
      if (i < n && tokens[i].kind === "WORD" && tokens[i].value === "MATERIALIZED") i += 1;
      if (i >= n || tokens[i].kind !== "LPAREN") return false;
      const bodyEnd = findMatchingSqlRParen(tokens, i);
      if (bodyEnd < 0) return false;
      if (!isReadOnlySqlStmtTokens(tokens.slice(i + 1, bodyEnd), depth + 1)) return false;
      sawCte = true;
      i = bodyEnd + 1;
      if (i < n && tokens[i].kind === "COMMA") {
        i += 1;
        continue;
      }
      break;
    }
    if (!sawCte || i >= n) return false;
    return isReadOnlySqlStmtTokens(tokens.slice(i), depth + 1);
  }
  return false;
}

function isReadOnlySqlBody(body: Buffer | string | object | undefined): boolean {
  let sql: unknown;
  if (typeof body === "string") {
    sql = body;
  } else if (body && typeof body === "object" && !Buffer.isBuffer(body)) {
    const rec = body as Record<string, unknown>;
    sql = rec.query ?? rec.sql;
  }
  if (typeof sql !== "string") return false;
  const tokens = tokenizeSql(sql);
  if (!tokens || tokens.length === 0) return false;
  const stmts: SqlToken[][] = [];
  let cur: SqlToken[] = [];
  let parenDepth = 0;
  for (const tok of tokens) {
    if (tok.kind === "LPAREN") {
      parenDepth += 1;
      cur.push(tok);
    } else if (tok.kind === "RPAREN") {
      parenDepth = Math.max(0, parenDepth - 1);
      cur.push(tok);
    } else if (tok.kind === "SEMI" && parenDepth === 0) {
      if (cur.length > 0) {
        stmts.push(cur);
        cur = [];
      }
    } else {
      cur.push(tok);
    }
  }
  if (cur.length > 0) stmts.push(cur);
  if (stmts.length === 0) return false;
  return stmts.every((stmt) => isReadOnlySqlStmtTokens(stmt));
}

function classifyPostRoute(
  reqPath: string,
  body: Buffer | string | object | undefined
): { mutating: boolean; serverDeduped: boolean; autoRetryable: boolean } {
  const noQuery = reqPath.split("?", 1)[0];
  const norm = noQuery.length > 1 ? noQuery.replace(/\/+$/, "") : noQuery;
  if (READ_ONLY_POST_PATHS.has(norm)) {
    return { mutating: false, serverDeduped: false, autoRetryable: true };
  }
  if (norm === "/api/v1/query" || norm === "/") {
    return { mutating: !isReadOnlySqlBody(body), serverDeduped: true, autoRetryable: true };
  }
  if (
    IDEMPOTENT_MUTATING_POST_PATHS.has(norm) ||
    norm.startsWith("/api/v1/media/tracks") ||
    norm.startsWith("/api/v1/replay/") ||
    (norm.startsWith("/api/v1/dictionaries/") && norm.endsWith("/rows")) ||
    (norm.startsWith("/api/v1/iceberg/v1/namespaces/") && norm.endsWith("/refs"))
  ) {
    return { mutating: true, serverDeduped: true, autoRetryable: true };
  }
  return { mutating: true, serverDeduped: false, autoRetryable: false };
}

/**
 * Parse an HTTP `Retry-After` header (delta-seconds or RFC 7231 HTTP-date).
 * Returns a non-negative delay in milliseconds capped at `maxMs`, or `undefined` if invalid.
 */
export function parseRetryAfterMs(
  value: string | string[] | undefined,
  maxMs = 10_000,
  nowMs: number = Date.now()
): number | undefined {
  const rawVal = Array.isArray(value) ? value[0] : value;
  if (typeof rawVal !== "string") return undefined;
  const raw = rawVal.trim();
  if (raw.length === 0) return undefined;
  const cap = Math.max(0, maxMs);
  if (/^-?\d+(?:\.\d+)?$/.test(raw)) {
    const secs = Number(raw);
    if (!Number.isFinite(secs) || secs < 0) return undefined;
    return Math.min(secs * 1000, cap);
  }
  const parsedMs = Date.parse(raw);
  if (!Number.isFinite(parsedMs)) return undefined;
  return Math.max(0, Math.min(parsedMs - nowMs, cap));
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  if (ms <= 0) return Promise.resolve(true);
  return new Promise<boolean>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Parse JSON while preserving integers outside IEEE-754 safe-integer range
 * (`[-9007199254740991, 9007199254740991]`) as exact `bigint` values instead of
 * rounding them through `number` (float64).
 */
export function parseJsonLossless(raw: string): unknown {
  if (!/\d{16}/.test(raw)) {
    return JSON.parse(raw);
  }
  let pos = 0;
  const len = raw.length;

  const skipWs = (): void => {
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  };

  const parseString = (): string => {
    const start = pos;
    pos++;
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x5c) {
        pos += 2;
      } else if (c === 0x22) {
        pos++;
        return JSON.parse(raw.slice(start, pos)) as string;
      } else {
        pos++;
      }
    }
    throw new SyntaxError("Unterminated string in JSON");
  };

  const parseNumber = (): number | bigint => {
    const start = pos;
    if (raw.charCodeAt(pos) === 0x2d) pos++;
    let isFloat = false;
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c >= 0x30 && c <= 0x39) {
        pos++;
      } else if (c === 0x2e || c === 0x65 || c === 0x45) {
        isFloat = true;
        pos++;
        if (pos < len && (raw.charCodeAt(pos) === 0x2b || raw.charCodeAt(pos) === 0x2d)) {
          pos++;
        }
      } else {
        break;
      }
    }
    const token = raw.slice(start, pos);
    if (!isFloat && /^-?(?:0|[1-9]\d*)$/.test(token)) {
      if (token.length >= 16) {
        const bi = BigInt(token);
        if (bi < MIN_SAFE_BIGINT || bi > MAX_SAFE_BIGINT) {
          return bi;
        }
      }
      return Number(token);
    }
    return JSON.parse(token) as number;
  };

  const parseValue = (): unknown => {
    skipWs();
    if (pos >= len) throw new SyntaxError("Unexpected end of JSON input");
    const c = raw.charCodeAt(pos);
    if (c === 0x7b) {
      pos++;
      const obj: Record<string, unknown> = {};
      skipWs();
      if (pos < len && raw.charCodeAt(pos) === 0x7d) {
        pos++;
        return obj;
      }
      while (true) {
        skipWs();
        if (pos >= len || raw.charCodeAt(pos) !== 0x22) {
          throw new SyntaxError(`Expected property name in JSON at position ${pos}`);
        }
        const key = parseString();
        skipWs();
        if (pos >= len || raw.charCodeAt(pos) !== 0x3a) {
          throw new SyntaxError(`Expected ':' in JSON at position ${pos}`);
        }
        pos++;
        const val = parseValue();
        if (key === "__proto__") {
          Object.defineProperty(obj, key, {
            value: val,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } else {
          obj[key] = val;
        }
        skipWs();
        if (pos >= len) throw new SyntaxError("Unexpected end of JSON object");
        const sep = raw.charCodeAt(pos);
        if (sep === 0x2c) {
          pos++;
          continue;
        }
        if (sep === 0x7d) {
          pos++;
          return obj;
        }
        throw new SyntaxError(`Expected ',' or '}' in JSON at position ${pos}`);
      }
    }
    if (c === 0x5b) {
      pos++;
      const arr: unknown[] = [];
      skipWs();
      if (pos < len && raw.charCodeAt(pos) === 0x5d) {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        if (pos >= len) throw new SyntaxError("Unexpected end of JSON array");
        const sep = raw.charCodeAt(pos);
        if (sep === 0x2c) {
          pos++;
          continue;
        }
        if (sep === 0x5d) {
          pos++;
          return arr;
        }
        throw new SyntaxError(`Expected ',' or ']' in JSON at position ${pos}`);
      }
    }
    if (c === 0x22) return parseString();
    if (c === 0x74 && raw.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (c === 0x66 && raw.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (c === 0x6e && raw.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) {
      return parseNumber();
    }
    throw new SyntaxError(`Unexpected token in JSON at position ${pos}`);
  };

  const result = parseValue();
  skipWs();
  if (pos !== len) {
    throw new SyntaxError(`Unexpected trailing token in JSON at position ${pos}`);
  }
  return result;
}

function stringifyJsonLosslessTracked(
  value: unknown,
  skipTopLevelBigIntKeys?: Set<string>
): { json: string; hasBigInt: boolean } {
  const ancestors = new Set<object>();
  let hasBigInt = false;
  const serialize = (val: unknown, topLevelKey?: string): string | undefined => {
    if (val === null) return "null";
    const t = typeof val;
    if (t === "bigint") {
      if (!topLevelKey || !skipTopLevelBigIntKeys?.has(topLevelKey)) {
        hasBigInt = true;
      }
      return (val as bigint).toString();
    }
    if (t === "boolean" || t === "string") return JSON.stringify(val);
    if (t === "number") return Number.isFinite(val as number) ? String(val) : "null";
    if (t === "undefined" || t === "function" || t === "symbol") return undefined;
    if (typeof (val as { toJSON?: unknown }).toJSON === "function") {
      const converted = (val as { toJSON: () => unknown }).toJSON();
      if (converted === val) {
        throw new TypeError("Converting circular structure to JSON");
      }
      return serialize(converted, topLevelKey);
    }
    if (val instanceof String) return JSON.stringify(val.valueOf());
    if (val instanceof Number) {
      const n = val.valueOf();
      return Number.isFinite(n) ? String(n) : "null";
    }
    if (val instanceof Boolean) return JSON.stringify(val.valueOf());
    const objRef = val as object;
    if (ancestors.has(objRef)) {
      throw new TypeError("Converting circular structure to JSON");
    }
    ancestors.add(objRef);
    try {
      if (Array.isArray(val)) {
        const parts: string[] = [];
        for (let i = 0; i < val.length; i++) {
          const s = serialize(val[i]);
          parts.push(s === undefined ? "null" : s);
        }
        return `[${parts.join(",")}]`;
      }
      const obj = val as Record<string, unknown>;
      const isRoot = obj === value;
      const entries: string[] = [];
      for (const key of Object.keys(obj)) {
        const s = serialize(obj[key], isRoot ? key : undefined);
        if (s !== undefined) {
          entries.push(`${JSON.stringify(key)}:${s}`);
        }
      }
      return `{${entries.join(",")}}`;
    } finally {
      ancestors.delete(objRef);
    }
  };
  const out = serialize(value);
  return { json: out === undefined ? "null" : out, hasBigInt };
}

/**
 * Serialize a JS value to JSON, emitting `bigint` values as exact unquoted
 * JSON integer tokens instead of throwing `TypeError`.
 */
export function stringifyJsonLossless(value: unknown): string {
  return stringifyJsonLosslessTracked(value).json;
}

const I64_MAX = 9223372036854775807n;

function normalizeInt64Field(value: unknown, field: string): number | bigint | undefined {
  if (value === undefined) return undefined;
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`${field} must be a finite number, got ${value}`);
    }
    return value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!/^[+-]?\d+$/.test(trimmed)) {
      throw new RangeError(
        `${field} must be a decimal integer string, got ${JSON.stringify(value)}`
      );
    }
    return BigInt(trimmed.startsWith("+") ? trimmed.slice(1) : trimmed);
  }
  throw new TypeError(
    `${field} must be a bigint, decimal integer string, or finite number`
  );
}

/**
 * Normalize a JSON-body UInt64 field. Values up to `i64::MAX` serialize as
 * exact unquoted JSON integers, while values above `i64::MAX` serialize as
 * exact decimal strings so servers whose JSON integer representation is signed
 * 64-bit parse the full unsigned 64-bit range without float widening.
 */
function normalizeUInt64JsonField(
  value: unknown,
  field: string
): number | bigint | string | undefined {
  const normalized = normalizeInt64Field(value, field);
  if (typeof normalized === "bigint" && normalized > I64_MAX) {
    return normalized.toString();
  }
  return normalized;
}

function normalizeSpanPayloadWithInfo(span: SpanPayload): {
  normalized: SpanPayload;
  stringNormalizedKeys?: Set<string>;
} {
  const out: SpanPayload = { ...span };
  let stringNormalizedKeys: Set<string> | undefined;
  if (out.start_ns !== undefined) {
    if (typeof out.start_ns === "string") {
      stringNormalizedKeys = new Set(["start_ns"]);
    }
    out.start_ns = normalizeUInt64JsonField(out.start_ns, "SpanPayload.start_ns");
  }
  if (out.end_ns !== undefined) {
    if (typeof out.end_ns === "string") {
      stringNormalizedKeys ??= new Set();
      stringNormalizedKeys.add("end_ns");
    }
    out.end_ns = normalizeUInt64JsonField(out.end_ns, "SpanPayload.end_ns");
  }
  return { normalized: out, stringNormalizedKeys };
}

function normalizeSpanPayload(span: SpanPayload): SpanPayload {
  return normalizeSpanPayloadWithInfo(span).normalized;
}

/**
 * Normalize positional array rows into label-keyed objects when all column
 * labels are distinct, matching the HTTP `/api/v1/query` contract.
 * Repeated column labels keep positional array rows.
 */
export function normalizeQueryResponseRows<Row = Record<string, unknown>>(
  resp: QueryResponse<unknown>
): QueryResponse<Row> {
  const columns = Array.isArray(resp.columns) ? resp.columns : [];
  const hasDup = new Set(columns).size !== columns.length;
  if (hasDup || !Array.isArray(resp.rows)) {
    return resp as QueryResponse<Row>;
  }
  const rows = resp.rows.map((row) => {
    if (!Array.isArray(row)) {
      return row;
    }
    const obj: Record<string, unknown> = {};
    for (let i = 0; i < columns.length; i++) {
      const col = columns[i];
      if (col === "__proto__") {
        Object.defineProperty(obj, col, {
          value: row[i],
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } else {
        obj[col] = row[i];
      }
    }
    return obj;
  });
  return { ...resp, rows: rows as Row[] };
}

export function newTraceId(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function newSpanId(): string {
  return crypto.randomBytes(8).toString("hex");
}

const CTRL_CHAR_RE = /[\x00-\x1f\x7f]+/g;
const FLATTENED_AMBIGUOUS_RE = /"(?:ambiguous|outcome_unknown)"\s*:\s*true\b/;

function sanitizeErrorText(text: string, maxLen = 256): string {
  if (!text) return "";
  const cleaned = text.replace(CTRL_CHAR_RE, " ").trim();
  if (cleaned.length > maxLen) {
    return `${cleaned.slice(0, maxLen)}... [truncated]`;
  }
  return cleaned;
}

function sanitizeUrlForError(rawUrl: string): string {
  const cleaned = (rawUrl || "").replace(CTRL_CHAR_RE, "").trim();
  if (!cleaned) return "";
  try {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(cleaned)) {
      const u = new URL(cleaned);
      const host = u.hostname.includes(":") && !u.hostname.startsWith("[") ? `[${u.hostname}]` : u.hostname;
      const portPart = u.port ? `:${u.port}` : "";
      return sanitizeErrorText(`${u.protocol}//${host}${portPart}${u.pathname}`, 256);
    }
  } catch {
    // Fall through to strip query/fragment.
  }
  const stripped = cleaned.split("?")[0].split("#")[0];
  return sanitizeErrorText(stripped, 256);
}

function redactIdempotencyKeyForError(key: string | undefined): string {
  if (!key) return "";
  const clean = key.replace(CTRL_CHAR_RE, "");
  if (clean.length <= 8) {
    return `<${clean.length} chars>`;
  }
  return `${clean.slice(0, 4)}...${clean.slice(-4)}`;
}

export class TrajectHttpError extends Error {
  readonly status: number;
  readonly body: string;
  readonly path: string;
  ingested?: number;
  shardsWritten?: number;
  idempotencyKey?: string;

  constructor(status: number, body: string, path: string) {
    super(`TrajectDB HTTP ${status} on ${sanitizeUrlForError(path)}: ${sanitizeErrorText(body)}`);
    this.status = status;
    this.body = body;
    this.path = path;
    this.name = "TrajectHttpError";
  }
}

export class AmbiguousWriteError extends Error {
  readonly idempotencyKey: string;
  readonly idempotency_key: string;
  readonly path: string;
  readonly status?: number;
  readonly body?: string;
  readonly cause?: unknown;
  readonly ingested?: number;
  readonly shardsWritten?: number;
  /** @internal A reply itself said that the write may be stored. */
  readonly serverReportedAmbiguous?: boolean;
  /** @internal `false` for a 409 without Retry-After, which is a definite conflict. */
  readonly inFlight409?: boolean;

  constructor(
    message: string,
    opts: {
      idempotencyKey: string;
      path: string;
      status?: number;
      body?: string;
      cause?: unknown;
      ingested?: number;
      shardsWritten?: number;
      serverReportedAmbiguous?: boolean;
      inFlight409?: boolean;
    }
  ) {
    super(message);
    this.idempotencyKey = opts.idempotencyKey;
    this.idempotency_key = opts.idempotencyKey;
    this.path = opts.path;
    this.status = opts.status;
    this.body = opts.body;
    this.cause = opts.cause;
    this.ingested = opts.ingested;
    this.shardsWritten = opts.shardsWritten;
    this.serverReportedAmbiguous = opts.serverReportedAmbiguous;
    this.inFlight409 = opts.inFlight409;
    this.name = "AmbiguousWriteError";
  }
}

interface QueuedSpanItem {
  json: string;
  byteLength: number;
  hasBigInt: boolean;
}

interface PendingBatchState {
  items: QueuedSpanItem[];
  idempotencyKey: string;
  retainedAtMs: number;
  lastErr: unknown;
}

const DEFAULT_MAX_BATCH_AGE_MS = 15 * 60_000;
const DEFAULT_MAX_BATCH_BYTES = 64 * 1024 * 1024;
const BATCH_ENVELOPE_OVERHEAD = 12;

function strIndicatesAmbiguousWrite(text: string, status?: number): boolean {
  return (status !== undefined && status >= 500 && /"committed"\s*:\s*true\b/.test(text)) ||
    text.includes("SQLSTATE 40003") || FLATTENED_AMBIGUOUS_RE.test(text);
}

function jsonIndicatesAmbiguousWrite(val: unknown, status?: number, depth = 0): boolean {
  if (depth > 6 || val === null || val === undefined) {
    return false;
  }
  if (typeof val === "string") {
    return strIndicatesAmbiguousWrite(val, status);
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      if (jsonIndicatesAmbiguousWrite(item, status, depth + 1)) {
        return true;
      }
    }
    return false;
  }
  if (typeof val === "object") {
    const rec = val as Record<string, unknown>;
    if (rec.ambiguous === true || rec.outcome_unknown === true || (status !== undefined && status >= 500 && rec.committed === true)) {
      return true;
    }
    for (const v of Object.values(rec)) {
      if (jsonIndicatesAmbiguousWrite(v, status, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

function responseIndicatesAmbiguousWrite(data: Buffer, status?: number): boolean {
  if (!data || data.length === 0) {
    return false;
  }
  const text = data.toString("utf8");
  if (strIndicatesAmbiguousWrite(text, status)) {
    return true;
  }
  try {
    const parsed = JSON.parse(text);
    return jsonIndicatesAmbiguousWrite(parsed, status);
  } catch {
    return false;
  }
}

const RETRYABLE_OUTAGE_ERROR_CODES = new Set([
  "EAI_AGAIN",
  "ECONNREFUSED",
  "ECONNRESET",
  "ECONNABORTED",
  "EPIPE",
  "ETIMEDOUT",
  "ESOCKETTIMEDOUT",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "ENETRESET",
  "ERR_SOCKET_CLOSED",
]);

function isDnsLookupError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const e = err as NodeJS.ErrnoException;
  if (e.syscall === "getaddrinfo") return true;
  return typeof e.code === "string" && (e.code === "ENOTFOUND" || e.code.startsWith("EAI_"));
}

/**
 * Whether the reply refused this batch in a way that a smaller batch may avoid. Also true after a
 * lost reply. False when the server itself said that the rows may be stored, because the parts
 * would be sent under new idempotency keys.
 */
function isSplittableRejection(err: unknown): err is TrajectHttpError | AmbiguousWriteError {
  if (err instanceof AmbiguousWriteError) {
    if (err.serverReportedAmbiguous) return false;
  } else if (!(err instanceof TrajectHttpError)) {
    return false;
  }
  return err.status === 400 || err.status === 403 || err.status === 413 || err.status === 422;
}

/** `err` with the row counts of a partly accepted batch, for the export error callback. */
function withPartialAcceptance(
  err: TrajectHttpError | AmbiguousWriteError,
  counts: { ingested: number; shardsWritten: number },
  idempotencyKey: string
): TrajectHttpError | AmbiguousWriteError {
  if (err instanceof AmbiguousWriteError) {
    return new AmbiguousWriteError(err.message, {
      idempotencyKey: err.idempotencyKey,
      path: err.path,
      status: err.status,
      body: err.body,
      cause: err.cause,
      ingested: counts.ingested,
      shardsWritten: counts.shardsWritten,
      serverReportedAmbiguous: err.serverReportedAmbiguous,
      inFlight409: err.inFlight409,
    });
  }
  err.ingested = counts.ingested;
  err.shardsWritten = counts.shardsWritten;
  err.idempotencyKey = idempotencyKey;
  return err;
}

function isRetryableOutageError(err: unknown): boolean {
  if (err instanceof AmbiguousWriteError) {
    if (err.inFlight409 === false) return false;
    if (err.status !== undefined) {
      return err.status === 409 || RETRYABLE_STATUS.has(err.status);
    }
    return isRetryableOutageError(err.cause);
  }
  if (err instanceof TrajectHttpError) {
    return RETRYABLE_STATUS.has(err.status);
  }
  if (err instanceof Error) {
    const code = (err as NodeJS.ErrnoException).code;
    if (typeof code === "string" && RETRYABLE_OUTAGE_ERROR_CODES.has(code)) {
      return true;
    }
  }
  return false;
}

function getDecodedNonBlankString(rec: Record<string, unknown>, key: string): string | undefined {
  if (!Object.prototype.hasOwnProperty.call(rec, key)) {
    return undefined;
  }
  const v = rec[key];
  if (typeof v !== "string" || v.trim().length === 0) {
    return undefined;
  }
  return v;
}

function normalizeHostnameForCompare(host: string): string {
  const clean = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  return clean.toLowerCase();
}

function normalizedOriginKey(u: URL): string | undefined {
  const proto = u.protocol.toLowerCase();
  if (proto !== "http:" && proto !== "https:") {
    return undefined;
  }
  const host = normalizeHostnameForCompare(u.hostname);
  if (host.length === 0) {
    return undefined;
  }
  const port = u.port || (proto === "https:" ? "443" : "80");
  const fmtHost = host.includes(":") ? `[${host}]` : host;
  return `${proto}//${fmtHost}:${port}`;
}

function resolveAllowedRedirect(
  currentUrl: URL,
  status: number,
  locationHeader: string | string[] | undefined,
  trustedOrigins?: ReadonlySet<string>
): URL | undefined {
  if (status !== 307 && status !== 308) {
    return undefined;
  }
  const rawLoc = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
  if (typeof rawLoc !== "string") {
    return undefined;
  }
  const loc = rawLoc.trim();
  if (loc.length === 0) {
    return undefined;
  }
  let nextUrl: URL;
  try {
    nextUrl = new URL(loc, currentUrl);
  } catch {
    return undefined;
  }
  if (nextUrl.username || nextUrl.password) {
    return undefined;
  }
  const curOrigin = normalizedOriginKey(currentUrl);
  const nextOrigin = normalizedOriginKey(nextUrl);
  if (!curOrigin || !nextOrigin) {
    return undefined;
  }
  if (currentUrl.protocol === "https:" && nextUrl.protocol !== "https:") {
    return undefined;
  }
  if (curOrigin === nextOrigin) {
    return nextUrl;
  }
  if (trustedOrigins && trustedOrigins.has(nextOrigin)) {
    return nextUrl;
  }
  return undefined;
}

function resolveParquetTargetPath(outPath: string): {
  targetPath: string;
  targetStat?: fs.Stats;
  exists: boolean;
  isRegular: boolean;
} {
  try {
    const st = fs.statSync(outPath);
    if (!st.isFile() && !st.isDirectory()) {
      return {
        targetPath: outPath,
        targetStat: st,
        exists: true,
        isRegular: false,
      };
    }
  } catch {
    // Fall through to symlink and target resolution below.
  }
  try {
    const resolved = fs.realpathSync(outPath);
    const st = fs.statSync(resolved);
    if (st.isDirectory()) {
      throw new Error(`TrajectDB parquet output path ${resolved} is a directory`);
    }
    return {
      targetPath: resolved,
      targetStat: st,
      exists: true,
      isRegular: st.isFile(),
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
  }

  let curr = outPath;
  const maxSymlinkHops = 40;
  for (let hop = 0; hop < maxSymlinkHops; hop++) {
    let st: fs.Stats;
    try {
      st = fs.lstatSync(curr);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        try {
          const realDir = fs.realpathSync(path.dirname(curr));
          curr = path.join(realDir, path.basename(curr));
        } catch {
          // Parent directory does not exist yet or is inaccessible; keep curr.
        }
        return { targetPath: curr, exists: false, isRegular: true };
      }
      throw err;
    }
    if (st.isSymbolicLink()) {
      const linkDest = fs.readlinkSync(curr);
      curr = path.isAbsolute(linkDest) ? linkDest : path.resolve(path.dirname(curr), linkDest);
      continue;
    }
    if (st.isDirectory()) {
      throw new Error(`TrajectDB parquet output path ${curr} is a directory`);
    }
    return {
      targetPath: curr,
      targetStat: st,
      exists: true,
      isRegular: st.isFile(),
    };
  }
  throw new Error(`TrajectDB parquet output path ${outPath}: too many levels of symbolic links`);
}

function writeParquetAtomic(outPath: string, data: Buffer): void {
  const { targetPath, targetStat, exists, isRegular } = resolveParquetTargetPath(outPath);
  if (exists && !isRegular) {
    fs.writeFileSync(targetPath, data);
    return;
  }
  const hasPosixUid = typeof process.geteuid === "function";
  if (exists && targetStat && hasPosixUid && targetStat.uid !== process.geteuid!()) {
    fs.writeFileSync(targetPath, data);
    return;
  }
  const existingMode = targetStat ? targetStat.mode & 0o777 : 0o666;
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`
  );
  let fd: number | undefined;
  const cleanupTmp = () => {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close cleanup errors
      }
      fd = undefined;
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
  };
  try {
    fd = fs.openSync(tmpPath, "wx", exists ? 0o600 : 0o666);
  } catch {
    fs.writeFileSync(targetPath, data);
    return;
  }
  if (exists && targetStat && hasPosixUid) {
    try {
      const tmpStat = fs.fstatSync(fd);
      if (tmpStat.uid !== targetStat.uid || tmpStat.gid !== targetStat.gid) {
        cleanupTmp();
        fs.writeFileSync(targetPath, data);
        return;
      }
    } catch {
      // ignore fstat failure and proceed
    }
  }
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
  } catch (err) {
    cleanupTmp();
    throw err;
  }
  if (exists) {
    try {
      fs.chmodSync(tmpPath, existingMode);
    } catch {
      cleanupTmp();
      fs.writeFileSync(targetPath, data);
      return;
    }
  }
  try {
    fs.renameSync(tmpPath, targetPath);
  } catch {
    cleanupTmp();
    fs.writeFileSync(targetPath, data);
  }
}

export class BatchSpanProcessor {
  private readonly client: TrajectClient;
  private readonly maxBatchSize: number;
  private readonly maxBatchBytes: number;
  private readonly flushIntervalMs: number;
  private readonly maxQueueSize: number;
  private readonly maxBatchAgeMs: number;
  private readonly onDrop?: (span: SpanPayload) => void;
  private readonly onExportError?: (batch: SpanPayload[], error: unknown) => void;
  private readonly queue: QueuedSpanItem[] = [];
  private queuedBytes = 0;
  private enqueuedCount = 0;
  private finishedCount = 0;
  private readonly flushWaiters: Array<{ target: number; resolve: () => void }> = [];
  private pendingBatches: PendingBatchState[] = [];
  private outageAttempt = 0;
  private outageUntilMs = 0;
  private timer?: ReturnType<typeof setInterval>;
  private activeDrain?: Promise<void>;
  private activeAbort?: AbortController;
  private closed = false;
  private aborted = false;
  exportedSpans = 0;
  droppedSpans = 0;
  failedSpans = 0;

  constructor(client: TrajectClient, opts: BatchSpanProcessorOptions = {}) {
    this.client = client;
    this.maxBatchSize = Math.max(1, opts.maxBatchSize ?? 256);
    this.maxBatchBytes = Math.max(1, opts.maxBatchBytes ?? DEFAULT_MAX_BATCH_BYTES);
    this.flushIntervalMs = Math.max(50, opts.flushIntervalMs ?? 2_000);
    this.maxQueueSize = Math.max(1, opts.maxQueueSize ?? 10_000);
    this.maxBatchAgeMs =
      opts.maxBatchAgeMs !== undefined && opts.maxBatchAgeMs > 0
        ? opts.maxBatchAgeMs
        : DEFAULT_MAX_BATCH_AGE_MS;
    this.onDrop = opts.onDrop;
    this.onExportError = opts.onExportError;
    this.timer = setInterval(() => {
      this.expirePendingBatchIfAgedOut();
      if (this.pendingBatches.length > 0 && Date.now() < this.outageUntilMs) {
        return;
      }
      void this.triggerDrain();
    }, this.flushIntervalMs);
    if (typeof (this.timer as { unref?: () => void }).unref === "function") {
      (this.timer as { unref: () => void }).unref();
    }
  }

  private markFinished(count: number): void {
    if (count <= 0) return;
    this.finishedCount += count;
    for (let i = this.flushWaiters.length - 1; i >= 0; i--) {
      if (this.finishedCount >= this.flushWaiters[i].target) {
        const waiter = this.flushWaiters.splice(i, 1)[0];
        waiter.resolve();
      }
    }
  }

  private parseSpansForCallback(items: QueuedSpanItem[]): SpanPayload[] {
    return items.map(
      (item) => (item.hasBigInt ? parseJsonLossless(item.json) : JSON.parse(item.json)) as SpanPayload
    );
  }

  private notifyExportErrorRaw(items: QueuedSpanItem[], err: unknown): void {
    if (this.onExportError && items.length > 0) {
      this.notifyExportError(this.parseSpansForCallback(items), err);
    }
  }

  private expirePendingBatchIfAgedOut(nowMs = Date.now()): boolean {
    if (this.pendingBatches.length === 0) {
      return false;
    }
    let expiredAny = false;
    const kept: PendingBatchState[] = [];
    const expired: PendingBatchState[] = [];
    for (const pb of this.pendingBatches) {
      if (nowMs - pb.retainedAtMs >= this.maxBatchAgeMs) {
        expired.push(pb);
        expiredAny = true;
      } else {
        kept.push(pb);
      }
    }
    if (!expiredAny) {
      return false;
    }
    this.pendingBatches = kept;
    if (this.pendingBatches.length === 0) {
      this.outageAttempt = 0;
      this.outageUntilMs = 0;
    }
    for (const pb of expired) {
      this.failedSpans += pb.items.length;
      this.markFinished(pb.items.length);
      this.notifyExportErrorRaw(
        pb.items,
        pb.lastErr ?? new Error("TrajectDB pending batch exceeded maximum retention age")
      );
    }
    return true;
  }

  get exported_spans(): number {
    return this.exportedSpans;
  }

  get dropped_spans(): number {
    return this.droppedSpans;
  }

  get failed_spans(): number {
    return this.failedSpans;
  }

  private notifyDrop(span: SpanPayload): void {
    if (this.onDrop) {
      try {
        this.onDrop(span);
      } catch {
        // Never allow user callback exceptions to crash span telemetry.
      }
    }
  }

  private notifyExportError(batch: SpanPayload[], err: unknown): void {
    if (this.onExportError) {
      try {
        this.onExportError(batch.slice(), err);
      } catch {
        // Never allow user callback exceptions to crash span telemetry.
      }
    }
  }

  enqueue(span: SpanPayload): boolean {
    if (this.closed || this.queue.length >= this.maxQueueSize) {
      this.droppedSpans += 1;
      this.notifyDrop(span);
      return false;
    }
    let frozenJson: string;
    let hasBigInt = false;
    try {
      const { normalized, stringNormalizedKeys } = normalizeSpanPayloadWithInfo(span);
      const serialized = stringifyJsonLosslessTracked(normalized, stringNormalizedKeys);
      frozenJson = serialized.json;
      hasBigInt = serialized.hasBigInt;
      const decoded = parseJsonLossless(frozenJson);
      if (decoded && typeof decoded === "object" && !Array.isArray(decoded)) {
        const rec = decoded as Record<string, unknown>;
        const hasTraceId = getDecodedNonBlankString(rec, "trace_id") !== undefined;
        const hasSpanId = getDecodedNonBlankString(rec, "span_id") !== undefined;
        const idText = getDecodedNonBlankString(rec, "id");
        if (!hasTraceId || !hasSpanId) {
          if (!hasTraceId) {
            rec.trace_id = newTraceId();
          }
          if (!hasSpanId) {
            rec.span_id = idText !== undefined ? idText : newSpanId();
          }
          frozenJson = stringifyJsonLossless(rec);
        }
      }
    } catch (err) {
      this.failedSpans += 1;
      this.notifyExportError([span], err);
      return false;
    }
    const byteLength = Buffer.byteLength(frozenJson, "utf8");
    if (BATCH_ENVELOPE_OVERHEAD + byteLength > this.maxBatchBytes) {
      this.failedSpans += 1;
      this.notifyExportError(
        [span],
        new RangeError(
          `TrajectDB span payload (${BATCH_ENVELOPE_OVERHEAD + byteLength} bytes) exceeds maxBatchBytes (${this.maxBatchBytes})`
        )
      );
      return false;
    }
    this.queue.push({ json: frozenJson, byteLength, hasBigInt });
    this.queuedBytes += byteLength;
    this.enqueuedCount += 1;
    this.expirePendingBatchIfAgedOut();
    if (
      (this.queue.length >= this.maxBatchSize ||
        BATCH_ENVELOPE_OVERHEAD + this.queuedBytes >= this.maxBatchBytes) &&
      (this.pendingBatches.length === 0 || Date.now() >= this.outageUntilMs)
    ) {
      void this.triggerDrain();
    }
    return true;
  }

  private drainQueueBatch(): QueuedSpanItem[] {
    if (this.queue.length === 0) {
      return [];
    }
    const limit = Math.min(this.maxBatchSize, this.queue.length);
    let count = 0;
    let totalBytes = BATCH_ENVELOPE_OVERHEAD;
    while (count < limit) {
      const nextBytes = this.queue[count].byteLength;
      const projected = count === 0 ? totalBytes + nextBytes : totalBytes + 1 + nextBytes;
      if (count > 0 && projected > this.maxBatchBytes) {
        break;
      }
      totalBytes = projected;
      count += 1;
      if (totalBytes >= this.maxBatchBytes) {
        break;
      }
    }
    const items = this.queue.splice(0, Math.max(1, count));
    for (const item of items) {
      this.queuedBytes = Math.max(0, this.queuedBytes - item.byteLength);
    }
    return items;
  }

  private triggerDrain(deadlineMs?: number, allowRequeue = true, enforceRequestTimeout = false): Promise<void> {
    if (this.activeDrain) {
      return this.activeDrain;
    }
    const run = (async () => {
      while (!this.aborted) {
        this.expirePendingBatchIfAgedOut();
        if (this.pendingBatches.length === 0 && this.queue.length === 0) {
          break;
        }
        if (deadlineMs !== undefined && Date.now() >= deadlineMs) {
          break;
        }
        let items: QueuedSpanItem[];
        let idempotencyKey: string;
        let retainedAtMs: number | undefined;
        if (this.pendingBatches.length > 0) {
          const nextPending = this.pendingBatches.shift()!;
          items = nextPending.items;
          idempotencyKey = nextPending.idempotencyKey;
          retainedAtMs = nextPending.retainedAtMs;
        } else {
          items = this.drainQueueBatch();
          idempotencyKey = crypto.randomUUID();
        }
        const controller = new AbortController();
        this.activeAbort = controller;
        const remainingMs =
          enforceRequestTimeout && deadlineMs !== undefined
            ? Math.max(20, deadlineMs - Date.now())
            : undefined;
        try {
          const rawBody = `{"spans":[${items.map((item) => item.json).join(",")}]}`;
          await this.client._ingestSpansRawInternal(rawBody, {
            idempotencyKey,
            signal: controller.signal,
            timeoutMs: remainingMs,
          });
          this.exportedSpans += items.length;
          if (this.pendingBatches.length === 0) {
            this.outageAttempt = 0;
            this.outageUntilMs = 0;
          }
          this.markFinished(items.length);
        } catch (err) {
          const nowMs = Date.now();
          const batchRetainedAtMs = retainedAtMs ?? nowMs;
          if (isSplittableRejection(err)) {
            const outcome = BatchSpanProcessor.classifyBatch4xx(err.body ?? "", err.status!);
            if (outcome.ingested > 0 || outcome.shardsWritten > 0) {
              this.failedSpans += items.length;
              this.markFinished(items.length);
              this.notifyExportErrorRaw(items, withPartialAcceptance(err, outcome, idempotencyKey));
              continue;
            }
            if (outcome.isRequestLevel) {
              this.failedSpans += items.length;
              this.markFinished(items.length);
              this.notifyExportErrorRaw(items, err);
              continue;
            }
            if (
              err.status === 413 &&
              items.length > 1 &&
              !this.aborted &&
              !controller.signal.aborted
            ) {
              const mid = Math.floor(items.length / 2);
              const left = items.slice(0, mid);
              const right = items.slice(mid);
              this.pendingBatches.unshift(
                {
                  items: left,
                  idempotencyKey: crypto.randomUUID(),
                  retainedAtMs: batchRetainedAtMs,
                  lastErr: err,
                },
                {
                  items: right,
                  idempotencyKey: crypto.randomUUID(),
                  retainedAtMs: batchRetainedAtMs,
                  lastErr: err,
                }
              );
              continue;
            }
            if (
              (err.status === 400 || err.status === 403 || err.status === 422) &&
              items.length > 1 &&
              !this.aborted &&
              !controller.signal.aborted
            ) {
              const isolatedOutage = await this.isolateRejectedBatch(
                items,
                err,
                controller.signal,
                deadlineMs,
                allowRequeue,
                enforceRequestTimeout,
                batchRetainedAtMs
              );
              if (isolatedOutage || controller.signal.aborted || this.aborted) {
                break;
              }
              continue;
            }
          }
          if (
            allowRequeue &&
            this.client._maxRetries > 0 &&
            !this.closed &&
            !this.aborted &&
            !controller.signal.aborted &&
            isRetryableOutageError(err) &&
            nowMs - batchRetainedAtMs < this.maxBatchAgeMs
          ) {
            this.pendingBatches.unshift({
              items,
              idempotencyKey,
              retainedAtMs: batchRetainedAtMs,
              lastErr: err,
            });
            const backoffMs = Math.min(
              this.client._backoffMaxMs,
              this.client._backoffBaseMs * 2 ** Math.min(this.outageAttempt, 10)
            );
            this.outageAttempt += 1;
            this.outageUntilMs = nowMs + backoffMs;
            break;
          }
          if (this.pendingBatches.length === 0) {
            this.outageAttempt = 0;
            this.outageUntilMs = 0;
          }
          this.failedSpans += items.length;
          this.markFinished(items.length);
          this.notifyExportErrorRaw(items, err);
          if (controller.signal.aborted || this.aborted) {
            break;
          }
        } finally {
          if (this.activeAbort === controller) {
            this.activeAbort = undefined;
          }
        }
      }
    })();
    const tracked = run.finally(() => {
      if (this.activeDrain === tracked) {
        this.activeDrain = undefined;
      }
    });
    this.activeDrain = tracked;
    return tracked;
  }

  private static classifyBatch4xx(
    body: string,
    status: number
  ): { ingested: number; shardsWritten: number; isRequestLevel: boolean } {
    let ingested = 0;
    let shardsWritten = 0;
    let parsedObj: Record<string, unknown> | undefined;
    if (body) {
      try {
        const parsed = JSON.parse(body);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          parsedObj = parsed as Record<string, unknown>;
          if (typeof parsedObj.ingested === "number" && Number.isInteger(parsedObj.ingested) && parsedObj.ingested > 0) {
            ingested = parsedObj.ingested;
          }
          if (
            typeof parsedObj.shards_written === "number" &&
            Number.isInteger(parsedObj.shards_written) &&
            parsedObj.shards_written > 0
          ) {
            shardsWritten = parsedObj.shards_written;
          }
        }
      } catch {
        // Non-JSON error body.
      }
    }
    if (status === 413) {
      return { ingested, shardsWritten, isRequestLevel: false };
    }
    let errText = "";
    if (parsedObj) {
      const raw = parsedObj.error ?? parsedObj.message ?? "";
      if (typeof raw === "string") errText = raw.toLowerCase();
    } else {
      errText = (body || "").toLowerCase();
    }
    // A tenant or region rule may refuse single spans of a batch. Every other 403 refuses the
    // whole request, so splitting it would only repeat the refusal.
    if (status === 403) {
      const perSpanPolicy =
        (errText.includes("cross-tenant span write rejected") &&
          !errText.includes("unknown role") &&
          !errText.includes("invalid trace_id policy")) ||
        (errText.includes("must specify") && errText.includes("on span write")) ||
        errText.includes("geo_residency_violation:");
      return { ingested, shardsWritten, isRequestLevel: !perSpanPolicy };
    }
    const markers = [
      "malformed host",
      "host header",
      "invalid host",
      "missing host",
      "malformed request",
      "invalid request line",
      "unsupported media type",
      "invalid content-type",
      "missing content-type",
      "invalid authorization",
      "unauthorized",
      "forbidden",
      "unknown route",
      "method not allowed",
    ];
    const isRequestLevel = markers.some((m) => errText.includes(m));
    return { ingested, shardsWritten, isRequestLevel };
  }

  private async isolateRejectedBatch(
    items: QueuedSpanItem[],
    initialErr: unknown,
    signal: AbortSignal,
    deadlineMs: number | undefined,
    allowRequeue: boolean,
    enforceRequestTimeout: boolean,
    batchRetainedAtMs: number
  ): Promise<boolean> {
    interface SplitChunk {
      items: QueuedSpanItem[];
      rawBody: string;
      idempotencyKey: string;
      retainedAtMs: number;
    }
    const makeChunk = (chunkItems: QueuedSpanItem[]): SplitChunk => ({
      items: chunkItems,
      rawBody: `{"spans":[${chunkItems.map((item) => item.json).join(",")}]}`,
      idempotencyKey: crypto.randomUUID(),
      retainedAtMs: batchRetainedAtMs,
    });
    const mid = Math.floor(items.length / 2);
    const stack: SplitChunk[] = [makeChunk(items.slice(mid)), makeChunk(items.slice(0, mid))];
    const isolatedFailed: QueuedSpanItem[] = [];
    let lastErr: unknown = initialErr;
    let outagePaused = false;
    let acceptedSpans = 0;
    let consecutiveSingleRejects = 0;
    let requestsSent = 0;
    const maxConsecutiveSingleRejects = 8;
    const maxSplitRequests = Math.max(64, items.length * 2);

    while (stack.length > 0) {
      const chunk = stack.pop()!;
      if (chunk.items.length === 0) continue;
      if (this.aborted || signal.aborted || (deadlineMs !== undefined && Date.now() >= deadlineMs)) {
        const remaining: SplitChunk[] = [chunk];
        while (stack.length > 0) {
          remaining.push(stack.pop()!);
        }
        if (allowRequeue && !this.closed && !this.aborted && !signal.aborted) {
          const requeued: PendingBatchState[] = remaining.map((rChunk) => ({
            items: rChunk.items,
            idempotencyKey: rChunk.idempotencyKey,
            retainedAtMs: rChunk.retainedAtMs,
            lastErr,
          }));
          this.pendingBatches.unshift(...requeued);
        } else {
          for (const rChunk of remaining) {
            isolatedFailed.push(...rChunk.items);
          }
        }
        outagePaused = true;
        break;
      }
      const remainingMs =
        enforceRequestTimeout && deadlineMs !== undefined
          ? Math.max(20, deadlineMs - Date.now())
          : undefined;
      requestsSent += 1;
      try {
        await this.client._ingestSpansRawInternal(chunk.rawBody, {
          idempotencyKey: chunk.idempotencyKey,
          signal,
          timeoutMs: remainingMs,
        });
        this.exportedSpans += chunk.items.length;
        acceptedSpans += chunk.items.length;
        consecutiveSingleRejects = 0;
        this.markFinished(chunk.items.length);
      } catch (subErr) {
        if (isSplittableRejection(subErr)) {
          lastErr = subErr;
          const outcome = BatchSpanProcessor.classifyBatch4xx(subErr.body ?? "", subErr.status!);
          if (outcome.ingested > 0 || outcome.shardsWritten > 0) {
            lastErr = withPartialAcceptance(subErr, outcome, chunk.idempotencyKey);
            isolatedFailed.push(...chunk.items);
            continue;
          }
          if (outcome.isRequestLevel) {
            isolatedFailed.push(...chunk.items);
            while (stack.length > 0) {
              isolatedFailed.push(...stack.pop()!.items);
            }
            break;
          }
          if (chunk.items.length === 1) {
            consecutiveSingleRejects += 1;
            isolatedFailed.push(...chunk.items);
            if (
              (acceptedSpans === 0 && consecutiveSingleRejects >= maxConsecutiveSingleRejects) ||
              requestsSent >= maxSplitRequests
            ) {
              while (stack.length > 0) {
                isolatedFailed.push(...stack.pop()!.items);
              }
              break;
            }
            continue;
          }
          if (requestsSent >= maxSplitRequests) {
            isolatedFailed.push(...chunk.items);
            while (stack.length > 0) {
              isolatedFailed.push(...stack.pop()!.items);
            }
            break;
          }
          if (!this.aborted && !signal.aborted) {
            const subMid = Math.floor(chunk.items.length / 2);
            stack.push(
              makeChunk(chunk.items.slice(subMid)),
              makeChunk(chunk.items.slice(0, subMid))
            );
          } else {
            isolatedFailed.push(...chunk.items);
          }
          continue;
        }
        const nowMs = Date.now();
        if (
          allowRequeue &&
          this.client._maxRetries > 0 &&
          !this.closed &&
          !this.aborted &&
          !signal.aborted &&
          isRetryableOutageError(subErr) &&
          nowMs - chunk.retainedAtMs < this.maxBatchAgeMs
        ) {
          const remaining: SplitChunk[] = [chunk];
          while (stack.length > 0) {
            remaining.push(stack.pop()!);
          }
          // Preserve each child chunk's exact idempotencyKey and retainedAtMs across retries.
          const requeued: PendingBatchState[] = remaining.map((rChunk) => ({
            items: rChunk.items,
            idempotencyKey: rChunk.idempotencyKey,
            retainedAtMs: rChunk.retainedAtMs,
            lastErr: subErr,
          }));
          this.pendingBatches.unshift(...requeued);
          const backoffMs = Math.min(
            this.client._backoffMaxMs,
            this.client._backoffBaseMs * 2 ** Math.min(this.outageAttempt, 10)
          );
          this.outageAttempt += 1;
          this.outageUntilMs = nowMs + backoffMs;
          outagePaused = true;
          break;
        }
        lastErr = subErr;
        isolatedFailed.push(...chunk.items);
        if (signal.aborted || this.aborted) {
          while (stack.length > 0) {
            isolatedFailed.push(...stack.pop()!.items);
          }
          break;
        }
      }
    }

    if (isolatedFailed.length > 0) {
      this.failedSpans += isolatedFailed.length;
      this.markFinished(isolatedFailed.length);
      this.notifyExportErrorRaw(isolatedFailed, lastErr);
    }
    return outagePaused;
  }

  async flush(timeoutMs = 10_000): Promise<boolean> {
    const target = this.enqueuedCount;
    this.expirePendingBatchIfAgedOut();
    if (this.finishedCount >= target) {
      return true;
    }
    const deadlineMs = Date.now() + Math.max(0, timeoutMs);
    if (timeoutMs <= 0) {
      await this.triggerDrain(deadlineMs);
      return this.finishedCount >= target;
    }
    let attemptedOwnDrain = false;
    while (!this.aborted && this.finishedCount < target) {
      this.expirePendingBatchIfAgedOut();
      if (this.finishedCount >= target) {
        return true;
      }
      const rem = deadlineMs - Date.now();
      if (rem <= 0) {
        break;
      }
      const hadActive = Boolean(this.activeDrain);
      if (!hadActive && this.queue.length === 0 && this.pendingBatches.length === 0) {
        return this.finishedCount >= target;
      }
      if (!hadActive && attemptedOwnDrain && this.pendingBatches.length > 0) {
        // Outage retained pendingBatches on our own drain; avoid spinning until deadline.
        return false;
      }
      const drain = hadActive ? this.activeDrain! : this.triggerDrain(deadlineMs);
      if (!hadActive) {
        attemptedOwnDrain = true;
      }
      let waiterEntry: { target: number; resolve: () => void } | undefined;
      const reachedTarget = new Promise<void>((resolve) => {
        waiterEntry = { target, resolve };
        this.flushWaiters.push(waiterEntry);
      });
      let timerId: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          drain,
          reachedTarget,
          new Promise<void>((resolve) => {
            timerId = setTimeout(resolve, rem);
          }),
        ]);
      } finally {
        if (timerId !== undefined) {
          clearTimeout(timerId);
        }
        if (waiterEntry !== undefined) {
          const idx = this.flushWaiters.indexOf(waiterEntry);
          if (idx >= 0) {
            this.flushWaiters.splice(idx, 1);
          }
        }
      }
      if (this.finishedCount >= target) {
        return true;
      }
    }
    return this.finishedCount >= target;
  }

  async close(timeoutMs = 10_000): Promise<void> {
    await this.shutdown(timeoutMs);
  }

  async shutdown(timeoutMs = 10_000): Promise<void> {
    this.closed = true;
    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    const totalMs = Math.max(0, timeoutMs);
    const deadlineMs = Date.now() + totalMs;
    if (totalMs === 0) {
      this.aborted = true;
      this.activeAbort?.abort();
      if (this.activeDrain) {
        await this.activeDrain;
      }
    } else {
      const graceEndMs = Date.now() + Math.max(10, Math.floor(totalMs * 0.7));
      while (!this.aborted) {
        const remGrace = graceEndMs - Date.now();
        if (remGrace <= 0) {
          this.aborted = true;
          this.activeAbort?.abort();
          if (this.activeDrain) {
            await this.activeDrain;
          }
          break;
        }
        const hadActive = Boolean(this.activeDrain);
        if (!hadActive && this.queue.length === 0 && this.pendingBatches.length === 0) {
          break;
        }
        const drain = hadActive ? this.activeDrain! : this.triggerDrain(deadlineMs, false, true);
        let finished = false;
        const marked = drain.then(() => {
          finished = true;
        });
        let timerId: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          marked,
          new Promise<void>((resolve) => {
            timerId = setTimeout(resolve, remGrace);
          }),
        ]);
        if (timerId !== undefined) {
          clearTimeout(timerId);
        }
        if (!finished) {
          this.aborted = true;
          this.activeAbort?.abort();
          await drain;
          break;
        }
      }
    }
    let leftover: QueuedSpanItem[] = [];
    if (this.pendingBatches.length > 0) {
      for (const pb of this.pendingBatches) {
        leftover = leftover.concat(pb.items);
      }
      this.pendingBatches = [];
    }
    if (this.queue.length > 0) {
      leftover = leftover.concat(this.queue.splice(0, this.queue.length));
      this.queuedBytes = 0;
    }
    if (leftover.length > 0) {
      const err = new Error("TrajectDB BatchSpanProcessor closed with unsent spans");
      this.failedSpans += leftover.length;
      this.markFinished(leftover.length);
      this.notifyExportErrorRaw(leftover, err);
    }
  }
}

export class TrajectClient {
  private readonly url: URL;
  private readonly apiKey?: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly backoffBaseMs: number;
  private readonly backoffMaxMs: number;
  private readonly trustedRedirectOrigins: Set<string>;
  private readonly tlsConfig: {
    caCertPem?: string | Buffer;
    caCertPath?: string;
    clientCertPem?: string | Buffer;
    clientCertPath?: string;
    clientKeyPem?: string | Buffer;
    clientKeyPath?: string;
    rejectUnauthorized: boolean;
  };
  private httpAgent?: http.Agent;
  private httpsAgent?: https.Agent;
  readonly batchProcessor?: BatchSpanProcessor;

  constructor(opts: TrajectClientOptions = {}) {
    this.url = new URL(opts.baseUrl ?? "http://127.0.0.1:4318");
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.maxRetries = Math.max(0, opts.maxRetries ?? 3);
    this.backoffBaseMs = Math.max(1, opts.backoffBaseMs ?? 200);
    this.backoffMaxMs = Math.max(this.backoffBaseMs, opts.backoffMaxMs ?? 10_000);
    this.trustedRedirectOrigins = new Set<string>();
    if (Array.isArray(opts.trustedRedirectOrigins)) {
      for (const raw of opts.trustedRedirectOrigins) {
        try {
          const key = normalizedOriginKey(new URL(String(raw).trim()));
          if (key) this.trustedRedirectOrigins.add(key);
        } catch {
          // Ignore malformed entries.
        }
      }
    }
    this.tlsConfig = {
      caCertPem: opts.caCertPem,
      caCertPath: opts.caCertPath,
      clientCertPem: opts.clientCertPem,
      clientCertPath: opts.clientCertPath,
      clientKeyPem: opts.clientKeyPem,
      clientKeyPath: opts.clientKeyPath,
      rejectUnauthorized: opts.rejectUnauthorized ?? true,
    };

    if (this.url.protocol === "https:") {
      this.httpsAgent = this.buildHttpsAgent();
    } else {
      this.httpAgent = new http.Agent({ keepAlive: true, maxSockets: 16 });
    }

    if (opts.batchExport) {
      this.batchProcessor = new BatchSpanProcessor(this, {
        maxBatchSize: opts.batchSize,
        maxBatchBytes: opts.batchMaxBytes,
        flushIntervalMs: opts.batchFlushMs,
        maxQueueSize: opts.maxQueueSize,
        maxBatchAgeMs: opts.maxBatchAgeMs,
        onDrop: opts.onDrop,
        onExportError: opts.onExportError,
      });
    }
  }

  private buildHttpsAgent(): https.Agent {
    return new https.Agent({
      keepAlive: true,
      maxSockets: 16,
      ca:
        this.tlsConfig.caCertPem ??
        (this.tlsConfig.caCertPath ? fs.readFileSync(this.tlsConfig.caCertPath) : undefined),
      cert:
        this.tlsConfig.clientCertPem ??
        (this.tlsConfig.clientCertPath ? fs.readFileSync(this.tlsConfig.clientCertPath) : undefined),
      key:
        this.tlsConfig.clientKeyPem ??
        (this.tlsConfig.clientKeyPath ? fs.readFileSync(this.tlsConfig.clientKeyPath) : undefined),
      rejectUnauthorized: this.tlsConfig.rejectUnauthorized,
    });
  }

  private getAgentForProtocol(protocol: string): http.Agent | https.Agent {
    if (protocol === "https:") {
      if (!this.httpsAgent) {
        this.httpsAgent = this.buildHttpsAgent();
      }
      return this.httpsAgent;
    }
    if (!this.httpAgent) {
      this.httpAgent = new http.Agent({ keepAlive: true, maxSockets: 16 });
    }
    return this.httpAgent;
  }

  get failedSpans(): number {
    return this.batchProcessor?.failedSpans ?? 0;
  }

  get droppedSpans(): number {
    return this.batchProcessor?.droppedSpans ?? 0;
  }

  enqueueSpan(span: SpanPayload): boolean {
    if (!this.batchProcessor) {
      throw new Error("TrajectClient was not created with batchExport: true");
    }
    return this.batchProcessor.enqueue(span);
  }

  /** @internal */
  get _maxRetries(): number {
    return this.maxRetries;
  }

  /** @internal */
  get _backoffBaseMs(): number {
    return this.backoffBaseMs;
  }

  /** @internal */
  get _backoffMaxMs(): number {
    return this.backoffMaxMs;
  }

  /**
   * Close the client. When `batchExport: true` is enabled, initiates a bounded
   * flush of queued spans and destroys HTTP agents after the flush finishes.
   * Prefer `await client.closeAsync()` when you want to await flush completion.
   */
  close(): void {
    if (this.batchProcessor) {
      void this.batchProcessor.shutdown(10_000).finally(() => {
        this.httpAgent?.destroy();
        this.httpsAgent?.destroy();
      });
      return;
    }
    this.httpAgent?.destroy();
    this.httpsAgent?.destroy();
  }

  async closeAsync(timeoutMs = 10_000): Promise<void> {
    if (this.batchProcessor) {
      await this.batchProcessor.shutdown(timeoutMs);
    }
    this.httpAgent?.destroy();
    this.httpsAgent?.destroy();
  }

  /** @internal */
  async _ingestSpansInternal(
    spans: SpanPayload[],
    opts: { idempotencyKey?: string; signal?: AbortSignal; timeoutMs?: number } = {}
  ): Promise<Record<string, unknown>> {
    const normalized = spans.map(normalizeSpanPayload);
    const r = await this.requestRaw(
      "POST",
      "/api/v1/spans/batch",
      { spans: normalized },
      "application/json",
      opts
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  /** @internal */
  async _ingestSpansRawInternal(
    rawJson: string,
    opts: { idempotencyKey?: string; signal?: AbortSignal; timeoutMs?: number } = {}
  ): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/api/v1/spans/batch",
      rawJson,
      "application/json",
      opts
    );
    const parsed = parseJsonLossless(r.data.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new SyntaxError("Expected JSON object response from /api/v1/spans/batch");
    }
    return parsed as Record<string, unknown>;
  }

  private async requestRaw(
    method: string,
    reqPath: string,
    body?: Buffer | string | object,
    contentType?: string,
    extraOpts?: {
      idempotencyKey?: string;
      signal?: AbortSignal;
      timeoutMs?: number;
      retryOnlyExplicitRetryAfter?: boolean;
    }
  ): Promise<{ status: number; headers: http.IncomingHttpHeaders; data: Buffer }> {
    const payload =
      body === undefined
        ? undefined
        : Buffer.isBuffer(body)
        ? body
        : typeof body === "string"
        ? Buffer.from(body, "utf8")
        : Buffer.from(stringifyJsonLossless(body), "utf8");

    const upperMethod = method.toUpperCase();
    let mutating = upperMethod === "PUT" || upperMethod === "PATCH" || upperMethod === "DELETE";
    let idempotencyKey = extraOpts?.idempotencyKey;
    const retryOnlyExplicitRetryAfter = Boolean(extraOpts?.retryOnlyExplicitRetryAfter);
    let canRetryAfterSend = !retryOnlyExplicitRetryAfter;
    if (upperMethod === "POST") {
      const cls = classifyPostRoute(reqPath, body);
      mutating = cls.mutating;
      if (!idempotencyKey && cls.serverDeduped) {
        idempotencyKey = crypto.randomUUID();
      }
      canRetryAfterSend = !retryOnlyExplicitRetryAfter && (cls.autoRetryable || Boolean(idempotencyKey));
    }

    const basePath = this.url.pathname.replace(/\/$/, "");
    const targetPath = `${basePath}${reqPath}`;
    const initialUrl = new URL(this.url.origin + targetPath);
    const signal = extraOpts?.signal;
    const effTimeoutMs =
      extraOpts?.timeoutMs !== undefined ? Math.min(this.timeoutMs, extraOpts.timeoutMs) : this.timeoutMs;
    let outcomeAmbiguous = false;
    let serverReportedAmbiguous = false;
    let deleteSentAmbiguous = false;
    let lastErr: unknown;
    const MAX_REDIRECTS = 10;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      if (signal?.aborted) {
        const abortErr = new Error("TrajectDB request aborted");
        if (
          outcomeAmbiguous &&
          (Boolean(idempotencyKey) || serverReportedAmbiguous || deleteSentAmbiguous)
        ) {
          throw new AmbiguousWriteError(
            `TrajectDB write outcome unknown on ${sanitizeUrlForError(reqPath)} (aborted, Idempotency-Key=${redactIdempotencyKeyForError(idempotencyKey)})`,
            { idempotencyKey: idempotencyKey ?? "", path: reqPath, cause: abortErr, serverReportedAmbiguous }
          );
        }
        throw abortErr;
      }

      let requestSent = false;
      try {
        let currentUrl = initialUrl;
        let res!: {
          status: number;
          headers: http.IncomingHttpHeaders;
          data: Buffer;
        };
        for (let redirects = 0; ; redirects++) {
          requestSent = false;
          const hopUrl = currentUrl;
          res = await new Promise<{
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
            const rawHost = hopUrl.hostname;
            const cleanHost =
              rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
            const reqOpts: https.RequestOptions = {
              protocol: hopUrl.protocol,
              hostname: cleanHost,
              port: hopUrl.port || (hopUrl.protocol === "https:" ? 443 : 80),
              path: `${hopUrl.pathname}${hopUrl.search}`,
              method: upperMethod,
              headers,
              timeout: effTimeoutMs,
              agent: this.getAgentForProtocol(hopUrl.protocol),
            };
            const transport = hopUrl.protocol === "https:" ? https : http;
            let settled = false;
            const cleanupAbort = () => {
              if (signal) signal.removeEventListener("abort", onAbort);
            };
            const doneResolve = (val: {
              status: number;
              headers: http.IncomingHttpHeaders;
              data: Buffer;
            }) => {
              if (!settled) {
                settled = true;
                cleanupAbort();
                resolve(val);
              }
            };
            const doneReject = (err: unknown) => {
              if (!settled) {
                settled = true;
                cleanupAbort();
                reject(err);
              }
            };
            const req = transport.request(reqOpts, (resp) => {
              requestSent = true;
              const chunks: Buffer[] = [];
              resp.on("data", (c: Buffer) => chunks.push(c));
              resp.on("end", () =>
                doneResolve({
                  status: resp.statusCode ?? 500,
                  headers: resp.headers,
                  data: Buffer.concat(chunks),
                })
              );
              resp.on("error", doneReject);
            });
            req.on("error", doneReject);
            const onAbort = () => {
              req.destroy(new Error("TrajectDB request aborted"));
            };
            if (signal) {
              if (signal.aborted) {
                onAbort();
                return;
              }
              signal.addEventListener("abort", onAbort, { once: true });
            }
            req.on("socket", (socket) => {
              const connectEvt = hopUrl.protocol === "https:" ? "secureConnect" : "connect";
              if (!socket.connecting) {
                requestSent = true;
              } else {
                socket.once(connectEvt, () => {
                  requestSent = true;
                });
              }
            });
            req.on("timeout", () => {
              const timeoutErr = new Error("TrajectDB request timeout") as NodeJS.ErrnoException;
              timeoutErr.code = "ETIMEDOUT";
              req.destroy(timeoutErr);
            });
            if (payload) req.write(payload);
            req.end();
          });

          if ((res.status === 307 || res.status === 308) && redirects < MAX_REDIRECTS) {
            const nextUrl = resolveAllowedRedirect(
              currentUrl,
              res.status,
              res.headers["location"],
              this.trustedRedirectOrigins
            );
            if (nextUrl) {
              currentUrl = nextUrl;
              continue;
            }
          }
          break;
        }

        const retryAfterRaw = res.headers["retry-after"] as string | string[] | undefined;
        const hasRetryAfter =
          typeof retryAfterRaw === "string"
            ? retryAfterRaw.trim().length > 0
            : Array.isArray(retryAfterRaw) && retryAfterRaw.some((v) => v.trim().length > 0);
        const isInflight409 =
          !retryOnlyExplicitRetryAfter && res.status === 409 && Boolean(idempotencyKey) && hasRetryAfter;

        if (isInflight409) {
          outcomeAmbiguous = true;
          if (mutating && responseIndicatesAmbiguousWrite(res.data, res.status)) {
            serverReportedAmbiguous = true;
          }
          if (attempt < this.maxRetries) {
            const parsedDelay = parseRetryAfterMs(retryAfterRaw, this.backoffMaxMs);
            const delayMs =
              parsedDelay !== undefined
                ? parsedDelay
                : Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** attempt) *
                  (0.5 + Math.random() * 0.5);
            const keptGoing = await sleepAbortable(delayMs, signal);
            if (keptGoing) continue;
          }
          const bodyStr = res.data.toString("utf8");
          throw new AmbiguousWriteError(
            `TrajectDB write outcome unknown after ${attempt + 1} attempts on ${sanitizeUrlForError(reqPath)} ` +
              `(HTTP 409 in-flight conflict, Idempotency-Key=${redactIdempotencyKeyForError(idempotencyKey)}): ${sanitizeErrorText(bodyStr)}`,
            {
              idempotencyKey: idempotencyKey!,
              path: reqPath,
              status: 409,
              body: bodyStr,
              serverReportedAmbiguous,
              inFlight409: true,
            }
          );
        }

        const retryableStatusAfterSend = retryOnlyExplicitRetryAfter
          ? EXPLICIT_RETRY_AFTER_STATUS.has(res.status) && hasRetryAfter
          : RETRYABLE_STATUS.has(res.status) && canRetryAfterSend;
        if (retryableStatusAfterSend && attempt < this.maxRetries) {
          if (mutating && responseIndicatesAmbiguousWrite(res.data, res.status)) {
            outcomeAmbiguous = true;
            serverReportedAmbiguous = true;
          }
          const parsedDelay = parseRetryAfterMs(retryAfterRaw, this.backoffMaxMs);
          const delayMs =
            parsedDelay !== undefined
              ? parsedDelay
              : Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** attempt) *
                (0.5 + Math.random() * 0.5);
          const keptGoing = await sleepAbortable(delayMs, signal);
          if (keptGoing) continue;
        }

        if (res.status < 200 || res.status >= 300) {
          let bodyStr = res.data.toString("utf8");
          if (mutating && responseIndicatesAmbiguousWrite(res.data, res.status)) {
            outcomeAmbiguous = true;
            serverReportedAmbiguous = true;
          }
          if (res.status >= 300 && res.status < 400) {
            const locRaw = res.headers["location"];
            const loc = Array.isArray(locRaw) ? locRaw[0] : locRaw;
            if (loc) {
              const prefix = `Unexpected HTTP ${res.status} redirect to ${sanitizeUrlForError(loc)}`;
              bodyStr = bodyStr ? `${prefix}: ${bodyStr}` : prefix;
            }
          }
          if (upperMethod === "DELETE" && res.status === 404 && deleteSentAmbiguous) {
            throw new AmbiguousWriteError(
              `TrajectDB DELETE outcome unknown after ${attempt + 1} attempts on ${sanitizeUrlForError(reqPath)} ` +
                `(HTTP 404 after a prior sent attempt lost its reply; the drop may have committed): ${sanitizeErrorText(bodyStr)}`,
              { idempotencyKey: idempotencyKey ?? "", path: reqPath, status: res.status, body: bodyStr }
            );
          }
          if (
            mutating &&
            (serverReportedAmbiguous ||
              (outcomeAmbiguous && (Boolean(idempotencyKey) || deleteSentAmbiguous)))
          ) {
            throw new AmbiguousWriteError(
              `TrajectDB write outcome unknown after ${attempt + 1} attempts on ${sanitizeUrlForError(reqPath)} ` +
                `(HTTP ${res.status}, Idempotency-Key=${redactIdempotencyKeyForError(idempotencyKey)}): ${sanitizeErrorText(bodyStr)}`,
              {
                idempotencyKey: idempotencyKey ?? "",
                path: reqPath,
                status: res.status,
                body: bodyStr,
                serverReportedAmbiguous,
                // An in-flight 409 is handled above, so a 409 here is a definite conflict.
                inFlight409: res.status === 409 ? false : undefined,
              }
            );
          }
          throw new TrajectHttpError(res.status, bodyStr, reqPath);
        }
        return res;
      } catch (err) {
        if (err instanceof TrajectHttpError || err instanceof AmbiguousWriteError) {
          throw err;
        }
        lastErr = err;
        const errCode = (err as NodeJS.ErrnoException | undefined)?.code;
        const definitelyPreSend =
          !requestSent ||
          (typeof errCode === "string" && PRESEND_ERROR_CODES.has(errCode)) ||
          isDnsLookupError(err);
        if (!definitelyPreSend && mutating) {
          if (idempotencyKey) {
            outcomeAmbiguous = true;
          } else if (upperMethod === "DELETE" && !retryOnlyExplicitRetryAfter) {
            outcomeAmbiguous = true;
            deleteSentAmbiguous = true;
          }
        }
        const retryableTransport = isRetryableOutageError(err) || isDnsLookupError(err);
        const mayRetry = (definitelyPreSend || canRetryAfterSend) && retryableTransport;
        if (mayRetry && attempt < this.maxRetries && !signal?.aborted) {
          const delayMs =
            Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** attempt) *
            (0.5 + Math.random() * 0.5);
          const keptGoing = await sleepAbortable(delayMs, signal);
          if (keptGoing) continue;
        }
        if (
          mutating &&
          outcomeAmbiguous &&
          (Boolean(idempotencyKey) || serverReportedAmbiguous || deleteSentAmbiguous)
        ) {
          throw new AmbiguousWriteError(
            `TrajectDB write outcome unknown after ${attempt + 1} attempts on ${sanitizeUrlForError(reqPath)} ` +
              `(transport error: ${sanitizeErrorText(err instanceof Error ? err.name : String(err), 64)}, Idempotency-Key=${redactIdempotencyKeyForError(idempotencyKey)})`,
            { idempotencyKey: idempotencyKey ?? "", path: reqPath, cause: err, serverReportedAmbiguous }
          );
        }
        throw err;
      }
    }
    if (
      mutating &&
      outcomeAmbiguous &&
      (Boolean(idempotencyKey) || serverReportedAmbiguous || deleteSentAmbiguous)
    ) {
      throw new AmbiguousWriteError(
        `TrajectDB write outcome unknown on ${sanitizeUrlForError(reqPath)} (Idempotency-Key=${redactIdempotencyKeyForError(idempotencyKey)})`,
        { idempotencyKey: idempotencyKey ?? "", path: reqPath, cause: lastErr, serverReportedAmbiguous }
      );
    }
    throw lastErr instanceof Error ? lastErr : new Error("TrajectDB request retries exhausted");
  }

  async health(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/health");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async ingestSpan(
    span: SpanPayload,
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    // Distinguish newly created spans (SDK-generated span_id) from partial updates of an
    // existing span ID: preserve end_ns = now when only start_ns is provided on creation.
    const enriched = normalizeSpanPayload(span);
    const hasValidSpanId = typeof enriched.span_id === "string" && enriched.span_id.trim().length > 0;
    const hasValidId = typeof enriched.id === "string" && enriched.id.trim().length > 0;
    let generatedSpanId = false;
    if (!hasValidSpanId && !hasValidId) {
      enriched.span_id = newSpanId();
      generatedSpanId = true;
    }
    if (
      generatedSpanId &&
      enriched.start_ns != null &&
      enriched.end_ns == null &&
      enriched.end_time == null &&
      enriched.end_time_unix_nano == null &&
      enriched.latency_ms == null &&
      enriched.duration_ms == null
    ) {
      const nowNs = BigInt(Date.now()) * 1_000_000n;
      const startBig =
        typeof enriched.start_ns === "bigint"
          ? enriched.start_ns
          : typeof enriched.start_ns === "number" && Number.isFinite(enriched.start_ns)
            ? BigInt(Math.trunc(enriched.start_ns))
            : typeof enriched.start_ns === "string" && /^[+-]?\d+$/.test(enriched.start_ns.trim())
              ? BigInt(enriched.start_ns.trim())
              : undefined;
      const endBig = startBig !== undefined && startBig > nowNs ? startBig : nowNs;
      enriched.end_ns = typeof enriched.start_ns === "bigint" ? endBig : Number(endBig);
    }
    const r = await this.requestRaw(
      "POST",
      "/api/v1/spans",
      enriched,
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async ingestSpans(
    spans: SpanPayload[],
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    const normalized = spans.map(normalizeSpanPayload);
    const r = await this.requestRaw(
      "POST",
      "/api/v1/spans/batch",
      { spans: normalized },
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async ingestOtlpJson(
    otlp: Record<string, unknown>,
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/v1/traces",
      otlp,
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async logVoiceSession(
    session: Record<string, unknown>,
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/api/v1/voice/sessions",
      session,
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async logVoiceTurn(
    turn: Record<string, unknown>,
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/api/v1/voice/turns",
      turn,
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async logSensorFrame(
    frame: Record<string, unknown>,
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/api/v1/robotics/frames",
      frame,
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async query<Row = Record<string, unknown>>(
    sql: string,
    opts?: RequestWriteOptions
  ): Promise<QueryResponse<Row>> {
    const r = await this.requestRaw(
      "POST",
      "/api/v1/query",
      { query: sql },
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as QueryResponse<Row>;
  }

  async queryArrowIpc(sql: string): Promise<Buffer> {
    const r = await this.requestRaw("POST", "/api/v1/flight/query", { query: sql });
    return r.data;
  }

  async exportParquet(sql: string, outPath?: string): Promise<Buffer> {
    const r = await this.requestRaw("POST", "/api/v1/export/parquet", { sql });
    if (outPath) {
      try {
        writeParquetAtomic(outPath, r.data);
      } catch (err) {
        if (err instanceof Error) {
          (err as Error & { data?: Buffer }).data = r.data;
        }
        throw err;
      }
    }
    return r.data;
  }

  async flush(opts?: RequestWriteOptions): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/api/v1/admin/flush",
      {},
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async mcpCall(
    toolName: string,
    args: Record<string, unknown> = {},
    opts?: RequestWriteOptions
  ): Promise<Record<string, unknown>> {
    const r = await this.requestRaw(
      "POST",
      "/mcp",
      {
        jsonrpc: "2.0",
        id: crypto.randomUUID(),
        method: "tools/call",
        params: { name: toolName, arguments: args },
      },
      undefined,
      opts?.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : undefined
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  // ── Factorized Merkle-DAG Query Algebra & Vectorized Analytics (v1.8.0) ────────────────────────

  async scanMerklePii(opts: MerklePiiScanOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {};
    if (opts.tenant !== undefined) body.tenant = opts.tenant;
    if (opts.limit !== undefined) body.limit = opts.limit;
    const r = await this.requestRaw("POST", "/api/v1/merkle/scan-pii", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async analyzeCohortRetention(opts: CohortRetentionOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      table: opts.table,
      entity_col: opts.entity_col,
      bucket_col: opts.bucket_col,
    };
    if (opts.where !== undefined) body.where = opts.where;
    const r = await this.requestRaw("POST", "/api/v1/analytics/cohort-retention", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async analyzeCorrelation(opts: CorrelationOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      table: opts.table,
      columns: opts.columns,
    };
    if (opts.where !== undefined) body.where = opts.where;
    const r = await this.requestRaw("POST", "/api/v1/analytics/correlation", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  // ── v1.9.0 Compaction DAG, Post-Quantum Proofs, CoW Branching, Alerts, Robotics & DLPack ──

  async recordCompaction(
    edge: CompactionEdgePayload,
    opts: RecordCompactionOptions = {}
  ): Promise<Record<string, unknown>> {
    const normalizedEdge: CompactionEdgePayload = { ...edge };
    if (normalizedEdge.timestamp_ns !== undefined) {
      normalizedEdge.timestamp_ns = normalizeInt64Field(
        normalizedEdge.timestamp_ns,
        "CompactionEdgePayload.timestamp_ns"
      );
    }
    const body: Record<string, unknown> = { edge: normalizedEdge };
    if (opts.trace_head !== undefined) body.trace_head = opts.trace_head;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/compaction/record", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async analyzeCompaction(
    traceId: string,
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { trace_id: traceId };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/compaction/analyze", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async proveTrace(traceId: string, tenantId?: string): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { trace_id: traceId };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/security/prove/trace", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async proveErasure(keyName: string): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("POST", "/api/v1/security/prove/erasure", {
      key_name: keyName,
    });
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async verifyProof(proof: Record<string, unknown> | string): Promise<Record<string, unknown>> {
    const body = typeof proof === "string" ? { proof_json: proof } : { proof };
    const r = await this.requestRaw("POST", "/api/v1/security/verify-proof", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listBranches(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/branches${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async diffBranches(
    base: string,
    target: string,
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { base, target };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/branches/diff", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async dropBranch(name: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      name,
      if_exists: opts.if_exists ?? false,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/branches/drop", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listContinuousAlerts(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/alerts${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async alertHistory(opts: AlertHistoryOptions = {}): Promise<Record<string, unknown>> {
    const params: string[] = [`limit=${opts.limit ?? 100}`];
    if (opts.since_seq !== undefined) {
      const sinceSeq = normalizeInt64Field(opts.since_seq, "AlertHistoryOptions.since_seq");
      if (sinceSeq !== undefined && sinceSeq > 0) {
        params.push(`since_seq=${sinceSeq}`);
      }
    }
    if (opts.tenant_id !== undefined) {
      params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    }
    const r = await this.requestRaw("GET", `/api/v1/alerts/history?${params.join("&")}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async streamAlerts(opts: AlertHistoryOptions = {}): Promise<Record<string, unknown>[]> {
    const params: string[] = [`limit=${opts.limit ?? 100}`];
    if (opts.since_seq !== undefined) {
      const sinceSeq = normalizeInt64Field(opts.since_seq, "AlertHistoryOptions.since_seq");
      if (sinceSeq !== undefined && sinceSeq > 0) {
        params.push(`since_seq=${sinceSeq}`);
      }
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
          events.push(parseJsonLossless(payload) as Record<string, unknown>);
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
      return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
    }
    const body: Record<string, unknown> = {
      mcap_base64: buf.toString("base64"),
      max_skew_ns: opts.max_skew_ns ?? 50_000_000,
    };
    if (opts.master_channel !== undefined) body.master_channel = opts.master_channel;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/mcap", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listFlightTriggerPolicies(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/robotics/flight-recorder/policies");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  // v1.10.0 Post-Quantum Attestation, Multi-Cam Video GOP, 4D Spatial, Live PER/GRPO & Iceberg v2 Refs

  async getAttestationPublicKey(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/security/attestation-key");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    if (opts.frame_timestamps_ns !== undefined) {
      body.frame_timestamps_ns = opts.frame_timestamps_ns.map((ts, i) =>
        normalizeUInt64JsonField(ts, `IngestVideoTrackOptions.frame_timestamps_ns[${i}]`)
      );
    }
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/video/ingest", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async sliceVideo(
    trackOrRig: string,
    startNs: number | bigint | string,
    endNs: number | bigint | string,
    opts: SliceVideoOptions = {}
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      track_or_rig: trackOrRig,
      start_ns: normalizeUInt64JsonField(startNs, "sliceVideo.startNs"),
      end_ns: normalizeUInt64JsonField(endNs, "sliceVideo.endNs"),
      format: opts.format ?? "mp4",
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/video/slice", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async ingestSpatial4d(
    entries: Spatial4dEntryInput[],
    tenantId?: string
  ): Promise<Record<string, unknown>> {
    const normalizedEntries = entries.map((entry, i) => ({
      ...entry,
      record_id: normalizeUInt64JsonField(entry.record_id, `Spatial4dEntryInput[${i}].record_id`),
      timestamp_ns: normalizeInt64Field(entry.timestamp_ns, `Spatial4dEntryInput[${i}].timestamp_ns`),
    }));
    const body: Record<string, unknown> = { entries: normalizedEntries };
    if (tenantId !== undefined) body.tenant_id = tenantId;
    const r = await this.requestRaw("POST", "/api/v1/robotics/spatial/ingest", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async querySpatial4d(opts: QuerySpatial4dOptions): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      t_start_ns:
        opts.t_start_ns !== undefined
          ? normalizeUInt64JsonField(opts.t_start_ns, "QuerySpatial4dOptions.t_start_ns")
          : 0,
      limit: opts.limit ?? 100,
    };
    if (opts.t_end_ns !== undefined) {
      body.t_end_ns = normalizeUInt64JsonField(opts.t_end_ns, "QuerySpatial4dOptions.t_end_ns");
    }
    if (opts.lat !== undefined) body.lat = opts.lat;
    if (opts.lon !== undefined) body.lon = opts.lon;
    if (opts.radius_m !== undefined) body.radius_m = opts.radius_m;
    if (opts.min_xyz !== undefined) body.min_xyz = opts.min_xyz;
    if (opts.max_xyz !== undefined) body.max_xyz = opts.max_xyz;
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/robotics/spatial/query", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async samplePerBatch(opts: SamplePerBatchOptions = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      batch_size: opts.batch_size ?? 32,
      beta: opts.beta ?? 0.4,
      seed: opts.seed ?? 42,
    };
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/training/per/sample", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async trainingStreamStats(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/training/stream/stats${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async icebergSetRef(
    namespace: string,
    table: string,
    refName: string,
    snapshotId: number | bigint | string,
    opts: IcebergSetRefOptions = {}
  ): Promise<Record<string, unknown>> {
    const nsEnc = encodePathSegment(namespace, "namespace");
    const tblEnc = encodePathSegment(table, "table");
    const body: Record<string, unknown> = {
      ref_name: refName,
      ref_type: opts.ref_type ?? "branch",
      snapshot_id: normalizeInt64Field(snapshotId, "icebergSetRef.snapshotId"),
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  // v1.11.0 Compliance POST, Incremental Rollup MVs, Streaming Sources & CDC Sinks, Geo-Residency & External Lakehouse

  async verifyCompliance(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/security/compliance-report");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listRollupViews(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/rollups${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async queryRollupView(
    name: string,
    opts: QueryRollupViewOptions = {}
  ): Promise<Record<string, unknown>> {
    const nameEnc = encodePathSegment(name, "rollup view name");
    const params: string[] = [];
    if (opts.start_ns !== undefined) {
      const startNs = normalizeInt64Field(opts.start_ns, "QueryRollupViewOptions.start_ns");
      params.push(`start_ns=${encodeURIComponent(String(startNs))}`);
    }
    if (opts.end_ns !== undefined) {
      const endNs = normalizeInt64Field(opts.end_ns, "QueryRollupViewOptions.end_ns");
      params.push(`end_ns=${encodeURIComponent(String(endNs))}`);
    }
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/rollups/${nameEnc}/query${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async dropRollupView(name: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const nameEnc = encodePathSegment(name, "rollup view name");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const hasTenant = typeof opts.tenant_id === "string" && opts.tenant_id.trim().length > 0;
    const r = await this.requestRaw(
      "DELETE",
      `/api/v1/streaming/rollups/${nameEnc}${qs}`,
      undefined,
      undefined,
      { retryOnlyExplicitRetryAfter: !hasTenant }
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listStreamSources(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/sources${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listCdcSinks(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/streaming/cdc-sinks${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async dropCdcSink(sinkId: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const idEnc = encodePathSegment(sinkId, "sinkId");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw("DELETE", `/api/v1/streaming/cdc-sinks/${idEnc}${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async cdcSinkStats(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/streaming/cdc-sinks/stats");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listGeoResidencyPolicies(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/cluster/geo/policies");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async deleteGeoResidencyPolicy(
    tenantId: string,
    opts: { if_exists?: boolean } = {}
  ): Promise<Record<string, unknown>> {
    const tEnc = encodePathSegment(tenantId, "tenantId");
    const qs = opts.if_exists ? "?if_exists=true" : "";
    const r = await this.requestRaw("DELETE", `/api/v1/cluster/geo/policies/${tEnc}${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async geoReplicationStatus(): Promise<Record<string, unknown>> {
    const r = await this.requestRaw("GET", "/api/v1/cluster/geo/status");
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async listExternalTables(tenantId?: string): Promise<Record<string, unknown>> {
    const qs = tenantId !== undefined ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
    const r = await this.requestRaw("GET", `/api/v1/lake/external-tables${qs}`);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
        const sid = normalizeInt64Field(
          opts.time_travel.snapshot_id,
          "ExternalLakeTimeTravel.snapshot_id"
        );
        tt.snapshot_id = typeof sid === "bigint" ? sid.toString() : sid;
      }
      if (opts.time_travel.ref_name !== undefined) tt.ref_name = opts.time_travel.ref_name;
      if (opts.time_travel.as_of_timestamp_ms !== undefined) {
        const asOf = normalizeInt64Field(
          opts.time_travel.as_of_timestamp_ms,
          "ExternalLakeTimeTravel.as_of_timestamp_ms"
        );
        tt.as_of_timestamp_ms = typeof asOf === "bigint" ? asOf.toString() : asOf;
      }
      if (Object.keys(tt).length > 0) body.time_travel = tt;
    } else {
      const tt: Record<string, unknown> = {};
      if (opts.snapshot_id !== undefined) {
        const sid = normalizeInt64Field(opts.snapshot_id, "QueryExternalLakeOptions.snapshot_id");
        tt.snapshot_id = typeof sid === "bigint" ? sid.toString() : sid;
      }
      if (opts.ref_name !== undefined) tt.ref_name = opts.ref_name;
      if (opts.as_of_timestamp_ms !== undefined) {
        const asOf = normalizeInt64Field(
          opts.as_of_timestamp_ms,
          "QueryExternalLakeOptions.as_of_timestamp_ms"
        );
        tt.as_of_timestamp_ms = typeof asOf === "bigint" ? asOf.toString() : asOf;
      }
      if (Object.keys(tt).length > 0) body.time_travel = tt;
    }
    if (opts.tenant_id !== undefined) body.tenant_id = opts.tenant_id;
    const r = await this.requestRaw("POST", "/api/v1/lake/query", body);
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
  }

  async dropExternalTable(name: string, opts: DropOptions = {}): Promise<Record<string, unknown>> {
    const nameEnc = encodePathSegment(name, "external table name");
    const params: string[] = [];
    if (opts.tenant_id !== undefined) params.push(`tenant_id=${encodeURIComponent(opts.tenant_id)}`);
    if (opts.if_exists) params.push("if_exists=true");
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    const r = await this.requestRaw(
      "DELETE",
      `/api/v1/lake/external-tables/${nameEnc}${qs}`,
      undefined,
      undefined,
      { retryOnlyExplicitRetryAfter: true }
    );
    return parseJsonLossless(r.data.toString("utf8")) as Record<string, unknown>;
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
  /**
   * Optional maximum wait time in milliseconds for a Windows `embedded-session` command
   * (`open`, `save`, `close`). Defaults to `0` (wait while the session child process remains
   * alive, matching the Unix `spawnSync` path so multi-GiB `.tdb` bundles never hit a 60 s cap).
   */
  sessionTimeoutMs?: number;
}

/**
 * Zero-server embedded TrajectDB wrapper for Node.js/TypeScript ("SQLite for AI Agents").
 * Supports `":memory:"`, native directories, and single-file portable `.tdb` containers.
 * A bundle can contain up to 16 GiB uncompressed, including paths and entry headers.
 * Failed packing keeps this handle open and reports the retained working directory.
 */
function validateEmbeddedStatementEnvelope(parsed: unknown, index: number): Record<string, unknown> {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Embedded query statement ${index} returned non-object JSON envelope`);
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.error !== undefined && obj.error !== null && obj.error !== "") {
    const detail = typeof obj.error === "string" ? obj.error : JSON.stringify(obj.error);
    throw new Error(`Embedded query statement ${index} failed: ${sanitizeErrorText(detail, 256)}`);
  }
  if (obj.ok === false) {
    const detail = typeof obj.message === "string" ? obj.message : "statement reported ok=false";
    throw new Error(`Embedded query statement ${index} failed: ${sanitizeErrorText(detail, 256)}`);
  }
  return obj;
}

function validateEmbeddedQueryResponse<Row>(obj: Record<string, unknown>): QueryResponse<Row> {
  const hasTabularShape = Array.isArray(obj.columns) && Array.isArray(obj.rows);
  const hasCommandShape =
    typeof obj.affected_rows === "number" ||
    typeof obj.affected_rows === "bigint" ||
    typeof obj.row_count === "number" ||
    typeof obj.row_count === "bigint" ||
    typeof obj.status === "string" ||
    typeof obj.text === "string" ||
    obj.ok === true;
  if (!hasTabularShape && !hasCommandShape) {
    throw new Error("Embedded query returned malformed response envelope missing columns/rows");
  }
  return obj as QueryResponse<Row>;
}

function parseEmbeddedQueryOutput<Row = unknown[]>(out: string): QueryResponse<Row> {
  const trimmed = out.trim();
  try {
    const single = validateEmbeddedStatementEnvelope(parseJsonLossless(trimmed), 0);
    return validateEmbeddedQueryResponse<Row>(single);
  } catch (singleErr) {
    if (!(singleErr instanceof SyntaxError)) {
      throw singleErr;
    }
    const lines = trimmed
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    if (lines.length <= 1) {
      throw singleErr;
    }
    let lastObj: Record<string, unknown> | undefined;
    for (let idx = 0; idx < lines.length; idx += 1) {
      lastObj = validateEmbeddedStatementEnvelope(parseJsonLossless(lines[idx]), idx);
    }
    return validateEmbeddedQueryResponse<Row>(lastObj!);
  }
}

export class EmbeddedTrajectDb {
  private readonly targetPath: string;
  private readonly isMemory: boolean;
  private readonly isSingleFile: boolean;
  private workDir = "";
  private readonly bin: string;
  private readonly sessionTimeoutMs: number;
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
    this.sessionTimeoutMs =
      opts.sessionTimeoutMs !== undefined && Number.isFinite(opts.sessionTimeoutMs) && opts.sessionTimeoutMs > 0
        ? opts.sessionTimeoutMs
        : 0;
    if (this.isMemory) {
      this.workDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb-tdb-"));
    } else if (this.isSingleFile) {
      try {
        // Canonicalize only for lock identity / directory creation so user-facing errors and
        // recovery hints preserve the path the caller supplied (important on Windows where
        // realpath/canonicalize can expand 8.3 short names).
        const lockTarget = canonicalizeBundleTarget(this.targetPath);
        const dir = path.dirname(lockTarget);
        fs.mkdirSync(dir, { recursive: true });
        if (process.platform === "win32") {
          // Delegate locking and sibling workspace management to a persistent
          // `trajectdb embedded-session` process that holds LockFileEx on the shared
          // sidecar (never unlinked, released on crash while leaving the sibling
          // workspace in place for crash recovery on the next open).
          this.sessionControlDir = fs.mkdtempSync(path.join(os.tmpdir(), "trajectdb-sess-"));
          const child = childProcess.spawn(
            this.bin,
            ["embedded-session", this.targetPath, this.sessionControlDir],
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
          const reply = this.waitForSessionRes(0, "embedded-open");
          if (!reply.startsWith("OK:")) {
            throw new Error(`trajectdb embedded-open failed: unexpected session reply '${reply}'`);
          }
          const parsedWorkDir = JSON.parse(reply.slice(3));
          if (typeof parsedWorkDir !== "string" || parsedWorkDir.length === 0) {
            throw new Error("trajectdb embedded-open failed: invalid workspace path from session");
          }
          this.workDir = parsedWorkDir;
          this.sessionReady = true;
        } else {
          const base = path.basename(lockTarget);
          const sidecar = base.toLowerCase().endsWith(".tdb")
            ? `.${base.slice(0, -4)}.tdb.lock`
            : `.${base}.lock`;
          const lockPath = path.join(dir, sidecar);
          // The CLI validates and locks this open file description before preparing
          // a recoverable sibling workspace next to the bundle. Keep our descriptor
          // across child exits and atomic saves.
          this.lockFd = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_RDWR | fs.constants.O_NOFOLLOW, 0o600);
          const out = this.runCli(["embedded-open", this.targetPath], this.lockFd).trim();
          const parsedWorkDir = JSON.parse(out);
          if (typeof parsedWorkDir !== "string" || parsedWorkDir.length === 0) {
            throw new Error("trajectdb embedded-open failed: invalid workspace path");
          }
          this.workDir = parsedWorkDir;
        }
      } catch (err) {
        try {
          this.cleanup();
        } catch {
          // Preserve the primary open error while still releasing descriptors.
        }
        throw err;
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

  private waitForSessionRes(seq: number, label: string): string {
    const resPath = path.join(this.sessionControlDir!, `res.${seq}`);
    const startedAt = Date.now();
    const deadline = this.sessionTimeoutMs > 0 ? startedAt + this.sessionTimeoutMs : Number.POSITIVE_INFINITY;
    while (Date.now() < deadline) {
      if (fs.existsSync(resPath)) {
        const reply = fs.readFileSync(resPath, "utf8").trim();
        try { fs.unlinkSync(resPath); } catch { /* ignore */ }
        if (reply === "OK" || reply.startsWith("OK:")) return reply;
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
      const elapsed = Date.now() - startedAt;
      const pollMs = elapsed < 1_000 ? 5 : 25;
      const waitMs = Number.isFinite(deadline) ? Math.max(1, Math.min(pollMs, deadline - Date.now())) : pollMs;
      this.sleepSync(waitMs);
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
    const normalized = spans.map(normalizeSpanPayload);
    const tmp = path.join(os.tmpdir(), `tdb-ingest-${crypto.randomUUID()}.jsonl`);
    try {
      fs.writeFileSync(tmp, normalized.map((s) => stringifyJsonLossless(s)).join("\n") + "\n", "utf8");
      this.dirty = true;
      this.runCli(["ingest", "--data", this.workDir, "--file", tmp]);
    } finally {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    }
  }

  query<Row = unknown[]>(sql: string): QueryResponse<Row> {
    this.assertOpen();
    // SQL also accepts writes, so retain the workspace on any failed publish.
    this.dirty = true;
    const out = this.runCli(["query", "--data", this.workDir, "--format", "json", "--sql-stdin"], undefined, sql);
    return parseEmbeddedQueryOutput<Row>(out);
  }

  stats(): QueryResponse<unknown[]> {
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
    let retireError: unknown;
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
        } catch (err) {
          retireError = err;
          try { this.sessionChild.kill(); } catch { /* ignore */ }
        } finally {
          try { this.sessionChild.stdin?.end(); } catch { /* ignore */ }
          this.sessionChild = undefined;
          this.sessionReady = false;
        }
      }
      if (this.sessionControlDir !== undefined) {
        fs.rmSync(this.sessionControlDir, { recursive: true, force: true });
        this.sessionControlDir = undefined;
      }
      if (this.isMemory) {
        if (this.workDir !== "") {
          fs.rmSync(this.workDir, { recursive: true, force: true });
        }
      } else if (this.isSingleFile && this.lockFd !== undefined && this.workDir !== "") {
        try {
          this.runCli(["embedded-retire", this.targetPath, this.workDir], this.lockFd);
        } catch (err) {
          retireError = err;
        }
      }
    } finally {
      if (this.lockFd !== undefined) {
        fs.closeSync(this.lockFd);
        this.lockFd = undefined;
      }
    }
    if (retireError !== undefined) {
      throw retireError;
    }
  }

  close(): void {
    if (this.closed) return;
    let saveFailed = false;
    try {
      this.save();
    } catch (err) {
      saveFailed = true;
      throw err;
    } finally {
      // Keep a failed dirty handle and its lock retryable. The private working
      // copy may contain the only surviving version of an acknowledged write.
      if (!this.dirty) {
        this.closed = true;
        if (saveFailed) {
          try {
            this.cleanup();
          } catch {
            // Preserve the primary save failure.
          }
        } else {
          this.cleanup();
        }
      }
    }
  }
}

export function openEmbedded(targetPath: string, opts?: EmbeddedDbOptions): EmbeddedTrajectDb {
  return new EmbeddedTrajectDb(targetPath, opts);
}
