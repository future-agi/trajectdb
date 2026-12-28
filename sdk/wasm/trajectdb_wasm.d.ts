/**
 * TrajectDB Edge WebAssembly SDK TypeScript Definitions.
 *
 * Zero-dependency ES module wrapper around `trajectdb.wasm` supporting:
 * - Universal 6-modality content-addressed deduplication (BLAKE3 + FastCDC + LZ4)
 * - Crash-safe CRC32C-framed micro-WAL (`TEDW\x01`) for OPFS and snapshot persistence for IndexedDB
 * - Bidirectional BLAKE3 Merkle-hash delta sync (`Edge <-> Cloud`)
 * - Compact SQ8 + 1-bit sign sketch vector search, BM25, and RRF hybrid search
 * - Bi-temporal cognitive agent memory with 1-hop knowledge graph
 * - Embedded SQL engine over local virtual tables
 */

export type EdgeDistanceMetric = "cosine" | "dot" | "l2";

export interface EdgeMessage {
  role: string;
  content: string;
}

export interface EdgeSpanInput {
  span_id?: string;
  trace_id?: string;
  parent_span_id?: string;
  name?: string;
  kind?: string;
  model?: string;
  tool_name?: string;
  tool_args?: string;
  tool_result?: string;
  status?: string;
  error_message?: string;
  timestamp_ms?: number;
  latency_ms?: number;
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
  output_text?: string;
  /**
   * @deprecated Unsupported on `ingestSpan()`. Pass `messages` on the span or call
   * `ingestMessages()` to link a prompt head. Only `null` / `undefined` are accepted for
   * migration compatibility; non-null values throw `TypeError` at runtime.
   */
  prompt_head_hash?: null | undefined;
  messages?: EdgeMessage[] | [string, string][];
  attrs?: Record<string, unknown>;
}

export interface EdgeIngestMessagesMeta {
  span_id?: string;
  parent_span_id?: string;
  name?: string;
  kind?: string;
  model?: string;
  tool_name?: string;
  tool_args?: string;
  tool_result?: string;
  status?: string;
  error_message?: string;
  timestamp_ms?: number;
  latency_ms?: number;
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
  output_text?: string;
  attrs?: Record<string, unknown>;
}

export interface EdgeIngestResult {
  span_id: string;
  trace_id: string;
  head_hash: string;
  total_turns: number;
  reused_prefix_turns: number;
  new_nodes: number;
  logical_bytes: number;
  physical_bytes_added: number;
  kv_cache_reuse_ratio: number;
}

export interface EdgeCacheBustCliff {
  trace_id: string;
  span_id: string;
  turn_index: number;
  total_turns: number;
  previous_reuse_ratio: number;
  current_reuse_ratio: number;
  busted_tokens_est: number;
}

export interface EdgeKvCacheStats {
  total_conversations: number;
  total_merkle_nodes: number;
  total_logical_bytes: number;
  total_physical_bytes: number;
  compression_dedup_ratio: number;
  total_turns_ingested: number;
  reused_prefix_turns: number;
  kv_cache_reuse_ratio: number;
  cache_bust_cliffs: EdgeCacheBustCliff[];
}

export interface EdgeDedupStats {
  logical_bytes_total: number;
  stored_bytes_total: number;
  dedup_ratio: number;
  unique_chunks: number;
  total_chunk_refs: number;
  chunk_logical_bytes: number;
  chunk_stored_bytes: number;
  unique_strings: number;
  total_string_refs: number;
  string_logical_bytes: number;
  string_stored_bytes: number;
  unique_vectors: number;
  total_vector_refs: number;
  vector_logical_bytes: number;
  vector_stored_bytes: number;
  frames_stored: number;
  frame_logical_bytes: number;
  frame_stored_bytes: number;
  sensor_frames_stored: number;
  sensor_logical_bytes: number;
  sensor_stored_bytes: number;
}

export interface EdgeStats {
  spans: number;
  merkle_nodes: number;
  blobs: number;
  vectors: number;
  memories: number;
  memory_edges: number;
  frames: number;
  sensor_frames: number;
  kv_cache: EdgeKvCacheStats;
  dedup: EdgeDedupStats;
}

export interface EdgeSearchHit {
  id: string;
  kind: string;
  namespace: string;
  score: number;
  text: string | null;
  metadata: Record<string, unknown>;
}

export interface EdgeMemoryNeighbor {
  relation: string;
  direction: "in" | "out";
  target_id: string;
  target_content: string | null;
}

export interface EdgeMemoryHit {
  id: string;
  user_id: string;
  content: string;
  score: number;
  valid_from_ms: number;
  valid_until_ms: number | null;
  importance: number;
  neighbors: EdgeMemoryNeighbor[];
}

export interface EdgeLoopFinding {
  trace_id: string;
  step_signature: string;
  repeat_count: number;
  start_index: number;
  span_ids: string[];
}

export interface EdgeQueryResult {
  columns: string[];
  rows: unknown[][];
  row_count: number;
}

export interface EdgeWalStats {
  enabled: boolean;
  persistent_file: boolean;
  sync_on_append: boolean;
  wal_seq: number;
  frames_since_checkpoint: number;
  bytes_since_checkpoint: number;
  checkpoint_threshold_bytes: number;
  needs_checkpoint: boolean;
  total_checkpoints: number;
  recovered_frames: number;
  truncated_tail_bytes: number;
}

export interface EdgeWalReplayReport {
  frames_replayed: number;
  valid_bytes: number;
  truncated_tail_bytes: number;
  last_seq: number;
}

export interface EdgeCheckpointReport {
  ok: boolean;
  snapshot_bytes: number;
  wal_bytes_cleared: number;
  wal_frames_cleared: number;
  total_checkpoints: number;
}

export interface EdgeSyncManifest {
  chunk_hashes: string[];
  merkle_heads: string[];
  span_ids: string[];
  memory_ids: string[];
  span_hashes: string[];
  memory_hashes: string[];
  blob_hashes: string[];
  edge_hashes: string[];
  sync_seq: number;
}

export interface EdgeSyncChunk {
  hash: string;
  raw_len: number;
  lz4_b64?: string;
  data_b64?: string;
}

export interface EdgeSyncBlob {
  hash: string;
  raw_len: number;
  chunk_hashes: string[];
}

export interface EdgeSyncMerkleNode {
  hash: string;
  parent?: string;
  depth: number;
  role: string;
  content_blob: string;
  raw_len: number;
  token_est: number;
}

export interface EdgeSyncSpan {
  span_id: string;
  trace_id: string;
  parent_span_id?: string;
  name: string;
  kind: string;
  model?: string;
  tool_name?: string;
  tool_args_blob?: string;
  tool_result_blob?: string;
  status: string;
  error_blob?: string;
  timestamp_ms: number;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  prompt_head_hash?: string;
  output_blob?: string;
  attrs_blob?: string;
}

export interface EdgeSyncMemory {
  id: string;
  user_id: string;
  content_blob: string;
  content?: string;
  embedding?: number[];
  valid_from_ms: number;
  valid_until_ms?: number;
  ingested_at_ms: number;
  importance: number;
}

export interface EdgeSyncMemoryEdge {
  from_id: string;
  relation: string;
  to_id: string;
}

export interface EdgeSyncDelta {
  sync_seq: number;
  from_span_count: number;
  has_more: boolean;
  next_cursor?: number;
  chunks: EdgeSyncChunk[];
  blobs: EdgeSyncBlob[];
  merkle_nodes: EdgeSyncMerkleNode[];
  spans: EdgeSyncSpan[];
  memories: EdgeSyncMemory[];
  memory_edges: EdgeSyncMemoryEdge[];
}

export interface EdgeSyncApplyResult {
  ok: boolean;
  chunks_inserted: number;
  chunks_deduped: number;
  merkle_nodes_inserted: number;
  spans_inserted: number;
  spans_skipped: number;
  memories_inserted: number;
  memories_updated: number;
  edges_inserted: number;
}

export interface ProllyNodeRef {
  max_key: string;
  subtree_hash: string;
  item_count: number;
}

export interface ProllySyncSummary {
  root_hash: string;
  height: number;
  total_items: number;
  children: ProllyNodeRef[];
}

export interface ProllyLeafEntry {
  key: string;
  version_hash: string;
}

export type ProllyNodeDetail =
  | {
      hash: string;
      kind: "internal";
      level: number;
      children: ProllyNodeRef[];
    }
  | {
      hash: string;
      kind: "leaf";
      level: 0;
      entries: ProllyLeafEntry[];
    };

export interface ProllyReconcileResult {
  missingOnRemote: string[];
  missingOnLocal: string[];
  rounds: number;
  handshakeJsonBytes: number;
}

export interface PutFrameOptions {
  prevFrameHash?: string | null;
  width?: number;
  height?: number;
  format?: string;
}

export interface UpsertVectorOptions {
  namespace?: string;
  text?: string | null;
  metadata?: Record<string, unknown>;
}

export interface SearchVectorsOptions {
  namespace?: string | null;
  topK?: number;
  metric?: EdgeDistanceMetric;
}

export interface HybridSearchOptions {
  vector?: ArrayLike<number> | null;
  namespace?: string | null;
  topK?: number;
}

export interface RememberOptions {
  embedding?: ArrayLike<number> | null;
  validFromMs?: number;
  importance?: number;
}

export interface RecallOptions {
  vector?: ArrayLike<number> | null;
  asOfMs?: number | null;
  topK?: number;
}

export interface EnableWalOptions {
  checkpointThresholdBytes?: number | null;
}

export interface OpenSnapshotOptions {
  encryptionKeyHex?: string | null;
  /**
   * @deprecated Non-WAL opens do not perform automatic WAL flushing. Only `false` / `null` /
   * `undefined` are accepted for v1.13.2 compatibility; use `openFromOpfsWithWal()` to enable auto-flushing.
   */
  autoFlushOnWrite?: false | null;
  /**
   * @deprecated Non-WAL opens do not perform automatic pagehide WAL flushing. Only `false` / `null` /
   * `undefined` are accepted for v1.13.2 compatibility; use `openFromOpfsWithWal()` instead.
   */
  autoFlushOnPageHide?: false | null;
  /**
   * @deprecated Non-WAL opens do not register WAL flush error callbacks. Only `null` / `undefined`
   * are accepted for v1.13.2 compatibility; use `openFromOpfsWithWal()` instead.
   */
  onFlushError?: null;
}

export interface OpenOpfsWithWalOptions
  extends Omit<OpenSnapshotOptions, "autoFlushOnWrite" | "autoFlushOnPageHide" | "onFlushError"> {
  autoFlushOnWrite?: boolean | null;
  autoFlushOnPageHide?: boolean | null;
  onFlushError?: ((error: unknown) => void) | null;
}

export type IndexedDbLockErrorCode = "IDB_LOCK_HELD" | "IDB_CONCURRENT_WRITE";

export class IndexedDbLockError extends Error {
  readonly code: IndexedDbLockErrorCode;
  readonly target: string;
  constructor(
    target: string,
    message: string,
    opts?: { code?: IndexedDbLockErrorCode; cause?: unknown }
  );
}

export type EdgeCompactionMode = "exact_llm" | "full_lossless" | `at_turn:${number}`;

export interface EdgeCompactionTurnRequest {
  kind?: "turn";
  trace_id: string;
  tenant_id?: string;
  role?: string;
  content: string;
  parent_hash?: string | null;
  tool_name?: string | null;
}

export interface EdgeCompactionEdgeRequest {
  kind?: "edge";
  trace_id: string;
  tenant_id?: string;
  compaction_seq?: number;
  pre_compaction_head?: string;
  compacted_turn_hashes: string[];
  summary_node_hash?: string;
  summary_content?: string;
  summary_role?: string;
  summary_parent_hash?: string | null;
  post_compaction_first_hash?: string | null;
  pre_tokens?: number;
  summary_tokens?: number;
  timestamp_ns?: number;
  strategy?: string;
  metadata?: Record<string, string>;
}

export interface EdgeCompactionHeadRequest {
  kind?: "head";
  trace_id: string;
  tenant_id?: string;
  head_hash: string;
}

export type EdgeCompactionRecordRequest =
  | EdgeCompactionTurnRequest
  | EdgeCompactionEdgeRequest
  | EdgeCompactionHeadRequest;

export interface EdgeCompactionTurn {
  turn_hash: string;
  parent_hash: string | null;
  role: string;
  content: string;
  tool_name: string | null;
  approx_tokens: number;
}

export interface EdgeCompactionBoundary {
  compaction_seq: number;
  start_turn_index: number;
  end_turn_index: number;
}

export interface EdgeRehydratedTrajectory {
  trace_id: string;
  tenant_id: string;
  mode: string;
  turns: EdgeCompactionTurn[];
  compaction_boundaries: EdgeCompactionBoundary[];
  reconstructed_tokens: number;
  blake3_digest: string;
  compactions_traversed: number;
}

export interface EdgeExtractedEntity {
  kind: string;
  value: string;
}

export interface EdgeEntityRecallReport {
  total_pre_entities: number;
  entity_retention_ratio: number;
  entity_drop_rate: number;
  preserved_entities: EdgeExtractedEntity[];
  dropped_entities: EdgeExtractedEntity[];
}

export interface EdgeCompactionAnalysis {
  trace_id: string;
  tenant_id: string;
  compaction_count: number;
  total_pre_tokens: number;
  total_summary_tokens: number;
  compression_ratio: number;
  total_pre_entities: number;
  entity_retention_ratio: number;
  entity_drop_rate: number;
  preserved_entities: EdgeExtractedEntity[];
  dropped_entities: EdgeExtractedEntity[];
  entity_recall: EdgeEntityRecallReport;
  per_edge: Array<{
    edge_id: string;
    compaction_seq: number;
    strategy: string;
    pre_tokens: number;
    summary_tokens: number;
    entity_recall?: EdgeEntityRecallReport;
  }>;
  prolly_root_hash: string;
}

export interface EdgeCompactionDeltaExport {
  bytes: number;
  data_b64: string;
  data: Uint8Array;
  prolly_root_hash: string;
}

export interface EdgeCompactionDeltaApplyResult {
  ok: boolean;
  merged_items: number;
  prolly_root_hash: string;
}

export type EdgeFlightTriggerCondition =
  | { type: "human_steering_override"; min_torque_nm: number }
  | { type: "human_brake_override"; min_decel_mps2: number }
  | { type: "shadow_policy_divergence"; min_l2: number; consecutive_frames?: number }
  | { type: "time_to_collision_below"; max_ttc_s: number; min_ego_speed_mps?: number }
  | { type: "voice_barge_in_burst"; count_in_window: number; window_ms: number }
  | { type: "metric_threshold"; metric: string; op: "gt" | "ge" | "lt" | "le" | "eq" | "ne" | ">" | ">=" | "<" | "<=" | "==" | "!="; value: number }
  | { type: "and" | "or"; conditions: EdgeFlightTriggerCondition[] };

export interface EdgeFlightTriggerRule {
  rule_id: string;
  condition: EdgeFlightTriggerCondition;
  priority?: number;
  pre_trigger_ms?: number;
  post_trigger_ms?: number;
  cooldown_ms?: number;
  max_clips_per_hour?: number;
}

export interface EdgeFlightTriggerPolicy {
  policy_id: string;
  version: number;
  rules: EdgeFlightTriggerRule[];
  policy_hash?: string;
  fleet_id?: string;
  vehicle_or_node_id?: string;
  max_ring_bytes?: number;
  max_ring_duration_ms?: number;
  max_frozen_clips?: number;
  max_upload_queue_bytes?: number;
  compress_clips?: boolean;
}

export interface EdgeFlightFrameInput {
  timestamp_ms: number;
  modality?: string;
  camera_id?: number;
  payload?: string | Uint8Array | ArrayBuffer;
  payload_b64?: string;
  payload_text?: string;
  metrics?: Record<string, number>;
}

export interface EdgeFlightTriggerEvent {
  rule_id: string;
  policy_id: string;
  policy_version: number;
  priority: number;
  triggered_at_ms: number;
  pre_trigger_ms: number;
  post_trigger_ms: number;
  merged_into_active_clip: boolean;
}

export interface EdgeFlightIngestResult {
  triggered: boolean;
  triggered_count: number;
  events: EdgeFlightTriggerEvent[];
  ring_frames: number;
  ring_bytes: number;
  pending_clips: number;
  upload_queue_clips: number;
}

export interface EdgeFlightFrozenClip {
  clip_id: string;
  fleet_id: string;
  vehicle_or_node_id: string;
  policy_id: string;
  policy_version: number;
  primary_rule_id: string;
  trigger_rule_ids: string[];
  priority: number;
  triggered_at_ms: number;
  window_start_ms: number;
  window_end_ms: number;
  frame_count: number;
  raw_payload_bytes: number;
  sealed_bytes_len: number;
  encrypted: boolean;
  compressed: boolean;
  tdfr_b64: string;
}

export interface EdgeFlightDrainBatch {
  clip_count: number;
  total_sealed_bytes: number;
  clips: EdgeFlightFrozenClip[];
}

export interface EdgeFlightRecorderStats {
  fleet_id: string;
  vehicle_or_node_id: string;
  encrypted: boolean;
  compress_clips: boolean;
  max_ring_bytes: number;
  max_ring_duration_ms: number;
  active_policy_id?: string;
  active_policy_version?: number;
  frames_ingested: number;
  bytes_ingested: number;
  frames_evicted_bytes: number;
  frames_evicted_duration: number;
  frames_dropped_oversized: number;
  ring_frames_current: number;
  ring_bytes_current: number;
  ring_peak_bytes: number;
  triggers_fired: number;
  triggers_merged: number;
  triggers_suppressed_cooldown: number;
  triggers_suppressed_rate_limit: number;
  clips_frozen: number;
  clips_encrypted: number;
  seal_errors: number;
  frozen_raw_bytes_total: number;
  frozen_sealed_bytes_total: number;
  pending_clips_current: number;
  upload_queue_clips: number;
  upload_queue_bytes: number;
  clips_evicted_low_priority: number;
  clips_dropped_low_priority: number;
  clips_dropped_duplicate: number;
  clips_acked: number;
}

export type OpfsLockErrorCode = "OPFS_LOCK_HELD" | "OPFS_CONCURRENT_WRITE";

export class OpfsLockError extends Error {
  readonly code: OpfsLockErrorCode;
  readonly filename: string;
  constructor(
    filename: string,
    message: string,
    options?: { code?: OpfsLockErrorCode; cause?: unknown }
  );
}

export type OpfsCheckpointErrorCode = "OPFS_SNAPSHOT_REQUIRED";

export class OpfsCheckpointError extends Error {
  readonly code: OpfsCheckpointErrorCode;
  readonly filename: string;
  constructor(
    filename: string,
    message: string,
    options?: { code?: OpfsCheckpointErrorCode; cause?: unknown }
  );
}

export type OpfsSnapshotCorruptErrorCode = "OPFS_CORRUPT_SNAPSHOT";

export class OpfsSnapshotCorruptError extends Error {
  readonly code: OpfsSnapshotCorruptErrorCode;
  readonly filename: string;
  constructor(
    filename: string,
    message: string,
    options?: { code?: OpfsSnapshotCorruptErrorCode; cause?: unknown }
  );
}

export type OpfsWalPendingErrorCode = "OPFS_WAL_PENDING";

export class OpfsWalPendingError extends Error {
  readonly code: OpfsWalPendingErrorCode;
  readonly filename: string;
  constructor(
    filename: string,
    message: string,
    options?: { code?: OpfsWalPendingErrorCode; cause?: unknown }
  );
}

export class TrajectEdgeWasm {
  static init(
    wasmSource: string | URL | ArrayBuffer | Uint8Array | WebAssembly.Module
  ): Promise<TrajectEdgeWasm>;
  static deleteFromOpfs(filename?: string): Promise<void>;

  readonly version: string;

  seedEntropy(entropyBytes?: Uint8Array | ArrayBuffer | null): void;
  open(options?: OpenSnapshotOptions | null): TrajectEdgeInstance;
  openBytes(
    snapshotBytes: Uint8Array | ArrayBuffer,
    options?: OpenSnapshotOptions | null
  ): TrajectEdgeInstance;
  fromSnapshot(
    snapshotBytes: Uint8Array | ArrayBuffer,
    options?: OpenSnapshotOptions | null
  ): TrajectEdgeInstance;
  /**
   * Open a `.tedge` snapshot from Browser OPFS (or fresh if missing), acquiring an exclusive
   * filename lock until `close()` / `free()`. Plaintext handles opt into edge format level 2
   * (pairing metadata + `TEDW\x02` WAL headers), which older v1.12.0 bundles reject fail-closed.
   */
  openFromOpfs(filename?: string, options?: OpenSnapshotOptions | null): Promise<TrajectEdgeInstance>;
  /**
   * Open a `.tedge` snapshot and replay its sibling `<filename>.wal` from Browser OPFS, acquiring
   * an exclusive filename lock until `close()` / `free()`. Plaintext handles opt into edge format
   * level 2 (pairing metadata + `TEDW\x02` WAL headers), which older v1.12.0 bundles reject fail-closed.
   */
  openFromOpfsWithWal(
    filename?: string,
    options?: OpenOpfsWithWalOptions | null
  ): Promise<TrajectEdgeInstance>;
  /**
   * Load a `.tedge` snapshot from Browser IndexedDB (or open fresh if missing), acquiring an
   * exclusive in-page and cross-tab Web Lock for `(dbName, key)` until `close()`, `closeAsync()`,
   * or `free()` is called. A second tab, worker, or handle opening the same `(dbName, key)`
   * rejects with `IndexedDbLockError` (`IDB_LOCK_HELD`); close the active handle first, coordinate
   * handoff over `BroadcastChannel`, show a retry prompt, or use distinct keys per tab.
   */
  openFromIndexedDb(
    dbName?: string,
    key?: string,
    options?: OpenSnapshotOptions | null
  ): Promise<TrajectEdgeInstance>;
}

export class TrajectEdgeInstance {
  static fromSnapshot(
    snapshotBytes: Uint8Array | ArrayBuffer,
    options?: OpenSnapshotOptions | null
  ): TrajectEdgeInstance;

  exec<T = Record<string, unknown>>(opObj: Record<string, unknown>): T;

  setEncryptionKeyHex(keyHex: string): void;
  setEncryptionPassphrase(passphrase: string, salt: Uint8Array | ArrayBuffer | string): void;
  isEncrypted(): boolean;

  saveBytes(): Uint8Array;
  exportSnapshot(): Uint8Array;
  saveToOpfs(filename?: string): Promise<number>;
  saveToIndexedDb(dbName?: string, key?: string): Promise<number>;

  ingestSpan(span: EdgeSpanInput): { ok: boolean; spans: number };
  ingestMessages(
    traceId: string,
    messages: EdgeMessage[] | [string, string][],
    meta?: EdgeIngestMessagesMeta
  ): EdgeIngestResult;
  reconstructConversation(headHash: string): EdgeMessage[];

  putBlob(bytesOrText: string | Uint8Array | ArrayBuffer): string;
  getBlob(hash: string): Uint8Array;

  putFrame(bytes: Uint8Array | ArrayBuffer, options?: PutFrameOptions): string;
  getFrame(hash: string): Uint8Array;

  upsertVector(
    id: string,
    vector: ArrayLike<number>,
    options?: UpsertVectorOptions
  ): { ok: boolean };
  searchVectors(
    vector: ArrayLike<number>,
    options?: SearchVectorsOptions
  ): EdgeSearchHit[];
  searchVectorsRabitq4(
    vector: ArrayLike<number>,
    options?: SearchVectorsOptions
  ): EdgeSearchHit[];
  hybridSearch(query: string, options?: HybridSearchOptions): EdgeSearchHit[];

  remember(
    id: string,
    userId: string,
    content: string,
    options?: RememberOptions
  ): { ok: boolean };
  recall(userId: string, query?: string, options?: RecallOptions): EdgeMemoryHit[];
  invalidateMemory(id: string, invalidAtMs: number): boolean;
  addMemoryEdge(fromId: string, relation: string, toId: string): { ok: boolean };

  ingestSensorFrame(
    episodeId: string,
    timestampMs: number,
    modality: string,
    values: ArrayLike<number>
  ): { ok: boolean };

  /**
   * Trace ids that match a pattern such as `llm -> tool:bash`. Here `->` means "later in the
   * trace"; the server uses `>>` for that and `->` for the very next span. Server operators (`>>`,
   * `TOOL(name)`, `{>=3}`) throw. Write a name that contains `(` or `{` as `name:...`.
   */
  matchTrajectory(pattern: string): string[];
  detectAgentLoops(minRepeats?: number): EdgeLoopFinding[];
  kvCacheStats(): EdgeKvCacheStats;
  dedupStats(): EdgeDedupStats;
  querySql(sql: string): EdgeQueryResult;

  exportNdjson(): string;
  importNdjson(ndjson: string): number;

  enableWal(enabled?: boolean, options?: EnableWalOptions): EdgeWalStats;
  walStats(): EdgeWalStats;
  exportWalBytes(): Uint8Array;
  applyWalBytes(walBytes: Uint8Array | ArrayBuffer): EdgeWalReplayReport;
  checkpoint(): EdgeCheckpointReport;
  saveWalToOpfs(filename?: string): Promise<number>;

  syncManifest(): EdgeSyncManifest;
  /** Use one fixed manifest until has_more is false. */
  buildSyncDelta(remote: EdgeSyncManifest, cursor?: number): EdgeSyncDelta;
  /** @deprecated Use the receiver manifest. Counts are ignored. Start legacyCursor at zero for multi-page transfers. */
  buildSyncDelta(
    remoteKnownChunkHashes?: Iterable<string>,
    sinceSpanCount?: number,
    legacyCursor?: number
  ): EdgeSyncDelta;
  applySyncDelta(delta: EdgeSyncDelta): EdgeSyncApplyResult;

  prollySyncSummary(): ProllySyncSummary;
  prollyChildrenForHashes(parentHashes: Iterable<string>): ProllyNodeDetail[];
  /** Set `includeAncestors` when `neededKeys` is not the full result of a reconciliation. */
  buildSyncDeltaForKeys(
    neededKeys: Iterable<string>,
    cursor?: number,
    includeAncestors?: boolean
  ): EdgeSyncDelta;
  prollyReconcileWith(remoteInstance: TrajectEdgeInstance): ProllyReconcileResult;

  recordCompaction(req: EdgeCompactionRecordRequest | string): Record<string, unknown>;
  rehydrateCompaction(traceId: string, mode?: EdgeCompactionMode | string): EdgeRehydratedTrajectory;
  analyzeCompaction(traceId: string): EdgeCompactionAnalysis;
  compactionProllySummary(): ProllySyncSummary;
  exportCompactionDelta(): EdgeCompactionDeltaExport;
  applyCompactionDelta(deltaBytesOrB64: Uint8Array | ArrayBuffer | string): EdgeCompactionDeltaApplyResult;

  deployFlightPolicy(policy: EdgeFlightTriggerPolicy | string): { ok: boolean };
  flightIngestFrame(frame: EdgeFlightFrameInput | string): EdgeFlightIngestResult;
  flightDrainClips(maxBytes?: number): EdgeFlightDrainBatch;
  flightAckClip(clipIdHex: string): boolean;
  flightNackClip(clipIdHex: string): boolean;
  flightConfigure(maxRingBytes: number, maxRingDurationMs: number): EdgeFlightRecorderStats;
  flightFlushClips(): { ok: boolean; flushed_clips: number };
  flightStats(): EdgeFlightRecorderStats;

  readonly lastFlushError: unknown;
  stats(): EdgeStats;
  close(): void;
  closeAsync(): Promise<void>;
  free(): void;
}

export { TrajectEdgeInstance as TrajectEdgeDb };
