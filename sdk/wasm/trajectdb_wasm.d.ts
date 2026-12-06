/**
 * TrajectDB Edge WebAssembly SDK TypeScript Definitions.
 *
 * Zero-dependency ES module wrapper around `trajectdb.wasm` supporting:
 * - Universal 6-modality content-addressed deduplication (BLAKE3 + FastCDC + LZ4)
 * - Crash-safe CRC32C-framed micro-WAL (`TEDW\x01`) for OPFS / IndexedDB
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
  prompt_head_hash?: string;
  output_text?: string;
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
  encryptionKeyHex?: string;
}

export class TrajectEdgeWasm {
  static init(
    wasmSource: string | URL | ArrayBuffer | Uint8Array | WebAssembly.Module
  ): Promise<TrajectEdgeWasm>;

  readonly version: string;

  seedEntropy(entropyBytes?: Uint8Array | ArrayBuffer | null): void;
  open(): TrajectEdgeInstance;
  openBytes(
    snapshotBytes: Uint8Array | ArrayBuffer,
    options?: OpenSnapshotOptions
  ): TrajectEdgeInstance;
  fromSnapshot(
    snapshotBytes: Uint8Array | ArrayBuffer,
    options?: OpenSnapshotOptions
  ): TrajectEdgeInstance;
  openFromOpfs(filename?: string, options?: OpenSnapshotOptions): Promise<TrajectEdgeInstance>;
  openFromOpfsWithWal(
    filename?: string,
    options?: OpenSnapshotOptions
  ): Promise<TrajectEdgeInstance>;
  openFromIndexedDb(
    dbName?: string,
    key?: string,
    options?: OpenSnapshotOptions
  ): Promise<TrajectEdgeInstance>;
}

export class TrajectEdgeInstance {
  static fromSnapshot(
    snapshotBytes: Uint8Array | ArrayBuffer,
    options?: OpenSnapshotOptions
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
  buildSyncDelta(
    remoteKnownChunkHashes?: Iterable<string>,
    sinceSpanCount?: number
  ): EdgeSyncDelta;
  applySyncDelta(delta: EdgeSyncDelta): EdgeSyncApplyResult;

  prollySyncSummary(): ProllySyncSummary;
  prollyChildrenForHashes(parentHashes: Iterable<string>): ProllyNodeDetail[];
  buildSyncDeltaForKeys(neededKeys: Iterable<string>): EdgeSyncDelta;
  prollyReconcileWith(remoteInstance: TrajectEdgeInstance): ProllyReconcileResult;

  stats(): EdgeStats;
  close(): void;
}

export { TrajectEdgeInstance as TrajectEdgeDb };
