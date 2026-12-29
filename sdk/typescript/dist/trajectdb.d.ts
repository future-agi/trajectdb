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
/**
 * Parse an HTTP `Retry-After` header (delta-seconds or RFC 7231 HTTP-date).
 * Returns a non-negative delay in milliseconds capped at `maxMs`, or `undefined` if invalid.
 */
export declare function parseRetryAfterMs(value: string | string[] | undefined, maxMs?: number, nowMs?: number): number | undefined;
/**
 * Parse JSON while preserving integers outside IEEE-754 safe-integer range
 * (`[-9007199254740991, 9007199254740991]`) as exact `bigint` values instead of
 * rounding them through `number` (float64).
 */
export declare function parseJsonLossless(raw: string): unknown;
/**
 * Serialize a JS value to JSON, emitting `bigint` values as exact unquoted
 * JSON integer tokens instead of throwing `TypeError`.
 */
export declare function stringifyJsonLossless(value: unknown): string;
/**
 * Normalize positional array rows into label-keyed objects when all column
 * labels are distinct, matching the HTTP `/api/v1/query` contract.
 * Repeated column labels keep positional array rows.
 */
export declare function normalizeQueryResponseRows<Row = Record<string, unknown>>(resp: QueryResponse<unknown>): QueryResponse<Row>;
export declare function newTraceId(): string;
export declare function newSpanId(): string;
export declare class TrajectHttpError extends Error {
    readonly status: number;
    readonly body: string;
    readonly path: string;
    ingested?: number;
    shardsWritten?: number;
    idempotencyKey?: string;
    constructor(status: number, body: string, path: string);
}
export declare class AmbiguousWriteError extends Error {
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
    constructor(message: string, opts: {
        idempotencyKey: string;
        path: string;
        status?: number;
        body?: string;
        cause?: unknown;
        ingested?: number;
        shardsWritten?: number;
        serverReportedAmbiguous?: boolean;
        inFlight409?: boolean;
    });
}
export declare class BatchSpanProcessor {
    private readonly client;
    private readonly maxBatchSize;
    private readonly maxBatchBytes;
    private readonly flushIntervalMs;
    private readonly maxQueueSize;
    private readonly maxBatchAgeMs;
    private readonly onDrop?;
    private readonly onExportError?;
    private readonly queue;
    private queuedBytes;
    private enqueuedCount;
    private finishedCount;
    private readonly flushWaiters;
    private pendingBatches;
    private outageAttempt;
    private outageUntilMs;
    private timer?;
    private activeDrain?;
    private activeAbort?;
    private closed;
    private aborted;
    exportedSpans: number;
    droppedSpans: number;
    failedSpans: number;
    constructor(client: TrajectClient, opts?: BatchSpanProcessorOptions);
    private markFinished;
    private parseSpansForCallback;
    private notifyExportErrorRaw;
    private expirePendingBatchIfAgedOut;
    get exported_spans(): number;
    get dropped_spans(): number;
    get failed_spans(): number;
    private notifyDrop;
    private notifyExportError;
    enqueue(span: SpanPayload): boolean;
    private drainQueueBatch;
    private triggerDrain;
    private static classifyBatch4xx;
    private isolateRejectedBatch;
    flush(timeoutMs?: number): Promise<boolean>;
    close(timeoutMs?: number): Promise<void>;
    shutdown(timeoutMs?: number): Promise<void>;
}
export declare class TrajectClient {
    private readonly url;
    private readonly apiKey?;
    private readonly timeoutMs;
    private readonly maxRetries;
    private readonly backoffBaseMs;
    private readonly backoffMaxMs;
    private readonly trustedRedirectOrigins;
    private readonly tlsConfig;
    private httpAgent?;
    private httpsAgent?;
    readonly batchProcessor?: BatchSpanProcessor;
    constructor(opts?: TrajectClientOptions);
    private buildHttpsAgent;
    private getAgentForProtocol;
    get failedSpans(): number;
    get droppedSpans(): number;
    enqueueSpan(span: SpanPayload): boolean;
    /** @internal */
    get _maxRetries(): number;
    /** @internal */
    get _backoffBaseMs(): number;
    /** @internal */
    get _backoffMaxMs(): number;
    /**
     * Close the client. When `batchExport: true` is enabled, initiates a bounded
     * flush of queued spans and destroys HTTP agents after the flush finishes.
     * Prefer `await client.closeAsync()` when you want to await flush completion.
     */
    close(): void;
    closeAsync(timeoutMs?: number): Promise<void>;
    /** @internal */
    _ingestSpansInternal(spans: SpanPayload[], opts?: {
        idempotencyKey?: string;
        signal?: AbortSignal;
        timeoutMs?: number;
    }): Promise<Record<string, unknown>>;
    /** @internal */
    _ingestSpansRawInternal(rawJson: string, opts?: {
        idempotencyKey?: string;
        signal?: AbortSignal;
        timeoutMs?: number;
    }): Promise<Record<string, unknown>>;
    private requestRaw;
    health(): Promise<Record<string, unknown>>;
    ingestSpan(span: SpanPayload, opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    ingestSpans(spans: SpanPayload[], opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    ingestOtlpJson(otlp: Record<string, unknown>, opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    logVoiceSession(session: Record<string, unknown>, opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    logVoiceTurn(turn: Record<string, unknown>, opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    logSensorFrame(frame: Record<string, unknown>, opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    query<Row = Record<string, unknown>>(sql: string, opts?: RequestWriteOptions): Promise<QueryResponse<Row>>;
    queryArrowIpc(sql: string): Promise<Buffer>;
    exportParquet(sql: string, outPath?: string): Promise<Buffer>;
    flush(opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    mcpCall(toolName: string, args?: Record<string, unknown>, opts?: RequestWriteOptions): Promise<Record<string, unknown>>;
    scanMerklePii(opts?: MerklePiiScanOptions): Promise<Record<string, unknown>>;
    scanMerklePatterns(patterns: string[], opts?: MerklePatternScanOptions): Promise<Record<string, unknown>>;
    searchMerkleBm25(query: string, opts?: MerkleBm25Options): Promise<Record<string, unknown>>;
    discoverCausalForks(opts?: CausalForkOptions): Promise<Record<string, unknown>>;
    simulateKvRouting(opts?: KvRoutingSimOptions): Promise<Record<string, unknown>>;
    analyzeCohortRetention(opts: CohortRetentionOptions): Promise<Record<string, unknown>>;
    analyzeDrift(opts: DriftAnalysisOptions): Promise<Record<string, unknown>>;
    detectChangepoints(opts: ChangepointOptions): Promise<Record<string, unknown>>;
    analyzeCorrelation(opts: CorrelationOptions): Promise<Record<string, unknown>>;
    recordCompaction(edge: CompactionEdgePayload, opts?: RecordCompactionOptions): Promise<Record<string, unknown>>;
    rehydrateTrajectory(traceId: string, opts?: RehydrateTrajectoryOptions): Promise<Record<string, unknown>>;
    analyzeCompaction(traceId: string, tenantId?: string): Promise<Record<string, unknown>>;
    proveTrace(traceId: string, tenantId?: string): Promise<Record<string, unknown>>;
    proveErasure(keyName: string): Promise<Record<string, unknown>>;
    verifyProof(proof: Record<string, unknown> | string): Promise<Record<string, unknown>>;
    createBranch(name: string, opts?: CreateBranchOptions): Promise<Record<string, unknown>>;
    listBranches(tenantId?: string): Promise<Record<string, unknown>>;
    diffBranches(base: string, target: string, tenantId?: string): Promise<Record<string, unknown>>;
    mergeBranch(source: string, target: string, opts?: MergeBranchOptions): Promise<Record<string, unknown>>;
    dropBranch(name: string, opts?: DropOptions): Promise<Record<string, unknown>>;
    createContinuousAlert(name: string, condition: string | Record<string, unknown>, opts?: CreateContinuousAlertOptions): Promise<Record<string, unknown>>;
    listContinuousAlerts(tenantId?: string): Promise<Record<string, unknown>>;
    dropContinuousAlert(name: string, opts?: DropOptions): Promise<Record<string, unknown>>;
    alertHistory(opts?: AlertHistoryOptions): Promise<Record<string, unknown>>;
    streamAlerts(opts?: AlertHistoryOptions): Promise<Record<string, unknown>[]>;
    ingestMcap(mcapBytes: Buffer | Uint8Array, opts?: IngestMcapOptions): Promise<Record<string, unknown>>;
    mineScenarios(opts?: MineScenariosOptions): Promise<Record<string, unknown>>;
    deployFlightTriggerPolicy(policyId: string, rules: Record<string, unknown>[], opts?: FlightTriggerPolicyOptions): Promise<Record<string, unknown>>;
    listFlightTriggerPolicies(): Promise<Record<string, unknown>>;
    exportRlvrDlpackShm(ringPath: string, opts?: DlpackExportOptions): Promise<Record<string, unknown>>;
    getAttestationPublicKey(): Promise<Record<string, unknown>>;
    ingestVideoTrack(trackId: string, cameraName: string, rawData: Buffer | Uint8Array | string, opts?: IngestVideoTrackOptions): Promise<Record<string, unknown>>;
    sliceVideo(trackOrRig: string, startNs: number | bigint | string, endNs: number | bigint | string, opts?: SliceVideoOptions): Promise<Record<string, unknown>>;
    ingestSpatial4d(entries: Spatial4dEntryInput[], tenantId?: string): Promise<Record<string, unknown>>;
    querySpatial4d(opts: QuerySpatial4dOptions): Promise<Record<string, unknown>>;
    updateTrainingPriorities(updatesOrOpts: TrainingPriorityUpdate[] | UpdateTrainingPrioritiesOptions, tenantId?: string): Promise<Record<string, unknown>>;
    samplePerBatch(opts?: SamplePerBatchOptions): Promise<Record<string, unknown>>;
    streamGrpoBatches(opts?: StreamGrpoBatchesOptions): Promise<Record<string, unknown>>;
    trainingStreamStats(tenantId?: string): Promise<Record<string, unknown>>;
    icebergSetRef(namespace: string, table: string, refName: string, snapshotId: number | bigint | string, opts?: IcebergSetRefOptions): Promise<Record<string, unknown>>;
    icebergRemoveRef(namespace: string, table: string, refName: string): Promise<Record<string, unknown>>;
    verifyCompliance(): Promise<Record<string, unknown>>;
    createRollupView(name: string, opts: CreateRollupViewOptions): Promise<Record<string, unknown>>;
    listRollupViews(tenantId?: string): Promise<Record<string, unknown>>;
    queryRollupView(name: string, opts?: QueryRollupViewOptions): Promise<Record<string, unknown>>;
    dropRollupView(name: string, opts?: DropOptions): Promise<Record<string, unknown>>;
    listStreamSources(tenantId?: string): Promise<Record<string, unknown>>;
    registerStreamSource(sourceId: string, kind: Record<string, unknown>, opts?: RegisterStreamSourceOptions): Promise<Record<string, unknown>>;
    dropStreamSource(sourceId: string, opts?: DropOptions): Promise<Record<string, unknown>>;
    listCdcSinks(tenantId?: string): Promise<Record<string, unknown>>;
    registerCdcSink(sinkId: string, target: Record<string, unknown>, opts?: RegisterCdcSinkOptions): Promise<Record<string, unknown>>;
    dropCdcSink(sinkId: string, opts?: DropOptions): Promise<Record<string, unknown>>;
    cdcSinkStats(): Promise<Record<string, unknown>>;
    setGeoResidencyPolicy(tenantId: string, homeRegion: string, opts?: SetGeoResidencyPolicyOptions): Promise<Record<string, unknown>>;
    listGeoResidencyPolicies(): Promise<Record<string, unknown>>;
    deleteGeoResidencyPolicy(tenantId: string, opts?: {
        if_exists?: boolean;
    }): Promise<Record<string, unknown>>;
    geoReplicationStatus(): Promise<Record<string, unknown>>;
    createExternalTable(name: string, format: string, location: string, opts?: CreateExternalTableOptions): Promise<Record<string, unknown>>;
    listExternalTables(tenantId?: string): Promise<Record<string, unknown>>;
    queryExternalLake(opts: QueryExternalLakeOptions): Promise<Record<string, unknown>>;
    dropExternalTable(name: string, opts?: DropOptions): Promise<Record<string, unknown>>;
    record_compaction: (edge: CompactionEdgePayload, opts?: RecordCompactionOptions) => Promise<Record<string, unknown>>;
    rehydrate_trajectory: (traceId: string, opts?: RehydrateTrajectoryOptions) => Promise<Record<string, unknown>>;
    analyze_compaction: (traceId: string, tenantId?: string) => Promise<Record<string, unknown>>;
    prove_trace: (traceId: string, tenantId?: string) => Promise<Record<string, unknown>>;
    prove_erasure: (keyName: string) => Promise<Record<string, unknown>>;
    verify_proof: (proof: Record<string, unknown> | string) => Promise<Record<string, unknown>>;
    create_branch: (name: string, opts?: CreateBranchOptions) => Promise<Record<string, unknown>>;
    list_branches: (tenantId?: string) => Promise<Record<string, unknown>>;
    diff_branches: (base: string, target: string, tenantId?: string) => Promise<Record<string, unknown>>;
    merge_branch: (source: string, target: string, opts?: MergeBranchOptions) => Promise<Record<string, unknown>>;
    drop_branch: (name: string, opts?: DropOptions) => Promise<Record<string, unknown>>;
    create_continuous_alert: (name: string, condition: string | Record<string, unknown>, opts?: CreateContinuousAlertOptions) => Promise<Record<string, unknown>>;
    list_continuous_alerts: (tenantId?: string) => Promise<Record<string, unknown>>;
    drop_continuous_alert: (name: string, opts?: DropOptions) => Promise<Record<string, unknown>>;
    alert_history: (opts?: AlertHistoryOptions) => Promise<Record<string, unknown>>;
    stream_alerts: (opts?: AlertHistoryOptions) => Promise<Record<string, unknown>[]>;
    ingest_mcap: (mcapBytes: Buffer | Uint8Array, opts?: IngestMcapOptions) => Promise<Record<string, unknown>>;
    mine_scenarios: (opts?: MineScenariosOptions) => Promise<Record<string, unknown>>;
    deploy_flight_trigger_policy: (policyId: string, rules: Record<string, unknown>[], opts?: FlightTriggerPolicyOptions) => Promise<Record<string, unknown>>;
    list_flight_trigger_policies: () => Promise<Record<string, unknown>>;
    export_rlvr_dlpack_shm: (ringPath: string, opts?: DlpackExportOptions) => Promise<Record<string, unknown>>;
    get_attestation_public_key: () => Promise<Record<string, unknown>>;
    ingest_video_track: (trackId: string, cameraName: string, rawData: Buffer | Uint8Array | string, opts?: IngestVideoTrackOptions) => Promise<Record<string, unknown>>;
    slice_video: (trackOrRig: string, startNs: number | bigint | string, endNs: number | bigint | string, opts?: SliceVideoOptions) => Promise<Record<string, unknown>>;
    ingest_spatial_4d: (entries: Spatial4dEntryInput[], tenantId?: string) => Promise<Record<string, unknown>>;
    query_spatial_4d: (opts: QuerySpatial4dOptions) => Promise<Record<string, unknown>>;
    update_training_priorities: (updatesOrOpts: TrainingPriorityUpdate[] | UpdateTrainingPrioritiesOptions, tenantId?: string) => Promise<Record<string, unknown>>;
    sample_per_batch: (opts?: SamplePerBatchOptions) => Promise<Record<string, unknown>>;
    stream_grpo_batches: (opts?: StreamGrpoBatchesOptions) => Promise<Record<string, unknown>>;
    training_stream_stats: (tenantId?: string) => Promise<Record<string, unknown>>;
    iceberg_set_ref: (namespace: string, table: string, refName: string, snapshotId: number | bigint | string, opts?: IcebergSetRefOptions) => Promise<Record<string, unknown>>;
    iceberg_remove_ref: (namespace: string, table: string, refName: string) => Promise<Record<string, unknown>>;
    verify_compliance: () => Promise<Record<string, unknown>>;
    create_rollup_view: (name: string, opts: CreateRollupViewOptions) => Promise<Record<string, unknown>>;
    list_rollup_views: (tenantId?: string) => Promise<Record<string, unknown>>;
    query_rollup_view: (name: string, opts?: QueryRollupViewOptions) => Promise<Record<string, unknown>>;
    drop_rollup_view: (name: string, opts?: DropOptions) => Promise<Record<string, unknown>>;
    list_stream_sources: (tenantId?: string) => Promise<Record<string, unknown>>;
    register_stream_source: (sourceId: string, kind: Record<string, unknown>, opts?: RegisterStreamSourceOptions) => Promise<Record<string, unknown>>;
    drop_stream_source: (sourceId: string, opts?: DropOptions) => Promise<Record<string, unknown>>;
    list_cdc_sinks: (tenantId?: string) => Promise<Record<string, unknown>>;
    register_cdc_sink: (sinkId: string, target: Record<string, unknown>, opts?: RegisterCdcSinkOptions) => Promise<Record<string, unknown>>;
    drop_cdc_sink: (sinkId: string, opts?: DropOptions) => Promise<Record<string, unknown>>;
    cdc_sink_stats: () => Promise<Record<string, unknown>>;
    set_geo_residency_policy: (tenantId: string, homeRegion: string, opts?: SetGeoResidencyPolicyOptions) => Promise<Record<string, unknown>>;
    list_geo_residency_policies: () => Promise<Record<string, unknown>>;
    delete_geo_residency_policy: (tenantId: string, opts?: {
        if_exists?: boolean;
    }) => Promise<Record<string, unknown>>;
    geo_replication_status: () => Promise<Record<string, unknown>>;
    create_external_table: (name: string, format: string, location: string, opts?: CreateExternalTableOptions) => Promise<Record<string, unknown>>;
    list_external_tables: (tenantId?: string) => Promise<Record<string, unknown>>;
    query_external_lake: (opts: QueryExternalLakeOptions) => Promise<Record<string, unknown>>;
    drop_external_table: (name: string, opts?: DropOptions) => Promise<Record<string, unknown>>;
}
export declare const TrajectDbClient: typeof TrajectClient;
export declare const TrajectDB: typeof TrajectClient;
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
export declare class EmbeddedTrajectDb {
    private readonly targetPath;
    private readonly isMemory;
    private readonly isSingleFile;
    private workDir;
    private readonly bin;
    private readonly sessionTimeoutMs;
    private dirty;
    private lockFd?;
    private sessionChild?;
    private sessionControlDir?;
    private sessionSeq;
    private sessionReady;
    private closed;
    constructor(targetPath: string, opts?: EmbeddedDbOptions);
    private sleepSync;
    private waitForSessionRes;
    private sendSessionCmd;
    private assertOpen;
    private runCli;
    ingestSpans(spans: SpanPayload[]): void;
    query<Row = unknown[]>(sql: string): QueryResponse<Row>;
    stats(): QueryResponse<unknown[]>;
    save(): void;
    private cleanup;
    close(): void;
}
export declare function openEmbedded(targetPath: string, opts?: EmbeddedDbOptions): EmbeddedTrajectDb;
