// TrajectDB Edge Swift SDK for iOS (iPhone/iPad) & macOS.
// Link against staticlib `libtrajectdb.a` (or XCFramework) with bridging header `sdk/c/trajectdb_edge.h`.

import Foundation

public enum TrajectEdgeError: Error, LocalizedError {
    case openFailed(String)
    case executionFailed(String)
    case encodingFailed(String)
    case closed

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): return "TrajectEdge open failed: \(msg)"
        case .executionFailed(let msg): return "TrajectEdge error: \(msg)"
        case .encodingFailed(let msg): return "TrajectEdge encoding error: \(msg)"
        case .closed: return "TrajectEdge handle is closed"
        }
    }
}

public final class TrajectEdge {
    private var handle: OpaquePointer?

    /// Static library version reported by the embedded Rust engine.
    public static var version: String {
        guard let ptr = traject_edge_version() else { return "unknown" }
        return String(cString: ptr)
    }

    /// Open a new empty in-memory local-AI database.
    public init() throws {
        guard let h = traject_edge_open() else {
            throw TrajectEdgeError.openFailed(Self.lastError())
        }
        self.handle = h
    }

    /// Restore a database from a `.tedge` snapshot `Data` buffer (e.g. from App Group / FileManager).
    public init(snapshotData: Data) throws {
        let ptr: OpaquePointer? = snapshotData.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            return traject_edge_open_bytes(base, snapshotData.count)
        }
        guard let h = ptr else {
            throw TrajectEdgeError.openFailed(Self.lastError())
        }
        self.handle = h
    }

    deinit {
        close()
    }

    public func close() {
        if let h = handle {
            traject_edge_close(h)
            handle = nil
        }
    }

    private static func lastError() -> String {
        guard let ptr = traject_edge_last_error() else { return "unknown error" }
        return String(cString: ptr)
    }

    /// Serialize the entire deduplicated database into a CRC32C+LZ4 `.tedge` `Data` snapshot.
    public func saveData() throws -> Data {
        guard let h = handle else { throw TrajectEdgeError.closed }
        var outLen: Int = 0
        guard let ptr = traject_edge_save_bytes(h, &outLen) else {
            throw TrajectEdgeError.executionFailed(Self.lastError())
        }
        defer { traject_edge_free_bytes(ptr, outLen) }
        return Data(bytes: ptr, count: outLen)
    }

    /// Execute any JSON command supported by `traject_edge_exec_json`.
    public func exec(_ payload: [String: Any]) throws -> [String: Any] {
        guard let h = handle else { throw TrajectEdgeError.closed }
        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [])
        let resultPtr: UnsafeMutablePointer<CChar>? = jsonData.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self) else {
                return nil
            }
            return traject_edge_exec_json(h, base, jsonData.count)
        }
        guard let cStr = resultPtr else {
            throw TrajectEdgeError.executionFailed(Self.lastError())
        }
        defer { traject_edge_free_str(cStr) }
        let outStr = String(cString: cStr)
        guard let outData = outStr.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            throw TrajectEdgeError.encodingFailed("invalid JSON object returned by engine")
        }
        return parsed
    }

    /// Ingest a multi-turn conversation with BLAKE3 Merkle-DAG prefix deduplication.
    @discardableResult
    public func ingestMessages(
        traceId: String,
        messages: [(role: String, content: String)],
        model: String? = nil,
        latencyMs: Double = 0.0
    ) throws -> [String: Any] {
        var req: [String: Any] = [
            "op": "ingest_messages",
            "trace_id": traceId,
            "messages": messages.map { ["role": $0.role, "content": $0.content] },
            "latency_ms": latencyMs,
        ]
        if let model = model { req["model"] = model }
        return try exec(req)
    }

    /// Store arbitrary binary data via FastCDC + BLAKE3 + LZ4 universal chunk deduplication.
    public func putBlob(_ data: Data) throws -> String {
        let res = try exec(["op": "put_blob", "data_b64": data.base64EncodedString()])
        return (res["hash"] as? String) ?? ""
    }

    /// Store a screenshot or camera frame with temporal XOR-delta + LZ4 deduplication.
    public func putFrame(
        _ data: Data,
        prevFrameHash: String? = nil,
        width: Int,
        height: Int,
        format: String = "rgba8"
    ) throws -> String {
        var req: [String: Any] = [
            "op": "put_frame",
            "data_b64": data.base64EncodedString(),
            "width": width,
            "height": height,
            "format": format,
        ]
        if let prev = prevFrameHash { req["prev_frame_hash"] = prev }
        let res = try exec(req)
        return (res["hash"] as? String) ?? ""
    }

    public func upsertVector(
        id: String,
        namespace: String = "default",
        vector: [Float],
        text: String? = nil,
        metadata: [String: Any] = [:]
    ) throws {
        var req: [String: Any] = [
            "op": "upsert_vector",
            "id": id,
            "namespace": namespace,
            "vector": vector.map { Double($0) },
            "metadata": metadata,
        ]
        if let text = text { req["text"] = text }
        _ = try exec(req)
    }

    public func hybridSearch(
        query: String,
        vector: [Float]? = nil,
        namespace: String? = nil,
        topK: Int = 10
    ) throws -> [[String: Any]] {
        var req: [String: Any] = [
            "op": "hybrid_search",
            "query": query,
            "top_k": topK,
        ]
        if let vec = vector { req["vector"] = vec.map { Double($0) } }
        if let ns = namespace { req["namespace"] = ns }
        let res = try exec(req)
        return (res["hits"] as? [[String: Any]]) ?? []
    }

    public func remember(
        id: String,
        userId: String,
        content: String,
        embedding: [Float]? = nil,
        validFromMs: UInt64 = 0,
        importance: Float = 0.7
    ) throws {
        var req: [String: Any] = [
            "op": "remember",
            "id": id,
            "user_id": userId,
            "content": content,
            "valid_from_ms": validFromMs,
            "importance": Double(importance),
        ]
        if let emb = embedding { req["embedding"] = emb.map { Double($0) } }
        _ = try exec(req)
    }

    public func recall(
        userId: String,
        query: String = "",
        vector: [Float]? = nil,
        asOfMs: UInt64? = nil,
        topK: Int = 5
    ) throws -> [[String: Any]] {
        var req: [String: Any] = [
            "op": "recall_memory",
            "user_id": userId,
            "query": query,
            "top_k": topK,
        ]
        if let vec = vector { req["vector"] = vec.map { Double($0) } }
        if let t = asOfMs { req["as_of_ms"] = t }
        let res = try exec(req)
        return (res["hits"] as? [[String: Any]]) ?? []
    }

    public func querySql(_ sql: String) throws -> [String: Any] {
        return try exec(["op": "query_sql", "sql": sql])
    }

    public func kvCacheStats() throws -> [String: Any] {
        return try exec(["op": "kv_cache_stats"])
    }

    public func stats() throws -> [String: Any] {
        return try exec(["op": "stats"])
    }

    public func saveFile(_ path: String) throws -> Int {
        let res = try exec(["op": "save_file", "path": path])
        return (res["bytes"] as? Int) ?? 0
    }

    /// Open a crash-safe persistent `.tedge` + `.tedge.wal` database at `path`.
    public func openPersistent(
        _ path: String,
        sync: Bool = false,
        checkpointThresholdBytes: Int? = nil
    ) throws -> [String: Any] {
        var req: [String: Any] = ["op": "open_persistent", "path": path, "sync": sync]
        if let thresh = checkpointThresholdBytes {
            req["checkpoint_threshold_bytes"] = thresh
        }
        return try exec(req)
    }

    /// Enable or configure append-only CRC32C-framed micro-WAL (`TEDW\x01`) recording.
    @discardableResult
    public func enableWal(
        _ enabled: Bool = true,
        sync: Bool? = nil,
        checkpointThresholdBytes: Int? = nil
    ) throws -> [String: Any] {
        var req: [String: Any] = ["op": "enable_wal", "enabled": enabled]
        if let s = sync { req["sync"] = s }
        if let t = checkpointThresholdBytes { req["checkpoint_threshold_bytes"] = t }
        return try exec(req)
    }

    /// Inspect current micro-WAL sequence, buffered frame/byte counts, and crash-recovery metrics.
    public func walStats() throws -> [String: Any] {
        return try exec(["op": "wal_stats"])
    }

    /// Export uncommitted micro-WAL bytes (`TEDW\x01` + CRC32C-framed records) as `Data`.
    public func exportWalBytes() throws -> Data {
        let res = try exec(["op": "export_wal_bytes"])
        guard let b64 = res["data_b64"] as? String, !b64.isEmpty else {
            return Data()
        }
        guard let data = Data(base64Encoded: b64) else {
            throw TrajectEdgeError.encodingFailed("invalid base64 in export_wal_bytes")
        }
        return data
    }

    /// Replay micro-WAL bytes with automatic torn-tail power-loss recovery.
    @discardableResult
    public func applyWalBytes(_ walData: Data) throws -> [String: Any] {
        return try exec([
            "op": "apply_wal_bytes",
            "data_b64": walData.base64EncodedString(),
        ])
    }

    /// Atomically compact `.tedge` snapshot and truncate `.tedge.wal` (or reset in-memory WAL).
    @discardableResult
    public func checkpoint() throws -> [String: Any] {
        return try exec(["op": "checkpoint"])
    }

    /// Build a compact BLAKE3 sync manifest (`chunk_hashes`, `merkle_heads`, `span_ids`, `memory_ids`, `sync_seq`).
    public func syncManifest() throws -> [String: Any] {
        return try exec(["op": "sync_manifest"])
    }

    /// Build a Merkle-hash delta shipping ONLY chunks absent from `remoteKnownChunkHashes` (LZ4-compressed).
    public func buildSyncDelta(
        remoteKnownChunkHashes: [String] = [],
        sinceSpanCount: Int = 0
    ) throws -> [String: Any] {
        return try exec([
            "op": "build_sync_delta",
            "remote_known_chunk_hashes": remoteKnownChunkHashes,
            "since_span_count": sinceSpanCount,
        ])
    }

    /// Verify BLAKE3 hashes of every incoming chunk and apply a sync delta idempotently with LWW resolution.
    @discardableResult
    public func applySyncDelta(_ delta: [String: Any]) throws -> [String: Any] {
        return try exec(["op": "apply_sync_delta", "delta": delta])
    }
}
