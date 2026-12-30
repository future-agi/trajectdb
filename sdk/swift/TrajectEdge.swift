// TrajectDB Edge Swift 6 SDK (v1.10.0) for Apple iOS, macOS, and visionOS.
//
// Zero-dependency Swift 6 wrapper over `sdk/c/trajectdb_edge.h` linked directly against
// `libtrajectdb.a` / `libtrajectdb.dylib` or `TrajectEdgeFFI.xcframework`.
//
// Capabilities (full v1.10.0 parity):
// - XChaCha20-Poly1305 encryption (`TEDE` v1 snapshots & `TEWE` v1 WAL frames) + PBKDF2-HMAC-SHA256 passphrase KDF
// - Crash-safe `.tedge` + `.tedge.wal` persistence (`openPersistent`, `openEncrypted`, `flushWal`, `checkpoint`)
// - Content-defined BLAKE3 Prolly-Tree O(d log N) set reconciliation (`prollyRoot`, `prollyDiff`)
// - On-device FWHT 4-bit RaBitQ vector search (`vectorAdd`, `vectorSearch`), BM25 & RRF hybrid search
// - Context-Compaction DAG Ledger (`recordCompaction`, `rehydrateTrajectory`, `analyzeCompaction`)
// - Encrypted Shadow-Mode Flight-Data Recorder (`flightRecorderInit`, `recordTelemetryFrame`,
//   `installSignedPolicy`, `pollUploadClip`, `ackUploadClip`, `nackUploadClip`)
// - Strict RAII `deinit` cleanup + Swift 6 `Sendable` concurrency safety

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(TrajectEdgeFFI)
import TrajectEdgeFFI
#endif

// MARK: - Typed Errors & Value Models (Swift 6 Sendable)

public enum TrajectEdgeError: Error, LocalizedError, Sendable, Equatable {
    case openFailed(String)
    case executionFailed(String)
    case encodingFailed(String)
    case invalidArgument(String)
    case encryptionFailed(String)
    case closed

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): return "TrajectEdge open failed: \(msg)"
        case .executionFailed(let msg): return "TrajectEdge error: \(msg)"
        case .encodingFailed(let msg): return "TrajectEdge encoding error: \(msg)"
        case .invalidArgument(let msg): return "TrajectEdge invalid argument: \(msg)"
        case .encryptionFailed(let msg): return "TrajectEdge encryption error: \(msg)"
        case .closed: return "TrajectEdge handle is closed"
        }
    }
}

public enum EdgeDistanceMetric: String, Sendable, Equatable {
    case cosine
    case dot
    case l2
}

public struct EdgeVectorHit: Sendable, Equatable {
    public let id: String
    public let kind: String
    public let namespace: String
    public let score: Double
    public let text: String?

    public init(id: String, kind: String, namespace: String, score: Double, text: String?) {
        self.id = id
        self.kind = kind
        self.namespace = namespace
        self.score = score
        self.text = text
    }
}

public struct ProllyChildRef: Sendable, Equatable {
    public let boundaryKey: String
    public let subtreeHash: String
    public let itemCount: Int

    public init(boundaryKey: String, subtreeHash: String, itemCount: Int) {
        self.boundaryKey = boundaryKey
        self.subtreeHash = subtreeHash
        self.itemCount = itemCount
    }
}

public struct ProllySummary: Sendable, Equatable {
    public let rootHash: String
    public let height: Int
    public let totalItems: Int
    public let children: [ProllyChildRef]

    public init(rootHash: String, height: Int, totalItems: Int, children: [ProllyChildRef]) {
        self.rootHash = rootHash
        self.height = height
        self.totalItems = totalItems
        self.children = children
    }
}

public struct ProllyLeafEntry: Sendable, Equatable {
    public let key: String
    public let versionHash: String

    public init(key: String, versionHash: String) {
        self.key = key
        self.versionHash = versionHash
    }
}

public struct ProllyNodeDetail: Sendable, Equatable {
    public let hash: String
    public let kind: String
    public let level: Int
    public let children: [ProllyChildRef]
    public let entries: [ProllyLeafEntry]

    public init(
        hash: String,
        kind: String,
        level: Int,
        children: [ProllyChildRef],
        entries: [ProllyLeafEntry]
    ) {
        self.hash = hash
        self.kind = kind
        self.level = level
        self.children = children
        self.entries = entries
    }
}

public struct ProllyDiffResult: Sendable, Equatable {
    public let missingOnRemote: [String]
    public let missingOnLocal: [String]
    public let rounds: Int

    public var isConverged: Bool {
        missingOnRemote.isEmpty && missingOnLocal.isEmpty
    }

    public init(missingOnRemote: [String], missingOnLocal: [String], rounds: Int) {
        self.missingOnRemote = missingOnRemote
        self.missingOnLocal = missingOnLocal
        self.rounds = rounds
    }
}

public enum CompactionRehydrateMode: Sendable, Equatable {
    case exactLlm
    case fullLossless
    case atTurn(Int)

    public var wireString: String {
        switch self {
        case .exactLlm: return "exact_llm"
        case .fullLossless: return "full_lossless"
        case .atTurn(let n): return "at_turn:\(n)"
        }
    }
}

public struct FlightClip: Sendable, Equatable {
    public let clipId: String
    public let priority: Int
    public let primaryRuleId: String
    public let encrypted: Bool
    public let frameCount: Int
    public let sealedBytesLen: Int
    public let tdfrData: Data

    public init(
        clipId: String,
        priority: Int,
        primaryRuleId: String,
        encrypted: Bool,
        frameCount: Int,
        sealedBytesLen: Int,
        tdfrData: Data
    ) {
        self.clipId = clipId
        self.priority = priority
        self.primaryRuleId = primaryRuleId
        self.encrypted = encrypted
        self.frameCount = frameCount
        self.sealedBytesLen = sealedBytesLen
        self.tdfrData = tdfrData
    }
}

// MARK: - TrajectEdge RAII Handle

/// Thread-safe, Swift 6 `Sendable` RAII handle to an embedded `TrajectEdgeDb` instance.
///
/// Persistent handles (plaintext or encrypted) hold exclusive snapshot and WAL locks.
/// On iOS, finish pending work and call `close()` before the app is suspended, then
/// open a new handle on resume. Holding file locks during suspension can cause iOS
/// to terminate the app, especially in shared App Group containers. Flushing the WAL
/// or checkpointing does not release the locks.
public final class TrajectEdge: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?
    private let flightQueueLock = NSLock()
    private var pendingExtraClips: [FlightClip] = []
    private var retainedConsecutiveServes: Int = 0
    private var nativeConsecutiveServes: Int = 0

    /// A clip this handle has drained before; `queued` when it is back in the engine's queue.
    private struct SeenClip {
        let priority: Int
        let bytes: Int
        var queued: Bool
    }

    /// What is known about the engine's upload queue, see `probeForUrgentClipLocked`.
    private struct QueueKnowledge {
        var seenClips: [String: SeenClip] = [:]
        var sizesUnknown = true  // clips were sealed whose single sizes are not known
        var largestUnseen = 0  // no other clip that was not seen is larger,
        var unseenPriority = TrajectEdge.noPriority  // or more urgent
        var newClips = 0  // sealed since the last look
        var newBytes = 0
        var sealedClipsTotal = 0
        var sealedBytesTotal = 0
        var evictedTotal = 0
        // A clip of this size could not be received. Larger budgets are avoided for some polls, so
        // that such a clip does not hold up the others.
        var receiveLimit = Int.max
        var receiveLimitPolls = 0
        var skippedLargeClips = false
    }

    private var queue = QueueKnowledge()
    // Clips that `lookThroughQueueLocked` could not give back. The engine still stores them.
    private var unreturnedClipIds: Set<String> = []
    private var nackFails = false
    private static let noPriority = 256
    private static let receiveRetryPolls = 16
    private static let maxBlindDrainBytes = 8 * 1024 * 1024

    /// Default maximum `.tedge` snapshot size read into memory by passphrase `openEncrypted`.
    public static let defaultMaxSnapshotBytes: Int = 512 * 1024 * 1024

    /// Static library version reported by the embedded Rust engine (e.g. `1.9.0-edge`).
    public static var version: String {
        guard let ptr = traject_edge_version() else { return "unknown" }
        return String(cString: ptr)
    }

    /// Feed caller-supplied CSPRNG entropy (at least 16 bytes, recommended 32 bytes) into
    /// the edge XChaCha20 192-bit nonce generator pool.
    public static func seedEntropy(_ entropy: Data) throws {
        guard entropy.count >= 16 else {
            throw TrajectEdgeError.invalidArgument("entropy must be at least 16 bytes")
        }
        let rc: Int32 = entropy.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return -1
            }
            return traject_edge_seed_entropy(base, entropy.count)
        }
        if rc != 0 {
            throw TrajectEdgeError.encryptionFailed(Self.lastError())
        }
    }

    private init(rawHandle: OpaquePointer) {
        self.handle = rawHandle
    }

    /// Open a new empty in-memory local-AI database.
    public init() throws {
        guard let h = traject_edge_open() else {
            throw TrajectEdgeError.openFailed(Self.lastError())
        }
        self.handle = h
    }

    /// Restore a database from a plaintext (`TEDG`) `.tedge` snapshot `Data` buffer.
    /// Fails closed on encrypted (`TEDE`) snapshots — use `init(snapshotData:encryptionKey:)` instead.
    public init(snapshotData: Data) throws {
        guard !snapshotData.isEmpty else {
            throw TrajectEdgeError.openFailed("snapshotData is empty")
        }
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

    /// Restore a database from an encrypted (`TEDE` v1) `.tedge` snapshot using a 32-byte raw
    /// 256-bit XChaCha20-Poly1305 key.
    /// Plaintext (`TEDG`) snapshots are rejected fail-closed when a key is provided (downgrade
    /// protection). To migrate a plaintext snapshot to encrypted storage, open it with
    /// `init(snapshotData:)` and then call `setEncryptionKey(_:)`.
    public init(snapshotData: Data, encryptionKey key: Data) throws {
        guard !snapshotData.isEmpty else {
            throw TrajectEdgeError.openFailed("snapshotData is empty")
        }
        guard key.count == 32 else {
            throw TrajectEdgeError.invalidArgument("encryptionKey must be exactly 32 raw bytes")
        }
        let ptr: OpaquePointer? = snapshotData.withUnsafeBytes { snapBuf in
            guard let snapBase = snapBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            return key.withUnsafeBytes { keyBuf in
                guard let keyBase = keyBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return nil
                }
                return traject_edge_from_snapshot_with_key_bytes(
                    snapBase, snapshotData.count, keyBase, key.count
                )
            }
        }
        guard let h = ptr else {
            throw TrajectEdgeError.encryptionFailed(Self.lastError())
        }
        self.handle = h
    }

    /// Restore a database from an encrypted (`TEDE` v1) `.tedge` snapshot using a 64-char hex key.
    public init(snapshotData: Data, encryptionKeyHex keyHex: String) throws {
        guard !snapshotData.isEmpty else {
            throw TrajectEdgeError.openFailed("snapshotData is empty")
        }
        var keyUtf8 = Array(keyHex.utf8)
        defer { Self.zeroize(&keyUtf8) }
        guard keyUtf8.count == 64 else {
            throw TrajectEdgeError.invalidArgument("encryptionKeyHex must be exactly 64 hex characters")
        }
        let ptr: OpaquePointer? = snapshotData.withUnsafeBytes { snapBuf in
            guard let snapBase = snapBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            return keyUtf8.withUnsafeBufferPointer { keyBuf in
                guard let keyBase = keyBuf.baseAddress else { return nil }
                return keyBase.withMemoryRebound(to: CChar.self, capacity: keyUtf8.count) { cKey in
                    traject_edge_from_snapshot_with_key_hex(
                        snapBase, snapshotData.count, cKey, keyUtf8.count
                    )
                }
            }
        }
        guard let h = ptr else {
            throw TrajectEdgeError.encryptionFailed(Self.lastError())
        }
        self.handle = h
    }

    /// Restore a database from a format-level-2 passphrase-sealed `.tedge` snapshot (`TEDE` v1
    /// with a `TKDF` block) using only the passphrase. The salt and iteration count are read and
    /// validated from the snapshot's KDF block.
    public init(snapshotData: Data, passphrase: String) throws {
        guard !snapshotData.isEmpty else {
            throw TrajectEdgeError.openFailed("snapshotData is empty")
        }
        var passUtf8 = Array(passphrase.utf8)
        defer { Self.zeroize(&passUtf8) }
        guard !passUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("passphrase must not be empty")
        }
        let ptr: OpaquePointer? = snapshotData.withUnsafeBytes { snapBuf in
            guard let snapBase = snapBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            return passUtf8.withUnsafeBufferPointer { passBuf in
                guard let passBase = passBuf.baseAddress else { return nil }
                return passBase.withMemoryRebound(to: CChar.self, capacity: passUtf8.count) { cPass in
                    traject_edge_from_snapshot_with_passphrase(
                        snapBase, snapshotData.count, cPass, passUtf8.count
                    )
                }
            }
        }
        guard let h = ptr else {
            throw TrajectEdgeError.encryptionFailed(Self.lastError())
        }
        self.handle = h
    }

    /// Open (or create) a crash-safe persistent plaintext `.tedge` + `.tedge.wal` database at `path`.
    public static func openPersistent(
        path: String,
        walSync: Bool = false,
        checkpointThresholdBytes: Int = 0
    ) throws -> TrajectEdge {
        let pathUtf8 = Array(path.utf8)
        guard !pathUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("path must not be empty")
        }
        let ptr: OpaquePointer? = pathUtf8.withUnsafeBufferPointer { pBuf in
            guard let pBase = pBuf.baseAddress else { return nil }
            return pBase.withMemoryRebound(to: CChar.self, capacity: pathUtf8.count) { cPath in
                traject_edge_open_persistent(
                    cPath, pathUtf8.count, nil, 0, walSync ? 1 : 0, max(0, checkpointThresholdBytes)
                )
            }
        }
        guard let h = ptr else {
            throw TrajectEdgeError.openFailed(Self.lastError())
        }
        return TrajectEdge(rawHandle: h)
    }

    /// Open (or create) an XChaCha20-Poly1305 encrypted persistent `.tedge` (`TEDE` v1) +
    /// `.tedge.wal` (`TEWE` v1) database at `path` using a 32-byte raw key (or 64-byte UTF-8 hex key).
    /// Mutable key byte buffers are volatile-zeroized before returning.
    public static func openEncrypted(
        path: String,
        key: Data,
        walSync: Bool = false,
        checkpointThresholdBytes: Int = 0
    ) throws -> TrajectEdge {
        var keyHexBytes: [UInt8]
        if key.count == 32 {
            keyHexBytes = Self.hexEncodeBytes(key)
        } else if key.count == 64 {
            keyHexBytes = Array(key)
        } else {
            throw TrajectEdgeError.invalidArgument("key must be 32 raw bytes or 64 hex bytes")
        }
        defer { Self.zeroize(&keyHexBytes) }
        return try openEncryptedHexBytes(
            path: path,
            keyUtf8: &keyHexBytes,
            walSync: walSync,
            checkpointThresholdBytes: checkpointThresholdBytes
        )
    }

    /// Open (or create) an XChaCha20-Poly1305 encrypted persistent `.tedge` + `.tedge.wal` database
    /// at `path` using a 64-character hexadecimal 256-bit key.
    public static func openEncrypted(
        path: String,
        keyHex: String,
        walSync: Bool = false,
        checkpointThresholdBytes: Int = 0
    ) throws -> TrajectEdge {
        var keyUtf8 = Array(keyHex.utf8)
        defer { Self.zeroize(&keyUtf8) }
        return try openEncryptedHexBytes(
            path: path,
            keyUtf8: &keyUtf8,
            walSync: walSync,
            checkpointThresholdBytes: checkpointThresholdBytes
        )
    }

    /// Open (or create) a format-level-2 passphrase-encrypted persistent `.tedge` + `.tedge.wal`
    /// database at `path` using only `passphrase`.
    /// When `path` already exists, derives the key from the file's `TKDF` KDF block via
    /// `traject_edge_from_snapshot_with_passphrase` and replays its sibling `.tedge.wal` while
    /// preserving format level 2 and KDF metadata across future checkpoints.
    /// When `path` does not exist yet, initializes a format-level-2 database with a CSPRNG salt.
    public static func openEncrypted(
        path: String,
        passphrase: String,
        walSync: Bool = false,
        checkpointThresholdBytes: Int = 0,
        maxSnapshotBytes: Int = TrajectEdge.defaultMaxSnapshotBytes
    ) throws -> TrajectEdge {
        guard !path.isEmpty else {
            throw TrajectEdgeError.invalidArgument("path must not be empty")
        }
        guard !passphrase.isEmpty else {
            throw TrajectEdgeError.invalidArgument("passphrase must not be empty")
        }
        guard maxSnapshotBytes > 0 else {
            throw TrajectEdgeError.invalidArgument("maxSnapshotBytes must be > 0")
        }
        let thresh: Int? = checkpointThresholdBytes > 0 ? checkpointThresholdBytes : nil
        let walPath = path + ".wal"

        func errnoMessage(_ code: Int32) -> String {
            String(cString: strerror(code))
        }

        func readBoundedSnapshot(at targetPath: String) throws -> Data {
            var st = stat()
            if stat(targetPath, &st) != 0 {
                throw TrajectEdgeError.openFailed("failed to stat snapshot '\(targetPath)': \(errnoMessage(errno))")
            }
            if (st.st_mode & S_IFMT) != S_IFREG {
                throw TrajectEdgeError.openFailed("snapshot path '\(targetPath)' is not a regular file")
            }
            let fileSize = Int64(st.st_size)
            guard fileSize > 0 else {
                throw TrajectEdgeError.openFailed("snapshot file '\(targetPath)' is empty")
            }
            guard fileSize <= Int64(maxSnapshotBytes) else {
                throw TrajectEdgeError.openFailed(
                    "snapshot file size (\(fileSize) bytes) exceeds maxSnapshotBytes (\(maxSnapshotBytes))"
                )
            }
            let fd = open(targetPath, O_RDONLY)
            guard fd >= 0 else {
                throw TrajectEdgeError.openFailed("failed to open snapshot '\(targetPath)': \(errnoMessage(errno))")
            }
            defer { _ = DarwinOrGlibcClose(fd) }
            var out = Data()
            out.reserveCapacity(Int(fileSize))
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = read(fd, &buf, buf.count)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw TrajectEdgeError.openFailed("failed reading snapshot '\(targetPath)': \(errnoMessage(errno))")
                }
                if n == 0 { break }
                if out.count + n > maxSnapshotBytes {
                    throw TrajectEdgeError.openFailed(
                        "snapshot file grew past maxSnapshotBytes (\(maxSnapshotBytes)) while reading"
                    )
                }
                out.append(contentsOf: buf[0..<n])
            }
            guard !out.isEmpty else {
                throw TrajectEdgeError.openFailed("snapshot file '\(targetPath)' is empty")
            }
            return out
        }

        func openExistingSnapshot() throws -> TrajectEdge {
            let snapData = try readBoundedSnapshot(at: path)
            let db = try TrajectEdge(snapshotData: snapData, passphrase: passphrase)
            _ = try db.openPersistent(path, sync: walSync, checkpointThresholdBytes: thresh)
            return db
        }

        func ensureNoOrphanWal() throws {
            var walSt = stat()
            if stat(walPath, &walSt) == 0 {
                // An interrupted first open can leave an empty WAL behind. The engine's lock file,
                // which is never removed, tells it apart from a checkpointed database whose
                // snapshot is missing.
                var lockSt = stat()
                if (walSt.st_mode & S_IFMT) == S_IFREG && walSt.st_size == 0 &&
                    stat(path + ".lock", &lockSt) != 0 && errno == ENOENT {
                    return
                }
                throw TrajectEdgeError.openFailed(
                    "orphan WAL '\(walPath)' exists without snapshot file; refusing to create new database over it"
                )
            }
            if errno != ENOENT {
                throw TrajectEdgeError.openFailed("failed to inspect sibling WAL '\(walPath)': \(errnoMessage(errno))")
            }
        }

        // Creates the empty sibling WAL right before the snapshot is published. Exclusive creation
        // finds an existing WAL and takes the name in one step, so no one else can create a WAL
        // between a check and the publish. Never removed on failure: another opener may already be
        // using it. Same mode as a WAL created by the engine.
        func reserveWal() throws {
            let walFd = open(walPath, O_CREAT | O_EXCL | O_WRONLY, 0o666)
            if walFd >= 0 {
                _ = DarwinOrGlibcClose(walFd)
                return
            }
            if errno != EEXIST {
                throw TrajectEdgeError.openFailed("failed to create sibling WAL '\(walPath)': \(errnoMessage(errno))")
            }
            try ensureNoOrphanWal()
        }

        // Whether anything has the snapshot's name by now: a database another opener created since
        // the first probe, or a symbolic link whose target is missing. The WAL of a linked database
        // belongs beside the target, so none may be created beside the link.
        func nameIsTaken() -> Bool {
            var snapSt = stat()
            return lstat(path, &snapSt) == 0
        }

        func writeAllAndSync(fd: Int32, data: Data) -> Int32 {
            var offset = 0
            let total = data.count
            let rc: Int32 = data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return 0 }
                while offset < total {
                    let w = write(fd, base.advanced(by: offset), total - offset)
                    if w < 0 {
                        if errno == EINTR { continue }
                        return errno
                    }
                    if w == 0 { return EIO }
                    offset += w
                }
                return 0
            }
            if rc != 0 { return rc }
            if fsync(fd) != 0 { return errno }
            return 0
        }

        var probeSt = stat()
        if stat(path, &probeSt) == 0 {
            return try openExistingSnapshot()
        }
        if errno != ENOENT {
            throw TrajectEdgeError.openFailed("failed to inspect snapshot path '\(path)': \(errnoMessage(errno))")
        }
        if nameIsTaken() { return try openExistingSnapshot() }
        do {
            try ensureNoOrphanWal()
        } catch {
            if nameIsTaken() { return try openExistingSnapshot() }
            throw error
        }

        let db = try TrajectEdge()
        try db.setFormatLevel(2)
        try db.setEncryptionPassphraseGeneratedSalt(passphrase)
        let snapData = try db.saveData()

        var tmpPath = ""
        var tmpFd: Int32 = -1
        for _ in 0..<32 {
            let candidate = "\(path).init.\(ProcessInfo.processInfo.processIdentifier).\(UUID().uuidString)"
            let fd = open(candidate, O_CREAT | O_EXCL | O_WRONLY, 0o600)
            if fd >= 0 {
                tmpPath = candidate
                tmpFd = fd
                break
            }
            if errno != EEXIST {
                throw TrajectEdgeError.openFailed("failed to create staged snapshot file: \(errnoMessage(errno))")
            }
        }
        guard tmpFd >= 0 else {
            throw TrajectEdgeError.openFailed("failed to allocate unique staged snapshot path")
        }
        let writeErr = writeAllAndSync(fd: tmpFd, data: snapData)
        let closeRc = DarwinOrGlibcClose(tmpFd)
        if writeErr != 0 || closeRc != 0 {
            _ = unlink(tmpPath)
            throw TrajectEdgeError.openFailed("failed to write/sync staged snapshot: \(errnoMessage(writeErr != 0 ? writeErr : errno))")
        }
        if nameIsTaken() {
            _ = unlink(tmpPath)
            db.close()
            return try openExistingSnapshot()
        }
        do {
            try reserveWal()
        } catch {
            _ = unlink(tmpPath)
            if nameIsTaken() {
                db.close()
                return try openExistingSnapshot()
            }
            throw error
        }

        var racedExisting = false
        if link(tmpPath, path) != 0 {
            let linkErr = errno
            _ = unlink(tmpPath)
            if linkErr == EEXIST {
                racedExisting = true
            } else if linkErr == ENOTSUP || linkErr == EOPNOTSUPP || linkErr == EPERM || linkErr == EXDEV {
                let exclFd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
                if exclFd < 0 {
                    if errno == EEXIST {
                        racedExisting = true
                    } else {
                        throw TrajectEdgeError.openFailed("failed to create initial snapshot: \(errnoMessage(errno))")
                    }
                } else {
                    let wErr = writeAllAndSync(fd: exclFd, data: snapData)
                    let cRc = DarwinOrGlibcClose(exclFd)
                    if wErr != 0 || cRc != 0 {
                        _ = unlink(path)
                        throw TrajectEdgeError.openFailed("failed to write/sync initial snapshot: \(errnoMessage(wErr != 0 ? wErr : errno))")
                    }
                }
            } else {
                throw TrajectEdgeError.openFailed("failed to publish initial snapshot atomically: \(errnoMessage(linkErr))")
            }
        } else {
            _ = unlink(tmpPath)
            let parentPath = (path as NSString).deletingLastPathComponent
            let dirPath = parentPath.isEmpty ? "." : parentPath
            let dirFd = open(dirPath, O_RDONLY)
            if dirFd >= 0 {
                _ = fsync(dirFd)
                _ = DarwinOrGlibcClose(dirFd)
            }
        }

        if racedExisting {
            db.close()
            return try openExistingSnapshot()
        }

        _ = try db.openPersistent(path, sync: walSync, checkpointThresholdBytes: thresh)
        return db
    }

    private static func DarwinOrGlibcClose(_ fd: Int32) -> Int32 {
        #if canImport(Darwin)
        return Darwin.close(fd)
        #elseif canImport(Glibc)
        return Glibc.close(fd)
        #else
        return 0
        #endif
    }

    private static func openEncryptedHexBytes(
        path: String,
        keyUtf8: inout [UInt8],
        walSync: Bool,
        checkpointThresholdBytes: Int
    ) throws -> TrajectEdge {
        let pathUtf8 = Array(path.utf8)
        guard !pathUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("path must not be empty")
        }
        guard keyUtf8.count == 64 else {
            throw TrajectEdgeError.invalidArgument("keyHex must be exactly 64 hex characters")
        }
        let ptr: OpaquePointer? = pathUtf8.withUnsafeBufferPointer { pBuf in
            guard let pBase = pBuf.baseAddress else { return nil }
            return pBase.withMemoryRebound(to: CChar.self, capacity: pathUtf8.count) { cPath in
                keyUtf8.withUnsafeBufferPointer { kBuf in
                    guard let kBase = kBuf.baseAddress else { return nil }
                    return kBase.withMemoryRebound(to: CChar.self, capacity: keyUtf8.count) { cKey in
                        traject_edge_open_persistent(
                            cPath,
                            pathUtf8.count,
                            cKey,
                            keyUtf8.count,
                            walSync ? 1 : 0,
                            max(0, checkpointThresholdBytes)
                        )
                    }
                }
            }
        }
        guard let h = ptr else {
            throw TrajectEdgeError.encryptionFailed(Self.lastError())
        }
        return TrajectEdge(rawHandle: h)
    }

    deinit {
        close()
    }

    /// Close and release the underlying native handle. Safe to call multiple times.
    public func close() {
        flightQueueLock.lock()
        pendingExtraClips.removeAll()
        unreturnedClipIds.removeAll()
        queue = QueueKnowledge()
        retainedConsecutiveServes = 0
        nativeConsecutiveServes = 0
        lock.lock()
        let h = handle
        handle = nil
        lock.unlock()
        flightQueueLock.unlock()
        if let h {
            traject_edge_close(h)
        }
    }

    private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { throw TrajectEdgeError.closed }
        return try body(h)
    }

    private static func lastError() -> String {
        guard let ptr = traject_edge_last_error() else { return "unknown error" }
        return String(cString: ptr)
    }

    private static func zeroize(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { raw in
            #if canImport(Darwin)
            _ = memset_s(raw.baseAddress, raw.count, 0, raw.count)
            #else
            _ = raw.initializeMemory(as: UInt8.self, repeating: 0)
            #endif
        }
        withExtendedLifetime(bytes) {}
    }

    private static func hexEncodeBytes(_ data: Data) -> [UInt8] {
        let digits: [UInt8] = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(data.count * 2)
        for byte in data {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        return out
    }

    private static func validateFinite(_ value: Double, name: String) throws {
        guard value.isFinite else {
            throw TrajectEdgeError.invalidArgument("\(name) must be a finite number (NaN/Infinity rejected)")
        }
    }

    private static func validateFiniteFloats(_ values: [Float], name: String) throws {
        for v in values where !v.isFinite {
            throw TrajectEdgeError.invalidArgument("\(name) contains non-finite float (NaN/Infinity rejected)")
        }
    }

    /// Recursively verify that a JSON object/array contains NO non-finite Float/Double values
    /// BEFORE invoking `JSONSerialization` (which otherwise raises an uncatchable `NSInvalidArgumentException`).
    private static func validateJsonFinite(_ value: Any, path: String = "payload") throws {
        if let d = value as? Double {
            if !d.isFinite {
                throw TrajectEdgeError.invalidArgument("\(path) contains non-finite Double (NaN/Infinity rejected)")
            }
        } else if let f = value as? Float {
            if !f.isFinite {
                throw TrajectEdgeError.invalidArgument("\(path) contains non-finite Float (NaN/Infinity rejected)")
            }
        } else if let num = value as? NSNumber {
            let d = num.doubleValue
            if !d.isFinite {
                throw TrajectEdgeError.invalidArgument("\(path) contains non-finite number (NaN/Infinity rejected)")
            }
        } else if let dict = value as? [String: Any] {
            for (k, v) in dict {
                try validateJsonFinite(v, path: "\(path).\(k)")
            }
        } else if let arr = value as? [Any] {
            for (idx, item) in arr.enumerated() {
                try validateJsonFinite(item, path: "\(path)[\(idx)]")
            }
        }
    }

    private static func parseJsonObject(_ jsonStr: String) throws -> [String: Any] {
        guard let outData = jsonStr.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: outData) as? [String: Any] else {
            throw TrajectEdgeError.encodingFailed("invalid JSON object returned by engine")
        }
        return parsed
    }

    // MARK: - XChaCha20-Poly1305 Encryption

    /// Enable XChaCha20-Poly1305 encryption (`TEDE` v1 snapshots & `TEWE` v1 WAL frames) using a
    /// 32-byte raw 256-bit key (or 64-byte UTF-8 hex key). Mutable copies are volatile-zeroized.
    ///
    /// On a persistent handle, a thrown error (such as a post-rename directory sync error) may
    /// still leave the database encrypted under the new key. Retain both the previous and new
    /// key until a retry or reopen succeeds, and inspect `isEncrypted`.
    public func setEncryptionKey(_ key: Data) throws {
        if key.count == 64 {
            var hexBytes = Array(key)
            defer { Self.zeroize(&hexBytes) }
            try withHandle { h in
                let rc: Int32 = hexBytes.withUnsafeBufferPointer { buf in
                    guard let base = buf.baseAddress else { return -1 }
                    return base.withMemoryRebound(to: CChar.self, capacity: hexBytes.count) { cKey in
                        traject_edge_set_encryption_key_hex(h, cKey, hexBytes.count)
                    }
                }
                if rc != 0 {
                    throw TrajectEdgeError.encryptionFailed(Self.lastError())
                }
            }
            return
        }
        guard key.count == 32 else {
            throw TrajectEdgeError.invalidArgument("key must be exactly 32 raw bytes or 64 hex bytes")
        }
        var rawCopy = Array(key)
        defer { Self.zeroize(&rawCopy) }
        try withHandle { h in
            let rc: Int32 = rawCopy.withUnsafeBufferPointer { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return traject_edge_set_encryption_key_bytes(h, base, rawCopy.count)
            }
            if rc != 0 {
                throw TrajectEdgeError.encryptionFailed(Self.lastError())
            }
        }
    }

    /// Enable XChaCha20-Poly1305 encryption using a 64-character hex 256-bit key.
    ///
    /// On a persistent handle, retain both the previous and new key after any error until a
    /// retry or reopen succeeds, and inspect `isEncrypted`.
    public func setEncryptionKeyHex(_ keyHex: String) throws {
        var utf8 = Array(keyHex.utf8)
        defer { Self.zeroize(&utf8) }
        guard utf8.count == 64 else {
            throw TrajectEdgeError.invalidArgument("keyHex must be exactly 64 hex characters")
        }
        try withHandle { h in
            let rc: Int32 = utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cKey in
                    traject_edge_set_encryption_key_hex(h, cKey, utf8.count)
                }
            }
            if rc != 0 {
                throw TrajectEdgeError.encryptionFailed(Self.lastError())
            }
        }
    }

    /// Derive a 256-bit XChaCha20-Poly1305 key via PBKDF2-HMAC-SHA256 with 600,000 iterations
    /// (`salt.count >= 16`; at format level 2 the salt is stored in the snapshot KDF block and
    /// must be `16...32` bytes) and activate encryption on this handle.
    ///
    /// On a persistent handle, retain both the previous and new key/passphrase material after any
    /// error until a retry or reopen succeeds, and inspect `isEncrypted`.
    public func setEncryptionPassphrase(_ passphrase: String, salt: Data) throws {
        var passUtf8 = Array(passphrase.utf8)
        var saltBytes = Array(salt)
        defer {
            Self.zeroize(&passUtf8)
            Self.zeroize(&saltBytes)
        }
        guard !passUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("passphrase must not be empty")
        }
        guard saltBytes.count >= 16 else {
            throw TrajectEdgeError.invalidArgument("salt must be at least 16 bytes")
        }
        try withHandle { h in
            let rc: Int32 = passUtf8.withUnsafeBufferPointer { pBuf in
                guard let pBase = pBuf.baseAddress else { return -1 }
                return pBase.withMemoryRebound(to: CChar.self, capacity: passUtf8.count) { cPass in
                    saltBytes.withUnsafeBufferPointer { sBuf in
                        guard let sBase = sBuf.baseAddress else { return -1 }
                        return traject_edge_set_encryption_passphrase(
                            h, cPass, passUtf8.count, sBase, saltBytes.count
                        )
                    }
                }
            }
            if rc != 0 {
                throw TrajectEdgeError.encryptionFailed(Self.lastError())
            }
        }
    }

    /// Returns `true` if XChaCha20-Poly1305 encryption is active on this handle.
    public var isEncrypted: Bool {
        (try? withHandle { h in traject_edge_is_encrypted(h) == 1 }) ?? false
    }

    /// `.tedge` format level of files this handle writes: `1` (the default, the layout earlier
    /// releases read) or `2` (enables both KDF blocks on passphrase-sealed snapshots and paired
    /// `TEDW\x02` WAL headers + snapshot pairing metadata on plaintext databases; v1.12.0 and
    /// earlier releases refuse both encrypted and plaintext level-2 files).
    public func formatLevel() throws -> UInt32 {
        try withHandle { h in
            let level = traject_edge_format_level(h)
            guard level >= 1 else {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            return UInt32(level)
        }
    }

    /// Choose the `.tedge` format level (`1` or `2`) of files this handle writes. Level `2`
    /// switches both passphrase-sealed snapshots and plaintext WAL/snapshot files to formats
    /// rejected by v1.12.0 and earlier. Lowering the level to `1` is refused while the active key
    /// came from a level-2 passphrase.
    public func setFormatLevel(_ level: UInt32) throws {
        try withHandle { h in
            if traject_edge_set_format_level(h, level) != 0 {
                throw TrajectEdgeError.invalidArgument(Self.lastError())
            }
        }
    }

    /// At format level 2, derive a 256-bit key with PBKDF2-HMAC-SHA256 (600,000 iterations) from
    /// `passphrase` and a 16-byte salt from the platform CSPRNG, and activate it. The salt is
    /// written to the KDF block of every snapshot this key seals, so the passphrase alone opens
    /// them. Refused at format level 1.
    public func setEncryptionPassphraseGeneratedSalt(_ passphrase: String) throws {
        var passUtf8 = Array(passphrase.utf8)
        defer { Self.zeroize(&passUtf8) }
        guard !passUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("passphrase must not be empty")
        }
        try withHandle { h in
            let rc: Int32 = passUtf8.withUnsafeBufferPointer { pBuf in
                guard let pBase = pBuf.baseAddress else { return -1 }
                return pBase.withMemoryRebound(to: CChar.self, capacity: passUtf8.count) { cPass in
                    traject_edge_set_encryption_passphrase_generated_salt(h, cPass, passUtf8.count)
                }
            }
            if rc != 0 {
                throw TrajectEdgeError.encryptionFailed(Self.lastError())
            }
        }
    }

    // MARK: - Snapshots & Raw JSON Dispatch

    /// Serialize the entire deduplicated database into a `.tedge` `Data` snapshot
    /// (`TEDE` v1 encrypted when encryption is enabled, `TEDG` v2 otherwise).
    public func saveData() throws -> Data {
        try withHandle { h in
            var outLen: Int = 0
            guard let ptr = traject_edge_save_bytes(h, &outLen) else {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            defer { traject_edge_free_bytes(ptr, outLen) }
            return Data(bytes: ptr, count: outLen)
        }
    }

    /// Execute a raw UTF-8 JSON command string supported by `traject_edge_exec_json`.
    public func execRawJson(_ opJson: String) throws -> String {
        let utf8 = Array(opJson.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("opJson must not be empty")
        }
        return try withHandle { h in
            let resultPtr: UnsafeMutablePointer<CChar>? = utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return nil }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cStr in
                    traject_edge_exec_json(h, cStr, utf8.count)
                }
            }
            guard let cStr = resultPtr else {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            defer { traject_edge_free_str(cStr) }
            return String(cString: cStr)
        }
    }

    /// Execute any JSON command dictionary supported by `traject_edge_exec_json`.
    public func exec(_ payload: [String: Any]) throws -> [String: Any] {
        try Self.validateJsonFinite(payload)
        guard JSONSerialization.isValidJSONObject(payload) else {
            throw TrajectEdgeError.invalidArgument("payload is not a valid JSON object")
        }
        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [])
        let outStr = try withHandle { h -> String in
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
            return String(cString: cStr)
        }
        return try Self.parseJsonObject(outStr)
    }

    // MARK: - Core Telemetry, Merkle Dedup, Blobs, Frames, Sensors & Memory

    @discardableResult
    public func ingestSpan(_ span: [String: Any]) throws -> [String: Any] {
        try Self.validateJsonFinite(span, path: "span")
        guard JSONSerialization.isValidJSONObject(span) else {
            throw TrajectEdgeError.invalidArgument("span is not a valid JSON object")
        }
        let data = try JSONSerialization.data(withJSONObject: span, options: [])
        guard let spanJson = String(data: data, encoding: .utf8) else {
            throw TrajectEdgeError.encodingFailed("failed to encode span JSON")
        }
        return try ingestSpanJson(spanJson)
    }

    /// Ingest a raw JSON telemetry span directly via `traject_edge_ingest_span_json`
    /// without routing through `traject_edge_exec_json` (immune to JSON op-injection).
    @discardableResult
    public func ingestSpanJson(_ spanJson: String) throws -> [String: Any] {
        let utf8 = Array(spanJson.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("spanJson must not be empty")
        }
        let outStr = try callTdbOutBuf { h, outPtr, outLen in
            utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cSpan in
                    traject_edge_ingest_span_json(h, cSpan, utf8.count, outPtr, outLen)
                }
            }
        }
        return try Self.parseJsonObject(outStr)
    }

    /// Ingest a multi-turn conversation with BLAKE3 Merkle-DAG prefix deduplication.
    @discardableResult
    public func ingestMessages(
        traceId: String,
        messages: [(role: String, content: String)],
        model: String? = nil,
        spanId: String? = nil,
        latencyMs: Double = 0.0
    ) throws -> [String: Any] {
        try Self.validateFinite(latencyMs, name: "latencyMs")
        var req: [String: Any] = [
            "op": "ingest_messages",
            "trace_id": traceId,
            "messages": messages.map { ["role": $0.role, "content": $0.content] },
            "latency_ms": latencyMs,
        ]
        if let model { req["model"] = model }
        if let spanId { req["span_id"] = spanId }
        return try exec(req)
    }

    public func reconstructConversation(headHash: String) throws -> [(role: String, content: String)] {
        let res = try exec(["op": "reconstruct_conversation", "head_hash": headHash])
        let arr = (res["messages"] as? [[String: Any]]) ?? []
        return arr.map {
            (($0["role"] as? String) ?? "", ($0["content"] as? String) ?? "")
        }
    }

    /// Store arbitrary binary data via FastCDC + BLAKE3 + LZ4 universal chunk deduplication.
    public func putBlob(_ data: Data) throws -> String {
        let res = try exec(["op": "put_blob", "data_b64": data.base64EncodedString()])
        return (res["hash"] as? String) ?? ""
    }

    public func getBlob(hash: String) throws -> Data {
        let res = try exec(["op": "get_blob", "hash": hash])
        guard let b64 = res["data_b64"] as? String, let data = Data(base64Encoded: b64) else {
            throw TrajectEdgeError.encodingFailed("invalid base64 in get_blob")
        }
        return data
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

    public func getFrame(hash: String) throws -> Data {
        let res = try exec(["op": "get_frame", "hash": hash])
        guard let b64 = res["data_b64"] as? String, let data = Data(base64Encoded: b64) else {
            throw TrajectEdgeError.encodingFailed("invalid base64 in get_frame")
        }
        return data
    }

    public func ingestSensorFrame(
        episodeId: String,
        timestampMs: UInt64,
        modality: String,
        values: [Float]
    ) throws {
        try Self.validateFiniteFloats(values, name: "values")
        _ = try exec([
            "op": "ingest_sensor_frame",
            "episode_id": episodeId,
            "timestamp_ms": timestampMs,
            "modality": modality,
            "values": values.map { Double($0) },
        ])
    }

    public func getSensorFrames(
        episodeId: String? = nil,
        modality: String? = nil
    ) throws -> [[String: Any]] {
        var req: [String: Any] = ["op": "get_sensor_frames"]
        if let episodeId { req["episode_id"] = episodeId }
        if let modality { req["modality"] = modality }
        let res = try exec(req)
        return (res["frames"] as? [[String: Any]]) ?? []
    }

    // MARK: - On-Device FWHT 4-Bit RaBitQ Vector Search & Hybrid Search

    /// Upsert a vector (content-addressed SQ8/exact + FWHT 4-bit RaBitQ index + optional BM25 text).
    public func vectorAdd(
        id: String,
        vector: [Float],
        namespace: String = "default",
        text: String? = nil,
        metadata: [String: Any] = [:]
    ) throws {
        try Self.validateFiniteFloats(vector, name: "vector")
        try Self.validateJsonFinite(metadata, path: "metadata")
        var req: [String: Any] = [
            "op": "upsert_vector",
            "id": id,
            "namespace": namespace,
            "vector": vector.map { Double($0) },
            "metadata": metadata,
        ]
        if let text { req["text"] = text }
        _ = try exec(req)
    }

    /// Backwards-compatible alias for `vectorAdd`.
    public func upsertVector(
        id: String,
        namespace: String = "default",
        vector: [Float],
        text: String? = nil,
        metadata: [String: Any] = [:]
    ) throws {
        try vectorAdd(id: id, vector: vector, namespace: namespace, text: text, metadata: metadata)
    }

    /// Search vectors using on-device FWHT 4-bit RaBitQ (`useRabitq4: true`, default) or auto prefilter.
    public func vectorSearch(
        _ vector: [Float],
        namespace: String? = nil,
        topK: Int = 10,
        metric: EdgeDistanceMetric = .cosine,
        useRabitq4: Bool = true
    ) throws -> [EdgeVectorHit] {
        try Self.validateFiniteFloats(vector, name: "vector")
        var req: [String: Any] = [
            "op": useRabitq4 ? "search_vectors_rabitq4" : "search_vectors",
            "vector": vector.map { Double($0) },
            "top_k": topK,
            "metric": metric.rawValue,
        ]
        if let namespace { req["namespace"] = namespace }
        let res = try exec(req)
        let rawHits = (res["hits"] as? [[String: Any]]) ?? []
        return rawHits.map { h in
            EdgeVectorHit(
                id: (h["id"] as? String) ?? "",
                kind: (h["kind"] as? String) ?? "vector",
                namespace: (h["namespace"] as? String) ?? "default",
                score: (h["score"] as? Double) ?? 0.0,
                text: h["text"] as? String
            )
        }
    }

    public func searchText(
        _ query: String,
        namespace: String? = nil,
        topK: Int = 10
    ) throws -> [[String: Any]] {
        var req: [String: Any] = ["op": "search_text", "query": query, "top_k": topK]
        if let namespace { req["namespace"] = namespace }
        let res = try exec(req)
        return (res["hits"] as? [[String: Any]]) ?? []
    }

    public func hybridSearch(
        query: String,
        vector: [Float]? = nil,
        namespace: String? = nil,
        topK: Int = 10
    ) throws -> [[String: Any]] {
        if let vec = vector {
            try Self.validateFiniteFloats(vec, name: "vector")
        }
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
        try Self.validateFinite(Double(importance), name: "importance")
        if let emb = embedding {
            try Self.validateFiniteFloats(emb, name: "embedding")
        }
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
        if let vec = vector {
            try Self.validateFiniteFloats(vec, name: "vector")
        }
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

    @discardableResult
    public func invalidateMemory(id: String, invalidAtMs: UInt64) throws -> Bool {
        let res = try exec(["op": "invalidate_memory", "id": id, "invalid_at_ms": invalidAtMs])
        return (res["invalidated"] as? Bool) ?? false
    }

    public func addMemoryEdge(fromId: String, relation: String, toId: String) throws {
        _ = try exec([
            "op": "add_memory_edge",
            "from_id": fromId,
            "relation": relation,
            "to_id": toId,
        ])
    }

    public func querySql(_ sql: String) throws -> [String: Any] {
        try exec(["op": "query_sql", "sql": sql])
    }

    public func kvCacheStats() throws -> [String: Any] {
        try exec(["op": "kv_cache_stats"])
    }

    public func dedupStats() throws -> [String: Any] {
        try exec(["op": "dedup_stats"])
    }

    public func stats() throws -> [String: Any] {
        try exec(["op": "stats"])
    }

    // MARK: - Crash-Safe .tedge.wal Persistence

    /// Save a snapshot. A standalone save leaves `<path>.lock` in place after releasing the lock.
    public func saveFile(_ path: String) throws -> Int {
        let res = try exec(["op": "save_file", "path": path])
        return (res["bytes"] as? Int) ?? 0
    }

    /// Open a crash-safe persistent `.tedge` + `.tedge.wal` database at `path` in-place
    /// (inherits encryption key if already set on this handle).
    /// Reopening the current persistent path throws `already open` and leaves this handle
    /// unchanged. To reload that path, call `close()` and open a new handle.
    @discardableResult
    public func openPersistent(
        _ path: String,
        sync: Bool = false,
        checkpointThresholdBytes: Int? = nil
    ) throws -> [String: Any] {
        var req: [String: Any] = ["op": "open_persistent", "path": path, "sync": sync]
        if let thresh = checkpointThresholdBytes {
            req["checkpoint_threshold_bytes"] = thresh
        }
        flightQueueLock.lock()
        defer { flightQueueLock.unlock() }
        let result = try exec(req)
        // The handle now holds another database with another upload queue.
        pendingExtraClips.removeAll()
        unreturnedClipIds.removeAll()
        queue = QueueKnowledge()
        return result
    }

    /// Flush & `sync_data()` the active native `.tedge.wal` file descriptor.
    public func flushWal() throws {
        try withHandle { h in
            let rc = traject_edge_flush_wal(h)
            if rc != 0 {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
        }
    }

    /// Enable or configure append-only CRC32C-framed micro-WAL (`TEDW\x01` / `TEWE\x01`) recording.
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

    public func walStats() throws -> [String: Any] {
        try exec(["op": "wal_stats"])
    }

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

    @discardableResult
    public func applyWalBytes(_ walData: Data) throws -> [String: Any] {
        try exec([
            "op": "apply_wal_bytes",
            "data_b64": walData.base64EncodedString(),
        ])
    }

    /// Atomically compact `.tedge` snapshot and truncate `.tedge.wal` (or reset in-memory WAL).
    @discardableResult
    public func checkpoint() throws -> [String: Any] {
        try exec(["op": "checkpoint"])
    }

    // MARK: - Prolly-Tree O(d log N) Sync

    public func syncManifest() throws -> [String: Any] {
        try exec(["op": "sync_manifest"])
    }

    /// Apply each page before reusing this manifest with the returned next_cursor.
    public func buildSyncDelta(remoteManifest: [String: Any], cursor: Int = 0) throws -> [String: Any] {
        try exec(["op": "build_sync_delta", "remote_manifest": remoteManifest, "cursor": cursor])
    }

    @available(*, deprecated, message: "Use the receiver manifest. Counts are ignored.")
    public func buildSyncDelta(
        remoteKnownChunkHashes: [String] = [],
        sinceSpanCount: Int = 0
    ) throws -> [String: Any] {
        try exec([
            "op": "build_sync_delta",
            "remote_known_chunk_hashes": remoteKnownChunkHashes,
        ])
    }

    /// Keep the original chunk list fixed. Start at zero and follow next_cursor until has_more is false.
    @available(*, deprecated, message: "Use the receiver manifest. Counts are ignored.")
    public func buildSyncDelta(
        remoteKnownChunkHashes: [String],
        sinceSpanCount: Int,
        cursor: Int
    ) throws -> [String: Any] {
        try exec([
            "op": "build_sync_delta",
            "remote_known_chunk_hashes": remoteKnownChunkHashes,
            "cursor": cursor,
        ])
    }

    @discardableResult
    public func applySyncDelta(_ delta: [String: Any]) throws -> [String: Any] {
        try exec(["op": "apply_sync_delta", "delta": delta])
    }

    /// Apply a raw JSON `EdgeSyncDelta` directly via `traject_edge_apply_sync_delta_json`
    /// without routing through `traject_edge_exec_json` (immune to JSON op-injection).
    @discardableResult
    public func applySyncDeltaJson(_ deltaJson: String) throws -> [String: Any] {
        let utf8 = Array(deltaJson.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("deltaJson must not be empty")
        }
        let resStr = try callTdbOutBuf { h, outPtr, outLen in
            utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cDelta in
                    traject_edge_apply_sync_delta_json(h, cDelta, utf8.count, outPtr, outLen)
                }
            }
        }
        return try Self.parseJsonObject(resStr)
    }

    /// Return the compact `< 1 KiB` BLAKE3 Prolly-Tree root summary directly via `traject_edge_prolly_summary_json`.
    public func prollyRoot() throws -> ProllySummary {
        let outStr = try withHandle { h -> String in
            guard let cStr = traject_edge_prolly_summary_json(h) else {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            defer { traject_edge_free_str(cStr) }
            return String(cString: cStr)
        }
        let parsed = try Self.parseJsonObject(outStr)
        let childrenRaw = (parsed["children"] as? [[String: Any]]) ?? []
        let children = try childrenRaw.map { c -> ProllyChildRef in
            guard let maxKey = c["max_key"] as? String,
                  let subtreeHash = c["subtree_hash"] as? String else {
                throw TrajectEdgeError.executionFailed(
                    "prollyRoot child entry missing required 'max_key' or 'subtree_hash'"
                )
            }
            return ProllyChildRef(
                boundaryKey: maxKey,
                subtreeHash: subtreeHash,
                itemCount: (c["item_count"] as? Int) ?? 0
            )
        }
        return ProllySummary(
            rootHash: (parsed["root_hash"] as? String) ?? "",
            height: (parsed["height"] as? Int) ?? 0,
            totalItems: (parsed["total_items"] as? Int) ?? 0,
            children: children
        )
    }

    /// Fetch bounded Prolly-Tree internal children or leaf entries for the requested node hashes.
    public func prollyChildren(forHashes hashes: [String]) throws -> [ProllyNodeDetail] {
        let jsonData = try JSONSerialization.data(withJSONObject: hashes, options: [])
        let outStr = try withHandle { h -> String in
            let ptr: UnsafeMutablePointer<CChar>? = jsonData.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self) else {
                    return nil
                }
                return traject_edge_prolly_children_json(h, base, jsonData.count)
            }
            guard let cStr = ptr else {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            defer { traject_edge_free_str(cStr) }
            return String(cString: cStr)
        }
        let parsed = try Self.parseJsonObject(outStr)
        let nodesRaw = (parsed["nodes"] as? [[String: Any]]) ?? []
        return try nodesRaw.map { n -> ProllyNodeDetail in
            let ch = try ((n["children"] as? [[String: Any]]) ?? []).map { c -> ProllyChildRef in
                guard let maxKey = c["max_key"] as? String,
                      let subtreeHash = c["subtree_hash"] as? String else {
                    throw TrajectEdgeError.executionFailed(
                        "prollyChildren child entry missing required 'max_key' or 'subtree_hash'"
                    )
                }
                return ProllyChildRef(
                    boundaryKey: maxKey,
                    subtreeHash: subtreeHash,
                    itemCount: (c["item_count"] as? Int) ?? 0
                )
            }
            let ent = ((n["entries"] as? [[String: Any]]) ?? []).map { e in
                ProllyLeafEntry(
                    key: (e["key"] as? String) ?? "",
                    versionHash: (e["version_hash"] as? String) ?? ""
                )
            }
            return ProllyNodeDetail(
                hash: (n["hash"] as? String) ?? "",
                kind: (n["kind"] as? String) ?? "",
                level: (n["level"] as? Int) ?? 0,
                children: ch,
                entries: ent
            )
        }
    }

    /// Page through a fixed set of Prolly keys. A Merkle node is sent only when the list names it,
    /// as the full result of a reconciliation does. A partial list needs `includeAncestors`.
    public func buildDelta(
        forKeys keys: [String],
        cursor: Int = 0,
        includeAncestors: Bool = false
    ) throws -> String {
        var request: [String: Any] = ["needed_keys": keys, "cursor": cursor]
        if includeAncestors {
            request["include_ancestors"] = true
        }
        let jsonData = try JSONSerialization.data(withJSONObject: request, options: [])
        return try withHandle { h -> String in
            let ptr: UnsafeMutablePointer<CChar>? = jsonData.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: CChar.self) else {
                    return nil
                }
                return traject_edge_build_delta_for_keys_json(h, base, jsonData.count)
            }
            guard let cStr = ptr else {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            defer { traject_edge_free_str(cStr) }
            return String(cString: cStr)
        }
    }

    /// Perform multi-round `O(d log N)` Prolly-Tree set reconciliation against `remote`.
    /// Detects concurrent writes that invalidate intermediate node hashes and retries from fresh
    /// roots rather than dropping subtrees or returning a false `isConverged == true`. Keys are
    /// matched by exact UTF-8 bytes so canonically equivalent Unicode forms remain distinct.
    public func prollyDiff(against remote: TrajectEdge) throws -> ProllyDiffResult {
        enum SnapshotRetry: Error {
            case stale
        }

        let maxAttempts = 8
        var totalRounds = 0

        for _ in 0..<maxAttempts {
            do {
                let localSummary = try prollyRoot()
                let remoteSummary = try remote.prollyRoot()
                var rounds = 1

                if localSummary.rootHash == remoteSummary.rootHash {
                    return ProllyDiffResult(
                        missingOnRemote: [],
                        missingOnLocal: [],
                        rounds: totalRounds + rounds
                    )
                }

                func fetchNodes(_ db: TrajectEdge, _ hashes: [String], countRound: Bool) throws -> [ProllyNodeDetail] {
                    var uniqueHashes = [String]()
                    var seen = Set<String>()
                    uniqueHashes.reserveCapacity(hashes.count)
                    for h in hashes where seen.insert(h).inserted {
                        uniqueHashes.append(h)
                    }
                    var out = [ProllyNodeDetail]()
                    var i = 0
                    while i < uniqueHashes.count {
                        let end = min(i + 256, uniqueHashes.count)
                        let batch = Array(uniqueHashes[i..<end])
                        if countRound { rounds += 1 }
                        let nodes = try db.prollyChildren(forHashes: batch)
                        let returned = Set(nodes.map { $0.hash })
                        for h in batch where !returned.contains(h) {
                            throw SnapshotRetry.stale
                        }
                        out.append(contentsOf: nodes)
                        i = end
                    }
                    return out
                }

                func expandInternal(_ db: TrajectEdge, _ hashes: [String], countRound: Bool) throws -> [String] {
                    let details = try fetchNodes(db, hashes, countRound: countRound)
                    var next = [String]()
                    for d in details where d.kind == "internal" {
                        for c in d.children { next.append(c.subtreeHash) }
                    }
                    return next
                }

                if remoteSummary.totalItems == 0 {
                    var lv = localSummary.height <= 1 ? 0 : localSummary.height - 2
                    var fr = localSummary.height <= 1
                        ? [localSummary.rootHash]
                        : localSummary.children.map { $0.subtreeHash }
                    while lv > 0 {
                        fr = try expandInternal(self, fr, countRound: false)
                        lv -= 1
                    }
                    var keys = [String]()
                    for d in try fetchNodes(self, fr, countRound: false) where d.kind == "leaf" {
                        for e in d.entries { keys.append(e.key) }
                    }
                    if keys.isEmpty {
                        throw SnapshotRetry.stale
                    }
                    keys.sort { $0.utf8.lexicographicallyPrecedes($1.utf8) }
                    return ProllyDiffResult(
                        missingOnRemote: keys,
                        missingOnLocal: [],
                        rounds: totalRounds + rounds
                    )
                }

                var rLevel = remoteSummary.height <= 1 ? 0 : remoteSummary.height - 2
                var rFrontier = remoteSummary.height <= 1
                    ? [remoteSummary.rootHash]
                    : remoteSummary.children.map { $0.subtreeHash }

                var lLevel = 0
                var lFrontier = [String]()
                if localSummary.totalItems > 0 {
                    if localSummary.height <= 1 {
                        lLevel = 0
                        lFrontier = [localSummary.rootHash]
                    } else {
                        lLevel = localSummary.height - 2
                        lFrontier = localSummary.children.map { $0.subtreeHash }
                    }
                    while lLevel > rLevel {
                        lFrontier = try expandInternal(self, lFrontier, countRound: false)
                        lLevel -= 1
                    }
                }

                while true {
                    if rLevel > lLevel {
                        rFrontier = try expandInternal(remote, rFrontier, countRound: true)
                        rLevel -= 1
                        continue
                    }
                    let rSet = Set(rFrontier)
                    let lSet = Set(lFrontier)
                    lFrontier = lFrontier.filter { !rSet.contains($0) }
                    rFrontier = rFrontier.filter { !lSet.contains($0) }
                    if lLevel == 0 { break }
                    if !lFrontier.isEmpty {
                        lFrontier = try expandInternal(self, lFrontier, countRound: false)
                    }
                    if !rFrontier.isEmpty {
                        rFrontier = try expandInternal(remote, rFrontier, countRound: true)
                    }
                    lLevel -= 1
                    rLevel -= 1
                }

                // Key leaf entries by exact UTF-8 bytes so canonically equivalent Unicode strings
                // (e.g. NFC vs NFD) never overwrite each other in Swift Dictionary.
                var localMap = [[UInt8]: (key: String, versionHash: String)]()
                if !lFrontier.isEmpty {
                    for d in try fetchNodes(self, lFrontier, countRound: false) where d.kind == "leaf" {
                        for e in d.entries {
                            localMap[Array(e.key.utf8)] = (key: e.key, versionHash: e.versionHash)
                        }
                    }
                }
                var remoteMap = [[UInt8]: (key: String, versionHash: String)]()
                if !rFrontier.isEmpty {
                    for d in try fetchNodes(remote, rFrontier, countRound: true) where d.kind == "leaf" {
                        for e in d.entries {
                            remoteMap[Array(e.key.utf8)] = (key: e.key, versionHash: e.versionHash)
                        }
                    }
                }

                var missingOnRemote = [String]()
                for (rawKey, entry) in localMap {
                    if remoteMap[rawKey]?.versionHash != entry.versionHash {
                        missingOnRemote.append(entry.key)
                    }
                }
                missingOnRemote.sort { $0.utf8.lexicographicallyPrecedes($1.utf8) }

                var missingOnLocal = [String]()
                for (rawKey, entry) in remoteMap {
                    if localMap[rawKey]?.versionHash != entry.versionHash {
                        missingOnLocal.append(entry.key)
                    }
                }
                missingOnLocal.sort { $0.utf8.lexicographicallyPrecedes($1.utf8) }

                if missingOnRemote.isEmpty && missingOnLocal.isEmpty {
                    throw SnapshotRetry.stale
                }

                return ProllyDiffResult(
                    missingOnRemote: missingOnRemote,
                    missingOnLocal: missingOnLocal,
                    rounds: totalRounds + rounds
                )
            } catch SnapshotRetry.stale {
                totalRounds += 1
                continue
            }
        }

        throw TrajectEdgeError.executionFailed(
            "prollyDiff failed: concurrent writes prevented reading a consistent Prolly tree snapshot"
        )
    }

    // MARK: - Context-Compaction DAG Ledger

    private func callTdbOutBuf(_ invoke: (OpaquePointer, UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, UnsafeMutablePointer<Int>) -> Int32) throws -> String {
        try withHandle { h in
            var outPtr: UnsafeMutablePointer<UInt8>? = nil
            var outLen: Int = 0
            let rc = invoke(h, &outPtr, &outLen)
            defer {
                if let ptr = outPtr, outLen > 0 {
                    traject_edge_free_bytes(ptr, outLen)
                }
            }
            if rc != 0 {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            guard let ptr = outPtr, outLen > 0 else { return "{}" }
            let data = Data(bytes: ptr, count: outLen)
            guard let str = String(data: data, encoding: .utf8) else {
                throw TrajectEdgeError.encodingFailed("invalid UTF-8 returned by engine")
            }
            return str
        }
    }

    /// Record a context-compaction turn (`kind: "turn"`), edge (`kind: "edge"`), or head (`kind: "head"`)
    /// directly via `tdb_edge_compaction_record_json`.
    @discardableResult
    public func recordCompaction(_ payload: [String: Any]) throws -> [String: Any] {
        try Self.validateJsonFinite(payload, path: "compaction")
        guard JSONSerialization.isValidJSONObject(payload) else {
            throw TrajectEdgeError.invalidArgument("compaction payload is not a valid JSON object")
        }
        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [])
        guard let reqStr = String(data: jsonData, encoding: .utf8) else {
            throw TrajectEdgeError.encodingFailed("failed to encode compaction request")
        }
        let outStr = try recordCompactionJson(reqStr)
        return try Self.parseJsonObject(outStr)
    }

    /// Record a context-compaction entry from raw JSON string via `tdb_edge_compaction_record_json`.
    @discardableResult
    public func recordCompactionJson(_ requestJson: String) throws -> String {
        let utf8 = Array(requestJson.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("requestJson must not be empty")
        }
        return try callTdbOutBuf { h, outPtr, outLen in
            utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cReq in
                    tdb_edge_compaction_record_json(h, cReq, utf8.count, outPtr, outLen)
                }
            }
        }
    }

    /// Rehydrate a compacted trace in `.exactLlm`, `.fullLossless`, or `.atTurn(n)` mode
    /// via `tdb_edge_compaction_rehydrate_json`.
    public func rehydrateTrajectory(
        traceId: String,
        mode: CompactionRehydrateMode = .fullLossless
    ) throws -> [String: Any] {
        let traceUtf8 = Array(traceId.utf8)
        let modeUtf8 = Array(mode.wireString.utf8)
        guard !traceUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("traceId must not be empty")
        }
        guard !modeUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("mode must not be empty")
        }
        let outStr = try callTdbOutBuf { h, outPtr, outLen in
            traceUtf8.withUnsafeBufferPointer { tBuf in
                guard let tBase = tBuf.baseAddress else { return -1 }
                return tBase.withMemoryRebound(to: CChar.self, capacity: traceUtf8.count) { cTrace in
                    modeUtf8.withUnsafeBufferPointer { mBuf in
                        guard let mBase = mBuf.baseAddress else { return -1 }
                        return mBase.withMemoryRebound(to: CChar.self, capacity: modeUtf8.count) { cMode in
                            tdb_edge_compaction_rehydrate_json(
                                h, cTrace, traceUtf8.count, cMode, modeUtf8.count, outPtr, outLen
                            )
                        }
                    }
                }
            }
        }
        return try Self.parseJsonObject(outStr)
    }

    /// Analyze dropped-entity / fact-retention forensics across all compaction edges of `traceId`
    /// via `tdb_edge_compaction_analyze_json`.
    public func analyzeCompaction(traceId: String) throws -> [String: Any] {
        let traceUtf8 = Array(traceId.utf8)
        guard !traceUtf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("traceId must not be empty")
        }
        let outStr = try callTdbOutBuf { h, outPtr, outLen in
            traceUtf8.withUnsafeBufferPointer { tBuf in
                guard let tBase = tBuf.baseAddress else { return -1 }
                return tBase.withMemoryRebound(to: CChar.self, capacity: traceUtf8.count) { cTrace in
                    tdb_edge_compaction_analyze_json(h, cTrace, traceUtf8.count, outPtr, outLen)
                }
            }
        }
        return try Self.parseJsonObject(outStr)
    }

    public func compactionProllySummary() throws -> [String: Any] {
        try exec(["op": "compaction_prolly_summary"])
    }

    public func exportCompactionDelta() throws -> (data: Data, prollyRootHash: String) {
        let res = try exec(["op": "compaction_export_delta"])
        let b64 = (res["data_b64"] as? String) ?? ""
        guard let data = Data(base64Encoded: b64) else {
            throw TrajectEdgeError.encodingFailed("invalid base64 in compaction_export_delta")
        }
        return (data, (res["prolly_root_hash"] as? String) ?? "")
    }

    @discardableResult
    public func applyCompactionDelta(_ deltaData: Data) throws -> [String: Any] {
        try exec([
            "op": "compaction_apply_delta",
            "data_b64": deltaData.base64EncodedString(),
        ])
    }

    // MARK: - Shadow-Mode Flight-Data Recorder

    /// Initialize / reconfigure the bounded rolling ring buffer of the embedded flight recorder.
    @discardableResult
    public func flightRecorderInit(
        maxRingBytes: Int,
        maxRingDurationMs: Int64
    ) throws -> [String: Any] {
        try exec([
            "op": "flight_configure",
            "max_ring_bytes": maxRingBytes,
            "max_ring_duration_ms": maxRingDurationMs,
        ])
    }

    /// Hot-deploy a versioned, BLAKE3-verified fleet shadow-mode trigger policy JSON string
    /// via `tdb_edge_flight_deploy_policy_json` (enforces strict anti-rollback).
    public func installSignedPolicy(_ policyJson: String) throws {
        let utf8 = Array(policyJson.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("policyJson must not be empty")
        }
        try withHandle { h in
            let rc: Int32 = utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cPol in
                    tdb_edge_flight_deploy_policy_json(h, cPol, utf8.count)
                }
            }
            if rc != 0 {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
        }
    }

    /// Hot-deploy a versioned fleet shadow-mode trigger policy dictionary.
    public func installSignedPolicy(_ policy: [String: Any]) throws {
        try Self.validateJsonFinite(policy, path: "policy")
        guard JSONSerialization.isValidJSONObject(policy) else {
            throw TrajectEdgeError.invalidArgument("policy is not a valid JSON object")
        }
        let data = try JSONSerialization.data(withJSONObject: policy, options: [])
        guard let jsonStr = String(data: data, encoding: .utf8) else {
            throw TrajectEdgeError.encodingFailed("failed to serialize policy JSON")
        }
        try installSignedPolicy(jsonStr)
    }

    /// Record a multimodal telemetry frame into the rolling ring buffer and evaluate trigger rules
    /// inline via `tdb_edge_flight_ingest_frame_json`.
    @discardableResult
    public func recordTelemetryFrame(
        timestampMs: Int64,
        modality: String,
        payload: Data? = nil,
        payloadText: String? = nil,
        metrics: [String: Double] = [:],
        cameraId: UInt8 = 0
    ) throws -> [String: Any] {
        for (k, v) in metrics {
            try Self.validateFinite(v, name: "metrics[\(k)]")
        }
        var frame: [String: Any] = [
            "timestamp_ms": timestampMs,
            "modality": modality,
            "camera_id": Int(cameraId),
        ]
        if let payload {
            frame["payload_b64"] = payload.base64EncodedString()
        } else if let payloadText {
            frame["payload_text"] = payloadText
        }
        if !metrics.isEmpty {
            frame["metrics"] = metrics
        }
        let data = try JSONSerialization.data(withJSONObject: frame, options: [])
        guard let jsonStr = String(data: data, encoding: .utf8) else {
            throw TrajectEdgeError.encodingFailed("failed to serialize telemetry frame")
        }
        return try recordTelemetryFrameJson(jsonStr)
    }

    /// Record a raw JSON telemetry frame via `tdb_edge_flight_ingest_frame_json`.
    @discardableResult
    public func recordTelemetryFrameJson(_ frameJson: String) throws -> [String: Any] {
        let utf8 = Array(frameJson.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("frameJson must not be empty")
        }
        let outStr = try callTdbOutBuf { h, outPtr, outLen in
            utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cFrame in
                    tdb_edge_flight_ingest_frame_json(h, cFrame, utf8.count, outPtr, outLen)
                }
            }
        }
        return try Self.parseJsonObject(outStr)
    }

    /// Immediately seal and enqueue all armed post-trigger flight-recorder clips.
    @discardableResult
    public func flushFlightClips() throws -> Int {
        let res = try exec(["op": "flight_flush_clips"])
        return (res["flushed_clips"] as? Int) ?? 0
    }

    /// Default upload drain budget matching the native 128 MiB flight-recorder clip queue limit.
    public static let defaultFlightUploadMaxBytes: Int = 128 * 1024 * 1024

    private func drainFlightClipsOnce(budget: Int) throws -> [FlightClip] {
        let outStr = try callTdbOutBuf { h, outPtr, outLen in
            tdb_edge_flight_drain_clips_json(h, budget, outPtr, outLen)
        }
        do {
            let clips = try Self.parseDrainedClips(outStr)
            for clip in clips { noteDrainedLocked(clip) }
            return clips
        } catch {
            // The engine has drained clips nobody received.
            giveBackStrandedLocked()
            throw error
        }
    }

    private static func parseDrainedClips(_ outStr: String) throws -> [FlightClip] {
        let parsed = try parseJsonObject(outStr)
        let clipsRaw = (parsed["clips"] as? [[String: Any]]) ?? []
        var out = [FlightClip]()
        out.reserveCapacity(clipsRaw.count)
        for c in clipsRaw {
            let b64 = (c["tdfr_b64"] as? String) ?? ""
            guard let tdfr = Data(base64Encoded: b64) else {
                throw TrajectEdgeError.encodingFailed("invalid base64 tdfr_b64 in drained clip")
            }
            out.append(FlightClip(
                clipId: (c["clip_id"] as? String) ?? "",
                priority: (c["priority"] as? Int) ?? 255,
                primaryRuleId: (c["primary_rule_id"] as? String) ?? "",
                encrypted: (c["encrypted"] as? Bool) ?? false,
                frameCount: (c["frame_count"] as? Int) ?? 0,
                sealedBytesLen: (c["sealed_bytes_len"] as? Int) ?? tdfr.count,
                tdfrData: tdfr
            ))
        }
        return out
    }

    private static let singleClipInitialProbeMaxBytes: Int = 1024 * 1024

    private func nackUploadClipLocked(_ clipId: String) throws -> Bool {
        let trimmed = clipId.trimmingCharacters(in: .whitespacesAndNewlines)
        let utf8 = Array(trimmed.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("clipId must not be empty")
        }
        let ok = try withHandle { h -> Bool in
            let rc: Int32 = utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cId in
                    tdb_edge_flight_nack_clip(h, cId, utf8.count)
                }
            }
            if rc < 0 {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            return rc == 1
        }
        if ok {
            pendingExtraClips.removeAll { $0.clipId == trimmed }
        }
        return ok
    }

    /// `true` only when the engine took the clip back. `false` covers a clip it has evicted in the
    /// meantime and a failed WAL append (e.g. ENOSPC): the drained bytes may then be the only copy.
    private func requeuedByEngineLocked(_ clip: FlightClip) -> Bool {
        guard let requeued = try? nackUploadClipLocked(clip.clipId) else {
            nackFails = true
            return false
        }
        if requeued {
            queue.seenClips[clip.clipId] = SeenClip(priority: clip.priority, bytes: clip.sealedBytesLen, queued: true)
        }
        return requeued
    }

    private func retainExtraClipLocked(_ clip: FlightClip) {
        if !pendingExtraClips.contains(where: { $0.clipId == clip.clipId }) {
            pendingExtraClips.append(clip)
        }
    }

    private func requeueOrRetainExtrasLocked<S: Sequence>(_ extras: S) where S.Element == FlightClip {
        for extra in extras where !requeuedByEngineLocked(extra) {
            // Retain on handle under flightQueueLock so later polls can re-nack once space frees
            // or deliver in priority order without stranding.
            retainExtraClipLocked(extra)
        }
    }

    private func retryRequeueRetainedExtrasLocked() {
        nackFails = false
        let unreturned = unreturnedClipIds
        unreturnedClipIds.removeAll()
        giveBackLeasedLocked(unreturned)
        guard !pendingExtraClips.isEmpty else { return }
        let snapshot = pendingExtraClips
        pendingExtraClips.removeAll()
        for clip in snapshot where !requeuedByEngineLocked(clip) {
            retainExtraClipLocked(clip)
        }
    }

    private func takeRetainedClipsLocked(maxBytes: Int, singleOnly: Bool) -> [FlightClip] {
        guard maxBytes > 0, !pendingExtraClips.isEmpty else { return [] }
        let sorted = pendingExtraClips.sorted { $0.priority < $1.priority }
        if singleOnly {
            let chosen = sorted[0]
            if let idx = pendingExtraClips.firstIndex(where: { $0.clipId == chosen.clipId }) {
                pendingExtraClips.remove(at: idx)
            }
            return [chosen]
        }
        var out = [FlightClip]()
        var used = 0
        for clip in sorted {
            let sz = max(0, clip.sealedBytesLen)
            if out.isEmpty || used + sz <= maxBytes {
                out.append(clip)
                used += sz
            }
        }
        let chosenIds = Set(out.map { $0.clipId })
        pendingExtraClips.removeAll { chosenIds.contains($0.clipId) }
        return out
    }

    private func noteDrainedLocked(_ clip: FlightClip) {
        queue.seenClips[clip.clipId] = SeenClip(priority: clip.priority, bytes: clip.sealedBytesLen, queued: false)
    }

    private func giveBackStrandedLocked() {
        let inFlight = (try? flightStats())?["in_flight_clip_ids"] as? [String] ?? []
        for id in inFlight {
            let known = queue.seenClips[id]?.queued == false || unreturnedClipIds.contains(id) ||
                pendingExtraClips.contains { $0.clipId == id }
            if !known { giveBackLeasedLocked([id]) }
        }
    }

    /// NACK clips whose bytes are not kept here. The engine stores them until this succeeds.
    private func giveBackLeasedLocked<Ids: Sequence>(_ ids: Ids) where Ids.Element == String {
        for id in ids {
            guard let requeued = try? nackUploadClipLocked(id) else {
                nackFails = true
                unreturnedClipIds.insert(id)
                continue
            }
            if requeued {
                queue.seenClips[id]?.queued = true
            } else {
                queue.seenClips[id] = nil
            }
        }
    }

    /// Read the engine's totals. Clips sealed after this call count as new at the next one.
    private func noteTotalsLocked(_ stats: [String: Any]) {
        let sealedClips = (stats["clips_frozen"] as? Int) ?? 0
        let sealedBytes = (stats["frozen_sealed_bytes_total"] as? Int) ?? 0
        let evicted = (stats["clips_evicted_low_priority"] as? Int) ?? 0
        if evicted != queue.evictedTotal {
            // Any queued clip may be gone. Forgetting them also keeps the map as small as the queue.
            let inFlight = Set((stats["in_flight_clip_ids"] as? [String]) ?? [])
            for (id, clip) in queue.seenClips where clip.queued || !inFlight.contains(id) {
                if clip.queued {
                    queue.largestUnseen = max(queue.largestUnseen, clip.bytes)
                    queue.unseenPriority = min(queue.unseenPriority, clip.priority)
                }
                queue.seenClips[id] = nil
            }
        }
        if sealedClips < queue.sealedClipsTotal || sealedBytes < queue.sealedBytesTotal {
            queue.sizesUnknown = true
        } else {
            queue.newClips += sealedClips - queue.sealedClipsTotal
            queue.newBytes += sealedBytes - queue.sealedBytesTotal
        }
        queue.sealedClipsTotal = sealedClips
        queue.sealedBytesTotal = sealedBytes
        queue.evictedTotal = evicted
    }

    /// A plain drain skips every clip larger than its budget, so a large urgent clip would wait
    /// behind smaller, less urgent ones. Return a queued clip that is more urgent than those in
    /// `first`, the result of a plain drain with `budget`, if there is one.
    ///
    /// The engine offers no way to list its queue. But it returns the most urgent clip that fits the
    /// budget first. So a drain with the size of the largest clip not seen yet also tells how urgent
    /// the other ones can be at most, and a clip that was seen before is drained with just its own size.
    private func probeForUrgentClipLocked(first: [FlightClip], budget: Int) throws -> FlightClip? {
        let maxBudget = Self.defaultFlightUploadMaxBytes
        var urgent: FlightClip?
        var best = first.first?.priority ?? Self.noPriority

        // Keeps the bytes of one clip only.
        func take(_ clips: [FlightClip]) -> Int {
            guard let top = clips.first else { return Self.noPriority }
            if top.priority < best {
                let previous = urgent
                urgent = top
                best = top.priority
                if let previous { requeueOrRetainExtrasLocked([previous]) }
                requeueOrRetainExtrasLocked(clips.dropFirst())
            } else {
                requeueOrRetainExtrasLocked(clips)
            }
            return top.priority
        }

        // Returns the priority of the most urgent clip that fitted, or nil if that failed.
        func drainMore(_ size: Int) -> Int? {
            receiveLocked(size).map(take)
        }

        if queue.newClips == 1 || queue.newBytes <= Self.maxBlindDrainBytes {
            let top: Int
            if queue.newClips == 0 {
                top = Self.noPriority
            } else if queue.newBytes <= budget {
                top = best
            } else if best == 0 || nackFails {
                top = 0
            } else {
                top = drainMore(queue.newBytes) ?? 0
            }
            queue.largestUnseen = max(queue.largestUnseen, queue.newBytes)
            queue.unseenPriority = min(queue.unseenPriority, top)
        } else {
            queue.sizesUnknown = true
        }
        queue.newClips = 0
        queue.newBytes = 0
        if queue.sizesUnknown && best > 0 && !nackFails && lookThroughQueueLocked() {
            queue.sizesUnknown = false
            queue.largestUnseen = 0
            queue.unseenPriority = Self.noPriority
        }
        if best > queue.unseenPriority && queue.largestUnseen > budget && !nackFails,
           let top = drainMore(queue.largestUnseen) {
            queue.unseenPriority = top
        }
        while !nackFails,
              let next = queue.seenClips
                  .filter({ $0.value.queued && $0.value.priority < best && $0.value.bytes < queue.receiveLimit })
                  .min(by: { $0.value.priority < $1.value.priority }) {
            // Not returned: evicted in the meantime.
            if drainMore(next.value.bytes) != nil && best > next.value.priority { queue.seenClips[next.key] = nil }
        }
        var probe = budget
        while best == Self.noPriority && probe < maxBudget && queuedClipCount() > 0 {
            // Nothing else is left to deliver, so a failure is reported to the caller.
            probe = min(probe * 2, maxBudget)
            _ = take(try drainFlightClipsOnce(budget: probe))
        }
        if queue.largestUnseen > 0, let stats = try? flightStats(),
           (stats["clips_evicted_low_priority"] as? Int) == queue.evictedTotal,
           (stats["upload_queue_clips"] as? Int) == queue.seenClips.values.filter({ $0.queued }).count {
            queue.largestUnseen = 0
            queue.unseenPriority = Self.noPriority
        }
        return urgent
    }

    /// The result of a drain, or nil if it failed; what it had drained is back in the queue then.
    private func receiveLocked(_ size: Int) -> [FlightClip]? {
        if size >= queue.receiveLimit { return nil }
        if let clips = try? drainFlightClipsOnce(budget: min(size, Self.defaultFlightUploadMaxBytes)) {
            return clips
        }
        queue.receiveLimit = size
        queue.receiveLimitPolls = Self.receiveRetryPolls
        queue.skippedLargeClips = true
        queue.sizesUnknown = true
        return nil
    }

    private func queuedClipCount() -> Int {
        ((try? flightStats())?["upload_queue_clips"] as? Int) ?? 0
    }

    /// Learn priority and size of every queued clip, for a backlog of an earlier run or of a longer
    /// time without a poll. Holds the bytes of one small batch or one clip at a time: the clips stay
    /// leased until the end, so each drain returns others, and the budget grows only when none that
    /// small is left.
    private func lookThroughQueueLocked() -> Bool {
        var leased = [String]()
        defer { giveBackLeasedLocked(leased) }
        var probe = Self.singleClipInitialProbeMaxBytes
        var nackWorks = false
        while queuedClipCount() > 0, let clips = receiveLocked(probe) {
            if clips.isEmpty {
                if probe >= Self.defaultFlightUploadMaxBytes { break }
                probe = min(probe * 2, Self.defaultFlightUploadMaxBytes)
            } else if !nackWorks {
                // On a full disk nothing could be given back later, so try it with the first ones.
                requeueOrRetainExtrasLocked(clips)
                if nackFails { return false }
                nackWorks = true
            } else {
                leased += clips.map { $0.clipId }
            }
        }
        return true
    }

    private func drainNativeWithPriorityEscalationLocked(initialBudget: Int, singleOnly: Bool) throws -> [FlightClip] {
        if queue.receiveLimitPolls > 0 { queue.receiveLimitPolls -= 1 }
        if queue.receiveLimitPolls == 0 && queue.skippedLargeClips {
            queue.receiveLimit = Int.max
            queue.skippedLargeClips = false
            queue.sizesUnknown = true
        }
        noteTotalsLocked(try flightStats())
        var clips = try drainFlightClipsOnce(budget: initialBudget)
        if let urgent = try probeForUrgentClipLocked(first: clips, budget: initialBudget) {
            requeueOrRetainExtrasLocked(clips)
            clips = [urgent]
        }
        if singleOnly && clips.count > 1 {
            requeueOrRetainExtrasLocked(clips.dropFirst())
            clips = [clips[0]]
        }
        return clips
    }

    private func pollUploadLocked(maxBytes: Int, singleOnly: Bool) throws -> [FlightClip] {
        retryRequeueRetainedExtrasLocked()
        let budget = max(0, maxBytes)
        if budget == 0 {
            return []
        }
        let nativeProbe = singleOnly ? min(budget, Self.singleClipInitialProbeMaxBytes) : budget
        let nativeClips = try drainNativeWithPriorityEscalationLocked(
            initialBudget: nativeProbe,
            singleOnly: singleOnly
        )
        if pendingExtraClips.isEmpty {
            if !nativeClips.isEmpty {
                nativeConsecutiveServes += 1
                retainedConsecutiveServes = 0
            }
            return nativeClips
        }
        if nativeClips.isEmpty {
            retainedConsecutiveServes += 1
            nativeConsecutiveServes = 0
            return takeRetainedClipsLocked(maxBytes: budget, singleOnly: singleOnly)
        }
        let bestRetainedPriority = pendingExtraClips.map { $0.priority }.min() ?? 255
        let bestNativePriority = nativeClips[0].priority
        let preferRetained =
            bestRetainedPriority < bestNativePriority ||
            (bestRetainedPriority == bestNativePriority && nativeConsecutiveServes >= 4) ||
            (bestRetainedPriority > bestNativePriority && nativeConsecutiveServes >= 8)
        if preferRetained && retainedConsecutiveServes < 8 {
            requeueOrRetainExtrasLocked(nativeClips)
            retainedConsecutiveServes += 1
            nativeConsecutiveServes = 0
            return takeRetainedClipsLocked(maxBytes: budget, singleOnly: singleOnly)
        }
        nativeConsecutiveServes += 1
        retainedConsecutiveServes = 0
        return nativeClips
    }

    /// Drain a byte-budgeted priority batch of sealed `TDFR` v1 clip bundles (P0 before P1..P255)
    /// via `tdb_edge_flight_drain_clips_json`.
    /// Defaults to `defaultFlightUploadMaxBytes` (128 MiB, matching the native queue limit).
    /// Escalates smaller positive budgets so oversized high-priority clips are never stranded or
    /// starved behind smaller lower-priority clips.
    public func pollUploadClips(maxBytes: Int = TrajectEdge.defaultFlightUploadMaxBytes) throws -> [FlightClip] {
        flightQueueLock.lock()
        defer { flightQueueLock.unlock() }
        let clips = try pollUploadLocked(maxBytes: maxBytes, singleOnly: false)
        for clip in clips { noteDrainedLocked(clip) }
        return clips
    }

    /// Poll the highest-priority sealed `TDFR` v1 clip fitting within `maxBytes`, if any.
    /// Uses a bounded initial single-clip probe (up to 1 MiB) before escalating, minimizing
    /// transient extra leases while guaranteeing oversized high-priority clips are delivered first.
    public func pollUploadClip(maxBytes: Int = TrajectEdge.defaultFlightUploadMaxBytes) throws -> FlightClip? {
        flightQueueLock.lock()
        defer { flightQueueLock.unlock() }
        guard let clip = try pollUploadLocked(maxBytes: maxBytes, singleOnly: true).first else { return nil }
        noteDrainedLocked(clip)
        return clip
    }

    /// Idempotently acknowledge durable cloud upload of a `TDFR` clip by 64-char hex BLAKE3 `clipId`.
    /// Returns `true` if newly acknowledged, `false` if already acknowledged / unknown.
    @discardableResult
    public func ackUploadClip(_ clipId: String) throws -> Bool {
        let trimmed = clipId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let utf8 = Array(trimmed.utf8)
        guard !utf8.isEmpty else {
            throw TrajectEdgeError.invalidArgument("clipId must not be empty")
        }
        flightQueueLock.lock()
        defer { flightQueueLock.unlock() }
        let ok = try withHandle { h -> Bool in
            let rc: Int32 = utf8.withUnsafeBufferPointer { buf in
                guard let base = buf.baseAddress else { return -1 }
                return base.withMemoryRebound(to: CChar.self, capacity: utf8.count) { cId in
                    tdb_edge_flight_ack_clip(h, cId, utf8.count)
                }
            }
            if rc < 0 {
                throw TrajectEdgeError.executionFailed(Self.lastError())
            }
            return rc == 1
        }
        pendingExtraClips.removeAll { $0.clipId == trimmed }
        queue.seenClips[trimmed] = nil
        return ok
    }

    /// Re-enqueue a drained in-flight `TDFR` clip after a transient LTE/network failure.
    /// Returns `true` if re-enqueued, `false` if not found / already acked / evicted by a higher-priority
    /// clip, unless this handle still retains the clip: it is then offered again from the retained copy.
    @discardableResult
    public func nackUploadClip(_ clipId: String) throws -> Bool {
        flightQueueLock.lock()
        defer { flightQueueLock.unlock() }
        let id = clipId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let retained = pendingExtraClips.contains { $0.clipId == id }
        let requeued: Bool
        do {
            requeued = try nackUploadClipLocked(id)
        } catch {
            if retained { return true }
            throw error
        }
        if requeued {
            if queue.seenClips[id] == nil { queue.sizesUnknown = true }
            queue.seenClips[id]?.queued = true
        } else if queue.seenClips[id]?.queued == false && !retained {
            queue.seenClips[id] = nil  // evicted
        }
        return requeued || retained
    }

    public func flightStats() throws -> [String: Any] {
        try exec(["op": "flight_stats"])
    }
}
