package ai.futureagi.trajectdb

import java.io.Closeable
import java.util.concurrent.atomic.AtomicLong

/** Exception raised when a TrajectDB Edge native JNI call fails or a closed handle is accessed. */
class TrajectEdgeException(message: String) : RuntimeException(message)

/** Supported distance metrics for on-device FWHT 4-bit RaBitQ and SQ8 vector search. */
enum class EdgeDistanceMetric(val wireValue: String) {
    COSINE("cosine"),
    DOT("dot"),
    L2("l2"),
}

/** Encryption configuration for XChaCha20-Poly1305 (`TEDE` v1 snapshots & `TEWE` v1 WAL frames). */
data class EncryptionConfig(
    val keyBytes: ByteArray? = null,
    val keyHex: String? = null,
    val passphrase: String? = null,
    val salt: ByteArray? = null,
) {
    fun zeroize() {
        keyBytes?.fill(0)
        salt?.fill(0)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptionConfig) return false
        return keyBytes.contentEquals(other.keyBytes) &&
            keyHex == other.keyHex &&
            passphrase == other.passphrase &&
            salt.contentEquals(other.salt)
    }

    override fun hashCode(): Int {
        var r = keyBytes?.contentHashCode() ?: 0
        r = 31 * r + (keyHex?.hashCode() ?: 0)
        r = 31 * r + (passphrase?.hashCode() ?: 0)
        r = 31 * r + (salt?.contentHashCode() ?: 0)
        return r
    }

    override fun toString(): String =
        "EncryptionConfig(" +
            "keyBytes=${if (keyBytes != null) "[REDACTED]" else "null"}, " +
            "keyHex=${if (keyHex != null) "[REDACTED]" else "null"}, " +
            "passphrase=${if (passphrase != null) "[REDACTED]" else "null"}, " +
            "salt=${if (salt != null) "[REDACTED]" else "null"})"
}

/** Compact `< 1 KiB` content-defined BLAKE3 Prolly-Tree root summary. */
data class ProllySummary(
    val rootHash: String,
    val height: Int,
    val totalItems: Int,
    val rawJson: String,
)

/** Result of an on-device vector search (FWHT 4-bit RaBitQ or hybrid search). */
data class VectorSearchHit(
    val id: String,
    val kind: String,
    val namespace: String,
    val score: Double,
    val text: String?,
)

/** Mode selector for Context-Compaction DAG rehydration. */
sealed class CompactionRehydrateMode(val wireValue: String) {
    data object ExactLlm : CompactionRehydrateMode("exact_llm")
    data object FullLossless : CompactionRehydrateMode("full_lossless")
    data class AtTurn(val turnIndex: Int) : CompactionRehydrateMode("at_turn:$turnIndex")
}

/** Rehydrated trajectory returned by `rehydrateTrajectory`. */
data class CompactionRehydration(
    val traceId: String,
    val mode: String,
    val blake3Digest: String,
    val turnCount: Int,
    val rawJson: String,
)

/** Dropped-entity & fact-retention forensic report across compaction boundaries. */
data class CompactionAnalysis(
    val traceId: String,
    val compactionCount: Int,
    val entityDropRate: Double,
    val entityRetentionRatio: Double,
    val prollyRootHash: String,
    val rawJson: String,
)

/** Bounded ring-buffer configuration for the encrypted Shadow-Mode Flight-Data Recorder. */
data class FlightRecorderConfig(
    val maxRingBytes: Long = 64L * 1024L * 1024L,
    val maxRingDurationMs: Long = 60_000L,
)

/** Result of ingesting a telemetry frame into the flight recorder ring buffer. */
data class FlightTriggerResult(
    val triggered: Boolean,
    val triggeredCount: Int,
    val ringFrames: Int,
    val ringBytes: Long,
    val pendingClips: Int,
    val uploadQueueClips: Int,
    val rawJson: String,
)

/** Sealed, priority-ordered `TDFR` v1 flight-recorder clip ready for LTE/Wi-Fi upload. */
data class FlightClip(
    val clipId: String,
    val priority: Int,
    val primaryRuleId: String,
    val encrypted: Boolean,
    val frameCount: Int,
    val sealedBytesLen: Int,
    val tdfrBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FlightClip) return false
        return clipId == other.clipId &&
            priority == other.priority &&
            primaryRuleId == other.primaryRuleId &&
            encrypted == other.encrypted &&
            frameCount == other.frameCount &&
            sealedBytesLen == other.sealedBytesLen &&
            tdfrBytes.contentEquals(other.tdfrBytes)
    }

    override fun hashCode(): Int {
        var r = clipId.hashCode()
        r = 31 * r + priority
        r = 31 * r + primaryRuleId.hashCode()
        r = 31 * r + encrypted.hashCode()
        r = 31 * r + frameCount
        r = 31 * r + sealedBytesLen
        r = 31 * r + tdfrBytes.contentHashCode()
        return r
    }
}

/**
 * Zero-dependency Android / JVM Kotlin JNI SDK (v1.10.0) for `TrajectEdgeDb`.
 *
 * Calls `Java_ai_futureagi_trajectdb_TrajectEdge_native*` symbols exported directly by
 * `libtrajectdb.so` (built with `--no-default-features --features edge --profile edge`)
 * with NO JNA or third-party runtime dependencies.
 *
 * Thread-safe handle lifecycle via [AtomicLong] + [Closeable] / [AutoCloseable].
 */
class TrajectEdge private constructor(
    initialHandle: Long,
) : Closeable, AutoCloseable {

    private val handleRef = AtomicLong(initialHandle)
    private val flightQueueLock = Any()
    private val pendingExtraClips = ArrayDeque<FlightClip>()
    private var retainedConsecutiveServes: Int = 0
    private var nativeConsecutiveServes: Int = 0

    /** A clip this handle has drained before; [queued] when it is back in the engine's queue. */
    private class SeenClip(val priority: Int, val bytes: Long, var queued: Boolean)

    // What is known about the engine's upload queue, see `probeForUrgentClipLocked`.
    private val seenClips = HashMap<String, SeenClip>()
    private var sizesUnknown = true // clips were sealed whose single sizes are not known
    private var largestUnseen = 0L // no other clip that was not seen is larger,
    private var unseenPriority = NO_PRIORITY // or more urgent
    private var newClips = 0L // sealed since the last look
    private var newBytes = 0L
    private var sealedClipsTotal = 0L
    private var sealedBytesTotal = 0L
    private var evictedTotal = 0L

    // Clips that `lookThroughQueueLocked` could not give back. The engine still stores them.
    private val unreturnedClipIds = LinkedHashSet<String>()
    private var nackFails = false

    // A clip of this size could not be received, e.g. for lack of memory. Larger budgets are avoided
    // for some polls, so that such a clip does not hold up the others.
    private var receiveLimit = Long.MAX_VALUE
    private var receiveLimitPolls = 0
    private var skippedLargeClips = false

    companion object {
        /** Default upload drain budget matching the native 128 MiB flight-recorder clip queue limit. */
        const val DEFAULT_FLIGHT_UPLOAD_MAX_BYTES: Long = 128L * 1024L * 1024L
        private const val SINGLE_CLIP_INITIAL_PROBE_MAX_BYTES: Long = 1L * 1024L * 1024L
        private const val MAX_BLIND_DRAIN_BYTES: Long = 8L * 1024L * 1024L
        private const val NO_PRIORITY = 256
        private const val RECEIVE_RETRY_POLLS = 16

        init {
            System.loadLibrary("trajectdb")
        }

        // ── Direct Zero-Dep JNI Native Symbols (`src/edge_abi.rs`) ───────────────────────────────
        @JvmStatic private external fun nativeVersion(): String
        @JvmStatic private external fun nativeLastError(): String?
        @JvmStatic private external fun nativeOpen(): Long
        @JvmStatic private external fun nativeOpenPersistent(
            path: String,
            keyHex: String?,
            walSync: Boolean,
            checkpointThresholdBytes: Long,
        ): Long
        @JvmStatic private external fun nativeOpenPersistentKeyBytes(
            path: String,
            keyBytes: ByteArray?,
            walSync: Boolean,
            checkpointThresholdBytes: Long,
        ): Long
        @JvmStatic private external fun nativeClose(handle: Long)
        @JvmStatic private external fun nativeSetEncryptionKey(handle: Long, keyBytes: ByteArray): Int
        @JvmStatic private external fun nativeSetEncryptionPassphrase(
            handle: Long,
            passphrase: String,
            salt: ByteArray,
        ): Int
        @JvmStatic private external fun nativeIsEncrypted(handle: Long): Int
        @JvmStatic private external fun nativeExecJson(handle: Long, opJson: String): String?
        @JvmStatic private external fun nativeApplySyncDelta(handle: Long, deltaJson: String): String?
        @JvmStatic private external fun nativeIngestSpan(handle: Long, spanJson: String): String?
        @JvmStatic private external fun nativeSaveSnapshot(handle: Long): ByteArray?
        @JvmStatic private external fun nativeLoadSnapshot(
            snapshotBytes: ByteArray,
            keyBytes: ByteArray?,
        ): Long
        @JvmStatic private external fun nativeFlushWal(handle: Long): Int
        @JvmStatic private external fun nativeCompactionRecord(handle: Long, requestJson: String): String?
        @JvmStatic private external fun nativeCompactionRehydrate(
            handle: Long,
            traceId: String,
            mode: String,
        ): String?
        @JvmStatic private external fun nativeCompactionAnalyze(handle: Long, traceId: String): String?
        @JvmStatic private external fun nativeFlightRecorderInit(
            handle: Long,
            maxRingBytes: Long,
            maxRingDurationMs: Long,
        ): String?
        @JvmStatic private external fun nativeFlightRecorderRecordFrame(
            handle: Long,
            frameJson: String,
        ): String?
        @JvmStatic private external fun nativeFlightRecorderInstallPolicy(
            handle: Long,
            policyJson: String,
        ): Int
        @JvmStatic private external fun nativeFlightRecorderPollUpload(
            handle: Long,
            maxBytes: Long,
        ): String?
        @JvmStatic private external fun nativeFlightRecorderAckUpload(
            handle: Long,
            clipId: String,
        ): Int
        @JvmStatic private external fun nativeFlightRecorderNackUpload(
            handle: Long,
            clipId: String,
        ): Int

        private fun lastErrorOr(fallback: String): String =
            nativeLastError()?.takeIf { it.isNotBlank() } ?: fallback

        /** Embedded Rust library version (e.g. `1.9.0-edge`). */
        fun version(): String = nativeVersion()

        /** Open a fresh empty in-memory `TrajectEdge` database. */
        fun open(): TrajectEdge {
            val h = nativeOpen()
            if (h == 0L) throw TrajectEdgeException("nativeOpen failed: ${lastErrorOr("unknown error")}")
            return TrajectEdge(h)
        }

        /**
         * Open (or create) a crash-safe persistent `.tedge` + `.tedge.wal` database at [path].
         * Pass [keyHex] = `null` for plaintext or a 64-character hex 256-bit key for
         * XChaCha20-Poly1305 encrypted (`TEDE` v1 + `TEWE` v1) persistence.
         */
        fun openPersistent(
            path: String,
            keyHex: String? = null,
            walSync: Boolean = false,
            checkpointThresholdBytes: Long = 0L,
        ): TrajectEdge {
            val h = nativeOpenPersistent(path, keyHex, walSync, checkpointThresholdBytes)
            if (h == 0L) {
                throw TrajectEdgeException("nativeOpenPersistent failed: ${lastErrorOr("unknown error")}")
            }
            return TrajectEdge(h)
        }

        /**
         * Open (or create) an encrypted persistent database using a 32-byte raw key (or 64-byte ASCII hex key)
         * via direct `nativeOpenPersistentKeyBytes`, NEVER converting raw keys into an immutable JVM `String`.
         */
        fun openEncrypted(
            path: String,
            keyBytes: ByteArray,
            walSync: Boolean = false,
            checkpointThresholdBytes: Long = 0L,
        ): TrajectEdge {
            if (keyBytes.size != 32 && keyBytes.size != 64) {
                throw TrajectEdgeException("encryption keyBytes must be 32 raw bytes or 64 hex bytes")
            }
            val h = nativeOpenPersistentKeyBytes(path, keyBytes, walSync, checkpointThresholdBytes)
            if (h == 0L) {
                throw TrajectEdgeException("nativeOpenPersistentKeyBytes failed: ${lastErrorOr("unknown error")}")
            }
            return TrajectEdge(h)
        }

        /**
         * Restore a database from a plaintext (`TEDG`) or encrypted (`TEDE` v1) `.tedge` snapshot.
         * Pass [keyBytes] = `null` for plaintext, or a 32-byte raw key (or 64-byte UTF-8 hex key)
         * for encrypted snapshots. Fails closed on missing/wrong keys or tampered bytes.
         */
        fun loadSnapshot(snapshotBytes: ByteArray, keyBytes: ByteArray? = null): TrajectEdge {
            val h = nativeLoadSnapshot(snapshotBytes, keyBytes)
            if (h == 0L) {
                throw TrajectEdgeException("nativeLoadSnapshot failed: ${lastErrorOr("unknown error")}")
            }
            return TrajectEdge(h)
        }
    }

    private fun requireHandle(): Long {
        val h = handleRef.get()
        if (h == 0L) throw TrajectEdgeException("TrajectEdge handle is closed")
        return h
    }

    val isClosed: Boolean
        get() = handleRef.get() == 0L

    // ── Encryption (XChaCha20-Poly1305) ──────────────────────────────────────────────────────────

    /**
     * Enable XChaCha20-Poly1305 encryption using a 32-byte raw key (or 64-byte ASCII hex key).
     *
     * On a persistent handle, a failed call may still leave the on-disk snapshot re-encrypted
     * under the new key (for example after a directory sync error). Retain both the previous
     * and new key until a retry or reopen succeeds, and inspect [isEncrypted].
     */
    fun setEncryptionKey(keyBytes: ByteArray) {
        val rc = nativeSetEncryptionKey(requireHandle(), keyBytes)
        if (rc != 0) throw TrajectEdgeException("setEncryptionKey failed: ${lastErrorOr("invalid key")}")
    }

    /**
     * Enable XChaCha20-Poly1305 encryption using a 64-character hex 256-bit key.
     *
     * On a persistent handle, retain both the previous and new key after any error until a
     * retry or reopen succeeds, and inspect [isEncrypted].
     */
    fun setEncryptionKeyHex(keyHex: String) {
        val bytes = keyHex.toByteArray(Charsets.UTF_8)
        try {
            if (bytes.size != 64 || !bytes.all { b ->
                    val c = b.toInt() and 0xFF
                    (c in '0'.code..'9'.code) || (c in 'a'.code..'f'.code) || (c in 'A'.code..'F'.code)
                }
            ) {
                throw TrajectEdgeException("keyHex must be exactly 64 hex characters")
            }
            setEncryptionKey(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Derive a 256-bit key via PBKDF2-HMAC-SHA256 with 600,000 iterations (`salt.size >= 16`;
     * at format level 2 the salt is stored in the snapshot KDF block and must be `16..32` bytes).
     *
     * On a persistent handle, retain both the previous and new passphrase/salt after any error
     * until a retry or reopen succeeds, and inspect [isEncrypted].
     */
    fun setEncryptionPassphrase(passphrase: String, salt: ByteArray) {
        val rc = nativeSetEncryptionPassphrase(requireHandle(), passphrase, salt)
        if (rc != 0) {
            throw TrajectEdgeException("setEncryptionPassphrase failed: ${lastErrorOr("invalid passphrase/salt")}")
        }
    }

    /** Apply an [EncryptionConfig] (either raw key, hex key, or passphrase+salt). */
    fun applyEncryption(config: EncryptionConfig) {
        when {
            config.keyBytes != null -> setEncryptionKey(config.keyBytes)
            config.keyHex != null -> setEncryptionKeyHex(config.keyHex)
            config.passphrase != null && config.salt != null ->
                setEncryptionPassphrase(config.passphrase, config.salt)
            else -> throw TrajectEdgeException("EncryptionConfig must supply keyBytes, keyHex, or passphrase+salt")
        }
    }

    /** Returns `true` if XChaCha20-Poly1305 encryption is currently enabled on this handle. */
    fun isEncrypted(): Boolean {
        val rc = nativeIsEncrypted(requireHandle())
        if (rc < 0) throw TrajectEdgeException("isEncrypted failed: ${lastErrorOr("unknown error")}")
        return rc == 1
    }

    // ── Snapshots, Crash-Safe WAL & Raw JSON Dispatcher ──────────────────────────────────────────

    /** Execute any JSON command supported by `traject_edge_exec_json`. */
    fun execJson(opJson: String): String =
        nativeExecJson(requireHandle(), opJson)
            ?: throw TrajectEdgeException("execJson failed: ${lastErrorOr("execution failed")}")

    /** Serialize the entire deduplicated database to a `.tedge` ByteArray (`TEDE` v1 if encrypted). */
    fun saveSnapshot(): ByteArray =
        nativeSaveSnapshot(requireHandle())
            ?: throw TrajectEdgeException("saveSnapshot failed: ${lastErrorOr("save failed")}")

    /** Flush & `sync_data()` the active `.tedge.wal` file descriptor to durable flash storage. */
    fun flushWal() {
        val rc = nativeFlushWal(requireHandle())
        if (rc != 0) throw TrajectEdgeException("flushWal failed: ${lastErrorOr("I/O error")}")
    }

    fun enableWal(
        enabled: Boolean = true,
        sync: Boolean? = null,
        checkpointThresholdBytes: Long? = null,
    ): String {
        val syncField = if (sync != null) ""","sync":$sync""" else ""
        val threshField = if (checkpointThresholdBytes != null) ""","checkpoint_threshold_bytes":$checkpointThresholdBytes""" else ""
        return execJson("""{"op":"enable_wal","enabled":$enabled$syncField$threshField}""")
    }

    fun walStats(): String = execJson("""{"op":"wal_stats"}""")

    fun exportWalBytesJson(): String = execJson("""{"op":"export_wal_bytes"}""")

    fun applyWalBytes(walBytes: ByteArray): String {
        val b64 = base64Encode(walBytes)
        return execJson("""{"op":"apply_wal_bytes","data_b64":${jsonStr(b64)}}""")
    }

    fun checkpoint(): String = execJson("""{"op":"checkpoint"}""")

    // ── Core Telemetry, Merkle Dedup, Blobs, Frames, Sensors & Memory ────────────────────────────

    /** Ingest a raw JSON telemetry span directly via `nativeIngestSpan` (immune to JSON op-injection). */
    fun ingestSpan(spanJson: String): String =
        nativeIngestSpan(requireHandle(), spanJson)
            ?: throw TrajectEdgeException("ingestSpan failed: ${lastErrorOr("ingestSpan failed")}")

    fun ingestMessages(
        traceId: String,
        messages: List<Pair<String, String>>,
        model: String? = null,
        spanId: String? = null,
    ): String {
        val msgsJson = messages.joinToString(",") { (r, c) ->
            """{"role":${jsonStr(r)},"content":${jsonStr(c)}}"""
        }
        val modelField = if (model != null) ""","model":${jsonStr(model)}""" else ""
        val spanField = if (spanId != null) ""","span_id":${jsonStr(spanId)}""" else ""
        return execJson("""{"op":"ingest_messages","trace_id":${jsonStr(traceId)}$modelField$spanField,"messages":[$msgsJson]}""")
    }

    fun reconstructConversation(headHash: String): String =
        execJson("""{"op":"reconstruct_conversation","head_hash":${jsonStr(headHash)}}""")

    fun putBlob(bytes: ByteArray): String {
        val b64 = base64Encode(bytes)
        return execJson("""{"op":"put_blob","data_b64":${jsonStr(b64)}}""")
    }

    fun getBlobJson(hash: String): String =
        execJson("""{"op":"get_blob","hash":${jsonStr(hash)}}""")

    fun putFrame(
        bytes: ByteArray,
        prevFrameHash: String? = null,
        width: Int,
        height: Int,
        format: String = "rgba8",
    ): String {
        val b64 = base64Encode(bytes)
        val prevField = if (prevFrameHash != null) ""","prev_frame_hash":${jsonStr(prevFrameHash)}""" else ""
        return execJson(
            """{"op":"put_frame","data_b64":${jsonStr(b64)}$prevField,"width":$width,"height":$height,"format":${jsonStr(format)}}"""
        )
    }

    fun remember(
        id: String,
        userId: String,
        content: String,
        embedding: FloatArray? = null,
        validFromMs: Long = 0L,
        importance: Float = 0.7f,
    ): String {
        if (validFromMs < 0L) {
            throw TrajectEdgeException("validFromMs must be non-negative (>= 0), got $validFromMs")
        }
        requireFiniteFloat(importance, "importance")
        if (embedding != null) requireFiniteFloatArray(embedding, "embedding")
        val embField = if (embedding != null) ""","embedding":[${embedding.joinToString(",")}]""" else ""
        return execJson(
            """{"op":"remember","id":${jsonStr(id)},"user_id":${jsonStr(userId)},"content":${jsonStr(content)}$embField,"valid_from_ms":$validFromMs,"importance":$importance}"""
        )
    }

    fun recall(
        userId: String,
        query: String = "",
        vector: FloatArray? = null,
        asOfMs: Long? = null,
        topK: Int = 5,
    ): String {
        if (asOfMs != null && asOfMs < 0L) {
            throw TrajectEdgeException("asOfMs must be non-negative (>= 0), got $asOfMs")
        }
        if (vector != null) requireFiniteFloatArray(vector, "vector")
        val vecField = if (vector != null) ""","vector":[${vector.joinToString(",")}]""" else ""
        val asOfField = if (asOfMs != null) ""","as_of_ms":$asOfMs""" else ""
        return execJson(
            """{"op":"recall_memory","user_id":${jsonStr(userId)},"query":${jsonStr(query)}$vecField$asOfField,"top_k":$topK}"""
        )
    }

    fun querySql(sql: String): String =
        execJson("""{"op":"query_sql","sql":${jsonStr(sql)}}""")

    fun kvCacheStats(): String = execJson("""{"op":"kv_cache_stats"}""")

    fun dedupStats(): String = execJson("""{"op":"dedup_stats"}""")

    fun stats(): String = execJson("""{"op":"stats"}""")

    // ── On-Device FWHT 4-Bit RaBitQ Vector Search & Hybrid Search ────────────────────────────────

    fun vectorAdd(
        id: String,
        vector: FloatArray,
        namespace: String = "default",
        text: String? = null,
    ): String {
        requireFiniteFloatArray(vector, "vector")
        val vecJson = vector.joinToString(",") { it.toString() }
        val textField = if (text != null) ""","text":${jsonStr(text)}""" else ""
        return execJson(
            """{"op":"upsert_vector","id":${jsonStr(id)},"namespace":${jsonStr(namespace)},"vector":[$vecJson]$textField}"""
        )
    }

    fun vectorSearch(
        vector: FloatArray,
        namespace: String? = null,
        topK: Int = 10,
        metric: EdgeDistanceMetric = EdgeDistanceMetric.COSINE,
        useRabitq4: Boolean = true,
    ): List<VectorSearchHit> {
        requireFiniteFloatArray(vector, "vector")
        val op = if (useRabitq4) "search_vectors_rabitq4" else "search_vectors"
        val nsField = if (namespace != null) ""","namespace":${jsonStr(namespace)}""" else ""
        val raw = execJson(
            """{"op":"$op","vector":[${vector.joinToString(",")}]$nsField,"top_k":$topK,"metric":${jsonStr(metric.wireValue)}}"""
        )
        return parseVectorHits(raw)
    }

    fun hybridSearch(
        query: String,
        vector: FloatArray? = null,
        namespace: String? = null,
        topK: Int = 10,
    ): String {
        if (vector != null) requireFiniteFloatArray(vector, "vector")
        val vecField = if (vector != null) ""","vector":[${vector.joinToString(",")}]""" else ""
        val nsField = if (namespace != null) ""","namespace":${jsonStr(namespace)}""" else ""
        return execJson("""{"op":"hybrid_search","query":${jsonStr(query)}$vecField$nsField,"top_k":$topK}""")
    }

    // ── Prolly-Tree O(d log N) Sync ──────────────────────────────────────────────────────────────

    fun prollyRoot(): ProllySummary {
        val raw = execJson("""{"op":"prolly_sync_summary"}""")
        return ProllySummary(
            rootHash = extractJsonString(raw, "root_hash") ?: "",
            height = extractJsonLong(raw, "height")?.toInt() ?: 0,
            totalItems = extractJsonLong(raw, "total_items")?.toInt() ?: 0,
            rawJson = raw,
        )
    }

    /**
     * Prolly-Tree children or leaf entries for at most 256 distinct node hashes; split a longer
     * list. A hash that is missing from `nodes` is not in this store.
     */
    fun prollyChildrenJson(parentHashes: List<String>): String {
        val hashes = parentHashes.joinToString(",") { jsonStr(it) }
        return execJson("""{"op":"prolly_children_for_hashes","parent_hashes":[$hashes]}""")
    }

    /**
     * Page through a fixed set of Prolly keys. A Merkle node is sent only when the list names it,
     * as the full result of a reconciliation does. A partial list needs [includeAncestors].
     */
    fun buildDeltaForKeysJson(
        keys: List<String>,
        cursor: Int = 0,
        includeAncestors: Boolean = false,
    ): String {
        val ks = keys.joinToString(",") { jsonStr(it) }
        val ancestors = if (includeAncestors) ""","include_ancestors":true""" else ""
        return execJson("""{"op":"build_sync_delta_for_keys","keys":[$ks],"cursor":$cursor$ancestors}""")
    }

    fun syncManifest(): String = execJson("""{"op":"sync_manifest"}""")

    /** Apply each page before reusing this manifest with the returned next_cursor. */
    fun buildSyncDelta(remoteManifestJson: String, cursor: Int = 0): String =
        execJson("""{"op":"build_sync_delta","remote_manifest_json":${jsonStr(remoteManifestJson)},"cursor":$cursor}""")

    @Deprecated("Use buildSyncDelta(receiver.syncManifest()). Counts are ignored.")
    fun buildSyncDelta(
        remoteKnownChunkHashes: List<String> = emptyList(),
        sinceSpanCount: Int = 0,
    ): String {
        val hashesJson = remoteKnownChunkHashes.joinToString(",") { jsonStr(it) }
        return execJson(
            """{"op":"build_sync_delta","remote_known_chunk_hashes":[$hashesJson]}"""
        )
    }

    /** Keep the original chunk list fixed. Start at zero and follow next_cursor until has_more is false. */
    @Deprecated("Use buildSyncDelta(receiver.syncManifest(), cursor). Counts are ignored.")
    fun buildSyncDelta(
        remoteKnownChunkHashes: List<String>,
        sinceSpanCount: Int,
        cursor: Int,
    ): String {
        val hashesJson = remoteKnownChunkHashes.joinToString(",") { jsonStr(it) }
        return execJson(
            """{"op":"build_sync_delta","remote_known_chunk_hashes":[$hashesJson],"cursor":$cursor}"""
        )
    }

    /** Apply a raw JSON `EdgeSyncDelta` directly via `nativeApplySyncDelta` (immune to JSON op-injection). */
    fun applySyncDelta(deltaJson: String): String =
        nativeApplySyncDelta(requireHandle(), deltaJson)
            ?: throw TrajectEdgeException("applySyncDelta failed: ${lastErrorOr("applySyncDelta failed")}")

    // ── Context-Compaction DAG Ledger (Direct JNI) ───────────────────────────────────────────────

    fun recordCompaction(requestJson: String): String =
        nativeCompactionRecord(requireHandle(), requestJson)
            ?: throw TrajectEdgeException("recordCompaction failed: ${lastErrorOr("compaction error")}")

    fun rehydrateTrajectory(
        traceId: String,
        mode: CompactionRehydrateMode = CompactionRehydrateMode.FullLossless,
    ): CompactionRehydration {
        val raw = nativeCompactionRehydrate(requireHandle(), traceId, mode.wireValue)
            ?: throw TrajectEdgeException("rehydrateTrajectory failed: ${lastErrorOr("rehydrate error")}")
        return CompactionRehydration(
            traceId = traceId,
            mode = mode.wireValue,
            blake3Digest = extractJsonString(raw, "blake3_digest") ?: "",
            turnCount = extractJsonLong(raw, "turn_count")?.toInt()
                ?: splitTopLevelObjectsInArray(raw, "turns").size,
            rawJson = raw,
        )
    }

    fun analyzeCompaction(traceId: String): CompactionAnalysis {
        val raw = nativeCompactionAnalyze(requireHandle(), traceId)
            ?: throw TrajectEdgeException("analyzeCompaction failed: ${lastErrorOr("analyze error")}")
        return CompactionAnalysis(
            traceId = traceId,
            compactionCount = extractJsonLong(raw, "compaction_count")?.toInt() ?: 0,
            entityDropRate = extractJsonDouble(raw, "entity_drop_rate") ?: 0.0,
            entityRetentionRatio = extractJsonDouble(raw, "entity_retention_ratio") ?: 1.0,
            prollyRootHash = extractJsonString(raw, "prolly_root_hash") ?: "",
            rawJson = raw,
        )
    }

    // ── Shadow-Mode Flight-Data Recorder (Direct JNI) ────────────────────────────────────────────

    fun flightRecorderInit(config: FlightRecorderConfig = FlightRecorderConfig()): String =
        nativeFlightRecorderInit(requireHandle(), config.maxRingBytes, config.maxRingDurationMs)
            ?: throw TrajectEdgeException("flightRecorderInit failed: ${lastErrorOr("init failed")}")

    fun installSignedPolicy(policyJson: String) {
        val rc = nativeFlightRecorderInstallPolicy(requireHandle(), policyJson)
        if (rc != 0) {
            throw TrajectEdgeException("installSignedPolicy failed: ${lastErrorOr("policy rejected")}")
        }
    }

    fun recordTelemetryFrame(frameJson: String): FlightTriggerResult {
        val raw = nativeFlightRecorderRecordFrame(requireHandle(), frameJson)
            ?: throw TrajectEdgeException("recordTelemetryFrame failed: ${lastErrorOr("frame error")}")
        return FlightTriggerResult(
            triggered = extractJsonBool(raw, "triggered") ?: false,
            triggeredCount = extractJsonLong(raw, "triggered_count")?.toInt() ?: 0,
            ringFrames = extractJsonLong(raw, "ring_frames")?.toInt() ?: 0,
            ringBytes = extractJsonLong(raw, "ring_bytes") ?: 0L,
            pendingClips = extractJsonLong(raw, "pending_clips")?.toInt() ?: 0,
            uploadQueueClips = extractJsonLong(raw, "upload_queue_clips")?.toInt() ?: 0,
            rawJson = raw,
        )
    }

    fun recordTelemetryFrame(
        timestampMs: Long,
        modality: String,
        payloadBytes: ByteArray? = null,
        payloadText: String? = null,
        metrics: Map<String, Double> = emptyMap(),
        cameraId: Int = 0,
    ): FlightTriggerResult {
        val sb = StringBuilder(128)
        sb.append("""{"timestamp_ms":$timestampMs,"modality":${jsonStr(modality)},"camera_id":$cameraId""")
        if (payloadBytes != null) {
            sb.append(""","payload_b64":${jsonStr(base64Encode(payloadBytes))}""")
        } else if (payloadText != null) {
            sb.append(""","payload_text":${jsonStr(payloadText)}""")
        }
        if (metrics.isNotEmpty()) {
            sb.append(""","metrics":{""")
            sb.append(metrics.entries.joinToString(",") { (k, v) ->
                requireFiniteDouble(v, "metrics[$k]")
                "${jsonStr(k)}:$v"
            })
            sb.append('}')
        }
        sb.append('}')
        return recordTelemetryFrame(sb.toString())
    }

    fun flushFlightClips(): String = execJson("""{"op":"flight_flush_clips"}""")

    private fun nackUploadClipLocked(h: Long, clipId: String): Boolean {
        val rc = nativeFlightRecorderNackUpload(h, clipId)
        if (rc < 0) throw TrajectEdgeException("nackUploadClip failed: ${lastErrorOr("invalid clip_id")}")
        if (rc == 1) pendingExtraClips.removeAll { it.clipId == clipId }
        return rc == 1
    }

    /**
     * `true` only when the engine took the clip back. `false` covers a clip it has evicted in the
     * meantime and a failed WAL append (e.g. ENOSPC): the drained bytes may then be the only copy.
     */
    private fun requeuedByEngineLocked(h: Long, clip: FlightClip): Boolean {
        val requeued = try {
            nackUploadClipLocked(h, clip.clipId)
        } catch (_: TrajectEdgeException) {
            nackFails = true
            false
        }
        if (requeued) seenClips[clip.clipId] = SeenClip(clip.priority, clip.sealedBytesLen.toLong(), queued = true)
        return requeued
    }

    private fun retainExtraClipLocked(clip: FlightClip) {
        if (pendingExtraClips.none { it.clipId == clip.clipId }) {
            pendingExtraClips.addLast(clip)
        }
    }

    private fun requeueOrRetainExtrasLocked(h: Long, extras: List<FlightClip>) {
        for (extra in extras) {
            // Retain under flightQueueLock so later polls re-nack once space frees or deliver in
            // priority order without stranding.
            if (!requeuedByEngineLocked(h, extra)) retainExtraClipLocked(extra)
        }
    }

    private fun retryRequeueRetainedExtrasLocked(h: Long) {
        nackFails = false
        val unreturned = unreturnedClipIds.toList()
        unreturnedClipIds.clear()
        giveBackLeasedLocked(h, unreturned)
        if (pendingExtraClips.isEmpty()) return
        val snapshot = pendingExtraClips.toList()
        pendingExtraClips.clear()
        for (clip in snapshot) {
            if (!requeuedByEngineLocked(h, clip)) retainExtraClipLocked(clip)
        }
    }

    private fun takeRetainedClipsLocked(maxBytes: Long, singleOnly: Boolean): List<FlightClip> {
        if (maxBytes <= 0L || pendingExtraClips.isEmpty()) return emptyList()
        val sorted = pendingExtraClips.sortedBy { it.priority }
        if (singleOnly) {
            val chosen = sorted.first()
            pendingExtraClips.remove(chosen)
            return listOf(chosen)
        }
        val out = mutableListOf<FlightClip>()
        var used = 0L
        for (clip in sorted) {
            val sz = clip.sealedBytesLen.toLong().coerceAtLeast(0L)
            if (out.isEmpty() || used + sz <= maxBytes) {
                out.add(clip)
                used += sz
            }
        }
        for (clip in out) {
            pendingExtraClips.remove(clip)
        }
        return out
    }

    private fun drainFlightClipsOnce(h: Long, budget: Long): List<FlightClip> {
        val clips = try {
            val raw = nativeFlightRecorderPollUpload(h, budget)
                ?: throw TrajectEdgeException("pollUploadClips failed: ${lastErrorOr("poll failed")}")
            parseFlightClips(raw)
        } catch (e: Throwable) {
            // Out of memory or malformed output: the engine may have drained clips nobody received.
            giveBackStrandedLocked(h)
            throw e
        }
        for (clip in clips) noteDrainedLocked(clip)
        return clips
    }

    private fun noteDrainedLocked(clip: FlightClip) {
        seenClips[clip.clipId] = SeenClip(clip.priority, clip.sealedBytesLen.toLong(), queued = false)
    }

    private fun inFlightIds(stats: String): List<String> =
        stats.substringAfter("\"in_flight_clip_ids\":[", "").substringBefore(']')
            .split(',').map { it.trim().trim('"') }.filter { it.isNotEmpty() }

    private fun giveBackStrandedLocked(h: Long) {
        try {
            for (id in inFlightIds(flightStats())) {
                val known = seenClips[id]?.queued == false || id in unreturnedClipIds ||
                    pendingExtraClips.any { it.clipId == id }
                if (!known) giveBackLeasedLocked(h, listOf(id))
            }
        } catch (_: TrajectEdgeException) {
            // Reported by the failure that led here.
        }
    }

    /** NACK clips whose bytes are not kept here. The engine stores them until this succeeds. */
    private fun giveBackLeasedLocked(h: Long, ids: List<String>) {
        for (id in ids) {
            try {
                if (nackUploadClipLocked(h, id)) seenClips[id]?.queued = true else seenClips.remove(id)
            } catch (_: TrajectEdgeException) {
                nackFails = true
                unreturnedClipIds.add(id)
            }
        }
    }

    /** Read the engine's totals. Clips sealed after this call count as new at the next one. */
    private fun noteTotalsLocked(stats: String) {
        val sealedClips = extractJsonLong(stats, "clips_frozen") ?: 0L
        val sealedBytes = extractJsonLong(stats, "frozen_sealed_bytes_total") ?: 0L
        val evicted = extractJsonLong(stats, "clips_evicted_low_priority") ?: 0L
        if (evicted != evictedTotal) {
            // Any queued clip may be gone. Forgetting them also keeps the map as small as the queue.
            val inFlight = inFlightIds(stats).toHashSet()
            seenClips.entries.removeAll { (id, clip) ->
                if (clip.queued) {
                    largestUnseen = maxOf(largestUnseen, clip.bytes)
                    unseenPriority = minOf(unseenPriority, clip.priority)
                }
                clip.queued || id !in inFlight
            }
        }
        if (sealedClips < sealedClipsTotal || sealedBytes < sealedBytesTotal) {
            sizesUnknown = true
        } else {
            newClips += sealedClips - sealedClipsTotal
            newBytes += sealedBytes - sealedBytesTotal
        }
        sealedClipsTotal = sealedClips
        sealedBytesTotal = sealedBytes
        evictedTotal = evicted
    }

    /**
     * A plain drain skips every clip larger than its budget, so a large urgent clip would wait behind
     * smaller, less urgent ones. Return a queued clip that is more urgent than those in [first], the
     * result of a plain drain with [budget], if there is one.
     *
     * The engine offers no way to list its queue. But it returns the most urgent clip that fits the
     * budget first. So a drain with the size of the largest clip not seen yet also tells how urgent the
     * other ones can be at most, and a clip that was seen before is drained with just its own size.
     */
    private fun probeForUrgentClipLocked(h: Long, first: List<FlightClip>, budget: Long): FlightClip? {
        var urgent: FlightClip? = null
        var best = first.firstOrNull()?.priority ?: NO_PRIORITY

        // Keeps the bytes of one clip only.
        fun take(clips: List<FlightClip>): Int {
            val top = clips.firstOrNull() ?: return NO_PRIORITY
            if (top.priority < best) {
                val previous = urgent
                urgent = top
                best = top.priority
                requeueOrRetainExtrasLocked(h, listOfNotNull(previous) + clips.drop(1))
            } else {
                requeueOrRetainExtrasLocked(h, clips)
            }
            return top.priority
        }

        // Returns the priority of the most urgent clip that fitted, or null if that failed.
        fun drainMore(size: Long): Int? = receiveLocked(h, size)?.let { take(it) }

        if (newClips == 1L || newBytes <= MAX_BLIND_DRAIN_BYTES) {
            val top = when {
                newClips == 0L -> NO_PRIORITY
                newBytes <= budget -> best
                best == 0 || nackFails -> 0
                else -> drainMore(newBytes) ?: 0
            }
            largestUnseen = maxOf(largestUnseen, newBytes)
            unseenPriority = minOf(unseenPriority, top)
        } else {
            sizesUnknown = true
        }
        newClips = 0L
        newBytes = 0L
        if (sizesUnknown && best > 0 && !nackFails && lookThroughQueueLocked(h)) {
            sizesUnknown = false
            largestUnseen = 0L
            unseenPriority = NO_PRIORITY
        }
        if (best > unseenPriority && largestUnseen > budget && !nackFails) {
            drainMore(largestUnseen)?.let { unseenPriority = it }
        }
        while (!nackFails) {
            val (id, clip) = seenClips.entries
                .filter { it.value.queued && it.value.priority < best && it.value.bytes < receiveLimit }
                .minByOrNull { it.value.priority } ?: break
            // Not returned: evicted in the meantime.
            if (drainMore(clip.bytes) != null && best > clip.priority) seenClips.remove(id)
        }
        var probe = budget
        while (best == NO_PRIORITY && probe < DEFAULT_FLIGHT_UPLOAD_MAX_BYTES && queuedClipCount() > 0L) {
            // Nothing else is left to deliver, so a failure is reported to the caller.
            probe = minOf(probe * 2L, DEFAULT_FLIGHT_UPLOAD_MAX_BYTES)
            take(drainFlightClipsOnce(h, probe))
        }
        if (largestUnseen > 0L) {
            val stats = execJsonOrNull("{\"op\":\"flight_stats\"}") ?: return urgent
            if (extractJsonLong(stats, "clips_evicted_low_priority") == evictedTotal &&
                extractJsonLong(stats, "upload_queue_clips") == seenClips.values.count { it.queued }.toLong()
            ) {
                largestUnseen = 0L
                unseenPriority = NO_PRIORITY
            }
        }
        return urgent
    }

    /** The result of a drain, or null if it failed; what it had drained is back in the queue then. */
    private fun receiveLocked(h: Long, size: Long): List<FlightClip>? {
        if (size >= receiveLimit) return null
        try {
            return drainFlightClipsOnce(h, minOf(size, DEFAULT_FLIGHT_UPLOAD_MAX_BYTES))
        } catch (_: TrajectEdgeException) {
            // Handled below.
        } catch (_: OutOfMemoryError) {
            // Handled below.
        }
        receiveLimit = size
        receiveLimitPolls = RECEIVE_RETRY_POLLS
        skippedLargeClips = true
        sizesUnknown = true
        return null
    }

    private fun execJsonOrNull(request: String): String? =
        try {
            execJson(request)
        } catch (_: TrajectEdgeException) {
            null
        }

    private fun queuedClipCount(): Long = extractJsonLong(flightStats(), "upload_queue_clips") ?: 0L

    /**
     * Learn priority and size of every queued clip, for a backlog of an earlier run or of a longer time
     * without a poll. Holds the bytes of one small batch or one clip at a time: the clips stay leased
     * until the end, so each drain returns others, and the budget grows only when none that small is left.
     */
    private fun lookThroughQueueLocked(h: Long): Boolean {
        val leased = ArrayList<String>()
        try {
            var probe = SINGLE_CLIP_INITIAL_PROBE_MAX_BYTES
            var nackWorks = false
            while (queuedClipCount() > 0L) {
                val clips = receiveLocked(h, probe) ?: break
                if (clips.isEmpty()) {
                    if (probe >= DEFAULT_FLIGHT_UPLOAD_MAX_BYTES) break
                    probe = minOf(probe * 2L, DEFAULT_FLIGHT_UPLOAD_MAX_BYTES)
                } else if (!nackWorks) {
                    // On a full disk nothing could be given back later, so try it with the first ones.
                    requeueOrRetainExtrasLocked(h, clips)
                    if (nackFails) return false
                    nackWorks = true
                } else {
                    clips.mapTo(leased) { it.clipId }
                }
            }
        } finally {
            giveBackLeasedLocked(h, leased)
        }
        return true
    }

    private fun drainNativeWithPriorityEscalationLocked(
        h: Long,
        initialBudget: Long,
        singleOnly: Boolean,
    ): List<FlightClip> {
        if (receiveLimitPolls > 0) receiveLimitPolls -= 1
        if (receiveLimitPolls == 0 && skippedLargeClips) {
            receiveLimit = Long.MAX_VALUE
            skippedLargeClips = false
            sizesUnknown = true
        }
        noteTotalsLocked(flightStats())
        var clips = drainFlightClipsOnce(h, initialBudget)
        val urgent = probeForUrgentClipLocked(h, clips, initialBudget)
        if (urgent != null) {
            requeueOrRetainExtrasLocked(h, clips)
            clips = listOf(urgent)
        }
        if (singleOnly && clips.size > 1) {
            requeueOrRetainExtrasLocked(h, clips.subList(1, clips.size))
            clips = listOf(clips[0])
        }
        return clips
    }

    private fun pollUploadLocked(maxBytes: Long, singleOnly: Boolean): List<FlightClip> {
        val h = requireHandle()
        retryRequeueRetainedExtrasLocked(h)
        val budget = maxBytes.coerceAtLeast(0L)
        if (budget == 0L) return emptyList()
        val nativeProbe = if (singleOnly) minOf(budget, SINGLE_CLIP_INITIAL_PROBE_MAX_BYTES) else budget
        val nativeClips = drainNativeWithPriorityEscalationLocked(h, nativeProbe, singleOnly)
        if (pendingExtraClips.isEmpty()) {
            if (nativeClips.isNotEmpty()) {
                nativeConsecutiveServes += 1
                retainedConsecutiveServes = 0
            }
            return nativeClips
        }
        if (nativeClips.isEmpty()) {
            retainedConsecutiveServes += 1
            nativeConsecutiveServes = 0
            return takeRetainedClipsLocked(budget, singleOnly)
        }
        val bestRetainedPriority = pendingExtraClips.minOf { it.priority }
        val bestNativePriority = nativeClips[0].priority
        val preferRetained =
            bestRetainedPriority < bestNativePriority ||
                (bestRetainedPriority == bestNativePriority && nativeConsecutiveServes >= 4) ||
                (bestRetainedPriority > bestNativePriority && nativeConsecutiveServes >= 8)
        if (preferRetained && retainedConsecutiveServes < 8) {
            requeueOrRetainExtrasLocked(h, nativeClips)
            retainedConsecutiveServes += 1
            nativeConsecutiveServes = 0
            return takeRetainedClipsLocked(budget, singleOnly)
        }
        nativeConsecutiveServes += 1
        retainedConsecutiveServes = 0
        return nativeClips
    }

    /**
     * Drain a priority-ordered batch of sealed `TDFR` v1 clips within [maxBytes].
     * Defaults to [DEFAULT_FLIGHT_UPLOAD_MAX_BYTES] (128 MiB, matching the native queue limit).
     * Escalates smaller positive budgets so oversized high-priority clips are never stranded or
     * starved behind smaller lower-priority clips.
     */
    fun pollUploadClips(maxBytes: Long = DEFAULT_FLIGHT_UPLOAD_MAX_BYTES): List<FlightClip> =
        synchronized(flightQueueLock) {
            pollUploadLocked(maxBytes, singleOnly = false).onEach { noteDrainedLocked(it) }
        }

    /**
     * Drain the highest-priority sealed `TDFR` v1 clip, or `null` when the upload queue is empty.
     * Uses a bounded initial single-clip probe (up to 1 MiB) before escalating, minimizing
     * transient extra leases while guaranteeing oversized high-priority clips are delivered first.
     */
    fun pollUploadClip(maxBytes: Long = DEFAULT_FLIGHT_UPLOAD_MAX_BYTES): FlightClip? =
        synchronized(flightQueueLock) {
            pollUploadLocked(maxBytes, singleOnly = true).firstOrNull()?.also { noteDrainedLocked(it) }
        }

    fun ackUploadClip(clipId: String): Boolean = synchronized(flightQueueLock) {
        val id = clipId.trim().lowercase()
        val rc = nativeFlightRecorderAckUpload(requireHandle(), id)
        if (rc < 0) throw TrajectEdgeException("ackUploadClip failed: ${lastErrorOr("invalid clip_id")}")
        pendingExtraClips.removeAll { it.clipId == id }
        seenClips.remove(id)
        rc == 1
    }

    /**
     * Re-enqueue a drained in-flight `TDFR` clip after a transient network failure. Returns `false` if
     * it is not found, already acknowledged, or evicted by a higher-priority clip, unless this handle
     * still retains the clip: it is then offered again from the retained copy.
     */
    fun nackUploadClip(clipId: String): Boolean = synchronized(flightQueueLock) {
        val id = clipId.trim().lowercase()
        val retained = pendingExtraClips.any { it.clipId == id }
        val requeued = try {
            nackUploadClipLocked(requireHandle(), id)
        } catch (e: TrajectEdgeException) {
            if (!retained) throw e
            false
        }
        val seen = seenClips[id]
        when {
            requeued && seen != null -> seen.queued = true
            requeued -> sizesUnknown = true
            seen?.queued == false && !retained -> seenClips.remove(id) // evicted
        }
        requeued || retained
    }

    fun flightStats(): String = execJson("""{"op":"flight_stats"}""")

    /** Thread-safe, idempotent native handle cleanup. */
    override fun close() {
        val h = synchronized(flightQueueLock) {
            pendingExtraClips.clear()
            seenClips.clear()
            unreturnedClipIds.clear()
            retainedConsecutiveServes = 0
            nativeConsecutiveServes = 0
            handleRef.getAndSet(0L)
        }
        if (h != 0L) {
            nativeClose(h)
        }
    }
}

// ── Pure-Kotlin Base64 (API 24+ compatible), Float Validation & Structural JSON Walker ───────────

private const val B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

private fun base64Encode(bytes: ByteArray): String {
    if (bytes.isEmpty()) return ""
    val sb = StringBuilder(((bytes.size + 2) / 3) * 4)
    var i = 0
    while (i + 3 <= bytes.size) {
        val v = ((bytes[i].toInt() and 0xFF) shl 16) or
            ((bytes[i + 1].toInt() and 0xFF) shl 8) or
            (bytes[i + 2].toInt() and 0xFF)
        sb.append(B64_ALPHABET[(v ushr 18) and 0x3F])
        sb.append(B64_ALPHABET[(v ushr 12) and 0x3F])
        sb.append(B64_ALPHABET[(v ushr 6) and 0x3F])
        sb.append(B64_ALPHABET[v and 0x3F])
        i += 3
    }
    val rem = bytes.size - i
    if (rem == 1) {
        val v = (bytes[i].toInt() and 0xFF) shl 16
        sb.append(B64_ALPHABET[(v ushr 18) and 0x3F])
        sb.append(B64_ALPHABET[(v ushr 12) and 0x3F])
        sb.append("==")
    } else if (rem == 2) {
        val v = ((bytes[i].toInt() and 0xFF) shl 16) or ((bytes[i + 1].toInt() and 0xFF) shl 8)
        sb.append(B64_ALPHABET[(v ushr 18) and 0x3F])
        sb.append(B64_ALPHABET[(v ushr 12) and 0x3F])
        sb.append(B64_ALPHABET[(v ushr 6) and 0x3F])
        sb.append('=')
    }
    return sb.toString()
}

private fun base64Decode(b64: String): ByteArray {
    if (b64.isEmpty()) return ByteArray(0)
    val out = ByteArray((b64.length * 3) / 4 + 3)
    var outLen = 0
    var acc = 0
    var bits = 0
    for (ch in b64) {
        if (ch == '=' || ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t') continue
        val v = when (ch) {
            in 'A'..'Z' -> ch.code - 'A'.code
            in 'a'..'z' -> ch.code - 'a'.code + 26
            in '0'..'9' -> ch.code - '0'.code + 52
            '+' -> 62
            '/' -> 63
            else -> throw TrajectEdgeException("invalid base64 character")
        }
        acc = (acc shl 6) or v
        bits += 6
        if (bits >= 8) {
            bits -= 8
            out[outLen++] = ((acc ushr bits) and 0xFF).toByte()
        }
    }
    return out.copyOf(outLen)
}

private fun requireFiniteFloat(value: Float, name: String) {
    if (!value.isFinite()) {
        throw TrajectEdgeException("$name must be a finite float (NaN/Infinity rejected)")
    }
}

private fun requireFiniteDouble(value: Double, name: String) {
    if (!value.isFinite()) {
        throw TrajectEdgeException("$name must be a finite double (NaN/Infinity rejected)")
    }
}

private fun requireFiniteFloatArray(values: FloatArray, name: String) {
    for (v in values) {
        if (!v.isFinite()) {
            throw TrajectEdgeException("$name contains non-finite float (NaN/Infinity rejected)")
        }
    }
}

private fun jsonStr(value: String): String {
    val sb = StringBuilder(value.length + 2)
    sb.append('"')
    for (ch in value) {
        when (ch) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (ch.code < 0x20) sb.append(String.format("\\u%04x", ch.code)) else sb.append(ch)
        }
    }
    sb.append('"')
    return sb.toString()
}

private fun skipJsonWs(s: String, start: Int): Int {
    var i = start
    while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++
    return i
}

/** Decode a JSON string literal starting at `quotePos` (`s[quotePos] == '"'`), returning `(decoded, nextPos)`. */
private fun parseJsonStringAt(s: String, quotePos: Int): Pair<String, Int>? {
    if (quotePos >= s.length || s[quotePos] != '"') return null
    val sb = StringBuilder()
    var i = quotePos + 1
    while (i < s.length) {
        val c = s[i]
        if (c == '\\') {
            if (i + 1 >= s.length) return null
            val next = s[i + 1]
            when (next) {
                '"', '\\', '/' -> { sb.append(next); i += 2 }
                'b' -> { sb.append('\b'); i += 2 }
                'f' -> { sb.append('\u000C'); i += 2 }
                'n' -> { sb.append('\n'); i += 2 }
                'r' -> { sb.append('\r'); i += 2 }
                't' -> { sb.append('\t'); i += 2 }
                'u' -> {
                    if (i + 6 > s.length) return null
                    val code = s.substring(i + 2, i + 6).toIntOrNull(16) ?: return null
                    sb.append(code.toChar())
                    i += 6
                }
                else -> { sb.append(next); i += 2 }
            }
        } else if (c == '"') {
            return Pair(sb.toString(), i + 1)
        } else {
            sb.append(c)
            i++
        }
    }
    return null
}

/** Advance past one complete JSON value starting at `pos`, returning the end index (exclusive). */
private fun skipJsonValue(s: String, pos: Int): Int {
    val i0 = skipJsonWs(s, pos)
    if (i0 >= s.length) return s.length
    return when (s[i0]) {
        '"' -> parseJsonStringAt(s, i0)?.second ?: s.length
        '{', '[' -> {
            var depth = 0
            var i = i0
            var inStr = false
            var escaped = false
            while (i < s.length) {
                val c = s[i]
                if (inStr) {
                    if (escaped) escaped = false
                    else if (c == '\\') escaped = true
                    else if (c == '"') inStr = false
                } else {
                    when (c) {
                        '"' -> inStr = true
                        '{', '[' -> depth++
                        '}', ']' -> {
                            depth--
                            if (depth == 0) return i + 1
                        }
                    }
                }
                i++
            }
            s.length
        }
        else -> {
            var i = i0
            while (i < s.length && s[i] !in ",}] \t\n\r") i++
            i
        }
    }
}

/** Structurally locate the value slice `(start, end)` of top-level field `targetKey` inside a JSON object. */
private fun findTopLevelJsonValueSpan(json: String, targetKey: String): Pair<Int, Int>? {
    var i = skipJsonWs(json, 0)
    if (i >= json.length || json[i] != '{') return null
    i = skipJsonWs(json, i + 1)
    while (i < json.length && json[i] != '}') {
        val parsedKey = parseJsonStringAt(json, i) ?: return null
        val key = parsedKey.first
        i = skipJsonWs(json, parsedKey.second)
        if (i >= json.length || json[i] != ':') return null
        val valStart = skipJsonWs(json, i + 1)
        val valEnd = skipJsonValue(json, valStart)
        if (key == targetKey) {
            return Pair(valStart, valEnd)
        }
        i = skipJsonWs(json, valEnd)
        if (i < json.length && json[i] == ',') {
            i = skipJsonWs(json, i + 1)
        } else {
            break
        }
    }
    return null
}

private fun extractJsonString(json: String, key: String): String? {
    val (start, _) = findTopLevelJsonValueSpan(json, key) ?: return null
    if (start >= json.length || json[start] != '"') return null
    return parseJsonStringAt(json, start)?.first
}

private fun extractJsonLong(json: String, key: String): Long? {
    val (start, end) = findTopLevelJsonValueSpan(json, key) ?: return null
    return json.substring(start, end).trim().toLongOrNull()
}

private fun extractJsonDouble(json: String, key: String): Double? {
    val (start, end) = findTopLevelJsonValueSpan(json, key) ?: return null
    return json.substring(start, end).trim().toDoubleOrNull()
}

private fun extractJsonBool(json: String, key: String): Boolean? {
    val (start, end) = findTopLevelJsonValueSpan(json, key) ?: return null
    return when (json.substring(start, end).trim()) {
        "true" -> true
        "false" -> false
        else -> null
    }
}

private fun splitTopLevelObjectsInArray(json: String, arrayKey: String): List<String> {
    val (arrStart, arrEnd) = findTopLevelJsonValueSpan(json, arrayKey) ?: return emptyList()
    if (arrStart >= arrEnd || json[arrStart] != '[') return emptyList()
    val out = mutableListOf<String>()
    var i = skipJsonWs(json, arrStart + 1)
    while (i < arrEnd && json[i] != ']') {
        val elemEnd = skipJsonValue(json, i)
        if (json[i] == '{' && elemEnd <= arrEnd) {
            out.add(json.substring(i, elemEnd))
        }
        i = skipJsonWs(json, elemEnd)
        if (i < arrEnd && json[i] == ',') {
            i = skipJsonWs(json, i + 1)
        } else {
            break
        }
    }
    return out
}

private fun parseVectorHits(raw: String): List<VectorSearchHit> =
    splitTopLevelObjectsInArray(raw, "hits").map { obj ->
        VectorSearchHit(
            id = extractJsonString(obj, "id") ?: "",
            kind = extractJsonString(obj, "kind") ?: "vector",
            namespace = extractJsonString(obj, "namespace") ?: "default",
            score = extractJsonDouble(obj, "score") ?: 0.0,
            text = extractJsonString(obj, "text"),
        )
    }

private fun parseFlightClips(raw: String): List<FlightClip> =
    splitTopLevelObjectsInArray(raw, "clips").map { obj ->
        val b64 = extractJsonString(obj, "tdfr_b64") ?: ""
        val tdfr = if (b64.isNotEmpty()) base64Decode(b64) else ByteArray(0)
        FlightClip(
            clipId = extractJsonString(obj, "clip_id") ?: "",
            priority = extractJsonLong(obj, "priority")?.toInt() ?: 255,
            primaryRuleId = extractJsonString(obj, "primary_rule_id") ?: "",
            encrypted = extractJsonBool(obj, "encrypted") ?: false,
            frameCount = extractJsonLong(obj, "frame_count")?.toInt() ?: 0,
            sealedBytesLen = extractJsonLong(obj, "sealed_bytes_len")?.toInt() ?: tdfr.size,
            tdfrBytes = tdfr,
        )
    }
