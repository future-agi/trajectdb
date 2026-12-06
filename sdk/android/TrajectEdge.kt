package io.trajectdb.edge

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.NativeLong
import com.sun.jna.Pointer
import com.sun.jna.ptr.NativeLongByReference
import java.io.Closeable
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * JNA C-ABI bridge to `libtrajectdb.so` (arm64-v8a / armeabi-v7a / x86_64) built with
 * `--no-default-features --features edge --profile edge`.
 *
 * Uses `NativeLong` / `NativeLongByReference` for `size_t` (`usize`) parameters so both 64-bit
 * (`arm64-v8a`, `x86_64`) and 32-bit (`armeabi-v7a`) Android ABIs match exactly.
 */
interface TrajectEdgeNative : Library {
    fun traject_edge_version(): String
    fun traject_edge_last_error(): String?
    fun traject_edge_open(): Pointer?
    fun traject_edge_open_bytes(ptr: ByteArray, len: NativeLong): Pointer?
    fun traject_edge_save_bytes(handle: Pointer, outLen: NativeLongByReference): Pointer?
    fun traject_edge_free_bytes(ptr: Pointer, len: NativeLong)
    fun traject_edge_exec_json(handle: Pointer, opJson: ByteArray, opJsonLen: NativeLong): Pointer?
    fun traject_edge_free_str(ptr: Pointer)
    fun traject_edge_close(handle: Pointer)

    companion object {
        val INSTANCE: TrajectEdgeNative by lazy {
            Native.load("trajectdb", TrajectEdgeNative::class.java)
        }
    }
}

/**
 * Idiomatic Kotlin/Android wrapper around `TrajectEdgeDb`.
 *
 * Supports local on-device Merkle-DAG prompt dedup, FastCDC universal chunking,
 * SQ8 vector + BM25 RRF hybrid search, bi-temporal memory, embedded SQL,
 * and single-buffer `.tedge` snapshots.
 */
class TrajectEdge private constructor(
    private var handle: Pointer?,
    private val native: TrajectEdgeNative = TrajectEdgeNative.INSTANCE,
) : Closeable {

    companion object {
        fun version(): String = TrajectEdgeNative.INSTANCE.traject_edge_version()

        fun open(): TrajectEdge {
            val lib = TrajectEdgeNative.INSTANCE
            val h = lib.traject_edge_open()
                ?: throw IllegalStateException("traject_edge_open failed: ${lib.traject_edge_last_error()}")
            return TrajectEdge(h, lib)
        }

        fun openBytes(snapshot: ByteArray): TrajectEdge {
            val lib = TrajectEdgeNative.INSTANCE
            val h = lib.traject_edge_open_bytes(snapshot, NativeLong(snapshot.size.toLong(), true))
                ?: throw IllegalStateException("traject_edge_open_bytes failed: ${lib.traject_edge_last_error()}")
            return TrajectEdge(h, lib)
        }
    }

    private fun requireHandle(): Pointer =
        handle ?: throw IllegalStateException("TrajectEdge handle is closed")

    /** Execute raw JSON op string and return the JSON response string. */
    fun execJson(opJson: String): String {
        val h = requireHandle()
        val utf8 = opJson.toByteArray(StandardCharsets.UTF_8)
        val resPtr = native.traject_edge_exec_json(h, utf8, NativeLong(utf8.size.toLong(), true))
            ?: throw IllegalStateException("traject_edge_exec_json failed: ${native.traject_edge_last_error()}")
        return try {
            resPtr.getString(0, "UTF-8")
        } finally {
            native.traject_edge_free_str(resPtr)
        }
    }

    /** Serialize the entire deduplicated database to a `.tedge` ByteArray. */
    fun saveBytes(): ByteArray {
        val h = requireHandle()
        val lenRef = NativeLongByReference(NativeLong(0L, true))
        val bufPtr = native.traject_edge_save_bytes(h, lenRef)
            ?: throw IllegalStateException("traject_edge_save_bytes failed: ${native.traject_edge_last_error()}")
        val nativeLen = lenRef.value
        val len = nativeLen.toLong().toInt()
        return try {
            bufPtr.getByteArray(0, len)
        } finally {
            native.traject_edge_free_bytes(bufPtr, nativeLen)
        }
    }

    fun ingestMessages(
        traceId: String,
        messages: List<Pair<String, String>>,
        model: String? = null,
    ): String {
        val msgsJson = messages.joinToString(",") { (r, c) ->
            """{"role":${jsonStr(r)},"content":${jsonStr(c)}}"""
        }
        val modelField = if (model != null) ""","model":${jsonStr(model)}""" else ""
        return execJson("""{"op":"ingest_messages","trace_id":${jsonStr(traceId)}$modelField,"messages":[$msgsJson]}""")
    }

    fun putBlob(bytes: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(bytes)
        return execJson("""{"op":"put_blob","data_b64":${jsonStr(b64)}}""")
    }

    fun putFrame(
        bytes: ByteArray,
        prevFrameHash: String? = null,
        width: Int,
        height: Int,
        format: String = "rgba8",
    ): String {
        val b64 = Base64.getEncoder().encodeToString(bytes)
        val prevField = if (prevFrameHash != null) ""","prev_frame_hash":${jsonStr(prevFrameHash)}""" else ""
        return execJson(
            """{"op":"put_frame","data_b64":${jsonStr(b64)}$prevField,"width":$width,"height":$height,"format":${jsonStr(format)}}"""
        )
    }

    fun upsertVector(
        id: String,
        namespace: String = "default",
        vector: FloatArray,
        text: String? = null,
    ): String {
        val vecJson = vector.joinToString(",") { it.toString() }
        val textField = if (text != null) ""","text":${jsonStr(text)}""" else ""
        return execJson(
            """{"op":"upsert_vector","id":${jsonStr(id)},"namespace":${jsonStr(namespace)},"vector":[$vecJson]$textField}"""
        )
    }

    fun hybridSearch(
        query: String,
        vector: FloatArray? = null,
        namespace: String? = null,
        topK: Int = 10,
    ): String {
        val vecField = if (vector != null) ""","vector":[${vector.joinToString(",")}]""" else ""
        val nsField = if (namespace != null) ""","namespace":${jsonStr(namespace)}""" else ""
        return execJson("""{"op":"hybrid_search","query":${jsonStr(query)}$vecField$nsField,"top_k":$topK}""")
    }

    fun remember(
        id: String,
        userId: String,
        content: String,
        embedding: FloatArray? = null,
        validFromMs: Long = 0L,
        importance: Float = 0.7f,
    ): String {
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
        val vecField = if (vector != null) ""","vector":[${vector.joinToString(",")}]""" else ""
        val asOfField = if (asOfMs != null) ""","as_of_ms":$asOfMs""" else ""
        return execJson(
            """{"op":"recall_memory","user_id":${jsonStr(userId)},"query":${jsonStr(query)}$vecField$asOfField,"top_k":$topK}"""
        )
    }

    fun querySql(sql: String): String =
        execJson("""{"op":"query_sql","sql":${jsonStr(sql)}}""")

    fun kvCacheStats(): String = execJson("""{"op":"kv_cache_stats"}""")

    fun stats(): String = execJson("""{"op":"stats"}""")

    /** Open a crash-safe persistent `.tedge` + `.tedge.wal` database at `path`. */
    fun openPersistent(
        path: String,
        sync: Boolean = false,
        checkpointThresholdBytes: Long? = null,
    ): String {
        val threshField = if (checkpointThresholdBytes != null) ""","checkpoint_threshold_bytes":$checkpointThresholdBytes""" else ""
        return execJson("""{"op":"open_persistent","path":${jsonStr(path)},"sync":$sync$threshField}""")
    }

    /** Enable or configure append-only CRC32C-framed micro-WAL (`TEDW\x01`) recording. */
    fun enableWal(
        enabled: Boolean = true,
        sync: Boolean? = null,
        checkpointThresholdBytes: Long? = null,
    ): String {
        val syncField = if (sync != null) ""","sync":$sync""" else ""
        val threshField = if (checkpointThresholdBytes != null) ""","checkpoint_threshold_bytes":$checkpointThresholdBytes""" else ""
        return execJson("""{"op":"enable_wal","enabled":$enabled$syncField$threshField}""")
    }

    /** Inspect micro-WAL sequence, buffered frame/byte counts, and crash-recovery metrics. */
    fun walStats(): String = execJson("""{"op":"wal_stats"}""")

    /** Export uncommitted micro-WAL bytes (`TEDW\x01` + CRC32C-framed records) as a JSON payload containing `data_b64`. */
    fun exportWalBytesJson(): String = execJson("""{"op":"export_wal_bytes"}""")

    /** Replay micro-WAL bytes with automatic torn-tail power-loss recovery. */
    fun applyWalBytes(walBytes: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(walBytes)
        return execJson("""{"op":"apply_wal_bytes","data_b64":${jsonStr(b64)}}""")
    }

    /** Atomically compact `.tedge` snapshot and truncate `.tedge.wal`. */
    fun checkpoint(): String = execJson("""{"op":"checkpoint"}""")

    /** Build a compact BLAKE3 sync manifest (`chunk_hashes`, `merkle_heads`, `span_ids`, `memory_ids`, `sync_seq`). */
    fun syncManifest(): String = execJson("""{"op":"sync_manifest"}""")

    /** Build a Merkle-hash sync delta shipping ONLY chunks missing from `remoteKnownChunkHashes`. */
    fun buildSyncDelta(
        remoteKnownChunkHashes: List<String> = emptyList(),
        sinceSpanCount: Int = 0,
    ): String {
        val hashesJson = remoteKnownChunkHashes.joinToString(",") { jsonStr(it) }
        return execJson(
            """{"op":"build_sync_delta","remote_known_chunk_hashes":[$hashesJson],"since_span_count":$sinceSpanCount}"""
        )
    }

    /** Verify BLAKE3 hashes of every incoming chunk and apply a sync delta JSON object idempotently. */
    fun applySyncDelta(deltaJson: String): String =
        execJson("""{"op":"apply_sync_delta","delta":$deltaJson}""")

    override fun close() {
        val h = handle ?: return
        handle = null
        native.traject_edge_close(h)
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
