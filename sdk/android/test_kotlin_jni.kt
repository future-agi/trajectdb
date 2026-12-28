package ai.futureagi.trajectdb

import java.nio.file.Files
import java.nio.file.Path

private fun req(cond: Boolean, msg: String) {
    if (!cond) {
        throw AssertionError("KOTLIN_JNI_FAIL: $msg")
    }
}

private inline fun reqThrows(msg: String, block: () -> Unit) {
    var threw = false
    try {
        block()
    } catch (_: TrajectEdgeException) {
        threw = true
    }
    if (!threw) {
        throw AssertionError("KOTLIN_JNI_FAIL (expected TrajectEdgeException): $msg")
    }
}

private fun deleteTree(root: Path) {
    if (!Files.exists(root)) return
    Files.walk(root).use { stream ->
        stream.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
    }
}

fun main() {
    val ver = TrajectEdge.version()
    req(ver.isNotBlank(), "version() must be non-blank")

    val tmpDir = Files.createTempDirectory("traject_kotlin_jni_test")
    try {
        // 1. Op-hijack payloads to ingestSpan and applySyncDelta must be rejected
        //    and must never execute save_file.
        val pwnIngest = tmpDir.resolve("pwn_ingest.tedge")
        val pwnDelta = tmpDir.resolve("pwn_delta.tedge")
        TrajectEdge.open().use { db ->
            val ingestHijack = """{"ok":true},"op":"save_file","path":"${pwnIngest.toAbsolutePath()}""""
            reqThrows("ingestSpan must reject op-hijack payload") {
                db.ingestSpan(ingestHijack)
            }
            req(!Files.exists(pwnIngest), "ingestSpan op-hijack must not create $pwnIngest")

            val deltaHijack = """{"ok":true},"op":"save_file","path":"${pwnDelta.toAbsolutePath()}""""
            reqThrows("applySyncDelta must reject op-hijack payload") {
                db.applySyncDelta(deltaHijack)
            }
            req(!Files.exists(pwnDelta), "applySyncDelta op-hijack must not create $pwnDelta")

            // Verify valid span ingestion still works via nativeIngestSpan.
            val validSpan = """{"trace_id":"0123456789abcdef0123456789abcdef","name":"kt_span","kind":"LLM"}"""
            val ingRes = db.ingestSpan(validSpan)
            req(ingRes.isNotBlank(), "valid ingestSpan must return JSON response")
        }

        // 2. NaN and Infinity floats/doubles must throw TrajectEdgeException.
        TrajectEdge.open().use { db ->
            for (badFloat in floatArrayOf(Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY)) {
                reqThrows("vectorAdd must reject $badFloat") {
                    db.vectorAdd("v1", floatArrayOf(1.0f, badFloat))
                }
                reqThrows("vectorSearch must reject $badFloat") {
                    db.vectorSearch(floatArrayOf(badFloat, 1.0f))
                }
                reqThrows("hybridSearch must reject $badFloat") {
                    db.hybridSearch("hello", vector = floatArrayOf(badFloat, 0.5f))
                }
                reqThrows("remember importance must reject $badFloat") {
                    db.remember("m1", "u1", "fact", importance = badFloat)
                }
                reqThrows("remember embedding must reject $badFloat") {
                    db.remember("m2", "u1", "fact", embedding = floatArrayOf(badFloat, 0.2f))
                }
                reqThrows("recall vector must reject $badFloat") {
                    db.recall("u1", "fact", vector = floatArrayOf(badFloat, 0.2f))
                }
            }

            db.flightRecorderInit()
            for (badDouble in doubleArrayOf(Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY)) {
                reqThrows("recordTelemetryFrame metrics must reject $badDouble") {
                    db.recordTelemetryFrame(
                        timestampMs = 1_700_000_000_000L,
                        modality = "imu",
                        payloadText = "ok",
                        metrics = mapOf("accel_z" to badDouble),
                    )
                }
            }
        }

        // 3. openEncrypted takes a raw ByteArray key and persists across reopen.
        val encPath = tmpDir.resolve("enc_store.tedge").toAbsolutePath().toString()
        val key = ByteArray(32) { i -> (i + 1).toByte() }
        val wrongKey = ByteArray(32) { i -> (i + 2).toByte() }
        TrajectEdge.openEncrypted(encPath, key).use { db ->
            req(db.isEncrypted(), "openEncrypted store must report isEncrypted() == true")
            db.ingestSpan("""{"trace_id":"aabbccddeeff00112233445566778899","name":"enc_span","kind":"LLM"}""")
            db.flushWal()
        }
        reqThrows("openEncrypted with wrong ByteArray key must fail") {
            TrajectEdge.openEncrypted(encPath, wrongKey).close()
        }
        TrajectEdge.openEncrypted(encPath, key).use { db ->
            req(db.isEncrypted(), "reopened encrypted store must report isEncrypted() == true")
            val q = db.querySql("SELECT name FROM spans")
            req(q.contains("enc_span"), "reopened encrypted store must contain enc_span, got: $q")
        }

        // 4. Snapshot + vector search round-trip exercises pure-Kotlin JSON parser and Base64.
        TrajectEdge.open().use { db ->
            db.vectorAdd("doc1", floatArrayOf(1.0f, 0.0f, 0.0f, 0.0f), text = "alpha")
            db.vectorAdd("doc2", floatArrayOf(0.0f, 1.0f, 0.0f, 0.0f), text = "beta")
            val hits = db.vectorSearch(floatArrayOf(1.0f, 0.0f, 0.0f, 0.0f), topK = 2)
            req(hits.isNotEmpty() && hits.first().id == "doc1", "expected doc1 top hit, got: $hits")

            val snap = db.saveSnapshot()
            req(snap.isNotEmpty(), "saveSnapshot must be non-empty")
            TrajectEdge.loadSnapshot(snap).use { restored ->
                val summary = restored.prollyRoot()
                req(summary.rootHash.isNotBlank(), "prollyRoot hash must be non-blank")
            }
        }

        // 5. EncryptionConfig.toString() must redact all secret fields.
        val rawSecret = ByteArray(32) { i -> (0x41 + i).toByte() }
        val saltSecret = ByteArray(16) { i -> (0x61 + i).toByte() }
        val hexSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val passSecret = "correct-horse-battery-staple-secret"
        val cfgStr = EncryptionConfig(
            keyBytes = rawSecret,
            keyHex = hexSecret,
            passphrase = passSecret,
            salt = saltSecret,
        ).toString()
        req(!cfgStr.contains(hexSecret), "EncryptionConfig.toString() must not include keyHex")
        req(!cfgStr.contains(passSecret), "EncryptionConfig.toString() must not include passphrase")
        req(!cfgStr.contains("65, 66, 67"), "EncryptionConfig.toString() must not include keyBytes")
        req(!cfgStr.contains("97, 98, 99"), "EncryptionConfig.toString() must not include salt")
        req(cfgStr.contains("[REDACTED]"), "EncryptionConfig.toString() must show redacted placeholder")

        // 6. setEncryptionKeyHex must reject 32-byte ASCII/short-hex and non-hex strings.
        val keyHexPath = tmpDir.resolve("key_hex_check.tedge").toAbsolutePath().toString()
        TrajectEdge.openPersistent(keyHexPath).use { db ->
            reqThrows("setEncryptionKeyHex must reject 32-char hex string") {
                db.setEncryptionKeyHex("00112233445566778899aabbccddeeff")
            }
            reqThrows("setEncryptionKeyHex must reject 32-byte ASCII string") {
                db.setEncryptionKeyHex("this-is-32-ascii-bytes-not-a-key")
            }
            reqThrows("setEncryptionKeyHex must reject 64-char non-hex string") {
                db.setEncryptionKeyHex("z".repeat(64))
            }
            reqThrows("applyEncryption(keyHex) must reject 32-char hex string") {
                db.applyEncryption(EncryptionConfig(keyHex = "00112233445566778899aabbccddeeff"))
            }
            req(!db.isEncrypted(), "rejected keyHex calls must leave database unencrypted")
            db.setEncryptionKeyHex(hexSecret)
            req(db.isEncrypted(), "valid 64-char hex key must enable encryption")
        }
        TrajectEdge.openPersistent(keyHexPath, keyHex = hexSecret).use { db ->
            req(db.isEncrypted(), "reopening with same 64-char hex key must succeed")
        }

        // 7. pollUploadClip()/pollUploadClips() default budget and small-budget escalation deliver >1 MiB clips.
        val clipPath = tmpDir.resolve("large_clip.tedge").toAbsolutePath().toString()
        TrajectEdge.openPersistent(clipPath).use { db ->
            db.flightRecorderInit(FlightRecorderConfig(maxRingBytes = 64L * 1024L * 1024L, maxRingDurationMs = 60_000L))
            val policyJson =
                """{"policy_id":"cam-p0","version":1,"fleet_id":"fleet-kt","vehicle_or_node_id":"node-kt-1",""" +
                    """"max_ring_bytes":67108864,"max_ring_duration_ms":60000,"rules":[""" +
                    """{"rule_id":"hard_brake","priority":0,"pre_trigger_ms":5000,"post_trigger_ms":2000,""" +
                    """"cooldown_ms":100,"max_clips_per_hour":60,""" +
                    """"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]}"""
            db.installSignedPolicy(policyJson)
            val rng = java.util.Random(42L)
            for (i in 0 until 8) {
                val frame = ByteArray(256 * 1024)
                rng.nextBytes(frame)
                db.recordTelemetryFrame(
                    timestampMs = 1_000L + i * 100L,
                    modality = "camera:0",
                    payloadBytes = frame,
                    metrics = if (i == 6) mapOf("steering_torque_nm" to 8.0) else emptyMap(),
                )
            }
            db.flushFlightClips()
            val clipDefault = db.pollUploadClip()
            req(clipDefault != null && clipDefault.sealedBytesLen > 1_048_576, "default pollUploadClip() must deliver >1 MiB clip")
            req(db.nackUploadClip(clipDefault!!.clipId), "nack must re-enqueue clip")
            val clipEscalated = db.pollUploadClip(1_048_576L)
            req(
                clipEscalated != null && clipEscalated.clipId == clipDefault.clipId,
                "pollUploadClip(1 MiB) must escalate budget to deliver oversized queued clip"
            )
            req(db.ackUploadClip(clipEscalated!!.clipId), "ack must clear clip")
            req(db.pollUploadClip() == null, "empty queue must return null")
        }

        // 8. Negative validFromMs / asOfMs must be rejected loudly instead of defaulting.
        TrajectEdge.open().use { db ->
            db.remember("m1", "u1", "lives in Pune", validFromMs = 1_700_000_000_000L)
            reqThrows("remember must reject negative validFromMs") {
                db.remember("m2", "u1", "born in Delhi", validFromMs = -283_996_800_000L)
            }
            reqThrows("recall must reject negative asOfMs") {
                db.recall("u1", asOfMs = -157_766_400_000L)
            }
            val recallOk = db.recall("u1", asOfMs = 1_700_000_000_000L)
            req(recallOk.contains("lives in Pune"), "non-negative asOfMs must still recall valid memory")
        }

        // 9. Oversized P0 clip must be delivered ahead of a smaller P2 clip even under a 1 MiB budget.
        val prioPath = tmpDir.resolve("prio_oversized_p0.tedge").toAbsolutePath().toString()
        TrajectEdge.openPersistent(prioPath).use { db ->
            db.flightRecorderInit(FlightRecorderConfig(maxRingBytes = 64L * 1024L * 1024L, maxRingDurationMs = 60_000L))
            val policyJson =
                """{"policy_id":"prio-kt-order","version":1,"fleet_id":"fleet-kt","vehicle_or_node_id":"node-kt-order",""" +
                    """"max_ring_bytes":67108864,"max_ring_duration_ms":60000,"compress_clips":false,"rules":[""" +
                    """{"rule_id":"p0_override","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,""" +
                    """"cooldown_ms":100,"max_clips_per_hour":60,""" +
                    """"condition":{"type":"human_steering_override","min_torque_nm":4.0}},""" +
                    """{"rule_id":"p2_minor","priority":2,"pre_trigger_ms":1000,"post_trigger_ms":500,""" +
                    """"cooldown_ms":100,"max_clips_per_hour":60,""" +
                    """"condition":{"type":"metric_threshold","metric":"minor","op":">","value":0.5}}]}"""
            db.installSignedPolicy(policyJson)
            // Small P2 clip sealed first
            db.recordTelemetryFrame(
                timestampMs = 1_000L,
                modality = "imu",
                payloadText = "small_p2",
                metrics = mapOf("minor" to 1.0),
            )
            db.flushFlightClips()
            // Oversized (>1.5 MiB) P0 clip sealed second
            val rng = java.util.Random(99L)
            for (i in 0 until 6) {
                val frame = ByteArray(300 * 1024)
                rng.nextBytes(frame)
                db.recordTelemetryFrame(
                    timestampMs = 10_000L + i * 100L,
                    modality = "camera:0",
                    payloadBytes = frame,
                    metrics = if (i == 5) mapOf("steering_torque_nm" to 9.0) else emptyMap(),
                )
            }
            db.flushFlightClips()
            val first = db.pollUploadClip(1_048_576L)
            req(
                first != null && first.priority == 0 && first.sealedBytesLen > 1_048_576,
                "oversized P0 clip must be delivered before smaller P2 clip"
            )
            req(db.ackUploadClip(first!!.clipId), "ack oversized P0")
            val second = db.pollUploadClip(1_048_576L)
            req(second != null && second.priority == 2, "smaller P2 clip must follow P0")
            req(db.ackUploadClip(second!!.clipId), "ack P2")

            // The same with P2 clips of every size in front of the P0 clip, sealed before and after it.
            var ts = 100_000L
            val seal = { kib: Int, urgent: Boolean ->
                ts += 100_000L
                val frame = ByteArray(kib * 1024)
                rng.nextBytes(frame)
                db.recordTelemetryFrame(
                    timestampMs = ts,
                    modality = "camera:0",
                    payloadBytes = frame,
                    metrics = if (urgent) mapOf("steering_torque_nm" to 9.0) else mapOf("minor" to 1.0),
                )
                db.flushFlightClips()
            }
            for (kib in listOf(300, 1536, 300, 300, 300)) seal(kib, false)
            seal(5 * 1024, true)
            for (kib in listOf(300, 2560, 300)) seal(kib, false)
            val order = generateSequence { db.pollUploadClip(1_048_576L) }
                .onEach { req(db.ackUploadClip(it.clipId), "ack mixed clip") }
                .map { it.priority }
                .toList()
            req(order == listOf(0) + List(8) { 2 }, "oversized P0 clip must precede P2 clips of any size: $order")
        }
    } finally {
        deleteTree(tmpDir)
    }

    println("KOTLIN_JNI_E2E_OK")
}
