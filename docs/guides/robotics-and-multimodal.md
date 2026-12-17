# Robotics, Voice & Multimodal Agents

TrajectDB treats **embodied robotics kinematics**, **real-time WebRTC/LiveKit voice pipelines**, **lossless camera/UI visual frames**, and **high-dimensional vector embeddings** as first-class native modalities — aligned by nanosecond timestamps and unified under SQL, Arrow Flight, Parquet v2, Iceberg v2, and LeRobot v3 export.

Choose the record that answers your query. Sensor frames describe a step in an episode. Spans record work and cost. Voice turns describe speech latency. Use a common trace ID to associate these records.

**Avoid `--stateless-s3` if frames, plans or turns must survive restart.** The [record durability table](../architecture/durability.md#records) explains which acknowledgements depend on process-local files.

---

## 1. Robotics: LeRobot v3.0, DROID & Open X-Embodiment

TrajectDB supports a **dual-schema robotics architecture** (verified end-to-end on real **LeRobot v3.0 `lerobot/droid_1.0.1`** Franka Panda 7-DoF trajectories):

<!-- illustrative -->
```mermaid
flowchart LR
    Robot["Robot Fleet / LeRobot v3 / OXE\n15-50 Hz Control Loop\nJoints, SE(3) Pose, Actions, RGB-D"] --> Native["POST /api/v1/robotics/frames\nNative SensorFrame LSM (sensor_frames)\n+ POST /api/v1/robotics/plans"]
    Robot --> Columnar["POST /api/v1/spans/batch\nColumnar .tseg Segments (spans)\nALP / Chimp128 Kinematics + payload_trigram_bloom"]
    Robot --> Media["POST /api/v1/media\nLossless YCoCg-R + Paeth + Temporal Delta\nFastCDC + BLAKE3 Dedup"]

    Native --> Export["GET /api/v1/robotics/episodes/<id>/lerobot\nSQL: EXPORT LEROBOT '<episode_id>'"]
    Columnar --> Analytics["Fleet SQL Analytics\nWIDTH_BUCKET, HLL++, P95, CONTAINS, CLUSTER"]
```

### A. Native `SensorFrame` Ingestion (`POST /api/v1/robotics/frames`)

Use `sensor_frames` for structured episode playback, VLA action-chunk inspection, hardware safety interlocks, and one-call **LeRobot v3 / RLDS export**. The [frame fields](https://github.com/future-agi/trajectdb/blob/main/src/robotics/mod.rs) are shown below:

<!-- illustrative -->
```bash
curl -s -X POST http://127.0.0.1:4318/api/v1/robotics/frames \
  -H 'Content-Type: application/json' \
  -d '{
    "frame_id": "droid_104_0015",
    "embodiment_id": "franka_panda_droid",
    "episode_id": "droid_ep_104",
    "trace_id": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
    "step_index": 15,
    "timestamp_ns": 1700000001000000000,
    "control_hz": 15.0,
    "joint_positions": [0.14, -0.52, 0.04, -2.08, 0.09, 1.62, 0.81],
    "joint_velocities": [0.02, -0.01, 0.0, 0.03, 0.01, -0.02, 0.0],
    "joint_torques": [1.1, 4.3, 0.8, 2.9, 0.4, 1.2, 0.2],
    "ee_pose": [0.415, -0.108, 0.312, 0.0, 1.0, 0.0, 0.0],
    "action_chunk": [0.420, -0.105, 0.310, 0.0, 1.0, 0.0, 0.0, 0.0],
    "modal_blob_refs": {
      "wrist_rgb": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "task_instruction": "Put the cup on the windowsill",
    "vla_latency_ms": 24.5,
    "safety_interlock_triggered": false,
    "battery_pct": 91.0,
    "thermal_c": 41.5,
    "reward": 1.0,
    "is_terminal": true,
    "attributes": {
      "building": "PennPAL lab",
      "collector_id": "ah6fcd56",
      "gripper_pos": 0.01,
      "is_episode_successful": true
    }
  }'
```

Query `sensor_frames` directly with SQL:

<!-- illustrative -->
```sql
SELECT episode_id, embodiment_id, COUNT(*) AS frames,
       MAX(vla_latency_ms) AS max_vla_ms,
       SUM(CASE WHEN safety_interlock THEN 1 ELSE 0 END) AS interlocks
FROM sensor_frames
GROUP BY episode_id, embodiment_id
ORDER BY frames DESC;
```

### Store a frame and its span {#frame}

Use a fresh, disposable local database. Run the shell commands first, then execute the SQL statements in order.

!!! danger "Local demonstration only"
    These examples assume an isolated, unauthenticated loopback server. Any local caller has administrator privileges. Configure credentials and TLS before using a shared deployment.

<!-- test -->
```bash
curl -q -fsS "http://127.0.0.1:${TRAJECTDB_PORT:-4318}/api/v1/robotics/frames" \
  -H 'Content-Type: application/json' \
  -d '{"trace_id":"aa112233445566778899aabbccddeeff","frame_id":"sample-frame","embodiment_id":"arm-west","episode_id":"demo","joint_positions":[0.4,-0.2],"vla_latency_ms":7.5}'
curl -q -fsS "http://127.0.0.1:${TRAJECTDB_PORT:-4318}/api/v1/spans" \
  -H 'Content-Type: application/json' \
  -d '{"trace_id":"aa112233445566778899aabbccddeeff","span_id":"1234567890abcdef","name":"move","embodiment_id":"arm-west","conversation_id":"sample","cost_usd":0.25,"attributes":{"botx.site":"west"}}'
```

For playback, include `timestamp_ns`, `step_index`, `control_hz` and the applicable measurements, such as `joint_torques`, `ee_pose` or `action_chunk`.

### B. Native LeRobot v3 Export (HTTP & SQL)

Export any episode directly into LeRobot v3 / RLDS JSON bundle format (`format: "lerobot_rlds_v3"`). Both forms require administrator access:

<!-- illustrative -->
```bash
# HTTP REST endpoint
curl -s http://127.0.0.1:4318/api/v1/robotics/episodes/droid_ep_104/lerobot
```

<!-- illustrative -->
```sql
-- Equivalent ATQL SQL statement
EXPORT LEROBOT 'droid_ep_104';
```

### C. Fleet-Scale Columnar Robotics Telemetry (`POST /api/v1/spans/batch`)

For millions of control frames, write frames to columnar `spans` with shredded kinematics attributes (`ee_x`, `ee_y`, `ee_z`, `j0`..`j6`, `gripper_pos`, `reward`, `building`) and natural-language instructions in `output_text`:

<!-- illustrative -->
```sql
-- Lab-by-lab fleet success rate across real DROID frames
SELECT
    model AS lab_building,
    COUNT(*) AS total_frames,
    COUNT(DISTINCT session_id) AS episodes,
    COUNT(DISTINCT user_id) AS teleoperators,
    COUNT_IF(status = 'OK') * 1.0 / COUNT(*) AS success_rate
FROM spans
WHERE embodiment_id = 'franka_panda_droid'
GROUP BY model
ORDER BY total_frames DESC;

-- 3D workspace + gripper filter accelerated by ALP float subcolumns & SIMD
SELECT session_id, step_index, output_text,
       attributes->'ee_z' AS z_height,
       attributes->'gripper_pos' AS gripper
FROM spans
WHERE attributes->'ee_z' > 0.30
  AND attributes->'gripper_pos' > 0.50
ORDER BY start_ns DESC
LIMIT 50;

-- Natural-language instruction search pruned by payload_trigram_bloom
SELECT session_id, step_index, model AS lab, output_text
FROM spans
WHERE CONTAINS(output_text, 'windowsill')
LIMIT 50;
```

Hierarchical multi-step robot task plans can also be stored via `POST /api/v1/robotics/plans` and queried via `SELECT ... FROM plans`.

### Query frames, spans and rollups {#rollups}

Filter `embodiment_id` on `spans` or `sensor_frames`. The `traces` rollup exposes `cost_usd`. The `conversations` rollup exposes `trace_count` and `cost_usd`. The [example test](https://github.com/future-agi/trajectdb/blob/main/scripts/test_architecture_docs.py) checks actual values, because an unknown field can produce a null result.

<!-- test -->
```sql
SELECT episode_id, embodiment_id, COUNT(*) AS frames, MAX(vla_latency_ms) AS max_vla_ms
FROM sensor_frames GROUP BY episode_id, embodiment_id;

SELECT trace_id, embodiment_id, cost_usd, attributes->'botx.site' AS site
FROM spans WHERE embodiment_id = 'arm-west';

SELECT trace_id, cost_usd FROM traces
WHERE trace_id = 'aa112233445566778899aabbccddeeff';

SELECT conversation_id, trace_count, cost_usd FROM conversations
WHERE conversation_id = 'sample';
```

---

## 2. Real-Time Voice AI & LiveKit Turn-Taking Telemetry

TrajectDB natively models conversational voice pipelines (`CASCADED`, `SPEECH_TO_SPEECH`, and `HYBRID` across `livekit`, `pipecat`, `webrtc`, `sip`, `pstn`, and `websocket`).

### Voice Latency Waterfall & Barge-In Model

<!-- illustrative -->
```mermaid
flowchart LR
    U["User End of Speech"] -->|vad_eou_ms| EOU["VAD / EOU\nTurn Detection"]
    EOU -->|stt_latency_ms| STT["STT / ASR\nTranscript + Words"]
    STT -->|llm_ttft_ms| LLM["LLM First Token\nTTFT"]
    LLM -->|tts_ttfb_ms| TTS["TTS First Audio\nTTFB"]
    TTS --> Play["Audible Playback\nTotal = v2v_latency_ms"]
    Play -.->|User Interrupts| Barge["Barge-In Telemetry\ninterrupted | false_interruption\noverlap_ms | unspoken_tail_chars"]
```

- **Register sessions:** `POST /api/v1/voice/sessions` (`GET /api/v1/voice/sessions`)
- **Log turns (with word-level millisecond alignments):** `POST /api/v1/voice/turns` (`GET /api/v1/voice/turns?session_id=...`)
- **Automated diagnostics (admin only):** `ANALYZE VOICE '<session_or_trace_id>'` (or `client.analyze_voice(id)` in Python, `GET /api/v1/voice/analyze/{id}` over HTTP) flags high V2V latency spikes, dead-air gaps, excessive barge-ins, false interruptions, and degraded WebRTC jitter/packet loss.

<!-- illustrative -->
```sql
-- Compare Voice-to-Voice (V2V) P95 latency & interruption rate by LLM + TTS stack
SELECT
    vs.transport,
    vs.llm_model,
    vs.tts_provider,
    COUNT(*) AS turns,
    P50(vt.v2v_latency_ms) AS p50_v2v_ms,
    P95(vt.v2v_latency_ms) AS p95_v2v_ms,
    AVG(vt.vad_eou_ms) AS avg_eou_ms,
    AVG(vt.llm_ttft_ms) AS avg_ttft_ms,
    COUNT_IF(vt.interrupted = true) * 1.0 / COUNT(*) AS barge_in_rate,
    AVG(vt.unspoken_tail_chars) AS avg_wasted_chars
FROM voice_turns vt
JOIN voice_sessions vs ON vt.session_id = vs.session_id
GROUP BY vs.transport, vs.llm_model, vs.tts_provider
ORDER BY p95_v2v_ms ASC;
```

> **LiveKit EOT Benchmark Mapping:** The ungated public `livekit/eot-bench-data` Parquet dataset (`14,684` real voice turns across 14 languages) maps cleanly to `POST /api/v1/voice/turns` (`words[{word, start_ms, end_ms}]`, `silence_spans`, `duration`, `language`, and `messages`).

### Voice and media {#voice}

Send session metadata to `POST /api/v1/voice/sessions` and turn timing to `POST /api/v1/voice/turns`. This example measures voice-to-voice latency per session using ordinary SQL.

<!-- test -->
```bash
curl -q -fsS "http://127.0.0.1:${TRAJECTDB_PORT:-4318}/api/v1/voice/turns" \
  -H 'Content-Type: application/json' \
  -d '{"trace_id":"aa112233445566778899aabbccddeeff","turn_id":"hello","session_id":"dialog","spoken_text":"hello","v2v_latency_ms":216}'
```

<!-- test -->
```sql
SELECT session_id, COUNT(*) AS turns, MAX(v2v_latency_ms) AS max_voice_ms
FROM voice_turns GROUP BY session_id;
```

**Admin only.** `ANALYZE VOICE` and `SYNC MULTIMODAL` provide diagnostics and timeline alignment. Their [HTTP counterparts](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) are `GET /api/v1/voice/analyze/{id}` and `GET /api/v1/multimodal/sync/{trace_id}`. Direct media-track reads, including slice downloads, also require admin access. For scoped reads, query permitted columns with row-level security on each source table.

---

## 3. Lossless Camera Frames, Screenshots, Blobs & Synchronized Media Tracks

TrajectDB stores visual, depth, and binary artifacts **100% bit-exact losslessly** without JPEG/MP4 re-encoding degradation — wired directly into RBAC-protected, `Idempotency-Key`-deduped HTTP APIs:

- **Raw Lossless Images (`POST /api/v1/media/image` & `GET /api/v1/media/image/{hash}`):** Supports `gray8`, `gray16` (16-bit depth maps), `rgb8`, and `rgba8` (up to `16 MP` / `32 MiB` per upload). Encodes **`TI01`** keyframes with the bit-exact **`YCoCg-R` Reversible Color Transform** + per-row adaptive **PNG Spatial Predictors (`None`/`Sub`/`Up`/`Average`/`Paeth`)** + **`compress_adaptive`** with the store's compression profile (`Raw`/`Rle`/`Lz4Fast`/`Zstd` level 3 under the default `Balanced`; see the [lossless compression profiles](../architecture/lossless-compression.md)).
- **Lossless Temporal Frame-Delta Chains (`FD01` / `TD01`, max chain depth `32`):** Pass `"prev_frame_hash"` from the prior robot camera frame or browser screenshot. TrajectDB compares byte-subtraction vs. XOR residuals against a fresh `TI01` keyframe, stores the strictly smaller representation, and reconstructs bit-exact pixels iteratively (cycle-proof, max depth `32`) on `GET /api/v1/media/image/{hash}`. Retain the referenced frames when exporting a chain.
- **FastCDC Deduplicated Multimodal Blobs (`POST /api/v1/blobs` & `GET /api/v1/blobs/{hash}[?raw=1]`):** Chunks uploads (`<= 32 MiB`, read cap `<= 64 MiB`) into shift-invariant `FM01` manifests (`4 KiB`–`64 KiB` FastCDC chunks) deduplicated via BLAKE3, with **magic-byte passthrough** (`Raw` + CRC32C) for already-compressed JPEG/PNG/WebP/MP4/FLAC/Opus/PDF/Zstd/Parquet payloads.

### Example: Lossless Wrist-Camera Keyframe + Temporal Delta + FastCDC Blob

<!-- illustrative -->
```bash
# 1. Store keyframe (256x256 RGBA raw pixels -> TI01 YCoCg-R + per-row PNG predictor + compress_adaptive; Balanced: Raw/Rle/Lz4Fast/Zstd-3)
FRAME0_B64=$(base64 < wrist_frame_000.rgba | tr -d '\n')
RESP0=$(curl -s -X POST http://127.0.0.1:4318/api/v1/media/image \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: cam-ep104-frame-000' \
  -d "{\"width\":256,\"height\":256,\"pixel_format\":\"rgba8\",\"pixels_b64\":\"${FRAME0_B64}\"}")
H0=$(echo "$RESP0" | jq -r '.media_hash')

# 2. Store next frame as lossless temporal delta (FD01/TD01, auto-falls back to TI01 if smaller)
FRAME1_B64=$(base64 < wrist_frame_001.rgba | tr -d '\n')
curl -s -X POST http://127.0.0.1:4318/api/v1/media/image \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: cam-ep104-frame-001' \
  -d "{\"width\":256,\"height\":256,\"pixel_format\":\"rgba8\",\"pixels_b64\":\"${FRAME1_B64}\",\"prev_frame_hash\":\"${H0}\"}"

# 3. Reconstruct bit-exact pixels (resolves FD01 delta chain automatically up to depth 32)
curl -s "http://127.0.0.1:4318/api/v1/media/image/${H0}"

# 4. Upload arbitrary multimodal blob (LiDAR / PDF / PNG -> FM01 FastCDC + magic-byte passthrough)
BLOB_B64=$(base64 < episode_lidar.bin | tr -d '\n')
BLOB_HASH=$(curl -s -X POST http://127.0.0.1:4318/api/v1/blobs \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: lidar-ep104-000' \
  -d "{\"data_b64\":\"${BLOB_B64}\"}" | jq -r '.blob_hash')

# Download exact raw bytes (?raw=1 returns application/octet-stream)
curl -s "http://127.0.0.1:4318/api/v1/blobs/${BLOB_HASH}?raw=1" -o restored_lidar.bin
```

### Continuous Media Tracks & Millisecond Audio Slicing

For continuous call recordings or robot camera feeds, create a `MediaTrack` (`POST /api/v1/media/tracks`), append compressed chunks (`PCM16` 20ms VAD+DTX+Delta-ZigZag or video XOR+dHash via `src/multimodal/stream.rs`), and synchronize audio + video + transcripts + spans over any millisecond window (admin only):

<!-- illustrative -->
```sql
-- Align spans, voice turns, computer-use actions, and media chunks between 12.0s and 18.5s
SYNC MULTIMODAL '11112222333344445555666677778888' FROM 12000 TO 18500;
```

In the Python SDK, `client.slice_audio_wav(track_id, start_ms=12000, end_ms=18500)` extracts an exact WAV clip directly around a hallucination or barge-in word timestamp.

### Media track metadata and quiet PCM16 {#media-track-metadata}

[Media routes](https://github.com/future-agi/trajectdb/blob/main/src/server/routes.rs) accept track metadata, chunks, images and blobs. A temporal image delta references an earlier frame. Retain that reference when exporting a chain. See [compression formats](../architecture/lossless-compression.md#formats) and [search](vector-and-hybrid-search.md).

Use `POST /api/v1/media/tracks` to create a track or to update its metadata. To update a track, send the same `track_id` with only the fields you want to change: `trace_id`, `session_id`, `user_id`, `track_name`, `modality`, `codec`, `sample_rate_hz`, `channels`, `width`, `height`, `fps`, `start_ns` or `attributes`. Fields you leave out keep their stored values. When you write through a coordinator, include the original `trace_id` and `start_ns`. The coordinator routes by `trace_id` and fills in missing values, so an update without them can reach a different shard or change the track's time origin.

Append recordings with `POST /api/v1/media/tracks/<track_id>/chunks`. The server maintains the chunk list, the keyframe state and the counters:

- A non-empty `chunks` list, or a `last_keyframe_hash` or `last_keyframe_dhash` value, returns HTTP 403 on both create and update. The server records an audit denial event.
- The server ignores client values for `total_duration_ms`, `raw_bytes_total`, `stored_bytes_total`, `compression_ratio`, `dedup_chunks`, `silence_chunks` and `delta_chunks`. A new track starts at zero.

A metadata update keeps the recorded chunks, the keyframe that the next append compares against, and the counters. This includes appends that run at the same time as the update. Replies to non-admin callers carry the metadata, report the counters as zero and omit the keyframe fields. Admins see the stored values, and `GET /api/v1/media/tracks` (admin only) lists tracks with their chunk references.

#### Quiet PCM16 recordings {#quiet-pcm16-recordings}

Track slices (`GET /api/v1/media/tracks/<track_id>/slice`) preserve quiet PCM16 audio samples and return decoded PCM with a WAV header (or base64 JSON chunks) up to the 64 MiB response limit.

Voice activity detection labels each chunk independently of storage. A chunk can have `is_silence=true` and still carry nonzero samples, which the writer stores in full. The track's `silence_chunks` counter counts only all-zero chunks.

| Input to the [media writer](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs) | Stored encoding |
| --- | --- |
| Every byte is zero, including any trailing byte | `SILENCE_DTX` with no stored blob |
| Nonzero audio made of complete little-endian samples | `PCM16_DELTA_DTX`. Only all-zero 20 ms frames use silence runs. |
| Nonzero data with an incomplete final sample | `RAW_LZ4` keeps the trailing byte for raw reads. |

The [round-trip tests](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra56_pcm16_lossless.rs) cover quiet chunks, quiet frames inside active audio, all-zero chunks and partial samples. Samples that an earlier writer replaced with zeros cannot be reconstructed from the stored track.

### Video track storage {#video-track-storage}

The video GOP store behind `POST /api/v1/robotics/video/ingest` keeps each complete encoded stream in RAM. At startup the database reads each persisted `.vgop` file in full, decrypts it when encryption at rest is enabled, and rebuilds the in-memory tracks and rig indexes. Plan for the resident streams and for the temporary read and decryption buffers used while each file loads.

The byte caps in [Limits](#limits) count raw stream bytes only. GOP indexes, rig indexes and slice working buffers use memory beyond those caps.

The eight-camera `bench_v110_video_spatial_4d` example times only the in-memory `MultiCamRigIndex::slice_all_fmp4` call on synthetic streams. It excludes engine ingestion, HTTP transport, disk reads and reopening a database. The harness validates the MP4 structure of each clip outside the timed call.

---

## 4. Vector Embeddings & Hybrid Search

TrajectDB separates **fast approximate search** from **exact lossless vector persistence**:

1. **Search Path (`src/storage/vector.rs`, `.thnsw` v3 `THN3`):** Multi-layer HNSW graph accelerated by **1-bit RaBitQ** (orthogonal two-round Walsh-Hadamard rotation `H·D2·H·D1·x` -> **32× smaller than `f32`**, 2-instruction `XOR+POPCNT` L2 shortlist) followed by **SQ8 SIMD reranking** (AVX2 / ARM NEON).
2. **Exact Lossless Persistence (`.thnsw` v3 `THN3` + `TV01` trailer):** Stores full-precision `f32` embeddings **100% bit-exact** via Byte-Stream Split + Bit-Shuffle + Chimp128 + `LzRans` (`src/codec/tensor.rs`, backwards-compatible with legacy `THNS` v1/v2) so training pipelines always recover identical IEEE-754 bit patterns (`-0.0` preserved) and monitor savings live via `vector_raw_bytes` / `vector_compressed_bytes` in `GET /api/v1/stats`.
3. **Hybrid Retrieval (`k = 60` Reciprocal Rank Fusion):** Combines lexical Okapi BM25 and HNSW similarity in a single query. For a text query, the vector side uses a lexical hash sketch of the text; it does not call a language model. Use `COSINE_DISTANCE` with a query vector from your embedding model for learned semantic similarity (see [vector and hybrid search](vector-and-hybrid-search.md)). `HYBRID SEARCH` and `POST /api/v1/search/hybrid` require administrator access:

<!-- illustrative -->
```bash
curl -s -X POST http://127.0.0.1:4318/api/v1/search/hybrid \
  -H 'Content-Type: application/json' \
  -d '{"query": "gripper collision near kitchen sink", "limit": 10}'
```

<!-- illustrative -->
```sql
HYBRID SEARCH 'gripper collision near kitchen sink' LIMIT 10;
```

## Limits {#limits}

Use flat dotted names such as `botx.site` for dynamic scalar attributes. [Per-segment path and bucket limits](../architecture/storage.md#layout) determine which keys receive a dedicated subcolumn. Avoid the [reserved version and deletion names](../getting-started/concepts.md#reserved-names).

**Video GOP store.** `POST /api/v1/robotics/video/ingest` and `TrajectDb::ingest_video_track` keep each track's complete raw video stream in process memory and also write it to a `.vgop` file under `<data>/video_gop/`. Slices are cut from that in-memory copy. Opening a database reads every `.vgop` file there in full back into memory; the tenant and process caps below are checked only at ingest, not while loading. Ingest fails with HTTP 413 (`DbError::PayloadTooLarge` in Rust) when it would take a tenant above 64 tracks or 128 MiB of raw video, or the whole process above 512 MiB of raw video across all tenants. A single track's raw stream may not exceed 64 MiB; over HTTP, a request body or decoded stream over 32 MiB is rejected first with HTTP 413. Slice output is limited to 32 MiB. No route deletes a track.

## Not supported

A trace rollup cannot identify the device for each individual step. Episode export returns JSON. It does not package the original camera recordings or create a complete training directory.
