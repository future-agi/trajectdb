# Voice AI, BotX / Robotics, Multimodal & Wide-Attribute Telemetry

TrajectDB is built from first principles for the next 10 years of embodied, real-time voice, computer-use, and high-dimensional AI agents—not just text chat completions.

---

## 1. Real-Time Voice AI Telemetry (`voice_sessions`, `voice_turns`, `media_tracks`)

Voice agents (cascaded STT → LLM → TTS pipelines like LiveKit/Pipecat OR native Speech-to-Speech models like GPT-4o Realtime / Gemini Live) fail in ways text trace tools cannot see: VAD endpointing lag, barge-in collisions, ASR misfires, jitter spikes, and silence waste.

### What TrajectDB Stores & Computes Natively
- **Full Voice Waterfall Latency Breakdown (`POST /api/v1/voice/turns`):**
  - Captures exact timestamps for user speech start/end, VAD silence trigger, ASR final token, LLM TTFT, TTS TTFB, and first audio frame played (`v2v_latency_ms`).
  - Automatic diagnostic analyzer (`GET /api/v1/voice/analyze/<session_or_trace_id>`) surfaces **P50/P95 voice-to-voice latency and average latency per stage**, barge-in rate, dead-air gaps, and bottleneck stage attribution.
- **Native PCM16 Audio Track Codec (`POST /api/v1/media/tracks` & `/chunks`):**
  - Built-in DSP computes RMS energy, zero-crossing rate, and energy-VAD speech ratio and speech segments on ingest.
  - **Delta + DTX (Discontinuous Transmission) Silence Compression** shrinks raw PCM16 conversational audio drastically while preserving bit-exact reconstruction.
  - Instant sub-second audio slicing (`GET /api/v1/media/tracks/<id>/slice?start_ms=1200&end_ms=3400&format=wav`) exports valid `.wav` clips directly for human evals or RL audio reward models!
- **Zero-SDK Voice OTLP Auto-Enrichment (`POST /v1/traces`):**
  - Spans arriving from LiveKit, Pipecat, Deepgram, ElevenLabs, or custom OTel tracers automatically map `voice.session_id`, `livekit.room.sid`, `rtc.room_id`, `voice.caller_id`, `voice.asr.model`, `voice.tts.model`, `voice.transcript.agent`, and preserve **all** custom `voice.*` / `rtc.*` attributes as shredded columnar subcolumns.

In `--stateless-s3` mode, voice sessions and voice turns live in local scratch and do not survive a restart; see [record durability](architecture/durability.md#records).

---

## 2. BotX & Physical Robotics Telemetry (`sensor_frames`, `plans`)

Physical agents and humanoid/manipulator robots (BotX, LeRobot, ROS2, VLA policies) stream high-frequency proprioception, multi-camera observations, action chunks, and long-horizon task plans alongside LLM/VLA reasoning traces.

### First-Class Robotics Primitives
- **High-Frequency Kinematics & Action Frames (`POST /api/v1/robotics/frames`):**
  - Stores timestamped `joint_positions`, `joint_velocities`, `joint_torques`, `ee_pose` (end-effector SE(3) pose `[x, y, z, qx, qy, qz, qw]`), `action_chunk`, `modal_blob_refs` (camera, LiDAR, tactile and audio blob hashes), `embodiment_id`, and `episode_id` linked directly to the parent `trace_id`.
- **Unified Multimodal Synchronization (`GET /api/v1/multimodal/sync/<trace_id>?start_ms=...&end_ms=...`):**
  - Joins camera video frames, microphone audio chunks, robot joint kinematics, computer-use clicks, and LLM/VLA decision spans along a single nanosecond timeline.
- **Zero-SDK BotX / LeRobot OTLP Mapping (`POST /v1/traces`):**
  - Automatically promotes `botx.embodiment_id`, `botx.robot_id`, `robot.serial`, `lerobot.robot_type` → `embodiment_id`; `botx.policy.version`, `robot.policy.version` → `generation_id`; `botx.episode_id`, `lerobot.episode_id` → `rollout_group_id`; and `botx.action.name` / `robot.action.name` → `tool_name` so **ATQL trajectory pattern queries** work natively across physical action sequences:
    <!-- illustrative -->
    ```sql
    SELECT trace_id, agent_name, cost_usd
    FROM traces
    WHERE TRAJECTORY 'TOOL(grasp_cup, ERROR) >> TOOL(re_align) >> TOOL(grasp_cup, OK)';
    ```

In `--stateless-s3` mode, sensor frames and plans live in local scratch and do not survive a restart; see [record durability](architecture/durability.md#records).

---

## 3. Computer-Use & Video Agents (`media`, `computer_use`)

- **Screenshot & Video Stream Compression:** Consecutive desktop/browser frames are compressed via **XOR delta encoding + perceptual dHash** so static UI regions consume near-zero storage while preserving exact pixel playback.
- **Linked Action Streams (`POST /api/v1/computer-use`):** Records mouse coordinates, clicks, keystrokes, DOM selectors, and window titles cross-linked to before/after screenshot media IDs (`before_media_id` / `after_media_id`).

---

## 4. Handling 1,000 to 10,000+ Attributes per Trace

Large AI platforms attach massive feature vectors, A/B flags, safety classifier scores, hardware telemetry, and guardrail metadata onto every span.

**Best Practices for Wide-Attribute Telemetry:**
1. **Emit flat dotted keys** (`voice.vad.threshold`, `botx.motor.temp_c`, `guardrail.pii.score`, `tenant.tier`) via OTLP `/v1/traces` OR `/api/v1/spans`.
2. **No schema migrations required:** `AttrStore` automatically infers per-key types (`Int64`, `Float64`, `Bool`, `String`) and shreds each key into an independent compressed subcolumn inside `.tseg` (up to 2,048 keys per segment; further keys share 64 hashed `TB64` overflow buckets). Keep each span under 4,096 attribute leaves. A span over the limit makes its segment's attribute index incomplete, and attribute queries then decode full rows (see [attribute index coverage](guides/best-practices.md#attribute-index-coverage)).
3. **Fast multi-level analytics across all 4 scopes:**
   - **Span level:** `SELECT attributes->'botx.site' AS site, P95(duration_ms) FROM spans WHERE attributes->'voice.barge_in' = true GROUP BY attributes->'botx.site'`
   - **Trace level:** `SELECT trace_id, agent_name, error_count, cost_usd FROM traces WHERE trace_id IN (SELECT trace_id FROM spans WHERE embodiment_id = 'botx-arm-07')`
   - **Conversation level:** `SELECT conversation_id, trace_count, cost_usd FROM conversations ORDER BY cost_usd DESC LIMIT 20`
   - **User / Operator level:** `SELECT user_id, trace_count, total_tokens FROM users ORDER BY total_tokens DESC LIMIT 50`
