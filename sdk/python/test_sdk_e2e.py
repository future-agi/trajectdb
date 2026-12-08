"""Live End-to-End Integration Test: Python SDK <-> Compiled Rust TrajectDB Server."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
from trajectdb import ReplayCassettePlayer, TorchTrajectoryDataset, TrajectClient


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> None:
    bin_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../../target/release/trajectdb")
    )
    if not os.path.exists(bin_path):
        bin_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../../target/debug/trajectdb")
        )
    assert os.path.exists(bin_path), f"trajectdb binary not found at {bin_path}"

    data_dir = tempfile.mkdtemp(prefix="trajectdb_py_e2e_")
    port = free_port()
    proc = subprocess.Popen(
        [bin_path, "serve", "--data", data_dir, "--bind", f"127.0.0.1:{port}", "--pii-redact"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        client = TrajectClient(f"http://127.0.0.1:{port}")
        for _ in range(50):
            try:
                if client.health().get("status") == "ok":
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("TrajectDB server failed to become healthy")

        # 1. Decorated agent + tool + growing LLM history
        @client.trace_tool("search_docs")
        def search_docs(q: str) -> str:
            return f"Found docs for {q}"

        captured_trace_id = None

        @client.trace_agent("PyDemoAgent", experiment_id="py_exp_1")
        def run_agent(task: str) -> str:
            nonlocal captured_trace_id
            msgs = [
                {"role": "system", "content": "You are a helpful coding assistant. " * 20},
                {"role": "user", "content": task},
            ]
            with client.span("chat_1", kind="LLM", model="claude-4-sonnet", input_messages=msgs) as sp:
                captured_trace_id = sp["trace_id"]
                sp["input_tokens"] = 1000
                sp["output_tokens"] = 120
                sp["output_text"] = "Calling search_docs for rate limit handling"
            obs = search_docs("rate limit 429")
            msgs.append({"role": "assistant", "content": "Calling search_docs"})
            msgs.append({"role": "tool", "content": obs})
            with client.span("chat_2", kind="LLM", model="claude-4-sonnet", input_messages=msgs) as sp:
                sp["input_tokens"] = 1250
                sp["cache_read_tokens"] = 1000
                sp["output_tokens"] = 150
                sp["output_text"] = "Use exponential backoff with jitter."
            return "Use exponential backoff with jitter."

        out = run_agent("How should we handle 429 errors? Contact alice@example.com")
        assert "backoff" in out
        assert captured_trace_id is not None

        # 2. Log mutable eval score via LSM overlay
        client.log_score(
            captured_trace_id,
            "correctness",
            True,
            source="HUMAN",
            rationale="Accurate advice",
            experiment_id="py_exp_1",
            dataset_item_id="py_item_1",
        )

        # 3. Verify OTLP/HTTP JSON ingest
        otlp_res = client.ingest_otlp_json(
            {
                "resourceSpans": [
                    {
                        "resource": {
                            "attributes": [
                                {"key": "service.name", "value": {"stringValue": "OtlpAgent"}}
                            ]
                        },
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                                        "spanId": "1112131415161718",
                                        "name": "chat gpt-4o",
                                        "startTimeUnixNano": "1700000000000000000",
                                        "endTimeUnixNano": "1700000000500000000",
                                        "attributes": [
                                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                            {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o"}},
                                            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "500"}},
                                            {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "100"}},
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        )
        assert otlp_res["acceptedSpans"] == 1

        client.flush()

        # 4. Query SQL + Tree + Prompt Cache + Replay + Dataset Promotion + Hybrid Search
        qres = client.query("SELECT trace_id, agent_name, span_count, cost_usd FROM traces")
        assert qres["row_count"] >= 2

        tree = client.trace_tree(captured_trace_id)
        assert tree["span_count"] == 4

        cache = client.prompt_cache_report(captured_trace_id)
        assert cache["turns_analyzed"] == 2
        assert cache["cache_bust_count"] == 0
        assert cache["overall_prefix_reuse_rate"] > 0.3

        plan = client.create_replay_plan(captured_trace_id, step=1)
        assert len(plan["reconstructed_messages"]) == 2
        # Verify PII was redacted in reconstructed prompt!
        assert "[REDACTED_EMAIL]" in plan["reconstructed_messages"][1]["content"]
        player = ReplayCassettePlayer(plan)
        assert "Found docs" in player.play_tool("search_docs")

        ds = client.promote_dataset("py_golden", [captured_trace_id], "E2E promoted")
        assert ds["version"] == 1 and ds["item_count"] == 1

        hits = client.hybrid_search("exponential backoff rate limit", limit=5)
        assert len(hits) >= 1

        # 5. Multimodal media upload/download + computer-use click + unified timeline + integrity scrub!
        shot = client.upload_media(
            captured_trace_id,
            b"PNG_PY_E2E_SCREENSHOT_BYTES",
            modality="SCREENSHOT",
            mime_type="image/png",
            asset_id="py_shot_1",
            caption="Dashboard screenshot",
        )
        assert client.download_media(shot["blob_hash"]) == b"PNG_PY_E2E_SCREENSHOT_BYTES"
        client.log_computer_action(
            {
                "action_id": "py_click_1",
                "trace_id": captured_trace_id,
                "action_type": "CLICK",
                "x": 320,
                "y": 180,
                "target_selector": "#deploy-btn",
                "before_media_id": "py_shot_1",
            }
        )
        timeline = client.trace_timeline(captured_trace_id)
        assert len(timeline) == 6, f"expected 4 spans + 1 shot + 1 click = 6, got {len(timeline)}"

        # 6. Voice AI session + turn waterfall + streaming PCM16 audio track + playable WAV slicing!
        client.log_voice_session(
            {
                "session_id": "py_call_1",
                "trace_id": captured_trace_id,
                "user_id": "py_user",
                "transport": "webrtc",
                "pipeline_arch": "CASCADED",
                "stt_provider": "deepgram-nova-3",
                "llm_model": "claude-4-sonnet",
                "tts_provider": "cartesia-sonic-2",
                "mos_score": 4.3,
            }
        )
        client.create_media_track(
            {
                "track_id": "py_audio_trk",
                "trace_id": captured_trace_id,
                "session_id": "py_call_1",
                "user_id": "py_user",
                "track_name": "agent_audio",
                "modality": "AUDIO",
                "codec": "pcm16",
                "sample_rate_hz": 16000,
                "channels": 1,
            }
        )
        # 500ms silence (0 stored bytes via SILENCE_DTX) + 500ms 440Hz tone
        import math, struct

        silence_pcm = b"\x00\x00" * 8000
        tone_pcm = b"".join(
            struct.pack("<h", int(12000 * math.sin(2.0 * math.pi * 440.0 * i / 16000.0)))
            for i in range(8000)
        )
        c0 = client.append_media_chunk("py_audio_trk", 0, 500, silence_pcm)
        c1 = client.append_media_chunk(
            "py_audio_trk", 500, 1000, tone_pcm, transcript="Your refund is processed."
        )
        assert c0["encoding"] == "SILENCE_DTX" and c0["stored_bytes"] == 0
        assert c1["encoding"] == "PCM16_DELTA_DTX" and c1["stored_bytes"] < len(tone_pcm)

        wav_slice = client.slice_audio_wav("py_audio_trk", 250, 750)
        assert wav_slice[:4] == b"RIFF" and wav_slice[8:12] == b"WAVE"
        assert len(wav_slice) == 44 + 16000  # exact 500ms at 16kHz mono PCM16!

        client.log_voice_turn(
            {
                "turn_id": "py_vt_1",
                "session_id": "py_call_1",
                "trace_id": captured_trace_id,
                "user_id": "py_user",
                "turn_index": 1,
                "speaker": "AGENT",
                "vad_eou_ms": 220.0,
                "stt_latency_ms": 140.0,
                "llm_ttft_ms": 380.0,
                "tts_ttfb_ms": 110.0,
                "spoken_text": "Your refund is processed.",
                "generated_text": "Your refund is processed.",
                "audio_track_id": "py_audio_trk",
                "audio_start_ms": 500,
                "audio_end_ms": 1000,
            }
        )
        vdiag = client.analyze_voice("py_call_1")
        assert vdiag["primary_bottleneck"] == "LLM_TTFT"
        assert abs(vdiag["p95_v2v_ms"] - 850.0) < 1.0

        msync = client.sync_multimodal(captured_trace_id, start_ms=0, end_ms=1000)
        assert msync["event_count"] >= 2

        # 7. v0.3 Streaming Arrow IPC, Streaming Zstd Parquet v2 to disk, Keyset TorchTrajectoryDataset,
        #    and safe span() non-masking of user exceptions!
        arrow_bytes = client.query_arrow(
            "SELECT trace_id, model, cost_usd FROM spans", as_pyarrow=False
        )
        assert isinstance(arrow_bytes, (bytes, bytearray)) and len(arrow_bytes) > 64

        pq_path = os.path.join(data_dir, "streamed_out.parquet")
        client.export_parquet("SELECT trace_id, model, cost_usd FROM spans", out_path=pq_path)
        with open(pq_path, "rb") as f:
            pq_head = f.read(4)
            f.seek(-4, os.SEEK_END)
            pq_tail = f.read(4)
        assert pq_head == b"PAR1" and pq_tail == b"PAR1"

        # Deterministic keyset pagination across spans (page_size=2)
        ds_iter = TorchTrajectoryDataset(
            client, "SELECT start_ns, span_id, name FROM spans", page_size=2
        )
        items = list(ds_iter)
        assert len(items) >= 5, f"expected >= 5 spans from keyset dataset, got {len(items)}"
        assert len({it["span_id"] for it in items}) == len(items), "duplicate span_id in keyset scan!"

        # Verify span() NEVER masks application exceptions even if exporter fails!
        dead_client = TrajectClient("http://127.0.0.1:1", timeout=0.2, max_retries=0)
        try:
            with dead_client.span("failing_op"):
                raise ValueError("app_error_must_propagate")
        except ValueError as ve:
            assert "app_error_must_propagate" in str(ve)
        finally:
            dead_client.close()

        scrub = client.verify_integrity()
        assert scrub["healthy"] is True

        st = client.stats()
        assert st["pii_redactions_total"] >= 1
        assert st["merkle_dedup_savings_ratio"] > 1.0
        assert st["media_assets_count"] == 1
        assert st["computer_actions_count"] == 1
        assert st["voice_sessions_count"] == 1
        assert st["voice_turns_count"] == 1
        assert st["media_tracks_count"] == 1
        client.close()
        print("Python E2E SDK v0.3 test PASSED! Stats:", json.dumps(st, indent=2))
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
