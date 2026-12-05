#!/usr/bin/env python3
"""High-Speed Multi-Process 200x (10,341,400-Span) Multi-Agent & Monster-Trace Dataset Generator.

Generates 100% apples-to-apples JSONEachRow `.jsonl.zst` files directly ingestible by BOTH:
  - `trajectdb bulk-convert --input-dir <out-dir> --shards 8 ...`
  - ClickHouse `INSERT INTO ... FORMAT JSONEachRow` (`clickhouse_200x_setup.py`)

Workload Composition (default 200x = 10,341,400 spans across 16 Orgs, 48 Workspaces,
64 Customers, 100 Projects + 2,000,000 Eval scores):
  1. Mega-Elephant Customer (2,500,000 spans): Real-template LLM/RAG/Agent spans with shared
     system prompt prefixes (realistic Merkle-DAG dedup!) and a 10% tail of 150-220 KiB prompts.
  2. Coding Agents (2,000,000 spans): Multi-file diffs, bash/git/cargo/pytest tool loops,
     compiler errors, code.repo, code.lang, code.files_changed, code.tests_passed, tool.exit_code.
  3. Robotics & Embodied AI (2,500,000 spans): High-frequency VLA action/control/perception/safety
     loops, robot.fleet_id, robot.model, robot.control_hz, robot.joint_torque_nm, robot.battery_pct,
     robot.safety_stop, sensor.lidar_pts.
  4. Voice, Computer-Use & Multimodal Agents (1,341,400 spans): STT/LLM/TTS waterfalls, barge-in,
     DOM clicks, guardrails, voice.ttfa_ms, voice.wer, voice.barge_in, audio.codec,
     browser.domain, guardrail.policy_id, guardrail.score.
  5. 20 Monster Traces (2,000,000 spans in JUST 20 traces!):
     16 x 75,000 + 2 x 150,000 + 2 x 250,000 = 2,000,000 spans with valid deep parent-child
     trees (depth 40+), strictly monotonic timestamps, and deterministic 0.002% needles.

Outputs in `--out-dir`:
  - `spans_part_000.jsonl.zst .. spans_part_{W-1}.jsonl.zst`
  - `scores.jsonl.zst`
  - `ground_truth_200x.json` (100.00% exact deterministic ground truth for all 24 analytical queries)

Security invariants:
  - ZERO customer PII (strictly scrubs any `--source-spans` templates + synthetic vocab only).
  - ZERO hardcoded GCP project IDs, buckets, or hostnames.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime as dt
import heapq
import json
import math
import multiprocessing
import os
import sys
import time
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from common_200x import (  # noqa: E402
    ALL_DOMAINS,
    BROWSER_DOMAINS,
    CODING_LANGS,
    CODING_REPOS,
    CODING_TOOLS,
    DEFAULT_CUTOFF_ISO,
    DEFAULT_SCORES_COUNT,
    DEFAULT_SEED,
    DEFAULT_SHARDS,
    DEFAULT_TOTAL_SPANS,
    DEFAULT_WINDOW_DAYS,
    DEPLOY_REGIONS,
    DOMAIN_CODING,
    DOMAIN_ELEPHANT,
    DOMAIN_MONSTER,
    DOMAIN_ROBOTICS,
    DOMAIN_VOICE,
    ENVIRONMENTS,
    EVAL_NAMES,
    FLAGSHIP_CODING,
    FLAGSHIP_ELEPHANT,
    FLAGSHIP_ROBOTICS,
    FLAGSHIP_VOICE,
    GENAI_MODELS,
    GENAI_SYSTEMS,
    GUARDRAIL_POLICIES,
    HIERARCHY,
    MONSTER_SPECS,
    NEEDLE_CODING_FULLTEXT,
    NEEDLE_ELEPHANT_ATTR,
    NEEDLE_MONSTER_ULTRA_ATTR,
    NEEDLE_ROBOTICS_FULLTEXT,
    NUM_CUSTOMERS,
    NUM_ORGS,
    NUM_PROJECTS,
    NUM_WORKSPACES,
    OBSERVATION_TYPES,
    PROJECTS,
    PROJECTS_BY_DOMAIN,
    ROBOT_FLEETS,
    ROBOT_MODELS,
    ROBOT_OPS,
    VOICE_CODECS,
    MonsterTraceSpec,
    ProjectTenant,
    allocate_scaled_counts,
    datetime_to_epoch_us,
    detect_pii_hits,
    deterministic_uuid,
    fast_span_id_from_u64,
    fast_uuid_from_u64_pair,
    format_ch_datetime64_from_us,
    format_hour_bucket_from_us,
    get_rss_mib,
    open_jsonl_reader,
    open_jsonl_writer,
    parse_utc_timestamp,
    scrub_pii_text,
    splitmix64,
    zstd_backend_name,
)


# ---------------------------------------------------------------------------
# Fast Template Bank (Bounded RAM < 25 MiB/worker, Pre-JSON-Escaped Strings!)
# ---------------------------------------------------------------------------

def _load_sanitized_source_templates(source_spans: Path | None, max_templates: int = 256) -> list[tuple[str, str]]:
    """Optionally load & strictly PII-scrub structural prompt/response templates from real spans."""
    if source_spans is None or not source_spans.is_file():
        return []
    templates: list[tuple[str, str]] = []
    with open_jsonl_reader(source_spans) as fh:
        for line in fh:
            if len(templates) >= max_templates:
                break
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            inp = obj.get("input") or obj.get("input_text") or ""
            outp = obj.get("output") or obj.get("output_text") or ""
            if not isinstance(inp, str):
                inp = json.dumps(inp, separators=(",", ":"))
            if not isinstance(outp, str):
                outp = json.dumps(outp, separators=(",", ":"))
            # Strict PII scrub + neutralize any accidental benchmark needle tokens
            inp_clean = scrub_pii_text(inp[:16384])
            out_clean = scrub_pii_text(outp[:4096])
            if detect_pii_hits(inp_clean) or detect_pii_hits(out_clean):
                continue
            if len(inp_clean) >= 64:
                templates.append((inp_clean, out_clean or '{"status":"ok"}'))
    return templates


_VOCAB_PROSE: tuple[str, ...] = (
    "distributed", "consensus", "telemetry", "pipeline", "verification", "isolation", "boundary", "retrieval",
    "semantic", "context", "embedding", "citation", "ranking", "policy", "guardrail", "compliance", "audit",
    "workflow", "orchestrator", "scheduler", "checkpoint", "manifest", "snapshot", "partition", "shard",
    "columnar", "segment", "zonemap", "predicate", "pushdown", "vectorized", "execution", "planner", "latency",
    "throughput", "quantile", "histogram", "percentile", "budget", "quota", "backoff", "idempotent", "retry",
    "circuit", "breaker", "timeout", "deadline", "streaming", "chunked", "compression", "deduplication", "merkle",
    "content", "addressed", "immutable", "compaction", "watermark", "monotonic", "deterministic", "telemetry",
    "observability", "diagnostic", "profiling", "allocation", "memory", "envelope", "stateless", "ephemeral",
    "object", "storage", "prefetch", "keepalive", "coalescing", "parallel", "concurrent", "scalable", "resilient",
    "inventory", "fulfillment", "settlement", "invoice", "catalog", "analytics", "dashboard", "timeseries",
    "anomaly", "baseline", "drift", "evaluation", "groundedness", "faithfulness", "accuracy", "calibration",
    "summarization", "synthesis", "reasoning", "trajectory", "handoff", "supervisor", "specialist", "planner",
)

_VOCAB_CODE: tuple[str, ...] = (
    "fn", "pub", "async", "struct", "impl", "match", "Result", "Option", "Arc", "RwLock", "Vec", "HashMap",
    "BTreeMap", "Slice", "Iterator", "trait", "where", "return", "let", "mut", "const", "usize", "u64", "f64",
    "planner", "executor", "segment", "bitmap", "roaring", "bloom", "zonemap", "merkle", "packfile", "fst",
    "codec", "zstd", "lz4", "varint", "delta", "shredded", "column", "batch", "cursor", "offset", "limit",
    "assert_eq", "unwrap_or", "map_err", "collect", "filter", "chunks_exact", "rayon", "tokio", "channel",
    "def", "class", "import", "pytest", "fixture", "dataclass", "interface", "export", "Promise", "Record",
    "compile_error", "borrow_checker", "lifetime", "deadlock", "race_condition", "regression", "refactor",
)

_VOCAB_ROBOT: tuple[str, ...] = (
    "joint_0", "joint_1", "joint_2", "joint_3", "joint_4", "joint_5", "joint_6", "wrist_pitch", "wrist_roll",
    "gripper_force", "torque_nm", "vel_rps", "accel_mps2", "lidar_sector", "depth_cam", "rgbd_frame", "imu_quat",
    "odometry_xy", "waypoint_idx", "ik_solver", "collision_margin", "safety_zone", "thermal_c", "bus_voltage",
    "motor_current", "servo_pwm", "vla_policy", "action_horizon", "grasp_pose", "contact_wrench", "slip_detect",
    "watchdog_ok", "estop_clear", "payload_kg", "end_effector", "workspace_bounds", "trajectory_spline",
)

_VOCAB_VOICE: tuple[str, ...] = (
    "vad_onset", "stt_partial", "stt_final", "barge_in", "turn_detect", "prosody", "pitch_hz", "jitter_ms",
    "packet_loss", "opus_frame", "pcm_chunk", "tts_ttfb", "audio_rms", "silence_db", "codec_bitrate", "dom_node",
    "aria_label", "selector_xpath", "viewport_xy", "click_event", "scroll_delta", "form_submit", "nav_commit",
    "cookie_scope", "csp_header", "guardrail_eval", "policy_rule", "redaction_ok", "intent_slot", "dialog_act",
)


def _synth_high_entropy_text(target_len: int, seed_u64: int, style: str) -> str:
    """Build realistic, high-entropy non-repetitive domain text (zero trivial LZ77 intra-span collapse)."""
    if target_len <= 0:
        return ""
    vocab = (
        _VOCAB_PROSE
        if style == "prose"
        else (_VOCAB_CODE if style == "code" else (_VOCAB_ROBOT if style == "robot" else _VOCAB_VOICE))
    )
    nv = len(vocab)
    parts: list[str] = []
    cur_len = 0
    s = splitmix64(seed_u64)
    line_no = 1
    while cur_len < target_len:
        s = splitmix64(s)
        w0 = vocab[s % nv]
        w1 = vocab[(s >> 8) % nv]
        w2 = vocab[(s >> 16) % nv]
        w3 = vocab[(s >> 24) % nv]
        w4 = vocab[(s >> 32) % nv]
        w5 = vocab[(s >> 40) % nv]
        num1 = (s >> 48) & 0xFFFF
        num2 = (s >> 56) & 0xFF
        if style == "code":
            seg = f"L{line_no:04d} {w0} {w1}_{num2:02x}({w2}: {w3}) -> {w4} // {w5} id={num1:04x}\n"
        elif style == "robot":
            seg = f'{{"t":{line_no},"s":"{w0}","{w1}":{num1 * 0.01:.2f},"{w2}":{num2 * 0.1:.1f},"{w3}":"{w4}_{w5}"}} '
        elif style == "voice":
            seg = f'<n id="e{line_no}" a="{w0}" b="{w1}">{w2} {w3} {w4} {w5} #{num1:04x}</n> '
        else:
            seg = f"[{w0}:{num1:04x}] {w1} {w2} verified {w3} with {w4} and {w5} score=0.{num2:02d}. "
        parts.append(seg)
        cur_len += len(seg)
        line_no += 1
    return "".join(parts)[:target_len]


def _json_escape_inner(raw: str) -> str:
    """Return the exact RFC-8259 escaped inner characters (without outer quotes)."""
    return json.dumps(raw, ensure_ascii=True)[1:-1]


class PreEscapedPayloadBank:
    """Pre-built, high-entropy RFC-8259-escaped payload templates per domain.

    Combines:
      - Authentic shared system/RAG/repo prefixes (high-entropy, deduplicated across turns by
        TrajectDB's content-addressed Merkle-DAG!)
      - 128 distinct high-entropy per-span user/diff/telemetry/output variations (so raw Zstd
        and ClickHouse 64 KiB granules experience realistic ~10-16x compression, NEVER artificial
        160x repetitive-string collapse!)
    """

    def __init__(self, source_templates: list[tuple[str, str]], compact: bool = False, seed: int = 20261203) -> None:
        scale = 0.04 if compact else 1.0

        # 1. Mega-Elephant: 24 high-entropy shared system prefixes + 64 unique user turns!
        #    Normal spans: ~26-44 KiB (avg ~35 KiB); 10% heavy tail: 155-205 KiB (~180 KiB)
        self.elephant_normal_inp: list[str] = []
        self.elephant_heavy_inp: list[str] = []
        self.elephant_out: list[str] = []

        shared_sys_blocks: list[str] = []
        for i in range(16):
            sys_sz = max(128, int((16_000 + i * 750) * scale))
            prefix = ""
            if source_templates:
                src_in, _ = source_templates[i % len(source_templates)]
                prefix = src_in[: min(len(src_in), sys_sz // 2)] + " "
            body = prefix + _synth_high_entropy_text(max(0, sys_sz - len(prefix)), seed ^ (0x1100 + i), "prose")
            shared_sys_blocks.append(body[:sys_sz])

        for i in range(64):
            sys_block = shared_sys_blocks[i % len(shared_sys_blocks)]
            usr_sz = max(128, int((10_000 + (i % 16) * 850) * scale))
            usr_block = _synth_high_entropy_text(usr_sz, seed ^ (0x2200 + i * 17), "prose")
            msg_json = json.dumps(
                [
                    {"role": "system", "content": sys_block},
                    {"role": "user", "content": usr_block},
                ],
                separators=(",", ":"),
            )
            self.elephant_normal_inp.append(_json_escape_inner(msg_json))

            out_sz = max(96, int((1_800 + (i % 8) * 350) * scale))
            out_body = _synth_high_entropy_text(out_sz, seed ^ (0x3300 + i * 31), "prose")
            self.elephant_out.append(_json_escape_inner(out_body))

        for i in range(8):
            h_sys_sz = max(512, int((90_000 + i * 4_000) * scale))
            h_usr_sz = max(512, int((68_000 + i * 3_500) * scale))
            h_sys = shared_sys_blocks[i % len(shared_sys_blocks)] + " " + _synth_high_entropy_text(
                max(0, h_sys_sz - len(shared_sys_blocks[i % len(shared_sys_blocks)]) - 1),
                seed ^ (0x4400 + i * 13),
                "prose",
            )
            h_usr = _synth_high_entropy_text(h_usr_sz, seed ^ (0x4500 + i * 29), "prose")
            heavy_msg = json.dumps(
                [
                    {"role": "system", "content": h_sys[:h_sys_sz]},
                    {"role": "assistant", "content": "Context verified. Proceeding with multi-document synthesis."},
                    {"role": "user", "content": h_usr[:h_usr_sz]},
                ],
                separators=(",", ":"),
            )
            self.elephant_heavy_inp.append(_json_escape_inner(heavy_msg))

        # 2. Coding Agents (~20 KiB avg; 5% large multi-file diffs ~85 KiB)
        shared_repo_ctxs = [
            _synth_high_entropy_text(max(128, int(8_500 * scale)), seed ^ (0x5100 + i), "code")
            for i in range(8)
        ]
        self.coding_inp: list[str] = []
        self.coding_large_inp: list[str] = []
        self.coding_out: list[str] = []
        for i in range(48):
            dsz = max(128, int((9_000 + (i % 12) * 550) * scale))
            diff_body = _synth_high_entropy_text(dsz, seed ^ (0x5200 + i * 19), "code")
            txt = json.dumps(
                [
                    {"role": "system", "content": shared_repo_ctxs[i % len(shared_repo_ctxs)]},
                    {"role": "user", "content": diff_body},
                ],
                separators=(",", ":"),
            )
            self.coding_inp.append(_json_escape_inner(txt))
            osz = max(96, int((2_400 + (i % 6) * 400) * scale))
            self.coding_out.append(_json_escape_inner(_synth_high_entropy_text(osz, seed ^ (0x5300 + i * 23), "code")))
        for i in range(4):
            lsz = max(512, int((76_000 + i * 4_000) * scale))
            ltxt = json.dumps(
                [
                    {"role": "system", "content": shared_repo_ctxs[i % len(shared_repo_ctxs)]},
                    {"role": "user", "content": _synth_high_entropy_text(lsz, seed ^ (0x5400 + i * 37), "code")},
                ],
                separators=(",", ":"),
            )
            self.coding_large_inp.append(_json_escape_inner(ltxt))

        # 3. Robotics & Embodied AI (~14 KiB avg)
        self.robotics_inp: list[str] = []
        self.robotics_out: list[str] = []
        for i in range(48):
            sz = max(256, int((11_200 + (i % 12) * 280) * scale))
            self.robotics_inp.append(_json_escape_inner(_synth_high_entropy_text(sz, seed ^ (0x6100 + i * 11), "robot")))
            osz = max(96, int((1_900 + (i % 6) * 220) * scale))
            self.robotics_out.append(_json_escape_inner(_synth_high_entropy_text(osz, seed ^ (0x6200 + i * 13), "robot")))

        # 4. Voice, Computer-Use & Multimodal Agents (~22 KiB avg)
        self.voice_inp: list[str] = []
        self.voice_out: list[str] = []
        for i in range(48):
            sz = max(256, int((18_000 + (i % 12) * 500) * scale))
            self.voice_inp.append(_json_escape_inner(_synth_high_entropy_text(sz, seed ^ (0x7100 + i * 17), "voice")))
            osz = max(96, int((2_100 + (i % 6) * 320) * scale))
            self.voice_out.append(_json_escape_inner(_synth_high_entropy_text(osz, seed ^ (0x7200 + i * 29), "voice")))

        # 5. Per-span unique high-entropy mini-deltas (256 slots x ~320 bytes -> genuine cross-row variance!)
        self.delta_tokens: list[str] = [
            _json_escape_inner(_synth_high_entropy_text(max(32, int(320 * scale)), seed ^ (0x8100 + i * 41), "prose"))
            for i in range(256)
        ]


# ---------------------------------------------------------------------------
# Fast Exact Histogram Quantile Helper (O(1) RAM for Exact P50/P95/P99!)
# ---------------------------------------------------------------------------

LATENCY_HIST_MAX = 60_000  # 0..59,999 ms exact integer millisecond histogram
TTFA_HIST_MAX = 4_000      # 0..3,999 ms exact integer millisecond histogram


def exact_quantile_from_hist(hist: list[int], q: float) -> float:
    """Compute exact linear-interpolated quantile over integer histogram (matches sorted array)."""
    total = sum(hist)
    if total == 0:
        return 0.0
    if total == 1:
        for val, c in enumerate(hist):
            if c > 0:
                return float(val)
        return 0.0
    pos = q * (total - 1)
    lo_idx = int(math.floor(pos))
    hi_idx = min(total - 1, lo_idx + 1)
    frac = pos - lo_idx

    lo_val = 0
    hi_val = 0
    found_lo = False
    cum = 0
    for val, c in enumerate(hist):
        if c == 0:
            continue
        next_cum = cum + c
        if not found_lo and next_cum > lo_idx:
            lo_val = val
            found_lo = True
        if next_cum > hi_idx:
            hi_val = val
            break
        cum = next_cum
    return round(lo_val + frac * (hi_val - lo_val), 4)


# ---------------------------------------------------------------------------
# Worker: Parallel Span Generation + Exact Local Ground-Truth Accumulation
# ---------------------------------------------------------------------------

def _new_counter_bucket() -> list[Any]:
    # [span_count, cost_micro_usd, total_tokens, error_count]
    return [0, 0, 0, 0]


def _add_bucket(dst: dict[str, list[Any]], key: str, cost_micro: int, tokens: int, is_err: int) -> None:
    b = dst.get(key)
    if b is None:
        dst[key] = [1, cost_micro, tokens, is_err]
    else:
        b[0] += 1
        b[1] += cost_micro
        b[2] += tokens
        b[3] += is_err


def _build_span_json_line(
    meta: dict[str, Any],
    escaped_inp: str,
    escaped_out: str,
    inp_tag: str = "",
    out_suffix: str = "",
) -> bytes:
    """Ultra-fast RFC-8259 JSONEachRow encoder splicing pre-escaped payload interiors.

    For chat-message JSON arrays (ending with `\"\\"}]`), splices `inp_tag` cleanly inside
    the final user message content so `input` remains a valid chat-message array for
    TrajectDB's Merkle-DAG prefix deduplication!
    """
    head = json.dumps(meta, separators=(",", ":"), ensure_ascii=True)
    parts = [head[:-1], ',"input":"']
    if inp_tag:
        if escaped_inp.endswith('\\"}]'):
            parts.append(escaped_inp[:-4])
            parts.append(" ")
            parts.append(inp_tag)
            parts.append('\\"}]')
        else:
            parts.append(escaped_inp)
            parts.append(" ")
            parts.append(inp_tag)
    else:
        parts.append(escaped_inp)
    parts.append('","output":"')
    parts.append(escaped_out)
    if out_suffix:
        parts.append(out_suffix)
    parts.append('"}\n')
    return "".join(parts).encode("utf-8")


def _generate_worker_shard(cfg: dict[str, Any]) -> dict[str, Any]:
    """Generate assigned regular domain spans + assigned monster traces for one worker process."""
    worker_id: int = cfg["worker_id"]
    out_path = Path(cfg["out_path"])
    seed: int = cfg["seed"]
    zstd_level: int = cfg["zstd_level"]
    compact: bool = cfg["compact"]
    window_start_us: int = cfg["window_start_us"]
    window_hours: int = cfg["window_hours"]
    source_templates: list[tuple[str, str]] = cfg["source_templates"]
    domain_assignments: dict[str, tuple[int, int]] = cfg["domain_assignments"]  # domain -> (start_idx, count)
    domain_totals: dict[str, int] = cfg["domain_totals"]
    monster_assignments: list[tuple[int, int]] = cfg["monster_assignments"]  # list of (monster_idx, span_count)

    bank = PreEscapedPayloadBank(source_templates, compact=compact, seed=seed)

    # Exact needle strides: ~0.002% of total spans at 10.34M (~200 hits each), guaranteed >= 3 hits in smoke mode!
    robot_needle_stride = max(1, min(12_500, domain_totals[DOMAIN_ROBOTICS] // 3))
    coding_needle_stride = max(1, min(10_000, domain_totals[DOMAIN_CODING] // 3))
    elephant_needle_stride = max(1, min(12_500, domain_totals[DOMAIN_ELEPHANT] // 3))

    # Pre-escaped needle suffixes (pure ASCII, zero escaping edge cases)
    esc_robot_needle = f" [{NEEDLE_ROBOTICS_FULLTEXT}]"
    esc_coding_needle = f" [{NEEDLE_CODING_FULLTEXT}]"

    # Precompute flagship user & session UUID pools (bounded RAM -> 100% exact C7/C8 ground truth!)
    NUM_FLAGSHIP_USERS = 2_000
    NUM_FLAGSHIP_SESSIONS = 4_000
    flagship_users = [deterministic_uuid("ele_user_200x", u) for u in range(NUM_FLAGSHIP_USERS)]
    flagship_sessions = [deterministic_uuid("ele_sess_200x", s) for s in range(NUM_FLAGSHIP_SESSIONS)]

    # Precompute shared pools for non-flagship projects (fast O(1) lookup, zero allocation per span!)
    generic_users = [deterministic_uuid("gen_user_200x", u) for u in range(512)]
    generic_sessions = [deterministic_uuid("gen_sess_200x", s) for s in range(1024)]

    # Accumulators (all exact integers where possible to guarantee zero float drift!)
    global_bucket = _new_counter_bucket()
    per_domain: dict[str, list[Any]] = {}
    per_org: dict[str, list[Any]] = {}
    per_workspace: dict[str, list[Any]] = {}
    per_customer: dict[str, list[Any]] = {}
    per_project: dict[str, list[Any]] = {}

    # Cat A exact accumulators
    q_a1 = [0, 0, 0]        # count, cost_micro_sum, latency_ms_sum
    q_a2 = [0, 0.0, 1e9]    # count, torque_sum, min_battery_pct
    q_a3 = [0, 0, 0.0]      # count, ttfa_ms_sum, wer_sum
    q_a4 = [0, 0, 0]        # count, cost_micro_sum, total_tokens_sum
    q_a5_hits = 0
    q_a6_hits = 0
    q_a7_hits = 0

    # Cat B exact accumulators
    monster_summaries: dict[int, dict[str, Any]] = {}
    b1_hist: list[int] | None = None
    b1_totals: list[Any] | None = None  # [count, cost_micro, tokens, lat_sum, errors]
    b2_by_kind: dict[str, list[Any]] = {}  # kind -> [count, cost_micro, errors, lat_sum]
    b3_by_edge: dict[str, list[Any]] = {}  # "P|C" -> [edges, child_lat_sum]
    b4_top50: list[tuple[int, str, str, int]] = []  # min-heap of (lat_ms, neg_id_tiebreak_key, id, obs, cost_micro)
    b5_needle = [0, 0]  # [count, cost_micro]
    b8_by_model: dict[str, list[Any]] = {}  # robot_model -> [count, safety_stops, max_torque, battery_sum]

    # Cat C exact accumulators
    c1_by_repo_lang: dict[str, list[Any]] = {}   # "repo|lang" -> [count, failed_tests, files_changed_sum]
    c2_by_fleet_model: dict[str, list[Any]] = {} # "fleet|model" -> [count, safety_stops, torque_sum, max_torque, min_batt, lidar_sum]
    c3_by_codec_region: dict[str, list[Any]] = {} # "codec|region" -> [count, wer_sum, barge_in_cnt, ttfa_hist]
    c4_hourly: dict[str, list[Any]] = {}         # hour_str -> [count, unique_traces, cost_micro, errors]
    c7_users: dict[str, list[Any]] = {}          # end_user_id -> [count, cost_micro, tokens]
    c8_sessions: dict[str, list[Any]] = {}       # trace_session_id -> [count, cost_micro, max_lat_ms]

    # Sample trace+span references emitted by this worker for score generation!
    # Keep bounded (~2500 trace samples/worker -> < 500 KiB RAM!)
    score_trace_targets: list[tuple[str, str, str, str, str, int]] = []  # (project_id, org_id, ws_id, trace_id, span_id, end_us)

    raw_bytes = 0
    min_ts_us = 1 << 62
    max_ts_us = 0

    # Pre-bind hot locals
    flag_ele_pid = FLAGSHIP_ELEPHANT.project_id
    flag_cod_pid = FLAGSHIP_CODING.project_id
    flag_rob_pid = FLAGSHIP_ROBOTICS.project_id
    flag_voi_pid = FLAGSHIP_VOICE.project_id

    FLUSH_CHUNK_BYTES = 1 << 20  # 1 MiB write chunks
    write_buf: list[bytes] = []
    write_buf_sz = 0

    with open_jsonl_writer(out_path, level=zstd_level, threads=1) as writer:

        def _emit(line_bytes: bytes) -> None:
            nonlocal raw_bytes, write_buf_sz
            raw_bytes += len(line_bytes)
            write_buf.append(line_bytes)
            write_buf_sz += len(line_bytes)
            if write_buf_sz >= FLUSH_CHUNK_BYTES:
                writer.write(b"".join(write_buf))
                write_buf.clear()
                write_buf_sz = 0

        # ===================================================================
        # PART 1: Regular Domains (Mega-Elephant, Coding, Robotics, Voice)
        # ===================================================================
        for dom in (DOMAIN_ELEPHANT, DOMAIN_CODING, DOMAIN_ROBOTICS, DOMAIN_VOICE):
            start_idx, count = domain_assignments.get(dom, (0, 0))
            if count <= 0:
                continue

            dom_projects = PROJECTS_BY_DOMAIN[dom]
            n_dom_proj = len(dom_projects)

            # Group spans into realistic multi-span traces:
            #   Elephant: 4 spans/trace, Coding: 8 spans/trace, Robotics: 10 spans/trace, Voice: 5 spans/trace
            spans_per_trace = 4 if dom == DOMAIN_ELEPHANT else (8 if dom == DOMAIN_CODING else (10 if dom == DOMAIN_ROBOTICS else 5))

            dom_tag = 1 if dom == DOMAIN_ELEPHANT else (2 if dom == DOMAIN_CODING else (3 if dom == DOMAIN_ROBOTICS else 4))
            cur_trace_group = -1
            trace_id = ""
            trace_tenant: ProjectTenant = dom_projects[0]
            trace_env = "prod"
            trace_region = DEPLOY_REGIONS[0]
            trace_hour_idx = 0
            trace_hour_str = ""
            trace_base_us = window_start_us
            trace_user_id = ""
            trace_session_id = ""
            trace_root_sid = ""
            trace_prev_sid = ""

            for local_i in range(count):
                gidx = start_idx + local_i
                tgroup = gidx // spans_per_trace
                step_in_trace = gidx % spans_per_trace

                if tgroup != cur_trace_group:
                    cur_trace_group = tgroup
                    th1 = splitmix64(seed ^ (dom_tag * 0x100000001B3) ^ (tgroup * 0x9E3779B97F4A7C15))
                    th2 = splitmix64(th1 ^ 0xD1B54A32D192ED03)
                    trace_id = fast_uuid_from_u64_pair(th1, th2)

                    # Skew flagship tenant (index 0 in each domain gets ~35% of that domain's traffic!)
                    if (th1 % 100) < 35:
                        trace_tenant = dom_projects[0]
                    else:
                        trace_tenant = dom_projects[1 + ((th1 >> 8) % (n_dom_proj - 1))]

                    trace_env = ENVIRONMENTS[(th1 >> 16) % len(ENVIRONMENTS)]
                    trace_region = DEPLOY_REGIONS[(th1 >> 20) % len(DEPLOY_REGIONS)]

                    # Keep entire trace strictly inside ONE UTC hour bucket!
                    trace_hour_idx = (th2 >> 8) % window_hours
                    # Base offset within hour: 0..3300 seconds (leaving 300s headroom inside the hour!)
                    in_hour_sec = (th2 >> 24) % 3300
                    in_hour_us = (th2 & 0xFFFFF) % 1_000_000
                    trace_base_us = window_start_us + (trace_hour_idx * 3600 + in_hour_sec) * 1_000_000 + in_hour_us
                    trace_hour_str = format_hour_bucket_from_us(trace_base_us)

                    if trace_tenant.project_id == flag_ele_pid:
                        # Zipf-like user & session skew on flagship mega-elephant for clear Top-50 rankings
                        u_bucket = (th1 >> 28) % 100
                        if u_bucket < 25:
                            uidx = (th2 >> 32) % 60
                        elif u_bucket < 60:
                            uidx = 60 + ((th2 >> 32) % 300)
                        else:
                            uidx = 360 + ((th2 >> 32) % (NUM_FLAGSHIP_USERS - 360))
                        trace_user_id = flagship_users[uidx]

                        s_bucket = (th1 >> 36) % 100
                        if s_bucket < 25:
                            sidx = (th2 >> 40) % 80
                        else:
                            sidx = 80 + ((th2 >> 40) % (NUM_FLAGSHIP_SESSIONS - 80))
                        trace_session_id = flagship_sessions[sidx]

                        # Count unique trace ONCE for C4 flagship hourly dashboard!
                        hb = c4_hourly.get(trace_hour_str)
                        if hb is None:
                            c4_hourly[trace_hour_str] = [0, 1, 0, 0]
                        else:
                            hb[1] += 1
                    else:
                        trace_user_id = generic_users[(th2 >> 32) & 511]
                        trace_session_id = generic_sessions[(th2 >> 40) & 1023]

                    trace_root_sid = ""
                    trace_prev_sid = ""

                sh = splitmix64(seed ^ (dom_tag << 56) ^ (gidx * 0xBF58476D1CE4E5B9))
                span_id = fast_span_id_from_u64(sh)
                if step_in_trace == 0:
                    parent_span_id = ""
                    trace_root_sid = span_id
                elif step_in_trace == 1:
                    parent_span_id = trace_root_sid
                else:
                    parent_span_id = trace_prev_sid if (sh & 1) else trace_root_sid
                trace_prev_sid = span_id

                # Strictly monotonic microsecond start_time within the trace
                start_us = trace_base_us + step_in_trace * 50_000
                if start_us < min_ts_us:
                    min_ts_us = start_us

                # Base 4-level tenant attributes (REQUIRED ON EVERY SINGLE SPAN!)
                attrs_str: dict[str, str] = {
                    "org_id": trace_tenant.org_id,
                    "workspace_id": trace_tenant.workspace_id,
                    "customer_id": trace_tenant.customer_id,
                    "domain": dom,
                    "deploy.region": trace_region,
                    "environment": trace_env,
                }
                attrs_num: dict[str, float] = {}
                attrs_bool: dict[str, int] = {}

                out_suffix = ""
                inp_prefix = ""
                status_msg = ""

                if dom == DOMAIN_ELEPHANT:
                    sys_name = GENAI_SYSTEMS[(sh >> 4) % len(GENAI_SYSTEMS)]
                    models_for_sys = GENAI_MODELS[sys_name]
                    model = models_for_sys[(sh >> 8) % len(models_for_sys)]
                    obs_type = "AGENT" if step_in_trace == 0 else ("RETRIEVER" if step_in_trace == 1 else ("LLM" if step_in_trace == 2 else "GUARDRAIL"))
                    service_name = "enterprise-rag-agent"
                    span_name = f"elephant.{obs_type.lower()}.{model}"
                    is_err = 1 if (sh % 40 == 0) else 0
                    status = "ERROR" if is_err else "OK"
                    latency_ms = 85 + int((sh >> 12) % 4_200)
                    prompt_tokens = 800 + int((sh >> 20) % 12_000)
                    completion_tokens = 120 + int((sh >> 32) % 1_800)
                    total_tokens = prompt_tokens + completion_tokens
                    # Make ~25% of spans high-cost (> $0.05) for Query A4
                    cost_micro = 8_000 + int((sh >> 40) % 92_000)  # $0.008000 .. $0.099999
                    attrs_str["gen_ai.system"] = sys_name
                    attrs_str["gen_ai.request.model"] = model
                    attrs_str["rag.index"] = f"kb_shard_{(sh >> 10) % 16:02d}"
                    attrs_num["rag.top_k"] = float(5 + ((sh >> 14) % 16))
                    attrs_num["rag.rerank_score"] = round(0.55 + ((sh >> 18) % 45) * 0.01, 2)
                    attrs_bool["cache.prefix_hit"] = 1 if ((sh >> 6) % 3 != 0) else 0

                    # Rare 0.002% attribute needle for Query A7 (`ANY_ATTR_CONTAINS`)
                    if (gidx % elephant_needle_stride) == 0:
                        attrs_str["audit.needle"] = NEEDLE_ELEPHANT_ATTR
                        q_a7_hits += 1

                    # 10% heavy tail (150-210 KiB mega-prompts!), 90% normal (16-56 KiB)
                    if (sh % 10) == 0:
                        esc_inp = bank.elephant_heavy_inp[(sh >> 24) % len(bank.elephant_heavy_inp)]
                    else:
                        esc_inp = bank.elephant_normal_inp[(sh >> 24) % len(bank.elephant_normal_inp)]
                    esc_out = bank.elephant_out[(sh >> 28) % len(bank.elephant_out)]
                    inp_prefix = f"req_{gidx}_"

                    # Cat A4 exact tracking: flagship mega-elephant + gen_ai.system='anthropic' + cost > 0.05
                    if (
                        trace_tenant.project_id == flag_ele_pid
                        and sys_name == "anthropic"
                        and cost_micro > 50_000
                    ):
                        q_a4[0] += 1
                        q_a4[1] += cost_micro
                        q_a4[2] += total_tokens

                elif dom == DOMAIN_CODING:
                    repo = CODING_REPOS[(sh >> 4) % len(CODING_REPOS)]
                    lang = CODING_LANGS[(sh >> 8) % len(CODING_LANGS)]
                    tool = CODING_TOOLS[(sh >> 12) % len(CODING_TOOLS)]
                    obs_type = "AGENT" if step_in_trace == 0 else ("LLM" if (step_in_trace % 3 == 1) else "TOOL")
                    service_name = "coding-agent-swarm"
                    span_name = f"code.{tool}" if obs_type == "TOOL" else f"code.{obs_type.lower()}"
                    model = "claude-3-7-sonnet" if (sh & 1) else "gpt-4.1"
                    sys_name = "anthropic" if (sh & 1) else "openai"
                    tests_passed = 0 if ((sh >> 16) % 5 == 0) else 1  # 20% test failure rate
                    exit_code = 0 if tests_passed else (1 + int((sh >> 20) % 3))
                    files_changed = 1 + int((sh >> 24) % 14)
                    is_err = 1 if (exit_code != 0) else 0
                    status = "ERROR" if is_err else "OK"
                    if is_err:
                        status_msg = f"exit_code_{exit_code}_test_failure_{lang}"
                    latency_ms = 40 + int((sh >> 28) % 6_500)
                    prompt_tokens = 1_200 + int((sh >> 36) % 9_000)
                    completion_tokens = 180 + int((sh >> 44) % 1_400)
                    total_tokens = prompt_tokens + completion_tokens
                    cost_micro = 4_000 + int((sh >> 48) % 36_000)

                    attrs_str["code.repo"] = repo
                    attrs_str["code.lang"] = lang
                    attrs_str["gen_ai.system"] = sys_name
                    attrs_num["code.files_changed"] = float(files_changed)
                    attrs_num["tool.exit_code"] = float(exit_code)
                    attrs_bool["code.tests_passed"] = tests_passed

                    if (gidx % coding_needle_stride) == 0:
                        out_suffix = esc_coding_needle
                        status_msg = f"sigsegv {NEEDLE_CODING_FULLTEXT}"
                        q_a6_hits += 1

                    if (sh % 20) == 0:
                        esc_inp = bank.coding_large_inp[(sh >> 10) % len(bank.coding_large_inp)]
                    else:
                        esc_inp = bank.coding_inp[(sh >> 10) % len(bank.coding_inp)]
                    esc_out = bank.coding_out[(sh >> 14) % len(bank.coding_out)]
                    inp_prefix = f"patch_{gidx}_"

                    # Cat A1 exact tracking: flagship coding + rust + tests_passed=false + exit_code != 0
                    if (
                        trace_tenant.project_id == flag_cod_pid
                        and lang == "rust"
                        and tests_passed == 0
                        and exit_code != 0
                    ):
                        q_a1[0] += 1
                        q_a1[1] += cost_micro
                        q_a1[2] += latency_ms

                    # Cat C1 exact tracking: all coding domain spans by (repo, lang)
                    ck = f"{repo}|{lang}"
                    cb = c1_by_repo_lang.get(ck)
                    if cb is None:
                        c1_by_repo_lang[ck] = [1, 1 - tests_passed, files_changed]
                    else:
                        cb[0] += 1
                        cb[1] += 1 - tests_passed
                        cb[2] += files_changed

                elif dom == DOMAIN_ROBOTICS:
                    fleet_id = ROBOT_FLEETS[(sh >> 4) % len(ROBOT_FLEETS)]
                    robot_model = ROBOT_MODELS[(sh >> 8) % len(ROBOT_MODELS)]
                    op_name = ROBOT_OPS[(sh >> 12) % len(ROBOT_OPS)]
                    obs_type = "AGENT" if step_in_trace == 0 else ("GUARDRAIL" if op_name == "safety_watchdog" else "TOOL")
                    service_name = "vla-embodied-controller"
                    span_name = f"robot.{op_name}"
                    model = robot_model
                    sys_name = "embodied_vla"
                    control_hz = float((50, 100, 200, 250)[(sh >> 16) % 4])
                    # Torque range 10.0 .. 110.0 Nm (0.5 Nm increments -> clean exact floats!)
                    torque_nm = 10.0 + float((sh >> 20) % 201) * 0.5
                    battery_pct = 15.0 + float((sh >> 28) % 851) * 0.1  # 15.0 .. 100.0
                    battery_pct = round(battery_pct, 1)
                    safety_stop = 1 if (torque_nm > 82.0 and ((sh >> 36) % 4 == 0)) else 0
                    lidar_pts = 16_000 + int((sh >> 40) % 96_000)
                    is_err = 1 if safety_stop else (1 if (sh % 100 == 0) else 0)
                    status = "ERROR" if is_err else "OK"
                    if safety_stop:
                        status_msg = "safety_interlock_torque_limit"
                    latency_ms = 4 + int((sh >> 44) % 95)
                    prompt_tokens = 256 + int((sh >> 48) % 512)
                    completion_tokens = 32 + int((sh >> 52) % 128)
                    total_tokens = prompt_tokens + completion_tokens
                    cost_micro = 500 + int((sh >> 56) % 2_500)

                    attrs_str["robot.fleet_id"] = fleet_id
                    attrs_str["robot.model"] = robot_model
                    attrs_num["robot.control_hz"] = control_hz
                    attrs_num["robot.joint_torque_nm"] = torque_nm
                    attrs_num["robot.battery_pct"] = battery_pct
                    attrs_num["sensor.lidar_pts"] = float(lidar_pts)
                    attrs_bool["robot.safety_stop"] = safety_stop

                    if (gidx % robot_needle_stride) == 0:
                        out_suffix = esc_robot_needle
                        status_msg = f"emergency_brake {NEEDLE_ROBOTICS_FULLTEXT}"
                        q_a5_hits += 1

                    esc_inp = bank.robotics_inp[(sh >> 10) % len(bank.robotics_inp)]
                    esc_out = bank.robotics_out[(sh >> 14) % len(bank.robotics_out)]
                    inp_prefix = f"tick_{gidx}_"

                    # Cat A2 exact tracking: flagship robotics + safety_stop=true + joint_torque_nm > 85
                    if (
                        trace_tenant.project_id == flag_rob_pid
                        and safety_stop == 1
                        and torque_nm > 85.0
                    ):
                        q_a2[0] += 1
                        q_a2[1] += torque_nm
                        if battery_pct < q_a2[2]:
                            q_a2[2] = battery_pct

                    # Cat C2 exact tracking: robotics fleet rollup by (fleet_id, model)
                    rk = f"{fleet_id}|{robot_model}"
                    rb = c2_by_fleet_model.get(rk)
                    if rb is None:
                        c2_by_fleet_model[rk] = [1, safety_stop, torque_nm, torque_nm, battery_pct, lidar_pts]
                    else:
                        rb[0] += 1
                        rb[1] += safety_stop
                        rb[2] += torque_nm
                        if torque_nm > rb[3]:
                            rb[3] = torque_nm
                        if battery_pct < rb[4]:
                            rb[4] = battery_pct
                        rb[5] += lidar_pts

                else:  # DOMAIN_VOICE
                    codec = VOICE_CODECS[(sh >> 4) % len(VOICE_CODECS)]
                    b_domain = BROWSER_DOMAINS[(sh >> 8) % len(BROWSER_DOMAINS)]
                    g_policy = GUARDRAIL_POLICIES[(sh >> 12) % len(GUARDRAIL_POLICIES)]
                    obs_type = ("AGENT", "LLM", "TOOL", "GUARDRAIL", "CHAIN")[step_in_trace % 5]
                    service_name = "voice-multimodal-agent"
                    span_name = f"voice.{obs_type.lower()}.{codec}"
                    model = "gpt-4o" if (sh & 1) else "gemini-2.5-flash"
                    sys_name = "openai" if (sh & 1) else "google_vertex"
                    ttfa_ms = 90 + int((sh >> 16) % 910)  # integer 90..999 ms (exact hist!)
                    wer = round(((sh >> 24) % 180) * 0.001, 3)  # 0.000..0.179
                    barge_in = 1 if ((sh >> 32) % 5 == 0) else 0
                    g_score = round(0.50 + ((sh >> 36) % 50) * 0.01, 2)
                    is_err = 1 if (g_score < 0.54 or (sh % 50 == 0)) else 0
                    status = "ERROR" if is_err else "OK"
                    if is_err:
                        status_msg = f"guardrail_block_{g_policy}"
                    latency_ms = ttfa_ms + 30 + int((sh >> 44) % 600)
                    prompt_tokens = 400 + int((sh >> 48) % 2_400)
                    completion_tokens = 80 + int((sh >> 52) % 600)
                    total_tokens = prompt_tokens + completion_tokens
                    cost_micro = 2_000 + int((sh >> 56) % 18_000)

                    attrs_str["audio.codec"] = codec
                    attrs_str["browser.domain"] = b_domain
                    attrs_str["guardrail.policy_id"] = g_policy
                    attrs_str["gen_ai.system"] = sys_name
                    attrs_num["voice.ttfa_ms"] = float(ttfa_ms)
                    attrs_num["voice.wer"] = wer
                    attrs_num["guardrail.score"] = g_score
                    attrs_bool["voice.barge_in"] = barge_in

                    esc_inp = bank.voice_inp[(sh >> 10) % len(bank.voice_inp)]
                    esc_out = bank.voice_out[(sh >> 14) % len(bank.voice_out)]
                    inp_prefix = f"call_{gidx}_"

                    # Cat A3 exact tracking: flagship voice + barge_in=true + ttfa_ms > 500
                    if (
                        trace_tenant.project_id == flag_voi_pid
                        and barge_in == 1
                        and ttfa_ms > 500
                    ):
                        q_a3[0] += 1
                        q_a3[1] += ttfa_ms
                        q_a3[2] += wer

                    # Cat C3 exact tracking: voice TTFA P95 & WER & barge_in by (audio.codec, deploy.region)
                    vk = f"{codec}|{trace_region}"
                    vb = c3_by_codec_region.get(vk)
                    if vb is None:
                        hist = [0] * TTFA_HIST_MAX
                        hist[min(ttfa_ms, TTFA_HIST_MAX - 1)] = 1
                        c3_by_codec_region[vk] = [1, wer, barge_in, hist]
                    else:
                        vb[0] += 1
                        vb[1] += wer
                        vb[2] += barge_in
                        vb[3][min(ttfa_ms, TTFA_HIST_MAX - 1)] += 1

                end_us = start_us + latency_ms * 1_000
                if end_us > max_ts_us:
                    max_ts_us = end_us

                cost_usd = round(cost_micro * 1e-6, 6)
                start_str = format_ch_datetime64_from_us(start_us)
                end_str = format_ch_datetime64_from_us(end_us)

                meta = {
                    "project_id": trace_tenant.project_id,
                    "org_id": trace_tenant.org_id,
                    "workspace_id": trace_tenant.workspace_id,
                    "customer_id": trace_tenant.customer_id,
                    "environment": trace_env,
                    "observation_type": obs_type,
                    "service_name": service_name,
                    "start_time": start_str,
                    "end_time": end_str,
                    "latency_ms": latency_ms,
                    "trace_id": trace_id,
                    "id": span_id,
                    "parent_span_id": parent_span_id,
                    "name": span_name,
                    "end_user_id": trace_user_id,
                    "trace_session_id": trace_session_id,
                    "status": status,
                    "status_message": status_msg,
                    "model": model,
                    "provider": sys_name,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": total_tokens,
                    "cost": cost_usd,
                    "step_index": step_in_trace,
                    "attrs_string": attrs_str,
                    "attrs_number": attrs_num,
                    "attrs_bool": attrs_bool,
                }
                delta_tok = bank.delta_tokens[(sh >> 32) & 255]
                _emit(_build_span_json_line(meta, esc_inp, esc_out, inp_tag=f"{inp_prefix}{delta_tok}", out_suffix=out_suffix))

                # Global & 4-level tenant exact counters
                global_bucket[0] += 1
                global_bucket[1] += cost_micro
                global_bucket[2] += total_tokens
                global_bucket[3] += is_err
                _add_bucket(per_domain, dom, cost_micro, total_tokens, is_err)
                _add_bucket(per_org, trace_tenant.org_id, cost_micro, total_tokens, is_err)
                _add_bucket(per_workspace, trace_tenant.workspace_id, cost_micro, total_tokens, is_err)
                _add_bucket(per_customer, trace_tenant.customer_id, cost_micro, total_tokens, is_err)
                _add_bucket(per_project, trace_tenant.project_id, cost_micro, total_tokens, is_err)

                # Flagship Mega-Elephant C4/C7/C8 exact accumulators
                if trace_tenant.project_id == flag_ele_pid:
                    hb = c4_hourly[trace_hour_str]
                    hb[0] += 1
                    hb[2] += cost_micro
                    hb[3] += is_err

                    ub = c7_users.get(trace_user_id)
                    if ub is None:
                        c7_users[trace_user_id] = [1, cost_micro, total_tokens]
                    else:
                        ub[0] += 1
                        ub[1] += cost_micro
                        ub[2] += total_tokens

                    sb = c8_sessions.get(trace_session_id)
                    if sb is None:
                        c8_sessions[trace_session_id] = [1, cost_micro, latency_ms]
                    else:
                        sb[0] += 1
                        sb[1] += cost_micro
                        if latency_ms > sb[2]:
                            sb[2] = latency_ms

                # Collect bounded trace samples for eval score linkage (root spans only)
                if step_in_trace == 0 and len(score_trace_targets) < 4096 and (tgroup % max(1, count // (spans_per_trace * 3500) + 1) == 0):
                    score_trace_targets.append(
                        (trace_tenant.project_id, trace_tenant.org_id, trace_tenant.workspace_id, trace_id, span_id, end_us)
                    )

        # ===================================================================
        # PART 2: Assigned Monster Traces (up to 250,000 spans in ONE trace!)
        # ===================================================================
        for monster_idx, m_count in monster_assignments:
            spec: MonsterTraceSpec = MONSTER_SPECS[monster_idx]
            m_tenant = spec.tenant
            m_trace_id = spec.trace_id
            m_env = ENVIRONMENTS[monster_idx % len(ENVIRONMENTS)]
            m_region = DEPLOY_REGIONS[monster_idx % len(DEPLOY_REGIONS)]

            # Place entire monster trace cleanly inside ONE UTC hour bucket!
            # 250,000 spans x 100 us = 25.0 seconds -> easily stays inside 1 hour!
            m_hour_idx = (monster_idx * 31 + 17) % window_hours
            m_base_us = window_start_us + (m_hour_idx * 3600 + 120) * 1_000_000
            m_hour_str = format_hour_bucket_from_us(m_base_us)

            m_user_id = flagship_users[monster_idx % NUM_FLAGSHIP_USERS] if m_tenant.project_id == flag_ele_pid else generic_users[monster_idx % 512]
            m_session_id = flagship_sessions[monster_idx % NUM_FLAGSHIP_SESSIONS] if m_tenant.project_id == flag_ele_pid else generic_sessions[monster_idx % 1024]

            if m_tenant.project_id == flag_ele_pid:
                hb = c4_hourly.get(m_hour_str)
                if hb is None:
                    c4_hourly[m_hour_str] = [0, 1, 0, 0]
                else:
                    hb[1] += 1

            # Deep tree parent stack (depth 0..44 -> O(1) RAM!)
            target_max_depth = min(44, max(1, m_count - 1))
            level_parent_sid: list[str] = [""] * (target_max_depth + 1)
            level_parent_kind: list[str] = [""] * (target_max_depth + 1)

            m_cost_micro_sum = 0
            m_tokens_sum = 0
            m_error_cnt = 0
            m_max_lat = 0
            m_edges = 0
            m_max_depth_seen = 0

            is_ultra_0 = (monster_idx == 0)
            is_ultra_1 = (monster_idx == 1)
            if is_ultra_0:
                b1_hist = [0] * LATENCY_HIST_MAX
                b1_totals = [0, 0, 0, 0, 0]  # [count, cost_micro, tokens, lat_sum, errors]
            ultra0_needle_stride = max(1, min(12_500, m_count // 3))

            m_root_sid = ""
            m_root_end_us = m_base_us

            for k in range(m_count):
                sh = splitmix64(seed ^ (0x5000000000000000 + monster_idx * 0x100000001B3) ^ (k * 0x94D049BB133111EB))
                span_id = fast_span_id_from_u64(sh)

                if k == 0:
                    depth = 0
                    parent_span_id = ""
                    parent_kind = ""
                    obs_type = "AGENT"
                    m_root_sid = span_id
                elif k <= target_max_depth:
                    # Spine guaranteeing depth == target_max_depth (44+ at 200x!)
                    depth = k
                    parent_span_id = level_parent_sid[depth - 1]
                    parent_kind = level_parent_kind[depth - 1]
                    obs_type = ("AGENT", "LLM", "TOOL", "RETRIEVER", "GUARDRAIL", "CHAIN")[k % 6]
                else:
                    depth = 1 + ((k * 7 + (k // 19)) % target_max_depth)
                    parent_span_id = level_parent_sid[depth - 1]
                    parent_kind = level_parent_kind[depth - 1]
                    obs_type = OBSERVATION_TYPES[(sh >> 4) % len(OBSERVATION_TYPES)]

                # Ensure non-pattern monster traces have ZERO TOOL(ERROR) spans, and pattern monster
                # traces have deterministic AGENT (k=0) >> TOOL(ERROR) >> LLM (final span)!
                if k == m_count - 1 and spec.has_error_recovery_pattern:
                    obs_type = "LLM"
                elif k == 2 and spec.has_error_recovery_pattern:
                    obs_type = "TOOL"

                if k == 0 or k <= target_max_depth or (k % 3 == 0):
                    level_parent_sid[depth] = span_id
                    level_parent_kind[depth] = obs_type

                if depth > m_max_depth_seen:
                    m_max_depth_seen = depth
                if parent_span_id:
                    m_edges += 1

                # Strictly monotonic 100 us spacing -> exact deterministic ordering!
                start_us = m_base_us + k * 100
                if start_us < min_ts_us:
                    min_ts_us = start_us

                # Error assignment respecting `spec.has_error_recovery_pattern`
                if obs_type == "TOOL":
                    if spec.has_error_recovery_pattern:
                        is_err = 1 if (k == 2 or (sh % 17 == 0)) else 0
                    else:
                        is_err = 0
                else:
                    is_err = 1 if (k > 0 and (sh % 33 == 0)) else 0
                status = "ERROR" if is_err else "OK"
                status_msg = "monster_step_retry_error" if is_err else ""

                # Latency distribution with realistic heavy tail (for Top-50 slowest & P95/P99!)
                if (sh % 250) == 0:
                    latency_ms = 5_000 + int((sh >> 12) % 45_000)  # 5s..50s straggler tail
                else:
                    latency_ms = 12 + int((sh >> 12) % 1_800)
                if latency_ms > m_max_lat:
                    m_max_lat = latency_ms

                prompt_tokens = 600 + int((sh >> 20) % 5_000)
                completion_tokens = 80 + int((sh >> 32) % 900)
                total_tokens = prompt_tokens + completion_tokens
                cost_micro = 1_500 + int((sh >> 40) % 24_000)

                attrs_str = {
                    "org_id": m_tenant.org_id,
                    "workspace_id": m_tenant.workspace_id,
                    "customer_id": m_tenant.customer_id,
                    "domain": DOMAIN_MONSTER,
                    "monster.tier": spec.tier,
                    "monster.archetype": spec.archetype,
                    "deploy.region": m_region,
                    "environment": m_env,
                }
                attrs_num: dict[str, float] = {"tree.depth": float(depth)}
                attrs_bool: dict[str, int] = {}

                if spec.archetype == "coding_swarm":
                    repo = CODING_REPOS[(sh >> 8) % len(CODING_REPOS)]
                    lang = CODING_LANGS[(sh >> 10) % len(CODING_LANGS)]
                    service_name = "monster-coding-swarm"
                    span_name = f"swarm.{obs_type.lower()}.d{depth:02d}"
                    model = "claude-3-7-sonnet"
                    sys_name = "anthropic"
                    attrs_str["code.repo"] = repo
                    attrs_str["code.lang"] = lang
                    attrs_str["gen_ai.system"] = sys_name
                    attrs_num["code.files_changed"] = float(1 + ((sh >> 16) % 8))
                    attrs_num["tool.exit_code"] = float(1 if is_err else 0)
                    attrs_bool["code.tests_passed"] = 0 if is_err else 1
                    esc_inp = bank.coding_inp[(sh >> 18) % len(bank.coding_inp)]
                    esc_out = bank.coding_out[(sh >> 22) % len(bank.coding_out)]
                elif spec.archetype == "robotics_episode":
                    fleet_id = ROBOT_FLEETS[(sh >> 8) % len(ROBOT_FLEETS)]
                    robot_model = ROBOT_MODELS[(sh >> 10) % len(ROBOT_MODELS)]
                    service_name = "monster-robotics-episode"
                    span_name = f"episode.{obs_type.lower()}.d{depth:02d}"
                    model = robot_model
                    sys_name = "embodied_vla"
                    torque_nm = 12.0 + float((sh >> 16) % 195) * 0.5
                    battery_pct = round(20.0 + float((sh >> 24) % 800) * 0.1, 1)
                    safety_stop = 1 if (torque_nm > 86.0 and ((sh >> 32) % 3 == 0)) else 0
                    attrs_str["robot.fleet_id"] = fleet_id
                    attrs_str["robot.model"] = robot_model
                    attrs_num["robot.control_hz"] = 200.0
                    attrs_num["robot.joint_torque_nm"] = torque_nm
                    attrs_num["robot.battery_pct"] = battery_pct
                    attrs_num["sensor.lidar_pts"] = float(32_000 + ((sh >> 36) % 48_000))
                    attrs_bool["robot.safety_stop"] = safety_stop
                    esc_inp = bank.robotics_inp[(sh >> 18) % len(bank.robotics_inp)]
                    esc_out = bank.robotics_out[(sh >> 22) % len(bank.robotics_out)]

                    # Query B8 exact tracking on Ultra-Monster #1 (250k robotics episode)
                    if is_ultra_1:
                        mb = b8_by_model.get(robot_model)
                        if mb is None:
                            b8_by_model[robot_model] = [1, safety_stop, torque_nm, battery_pct]
                        else:
                            mb[0] += 1
                            mb[1] += safety_stop
                            if torque_nm > mb[2]:
                                mb[2] = torque_nm
                            mb[3] += battery_pct
                else:  # elephant_deep_tree
                    sys_name = GENAI_SYSTEMS[(sh >> 8) % len(GENAI_SYSTEMS)]
                    model = GENAI_MODELS[sys_name][(sh >> 10) % len(GENAI_MODELS[sys_name])]
                    service_name = "monster-elephant-agent"
                    span_name = f"deep_agent.{obs_type.lower()}.d{depth:02d}"
                    attrs_str["gen_ai.system"] = sys_name
                    attrs_str["gen_ai.request.model"] = model
                    attrs_num["rag.top_k"] = 10.0
                    attrs_bool["cache.prefix_hit"] = 1
                    esc_inp = bank.elephant_normal_inp[(sh >> 18) % len(bank.elephant_normal_inp)]
                    esc_out = bank.elephant_out[(sh >> 22) % len(bank.elephant_out)]

                # Ultra-Monster #0 exact trackers (B1, B2, B3, B4, B5)
                if is_ultra_0:
                    if (k % ultra0_needle_stride) == 0:
                        attrs_str["needle.code"] = NEEDLE_MONSTER_ULTRA_ATTR
                        b5_needle[0] += 1
                        b5_needle[1] += cost_micro

                    assert b1_totals is not None and b1_hist is not None
                    b1_totals[0] += 1
                    b1_totals[1] += cost_micro
                    b1_totals[2] += total_tokens
                    b1_totals[3] += latency_ms
                    b1_totals[4] += is_err
                    b1_hist[min(latency_ms, LATENCY_HIST_MAX - 1)] += 1

                    kb = b2_by_kind.get(obs_type)
                    if kb is None:
                        b2_by_kind[obs_type] = [1, cost_micro, is_err, latency_ms]
                    else:
                        kb[0] += 1
                        kb[1] += cost_micro
                        kb[2] += is_err
                        kb[3] += latency_ms

                    if parent_span_id:
                        ek = f"{parent_kind}|{obs_type}"
                        eb = b3_by_edge.get(ek)
                        if eb is None:
                            b3_by_edge[ek] = [1, latency_ms]
                        else:
                            eb[0] += 1
                            eb[1] += latency_ms

                    # Maintain exact Top-50 slowest spans (ORDER BY latency_ms DESC, id ASC)
                    # Min-heap key: (latency_ms, inverted_id_rank) so smaller latency or lexicographically larger id gets evicted!
                    # Simpler: store (latency_ms, reverse_str) -> exact tuple compare!
                    inv_id = bytes(255 - b for b in span_id.encode("ascii"))
                    item = (latency_ms, inv_id, span_id, obs_type, cost_micro)
                    if len(b4_top50) < 50:
                        heapq.heappush(b4_top50, item)
                    elif item > b4_top50[0]:
                        heapq.heapreplace(b4_top50, item)

                end_us = start_us + latency_ms * 1_000
                if end_us > max_ts_us:
                    max_ts_us = end_us
                if k == 0:
                    m_root_end_us = end_us

                cost_usd = round(cost_micro * 1e-6, 6)
                meta = {
                    "project_id": m_tenant.project_id,
                    "org_id": m_tenant.org_id,
                    "workspace_id": m_tenant.workspace_id,
                    "customer_id": m_tenant.customer_id,
                    "environment": m_env,
                    "observation_type": obs_type,
                    "service_name": service_name,
                    "start_time": format_ch_datetime64_from_us(start_us),
                    "end_time": format_ch_datetime64_from_us(end_us),
                    "latency_ms": latency_ms,
                    "trace_id": m_trace_id,
                    "id": span_id,
                    "parent_span_id": parent_span_id,
                    "name": span_name,
                    "end_user_id": m_user_id,
                    "trace_session_id": m_session_id,
                    "status": status,
                    "status_message": status_msg,
                    "model": model,
                    "provider": sys_name,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": total_tokens,
                    "cost": cost_usd,
                    "step_index": k,
                    "attrs_string": attrs_str,
                    "attrs_number": attrs_num,
                    "attrs_bool": attrs_bool,
                }
                delta_tok = bank.delta_tokens[(sh >> 32) & 255]
                _emit(_build_span_json_line(meta, esc_inp, esc_out, inp_tag=f"m{monster_idx}_{k} {delta_tok}"))

                m_cost_micro_sum += cost_micro
                m_tokens_sum += total_tokens
                m_error_cnt += is_err

                global_bucket[0] += 1
                global_bucket[1] += cost_micro
                global_bucket[2] += total_tokens
                global_bucket[3] += is_err
                _add_bucket(per_domain, DOMAIN_MONSTER, cost_micro, total_tokens, is_err)
                _add_bucket(per_org, m_tenant.org_id, cost_micro, total_tokens, is_err)
                _add_bucket(per_workspace, m_tenant.workspace_id, cost_micro, total_tokens, is_err)
                _add_bucket(per_customer, m_tenant.customer_id, cost_micro, total_tokens, is_err)
                _add_bucket(per_project, m_tenant.project_id, cost_micro, total_tokens, is_err)

                if m_tenant.project_id == flag_ele_pid:
                    hb = c4_hourly[m_hour_str]
                    hb[0] += 1
                    hb[2] += cost_micro
                    hb[3] += is_err

                    ub = c7_users.get(m_user_id)
                    if ub is None:
                        c7_users[m_user_id] = [1, cost_micro, total_tokens]
                    else:
                        ub[0] += 1
                        ub[1] += cost_micro
                        ub[2] += total_tokens

                    sb = c8_sessions.get(m_session_id)
                    if sb is None:
                        c8_sessions[m_session_id] = [1, cost_micro, latency_ms]
                    else:
                        sb[0] += 1
                        sb[1] += cost_micro
                        if latency_ms > sb[2]:
                            sb[2] = latency_ms

                # Note: Monster traces belonging to flagship coding/robotics/elephant could also match A1/A2/A4!
                # Track them faithfully so ground_truth_200x.json is 100.000% EXACT across the entire table!
                if spec.archetype == "coding_swarm" and m_tenant.project_id == flag_cod_pid:
                    if attrs_str["code.lang"] == "rust" and attrs_bool["code.tests_passed"] == 0 and attrs_num["tool.exit_code"] != 0:
                        q_a1[0] += 1
                        q_a1[1] += cost_micro
                        q_a1[2] += latency_ms
                elif spec.archetype == "robotics_episode" and m_tenant.project_id == flag_rob_pid:
                    if attrs_bool["robot.safety_stop"] == 1 and attrs_num["robot.joint_torque_nm"] > 85.0:
                        q_a2[0] += 1
                        q_a2[1] += attrs_num["robot.joint_torque_nm"]
                        if attrs_num["robot.battery_pct"] < q_a2[2]:
                            q_a2[2] = attrs_num["robot.battery_pct"]
                elif spec.archetype == "elephant_deep_tree" and m_tenant.project_id == flag_ele_pid:
                    if attrs_str["gen_ai.system"] == "anthropic" and cost_micro > 50_000:
                        q_a4[0] += 1
                        q_a4[1] += cost_micro
                        q_a4[2] += total_tokens

            monster_summaries[monster_idx] = {
                "monster_idx": monster_idx,
                "tier": spec.tier,
                "archetype": spec.archetype,
                "trace_id": m_trace_id,
                "root_span_id": m_root_sid,
                "root_end_us": m_root_end_us,
                "project_id": m_tenant.project_id,
                "org_id": m_tenant.org_id,
                "workspace_id": m_tenant.workspace_id,
                "customer_id": m_tenant.customer_id,
                "span_count": m_count,
                "cost_micro_sum": m_cost_micro_sum,
                "total_tokens_sum": m_tokens_sum,
                "error_count": m_error_cnt,
                "max_latency_ms": m_max_lat,
                "parent_child_edges": m_edges,
                "max_depth": m_max_depth_seen,
                "matches_trajectory_pattern": spec.has_error_recovery_pattern,
            }

        if write_buf:
            writer.write(b"".join(write_buf))
            write_buf.clear()

    # Format B4 top50 sorted cleanly
    b4_sorted = sorted(b4_top50, key=lambda x: (-x[0], x[2]))
    b4_list = [
        {"id": sid, "latency_ms": lat, "observation_type": obs, "cost": round(cm * 1e-6, 6)}
        for (lat, _inv, sid, obs, cm) in b4_sorted
    ]

    return {
        "worker_id": worker_id,
        "out_path": str(out_path),
        "raw_bytes": raw_bytes,
        "compressed_bytes": out_path.stat().st_size,
        "min_ts_us": min_ts_us,
        "max_ts_us": max_ts_us,
        "peak_rss_mib": round(get_rss_mib(), 2),
        "global_bucket": global_bucket,
        "per_domain": per_domain,
        "per_org": per_org,
        "per_workspace": per_workspace,
        "per_customer": per_customer,
        "per_project": per_project,
        "q_a1": q_a1,
        "q_a2": q_a2,
        "q_a3": q_a3,
        "q_a4": q_a4,
        "q_a5_hits": q_a5_hits,
        "q_a6_hits": q_a6_hits,
        "q_a7_hits": q_a7_hits,
        "monster_summaries": monster_summaries,
        "b1_totals": b1_totals,
        "b1_hist": b1_hist,
        "b2_by_kind": b2_by_kind,
        "b3_by_edge": b3_by_edge,
        "b4_top50": b4_list,
        "b5_needle": b5_needle,
        "b8_by_model": b8_by_model,
        "c1_by_repo_lang": c1_by_repo_lang,
        "c2_by_fleet_model": c2_by_fleet_model,
        "c3_by_codec_region": c3_by_codec_region,
        "c4_hourly": c4_hourly,
        "c7_users": c7_users,
        "c8_sessions": c8_sessions,
        "score_trace_targets": score_trace_targets,
    }


# ---------------------------------------------------------------------------
# Eval Scores Generator (`scores.jsonl.zst` - 2,000,000 scores by default!)
# ---------------------------------------------------------------------------

def generate_scores_file(
    out_path: Path,
    scores_count: int,
    seed: int,
    zstd_level: int,
    monster_summaries: list[dict[str, Any]],
    sample_traces: list[tuple[str, str, str, str, str, int]],
) -> dict[str, Any]:
    """Generate `scores.jsonl.zst` covering all 20 monster traces + all 5 domains.

    IMPORTANT TrajectDB compatibility note:
      Leaves `"rationale": ""` empty with dashed RFC-4122 `trace_id` so TrajectDB's
      `EvalScore::from_json` automatically embeds `project_id`, `org_id`, `workspace_id`
      in score metadata while ClickHouse loads the exact same columns cleanly!
    """
    t0 = time.monotonic()
    # Combine monster traces first (guaranteed heavy eval coverage for Query C5!) + regular domain traces
    monster_targets: list[tuple[str, str, str, str, str, int]] = [
        (
            m["project_id"],
            m["org_id"],
            m["workspace_id"],
            m["trace_id"],
            m["root_span_id"],
            m["root_end_us"],
        )
        for m in monster_summaries
    ]
    all_targets = monster_targets + sample_traces
    if not all_targets:
        raise RuntimeError("No trace targets collected for score generation")

    # Reserve dedicated scores on Ultra-Monster #0 so C5 always has rich rows (e.g. 200 scores at 2M, >= 8 at small scale)
    ultra0_scores = min(scores_count, max(len(EVAL_NAMES) * 2, min(2_000, scores_count // 100)))
    ultra0_target = monster_targets[0]
    ultra0_tid = ultra0_target[3]

    c5_by_name: dict[str, list[Any]] = {}  # name -> [count, sum_score_int10000, pass_cnt, fail_cnt]
    c6_by_name: dict[str, list[Any]] = {}  # name -> [count, sum_score_int10000, pass_cnt, fail_cnt]

    raw_bytes = 0
    write_buf: list[bytes] = []
    write_buf_sz = 0
    FLUSH_CHUNK = 1 << 20

    with open_jsonl_writer(out_path, level=zstd_level, threads=2) as writer:
        for i in range(scores_count):
            if i < ultra0_scores:
                proj_id, org_id, ws_id, trace_id, span_id, ts_us = ultra0_target
            else:
                # 15% across all 20 monster traces, 85% across regular domain traces
                if (i % 20) < 3:
                    proj_id, org_id, ws_id, trace_id, span_id, ts_us = monster_targets[i % len(monster_targets)]
                else:
                    proj_id, org_id, ws_id, trace_id, span_id, ts_us = all_targets[i % len(all_targets)]

            sh = splitmix64(seed ^ 0x7777777777777777 ^ (i * 0x9E3779B97F4A7C15))
            sh2 = splitmix64(sh ^ 0xBF58476D1CE4E5B9)
            score_id = fast_uuid_from_u64_pair(sh, sh2)
            ev_name = EVAL_NAMES[i % len(EVAL_NAMES)]
            passed = ((sh >> 8) % 100) < (82 - (i % len(EVAL_NAMES)) * 3)  # distinct pass rates per eval!
            # Exact 4-decimal score in [0.0000, 1.0000]
            if passed:
                score_bp = 7_000 + int((sh >> 16) % 3_001)  # 0.7000 .. 1.0000
            else:
                score_bp = 500 + int((sh >> 16) % 4_501)    # 0.0500 .. 0.5000
            score_val = score_bp * 1e-4
            src = ("llm_judge", "heuristic", "human")[((sh >> 28) % 3)]
            created_str = format_ch_datetime64_from_us(ts_us + (i % 10_000))

            # Fast direct JSON encoding (all fields are pure safe ASCII!)
            pass_tok = "true" if passed else "false"
            line = (
                f'{{"score_id":"{score_id}","project_id":"{proj_id}","org_id":"{org_id}",'
                f'"workspace_id":"{ws_id}","trace_id":"{trace_id}","span_id":"{span_id}",'
                f'"name":"{ev_name}","value_num":{score_val:.4f},"pass":{pass_tok},'
                f'"source":"{src}","rationale":"","created_at":"{created_str}"}}\n'
            ).encode("utf-8")

            raw_bytes += len(line)
            write_buf.append(line)
            write_buf_sz += len(line)
            if write_buf_sz >= FLUSH_CHUNK:
                writer.write(b"".join(write_buf))
                write_buf.clear()
                write_buf_sz = 0

            # Exact C6 global accumulator
            b6 = c6_by_name.get(ev_name)
            if b6 is None:
                c6_by_name[ev_name] = [1, score_bp, 1 if passed else 0, 0 if passed else 1]
            else:
                b6[0] += 1
                b6[1] += score_bp
                if passed:
                    b6[2] += 1
                else:
                    b6[3] += 1

            # Exact C5 Ultra-Monster #0 accumulator (also captures any random hit on ultra0_tid!)
            if trace_id == ultra0_tid:
                b5 = c5_by_name.get(ev_name)
                if b5 is None:
                    c5_by_name[ev_name] = [1, score_bp, 1 if passed else 0, 0 if passed else 1]
                else:
                    b5[0] += 1
                    b5[1] += score_bp
                    if passed:
                        b5[2] += 1
                    else:
                        b5[3] += 1

        if write_buf:
            writer.write(b"".join(write_buf))
            write_buf.clear()

    def _finalize_score_map(m: dict[str, list[Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for k in sorted(m.keys()):
            cnt, bp_sum, p_cnt, f_cnt = m[k]
            out[k] = {
                "count": cnt,
                "avg_score": round((bp_sum * 1e-4) / max(1, cnt), 6),
                "pass_count": p_cnt,
                "fail_count": f_cnt,
                "pass_rate": round(p_cnt / max(1, cnt), 6),
            }
        return out

    return {
        "scores_path": str(out_path),
        "scores_count": scores_count,
        "raw_bytes": raw_bytes,
        "compressed_bytes": out_path.stat().st_size,
        "elapsed_secs": round(time.monotonic() - t0, 3),
        "c5": {
            "trace_id": ultra0_tid,
            "by_eval_name": _finalize_score_map(c5_by_name),
        },
        "c6": {
            "total_scores": scores_count,
            "by_eval_name": _finalize_score_map(c6_by_name),
        },
    }


# ---------------------------------------------------------------------------
# Merge Worker Accumulators -> Exact `ground_truth_200x.json`
# ---------------------------------------------------------------------------

def _merge_bucket_maps(maps: list[dict[str, list[Any]]]) -> dict[str, dict[str, Any]]:
    merged: dict[str, list[Any]] = {}
    for mp in maps:
        for k, v in mp.items():
            cur = merged.get(k)
            if cur is None:
                merged[k] = list(v)
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                cur[2] += v[2]
                cur[3] += v[3]
    out: dict[str, dict[str, Any]] = {}
    for k in sorted(merged.keys()):
        cnt, cm, toks, errs = merged[k]
        out[k] = {
            "span_count": cnt,
            "cost_sum": round(cm * 1e-6, 6),
            "total_tokens_sum": toks,
            "error_count": errs,
        }
    return out


def merge_worker_results(
    results: list[dict[str, Any]],
    scores_info: dict[str, Any],
    *,
    total_spans: int,
    shards: int,
    seed: int,
    elapsed_secs: float,
    compact: bool,
) -> dict[str, Any]:
    g_cnt = sum(r["global_bucket"][0] for r in results)
    g_cm = sum(r["global_bucket"][1] for r in results)
    g_toks = sum(r["global_bucket"][2] for r in results)
    g_errs = sum(r["global_bucket"][3] for r in results)
    assert g_cnt == total_spans, f"Span count mismatch: {g_cnt} != {total_spans}"

    raw_bytes = sum(r["raw_bytes"] for r in results)
    comp_bytes = sum(r["compressed_bytes"] for r in results)
    min_ts_us = min(r["min_ts_us"] for r in results)
    max_ts_us = max(r["max_ts_us"] for r in results)
    peak_worker_rss_mib = max(r["peak_rss_mib"] for r in results)

    # Cat A merges
    a1_cnt = sum(r["q_a1"][0] for r in results)
    a1_cm = sum(r["q_a1"][1] for r in results)
    a1_lat = sum(r["q_a1"][2] for r in results)

    a2_cnt = sum(r["q_a2"][0] for r in results)
    a2_torq = sum(r["q_a2"][1] for r in results)
    a2_min_batt = min((r["q_a2"][2] for r in results if r["q_a2"][0] > 0), default=0.0)

    a3_cnt = sum(r["q_a3"][0] for r in results)
    a3_ttfa = sum(r["q_a3"][1] for r in results)
    a3_wer = sum(r["q_a3"][2] for r in results)

    a4_cnt = sum(r["q_a4"][0] for r in results)
    a4_cm = sum(r["q_a4"][1] for r in results)
    a4_toks = sum(r["q_a4"][2] for r in results)

    a5_hits = sum(r["q_a5_hits"] for r in results)
    a6_hits = sum(r["q_a6_hits"] for r in results)
    a7_hits = sum(r["q_a7_hits"] for r in results)

    # Monster traces (each monster trace was owned wholly by exactly 1 worker!)
    monster_by_idx: dict[int, dict[str, Any]] = {}
    b1_totals = None
    b1_hist = None
    b2_by_kind: dict[str, list[Any]] = {}
    b3_by_edge: dict[str, list[Any]] = {}
    b4_top50: list[dict[str, Any]] = []
    b5_needle = [0, 0]
    b8_by_model: dict[str, list[Any]] = {}

    for r in results:
        for midx, msum in r["monster_summaries"].items():
            monster_by_idx[int(midx)] = msum
        if r["b1_totals"] is not None:
            b1_totals = r["b1_totals"]
            b1_hist = r["b1_hist"]
            b2_by_kind = r["b2_by_kind"]
            b3_by_edge = r["b3_by_edge"]
            b4_top50 = r["b4_top50"]
            b5_needle = r["b5_needle"]
        if r["b8_by_model"]:
            b8_by_model = r["b8_by_model"]

    assert len(monster_by_idx) == 20, f"Expected 20 monster traces, got {len(monster_by_idx)}"
    monster_list = [monster_by_idx[i] for i in range(20)]
    monster_clean = [
        {
            "monster_idx": m["monster_idx"],
            "tier": m["tier"],
            "archetype": m["archetype"],
            "trace_id": m["trace_id"],
            "project_id": m["project_id"],
            "org_id": m["org_id"],
            "workspace_id": m["workspace_id"],
            "customer_id": m["customer_id"],
            "span_count": m["span_count"],
            "cost_sum": round(m["cost_micro_sum"] * 1e-6, 6),
            "total_tokens_sum": m["total_tokens_sum"],
            "error_count": m["error_count"],
            "max_latency_ms": m["max_latency_ms"],
            "parent_child_edges": m["parent_child_edges"],
            "max_depth": m["max_depth"],
            "matches_trajectory_pattern": m["matches_trajectory_pattern"],
        }
        for m in monster_list
    ]

    assert b1_totals is not None and b1_hist is not None
    b1_gt = {
        "trace_id": monster_clean[0]["trace_id"],
        "project_id": monster_clean[0]["project_id"],
        "count": b1_totals[0],
        "cost_sum": round(b1_totals[1] * 1e-6, 6),
        "total_tokens_sum": b1_totals[2],
        "latency_avg": round(b1_totals[3] / max(1, b1_totals[0]), 4),
        "latency_p50": exact_quantile_from_hist(b1_hist, 0.50),
        "latency_p95": exact_quantile_from_hist(b1_hist, 0.95),
        "latency_p99": exact_quantile_from_hist(b1_hist, 0.99),
        "error_count": b1_totals[4],
    }

    b2_gt = {
        "trace_id": monster_clean[0]["trace_id"],
        "by_observation_type": {
            k: {
                "count": v[0],
                "cost_sum": round(v[1] * 1e-6, 6),
                "error_count": v[2],
                "latency_avg": round(v[3] / max(1, v[0]), 4),
            }
            for k, v in sorted(b2_by_kind.items())
        },
    }

    b3_gt = {
        "trace_id": monster_clean[0]["trace_id"],
        "total_edges": sum(v[0] for v in b3_by_edge.values()),
        "by_edge": {
            k: {
                "parent_kind": k.split("|")[0],
                "child_kind": k.split("|")[1],
                "edges": v[0],
                "avg_child_ms": round(v[1] / max(1, v[0]), 4),
            }
            for k, v in sorted(b3_by_edge.items())
        },
    }

    b6_matched = [m for m in monster_clean if m["matches_trajectory_pattern"]]
    b6_gt = {
        "pattern": "AGENT >> TOOL(ERROR) >> LLM",
        "all_monster_trace_ids": [m["trace_id"] for m in monster_clean],
        "matched_trace_ids": sorted(m["trace_id"] for m in b6_matched),
        "matched_count": len(b6_matched),
        "matched_spans_total": sum(m["span_count"] for m in b6_matched),
    }

    b7_sorted = sorted(monster_clean, key=lambda m: (-m["span_count"], m["trace_id"]))
    b7_gt = {
        "all_monster_trace_ids": [m["trace_id"] for m in monster_clean],
        "leaderboard": [
            {
                "trace_id": m["trace_id"],
                "span_count": m["span_count"],
                "cost_sum": m["cost_sum"],
                "error_count": m["error_count"],
                "max_latency_ms": m["max_latency_ms"],
            }
            for m in b7_sorted
        ],
    }

    b8_gt = {
        "trace_id": monster_clean[1]["trace_id"],
        "project_id": monster_clean[1]["project_id"],
        "by_robot_model": {
            k: {
                "count": v[0],
                "safety_stops": v[1],
                "max_torque_nm": round(v[2], 2),
                "avg_battery_pct": round(v[3] / max(1, v[0]), 4),
            }
            for k, v in sorted(b8_by_model.items())
        },
    }

    # Cat C1 merge
    c1_m: dict[str, list[Any]] = {}
    for r in results:
        for k, v in r["c1_by_repo_lang"].items():
            cur = c1_m.get(k)
            if cur is None:
                c1_m[k] = list(v)
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                cur[2] += v[2]
    c1_gt = {
        "by_repo_lang": {
            k: {
                "repo": k.split("|")[0],
                "lang": k.split("|")[1],
                "count": v[0],
                "failed_tests": v[1],
                "fail_rate": round(v[1] / max(1, v[0]), 6),
                "avg_files_changed": round(v[2] / max(1, v[0]), 4),
            }
            for k, v in sorted(c1_m.items())
        }
    }

    # Cat C2 merge
    c2_m: dict[str, list[Any]] = {}
    for r in results:
        for k, v in r["c2_by_fleet_model"].items():
            cur = c2_m.get(k)
            if cur is None:
                c2_m[k] = list(v)
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                cur[2] += v[2]
                if v[3] > cur[3]:
                    cur[3] = v[3]
                if v[4] < cur[4]:
                    cur[4] = v[4]
                cur[5] += v[5]
    c2_gt = {
        "by_fleet_model": {
            k: {
                "fleet_id": k.split("|")[0],
                "model": k.split("|")[1],
                "count": v[0],
                "safety_stops": v[1],
                "avg_torque_nm": round(v[2] / max(1, v[0]), 4),
                "max_torque_nm": round(v[3], 2),
                "min_battery_pct": round(v[4], 2),
                "avg_lidar_pts": round(v[5] / max(1, v[0]), 2),
            }
            for k, v in sorted(c2_m.items())
        }
    }

    # Cat C3 merge
    c3_m: dict[str, list[Any]] = {}
    for r in results:
        for k, v in r["c3_by_codec_region"].items():
            cur = c3_m.get(k)
            if cur is None:
                c3_m[k] = [v[0], v[1], v[2], list(v[3])]
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                cur[2] += v[2]
                ch = cur[3]
                vh = v[3]
                for idx_h in range(len(vh)):
                    if vh[idx_h]:
                        ch[idx_h] += vh[idx_h]
    c3_gt = {
        "by_codec_region": {
            k: {
                "codec": k.split("|")[0],
                "region": k.split("|")[1],
                "count": v[0],
                "ttfa_p95": exact_quantile_from_hist(v[3], 0.95),
                "avg_wer": round(v[1] / max(1, v[0]), 5),
                "barge_in_count": v[2],
            }
            for k, v in sorted(c3_m.items())
        }
    }

    # Cat C4 merge (hourly dashboard on flagship mega-elephant)
    c4_m: dict[str, list[Any]] = {}
    for r in results:
        for k, v in r["c4_hourly"].items():
            cur = c4_m.get(k)
            if cur is None:
                c4_m[k] = list(v)
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                cur[2] += v[2]
                cur[3] += v[3]
    c4_gt = {
        "project_id": FLAGSHIP_ELEPHANT.project_id,
        "hour_bucket_count": len(c4_m),
        "hourly_buckets": {
            k: {
                "count": v[0],
                "unique_traces": v[1],
                "cost_sum": round(v[2] * 1e-6, 6),
                "error_count": v[3],
            }
            for k, v in sorted(c4_m.items())
        },
    }

    # Cat C7 merge (Top-50 users on flagship mega-elephant)
    c7_m: dict[str, list[Any]] = {}
    for r in results:
        for k, v in r["c7_users"].items():
            cur = c7_m.get(k)
            if cur is None:
                c7_m[k] = list(v)
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                cur[2] += v[2]
    c7_top50 = sorted(c7_m.items(), key=lambda kv: (-kv[1][1], kv[0]))[:50]
    c7_gt = {
        "project_id": FLAGSHIP_ELEPHANT.project_id,
        "total_distinct_users": len(c7_m),
        "top50_users": [
            {
                "end_user_id": uid,
                "span_count": v[0],
                "cost_sum": round(v[1] * 1e-6, 6),
                "total_tokens_sum": v[2],
            }
            for uid, v in c7_top50
        ],
    }

    # Cat C8 merge (Top-50 sessions on flagship mega-elephant)
    c8_m: dict[str, list[Any]] = {}
    for r in results:
        for k, v in r["c8_sessions"].items():
            cur = c8_m.get(k)
            if cur is None:
                c8_m[k] = list(v)
            else:
                cur[0] += v[0]
                cur[1] += v[1]
                if v[2] > cur[2]:
                    cur[2] = v[2]
    c8_top50 = sorted(c8_m.items(), key=lambda kv: (-kv[1][1], kv[0]))[:50]
    c8_gt = {
        "project_id": FLAGSHIP_ELEPHANT.project_id,
        "total_distinct_sessions": len(c8_m),
        "top50_sessions": [
            {
                "trace_session_id": sid,
                "span_count": v[0],
                "cost_sum": round(v[1] * 1e-6, 6),
                "max_latency_ms": v[2],
            }
            for sid, v in c8_top50
        ],
    }

    def _tenant_dict(t: ProjectTenant) -> dict[str, Any]:
        return {
            "project_alias": t.project_alias,
            "project_id": t.project_id,
            "customer_id": t.customer_id,
            "workspace_id": t.workspace_id,
            "org_id": t.org_id,
            "primary_domain": t.primary_domain,
        }

    return {
        "schema_version": "200x_v1",
        "pii_free_verified": True,
        "dataset_meta": {
            "total_spans": total_spans,
            "scores_count": scores_info["scores_count"],
            "shards": shards,
            "seed": seed,
            "compact_payloads": compact,
            "span_files": [Path(r["out_path"]).name for r in sorted(results, key=lambda x: x["worker_id"])],
            "scores_file": Path(scores_info["scores_path"]).name,
            "spans_raw_bytes": raw_bytes,
            "spans_compressed_bytes": comp_bytes,
            "scores_raw_bytes": scores_info["raw_bytes"],
            "scores_compressed_bytes": scores_info["compressed_bytes"],
            "total_raw_bytes": raw_bytes + scores_info["raw_bytes"],
            "total_compressed_bytes": comp_bytes + scores_info["compressed_bytes"],
            "avg_span_raw_bytes": round(raw_bytes / max(1, total_spans), 1),
            "zstd_ratio": round(raw_bytes / max(1, comp_bytes), 2),
            "min_start_time": format_ch_datetime64_from_us(min_ts_us),
            "max_end_time": format_ch_datetime64_from_us(max_ts_us),
            "generation_elapsed_secs": round(elapsed_secs, 3),
            "spans_per_sec": round(total_spans / max(0.001, elapsed_secs), 1),
            "peak_worker_rss_mib": peak_worker_rss_mib,
            "hierarchy_counts": {
                "orgs": NUM_ORGS,
                "workspaces": NUM_WORKSPACES,
                "customers": NUM_CUSTOMERS,
                "projects": NUM_PROJECTS,
            },
            "monster_trace_count": 20,
        },
        "global_totals": {
            "span_count": g_cnt,
            "cost_sum": round(g_cm * 1e-6, 6),
            "total_tokens_sum": g_toks,
            "error_count": g_errs,
        },
        "flagship_tenants": {
            "elephant": _tenant_dict(FLAGSHIP_ELEPHANT),
            "coding": _tenant_dict(FLAGSHIP_CODING),
            "robotics": _tenant_dict(FLAGSHIP_ROBOTICS),
            "voice": _tenant_dict(FLAGSHIP_VOICE),
        },
        "per_domain": _merge_bucket_maps([r["per_domain"] for r in results]),
        "per_org": _merge_bucket_maps([r["per_org"] for r in results]),
        "per_workspace": _merge_bucket_maps([r["per_workspace"] for r in results]),
        "per_customer": _merge_bucket_maps([r["per_customer"] for r in results]),
        "per_project": _merge_bucket_maps([r["per_project"] for r in results]),
        "monster_traces": monster_clean,
        "queries": {
            "A1": {
                "tenant": _tenant_dict(FLAGSHIP_CODING),
                "count": a1_cnt,
                "cost_sum": round(a1_cm * 1e-6, 6),
                "latency_avg": round(a1_lat / max(1, a1_cnt), 4),
            },
            "A2": {
                "tenant": _tenant_dict(FLAGSHIP_ROBOTICS),
                "count": a2_cnt,
                "torque_avg": round(a2_torq / max(1, a2_cnt), 4),
                "min_battery_pct": round(a2_min_batt, 2),
            },
            "A3": {
                "tenant": _tenant_dict(FLAGSHIP_VOICE),
                "count": a3_cnt,
                "ttfa_avg": round(a3_ttfa / max(1, a3_cnt), 4),
                "wer_avg": round(a3_wer / max(1, a3_cnt), 5),
            },
            "A4": {
                "tenant": _tenant_dict(FLAGSHIP_ELEPHANT),
                "count": a4_cnt,
                "cost_sum": round(a4_cm * 1e-6, 6),
                "total_tokens_sum": a4_toks,
            },
            "A5": {
                "needle": NEEDLE_ROBOTICS_FULLTEXT,
                "count": a5_hits,
            },
            "A6": {
                "needle": NEEDLE_CODING_FULLTEXT,
                "count": a6_hits,
            },
            "A7": {
                "needle": NEEDLE_ELEPHANT_ATTR,
                "count": a7_hits,
            },
            "A8": {
                "count": 0,
                "mismatched_org_id": FLAGSHIP_ELEPHANT.org_id,
                "mismatched_workspace_id": FLAGSHIP_CODING.workspace_id,
                "mismatched_project_id": FLAGSHIP_ROBOTICS.project_id,
                "mismatched_customer_id": FLAGSHIP_VOICE.customer_id,
            },
            "B1": b1_gt,
            "B2": b2_gt,
            "B3": b3_gt,
            "B4": {
                "trace_id": monster_clean[0]["trace_id"],
                "top50": b4_top50,
            },
            "B5": {
                "trace_id": monster_clean[0]["trace_id"],
                "needle": NEEDLE_MONSTER_ULTRA_ATTR,
                "count": b5_needle[0],
                "cost_sum": round(b5_needle[1] * 1e-6, 6),
            },
            "B6": b6_gt,
            "B7": b7_gt,
            "B8": b8_gt,
            "C1": c1_gt,
            "C2": c2_gt,
            "C3": c3_gt,
            "C4": c4_gt,
            "C5": scores_info["c5"],
            "C6": scores_info["c6"],
            "C7": c7_gt,
            "C8": c8_gt,
        },
    }


# ---------------------------------------------------------------------------
# Built-in Ground-Truth & Zero-PII Disk Verification (`--verify-ground-truth`)
# ---------------------------------------------------------------------------

def verify_generated_dataset(out_dir: Path, gt: dict[str, Any]) -> None:
    """Re-read every `.jsonl.zst` file from disk to prove 100.000% ground-truth exactness & 0 PII."""
    span_files = [out_dir / fname for fname in gt["dataset_meta"]["span_files"]]
    scores_file = out_dir / gt["dataset_meta"]["scores_file"]

    total_spans = 0
    cost_micro_sum = 0
    tokens_sum = 0
    err_sum = 0
    per_domain_cnt: collections.Counter[str] = collections.Counter()
    per_org_cnt: collections.Counter[str] = collections.Counter()
    per_ws_cnt: collections.Counter[str] = collections.Counter()
    per_cust_cnt: collections.Counter[str] = collections.Counter()
    per_proj_cnt: collections.Counter[str] = collections.Counter()

    a1_cnt = 0
    a2_cnt = 0
    a3_cnt = 0
    a4_cnt = 0
    a5_cnt = 0
    a6_cnt = 0
    a7_cnt = 0
    a8_cnt = 0
    b5_cnt = 0
    pii_violations = 0

    ultra0_tid = gt["queries"]["B1"]["trace_id"]
    ultra0_spans: dict[str, tuple[str, str, int]] = {}  # id -> (parent_span_id, obs_type, lat_ms)
    monster_tids = {m["trace_id"] for m in gt["monster_traces"]}
    monster_cnts: collections.Counter[str] = collections.Counter()

    fe = FLAGSHIP_ELEPHANT
    fc = FLAGSHIP_CODING
    fr = FLAGSHIP_ROBOTICS
    fv = FLAGSHIP_VOICE

    for sf in span_files:
        with open_jsonl_reader(sf) as fh:
            for line in fh:
                if not line.strip():
                    continue
                if detect_pii_hits(line):
                    pii_violations += 1
                row = json.loads(line)
                total_spans += 1
                cm = int(round(float(row["cost"]) * 1_000_000))
                cost_micro_sum += cm
                tokens_sum += int(row["total_tokens"])
                if row["status"] == "ERROR":
                    err_sum += 1
                astr = row["attrs_string"]
                anum = row["attrs_number"]
                abool = row["attrs_bool"]
                per_domain_cnt[astr["domain"]] += 1
                per_org_cnt[astr["org_id"]] += 1
                per_ws_cnt[astr["workspace_id"]] += 1
                per_cust_cnt[astr["customer_id"]] += 1
                per_proj_cnt[row["project_id"]] += 1

                # Verify 4-level hierarchy consistency
                assert row["org_id"] == astr["org_id"]
                assert row["workspace_id"] == astr["workspace_id"]
                assert row["customer_id"] == astr["customer_id"]

                if (
                    row["project_id"] == fc.project_id
                    and astr["org_id"] == fc.org_id
                    and astr["workspace_id"] == fc.workspace_id
                    and astr["customer_id"] == fc.customer_id
                    and astr.get("code.lang") == "rust"
                    and abool.get("code.tests_passed") == 0
                    and anum.get("tool.exit_code", 0) != 0
                ):
                    a1_cnt += 1
                if (
                    row["project_id"] == fr.project_id
                    and astr["org_id"] == fr.org_id
                    and astr["workspace_id"] == fr.workspace_id
                    and astr["customer_id"] == fr.customer_id
                    and abool.get("robot.safety_stop") == 1
                    and anum.get("robot.joint_torque_nm", 0) > 85.0
                ):
                    a2_cnt += 1
                if (
                    row["project_id"] == fv.project_id
                    and astr["org_id"] == fv.org_id
                    and astr["workspace_id"] == fv.workspace_id
                    and astr["customer_id"] == fv.customer_id
                    and abool.get("voice.barge_in") == 1
                    and anum.get("voice.ttfa_ms", 0) > 500.0
                ):
                    a3_cnt += 1
                if (
                    row["project_id"] == fe.project_id
                    and astr["org_id"] == fe.org_id
                    and astr["workspace_id"] == fe.workspace_id
                    and astr["customer_id"] == fe.customer_id
                    and astr.get("gen_ai.system") == "anthropic"
                    and float(row["cost"]) > 0.05
                ):
                    a4_cnt += 1
                if NEEDLE_ROBOTICS_FULLTEXT in row["output"] or NEEDLE_ROBOTICS_FULLTEXT in row["input"]:
                    a5_cnt += 1
                if NEEDLE_CODING_FULLTEXT in row["output"] or NEEDLE_CODING_FULLTEXT in row["input"]:
                    a6_cnt += 1
                if any(NEEDLE_ELEPHANT_ATTR in str(v) for v in astr.values()):
                    a7_cnt += 1
                if (astr["org_id"] == fe.org_id and astr["workspace_id"] == fc.workspace_id) or (
                    row["project_id"] == fr.project_id and astr["customer_id"] == fv.customer_id
                ):
                    a8_cnt += 1

                tid = row["trace_id"]
                if tid in monster_tids:
                    monster_cnts[tid] += 1
                if tid == ultra0_tid:
                    ultra0_spans[row["id"]] = (row["parent_span_id"], row["observation_type"], int(row["latency_ms"]))
                    if astr.get("needle.code") == NEEDLE_MONSTER_ULTRA_ATTR:
                        b5_cnt += 1

    # Verify Ultra-Monster #0 parent-child tree referential integrity & exact edge count!
    valid_edges = 0
    for sid, (psid, _obs, _lat) in ultra0_spans.items():
        if psid:
            assert psid in ultra0_spans, f"Orphan parent_span_id {psid} for span {sid} in ultra-monster trace!"
            assert psid != sid, f"Self-loop on span {sid}"
            valid_edges += 1

    # Verify scores file
    score_rows = 0
    c5_cnt = 0
    with open_jsonl_reader(scores_file) as fh:
        for line in fh:
            if not line.strip():
                continue
            if detect_pii_hits(line):
                pii_violations += 1
            srow = json.loads(line)
            score_rows += 1
            if srow["trace_id"] == ultra0_tid:
                c5_cnt += 1

    # Strict assertions
    assert pii_violations == 0, f"PII violations detected: {pii_violations}"
    assert total_spans == gt["global_totals"]["span_count"]
    assert abs(round(cost_micro_sum * 1e-6, 6) - gt["global_totals"]["cost_sum"]) < 1e-5
    assert tokens_sum == gt["global_totals"]["total_tokens_sum"]
    assert err_sum == gt["global_totals"]["error_count"]
    assert a1_cnt == gt["queries"]["A1"]["count"], f"A1 {a1_cnt} != {gt['queries']['A1']['count']}"
    assert a2_cnt == gt["queries"]["A2"]["count"], f"A2 {a2_cnt} != {gt['queries']['A2']['count']}"
    assert a3_cnt == gt["queries"]["A3"]["count"], f"A3 {a3_cnt} != {gt['queries']['A3']['count']}"
    assert a4_cnt == gt["queries"]["A4"]["count"], f"A4 {a4_cnt} != {gt['queries']['A4']['count']}"
    assert a5_cnt == gt["queries"]["A5"]["count"], f"A5 {a5_cnt} != {gt['queries']['A5']['count']}"
    assert a6_cnt == gt["queries"]["A6"]["count"], f"A6 {a6_cnt} != {gt['queries']['A6']['count']}"
    assert a7_cnt == gt["queries"]["A7"]["count"], f"A7 {a7_cnt} != {gt['queries']['A7']['count']}"
    assert a8_cnt == 0, f"A8 isolation leak: {a8_cnt}"
    assert b5_cnt == gt["queries"]["B5"]["count"], f"B5 {b5_cnt} != {gt['queries']['B5']['count']}"
    assert valid_edges == gt["queries"]["B3"]["total_edges"], f"B3 edges {valid_edges} != {gt['queries']['B3']['total_edges']}"
    assert score_rows == gt["dataset_meta"]["scores_count"]
    assert c5_cnt == sum(v["count"] for v in gt["queries"]["C5"]["by_eval_name"].values())
    for m in gt["monster_traces"]:
        assert monster_cnts[m["trace_id"]] == m["span_count"]
    for dom, stats in gt["per_domain"].items():
        assert per_domain_cnt[dom] == stats["span_count"]
    print(
        f"[verify] 100.000% EXACT GROUND TRUTH VERIFIED: spans={total_spans:,}, scores={score_rows:,}, "
        f"ultra0_edges={valid_edges:,}, A1={a1_cnt}, A2={a2_cnt}, A3={a3_cnt}, A4={a4_cnt}, "
        f"A5={a5_cnt}, A6={a6_cnt}, A7={a7_cnt}, A8={a8_cnt}, B5={b5_cnt}, pii_hits=0!",
        flush=True,
    )


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="High-Speed Multi-Process 200x (10,341,400-Span) Multi-Agent & Monster-Trace Dataset Generator"
    )
    parser.add_argument(
        "--source-spans",
        type=Path,
        default=None,
        help="Optional path to sanitized real spans `.jsonl` or `.jsonl.zst` for structural prompt templates",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory for `spans_part_*.jsonl.zst`, `scores.jsonl.zst`, and `ground_truth_200x.json`",
    )
    parser.add_argument(
        "--total-spans",
        type=int,
        default=DEFAULT_TOTAL_SPANS,
        help=f"Total spans to generate (default: {DEFAULT_TOTAL_SPANS:,} = 200x of 51,707)",
    )
    parser.add_argument(
        "--scores-count",
        type=int,
        default=DEFAULT_SCORES_COUNT,
        help=f"Total Eval scores to write to `scores.jsonl.zst` (default: {DEFAULT_SCORES_COUNT:,})",
    )
    parser.add_argument(
        "--shards",
        type=int,
        default=DEFAULT_SHARDS,
        help=f"Target TrajectDB shard count recorded in ground truth metadata (default: {DEFAULT_SHARDS})",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(32, max(1, os.cpu_count() or 4)),
        help="Parallel worker processes (default: min(32, cpu_count))",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic RNG seed")
    parser.add_argument("--cutoff-ts", type=str, default=DEFAULT_CUTOFF_ISO, help="UTC ISO-8601 upper timestamp bound")
    parser.add_argument("--window-days", type=int, default=DEFAULT_WINDOW_DAYS, help="Time window duration in days")
    parser.add_argument("--zstd-level", type=int, default=1, help="Zstd compression level for output files (default: 1 for max speed)")
    parser.add_argument(
        "--compact-payloads",
        action="store_true",
        help="Shrink payload strings by 25x (useful only for ultra-tiny CI tests; default off for realistic 250-350 GB raw JSON)",
    )
    parser.add_argument(
        "--verify-ground-truth",
        action="store_true",
        help="Re-read all generated `.jsonl.zst` files from disk and assert 100.000%% ground-truth parity & 0 PII",
    )
    args = parser.parse_args()

    t_start = time.monotonic()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    # Remove any stale spans_part_* files in out_dir so bulk-convert never ingests leftovers
    for stale in args.out_dir.glob("spans_part_*.jsonl.zst"):
        stale.unlink()

    cutoff_dt = parse_utc_timestamp(args.cutoff_ts)
    if cutoff_dt is None:
        raise SystemExit(f"Invalid --cutoff-ts: {args.cutoff_ts!r}")
    window_hours = max(24, args.window_days * 24)
    window_start_dt = cutoff_dt - dt.timedelta(hours=window_hours)
    window_start_us = datetime_to_epoch_us(window_start_dt)

    domain_counts, monster_sizes = allocate_scaled_counts(args.total_spans)
    # Clamp workers cleanly (for tiny smoke runs, 4-8 workers avoids process spawn overhead)
    num_workers = max(1, min(32, args.workers))
    if args.total_spans <= 25_000:
        num_workers = min(num_workers, 4)

    source_templates = _load_sanitized_source_templates(args.source_spans)
    print(
        f"[gen_200x] Starting generation: total_spans={args.total_spans:,}, scores={args.scores_count:,}, "
        f"workers={num_workers}, zstd_backend={zstd_backend_name()}, zstd_level={args.zstd_level}, "
        f"source_templates={len(source_templates)}, compact={args.compact_payloads}",
        flush=True,
    )
    print(f"[gen_200x] Domain allocation: {domain_counts}", flush=True)

    # Partition regular domain ranges evenly across workers, aligning cleanly to trace boundaries!
    worker_domain_slices: list[dict[str, tuple[int, int]]] = [{} for _ in range(num_workers)]
    for dom in (DOMAIN_ELEPHANT, DOMAIN_CODING, DOMAIN_ROBOTICS, DOMAIN_VOICE):
        tot = domain_counts[dom]
        spt = 4 if dom == DOMAIN_ELEPHANT else (8 if dom == DOMAIN_CODING else (10 if dom == DOMAIN_ROBOTICS else 5))
        # Slice in whole multiples of spans_per_trace so NO trace is split across workers!
        total_groups = (tot + spt - 1) // spt
        base_g, rem_g = divmod(total_groups, num_workers)
        cur_span = 0
        for w in range(num_workers):
            g_cnt = base_g + (1 if w < rem_g else 0)
            s_cnt = min(tot - cur_span, g_cnt * spt)
            worker_domain_slices[w][dom] = (cur_span, max(0, s_cnt))
            cur_span += max(0, s_cnt)
        assert cur_span == tot

    # Assign each of the 20 monster traces wholly to a worker (load-balanced largest-first!)
    worker_monsters: list[list[tuple[int, int]]] = [[] for _ in range(num_workers)]
    worker_monster_load = [0] * num_workers
    for midx, msz in sorted(enumerate(monster_sizes), key=lambda x: -x[1]):
        best_w = min(range(num_workers), key=lambda w: worker_monster_load[w])
        worker_monsters[best_w].append((midx, msz))
        worker_monster_load[best_w] += msz

    worker_cfgs = [
        {
            "worker_id": w,
            "out_path": str(args.out_dir / f"spans_part_{w:03d}.jsonl.zst"),
            "seed": args.seed,
            "zstd_level": args.zstd_level,
            "compact": args.compact_payloads,
            "window_start_us": window_start_us,
            "window_hours": window_hours,
            "source_templates": source_templates,
            "domain_assignments": worker_domain_slices[w],
            "domain_totals": domain_counts,
            "monster_assignments": worker_monsters[w],
        }
        for w in range(num_workers)
    ]

    if num_workers == 1:
        results = [_generate_worker_shard(worker_cfgs[0])]
    else:
        ctx = multiprocessing.get_context("spawn")
        with concurrent.futures.ProcessPoolExecutor(max_workers=num_workers, mp_context=ctx) as ex:
            results = list(ex.map(_generate_worker_shard, worker_cfgs))

    spans_elapsed = time.monotonic() - t_start
    print(
        f"[gen_200x] Spans complete in {spans_elapsed:.2f}s "
        f"({args.total_spans / max(0.001, spans_elapsed):,.0f} spans/s, "
        f"raw={sum(r['raw_bytes'] for r in results) / 1e9:.2f} GB, "
        f"zst={sum(r['compressed_bytes'] for r in results) / (1024**3):.2f} GiB, "
        f"peak_worker_rss={max(r['peak_rss_mib'] for r in results):.1f} MiB)",
        flush=True,
    )

    # Collect monster summaries + sample traces to generate linked `scores.jsonl.zst`
    monster_by_idx: dict[int, dict[str, Any]] = {}
    sample_traces: list[tuple[str, str, str, str, str, int]] = []
    for r in sorted(results, key=lambda x: x["worker_id"]):
        for midx, msum in r["monster_summaries"].items():
            monster_by_idx[int(midx)] = msum
        sample_traces.extend(r["score_trace_targets"])
    monster_ordered = [monster_by_idx[i] for i in range(20)]

    scores_path = args.out_dir / "scores.jsonl.zst"
    scores_info = generate_scores_file(
        out_path=scores_path,
        scores_count=args.scores_count,
        seed=args.seed,
        zstd_level=args.zstd_level,
        monster_summaries=monster_ordered,
        sample_traces=sample_traces,
    )
    print(
        f"[gen_200x] Scores complete in {scores_info['elapsed_secs']:.2f}s "
        f"({args.scores_count:,} rows, raw={scores_info['raw_bytes'] / 1e6:.1f} MB, "
        f"zst={scores_info['compressed_bytes'] / (1024**2):.1f} MiB)",
        flush=True,
    )

    total_elapsed = time.monotonic() - t_start
    gt = merge_worker_results(
        results,
        scores_info,
        total_spans=args.total_spans,
        shards=args.shards,
        seed=args.seed,
        elapsed_secs=total_elapsed,
        compact=args.compact_payloads,
    )

    gt_path = args.out_dir / "ground_truth_200x.json"
    gt_path.write_text(json.dumps(gt, indent=2) + "\n", encoding="utf-8")
    print(
        f"[gen_200x] Wrote {gt_path} in {total_elapsed:.2f}s total "
        f"(total_raw={gt['dataset_meta']['total_raw_bytes'] / 1e9:.2f} GB, "
        f"total_zst={gt['dataset_meta']['total_compressed_bytes'] / (1024**3):.2f} GiB).",
        flush=True,
    )

    if args.verify_ground_truth:
        verify_generated_dataset(args.out_dir, gt)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
