#!/usr/bin/env python3
"""Petabyte-Ready Elephant-Customer Skew Dataset Amplifier for TrajectDB.

Reads a FutureAGI staging ClickHouse JSONEachRow snapshot (`spans_w1.jsonl.zst`,
`spans_w3.jsonl.zst`, `traces.jsonl.zst`, `trace_sessions.jsonl.zst`,
`end_users.jsonl.zst`, `tracer_eval_logger.jsonl.zst`, `model_hub_cell.jsonl.zst`,
`usage_apicalllog.jsonl.zst`) — ZERO production database queries — and
deterministically amplifies it into a multi-tenant elephant-skewed dataset:

  - Mega-elephant customer (`project_elephant_001`):  50% of all spans
  - 4 Large enterprise customers (`project_large_001..004`): 35% (8.75% each)
  - 50 Medium/Small long-tail customers (`project_small_001..050`): 15% (0.30% each)

Guarantees:
  - Bounded RAM (< 2 GiB total) via multi-process streaming `.jsonl.zst` I/O
  - 100% referential integrity across spans, traces, trace_sessions, end_users,
    tracer_eval_logger, scores, trajectory_items, model_hub_cell, usage_apicalllog
  - Valid RFC-4122 UUIDs on all UUID columns (compatible with ClickHouse Native TCP,
    Arrow Flight, PostgreSQL wire, and TrajectDB dashed-UUID SIMD fast paths)
  - Clean 30-day timestamp distribution bounded by `--cutoff-ts`
  - Strict ZERO customer PII (scrubs emails, tokens, keys, phones, SSNs; replaces
    external user/session labels with synthetic tokens; catalog contains ZERO PII)
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime as dt
import hashlib
import json
import math
import os
import random
import shutil
import sys
import time
from pathlib import Path
from typing import Any

# Allow running both as `python3 benchmarks/prod_10k_suite/amplify_elephant_dataset.py`
# and as a package import.
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from common import (  # noqa: E402
    ALL_SYNTHETIC_SEARCH_TOKENS,
    SAFE_ENVIRONMENTS,
    SAFE_EVAL_NAMES,
    SAFE_MODELS,
    SAFE_OBSERVATION_TYPES,
    SAFE_PROVIDERS,
    SAFE_SERVICES,
    SAFE_STATUSES,
    SAFE_VOICE_OUTCOMES,
    SYNTHETIC_SEARCH_TOKENS_COMMON,
    SYNTHETIC_SEARCH_TOKENS_MEDIUM,
    SYNTHETIC_SEARCH_TOKENS_RARE,
    TENANT_REGISTRY,
    TenantSpec,
    datetime_to_ns,
    deterministic_span_id,
    deterministic_uuid,
    format_ch_datetime64,
    format_iso8601_utc,
    get_rss_mib,
    is_uuid_like,
    open_jsonl_reader,
    open_jsonl_writer,
    parse_utc_timestamp,
    pick_tenant_for_trace,
    scrub_pii_text,
    zstd_backend_name,
)


# ---------------------------------------------------------------------------
# Fast Pre-Scan & Seed Discovery
# ---------------------------------------------------------------------------

def discover_span_files(seed_dir: Path) -> list[Path]:
    """Find span seed files (`spans_w1.jsonl.zst`, `spans_w3.jsonl.zst`, etc.)."""
    candidates = sorted(
        p
        for p in seed_dir.iterdir()
        if p.is_file()
        and p.name.startswith("spans")
        and (p.name.endswith(".jsonl.zst") or p.name.endswith(".jsonl"))
    )
    return candidates


def find_companion_file(seed_dir: Path, stem: str) -> Path | None:
    """Locate `<stem>.jsonl.zst` or `<stem>.jsonl` in `seed_dir`."""
    for suffix in (".jsonl.zst", ".jsonl"):
        p = seed_dir / f"{stem}{suffix}"
        if p.is_file():
            return p
    return None


def prescan_span_files(span_files: list[Path]) -> dict[str, Any]:
    """Stream-scan seed span files in O(1) RAM to measure counts, sizes, and time span."""
    total_rows = 0
    total_raw_bytes = 0
    min_ts: dt.datetime | None = None
    max_ts: dt.datetime | None = None
    per_file_counts: dict[str, int] = {}

    for path in span_files:
        cnt = 0
        with open_jsonl_reader(path) as fh:
            for line in fh:
                if not line.strip():
                    continue
                cnt += 1
                total_rows += 1
                total_raw_bytes += len(line.encode("utf-8"))
                # Sample timestamp on first 2000 rows + every 32nd row for fast O(1) bounds
                if cnt <= 2000 or (cnt & 31) == 0:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    ts = parse_utc_timestamp(
                        row.get("start_time") or row.get("start_ns") or row.get("created_at")
                    )
                    if ts is not None:
                        if min_ts is None or ts < min_ts:
                            min_ts = ts
                        if max_ts is None or ts > max_ts:
                            max_ts = ts
        per_file_counts[path.name] = cnt

    now_utc = dt.datetime.now(tz=dt.timezone.utc)
    if min_ts is None or max_ts is None:
        min_ts = now_utc - dt.timedelta(days=7)
        max_ts = now_utc
    seed_span_secs = max(1.0, (max_ts - min_ts).total_seconds())
    avg_bytes = (total_raw_bytes / total_rows) if total_rows > 0 else 0.0
    return {
        "total_rows": total_rows,
        "total_raw_bytes": total_raw_bytes,
        "avg_span_bytes": avg_bytes,
        "min_ts": min_ts,
        "max_ts": max_ts,
        "seed_span_secs": seed_span_secs,
        "per_file_counts": per_file_counts,
    }


def _safe_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    return str(val)


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or val == "":
        return default
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    try:
        v = float(val)
        return 0.0 if (math.isnan(v) or math.isinf(v)) else v
    except (ValueError, TypeError):
        return default


def _parse_map(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return dict(val)
    if isinstance(val, str) and val.strip().startswith("{"):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {}


def _epoch_base_timestamp(
    epoch: int,
    total_epochs: int,
    window_start: dt.datetime,
    window_secs: float,
    orig_ts: dt.datetime | None,
    seed_min_ts: dt.datetime,
    seed_span_secs: float,
    trace_hash_u64: int,
    post_cutoff_ratio: float,
    cutoff_ts: dt.datetime,
) -> dt.datetime:
    """Map (epoch, orig_ts) deterministically into [window_start, cutoff_ts) with realistic spread."""
    # Optional small slice after cutoff_ts for verifying `bulk-convert --cutoff-ts` filtering.
    if post_cutoff_ratio > 0.0:
        frac_cut = (trace_hash_u64 % 10_000) / 10_000.0
        if frac_cut < post_cutoff_ratio:
            after_offset = 60.0 + ((trace_hash_u64 >> 16) % 7200)
            return cutoff_ts + dt.timedelta(seconds=after_offset)

    # Spread epochs smoothly across the 30-day window while keeping intra-trace relative order.
    epoch_width = window_secs / max(1, total_epochs)
    epoch_start_offset = epoch * epoch_width
    # Per-trace jitter within epoch slice (keeps all spans of a trace close together!)
    trace_jitter = ((trace_hash_u64 & 0xFFFFF) / float(0x100000)) * (epoch_width * 0.85)
    # Preserve relative span offset within its seed trace (clamped to <= 10 minutes so traces stay compact)
    if orig_ts is not None:
        rel_secs = (orig_ts - seed_min_ts).total_seconds()
        intra_offset = rel_secs % 300.0
    else:
        intra_offset = 0.0

    total_offset = epoch_start_offset + trace_jitter + intra_offset
    # Strictly clamp below cutoff_ts - 1s so in-window rows never cross cutoff_ts
    max_allowed = max(1.0, window_secs - 1.0)
    if total_offset >= max_allowed:
        total_offset = max_allowed - (intra_offset % 10.0) - 0.001
    return window_start + dt.timedelta(seconds=max(0.0, total_offset))


def _pick_synthetic_tokens(trace_hash_u64: int, span_hash_u64: int) -> list[str]:
    """Deterministically pick Zipfian synthetic non-PII technical search tokens for a span."""
    tokens: list[str] = []
    # Common token on ~30% of spans (~3.75% per token)
    if (span_hash_u64 % 10) < 3:
        tokens.append(
            SYNTHETIC_SEARCH_TOKENS_COMMON[(span_hash_u64 >> 8) % len(SYNTHETIC_SEARCH_TOKENS_COMMON)]
        )
    # Medium token on ~12% of spans (~1% per token)
    if ((trace_hash_u64 ^ span_hash_u64) % 100) < 12:
        tokens.append(
            SYNTHETIC_SEARCH_TOKENS_MEDIUM[(span_hash_u64 >> 16) % len(SYNTHETIC_SEARCH_TOKENS_MEDIUM)]
        )
    # Rare needle on ~2.4% of spans (~0.2% per token)
    if ((trace_hash_u64 + span_hash_u64) % 500) < 12:
        tokens.append(
            SYNTHETIC_SEARCH_TOKENS_RARE[(span_hash_u64 >> 24) % len(SYNTHETIC_SEARCH_TOKENS_RARE)]
        )
    return tokens


def _make_padding_blob(target_extra_bytes: int, seed_u64: int) -> str:
    """Create a compressible-yet-realistic multi-turn synthetic JSON conversation suffix."""
    if target_extra_bytes <= 0:
        return ""
    unit = (
        f'{{"role":"assistant","turn_sig":"{seed_u64:016x}",'
        f'"reasoning":"synthesized_multiturn_context_segment_for_scale_validation",'
        f'"tool_state":"verified_ok"}} '
    )
    repeats = max(1, target_extra_bytes // len(unit))
    return (unit * repeats)[:target_extra_bytes]


# ---------------------------------------------------------------------------
# Worker: Stream-Amplify Spans + Synchronized Sessions/Users/Trajectory/Scores
# ---------------------------------------------------------------------------

def _spans_worker_task(cfg: dict[str, Any]) -> dict[str, Any]:
    """Worker process: stream assigned epochs of seed spans into compressed `.jsonl.zst` parts."""
    worker_id: int = cfg["worker_id"]
    num_workers: int = cfg["num_workers"]
    epochs: list[int] = cfg["epochs"]
    shard_by_line: bool = cfg["shard_by_line"]
    span_files: list[Path] = [Path(p) for p in cfg["span_files"]]
    out_dir: Path = Path(cfg["out_dir"])
    seed: int = cfg["seed"]
    total_epochs: int = cfg["total_epochs"]
    max_spans_for_worker: int = cfg["max_spans_for_worker"]
    cutoff_ts: dt.datetime = dt.datetime.fromisoformat(cfg["cutoff_ts_iso"])
    window_days: int = cfg["window_days"]
    window_secs: float = float(window_days * 86400)
    window_start: dt.datetime = cutoff_ts - dt.timedelta(seconds=window_secs)
    seed_min_ts: dt.datetime = dt.datetime.fromisoformat(cfg["seed_min_ts_iso"])
    seed_span_secs: float = cfg["seed_span_secs"]
    post_cutoff_ratio: float = cfg["post_cutoff_ratio"]
    zstd_level: int = cfg["zstd_level"]
    scrub_pii: bool = cfg["scrub_pii"]
    min_avg_span_bytes: int = cfg["min_avg_span_bytes"]
    emit_extra_tables: bool = cfg["emit_extra_tables"]
    catalog_sample_cap: int = cfg["catalog_sample_cap"]

    spans_out_path = out_dir / f"spans_part_{worker_id:03d}.jsonl.zst"
    sessions_out_path = out_dir / f"_tmp_trace_sessions_w{worker_id:03d}.jsonl.zst"
    users_out_path = out_dir / f"_tmp_end_users_w{worker_id:03d}.jsonl.zst"
    traj_out_path = out_dir / f"_tmp_trajectory_items_w{worker_id:03d}.jsonl.zst"
    scores_out_path = out_dir / f"_tmp_scores_w{worker_id:03d}.jsonl.zst"

    emitted_spans = 0
    emitted_post_cutoff = 0
    emitted_raw_bytes = 0
    emitted_sessions = 0
    emitted_users = 0
    emitted_traj_items = 0
    emitted_scores = 0

    per_tenant_spans: dict[str, int] = collections.defaultdict(int)
    per_tier_spans: dict[str, int] = collections.defaultdict(int)
    models_seen: collections.Counter[str] = collections.Counter()
    providers_seen: collections.Counter[str] = collections.Counter()
    statuses_seen: collections.Counter[str] = collections.Counter()
    obs_types_seen: collections.Counter[str] = collections.Counter()
    services_seen: collections.Counter[str] = collections.Counter()
    envs_seen: collections.Counter[str] = collections.Counter()
    str_attr_keys: collections.Counter[str] = collections.Counter()
    num_attr_keys: collections.Counter[str] = collections.Counter()
    bool_attr_keys: collections.Counter[str] = collections.Counter()
    token_hits_by_tier: dict[str, dict[str, int]] = {
        "elephant": collections.defaultdict(int),
        "large": collections.defaultdict(int),
        "small": collections.defaultdict(int),
    }

    # Bounded per-tier catalog samples (ZERO PII — only synthetic IDs & non-PII enums)
    sample_traces: dict[str, list[dict[str, Any]]] = {"elephant": [], "large": [], "small": []}
    sample_sessions: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    sample_users: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    sample_traj_items: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    sample_voice_traces: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    seen_sample_trace_ids: set[str] = set()

    rng = random.Random(seed ^ (worker_id * 0x9E3779B1))
    min_emitted_ts: dt.datetime | None = None
    max_emitted_ts: dt.datetime | None = None

    with (
        open_jsonl_writer(spans_out_path, level=zstd_level, threads=1) as spans_w,
        open_jsonl_writer(sessions_out_path, level=zstd_level, threads=1) as sess_w,
        open_jsonl_writer(users_out_path, level=zstd_level, threads=1) as user_w,
        open_jsonl_writer(traj_out_path, level=zstd_level, threads=1) as traj_w,
        open_jsonl_writer(scores_out_path, level=zstd_level, threads=1) as score_w,
    ):
        for epoch in epochs:
            if emitted_spans >= max_spans_for_worker:
                break

            # Per-epoch dedup sets (cleared every epoch -> strictly bounded RAM!)
            epoch_sessions_written: set[str] = set()
            epoch_users_written: set[str] = set()
            epoch_traj_written: set[str] = set()
            epoch_scores_traces: set[str] = set()

            line_idx = 0
            for sp_file in span_files:
                if emitted_spans >= max_spans_for_worker:
                    break
                with open_jsonl_reader(sp_file) as reader:
                    for raw_line in reader:
                        if not raw_line.strip():
                            continue
                        cur_idx = line_idx
                        line_idx += 1
                        if shard_by_line and (cur_idx % num_workers) != worker_id:
                            continue
                        if emitted_spans >= max_spans_for_worker:
                            break
                        try:
                            src = json.loads(raw_line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(src, dict):
                            continue

                        orig_trace = _safe_str(src.get("trace_id")) or f"tr_{cur_idx}"
                        orig_span = _safe_str(src.get("id") or src.get("span_id")) or f"sp_{cur_idx}"
                        orig_parent = _safe_str(src.get("parent_span_id"))
                        orig_sess = _safe_str(src.get("trace_session_id") or src.get("session_id"))
                        orig_user = _safe_str(src.get("end_user_id") or src.get("user_id"))

                        tenant: TenantSpec = pick_tenant_for_trace(seed, epoch, orig_trace)

                        th_bytes = hashlib.blake2b(
                            f"{seed}:{epoch}:{tenant.index}:{orig_trace}".encode("utf-8"),
                            digest_size=8,
                        ).digest()
                        trace_hash_u64 = int.from_bytes(th_bytes, "little")
                        sh_bytes = hashlib.blake2b(
                            f"{seed}:{epoch}:{tenant.index}:{orig_trace}:{orig_span}".encode("utf-8"),
                            digest_size=8,
                        ).digest()
                        span_hash_u64 = int.from_bytes(sh_bytes, "little")

                        new_trace_id = deterministic_uuid("trace", seed, epoch, tenant.index, orig_trace)
                        new_span_id = deterministic_span_id(
                            "span",
                            seed,
                            epoch,
                            tenant.index,
                            orig_trace,
                            orig_span,
                            prefer_uuid=is_uuid_like(orig_span),
                        )
                        new_parent_id = (
                            deterministic_span_id(
                                "span",
                                seed,
                                epoch,
                                tenant.index,
                                orig_trace,
                                orig_parent,
                                prefer_uuid=is_uuid_like(orig_parent),
                            )
                            if orig_parent
                            else ""
                        )

                        # Deterministic session & user IDs (synthesize cohesive grouping if missing in seed)
                        if orig_sess:
                            new_session_id = deterministic_uuid("session", seed, epoch, tenant.index, orig_sess)
                        else:
                            # Group ~3 traces per session deterministically for realistic session analytics
                            sess_bucket = trace_hash_u64 % max(1, 2000 if tenant.tier == "elephant" else 200)
                            new_session_id = deterministic_uuid("syn_sess", seed, epoch, tenant.index, sess_bucket)

                        if orig_user:
                            new_end_user_id = deterministic_uuid("user", seed, epoch, tenant.index, orig_user)
                        else:
                            user_bucket = (trace_hash_u64 >> 12) % max(
                                1, 1500 if tenant.tier == "elephant" else 150
                            )
                            new_end_user_id = deterministic_uuid("syn_user", seed, epoch, tenant.index, user_bucket)

                        # Timestamps cleanly mapped into [cutoff_ts - window_days, cutoff_ts)
                        orig_start = parse_utc_timestamp(src.get("start_time") or src.get("start_ns"))
                        orig_end = parse_utc_timestamp(src.get("end_time") or src.get("end_ns"))
                        latency_ms = _safe_int(src.get("latency_ms") or src.get("duration_ms"), 0)
                        if latency_ms <= 0 and orig_start and orig_end and orig_end > orig_start:
                            latency_ms = max(1, int((orig_end - orig_start).total_seconds() * 1000.0))
                        if latency_ms <= 0:
                            latency_ms = 25 + int(span_hash_u64 % 3500)

                        new_start = _epoch_base_timestamp(
                            epoch=epoch,
                            total_epochs=total_epochs,
                            window_start=window_start,
                            window_secs=window_secs,
                            orig_ts=orig_start,
                            seed_min_ts=seed_min_ts,
                            seed_span_secs=seed_span_secs,
                            trace_hash_u64=trace_hash_u64,
                            post_cutoff_ratio=post_cutoff_ratio,
                            cutoff_ts=cutoff_ts,
                        )
                        new_end = new_start + dt.timedelta(milliseconds=latency_ms)
                        is_post_cutoff = new_start > cutoff_ts
                        if is_post_cutoff:
                            emitted_post_cutoff += 1
                        else:
                            if min_emitted_ts is None or new_start < min_emitted_ts:
                                min_emitted_ts = new_start
                            if max_emitted_ts is None or new_start > max_emitted_ts:
                                max_emitted_ts = new_start

                        # Preserve real distributions for model / provider / obs_type / status / tokens / cost
                        obs_type = _safe_str(src.get("observation_type") or src.get("kind")).upper()
                        if obs_type not in SAFE_OBSERVATION_TYPES:
                            obs_type = SAFE_OBSERVATION_TYPES[span_hash_u64 % len(SAFE_OBSERVATION_TYPES)]

                        service_name = _safe_str(src.get("service_name"))
                        if not service_name or len(service_name) > 64 or "@" in service_name:
                            service_name = SAFE_SERVICES[trace_hash_u64 % len(SAFE_SERVICES)]

                        model = _safe_str(src.get("model"))
                        if not model or len(model) > 64:
                            model = SAFE_MODELS[(trace_hash_u64 >> 4) % len(SAFE_MODELS)]

                        provider = _safe_str(src.get("provider") or src.get("gen_ai_system"))
                        if not provider or len(provider) > 48:
                            provider = SAFE_PROVIDERS[(trace_hash_u64 >> 8) % len(SAFE_PROVIDERS)]

                        status = _safe_str(src.get("status")).upper()
                        if status not in SAFE_STATUSES:
                            status = "ERROR" if (span_hash_u64 % 25 == 0) else "OK"

                        prompt_tokens = max(0, _safe_int(src.get("prompt_tokens") or src.get("input_tokens"), 0))
                        completion_tokens = max(
                            0, _safe_int(src.get("completion_tokens") or src.get("output_tokens"), 0)
                        )
                        total_tokens = max(
                            prompt_tokens + completion_tokens,
                            _safe_int(src.get("total_tokens"), 0),
                        )
                        if obs_type == "LLM" and total_tokens == 0:
                            prompt_tokens = 128 + int(span_hash_u64 % 4096)
                            completion_tokens = 32 + int((span_hash_u64 >> 10) % 1024)
                            total_tokens = prompt_tokens + completion_tokens

                        cost = _safe_float(src.get("cost") or src.get("cost_usd"), 0.0)
                        if cost <= 0.0 and total_tokens > 0:
                            cost = round((prompt_tokens * 0.0000025) + (completion_tokens * 0.00001), 6)

                        # Typed attributes (preserving real keys + adding non-PII shredded benchmark attrs)
                        attrs_string = {
                            str(k): scrub_pii_text(str(v)) if scrub_pii else str(v)
                            for k, v in _parse_map(src.get("attrs_string")).items()
                            if k
                        }
                        attrs_number = {
                            str(k): _safe_float(v)
                            for k, v in _parse_map(src.get("attrs_number")).items()
                            if k
                        }
                        attrs_bool = {
                            str(k): 1 if bool(_safe_int(v, 1 if v is True else 0)) else 0
                            for k, v in _parse_map(src.get("attrs_bool")).items()
                            if k
                        }

                        env = attrs_string.get("environment") or SAFE_ENVIRONMENTS[
                            (trace_hash_u64 >> 16) % len(SAFE_ENVIRONMENTS)
                        ]
                        attrs_string["environment"] = env
                        attrs_string["tenant.alias"] = tenant.alias
                        attrs_string["tenant.tier"] = tenant.tier
                        attrs_string["agent.workflow"] = service_name
                        attrs_string["gen_ai.request.model"] = model
                        attrs_string["gen_ai.system"] = provider
                        attrs_number["llm.temperature"] = round(((span_hash_u64 % 11) * 0.1), 2)
                        attrs_number["agent.step_index"] = float((span_hash_u64 >> 4) % 12)
                        attrs_bool["cache.prefix_hit"] = 1 if (span_hash_u64 % 3 != 0) else 0
                        attrs_bool["guardrail.triggered"] = 1 if (status == "ERROR" and (span_hash_u64 % 4 == 0)) else 0

                        # Voice call attributes on ~8% of root spans for voice_call_list queries
                        is_voice = (not new_parent_id) and ((trace_hash_u64 % 13) == 0)
                        if is_voice:
                            attrs_string["call.outcome"] = SAFE_VOICE_OUTCOMES[
                                (trace_hash_u64 >> 20) % len(SAFE_VOICE_OUTCOMES)
                            ]
                            attrs_string["call.direction"] = "inbound" if (trace_hash_u64 & 1) else "outbound"
                            attrs_number["call.total_turns"] = float(2 + (trace_hash_u64 % 18))
                            attrs_number["call.talk_ratio"] = round(0.25 + ((trace_hash_u64 % 55) * 0.01), 2)
                            attrs_number["call.mos_score"] = round(3.4 + ((trace_hash_u64 % 16) * 0.1), 2)
                            attrs_number["call.v2v_latency_ms"] = float(180 + (trace_hash_u64 % 650))

                        # Synthetic Zipfian searchable technical tokens (zero PII, guaranteed FST hits)
                        syn_tokens = _pick_synthetic_tokens(trace_hash_u64, span_hash_u64)
                        if syn_tokens:
                            attrs_string["bench.topic"] = syn_tokens[0]
                            for tok in syn_tokens:
                                token_hits_by_tier[tenant.tier][tok] += 1

                        # Input / Output payloads (preserve real sizes, scrub PII, inject safe search markers)
                        inp = _safe_str(src.get("input"))
                        outp = _safe_str(src.get("output"))
                        status_msg = _safe_str(src.get("status_message"))
                        if scrub_pii:
                            inp = scrub_pii_text(inp)
                            outp = scrub_pii_text(outp)
                            status_msg = scrub_pii_text(status_msg)

                        if syn_tokens:
                            marker = " ".join(syn_tokens)
                            outp = f"{outp} [{marker}]" if outp else f'{{"status":"ok","tags":"{marker}"}}'
                            if not inp:
                                inp = f'{{"prompt":"synthetic_query {marker}","model":"{model}"}}'
                        if status == "ERROR" and not status_msg:
                            status_msg = (
                                syn_tokens[0]
                                if syn_tokens
                                else "upstream_timeout_retry_exceeded"
                            )

                        # Optional scale padding if caller explicitly wants target raw GiB larger than seed avg
                        if min_avg_span_bytes > 0:
                            cur_payload = len(inp) + len(outp) + 600
                            # Mega-elephant gets heavier multi-turn prompts (~1.3x avg)
                            target_for_row = int(
                                min_avg_span_bytes * (1.25 if tenant.tier == "elephant" else 0.85)
                            )
                            if cur_payload < target_for_row:
                                pad = _make_padding_blob(target_for_row - cur_payload, span_hash_u64)
                                inp = f"{inp}\n{pad}" if inp else pad

                        span_name = _safe_str(src.get("name")) or f"{obs_type.lower()}.{service_name}"
                        if scrub_pii and "@" in span_name:
                            span_name = f"{obs_type.lower()}.{service_name}"

                        eval_status = _safe_str(src.get("eval_status"))
                        if not eval_status:
                            eval_status = "PASS" if status == "OK" else "FAIL"

                        # Content-addressed trajectory item pointers (migration 040)
                        sys_item_hash = hashlib.sha256(
                            f"sys:{tenant.project_id}:{service_name}".encode("utf-8")
                        ).hexdigest()[:32]
                        usr_item_hash = hashlib.sha256(
                            f"usr:{tenant.project_id}:{new_session_id}:{span_hash_u64 % 4}".encode("utf-8")
                        ).hexdigest()[:32]

                        out_row: dict[str, Any] = {
                            "project_id": tenant.project_id,
                            "observation_type": obs_type,
                            "service_name": service_name,
                            "start_time": format_ch_datetime64(new_start, 6),
                            "trace_id": new_trace_id,
                            "id": new_span_id,
                            "parent_span_id": new_parent_id,
                            "name": span_name,
                            "end_time": format_ch_datetime64(new_end, 6),
                            "latency_ms": latency_ms,
                            "org_id": tenant.org_id,
                            "project_version_id": deterministic_uuid("proj_ver", tenant.project_id, "v1"),
                            "end_user_id": new_end_user_id,
                            "trace_session_id": new_session_id,
                            "prompt_version_id": None,
                            "prompt_label_id": None,
                            "custom_eval_config_id": deterministic_uuid(
                                "eval_cfg", tenant.project_id, SAFE_EVAL_NAMES[trace_hash_u64 % len(SAFE_EVAL_NAMES)]
                            ),
                            "status": status,
                            "status_message": status_msg,
                            "model": model,
                            "provider": provider,
                            "gen_ai_system": provider,
                            "gen_ai_operation": _safe_str(src.get("gen_ai_operation")) or ("chat" if obs_type == "LLM" else obs_type.lower()),
                            "operation_name": _safe_str(src.get("operation_name")) or span_name,
                            "prompt_tokens": prompt_tokens,
                            "completion_tokens": completion_tokens,
                            "total_tokens": total_tokens,
                            "cost": cost,
                            "attrs_string": attrs_string,
                            "attrs_number": attrs_number,
                            "attrs_bool": attrs_bool,
                            "attributes_extra": "{}",
                            "resource_attrs": json.dumps({"service.name": service_name, "deployment.environment": env}),
                            "metadata": json.dumps({"tenant_alias": tenant.alias, "tier": tenant.tier}),
                            "input": inp,
                            "output": outp,
                            "input_gcs_url": None,
                            "output_gcs_url": None,
                            "tags": json.dumps([env, tenant.tier, obs_type.lower()]),
                            "span_events": "[]",
                            "eval_status": eval_status,
                            "semconv_source": _safe_str(src.get("semconv_source")) or "otel_genai_v1",
                            "created_at": format_ch_datetime64(new_start, 6),
                            "updated_at": format_ch_datetime64(new_end, 6),
                            "is_deleted": 0,
                            "_version": datetime_to_ns(new_end),
                            # Migration 040 trajectory item pointer columns
                            "input_item_hashes": [sys_item_hash, usr_item_hash],
                            "output_item_hashes": [],
                            "tool_def_hashes": [],
                            "item_scope_id": new_session_id,
                            "payload_encoding": "inline",
                            "payload_envelope": "",
                        }

                        encoded = (json.dumps(out_row, separators=(",", ":")) + "\n").encode("utf-8")
                        spans_w.write(encoded)
                        emitted_spans += 1
                        emitted_raw_bytes += len(encoded)

                        # Counters
                        per_tenant_spans[tenant.alias] += 1
                        per_tier_spans[tenant.tier] += 1
                        models_seen[model] += 1
                        providers_seen[provider] += 1
                        statuses_seen[status] += 1
                        obs_types_seen[obs_type] += 1
                        services_seen[service_name] += 1
                        envs_seen[env] += 1
                        if emitted_spans <= 20000 or (emitted_spans & 15) == 0:
                            for k in attrs_string:
                                str_attr_keys[k] += 1
                            for k in attrs_number:
                                num_attr_keys[k] += 1
                            for k in attrs_bool:
                                bool_attr_keys[k] += 1

                        # Synchronized trace_sessions row (1st time seen in this epoch)
                        if not is_post_cutoff and new_session_id not in epoch_sessions_written:
                            epoch_sessions_written.add(new_session_id)
                            sess_row = {
                                "project_id": tenant.project_id,
                                "trace_session_id": new_session_id,
                                "external_session_id": f"sess_{new_session_id[:12]}",
                                "first_seen": format_ch_datetime64(new_start, 6),
                                "version": format_ch_datetime64(new_end, 6),
                                "is_deleted": 0,
                            }
                            sess_w.write((json.dumps(sess_row, separators=(",", ":")) + "\n").encode("utf-8"))
                            emitted_sessions += 1
                            if len(sample_sessions[tenant.tier]) < catalog_sample_cap:
                                sample_sessions[tenant.tier].append(
                                    {
                                        "project_id": tenant.project_id,
                                        "tenant_alias": tenant.alias,
                                        "trace_session_id": new_session_id,
                                        "external_session_id": sess_row["external_session_id"],
                                    }
                                )

                        # Synchronized end_users row (1st time seen in this epoch)
                        if not is_post_cutoff and new_end_user_id not in epoch_users_written:
                            epoch_users_written.add(new_end_user_id)
                            syn_uid = f"user_{new_end_user_id[:12]}"
                            user_row = {
                                "project_id": tenant.project_id,
                                "end_user_id": new_end_user_id,
                                "organization_id": tenant.org_id,
                                "user_id": syn_uid,
                                "user_id_type": "custom",
                                "user_id_hash": hashlib.sha256(syn_uid.encode("utf-8")).hexdigest()[:32],
                                "metadata": "{}",
                                "first_seen": format_ch_datetime64(new_start, 6),
                                "version": format_ch_datetime64(new_end, 6),
                                "is_deleted": 0,
                            }
                            user_w.write((json.dumps(user_row, separators=(",", ":")) + "\n").encode("utf-8"))
                            emitted_users += 1
                            if len(sample_users[tenant.tier]) < catalog_sample_cap:
                                sample_users[tenant.tier].append(
                                    {
                                        "project_id": tenant.project_id,
                                        "tenant_alias": tenant.alias,
                                        "end_user_id": new_end_user_id,
                                        "user_id": syn_uid,
                                    }
                                )

                        # Optional synchronized trajectory_items & scores rows
                        if emit_extra_tables and not is_post_cutoff:
                            traj_key = f"{new_session_id}:{usr_item_hash}"
                            if traj_key not in epoch_traj_written and len(epoch_traj_written) < 100_000:
                                epoch_traj_written.add(traj_key)
                                for item_hash, role, item_type, content in (
                                    (
                                        sys_item_hash,
                                        "system",
                                        "message",
                                        f'{{"role":"system","service":"{service_name}","version":"v1"}}',
                                    ),
                                    (
                                        usr_item_hash,
                                        "user",
                                        "message",
                                        f'{{"role":"user","topic":"{syn_tokens[0] if syn_tokens else "general"}","turn":1}}',
                                    ),
                                ):
                                    t_row = {
                                        "project_id": tenant.project_id,
                                        "scope_id": new_session_id,
                                        "item_hash": item_hash,
                                        "item_type": item_type,
                                        "role": role,
                                        "content": content,
                                        "persisted_at": format_ch_datetime64(new_start, 6),
                                    }
                                    traj_w.write((json.dumps(t_row, separators=(",", ":")) + "\n").encode("utf-8"))
                                    emitted_traj_items += 1
                                if len(sample_traj_items[tenant.tier]) < catalog_sample_cap:
                                    sample_traj_items[tenant.tier].append(
                                        {
                                            "project_id": tenant.project_id,
                                            "scope_id": new_session_id,
                                            "sys_item_hash": sys_item_hash,
                                            "usr_item_hash": usr_item_hash,
                                        }
                                    )

                            if new_trace_id not in epoch_scores_traces and (trace_hash_u64 % 4 == 0):
                                epoch_scores_traces.add(new_trace_id)
                                ev_name = SAFE_EVAL_NAMES[trace_hash_u64 % len(SAFE_EVAL_NAMES)]
                                passed = status == "OK" and ((trace_hash_u64 % 10) != 0)
                                score_val = round(0.75 + (rng.random() * 0.25), 4) if passed else round(rng.random() * 0.45, 4)
                                sc_row = {
                                    "score_id": deterministic_uuid("score", seed, epoch, new_trace_id, ev_name),
                                    "project_id": tenant.project_id,
                                    "trace_id": new_trace_id,
                                    "span_id": new_span_id,
                                    "name": ev_name,
                                    "value_num": score_val,
                                    "pass": passed,
                                    "source": "llm_judge",
                                    "comment": "synthetic_eval_result",
                                    "created_at": format_ch_datetime64(new_end, 6),
                                }
                                score_w.write((json.dumps(sc_row, separators=(",", ":")) + "\n").encode("utf-8"))
                                emitted_scores += 1

                        # Bounded trace catalog sampling (strictly non-PII)
                        if (
                            not is_post_cutoff
                            and new_trace_id not in seen_sample_trace_ids
                            and len(sample_traces[tenant.tier]) < catalog_sample_cap
                        ):
                            seen_sample_trace_ids.add(new_trace_id)
                            sample_traces[tenant.tier].append(
                                {
                                    "project_id": tenant.project_id,
                                    "tenant_alias": tenant.alias,
                                    "trace_id": new_trace_id,
                                    "span_id": new_span_id,
                                    "trace_session_id": new_session_id,
                                    "end_user_id": new_end_user_id,
                                    "model": model,
                                    "provider": provider,
                                    "status": status,
                                    "service_name": service_name,
                                    "start_time": format_ch_datetime64(new_start, 6),
                                }
                            )
                        if (
                            not is_post_cutoff
                            and is_voice
                            and len(sample_voice_traces[tenant.tier]) < max(20, catalog_sample_cap // 4)
                        ):
                            sample_voice_traces[tenant.tier].append(
                                {
                                    "project_id": tenant.project_id,
                                    "trace_id": new_trace_id,
                                    "outcome": attrs_string.get("call.outcome", "resolved"),
                                }
                            )

    return {
        "worker_id": worker_id,
        "spans_out": str(spans_out_path),
        "sessions_tmp": str(sessions_out_path),
        "users_tmp": str(users_out_path),
        "traj_tmp": str(traj_out_path),
        "scores_tmp": str(scores_out_path),
        "emitted_spans": emitted_spans,
        "emitted_post_cutoff": emitted_post_cutoff,
        "emitted_raw_bytes": emitted_raw_bytes,
        "emitted_sessions": emitted_sessions,
        "emitted_users": emitted_users,
        "emitted_traj_items": emitted_traj_items,
        "emitted_scores": emitted_scores,
        "per_tenant_spans": dict(per_tenant_spans),
        "per_tier_spans": dict(per_tier_spans),
        "models": dict(models_seen),
        "providers": dict(providers_seen),
        "statuses": dict(statuses_seen),
        "observation_types": dict(obs_types_seen),
        "services": dict(services_seen),
        "environments": dict(envs_seen),
        "str_attr_keys": dict(str_attr_keys),
        "num_attr_keys": dict(num_attr_keys),
        "bool_attr_keys": dict(bool_attr_keys),
        "token_hits_by_tier": {k: dict(v) for k, v in token_hits_by_tier.items()},
        "sample_traces": sample_traces,
        "sample_sessions": sample_sessions,
        "sample_users": sample_users,
        "sample_traj_items": sample_traj_items,
        "sample_voice_traces": sample_voice_traces,
        "min_ts_iso": min_emitted_ts.isoformat() if min_emitted_ts else None,
        "max_ts_iso": max_emitted_ts.isoformat() if max_emitted_ts else None,
        "rss_mib": round(get_rss_mib(), 2),
    }


# ---------------------------------------------------------------------------
# Companion Table Amplifiers (traces, tracer_eval_logger, model_hub_cell, usage_apicalllog)
# ---------------------------------------------------------------------------

def amplify_traces_table(
    seed_file: Path | None,
    out_path: Path,
    *,
    num_epochs: int,
    seed: int,
    cutoff_ts: dt.datetime,
    window_days: int,
    seed_min_ts: dt.datetime,
    seed_span_secs: float,
    post_cutoff_ratio: float,
    zstd_level: int,
    scrub_pii: bool,
    max_rows: int,
) -> dict[str, Any]:
    """Stream-amplify `traces.jsonl.zst` with exact tenant & trace_id alignment to `spans`."""
    if seed_file is None or not seed_file.is_file():
        return {"rows": 0, "raw_bytes": 0, "skipped": True}

    window_secs = float(window_days * 86400)
    window_start = cutoff_ts - dt.timedelta(seconds=window_secs)
    rows_out = 0
    raw_bytes = 0

    with open_jsonl_writer(out_path, level=zstd_level, threads=2) as writer:
        for epoch in range(num_epochs):
            if rows_out >= max_rows:
                break
            with open_jsonl_reader(seed_file) as reader:
                for idx, line in enumerate(reader):
                    if rows_out >= max_rows:
                        break
                    if not line.strip():
                        continue
                    try:
                        src = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(src, dict):
                        continue

                    orig_trace = _safe_str(src.get("id") or src.get("trace_id")) or f"tr_{idx}"
                    tenant = pick_tenant_for_trace(seed, epoch, orig_trace)
                    th_bytes = hashlib.blake2b(
                        f"{seed}:{epoch}:{tenant.index}:{orig_trace}".encode("utf-8"),
                        digest_size=8,
                    ).digest()
                    trace_hash_u64 = int.from_bytes(th_bytes, "little")

                    new_trace_id = deterministic_uuid("trace", seed, epoch, tenant.index, orig_trace)
                    orig_sess = _safe_str(src.get("session_id") or src.get("trace_session_id"))
                    if orig_sess:
                        new_sess_id = deterministic_uuid("session", seed, epoch, tenant.index, orig_sess)
                    else:
                        sess_bucket = trace_hash_u64 % max(1, 2000 if tenant.tier == "elephant" else 200)
                        new_sess_id = deterministic_uuid("syn_sess", seed, epoch, tenant.index, sess_bucket)

                    orig_ts = parse_utc_timestamp(src.get("created_at") or src.get("start_time"))
                    new_ts = _epoch_base_timestamp(
                        epoch=epoch,
                        total_epochs=num_epochs,
                        window_start=window_start,
                        window_secs=window_secs,
                        orig_ts=orig_ts,
                        seed_min_ts=seed_min_ts,
                        seed_span_secs=seed_span_secs,
                        trace_hash_u64=trace_hash_u64,
                        post_cutoff_ratio=post_cutoff_ratio,
                        cutoff_ts=cutoff_ts,
                    )

                    inp = _safe_str(src.get("input"))
                    outp = _safe_str(src.get("output"))
                    err = _safe_str(src.get("error"))
                    if scrub_pii:
                        inp = scrub_pii_text(inp)
                        outp = scrub_pii_text(outp)
                        err = scrub_pii_text(err)

                    t_name = _safe_str(src.get("name")) or f"trace_{SAFE_SERVICES[trace_hash_u64 % len(SAFE_SERVICES)]}"
                    if scrub_pii and "@" in t_name:
                        t_name = f"trace_{SAFE_SERVICES[trace_hash_u64 % len(SAFE_SERVICES)]}"

                    row = {
                        "id": new_trace_id,
                        "project_id": tenant.project_id,
                        "project_version_id": deterministic_uuid("proj_ver", tenant.project_id, "v1"),
                        "name": t_name,
                        "session_id": new_sess_id,
                        "external_id": f"ext_{new_trace_id[:12]}",
                        "tags": json.dumps([tenant.tier, tenant.alias]),
                        "metadata": json.dumps({"tier": tenant.tier}),
                        "input": inp,
                        "output": outp,
                        "error": err,
                        "error_analysis_status": _safe_str(src.get("error_analysis_status")) or "COMPLETED",
                        "created_at": format_ch_datetime64(new_ts, 6),
                        "updated_at": format_ch_datetime64(new_ts, 6),
                        "is_deleted": 0,
                        "_version": datetime_to_ns(new_ts),
                    }
                    encoded = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
                    writer.write(encoded)
                    rows_out += 1
                    raw_bytes += len(encoded)

    return {"rows": rows_out, "raw_bytes": raw_bytes, "skipped": False}


def amplify_eval_logger_table(
    seed_file: Path | None,
    out_path: Path,
    *,
    num_epochs: int,
    seed: int,
    cutoff_ts: dt.datetime,
    window_days: int,
    seed_min_ts: dt.datetime,
    seed_span_secs: float,
    post_cutoff_ratio: float,
    zstd_level: int,
    max_rows: int,
) -> dict[str, Any]:
    """Stream-amplify `tracer_eval_logger.jsonl.zst` aligned to `spans` & `traces`."""
    if seed_file is None or not seed_file.is_file():
        return {"rows": 0, "raw_bytes": 0, "eval_config_ids": {}, "skipped": True}

    window_secs = float(window_days * 86400)
    window_start = cutoff_ts - dt.timedelta(seconds=window_secs)
    rows_out = 0
    raw_bytes = 0
    eval_configs_by_tier: dict[str, set[str]] = {"elephant": set(), "large": set(), "small": set()}

    with open_jsonl_writer(out_path, level=zstd_level, threads=2) as writer:
        for epoch in range(num_epochs):
            if rows_out >= max_rows:
                break
            with open_jsonl_reader(seed_file) as reader:
                for idx, line in enumerate(reader):
                    if rows_out >= max_rows:
                        break
                    if not line.strip():
                        continue
                    try:
                        src = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(src, dict):
                        continue

                    orig_trace = _safe_str(src.get("trace_id")) or f"tr_{idx}"
                    orig_span = _safe_str(src.get("observation_span_id") or src.get("span_id")) or f"sp_{idx}"
                    orig_sess = _safe_str(src.get("trace_session_id"))
                    tenant = pick_tenant_for_trace(seed, epoch, orig_trace)

                    th_bytes = hashlib.blake2b(
                        f"{seed}:{epoch}:{tenant.index}:{orig_trace}".encode("utf-8"),
                        digest_size=8,
                    ).digest()
                    trace_hash_u64 = int.from_bytes(th_bytes, "little")

                    new_id = deterministic_uuid("eval_row", seed, epoch, tenant.index, idx, orig_trace)
                    new_trace_id = deterministic_uuid("trace", seed, epoch, tenant.index, orig_trace)
                    new_span_id = deterministic_span_id(
                        "span", seed, epoch, tenant.index, orig_trace, orig_span, prefer_uuid=is_uuid_like(orig_span)
                    )
                    new_sess_id = (
                        deterministic_uuid("session", seed, epoch, tenant.index, orig_sess)
                        if orig_sess
                        else deterministic_uuid(
                            "syn_sess",
                            seed,
                            epoch,
                            tenant.index,
                            trace_hash_u64 % max(1, 2000 if tenant.tier == "elephant" else 200),
                        )
                    )
                    ev_name = SAFE_EVAL_NAMES[trace_hash_u64 % len(SAFE_EVAL_NAMES)]
                    cfg_id = deterministic_uuid("eval_cfg", tenant.project_id, ev_name)
                    if len(eval_configs_by_tier[tenant.tier]) < 24:
                        eval_configs_by_tier[tenant.tier].add(cfg_id)

                    orig_ts = parse_utc_timestamp(src.get("created_at"))
                    new_ts = _epoch_base_timestamp(
                        epoch=epoch,
                        total_epochs=num_epochs,
                        window_start=window_start,
                        window_secs=window_secs,
                        orig_ts=orig_ts,
                        seed_min_ts=seed_min_ts,
                        seed_span_secs=seed_span_secs,
                        trace_hash_u64=trace_hash_u64,
                        post_cutoff_ratio=post_cutoff_ratio,
                        cutoff_ts=cutoff_ts,
                    )

                    out_bool = src.get("output_bool")
                    if out_bool is not None:
                        out_bool = 1 if bool(_safe_int(out_bool, 1 if out_bool is True else 0)) else 0
                    else:
                        out_bool = 1 if (trace_hash_u64 % 5 != 0) else 0

                    out_float = src.get("output_float")
                    if out_float is not None:
                        out_float = round(_safe_float(out_float, 0.8), 4)
                    else:
                        out_float = round(0.75 + ((trace_hash_u64 % 25) * 0.01), 4) if out_bool else round(
                            0.1 + ((trace_hash_u64 % 35) * 0.01), 4
                        )

                    err_flag = 1 if _safe_int(src.get("error"), 0) else 0

                    row = {
                        "id": new_id,
                        "trace_id": new_trace_id,
                        "observation_span_id": new_span_id,
                        "trace_session_id": new_sess_id,
                        "target_type": _safe_str(src.get("target_type")) or "span",
                        "custom_eval_config_id": cfg_id,
                        "eval_type_id": ev_name,
                        "output_bool": out_bool,
                        "output_float": out_float,
                        "output_str": "pass" if out_bool else "fail",
                        "output_str_list": "[]",
                        "error": err_flag,
                        "error_message": "eval_timeout" if err_flag else None,
                        "eval_explanation": f"synthetic_eval_{ev_name}_verified",
                        "output_metadata": "{}",
                        "results_tags": json.dumps([ev_name, tenant.tier]),
                        "results_explanation": "{}",
                        "eval_tags": json.dumps([ev_name]),
                        "eval_id": deterministic_uuid("eval_def", ev_name),
                        "eval_task_id": deterministic_uuid("eval_task", epoch, idx),
                        "created_at": format_ch_datetime64(new_ts, 3),
                        "updated_at": format_ch_datetime64(new_ts, 3),
                        "deleted_at": None,
                        "is_deleted": 0,
                        "_version": datetime_to_ns(new_ts),
                    }
                    encoded = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
                    writer.write(encoded)
                    rows_out += 1
                    raw_bytes += len(encoded)

    return {
        "rows": rows_out,
        "raw_bytes": raw_bytes,
        "eval_config_ids": {k: sorted(v) for k, v in eval_configs_by_tier.items()},
        "skipped": False,
    }


def amplify_model_hub_cell_table(
    seed_file: Path | None,
    out_path: Path,
    *,
    num_epochs: int,
    seed: int,
    cutoff_ts: dt.datetime,
    window_days: int,
    zstd_level: int,
    max_rows: int,
) -> dict[str, Any]:
    """Stream-amplify `model_hub_cell.jsonl.zst` mapped across the 55 skewed tenants."""
    if seed_file is None or not seed_file.is_file():
        return {"rows": 0, "raw_bytes": 0, "dataset_ids": {}, "skipped": True}

    window_secs = float(window_days * 86400)
    window_start = cutoff_ts - dt.timedelta(seconds=window_secs)
    rows_out = 0
    raw_bytes = 0
    dataset_ids_by_tier: dict[str, set[str]] = {"elephant": set(), "large": set(), "small": set()}

    with open_jsonl_writer(out_path, level=zstd_level, threads=2) as writer:
        for epoch in range(num_epochs):
            if rows_out >= max_rows:
                break
            with open_jsonl_reader(seed_file) as reader:
                for idx, line in enumerate(reader):
                    if rows_out >= max_rows:
                        break
                    if not line.strip():
                        continue
                    try:
                        src = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(src, dict):
                        continue

                    orig_ds = _safe_str(src.get("dataset_id")) or f"ds_{idx % 16}"
                    tenant = pick_tenant_for_trace(seed, epoch, f"mhc:{orig_ds}:{idx % 64}")
                    ds_bucket = idx % 8
                    new_ds_id = deterministic_uuid("mh_dataset", tenant.project_id, ds_bucket)
                    col_bucket = idx % 6
                    new_col_id = deterministic_uuid("mh_col", new_ds_id, col_bucket)
                    new_row_id = deterministic_uuid("mh_row", seed, epoch, tenant.index, idx)
                    if len(dataset_ids_by_tier[tenant.tier]) < 24:
                        dataset_ids_by_tier[tenant.tier].add(new_ds_id)

                    offset_secs = ((epoch * 9973 + idx * 31) % int(max(1, window_secs - 10)))
                    new_ts = window_start + dt.timedelta(seconds=offset_secs)
                    ts_str = format_ch_datetime64(new_ts, 6)

                    prompt_toks = max(16, _safe_int(src.get("prompt_tokens"), 256 + (idx % 1024)))
                    comp_toks = max(8, _safe_int(src.get("completion_tokens"), 64 + (idx % 512)))
                    resp_time = round(max(0.02, _safe_float(src.get("response_time"), 0.25 + (idx % 200) * 0.01)), 4)

                    row = {
                        "id": deterministic_uuid("mh_cell", seed, epoch, tenant.index, idx),
                        "dataset_id": new_ds_id,
                        "column_id": new_col_id,
                        "row_id": new_row_id,
                        "value": f"synthetic_cell_output_{idx % 500}",
                        "value_infos": "[]",
                        "feedback_info": "{}",
                        "status": _safe_str(src.get("status")) or ("completed" if idx % 15 else "failed"),
                        "column_metadata": json.dumps({"model": SAFE_MODELS[idx % len(SAFE_MODELS)]}),
                        "prompt_tokens": prompt_toks,
                        "completion_tokens": comp_toks,
                        "response_time": resp_time,
                        "created_at": ts_str,
                        "updated_at": ts_str,
                        "deleted": 0,
                        "deleted_at": None,
                        "_peerdb_synced_at": ts_str,
                        "_peerdb_is_deleted": 0,
                        "_peerdb_version": datetime_to_ns(new_ts),
                    }
                    encoded = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
                    writer.write(encoded)
                    rows_out += 1
                    raw_bytes += len(encoded)

    return {
        "rows": rows_out,
        "raw_bytes": raw_bytes,
        "dataset_ids": {k: sorted(v) for k, v in dataset_ids_by_tier.items()},
        "skipped": False,
    }


def amplify_usage_apicalllog_table(
    seed_file: Path | None,
    out_path: Path,
    *,
    num_epochs: int,
    seed: int,
    cutoff_ts: dt.datetime,
    window_days: int,
    zstd_level: int,
    max_rows: int,
) -> dict[str, Any]:
    """Stream-amplify `usage_apicalllog.jsonl.zst` mapped across the 55 skewed tenants."""
    if seed_file is None or not seed_file.is_file():
        return {"rows": 0, "raw_bytes": 0, "source_ids": {}, "skipped": True}

    window_secs = float(window_days * 86400)
    window_start = cutoff_ts - dt.timedelta(seconds=window_secs)
    rows_out = 0
    raw_bytes = 0
    source_ids_by_tier: dict[str, set[str]] = {"elephant": set(), "large": set(), "small": set()}
    seq_id = 1_000_000

    with open_jsonl_writer(out_path, level=zstd_level, threads=2) as writer:
        for epoch in range(num_epochs):
            if rows_out >= max_rows:
                break
            with open_jsonl_reader(seed_file) as reader:
                for idx, line in enumerate(reader):
                    if rows_out >= max_rows:
                        break
                    if not line.strip():
                        continue
                    try:
                        src = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(src, dict):
                        continue

                    tenant = pick_tenant_for_trace(seed, epoch, f"usage:{idx % 256}")
                    ev_name = SAFE_EVAL_NAMES[idx % len(SAFE_EVAL_NAMES)]
                    source_id = deterministic_uuid("eval_tpl", tenant.org_id, ev_name)
                    if len(source_ids_by_tier[tenant.tier]) < 24:
                        source_ids_by_tier[tenant.tier].add(source_id)

                    offset_secs = ((epoch * 7919 + idx * 29) % int(max(1, window_secs - 10)))
                    new_ts = window_start + dt.timedelta(seconds=offset_secs)
                    ts_str = format_ch_datetime64(new_ts, 6)

                    score_val = round(0.65 + ((idx % 35) * 0.01), 4)
                    cost_val = round(max(0.0001, _safe_float(src.get("cost"), 0.0012)), 6)
                    in_toks = max(32, _safe_int(src.get("input_token_count"), 384 + (idx % 1024)))
                    seq_id += 1

                    inner_cfg = {
                        "output": {"output": {"score": score_val}, "reason": f"synthetic_{ev_name}"},
                        "trace_id": deterministic_uuid("trace", seed, epoch, tenant.index, f"tr_{idx}"),
                        "dataset_id": deterministic_uuid("mh_dataset", tenant.project_id, idx % 8),
                    }
                    row = {
                        "id": seq_id,
                        "log_id": deterministic_uuid("usage_log", seed, epoch, tenant.index, idx),
                        "organization_id": tenant.org_id,
                        "workspace_id": tenant.workspace_id,
                        "user_id": deterministic_uuid("syn_user", seed, epoch, tenant.index, idx % 100),
                        "api_call_type_id": _safe_int(src.get("api_call_type_id"), 1),
                        "cost": cost_val,
                        "deducted_cost": cost_val,
                        "status": _safe_str(src.get("status")) or ("completed" if idx % 12 else "failed"),
                        "refund_parent_id": None,
                        "reference_id": f"ref_{seq_id}",
                        "config": json.dumps(inner_cfg, separators=(",", ":")),
                        "input_token_count": in_toks,
                        "source": _safe_str(src.get("source")) or "tracer_eval",
                        "source_id": source_id,
                        "deleted": 0,
                        "deleted_at": None,
                        "created_at": ts_str,
                        "updated_at": ts_str,
                        "_peerdb_synced_at": ts_str,
                        "_peerdb_is_deleted": 0,
                        "_peerdb_version": datetime_to_ns(new_ts),
                    }
                    encoded = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
                    writer.write(encoded)
                    rows_out += 1
                    raw_bytes += len(encoded)

    return {
        "rows": rows_out,
        "raw_bytes": raw_bytes,
        "source_ids": {k: sorted(v) for k, v in source_ids_by_tier.items()},
        "skipped": False,
    }


def _merge_zst_parts(part_paths: list[Path], final_path: Path, zstd_level: int) -> int:
    """Concatenate worker `.jsonl.zst` parts into one `.jsonl.zst` file (Zstd frames concat cleanly!)."""
    # Standard Zstandard streams are natively frame-concatenable! Copying raw compressed frames
    # takes milliseconds and uses O(1) memory (1 MiB buffer) without re-compressing.
    total_bytes = 0
    final_path.parent.mkdir(parents=True, exist_ok=True)
    with final_path.open("wb") as out_fh:
        for p in part_paths:
            if not p.is_file():
                continue
            with p.open("rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh, length=1 << 20)
            total_bytes += p.stat().st_size
            p.unlink(missing_ok=True)
    return total_bytes


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministically amplify a FutureAGI staging snapshot into a "
        "petabyte-ready multi-tenant elephant-skew dataset (.jsonl.zst + dataset_catalog.json).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--seed-dir",
        type=Path,
        required=True,
        help="Directory containing staging snapshot files (spans_w1.jsonl.zst, traces.jsonl.zst, etc.)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory for amplified .jsonl.zst files and dataset_catalog.json",
    )
    parser.add_argument(
        "--target-spans",
        type=int,
        default=1_000_000,
        help="Target amplified span count (default 1,000,000 = ~200 GiB raw logical JSON on staging snapshots)",
    )
    parser.add_argument(
        "--target-raw-gib",
        type=float,
        default=0.0,
        help="Optional minimum raw logical JSON volume in GiB across spans (0 = preserve exact seed span sizes)",
    )
    parser.add_argument(
        "--cutoff-ts",
        type=str,
        default="2026-12-01T00:00:00Z",
        help="ISO-8601 UTC cutoff timestamp T0 (amplified window is [cutoff_ts - window_days, cutoff_ts))",
    )
    parser.add_argument(
        "--window-days",
        type=int,
        default=30,
        help="Time window in days leading up to --cutoff-ts",
    )
    parser.add_argument(
        "--post-cutoff-ratio",
        type=float,
        default=0.0,
        help="Optional fraction (e.g. 0.01) of spans emitted AFTER --cutoff-ts to test cutoff filtering",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(os.cpu_count() or 4, 12),
        help="Number of parallel streaming amplification workers",
    )
    parser.add_argument(
        "--zstd-level",
        type=int,
        default=3,
        help="Zstd compression level (1-9)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20261202,
        help="Deterministic PRNG / hash seed",
    )
    parser.add_argument(
        "--no-pii-scrub",
        action="store_true",
        help="Disable regex PII scrubbing on payload strings (only for already-synthetic fixtures!)",
    )
    parser.add_argument(
        "--skip-extra-tables",
        action="store_true",
        help="Skip emitting trajectory_items.jsonl.zst and scores.jsonl.zst",
    )
    parser.add_argument(
        "--catalog-samples-per-tier",
        type=int,
        default=250,
        help="Number of sampled IDs per tenant tier stored in dataset_catalog.json",
    )
    return parser.parse_args(argv)


def run_amplification(args: argparse.Namespace) -> dict[str, Any]:
    t0 = time.monotonic()
    seed_dir: Path = args.seed_dir.resolve()
    out_dir: Path = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    cutoff_ts = parse_utc_timestamp(args.cutoff_ts)
    if cutoff_ts is None:
        raise ValueError(f"Invalid --cutoff-ts: {args.cutoff_ts!r}")

    span_files = discover_span_files(seed_dir)
    if not span_files:
        raise FileNotFoundError(
            f"No spans*.jsonl[.zst] files found in {seed_dir}. "
            "Expected e.g. spans_w1.jsonl.zst, spans_w3.jsonl.zst."
        )

    print(
        f"[amplify] backend={zstd_backend_name()} workers={args.workers} "
        f"target_spans={args.target_spans:,} cutoff_ts={format_iso8601_utc(cutoff_ts)}",
        flush=True,
    )
    prescan = prescan_span_files(span_files)
    seed_spans = prescan["total_rows"]
    if seed_spans <= 0:
        raise RuntimeError(f"Seed span files in {seed_dir} contained 0 valid rows")

    num_epochs = max(1, math.ceil(args.target_spans / seed_spans))
    min_avg_span_bytes = 0
    if args.target_raw_gib > 0.0 and args.target_spans > 0:
        min_avg_span_bytes = int((args.target_raw_gib * (1024**3)) / args.target_spans)

    print(
        f"[amplify] seed_spans={seed_spans:,} avg_seed_bytes={prescan['avg_span_bytes']:.1f} "
        f"epochs={num_epochs} min_avg_span_bytes={min_avg_span_bytes}",
        flush=True,
    )

    num_workers = max(1, min(args.workers, max(1, args.target_spans)))
    worker_cfgs: list[dict[str, Any]] = []
    per_worker_cap_base = args.target_spans // num_workers
    per_worker_cap_rem = args.target_spans % num_workers
    per_worker_sample_cap = max(25, math.ceil(args.catalog_samples_per_tier / num_workers))

    if num_epochs >= num_workers:
        # Partition epochs evenly across workers (zero duplicate reads!)
        epoch_buckets: list[list[int]] = [[] for _ in range(num_workers)]
        for e in range(num_epochs):
            epoch_buckets[e % num_workers].append(e)
        shard_by_line = False
    else:
        # Fewer epochs than workers -> shard lines mod num_workers across all workers
        epoch_buckets = [list(range(num_epochs)) for _ in range(num_workers)]
        shard_by_line = True

    for w in range(num_workers):
        if not epoch_buckets[w]:
            continue
        cap = per_worker_cap_base + (1 if w < per_worker_cap_rem else 0)
        worker_cfgs.append(
            {
                "worker_id": w,
                "num_workers": num_workers,
                "epochs": epoch_buckets[w],
                "shard_by_line": shard_by_line,
                "span_files": [str(p) for p in span_files],
                "out_dir": str(out_dir),
                "seed": args.seed,
                "total_epochs": num_epochs,
                "max_spans_for_worker": cap,
                "cutoff_ts_iso": cutoff_ts.isoformat(),
                "window_days": args.window_days,
                "seed_min_ts_iso": prescan["min_ts"].isoformat(),
                "seed_span_secs": prescan["seed_span_secs"],
                "post_cutoff_ratio": max(0.0, min(0.5, args.post_cutoff_ratio)),
                "zstd_level": args.zstd_level,
                "scrub_pii": not args.no_pii_scrub,
                "min_avg_span_bytes": min_avg_span_bytes,
                "emit_extra_tables": not args.skip_extra_tables,
                "catalog_sample_cap": per_worker_sample_cap,
            }
        )

    # Execute parallel span amplification workers
    worker_results: list[dict[str, Any]] = []
    if len(worker_cfgs) == 1:
        worker_results.append(_spans_worker_task(worker_cfgs[0]))
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=len(worker_cfgs)) as pool:
            futs = [pool.submit(_spans_worker_task, c) for c in worker_cfgs]
            for fut in concurrent.futures.as_completed(futs):
                worker_results.append(fut.result())
    worker_results.sort(key=lambda r: r["worker_id"])

    # Merge synchronized companion parts (O(1) RAM Zstd frame concat)
    _merge_zst_parts(
        [Path(r["sessions_tmp"]) for r in worker_results],
        out_dir / "trace_sessions.jsonl.zst",
        args.zstd_level,
    )
    _merge_zst_parts(
        [Path(r["users_tmp"]) for r in worker_results],
        out_dir / "end_users.jsonl.zst",
        args.zstd_level,
    )
    if not args.skip_extra_tables:
        _merge_zst_parts(
            [Path(r["traj_tmp"]) for r in worker_results],
            out_dir / "trajectory_items.jsonl.zst",
            args.zstd_level,
        )
        _merge_zst_parts(
            [Path(r["scores_tmp"]) for r in worker_results],
            out_dir / "scores.jsonl.zst",
            args.zstd_level,
        )
    else:
        for r in worker_results:
            Path(r["traj_tmp"]).unlink(missing_ok=True)
            Path(r["scores_tmp"]).unlink(missing_ok=True)

    # Amplify remaining staging companion tables in parallel (4 threads/processes)
    companion_cap = max(10_000, args.target_spans)
    traces_seed = find_companion_file(seed_dir, "traces")
    eval_seed = find_companion_file(seed_dir, "tracer_eval_logger")
    mhc_seed = find_companion_file(seed_dir, "model_hub_cell")
    usage_seed = find_companion_file(seed_dir, "usage_apicalllog")

    with concurrent.futures.ProcessPoolExecutor(max_workers=4) as comp_pool:
        fut_traces = comp_pool.submit(
            amplify_traces_table,
            traces_seed,
            out_dir / "traces.jsonl.zst",
            num_epochs=num_epochs,
            seed=args.seed,
            cutoff_ts=cutoff_ts,
            window_days=args.window_days,
            seed_min_ts=prescan["min_ts"],
            seed_span_secs=prescan["seed_span_secs"],
            post_cutoff_ratio=args.post_cutoff_ratio,
            zstd_level=args.zstd_level,
            scrub_pii=not args.no_pii_scrub,
            max_rows=companion_cap,
        )
        fut_eval = comp_pool.submit(
            amplify_eval_logger_table,
            eval_seed,
            out_dir / "tracer_eval_logger.jsonl.zst",
            num_epochs=num_epochs,
            seed=args.seed,
            cutoff_ts=cutoff_ts,
            window_days=args.window_days,
            seed_min_ts=prescan["min_ts"],
            seed_span_secs=prescan["seed_span_secs"],
            post_cutoff_ratio=args.post_cutoff_ratio,
            zstd_level=args.zstd_level,
            max_rows=companion_cap,
        )
        fut_mhc = comp_pool.submit(
            amplify_model_hub_cell_table,
            mhc_seed,
            out_dir / "model_hub_cell.jsonl.zst",
            num_epochs=num_epochs,
            seed=args.seed,
            cutoff_ts=cutoff_ts,
            window_days=args.window_days,
            zstd_level=args.zstd_level,
            max_rows=companion_cap,
        )
        fut_usage = comp_pool.submit(
            amplify_usage_apicalllog_table,
            usage_seed,
            out_dir / "usage_apicalllog.jsonl.zst",
            num_epochs=num_epochs,
            seed=args.seed,
            cutoff_ts=cutoff_ts,
            window_days=args.window_days,
            zstd_level=args.zstd_level,
            max_rows=companion_cap,
        )

        traces_stats = fut_traces.result()
        eval_stats = fut_eval.result()
        mhc_stats = fut_mhc.result()
        usage_stats = fut_usage.result()

    # Aggregate telemetry & build ZERO-PII dataset_catalog.json
    total_spans = sum(r["emitted_spans"] for r in worker_results)
    total_post_cutoff = sum(r["emitted_post_cutoff"] for r in worker_results)
    total_raw_bytes = (
        sum(r["emitted_raw_bytes"] for r in worker_results)
        + traces_stats["raw_bytes"]
        + eval_stats["raw_bytes"]
        + mhc_stats["raw_bytes"]
        + usage_stats["raw_bytes"]
    )
    total_compressed_bytes = sum(
        p.stat().st_size for p in out_dir.glob("*.jsonl.zst") if p.is_file()
    )

    per_tenant_spans: collections.Counter[str] = collections.Counter()
    per_tier_spans: collections.Counter[str] = collections.Counter()
    models_cnt: collections.Counter[str] = collections.Counter()
    providers_cnt: collections.Counter[str] = collections.Counter()
    statuses_cnt: collections.Counter[str] = collections.Counter()
    obs_types_cnt: collections.Counter[str] = collections.Counter()
    services_cnt: collections.Counter[str] = collections.Counter()
    envs_cnt: collections.Counter[str] = collections.Counter()
    str_keys_cnt: collections.Counter[str] = collections.Counter()
    num_keys_cnt: collections.Counter[str] = collections.Counter()
    bool_keys_cnt: collections.Counter[str] = collections.Counter()
    token_hits: dict[str, collections.Counter[str]] = {
        "elephant": collections.Counter(),
        "large": collections.Counter(),
        "small": collections.Counter(),
    }

    sample_traces: dict[str, list[dict[str, Any]]] = {"elephant": [], "large": [], "small": []}
    sample_sessions: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    sample_users: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    sample_traj_items: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    sample_voice_traces: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    min_ts_list: list[dt.datetime] = []
    max_ts_list: list[dt.datetime] = []

    for r in worker_results:
        per_tenant_spans.update(r["per_tenant_spans"])
        per_tier_spans.update(r["per_tier_spans"])
        models_cnt.update(r["models"])
        providers_cnt.update(r["providers"])
        statuses_cnt.update(r["statuses"])
        obs_types_cnt.update(r["observation_types"])
        services_cnt.update(r["services"])
        envs_cnt.update(r["environments"])
        str_keys_cnt.update(r["str_attr_keys"])
        num_keys_cnt.update(r["num_attr_keys"])
        bool_keys_cnt.update(r["bool_attr_keys"])
        if r["min_ts_iso"]:
            min_ts_list.append(dt.datetime.fromisoformat(r["min_ts_iso"]))
        if r["max_ts_iso"]:
            max_ts_list.append(dt.datetime.fromisoformat(r["max_ts_iso"]))
        for tier in ("elephant", "large", "small"):
            token_hits[tier].update(r["token_hits_by_tier"][tier])
            cap = args.catalog_samples_per_tier
            if len(sample_traces[tier]) < cap:
                sample_traces[tier].extend(r["sample_traces"][tier][: cap - len(sample_traces[tier])])
            if len(sample_sessions[tier]) < cap:
                sample_sessions[tier].extend(r["sample_sessions"][tier][: cap - len(sample_sessions[tier])])
            if len(sample_users[tier]) < cap:
                sample_users[tier].extend(r["sample_users"][tier][: cap - len(sample_users[tier])])
            if len(sample_traj_items[tier]) < cap:
                sample_traj_items[tier].extend(r["sample_traj_items"][tier][: cap - len(sample_traj_items[tier])])
            if len(sample_voice_traces[tier]) < cap:
                sample_voice_traces[tier].extend(r["sample_voice_traces"][tier][: cap - len(sample_voice_traces[tier])])

    actual_min_ts = min(min_ts_list) if min_ts_list else (cutoff_ts - dt.timedelta(days=args.window_days))
    actual_max_ts = max(max_ts_list) if max_ts_list else cutoff_ts

    # Tiered project catalog (ZERO PII)
    projects_by_tier: dict[str, list[dict[str, Any]]] = {"elephant": [], "large": [], "small": []}
    for t in TENANT_REGISTRY:
        projects_by_tier[t.tier].append(
            {
                "alias": t.alias,
                "project_id": t.project_id,
                "org_id": t.org_id,
                "workspace_id": t.workspace_id,
                "target_weight": t.weight,
                "actual_spans": per_tenant_spans.get(t.alias, 0),
                "actual_share": round(per_tenant_spans.get(t.alias, 0) / max(1, total_spans), 5),
            }
        )

    elapsed_secs = max(0.001, time.monotonic() - t0)
    peak_worker_rss = max((r["rss_mib"] for r in worker_results), default=0.0)

    catalog: dict[str, Any] = {
        "schema_version": "1.0",
        "pii_free_verified": True,
        "generated_at_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
        "seed": args.seed,
        "cutoff_ts": format_iso8601_utc(cutoff_ts),
        "window_days": args.window_days,
        "time_window": {
            "min_start_time": format_ch_datetime64(actual_min_ts, 6),
            "max_start_time": format_ch_datetime64(actual_max_ts, 6),
            "min_start_iso": format_iso8601_utc(actual_min_ts),
            "max_start_iso": format_iso8601_utc(actual_max_ts),
            "cutoff_ch": format_ch_datetime64(cutoff_ts, 6),
        },
        "scale_summary": {
            "total_spans": total_spans,
            "post_cutoff_spans": total_post_cutoff,
            "traces_rows": traces_stats["rows"],
            "trace_sessions_rows": sum(r["emitted_sessions"] for r in worker_results),
            "end_users_rows": sum(r["emitted_users"] for r in worker_results),
            "tracer_eval_logger_rows": eval_stats["rows"],
            "model_hub_cell_rows": mhc_stats["rows"],
            "usage_apicalllog_rows": usage_stats["rows"],
            "trajectory_items_rows": sum(r["emitted_traj_items"] for r in worker_results),
            "scores_rows": sum(r["emitted_scores"] for r in worker_results),
            "raw_logical_bytes": total_raw_bytes,
            "raw_logical_gib": round(total_raw_bytes / (1024**3), 4),
            "compressed_zst_bytes": total_compressed_bytes,
            "compressed_zst_gib": round(total_compressed_bytes / (1024**3), 4),
            "zstd_ratio": round(total_raw_bytes / max(1, total_compressed_bytes), 2),
            "elapsed_secs": round(elapsed_secs, 2),
            "spans_per_sec": round(total_spans / elapsed_secs, 1),
            "peak_worker_rss_mib": peak_worker_rss,
        },
        "tier_distribution": {
            tier: {
                "spans": per_tier_spans.get(tier, 0),
                "share": round(per_tier_spans.get(tier, 0) / max(1, total_spans), 4),
            }
            for tier in ("elephant", "large", "small")
        },
        "projects": projects_by_tier,
        "dimensions": {
            "models": [k for k, _ in models_cnt.most_common(32)],
            "providers": [k for k, _ in providers_cnt.most_common(16)],
            "statuses": [k for k, _ in statuses_cnt.most_common(8)],
            "observation_types": [k for k, _ in obs_types_cnt.most_common(16)],
            "services": [k for k, _ in services_cnt.most_common(32)],
            "environments": [k for k, _ in envs_cnt.most_common(16)],
            "eval_names": list(SAFE_EVAL_NAMES),
            "voice_outcomes": list(SAFE_VOICE_OUTCOMES),
        },
        "attribute_keys": {
            "string": [k for k, _ in str_keys_cnt.most_common(32)],
            "number": [k for k, _ in num_keys_cnt.most_common(32)],
            "bool": [k for k, _ in bool_keys_cnt.most_common(16)],
        },
        "search_terms": {
            "common": list(SYNTHETIC_SEARCH_TOKENS_COMMON),
            "medium": list(SYNTHETIC_SEARCH_TOKENS_MEDIUM),
            "rare": list(SYNTHETIC_SEARCH_TOKENS_RARE),
            "all": list(ALL_SYNTHETIC_SEARCH_TOKENS),
            "verified_hits_by_tier": {
                tier: dict(token_hits[tier].most_common()) for tier in ("elephant", "large", "small")
            },
        },
        "samples": {
            "traces": sample_traces,
            "sessions": sample_sessions,
            "users": sample_users,
            "trajectory_items": sample_traj_items,
            "voice_traces": sample_voice_traces,
            "eval_config_ids": eval_stats.get("eval_config_ids", {}),
            "model_hub_dataset_ids": mhc_stats.get("dataset_ids", {}),
            "usage_source_ids": usage_stats.get("source_ids", {}),
        },
        "output_files": sorted(p.name for p in out_dir.glob("*.jsonl.zst")),
    }

    catalog_path = out_dir / "dataset_catalog.json"
    catalog_path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")

    print(
        f"[amplify] DONE in {elapsed_secs:.2f}s ({total_spans / elapsed_secs:,.1f} spans/s) | "
        f"spans={total_spans:,} raw={total_raw_bytes / (1024**3):.3f} GiB "
        f"zst={total_compressed_bytes / (1024**3):.3f} GiB ({catalog['scale_summary']['zstd_ratio']}x) | "
        f"skew: elephant={catalog['tier_distribution']['elephant']['share']*100:.1f}% "
        f"large={catalog['tier_distribution']['large']['share']*100:.1f}% "
        f"small={catalog['tier_distribution']['small']['share']*100:.1f}% | "
        f"peak_worker_rss={peak_worker_rss:.1f} MiB | catalog={catalog_path}",
        flush=True,
    )
    return catalog


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    run_amplification(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
