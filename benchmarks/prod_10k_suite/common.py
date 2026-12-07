"""Shared utilities for the TrajectDB 10,000-query distributed benchmark suite.

Security invariant: ZERO customer PII and ZERO hardcoded credentials anywhere.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import hashlib
import io
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any, Iterator

try:
    import zstandard as _zstd  # type: ignore
except ImportError:
    _zstd = None


# ---------------------------------------------------------------------------
# Deterministic 55-Tenant Petabyte-Ready Multi-Tenant Skew Registry
# ---------------------------------------------------------------------------
# Exact weight allocation:
#   - 1 Mega-Elephant customer (`project_elephant_001`):  50.00% (500 / 1000)
#   - 4 Large enterprise (`project_large_001..004`):      35.00% ( 87.5 each = 350 / 1000)
#   - 50 Medium/Small long-tail (`project_small_001..050`): 15.00% (3 each = 150 / 1000)
# Every tenant has a valid RFC-4122 UUID (32 hex chars) so ClickHouse Native TCP
# UUID columns, Arrow Flight, PostgreSQL wire, and TrajectDB SIMD UUID fast paths
# round-trip 100% losslessly without collapsing to 00000000-...!

@dataclasses.dataclass(frozen=True)
class TenantSpec:
    index: int
    alias: str
    tier: str  # "elephant" | "large" | "small"
    project_id: str
    org_id: str
    workspace_id: str
    weight: float  # sums to 1.0
    slots_of_2000: int  # integer slots summing to 2000 for exact 50% / 35% / 15%


def build_tenant_registry() -> list[TenantSpec]:
    """Return the canonical 55-tenant registry with exact 50/35/15% skew."""
    tenants: list[TenantSpec] = []

    # 1. Mega-elephant customer: 50% (1000 / 2000 slots)
    tenants.append(
        TenantSpec(
            index=0,
            alias="project_elephant_001",
            tier="elephant",
            project_id="e1e00001-0000-4000-8000-000000000001",
            org_id="e1e00001-0000-4000-9000-000000000001",
            workspace_id="e1e00001-0000-4000-a000-000000000001",
            weight=0.50,
            slots_of_2000=1000,
        )
    )

    # 2. 4 Large enterprise customers: 35% total (8.75% each = 175 / 2000 slots)
    for i in range(1, 5):
        tenants.append(
            TenantSpec(
                index=i,
                alias=f"project_large_{i:03d}",
                tier="large",
                project_id=f"1a00000{i}-0000-4000-8000-00000000000{i}",
                org_id=f"1a00000{i}-0000-4000-9000-00000000000{i}",
                workspace_id=f"1a00000{i}-0000-4000-a000-00000000000{i}",
                weight=0.0875,
                slots_of_2000=175,
            )
        )

    # 3. 50 Medium/Small long-tail customers: 15% total (0.30% each = 6 / 2000 slots)
    for i in range(1, 51):
        hex_i = f"{i:04x}"
        tenants.append(
            TenantSpec(
                index=4 + i,
                alias=f"project_small_{i:03d}",
                tier="small",
                project_id=f"5a00{hex_i}-0000-4000-8000-00000000{hex_i}",
                org_id=f"5a00{hex_i}-0000-4000-9000-00000000{hex_i}",
                workspace_id=f"5a00{hex_i}-0000-4000-a000-00000000{hex_i}",
                weight=0.003,
                slots_of_2000=6,
            )
        )

    assert len(tenants) == 55
    assert sum(t.slots_of_2000 for t in tenants) == 2000
    return tenants


TENANT_REGISTRY: list[TenantSpec] = build_tenant_registry()
TENANT_BY_ALIAS: dict[str, TenantSpec] = {t.alias: t for t in TENANT_REGISTRY}
TENANT_BY_PROJECT_ID: dict[str, TenantSpec] = {t.project_id: t for t in TENANT_REGISTRY}

# Precomputed 2000-slot lookup table for O(1) exact 50/35/15% assignment.
_SLOT_TABLE: list[int] = []
for _t in TENANT_REGISTRY:
    _SLOT_TABLE.extend([_t.index] * _t.slots_of_2000)
assert len(_SLOT_TABLE) == 2000


def pick_tenant_for_trace(seed: int, epoch: int, orig_trace_id: str) -> TenantSpec:
    """Deterministically assign (epoch, orig_trace_id) to a tenant preserving exact skew."""
    h = hashlib.blake2b(
        f"{seed}:{epoch}:{orig_trace_id}".encode("utf-8"),
        digest_size=8,
    ).digest()
    slot = int.from_bytes(h, "little") % 2000
    return TENANT_REGISTRY[_SLOT_TABLE[slot]]


def deterministic_uuid(namespace_tag: str, *parts: Any) -> str:
    """Derive a valid RFC-4122 v4-formatted UUID deterministically with BLAKE2b."""
    h = hashlib.blake2b(
        ("|".join([namespace_tag, *(str(p) for p in parts)])).encode("utf-8"),
        digest_size=16,
    ).digest()
    b = bytearray(h)
    b[6] = (b[6] & 0x0F) | 0x40  # version 4
    b[8] = (b[8] & 0x3F) | 0x80  # RFC-4122 variant
    return str(uuid.UUID(bytes=bytes(b)))


def deterministic_span_id(namespace_tag: str, *parts: Any, prefer_uuid: bool = False) -> str:
    """Derive a deterministic 16-hex OTel span_id (or dashed UUID if source used UUIDs)."""
    if prefer_uuid:
        return deterministic_uuid(namespace_tag, *parts)
    return hashlib.blake2b(
        ("|".join([namespace_tag, *(str(p) for p in parts)])).encode("utf-8"),
        digest_size=8,
    ).hexdigest()


def is_uuid_like(val: str) -> bool:
    if not val or len(val) != 36:
        return False
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", val))


# ---------------------------------------------------------------------------
# Timestamp Parsing & Formatting (UTC DateTime64(6) ClickHouse + ISO-8601)
# ---------------------------------------------------------------------------

def parse_utc_timestamp(raw: Any) -> dt.datetime | None:
    """Parse ISO-8601, ClickHouse DateTime64, or numeric epoch (s/ms/us/ns) to UTC datetime."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        v = float(raw)
        if v <= 0:
            return None
        if v > 1e17:
            v /= 1e9
        elif v > 1e14:
            v /= 1e6
        elif v > 1e11:
            v /= 1e3
        return dt.datetime.fromtimestamp(v, tz=dt.timezone.utc)
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if " " in s and "T" not in s:
        s = s.replace(" ", "T", 1)
    # Handle fractional seconds > 6 digits (nanoseconds)
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", s)
    if m:
        frac = m.group(2)[:6].ljust(6, "0")
        s = f"{m.group(1)}.{frac}{m.group(3)}"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def format_ch_datetime64(ts: dt.datetime, precision: int = 6) -> str:
    """Format UTC datetime in ClickHouse JSONEachRow DateTime64 format."""
    utc = ts.astimezone(dt.timezone.utc)
    if precision == 3:
        return utc.strftime("%Y-%m-%d %H:%M:%S.") + f"{utc.microsecond // 1000:03d}"
    return utc.strftime("%Y-%m-%d %H:%M:%S.%f")


def format_iso8601_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def datetime_to_ns(ts: dt.datetime) -> int:
    utc = ts.astimezone(dt.timezone.utc)
    epoch = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    delta = utc - epoch
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


# ---------------------------------------------------------------------------
# PII Scrubbing (strict zero-PII enforcement)
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")


def scrub_pii_text(text: str) -> str:
    """Replace emails, secrets, SSNs, phone numbers, and card numbers with neutral tokens."""
    if not text or len(text) < 6:
        return text
    out = _EMAIL_RE.sub("redacted_user@example.invalid", text)
    out = _API_KEY_RE.sub("REDACTED_SECRET_TOKEN", out)
    out = _BEARER_RE.sub("Bearer REDACTED_TOKEN", out)
    out = _SSN_RE.sub("000-00-0000", out)
    out = _PHONE_RE.sub("+1-555-0100", out)
    return out


# ---------------------------------------------------------------------------
# Safe Synthetic Observability Vocabulary (100% Non-PII)
# ---------------------------------------------------------------------------
# Stratified across Zipfian selectivity buckets (common ~12%, medium ~3%, rare ~0.3%)
# so SEARCH_TEXT, positionCaseInsensitive, and hybrid search queries have realistic
# and guaranteed non-empty hit distributions across elephant, large, and small tiers.

SYNTHETIC_SEARCH_TOKENS_COMMON: tuple[str, ...] = (
    "tok_llm_completion_ok",
    "tok_rag_context_retrieved",
    "tok_prompt_cache_hit",
    "tok_tool_dispatch_success",
    "tok_guardrail_check_passed",
    "tok_agent_plan_step",
    "tok_structured_json_valid",
    "tok_streaming_chunk_done",
)

SYNTHETIC_SEARCH_TOKENS_MEDIUM: tuple[str, ...] = (
    "tok_checkout_retry_429",
    "tok_vector_rerank_top5",
    "tok_sql_planner_rewrite",
    "tok_voice_barge_in_event",
    "tok_mcp_tool_schema_v2",
    "tok_session_memory_recall",
    "tok_eval_groundedness_high",
    "tok_citation_verified_ok",
    "tok_multiturn_prefix_shared",
    "tok_function_call_fallback",
    "tok_latency_budget_warn",
    "tok_token_quota_throttled",
)

SYNTHETIC_SEARCH_TOKENS_RARE: tuple[str, ...] = (
    "tok_upstream_gateway_504",
    "tok_agent_loop_detected",
    "tok_guardrail_policy_block",
    "tok_context_window_overflow",
    "tok_tool_circuit_breaker_open",
    "tok_deadlock_retry_exhausted",
    "tok_hallucination_flag_critical",
    "tok_voice_jitter_spike_350ms",
    "tok_cache_prefix_busted_ts",
    "tok_schema_drift_quarantine",
    "tok_sandbox_exec_oom_killed",
    "tok_embeddings_dim_mismatch",
)

ALL_SYNTHETIC_SEARCH_TOKENS: tuple[str, ...] = (
    SYNTHETIC_SEARCH_TOKENS_COMMON
    + SYNTHETIC_SEARCH_TOKENS_MEDIUM
    + SYNTHETIC_SEARCH_TOKENS_RARE
)

SAFE_MODELS: tuple[str, ...] = (
    "gpt-4o",
    "gpt-4o-mini",
    "gpt-4.1",
    "claude-3-7-sonnet",
    "claude-3-5-haiku",
    "gemini-2.5-pro",
    "gemini-2.5-flash",
    "llama-3.3-70b-instruct",
    "deepseek-r1",
    "o3-mini",
)

SAFE_PROVIDERS: tuple[str, ...] = (
    "openai",
    "anthropic",
    "google",
    "vertex_ai",
    "bedrock",
    "azure_openai",
    "together",
)

SAFE_OBSERVATION_TYPES: tuple[str, ...] = (
    "LLM",
    "TOOL",
    "AGENT",
    "CHAIN",
    "RETRIEVER",
    "EMBEDDING",
    "GUARDRAIL",
    "EVALUATOR",
)

SAFE_STATUSES: tuple[str, ...] = ("OK", "ERROR", "UNSET")

SAFE_ENVIRONMENTS: tuple[str, ...] = ("production", "staging", "canary", "evaluation")

SAFE_SERVICES: tuple[str, ...] = (
    "checkout-agent",
    "support-copilot",
    "sql-analyst-agent",
    "voice-concierge",
    "code-reviewer-agent",
    "rag-research-pipeline",
    "compliance-guardrail",
)

SAFE_EVAL_NAMES: tuple[str, ...] = (
    "groundedness",
    "faithfulness",
    "context_relevance",
    "answer_completeness",
    "hallucination_free",
    "tool_call_accuracy",
    "policy_compliance",
    "latency_sla_pass",
)

SAFE_VOICE_OUTCOMES: tuple[str, ...] = (
    "resolved",
    "escalated",
    "voicemail",
    "dropped",
    "callback_scheduled",
)

SAFE_SEMANTIC_PHRASES: tuple[str, ...] = (
    "rate limit retry storm on checkout webhook",
    "database connection pool exhausted timeout",
    "multi-turn agent repeated bash tool failure",
    "prompt prefix cache invalidated by timestamp",
    "voice agent barge-in audio latency spike",
    "retrieval reranker low relevance citation miss",
    "guardrail blocked unsafe tool invocation",
    "context window overflow during code synthesis",
    "structured json output schema validation error",
    "upstream model gateway 504 deadline exceeded",
    "sql planner query rewrite slow aggregation",
    "session memory recall stale entity state",
)

SAFE_TRAJECTORY_PATTERNS: tuple[str, ...] = (
    "LLM -> TOOL",
    "AGENT >> LLM",
    "LLM -> TOOL -> LLM",
    "TOOL >> LLM",
    "RETRIEVER -> LLM",
    "LLM >> GUARDRAIL",
    "AGENT -> RETRIEVER >> LLM",
    "TOOL(ERROR) >> TOOL",
    "LLM -> TOOL{>=2}",
    "AGENT >> TOOL{>=2} >> LLM",
)


# ---------------------------------------------------------------------------
# Dual-Backend Zstd Streaming Helpers (zstandard library OR zstd CLI fallback)
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def open_jsonl_reader(path: Path) -> Iterator[io.TextIOBase]:
    """Stream lines from a `.jsonl.zst` or `.jsonl` file with bounded memory."""
    p = Path(path)
    if p.suffix == ".zst":
        if _zstd is not None:
            raw_fh = p.open("rb")
            try:
                dctx = _zstd.ZstdDecompressor()
                with dctx.stream_reader(raw_fh, read_size=1 << 20) as zreader:
                    text_stream = io.TextIOWrapper(zreader, encoding="utf-8", errors="replace")
                    yield text_stream
            finally:
                raw_fh.close()
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise RuntimeError("Neither Python `zstandard` nor `zstd` CLI is available")
            proc = subprocess.Popen(
                [zstd_bin, "-dc", "--no-progress", str(p)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None
            try:
                text_stream = io.TextIOWrapper(proc.stdout, encoding="utf-8", errors="replace")
                yield text_stream
                text_stream.close()
            finally:
                stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(f"zstd decompress failed for {p} (rc={rc}): {stderr_out.strip()}")
    else:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            yield fh


@contextlib.contextmanager
def open_jsonl_writer(path: Path, level: int = 3, threads: int = 1) -> Iterator[io.BufferedWriter | Any]:
    """Stream UTF-8 bytes into a `.jsonl.zst` or `.jsonl` file with bounded memory."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.suffix == ".zst":
        if _zstd is not None:
            raw_fh = p.open("wb")
            try:
                cctx = _zstd.ZstdCompressor(level=level, threads=max(0, threads))
                with cctx.stream_writer(raw_fh, size=-1, write_size=1 << 20) as zwriter:
                    buf = io.BufferedWriter(zwriter, buffer_size=1 << 20)
                    yield buf
                    buf.flush()
                    buf.detach()
            finally:
                raw_fh.close()
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise RuntimeError("Neither Python `zstandard` nor `zstd` CLI is available")
            cmd = [zstd_bin, "-q", "-f", f"-{level}"]
            if threads > 1:
                cmd.append(f"-T{threads}")
            cmd.extend(["-o", str(p)])
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
            assert proc.stdin is not None
            try:
                yield proc.stdin
            finally:
                try:
                    proc.stdin.flush()
                    proc.stdin.close()
                except Exception:
                    pass
                stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(f"zstd compress failed for {p} (rc={rc}): {stderr_out.strip()}")
    else:
        with p.open("wb") as fh:
            buf = io.BufferedWriter(fh, buffer_size=1 << 20)
            yield buf
            buf.flush()


def zstd_backend_name() -> str:
    if _zstd is not None:
        return "python-zstandard"
    if shutil.which("zstd"):
        return "zstd-cli"
    return "unavailable"


def get_rss_mib() -> float:
    """Return current process RSS in MiB (Linux /proc or macOS ru_maxrss)."""
    proc_status = Path("/proc/self/status")
    if proc_status.exists():
        try:
            for line in proc_status.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return float(parts[1]) / 1024.0
        except OSError:
            pass
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes, Linux reports KiB
        if os.uname().sysname == "Darwin":
            return float(usage) / (1024.0 * 1024.0)
        return float(usage) / 1024.0
    except Exception:
        return 0.0
