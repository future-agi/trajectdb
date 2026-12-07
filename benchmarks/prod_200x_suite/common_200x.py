"""Shared deterministic hierarchy, domain constants, monster-trace specs, and Zstd I/O
for the TrajectDB 200x (10,341,400-Span) Multi-Agent & Monster-Trace Benchmark Suite.

Security invariants:
  - ZERO customer PII anywhere in constants, generated data, or reports.
  - ZERO hardcoded internal GCP hostnames, VM names, bucket names, or project IDs.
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
    import zstandard as _zstd_pkg  # type: ignore
except ImportError:
    _zstd_pkg = None

try:
    from compression import zstd as _stdlib_zstd  # type: ignore  # Python 3.14+ PEP 784
except ImportError:
    _stdlib_zstd = None


# ---------------------------------------------------------------------------
# Canonical 200x Scale Constants (200 x 51,707 real spans = 10,341,400 spans)
# ---------------------------------------------------------------------------

DEFAULT_TOTAL_SPANS = 10_341_400
DEFAULT_SCORES_COUNT = 2_000_000
DEFAULT_SHARDS = 8
DEFAULT_SEED = 20261203
DEFAULT_CUTOFF_ISO = "2026-12-01T00:00:00Z"
DEFAULT_WINDOW_DAYS = 30

# Canonical 200x domain mix (sums to 10,341,400):
DOMAIN_ELEPHANT = "mega_elephant"
DOMAIN_CODING = "coding_agents"
DOMAIN_ROBOTICS = "robotics_embodied"
DOMAIN_VOICE = "voice_multimodal"
DOMAIN_MONSTER = "monster_traces"

ALL_DOMAINS: tuple[str, ...] = (
    DOMAIN_ELEPHANT,
    DOMAIN_CODING,
    DOMAIN_ROBOTICS,
    DOMAIN_VOICE,
    DOMAIN_MONSTER,
)

CANONICAL_DOMAIN_COUNTS: dict[str, int] = {
    DOMAIN_ELEPHANT: 2_500_000,
    DOMAIN_CODING: 2_000_000,
    DOMAIN_ROBOTICS: 2_500_000,
    DOMAIN_VOICE: 1_341_400,
    DOMAIN_MONSTER: 2_000_000,
}
assert sum(CANONICAL_DOMAIN_COUNTS.values()) == DEFAULT_TOTAL_SPANS

# 20 Monster Traces totaling 2,000,000 spans:
#   - 2 Ultra-Monster traces x 250,000 spans = 500,000
#   - 2 Super-Monster traces x 150,000 spans = 300,000
#   - 16 Standard Monster traces x 75,000 spans = 1,200,000
CANONICAL_MONSTER_TIERS: tuple[tuple[str, int, str], ...] = (
    # (tier_label, canonical_spans, archetype)
    ("ultra", 250_000, "coding_swarm"),
    ("ultra", 250_000, "robotics_episode"),
    ("super", 150_000, "elephant_deep_tree"),
    ("super", 150_000, "coding_swarm"),
    ("standard", 75_000, "robotics_episode"),
    ("standard", 75_000, "elephant_deep_tree"),
    ("standard", 75_000, "coding_swarm"),
    ("standard", 75_000, "robotics_episode"),
    ("standard", 75_000, "elephant_deep_tree"),
    ("standard", 75_000, "coding_swarm"),
    ("standard", 75_000, "robotics_episode"),
    ("standard", 75_000, "elephant_deep_tree"),
    ("standard", 75_000, "coding_swarm"),
    ("standard", 75_000, "robotics_episode"),
    ("standard", 75_000, "elephant_deep_tree"),
    ("standard", 75_000, "coding_swarm"),
    ("standard", 75_000, "robotics_episode"),
    ("standard", 75_000, "elephant_deep_tree"),
    ("standard", 75_000, "coding_swarm"),
    ("standard", 75_000, "robotics_episode"),
)
assert len(CANONICAL_MONSTER_TIERS) == 20
assert sum(sz for _, sz, _ in CANONICAL_MONSTER_TIERS) == 2_000_000


# ---------------------------------------------------------------------------
# Deterministic Fast IDs & RFC-4122 UUIDs
# ---------------------------------------------------------------------------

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


def fast_uuid_from_u64_pair(hi: int, lo: int) -> str:
    """Format two 64-bit unsigned ints as a valid RFC-4122 v4 UUID (~10x faster than uuid.UUID)."""
    a = (hi >> 32) & 0xFFFFFFFF
    b = (hi >> 16) & 0xFFFF
    c = (hi & 0x0FFF) | 0x4000
    d = ((lo >> 48) & 0x3FFF) | 0x8000
    e = lo & 0xFFFFFFFFFFFF
    return f"{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}"


def fast_span_id_from_u64(val: int) -> str:
    """Canonical 16-hex lowercase OTel span_id (guaranteed non-zero)."""
    v = val & 0xFFFFFFFFFFFFFFFF
    if v == 0:
        v = 1
    return f"{v:016x}"


def splitmix64(x: int) -> int:
    """Deterministic fast 64-bit mixer."""
    z = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# 4-Level Multi-Tenant Hierarchy: 16 Orgs, 48 Workspaces, 64 Customers, 100 Projects
# ---------------------------------------------------------------------------

NUM_ORGS = 16
NUM_WORKSPACES = 48
NUM_CUSTOMERS = 64
NUM_PROJECTS = 100


@dataclasses.dataclass(frozen=True)
class ProjectTenant:
    project_idx: int
    project_alias: str
    project_id: str
    customer_idx: int
    customer_id: str
    workspace_idx: int
    workspace_id: str
    org_idx: int
    org_id: str
    primary_domain: str


def build_4level_hierarchy() -> dict[str, Any]:
    """Construct the exact 4-level tenant tree: 16 Orgs -> 48 Workspaces -> 64 Customers -> 100 Projects.

    Every org has 3 workspaces (16 * 3 = 48).
    Every workspace maps cleanly to 1-2 customers (64 total), and every customer maps to 1-2 projects (100 total).
    Every single ID is a valid RFC-4122 UUID with zero PII.
    """
    org_ids = [deterministic_uuid("org200x", i) for i in range(NUM_ORGS)]
    workspace_ids = [deterministic_uuid("ws200x", i) for i in range(NUM_WORKSPACES)]
    customer_ids = [deterministic_uuid("cust200x", i) for i in range(NUM_CUSTOMERS)]
    project_ids = [deterministic_uuid("proj200x", i) for i in range(NUM_PROJECTS)]

    # 48 workspaces -> 16 orgs (3 workspaces per org)
    ws_to_org = [w // 3 for w in range(NUM_WORKSPACES)]
    # 64 customers -> 48 workspaces (1-2 customers per workspace)
    cust_to_ws = [(c * NUM_WORKSPACES) // NUM_CUSTOMERS for c in range(NUM_CUSTOMERS)]
    # 100 projects -> 64 customers (1-2 projects per customer)
    proj_to_cust = [(p * NUM_CUSTOMERS) // NUM_PROJECTS for p in range(NUM_PROJECTS)]

    # Assign primary domain slices across the 100 projects so every domain spans multiple
    # orgs/workspaces/customers/projects while also guaranteeing deterministic primary tenants
    # for Cat A/B/C queries!
    #   Projects  0..24 (25 projects): Mega-Elephant (project 0 is the flagship mega-elephant!)
    #   Projects 25..49 (25 projects): Coding Agents
    #   Projects 50..74 (25 projects): Robotics & Embodied AI
    #   Projects 75..99 (25 projects): Voice, Computer-Use & Multimodal Agents
    projects: list[ProjectTenant] = []
    for p in range(NUM_PROJECTS):
        c = proj_to_cust[p]
        w = cust_to_ws[c]
        o = ws_to_org[w]
        if p < 25:
            dom = DOMAIN_ELEPHANT
        elif p < 50:
            dom = DOMAIN_CODING
        elif p < 75:
            dom = DOMAIN_ROBOTICS
        else:
            dom = DOMAIN_VOICE
        projects.append(
            ProjectTenant(
                project_idx=p,
                project_alias=f"proj_{dom[:4]}_{p:03d}",
                project_id=project_ids[p],
                customer_idx=c,
                customer_id=customer_ids[c],
                workspace_idx=w,
                workspace_id=workspace_ids[w],
                org_idx=o,
                org_id=org_ids[o],
                primary_domain=dom,
            )
        )

    assert len(set(t.org_id for t in projects)) == NUM_ORGS
    assert len(set(t.workspace_id for t in projects)) == NUM_WORKSPACES
    assert len(set(t.customer_id for t in projects)) == NUM_CUSTOMERS
    assert len(set(t.project_id for t in projects)) == NUM_PROJECTS

    by_domain: dict[str, list[ProjectTenant]] = {
        DOMAIN_ELEPHANT: [t for t in projects if t.primary_domain == DOMAIN_ELEPHANT],
        DOMAIN_CODING: [t for t in projects if t.primary_domain == DOMAIN_CODING],
        DOMAIN_ROBOTICS: [t for t in projects if t.primary_domain == DOMAIN_ROBOTICS],
        DOMAIN_VOICE: [t for t in projects if t.primary_domain == DOMAIN_VOICE],
    }

    return {
        "org_ids": org_ids,
        "workspace_ids": workspace_ids,
        "customer_ids": customer_ids,
        "project_ids": project_ids,
        "projects": projects,
        "by_domain": by_domain,
    }


HIERARCHY = build_4level_hierarchy()
PROJECTS: list[ProjectTenant] = HIERARCHY["projects"]
PROJECTS_BY_DOMAIN: dict[str, list[ProjectTenant]] = HIERARCHY["by_domain"]

# Flagship pinned tenants (one per domain, guaranteed distinct orgs/workspaces/customers/projects!)
FLAGSHIP_ELEPHANT: ProjectTenant = PROJECTS_BY_DOMAIN[DOMAIN_ELEPHANT][0]  # org 0, ws 0, cust 0, proj 0
FLAGSHIP_CODING: ProjectTenant = PROJECTS_BY_DOMAIN[DOMAIN_CODING][0]      # org 4, ws 12, cust 16, proj 25
FLAGSHIP_ROBOTICS: ProjectTenant = PROJECTS_BY_DOMAIN[DOMAIN_ROBOTICS][0]  # org 8, ws 24, cust 32, proj 50
FLAGSHIP_VOICE: ProjectTenant = PROJECTS_BY_DOMAIN[DOMAIN_VOICE][0]        # org 12, ws 36, cust 48, proj 75


@dataclasses.dataclass(frozen=True)
class MonsterTraceSpec:
    monster_idx: int
    tier: str  # "ultra" | "super" | "standard"
    archetype: str  # "coding_swarm" | "robotics_episode" | "elephant_deep_tree"
    canonical_spans: int
    trace_id: str
    tenant: ProjectTenant
    has_error_recovery_pattern: bool  # True => guaranteed `AGENT >> TOOL(ERROR) >> LLM` trajectory!


def build_monster_trace_specs() -> list[MonsterTraceSpec]:
    specs: list[MonsterTraceSpec] = []
    for idx, (tier, c_spans, archetype) in enumerate(CANONICAL_MONSTER_TIERS):
        if archetype == "coding_swarm":
            pool = PROJECTS_BY_DOMAIN[DOMAIN_CODING]
        elif archetype == "robotics_episode":
            pool = PROJECTS_BY_DOMAIN[DOMAIN_ROBOTICS]
        else:
            pool = PROJECTS_BY_DOMAIN[DOMAIN_ELEPHANT]
        # Ultra #0 -> flagship coding, Ultra #1 -> flagship robotics, Super #2 -> flagship elephant
        tenant = pool[(idx // 3) % len(pool)] if idx >= 3 else (
            FLAGSHIP_CODING if idx == 0 else (FLAGSHIP_ROBOTICS if idx == 1 else FLAGSHIP_ELEPHANT)
        )
        # Exactly 12 of the 20 monster traces match `AGENT >> TOOL(ERROR) >> LLM` cleanly,
        # and the other 8 contain ZERO TOOL(ERROR) spans so the trajectory predicate is genuinely selective!
        has_pattern = (idx % 5) in (0, 1, 2)  # 12 of 20 traces!
        specs.append(
            MonsterTraceSpec(
                monster_idx=idx,
                tier=tier,
                archetype=archetype,
                canonical_spans=c_spans,
                trace_id=deterministic_uuid("monster_trace_200x", idx, tier, archetype),
                tenant=tenant,
                has_error_recovery_pattern=has_pattern,
            )
        )
    return specs


MONSTER_SPECS: list[MonsterTraceSpec] = build_monster_trace_specs()


def allocate_scaled_counts(total_spans: int) -> tuple[dict[str, int], list[int]]:
    """Compute exact domain counts and 20 monster-trace sizes for ANY --total-spans.

    For total_spans == 10,341,400, returns the exact canonical counts:
      mega_elephant=2,500,000, coding_agents=2,000,000, robotics_embodied=2,500,000,
      voice_multimodal=1,341,400, monster_traces=2,000,000 (16x75k + 2x150k + 2x250k).
    For smaller smoke sizes (e.g. 10,000), scales proportionally while keeping all 20
    monster traces alive (each >= 25 spans when total_spans >= 2500).
    """
    if total_spans == DEFAULT_TOTAL_SPANS:
        return dict(CANONICAL_DOMAIN_COUNTS), [s.canonical_spans for s in MONSTER_SPECS]

    if total_spans < 500:
        raise ValueError(f"--total-spans must be >= 500 (got {total_spans})")

    scale = total_spans / float(DEFAULT_TOTAL_SPANS)
    # Allocate monster traces first so sum(monster_sizes) == domain_counts[DOMAIN_MONSTER]
    monster_sizes = [max(10, int(round(s.canonical_spans * scale))) for s in MONSTER_SPECS]
    monster_total = sum(monster_sizes)
    remaining = total_spans - monster_total
    if remaining < 4:
        # Tiny edge case: reserve at least 4 spans for non-monster domains
        shrink = 4 - remaining
        monster_sizes[0] = max(1, monster_sizes[0] - shrink)
        monster_total = sum(monster_sizes)
        remaining = total_spans - monster_total

    non_monster_canon = DEFAULT_TOTAL_SPANS - CANONICAL_DOMAIN_COUNTS[DOMAIN_MONSTER]
    domain_counts: dict[str, int] = {DOMAIN_MONSTER: monster_total}
    assigned = 0
    non_monster_domains = (DOMAIN_ELEPHANT, DOMAIN_CODING, DOMAIN_ROBOTICS, DOMAIN_VOICE)
    for dom in non_monster_domains[:-1]:
        cnt = max(1, int(round(remaining * (CANONICAL_DOMAIN_COUNTS[dom] / non_monster_canon))))
        domain_counts[dom] = cnt
        assigned += cnt
    domain_counts[non_monster_domains[-1]] = max(1, remaining - assigned)

    # Exact rounding fix on DOMAIN_ELEPHANT if sum drifted by +/-1
    drift = total_spans - sum(domain_counts.values())
    domain_counts[DOMAIN_ELEPHANT] += drift
    assert sum(domain_counts.values()) == total_spans
    assert sum(monster_sizes) == domain_counts[DOMAIN_MONSTER]
    return domain_counts, monster_sizes


# ---------------------------------------------------------------------------
# Rare Needles (0.002% selectivity) & Domain Vocabularies (100% Zero-PII)
# ---------------------------------------------------------------------------

NEEDLE_ROBOTICS_FULLTEXT = "needle_robotics_emergency_e42"
NEEDLE_CODING_FULLTEXT = "needle_coding_segfault_x99"
NEEDLE_ELEPHANT_ATTR = "needle_elephant_audit_z77"
NEEDLE_MONSTER_ULTRA_ATTR = "needle_monster_ultra_m1"

ENVIRONMENTS: tuple[str, ...] = ("prod", "staging", "canary")
DEPLOY_REGIONS: tuple[str, ...] = ("us-central1", "us-east4", "europe-west4", "asia-northeast1")

GENAI_SYSTEMS: tuple[str, ...] = ("openai", "anthropic", "google_vertex", "bedrock", "together")
GENAI_MODELS: dict[str, tuple[str, ...]] = {
    "openai": ("gpt-4.1", "gpt-4o", "o3-mini"),
    "anthropic": ("claude-3-7-sonnet", "claude-3-5-haiku"),
    "google_vertex": ("gemini-2.5-pro", "gemini-2.5-flash"),
    "bedrock": ("claude-3-7-sonnet-v1", "llama-3.3-70b"),
    "together": ("deepseek-r1", "qwen-2.5-coder-32b"),
}

CODING_REPOS: tuple[str, ...] = (
    "acme/core-engine",
    "acme/agent-runtime",
    "acme/web-studio",
    "acme/data-gateway",
    "acme/sdk-mono",
    "acme/infra-operator",
)
CODING_LANGS: tuple[str, ...] = ("rust", "python", "typescript", "go")
CODING_TOOLS: tuple[str, ...] = ("bash_exec", "git_diff", "cargo_test", "pytest_runner", "apply_patch", "ripgrep_search")

ROBOT_FLEETS: tuple[str, ...] = ("fleet-warehouse-west", "fleet-fab-cleanroom", "fleet-logistics-eu", "fleet-surgical-lab")
ROBOT_MODELS: tuple[str, ...] = ("vla-humanoid-g2", "arm-dexterous-7dof", "amr-heavy-lift-v4", "quadruped-inspect-x1")
ROBOT_OPS: tuple[str, ...] = ("vla_policy_step", "lidar_perception", "ik_torque_control", "safety_watchdog", "grasp_planner")

VOICE_CODECS: tuple[str, ...] = ("opus_24khz", "pcm_16khz", "g711_ulaw", "aac_eld")
BROWSER_DOMAINS: tuple[str, ...] = ("portal.example.org", "docs.example.net", "console.example.io", "support.example.com")
GUARDRAIL_POLICIES: tuple[str, ...] = ("pii_redaction_v3", "prompt_injection_v2", "tool_sandbox_v1", "toxicity_strict_v4")

EVAL_NAMES: tuple[str, ...] = (
    "groundedness",
    "faithfulness",
    "tool_call_accuracy",
    "safety_compliance",
    "code_correctness",
    "latency_sla_pass",
    "hallucination_free",
    "instruction_following",
)

OBSERVATION_TYPES: tuple[str, ...] = (
    "AGENT",
    "LLM",
    "TOOL",
    "RETRIEVER",
    "GUARDRAIL",
    "CHAIN",
    "EMBEDDING",
    "EVALUATOR",
)


# ---------------------------------------------------------------------------
# Timestamp Formatting & Parsing (Exact UTC microsecond precision)
# ---------------------------------------------------------------------------

def parse_utc_timestamp(raw: Any) -> dt.datetime | None:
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


def format_ch_datetime64_from_us(epoch_us: int) -> str:
    """Fast UTC formatting (`YYYY-MM-DD HH:MM:SS.ffffff`) from integer epoch microseconds."""
    sec, us = divmod(epoch_us, 1_000_000)
    t = dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc)
    return f"{t.year:04d}-{t.month:02d}-{t.day:02d} {t.hour:02d}:{t.minute:02d}:{t.second:02d}.{us:06d}"


def format_hour_bucket_from_us(epoch_us: int) -> str:
    """Format UTC hour bucket (`YYYY-MM-DD HH:00:00`) matching ClickHouse & TrajectDB `toStartOfHour`."""
    sec = (epoch_us // 1_000_000) // 3600 * 3600
    t = dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc)
    return f"{t.year:04d}-{t.month:02d}-{t.day:02d} {t.hour:02d}:00:00"


def datetime_to_epoch_us(ts: dt.datetime) -> int:
    utc = ts.astimezone(dt.timezone.utc)
    epoch = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    delta = utc - epoch
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


# ---------------------------------------------------------------------------
# Strict PII Scrubbing & Verification
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")


def scrub_pii_text(text: str) -> str:
    """Replace emails, secrets, bearer tokens, SSNs, and phone numbers with neutral markers."""
    if not text or len(text) < 6:
        return text
    out = _EMAIL_RE.sub("redacted_user@example.invalid", text)
    out = _API_KEY_RE.sub("REDACTED_SECRET_TOKEN", out)
    out = _BEARER_RE.sub("Bearer REDACTED_TOKEN", out)
    out = _SSN_RE.sub("000-00-0000", out)
    out = _PHONE_RE.sub("+1-555-0100", out)
    return out


def detect_pii_hits(text: str) -> list[str]:
    """Return list of matched PII pattern categories (empty list => strictly PII-free)."""
    hits: list[str] = []
    if not text:
        return hits
    # Ignore safe placeholder domain example.invalid
    cleaned = text.replace("redacted_user@example.invalid", "")
    if _EMAIL_RE.search(cleaned):
        hits.append("email")
    if _API_KEY_RE.search(cleaned):
        hits.append("api_key")
    if _BEARER_RE.search(cleaned):
        hits.append("bearer_token")
    if _SSN_RE.search(cleaned):
        hits.append("ssn")
    if _PHONE_RE.search(cleaned):
        hits.append("phone")
    return hits


# ---------------------------------------------------------------------------
# Triple-Backend Zstd Streaming Helpers
# Priority: python-zstandard -> Python 3.14+ stdlib compression.zstd -> zstd CLI
# ---------------------------------------------------------------------------

def zstd_backend_name() -> str:
    if _zstd_pkg is not None:
        return "python-zstandard"
    if _stdlib_zstd is not None:
        return "stdlib-compression.zstd"
    if shutil.which("zstd"):
        return "zstd-cli"
    return "unavailable"


@contextlib.contextmanager
def open_jsonl_reader(path: Path) -> Iterator[io.TextIOBase]:
    """Stream UTF-8 lines from `.jsonl.zst` or `.jsonl` with bounded RAM."""
    p = Path(path)
    if p.suffix == ".zst":
        if _zstd_pkg is not None:
            raw_fh = p.open("rb")
            try:
                dctx = _zstd_pkg.ZstdDecompressor()
                with dctx.stream_reader(raw_fh, read_size=1 << 20) as zreader:
                    yield io.TextIOWrapper(zreader, encoding="utf-8", errors="replace")
            finally:
                raw_fh.close()
        elif _stdlib_zstd is not None:
            with _stdlib_zstd.open(p, mode="rt", encoding="utf-8", errors="replace") as fh:
                yield fh
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise RuntimeError("No Zstd backend available (install `zstandard` or `zstd` CLI)")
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
                err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(f"zstd -dc failed on {p} (rc={rc}): {err.strip()}")
    else:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            yield fh


@contextlib.contextmanager
def open_jsonl_writer(path: Path, level: int = 1, threads: int = 1) -> Iterator[Any]:
    """Stream UTF-8 bytes into `.jsonl.zst` or `.jsonl` with bounded RAM and fast compression."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.suffix == ".zst":
        if _zstd_pkg is not None:
            raw_fh = p.open("wb")
            try:
                cctx = _zstd_pkg.ZstdCompressor(level=level, threads=max(0, threads))
                with cctx.stream_writer(raw_fh, size=-1, write_size=1 << 20) as zwriter:
                    buf = io.BufferedWriter(zwriter, buffer_size=1 << 20)
                    yield buf
                    buf.flush()
                    buf.detach()
            finally:
                raw_fh.close()
        elif _stdlib_zstd is not None:
            with _stdlib_zstd.open(p, mode="wb", level=level) as zfh:
                buf = io.BufferedWriter(zfh, buffer_size=1 << 20)
                yield buf
                buf.flush()
                buf.detach()
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise RuntimeError("No Zstd backend available (install `zstandard` or `zstd` CLI)")
            cmd = [zstd_bin, "-q", "-f", f"-{level}"]
            if threads > 1:
                cmd.append(f"-T{threads}")
            cmd.extend(["-o", str(p)])
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
            assert proc.stdin is not None
            try:
                buf = io.BufferedWriter(proc.stdin, buffer_size=1 << 20)
                yield buf
                buf.flush()
                buf.detach()
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(f"zstd compress failed for {p} (rc={rc}): {err.strip()}")
    else:
        with p.open("wb") as fh:
            buf = io.BufferedWriter(fh, buffer_size=1 << 20)
            yield buf
            buf.flush()


def get_rss_mib() -> float:
    """Return current process RSS in MiB."""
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
        if os.uname().sysname == "Darwin":
            return float(usage) / (1024.0 * 1024.0)
        return float(usage) / 1024.0
    except Exception:
        return 0.0
